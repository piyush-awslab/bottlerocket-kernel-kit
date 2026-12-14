use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use uefi::boot;
use uefi::{guid, Handle, Status};
use uefi_raw::protocol::device_path::DevicePathProtocol;
use uefi_raw::protocol::media::LoadFile2Protocol;
use uefi_raw::Boolean;

#[derive(Debug)]
#[repr(C)]
struct Interface<'a> {
    protocol: LoadFile2Protocol,
    bytes: &'a [u8],
}
#[derive(Debug)]
pub struct Initrd<'a> {
    handle: Handle,
    interface: Box<Interface<'a>>,
    path: Vec<u8>,
}
impl<'a> Initrd<'a> {
    pub fn install(bytes: &'a [u8]) -> Result<Self, Status> {
        let interface = Box::new(Interface {
            protocol: LoadFile2Protocol { load_file },
            bytes,
        });
        let mut path = Vec::new();
        uefi::proto::device_path::build::DevicePathBuilder::with_vec(&mut path)
            .push(&uefi::proto::device_path::build::media::Vendor {
                vendor_guid: guid!("5568e427-68fc-4f3d-ac74-ca555231cc68"),
                vendor_defined_data: &[],
            })
            .map_err(|_| Status::INVALID_PARAMETER)?
            .finalize()
            .map_err(|_| Status::INVALID_PARAMETER)?;
        // SAFETY: Interface storage remains boxed until both protocols are uninstalled.
        let handle = unsafe {
            boot::install_protocol_interface(
                None,
                &LoadFile2Protocol::GUID,
                ptr::from_ref(&interface.protocol).cast(),
            )
        }
        .map_err(|e| e.status())?;
        // SAFETY: The finished device path remains allocated for this protocol's lifetime.
        if let Err(error) = unsafe {
            boot::install_protocol_interface(
                Some(handle),
                &DevicePathProtocol::GUID,
                path.as_ptr().cast(),
            )
        } {
            // SAFETY: This is the same live interface just installed on this handle.
            let cleanup = unsafe {
                boot::uninstall_protocol_interface(
                    handle,
                    &LoadFile2Protocol::GUID,
                    ptr::from_ref(&interface.protocol).cast(),
                )
            };
            if let Err(cleanup) = cleanup {
                uefi::runtime::reset(uefi::runtime::ResetType::COLD, cleanup.status(), None);
            }
            return Err(error.status());
        }
        Ok(Self {
            handle,
            interface,
            path,
        })
    }
}
impl Drop for Initrd<'_> {
    fn drop(&mut self) {
        // SAFETY: These are the exact installed pointers, still live until Drop ends.
        let path = unsafe {
            boot::uninstall_protocol_interface(
                self.handle,
                &DevicePathProtocol::GUID,
                self.path.as_ptr().cast(),
            )
        };
        // SAFETY: The boxed interface still exists and no child is executing.
        let protocol = unsafe {
            boot::uninstall_protocol_interface(
                self.handle,
                &LoadFile2Protocol::GUID,
                ptr::from_ref(&self.interface.protocol).cast(),
            )
        };
        if let Err(error) = path.and(protocol) {
            uefi::runtime::reset(uefi::runtime::ResetType::COLD, error.status(), None);
        }
    }
}
/// # Safety
/// The EFI LoadFile2 caller supplies writable buffer_size and, when sufficient,
/// a writable buffer of that size. This points at the live installed Interface.
unsafe extern "efiapi" fn load_file(
    this: *mut LoadFile2Protocol,
    file_path: *const DevicePathProtocol,
    boot_policy: Boolean,
    buffer_size: *mut usize,
    buffer: *mut c_void,
) -> Status {
    if this.is_null() || file_path.is_null() || buffer_size.is_null() || bool::from(boot_policy) {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: Firmware supplied a valid device-path node; read its fixed header only.
    let header = unsafe { core::slice::from_raw_parts(file_path.cast::<u8>(), 4) };
    if header != [0x7f, 0xff, 4, 0] {
        return Status::NOT_FOUND;
    }
    // SAFETY: protocol is the first repr(C) field of the live boxed Interface.
    let interface = unsafe { &*this.cast::<Interface<'_>>() };
    // SAFETY: The caller supplied writable storage for one usize.
    let capacity = unsafe { *buffer_size };
    // SAFETY: Same caller-owned usize, updated to the required byte count.
    unsafe {
        *buffer_size = interface.bytes.len();
    }
    if interface.bytes.is_empty() {
        return Status::SUCCESS;
    }
    if buffer.is_null() || capacity < interface.bytes.len() {
        return Status::BUFFER_TOO_SMALL;
    }
    // SAFETY: Firmware provides a sufficient buffer separate from the immutable source.
    unsafe {
        ptr::copy_nonoverlapping(
            interface.bytes.as_ptr(),
            buffer.cast(),
            interface.bytes.len(),
        );
    }

    Status::SUCCESS
}
