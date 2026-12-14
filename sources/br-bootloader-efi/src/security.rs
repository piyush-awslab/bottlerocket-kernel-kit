//! One verified Linux image may pass Security2 during one synchronous LoadImage.
use alloc::boxed::Box;
use br_bootloader::kernel::VerifiedKernel;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use sha2::{Digest, Sha256};
use snafu::Snafu;
use uefi::proto::device_path::DevicePath;
use uefi::{boot, guid, Handle, Status};
use uefi_raw::protocol::device_path::DevicePathProtocol;
use uefi_raw::table::boot::BootServices;
use uefi_raw::Boolean;

type Authenticate = unsafe extern "efiapi" fn(
    *const Security2,
    *const DevicePathProtocol,
    *mut c_void,
    usize,
    Boolean,
) -> Status;
#[derive(Debug)]
#[repr(C)]
struct Security2 {
    authenticate: Authenticate,
}
#[derive(Debug)]
struct Grant<'a> {
    original: Authenticate,
    kernel: &'a VerifiedKernel,
    path: &'a DevicePath,
    consumed: AtomicBool,
}
static ACTIVE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
#[derive(Debug)]
struct Guard<'a> {
    protocol: *mut Security2,
    grant: Box<Grant<'a>>,
}
impl<'a> Guard<'a> {
    fn install(
        protocol: *mut Security2,
        kernel: &'a VerifiedKernel,
        path: &'a DevicePath,
    ) -> Result<Self, Error> {
        // SAFETY: load obtains this non-null pointer from LocateProtocol before installation.
        let original = unsafe { ptr::read_volatile(ptr::addr_of!((*protocol).authenticate)) };
        let mut grant = Box::new(Grant {
            original,
            kernel,
            path,
            consumed: AtomicBool::new(false),
        });
        ACTIVE
            .compare_exchange(
                ptr::null_mut(),
                ptr::from_mut(&mut *grant).cast(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| Error::Reentrant)?;
        // SAFETY: This platform-specific mutation is limited to the synchronous load below.
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*protocol).authenticate), authenticate);
        }
        Ok(Self { protocol, grant })
    }
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        // SAFETY: The firmware protocol remains live. Restore before unpublishing the grant.
        unsafe {
            ptr::write_volatile(
                ptr::addr_of_mut!((*self.protocol).authenticate),
                self.grant.original,
            );
        }
        ACTIVE.store(ptr::null_mut(), Ordering::Release);
    }
}
pub fn load(kernel: &VerifiedKernel, path: &DevicePath) -> Result<Handle, Error> {
    let services = boot_services()?;
    let mut protocol = ptr::null_mut();
    // SAFETY: GUID and output pointer satisfy LocateProtocol's ABI.
    let status = unsafe {
        (services.locate_protocol)(
            &guid!("94ab2f58-1438-4ef1-9152-18941a3a0e68"),
            ptr::null(),
            &mut protocol,
        )
    };
    snafu::ensure!(
        status.is_success() && !protocol.is_null(),
        error::FirmwareSnafu {
            operation: "locate Security2",
            status
        }
    );
    let protocol = protocol.cast::<Security2>();
    let guard = Guard::install(protocol, kernel, path)?;
    let original = guard.grant.original;
    let mut child = ptr::null_mut();
    // SAFETY: VerifiedKernel and the device path stay borrowed through this call.
    let status = unsafe {
        (services.load_image)(
            false.into(),
            boot::image_handle().as_ptr(),
            path.as_ffi_ptr().cast(),
            kernel.bytes().as_ptr().cast(),
            kernel.bytes().len(),
            &mut child,
        )
    };
    let consumed = guard.grant.consumed.load(Ordering::Acquire);
    drop(guard);
    // SAFETY: The same located live protocol is read after the guard restored it.
    let restored = unsafe { ptr::read_volatile(ptr::addr_of!((*protocol).authenticate)) } as usize
        == original as usize;
    // SAFETY: The firmware output is either null or a live opaque image handle.
    let child = unsafe { Handle::from_ptr(child) };
    if !status.is_success() || !consumed || !restored {
        if let Some(child) = child {
            boot::unload_image(child).map_err(|error| Error::Firmware {
                operation: "unload refused image",
                status: error.status(),
            })?;
        }
        snafu::ensure!(restored, error::RestorationSnafu);
        snafu::ensure!(
            status.is_success(),
            error::FirmwareSnafu {
                operation: "load verified kernel",
                status
            }
        );
        return Err(Error::GrantUnused);
    }
    child.ok_or(Error::GrantUnused)
}
fn boot_services() -> Result<&'static BootServices, Error> {
    let system = uefi::table::system_table_raw().ok_or(Error::Unavailable)?;
    // SAFETY: Entry initialized the table; this module never exits boot services.
    let services = unsafe { system.as_ref().boot_services };
    // SAFETY: A non-null firmware boot table remains valid before StartImage.
    unsafe { services.as_ref() }.ok_or(Error::Unavailable)
}
/// # Safety
/// Firmware supplies the protocol and readable image buffer under the Security2 ABI.
unsafe extern "efiapi" fn authenticate(
    this: *const Security2,
    path: *const DevicePathProtocol,
    buffer: *mut c_void,
    length: usize,
    boot_policy: Boolean,
) -> Status {
    let grant = ACTIVE.load(Ordering::Acquire);
    if grant.is_null() {
        return Status::SECURITY_VIOLATION;
    }
    // SAFETY: Guard owns stable storage and removes this callback before dropping it.
    let grant = unsafe { &*grant.cast::<Grant<'_>>() };
    if buffer.cast_const().cast::<u8>() == grant.kernel.bytes().as_ptr()
        && length == grant.kernel.bytes().len()
        && path == grant.path.as_ffi_ptr().cast()
        && !bool::from(boot_policy)
    {
        let digest: [u8; 32] = Sha256::digest(grant.kernel.bytes()).into();
        if &digest == grant.kernel.sha256()
            && grant
                .consumed
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return Status::SUCCESS;
        }
    }
    // SAFETY: All unchanged ABI arguments came from firmware and original is its callback.
    unsafe { (grant.original)(this, path, buffer, length, boot_policy) }
}
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum Error {
    #[snafu(display("Firmware boot services are unavailable"))]
    Unavailable,
    #[snafu(display("A kernel authorization is already active"))]
    Reentrant,
    #[snafu(display("Firmware did not consume the exact kernel authorization"))]
    GrantUnused,
    #[snafu(display("Firmware Security2 callback restoration failed"))]
    Restoration,
    #[snafu(display("Firmware failed to {operation}: {status:?}"))]
    Firmware {
        operation: &'static str,
        status: Status,
    },
}
