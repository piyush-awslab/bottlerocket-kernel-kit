use crate::record::Records;
use uefi::boot::{self, OpenProtocolAttributes, OpenProtocolParams};
use uefi::mem::memory_map::MemoryMap;
use uefi::proto::debug::DebugSupport;
use uefi::{table::cfg::ConfigTableEntry, Status};
use uefi_observer::hob;

pub fn observe(records: &mut Records) {
    debug_support(records);
    if let Err(error) = hobs(records) {
        records.emit(format_args!("hob error={error:?}"));
    }
}

fn debug_support(records: &mut Records) {
    let handles = match boot::find_handles::<DebugSupport>() {
        Ok(handles) => handles,
        Err(error) => {
            records.emit(format_args!(
                "debug enumeration_status={:#x}",
                error.status().0
            ));
            return;
        }
    };
    records.emit(format_args!(
        "debug enumeration_status=0 count={}",
        handles.len()
    ));
    for (index, handle) in handles.into_iter().enumerate() {
        // SAFETY: GetProtocol reads a firmware-owned interface without disconnecting its driver.
        let protocol = unsafe {
            boot::open_protocol::<DebugSupport>(
                OpenProtocolParams {
                    handle,
                    agent: boot::image_handle(),
                    controller: None,
                },
                OpenProtocolAttributes::GetProtocol,
            )
        };
        match protocol {
            Ok(protocol) => records.emit(format_args!(
                "debug index={index} open_status=0 isa={:#x}",
                protocol.arch().0
            )),
            Err(error) => records.emit(format_args!(
                "debug index={index} open_status={:#x}",
                error.status().0
            )),
        }
    }
}

fn hobs(records: &mut Records) -> Result<(), Error> {
    let addresses = uefi::system::with_config_table(|entries| {
        entries
            .iter()
            .filter(|entry| entry.guid == ConfigTableEntry::HAND_OFF_BLOCK_LIST_GUID)
            .map(|entry| entry.address as usize)
            .collect::<alloc::vec::Vec<_>>()
    });
    records.emit(format_args!("hob tables={}", addresses.len()));
    if addresses.is_empty() {
        return Ok(());
    }
    let map =
        boot::memory_map(boot::MemoryType::LOADER_DATA).map_err(|error| Error::MemoryMap {
            status: error.status(),
        })?;
    let stack_pointer: usize;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) stack_pointer, options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) stack_pointer, options(nomem, nostack, preserves_flags));
    }
    records.emit(format_args!(
        "hob sampled_sp={stack_pointer:#x} ownership=candidate"
    ));
    for address in addresses {
        let address64 = u64::try_from(address).map_err(|_| Error::Unmapped)?;
        let limit = map
            .entries()
            .find_map(|entry| {
                let end = entry
                    .phys_start
                    .checked_add(entry.page_count.checked_mul(4096)?)?;
                let readable_data = matches!(
                    entry.ty,
                    boot::MemoryType::LOADER_DATA
                        | boot::MemoryType::BOOT_SERVICES_DATA
                        | boot::MemoryType::RUNTIME_SERVICES_DATA
                        | boot::MemoryType::ACPI_RECLAIM
                ) && !entry.att.contains(boot::MemoryAttribute::READ_PROTECT);
                (readable_data && entry.phys_start <= address64 && address64 < end).then_some(end)
            })
            .ok_or(Error::Unmapped)?;
        let header_end = address64
            .checked_add(hob::HEADER_SIZE as u64)
            .ok_or(Error::Unmapped)?;
        if address == 0 || header_end > limit {
            return Err(Error::Unmapped);
        }
        let bound = usize::try_from(limit - address64)
            .map_err(|_| Error::Unmapped)?
            .min(hob::MAX_BYTES);
        // SAFETY: The bounded HOB view fits one readable firmware-owned data descriptor.
        let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, bound) };
        records.emit(format_args!(
            "hob address={address:#x} bound={bound} phit={}",
            crate::record::hex(&bytes[..hob::HEADER_SIZE])
        ));
        let parsed = hob::parse(bytes).map_err(|source| Error::Hob { source })?;
        let span: usize = parsed.iter().map(|record| record.bytes.len()).sum();
        records.emit(format_args!(
            "hob address={address:#x} span={span} records={}",
            parsed.len()
        ));
        for (index, record) in parsed.iter().enumerate() {
            if let Some(stack) = record
                .stack_candidate()
                .map_err(|source| Error::Hob { source })?
            {
                let contains =
                    stack.base <= stack_pointer as u64 && (stack_pointer as u64) < stack.end;
                records.emit(format_args!(
                    "stack table={address:#x} index={index} base={:#x} end={:#x} memory_type={} contains_sp={}",
                    stack.base, stack.end, stack.memory_type, u8::from(contains)
                ));
            }
        }
    }
    Ok(())
}

#[derive(Debug, snafu::Snafu)]
enum Error {
    #[snafu(display("Cannot read firmware memory map: {status:?}"))]
    MemoryMap { status: Status },
    #[snafu(display("HOB address is outside readable firmware data"))]
    Unmapped,
    #[snafu(display("Invalid HOB list"))]
    Hob { source: hob::Error },
}
