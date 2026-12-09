// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: drivers/firmware/efi/libstub/tpm.c (efi_retrieve_eventlog,
// efi_retrieve_tcg2_eventlog), Linux 7.1.0-rc5 (ecd997b0189a).
// Linux kernel credits: see LICENSES.md.

//! Publish the firmware's main TPM event log under
//! `LINUX_EFI_TPM_EVENT_LOG_GUID`, as Linux's EFI stub does.
//!
//! The kernel finds the main log only through that configuration table
//! (`efi_tpm_eventlog_init`, NARF's `narf_boot::tpm_eventlog::init`); the
//! firmware itself publishes only the final-events table. `GetEventLog`
//! is a boot service, so the copy is made before ExitBootServices.
//!
//! [`retrieve`] mirrors `efi_retrieve_eventlog`'s choice of protocol and
//! format; [`narf_efi::tcg2::LinuxEventLogPlan`] sizes the log and the
//! final-events records already logged and fills the table as
//! `efi_retrieve_tcg2_eventlog` does; [`retrieve_eventlog`] allocates it
//! in `EfiACPIReclaimMemory` and installs it.

use narf_efi::tcg2::{self, LinuxEventLogPlan};
use uefi::Guid;

/// `EFI_TCG2_PROTOCOL_GUID`.
pub(crate) const EFI_TCG2_PROTOCOL_GUID: Guid = Guid::from_bytes(tcg2::EFI_TCG2_PROTOCOL_GUID.0);
/// `EFI_CC_MEASUREMENT_PROTOCOL_GUID`.
pub(crate) const EFI_CC_MEASUREMENT_PROTOCOL_GUID: Guid =
    Guid::from_bytes(tcg2::EFI_CC_MEASUREMENT_PROTOCOL_GUID.0);
/// `EFI_TCG2_FINAL_EVENTS_TABLE_GUID`.
pub(crate) const EFI_TCG2_FINAL_EVENTS_TABLE_GUID: Guid =
    Guid::from_bytes(tcg2::EFI_TCG2_FINAL_EVENTS_TABLE_GUID.0);
/// `EFI_CC_FINAL_EVENTS_TABLE_GUID`.
pub(crate) const EFI_CC_FINAL_EVENTS_TABLE_GUID: Guid =
    Guid::from_bytes(tcg2::EFI_CC_FINAL_EVENTS_TABLE_GUID.0);
/// `LINUX_EFI_TPM_EVENT_LOG_GUID`; a static because
/// `InstallConfigurationTable` keeps the pointer.
pub(crate) static LINUX_EFI_TPM_EVENT_LOG_GUID: Guid =
    Guid::from_bytes(tcg2::LINUX_EFI_TPM_EVENT_LOG_GUID.0);

/// `EFI_TCG2_EVENT_LOG_FORMAT_TCG_2`; also `EFI_CC_EVENT_LOG_FORMAT_TCG_2`.
const FORMAT_TCG_2: u8 = tcg2::EFI_TCG2_EVENT_LOG_FORMAT_TCG_2;
/// `EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2`.
const FORMAT_TCG_1_2: u8 = tcg2::EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2;

/// The boot services `efi_retrieve_eventlog` calls.
pub(crate) trait EventLogFirmware {
    /// `LocateProtocol(EFI_TCG2_PROTOCOL_GUID)` succeeded.
    fn locate_tcg2(&mut self) -> bool;
    /// `EFI_TCG2_PROTOCOL.GetEventLog(format)`: the log's first and last
    /// entries on `EFI_SUCCESS`.
    fn tcg2_get_event_log(&mut self, format: u8) -> Option<(u64, u64)>;
    /// `LocateProtocol(EFI_CC_MEASUREMENT_PROTOCOL_GUID)` succeeded.
    fn locate_cc(&mut self) -> bool;
    /// `EFI_CC_MEASUREMENT_PROTOCOL.GetEventLog(format)`.
    fn cc_get_event_log(&mut self, format: u8) -> Option<(u64, u64)>;
    /// `get_efi_config_table(guid)`.
    fn config_table(&self, guid: &Guid) -> Option<u64>;
}

/// What `efi_retrieve_eventlog` passes on to `efi_retrieve_tcg2_eventlog`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Retrieved {
    pub version: u8,
    pub location: u64,
    pub last_entry: u64,
    pub final_table: Option<u64>,
}

/// `efi_retrieve_eventlog`: ask the TCG2 protocol for a TCG2 log, then,
/// if that fails or returns no log, for a TCG 1.2 log (which has no
/// final-events table). Only without a TCG2 protocol, ask the CC
/// measurement protocol for its TCG2-format log. `None` when there is no
/// protocol, the call fails or it returns no log.
pub(crate) fn retrieve(fw: &mut impl EventLogFirmware) -> Option<Retrieved> {
    let (version, got, final_table) = if fw.locate_tcg2() {
        match fw
            .tcg2_get_event_log(FORMAT_TCG_2)
            .filter(|&(location, _)| location != 0)
        {
            Some(got) => (
                FORMAT_TCG_2,
                Some(got),
                fw.config_table(&EFI_TCG2_FINAL_EVENTS_TABLE_GUID),
            ),
            None => (FORMAT_TCG_1_2, fw.tcg2_get_event_log(FORMAT_TCG_1_2), None),
        }
    } else if fw.locate_cc() {
        (
            FORMAT_TCG_2,
            fw.cc_get_event_log(FORMAT_TCG_2),
            fw.config_table(&EFI_CC_FINAL_EVENTS_TABLE_GUID),
        )
    } else {
        return None;
    };
    let (location, last_entry) = got.filter(|&(location, _)| location != 0)?;
    Some(Retrieved {
        version,
        location,
        last_entry,
        final_table,
    })
}

/// [`retrieve`] then [`LinuxEventLogPlan::new`]: the table to publish,
/// sized from the logs through `read`.
pub(crate) fn plan(
    fw: &mut impl EventLogFirmware,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<LinuxEventLogPlan> {
    let got = retrieve(fw)?;
    LinuxEventLogPlan::new(
        got.version,
        got.location,
        got.last_entry,
        got.final_table,
        read,
    )
}

/// Whether `[start, start + len)` meets `range` (`[start, end)`).
pub(crate) fn overlaps(start: u64, len: u64, range: (u64, u64)) -> bool {
    start < range.1 && range.0 < start.saturating_add(len)
}

#[cfg(target_os = "uefi")]
mod firmware {
    use super::{EventLogFirmware, EFI_CC_MEASUREMENT_PROTOCOL_GUID, EFI_TCG2_PROTOCOL_GUID};
    use core::{ffi::c_void, ptr};
    use uefi::{system, Guid, Status};

    type GetEventLog = unsafe extern "efiapi" fn(
        this: *mut MeasurementProtocol,
        format: u32,
        location: *mut u64,
        last_entry: *mut u64,
        truncated: *mut u8,
    ) -> Status;

    /// The head both `efi_tcg2_protocol` and `efi_cc_protocol` share:
    /// `get_capability`, then `get_event_log` with the same signature.
    #[repr(C)]
    pub(super) struct MeasurementProtocol {
        _get_capability: *const c_void,
        get_event_log: GetEventLog,
    }

    /// The UEFI boot services, called directly as the stub calls them.
    #[derive(Default)]
    pub(super) struct Uefi {
        tcg2: Option<*mut MeasurementProtocol>,
        cc: Option<*mut MeasurementProtocol>,
    }

    fn locate(guid: &Guid) -> Option<*mut MeasurementProtocol> {
        let st = uefi::table::system_table_raw()?;
        let mut interface: *mut c_void = ptr::null_mut();
        // SAFETY: boot services are live until ExitBootServices, which
        // the callers have not reached; LocateProtocol writes only the
        // out-pointer.
        let status = unsafe {
            let bs = (*st.as_ptr()).boot_services;
            ((*bs).locate_protocol)(guid, ptr::null_mut(), &mut interface)
        };
        (status.is_success() && !interface.is_null()).then_some(interface.cast())
    }

    fn get_event_log(protocol: *mut MeasurementProtocol, format: u8) -> Option<(u64, u64)> {
        let (mut location, mut last_entry, mut truncated) = (0u64, 0u64, 0u8);
        // SAFETY: `protocol` is the interface LocateProtocol returned for
        // a protocol whose second member is GetEventLog; it writes only
        // the three out-parameters.
        let status = unsafe {
            ((*protocol).get_event_log)(
                protocol,
                u32::from(format),
                &mut location,
                &mut last_entry,
                &mut truncated,
            )
        };
        status.is_success().then_some((location, last_entry))
    }

    impl EventLogFirmware for Uefi {
        fn locate_tcg2(&mut self) -> bool {
            self.tcg2 = locate(&EFI_TCG2_PROTOCOL_GUID);
            self.tcg2.is_some()
        }

        fn tcg2_get_event_log(&mut self, format: u8) -> Option<(u64, u64)> {
            get_event_log(self.tcg2?, format)
        }

        fn locate_cc(&mut self) -> bool {
            self.cc = locate(&EFI_CC_MEASUREMENT_PROTOCOL_GUID);
            self.cc.is_some()
        }

        fn cc_get_event_log(&mut self, format: u8) -> Option<(u64, u64)> {
            get_event_log(self.cc?, format)
        }

        fn config_table(&self, guid: &Guid) -> Option<u64> {
            system::with_config_table(|tables| {
                tables
                    .iter()
                    .find(|entry| entry.guid == *guid)
                    .map(|entry| entry.address as u64)
            })
            .filter(|&address| address != 0)
        }
    }

    /// Firmware memory, identity-mapped while boot services run.
    pub(super) fn read_phys(at: u64, buf: &mut [u8]) -> bool {
        if at == 0 || at.checked_add(buf.len() as u64).is_none() {
            return false;
        }
        // SAFETY: before ExitBootServices UEFI identity-maps memory; the
        // reads stay inside the log and final-events table the protocol
        // and configuration table name, as the stub's do.
        unsafe { ptr::copy_nonoverlapping(at as *const u8, buf.as_mut_ptr(), buf.len()) };
        true
    }
}

/// `efi_retrieve_eventlog`: copy the main TPM event log into an
/// `EfiACPIReclaimMemory` pool allocation and install it under
/// `LINUX_EFI_TPM_EVENT_LOG_GUID`. Call before ExitBootServices. Nothing
/// is published without a TCG2 or CC protocol or a log, as with the stub.
///
/// `keep_out`, a `[start, end)` physical range the loader writes after
/// ExitBootServices, must not hold the table: if the firmware places the
/// pool there it is freed and nothing is published (the stub has no such
/// range; it allocates the kernel's whole image first).
#[cfg(target_os = "uefi")]
pub(crate) fn retrieve_eventlog(prefix: &str, keep_out: Option<(u64, u64)>) {
    use core::ptr::NonNull;
    use uefi::boot::{self, MemoryType};

    let Some(plan) = plan(&mut firmware::Uefi::default(), &firmware::read_phys) else {
        return;
    };
    let size = plan.table_size();
    let Ok(table) = boot::allocate_pool(MemoryType::ACPI_RECLAIM, size) else {
        uefi::println!("{prefix}: Unable to allocate memory for event log");
        return;
    };
    let free = |table: NonNull<u8>| {
        // SAFETY: allocated above by allocate_pool, not installed, and no
        // reference into it outlives this call.
        let _ = unsafe { boot::free_pool(table) };
    };
    if keep_out.is_some_and(|range| overlaps(table.as_ptr() as u64, size as u64, range)) {
        uefi::println!(
            "{prefix}: TPM event log pool {:#x} lies in the kernel image; not published",
            table.as_ptr() as u64
        );
        free(table);
        return;
    }
    // SAFETY: `size` bytes were just allocated; zero them before taking a
    // slice so no uninitialised byte is referenced.
    let bytes = unsafe {
        core::ptr::write_bytes(table.as_ptr(), 0, size);
        core::slice::from_raw_parts_mut(table.as_ptr(), size)
    };
    if !plan.fill(bytes, &firmware::read_phys) {
        free(table);
        return;
    }
    // SAFETY: the table stays allocated (ACPI reclaim memory) and is not
    // written again once installed.
    let installed = unsafe {
        boot::install_configuration_table(&LINUX_EFI_TPM_EVENT_LOG_GUID, table.as_ptr().cast())
    };
    if installed.is_err() {
        free(table);
        return;
    }
    uefi::println!(
        "{prefix}: TPM event log (format {}) published: {} bytes, {} final-events bytes before boot",
        plan.version,
        plan.log_size,
        plan.final_events_preboot_size
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: u64 = 0x8a3d_6000;
    const FINAL: u64 = 0x97fe_f000;

    fn put(v: &mut Vec<u8>, bytes: &[u8]) {
        v.extend_from_slice(bytes);
    }

    /// The Spec ID event: SHA-1 and SHA-256 banks.
    fn spec_id() -> Vec<u8> {
        let mut body = Vec::new();
        put(&mut body, tcg2::SPEC_ID_SIGNATURE);
        put(&mut body, &0u32.to_le_bytes()); // platformClass
        put(&mut body, &[0, 2, 0, 2]); // minor, major, errata, uintnSize
        put(&mut body, &2u32.to_le_bytes());
        put(&mut body, &tcg2::TPM_ALG_SHA1.to_le_bytes());
        put(&mut body, &20u16.to_le_bytes());
        put(&mut body, &tcg2::TPM_ALG_SHA256.to_le_bytes());
        put(&mut body, &32u16.to_le_bytes());
        put(&mut body, &[0]); // vendorInfoSize
        let mut ev = Vec::new();
        put(&mut ev, &0u32.to_le_bytes());
        put(&mut ev, &tcg2::EV_NO_ACTION.to_le_bytes());
        put(&mut ev, &[0u8; 20]);
        put(&mut ev, &(body.len() as u32).to_le_bytes());
        put(&mut ev, &body);
        ev
    }

    /// A `TCG_PCR_EVENT2` with both banks.
    fn record(pcr: u32, event: &[u8]) -> Vec<u8> {
        let mut r = Vec::new();
        put(&mut r, &pcr.to_le_bytes());
        put(&mut r, &0x8000_0001u32.to_le_bytes()); // EV_EFI_VARIABLE_DRIVER_CONFIG
        put(&mut r, &2u32.to_le_bytes());
        put(&mut r, &tcg2::TPM_ALG_SHA1.to_le_bytes());
        put(&mut r, &[0x11; 20]);
        put(&mut r, &tcg2::TPM_ALG_SHA256.to_le_bytes());
        put(&mut r, &[0x22; 32]);
        put(&mut r, &(event.len() as u32).to_le_bytes());
        put(&mut r, event);
        r
    }

    /// A TCG 1.2 `tcpa_event`.
    fn tcpa(pcr: u32, event: &[u8]) -> Vec<u8> {
        let mut r = Vec::new();
        put(&mut r, &pcr.to_le_bytes());
        put(&mut r, &8u32.to_le_bytes()); // EV_S_CRTM_VERSION
        put(&mut r, &[0x33; 20]);
        put(&mut r, &(event.len() as u32).to_le_bytes());
        put(&mut r, event);
        r
    }

    fn final_table(records: &[&[u8]]) -> Vec<u8> {
        let mut t = Vec::new();
        put(&mut t, &1u64.to_le_bytes());
        put(&mut t, &(records.len() as u64).to_le_bytes());
        for r in records {
            put(&mut t, r);
        }
        t
    }

    fn reader(blobs: Vec<(u64, Vec<u8>)>) -> impl Fn(u64, &mut [u8]) -> bool {
        move |at, buf| {
            blobs.iter().any(|(base, bytes)| {
                let Some(off) = at.checked_sub(*base) else {
                    return false;
                };
                let Some(src) = bytes.get(off as usize..off as usize + buf.len()) else {
                    return false;
                };
                buf.copy_from_slice(src);
                true
            })
        }
    }

    /// Scripted protocol answers, recording the calls made.
    #[derive(Default)]
    struct Fw {
        tcg2: bool,
        tcg2_v2: Option<(u64, u64)>,
        tcg2_v1: Option<(u64, u64)>,
        cc: Option<Option<(u64, u64)>>,
        tables: Vec<(Guid, u64)>,
        calls: Vec<&'static str>,
    }

    impl EventLogFirmware for Fw {
        fn locate_tcg2(&mut self) -> bool {
            self.calls.push("locate tcg2");
            self.tcg2
        }
        fn tcg2_get_event_log(&mut self, format: u8) -> Option<(u64, u64)> {
            if format == 2 {
                self.calls.push("tcg2 GetEventLog(TCG_2)");
                self.tcg2_v2
            } else {
                self.calls.push("tcg2 GetEventLog(TCG_1_2)");
                self.tcg2_v1
            }
        }
        fn locate_cc(&mut self) -> bool {
            self.calls.push("locate cc");
            self.cc.is_some()
        }
        fn cc_get_event_log(&mut self, format: u8) -> Option<(u64, u64)> {
            assert_eq!(format, 2);
            self.calls.push("cc GetEventLog(TCG_2)");
            self.cc.flatten()
        }
        fn config_table(&self, guid: &Guid) -> Option<u64> {
            self.tables
                .iter()
                .find(|(g, _)| g == guid)
                .map(|&(_, address)| address)
        }
    }

    #[test]
    fn guids_match_linux() {
        assert_eq!(
            EFI_TCG2_PROTOCOL_GUID,
            uefi::guid!("607f766c-7455-42be-930b-e4d76db2720f")
        );
        assert_eq!(
            EFI_CC_MEASUREMENT_PROTOCOL_GUID,
            uefi::guid!("96751a3d-72f4-41a6-a794-ed5d0e67ae6b")
        );
        assert_eq!(
            EFI_TCG2_FINAL_EVENTS_TABLE_GUID,
            uefi::guid!("1e2ed096-30e2-4254-bd89-863bbef82325")
        );
        assert_eq!(
            EFI_CC_FINAL_EVENTS_TABLE_GUID,
            uefi::guid!("dd4a4648-2de7-4665-964d-21d9ef5fb446")
        );
        assert_eq!(
            LINUX_EFI_TPM_EVENT_LOG_GUID,
            uefi::guid!("b7799cb0-eca2-4943-9667-1fae07b747fa")
        );
    }

    #[test]
    fn tcg2_log_is_sized_through_its_last_entry() {
        let spec = spec_id();
        let a = record(0, b"SecureBoot");
        let b = record(7, b"db");
        let ebs = record(5, b"Exit Boot Services Invocation");
        let mut log = spec.clone();
        put(&mut log, &a);
        put(&mut log, &b);
        let last = LOG + (spec.len() + a.len()) as u64;
        // The final table repeats `b`: logged after the first GetEventLog.
        let fin = final_table(&[&b, &ebs]);
        let read = reader(vec![(LOG, log.clone()), (FINAL, fin)]);
        let mut fw = Fw {
            tcg2: true,
            tcg2_v2: Some((LOG, last)),
            tables: vec![(EFI_TCG2_FINAL_EVENTS_TABLE_GUID, FINAL)],
            ..Fw::default()
        };
        let plan = plan(&mut fw, &read).expect("a TCG2 log is published");
        assert_eq!(fw.calls, ["locate tcg2", "tcg2 GetEventLog(TCG_2)"]);
        assert_eq!(plan.version, 2);
        assert_eq!(plan.location, LOG);
        assert_eq!(plan.log_size as usize, log.len());
        assert_eq!(plan.final_events_preboot_size as usize, b.len() + ebs.len());

        // Header construction: size, preboot, version, then log[] at 9.
        let mut table = vec![0xa5u8; plan.table_size()];
        assert_eq!(table.len(), 12 + log.len());
        assert!(plan.fill(&mut table, &read));
        assert_eq!(&table[0..4], &(log.len() as u32).to_le_bytes());
        assert_eq!(&table[4..8], &((b.len() + ebs.len()) as u32).to_le_bytes());
        assert_eq!(table[8], 2);
        assert_eq!(&table[9..9 + log.len()], &log[..]);
        assert!(table[9 + log.len()..].iter().all(|&x| x == 0));
        let header = tcg2::decode_linux_tpm_event_log_header(&table).expect("kernel decodes it");
        assert_eq!(header.size as usize, log.len());

        // A table of the wrong size is refused; so is an unreadable log.
        assert!(!plan.fill(&mut table[1..], &read));
        assert!(!plan.fill(&mut table, &reader(vec![])));
    }

    #[test]
    fn final_events_stop_at_the_first_unsizable_record() {
        let spec = spec_id();
        let a = record(0, b"a");
        let mut log = spec.clone();
        put(&mut log, &a);
        let last = LOG + spec.len() as u64;
        // An SM3 record: an algorithm the Spec ID event does not declare.
        let mut sm3 = record(5, b"x");
        sm3[12..14].copy_from_slice(&0x0012u16.to_le_bytes());
        let fin = final_table(&[&a, &sm3, &a]);
        let read = reader(vec![(LOG, log.clone()), (FINAL, fin)]);
        let plan = LinuxEventLogPlan::new(2, LOG, last, Some(FINAL), &read).unwrap();
        assert_eq!(plan.final_events_preboot_size as usize, a.len());
        assert_eq!(plan.log_size as usize, log.len());

        // An unsizable last entry contributes 0, as in Linux.
        let mut bad = log.clone();
        let at = spec.len() + 12;
        bad[at..at + 2].copy_from_slice(&0x0012u16.to_le_bytes());
        let read = reader(vec![(LOG, bad)]);
        let plan = LinuxEventLogPlan::new(2, LOG, last, None, &read).unwrap();
        assert_eq!(plan.log_size as usize, spec.len());
        assert_eq!(plan.final_events_preboot_size, 0);

        // A first entry that is not a log header sizes nothing.
        let mut not_header = log.clone();
        not_header[0] = 1; // PCR 1
        let read = reader(vec![(LOG, not_header), (FINAL, final_table(&[&a]))]);
        let plan = LinuxEventLogPlan::new(2, LOG, last, Some(FINAL), &read).unwrap();
        assert_eq!(plan.log_size as usize, spec.len());
        assert_eq!(plan.final_events_preboot_size, 0);
    }

    #[test]
    fn empty_log_is_still_published() {
        let read = reader(vec![]);
        let mut fw = Fw {
            tcg2: true,
            tcg2_v2: Some((LOG, 0)),
            ..Fw::default()
        };
        let plan = plan(&mut fw, &read).expect("published with size 0");
        assert_eq!((plan.log_size, plan.final_events_preboot_size), (0, 0));
        assert_eq!(plan.table_size(), 12);
        let mut table = [0xffu8; 12];
        assert!(plan.fill(&mut table, &read));
        assert_eq!(table, [0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0]);
    }

    #[test]
    fn tcg2_failure_falls_back_to_tcg_1_2_without_final_events() {
        let first = tcpa(0, b"0123456789");
        let second = tcpa(4, b"BOOTX64.EFI path");
        let mut log = first.clone();
        put(&mut log, &second);
        let read = reader(vec![(LOG, log.clone())]);
        for v2 in [None, Some((0, 0))] {
            let mut fw = Fw {
                tcg2: true,
                tcg2_v2: v2,
                tcg2_v1: Some((LOG, LOG + first.len() as u64)),
                tables: vec![(EFI_TCG2_FINAL_EVENTS_TABLE_GUID, FINAL)],
                ..Fw::default()
            };
            let plan = plan(&mut fw, &read).expect("a TCG 1.2 log is published");
            assert_eq!(
                fw.calls,
                [
                    "locate tcg2",
                    "tcg2 GetEventLog(TCG_2)",
                    "tcg2 GetEventLog(TCG_1_2)"
                ]
            );
            assert_eq!(plan.version, 1);
            assert_eq!(plan.log_size as usize, log.len());
            assert_eq!(plan.final_events_preboot_size, 0);
        }
        // Both formats fail: nothing, and no CC fallback.
        let mut fw = Fw {
            tcg2: true,
            cc: Some(Some((LOG, 0))),
            ..Fw::default()
        };
        assert_eq!(retrieve(&mut fw), None);
        assert!(!fw.calls.contains(&"locate cc"));
    }

    #[test]
    fn cc_protocol_only_without_tcg2() {
        let spec = spec_id();
        let a = record(1, b"td");
        let mut log = spec.clone();
        put(&mut log, &a);
        let mut fw = Fw {
            cc: Some(Some((LOG, LOG + spec.len() as u64))),
            tables: vec![
                (EFI_TCG2_FINAL_EVENTS_TABLE_GUID, 0x1000),
                (EFI_CC_FINAL_EVENTS_TABLE_GUID, FINAL),
            ],
            ..Fw::default()
        };
        let read = reader(vec![(LOG, log.clone()), (FINAL, final_table(&[&a]))]);
        let plan = plan(&mut fw, &read).expect("a CC log is published");
        assert_eq!(
            fw.calls,
            ["locate tcg2", "locate cc", "cc GetEventLog(TCG_2)"]
        );
        assert_eq!(plan.version, 2);
        assert_eq!(plan.log_size as usize, log.len());
        assert_eq!(plan.final_events_preboot_size as usize, a.len());

        // Neither protocol, or a CC call that fails: nothing.
        assert_eq!(retrieve(&mut Fw::default()), None);
        let mut fw = Fw {
            cc: Some(None),
            ..Fw::default()
        };
        assert_eq!(retrieve(&mut fw), None);
    }

    #[test]
    fn keep_out_overlap() {
        let range = (0x4020_0000, 0x4400_0000);
        assert!(overlaps(0x43ff_f000, 0x2000, range));
        assert!(overlaps(0x401f_f000, 0x2000, range));
        assert!(!overlaps(0x4400_0000, 0x1000, range));
        assert!(!overlaps(0x401f_f000, 0x1000, range));
    }
}
