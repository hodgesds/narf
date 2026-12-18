// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference (v7.4-rc5): drivers/firmware/efi/tpm.c
// (efi_tpm_eventlog_init, tpm2_calc_event_log_size) and
// drivers/firmware/efi/efi.c (the TPMEventLog / TPMFinalLog rows of
// efi_config_parse_tables).
// Linux kernel credits: see LICENSES.md.

//! Keep the firmware TPM event logs at boot handoff:
//! `efi_tpm_eventlog_init`.
//!
//! `efi_config_parse_tables` records `efi.tpm_log`
//! (`LINUX_EFI_TPM_EVENT_LOG_GUID`, the main log an EFI stub copies out of
//! `GetEventLog`) and `efi.tpm_final_log` (`EFI_TCG2_FINAL_EVENTS_TABLE_GUID`)
//! before `SetVirtualAddressMap` ([`crate::firmware::efi_config_parse_tables`]).
//! `efi_tpm_eventlog_init` then keeps both out of the page allocator:
//!
//! - the main log, `sizeof(*log_tbl) + log_tbl->size` bytes;
//! - when the main log is in the TCG2 format, the final-events table: its
//!   16-byte header and `nr_events` records, each sized with the digest
//!   sizes of the main log's Spec ID event (`efi_tpm_final_log_size`).
//!
//! Without a main log nothing is kept: the final-events records cannot be
//! sized, and `tpm_read_log_efi` reads no log at all. The per-arch
//! `parse_raw` calls [`init`], keeps the ranges out of usable RAM and
//! records the outcome. `frame::measure` reads the recorded logs when it
//! ingests the firmware's measurements (`tpm_read_log_efi`).

use narf_efi::tcg2;
use narf_lib::sync::IrqSafeSpinLock;

use crate::firmware::EfiConfigTables;

const EFI_PAGE_SIZE: u64 = 4096;

/// `sizeof(struct linux_efi_tpm_eventlog)`
/// ([`tcg2::LINUX_EFI_TPM_EVENTLOG_SIZE`]); `log[]` starts at byte 9.
pub const LINUX_EFI_TPM_EVENTLOG_SIZE: u64 = tcg2::LINUX_EFI_TPM_EVENTLOG_SIZE as u64;

/// `sizeof(struct efi_tcg2_final_events_table)`: `u64 version`,
/// `u64 nr_events`, then the records.
pub const EFI_TCG2_FINAL_EVENTS_TABLE_SIZE: u64 = 16;

/// The final-events table `efi_tpm_eventlog_init` sized and kept.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FinalEventsLog {
    /// `efi.tpm_final_log`.
    pub phys: u64,
    /// `nr_events` when the table was sized.
    pub nr_events: u64,
    /// `efi_tpm_final_log_size`: bytes of records after the header.
    pub size: u64,
}

/// The main log `efi_tpm_eventlog_init` kept, and the final-events table
/// when it was kept too.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TpmEventLog {
    /// `efi.tpm_log`: the `linux_efi_tpm_eventlog` table.
    pub log: u64,
    /// `sizeof(*log_tbl) + log_tbl->size`.
    pub log_size: u64,
    /// The final-events table. `None` when there is none, when the main
    /// log is not in the TCG2 format, or when its records could not be
    /// sized.
    pub final_log: Option<FinalEventsLog>,
}

impl TpmEventLog {
    /// The page-rounded `[lo, hi)` the main log occupies.
    pub fn log_reservation(&self) -> Option<(u64, u64)> {
        page_range(self.log, self.log_size)
    }

    /// The page-rounded `[lo, hi)` the final-events table occupies.
    pub fn final_reservation(&self) -> Option<(u64, u64)> {
        let f = self.final_log?;
        page_range(
            f.phys,
            EFI_TCG2_FINAL_EVENTS_TABLE_SIZE.checked_add(f.size)?,
        )
    }
}

fn page_range(phys: u64, len: u64) -> Option<(u64, u64)> {
    let lo = phys & !(EFI_PAGE_SIZE - 1);
    let hi = phys.checked_add(len)?.checked_add(EFI_PAGE_SIZE - 1)? & !(EFI_PAGE_SIZE - 1);
    Some((lo, hi))
}

/// What `efi_tpm_eventlog_init` reports, in its words.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// The main log's header could not be read; no log is used.
    LogUnreadable { phys: u64 },
    /// The main log could not be kept out of the page allocator; no log is
    /// used.
    LogNotKept { phys: u64, size: u64 },
    /// A main log without a final-events table.
    FinalAbsent,
    /// A final-events table beside a main log that is not in the TCG2
    /// format.
    FinalInvalid,
    /// The final-events table's header could not be read.
    FinalUnreadable { phys: u64 },
    /// A final-events record could not be sized (NARF also refuses a
    /// table version other than 1).
    FinalUnparsable,
    /// NARF: the final-events table could not be kept out of the page
    /// allocator, so it is not appended.
    FinalNotKept { phys: u64, size: u64 },
}

impl core::fmt::Display for Note {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Note::LogUnreadable { phys } => {
                write!(f, "Failed to map TPM Event Log table @ {phys:#x}")
            }
            Note::LogNotKept { phys, size } => {
                write!(
                    f,
                    "TPM Event Log memblock reserve fails ({phys:#x}, {size:#x})"
                )
            }
            Note::FinalAbsent => f.write_str("TPM Final Events table not present"),
            Note::FinalInvalid => f.write_str("[Firmware Bug]: TPM Final Events table invalid"),
            Note::FinalUnreadable { phys } => {
                write!(f, "Failed to map TPM Final Event Log table @ {phys:#x}")
            }
            Note::FinalUnparsable => {
                f.write_str("[Firmware Bug]: Failed to parse event in TPM Final Events Log")
            }
            Note::FinalNotKept { phys, size } => write!(
                f,
                "TPM Final Events Log memblock reserve fails ({phys:#x}, {size:#x})"
            ),
        }
    }
}

/// `efi_tpm_eventlog_init` over the entries `efi_config_parse_tables`
/// recorded, reading firmware memory through `read` (`false` = the range
/// cannot be read). `None` log when there is no main log or its header
/// cannot be read; the note is what Linux prints.
pub fn init(
    tables: &EfiConfigTables,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> (Option<TpmEventLog>, Option<Note>) {
    // Without the main log's Spec ID event the final events cannot be
    // sized: nothing is kept.
    let Some(log) = tables.tpm_log else {
        return (None, None);
    };
    let mut head = [0u8; 9];
    if !read(log, &mut head) {
        return (None, Some(Note::LogUnreadable { phys: log }));
    }
    let log_len = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let version = head[8];
    let mut kept = TpmEventLog {
        log,
        log_size: LINUX_EFI_TPM_EVENTLOG_SIZE + u64::from(log_len),
        final_log: None,
    };
    let Some(final_phys) = tables.tpm_final_log else {
        return (Some(kept), Some(Note::FinalAbsent));
    };
    if version != tcg2::EFI_TCG2_EVENT_LOG_FORMAT_TCG_2 {
        return (Some(kept), Some(Note::FinalInvalid));
    }
    let mut final_head = [0u8; EFI_TCG2_FINAL_EVENTS_TABLE_SIZE as usize];
    if !read(final_phys, &mut final_head) {
        return (Some(kept), Some(Note::FinalUnreadable { phys: final_phys }));
    }
    let Some(header) = tcg2::decode_final_events_table_header(&final_head) else {
        return (Some(kept), Some(Note::FinalUnparsable));
    };
    let size = if header.number_of_events == 0 {
        Some(0)
    } else {
        // `log_tbl->log`: the Spec ID event every record is sized by.
        let sizes = log
            .checked_add(9)
            .and_then(|head| tcg2::SpecIdDigestSizes::read_at(head, read));
        let events = final_phys.checked_add(EFI_TCG2_FINAL_EVENTS_TABLE_SIZE);
        sizes.zip(events).and_then(|(sizes, at)| {
            tcg2::calc_event_log_size(&sizes, at, header.number_of_events, read)
        })
    };
    let Some(size) = size else {
        return (Some(kept), Some(Note::FinalUnparsable));
    };
    kept.final_log = Some(FinalEventsLog {
        phys: final_phys,
        nr_events: header.number_of_events,
        size,
    });
    (Some(kept), None)
}

static HANDOFF: IrqSafeSpinLock<(Option<TpmEventLog>, Option<Note>)> =
    IrqSafeSpinLock::new((None, None));

/// Record what the handoff kept: a log only once its range is out of the
/// page allocator.
pub(crate) fn record(log: Option<TpmEventLog>, note: Option<Note>) {
    *HANDOFF.lock() = (log, note);
}

/// The firmware TPM event logs the boot handoff kept. `None` when there is
/// no main log (or no EFI handoff).
pub fn handoff() -> Option<TpmEventLog> {
    HANDOFF.lock().0
}

/// What `efi_tpm_eventlog_init` reported at handoff, if anything.
pub fn note() -> Option<Note> {
    HANDOFF.lock().1
}

/// Where the measurements already in the TPM PCRs came from
/// (#4269 TPM PCR honesty). PCRs are never reset by a kexec:
/// they contain firmware extends and, after a Linux kexec,
/// the previous kernel's extends too. The event log explains
/// them only when the log actually carried over; publishing
/// PCRs without that provenance — or sealing to them as if
/// this kernel measured everything in them — is the dishonest
/// state this record exists to prevent.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PcrProvenance {
    /// Ordinary firmware boot: PCRs hold firmware (and stub)
    /// measurements, explained by the kept event log when one
    /// was recorded.
    Firmware { log_kept: bool },
    /// Kexec handoff: PCRs additionally hold the previous
    /// kernel's measurements. `log_carried` says whether the
    /// firmware+previous-kernel event log was recorded from
    /// the carried config tables; without it the PCR contents
    /// are unexplained and must be reported as such.
    PreviousKernel { log_carried: bool },
    /// No TPM event log and no kexec record: provenance is
    /// unknown, never assumed firmware-clean.
    Unknown,
}

/// What measured-boot sealing may do under a provenance.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SealingPolicy {
    /// Seal to PCRs this boot's log explains.
    Allowed,
    /// Refuse by name: PCRs contain measurements no recorded
    /// log explains (previous kernel without carried log, or
    /// unknown provenance). Sealing would bind secrets to a
    /// state nobody can audit or reproduce.
    RefuseUnexplainedPcrs,
}

impl PcrProvenance {
    /// Derive provenance from the handoff records: a recorded
    /// kexec firmware carryover means a previous kernel ran;
    /// a kept log on an ordinary boot means firmware
    /// measurements with their explanation.
    pub fn derive(kexec_carryover: bool, log_kept: bool) -> Self {
        if kexec_carryover {
            PcrProvenance::PreviousKernel {
                log_carried: log_kept,
            }
        } else if log_kept {
            PcrProvenance::Firmware { log_kept: true }
        } else {
            PcrProvenance::Unknown
        }
    }

    /// Whether a recorded event log explains the PCRs.
    pub const fn log_explains_pcrs(&self) -> bool {
        matches!(
            self,
            PcrProvenance::Firmware { log_kept: true }
                | PcrProvenance::PreviousKernel { log_carried: true }
        )
    }

    /// Sealing decision under this provenance. Firmware boot
    /// with its log may seal; a previous kernel's PCRs may
    /// seal only when the carried log explains them (the
    /// policy records the previous kernel in the audit trail
    /// either way — this decides refusal, not silence).
    pub const fn sealing(&self) -> SealingPolicy {
        if self.log_explains_pcrs() {
            SealingPolicy::Allowed
        } else {
            SealingPolicy::RefuseUnexplainedPcrs
        }
    }

    /// One-line audit description for the boot log / sysfs:
    /// names the previous kernel when there was one, never
    /// claims a PCR reset that did not happen.
    pub const fn describe(&self) -> &'static str {
        match self {
            PcrProvenance::Firmware { log_kept: true } => {
                "pcrs: firmware measurements, event log kept"
            }
            PcrProvenance::Firmware { log_kept: false } => {
                "pcrs: firmware measurements, no event log kept"
            }
            PcrProvenance::PreviousKernel { log_carried: true } => {
                "pcrs: firmware + previous-kernel measurements (kexec, no reset), carried event log explains them"
            }
            PcrProvenance::PreviousKernel { log_carried: false } => {
                "pcrs: firmware + previous-kernel measurements (kexec, no reset), no carried event log — unexplained"
            }
            PcrProvenance::Unknown => "pcrs: provenance unknown, no event log recorded",
        }
    }
}

/// Provenance for this boot, from the recorded handoff state:
/// kexec carryover presence plus whether a log was kept.
pub fn pcr_provenance() -> PcrProvenance {
    PcrProvenance::derive(
        crate::firmware::kexec_firmware().is_some(),
        handoff().is_some(),
    )
}

// ── Smoke tests ───────────────────────────────────────────────────────

/// A fixed-capacity byte builder (the boot crate has no allocator).
#[derive(Copy, Clone, Debug)]
struct Bytes {
    b: [u8; 512],
    n: usize,
}

impl Bytes {
    const fn new() -> Self {
        Self { b: [0; 512], n: 0 }
    }
    fn put(&mut self, src: &[u8]) -> &mut Self {
        self.b[self.n..self.n + src.len()].copy_from_slice(src);
        self.n += src.len();
        self
    }
    fn get(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

/// A one-digest `TCG_PCR_EVENT2` record.
fn record2(pcr: u32, alg: u16, digest_len: usize, event: &[u8]) -> Bytes {
    let mut r = Bytes::new();
    r.put(&pcr.to_le_bytes())
        .put(&0x8u32.to_le_bytes()) // EV_S_CRTM_VERSION
        .put(&1u32.to_le_bytes())
        .put(&alg.to_le_bytes())
        .put(&[0xA5; 64][..digest_len])
        .put(&(event.len() as u32).to_le_bytes())
        .put(event);
    r
}

/// The firmware this was found on (AMI UEFI, Gigabyte B650I AORUS ULTRA)
/// publishes `TPMFinalLog=0x97fef000` beside the six other configuration
/// tables Linux 7.3 logs there. The main log is modelled as an EFI stub
/// publishes it (a pool allocation the loader reports as RAM), with a
/// SHA-256-only Spec ID event; the final-events table repeats the main
/// log's last record (`final_events_preboot_size`) and adds one.
/// `SetVirtualAddressMap` rewrites the system table's `ConfigurationTable`
/// pointer to its runtime virtual address.
fn smoke_boot_tpm_eventlog_kept_before_svam() -> narf_kernel_test::TestResult {
    use crate::info::{MemRegion, MemRegionKind};
    use narf_kernel_test::TestResult;

    const SYSTAB: u64 = 0x9003_c018;
    const CONFIG: u64 = 0x9003_cc98;
    const LOG: u64 = 0x8a3d_5018;
    const FINAL: u64 = 0x97fe_f000;

    let mut spec_id = Bytes::new();
    {
        let mut body = Bytes::new();
        body.put(tcg2::SPEC_ID_SIGNATURE)
            .put(&0u32.to_le_bytes()) // platformClass
            .put(&[0, 2, 0, 2]) // minor, major, errata, uintnSize
            .put(&1u32.to_le_bytes())
            .put(&tcg2::TPM_ALG_SHA256.to_le_bytes())
            .put(&32u16.to_le_bytes())
            .put(&[0]); // vendorInfoSize
        spec_id
            .put(&0u32.to_le_bytes())
            .put(&tcg2::EV_NO_ACTION.to_le_bytes())
            .put(&[0u8; 20])
            .put(&(body.n as u32).to_le_bytes())
            .put(body.get());
    }
    let shared = record2(0, tcg2::TPM_ALG_SHA256, 32, b"ExitBootServices");
    let late = record2(5, tcg2::TPM_ALG_SHA256, 32, b"Exit Boot Services Returned");
    let main_log = |version: u8| {
        let mut l = Bytes::new();
        l.put(&((spec_id.n + shared.n) as u32).to_le_bytes())
            .put(&(shared.n as u32).to_le_bytes())
            .put(&[version])
            .put(spec_id.get())
            .put(shared.get());
        l
    };
    let final_table = |records: &[&Bytes]| {
        let mut t = Bytes::new();
        t.put(&1u64.to_le_bytes())
            .put(&(records.len() as u64).to_le_bytes());
        for r in records {
            t.put(r.get());
        }
        t
    };
    let rows: [([u8; 16], u64); 7] = [
        (crate::firmware::ACPI_TABLE_GUID, 0x9802_3000),
        (crate::firmware::ACPI_20_TABLE_GUID, 0x9802_3014),
        (tcg2::EFI_TCG2_FINAL_EVENTS_TABLE_GUID.0, FINAL),
        (crate::firmware::SMBIOS3_TABLE_GUID, 0x8dbf_5000),
        (
            narf_efi::memattr::EFI_MEMORY_ATTRIBUTES_TABLE_GUID,
            0x822b_b018,
        ),
        (crate::esrt::EFI_SYSTEM_RESOURCE_TABLE_GUID, 0x8647_2b98),
        (tcg2::LINUX_EFI_TPM_EVENT_LOG_GUID.0, LOG),
    ];
    let mut cfg = Bytes::new();
    for (g, t) in &rows {
        cfg.put(g).put(&t.to_le_bytes());
    }
    // `nr` rows: 7 with a stub's main log, 6 as a loader without one leaves
    // it (firmware's own tables only).
    let systab = |nr: u64, tables: u64| {
        let mut st = [0u8; 120];
        st[0..8].copy_from_slice(&crate::firmware::EFI_SYSTEM_TABLE_SIGNATURE.to_le_bytes());
        st[104..112].copy_from_slice(&nr.to_le_bytes());
        st[112..120].copy_from_slice(&tables.to_le_bytes());
        st
    };
    /// Reads that fall inside one `(base, bytes)` blob; nothing else is
    /// mapped.
    fn read_blobs(blobs: &[(u64, &[u8])], at: u64, buf: &mut [u8]) -> bool {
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
    let parse = |st: &[u8; 120], log: &Bytes, fin: &Bytes| {
        let blobs: [(u64, &[u8]); 4] = [
            (SYSTAB, &st[..]),
            (CONFIG, cfg.get()),
            (LOG, log.get()),
            (FINAL, fin.get()),
        ];
        let read = |at: u64, buf: &mut [u8]| read_blobs(&blobs, at, buf);
        let tables = crate::firmware::efi_config_parse_tables(SYSTAB, &read);
        (tables, tables.map(|t| init(&t, &read)))
    };

    let log_v2 = main_log(2);
    let fin = final_table(&[&shared, &late]);
    let pre_svam = systab(7, CONFIG);

    // parse_raw, before SetVirtualAddressMap: both logs recorded, sized
    // and reservable.
    let (tables, kept) = parse(&pre_svam, &log_v2, &fin);
    if tables.and_then(|t| t.tpm_log) != Some(LOG)
        || tables.and_then(|t| t.tpm_final_log) != Some(FINAL)
    {
        return TestResult::Fail("the handoff records efi.tpm_log and efi.tpm_final_log");
    }
    let want = TpmEventLog {
        log: LOG,
        log_size: LINUX_EFI_TPM_EVENTLOG_SIZE + (log_v2.n - 9) as u64,
        final_log: Some(FinalEventsLog {
            phys: FINAL,
            nr_events: 2,
            size: (shared.n + late.n) as u64,
        }),
    };
    if kept != Some((Some(want), None)) {
        return TestResult::Fail(
            "efi_tpm_eventlog_init keeps the main log and the sized final table",
        );
    }
    let (Some((llo, lhi)), Some((flo, fhi))) = (want.log_reservation(), want.final_reservation())
    else {
        return TestResult::Fail("both logs have a reservation");
    };
    if (llo, lhi) != (0x8a3d_5000, 0x8a3d_6000) || (flo, fhi) != (0x97fe_f000, 0x97ff_0000) {
        return TestResult::Fail("the reservations cover the tables' pages");
    }
    // A multiboot2 loader reports boot-services data as RAM; both carves
    // keep the tables' pages out of what the allocator is given.
    let usable = [MemRegion {
        start: narf_memory::PhysAddr::new(0x0b02_1000),
        len: 0x9800_0000 - 0x0b02_1000,
        kind: MemRegionKind::Usable,
    }];
    let mut once = [usable[0]; 4];
    let mut twice = [usable[0]; 6];
    let Ok(n) = crate::esrt::carve(&usable, llo, lhi, &mut once) else {
        return TestResult::Fail("the main log carve fits");
    };
    let Ok(m) = crate::esrt::carve(&once[..n], flo, fhi, &mut twice) else {
        return TestResult::Fail("the final table carve fits");
    };
    let overlaps = |lo: u64, hi: u64| {
        twice[..m].iter().any(|r| {
            r.kind == MemRegionKind::Usable && r.start.raw() < hi && lo < r.start.raw() + r.len
        })
    };
    if overlaps(llo, lhi) || overlaps(flo, fhi) {
        return TestResult::Fail("no usable range may cover a kept log");
    }

    // After SetVirtualAddressMap the same walk finds neither table.
    let post_svam = systab(7, narf_memory::EFI_RUNTIME_WINDOW_BASE + CONFIG);
    let (late_tables, _) = parse(&post_svam, &log_v2, &fin);
    if late_tables.is_some_and(|t| t.tpm_log.is_some() || t.tpm_final_log.is_some()) {
        return TestResult::Fail("a walk after SetVirtualAddressMap cannot read the entries");
    }

    // A loader that publishes no main log (GRUB's Multiboot2 path,
    // Limine): as in Linux, nothing is kept and the final-events table
    // alone is not used.
    let (fw_tables, fw_kept) = parse(&systab(6, CONFIG), &log_v2, &fin);
    if fw_tables.and_then(|t| t.tpm_final_log) != Some(FINAL) || fw_kept != Some((None, None)) {
        return TestResult::Fail("without efi.tpm_log nothing is kept");
    }

    // A record naming an algorithm the Spec ID event does not declare
    // cannot be sized: the main log is kept, the final table is not.
    let sha384 = record2(5, tcg2::TPM_ALG_SHA384, 48, b"x");
    let (_, bad) = parse(&pre_svam, &log_v2, &final_table(&[&sha384]));
    let main_only = TpmEventLog {
        final_log: None,
        ..want
    };
    if bad != Some((Some(main_only), Some(Note::FinalUnparsable))) {
        return TestResult::Fail("an unsizable final record leaves the main log only");
    }
    // A main log that is not TCG2: the final table is invalid.
    let (_, v1) = parse(&pre_svam, &main_log(1), &fin);
    if v1 != Some((Some(main_only), Some(Note::FinalInvalid))) {
        return TestResult::Fail("a TCG 1.2 main log leaves the final table unused");
    }
    // An empty final-events table is kept, with nothing to append.
    let (_, zero) = parse(&pre_svam, &log_v2, &final_table(&[]));
    let zero_final = TpmEventLog {
        final_log: Some(FinalEventsLog {
            phys: FINAL,
            nr_events: 0,
            size: 0,
        }),
        ..want
    };
    if zero != Some((Some(zero_final), None)) {
        return TestResult::Fail("an empty final table is kept with size 0");
    }
    TestResult::Pass
}
fn smoke_boot_tpm_pcr_provenance_honesty() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // Firmware boot with log: explained, sealing allowed.
    let fw = PcrProvenance::derive(false, true);
    if fw != (PcrProvenance::Firmware { log_kept: true }) || fw.sealing() != SealingPolicy::Allowed
    {
        return TestResult::Fail("firmware provenance with log must seal");
    }
    // Kexec with carried log: explained, previous kernel named.
    let kx = PcrProvenance::derive(true, true);
    if !kx.log_explains_pcrs() || kx.sealing() != SealingPolicy::Allowed {
        return TestResult::Fail("kexec with carried log must be explained");
    }
    // Kexec without carried log: unexplained, sealing refused,
    // and the description never claims a reset.
    let bare = PcrProvenance::derive(true, false);
    if bare.sealing() != SealingPolicy::RefuseUnexplainedPcrs
        || !bare.describe().contains("no reset")
    {
        return TestResult::Fail("kexec without log must refuse sealing");
    }
    // No log, no kexec record: unknown, refused — never
    // assumed firmware-clean.
    let unknown = PcrProvenance::derive(false, false);
    if unknown != PcrProvenance::Unknown
        || unknown.sealing() != SealingPolicy::RefuseUnexplainedPcrs
    {
        return TestResult::Fail("unknown provenance must refuse sealing");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "boot/tpm_eventlog",
    smoke_boot_tpm_eventlog_kept_before_svam
);
narf_kernel_test::kernel_test_in!(
    "boot/tpm_pcr_provenance",
    smoke_boot_tpm_pcr_provenance_honesty
);
