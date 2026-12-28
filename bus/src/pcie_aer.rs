// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCIe Advanced Error Reporting (AER).
//!
//! ## Sources
//!
//! - **PCI Express Base Specification, Revision 6.0**, PCI-SIG —
//!   §7.8.4 "Advanced Error Reporting Capability", §6.2 "Error
//!   Reporting and Recovery", §6.2.10.2 "Link Retraining".
//!   <https://pcisig.com/specifications>
//! - **Linux**, `drivers/pci/pcie/aer.c` (`aer_isr_one_error`,
//!   `aer_enable_rootport`, `get_e_source`) + `drivers/pci/pcie/
//!   err.c` (`pcie_do_recovery`), GPL-2.0-or-later. Cited per the
//!   GPL relicense of the narf tree (2026-05-20).
//!
//! ## What this is
//!
//! Layout decoders + bit-mask constants for the AER PCIe Extended
//! Capability. AER lives at one of the per-device extended-cap
//! pointers (capability ID `0x0001`); this module describes the
//! 0x40-ish byte register window the device exposes there. Live
//! MMIO reads + IRQ routing live in the caller — this module
//! defines the *layout* both sides agree on.
//!
//! AER classifies errors into three buckets:
//!
//! - **Uncorrectable Severe** — link is unusable; root-port
//!   typically generates a Fatal Error message that the OS
//!   maps to a kernel panic / device hot-remove.
//! - **Uncorrectable Non-Fatal** — operation failed but the link
//!   is still functional; one-shot recovery via the device's
//!   driver.
//! - **Correctable** — error happened but the link auto-corrected
//!   it; logged for diagnostics, no software action needed.
//!
//! `Severity` chooses Severe vs Non-Fatal for each Uncorrectable
//! bit at runtime.

use narf_memory::PhysAddr;

extern crate alloc;

/// PCIe Extended Capability ID for AER.
pub const AER_CAP_ID: u16 = 0x0001;

/// Register offsets within the AER capability block (PCIe 6.0
/// §7.8.4 Table 7-72).
pub mod regs {
    /// Extended Capability Header — `[15:0] cap_id`,
    /// `[19:16] cap_version`, `[31:20] next_ptr`.
    pub const HEADER: usize = 0x00;
    pub const UNCORRECTABLE_ERROR_STATUS: usize = 0x04;
    pub const UNCORRECTABLE_ERROR_MASK: usize = 0x08;
    pub const UNCORRECTABLE_ERROR_SEVERITY: usize = 0x0C;
    pub const CORRECTABLE_ERROR_STATUS: usize = 0x10;
    pub const CORRECTABLE_ERROR_MASK: usize = 0x14;
    pub const ADVANCED_ERR_CAP_CONTROL: usize = 0x18;
    /// 4 DWords (16 bytes) holding the failed TLP header.
    pub const HEADER_LOG: usize = 0x1C;
    /// Root-port-only registers (offsets 0x2C..=0x37):
    pub const ROOT_ERROR_COMMAND: usize = 0x2C;
    pub const ROOT_ERROR_STATUS: usize = 0x30;
    pub const ERROR_SOURCE_IDENTIFICATION: usize = 0x34;
    /// PCIe 4.0+ TLP Prefix Log (4 DWords = 16 bytes).
    pub const TLP_PREFIX_LOG: usize = 0x38;
}

/// Uncorrectable Error Status / Mask / Severity bits (PCIe 6.0
/// §7.8.4.2 Table 7-73 — same bit layout for all three regs).
pub mod ue {
    pub const DATA_LINK_PROTOCOL_ERROR: u32 = 1 << 4;
    pub const SURPRISE_DOWN_ERROR: u32 = 1 << 5;
    pub const POISONED_TLP: u32 = 1 << 12;
    pub const FLOW_CONTROL_PROTOCOL_ERROR: u32 = 1 << 13;
    pub const COMPLETION_TIMEOUT: u32 = 1 << 14;
    pub const COMPLETER_ABORT: u32 = 1 << 15;
    pub const UNEXPECTED_COMPLETION: u32 = 1 << 16;
    pub const RECEIVER_OVERFLOW: u32 = 1 << 17;
    pub const MALFORMED_TLP: u32 = 1 << 18;
    pub const ECRC_ERROR: u32 = 1 << 19;
    pub const UNSUPPORTED_REQUEST: u32 = 1 << 20;
    pub const ACS_VIOLATION: u32 = 1 << 21;
    pub const UNCORRECTABLE_INTERNAL_ERROR: u32 = 1 << 22;
    pub const MC_BLOCKED_TLP: u32 = 1 << 23;
    pub const ATOMIC_OP_EGRESS_BLOCKED: u32 = 1 << 24;
    pub const TLP_PREFIX_BLOCKED: u32 = 1 << 25;
    pub const POISONED_TLP_EGRESS_BLOCKED: u32 = 1 << 26;

    /// Default severity per PCIe 6.0 — these bits ship as Severe.
    /// Drivers can re-map by writing `UNCORRECTABLE_ERROR_SEVERITY`.
    pub const DEFAULT_SEVERE: u32 = DATA_LINK_PROTOCOL_ERROR
        | SURPRISE_DOWN_ERROR
        | FLOW_CONTROL_PROTOCOL_ERROR
        | RECEIVER_OVERFLOW
        | MALFORMED_TLP
        | UNCORRECTABLE_INTERNAL_ERROR;
}

/// Correctable Error Status / Mask bits (PCIe 6.0 §7.8.4.5
/// Table 7-76).
pub mod ce {
    pub const RECEIVER_ERROR: u32 = 1 << 0;
    pub const BAD_TLP: u32 = 1 << 6;
    pub const BAD_DLLP: u32 = 1 << 7;
    pub const REPLAY_NUM_ROLLOVER: u32 = 1 << 8;
    pub const REPLAY_TIMER_TIMEOUT: u32 = 1 << 12;
    pub const ADVISORY_NON_FATAL: u32 = 1 << 13;
    pub const CORRECTED_INTERNAL_ERROR: u32 = 1 << 14;
    pub const HEADER_LOG_OVERFLOW: u32 = 1 << 15;
}

/// Advanced Error Capabilities and Control register (PCIe 6.0
/// §7.8.4.7 Table 7-78).
pub mod cap_ctrl {
    /// First-error pointer, bits[4:0]. Indicates the bit position
    /// of the first uncorrectable error logged.
    pub const FIRST_ERROR_POINTER_MASK: u32 = 0x1F;
    pub const ECRC_GENERATION_CAPABLE: u32 = 1 << 5;
    pub const ECRC_GENERATION_ENABLE: u32 = 1 << 6;
    pub const ECRC_CHECK_CAPABLE: u32 = 1 << 7;
    pub const ECRC_CHECK_ENABLE: u32 = 1 << 8;
    pub const MULT_HEADER_REC_CAPABLE: u32 = 1 << 9;
    pub const MULT_HEADER_REC_ENABLE: u32 = 1 << 10;
    pub const TLP_PREFIX_LOG_PRESENT: u32 = 1 << 11;
    pub const COMPLETION_TIMEOUT_PREFIX_HEADER_LOG_CAPABLE: u32 = 1 << 12;
}

/// Root Error Command bits (PCIe 6.0 §7.8.4.8).
pub mod root_cmd {
    pub const CORRECTABLE_ERROR_REPORTING_ENABLE: u32 = 1 << 0;
    pub const NON_FATAL_ERROR_REPORTING_ENABLE: u32 = 1 << 1;
    pub const FATAL_ERROR_REPORTING_ENABLE: u32 = 1 << 2;
}

/// Root Error Status bits (PCIe 6.0 §7.8.4.9).
pub mod root_sts {
    pub const ERR_COR_RECEIVED: u32 = 1 << 0;
    pub const MULTIPLE_ERR_COR_RECEIVED: u32 = 1 << 1;
    pub const ERR_FATAL_NONFATAL_RECEIVED: u32 = 1 << 2;
    pub const MULTIPLE_ERR_FATAL_NONFATAL_RECEIVED: u32 = 1 << 3;
    pub const FIRST_UNCORRECTABLE_FATAL: u32 = 1 << 4;
    pub const NON_FATAL_ERROR_MESSAGES_RECEIVED: u32 = 1 << 5;
    pub const FATAL_ERROR_MESSAGES_RECEIVED: u32 = 1 << 6;
    /// AER Interrupt Number, bits[31:27]. Identifies which MSI/
    /// MSI-X vector AER errors raise on.
    pub const AER_INT_NUMBER_MASK: u32 = 0x1F << 27;
}

/// Decoded Extended Cap Header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExtCapHeader {
    pub cap_id: u16,
    pub cap_version: u8,
    /// PCIe-cfg-space offset of the next Extended Cap, or 0 to
    /// terminate.
    pub next_ptr: u16,
}

impl ExtCapHeader {
    pub fn decode(raw: u32) -> Self {
        Self {
            cap_id: (raw & 0xFFFF) as u16,
            cap_version: ((raw >> 16) & 0xF) as u8,
            next_ptr: ((raw >> 20) & 0xFFF) as u16,
        }
    }
    pub fn is_aer(self) -> bool {
        self.cap_id == AER_CAP_ID
    }
}

/// Severity classifier — given the Uncorrectable Status + Severity
/// register values, return whether the latched error is Severe
/// (link-fatal) or Non-Fatal.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UeSeverity {
    /// No uncorrectable error currently latched.
    None,
    NonFatal,
    Severe,
}

pub fn classify_uncorrectable(status: u32, severity: u32) -> UeSeverity {
    if status == 0 {
        UeSeverity::None
    } else if status & severity != 0 {
        UeSeverity::Severe
    } else {
        UeSeverity::NonFatal
    }
}

/// Decoded TLP-Header Log (4 DWords = 16 bytes). The actual
/// fields depend on the TLP type captured (Memory Read, Memory
/// Write, IO, Configuration, Message, Completion). For AER
/// diagnostics we keep the raw bytes and let higher-level
/// tracing decode TLP-type-specific layouts.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HeaderLog(pub [u32; 4]);

impl HeaderLog {
    pub fn decode(raw: &[u8; 16]) -> Self {
        Self([
            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        ])
    }
}

// ── Extended-capability walker ─────────────────────────────────────
//
// PCIe extended config space starts at offset 0x100 and contains a
// linked list of extended capabilities. Each header is a 32-bit
// dword: bits[15:0] = cap_id, bits[19:16] = cap_version,
// bits[31:20] = next_offset (0 = end of list, >= 0x100). Spec:
// PCIe 6.0 §7.6 (Extended Configuration Space and Extended
// Capabilities).

/// Walk the device's extended-capability list and return the
/// offset (in config-space bytes from `cfg_phys`) of the AER cap,
/// or `None` if the device doesn't carry one.
///
/// Most consumer endpoints (NVMe, NICs, GPUs) do carry AER. Root
/// ports + switch upstream ports always do.
///
/// # Safety
/// `cfg_phys` must point at the start of a 4 KiB device config
/// region the CPU can reach (the same shape ECAM enumeration
/// produces). The walk is read-only.
pub unsafe fn find_aer_cap_offset(cfg_phys: u64) -> Option<u16> {
    // Config space is reached through the segment's mapped ECAM
    // window; falls back to the raw address when no segment is
    // registered (unit tests hand us an ordinary buffer).
    let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    let mut off: u16 = 0x100;
    // Bound the walk so a corrupted next-pointer can't loop us
    // forever; the extended config space is at most 4 KiB.
    for _ in 0..256 {
        if !(0x100..0x1000).contains(&off) {
            return None;
        }
        // SAFETY: caller-asserted live 4 KiB config space at cfg_phys; `off` is
        // bounded to 0x100..0x1000 above and read as a dword, so cfg_phys+off is
        // a readable, in-window MMIO address.
        // SAFETY: Valid memory or trusted environment
        let header = unsafe { core::ptr::read_volatile((cfg_phys + off as u64) as *const u32) };
        if header == 0 || header == u32::MAX {
            return None;
        }
        let cap_id = (header & 0xFFFF) as u16;
        let next = ((header >> 20) & 0xFFF) as u16;
        if cap_id == AER_CAP_ID {
            return Some(off);
        }
        if next == 0 {
            return None;
        }
        off = next;
    }
    None
}

// ── Root Error Status MSI-vector field ────────────────────────────

/// Mask for the "Advanced Error Interrupt Message Number" field
/// in the Root Error Status register (PCIe 6.0 §7.8.4.9
/// bits[31:27]). The value identifies which MSI vector (within
/// the device's MSI cap allocation) AER fires on.
pub const ROOT_ERR_STS_MSI_NUMBER: u32 = 0x1F << 27;

/// Decode the AER MSI-number field from a raw Root Error Status
/// value. Returns the 5-bit vector index (0..=31).
pub fn aer_msi_number(root_err_sts: u32) -> u8 {
    ((root_err_sts & ROOT_ERR_STS_MSI_NUMBER) >> 27) as u8
}

// ── AER mask configuration ────────────────────────────────────────
//
// Linux drivers/pci/pcie/aer.c aer_enable_rootport() masks Advisory
// Non-Fatal (bit 13 of CE Mask) because it fires constantly on
// some hardware and carries no actionable information. Everything
// else is unmasked so the root port captures it for logging.
//
// Default severe UE bits are: DLP | Surprise Down |
// Flow Control Protocol Error | Receiver Overflow | Malformed TLP |
// Uncorrectable Internal Error — per PCIe spec §7.8.4.4 reset values.

/// Default correctable-error mask: Advisory Non-Fatal suppressed,
/// all others reported. PCIe §7.8.4.6.
pub const DEFAULT_CE_MASK: u32 = ce::ADVISORY_NON_FATAL;

/// Default uncorrectable-error mask: all zero (report everything).
pub const DEFAULT_UE_MASK: u32 = 0;

/// Default uncorrectable-error severity: the spec-mandated set of
/// link-fatal errors. Adapts from PCIe 6.0 §7.8.4.4 Table 7-75.
pub const DEFAULT_UE_SEVERITY: u32 = ue::DATA_LINK_PROTOCOL_ERROR
    | ue::SURPRISE_DOWN_ERROR
    | ue::FLOW_CONTROL_PROTOCOL_ERROR
    | ue::RECEIVER_OVERFLOW
    | ue::MALFORMED_TLP
    | ue::UNCORRECTABLE_INTERNAL_ERROR;

/// Apply the default AER masks + severity to a device's AER cap.
///
/// Writes the correctable mask, uncorrectable mask, and uncorrectable
/// severity registers in one sequential burst. Returns `false` if the
/// device has no AER capability (skip silently); `true` if programmed.
///
/// # Safety
/// `cfg_phys` must be a live, 4 KiB-mapped PCIe config page;
/// `aer_off` must be the offset returned by `find_aer_cap_offset`.
/// Caller owns the device exclusively during the write window.
pub unsafe fn configure_aer_defaults(cfg_phys: u64, aer_off: u16) {
    // Config space is reached through the segment's mapped ECAM
    // window; falls back to the raw address when no segment is
    // registered (unit tests hand us an ordinary buffer).
    let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    // SAFETY: caller-asserted.
    unsafe {
        // Correctable Mask — suppress Advisory Non-Fatal.
        core::ptr::write_volatile(
            (cfg_phys + aer_off as u64 + regs::CORRECTABLE_ERROR_MASK as u64) as *mut u32,
            DEFAULT_CE_MASK,
        );
        // Uncorrectable Mask — report all.
        core::ptr::write_volatile(
            (cfg_phys + aer_off as u64 + regs::UNCORRECTABLE_ERROR_MASK as u64) as *mut u32,
            DEFAULT_UE_MASK,
        );
        // Severity — fatal classification per spec defaults.
        core::ptr::write_volatile(
            (cfg_phys + aer_off as u64 + regs::UNCORRECTABLE_ERROR_SEVERITY as u64) as *mut u32,
            DEFAULT_UE_SEVERITY,
        );
    }
}

/// Enable root-error reporting on a Root Port's AER capability.
/// Sets all three reporting-enable bits in Root Error Command so
/// the root port forwards correctable, non-fatal, and fatal AER
/// messages to the BIOS / OS.
///
/// # Safety
/// Same as `configure_aer_defaults`.
pub unsafe fn enable_root_error_reporting(cfg_phys: u64, aer_off: u16) {
    // Config space is reached through the segment's mapped ECAM
    // window; falls back to the raw address when no segment is
    // registered (unit tests hand us an ordinary buffer).
    let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    // SAFETY: caller-asserted.
    unsafe {
        let cmd = root_cmd::CORRECTABLE_ERROR_REPORTING_ENABLE
            | root_cmd::NON_FATAL_ERROR_REPORTING_ENABLE
            | root_cmd::FATAL_ERROR_REPORTING_ENABLE;
        core::ptr::write_volatile(
            (cfg_phys + aer_off as u64 + regs::ROOT_ERROR_COMMAND as u64) as *mut u32,
            cmd,
        );
    }
}

// ── Root Error Status aggregation ────────────────────────────────
//
// A root port's Root Error Status (AER cap +0x30, PCIe §7.8.4.9)
// aggregates error messages from downstream. The register is RW1C:
// reading the value and writing the same value back clears the bits.
// The Error Source Identification register (AER cap +0x34) holds the
// Requester ID of the first offending device.

/// Decoded Root Error Status snapshot. Suitable for passing to an
/// AER dispatcher or logging path.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RootErrorStatus {
    /// Raw Root Error Status register value (before clearing).
    pub raw: u32,
    /// Correctable error(s) received.
    pub corr_received: bool,
    /// Multiple correctable errors received.
    pub multi_corr: bool,
    /// Fatal or non-fatal error message received.
    pub fatal_nonfatal_received: bool,
    /// Multiple fatal/non-fatal errors received.
    pub multi_fatal_nonfatal: bool,
    /// The first uncorrectable error was Fatal (vs Non-Fatal).
    pub first_ue_fatal: bool,
    /// Specific non-fatal error messages pending.
    pub nonfatal_pending: bool,
    /// Specific fatal error messages pending.
    pub fatal_pending: bool,
    /// AER MSI interrupt vector number (bits[31:27]).
    pub aer_int_number: u8,
}

impl RootErrorStatus {
    /// Decode a raw Root Error Status DWORD.
    pub fn decode(raw: u32) -> Self {
        Self {
            raw,
            corr_received: raw & root_sts::ERR_COR_RECEIVED != 0,
            multi_corr: raw & root_sts::MULTIPLE_ERR_COR_RECEIVED != 0,
            fatal_nonfatal_received: raw & root_sts::ERR_FATAL_NONFATAL_RECEIVED != 0,
            multi_fatal_nonfatal: raw & root_sts::MULTIPLE_ERR_FATAL_NONFATAL_RECEIVED != 0,
            first_ue_fatal: raw & root_sts::FIRST_UNCORRECTABLE_FATAL != 0,
            nonfatal_pending: raw & root_sts::NON_FATAL_ERROR_MESSAGES_RECEIVED != 0,
            fatal_pending: raw & root_sts::FATAL_ERROR_MESSAGES_RECEIVED != 0,
            aer_int_number: ((raw & root_sts::AER_INT_NUMBER_MASK) >> 27) as u8,
        }
    }

    /// `true` if any error is pending (correctable, non-fatal, or fatal).
    pub fn any_error(&self) -> bool {
        self.corr_received || self.fatal_nonfatal_received
    }

    /// Classify the highest-priority pending error as `UeSeverity`.
    /// Fatal > NonFatal > Correctable > None.
    pub fn ue_severity(&self) -> UeSeverity {
        if self.fatal_nonfatal_received && self.first_ue_fatal {
            UeSeverity::Severe
        } else if self.fatal_nonfatal_received {
            UeSeverity::NonFatal
        } else {
            // A correctable-only error (or no error at all) is not an
            // uncorrectable error, so its UE severity is None.
            UeSeverity::None
        }
    }
}

/// Read Root Error Status and clear it (RW1C). Returns the snapshot
/// before the clear. If the root port has no AER cap this returns
/// `None` (safe to call on any device — the walker will skip it).
///
/// Reference: Linux drivers/pci/pcie/aer.c get_e_source().
///
/// # Safety
/// `cfg_phys` live 4 KiB PCIe config; `aer_off` from walker.
pub unsafe fn read_and_clear_root_error_status(cfg_phys: u64, aer_off: u16) -> RootErrorStatus {
    // Config space is reached through the segment's mapped ECAM
    // window; falls back to the raw address when no segment is
    // registered (unit tests hand us an ordinary buffer).
    let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    // SAFETY: caller assertion.
    let raw = unsafe {
        core::ptr::read_volatile(
            (cfg_phys + aer_off as u64 + regs::ROOT_ERROR_STATUS as u64) as *const u32,
        )
    };
    // Clear by writing back the latched bits (RW1C).
    if raw != 0 {
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (cfg_phys + aer_off as u64 + regs::ROOT_ERROR_STATUS as u64) as *mut u32,
                raw,
            );
        }
    }
    RootErrorStatus::decode(raw)
}

// ── DPC capability detection ──────────────────────────────────────
//
// DPC (Downstream Port Containment, PCIe §7.9.14) is an extended
// capability (ID 0x001D). When DPC triggers it freezes the link
// below the port — preventing AER storms from propagating upstream.
// Detection here is read-only; actuation (re-enabling the link after
// recovery) is a follow-up.
//
// Reference: Linux drivers/pci/pcie/dpc.c dpc_probe().

/// DPC Extended Capability ID.
pub const DPC_CAP_ID: u16 = 0x001D;

/// Minimal decoded DPC capability — just the features the port
/// advertises. Written once during port init; consulted by the AER
/// ISR to decide whether a link containment notification is expected.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DpcCapability {
    /// Raw DPC Capability register (16-bit, at DPC cap +0x04).
    pub raw: u16,
    /// Whether RP Extensions are supported (RP PIO logging).
    pub rp_extensions: bool,
    /// Whether Poisoned TLP Egress Blocking is supported.
    pub ptlp_egress_blocking: bool,
    /// Whether Software Triggering is supported.
    pub sw_triggering: bool,
    /// DL_Active ERR_COR Signaling supported.
    pub dl_active_err_cor: bool,
    /// DPC Interrupt Message Number (5-bit MSI vector, bits[4:0]).
    pub int_msg_number: u8,
}

impl DpcCapability {
    /// Decode the DPC Capability register (PCIe 6.0 §7.9.14.2).
    pub fn decode(raw: u16) -> Self {
        Self {
            raw,
            rp_extensions: raw & (1 << 5) != 0,
            ptlp_egress_blocking: raw & (1 << 6) != 0,
            sw_triggering: raw & (1 << 7) != 0,
            dl_active_err_cor: raw & (1 << 12) != 0,
            int_msg_number: (raw & 0x1F) as u8,
        }
    }
}

/// Walk the device's extended cap list to find the DPC capability.
/// Returns `None` for devices without DPC (most endpoints).
///
/// Detection only — no register writes. Suitable for the AER init
/// path and diagnostic dumps.
///
/// # Safety
/// `cfg_phys` must point at a live 4 KiB PCIe config page.
pub unsafe fn find_dpc_capability(cfg_phys: u64) -> Option<DpcCapability> {
    // Config space is reached through the segment's mapped ECAM
    // window; falls back to the raw address when no segment is
    // registered (unit tests hand us an ordinary buffer).
    let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    // Walk the extended cap list from 0x100.
    let mut off: u16 = 0x100;
    for _ in 0..256 {
        if !(0x100..0x1000).contains(&off) {
            return None;
        }
        // SAFETY: caller-asserted live 4 KiB config page at cfg_phys; `off` is
        // bounded to 0x100..0x1000 above and read as a dword, so cfg_phys+off is
        // a readable, in-window MMIO address.
        // SAFETY: Valid memory or trusted environment
        let hdr = unsafe { core::ptr::read_volatile((cfg_phys + off as u64) as *const u32) };
        if hdr == 0 || hdr == 0xFFFF_FFFF {
            return None;
        }
        let cap_id = (hdr & 0xFFFF) as u16;
        let next = ((hdr >> 20) & 0xFFF) as u16;
        if cap_id == DPC_CAP_ID {
            // DPC Capability register is at cap_off + 0x04 (16-bit).
            let dpc_raw =
                // SAFETY: same.
                unsafe { core::ptr::read_volatile((cfg_phys + off as u64 + 0x04) as *const u16) };
            return Some(DpcCapability::decode(dpc_raw));
        }
        if next == 0 {
            return None;
        }
        off = next;
    }
    None
}

// ── Boot-time enable hook ─────────────────────────────────────────

/// Diagnostic counters — bumped by the AER MSI handler. Exported
/// so tests / debug commands can observe AER deliveries.
pub static AER_FATAL_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static AER_NONFATAL_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static AER_CORRECTABLE_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// AER ISR — runs in IRQ context. Reads Root Error Status from
/// every root port that carries an AER cap, increments the
/// correctable / non-fatal / fatal counters, and clears the
/// status bits via W1C.
///
/// The full per-bridge state walk is deliberately stateless +
/// global: there's no persistent registry of root-port AER
/// blocks today, so the ISR re-walks the bus device list each
/// fire. Acceptable because AER fires rarely (errors are by
/// definition exceptional).
///
/// Per-port aggregation: each root port returns its decoded
/// [`RootErrorStatus`] snapshot plus the Error Source ID (BDF of
/// the offending downstream device). Caller routes recovery via
/// [`crate::pcie_recovery::do_recovery`] using this aggregation.
pub fn aer_isr() {
    use crate::devices;
    use core::sync::atomic::Ordering;
    for d in devices().iter() {
        let cfg_phys = match d.kind {
            crate::BusKind::Pcie { cfg_phys, .. } => cfg_phys.raw(),
            _ => continue,
        };
        // `_OSC`: a root whose firmware kept AER owns these
        // registers; servicing them here would race firmware-first
        // handling (Linux registers the AER service only with
        // `native_aer`).
        if crate::pci_osc::native_control(d.addr) & crate::pci_osc::control::AER == 0 {
            continue;
        }
        // SAFETY: cfg_phys is identity-mapped ECAM from
        // bus enumeration; read of the AER cap ID is read-only.
        // SAFETY: Valid memory or trusted environment
        let aer = match unsafe { find_aer_cap_offset(cfg_phys) } {
            Some(o) => o as u64,
            None => continue,
        };
        // The capability walk above resolves the mapped ECAM window
        // itself; the register accesses below must do the same. ECAM is
        // not identity-mapped, so the raw physical address faults on the
        // first AER-capable function (every real root port).
        let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
        // Read Root Error Status (offset 0x30 within the AER
        // cap). Only root ports + switch upstream ports
        // implement this; endpoints will read zero here, which
        // is harmless.
        // SAFETY: same.
        let sts = unsafe {
            core::ptr::read_volatile(
                (cfg_phys + aer + regs::ROOT_ERROR_STATUS as u64) as *const u32,
            )
        };
        if sts & root_sts::ERR_COR_RECEIVED != 0 {
            AER_CORRECTABLE_COUNT.fetch_add(1, Ordering::Relaxed);
            // Service the correctable event (#1844): Linux
            // `aer_isr_one_error` clears the source
            // function's CE status so it does not re-fire
            // forever; counting alone left the latched CE
            // bits set on the endpoint. The CE source is
            // the high half of Error Source ID.
            // SAFETY: same AER block as the status read.
            let source_id = unsafe {
                core::ptr::read_volatile(
                    (cfg_phys + aer + regs::ERROR_SOURCE_IDENTIFICATION as u64) as *const u32,
                )
            };
            let segment = match d.addr {
                crate::BusAddr::Pcie(addr) => addr.segment,
                crate::BusAddr::Mmio(_) => 0,
            };
            clear_correctable_status(source_id_to_addr(
                segment,
                decode_error_source_ids(source_id).correctable,
            ));
        }
        if sts & root_sts::ERR_FATAL_NONFATAL_RECEIVED != 0 {
            // Differentiate fatal vs non-fatal via FIRST_UE_FATAL,
            // then drive recovery (#1844): Error Source ID names
            // the offending function; do_recovery broadcasts to its
            // registered ErrorCallback (igc today), with link
            // retrain on this root port as the reset arm. Inline in
            // IRQ context, like hotplug_isr's dispatch; threaded
            // deferral (Linux aer_isr_one_error) is the remainder.
            let fatal = sts & root_sts::FIRST_UNCORRECTABLE_FATAL != 0;
            if fatal {
                AER_FATAL_COUNT.fetch_add(1, Ordering::Relaxed);
            } else {
                AER_NONFATAL_COUNT.fetch_add(1, Ordering::Relaxed);
            }
            // SAFETY: same AER block as the status read above.
            let source_id = unsafe {
                core::ptr::read_volatile(
                    (cfg_phys + aer + regs::ERROR_SOURCE_IDENTIFICATION as u64) as *const u32,
                )
            };
            // Threaded deferral (#1844, Linux
            // `aer_isr_one_error` runs in a thread): latch
            // the event and let the recovery worker drive
            // `do_recovery` outside IRQ context. Inline
            // fallback when the queue is full.
            if !enqueue_recovery(
                d.addr,
                cfg_phys,
                decode_error_source_ids(source_id).uncorrectable,
                fatal,
            ) {
                drive_recovery(
                    d,
                    cfg_phys,
                    decode_error_source_ids(source_id).uncorrectable,
                    fatal,
                );
            }
        }
        crate::pcie_aer_stats::record_rootport(d.addr, sts);
        // Clear the consumed status bits (W1C).
        if sts != 0 {
            // SAFETY: same.
            unsafe {
                core::ptr::write_volatile(
                    (cfg_phys + aer + regs::ROOT_ERROR_STATUS as u64) as *mut u32,
                    sts,
                );
            }
        }
    }
}

// ── AER event aggregation (post-ISR walk) ──────────────────────────
//
// Linux's `aer_isr_one_error()` runs after the ISR latches state and
// produces a per-event record (severity + source BDF) that drives
// `pcie_do_recovery`. We surface the same shape so the caller can
// route per-port events through the recovery state machine without
// the bus crate having to know about drivers.

/// One AER event as seen from a root port. Suitable for driving
/// `pcie_recovery::do_recovery`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AerEvent {
    /// Severity of the reported error.
    pub severity: UeSeverity,
    /// BDF (raw Requester ID format: bus[15:8], device[7:3],
    /// function[2:0]) of the device that originated the error.
    pub source_id: u16,
    /// Latched Uncorrectable Status bits (or 0 if this event is
    /// a Correctable record).
    pub ue_status: u32,
    /// Latched Correctable Status bits (or 0 if this is a UE event).
    pub ce_status: u32,
}

/// Walk every PCIe device, examine its AER block, and return one
/// `AerEvent` per port that has a non-empty status. Clears the
/// latched status as it goes (RW1C).
///
/// Linux equivalent: the body of `aer_isr_one_error()` together with
/// `aer_get_device_error_info()`. The bus-walking front of
/// `pcie_do_recovery()` consumes our output.
///
/// # Safety
/// Each device's `cfg_phys` is identity-mapped ECAM (asserted by the
/// enumeration step in `bus::init`).
pub unsafe fn collect_events() -> alloc::vec::Vec<AerEvent> {
    use crate::devices;
    let mut events = alloc::vec::Vec::new();
    for d in devices().iter() {
        let cfg_phys = match d.kind {
            crate::BusKind::Pcie { cfg_phys, .. } => cfg_phys.raw(),
            _ => continue,
        };
        // SAFETY: caller-asserted live ECAM.
        let aer = match unsafe { find_aer_cap_offset(cfg_phys) } {
            Some(o) => o as u64,
            None => continue,
        };
        // As in `aer_isr`: every access below goes through the mapped
        // ECAM window, not the raw physical address.
        let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
        // SAFETY: AER block is 0x40 bytes inside the same page.
        let root_sts_raw = unsafe {
            core::ptr::read_volatile(
                (cfg_phys + aer + regs::ROOT_ERROR_STATUS as u64) as *const u32,
            )
        };
        let root_sts = RootErrorStatus::decode(root_sts_raw);
        if !root_sts.any_error() {
            // Also collect on endpoints that latched UE without
            // forwarding upstream (Correctable autosurveyed).
            // SAFETY: same.
            let ue = unsafe {
                core::ptr::read_volatile(
                    (cfg_phys + aer + regs::UNCORRECTABLE_ERROR_STATUS as u64) as *const u32,
                )
            };
            // SAFETY: `aer` was returned by the cap walk and points at this
            // device's AER capability block, which is 0x40 bytes inside the same
            // live config page at cfg_phys; the Correctable Error Status dword is
            // within that block, so the address is readable and in-window.
            // SAFETY: Valid memory or trusted environment
            let ce = unsafe {
                core::ptr::read_volatile(
                    (cfg_phys + aer + regs::CORRECTABLE_ERROR_STATUS as u64) as *const u32,
                )
            };
            if ue == 0 && ce == 0 {
                continue;
            }
            // SAFETY: same.
            let sev = unsafe {
                core::ptr::read_volatile(
                    (cfg_phys + aer + regs::UNCORRECTABLE_ERROR_SEVERITY as u64) as *const u32,
                )
            };
            let severity = classify_uncorrectable(ue, sev);
            // pci_dev_aer_stats_incr for each record this walk consumes.
            {
                use crate::pcie_aer_stats::{record_device, AerSeverity};
                // SAFETY: same AER block as the status reads above.
                let (ue_mask, ce_mask) = unsafe {
                    (
                        core::ptr::read_volatile(
                            (cfg_phys + aer + regs::UNCORRECTABLE_ERROR_MASK as u64) as *const u32,
                        ),
                        core::ptr::read_volatile(
                            (cfg_phys + aer + regs::CORRECTABLE_ERROR_MASK as u64) as *const u32,
                        ),
                    )
                };
                if ce != 0 {
                    record_device(d.addr, AerSeverity::Correctable, ce, ce_mask);
                }
                if let Some(ue_severity) = AerSeverity::from_ue(severity) {
                    record_device(d.addr, ue_severity, ue, ue_mask);
                }
            }
            // RW1C the latched status.
            if ue != 0 {
                // SAFETY: same.
                unsafe {
                    core::ptr::write_volatile(
                        (cfg_phys + aer + regs::UNCORRECTABLE_ERROR_STATUS as u64) as *mut u32,
                        ue,
                    );
                }
            }
            if ce != 0 {
                // SAFETY: same.
                unsafe {
                    core::ptr::write_volatile(
                        (cfg_phys + aer + regs::CORRECTABLE_ERROR_STATUS as u64) as *mut u32,
                        ce,
                    );
                }
            }
            events.push(AerEvent {
                severity,
                source_id: device_requester_id(d),
                ue_status: ue,
                ce_status: ce,
            });
            continue;
        }
        // Root port path — read Error Source ID, then decode by
        // severity from the source device's UE Severity. The Source
        // ID register at AER+0x34 holds the Requester ID of the first
        // offending downstream device.
        // SAFETY: same.
        let source_id = unsafe {
            core::ptr::read_volatile(
                (cfg_phys + aer + regs::ERROR_SOURCE_IDENTIFICATION as u64) as *const u32,
            )
        };
        let severity = root_sts.ue_severity();
        crate::pcie_aer_stats::record_rootport(d.addr, root_sts_raw);
        // RW1C the root status.
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (cfg_phys + aer + regs::ROOT_ERROR_STATUS as u64) as *mut u32,
                root_sts_raw,
            );
        }
        events.push(AerEvent {
            severity,
            source_id: error_source_for(&root_sts, source_id),
            ue_status: 0,
            ce_status: 0,
        });
    }
    events
}

/// Convert a `BusDevice`'s PCIe address into a 16-bit Requester ID:
/// `bus[15:8] | device[7:3] | function[2:0]`. Matches the encoding in
/// the AER Error Source ID register and DPC Source ID.
fn device_requester_id(d: &crate::BusDevice) -> u16 {
    match d.kind {
        crate::BusKind::Pcie { addr, .. } => {
            ((addr.bus as u16) << 8)
                | ((addr.device as u16 & 0x1F) << 3)
                | (addr.function as u16 & 0x07)
        }
        _ => 0,
    }
}

// ── Link control / retraining ─────────────────────────────────────
//
// Fatal AER recoveries require a full link reset: disable the link
// via Link Control bit 4 (LINK_DISABLE), wait the spec-mandated
// settle window, re-enable, then poll Link Status for DLL_ACTIVE.
// Spec: PCIe Base 6.0 §7.5.3.7 (Link Control / Link Status) and
// §6.2.10.2 (post-error link retraining).
//
// Linux equivalent: `pcie_failed_link_retrain()` /
// `pcie_wait_for_link()` in drivers/pci/pcie/aer.c + pci.c.

/// PCI Express capability register offsets (relative to the PCI
/// Express cap header at `cap_offset`). Mirrors `pci_express.rs`.
pub mod pcie_cap {
    pub const LINK_CONTROL: u16 = 0x10;
    pub const LINK_STATUS: u16 = 0x12;
}

/// Link Control bits we care about.
pub mod link_ctrl {
    /// `Link Disable` — bit 4. Setting drops the link to L_DOWN.
    pub const LINK_DISABLE: u16 = 1 << 4;
    /// `Retrain Link` — bit 5. SW asks the LTSSM to retrain.
    pub const RETRAIN: u16 = 1 << 5;
}

/// Link Status bits.
pub mod link_sts {
    /// `Link Training` — bit 11. Set while LTSSM is in Recovery.
    pub const LINK_TRAINING: u16 = 1 << 11;
    /// `Data Link Layer Link Active` — bit 13. Set when DLLP
    /// exchange is up.
    pub const DLL_ACTIVE: u16 = 1 << 13;
}

/// Drive the link-disable / link-enable / DLL_ACTIVE wait sequence
/// against a caller-supplied register accessor. The accessor lets
/// the smoke harness wire up a `FakeMmio` and the real driver wire
/// up the live PCI Express cap.
///
/// Steps (PCIe Base 6.0 §6.2.10.2):
///   1. Set LinkControl.LINK_DISABLE = 1.
///   2. Wait `settle_us` microseconds (≥ 50 ms typical; PCIe spec
///      mandates ≥ 50 ms LinkDown hold time for ER_FATAL recovery).
///   3. Clear LINK_DISABLE.
///   4. Poll LinkStatus until LINK_TRAINING == 0 AND DLL_ACTIVE == 1,
///      or `timeout_polls` iterations elapse.
///
/// Returns `true` if the link came back; `false` if the wait
/// loop expired (subtree should be marked disconnected).
pub fn retrain_link<R, W>(
    read_link_status: &mut R,
    write_link_ctrl: &mut W,
    settle_step: &mut dyn FnMut(),
    timeout_polls: u32,
) -> bool
where
    R: FnMut() -> u16,
    W: FnMut(u16),
{
    // 1. Drop the link.
    write_link_ctrl(link_ctrl::LINK_DISABLE);
    // 2. Hold the disable for the caller-controlled settle.
    settle_step();
    // 3. Re-enable.
    write_link_ctrl(0);
    // 4. Wait for DLL_ACTIVE & !LINK_TRAINING.
    for _ in 0..timeout_polls {
        let s = read_link_status();
        let active = s & link_sts::DLL_ACTIVE != 0;
        let training = s & link_sts::LINK_TRAINING != 0;
        if active && !training {
            return true;
        }
        settle_step();
    }
    false
}

/// Convenience driver of [`retrain_link`] against a live PCIe device.
///
/// `cfg_phys` is the device's 4 KiB ECAM page; `pcie_cap_off` is the
/// offset (within that page) of the PCI Express capability header.
/// `settle_step` ticks the scheduler / sleep pump between polls so
/// the screen stays alive.
///
/// # Safety
/// `cfg_phys + pcie_cap_off + 0x14` must be a live PCIe config slot.
pub unsafe fn retrain_link_live(
    cfg_phys: u64,
    pcie_cap_off: u16,
    settle_step: &mut dyn FnMut(),
    timeout_polls: u32,
) -> bool {
    let lnk_ctl_ptr = (cfg_phys + pcie_cap_off as u64 + pcie_cap::LINK_CONTROL as u64) as *mut u16;
    let lnk_sts_ptr = (cfg_phys + pcie_cap_off as u64 + pcie_cap::LINK_STATUS as u64) as *const u16;
    let mut read_status = || -> u16 {
        // SAFETY: caller-asserted live PCIe config; aligned 16-bit.
        unsafe { core::ptr::read_volatile(lnk_sts_ptr) }
    };
    let mut write_ctrl = |v: u16| {
        // SAFETY: same. Read-modify-write to preserve unrelated bits
        // (ASPM, RCB, etc.) — only LINK_DISABLE is toggled here.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            let cur = core::ptr::read_volatile(lnk_ctl_ptr as *const u16);
            let new = (cur & !link_ctrl::LINK_DISABLE) | (v & link_ctrl::LINK_DISABLE);
            core::ptr::write_volatile(lnk_ctl_ptr, new);
        }
    };
    retrain_link(
        &mut read_status,
        &mut write_ctrl,
        settle_step,
        timeout_polls,
    )
}

/// Recovery outcomes driven from `aer_isr` (#1844), by result.
pub static AER_RECOVERY_RECOVERED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static AER_RECOVERY_NO_DRIVER_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static AER_RECOVERY_FAILED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Fatal AER recoveries whose reset arm was an FLR of the source
/// function (#1850).
pub static AER_FLR_RESET_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Which reset primitive the AER recovery arm tries first
/// (#1850). A fatal error freezes the function, not just the
/// link: Linux `pcie_do_recovery`'s slot-reset phase resets the
/// device, and FLR is the per-function form. Non-fatal events
/// keep the link retrain — resetting a live function for a
/// correctable-class event destroys driver state for nothing.
/// FLR-unsupported sources fall back to the retrain.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AerResetArm {
    /// Function-Level Reset of the error source.
    Flr,
    /// Link retrain at the root port.
    Retrain,
}

pub const fn aer_reset_arm(fatal: bool, source_flr_supported: bool) -> AerResetArm {
    if fatal && source_flr_supported {
        AerResetArm::Flr
    } else {
        AerResetArm::Retrain
    }
}

/// Decoded Error Source Identification register (AER +0x34,
/// PCIe Base §7.8.4.10): the low half names the first
/// uncorrectable-error source, the high half the first
/// correctable-error source. They are different functions in
/// general — reading only the low half for a correctable event
/// attributes it to a stale UE source.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ErrorSourceIds {
    /// ERR_UNCOR Source ID, bits[15:0].
    pub uncorrectable: u16,
    /// ERR_COR Source ID, bits[31:16].
    pub correctable: u16,
}

pub const fn decode_error_source_ids(raw: u32) -> ErrorSourceIds {
    ErrorSourceIds {
        uncorrectable: (raw & 0xffff) as u16,
        correctable: (raw >> 16) as u16,
    }
}

/// The source ID for the event a Root Error Status snapshot
/// describes: the UE field when a fatal/non-fatal message was
/// received, else the CE field for a correctable-only event.
pub const fn error_source_for(status: &RootErrorStatus, raw: u32) -> u16 {
    let ids = decode_error_source_ids(raw);
    if status.fatal_nonfatal_received {
        ids.uncorrectable
    } else {
        ids.correctable
    }
}

/// Error Source ID (Requester ID: bus[15:8], device[7:3],
/// function[2:0]) to a registry address in the root port's segment.
pub const fn source_id_to_addr(segment: u16, source_id: u16) -> crate::BusAddr {
    crate::BusAddr::Pcie(crate::PcieAddr::new(
        segment,
        (source_id >> 8) as u8,
        ((source_id >> 3) & 0x1f) as u8,
        (source_id & 0x7) as u8,
    ))
}

/// Correctable-error statuses cleared on source functions
/// by `aer_isr` (#1844).
pub static AER_CE_CLEARED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Clear one function's latched Correctable Error Status
/// (RW1C) at its AER capability (#1844). No-op when the
/// source is not enumerated or has no AER cap.
fn clear_correctable_status(source: crate::BusAddr) {
    use core::sync::atomic::Ordering;
    let devices = crate::devices();
    let Some(dev) = devices.iter().find(|d| d.addr == source) else {
        return;
    };
    let cfg_phys = match dev.kind {
        crate::BusKind::Pcie { cfg_phys, .. } => cfg_phys.raw(),
        _ => return,
    };
    // SAFETY: enumerated ECAM window; bounded cap walk.
    let Some(aer) = (unsafe { find_aer_cap_offset(cfg_phys) }) else {
        return;
    };
    let cfg_va = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    // SAFETY: AER cap offset validated by the walker.
    unsafe {
        let ptr = (cfg_va + aer as u64 + regs::CORRECTABLE_ERROR_STATUS as u64) as *mut u32;
        let sts = core::ptr::read_volatile(ptr as *const u32);
        if sts != 0 {
            core::ptr::write_volatile(ptr, sts);
            AER_CE_CLEARED_COUNT.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Drive `pcie_recovery::do_recovery` for one root-port AER event.
/// The subtree is the source function plus every other
/// callback-registered function downstream of the root port
/// (#1844, `pcie_recovery::recovery_subtree`).
/// Deferred AER recovery queue (#1844): (root addr, cfg,
/// source id, fatal). Bounded; overflow falls back inline.
static RECOVERY_QUEUE: narf_lib::sync::IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(crate::BusAddr, u64, u16, bool)>,
> = narf_lib::sync::IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static RECOVERY_WORKER_RUNNING: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
/// Events driven by the deferred worker (diagnostic).
pub static AER_DEFERRED_RECOVERY_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

fn enqueue_recovery(root: crate::BusAddr, cfg_phys: u64, source_id: u16, fatal: bool) -> bool {
    {
        let mut queue = RECOVERY_QUEUE.lock();
        if queue.len() >= 16 {
            return false;
        }
        queue.push((root, cfg_phys, source_id, fatal));
    }
    if !RECOVERY_WORKER_RUNNING.swap(true, core::sync::atomic::Ordering::AcqRel) {
        narf_scheduler::spawn(async move {
            loop {
                let next = {
                    let mut queue = RECOVERY_QUEUE.lock();
                    if queue.is_empty() {
                        RECOVERY_WORKER_RUNNING.store(false, core::sync::atomic::Ordering::Release);
                        None
                    } else {
                        Some(queue.remove(0))
                    }
                };
                let Some((addr, cfg, source, fatal)) = next else {
                    break;
                };
                if let Some(root) = crate::devices().into_iter().find(|d| d.addr == addr) {
                    let _work = crate::pcie_port::PORT_SERVICE_WORK.lock().await;
                    drive_recovery(&root, cfg, source, fatal);
                    AER_DEFERRED_RECOVERY_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
            }
        });
    }
    true
}

fn drive_recovery(root: &crate::BusDevice, cfg_phys: u64, source_id: u16, fatal: bool) {
    use crate::pcie_recovery::{
        do_recovery, PciChannelState, PciErrSeverity, RecoveryOutcome, ResetResult,
    };
    use core::sync::atomic::Ordering;
    let segment = match root.addr {
        crate::BusAddr::Pcie(addr) => addr.segment,
        crate::BusAddr::Mmio(_) => 0,
    };
    let enumerated: alloc::vec::Vec<crate::BusAddr> =
        crate::devices().iter().map(|d| d.addr).collect();
    let bus_range = crate::pci_cfg::read8(root, 0x19).and_then(|secondary| {
        crate::pci_cfg::read8(root, 0x1a)
            .filter(|subordinate| secondary != 0 && secondary <= *subordinate)
            .map(|subordinate| (secondary, subordinate))
    });
    let subtree = crate::pcie_recovery::recovery_subtree(
        source_id_to_addr(segment, source_id),
        segment,
        bus_range,
        &enumerated,
        &crate::pcie_recovery::registered_callback_addrs(),
    );
    let (severity, state) = if fatal {
        (PciErrSeverity::Fatal, PciChannelState::Frozen)
    } else {
        (PciErrSeverity::NonFatal, PciChannelState::Normal)
    };
    // SAFETY: cfg_phys is the mapped ECAM window aer_isr validated.
    let pcie_off = unsafe { crate::hotplug::find_pcie_cap_offset(cfg_phys) };
    let source_addr = source_id_to_addr(segment, source_id);
    let outcome = do_recovery(&subtree, severity, state, &mut || {
        // Fatal: FLR the source function first (#1850) — the
        // reset arm `do_recovery_with_flr` modelled but no
        // production path drove. The cap is claimed for the
        // source through the registry authority, no new ungated
        // mint. FLR unsupported/failed falls through to the
        // link retrain below.
        if fatal {
            let devices = crate::devices();
            if let Some(source) = devices.iter().find(|d| d.addr == source_addr) {
                let authority = crate::registry::bootstrap_registry_authority();
                if let Ok((_, cap)) = crate::registry::claim_device_cap(&authority, source_addr) {
                    let read_cap = cap.derive::<narf_capabilities::Read>();
                    let flr_supported = read_cap
                        .ok()
                        .and_then(|rc| crate::pci_express::read_status(&rc, source).ok())
                        .is_some_and(|s| s.flr_supported());
                    if aer_reset_arm(fatal, flr_supported) == AerResetArm::Flr
                        && crate::pci_express::function_level_reset(&cap, source).is_ok()
                    {
                        AER_FLR_RESET_COUNT.fetch_add(1, Ordering::Relaxed);
                        return ResetResult::Recovered;
                    }
                }
            }
        }
        let Some(off) = pcie_off else {
            return ResetResult::Failed;
        };
        // SAFETY: root port config page + validated PCIe cap offset.
        let ok = unsafe {
            retrain_link_live(
                cfg_phys,
                u16::from(off),
                &mut || core::hint::spin_loop(),
                10_000,
            )
        };
        if !ok {
            return ResetResult::Failed;
        }
        // Error-triggered downgrade check (#1846): a link
        // that retrained below capability after an error
        // gets one steer-to-max + retrain, the same
        // recovery probe applies — an error must not leave
        // the link silently downgraded until reboot.
        if let Some(down) = crate::pci_link::link_downgrade(root) {
            if down.speed && crate::pci_link::retrain_worthwhile(down, 0) {
                let _ = crate::pci_link::steer_to_max_speed(root);
                crate::pci_link::LINK_RETRAIN_COUNT
                    .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                // SAFETY: as above.
                let up = unsafe {
                    retrain_link_live(
                        cfg_phys,
                        u16::from(off),
                        &mut || core::hint::spin_loop(),
                        10_000,
                    )
                };
                if up && crate::pci_link::link_downgrade(root).is_some_and(|d| !d.any()) {
                    crate::pci_link::LINK_RETRAIN_RECOVERED_COUNT
                        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        ResetResult::Recovered
    });
    match outcome {
        RecoveryOutcome::Recovered => {
            AER_RECOVERY_RECOVERED_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        RecoveryOutcome::NoDriver => {
            AER_RECOVERY_NO_DRIVER_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        RecoveryOutcome::ResetFailed | RecoveryOutcome::Disconnected => {
            AER_RECOVERY_FAILED_COUNT.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod recovery_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_aer_source_id_to_addr() -> TestResult {
        // 00:1f.3 -> bus 0, device 31, function 3.
        let addr = source_id_to_addr(0, (31 << 3) | 3);
        if addr != crate::BusAddr::Pcie(crate::PcieAddr::new(0, 0, 31, 3)) {
            return TestResult::Fail("source id decode mismatch");
        }
        // Segment is carried from the root port, bus from the ID.
        let addr = source_id_to_addr(2, (5 << 8) | (1 << 3));
        if addr != crate::BusAddr::Pcie(crate::PcieAddr::new(2, 5, 1, 0)) {
            return TestResult::Fail("source id segment/bus mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pcie_aer", smoke_aer_source_id_to_addr);

    fn smoke_aer_reset_arm() -> TestResult {
        if aer_reset_arm(true, true) != AerResetArm::Flr
            || aer_reset_arm(true, false) != AerResetArm::Retrain
            || aer_reset_arm(false, true) != AerResetArm::Retrain
            || aer_reset_arm(false, false) != AerResetArm::Retrain
        {
            return TestResult::Fail("AER reset arm: FLR only for fatal + supported");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pcie_aer", smoke_aer_reset_arm);

    fn smoke_aer_error_source_ids() -> TestResult {
        // UE source 01:00.0, CE source 02:1f.3 in one register.
        let raw = (0x02ff_u32 << 16) | 0x0100;
        let ids = decode_error_source_ids(raw);
        if ids.uncorrectable != 0x0100 || ids.correctable != 0x02ff {
            return TestResult::Fail("error source ID halves drift");
        }
        let ue = RootErrorStatus::decode(root_sts::ERR_FATAL_NONFATAL_RECEIVED);
        let ce = RootErrorStatus::decode(root_sts::ERR_COR_RECEIVED);
        if error_source_for(&ue, raw) != 0x0100 || error_source_for(&ce, raw) != 0x02ff {
            return TestResult::Fail("correctable event must name the CE source");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pcie_aer", smoke_aer_error_source_ids);
}
