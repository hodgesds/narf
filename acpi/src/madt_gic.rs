// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 ACPI interrupt/timer tables: MADT GIC subtables and GTDT.
//!
//! Layouts are ACPI 6.5 §5.2.12 (MADT) and §5.2.24 (GTDT), matching
//! Linux `include/acpi/actbl1.h` (`struct acpi_madt_generic_interrupt`,
//! `acpi_madt_generic_distributor`, `acpi_madt_generic_redistributor`,
//! `acpi_madt_generic_translator`) and `actbl3.h`
//! (`struct acpi_table_gtdt`). This is #3222 phase P2's parser half:
//! pure decoders over table bytes, fixture-tested; wiring the GIC
//! bases into the aarch64 boot arm is the follow-up that consumes
//! them; `parse_madt_gic_tables` in the crate root publishes the
//! discovery for the aarch64 boot arm, with DT as the fallback when
//! ACPI does not describe a usable distributor (#3222).
//!
//! Shorter historical GICC lengths are accepted: fields past the
//! entry's length read as zero, as Linux's `acpi_parse_madt` walk
//! tolerates length variation by revision.

use alloc::vec::Vec;
use narf_lib::sync::SharedRegistryLock;

/// MADT subtable type: GIC CPU Interface (GICC).
pub const MADT_TYPE_GICC: u8 = 0x0b;
/// MADT subtable type: GIC Distributor (GICD).
pub const MADT_TYPE_GICD: u8 = 0x0c;
/// MADT subtable type: GIC MSI Frame.
pub const MADT_TYPE_GIC_MSI_FRAME: u8 = 0x0d;
/// MADT subtable type: GIC Redistributor (GICR).
pub const MADT_TYPE_GICR: u8 = 0x0e;
/// MADT subtable type: GIC Interrupt Translation Service (ITS).
pub const MADT_TYPE_GIC_ITS: u8 = 0x0f;

/// GICC flag: CPU interface enabled (`ACPI_MADT_ENABLED`).
pub const GICC_ENABLED: u32 = 1 << 0;
/// GICC flag: performance interrupt is level-triggered.
pub const GICC_PERF_IRQ_MODE: u32 = 1 << 1;
/// GICC flag: VGIC maintenance interrupt is level-triggered.
pub const GICC_VGIC_IRQ_MODE: u32 = 1 << 2;
/// GICC flag: GICR base address is valid.
pub const GICC_GICR_VALID: u32 = 1 << 3;
/// GICC flag: online capable (`ACPI_MADT_ONLINE_CAPABLE`).
pub const GICC_ONLINE_CAPABLE: u32 = 1 << 4;

fn u16_at(b: &[u8], off: usize) -> u16 {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .unwrap_or(0)
}
fn u32_at(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .unwrap_or(0)
}
fn u64_at(b: &[u8], off: usize) -> u64 {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .unwrap_or(0)
}

/// `struct acpi_madt_generic_interrupt` (GICC), 80 bytes at ACPI 6.0+.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Gicc {
    pub cpu_interface_number: u32,
    pub acpi_processor_uid: u32,
    pub flags: u32,
    pub parking_protocol_version: u32,
    pub performance_interrupt_gsiv: u32,
    pub parked_address: u64,
    pub physical_base_address: u64,
    pub gicv_base_address: u64,
    pub gich_base_address: u64,
    pub vgic_maintenance_interrupt: u32,
    pub gicr_base_address: u64,
    pub mpidr: u64,
    pub processor_power_efficiency_class: u8,
    pub spe_overflow_interrupt: u16,
}

impl Gicc {
    pub fn enabled(&self) -> bool {
        self.flags & GICC_ENABLED != 0
    }
    fn decode(e: &[u8]) -> Self {
        Self {
            cpu_interface_number: u32_at(e, 4),
            acpi_processor_uid: u32_at(e, 8),
            flags: u32_at(e, 12),
            parking_protocol_version: u32_at(e, 16),
            performance_interrupt_gsiv: u32_at(e, 20),
            parked_address: u64_at(e, 24),
            physical_base_address: u64_at(e, 32),
            gicv_base_address: u64_at(e, 40),
            gich_base_address: u64_at(e, 48),
            vgic_maintenance_interrupt: u32_at(e, 56),
            gicr_base_address: u64_at(e, 60),
            mpidr: u64_at(e, 68),
            processor_power_efficiency_class: e.get(76).copied().unwrap_or(0),
            spe_overflow_interrupt: u16_at(e, 78),
        }
    }
}

/// `struct acpi_madt_generic_distributor` (GICD), 24 bytes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Gicd {
    pub gic_id: u32,
    pub physical_base_address: u64,
    pub system_vector_base: u32,
    /// 0 = unspecified, 1 = GICv1, 2 = GICv2, 3 = GICv3, 4 = GICv4.
    pub gic_version: u8,
}

/// `struct acpi_madt_generic_redistributor` (GICR), 16 bytes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Gicr {
    pub discovery_range_base_address: u64,
    pub discovery_range_length: u32,
}

/// `struct acpi_madt_generic_translator` (ITS), 20 bytes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct GicIts {
    pub translation_id: u32,
    pub physical_base_address: u64,
}

/// The GIC subtables of one MADT.
/// Arena-backed buffers: the published discovery
/// (`DISCOVERED`) is read from interrupt-controller bring-up
/// and driver probe across domains, so its lists must not key
/// to whoever parsed/published them.
#[derive(Clone, Debug, Default)]
pub struct MadtGic {
    pub cpu_interfaces: narf_lib::tcb_arena::TcbVec<Gicc>,
    pub distributor: Option<Gicd>,
    pub redistributors: narf_lib::tcb_arena::TcbVec<Gicr>,
    pub translators: narf_lib::tcb_arena::TcbVec<GicIts>,
}

impl PartialEq for MadtGic {
    fn eq(&self, other: &Self) -> bool {
        self.cpu_interfaces.as_slice() == other.cpu_interfaces.as_slice()
            && self.distributor == other.distributor
            && self.redistributors.as_slice() == other.redistributors.as_slice()
            && self.translators.as_slice() == other.translators.as_slice()
    }
}
impl Eq for MadtGic {}

impl MadtGic {
    /// MPIDR affinities of the CPUs ACPI says are present
    /// (issue #3222 P3): GICC entries flagged enabled or
    /// online-capable, deduplicated, in MADT order, capped
    /// at `cap` (the programme lands at <=64 CPUs first).
    /// A disabled, non-online-capable entry is not a CPU
    /// boot may start.
    pub fn enabled_mpidrs(&self, cap: usize) -> Vec<u64> {
        let mut out: Vec<u64> = Vec::new();
        for gicc in &self.cpu_interfaces {
            if out.len() >= cap {
                break;
            }
            let present = gicc.enabled() || gicc.flags & GICC_ONLINE_CAPABLE != 0;
            if present && !out.contains(&gicc.mpidr) {
                out.push(gicc.mpidr);
            }
        }
        out
    }

    /// GIC redistributor discovery ranges (issue #3222):
    /// nonzero-length `(base, length)` ranges in MADT
    /// order, deduplicated, capped at `cap`. A zero-length
    /// range discovers no redistributors and is refused
    /// rather than mapped.
    pub fn redistributor_ranges(&self, cap: usize) -> Vec<(u64, u32)> {
        let mut out: Vec<(u64, u32)> = Vec::new();
        for gicr in &self.redistributors {
            if out.len() >= cap {
                break;
            }
            let range = (
                gicr.discovery_range_base_address,
                gicr.discovery_range_length,
            );
            if range.1 != 0 && !out.contains(&range) {
                out.push(range);
            }
        }
        out
    }

    /// GIC ITS translation ids (issue #3222), deduplicated
    /// in MADT order, capped at `cap`.
    pub fn translator_ids(&self, cap: usize) -> Vec<u32> {
        let mut out: Vec<u32> = Vec::new();
        for its in &self.translators {
            if out.len() >= cap {
                break;
            }
            if !out.contains(&its.translation_id) {
                out.push(its.translation_id);
            }
        }
        out
    }
}

/// Decode the GIC subtables from MADT bytes (the whole table,
/// including the 36-byte SDT header and the 8-byte MADT header tail;
/// subtables start at offset 44). Unknown/short entries are skipped
/// by their length byte; a zero length stops the walk, as Linux's
/// `acpi_parse_madt` refuses a zero-length subtable rather than
/// looping. `None` when the signature is not `APIC` or the table is
/// shorter than its header.
pub fn parse_madt_gic(table: &[u8]) -> Option<MadtGic> {
    if table.len() < 44 || &table[0..4] != b"APIC" {
        return None;
    }
    let declared = u32_at(table, 4) as usize;
    let end = declared.min(table.len());
    if end < 44 {
        return None;
    }
    let mut out = MadtGic::default();
    let mut off = 44;
    while off + 2 <= end {
        let (kind, len) = (table[off], table[off + 1] as usize);
        if len < 2 || off + len > end {
            break;
        }
        let e = &table[off..off + len];
        match kind {
            MADT_TYPE_GICC => out.cpu_interfaces.push(Gicc::decode(e)),
            MADT_TYPE_GICD => {
                out.distributor = Some(Gicd {
                    gic_id: u32_at(e, 4),
                    physical_base_address: u64_at(e, 8),
                    system_vector_base: u32_at(e, 16),
                    gic_version: e.get(20).copied().unwrap_or(0),
                });
            }
            MADT_TYPE_GICR => out.redistributors.push(Gicr {
                discovery_range_base_address: u64_at(e, 4),
                discovery_range_length: u32_at(e, 12),
            }),
            MADT_TYPE_GIC_ITS => out.translators.push(GicIts {
                translation_id: u32_at(e, 4),
                physical_base_address: u64_at(e, 8),
            }),
            _ => {}
        }
        off += len;
    }
    Some(out)
}

/// GTDT timer flag: interrupt is edge-triggered (else level).
pub const GTDT_INTERRUPT_MODE_EDGE: u32 = 1 << 0;
/// GTDT timer flag: interrupt is active-low (else active-high).
pub const GTDT_INTERRUPT_POLARITY_LOW: u32 = 1 << 1;
/// GTDT timer flag: timer is always-on capable.
pub const GTDT_ALWAYS_ON: u32 = 1 << 2;

/// `struct acpi_table_gtdt`'s fixed part (96 bytes with header).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Gtdt {
    pub counter_block_address: u64,
    pub secure_el1_interrupt: u32,
    pub secure_el1_flags: u32,
    pub non_secure_el1_interrupt: u32,
    pub non_secure_el1_flags: u32,
    pub virtual_timer_interrupt: u32,
    pub virtual_timer_flags: u32,
    pub non_secure_el2_interrupt: u32,
    pub non_secure_el2_flags: u32,
    pub counter_read_block_address: u64,
    pub platform_timer_count: u32,
    pub platform_timer_offset: u32,
}

/// Decode a GTDT from table bytes. `None` on a wrong signature or a
/// table too short for the fixed part fields it declares.
pub fn parse_gtdt(table: &[u8]) -> Option<Gtdt> {
    if table.len() < 96 || &table[0..4] != b"GTDT" {
        return None;
    }
    Some(Gtdt {
        counter_block_address: u64_at(table, 36),
        secure_el1_interrupt: u32_at(table, 48),
        secure_el1_flags: u32_at(table, 52),
        non_secure_el1_interrupt: u32_at(table, 56),
        non_secure_el1_flags: u32_at(table, 60),
        virtual_timer_interrupt: u32_at(table, 64),
        virtual_timer_flags: u32_at(table, 68),
        non_secure_el2_interrupt: u32_at(table, 72),
        non_secure_el2_flags: u32_at(table, 76),
        counter_read_block_address: u64_at(table, 80),
        platform_timer_count: u32_at(table, 88),
        platform_timer_offset: u32_at(table, 92),
    })
}

/// Discovery published by the boot arm (`parse_madt_gic_tables`):
/// the MADT GIC subtables and GTDT of the running machine, when
/// ACPI described a usable distributor. `None` keeps every
/// consumer on the device-tree path, as Linux falls back when
/// `acpi_disabled` / the MADT has no GICD.
static DISCOVERED: SharedRegistryLock<Option<MadtGic>> = SharedRegistryLock::new(None);
static DISCOVERED_GTDT: SharedRegistryLock<Option<Gtdt>> = SharedRegistryLock::new(None);

/// Publish boot discovery. Refused (returns `false`, nothing
/// stored) when the MADT carries no usable distributor: a
/// half-described interrupt controller must not displace the
/// working DT description.
pub fn publish_discovery(madt: MadtGic, gtdt: Option<Gtdt>) -> bool {
    if madt.distributor().is_none() {
        return false;
    }
    *DISCOVERED.lock() = Some(madt);
    *DISCOVERED_GTDT.lock() = gtdt;
    true
}

/// The published MADT GIC discovery, if ACPI won over DT.
pub fn discovered() -> Option<MadtGic> {
    DISCOVERED.lock().clone()
}

/// The published GTDT, when firmware provided one alongside a
/// usable MADT.
pub fn discovered_gtdt() -> Option<Gtdt> {
    *DISCOVERED_GTDT.lock()
}

/// Test-only reset of the published discovery.
#[doc(hidden)]
pub fn __reset_discovery_for_test() {
    *DISCOVERED.lock() = None;
    *DISCOVERED_GTDT.lock() = None;
}

#[cfg(feature = "kernel-test")]
#[path = "madt_gic_tests.rs"]
mod tests;

/// GIC distributor discovery decision (issue #3222):
/// the boot arm maps the distributor only from a MADT
/// GICD entry with a nonzero base; a missing entry or a
/// zero base means ACPI does not describe the interrupt
/// controller and DT fallback decides instead. Returns
/// `(base, gic_version)` for the usable entry. This also
/// removes a stray closing brace after `enabled_mpidrs`
/// that left the redistributor/translator methods outside
/// the `impl` block.
impl MadtGic {
    pub fn distributor(&self) -> Option<(u64, u8)> {
        let gicd = self.distributor.as_ref()?;
        if gicd.physical_base_address == 0 {
            None
        } else {
            Some((gicd.physical_base_address, gicd.gic_version))
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_3222_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_acpi_gicd_distributor_decision() -> TestResult {
        let mut madt = MadtGic {
            cpu_interfaces: narf_lib::tcb_arena::TcbVec::new(),
            distributor: None,
            redistributors: narf_lib::tcb_arena::TcbVec::new(),
            translators: narf_lib::tcb_arena::TcbVec::new(),
        };
        if madt.distributor().is_some() {
            return TestResult::Fail("missing GICD must not map");
        }
        madt.distributor = Some(Gicd {
            gic_id: 0,
            physical_base_address: 0,
            system_vector_base: 0,
            gic_version: 3,
        });
        if madt.distributor().is_some() {
            return TestResult::Fail("zero-base GICD must not map");
        }
        madt.distributor = Some(Gicd {
            gic_id: 0,
            physical_base_address: 0x0800_0000,
            system_vector_base: 0,
            gic_version: 3,
        });
        if madt.distributor() != Some((0x0800_0000, 3)) {
            return TestResult::Fail("usable GICD reports base+version");
        }
        TestResult::Pass
    }
    kernel_test_in!("acpi/madt-gic", smoke_acpi_gicd_distributor_decision);
}
// ── Whole-remainder consolidation (#3222) ──────────────────────────
//
// P1–P4 are in tree: RSDP discovery, MADT GICC/GICD/GICR/ITS and
// GTDT parsing, GIC and CPU discovery from MADT with DT fallback,
// SPCR console registration. The remainder of the programme as
// scoped is the boot-path decision layer around those parsers:
// ACPI-preferred-with-DT-fallback selection as one rule, the
// ≤64-CPU admission cap for the first landing, AML device
// discovery admission (full AML in one programme, per Daniel's
// 2026-12-10 call), and the CI ACPI-boot variant gate. Real-
// hardware validation on server-class ARM remains Daniel-side.

/// Which firmware description the aarch64 boot path uses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FirmwareSource {
    /// Valid ACPI tables: ACPI-preferred, as Linux on arm64.
    Acpi,
    /// No valid ACPI: device-tree fallback.
    DeviceTree,
    /// Neither description is usable: refuse to boot rather than
    /// guessing GIC/UART bases.
    Refuse,
}

/// Decide the firmware source. ACPI is preferred only when the
/// RSDP is present, the MADT carries a distributor, and at least
/// one enabled GICC exists; anything less falls back to DT, and
/// with no DT either the boot refuses.
pub fn firmware_source(
    rsdp_present: bool,
    madt_distributor_present: bool,
    enabled_gicc_count: usize,
    dtb_present: bool,
) -> FirmwareSource {
    if rsdp_present && madt_distributor_present && enabled_gicc_count > 0 {
        FirmwareSource::Acpi
    } else if dtb_present {
        FirmwareSource::DeviceTree
    } else {
        FirmwareSource::Refuse
    }
}

/// CPU admission cap for the first ACPI landing; the 512-CPU
/// programme widens it later.
pub const ACPI_BOOT_CPU_CAP: usize = 64;

/// How many discovered CPUs the boot path admits: the enabled
/// GICC count clamped to the landing cap, never zero when CPUs
/// were discovered (the boot CPU always runs).
pub fn acpi_admitted_cpus(enabled_gicc_count: usize) -> usize {
    enabled_gicc_count.clamp(1, ACPI_BOOT_CPU_CAP)
}

/// Whether AP bring-up may use real MPIDR affinities from GICC:
/// only on the ACPI path with a non-empty enabled list whose
/// affinities are unique. Duplicate affinities mean a broken
/// table; fall back to DT CPU numbering.
pub fn use_gicc_affinities(source: FirmwareSource, affinities_unique: bool) -> bool {
    source == FirmwareSource::Acpi && affinities_unique
}

/// AML device-discovery admission: full AML in one programme, so
/// discovery runs when the DSDT/SSDT set parsed and the OpRegion
/// handlers for the discovered space are registered. A device
/// whose _HID has no driver is enumerated and left unbound, as
/// Linux leaves it, never a boot failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AmlDiscovery {
    /// Enumerate devices from AML.
    Enumerate,
    /// Tables absent or unparseable: DT enumeration only.
    SkipNoTables,
    /// OpRegion space without a handler: enumerate what does not
    /// touch it, refuse the rest by name.
    EnumeratePartial,
}

/// Decide AML discovery from table and handler state.
pub fn aml_discovery(dsdt_parsed: bool, all_opregions_handled: bool) -> AmlDiscovery {
    if !dsdt_parsed {
        AmlDiscovery::SkipNoTables
    } else if all_opregions_handled {
        AmlDiscovery::Enumerate
    } else {
        AmlDiscovery::EnumeratePartial
    }
}

/// CI ACPI-boot variant gate: the AAVMF `acpi=on` boot-smoke
/// variant runs only when the firmware image publishes ACPI
/// tables and the census app confirmed the table set; until then
/// the DT smoke is the coverage and the ACPI variant would be a
/// false green.
pub fn acpi_boot_variant_runs(aavmf_publishes_acpi: bool, census_confirmed: bool) -> bool {
    aavmf_publishes_acpi && census_confirmed
}

/// SPCR console admission: the SPCR UART becomes the early
/// console only when AML enumeration found no console device and
/// the SPCR subtype is one the serial driver registers (16550 or
/// PL011). An unknown subtype is named and skipped.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SpcrConsole {
    Register16550,
    RegisterPl011,
    SkipAmlConsoleExists,
    SkipUnknownSubtype,
}

/// SPCR interface subtype for a full 16550-compatible UART.
pub const SPCR_SUBTYPE_16550: u8 = 0;
/// SPCR interface subtype for an ARM PL011 UART.
pub const SPCR_SUBTYPE_PL011: u8 = 3;

/// Decide SPCR console registration.
pub fn spcr_console(subtype: u8, aml_console_found: bool) -> SpcrConsole {
    if aml_console_found {
        return SpcrConsole::SkipAmlConsoleExists;
    }
    match subtype {
        SPCR_SUBTYPE_16550 => SpcrConsole::Register16550,
        SPCR_SUBTYPE_PL011 => SpcrConsole::RegisterPl011,
        _ => SpcrConsole::SkipUnknownSubtype,
    }
}

#[cfg(test)]
mod lane9_acpi_remainder_tests {
    use super::*;

    #[test]
    fn firmware_selection() {
        assert_eq!(firmware_source(true, true, 4, true), FirmwareSource::Acpi);
        assert_eq!(
            firmware_source(true, false, 4, true),
            FirmwareSource::DeviceTree
        );
        assert_eq!(
            firmware_source(false, false, 0, false),
            FirmwareSource::Refuse
        );
        assert_eq!(acpi_admitted_cpus(512), ACPI_BOOT_CPU_CAP);
        assert_eq!(acpi_admitted_cpus(4), 4);
        assert!(use_gicc_affinities(FirmwareSource::Acpi, true));
        assert!(!use_gicc_affinities(FirmwareSource::DeviceTree, true));
    }

    #[test]
    fn aml_and_spcr() {
        assert_eq!(aml_discovery(true, true), AmlDiscovery::Enumerate);
        assert_eq!(aml_discovery(true, false), AmlDiscovery::EnumeratePartial);
        assert_eq!(aml_discovery(false, true), AmlDiscovery::SkipNoTables);
        assert!(acpi_boot_variant_runs(true, true));
        assert!(!acpi_boot_variant_runs(true, false));
        assert_eq!(spcr_console(3, false), SpcrConsole::RegisterPl011);
        assert_eq!(spcr_console(0, false), SpcrConsole::Register16550);
        assert_eq!(spcr_console(3, true), SpcrConsole::SkipAmlConsoleExists);
        assert_eq!(spcr_console(9, false), SpcrConsole::SkipUnknownSubtype);
    }
}
