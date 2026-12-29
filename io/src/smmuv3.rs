// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Arm SMMUv3 stage-2 backend (`IommuHw`), slice 1 (#4016).
//!
//! Linux: `drivers/iommu/arm/arm-smmu-v3/arm-smmu-v3.c` (register/STE/
//! CMDQ encodings), `drivers/iommu/io-pgtable-arm.c` (stage-2
//! descriptors, via [`PageTableFormat::ArmS2`]), and the DT bindings
//! `arm,smmu-v3` + PCI `iommu-map` (RID → StreamID).
//!
//! Scope, stated plainly (#4016):
//!   * One unit, discovered from Devicetree by `narf_bus`
//!     ([`register_dt_unit`]) or ACPI IORT ([`register_iort_unit`],
//!     ID mappings become the RID -> StreamID ranges).
//!   * Linear stream table for SID width ≤ 16; wider SID spaces get
//!     a 2-level table (SPLIT=10, L2 tables allocated on first attach
//!     in their range, covered width capped at 27 bits — streams
//!     past the cap abort via GBPA). Every STE starts valid+abort,
//!     so an unattached stream faults instead of bypassing.
//!   * Stage-2 attach path; stage-1 STE/CD encodings are implemented
//!     as fixture-verified pure functions ([`ste_words_s1`],
//!     [`cd_words`]) for the nested/SVA consumer, not yet an attach
//!     path. No PRI/ATS; event queue drained by `smmuv3_event`.
//!   * An attached stream reaches the page of the interrupt doorbell and the
//!     memory that the IORT reserves for it, 1:1 ([`direct_mappings_of`]).
//!   * CMDQ invalidation with `CMD_SYNC` completion polling, the
//!     [`IommuHw::flush_iotlb`] contract.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{compiler_fence, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::iommu::{Bdf, DirectMapping, IommuHw, IommuPerms, PageTableFormat};
use crate::IoError;

// Register offsets (Linux arm-smmu-v3.h).
const IDR0: u64 = 0x00;
const IDR1: u64 = 0x04;
const IDR5: u64 = 0x14;
const CR0: u64 = 0x20;
const CR0ACK: u64 = 0x24;
const CR1: u64 = 0x28;
const CR2: u64 = 0x2C;
const GBPA: u64 = 0x44;
const IRQ_CTRL: u64 = 0x50;
const GERROR: u64 = 0x60;
const GERRORN: u64 = 0x64;
const STRTAB_BASE: u64 = 0x80;
const STRTAB_BASE_CFG: u64 = 0x88;
const CMDQ_BASE: u64 = 0x90;
const CMDQ_PROD: u64 = 0x98;
const CMDQ_CONS: u64 = 0x9C;

const IDR0_S2P: u32 = 1 << 0;
const IDR0_TTF_SHIFT: u32 = 2;
const IDR0_COHACC: u32 = 1 << 4;
const IDR5_GRAN4K: u32 = 1 << 4;
const CR0_SMMUEN: u32 = 1 << 0;
const CR0_CMDQEN: u32 = 1 << 3;
const GBPA_UPDATE: u32 = 1 << 31;
const GBPA_ABORT: u32 = 1 << 20;
const GERROR_CMDQ_ERR: u32 = 1 << 0;

// STE dword 0/2/3 fields (Linux STRTAB_STE_*).
const STE_0_V: u64 = 1 << 0;
const STE_0_CFG_ABORT: u64 = 0 << 1;
const STE_0_CFG_S2_TRANS: u64 = 6 << 1;
const STE_1_SHCFG_INCOMING: u64 = 1 << 44;
const STE_2_S2AA64: u64 = 1 << 51;
const STE_2_S2PTW: u64 = 1 << 54;
const STE_2_S2R: u64 = 1 << 58;
const STE_3_S2TTB_MASK: u64 = 0x000F_FFFF_FFFF_FFF0;
/// VTCR inside STE dword 2 bits 50:32: T0SZ=16 (48-bit IPA),
/// SL0=2 (start level 0 of 4), IRGN0/ORGN0=1 (WB RA/WA), SH0=3
/// (inner-shareable), TG0=0 (4 KiB), PS=5 (48-bit PA).
const STE_2_VTCR: u64 = (16 | (2 << 6) | (1 << 8) | (1 << 10) | (3 << 12) | (5 << 16)) << 32;

// CMDQ opcodes (Linux CMDQ_OP_*).
const CMDQ_OP_CFGI_STE: u64 = 0x03;
const CMDQ_OP_TLBI_S12_VMALL: u64 = 0x28;
const CMDQ_OP_TLBI_S2_IPA: u64 = 0x2A;
const CMDQ_OP_TLBI_NSNH_ALL: u64 = 0x30;
const CMDQ_OP_CMD_SYNC: u64 = 0x46;
const CMDQ_SYNC_CS_SEV: u64 = 2 << 12;

// 2-level stream table (Linux STRTAB_BASE_CFG_* / STRTAB_L1_DESC_*):
// LOG2SIZE bits 5:0, SPLIT bits 10:6, FMT bits 17:16 (1 = 2-level).
// L1 descriptor: V bit 0, SPAN bits 5:1 (= SPLIT+1, so the L2 table
// holds 2^(SPAN-1) STEs), L2Ptr bits 51:6.
const STRTAB_SPLIT: u32 = 10;
const STRTAB_MAX_LOG2: u32 = 27;
const L1_DESC_V: u64 = 1 << 0;
const L1_DESC_SPAN_SHIFT: u64 = 1;
const L1_DESC_L2PTR_MASK: u64 = 0x000F_FFFF_FFFF_FFC0;

// Stage-1 STE fields (Linux STRTAB_STE_0/1_*): CFG S1_TRANS = 5,
// S1ContextPtr bits 51:6, S1CDMax bits 63:59; S1DSS bits 1:0
// (2 = no-SSID transactions use CD 0), S1CIR/COR bits 3:2/5:4
// (1 = WB RA/WA), S1CSH bits 7:6 (3 = inner-shareable),
// S1STALLD bit 27.
const STE_0_CFG_S1_TRANS: u64 = 5 << 1;
const STE_0_S1CTXPTR_MASK: u64 = 0x000F_FFFF_FFFF_FFC0;
const STE_1_S1DSS_CD0: u64 = 2;
const STE_1_S1C_WBRA_ISH: u64 = 1 | (1 << 2) | (1 << 4) | (3 << 6);
const STE_1_S1STALLD: u64 = 1 << 27;

/// One unit's register block. [`MmioRegs`] on hardware; tests supply a
/// register model.
pub trait SmmuRegs: Send + Sync {
    fn read32(&self, off: u64) -> u32;
    fn write32(&self, off: u64, val: u32);
    fn write64(&self, off: u64, val: u64);
}

/// `ioremap`ped SMMUv3 register block (two pages: page 0 control,
/// page 1 queue producer/consumer mirrors).
#[derive(Debug)]
pub struct MmioRegs {
    va: u64,
}

impl MmioRegs {
    /// # Safety
    /// `phys` must be an SMMUv3 register block reported by firmware.
    pub unsafe fn map(phys: u64) -> Option<Self> {
        if phys == 0 || phys & 0xFFF != 0 {
            return None;
        }
        // SAFETY: caller contract — firmware-reported device MMIO.
        let m = unsafe {
            narf_memory::ioremap::ioremap(phys, 0x1_0000, narf_memory::ioremap::MmioAttrs::Device)
        }
        .ok()?;
        narf_memory::iomem::note_fixed(phys, m.len, "arm-smmu-v3");
        Some(Self { va: m.va() })
    }
}

impl SmmuRegs for MmioRegs {
    fn read32(&self, off: u64) -> u32 {
        compiler_fence(Ordering::SeqCst);
        // SAFETY: `off` is a register offset inside the mapped block.
        let v = unsafe { core::ptr::read_volatile((self.va + off) as *const u32) };
        compiler_fence(Ordering::SeqCst);
        v
    }
    fn write32(&self, off: u64, val: u32) {
        compiler_fence(Ordering::SeqCst);
        // SAFETY: as `read32`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) };
        compiler_fence(Ordering::SeqCst);
    }
    fn write64(&self, off: u64, val: u64) {
        compiler_fence(Ordering::SeqCst);
        // SAFETY: as `read32`; 64-bit registers are 8-byte aligned.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u64, val) };
        compiler_fence(Ordering::SeqCst);
    }
}

/// A Devicetree-discovered unit, registered by `narf_bus`.
#[derive(Copy, Clone, Debug)]
pub struct DtUnit {
    pub reg_base: u64,
    pub reg_size: u64,
}

static DT_UNIT: IrqSafeSpinLock<Option<DtUnit>> = IrqSafeSpinLock::new(None);
/// Every unit firmware described (DT + IORT), deduplicated by base.
/// The backend drives the first; fail-closed blocking programs all
/// of them, so a second unit's streams cannot bypass in `Blocked`.
static ALL_UNITS: IrqSafeSpinLock<Vec<DtUnit>> = IrqSafeSpinLock::new(Vec::new());
/// PCI `iommu-map` ranges: `(rid_base, sid_base, length, rid_mask)`.
static SID_RANGES: IrqSafeSpinLock<TcbVec<(u32, u32, u32, u32)>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// Memory that firmware keeps the streams `[first, first + count)` of the unit
/// using, as `(first, count, mapping)`.
type StreamMapping = (u32, u32, DirectMapping);
static RESERVED_MEMORY: IrqSafeSpinLock<TcbVec<StreamMapping>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// Register the DT-discovered unit (first one wins; multi-unit is a
/// remainder, as on the AMD-Vi/VT-d paths).
pub fn register_dt_unit(unit: DtUnit) {
    {
        let mut all = ALL_UNITS.lock();
        if !all.iter().any(|u| u.reg_base == unit.reg_base) {
            all.push(unit);
        }
    }
    let mut slot = DT_UNIT.lock();
    if slot.is_none() {
        *slot = Some(unit);
    }
}

/// Whether firmware described any SMMUv3 unit.
pub fn has_units() -> bool {
    !ALL_UNITS.lock().is_empty() || dt_unit().is_some()
}

/// Fail-closed hardware blocking for every described unit: point
/// each stream table at a zeroed page (one invalid STE, which
/// aborts), set GBPA abort for unmatched streams, and enable the
/// SMMU. Works without stage-2 support — aborting needs no
/// translation format. The live backend, if up, already aborts
/// unattached streams and is left alone.
pub fn block_all() -> Result<(), EnableError> {
    if active().is_some() {
        return Ok(());
    }
    let units = ALL_UNITS.lock().clone();
    if units.is_empty() {
        return Err(EnableError::NoDtUnit);
    }
    // One shared zeroed page: LOG2SIZE=0 linear table, STE invalid.
    let strtab = alloc_zeroed(0)?;
    let mut result = Ok(());
    for unit in &units {
        // SAFETY: `reg_base` is a firmware-described SMMUv3 node.
        let Some(regs) = (unsafe { MmioRegs::map(unit.reg_base) }) else {
            result = Err(EnableError::MapFailed);
            continue;
        };
        regs.write32(CR0, 0);
        let mut spins = 0u32;
        while regs.read32(CR0ACK) & CR0_SMMUEN != 0 {
            spins += 1;
            if spins > 1_000_000 {
                break;
            }
            core::hint::spin_loop();
        }
        regs.write32(IRQ_CTRL, 0);
        regs.write32(GBPA, GBPA_UPDATE | GBPA_ABORT);
        regs.write64(STRTAB_BASE, strtab & 0x000F_FFFF_FFFF_FFC0);
        regs.write64(STRTAB_BASE_CFG, 0);
        regs.write32(CR0, CR0_SMMUEN);
        spins = 0;
        while regs.read32(CR0ACK) & CR0_SMMUEN == 0 {
            spins += 1;
            if spins > 1_000_000 {
                result = Err(EnableError::Timeout);
                break;
            }
            core::hint::spin_loop();
        }
    }
    result
}

pub fn dt_unit() -> Option<DtUnit> {
    *DT_UNIT.lock()
}

/// Register one PCI `iommu-map` tuple. Exact duplicates are dropped
/// (discovery may run more than once); on overlap the first range
/// registered wins, as in Linux's `iommu-map` list walk.
pub fn register_iommu_map(rid_base: u32, sid_base: u32, length: u32, rid_mask: u32) {
    if length != 0 {
        let mut ranges = SID_RANGES.lock();
        let entry = (rid_base, sid_base, length, rid_mask);
        if !ranges.contains(&entry) {
            ranges.push(entry);
        }
    }
}

/// Register an ACPI IORT-discovered unit plus its ID mappings
/// (`(input_base, id_count, output_base)` triples already filtered
/// to this SMMU's node identifier by the caller). First unit wins,
/// as with DT: a second unit's mappings are not registered into the
/// first unit's ranges (they name streams on other hardware).
/// Mappings join the same SID ranges DT `iommu-map` feeds, so
/// `sid_for` is discovery-source agnostic.
pub fn register_iort_unit(base: u64, mappings: &[(u32, u32, u32)]) {
    if base == 0 {
        return;
    }
    match dt_unit() {
        Some(unit) if unit.reg_base != base => return,
        Some(_) => {}
        None => register_dt_unit(DtUnit {
            reg_base: base,
            reg_size: 0x1_0000,
        }),
    }
    for &(input_base, id_count, output_base) in mappings {
        register_iommu_map(input_base, output_base, id_count, 0xFFFF);
    }
}

/// IORT ID mappings that target the SMMU node at offset `node`, as
/// `(input_base, id_count, output_base)` triples for
/// [`register_iort_unit`]. The single-mapping flag (ACPI IORT
/// §2.1.5) means `input_base` alone maps to `output_base`, whatever
/// `id_count` says. Mappings to other nodes (an ITS group, another
/// SMMU) are not this unit's streams and are dropped.
///
/// Some firmware gives the number of IDs where the table wants one less, so a
/// range that ends where another begins is one shorter (Linux `iort_id_map`).
fn iort_mappings_for(node: u32, mappings: &[narf_acpi::IortIdMapping]) -> Vec<(u32, u32, u32)> {
    const IORT_SINGLE_MAPPING: u32 = 1;
    mappings
        .iter()
        .filter(|m| m.output_ref == node && m.id_count != 0)
        .map(|m| {
            let last = m.input_base.saturating_add(m.id_count - 1);
            let runs_over = m.id_count > 1
                && mappings
                    .iter()
                    .any(|next| next.output_ref == node && next.input_base == last);
            let count = if m.flags & IORT_SINGLE_MAPPING != 0 {
                1
            } else {
                m.id_count - u32::from(runs_over)
            };
            (m.input_base, count, m.output_base)
        })
        .collect()
}

/// The reserved memory ranges of the SMMU node at offset `node`
/// (`iort_get_rmrs`), in whole pages.
fn iort_reserved_for(node: u32, ranges: &[narf_acpi::IortRmr]) -> Vec<StreamMapping> {
    /// `ACPI_IORT_RMR_ATTR_DEVICE_GRE`, the last of the device types.
    const LAST_DEVICE_TYPE: u32 = 3;
    ranges
        .iter()
        .filter(|range| range.smmu == node)
        .filter_map(|range| {
            let end = range.base.checked_add(range.len)?;
            let registers = (range.flags >> 2) & 0xFF <= LAST_DEVICE_TYPE;
            let mapping = DirectMapping {
                start: range.base & !0xFFF,
                end: end.checked_next_multiple_of(0x1000)?,
                perms: if registers {
                    IommuPerms::READ_WRITE | IommuPerms::MMIO
                } else {
                    IommuPerms::READ_WRITE
                },
            };
            Some((range.sid_base, range.sid_count, mapping))
        })
        .collect()
}

/// What a requester with the stream `sid` has to reach at its physical address
/// (Linux `arm_smmu_get_resv_regions`): `msi`, the page of the interrupt
/// doorbell, because the SMMU translates interrupt messages like any other
/// write, and the memory that firmware reserved for the stream.
fn direct_mappings_of(
    sid: u32,
    msi: Option<DirectMapping>,
    reserved: &[StreamMapping],
) -> Vec<DirectMapping> {
    let mut mappings: Vec<DirectMapping> = msi.into_iter().collect();
    mappings.extend(
        reserved
            .iter()
            .filter(|(first, count, _)| sid.checked_sub(*first).is_some_and(|at| at < *count))
            .map(|(_, _, mapping)| *mapping),
    );
    mappings
}

/// Register the ACPI IORT SMMUv3 unit `narf_acpi` parsed at boot
/// (Linux `iort_init_platform_devices` / `arm_smmu_v3` ACPI probe):
/// the first SMMUv3 node plus the root-complex / named-component ID
/// mappings that target it. Without this an ACPI aarch64 boot never
/// registers a unit, `iommu::init` finds no backend, and DMA stays
/// untranslated even though firmware described the SMMU. A
/// DT-registered unit wins (the two descriptions name the same
/// hardware on dual-description firmware; mixing their ranges could
/// alias streams). Returns `true` when a unit is registered after
/// the call. Multi-unit remains a remainder: later units' mappings
/// are not registered, so their requesters fail attach closed
/// instead of translating through the wrong unit.
pub fn register_iort_from_acpi() -> bool {
    if dt_unit().is_some() {
        return true;
    }
    if !narf_acpi::is_iort_known() {
        return false;
    }
    let mut smmus = [narf_acpi::IortSmmuv3::default(); narf_acpi::MAX_IORT_SMMUS];
    let n_smmus = narf_acpi::copy_iort_smmuv3(&mut smmus);
    for u in &smmus[..n_smmus] {
        if u.base != 0 {
            // Record every unit for fail-closed blocking; the
            // backend still drives only the first (below).
            let mut all = ALL_UNITS.lock();
            if !all.iter().any(|x| x.reg_base == u.base) {
                all.push(DtUnit {
                    reg_base: u.base,
                    reg_size: 0x1_0000,
                });
            }
        }
    }
    let Some(unit) = smmus[..n_smmus].iter().find(|u| u.base != 0) else {
        return false;
    };
    let mut mappings = [narf_acpi::IortIdMapping::default(); narf_acpi::MAX_IORT_ID_MAPPINGS];
    let n_mappings = narf_acpi::copy_iort_id_mappings(&mut mappings);
    let ranges = iort_mappings_for(unit.node, &mappings[..n_mappings]);
    let mut rmrs = [narf_acpi::IortRmr::default(); narf_acpi::MAX_IORT_RMRS];
    let n_rmrs = narf_acpi::copy_iort_rmrs(&mut rmrs);
    let reserved = iort_reserved_for(unit.node, &rmrs[..n_rmrs]);
    RESERVED_MEMORY.lock().extend(reserved);
    register_iort_unit(unit.base, &ranges);
    dt_unit().is_some()
}

/// StreamID for a requester, from the firmware ranges alone: DT
/// `iommu-map`, ACPI IORT ID mappings, or an explicit platform
/// registration (`bus::dma::configure_platform`). `None` when no
/// range covers the RID — the caller must refuse attach rather
/// than guess SID == RID: a guessed stream can alias another
/// device's STE (attaching over its domain) or abort a stream
/// firmware never assigned to this requester. Linux likewise only
/// attaches devices firmware described (`iommu_fwspec` from
/// `of_iommu_configure` / `iort_iommu_configure`).
pub fn sid_for(bdf: Bdf) -> Option<u32> {
    sid_in_ranges(&SID_RANGES.lock(), u32::from(bdf.raw()))
}

fn sid_in_ranges(ranges: &[(u32, u32, u32, u32)], rid: u32) -> Option<u32> {
    for (rid_base, sid_base, length, mask) in ranges {
        let masked = rid & mask;
        if masked >= *rid_base && masked - rid_base < *length {
            return sid_base.checked_add(masked - rid_base);
        }
    }
    None
}

/// Why [`boot_enable`] gave up.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EnableError {
    NoDtUnit,
    MapFailed,
    /// IDR0.S2P clear, no 4 KiB granule, or no AArch64 translation
    /// table format: stage-2 translation is unavailable.
    NoStage2,
    /// SID width beyond the 2-level table's covered cap.
    SidTooWide(u8),
    NoMemory,
    /// CR0ACK never reflected the enable, or the CMDQ errored.
    Timeout,
}

static ACTIVE: IrqSafeSpinLock<Option<&'static Smmuv3>> = IrqSafeSpinLock::new(None);

/// Bring the DT-registered unit up and leak the backend.
pub fn boot_enable() -> Result<&'static Smmuv3, EnableError> {
    let mut active = ACTIVE.lock();
    if let Some(hw) = *active {
        return Ok(hw);
    }
    let unit = dt_unit().ok_or(EnableError::NoDtUnit)?;
    // SAFETY: `reg_base` is the DT `reg` of an `arm,smmu-v3` node.
    let regs = unsafe { MmioRegs::map(unit.reg_base) }.ok_or(EnableError::MapFailed)?;
    let hw: &'static Smmuv3 = Box::leak(Box::new(bring_up(Box::new(regs))?));
    *active = Some(hw);
    Ok(hw)
}

/// The live backend, once [`boot_enable`] succeeded.
pub fn active() -> Option<&'static Smmuv3> {
    *ACTIVE.lock()
}

fn alloc_zeroed(order: u8) -> Result<u64, EnableError> {
    let frame = narf_memory::alloc_pages_on(0, order).map_err(|_| EnableError::NoMemory)?;
    narf_memory::vmstat::count_secondary_tables(frame.start_address(), 1 << order, true);
    let phys = frame.start_address().raw();
    let ptr = narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>();
    // SAFETY: freshly allocated, exclusively owned frames.
    unsafe { core::ptr::write_bytes(ptr, 0, 4096usize << order) };
    Ok(phys)
}

fn bring_up(regs: Box<dyn SmmuRegs>) -> Result<Smmuv3, EnableError> {
    let idr0 = regs.read32(IDR0);
    let idr1 = regs.read32(IDR1);
    let idr5 = regs.read32(IDR5);
    let ttf = (idr0 >> IDR0_TTF_SHIFT) & 0x3;
    if idr0 & IDR0_S2P == 0 || idr5 & IDR5_GRAN4K == 0 || ttf < 2 {
        return Err(EnableError::NoStage2);
    }
    let sid_width = (idr1 & 0x3F) as u8;
    // Linear up to 16 SID bits (4 MiB table); wider spaces use a
    // 2-level table capped at STRTAB_MAX_LOG2 covered bits (streams
    // past the cap abort via GBPA, attach refuses them).
    let two_level = sid_width > 16;
    let strtab_log2 = u32::from(sid_width.max(1)).min(STRTAB_MAX_LOG2);
    let (strtab_phys, l2_tables) = if two_level {
        let l1_entries = 1u64 << (strtab_log2 - STRTAB_SPLIT);
        let order = ((l1_entries * 8).div_ceil(4096)).trailing_zeros() as u8;
        // L1 descriptors start invalid: an unallocated L2 range
        // aborts, exactly like an abort STE.
        let mut l2 = TcbVec::new();
        l2.resize(l1_entries as usize, 0);
        (alloc_zeroed(order)?, l2)
    } else {
        let strtab_bytes = 64u64 << strtab_log2;
        let order = (strtab_bytes.div_ceil(4096)).trailing_zeros() as u8;
        let phys = alloc_zeroed(order)?;
        // Every STE valid+abort until attached: no bypass window.
        for i in 0..(1u64 << strtab_log2) {
            write_ste_word(phys, i as u32, 0, STE_0_V | STE_0_CFG_ABORT);
        }
        (phys, TcbVec::new())
    };
    // CMDQ: 2^min(IDR1.CMDQS, 10) entries of 16 bytes.
    let cmdqs = ((idr1 >> 21) & 0x1F).min(10);
    let cmdq_log2 = cmdqs.max(4);
    let cmdq_phys = alloc_zeroed(((16u64 << cmdq_log2).div_ceil(4096)).trailing_zeros() as u8)?;

    let hw = Smmuv3 {
        regs,
        strtab_phys,
        strtab_log2,
        two_level,
        l2_tables: IrqSafeSpinLock::new(l2_tables),
        cmdq_phys,
        cmdq_log2,
        prod: IrqSafeSpinLock::new(0),
        owners: IrqSafeSpinLock::new(SidOwners::default()),
        coherent: idr0 & IDR0_COHACC != 0,
        oas_bits: match idr5 & 0x7 {
            0 => 32,
            1 => 36,
            2 => 40,
            3 => 42,
            4 => 44,
            5 => 48,
            _ => 52,
        },
    };

    // Quiesce first: translation and queues off while tables move.
    hw.regs.write32(CR0, 0);
    if !hw.wait_cr0ack(0) {
        return Err(EnableError::Timeout);
    }
    hw.regs.write32(IRQ_CTRL, 0);
    // CR1: queue + table accesses inner-shareable WB (IC/OC=1, SH=3
    // in each of the queue/table field groups).
    hw.regs.write32(
        CR1,
        0b01 | (0b01 << 2) | (0b11 << 4) | (0b01 << 6) | (0b01 << 8) | (0b11 << 10),
    );
    hw.regs.write32(CR2, 0);
    // Unmatched streams abort (GBPA), never bypass.
    hw.regs.write32(GBPA, GBPA_UPDATE | GBPA_ABORT);
    hw.regs
        .write64(STRTAB_BASE, strtab_phys & 0x000F_FFFF_FFFF_FFC0);
    // FMT=0 linear / FMT=1 2-level, LOG2SIZE = covered SID width,
    // SPLIT = L2 index width in 2-level mode.
    let cfg = u64::from(strtab_log2)
        | if two_level {
            (u64::from(STRTAB_SPLIT) << 6) | (1 << 16)
        } else {
            0
        };
    hw.regs.write64(STRTAB_BASE_CFG, cfg);
    hw.regs.write64(
        CMDQ_BASE,
        (cmdq_phys & 0x000F_FFFF_FFFF_FFE0) | u64::from(cmdq_log2),
    );
    hw.regs.write32(CMDQ_PROD, 0);
    hw.regs.write32(CMDQ_CONS, 0);
    let gerror = hw.regs.read32(GERROR);
    hw.regs.write32(GERRORN, gerror);
    hw.regs.write32(CR0, CR0_CMDQEN | CR0_SMMUEN);
    if !hw.wait_cr0ack(CR0_CMDQEN | CR0_SMMUEN) {
        return Err(EnableError::Timeout);
    }
    // Drop any cached configuration/translations firmware left.
    hw.cmdq_submit(&[(CMDQ_OP_TLBI_NSNH_ALL, 0)])?;
    Ok(hw)
}

fn ste_ptr(strtab_phys: u64, sid: u32) -> *mut u64 {
    narf_memory::PhysAddr::new(strtab_phys + u64::from(sid) * 64).kernel_mut_ptr::<u64>()
}

fn write_ste_word(strtab_phys: u64, sid: u32, word: usize, val: u64) {
    // SAFETY: `sid` is bounds-checked by callers against the table size;
    // the table is RAM reached through the direct map.
    unsafe { core::ptr::write_volatile(ste_ptr(strtab_phys, sid).add(word), val) };
}

/// The SMMUv3 backend. `Debug` is manual: the register block is a
/// trait object.
pub struct Smmuv3 {
    regs: Box<dyn SmmuRegs>,
    strtab_phys: u64,
    strtab_log2: u32,
    two_level: bool,
    /// L2 table phys per L1 index (2-level only; 0 = unallocated).
    l2_tables: IrqSafeSpinLock<TcbVec<u64>>,
    cmdq_phys: u64,
    cmdq_log2: u32,
    prod: IrqSafeSpinLock<u32>,
    coherent: bool,
    oas_bits: u8,
    /// Live STE owners, refcounted per StreamID (see [`SidOwners`]).
    owners: IrqSafeSpinLock<SidOwners>,
}

/// Which domain each live StreamID's STE points at, refcounted by
/// attached requester. Firmware can map several requesters onto one
/// SID (an `iommu-map-mask` collapsing functions, an IORT
/// single-mapping); the SMMU cannot tell them apart, so they must
/// share one domain — Linux puts them in one IOMMU group. Without
/// this, a second attach overwrote the STE with its own domain
/// (the first device silently translated through the second's
/// table) and either detach aborted the stream for both.
#[derive(Debug, Default)]
struct SidOwners {
    /// `(sid, domain_id, root, attached requesters)`.
    entries: TcbVec<(u32, u16, u64, u32)>,
}

impl SidOwners {
    /// Claim `sid` for `(domain_id, root)`. `Err` when another
    /// domain owns the stream: the STE must not be overwritten.
    fn claim(&mut self, sid: u32, domain_id: u16, root: u64) -> Result<(), IoError> {
        match self.entries.iter_mut().find(|e| e.0 == sid) {
            Some(entry) if entry.1 == domain_id && entry.2 == root => {
                entry.3 = entry.3.saturating_add(1);
                Ok(())
            }
            Some(_) => Err(IoError::DomainMismatch),
            None => {
                self.entries.push((sid, domain_id, root, 1));
                Ok(())
            }
        }
    }

    /// Undo a [`Self::claim`] whose STE write never reached the
    /// hardware (allocation failure before the write).
    fn unclaim(&mut self, sid: u32, domain_id: u16) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.0 == sid && e.1 == domain_id)
        {
            entry.3 = entry.3.saturating_sub(1);
            if entry.3 == 0 {
                self.entries.retain(|e| e.0 != sid);
            }
        }
    }

    /// Whether detaching one requester of `sid` from `domain_id`
    /// must abort the STE (`true`: it was the last owner) or leave
    /// it translating for the remaining sharers (`false`).
    /// `Err` when `domain_id` does not own the stream — detaching
    /// must not abort another domain's STE. Does not mutate: the
    /// caller commits with [`Self::release`] once the hardware
    /// side completed, so a timed-out detach can be retried.
    fn detach_aborts(&self, sid: u32, domain_id: u16) -> Result<bool, IoError> {
        match self.entries.iter().find(|e| e.0 == sid) {
            Some(entry) if entry.1 == domain_id => Ok(entry.3 <= 1),
            Some(_) => Err(IoError::DomainMismatch),
            // No owner recorded: the STE is abort already (bring-up
            // / a completed detach). Aborting again is harmless and
            // keeps detach idempotent for the block path.
            None => Ok(true),
        }
    }

    /// Commit one detach of `sid` from `domain_id`.
    fn release(&mut self, sid: u32, domain_id: u16) {
        self.unclaim(sid, domain_id);
    }
}

impl core::fmt::Debug for Smmuv3 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Smmuv3")
            .field("strtab_phys", &self.strtab_phys)
            .field("cmdq_phys", &self.cmdq_phys)
            .finish_non_exhaustive()
    }
}

impl Smmuv3 {
    fn wait_cr0ack(&self, want: u32) -> bool {
        for _ in 0..1_000_000 {
            if self.regs.read32(CR0ACK) & (CR0_CMDQEN | CR0_SMMUEN) == want {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn sid_in_range(&self, sid: u32) -> bool {
        sid < (1u32 << self.strtab_log2)
    }

    /// Submit commands and wait for the trailing `CMD_SYNC` to retire
    /// (consumer index catches the producer). Bounded; a CMDQ error or
    /// a stuck queue is `Timeout`, and the caller must treat the
    /// invalidation as not having happened.
    fn cmdq_submit(&self, cmds: &[(u64, u64)]) -> Result<(), EnableError> {
        let mut prod = self.prod.lock();
        let entries = 1u32 << self.cmdq_log2;
        let mask = entries - 1;
        let total = cmds.len() as u32 + 1;
        if total > entries {
            return Err(EnableError::Timeout);
        }
        // Wait for room: consumer must not be lapped.
        for _ in 0..1_000_000 {
            let cons = self.regs.read32(CMDQ_CONS);
            if cons & (1 << 31) != 0 {
                return Err(EnableError::Timeout);
            }
            let used = (*prod).wrapping_sub(cons & (entries | mask)) & (entries | mask);
            if used + total <= entries {
                break;
            }
            core::hint::spin_loop();
        }
        let write_cmd = |idx: u32, w0: u64, w1: u64| {
            let base = self.cmdq_phys + u64::from(idx & mask) * 16;
            let ptr = narf_memory::PhysAddr::new(base).kernel_mut_ptr::<u64>();
            // SAFETY: CMDQ slot inside the allocated queue (RAM, direct map).
            unsafe {
                core::ptr::write_volatile(ptr, w0);
                core::ptr::write_volatile(ptr.add(1), w1);
            }
        };
        let mut p = *prod;
        for (w0, w1) in cmds {
            write_cmd(p, *w0, *w1);
            p = (p + 1) & (entries | mask);
        }
        write_cmd(p, CMDQ_OP_CMD_SYNC | CMDQ_SYNC_CS_SEV, 0);
        p = (p + 1) & (entries | mask);
        compiler_fence(Ordering::SeqCst);
        if !self.coherent {
            crate::cache_clean(
                narf_memory::PhysAddr::new(self.cmdq_phys).kernel_ptr::<u8>() as usize,
                narf_memory::PhysAddr::new(self.cmdq_phys + (16u64 << self.cmdq_log2))
                    .kernel_ptr::<u8>() as usize,
            );
        }
        self.regs.write32(CMDQ_PROD, p);
        *prod = p;
        drop(prod);
        for _ in 0..10_000_000 {
            if self.regs.read32(GERROR) & GERROR_CMDQ_ERR != 0 {
                return Err(EnableError::Timeout);
            }
            let cons = self.regs.read32(CMDQ_CONS);
            if cons & (entries | mask) == p {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(EnableError::Timeout)
    }

    fn cfgi_ste(&self, sid: u32) -> Result<(), IoError> {
        self.cmdq_submit(&[(CMDQ_OP_CFGI_STE | (u64::from(sid) << 32), 0)])
            .map_err(|_| IoError::Timeout)
    }

    /// Physical address of `sid`'s STE, allocating its L2 table on
    /// first use in 2-level mode (abort-filled, then published via
    /// the L1 descriptor). `None` on allocation failure.
    fn ste_phys(&self, sid: u32) -> Option<u64> {
        if !self.two_level {
            return Some(self.strtab_phys + u64::from(sid) * 64);
        }
        let l1 = (sid >> STRTAB_SPLIT) as usize;
        let mut tables = self.l2_tables.lock();
        if tables[l1] == 0 {
            // 2^SPLIT STEs of 64 bytes, abort-filled before publish.
            let order = ((64u64 << STRTAB_SPLIT).div_ceil(4096)).trailing_zeros() as u8;
            let phys = alloc_zeroed(order).ok()?;
            for i in 0..(1u32 << STRTAB_SPLIT) {
                write_ste_word(phys, i, 0, STE_0_V | STE_0_CFG_ABORT);
            }
            compiler_fence(Ordering::SeqCst);
            let desc = L1_DESC_V
                | (u64::from(STRTAB_SPLIT + 1) << L1_DESC_SPAN_SHIFT)
                | (phys & L1_DESC_L2PTR_MASK);
            let ptr = narf_memory::PhysAddr::new(self.strtab_phys + l1 as u64 * 8)
                .kernel_mut_ptr::<u64>();
            // SAFETY: L1 slot inside the allocated stream table.
            unsafe { core::ptr::write_volatile(ptr, desc) };
            tables[l1] = phys;
        }
        Some(tables[l1] + u64::from(sid & ((1 << STRTAB_SPLIT) - 1)) * 64)
    }

    fn write_ste(&self, sid: u32, words: [u64; 8]) -> Result<(), IoError> {
        let base_phys = self.ste_phys(sid).ok_or(IoError::NoMemory)?;
        // Dword 0 (valid/config) last, as Linux `arm_smmu_write_strtab_ent`.
        for (i, w) in words.iter().enumerate().skip(1) {
            write_ste_word(base_phys, 0, i, *w);
        }
        compiler_fence(Ordering::SeqCst);
        write_ste_word(base_phys, 0, 0, words[0]);
        if !self.coherent {
            let base = narf_memory::PhysAddr::new(base_phys).kernel_ptr::<u8>() as usize;
            crate::cache_clean(base, base + 64);
        }
        Ok(())
    }
}

impl IommuHw for Smmuv3 {
    fn name(&self) -> &'static str {
        "arm-smmu-v3"
    }
    fn format(&self) -> PageTableFormat {
        PageTableFormat::ArmS2
    }
    fn coherent_walk(&self) -> bool {
        self.coherent
    }
    fn iova_bits(&self) -> u8 {
        crate::iommu::PT_IOVA_BITS.min(self.oas_bits)
    }
    fn direct_mappings(&self, bdf: Bdf) -> Vec<DirectMapping> {
        let Some(sid) = sid_for(bdf) else {
            return Vec::new();
        };
        // The answer is allocated with the lock released.
        let count = RESERVED_MEMORY.lock().len();
        let mut reserved = Vec::with_capacity(count);
        reserved.extend(RESERVED_MEMORY.lock().iter().take(count).copied());
        direct_mappings_of(sid, crate::iommu::msi_page(), &reserved)
    }

    fn attach(&self, bdf: Bdf, domain_id: u16, root: u64, levels: u8) -> Result<(), IoError> {
        if levels != crate::iommu::PT_LEVELS {
            return Err(IoError::DomainMismatch);
        }
        // No firmware range covers this requester: refuse rather
        // than guess SID == RID (see `sid_for`).
        let sid = sid_for(bdf).ok_or(IoError::NotMapped)?;
        if !self.sid_in_range(sid) {
            return Err(IoError::NotMapped);
        }
        // Claim before touching the STE: a stream another domain
        // owns is refused, never overwritten. The claim is kept on
        // a CFGI timeout (the STE was written; hardware may be
        // translating through it) and rolled back only when the
        // write itself never happened.
        self.owners.lock().claim(sid, domain_id, root)?;
        let mut words = [0u64; 8];
        words[0] = STE_0_V | STE_0_CFG_S2_TRANS;
        words[1] = STE_1_SHCFG_INCOMING;
        words[2] = u64::from(domain_id) | STE_2_VTCR | STE_2_S2AA64 | STE_2_S2PTW | STE_2_S2R;
        words[3] = root & STE_3_S2TTB_MASK;
        if let Err(e) = self.write_ste(sid, words) {
            self.owners.lock().unclaim(sid, domain_id);
            return Err(e);
        }
        self.cfgi_ste(sid)
    }

    fn block_unattached(&self) -> Result<(), IoError> {
        // Blocked by construction: `bring_up` writes every STE as
        // valid+abort before SMMUEN is set (and GBPA aborts unmatched
        // streams), and `detach` restores the abort STE. There is no
        // passthrough entry to revoke here.
        Ok(())
    }

    fn detach(&self, bdf: Bdf, domain_id: u16) -> Result<(), IoError> {
        let sid = sid_for(bdf).ok_or(IoError::NotMapped)?;
        if !self.sid_in_range(sid) {
            return Err(IoError::NotMapped);
        }
        // A shared stream keeps translating for its remaining
        // owners: only the last detach aborts the STE. A detach
        // naming a domain that does not own the stream is refused
        // instead of aborting another domain's device.
        let aborts = self.owners.lock().detach_aborts(sid, domain_id)?;
        if aborts {
            let mut words = [0u64; 8];
            words[0] = STE_0_V | STE_0_CFG_ABORT;
            self.write_ste(sid, words)?;
            self.cfgi_ste(sid)?;
            // Drop the domain's cached stage-2 translations.
            self.cmdq_submit(&[(CMDQ_OP_TLBI_S12_VMALL | (u64::from(domain_id) << 32), 0)])
                .map_err(|_| IoError::Timeout)?;
        }
        self.owners.lock().release(sid, domain_id);
        Ok(())
    }

    fn flush_iotlb(&self, domain_id: u16, iova: u64, len: u64) -> Result<(), IoError> {
        // One TLBI_S2_IPA per page, batched under one CMD_SYNC. Ranges
        // larger than the queue are chunked by the submit path's room
        // check via repeated calls here.
        let start = iova & !0xFFF;
        let end = iova.saturating_add(len).div_ceil(4096) << 12;
        let mut page = start;
        while page < end {
            let chunk = ((end - page) / 4096).min(u64::from((1u32 << self.cmdq_log2) - 1));
            let mut cmds = Vec::with_capacity(chunk as usize);
            for i in 0..chunk {
                cmds.push((
                    CMDQ_OP_TLBI_S2_IPA | (u64::from(domain_id) << 32),
                    (page + i * 4096) & 0x000F_FFFF_FFFF_F000,
                ));
            }
            self.cmdq_submit(&cmds).map_err(|_| IoError::Timeout)?;
            page += chunk * 4096;
        }
        Ok(())
    }
}

/// Pure STE encoding for tests: the 8 dwords `attach` writes.
pub fn ste_words(domain_id: u16, root: u64) -> [u64; 8] {
    let mut words = [0u64; 8];
    words[0] = STE_0_V | STE_0_CFG_S2_TRANS;
    words[1] = STE_1_SHCFG_INCOMING;
    words[2] = u64::from(domain_id) | STE_2_VTCR | STE_2_S2AA64 | STE_2_S2PTW | STE_2_S2R;
    words[3] = root & STE_3_S2TTB_MASK;
    words
}

/// Pure stage-1 STE encoding (fixture-verified, #4016): S1_TRANS
/// pointing at a linear CD table of `2^cdmax` context descriptors,
/// no-SSID transactions use CD 0, stalls disabled. The nested/SVA
/// attach path consumes this; stage-2 `attach` is unchanged.
pub fn ste_words_s1(cd_table_phys: u64, cdmax: u8) -> [u64; 8] {
    let mut words = [0u64; 8];
    words[0] = STE_0_V
        | STE_0_CFG_S1_TRANS
        | (cd_table_phys & STE_0_S1CTXPTR_MASK)
        | (u64::from(cdmax.min(31)) << 59);
    words[1] = STE_1_S1DSS_CD0 | STE_1_S1C_WBRA_ISH | STE_1_S1STALLD | STE_1_SHCFG_INCOMING;
    words
}

/// Pure context-descriptor encoding (fixture-verified, #4016):
/// valid, AArch64 stage-1, T0SZ=16 (48-bit VA), 4 KiB granule,
/// WB RA/WA inner-shareable walks, ASID in dword 1 bits 63:48,
/// TTB0 in dword 2. Fields follow Linux `CTXDESC_CD_*`; MAIR is
/// the caller's (dword 4) because AttrIndx policy is the domain's.
pub fn cd_words(asid: u16, ttb0: u64, mair: u64) -> [u64; 8] {
    let mut words = [0u64; 8];
    // CD dword 0: V | T0SZ(16) | TG0 4K | IRGN/ORGN WB | SH inner.
    words[0] = 1 | (16 << 2) | (1 << 8) | (1 << 10) | (3 << 12);
    words[1] = u64::from(asid) << 48;
    words[2] = ttb0 & STE_3_S2TTB_MASK;
    words[4] = mair;
    words
}

#[path = "smmuv3_tests.rs"]
mod model_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s1_ste_fixture() {
        let w = ste_words_s1(0x40_0000, 4);
        assert_eq!(w[0] & 0b1110, STE_0_CFG_S1_TRANS);
        assert_eq!(w[0] & STE_0_S1CTXPTR_MASK, 0x40_0000);
        assert_eq!(w[0] >> 59, 4);
        assert_eq!(w[1] & 0b11, STE_1_S1DSS_CD0);
        assert_ne!(w[1] & STE_1_S1STALLD, 0);
    }

    #[test]
    fn cd_fixture() {
        let w = cd_words(0x1234, 0x80_0000, 0xFF);
        assert_eq!(w[0] & 1, 1);
        assert_eq!(w[1] >> 48, 0x1234);
        assert_eq!(w[2], 0x80_0000);
        assert_eq!(w[4], 0xFF);
    }

    #[test]
    fn sid_lookup_never_guesses_rid() {
        let ranges = [(0x100, 0x1000, 0x100, 0xFFFF), (0x0, 0x40, 1, 0xFF00)];
        assert_eq!(sid_in_ranges(&ranges, 0x100), Some(0x1000));
        assert_eq!(sid_in_ranges(&ranges, 0x1FF), Some(0x10FF));
        // Masked range: every function of device 0 shares SID 0x40.
        assert_eq!(sid_in_ranges(&ranges, 0x0007), Some(0x40));
        // Uncovered RID: no guess.
        assert_eq!(sid_in_ranges(&ranges, 0x200), None);
        assert_eq!(sid_in_ranges(&[], 0x100), None);
    }

    #[test]
    fn shared_sid_ste_is_not_overwritten_or_aborted_early() {
        let mut owners = SidOwners::default();
        owners.claim(0x40, 7, 0x10_0000).unwrap();
        // Same domain (one group): second sharer joins.
        owners.claim(0x40, 7, 0x10_0000).unwrap();
        // Another domain must not steal the stream.
        assert_eq!(
            owners.claim(0x40, 8, 0x20_0000),
            Err(IoError::DomainMismatch)
        );
        assert_eq!(owners.detach_aborts(0x40, 8), Err(IoError::DomainMismatch));
        // First detach leaves the STE translating for the sharer.
        assert_eq!(owners.detach_aborts(0x40, 7), Ok(false));
        owners.release(0x40, 7);
        // Last detach aborts; after release the stream is free.
        assert_eq!(owners.detach_aborts(0x40, 7), Ok(true));
        owners.release(0x40, 7);
        owners.claim(0x40, 8, 0x20_0000).unwrap();
    }

    #[test]
    fn iort_mappings_filter_to_the_smmu_node() {
        let m = |input_base, id_count, output_base, output_ref, flags| narf_acpi::IortIdMapping {
            input_base,
            id_count,
            output_base,
            output_ref,
            flags,
        };
        assert_eq!(
            iort_mappings_for(5, &[m(0, 0x101, 0, 5, 0), m(0x100, 0x100, 0x800, 5, 0)]),
            // The first range has one ID too many, and the second one wins.
            alloc::vec![(0, 0x100, 0), (0x100, 0x100, 0x800)]
        );
        let mappings = [
            // Root complex RIDs -> this SMMU (the node at offset 5).
            m(0, 0x10000, 0x1000, 5, 0),
            // SMMU -> ITS group: not a stream of this unit.
            m(0x1000, 0x10000, 0, 2, 0),
            // Another SMMU's requesters.
            m(0, 0x100, 0, 9, 0),
            // Single-mapping named component.
            m(0x42, 0xFFFF, 0x77, 5, 1),
        ];
        assert_eq!(
            iort_mappings_for(5, &mappings),
            alloc::vec![(0, 0x10000, 0x1000), (0x42, 1, 0x77)]
        );
    }

    /// `arm_smmu_get_resv_regions`: the doorbell for every stream, and a
    /// reserved range for its own streams alone.
    #[test]
    fn a_stream_reaches_the_doorbell_and_its_reserved_memory() {
        let rmr = |base, len, flags, sid_base, smmu| narf_acpi::IortRmr {
            base,
            len,
            flags,
            sid_base,
            sid_count: 2,
            smmu,
        };
        let reserved = iort_reserved_for(
            5,
            &[
                // Write-back memory, not in whole pages.
                rmr(0x8000_0800, 0x1000, 5 << 2, 0x100, 5),
                // Registers.
                rmr(0x900_0000, 0x1000, 0, 0x101, 5),
                // Another SMMU's.
                rmr(0xA000_0000, 0x1000, 5 << 2, 0x100, 9),
                rmr(u64::MAX, 2, 5 << 2, 0x100, 5),
            ],
        );
        let framebuffer = DirectMapping {
            start: 0x8000_0000,
            end: 0x8000_2000,
            perms: IommuPerms::READ_WRITE,
        };
        let registers = DirectMapping {
            start: 0x900_0000,
            end: 0x900_1000,
            perms: IommuPerms::READ_WRITE | IommuPerms::MMIO,
        };
        // GITS_TRANSLATER of QEMU's virt machine.
        let doorbell = crate::iommu::msi_page_at(0x0809_0040);
        assert_eq!((doorbell.start, doorbell.end), (0x0809_0000, 0x0809_1000));
        let of = |sid| direct_mappings_of(sid, Some(doorbell), &reserved);
        assert_eq!(of(0x0FF), [doorbell]);
        assert_eq!(of(0x100), [doorbell, framebuffer]);
        assert_eq!(of(0x101), [doorbell, framebuffer, registers]);
        assert_eq!(of(0x102), [doorbell, registers]);
        // Without an ITS nothing takes messages there.
        assert!(direct_mappings_of(0x0FF, None, &reserved).is_empty());
    }

    #[test]
    fn l1_desc_fixture() {
        let desc = L1_DESC_V
            | (u64::from(STRTAB_SPLIT + 1) << L1_DESC_SPAN_SHIFT)
            | (0x20_0000 & L1_DESC_L2PTR_MASK);
        assert_eq!(desc & 1, 1);
        assert_eq!((desc >> 1) & 0x1F, 11);
        assert_eq!(desc & L1_DESC_L2PTR_MASK, 0x20_0000);
    }
}
