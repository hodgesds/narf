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
//! Scope of this slice, stated plainly:
//!   * One unit, discovered from Devicetree by `narf_bus` and registered
//!     here ([`register_dt_unit`]); ACPI IORT discovery is not wired.
//!   * Linear stream table, SID width ≤ 16 (a 2-level table is the
//!     remainder for wider SID spaces). Every STE starts as
//!     valid+abort, so an unattached stream faults instead of
//!     bypassing — aarch64 DMA is no longer identity-by-default once
//!     per-domain mode is requested and this backend is up.
//!   * Stage-2 only (no stage-1 CDs, no PRI/ATS, event queue not
//!     drained: faults abort the transaction and are counted by
//!     hardware, not yet reported).
//!   * CMDQ invalidation with `CMD_SYNC` completion polling, the
//!     [`IommuHw::flush_iotlb`] contract.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{compiler_fence, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::iommu::{Bdf, IommuHw, PageTableFormat};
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
/// PCI `iommu-map` ranges: `(rid_base, sid_base, length, rid_mask)`.
static SID_RANGES: IrqSafeSpinLock<Vec<(u32, u32, u32, u32)>> = IrqSafeSpinLock::new(Vec::new());

/// Register the DT-discovered unit (first one wins; multi-unit is a
/// remainder, as on the AMD-Vi/VT-d paths).
pub fn register_dt_unit(unit: DtUnit) {
    let mut slot = DT_UNIT.lock();
    if slot.is_none() {
        *slot = Some(unit);
    }
}

pub fn dt_unit() -> Option<DtUnit> {
    *DT_UNIT.lock()
}

/// Register one PCI `iommu-map` tuple.
pub fn register_iommu_map(rid_base: u32, sid_base: u32, length: u32, rid_mask: u32) {
    if length != 0 {
        SID_RANGES
            .lock()
            .push((rid_base, sid_base, length, rid_mask));
    }
}

/// StreamID for a PCI requester: the `iommu-map` translation when one
/// covers the RID, else the RID itself (the common QEMU-virt wiring).
pub fn sid_for(bdf: Bdf) -> u32 {
    let rid = u32::from(bdf.raw());
    for (rid_base, sid_base, length, mask) in SID_RANGES.lock().iter() {
        let masked = rid & mask;
        if masked >= *rid_base && masked - rid_base < *length {
            return sid_base + (masked - rid_base);
        }
    }
    rid
}

/// Why [`boot_enable`] gave up.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EnableError {
    NoDtUnit,
    MapFailed,
    /// IDR0.S2P clear, no 4 KiB granule, or no AArch64 translation
    /// table format: stage-2 translation is unavailable.
    NoStage2,
    /// SID width > 16 needs a 2-level stream table (remainder).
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
    if sid_width > 16 {
        return Err(EnableError::SidTooWide(sid_width));
    }
    // Linear stream table: 2^sid_width STEs of 64 bytes. At the
    // 16-bit cap that is 4 MiB (order 10); smaller SID spaces shrink.
    let strtab_log2 = u32::from(sid_width.max(1));
    let strtab_bytes = 64u64 << strtab_log2;
    let strtab_order = (strtab_bytes.div_ceil(4096)).trailing_zeros() as u8;
    let strtab_phys = alloc_zeroed(strtab_order)?;
    // Every STE valid+abort until attached: no bypass window.
    for i in 0..(1u64 << strtab_log2) {
        write_ste_word(strtab_phys, i as u32, 0, STE_0_V | STE_0_CFG_ABORT);
    }
    // CMDQ: 2^min(IDR1.CMDQS, 10) entries of 16 bytes.
    let cmdqs = ((idr1 >> 21) & 0x1F).min(10);
    let cmdq_log2 = cmdqs.max(4);
    let cmdq_phys = alloc_zeroed(((16u64 << cmdq_log2).div_ceil(4096)).trailing_zeros() as u8)?;

    let hw = Smmuv3 {
        regs,
        strtab_phys,
        strtab_log2,
        cmdq_phys,
        cmdq_log2,
        prod: IrqSafeSpinLock::new(0),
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
    // Linear format (FMT=0), LOG2SIZE = SID width.
    hw.regs.write64(STRTAB_BASE_CFG, u64::from(strtab_log2));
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
    cmdq_phys: u64,
    cmdq_log2: u32,
    prod: IrqSafeSpinLock<u32>,
    coherent: bool,
    oas_bits: u8,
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

    fn write_ste(&self, sid: u32, words: [u64; 8]) {
        // Dword 0 (valid/config) last, as Linux `arm_smmu_write_strtab_ent`.
        for (i, w) in words.iter().enumerate().skip(1) {
            write_ste_word(self.strtab_phys, sid, i, *w);
        }
        compiler_fence(Ordering::SeqCst);
        write_ste_word(self.strtab_phys, sid, 0, words[0]);
        if !self.coherent {
            let base = narf_memory::PhysAddr::new(self.strtab_phys + u64::from(sid) * 64)
                .kernel_ptr::<u8>() as usize;
            crate::cache_clean(base, base + 64);
        }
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

    fn attach(&self, bdf: Bdf, domain_id: u16, root: u64, levels: u8) -> Result<(), IoError> {
        if levels != crate::iommu::PT_LEVELS {
            return Err(IoError::DomainMismatch);
        }
        let sid = sid_for(bdf);
        if !self.sid_in_range(sid) {
            return Err(IoError::NotMapped);
        }
        let mut words = [0u64; 8];
        words[0] = STE_0_V | STE_0_CFG_S2_TRANS;
        words[1] = STE_1_SHCFG_INCOMING;
        words[2] = u64::from(domain_id) | STE_2_VTCR | STE_2_S2AA64 | STE_2_S2PTW | STE_2_S2R;
        words[3] = root & STE_3_S2TTB_MASK;
        self.write_ste(sid, words);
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
        let sid = sid_for(bdf);
        if !self.sid_in_range(sid) {
            return Err(IoError::NotMapped);
        }
        let mut words = [0u64; 8];
        words[0] = STE_0_V | STE_0_CFG_ABORT;
        self.write_ste(sid, words);
        self.cfgi_ste(sid)?;
        // Drop the domain's cached stage-2 translations.
        self.cmdq_submit(&[(CMDQ_OP_TLBI_S12_VMALL | (u64::from(domain_id) << 32), 0)])
            .map_err(|_| IoError::Timeout)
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
