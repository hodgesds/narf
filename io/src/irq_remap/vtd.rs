// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/iommu/intel/irq_remapping.c,
//   drivers/iommu/intel/dmar.c (queued invalidation, fault records),
//   drivers/iommu/intel/iommu.h (register and descriptor layout).
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/iommu/intel/irq_remapping.c

//! Intel VT-d interrupt remapping (VT-d 4.1 §5, §6.5.2, §9.10, §10.4).
//!
//! Per DRHD unit: a 64K-entry interrupt remapping table (Linux
//! `INTR_REMAP_TABLE_ENTRIES`, 1 MiB), the queued-invalidation ring the
//! interrupt-entry-cache invalidations go through (IR needs QI), and the
//! enable sequence of `intel_enable_irq_remapping`: QI on, `IRTA` with the
//! x2APIC (EIM) bit, `SIRTP`, a global IEC flush, `IRE`, then
//! compatibility-format interrupts blocked (`CFI` cleared). The DMA
//! backend shares the queue and the unit's global command register.
//!
//! Recorded faults raise the fault-event interrupt (Linux
//! `dmar_set_interrupt` / `dmar_fault`), whose handler logs and clears
//! them; the message is in compatibility format, since fault events are
//! not remapped (VT-d §7.4).
//!
//! Sources map to units through the DMAR device scopes (Linux
//! `map_ioapic_to_iommu`, `map_hpet_to_iommu`, `map_dev_to_ir`): IOAPICs
//! and HPETs by their scope entries, PCI functions by endpoint and bridge
//! scopes of device-specific units, else the segment's INCLUDE_PCI_ALL
//! unit. Each entry is source-validated (Linux `set_irte_sid`): an
//! IOAPIC, HPET or PCIe function by its exact requester ID, a conventional
//! PCI function behind a bridge by its bus.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{compiler_fence, fence, AtomicU32, AtomicU64, Ordering};

use narf_interrupts::x86_64::remap::{IrChip, IrError, IrSource, IrTarget, IrteRef};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use super::Pages;

pub(crate) mod dma;

// ── Registers (Linux `drivers/iommu/intel/iommu.h`) ────────────────

pub const DMAR_CAP_REG: u64 = 0x08;
pub const DMAR_ECAP_REG: u64 = 0x10;
pub const DMAR_GCMD_REG: u64 = 0x18;
pub const DMAR_GSTS_REG: u64 = 0x1c;
pub const DMAR_RTADDR_REG: u64 = 0x20;
pub const DMAR_FSTS_REG: u64 = 0x34;
pub const DMAR_FECTL_REG: u64 = 0x38;
pub const DMAR_FEDATA_REG: u64 = 0x3c;
pub const DMAR_FEADDR_REG: u64 = 0x40;
pub const DMAR_FEUADDR_REG: u64 = 0x44;
pub const DMAR_IQH_REG: u64 = 0x80;
pub const DMAR_IQT_REG: u64 = 0x88;
pub const DMAR_IQA_REG: u64 = 0x90;
pub const DMAR_IRTA_REG: u64 = 0xb8;

pub const DMA_GCMD_TE: u32 = 1 << 31;
pub const DMA_GCMD_QIE: u32 = 1 << 26;
pub const DMA_GCMD_IRE: u32 = 1 << 25;
pub const DMA_GCMD_SIRTP: u32 = 1 << 24;
pub const DMA_GCMD_CFI: u32 = 1 << 23;
pub const DMA_GSTS_TES: u32 = 1 << 31;
pub const DMA_GSTS_QIES: u32 = 1 << 26;
pub const DMA_GSTS_IRES: u32 = 1 << 25;
pub const DMA_GSTS_IRTPS: u32 = 1 << 24;
pub const DMA_GSTS_CFIS: u32 = 1 << 23;
pub const DMA_FSTS_PFO: u32 = 1 << 0;
pub const DMA_FSTS_PPF: u32 = 1 << 1;
pub const DMA_FSTS_IQE: u32 = 1 << 4;
pub const DMA_FSTS_ICE: u32 = 1 << 5;
pub const DMA_FSTS_ITE: u32 = 1 << 6;
/// Fault-record high dword: F (valid).
pub const DMA_FRCD_F: u32 = 1 << 31;
/// `FECTL.IM`: fault events masked.
pub const DMA_FECTL_IM: u32 = 1 << 31;

pub const ECAP_QIS: u64 = 1 << 1;
pub const ECAP_IR: u64 = 1 << 3;
pub const ECAP_EIM: u64 = 1 << 4;

/// `cap_fault_reg_offset`: first fault-recording register.
pub const fn cap_fault_reg_offset(cap: u64) -> u64 {
    ((cap >> 24) & 0x3ff) * 16
}

/// `cap_num_fault_regs`.
pub const fn cap_num_fault_regs(cap: u64) -> u64 {
    ((cap >> 40) & 0xff) + 1
}

// ── Queued invalidation (VT-d §6.5.2) ──────────────────────────────

pub const QI_IEC_TYPE: u64 = 0x4;
pub const QI_IWD_TYPE: u64 = 0x5;
pub const QI_IEC_SELECTIVE: u64 = 1 << 4;
pub const QI_IWD_STATUS_WRITE: u64 = 1 << 5;
pub const QI_IWD_FENCE: u64 = 1 << 6;
/// 128-bit descriptors in one 4 KiB page (`IQA.QS = 0`).
pub const QI_LENGTH: u32 = 256;
/// Register / invalidation timeout (Linux `DMAR_OPERATION_TIMEOUT`).
pub const OPERATION_TIMEOUT_NS: u64 = 1_000_000_000;

/// Linux `qi_flush_iec`: the interrupt-entry-cache entries `index ..
/// index + 2^mask`.
pub const fn qi_iec(index: u32, mask: u32) -> [u64; 2] {
    [
        QI_IEC_TYPE
            | QI_IEC_SELECTIVE
            | (((mask & 0x1f) as u64) << 27)
            | (((index & 0xffff) as u64) << 32),
        0,
    ]
}

/// Linux `qi_global_iec`.
pub const fn qi_iec_global() -> [u64; 2] {
    [QI_IEC_TYPE, 0]
}

/// Invalidation wait: store `data` at `status_phys` once every earlier
/// descriptor completed (`QI_IWD_STATUS_WRITE | QI_IWD_FENCE`).
pub const fn qi_wait(status_phys: u64, data: u32) -> [u64; 2] {
    [
        QI_IWD_TYPE | QI_IWD_STATUS_WRITE | QI_IWD_FENCE | ((data as u64) << 32),
        status_phys,
    ]
}

// ── Remapping table (VT-d §9.10) ───────────────────────────────────

/// Entries per table (Linux `INTR_REMAP_TABLE_ENTRIES`).
pub const IRT_ENTRIES: u32 = 1 << 16;
/// `IRTA.S`: 2^(S+1) entries.
pub const IRTA_SIZE: u64 = 0xf;
/// `IRTA.EIME`: 32-bit destination IDs (Linux `IR_X2APIC_MODE`).
pub const IRTA_EIME: u64 = 1 << 11;
const IRT_ORDER: u8 = 8;

/// Source-ID validation of an entry (`SVT` / `SQ` / `SID`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Sid {
    /// No validation (`SVT = 00`).
    None,
    /// Requester ID must be exactly this (`SVT = 01, SQ = 00`).
    Exact(u16),
    /// Requester bus must lie in `start..=end` (`SVT = 10`).
    Buses(u8, u8),
}

/// The 128-bit remapped-format IRTE (Linux `struct irte`): present, fixed
/// delivery, physical destination, `vector`, trigger mode, destination in
/// x2APIC (`eim`) or xAPIC (bits 47:40) form, source validation.
pub fn irte(t: &IrTarget, eim: bool, sid: Sid) -> [u64; 2] {
    let dest = if eim {
        u64::from(t.dest)
    } else {
        u64::from(t.dest & 0xff) << 8
    };
    let low = 1 | (u64::from(t.level) << 4) | (u64::from(t.vector) << 16) | (dest << 32);
    let high = match sid {
        Sid::None => 0,
        Sid::Exact(rid) => u64::from(rid) | (1 << 18),
        Sid::Buses(start, end) => (u64::from(start) << 8) | u64::from(end) | (2 << 18),
    };
    [low, high]
}

/// Remappable-format MSI address/data selecting `index` (Linux
/// `fill_msi_msg`): format bit, subhandle valid, data = subhandle 0, so a
/// multi-message MSI's message `i` selects `index + i`.
pub const fn msi_message(index: u32) -> (u64, u32) {
    let addr = 0xFEE0_0000u64
        | (((index & 0x7fff) as u64) << 5)
        | (1 << 4)
        | (1 << 3)
        | ((((index >> 15) & 1) as u64) << 2);
    (addr, 0)
}

/// Remappable-format IOAPIC redirection entry selecting `index` (Linux
/// `struct IR_IO_APIC_route_entry`): format bit 48, index in bits 63:49
/// and 11. Bits 7:0 keep `vector`: VT-d §5.1.5.1 has software program the
/// RTE vector to match the IRTE's so the EOI broadcast clears a
/// level-triggered line's Remote IRR. `flags` carries polarity, trigger
/// and mask.
pub const fn ioapic_rte(index: u32, vector: u8, flags: u32) -> (u32, u32) {
    let low =
        vector as u32 | (((index >> 15) & 1) << 11) | (flags & ((1 << 13) | (1 << 15) | (1 << 16)));
    let high = (1 << 16) | ((index & 0x7fff) << 17);
    (low, high)
}

// ── Register access ────────────────────────────────────────────────

/// One unit's register block: [`MmioRegs`] on hardware, a model in tests.
pub trait VtdRegs: Send + Sync {
    fn read32(&self, off: u64) -> u32;
    fn write32(&self, off: u64, val: u32);
    fn read64(&self, off: u64) -> u64;
    fn write64(&self, off: u64, val: u64);
}

/// `ioremap`ped VT-d register block.
#[derive(Debug)]
pub struct MmioRegs {
    va: u64,
}

impl MmioRegs {
    /// Map `len` bytes of the register block at `phys`.
    ///
    /// # Safety
    /// `phys` must be a DRHD register base from the firmware DMAR.
    pub unsafe fn map(phys: u64, len: u64) -> Option<Self> {
        if phys == 0 || phys & 0xfff != 0 {
            return None;
        }
        // SAFETY: the caller's contract; device MMIO, mapped uncached.
        let m = unsafe {
            narf_memory::ioremap::ioremap(phys, len, narf_memory::ioremap::MmioAttrs::Device)
        }
        .ok()?;
        narf_memory::iomem::note_fixed(phys, len, "dmar");
        Some(Self { va: m.va() })
    }
}

// Invariant #4: every register access is fenced on both sides.
impl VtdRegs for MmioRegs {
    fn read32(&self, off: u64) -> u32 {
        compiler_fence(Ordering::SeqCst);
        // SAFETY: inside the mapped register block, which lives forever.
        let v = unsafe { core::ptr::read_volatile((self.va + off) as *const u32) };
        compiler_fence(Ordering::SeqCst);
        v
    }
    fn write32(&self, off: u64, val: u32) {
        compiler_fence(Ordering::SeqCst);
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) };
        compiler_fence(Ordering::SeqCst);
    }
    fn read64(&self, off: u64) -> u64 {
        compiler_fence(Ordering::SeqCst);
        // SAFETY: as above.
        let v = unsafe { core::ptr::read_volatile((self.va + off) as *const u64) };
        compiler_fence(Ordering::SeqCst);
        v
    }
    fn write64(&self, off: u64, val: u64) {
        compiler_fence(Ordering::SeqCst);
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u64, val) };
        compiler_fence(Ordering::SeqCst);
    }
}

fn now_ns() -> u64 {
    narf_time::wall::cycles_to_ns(narf_time::now_cycles())
}

// ── Units ──────────────────────────────────────────────────────────

struct Qi {
    /// Next free descriptor slot.
    tail: u32,
    /// Last invalidation-wait status value.
    seq: u32,
}

/// One DRHD with remapping enabled.
pub struct Unit {
    phys: u64,
    regs: Box<dyn VtdRegs>,
    segment: u16,
    include_all: bool,
    cap: u64,
    irt: Pages,
    queue: Pages,
    status: Pages,
    /// Allocation bitmap of the table.
    used: IrqSafeSpinLock<TcbVec<u64>>,
    qi: IrqSafeSpinLock<Qi>,
    dma_root: IrqSafeSpinLock<Option<dma::Root>>,
    /// Shadow of the persistent `GCMD` bits (Linux `iommu->gcmd`).
    gcmd: AtomicU32,
    faults: AtomicU64,
    /// Fault-event message: `FAULT_EVENT_SET | dest << 8 | vector`, or 0
    /// before [`VtdIr::set_fault_interrupt`].
    fault_event: AtomicU64,
}

const FAULT_EVENT_SET: u64 = 1 << 63;

impl core::fmt::Debug for Unit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Unit")
            .field("phys", &self.phys)
            .field("segment", &self.segment)
            .field("include_all", &self.include_all)
            .finish()
    }
}

impl Unit {
    /// `count` free, `count`-aligned entries, at `index` when given.
    fn take(&self, count: u32, index: Option<u32>) -> Option<u32> {
        let mut used = self.used.lock();
        let free = |used: &[u64], at: u32| {
            (at..at + count).all(|i| used[(i / 64) as usize] & (1 << (i % 64)) == 0)
        };
        let at = match index {
            Some(i) => Some(i).filter(|&i| i + count <= IRT_ENTRIES && free(&used, i)),
            None => (0..IRT_ENTRIES)
                .step_by(count as usize)
                .find(|&i| free(&used, i)),
        }?;
        for i in at..at + count {
            used[(i / 64) as usize] |= 1 << (i % 64);
        }
        Some(at)
    }

    fn give_back(&self, first: u32, count: u32) {
        let mut used = self.used.lock();
        for i in first..(first + count).min(IRT_ENTRIES) {
            used[(i / 64) as usize] &= !(1 << (i % 64));
        }
    }

    /// Poll `GSTS` until `mask` is `set` (Linux `IOMMU_WAIT_OP`).
    fn wait_sts(&self, mask: u32, set: bool) -> Result<(), IrError> {
        let deadline = now_ns() + OPERATION_TIMEOUT_NS;
        loop {
            if (self.regs.read32(DMAR_GSTS_REG) & mask != 0) == set {
                return Ok(());
            }
            if now_ns() > deadline {
                return Err(IrError::Hardware);
            }
            core::hint::spin_loop();
        }
    }

    /// Set or clear a persistent `GCMD` bit and wait for its status bit.
    fn command(&self, cmd: u32, on: bool, sts: u32) -> Result<(), IrError> {
        let g = if on {
            self.gcmd.fetch_or(cmd, Ordering::AcqRel) | cmd
        } else {
            self.gcmd.fetch_and(!cmd, Ordering::AcqRel) & !cmd
        };
        self.regs.write32(DMAR_GCMD_REG, g);
        self.wait_sts(sts, on)
    }

    /// Seed the `GCMD` shadow from what the unit reports enabled (Linux
    /// `alloc_iommu`).
    fn seed_gcmd(&self) {
        let sts = self.regs.read32(DMAR_GSTS_REG);
        let mut g = 0;
        for (s, c) in [
            (DMA_GSTS_TES, DMA_GCMD_TE),
            (DMA_GSTS_QIES, DMA_GCMD_QIE),
            (DMA_GSTS_IRES, DMA_GCMD_IRE),
            (DMA_GSTS_CFIS, DMA_GCMD_CFI),
        ] {
            if sts & s != 0 {
                g |= c;
            }
        }
        self.gcmd.store(g, Ordering::Release);
    }

    /// Linux `dmar_disable_qi` (wait for the hardware to drain, then
    /// clear `QIE`) followed by `__dmar_enable_qi` on our queue.
    fn enable_qi(&self) -> Result<(), IrError> {
        if self.regs.read32(DMAR_GSTS_REG) & DMA_GSTS_QIES != 0 {
            let deadline = now_ns() + OPERATION_TIMEOUT_NS;
            while self.regs.read64(DMAR_IQT_REG) != self.regs.read64(DMAR_IQH_REG) {
                if now_ns() > deadline {
                    break;
                }
                core::hint::spin_loop();
            }
            self.command(DMA_GCMD_QIE, false, DMA_GSTS_QIES)?;
        }
        {
            let mut q = self.qi.lock();
            q.tail = 0;
        }
        self.regs.write64(DMAR_IQT_REG, 0);
        // QS = 0 (one page, 256 descriptors), DW = 0 (128-bit).
        self.regs.write64(DMAR_IQA_REG, self.queue.phys);
        self.command(DMA_GCMD_QIE, true, DMA_GSTS_QIES)
    }

    /// Queue `descs` and an invalidation wait, and poll its status write
    /// (Linux `qi_submit_sync`).
    fn submit(&self, descs: &[[u64; 2]]) -> Result<(), IrError> {
        let mut q = self.qi.lock();
        q.seq = q.seq.wrapping_add(1).max(1);
        let seq = q.seq;
        let status = narf_memory::PhysAddr::new(self.status.phys).kernel_mut_ptr::<u32>();
        // SAFETY: the unit's own status page.
        unsafe { core::ptr::write_volatile(status, 0) };
        let base = narf_memory::PhysAddr::new(self.queue.phys).kernel_mut_ptr::<u64>();
        for d in descs.iter().chain([qi_wait(self.status.phys, seq)].iter()) {
            let slot = q.tail as usize;
            // SAFETY: `slot < QI_LENGTH` 16-byte descriptors of the queue page.
            unsafe {
                core::ptr::write_volatile(base.add(slot * 2), d[0]);
                core::ptr::write_volatile(base.add(slot * 2 + 1), d[1]);
            }
            q.tail = (q.tail + 1) % QI_LENGTH;
        }
        // Descriptors are visible before the tail doorbell.
        fence(Ordering::SeqCst);
        self.regs.write64(DMAR_IQT_REG, u64::from(q.tail) << 4);
        let deadline = now_ns() + OPERATION_TIMEOUT_NS;
        loop {
            // SAFETY: as above; the unit stores to it coherently.
            if unsafe { core::ptr::read_volatile(status) } == seq {
                return Ok(());
            }
            let fsts = self.regs.read32(DMAR_FSTS_REG);
            if fsts & (DMA_FSTS_IQE | DMA_FSTS_ITE | DMA_FSTS_ICE) != 0 || now_ns() > deadline {
                // Clear the error so the queue can run again (Linux
                // `qi_check_fault` resubmits; one failed flush is
                // reported instead).
                self.regs.write32(
                    DMAR_FSTS_REG,
                    fsts & (DMA_FSTS_IQE | DMA_FSTS_ITE | DMA_FSTS_ICE),
                );
                return Err(IrError::Hardware);
            }
            core::hint::spin_loop();
        }
    }

    /// Store a 16-byte entry as one atomic write, so the unit never reads
    /// half an old entry and half a new one (Linux `modify_irte` uses
    /// `cmpxchg_double` for the same reason).
    fn store_irte(&self, index: u32, words: [u64; 2]) {
        let p = narf_memory::PhysAddr::new(self.irt.phys + u64::from(index) * 16)
            .kernel_mut_ptr::<u128>();
        let new = u128::from(words[0]) | (u128::from(words[1]) << 64);
        // SAFETY: `index < IRT_ENTRIES` of the unit's own 16-byte-aligned
        // table.
        let mut cur = unsafe { core::ptr::read_volatile(p) };
        loop {
            // SAFETY: as above; CMPXCHG16B on an aligned entry.
            match unsafe { narf_arch::x86_64::asm::cas128(p, cur, new) } {
                Ok(_) => break,
                Err(seen) => cur = seen,
            }
        }
    }

    /// Program the table, flush the entry cache and turn remapping on,
    /// compatibility-format interrupts blocked (Linux
    /// `intel_enable_irq_remapping` / `iommu_set_irq_remapping`).
    fn enable(&self, eim: bool) -> Result<(), IrError> {
        self.seed_gcmd();
        if self.regs.read32(DMAR_GSTS_REG) & DMA_GSTS_IRES != 0 {
            // Left on by firmware or a previous kernel: off before the
            // table moves.
            self.command(DMA_GCMD_IRE, false, DMA_GSTS_IRES)?;
        }
        self.enable_qi()?;
        self.regs.write64(
            DMAR_IRTA_REG,
            self.irt.phys | if eim { IRTA_EIME } else { 0 } | IRTA_SIZE,
        );
        // SIRTP is one-shot: written with the persistent bits, not kept.
        self.regs.write32(
            DMAR_GCMD_REG,
            self.gcmd.load(Ordering::Acquire) | DMA_GCMD_SIRTP,
        );
        self.wait_sts(DMA_GSTS_IRTPS, true)?;
        self.submit(&[qi_iec_global()])?;
        self.command(DMA_GCMD_IRE, true, DMA_GSTS_IRES)?;
        if self.regs.read32(DMAR_GSTS_REG) & DMA_GSTS_CFIS != 0 {
            self.command(DMA_GCMD_CFI, false, DMA_GSTS_CFIS)?;
        }
        // A resume lost the fault-event registers (Linux `iommu_resume`
        // restores them).
        self.program_fault_event();
        Ok(())
    }

    /// Fault events masked, remapping off.
    fn disable(&self) {
        self.regs.write32(DMAR_FECTL_REG, DMA_FECTL_IM);
        let _ = self.command(DMA_GCMD_IRE, false, DMA_GSTS_IRES);
    }

    /// Write the fault-event message and unmask it (Linux `dmar_msi_write`
    /// then `dmar_msi_unmask`).
    fn program_fault_event(&self) {
        if self.write_fault_msg() {
            self.regs.write32(DMAR_FECTL_REG, 0);
        }
    }

    /// Write the fault-event message (Linux `dmar_msi_write`): physical
    /// destination, fixed delivery, bits 31:8 of an x2APIC destination in
    /// `FEUADDR`. `false` before one is set.
    fn write_fault_msg(&self) -> bool {
        let ev = self.fault_event.load(Ordering::Acquire);
        if ev & FAULT_EVENT_SET == 0 {
            return false;
        }
        let (vector, dest) = (ev as u8, (ev >> 8) as u32);
        self.regs.write32(DMAR_FEDATA_REG, u32::from(vector));
        self.regs
            .write32(DMAR_FEADDR_REG, 0xFEE0_0000 | ((dest & 0xff) << 12));
        self.regs.write32(DMAR_FEUADDR_REG, dest & !0xff);
        true
    }

    /// Log and clear the recorded faults (Linux `dmar_fault`); returns how
    /// many were pending.
    fn poll_faults(&self) -> u64 {
        let fsts = self.regs.read32(DMAR_FSTS_REG);
        if fsts & (DMA_FSTS_PPF | DMA_FSTS_PFO) == 0 {
            return 0;
        }
        let base = cap_fault_reg_offset(self.cap);
        let mut n = 0;
        for i in 0..cap_num_fault_regs(self.cap) {
            let reg = base + i * 16;
            let hi = self.regs.read32(reg + 12);
            if hi & DMA_FRCD_F == 0 {
                continue;
            }
            let reason = hi & 0xff;
            let sid = self.regs.read32(reg + 8) & 0xffff;
            let addr = self.regs.read64(reg);
            // Interrupt-remapping faults (reasons 0x20..=0x27) carry the
            // entry index in bits 63:48.
            let total = self.faults.fetch_add(1, Ordering::Relaxed);
            if total < 16 {
                let _ = writeln!(
                    narf_console::Writer,
                    "  irq-remap: VT-d {:#x} fault reason {reason:#x} from {:02x}:{:02x}.{} index {:#x}",
                    self.phys,
                    sid >> 8,
                    (sid >> 3) & 0x1f,
                    sid & 7,
                    addr >> 48,
                );
            }
            self.regs.write32(reg + 12, DMA_FRCD_F);
            n += 1;
        }
        self.regs
            .write32(DMAR_FSTS_REG, DMA_FSTS_PFO | DMA_FSTS_PPF);
        n
    }
}

// ── DMAR scopes ────────────────────────────────────────────────────

/// What a device-specific unit's PCI scope covers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PciScope {
    /// One function.
    Rid(u16),
    /// Every function on these buses (a bridge scope).
    Buses(u8, u8),
}

/// Sources resolved to units.
#[derive(Clone, Debug, Default)]
pub struct ScopeMap {
    /// `(IOAPIC ID, unit, requester ID)`.
    pub ioapics: TcbVec<(u8, u32, u16)>,
    /// `(HPET number, unit, requester ID)`.
    pub hpets: TcbVec<(u8, u32, u16)>,
    /// `(unit, segment, scope)` of device-specific units.
    pub pci: TcbVec<(u32, u16, PciScope)>,
}

/// PCI configuration reads during scope resolution: the secondary bus of
/// each bridge on a path, through configuration mechanism #1 the way
/// Linux's early DMAR scope code reads them (`read_pci_config_byte`).
pub use crate::pci_cfg::{ConfigRead, PortConfig};

/// The `(bus, devfn)` a scope path ends at: each hop but the last is a
/// bridge whose secondary bus is the next hop's bus (Linux
/// `dmar_parse_one_dev_scope`, `ir_parse_one_hpet_scope`).
pub fn resolve_path(cfg: &dyn ConfigRead, start_bus: u8, path: &[(u8, u8)]) -> Option<(u8, u8)> {
    let (last, hops) = path.split_last()?;
    let mut bus = start_bus;
    for &(dev, func) in hops {
        bus = cfg.read8(bus, (dev << 3) | (func & 7), 0x19);
        if bus == 0 || bus == 0xff {
            return None;
        }
    }
    Some((bus, (last.0 << 3) | (last.1 & 7)))
}

/// Resolve the DMAR scopes of the segment-0 units (`unit_of_drhd` maps a
/// DRHD index to its unit; `None` for units not driven).
pub fn resolve_scopes(
    scopes: &[narf_acpi::DmarScope],
    unit_of_drhd: &dyn Fn(u8) -> Option<u32>,
    segment_of_unit: &dyn Fn(u32) -> u16,
    cfg: &dyn ConfigRead,
) -> ScopeMap {
    let mut m = ScopeMap::default();
    for s in scopes {
        let Some(unit) = unit_of_drhd(s.drhd) else {
            continue;
        };
        let Some((bus, devfn)) = resolve_path(cfg, s.start_bus, &s.path[..s.path_len as usize])
        else {
            continue;
        };
        let rid = (u16::from(bus) << 8) | u16::from(devfn);
        match s.kind {
            narf_acpi::DMAR_SCOPE_IOAPIC => m.ioapics.push((s.enumeration_id, unit, rid)),
            narf_acpi::DMAR_SCOPE_HPET => m.hpets.push((s.enumeration_id, unit, rid)),
            narf_acpi::DMAR_SCOPE_ENDPOINT => {
                m.pci
                    .push((unit, segment_of_unit(unit), PciScope::Rid(rid)))
            }
            narf_acpi::DMAR_SCOPE_BRIDGE => {
                let sec = cfg.read8(bus, devfn, 0x19);
                let sub = cfg.read8(bus, devfn, 0x1a);
                if sec != 0 && sec != 0xff && sub >= sec {
                    m.pci
                        .push((unit, segment_of_unit(unit), PciScope::Buses(sec, sub)));
                }
            }
            _ => {}
        }
    }
    m
}

// ── The chip ───────────────────────────────────────────────────────

/// VT-d interrupt remapping over every DRHD.
pub struct VtdIr {
    units: TcbVec<Unit>,
    eim: bool,
    scopes: ScopeMap,
    dma_active: core::sync::atomic::AtomicBool,
}

impl core::fmt::Debug for VtdIr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VtdIr")
            .field("units", &self.units.len())
            .field("eim", &self.eim)
            .finish()
    }
}

/// Why VT-d remapping stayed off.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VtdError {
    /// No DMAR, or its INTR_REMAP flag is clear.
    NotAdvertised,
    /// A register block could not be mapped.
    MapFailed,
    /// A unit lacks interrupt remapping or queued invalidation.
    UnitWithoutIr,
    /// An IOAPIC no unit's scope lists (Linux "Not all IO-APIC's listed
    /// under remapping hardware").
    IoapicNotInScope(u8),
    NoMemory,
    /// A unit did not complete the enable sequence.
    EnableFailed,
}

/// One DRHD as found in the DMAR: register block access and identity.
pub struct UnitDesc {
    pub phys: u64,
    pub segment: u16,
    pub include_all: bool,
    pub regs: Box<dyn VtdRegs>,
}

impl core::fmt::Debug for UnitDesc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnitDesc")
            .field("phys", &self.phys)
            .field("segment", &self.segment)
            .field("include_all", &self.include_all)
            .finish()
    }
}

impl VtdIr {
    /// The unit and source validation for `source` (Linux
    /// `map_ioapic_to_iommu` / `map_hpet_to_iommu` / `map_dev_to_ir`).
    pub fn route(&self, source: IrSource) -> Option<(u32, Sid)> {
        match source {
            IrSource::Ioapic(id) => self
                .scopes
                .ioapics
                .iter()
                .find(|e| e.0 == id)
                .map(|e| (e.1, Sid::Exact(e.2))),
            IrSource::Hpet(id) => self
                .scopes
                .hpets
                .iter()
                .find(|e| e.0 == id)
                .map(|e| (e.1, Sid::Exact(e.2))),
            IrSource::Pci {
                segment,
                rid,
                exact,
            } => {
                let bus = (rid >> 8) as u8;
                let unit = self
                    .scopes
                    .pci
                    .iter()
                    .find(|(_, seg, s)| {
                        *seg == segment
                            && match *s {
                                PciScope::Rid(r) => r == rid,
                                PciScope::Buses(lo, hi) => (lo..=hi).contains(&bus),
                            }
                    })
                    .map(|e| e.0)
                    .or_else(|| {
                        self.units
                            .iter()
                            .position(|u| u.include_all && u.segment == segment)
                            .map(|i| i as u32)
                    })?;
                let sid = if exact {
                    Sid::Exact(rid)
                } else {
                    Sid::Buses(bus, bus)
                };
                Some((unit, sid))
            }
        }
    }

    /// Build the units over `descs` (DMAR order) and resolved `scopes`,
    /// allocate their tables and enable remapping on each. `eim`: use
    /// 32-bit destinations (x2APIC on, every unit has EIM, firmware did not
    /// opt out). On failure every unit already enabled is turned off.
    pub fn bring_up(
        descs: Vec<UnitDesc>,
        scopes: ScopeMap,
        eim: bool,
        ioapic_ids: &[u8],
    ) -> Result<Self, VtdError> {
        for &id in ioapic_ids {
            if !scopes.ioapics.iter().any(|e| e.0 == id) {
                return Err(VtdError::IoapicNotInScope(id));
            }
        }
        let mut units = TcbVec::new();
        units.reserve(descs.len());
        for d in descs {
            let ecap = d.regs.read64(DMAR_ECAP_REG);
            if ecap & ECAP_IR == 0 || ecap & ECAP_QIS == 0 {
                return Err(VtdError::UnitWithoutIr);
            }
            let cap = d.regs.read64(DMAR_CAP_REG);
            let nomem = |_| VtdError::NoMemory;
            units.push(Unit {
                phys: d.phys,
                regs: d.regs,
                segment: d.segment,
                include_all: d.include_all,
                cap,
                irt: Pages::new(IRT_ORDER).map_err(nomem)?,
                queue: Pages::new(0).map_err(nomem)?,
                status: Pages::new(0).map_err(nomem)?,
                used: IrqSafeSpinLock::new({
                    let mut used = TcbVec::new();
                    used.resize((IRT_ENTRIES / 64) as usize, 0);
                    used
                }),
                qi: IrqSafeSpinLock::new(Qi { tail: 0, seq: 0 }),
                dma_root: IrqSafeSpinLock::new(None),
                gcmd: AtomicU32::new(0),
                faults: AtomicU64::new(0),
                fault_event: AtomicU64::new(0),
            });
        }
        let ir = Self {
            units,
            eim,
            scopes,
            dma_active: core::sync::atomic::AtomicBool::new(false),
        };
        for (i, u) in ir.units.iter().enumerate() {
            if u.enable(eim).is_err() {
                for done in &ir.units[..=i] {
                    done.disable();
                }
                return Err(VtdError::EnableFailed);
            }
        }
        Ok(ir)
    }

    /// Units driven.
    pub fn unit_count(&self) -> usize {
        self.units.len()
    }

    /// Physical base of `unit`'s remapping table.
    pub fn table_phys(&self, unit: u32) -> Option<u64> {
        self.units.get(unit as usize).map(|u| u.irt.phys)
    }

    /// Deliver every unit's fault events to `vector` on APIC `dest` (Linux
    /// `dmar_set_interrupt`), then clear what was recorded before
    /// (`enable_drhd_fault_handling`). `false` when `dest` does not fit the
    /// 8-bit destination without x2APIC mode.
    pub fn set_fault_interrupt(&self, vector: u8, dest: u32) -> bool {
        if !self.program_fault_interrupt(vector, dest) {
            return false;
        }
        self.handle_fault_interrupt();
        true
    }

    /// [`Self::set_fault_interrupt`] without clearing the recorded faults:
    /// the chip half of the interrupt's startup, run under the interrupt
    /// core's descriptor lock.
    pub fn program_fault_interrupt(&self, vector: u8, dest: u32) -> bool {
        if !self.eim && dest > 0xff {
            return false;
        }
        for u in &self.units {
            u.fault_event.store(
                FAULT_EVENT_SET | (u64::from(dest) << 8) | u64::from(vector),
                Ordering::Release,
            );
            u.program_fault_event();
        }
        true
    }

    /// The fault-event interrupt's `irq_set_affinity` (Linux
    /// `msi_domain_set_affinity` → `dmar_msi_write`): aim every unit's
    /// message at APIC `dest`, keeping its vector and mask. `false`, with
    /// nothing changed, when `dest` does not fit without x2APIC mode.
    pub fn retarget_fault_interrupt(&self, dest: u32) -> bool {
        if !self.eim && dest > 0xff {
            return false;
        }
        for u in &self.units {
            let ev = u.fault_event.load(Ordering::Acquire);
            if ev & FAULT_EVENT_SET == 0 {
                continue;
            }
            u.fault_event.store(
                FAULT_EVENT_SET | (u64::from(dest) << 8) | (ev & 0xff),
                Ordering::Release,
            );
            u.write_fault_msg();
        }
        true
    }

    /// The fault-event handler (Linux `dmar_fault`): log and clear every
    /// unit's recorded faults; returns how many there were.
    pub fn handle_fault_interrupt(&self) -> u64 {
        self.units.iter().map(|u| u.poll_faults()).sum()
    }

    /// Faults logged so far, without reading the units.
    pub fn fault_count(&self) -> u64 {
        self.units
            .iter()
            .map(|u| u.faults.load(Ordering::Relaxed))
            .sum()
    }

    /// `[FECTL, FEDATA, FEADDR, FEUADDR]` of `unit`.
    pub fn fault_event_regs(&self, unit: u32) -> Option<[u32; 4]> {
        let u = self.units.get(unit as usize)?;
        Some(
            [
                DMAR_FECTL_REG,
                DMAR_FEDATA_REG,
                DMAR_FEADDR_REG,
                DMAR_FEUADDR_REG,
            ]
            .map(|r| u.regs.read32(r)),
        )
    }

    /// The live 128-bit entry `index` of `unit`.
    pub fn read_irte(&self, unit: u32, index: u32) -> Option<[u64; 2]> {
        let u = self.units.get(unit as usize)?;
        if index >= IRT_ENTRIES {
            return None;
        }
        let p = narf_memory::PhysAddr::new(u.irt.phys + u64::from(index) * 16).kernel_ptr::<u64>();
        // SAFETY: inside the unit's table.
        Some(unsafe {
            [
                core::ptr::read_volatile(p),
                core::ptr::read_volatile(p.add(1)),
            ]
        })
    }
}

impl IrChip for VtdIr {
    fn name(&self) -> &'static str {
        "VT-d"
    }

    fn x2apic(&self) -> bool {
        self.eim
    }

    fn ioapic_index(&self, _pin: u32) -> Option<u32> {
        None
    }

    fn covers(&self, source: IrSource) -> bool {
        self.route(source).is_some()
    }

    fn alloc(&self, source: IrSource, count: u32, index: Option<u32>) -> Result<IrteRef, IrError> {
        let (unit, _) = self.route(source).ok_or(IrError::NoUnit)?;
        let u = &self.units[unit as usize];
        let at = u.take(count, index).ok_or(IrError::NoSpace)?;
        Ok(IrteRef { unit, index: at })
    }

    fn free(&self, _source: IrSource, first: IrteRef, count: u32) {
        let Some(u) = self.units.get(first.unit as usize) else {
            return;
        };
        for i in first.index..first.index + count {
            u.store_irte(i, [0, 0]);
        }
        let _ = u.submit(&[qi_iec(first.index, count.trailing_zeros())]);
        u.give_back(first.index, count);
    }

    fn write(&self, source: IrSource, at: IrteRef, target: &IrTarget) -> Result<(), IrError> {
        let (unit, sid) = self.route(source).ok_or(IrError::NoUnit)?;
        if unit != at.unit || at.index >= IRT_ENTRIES {
            return Err(IrError::NoUnit);
        }
        if !self.eim && target.dest > 0xff {
            return Err(IrError::Unreachable);
        }
        let u = &self.units[unit as usize];
        u.store_irte(at.index, irte(target, self.eim, sid));
        u.submit(&[qi_iec(at.index, 0)])
    }

    fn msi_message(&self, first: IrteRef) -> (u64, u32) {
        msi_message(first.index)
    }

    fn ioapic_rte(&self, first: IrteRef, vector: u8, flags: u32) -> (u32, u32) {
        ioapic_rte(first.index, vector, flags)
    }

    fn resume(&self) -> Result<(), IrError> {
        let mut result = Ok(());
        for u in &self.units {
            if u.enable(self.eim).is_err()
                || (self.dma_active.load(Ordering::Acquire) && u.resume_dma().is_err())
            {
                result = Err(IrError::Hardware);
            }
        }
        result
    }

    fn disable(&self) {
        for u in &self.units {
            u.disable();
        }
    }

    fn faults(&self) -> u64 {
        self.units
            .iter()
            .map(|u| {
                u.poll_faults();
                u.faults.load(Ordering::Relaxed)
            })
            .sum()
    }
}

/// Find, check and enable every DRHD of the firmware DMAR.
pub fn enable(x2apic: bool) -> Result<VtdIr, VtdError> {
    if !narf_acpi::is_dmar_known() || !narf_acpi::dmar_intr_remap_supported() {
        return Err(VtdError::NotAdvertised);
    }
    let mut drhds = [narf_acpi::DmarDrhd::default(); narf_acpi::MAX_DMAR_DRHDS];
    let n = narf_acpi::copy_dmar_drhds(&mut drhds);
    if n == 0 {
        return Err(VtdError::NotAdvertised);
    }
    let mut descs = Vec::with_capacity(n);
    let mut all_eim = true;
    for d in &drhds[..n] {
        // SAFETY: a DRHD register base from the firmware DMAR.
        let probe = unsafe { MmioRegs::map(d.register_base, 0x1000) }.ok_or(VtdError::MapFailed)?;
        let cap = probe.read64(DMAR_CAP_REG);
        let ecap = probe.read64(DMAR_ECAP_REG);
        all_eim &= ecap & ECAP_EIM != 0;
        // The fault-recording registers may sit past the first page.
        let end = cap_fault_reg_offset(cap) + cap_num_fault_regs(cap) * 16;
        let regs: Box<dyn VtdRegs> = if end > 0x1000 {
            // SAFETY: as above.
            Box::new(
                unsafe { MmioRegs::map(d.register_base, end.next_multiple_of(0x1000)) }
                    .ok_or(VtdError::MapFailed)?,
            )
        } else {
            Box::new(probe)
        };
        descs.push(UnitDesc {
            phys: d.register_base,
            segment: d.segment,
            include_all: d.include_all_pci,
            regs,
        });
    }
    let opt_out = narf_acpi::dmar_x2apic_opt_out();
    let eim = x2apic && all_eim && !opt_out;
    if x2apic && !eim {
        let _ = writeln!(
            narf_console::Writer,
            "  irq-remap: VT-d without x2APIC destinations ({})",
            if opt_out {
                "firmware x2APIC opt-out"
            } else {
                "a unit lacks EIM"
            }
        );
    }
    let segments: Vec<u16> = descs.iter().map(|d| d.segment).collect();
    let scopes = resolve_scopes(
        &narf_acpi::dmar_scopes(),
        &|drhd| ((drhd as usize) < n).then_some(u32::from(drhd)),
        &|unit| segments[unit as usize],
        &PortConfig,
    );
    let mut ioapics = [narf_acpi::IoApic::default(); narf_acpi::MAX_IOAPICS];
    let nio = narf_acpi::copy_ioapics(&mut ioapics);
    let ids: Vec<u8> = ioapics[..nio].iter().map(|io| io.id).collect();
    VtdIr::bring_up(descs, scopes, eim, &ids)
}
