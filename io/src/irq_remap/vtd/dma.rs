// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2006-2026 Intel Corporation
// SPDX-FileCopyrightText: NARF contributors
// Linux v7.4-rc6 drivers/iommu/intel/{dmar.c,iommu.c,iommu.h}.
// NARF implementation written 2026-12-13 using arch/src/x86_64/vtd.rs
// and io/src/irq_remap/vtd.rs. See LICENSES.md for Linux kernel credits.

//! Legacy-mode VT-d second-level DMA translation. DMA and interrupt
//! remapping share each DRHD's register state and invalidation queue.

use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{fence, Ordering};

use narf_acpi::{DmarScope, DMAR_SCOPE_BRIDGE, DMAR_SCOPE_ENDPOINT};
use narf_arch::x86_64::vtd::{
    ContextEntry, QiDesc, RootEntry, CTX_AW_48BIT, QI_GRAN_DOMAIN, QI_GRAN_GLOBAL,
};

use crate::{
    iommu::{Bdf, DirectMapping, IommuHw, IommuPerms, PageTableFormat, PT_IOVA_BITS, PT_LEVELS},
    IoError,
};

use super::{
    resolve_path, ConfigRead, Pages, PciScope, PortConfig, Unit, VtdIr, DMAR_ECAP_REG,
    DMAR_GCMD_REG, DMAR_GSTS_REG, DMA_GCMD_CFI, DMA_GCMD_IRE, DMA_GCMD_QIE, DMA_GCMD_TE,
    DMA_GSTS_CFIS, DMA_GSTS_IRES, DMA_GSTS_QIES, DMA_GSTS_TES,
};

const DMAR_RTADDR_REG: u64 = 0x20;
const SRTP: u32 = 1 << 30;
const WBF: u32 = 1 << 27;
const CAP_48_BIT: u64 = 1 << (8 + CTX_AW_48BIT);
const CAP_RWBF: u64 = 1 << 4;
const CAP_CACHING: u64 = 1 << 7;
const CAP_DRAIN_READ: u64 = 1 << 55;
const CAP_DRAIN_WRITE: u64 = 1 << 54;
const ECAP_COHERENT: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnableError {
    NoInterruptRemapper,
    UnsupportedTopology,
    UnsupportedUnit,
    NoMemory,
    Hardware,
}

pub(super) struct Root {
    top: Pages,
    /// Template context table copied for a bus on first attach: every
    /// entry absent (present bit clear), so an unattached requester
    /// faults instead of passing through to all of RAM (Linux's
    /// blocking domain). This backend is only enabled for per-domain
    /// mode, so there is no identity/passthrough default to preserve.
    blocked: Pages,
    contexts: Vec<(u8, Pages)>,
    failed: bool,
}

impl Root {
    fn new() -> Result<Self, IoError> {
        let top = Pages::new(0)?;
        let blocked = Pages::new(0)?;
        let bus_entry = RootEntry::present(blocked.phys);
        initialize_page(&blocked, 0, 0);
        initialize_page(&top, bus_entry.lo, bus_entry.hi);
        Ok(Self {
            top,
            blocked,
            contexts: Vec::new(),
            failed: false,
        })
    }

    fn context(&mut self, bus: u8) -> Result<&Pages, IoError> {
        if let Some(index) = self.contexts.iter().position(|(b, _)| *b == bus) {
            return Ok(&self.contexts[index].1);
        }
        self.contexts
            .try_reserve(1)
            .map_err(|_| IoError::NoMemory)?;
        let context = Pages::new(0)?;
        let src = narf_memory::PhysAddr::new(self.blocked.phys).kernel_ptr::<u8>();
        let dst = narf_memory::PhysAddr::new(context.phys).kernel_mut_ptr::<u8>();
        // SAFETY: the immutable default and new bus context are distinct
        // owned pages. All requester entries are preserved until changed
        // individually under the unit lock.
        unsafe { core::ptr::copy_nonoverlapping(src, dst, 4096) };
        clean_page(&context);
        let entry = RootEntry::present(context.phys);
        store_entry(&self.top, bus, entry.lo, entry.hi);
        self.contexts.push((bus, context));
        Ok(&self.contexts.last().expect("context just inserted").1)
    }
}

fn initialize_page(page: &Pages, lo: u64, hi: u64) {
    let entries = narf_memory::PhysAddr::new(page.phys).kernel_mut_ptr::<[u64; 2]>();
    for index in 0..256 {
        // SAFETY: each entry belongs to a newly allocated page. It is
        // published to the device only after the full page is visible.
        unsafe { entries.add(index).write([lo, hi]) };
    }
    clean_page(page);
}

fn clean_page(page: &Pages) {
    let start = narf_memory::PhysAddr::new(page.phys).kernel_ptr::<u8>() as usize;
    crate::cache_clean(start, start + 4096);
}

fn store_entry(page: &Pages, index: u8, lo: u64, hi: u64) {
    let entry =
        narf_memory::PhysAddr::new(page.phys + u64::from(index) * 16).kernel_mut_ptr::<u64>();
    // SAFETY: the index names one of the 256 records in the owned page.
    // The caller serializes writers. A root pointer can be redirected to a
    // copy of its context table, or a context can be cleared or installed
    // over an absent entry. The walker consumes hi when present.
    unsafe {
        if lo & 1 != 0 {
            entry.add(1).write_volatile(hi);
            fence(Ordering::Release);
        }
        entry.write_volatile(lo);
    }
    crate::cache_clean(entry as usize, entry as usize + 16);
}

fn invalidate_iotlb(cap: u64, domain: Option<u16>) -> [u64; 2] {
    let granularity = if domain.is_some() {
        QI_GRAN_DOMAIN
    } else {
        QI_GRAN_GLOBAL
    };
    let descriptor = QiDesc::iotlb_inv(granularity, domain.unwrap_or(0), 0);
    let drain =
        ((cap & CAP_DRAIN_READ != 0) as u64) << 7 | ((cap & CAP_DRAIN_WRITE != 0) as u64) << 6;
    [descriptor.qw0 | drain, descriptor.qw1]
}

impl Unit {
    fn flush_write_buffer(&self) -> Result<(), IoError> {
        if self.cap & CAP_RWBF != 0 {
            self.regs
                .write32(DMAR_GCMD_REG, self.gcmd.load(Ordering::Acquire) | WBF);
            self.wait_sts(WBF, false).map_err(|_| IoError::Timeout)?;
        }
        Ok(())
    }

    fn invalidate_contexts(&self, domain: Option<u16>) -> Result<(), IoError> {
        let descriptor = QiDesc::cc_inv(QI_GRAN_GLOBAL, 0, 0);
        self.submit(&[
            [descriptor.qw0, descriptor.qw1],
            invalidate_iotlb(self.cap, domain),
        ])
        .map_err(|_| IoError::Timeout)
    }

    pub(super) fn resume_dma(&self) -> Result<(), IoError> {
        let state = self.dma_root.lock();
        let root = state.as_ref().ok_or(IoError::NotMapped)?;
        if self.regs.read32(DMAR_GSTS_REG) & DMA_GSTS_TES != 0 {
            self.command(DMA_GCMD_TE, false, DMA_GSTS_TES)
                .map_err(|_| IoError::Timeout)?;
        }
        self.flush_write_buffer()?;
        self.regs.write64(DMAR_RTADDR_REG, root.top.phys);
        self.regs
            .write32(DMAR_GCMD_REG, self.gcmd.load(Ordering::Acquire) | SRTP);
        self.wait_sts(SRTP, true).map_err(|_| IoError::Timeout)?;
        self.invalidate_contexts(None)?;
        self.command(DMA_GCMD_TE, true, DMA_GSTS_TES)
            .map_err(|_| IoError::Timeout)
    }

    fn program_context(&self, bdf: Bdf, entry: ContextEntry, domain: u16) -> Result<(), IoError> {
        let mut state = self.dma_root.lock();
        let root = state.as_mut().ok_or(IoError::NotMapped)?;
        if root.failed || self.regs.read32(DMAR_GSTS_REG) & DMA_GSTS_TES == 0 {
            return Err(IoError::Timeout);
        }
        self.flush_write_buffer()?;
        let page = root.context(bdf.bus())?;
        let index = bdf.devfn();
        store_entry(page, index, 0, 0);
        let result = (|| {
            if entry.is_present() {
                // Before replacing a default blocking context, drain
                // DMA and forget any cached entry as well as the new one.
                self.invalidate_contexts(None)?;
                store_entry(page, index, entry.lo, entry.hi);
            }
            self.invalidate_contexts(Some(domain))
        })();
        if result.is_err() {
            // A failed attach is never recorded by the DMA core. Clear the
            // entry and mark the unit unusable. The caller keeps any page
            // table the hardware could have cached.
            store_entry(page, index, 0, 0);
            root.failed = true;
            return Err(IoError::Timeout);
        }
        Ok(())
    }

    fn flush_domain(&self, domain: u16) -> Result<(), IoError> {
        let mut state = self.dma_root.lock();
        let root = state.as_mut().ok_or(IoError::NotMapped)?;
        if root.failed || self.regs.read32(DMAR_GSTS_REG) & DMA_GSTS_TES == 0 {
            return Err(IoError::Timeout);
        }
        if self
            .submit(&[invalidate_iotlb(self.cap, Some(domain))])
            .is_err()
        {
            root.failed = true;
            return Err(IoError::Timeout);
        }
        Ok(())
    }
}

fn covers(scope: PciScope, bdf: Bdf) -> bool {
    match scope {
        PciScope::Rid(rid) => rid == bdf.raw(),
        PciScope::Buses(lo, hi) => (lo..=hi).contains(&bdf.bus()),
    }
}

fn resolve_pci_scope(scope: &DmarScope, cfg: &dyn ConfigRead) -> Option<PciScope> {
    let (bus, devfn) = resolve_path(
        cfg,
        scope.start_bus,
        &scope.path[..usize::from(scope.path_len)],
    )?;
    match scope.kind {
        DMAR_SCOPE_ENDPOINT => Some(PciScope::Rid(Bdf::new(bus, devfn >> 3, devfn & 7).raw())),
        DMAR_SCOPE_BRIDGE => {
            let sec = cfg.read8(bus, devfn, 0x19);
            let sub = cfg.read8(bus, devfn, 0x1a);
            (sec != 0 && sec != 0xff && sub >= sec).then_some(PciScope::Buses(sec, sub))
        }
        _ => None,
    }
}

pub(super) struct VtdDma<'a> {
    chip: &'a VtdIr,
    reserved: Vec<(PciScope, DirectMapping)>,
    iova_bits: u8,
    domain_limit: u32,
}

impl VtdDma<'_> {
    fn unit(&self, bdf: Bdf) -> Result<&Unit, IoError> {
        let mut specific = self
            .chip
            .scopes
            .pci
            .iter()
            .filter_map(|&(index, segment, scope)| {
                (segment == 0 && covers(scope, bdf)).then_some(index as usize)
            });
        let unit = if let Some(first) = specific.next() {
            if specific.any(|other| other != first) {
                return Err(IoError::DomainMismatch);
            }
            &self.chip.units[first]
        } else {
            self.chip
                .units
                .iter()
                .find(|u| u.include_all)
                .ok_or(IoError::NotMapped)?
        };
        Ok(unit)
    }
}

impl IommuHw for VtdDma<'_> {
    fn name(&self) -> &'static str {
        "VT-d"
    }

    fn format(&self) -> PageTableFormat {
        PageTableFormat::VtdSecondStage
    }

    fn coherent_walk(&self) -> bool {
        self.chip
            .units
            .iter()
            .all(|u| u.regs.read64(DMAR_ECAP_REG) & ECAP_COHERENT != 0)
    }

    fn iova_bits(&self) -> u8 {
        self.iova_bits
    }

    fn attach(&self, bdf: Bdf, domain: u16, root: u64, levels: u8) -> Result<(), IoError> {
        if levels != PT_LEVELS || domain == 0 || u32::from(domain) >= self.domain_limit {
            return Err(IoError::DomainMismatch);
        }
        let unit = self.unit(bdf)?;
        unit.program_context(
            bdf,
            ContextEntry::legacy(root, domain, CTX_AW_48BIT),
            domain,
        )
    }

    fn detach(&self, bdf: Bdf, domain: u16) -> Result<(), IoError> {
        self.unit(bdf)?
            .program_context(bdf, ContextEntry::default(), domain)
    }

    fn block_unattached(&self) -> Result<(), IoError> {
        // Blocked by construction: `enable` installs root tables whose
        // default context entries are absent before translation is
        // switched on, and `detach` clears the entry again. There is
        // no passthrough entry to revoke here.
        Ok(())
    }

    fn flush_iotlb(&self, domain: u16, _iova: u64, _len: u64) -> Result<(), IoError> {
        for unit in &self.chip.units {
            unit.flush_domain(domain)?;
        }
        Ok(())
    }

    fn sync_map(&self, domain: u16, _iova: u64, _len: u64) -> Result<(), IoError> {
        for unit in &self.chip.units {
            if unit.cap & CAP_CACHING != 0 {
                unit.flush_domain(domain)?;
            } else if unit.cap & CAP_RWBF != 0 {
                let _dma = unit.dma_root.lock();
                unit.flush_write_buffer()?;
            }
        }
        Ok(())
    }

    fn direct_mappings(&self, bdf: Bdf) -> Vec<DirectMapping> {
        self.reserved
            .iter()
            .filter_map(|&(scope, range)| covers(scope, bdf).then_some(range))
            .collect()
    }
}

pub(crate) fn enable() -> Result<&'static dyn IommuHw, EnableError> {
    let chip = crate::irq_remap::vtd_chip().ok_or(EnableError::NoInterruptRemapper)?;
    let rmrrs = narf_acpi::dmar_dma_regions().ok_or(EnableError::UnsupportedTopology)?;
    let mut reserved = Vec::new();
    for range in rmrrs.into_iter().filter(|r| r.segment == 0) {
        // Like arch_rmrr_sanity_check, map only ranges the firmware
        // memory map set aside. A DMAR scope alone cannot expose RAM.
        if !narf_boot::x86_64::firmware_memory_map().any(|region| {
            matches!(region.e820_type, 2 | 4)
                && range.start >= region.start
                && range.end.saturating_sub(region.start) <= region.len
        }) {
            return Err(EnableError::UnsupportedTopology);
        }
        for scope in &range.scopes {
            let scope =
                resolve_pci_scope(scope, &PortConfig).ok_or(EnableError::UnsupportedTopology)?;
            reserved.push((
                scope,
                DirectMapping {
                    start: range.start,
                    end: range.end,
                    perms: IommuPerms::READ_WRITE,
                },
            ));
        }
    }
    let n_pci_scopes = narf_acpi::dmar_scopes()
        .iter()
        .filter(|s| matches!(s.kind, DMAR_SCOPE_ENDPOINT | DMAR_SCOPE_BRIDGE))
        .count();
    if chip.units.iter().any(|u| u.segment != 0)
        || chip.scopes.pci.len() != n_pci_scopes
        || chip.units.iter().filter(|u| u.include_all).count() > 1
    {
        return Err(EnableError::UnsupportedTopology);
    }
    let mut iova_bits = PT_IOVA_BITS;
    let mut domain_limit = 1 << 16;
    for unit in &chip.units {
        let bits = ((unit.cap >> 16) & 0x3f) as u8 + 1;
        let nd = unit.cap & 7;
        // No ECAP.PT requirement: unattached devices get absent
        // (blocking) contexts, never passthrough ones.
        if unit.cap & CAP_48_BIT == 0 || bits < 32 || nd > 6 {
            return Err(EnableError::UnsupportedUnit);
        }
        iova_bits = iova_bits.min(bits);
        domain_limit = domain_limit.min(1 << (4 + 2 * nd));
    }
    // Domain zero stays reserved for VT-d caching mode; no ID is
    // reserved for a passthrough context any more.
    let roots = chip
        .units
        .iter()
        .map(|_| Root::new())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| EnableError::NoMemory)?;
    // Publish ownership before loading any root pointer. Even on failure,
    // the IRQ backend keeps the units and all DMA roots alive.
    for (unit, root) in chip.units.iter().zip(roots) {
        *unit.dma_root.lock() = Some(root);
    }
    for (index, unit) in chip.units.iter().enumerate() {
        if unit.resume_dma().is_err() {
            for touched in &chip.units[..=index] {
                let _ = touched.command(DMA_GCMD_TE, false, DMA_GSTS_TES);
            }
            return Err(EnableError::Hardware);
        }
    }
    chip.dma_active.store(true, Ordering::Release);
    Ok(Box::leak(Box::new(VtdDma {
        chip,
        reserved,
        iova_bits,
        domain_limit,
    })))
}

/// Fail-closed hardware blocking: install root tables whose every
/// context entry is absent and switch translation on, for every
/// DRHD unit, whether or not the full DMA backend could come up
/// (unsupported topology/unit, no interrupt remapper). A requester
/// then faults instead of reaching RAM. With a live chip the roots
/// are owned by its units (resume re-programs them); without one
/// the roots are leaked and the units programmed directly,
/// including context-cache and IOTLB global invalidation for any
/// translation firmware/a previous kernel left cached.
pub(crate) fn block_all() -> Result<(), EnableError> {
    if let Some(chip) = crate::irq_remap::vtd_chip() {
        let mut result = Ok(());
        for unit in &chip.units {
            {
                let mut state = unit.dma_root.lock();
                if state.is_none() {
                    match Root::new() {
                        Ok(root) => *state = Some(root),
                        Err(_) => result = Err(EnableError::NoMemory),
                    }
                }
            }
            if unit.resume_dma().is_err() {
                result = Err(EnableError::Hardware);
            }
        }
        if result.is_ok() {
            chip.dma_active.store(true, Ordering::Release);
        }
        return result;
    }
    // No chip: interrupt remapping never came up. Program each
    // DRHD directly (Linux `intel_iommu_init` root-table install +
    // `dmar_enable_translation`, blocking contexts only).
    use super::{MmioRegs, VtdRegs, DMAR_ECAP_REG};
    const DMAR_CCMD_REG: u64 = 0x28;
    const CCMD_ICC: u64 = 1 << 63;
    const CCMD_CIRG_GLOBAL: u64 = 1 << 61;
    const IOTLB_IVT: u64 = 1 << 63;
    const IOTLB_IIRG_GLOBAL: u64 = 1 << 60;
    let mut drhds = [narf_acpi::DmarDrhd::default(); narf_acpi::MAX_DMAR_DRHDS];
    let n = narf_acpi::copy_dmar_drhds(&mut drhds);
    if n == 0 {
        return Err(EnableError::NoInterruptRemapper);
    }
    let mut roots = Vec::new();
    let mut result = Ok(());
    for d in &drhds[..n] {
        // SAFETY: a DRHD register base from the firmware DMAR.
        let Some(regs) = (unsafe { MmioRegs::map(d.register_base, 0x1000) }) else {
            result = Err(EnableError::Hardware);
            continue;
        };
        let root = match Root::new() {
            Ok(root) => root,
            Err(_) => {
                result = Err(EnableError::NoMemory);
                continue;
            }
        };
        let wait = |mask: u32, set: bool| -> bool {
            let mut spins = 0u32;
            while (regs.read32(DMAR_GSTS_REG) & mask != 0) != set {
                spins += 1;
                if spins > 1_000_000 {
                    return false;
                }
                core::hint::spin_loop();
            }
            true
        };
        // Translation off while the root moves, then SRTP + TE.
        let gsts = regs.read32(DMAR_GSTS_REG);
        let mut gcmd = 0u32;
        for (sts, cmd) in [
            (DMA_GSTS_TES, DMA_GCMD_TE),
            (DMA_GSTS_QIES, DMA_GCMD_QIE),
            (DMA_GSTS_IRES, DMA_GCMD_IRE),
            (DMA_GSTS_CFIS, DMA_GCMD_CFI),
        ] {
            if gsts & sts != 0 {
                gcmd |= cmd;
            }
        }
        if gsts & DMA_GSTS_TES != 0 {
            regs.write32(DMAR_GCMD_REG, gcmd & !DMA_GCMD_TE);
            if !wait(DMA_GSTS_TES, false) {
                result = Err(EnableError::Hardware);
            }
        }
        regs.write64(DMAR_RTADDR_REG, root.top.phys);
        regs.write32(DMAR_GCMD_REG, (gcmd & !DMA_GCMD_TE) | SRTP);
        if !wait(SRTP, true) {
            result = Err(EnableError::Hardware);
        }
        // Context-cache global invalidation (CCMD), then IOTLB
        // global invalidation at ECAP.IRO-derived offset.
        regs.write64(DMAR_CCMD_REG, CCMD_ICC | CCMD_CIRG_GLOBAL);
        let mut spins = 0u32;
        while regs.read64(DMAR_CCMD_REG) & CCMD_ICC != 0 {
            spins += 1;
            if spins > 1_000_000 {
                result = Err(EnableError::Hardware);
                break;
            }
            core::hint::spin_loop();
        }
        let ecap = regs.read64(DMAR_ECAP_REG);
        let iotlb_off = ((ecap >> 8) & 0x3ff) * 16 + 8;
        if iotlb_off + 8 <= 0x1000 {
            regs.write64(iotlb_off, IOTLB_IVT | IOTLB_IIRG_GLOBAL);
            spins = 0;
            while regs.read64(iotlb_off) & IOTLB_IVT != 0 {
                spins += 1;
                if spins > 1_000_000 {
                    result = Err(EnableError::Hardware);
                    break;
                }
                core::hint::spin_loop();
            }
        }
        regs.write32(DMAR_GCMD_REG, gcmd | DMA_GCMD_TE);
        if !wait(DMA_GSTS_TES, true) {
            result = Err(EnableError::Hardware);
        }
        roots.push(root);
    }
    // Roots must outlive the units that walk them.
    Box::leak(Box::new(roots));
    result
}
