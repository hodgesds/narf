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
    ContextEntry, QiDesc, RootEntry, CTX_AW_48BIT, CTX_AW_MASK, QI_GRAN_DOMAIN, QI_GRAN_GLOBAL,
};

use crate::{
    iommu::{Bdf, DirectMapping, IommuHw, IommuPerms, PageTableFormat, PT_IOVA_BITS, PT_LEVELS},
    IoError,
};

use super::{
    resolve_path, ConfigRead, Pages, PciScope, PortConfig, Unit, VtdIr, DMAR_ECAP_REG,
    DMAR_GCMD_REG, DMAR_GSTS_REG, DMA_GCMD_TE, DMA_GSTS_TES,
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
const ECAP_PASSTHROUGH: u64 = 1 << 6;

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
    identity: Pages,
    contexts: Vec<(u8, Pages)>,
    failed: bool,
}

impl Root {
    fn new(identity_domain: u16, unit_cap: u64) -> Result<Self, IoError> {
        let top = Pages::new(0)?;
        let identity = Pages::new(0)?;
        let mut context = ContextEntry::passthrough(identity_domain);
        // Passthrough uses the unit's largest supported address width.
        // The caller has already checked that SAGAW includes four levels.
        let largest_aw = ((unit_cap >> 8) & 0x1f).ilog2();
        context.hi = (context.hi & !CTX_AW_MASK) | u64::from(largest_aw);
        let bus_entry = RootEntry::present(identity.phys);
        initialize_page(&identity, context.lo, context.hi);
        initialize_page(&top, bus_entry.lo, bus_entry.hi);
        Ok(Self {
            top,
            identity,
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
        let src = narf_memory::PhysAddr::new(self.identity.phys).kernel_ptr::<u8>();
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
                // Before replacing a default passthrough context, drain
                // DMA and forget its cached domain as well as the new one.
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
        if unit.cap & CAP_48_BIT == 0
            || unit.regs.read64(DMAR_ECAP_REG) & ECAP_PASSTHROUGH == 0
            || bits < 32
            || nd > 6
        {
            return Err(EnableError::UnsupportedUnit);
        }
        iova_bits = iova_bits.min(bits);
        domain_limit = domain_limit.min(1 << (4 + 2 * nd));
    }
    // Reserve the highest supported ID for the startup passthrough context.
    // Domain zero stays reserved for VT-d caching mode.
    domain_limit -= 1;
    let roots = chip
        .units
        .iter()
        .map(|unit| Root::new(domain_limit as u16, unit.cap))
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
