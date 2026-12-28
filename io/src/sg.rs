// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Scatter-gather DMA payloads: a list of page frames under one capability
//! (Linux `struct bio` + `bio_vec` as the device sees them after
//! `blk_rq_map_sg`).
//!
//! A [`PageList`] names order-0 frames a caller already owns (page-cache
//! pages, a filesystem's node buffers); registering it mints a
//! `Cap<PageList, Write>` exactly as [`crate::register_with_cap`] does for a
//! [`DmaBuffer`](crate::DmaBuffer), and a device resolves the `Read`
//! derivative back to the list through the same epoch-gated registry. In
//! per-domain IOMMU mode every page is mapped into the device's domain when
//! the list is bound to a device ([`PageList::map_into`], normally via
//! `DmaDevice::map_sg`) and unmapped when the list drops; in identity /
//! disabled mode the device address is the frame address. In per-domain
//! mode an unmapped list yields no device address at all
//! ([`PageList::dma_addr`] is `None`, [`PageList::segments`] is empty):
//! physical segment addresses are never handed out under translation,
//! the streaming counterpart of refusing unscoped coherent allocation. [`PageList::segments`] merges physically adjacent pages so
//! a driver builds the fewest descriptors (`blk_rq_map_sg`'s coalescing).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_capabilities::{CapKind, CapType};
use narf_lib::id::DomainId;
use narf_lib::tcb_arena::{TcbBox, TcbVec};
use narf_memory::{PhysAddr, PAGE_SIZE};

use crate::{iommu, IoError};

/// A physically contiguous run of a [`PageList`] as a device sees it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Device address (IOVA in per-domain mode, else physical).
    pub dma: u64,
    /// Length in bytes.
    pub len: u32,
}

/// A list of page frames that together carry `len` bytes of payload: page
/// `i` holds bytes `i * PAGE_SIZE ..`, the last page possibly partially.
pub struct PageList {
    // Explicit views for reserved coherent pools outside the RAM direct map.
    cpu_views: Option<TcbVec<usize>>,
    pages: TcbVec<PhysAddr>,
    len: usize,
    domain: DomainId,
    /// Per-domain IOMMU mapping: the domain and one IOVA per page.
    iommu: Option<TcbBox<(Arc<iommu::IommuDomain>, TcbVec<u64>)>>,
    /// Terminal teardown failure: never retry already-released IOVAs.
    unmap_error: Option<IoError>,
    /// What keeps the frames allocated, dropped with the list (a bio's page
    /// references: the pages go only after the last command over them).
    owner: Option<Box<dyn core::any::Any + Send + Sync>>,
}

impl core::fmt::Debug for PageList {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PageList")
            .field("pages", &self.pages.len())
            .field("len", &self.len)
            .field("mapped", &self.iommu.is_some())
            .finish()
    }
}

impl CapType for PageList {
    const KIND: CapKind = CapKind::DmaPageList;
}

impl PageList {
    /// `len` bytes over `pages`: every frame page aligned, enough of them
    /// to hold `len` (`InvalidLength` otherwise). The caller keeps the
    /// frames allocated for as long as the list — and any device command
    /// naming it — lives.
    pub fn new(pages: Vec<PhysAddr>, len: usize, domain: DomainId) -> Result<Self, IoError> {
        let page = PAGE_SIZE as usize;
        if pages.is_empty() || len == 0 || len > pages.len() * page {
            return Err(IoError::InvalidPageList);
        }
        if pages.iter().any(|p| p.raw() as usize % page != 0) {
            return Err(IoError::InvalidPageList);
        }
        Ok(Self {
            cpu_views: None,
            pages: pages.into_iter().collect(),
            len,
            domain,
            iommu: None,
            unmap_error: None,
            owner: None,
        })
    }

    pub(crate) fn with_cpu_views(mut self, views: Vec<usize>) -> Self {
        assert_eq!(views.len(), self.pages.len());
        self.cpu_views = Some(views.into_iter().collect());
        self
    }
    pub(crate) fn copy_cpu_views_from(mut self, other: &Self) -> Self {
        self.cpu_views = other.cpu_views.clone();
        self
    }

    /// Give the list ownership of what keeps its frames allocated: `owner`
    /// drops with the list, i.e. after the last command naming it completed.
    /// A caller whose wait may end early (a killable read) parks the frames
    /// here instead of freeing them under a device still writing them.
    pub fn with_owner(mut self, owner: Box<dyn core::any::Any + Send + Sync>) -> Self {
        self.owner = Some(owner);
        self
    }

    /// Payload bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Frames in the list.
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// Frame `i`.
    pub fn page(&self, i: usize) -> Option<PhysAddr> {
        self.pages.get(i).copied()
    }

    pub fn domain(&self) -> DomainId {
        self.domain
    }

    /// Whether every frame is mapped into a per-domain IOMMU domain.
    pub fn is_mapped(&self) -> bool {
        self.unmap_error.is_none()
            && self
                .iommu
                .as_ref()
                .is_some_and(|mapping| mapping.1.len() == self.pages.len())
    }

    /// Device address of frame `i`: the IOVA when mapped, the physical
    /// address in identity / disabled mode, and `None` in per-domain
    /// mode when the list was never mapped — a physical address there
    /// would fault on an attached device or, worse, reach RAM through
    /// an unattached one.
    pub fn dma_addr(&self, i: usize) -> Option<u64> {
        if self.unmap_error.is_some() {
            return None;
        }
        match &self.iommu {
            Some(m) => m.1.get(i).copied(),
            None if !iommu::mode().identity_dma_allowed() => None,
            None => self.pages.get(i).map(|p| p.raw()),
        }
    }

    /// CPU view of frame `i`: retained pool mapping or the RAM direct map.
    pub fn cpu_ptr(&self, i: usize) -> Option<*mut u8> {
        if let Some(views) = &self.cpu_views {
            return views.get(i).map(|&p| p as *mut u8);
        }
        self.pages.get(i).map(|p| p.kernel_mut_ptr::<u8>())
    }

    /// The segments covering bytes `offset .. offset + len` of the payload,
    /// adjacent frames merged. `None` when the range is outside the list.
    pub fn segments_in(&self, offset: usize, len: usize) -> Option<Vec<Segment>> {
        let end = offset.checked_add(len)?;
        if end > self.len || len == 0 {
            return None;
        }
        let page = PAGE_SIZE as usize;
        let mut out: Vec<Segment> = Vec::new();
        let mut at = offset;
        while at < end {
            let i = at / page;
            let in_page = at % page;
            let take = (page - in_page).min(end - at);
            let dma = self.dma_addr(i)? + in_page as u64;
            match out.last_mut() {
                Some(last) if last.dma + last.len as u64 == dma => last.len += take as u32,
                _ => out.push(Segment {
                    dma,
                    len: take as u32,
                }),
            }
            at += take;
        }
        Some(out)
    }

    /// Every segment of the payload.
    pub fn segments(&self) -> Vec<Segment> {
        self.segments_in(0, self.len).unwrap_or_default()
    }

    /// Map every frame into `domain` so the device addresses become
    /// IOVAs, bounded by `dma_mask`, with only `dir`'s permissions
    /// (Linux `dma_map_sg(dev, sg, n, dir)` under `*dev->dma_mask`:
    /// `DMA_TO_DEVICE` maps `IOMMU_READ`, `DMA_FROM_DEVICE`
    /// `IOMMU_WRITE`). Identity / disabled IOMMU modes need no
    /// mapping; drivers should go through `DmaDevice::map_sg_dir`,
    /// which supplies the device's domain, mask and PCI-ness and
    /// refuses a domain-less device in per-domain mode.
    pub fn map_into_masked_dir(
        &mut self,
        domain: &Arc<iommu::IommuDomain>,
        dma_mask: u64,
        pci: bool,
        dir: crate::DmaDirection,
    ) -> Result<(), IoError> {
        if self.iommu.is_some() {
            return Err(IoError::DomainMismatch);
        }
        let mut iovas = TcbVec::new();
        iovas.reserve(self.pages.len());
        for p in &self.pages {
            match domain.map_below(p.raw(), PAGE_SIZE, dir.perms(), dma_mask, pci) {
                Ok(iova) => iovas.push(iova),
                Err(e) => {
                    // Retain the partial mapping so teardown can retain the
                    // backing owner if strict invalidation fails.
                    self.iommu = Some(TcbBox::new((Arc::clone(domain), iovas)));
                    if e == IoError::Timeout {
                        // As for DmaBuffer::map_into, a timed-out map may
                        // have left a cached translation, including when
                        // this was the first page and no IOVA was returned.
                        self.unmap_error = Some(e);
                    }
                    return Err(e);
                }
            }
        }
        self.iommu = Some(TcbBox::new((Arc::clone(domain), iovas)));
        Ok(())
    }

    /// [`Self::map_into_masked_dir`] bidirectional (read/write):
    /// for payloads the device genuinely both reads and writes
    /// (GPU buffers, network UMEM), not as a default for
    /// one-direction transfers.
    pub fn map_into_masked(
        &mut self,
        domain: &Arc<iommu::IommuDomain>,
        dma_mask: u64,
        pci: bool,
    ) -> Result<(), IoError> {
        self.map_into_masked_dir(domain, dma_mask, pci, crate::DmaDirection::Bidirectional)
    }

    /// [`Self::map_into_masked`] with no mask bound.
    pub fn map_into(&mut self, domain: &Arc<iommu::IommuDomain>, pci: bool) -> Result<(), IoError> {
        self.map_into_masked(domain, u64::MAX, pci)
    }

    /// Tear down a quiesced device's mappings before releasing externally
    /// owned frames. On failure the caller must retain those frames and
    /// must never submit this list again. The mapping remains pinned.
    pub fn unmap(&mut self) -> Result<(), IoError> {
        if let Some(error) = self.unmap_error {
            return Err(error);
        }
        let Some(mapping) = self.iommu.take() else {
            return Ok(());
        };
        let mut error = None;
        for &iova in &mapping.1 {
            if let Err(e) = mapping.0.unmap(iova, PAGE_SIZE) {
                error.get_or_insert(e);
            }
        }
        if let Some(error) = error {
            // Successful entries are already reusable by another request.
            // A later Drop must retain this failed list without retrying
            // those addresses and tearing down their new owners.
            self.unmap_error = Some(error);
            self.iommu = Some(mapping);
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for PageList {
    fn drop(&mut self) {
        if self.unmap().is_err() {
            if let Some(m) = self.iommu.take() {
                // Unconfirmed invalidation may still reach these frames.
                // Retain both the mapping's table and its backing owner.
                core::mem::forget(m);
            }
            if let Some(owner) = self.owner.take() {
                core::mem::forget(owner);
            }
        }
    }
}
