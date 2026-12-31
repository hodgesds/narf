// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Device DMA coherence and reserved coherent pools (Linux
//! `kernel/dma/coherent.c`).
//!
//! Spec: `io/specification/spec.md` §3 ("Non-coherent devices").
//!
//! [`crate::alloc_coherent`] hands out write-back System RAM through the
//! kernel direct map. That is only coherent when the interconnect snoops CPU
//! caches (every x86_64 platform; QEMU `virt`). On an arm64 SoC whose DMA
//! master does not snoop, Linux's `dma_alloc_coherent` remaps the pages
//! Normal-NC (`DMA_DIRECT_REMAP`). NARF never creates a non-write-back alias
//! of System RAM (`memory/src/memtype.rs`, "Never on System RAM"), so a
//! non-coherent device instead allocates from a firmware-reserved pool:
//!
//! * a `/reserved-memory` child with `compatible = "shared-dma-pool"` and
//!   `no-map` — absent from the System RAM registry — is mapped once,
//!   write-combining (aarch64 Normal-NC, Linux `memremap(MEMREMAP_WC)` in
//!   `dma_init_coherent_memory`), and carved by a page bitmap exactly like
//!   `__dma_alloc_from_coherent` (`bitmap_find_free_region`: naturally
//!   aligned power-of-two page runs);
//! * a device's own `memory-region` pool wins (Linux
//!   `dma_alloc_from_dev_coherent`, checked before any other path);
//! * otherwise a non-coherent device uses the `linux,dma-default` pool
//!   (Linux `CONFIG_DMA_GLOBAL_POOL`, `dma_alloc_from_global_coherent`);
//! * a non-coherent device with neither fails closed with
//!   [`IoError::NoCoherentPool`] — never write-back memory;
//! * a coherent device without a pool takes the unchanged buddy path.
//!
//! Pools are permanent once created, like Linux's `rmem->priv`: the mapping
//! is shared through the ioremap cache, so it is never torn down.

extern crate alloc;

use alloc::sync::Arc;
use core::fmt;
use narf_lib::tcb_arena::TcbArc;

use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;
use narf_memory::{PhysAddr, PAGE_SIZE};

use crate::{Coherency, DmaBuffer, IoError};

/// Linux `dev_is_dma_coherent`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DmaCoherence {
    /// The device snoops CPU caches (`dma-coherent`, every x86_64 device).
    Coherent,
    /// The device does not snoop CPU caches (`dma-noncoherent`, or the arm64
    /// `dma_default_coherent = false` when nothing marks the path coherent).
    NonCoherent,
}

/// Linux `struct dma_coherent_mem`: one reserved region, its kernel mapping
/// and a page-granular allocation bitmap.
pub struct CoherentPool {
    /// Physical (and device, no `dma-ranges` offset) base, page aligned.
    phys: u64,
    pages: usize,
    /// Kernel virtual base of the pool's mapping.
    virt: usize,
    /// One bit per page; set = allocated.
    bitmap: IrqSafeSpinLock<TcbVec<u64>>,
}

impl fmt::Debug for CoherentPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoherentPool")
            .field("phys", &format_args!("{:#x}", self.phys))
            .field("pages", &self.pages)
            .field("free_pages", &self.free_pages())
            .finish()
    }
}

fn zeroed_bitmap(pages: usize) -> TcbVec<u64> {
    let mut bitmap = TcbVec::new();
    bitmap.resize(pages.div_ceil(64), 0);
    bitmap
}

/// Every reserved pool created so far, keyed by its physical range.
static POOLS: IrqSafeSpinLock<TcbVec<TcbArc<CoherentPool>>> = IrqSafeSpinLock::new(TcbVec::new());

fn check_range(phys: u64, size: u64) -> Result<usize, IoError> {
    let page = PAGE_SIZE;
    if size == 0 || phys % page != 0 || size % page != 0 || phys.checked_add(size).is_none() {
        return Err(IoError::PoolRejected);
    }
    usize::try_from(size / page).map_err(|_| IoError::PoolRejected)
}

impl CoherentPool {
    /// Linux `rmem_dma_device_init` → `dma_init_coherent_memory`: the pool
    /// over reserved `[phys, phys + size)`, mapped write-combining (aarch64
    /// Normal-NC) on first use and shared by every later caller.
    ///
    /// Refuses ([`IoError::PoolRejected`]) an empty or unaligned range, a
    /// range intersecting System RAM (`narf_memory::frame::is_system_ram`,
    /// the alias authority — a non-cacheable alias of RAM is never made), and
    /// a range overlapping a different pool.
    ///
    /// # Safety
    /// `[phys, phys + size)` must be firmware-reserved memory (a `no-map`
    /// `shared-dma-pool`) that nothing else maps or uses: the pool owns it
    /// for the life of the kernel.
    pub unsafe fn reserved(phys: u64, size: u64) -> Result<TcbArc<Self>, IoError> {
        let pages = check_range(phys, size)?;
        let end = phys + size;
        // Claim/install: the registry is checked under its lock, the
        // mapping and bitmap are built with no lock held (ioremap
        // allocates page tables and may flush TLBs), and install
        // rechecks under the lock with pre-reserved storage. A
        // racing creator of the same range wins; the loser's pool
        // (never published, its bitmap untouched) drops unlocked.
        // The ioremap itself is cached/shared, so building it twice
        // aliases nothing.
        let check = |pools: &[TcbArc<Self>]| -> Result<Option<TcbArc<Self>>, IoError> {
            for pool in pools {
                let pool_end = pool.phys + (pool.pages as u64) * PAGE_SIZE;
                if pool.phys == phys && pool_end == end {
                    return Ok(Some(pool.clone()));
                }
                if phys < pool_end && pool.phys < end {
                    return Err(IoError::PoolRejected);
                }
            }
            Ok(None)
        };
        if let Some(pool) = check(&POOLS.lock())? {
            return Ok(pool);
        }
        if (0..pages as u64)
            .any(|i| narf_memory::frame::is_system_ram(PhysAddr::new(phys + i * PAGE_SIZE)))
        {
            return Err(IoError::PoolRejected);
        }
        use narf_memory::ioremap::{ioremap, MmioAttrs};
        // SAFETY: caller contract — reserved non-RAM memory owned by the
        // pool; checked above that no page is System RAM, so every leaf gets
        // the requested write-combining (Normal-NC) type.
        let mapping = unsafe { ioremap(phys, size, MmioAttrs::WriteCombining) }
            .map_err(|_| IoError::NotMapped)?;
        let virt = mapping.va() as usize;
        // Evict any line a cacheable alias (the arm64 boot linear window
        // covers the low RAM GiB wholesale) may have allocated, so no stale
        // or dirty line shadows the non-cacheable view. Linux performs the
        // same `arch_dma_prep_coherent` clean+invalidate before handing out
        // remapped memory. Maintenance by VA acts on the physical line
        // regardless of the VA's cacheability attribute.
        crate::cache_clean_invalidate(virt, virt + size as usize);
        let pool = TcbArc::new(Self {
            phys,
            pages,
            virt,
            bitmap: IrqSafeSpinLock::new(zeroed_bitmap(pages)),
        });
        for attempt in 0..4 {
            narf_lib::sync::tcb_vec_reserve_outside_lock(&POOLS, 1);
            let install = {
                let mut pools = POOLS.lock();
                match check(&pools) {
                    Ok(Some(existing)) => Ok(existing),
                    Ok(None) if pools.len() < pools.capacity() || attempt == 3 => {
                        pools.push(pool.clone());
                        Ok(pool.clone())
                    }
                    Ok(None) => Err(None),
                    Err(e) => Err(Some(e)),
                }
            };
            match install {
                Ok(installed) => return Ok(installed),
                Err(Some(e)) => return Err(e),
                // Reservation consumed by a peer; grow and retry.
                Err(None) => continue,
            }
        }
        Err(IoError::NoMemory)
    }

    /// A pool over memory the caller has already mapped at `virt`. Used by
    /// tests to drive the allocator and device plumbing over owned frames;
    /// the pool is not registered, so it never aliases a reserved pool.
    ///
    /// # Safety
    /// `virt..virt + size` must map `phys..phys + size`, stay mapped and be
    /// owned by the pool for as long as the returned pool or any buffer
    /// allocated from it is alive. The mapping attribute is the caller's
    /// responsibility: a write-back mapping is coherent only for a snooping
    /// device.
    pub unsafe fn from_mapping(phys: u64, virt: usize, size: u64) -> Result<TcbArc<Self>, IoError> {
        let pages = check_range(phys, size)?;
        if virt % PAGE_SIZE as usize != 0 {
            return Err(IoError::PoolRejected);
        }
        Ok(TcbArc::new(Self {
            phys,
            pages,
            virt,
            bitmap: IrqSafeSpinLock::new(zeroed_bitmap(pages)),
        }))
    }

    /// Physical base of the pool.
    pub fn phys(&self) -> PhysAddr {
        PhysAddr::new(self.phys)
    }

    /// Kernel virtual base of the pool's mapping.
    pub fn virt(&self) -> usize {
        self.virt
    }

    /// Pool size in pages.
    pub fn pages(&self) -> usize {
        self.pages
    }

    /// Whether `[phys, phys + len)` lies wholly inside this pool.
    /// The restricted-pool grant's containment check: a DMA address
    /// outside the pool is never published under the exception.
    pub fn contains(&self, phys: u64, len: u64) -> bool {
        let end = self.phys + (self.pages as u64) * PAGE_SIZE;
        phys >= self.phys
            && phys
                .checked_add(len)
                .is_some_and(|buf_end| buf_end <= end && len > 0)
    }

    /// Unallocated pages.
    pub fn free_pages(&self) -> usize {
        let used: u32 = self.bitmap.lock().iter().map(|w| w.count_ones()).sum();
        self.pages - used as usize
    }

    /// Linux `bitmap_find_free_region(bitmap, size, order)`: the first free,
    /// naturally aligned run of `1 << order` pages, marked allocated.
    fn take(&self, order: u8) -> Option<usize> {
        let run = 1usize << order;
        let mut bits = self.bitmap.lock();
        let mut page = 0;
        while page + run <= self.pages {
            if (page..page + run).all(|p| bits[p / 64] & (1 << (p % 64)) == 0) {
                for p in page..page + run {
                    bits[p / 64] |= 1 << (p % 64);
                }
                return Some(page);
            }
            page += run;
        }
        None
    }

    /// Linux `bitmap_release_region`.
    pub(crate) fn release(&self, page: usize, order: u8) {
        let mut bits = self.bitmap.lock();
        for p in page..(page + (1usize << order)).min(self.pages) {
            bits[p / 64] &= !(1 << (p % 64));
        }
    }

    /// Linux `__dma_alloc_from_coherent`: a zeroed, naturally aligned
    /// power-of-two page run whose every byte is at a bus address
    /// `<= dma_mask`.
    fn alloc(
        self: &TcbArc<Self>,
        len: usize,
        domain: DomainId,
        dma_mask: u64,
    ) -> Result<DmaBuffer, IoError> {
        let page = PAGE_SIZE as usize;
        if len == 0 {
            return Err(IoError::NoMemory);
        }
        let order = len.div_ceil(page).next_power_of_two().trailing_zeros();
        if order >= usize::BITS || (1usize << order) > self.pages {
            return Err(IoError::NoMemory);
        }
        let order = order as u8;
        let first = self.take(order).ok_or(IoError::NoMemory)?;
        let bytes = page << order;
        let offset = first * page;
        let phys = self.phys + offset as u64;
        if phys + (bytes as u64 - 1) > dma_mask {
            self.release(first, order);
            return Err(IoError::NoMemory);
        }
        let cpu = self.virt + offset;
        // SAFETY: the run is inside the pool's live mapping and was just
        // claimed exclusively in the bitmap. Linux memsets pool memory too.
        unsafe { core::ptr::write_bytes(cpu as *mut u8, 0, bytes) };
        Ok(DmaBuffer {
            phys: PhysAddr::new(phys),
            len: bytes,
            order,
            domain,
            coherency: Coherency::Coherent,
            freed: false,
            slot_index: None,
            cpu_base: core::num::NonZeroUsize::new(cpu),
            pool: Some((self.clone(), first)),
            iommu: None,
            bringup_bdf: None,
        })
    }
}

/// A labelled, time-boxed grant to DMA untranslated from one named
/// restricted pool (#5680): the device has no IOMMU unit in firmware to
/// attach to, so buffers may come only from its `memory-region`
/// `shared-dma-pool`. This is bypass-risk hygiene, not isolation — it
/// bounds where a well-behaved driver points the device and stops
/// nothing hostile. A grant is therefore never derived from Devicetree
/// alone and never selectable by a driver for itself: board/glue policy
/// code names the device, the pool and the sunset gate, and logs the
/// grant at boot. `sunset` names the gate at which the grant, its pool
/// wiring and its boot-log line are removed (a proven translation path,
/// or a re-approval review); an empty sunset refuses construction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RestrictedPoolGrant {
    sunset: &'static str,
}

impl RestrictedPoolGrant {
    /// Grant untranslated DMA from the restricted pool until `sunset`.
    /// `None` for an empty/blank sunset: no sunset, no exception.
    pub fn new(sunset: &'static str) -> Option<Self> {
        if sunset.trim().is_empty() {
            return None;
        }
        Some(Self { sunset })
    }

    /// The named gate at which this exception is removed or re-approved.
    pub const fn sunset(&self) -> &'static str {
        self.sunset
    }
}

/// The DMA facts Linux keeps on `struct device` (`dma_coherent`,
/// `dma_mem`) plus the global default pool a non-coherent device falls back
/// to. Built by bus code from firmware (`narf_bus::dma::configure`).
#[derive(Clone, Debug)]
pub struct DmaDevice {
    coherence: DmaCoherence,
    pool: Option<TcbArc<CoherentPool>>,
    /// The device's IOMMU DMA domain in `IommuMode::PerDomain` (Linux
    /// `iommu_get_dma_domain(dev)`); `None` = DMA addresses are physical.
    iommu: Option<Arc<crate::iommu::IommuDomain>>,
    /// The device is a PCI function: IOVA allocation tries a 32-bit
    /// window first (Linux unless `iommu.forcedac`), and its requester
    /// ID is the BDF. Platform devices behind an SMMU are not PCI.
    pci: bool,
    /// Backend bring-up claimant requester (see
    /// `iommu::claim_backend_bringup`): allocation for this device
    /// is exempt from fail-closed entry while the claim is held.
    bringup_bdf: Option<u16>,
    /// A [`RestrictedPoolGrant`]: pool-only untranslated DMA under a
    /// labelled, sunsetted exception (#5680). Mutually exclusive with an
    /// IOMMU domain in practice: a translated device needs no grant.
    restricted_pool: Option<RestrictedPoolGrant>,
    /// `*dev->dma_mask` (streaming) and `dev->coherent_dma_mask`.
    dma_mask: u64,
    coherent_dma_mask: u64,
    /// The device's NUMA node (Linux `dev_to_node`), when firmware
    /// described one. Coherent allocations prefer it; `None`
    /// prefers the allocating CPU's node. Never node 0 by default.
    node: Option<usize>,
}

/// Linux `DMA_BIT_MASK(n)`.
pub const fn dma_bit_mask(n: u32) -> u64 {
    if n >= 64 {
        u64::MAX
    } else {
        (1u64 << n) - 1
    }
}

/// The lowest mask the direct mapping can always satisfy: Linux
/// `zone_dma_limit` (x86 `ZONE_DMA`, 16 MiB; arm64 32-bit by default).
const ZONE_DMA_LIMIT: u64 = if cfg!(target_arch = "x86_64") {
    dma_bit_mask(24)
} else {
    dma_bit_mask(32)
};

/// Linux `dma_direct_supported(dev, mask)` with `ram_end` = `max_pfn <<
/// PAGE_SHIFT`: a 32-bit or wider mask always; a narrower one when it
/// reaches the last RAM byte or the DMA zone limit (`zone_dma_limit`),
/// whichever is lower. `ram_end == 0` (not known yet) is taken as RAM
/// above the zone.
pub fn dma_direct_supported(mask: u64, ram_end: u64) -> bool {
    if mask >= dma_bit_mask(32) {
        return true;
    }
    let min_mask = match ram_end {
        0 => ZONE_DMA_LIMIT,
        end => (end - 1).min(ZONE_DMA_LIMIT),
    };
    mask >= min_mask
}

impl DmaDevice {
    /// Whether this buffer's published address is valid in this requester's
    /// domain and negotiated mask. This does not replace a capability check.
    pub fn can_access_buffer(&self, buffer: &DmaBuffer) -> bool {
        if self.coherence == DmaCoherence::NonCoherent
            && !matches!((&self.pool, &buffer.pool),
                (Some(device), Some((mapped, _))) if TcbArc::ptr_eq(device, mapped))
        {
            return false;
        }
        let address = match (&self.iommu, buffer.iommu.as_deref()) {
            (Some(device), Some((mapped, iova))) if Arc::ptr_eq(device, mapped) => *iova,
            (None, None)
                if crate::iommu::mode().identity_dma_allowed()
                    || (self.bringup_bdf.is_some() && buffer.bringup_bdf == self.bringup_bdf)
                    // Restricted-pool grant: the buffer already proved
                    // it came from this device's pool above (non-coherent
                    // pool identity); its physical address is the DMA
                    // address, in every IOMMU mode, pool-contained only.
                    || (self.restricted_pool.is_some()
                        && self.pool.as_ref().is_some_and(|pool| {
                            pool.contains(buffer.phys_addr().raw(), buffer.len() as u64)
                        })) =>
            {
                buffer.phys_addr().raw()
            }
            _ => return false,
        };
        address
            .checked_add(buffer.len().saturating_sub(1) as u64)
            .is_some_and(|end| end <= self.dma_mask.min(self.coherent_dma_mask))
    }

    /// Zeroed coherent storage in this requester's DMA domain, under its
    /// coherent mask. `domain` labels the CPU allocation, not the requester.
    pub fn alloc_coherent(&self, len: usize, domain: DomainId) -> Result<DmaBuffer, IoError> {
        dma_alloc_coherent(self, len, domain)
    }

    /// An additional address ceiling may narrow, never raise, the device's
    /// negotiated coherent mask.
    pub fn alloc_coherent_masked(
        &self,
        len: usize,
        domain: DomainId,
        mask: u64,
    ) -> Result<DmaBuffer, IoError> {
        alloc_coherent_for(self, len, domain, mask.min(self.coherent_dma_mask))
    }

    /// As `alloc_coherent_masked`, without zeroing buddy storage. Every byte
    /// read by the CPU or device must first be initialized by its producer.
    pub fn alloc_coherent_masked_unzeroed(
        &self,
        len: usize,
        domain: DomainId,
        mask: u64,
    ) -> Result<DmaBuffer, IoError> {
        alloc_coherent_for_unzeroed(self, len, domain, mask.min(self.coherent_dma_mask))
    }

    /// A request-owned view of CPU transfer pages, mapped for this
    /// device with only `dir`'s IOMMU permissions. The original
    /// owner stays pinned through completion and failed unmap.
    pub fn map_buffer_dir(
        &self,
        buffer: Arc<DmaBuffer>,
        dir: crate::DmaDirection,
    ) -> Result<Arc<crate::sg::PageList>, IoError> {
        let page = narf_memory::PAGE_SIZE as usize;
        let frames = (0..buffer.len().div_ceil(page))
            .map(|index| crate::PhysAddr::new(buffer.phys_addr().raw() + (index * page) as u64))
            .collect();
        let views = (0..buffer.len().div_ceil(page))
            .map(|index| buffer.cpu_mut_ptr_at::<u8>((index * page) as u64) as usize)
            .collect();
        let list = crate::sg::PageList::new(frames, buffer.len(), buffer.domain())?
            .with_cpu_views(views)
            .with_owner(alloc::boxed::Box::new(buffer));
        self.map_pages_dir(Arc::new(list), dir)
    }

    /// [`Self::map_buffer_dir`] bidirectional: only for payloads
    /// the device both reads and writes.
    pub fn map_buffer(&self, buffer: Arc<DmaBuffer>) -> Result<Arc<crate::sg::PageList>, IoError> {
        self.map_buffer_dir(buffer, crate::DmaDirection::Bidirectional)
    }

    /// Map a private view without changing the caller's mappings,
    /// with only `dir`'s IOMMU permissions. This is required when
    /// one page list is submitted to several requesters.
    pub fn map_pages_dir(
        &self,
        list: Arc<crate::sg::PageList>,
        dir: crate::DmaDirection,
    ) -> Result<Arc<crate::sg::PageList>, IoError> {
        if self.restricted_pool.is_some() {
            // Pool-only, in every mode (identity included): every page
            // of the list must lie in the pool; a foreign page refuses
            // rather than DMAing untranslated outside the grant.
            self.check_pool_pages(&list)?;
            return Ok(list);
        }
        if crate::iommu::mode().identity_dma_allowed() || self.bringup_exempt() {
            self.check_direct_pages(&list)?;
            return Ok(list);
        }
        if crate::iommu::dma_blocked() {
            return Err(IoError::NotMapped);
        }
        let frames = (0..list.page_count())
            .map(|index| list.page(index).ok_or(IoError::InvalidPageList))
            .collect::<Result<alloc::vec::Vec<_>, _>>()?;
        let mut mapped = crate::sg::PageList::new(frames, list.len(), list.domain())?
            .copy_cpu_views_from(&list)
            .with_owner(alloc::boxed::Box::new(list));
        self.map_sg_dir(&mut mapped, dir)?;
        Ok(Arc::new(mapped))
    }

    /// [`Self::map_pages_dir`] bidirectional: only for payloads
    /// the device both reads and writes (GPU buffers, UMEM).
    pub fn map_pages(
        &self,
        list: Arc<crate::sg::PageList>,
    ) -> Result<Arc<crate::sg::PageList>, IoError> {
        self.map_pages_dir(list, crate::DmaDirection::Bidirectional)
    }

    /// A snooping device with no pool: exactly [`crate::alloc_coherent`].
    /// Its masks are all-ones, so [`dma_alloc_coherent`] is that too.
    pub const fn coherent() -> Self {
        Self {
            coherence: DmaCoherence::Coherent,
            pool: None,
            iommu: None,
            pci: false,
            bringup_bdf: None,
            restricted_pool: None,
            dma_mask: u64::MAX,
            coherent_dma_mask: u64::MAX,
            node: None,
        }
    }

    /// The masks a PCI function starts with (Linux `pci_setup_device`:
    /// `dma_mask` and `coherent_dma_mask` = `DMA_BIT_MASK(32)`).
    pub fn with_pci_default_masks(mut self) -> Self {
        self.dma_mask = dma_bit_mask(32);
        self.coherent_dma_mask = dma_bit_mask(32);
        self
    }

    /// `*dev->dma_mask`.
    pub fn dma_mask(&self) -> u64 {
        self.dma_mask
    }

    /// `dev->coherent_dma_mask`.
    pub fn coherent_dma_mask(&self) -> u64 {
        self.coherent_dma_mask
    }

    /// Linux `dma_supported`: any mask behind an IOMMU (`iommu_dma_ops`
    /// has no `dma_supported`, so the core answers 1); for the direct
    /// mapping, [`dma_direct_supported`] against the top of System RAM.
    pub fn dma_supported(&self, mask: u64) -> bool {
        self.iommu.is_some() || dma_direct_supported(mask, narf_memory::frame::phys_alloc_ceiling())
    }

    /// Linux `dma_set_mask`: `-EIO` ([`IoError::MaskUnsupported`]) for a
    /// mask the device cannot use, the mask unchanged.
    pub fn dma_set_mask(&mut self, mask: u64) -> Result<(), IoError> {
        if !self.dma_supported(mask) {
            return Err(IoError::MaskUnsupported);
        }
        self.dma_mask = mask;
        Ok(())
    }

    /// Linux `dma_set_coherent_mask`.
    pub fn dma_set_coherent_mask(&mut self, mask: u64) -> Result<(), IoError> {
        if !self.dma_supported(mask) {
            return Err(IoError::MaskUnsupported);
        }
        self.coherent_dma_mask = mask;
        Ok(())
    }

    /// Linux `dma_set_mask_and_coherent`: the coherent mask follows only a
    /// successful streaming one.
    pub fn dma_set_mask_and_coherent(&mut self, mask: u64) -> Result<(), IoError> {
        self.dma_set_mask(mask)?;
        self.dma_set_coherent_mask(mask)
    }

    /// Linux `dma_alloc_attrs` pool selection: the device's own
    /// `memory-region` pool always wins; a non-coherent device without one
    /// uses the global default pool (`DMA_GLOBAL_POOL`); a coherent device
    /// never does.
    pub fn new(
        coherence: DmaCoherence,
        device_pool: Option<TcbArc<CoherentPool>>,
        default_pool: Option<TcbArc<CoherentPool>>,
    ) -> Self {
        let pool = match (device_pool, coherence) {
            (Some(pool), _) => Some(pool),
            (None, DmaCoherence::NonCoherent) => default_pool,
            (None, DmaCoherence::Coherent) => None,
        };
        Self {
            coherence,
            pool,
            iommu: None,
            pci: false,
            bringup_bdf: None,
            restricted_pool: None,
            dma_mask: u64::MAX,
            coherent_dma_mask: u64::MAX,
            node: None,
        }
    }

    /// Route this device's DMA through `domain`: every
    /// [`alloc_coherent_for`] buffer is mapped there and its
    /// `dma_addr()` is the IOVA.
    /// Record the device's NUMA node (Linux `set_dev_node`):
    /// coherent allocations for this device — IOMMU-mapped or
    /// direct — prefer frames on it, falling back nearest-first.
    pub fn with_node(mut self, node: usize) -> Self {
        self.node = Some(node);
        self
    }

    /// The device's NUMA node, if firmware described one.
    pub fn node(&self) -> Option<usize> {
        self.node
    }

    pub fn with_iommu_domain(mut self, domain: Arc<crate::iommu::IommuDomain>) -> Self {
        self.iommu = Some(domain);
        self
    }

    /// The device's IOMMU DMA domain, if it translates.
    pub fn iommu_domain(&self) -> Option<&Arc<crate::iommu::IommuDomain>> {
        self.iommu.as_ref()
    }

    /// Tag this device as the backend bring-up claimant (bus code
    /// only, after matching the claim to the device's BDF).
    pub fn with_backend_bringup(mut self, bdf: u16) -> Self {
        self.bringup_bdf = Some(bdf);
        self
    }

    /// Whether this device currently holds the backend bring-up
    /// exemption for its own allocations.
    fn bringup_exempt(&self) -> bool {
        self.bringup_bdf.is_some()
            && crate::iommu::backend_bringup_claimant().map(|b| b.raw()) == self.bringup_bdf
    }

    /// Mark the device a PCI function (bus code, from the device kind).
    pub fn with_pci(mut self) -> Self {
        self.pci = true;
        self
    }

    /// Whether the device is a PCI function.
    pub fn is_pci(&self) -> bool {
        self.pci
    }

    /// Linux `dma_map_sg(dev, …, dir)`: map `list` into this
    /// device's IOMMU domain under its streaming `dma_mask` with
    /// only `dir`'s permissions, so
    /// [`crate::sg::PageList::segments`] yields IOVAs. Outside
    /// per-domain mode there is nothing to map and segments are
    /// physical. In per-domain mode a device without a domain is
    /// refused (`NotMapped`) — its segments would be physical
    /// addresses under translation. The mapping lives until the
    /// list drops (strict unmap + invalidation there).
    pub fn map_sg_dir(
        &self,
        list: &mut crate::sg::PageList,
        dir: crate::DmaDirection,
    ) -> Result<(), IoError> {
        match &self.iommu {
            Some(domain) => list.map_into_masked_dir(domain, self.dma_mask, self.pci, dir),
            None if self.restricted_pool.is_some() => self.check_pool_pages(list),
            None if crate::iommu::mode() == crate::iommu::IommuMode::PerDomain
                || (crate::iommu::dma_blocked() && !self.bringup_exempt()) =>
            {
                Err(IoError::NotMapped)
            }
            None => self.check_direct_pages(list),
        }
    }

    /// [`Self::map_sg_dir`] bidirectional: only for payloads the
    /// device both reads and writes.
    pub fn map_sg(&self, list: &mut crate::sg::PageList) -> Result<(), IoError> {
        self.map_sg_dir(list, crate::DmaDirection::Bidirectional)
    }

    fn check_direct_pages(&self, list: &crate::sg::PageList) -> Result<(), IoError> {
        let segments = list.segments();
        if segments.is_empty()
            || segments.iter().any(|segment| {
                segment
                    .dma
                    .checked_add(segment.len as u64 - 1)
                    .is_none_or(|end| end > self.dma_mask)
            })
        {
            return Err(IoError::MaskUnsupported);
        }
        Ok(())
    }

    /// Every segment of `list` inside this device's restricted pool
    /// (and inside its streaming mask): the grant's streaming rule.
    fn check_pool_pages(&self, list: &crate::sg::PageList) -> Result<(), IoError> {
        let pool = self.pool.as_ref().ok_or(IoError::NotMapped)?;
        let segments = list.segments();
        if segments.is_empty()
            || segments.iter().any(|segment| {
                !pool.contains(segment.dma, segment.len as u64)
                    || segment
                        .dma
                        .checked_add(segment.len as u64 - 1)
                        .is_none_or(|end| end > self.dma_mask)
            })
        {
            return Err(IoError::NotMapped);
        }
        Ok(())
    }

    pub fn coherence(&self) -> DmaCoherence {
        self.coherence
    }

    /// The pool this device allocates coherent memory from, if any.
    pub fn pool(&self) -> Option<&TcbArc<CoherentPool>> {
        self.pool.as_ref()
    }

    /// A device under a [`RestrictedPoolGrant`]: non-coherent, pool-only,
    /// untranslated. Coherent allocation, `can_access_buffer` and
    /// streaming maps all refuse anything outside `pool`, in every
    /// IOMMU mode — including `PerDomain`/`Blocked`, where an ungranted
    /// device without a domain fails closed. Glue policy code only:
    /// the caller names the device and logs the grant + sunset at boot.
    pub fn restricted_pool(pool: TcbArc<CoherentPool>, grant: RestrictedPoolGrant) -> Self {
        Self {
            coherence: DmaCoherence::NonCoherent,
            pool: Some(pool),
            iommu: None,
            pci: false,
            bringup_bdf: None,
            restricted_pool: Some(grant),
            dma_mask: u64::MAX,
            coherent_dma_mask: u64::MAX,
            node: None,
        }
    }

    /// The restricted-pool grant this device DMAs under, if any.
    pub fn restricted_pool_grant(&self) -> Option<RestrictedPoolGrant> {
        self.restricted_pool
    }
}

/// Linux `dma_alloc_coherent(dev, …)` after `dma_set_coherent_mask(dev,
/// dma_mask)`: [`crate::alloc_coherent_masked`] for a coherent device
/// without a pool (bit-identical), the device's reserved pool otherwise, and
/// [`IoError::NoCoherentPool`] for a non-coherent device without one.
///
/// With an IOMMU domain ([`DmaDevice::with_iommu_domain`]) this is Linux
/// `iommu_dma_alloc`: the frames may lie anywhere, `dma_mask` bounds the
/// IOVA instead, and the buffer's `dma_addr()` is that IOVA. In
/// `IommuMode::PerDomain` a device without a domain is refused
/// (`NotMapped`): its physical addresses would fault.
pub fn alloc_coherent_for(
    dev: &DmaDevice,
    len: usize,
    domain: DomainId,
    dma_mask: u64,
) -> Result<DmaBuffer, IoError> {
    alloc_coherent_for_zeroed(dev, len, domain, dma_mask, true)
}

/// [`alloc_coherent_for`] without the zero-fill, the device-scoped
/// counterpart of [`crate::alloc_coherent_masked_unzeroed`] (same caller
/// contract: no stale byte is ever consumed). This is what lets
/// streaming-buffer callers — RX refill, TX bounce — migrate to a
/// `DmaDevice` without paying a page of stores per packet. A reserved
/// coherent pool still zeroes (Linux memsets pool memory too); only the
/// buddy path skips the fill.
pub fn alloc_coherent_for_unzeroed(
    dev: &DmaDevice,
    len: usize,
    domain: DomainId,
    dma_mask: u64,
) -> Result<DmaBuffer, IoError> {
    alloc_coherent_for_zeroed(dev, len, domain, dma_mask, false)
}

fn alloc_coherent_for_zeroed(
    dev: &DmaDevice,
    len: usize,
    domain: DomainId,
    dma_mask: u64,
    zero: bool,
) -> Result<DmaBuffer, IoError> {
    crate::assert_coherent_alloc_context();
    let dma_mask = dma_mask.min(dev.coherent_dma_mask);
    let phys_mask = match &dev.iommu {
        Some(_) => u64::MAX,
        // Restricted-pool grant: pool-only allocation proceeds
        // untranslated in every mode; the pool branch below is the
        // only backing it can take (a grant device always has a pool).
        None if dev.restricted_pool.is_some() => dma_mask,
        None if crate::iommu::mode() == crate::iommu::IommuMode::PerDomain
            || (crate::iommu::dma_blocked() && !dev.bringup_exempt()) =>
        {
            return Err(IoError::NotMapped)
        }
        None => {
            crate::iommu::note_dma_issued();
            dma_mask
        }
    };
    let mut buf = match (&dev.pool, dev.coherence) {
        (Some(pool), _) => pool.alloc(len, domain, phys_mask)?,
        (None, DmaCoherence::Coherent) => {
            let mask = (phys_mask != u64::MAX).then_some(phys_mask);
            crate::alloc_with_node(len, domain, Coherency::Coherent, mask, zero, dev.node)?
        }
        (None, DmaCoherence::NonCoherent) => return Err(IoError::NoCoherentPool),
    };
    if let Some(iommu) = &dev.iommu {
        // On failure `buf` drops and returns its frames: nothing was mapped.
        buf.map_into(iommu, dma_mask, dev.pci)?;
    } else if dev.bringup_exempt() {
        buf.bringup_bdf = dev.bringup_bdf;
    }
    Ok(buf)
}

/// Linux `dma_alloc_coherent(dev, …)`: [`alloc_coherent_for`] under the
/// device's own `coherent_dma_mask`.
pub fn dma_alloc_coherent(
    dev: &DmaDevice,
    len: usize,
    domain: DomainId,
) -> Result<DmaBuffer, IoError> {
    alloc_coherent_for(dev, len, domain, dev.coherent_dma_mask)
}

/// [`dma_alloc_coherent`] without the zero-fill; see
/// [`alloc_coherent_for_unzeroed`] for the caller contract.
pub fn dma_alloc_coherent_unzeroed(
    dev: &DmaDevice,
    len: usize,
    domain: DomainId,
) -> Result<DmaBuffer, IoError> {
    alloc_coherent_for_unzeroed(dev, len, domain, dev.coherent_dma_mask)
}
