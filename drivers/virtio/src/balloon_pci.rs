// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! virtio-balloon over modern virtio-PCI transport (VirtIO 1.2 §5.5).
//!   <https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html>
//!
//! Modern virtio-balloon's PCI device id is `0x1040 + 5 = 0x1045`.
//! Two virtqueues:
//!   - 0 = inflate (driver hands pages to the host).
//!   - 1 = deflate (host returns pages to the driver).
//!
//! Wire format for both queues (VirtIO 1.2 §5.5.6.1): the driver
//! posts a single descriptor whose payload is a packed
//! `le32` array of PFNs (page-frame numbers, page = 4 KiB). Host
//! ack'd via the used ring; no per-element status.

use core::sync::atomic::{AtomicU32, Ordering};

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::device_lock::DeviceLock;

use crate::pci::{
    bring_up, discover, driver_ok, enable_msix_queue, map_cap, queue_max, setup_queue, VirtioCaps,
    VirtioPciError, VirtioRegion, VIRTIO_RING_F_EVENT_IDX,
};
use crate::queue::{settle_abandoned, VirtqDesc, Virtqueue, VirtqueueLayout};
use crate::sleep::{park, unpark, Calls, Parked, QueueSlot};

pub const VIRTIO_BALLOON_PCI_VENDOR: u16 = 0x1AF4;
pub const VIRTIO_BALLOON_PCI_DEVICE: u16 = 0x1045;

/// Maximum PFN array length per submission. Inflate / deflate scratch
/// is a single 4 KiB page; with 4 B per PFN that's 1024 PFNs per call.
pub const MAX_PFNS_PER_REQ: usize = 1024;

/// `VIRTIO_BALLOON_F_MUST_TELL_HOST` (bit 0): the driver must tell
/// the host before reusing balloon pages. NARF's inflate/deflate
/// already round-trips every PFN array, so this is negotiated
/// when offered.
pub const VIRTIO_BALLOON_F_MUST_TELL_HOST: u64 = 1 << 0;
/// `VIRTIO_BALLOON_F_STATS_VQ` (bit 1): queue 2 carries memory
/// statistics requests (VirtIO 1.2 §5.5.5).
pub const VIRTIO_BALLOON_F_STATS_VQ: u64 = 1 << 1;
/// `VIRTIO_BALLOON_F_DEFLATE_ON_OOM` (bit 2).
pub const VIRTIO_BALLOON_F_DEFLATE_ON_OOM: u64 = 1 << 2;
/// `VIRTIO_BALLOON_F_FREE_PAGE_HINT` (bit 3): free-page hint queue.
pub const VIRTIO_BALLOON_F_FREE_PAGE_HINT: u64 = 1 << 3;
/// `VIRTIO_BALLOON_F_REPORTING` (bit 5): page-reporting queue.
/// PAGE_POISON (4) is declined: the guest does not poison pages.
pub const VIRTIO_BALLOON_F_REPORTING: u64 = 1 << 5;

/// Queue index of an optional balloon queue: queues follow
/// inflate/deflate in stats, free-page, reporting order, present
/// only when negotiated (Linux `init_vqs` naming order).
pub fn optional_queue_index(negotiated: u64, feature: u64) -> Option<u16> {
    if negotiated & feature == 0 {
        return None;
    }
    let mut idx = 2u16;
    for f in [
        VIRTIO_BALLOON_F_STATS_VQ,
        VIRTIO_BALLOON_F_FREE_PAGE_HINT,
        VIRTIO_BALLOON_F_REPORTING,
    ] {
        if f == feature {
            return Some(idx);
        }
        if negotiated & f != 0 {
            idx += 1;
        }
    }
    None
}

/// Device config (VirtIO 1.2 §5.5.4): `num_pages` (le32 @0, the
/// target balloon size in 4 KiB pages) and `actual` (le32 @4, the
/// size the driver has actually reached).
const CFG_NUM_PAGES: u64 = 0;
const CFG_ACTUAL: u64 = 4;

pub struct VirtioBalloonPci {
    common: VirtioRegion,
    parked: IrqSafeSpinLock<Option<Parked>>,
    notify: VirtioRegion,
    pub negotiated: u64,
    pub irq_vector: Option<u8>,
    msix: Option<narf_bus::MsixTable>,
    /// PFNs currently inflated, tracked so DEFLATE_ON_OOM can
    /// return them without the caller remembering the set.
    inflated: IrqSafeSpinLock<alloc::vec::Vec<u32>>,
    free_page_q: Option<IrqSafeSpinLock<Option<Virtqueue>>>,
    _q_buf_free_page: Option<DmaBuffer>,
    free_page_notify_off: u16,
    free_page_idx: u16,
    reporting_q: Option<IrqSafeSpinLock<Option<Virtqueue>>>,
    _q_buf_reporting: Option<DmaBuffer>,
    reporting_notify_off: u16,
    reporting_idx: u16,
    stats_notify_off: u16,
    stats_idx: u16,
    stats_buf: Option<DmaBuffer>,
    notify_off_multiplier: u32,
    inflate_q: IrqSafeSpinLock<Option<Virtqueue>>,
    deflate_q: IrqSafeSpinLock<Option<Virtqueue>>,
    _q_buf_inflate: DmaBuffer,
    _q_buf_deflate: DmaBuffer,
    /// Scratch DMA pages holding the PFN array for one outstanding
    /// inflate / deflate at a time.
    inflate_buf: DmaBuffer,
    deflate_buf: DmaBuffer,
    inflate_notify_off: u16,
    deflate_notify_off: u16,
    /// Device-config region, when the function exposes one.
    device_cfg: Option<VirtioRegion>,
    /// Stats queue (2), present only when F_STATS_VQ negotiated
    /// and the device offers the queue. Held ready for the
    /// statistics round-trip; no stats are fabricated meanwhile.
    _stats_q: Option<IrqSafeSpinLock<Option<Virtqueue>>>,
    _q_buf_stats: Option<DmaBuffer>,
    /// Pages currently in the balloon (the `actual` config value
    /// this driver maintains).
    actual_pages: AtomicU32,
    pub ready: bool,
}

/// The host took the pages `pfns` (`change` 1) or gave them back (-1).
fn count_pages(pfns: &[u32], change: i64) {
    for &pfn in pfns {
        let phys = narf_memory::PhysAddr::new(u64::from(pfn) << 12);
        narf_memory::vmstat::count_balloon(phys, change);
    }
}

impl core::fmt::Debug for VirtioBalloonPci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioBalloonPci")
            .field("ready", &self.ready)
            .finish_non_exhaustive()
    }
}

impl VirtioBalloonPci {
    /// # Safety
    /// Caller owns the device exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        _cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Self, VirtioPciError> {
        // Per-device DMA scoping (Linux `dma_configure` at probe): in
        // per-domain IOMMU mode this attaches the function to its
        // default domain, so every buffer below carries an IOVA and an
        // unattached device stays blocked. Virtio descriptors carry
        // 64-bit addresses, so widen the PCI default 32-bit masks —
        // exactly the addresses the unscoped allocator could return.
        let mut dma = narf_bus::dma::configure(device).map_err(|_| VirtioPciError::BarMapFailed)?;
        let _ = dma.dma_set_mask_and_coherent(u64::MAX);
        // SAFETY: bounded walk.
        let caps: VirtioCaps = unsafe { discover(device) }?;
        // SAFETY: caller-owned.
        let common = unsafe { map_cap(device, &caps.common) }?;
        // SAFETY: caller-owned.
        let notify = unsafe { map_cap(device, &caps.notify) }?;
        let notify_off_multiplier = caps.notify.notify_off_multiplier;

        // Shared transport bring-up (#4102): reset+wait, ACK/DRIVER,
        // VERSION_1 + ACCESS_PLATFORM + EVENT_IDX when offered,
        // FEATURES_OK verified, FAILED on rejection. Class
        // want-mask (#4106): MUST_TELL_HOST, STATS_VQ,
        // DEFLATE_ON_OOM, FREE_PAGE_HINT and REPORTING.
        // SAFETY: caller-owned device.
        // SAFETY: caller-owned device.
        let negotiated = unsafe {
            bring_up(
                &common,
                VIRTIO_BALLOON_F_MUST_TELL_HOST
                    | VIRTIO_BALLOON_F_STATS_VQ
                    | VIRTIO_BALLOON_F_DEFLATE_ON_OOM
                    | VIRTIO_BALLOON_F_FREE_PAGE_HINT
                    | VIRTIO_BALLOON_F_REPORTING,
            )
        }?;
        let device_cfg = match &caps.device_cfg {
            // SAFETY: caller-owned device.
            Some(cap) => unsafe { map_cap(device, cap) }.ok(),
            None => None,
        };

        // Queues 0 (inflate) and 1 (deflate).
        let setup_q = |idx: u16| -> Result<(VirtqueueLayout, DmaBuffer, u16), VirtioPciError> {
            // SAFETY: caller-owned device.
            let qmax = unsafe { queue_max(&common, idx) };
            if qmax == 0 {
                return Err(VirtioPciError::QueueTooSmall);
            }
            let qsize = 4u16.min(qmax);
            let buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::MEMORY_MGR)
                .map_err(|_| VirtioPciError::BarMapFailed)?;
            let layout = VirtqueueLayout::new(qsize, &buf).ok_or(VirtioPciError::QueueTooSmall)?;
            // VIRTIO_MSI_NO_VECTOR: polled completion, as before.
            // SAFETY: caller-owned device; layout is coherent DMA.
            let nof = unsafe { setup_queue(&common, idx, &layout, 0xFFFF) }?;
            Ok((layout, buf, nof))
        };
        let (inf_layout, inf_buf, inflate_notify_off) = setup_q(0)?;
        let (def_layout, def_buf, deflate_notify_off) = setup_q(1)?;
        // Stats queue 2, only when negotiated; a device that
        // negotiated F_STATS_VQ but offers no queue 2 is broken,
        // so that is an error, not a silent downgrade.
        let stats_idx = optional_queue_index(negotiated, VIRTIO_BALLOON_F_STATS_VQ).unwrap_or(2);
        let stats = if negotiated & VIRTIO_BALLOON_F_STATS_VQ != 0 {
            Some(setup_q(stats_idx)?)
        } else {
            None
        };
        let free_page_idx =
            optional_queue_index(negotiated, VIRTIO_BALLOON_F_FREE_PAGE_HINT).unwrap_or(0);
        let free_page = if negotiated & VIRTIO_BALLOON_F_FREE_PAGE_HINT != 0 {
            Some(setup_q(free_page_idx)?)
        } else {
            None
        };
        let reporting_idx =
            optional_queue_index(negotiated, VIRTIO_BALLOON_F_REPORTING).unwrap_or(0);
        let reporting = if negotiated & VIRTIO_BALLOON_F_REPORTING != 0 {
            Some(setup_q(reporting_idx)?)
        } else {
            None
        };

        // Scratch DMA buffers for the per-call PFN arrays. One page
        // each → 1024 PFNs per submission. Allocated once at probe so
        // inflate / deflate don't allocate on the hot path.
        let inflate_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::MEMORY_MGR)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let deflate_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::MEMORY_MGR)
            .map_err(|_| VirtioPciError::BarMapFailed)?;

        // SAFETY: Virtqueue::new wipes the layout regions; the
        // backing pages may be recycled (alloc_frame doesn't zero).
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let mut inflate_q = unsafe { Virtqueue::new(inf_layout) };
        // SAFETY: same.
        let mut deflate_q = unsafe { Virtqueue::new(def_layout) };
        let event_idx = negotiated & (1u64 << VIRTIO_RING_F_EVENT_IDX) != 0;
        inflate_q.set_event_idx(event_idx);
        deflate_q.set_event_idx(event_idx);
        let (stats_q, stats_q_buf, stats_notify_off) = match stats {
            Some((layout, buf, nof)) => {
                // SAFETY: coherent queue page, exclusively owned.
                let mut q = unsafe { Virtqueue::new(layout) };
                q.set_event_idx(event_idx);
                (Some(IrqSafeSpinLock::new(Some(q))), Some(buf), nof)
            }
            None => (None, None, 0),
        };
        let mk_q = |o: Option<(VirtqueueLayout, DmaBuffer, u16)>| match o {
            Some((layout, buf, nof)) => {
                // SAFETY: coherent queue page, exclusively owned.
                let mut q = unsafe { Virtqueue::new(layout) };
                q.set_event_idx(event_idx);
                (Some(IrqSafeSpinLock::new(Some(q))), Some(buf), nof)
            }
            None => (None, None, 0),
        };
        let (free_page_q, free_page_q_buf, free_page_notify_off) = mk_q(free_page);
        let (reporting_q, reporting_q_buf, reporting_notify_off) = mk_q(reporting);
        let stats_buf = if stats_q.is_some() {
            let b = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::MEMORY_MGR)
                .map_err(|_| VirtioPciError::BarMapFailed)?;
            // SAFETY: page-sized DMA.
            unsafe {
                core::ptr::write_bytes(b.cpu_mut_ptr::<u8>(), 0, 4096);
            }
            Some(b)
        } else {
            None
        };
        // Nothing may fail from here on: the device would go on using queues
        // and buffers that the error path frees.
        // SAFETY: caller-owned device.
        unsafe { driver_ok(&common) };

        // Seed `actual` from config: a balloon the host already
        // inflated before probe is not ours to zero.
        let actual = device_cfg
            .as_ref()
            // SAFETY: mapped device config cap.
            .map(|cfg| unsafe { cfg.read32(CFG_ACTUAL) })
            .unwrap_or(0);
        Ok(Self {
            common,
            parked: IrqSafeSpinLock::new(None),
            notify,
            negotiated,
            irq_vector: None,
            msix: None,
            inflated: IrqSafeSpinLock::new(alloc::vec::Vec::new()),
            free_page_q,
            _q_buf_free_page: free_page_q_buf,
            free_page_notify_off,
            free_page_idx,
            reporting_q,
            _q_buf_reporting: reporting_q_buf,
            reporting_notify_off,
            reporting_idx,
            stats_notify_off,
            stats_idx,
            stats_buf,
            notify_off_multiplier,
            inflate_q: IrqSafeSpinLock::new(Some(inflate_q)),
            deflate_q: IrqSafeSpinLock::new(Some(deflate_q)),
            _q_buf_inflate: inf_buf,
            _q_buf_deflate: def_buf,
            inflate_buf,
            deflate_buf,
            inflate_notify_off,
            deflate_notify_off,
            device_cfg,
            _stats_q: stats_q,
            _q_buf_stats: stats_q_buf,
            actual_pages: AtomicU32::new(actual),
            ready: true,
        })
    }

    /// Submit `pfns` to the inflate queue. Each PFN is a guest
    /// 4 KiB page index (phys >> 12). Polled completion. Bounded
    /// to `MAX_PFNS_PER_REQ` (1024) per call by the scratch buffer.
    pub fn inflate(&self, pfns: &[u32]) -> Result<(), VirtioPciError> {
        self.submit_pfns(/*queue=*/ 0, pfns)?;
        narf_lib::sync::vec_reserve_outside_lock(&self.inflated, pfns.len());
        self.inflated.lock().extend_from_slice(pfns);
        count_pages(pfns, 1);
        self.note_actual(pfns.len() as i64);
        Ok(())
    }

    /// Bind the inflate queue to MSI-X (#4106).
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg-space exclusively.
    pub unsafe fn enable_msix(
        &mut self,
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<u8, VirtioPciError> {
        // SAFETY: caller-asserted.
        let (v, table) = unsafe { enable_msix_queue(&self.common, cap, device, 0)? };
        self.irq_vector = Some(v);
        self.msix = Some(table);
        Ok(v)
    }

    /// DEFLATE_ON_OOM: return every inflated page to the guest.
    /// Refused when the feature was not negotiated.
    pub fn deflate_on_oom(&self) -> Result<usize, VirtioPciError> {
        if self.negotiated & VIRTIO_BALLOON_F_DEFLATE_ON_OOM == 0 {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let pfns: alloc::vec::Vec<u32> = core::mem::take(&mut *self.inflated.lock());
        let n = pfns.len();
        for chunk in pfns.chunks(MAX_PFNS_PER_REQ) {
            self.submit_pfns(/*queue=*/ 1, chunk)?;
            count_pages(chunk, -1);
        }
        self.note_actual(-(n as i64));
        Ok(n)
    }

    /// Post a stats buffer and collect `(tag, value)` pairs the
    /// device filled (VirtIO 1.2 §5.5.5). Empty when STATS_VQ was
    /// not negotiated or no stats arrived within the wait.
    pub fn poll_stats(&self) -> alloc::vec::Vec<(u16, u64)> {
        let mut out = alloc::vec::Vec::new();
        let (Some(lock), Some(buf)) = (&self._stats_q, &self.stats_buf) else {
            return out;
        };
        // An earlier poll that timed out may still have the buffer.
        if !settle_abandoned(lock) {
            return out;
        }
        let descs = [VirtqDesc {
            addr: buf.dma_addr().raw(),
            len: 4096,
            flags: crate::queue::VIRTQ_DESC_F_WRITE,
            next: 0,
        }];
        let head = {
            let mut g = lock.lock();
            match g.as_mut().and_then(|q| q.add_buffer(&descs)) {
                Some(h) => h,
                None => return out,
            }
        };
        // SAFETY: identity-mapped notify region.
        unsafe {
            self.notify.write16(
                (self.stats_notify_off as u64) * (self.notify_off_multiplier as u64),
                self.stats_idx,
            );
        }
        let mut used = 0u32;
        let done = narf_scheduler::responsive_spin_until(
            || {
                let elem = {
                    let mut g = lock.lock();
                    g.as_mut().and_then(|q| q.poll_used())
                };
                match elem {
                    Some((id, len)) if id == head as u32 => {
                        used = len;
                        true
                    }
                    _ => false,
                }
            },
            narf_time::Deadline::after_ms(100),
        );
        if done {
            let n = (used as usize).min(4096) / 16;
            for i in 0..n {
                // SAFETY: live coherent DMA; stat = tag u16, pad, value u64.
                let (tag, value) = unsafe {
                    let p = buf.cpu_ptr::<u8>().add(i * 16);
                    (
                        core::ptr::read_volatile(p as *const u16),
                        core::ptr::read_volatile(p.add(8) as *const u64),
                    )
                };
                out.push((tag, value));
            }
        }
        let mut g = lock.lock();
        if let Some(q) = g.as_mut() {
            if done {
                q.free_chain(head as u32);
            } else {
                q.abandon(head, None);
            }
        }
        out
    }

    /// Free-page hint: descriptors naming free guest pages
    /// `(pfn, count)` on the hint queue (§5.5.6.3).
    pub fn free_page_hint(&self, ranges: &[(u32, u32)]) -> Result<(), VirtioPciError> {
        self.submit_optional_ranges(
            self.free_page_q.as_ref(),
            self.free_page_notify_off,
            self.free_page_idx,
            ranges,
        )
    }

    /// Page reporting: descriptors naming free guest pages
    /// `(pfn, count)` on the reporting queue (§5.5.6.4).
    pub fn report_free_pages(&self, ranges: &[(u32, u32)]) -> Result<(), VirtioPciError> {
        self.submit_optional_ranges(
            self.reporting_q.as_ref(),
            self.reporting_notify_off,
            self.reporting_idx,
            ranges,
        )
    }

    fn submit_optional_ranges(
        &self,
        lock: Option<&IrqSafeSpinLock<Option<Virtqueue>>>,
        notify_off: u16,
        idx: u16,
        ranges: &[(u32, u32)],
    ) -> Result<(), VirtioPciError> {
        let lock = lock.ok_or(VirtioPciError::DeviceRejectedFeatures)?;
        if ranges.is_empty() {
            return Ok(());
        }
        if ranges.len() > 4 || ranges.iter().any(|&(_, c)| c == 0) {
            return Err(VirtioPciError::QueueTooSmall);
        }
        let descs: alloc::vec::Vec<VirtqDesc> = ranges
            .iter()
            .map(|&(pfn, count)| VirtqDesc {
                addr: (pfn as u64) << 12,
                len: count.saturating_mul(4096),
                flags: 0,
                next: 0,
            })
            .collect();
        let head = {
            let mut g = lock.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            q.add_buffer(&descs)
                .ok_or(VirtioPciError::AddBufferFailed)?
        };
        // SAFETY: identity-mapped notify region.
        unsafe {
            self.notify.write16(
                (notify_off as u64) * (self.notify_off_multiplier as u64),
                idx,
            );
        }
        let mut q_err = false;
        let done = narf_scheduler::responsive_spin_until(
            || {
                let elem = {
                    let mut g = lock.lock();
                    match g.as_mut() {
                        Some(q) => q.poll_used(),
                        None => {
                            q_err = true;
                            return true;
                        }
                    }
                };
                matches!(elem, Some((id, _)) if id == head as u32)
            },
            narf_time::Deadline::after_ms(1_000),
        );
        let mut g = lock.lock();
        if let Some(q) = g.as_mut() {
            if done {
                q.free_chain(head as u32);
            } else {
                q.abandon(head, None);
            }
        }
        if q_err {
            return Err(VirtioPciError::NoQueues);
        }
        if !done {
            return Err(VirtioPciError::CompletionTimeout);
        }
        Ok(())
    }

    /// Target balloon size in pages (`num_pages` config), `None`
    /// without a config region.
    pub fn num_pages(&self) -> Option<u32> {
        // SAFETY: config region mapped at probe, le32 field.
        self.device_cfg
            .as_ref()
            .map(|cfg| unsafe { cfg.read32(CFG_NUM_PAGES) })
    }

    /// Pages currently in the balloon (maintained `actual`).
    pub fn actual_pages(&self) -> u32 {
        self.actual_pages.load(Ordering::Acquire)
    }

    /// Whether the stats queue was negotiated and set up.
    pub fn stats_queue(&self) -> bool {
        self._stats_q.is_some()
    }

    fn note_actual(&self, delta: i64) {
        let next = (i64::from(self.actual_pages.load(Ordering::Acquire)) + delta).max(0) as u32;
        self.actual_pages.store(next, Ordering::Release);
        if let Some(cfg) = &self.device_cfg {
            // SAFETY: config region mapped at probe, le32 field;
            // `actual` is the one config field the driver writes.
            unsafe { cfg.write32(CFG_ACTUAL, next) };
        }
    }

    /// Submit `pfns` to the deflate queue (return pages to driver).
    /// Same constraints as `inflate`.
    pub fn deflate(&self, pfns: &[u32]) -> Result<(), VirtioPciError> {
        self.submit_pfns(/*queue=*/ 1, pfns)?;
        self.inflated.lock().retain(|p| !pfns.contains(p));
        count_pages(pfns, -1);
        self.note_actual(-(pfns.len() as i64));
        Ok(())
    }

    fn submit_pfns(&self, queue: u8, pfns: &[u32]) -> Result<(), VirtioPciError> {
        if pfns.is_empty() {
            return Ok(());
        }
        if pfns.len() > MAX_PFNS_PER_REQ {
            return Err(VirtioPciError::QueueTooSmall);
        }
        let (lock, buf, q_notify_off, q_idx) = match queue {
            0 => (
                &self.inflate_q,
                &self.inflate_buf,
                self.inflate_notify_off,
                0u16,
            ),
            1 => (
                &self.deflate_q,
                &self.deflate_buf,
                self.deflate_notify_off,
                1u16,
            ),
            _ => return Err(VirtioPciError::NoQueues),
        };
        // An earlier request that timed out may still have the shared buffer.
        if !settle_abandoned(lock) {
            return Err(VirtioPciError::CompletionTimeout);
        }
        let phys = buf.dma_addr().raw();
        // SAFETY: identity-mapped scratch DMA, single-flight per queue.
        unsafe {
            for (i, p) in pfns.iter().enumerate() {
                core::ptr::write_volatile(buf.cpu_mut_ptr_at::<u32>((i * 4) as u64), p.to_le());
            }
        }
        let descs = [VirtqDesc {
            addr: phys,
            len: (pfns.len() * 4) as u32,
            flags: 0,
            next: 0,
        }];
        let head = {
            let mut g = lock.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            q.add_buffer(&descs)
                .ok_or(VirtioPciError::AddBufferFailed)?
        };
        // SAFETY: identity-mapped notify region.
        unsafe {
            self.notify.write16(
                self.notify_off_multiplier as u64 * q_notify_off as u64,
                q_idx,
            );
        }
        // responsive_spin_until ticks sleep_pumps so cursor/FB stay alive
        // while waiting for the device to publish a used-ring entry.
        let mut q_err = false;
        let done = narf_scheduler::responsive_spin_until(
            || {
                let elem = {
                    let mut g = lock.lock();
                    match g.as_mut() {
                        Some(q) => q.poll_used(),
                        None => {
                            q_err = true;
                            return true;
                        }
                    }
                };
                matches!(elem, Some((id, _)) if id == head as u32)
            },
            narf_time::Deadline::after_ms(1_000),
        );
        if q_err {
            return Err(VirtioPciError::NoQueues);
        }
        if !done {
            let mut g = lock.lock();
            if let Some(q) = g.as_mut() {
                q.abandon(head, None);
            }
            return Err(VirtioPciError::CompletionTimeout);
        }
        let mut g = lock.lock();
        if let Some(q) = g.as_mut() {
            q.free_chain(head as u32);
        }
        Ok(())
    }
}

impl VirtioBalloonPci {
    /// Every queue with its index.
    fn queues(&self) -> alloc::vec::Vec<(u16, &QueueSlot)> {
        let mut queues = alloc::vec![(0, &self.inflate_q), (1, &self.deflate_q)];
        queues.extend(self._stats_q.iter().map(|q| (self.stats_idx, q)));
        queues.extend(self.free_page_q.iter().map(|q| (self.free_page_idx, q)));
        queues.extend(self.reporting_q.iter().map(|q| (self.reporting_idx, q)));
        queues
    }

    /// `virtballoon_freeze`: the guest gets every page back, and the device is
    /// reset.
    pub(crate) fn freeze(&self) -> Result<(), VirtioPciError> {
        let pages: alloc::vec::Vec<u32> = self.inflated.lock().clone();
        for chunk in pages.chunks(MAX_PFNS_PER_REQ) {
            self.deflate(chunk)?;
        }
        // SAFETY: the driver owns the device. A caller that waits for it gets
        // `NoQueues`.
        let parked = unsafe { park(&self.common, &self.queues()) }?;
        *self.parked.lock() = Some(parked);
        Ok(())
    }

    /// `virtballoon_restore`.
    pub(crate) fn restore(&self) -> Result<(), VirtioPciError> {
        let Some(parked) = self.parked.lock().take() else {
            return Ok(());
        };
        // SAFETY: the driver owns the device and the queue memory.
        unsafe { unpark(&self.common, self.negotiated, parked, &self.queues()) }?;
        // update_balloon_size
        self.note_actual(0);
        Ok(())
    }
}

/// Held across a request, which the device answers when it likes: so not a
/// spin lock, which would keep interrupts off meanwhile.
static CONTROLLER: DeviceLock<Option<VirtioBalloonPci>> = DeviceLock::new(None);

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLER.lock().is_some() {
        return Ok(());
    }
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // SAFETY: caller-authority.
    let dev = match unsafe { VirtioBalloonPci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    *CONTROLLER.lock() = Some(dev);
    let sleep = Calls {
        freeze: || with_controller(VirtioBalloonPci::freeze).unwrap_or(Ok(())),
        restore: || with_controller(VirtioBalloonPci::restore).unwrap_or(Ok(())),
    };
    crate::sleep::register("vballoon0", cap, device, sleep);
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("vballoon0"),
        kind: narf_drivers::BoundKind::Balloon,
        pci_vid: Some(VIRTIO_BALLOON_PCI_VENDOR),
        pci_did: Some(VIRTIO_BALLOON_PCI_DEVICE),
        domain: narf_drivers::BoundKind::Balloon.default_domain(),
    });
    Ok(())
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-balloon-pci",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_BALLOON_PCI_VENDOR,
            device: VIRTIO_BALLOON_PCI_DEVICE,
        },
        probe,
    });
}

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

pub fn with_controller<R>(f: impl FnOnce(&VirtioBalloonPci) -> R) -> Option<R> {
    CONTROLLER.lock().as_ref().map(f)
}
