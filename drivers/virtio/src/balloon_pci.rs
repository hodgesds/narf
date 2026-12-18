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

use core::sync::atomic::{compiler_fence, AtomicU32, Ordering};

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::pci::{
    bring_up, discover, driver_ok, map_cap, queue_max, setup_queue, VirtioCaps, VirtioPciError,
    VirtioRegion, VIRTIO_RING_F_EVENT_IDX,
};
use crate::queue::{VirtqDesc, Virtqueue, VirtqueueLayout};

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

/// Device config (VirtIO 1.2 §5.5.4): `num_pages` (le32 @0, the
/// target balloon size in 4 KiB pages) and `actual` (le32 @4, the
/// size the driver has actually reached).
const CFG_NUM_PAGES: u64 = 0;
const CFG_ACTUAL: u64 = 4;

pub struct VirtioBalloonPci {
    notify: VirtioRegion,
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
        // want-mask (#4106): MUST_TELL_HOST (already the behaviour)
        // and STATS_VQ; reporting/free-page-hint/deflate-on-OOM
        // remain remainder and are not claimed.
        // SAFETY: caller-owned device.
        // SAFETY: caller-owned device.
        let negotiated = unsafe {
            bring_up(
                &common,
                VIRTIO_BALLOON_F_MUST_TELL_HOST | VIRTIO_BALLOON_F_STATS_VQ,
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
            let buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_0)
                .map_err(|_| VirtioPciError::BarMapFailed)?;
            let layout = VirtqueueLayout::new(qsize, buf.dma_addr().raw())
                .ok_or(VirtioPciError::QueueTooSmall)?;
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
        let stats = if negotiated & VIRTIO_BALLOON_F_STATS_VQ != 0 {
            Some(setup_q(2)?)
        } else {
            None
        };

        // Scratch DMA buffers for the per-call PFN arrays. One page
        // each → 1024 PFNs per submission. Allocated once at probe so
        // inflate / deflate don't allocate on the hot path.
        let inflate_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_0)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let deflate_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_0)
            .map_err(|_| VirtioPciError::BarMapFailed)?;

        // DRIVER_OK.
        // SAFETY: caller-owned device.
        unsafe { driver_ok(&common) };

        // SAFETY: Virtqueue::new wipes the layout regions; the
        // backing pages may be recycled (alloc_frame doesn't zero).
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let mut inflate_q = unsafe { Virtqueue::new(inf_layout) };
        // SAFETY: same.
        let mut deflate_q = unsafe { Virtqueue::new(def_layout) };
        let event_idx = negotiated & (1u64 << VIRTIO_RING_F_EVENT_IDX) != 0;
        inflate_q.set_event_idx(event_idx);
        deflate_q.set_event_idx(event_idx);
        let (stats_q, stats_buf) = match stats {
            Some((layout, buf, _notify_off)) => {
                // SAFETY: coherent queue page, exclusively owned.
                let mut q = unsafe { Virtqueue::new(layout) };
                q.set_event_idx(event_idx);
                (Some(IrqSafeSpinLock::new(Some(q))), Some(buf))
            }
            None => (None, None),
        };
        // Seed `actual` from config: a balloon the host already
        // inflated before probe is not ours to zero.
        let actual = device_cfg
            .as_ref()
            // SAFETY: mapped device config cap.
            .map(|cfg| unsafe { cfg.read32(CFG_ACTUAL) })
            .unwrap_or(0);
        Ok(Self {
            notify,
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
            _q_buf_stats: stats_buf,
            actual_pages: AtomicU32::new(actual),
            ready: true,
        })
    }

    /// Submit `pfns` to the inflate queue. Each PFN is a guest
    /// 4 KiB page index (phys >> 12). Polled completion. Bounded
    /// to `MAX_PFNS_PER_REQ` (1024) per call by the scratch buffer.
    pub fn inflate(&self, pfns: &[u32]) -> Result<(), VirtioPciError> {
        self.submit_pfns(/*queue=*/ 0, pfns)?;
        self.note_actual(pfns.len() as i64);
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
        compiler_fence(Ordering::SeqCst);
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
                q.free_chain(head as u32);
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

static CONTROLLER: IrqSafeSpinLock<Option<VirtioBalloonPci>> = IrqSafeSpinLock::new(None);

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
