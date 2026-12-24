// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! virtio-rng over modern virtio-PCI transport (VirtIO 1.2 §5.4).
//!   <https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html>
//!
//! Modern virtio-rng's PCI device id is `0x1040 + 4 = 0x1044`.
//! Single virtqueue. Driver puts a device-writable descriptor on
//! the queue with the buffer where the device should write entropy;
//! device fills it + posts to the used ring.

use core::sync::atomic::{compiler_fence, Ordering};

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::pci::{
    bring_up, discover, driver_ok, enable_msix_queue, map_cap, queue_max, setup_queue, VirtioCaps,
    VirtioPciError, VirtioRegion, VIRTIO_RING_F_EVENT_IDX,
};
use crate::queue::{VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_WRITE};

pub const VIRTIO_RNG_PCI_VENDOR: u16 = 0x1AF4;
pub const VIRTIO_RNG_PCI_DEVICE: u16 = 0x1044;

/// The largest request, and the size of the buffer it is written into.
const REQUEST_MAX: usize = 4096;

/// The request queue and the one buffer the device writes entropy into. The
/// buffer lives as long as the controller (Linux `virtrng_info::data`): a
/// request stays with the device when its reader gives up, and one that is
/// answered later serves the next reader.
pub(crate) struct EntropyQueue {
    queue: Virtqueue,
    buf: DmaBuffer,
    /// The request the device has: its descriptor and its length.
    posted: Option<(u16, usize)>,
}

impl EntropyQueue {
    /// `buf` is at least [`REQUEST_MAX`] bytes.
    pub(crate) fn new(queue: Virtqueue, buf: DmaBuffer) -> Self {
        Self {
            queue,
            buf,
            posted: None,
        }
    }

    /// `request_entropy`: hand the buffer to the device for `len` bytes. The
    /// device must not have it already.
    fn post(&mut self, len: usize) -> Result<(), VirtioPciError> {
        for i in 0..len {
            // SAFETY: `len` is at most REQUEST_MAX, the size of `buf`, and the
            // device has no request that names it.
            unsafe { core::ptr::write_volatile(self.buf.cpu_mut_ptr_at::<u8>(i as u64), 0) };
        }
        let head = self
            .queue
            .add_buffer(&[VirtqDesc {
                addr: self.buf.dma_addr().raw(),
                len: len as u32,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            }])
            .ok_or(VirtioPciError::AddBufferFailed)?;
        self.posted = Some((head, len));
        Ok(())
    }

    /// Move what the device has written into `out` and return its length.
    /// `None` while the device still has the request; if it has none, one
    /// for `out` is made first and `notify` tells it.
    pub(crate) fn poll(
        &mut self,
        out: &mut [u8],
        notify: impl FnOnce(),
    ) -> Result<Option<usize>, VirtioPciError> {
        let Some((head, len)) = self.posted else {
            self.post(out.len().min(REQUEST_MAX))?;
            notify();
            return Ok(None);
        };
        let written = match self.queue.poll_used() {
            Some((id, written)) if id == u32::from(head) => written as usize,
            _ => return Ok(None),
        };
        self.queue.free_chain(u32::from(head));
        self.posted = None;
        let n = written.min(len).min(out.len());
        for (i, slot) in out[..n].iter_mut().enumerate() {
            // SAFETY: `n` is at most the length of the request, which fits
            // `buf`.
            *slot = unsafe { core::ptr::read_volatile(self.buf.cpu_ptr_at::<u8>(i as u64)) };
        }
        Ok(Some(n))
    }
}

pub struct VirtioRngPci {
    common: VirtioRegion,
    pub irq_vector: Option<u8>,
    msix: Option<narf_bus::MsixTable>,
    _dma: DmaDevice,
    notify: VirtioRegion,
    notify_off_multiplier: u32,
    queue: IrqSafeSpinLock<EntropyQueue>,
    _q_buf: DmaBuffer,
    queue_notify_off: u16,
    pub ready: bool,
}

impl core::fmt::Debug for VirtioRngPci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioRngPci")
            .field("ready", &self.ready)
            .finish_non_exhaustive()
    }
}

impl VirtioRngPci {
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
        // SAFETY: same.
        let notify = unsafe { map_cap(device, &caps.notify) }?;
        let notify_off_multiplier = caps.notify.notify_off_multiplier;

        // Shared transport bring-up (#4102): reset+wait, ACK/DRIVER,
        // VERSION_1 + ACCESS_PLATFORM + EVENT_IDX when offered,
        // FEATURES_OK verified, FAILED on rejection. virtio-rng has
        // no class features of its own.
        // SAFETY: caller-owned device.
        let negotiated = unsafe { bring_up(&common, 0) }?;

        // Queue 0 setup.
        // SAFETY: caller-owned device.
        let qmax = unsafe { queue_max(&common, 0) };
        if qmax == 0 {
            return Err(VirtioPciError::QueueTooSmall);
        }
        // Use a small power-of-two depth ≤ qmax. virtio-rng often
        // exposes qmax = 1; we still want a sensible request buffer.
        let mut qsize = 4u16.min(qmax);
        if !qsize.is_power_of_two() {
            // Round down to the largest power of 2 ≤ qsize.
            qsize = 1 << (15 - qsize.leading_zeros() as u16);
        }
        if qsize == 0 {
            qsize = 1;
        }

        let q_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_0)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let entropy = narf_io::dma_alloc_coherent(&dma, REQUEST_MAX, DomainId::DRIVER_0)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let layout = VirtqueueLayout::new(qsize, q_buf.dma_addr().raw())
            .ok_or(VirtioPciError::QueueTooSmall)?;
        // VIRTIO_MSI_NO_VECTOR — explicitly tell the device we don't
        // want MSI-X delivery on this queue, so it falls back to
        // legacy / polled completion.
        // SAFETY: caller-owned device; layout is coherent DMA.
        let queue_notify_off = unsafe { setup_queue(&common, 0, &layout, 0xFFFF) }?;

        // DRIVER_OK.
        // SAFETY: caller-owned device.
        unsafe { driver_ok(&common) };

        // SAFETY: q_buf is zero-initialised coherent DMA.
        let mut queue = unsafe { Virtqueue::new(layout) };
        queue.set_event_idx(negotiated & (1u64 << VIRTIO_RING_F_EVENT_IDX) != 0);
        Ok(Self {
            common,
            irq_vector: None,
            msix: None,
            _dma: dma,
            notify,
            notify_off_multiplier,
            queue: IrqSafeSpinLock::new(EntropyQueue::new(queue, entropy)),
            _q_buf: q_buf,
            queue_notify_off,
            ready: true,
        })
    }

    /// Bind queue 0 to MSI-X (#4106).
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

    /// Diagnostic snapshot of the queue's used_idx — useful when a
    /// completion-timeout is suspected, to see whether the device
    /// has bumped used at all.
    pub fn diag_used_idx(&self) -> u16 {
        self.queue.lock().queue.used_idx_snapshot()
    }

    /// Read up to `out.len()` bytes of entropy. Polled, for at most a
    /// second. The device may write fewer bytes than requested, and a
    /// request left over from an earlier reader may have been shorter;
    /// returns the actual count.
    pub fn read_bytes(&self, out: &mut [u8]) -> Result<usize, VirtioPciError> {
        if out.is_empty() {
            return Ok(0);
        }
        let off = (self.queue_notify_off as u64) * (self.notify_off_multiplier as u64);
        let mut read = Err(VirtioPciError::CompletionTimeout);
        // responsive_spin_until ticks sleep_pumps so cursor/FB stay alive
        // while waiting for the device to complete the descriptor.
        narf_scheduler::responsive_spin_until(
            || {
                let polled = self.queue.lock().poll(out, || {
                    compiler_fence(Ordering::SeqCst);
                    // SAFETY: identity-mapped notify region.
                    unsafe { self.notify.write16(off, 0) };
                });
                match polled {
                    Ok(None) => return false,
                    Ok(Some(n)) => read = Ok(n),
                    Err(e) => read = Err(e),
                }
                true
            },
            narf_time::Deadline::after_ms(1_000),
        );
        read
    }
}

/// The hwrng source name (Linux `virtio_rng.%d`; NARF binds one
/// controller).
pub const HWRNG_NAME: &str = "virtio_rng.0";

/// One device read on the hwrng contract (Linux `virtio_read`): the
/// count the device wrote, which may be short or zero (the core
/// treats a zero as an empty read), and any transport failure as a
/// device error. The closure is the seam the smokes drive without
/// hardware; production passes `|b| ctrl.read_bytes(b)`.
pub(crate) fn hwrng_read_from(
    buf: &mut [u8],
    read: &mut dyn FnMut(&mut [u8]) -> Result<usize, VirtioPciError>,
) -> Result<usize, narf_crypto::hwrng::HwRngError> {
    match read(buf) {
        Ok(n) => Ok(n.min(buf.len())),
        Err(_) => Err(narf_crypto::hwrng::HwRngError::Io),
    }
}

/// The probed controller as an hwrng source. Quality is left to the
/// core's default (1024), as Linux's virtio-rng does. Reads are
/// serialized by the controller lock and complete or time out within
/// `read_bytes`'s one-second bound, with or without `wait`.
#[derive(Debug)]
struct VirtioHwRng;

impl narf_crypto::hwrng::HwRng for VirtioHwRng {
    fn read(&self, buf: &mut [u8], _wait: bool) -> Result<usize, narf_crypto::hwrng::HwRngError> {
        with_controller(|ctrl| hwrng_read_from(buf, &mut |b| ctrl.read_bytes(b)))
            .unwrap_or(Err(narf_crypto::hwrng::HwRngError::NoDevice))
    }
}

static CONTROLLER: IrqSafeSpinLock<Option<VirtioRngPci>> = IrqSafeSpinLock::new(None);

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
    let dev = match unsafe { VirtioRngPci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    *CONTROLLER.lock() = Some(dev);
    // Register with the hwrng core (Linux `virtrng_scan` →
    // `hwrng_register`): its feeder credits the bytes to the csprng
    // pool, which seeds from them as the labelled HwRng class only
    // when no architectural source exists (issue #1074), and
    // /dev/hwrng serves them while this source is current.
    let _ = narf_crypto::hwrng::register(HWRNG_NAME, 0, alloc::sync::Arc::new(VirtioHwRng));
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("vrng0"),
        kind: narf_drivers::BoundKind::Rng,
        pci_vid: Some(VIRTIO_RNG_PCI_VENDOR),
        pci_did: Some(VIRTIO_RNG_PCI_DEVICE),
        domain: narf_drivers::BoundKind::Rng.default_domain(),
    });
    Ok(())
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-rng-pci",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_RNG_PCI_VENDOR,
            device: VIRTIO_RNG_PCI_DEVICE,
        },
        probe,
    });
}

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

pub fn with_controller<R>(f: impl FnOnce(&VirtioRngPci) -> R) -> Option<R> {
    CONTROLLER.lock().as_ref().map(f)
}
