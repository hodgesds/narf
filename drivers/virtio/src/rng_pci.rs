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
use crate::sleep::{park, unpark, Calls, Parked};

pub const VIRTIO_RNG_PCI_VENDOR: u16 = 0x1AF4;
pub const VIRTIO_RNG_PCI_DEVICE: u16 = 0x1044;

/// The size of a request (Linux `virtrng_info::data`, which holds
/// `SMP_CACHE_BYTES`): what the hwrng core reads at once.
const REQUEST_LEN: usize = narf_crypto::hwrng::RNG_BUFFER_SIZE;

/// How soon a waiting reader looks at the queue again: without an interrupt to
/// wait for, and with one, should it be lost.
const POLL_MS: u64 = 10;
const LOST_IRQ_MS: u64 = 1_000;

/// The request queue and the one buffer the device writes entropy into. The
/// buffer lives as long as the controller: the device always has a request for
/// it, or its bytes wait there for whoever reads next.
pub(crate) struct EntropyQueue {
    /// `None` in a system sleep.
    queue: Option<Virtqueue>,
    buf: DmaBuffer,
    /// The descriptor of the request that the device has.
    posted: Option<u16>,
    /// The bytes of `buf` not yet read (`data_idx`, `data_avail`).
    unread: core::ops::Range<usize>,
}

impl EntropyQueue {
    /// `buf` is at least [`REQUEST_LEN`] bytes.
    pub(crate) fn new(queue: Virtqueue, buf: DmaBuffer) -> Self {
        Self {
            queue: Some(queue),
            buf,
            posted: None,
            unread: 0..0,
        }
    }

    /// `request_entropy`: hand the buffer to the device, which must not have
    /// it already. The caller tells it.
    fn post(&mut self) -> Result<(), VirtioPciError> {
        for i in 0..REQUEST_LEN {
            // SAFETY: `buf` has REQUEST_LEN bytes, and the device has no
            // request that names it.
            unsafe { core::ptr::write_volatile(self.buf.cpu_mut_ptr_at::<u8>(i as u64), 0) };
        }
        let queue = self.queue.as_mut().ok_or(VirtioPciError::NoQueues)?;
        let head = queue
            .add_buffer(&[VirtqDesc {
                addr: self.buf.dma_addr().raw(),
                len: REQUEST_LEN as u32,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            }])
            .ok_or(VirtioPciError::AddBufferFailed)?;
        self.posted = Some(head);
        Ok(())
    }

    /// Whether there are bytes to read (`random_recv_done`). If not, the device
    /// has a request on return, a new one if it answered the last with nothing;
    /// `notify` tells it of one.
    pub(crate) fn ready(&mut self, notify: impl FnOnce()) -> Result<bool, VirtioPciError> {
        let Some(queue) = &mut self.queue else {
            return Ok(false);
        };
        if let Some(head) = self.posted {
            match queue.poll_used() {
                Some((id, written)) if id == u32::from(head) => {
                    queue.free_chain(id);
                    self.posted = None;
                    self.unread = 0..REQUEST_LEN.min(written as usize);
                }
                _ => return Ok(false),
            }
        }
        if self.unread.is_empty() {
            self.post()?;
            notify();
            return Ok(false);
        }
        Ok(true)
    }

    /// `copy_data`: move unread bytes into `out` and return how many. When the
    /// last are read, the device gets the next request.
    pub(crate) fn read(
        &mut self,
        out: &mut [u8],
        notify: impl Fn(),
    ) -> Result<usize, VirtioPciError> {
        if out.is_empty() || !self.ready(&notify)? {
            return Ok(0);
        }
        let n = out.len().min(self.unread.len());
        for (slot, at) in out[..n].iter_mut().zip(&mut self.unread) {
            // SAFETY: `unread` lies within the REQUEST_LEN bytes of `buf`.
            *slot = unsafe { core::ptr::read_volatile(self.buf.cpu_ptr_at::<u8>(at as u64)) };
        }
        if self.unread.is_empty() {
            self.post()?;
            notify();
        }
        Ok(n)
    }
}

pub struct VirtioRngPci {
    common: VirtioRegion,
    negotiated: u64,
    parked: IrqSafeSpinLock<Option<Parked>>,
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

        let q_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_4)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let entropy = narf_io::dma_alloc_coherent(&dma, REQUEST_LEN, DomainId::DRIVER_4)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let layout = VirtqueueLayout::new(qsize, q_buf.dma_addr().raw())
            .ok_or(VirtioPciError::QueueTooSmall)?;
        // VIRTIO_MSI_NO_VECTOR until `enable_msix`; the queue is polled
        // when that fails.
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
            negotiated,
            parked: IrqSafeSpinLock::new(None),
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
        let entropy = self.queue.lock();
        entropy.queue.as_ref().map_or(0, |q| q.used_idx_snapshot())
    }

    /// Tell the device of a request.
    fn kick(&self) {
        let off = (self.queue_notify_off as u64) * (self.notify_off_multiplier as u64);
        compiler_fence(Ordering::SeqCst);
        // SAFETY: identity-mapped notify region.
        unsafe { self.notify.write16(off, 0) };
    }

    /// Whether [`Self::read_bytes`] would return anything now. The device has a
    /// request when it would not.
    pub fn data_ready(&self) -> Result<bool, VirtioPciError> {
        self.queue.lock().ready(|| self.kick())
    }

    /// Read up to `out.len()` bytes of the entropy the device has delivered,
    /// without waiting for more; returns the count, 0 if there is none.
    pub fn read_bytes(&self, out: &mut [u8]) -> Result<usize, VirtioPciError> {
        self.queue.lock().read(out, || self.kick())
    }
}

impl VirtioRngPci {
    /// `virtrng_freeze`: the device answers no more, and what it had delivered is
    /// gone. A reader waits.
    pub(crate) fn freeze(&self) -> Result<(), VirtioPciError> {
        let mut entropy = self.queue.lock();
        let slot = IrqSafeSpinLock::new(entropy.queue.take());
        // SAFETY: the driver owns the device, and its users wait for `queue`.
        let parked = unsafe { park(&self.common, &[(0, &slot)]) };
        entropy.queue = slot.into_inner();
        *self.parked.lock() = Some(parked?);
        entropy.posted = None;
        entropy.unread = 0..0;
        Ok(())
    }

    /// `virtrng_restore`: the device gets a request again.
    pub(crate) fn restore(&self) -> Result<(), VirtioPciError> {
        let Some(parked) = self.parked.lock().take() else {
            return Ok(());
        };
        let slot = IrqSafeSpinLock::new(None);
        // SAFETY: the driver owns the device and the queue memory.
        unsafe { unpark(&self.common, self.negotiated, parked, &[(0, &slot)]) }?;
        self.queue.lock().queue = slot.into_inner();
        self.data_ready().map(|_| ())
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
/// core's default (1024), as Linux's virtio-rng does. The controller lock
/// is held to look at the queue, never to wait.
#[derive(Debug)]
struct VirtioHwRng;

impl narf_crypto::hwrng::HwRng for VirtioHwRng {
    /// For a caller outside the hwrng core, a wait of at most a second; the core
    /// sleeps in [`Self::read_sleeping`].
    fn read(&self, buf: &mut [u8], wait: bool) -> Result<usize, narf_crypto::hwrng::HwRngError> {
        let mut read = Ok(0);
        let mut look = || {
            read = with_controller(|ctrl| hwrng_read_from(buf, &mut |b| ctrl.read_bytes(b)))
                .unwrap_or(Err(narf_crypto::hwrng::HwRngError::NoDevice));
            read != Ok(0)
        };
        if !look() && wait {
            narf_crypto::hwrng::wait_until(&mut look, 1_000);
        }
        read
    }

    /// Linux `virtio_read`: what the device has delivered, and with `wait` the
    /// rest too, asleep for as long as the device takes.
    fn read_sleeping<'a>(
        &'a self,
        buf: &'a mut [u8],
        wait: bool,
    ) -> narf_crypto::hwrng::HwRngRead<'a> {
        alloc::boxed::Box::pin(async move {
            let mut done = 0;
            loop {
                // Counted before the look, so that an answer in between ends
                // the wait.
                let irq = with_controller(|ctrl| ctrl.irq_vector).flatten().map(|v| {
                    let deadline = narf_time::Deadline::after_ms(LOST_IRQ_MS);
                    narf_interrupts::wait_for_irq_until(v, deadline)
                });
                match narf_crypto::hwrng::HwRng::read(self, &mut buf[done..], false) {
                    Ok(n) => done += n,
                    Err(e) if done == 0 => return Err(e),
                    Err(_) => return Ok(done),
                }
                if !wait || done == buf.len() {
                    return Ok(done);
                }
                match irq {
                    Some(irq) => {
                        let _ = irq.await;
                    }
                    None => narf_time::sleep_ms(POLL_MS).await,
                }
            }
        })
    }

    /// `wait_for_completion_killable(&vi->have_data)`. A request whose reader
    /// is gone stays with the device and serves the next one.
    fn killable(&self) -> bool {
        true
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
    let mut dev = match unsafe { VirtioRngPci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    // SAFETY: caller-authority. Without a vector, readers poll.
    let _ = unsafe { dev.enable_msix(&cap, &device) };
    // "We always have a pending entropy request" (`probe_common`).
    let _ = dev.data_ready();
    *CONTROLLER.lock() = Some(dev);
    // Register with the hwrng core (Linux `virtrng_scan` →
    // `hwrng_register`): its feeder credits the bytes to the csprng
    // pool, which seeds from them as the labelled HwRng class only
    // when no architectural source exists (issue #1074), and
    // /dev/hwrng serves them while this source is current.
    let sleep = Calls {
        freeze: || with_controller(VirtioRngPci::freeze).unwrap_or(Ok(())),
        restore: || with_controller(VirtioRngPci::restore).unwrap_or(Ok(())),
    };
    crate::sleep::register(HWRNG_NAME, cap, device, sleep);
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
