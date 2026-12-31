// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Wire format and config layout follow Linux
// include/uapi/linux/virtio_pmem.h and drivers/nvdimm/virtio_pmem.c.

//! virtio-pmem over modern virtio-PCI transport (device type 27,
//! PCI id `0x1040 + 27 = 0x105b`).
//!
//! One virtqueue (0, req_vq) carries flush requests; the device
//! config publishes the persistent-memory region as `le64 start`
//! and `le64 size`. This slice matches the device, negotiates via
//! the shared transport core, validates and records the region,
//! and implements the synchronous flush round-trip. It does not
//! publish an nvdimm/DAX surface: that consumer decision is the
//! #4105 remainder, so the region is recorded, never mapped as
//! ordinary RAM and never claimed as a block device. Completion
//! is polled (NO_VECTOR), disclosed as in virtio-rng/gpio.

extern crate alloc;
use alloc::sync::Arc;

use core::sync::atomic::{AtomicBool, Ordering};

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::device_lock::DeviceGate;

use crate::pci::{
    bring_up, discover, driver_ok, fail, map_cap, queue_max, setup_queue, VirtioCaps,
    VirtioPciError, VirtioRegion, CC_DEVICE_STATUS, VIRTIO_RING_F_EVENT_IDX,
};
use crate::queue::{keepable, VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_WRITE};
use crate::sleep::{park, unpark, Calls, Parked};

pub const VIRTIO_PMEM_PCI_VENDOR: u16 = 0x1AF4;
pub const VIRTIO_PMEM_PCI_DEVICE: u16 = 0x105B;

/// `VIRTIO_PMEM_F_SHMEM_REGION` (bit 0): the region is indicated
/// as shared-memory region 0 instead of config start/size.
pub const VIRTIO_PMEM_F_SHMEM_REGION: u64 = 0;
/// `VIRTIO_PMEM_REQ_TYPE_FLUSH`: the only request type.
pub const REQ_TYPE_FLUSH: u32 = 0;
/// Config offsets (`struct virtio_pmem_config`): le64 start, le64 size.
pub const CFG_START: u64 = 0;
pub const CFG_SIZE: u64 = 8;
pub const CFG_LEN: u64 = 16;

/// Validate a config region: non-empty, page-aligned start, and
/// no address wrap. Pure, for fixture tests. Linux refuses a
/// region it cannot represent; a zero/overflowing range is never
/// recorded as usable persistent memory.
pub fn valid_region(start: u64, size: u64) -> bool {
    size != 0 && start % 4096 == 0 && start.checked_add(size).is_some()
}

/// Encode one `virtio_pmem_req` (le32 type). Pure.
pub fn encode_flush_request() -> [u8; 4] {
    REQ_TYPE_FLUSH.to_le_bytes()
}

/// Decode one `virtio_pmem_resp` (le32 ret): 0 is success, any
/// other value (or a short response) is a device error. Pure.
pub fn flush_succeeded(resp: &[u8]) -> bool {
    resp.len() >= 4 && u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]]) == 0
}

pub struct VirtioPmemPci {
    dma: DmaDevice,
    common: VirtioRegion,
    negotiated: u64,
    parked: IrqSafeSpinLock<Option<Parked>>,
    notify: VirtioRegion,
    notify_off_multiplier: u32,
    queue: IrqSafeSpinLock<Option<Virtqueue>>,
    _queue_buf: DmaBuffer,
    queue_notify_off: u16,
    req_gate: DeviceGate,
    /// Region from config space; `None` when the device uses the
    /// shared-memory-region form (recorded as such, not invented).
    region: Option<(u64, u64)>,
    shmem_region: bool,
    ready: AtomicBool,
}

impl core::fmt::Debug for VirtioPmemPci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioPmemPci")
            .field("region", &self.region)
            .field("shmem_region", &self.shmem_region)
            .field("ready", &self.ready.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl VirtioPmemPci {
    /// # Safety
    /// Caller owns the device exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        _cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Self, VirtioPciError> {
        let mut dma = narf_bus::dma::configure(device).map_err(|_| VirtioPciError::BarMapFailed)?;
        let _ = dma.dma_set_mask_and_coherent(u64::MAX);
        // SAFETY: bounded walk, caller-owned device.
        let caps: VirtioCaps = unsafe { discover(device) }?;
        // SAFETY: caller-owned.
        let common = unsafe { map_cap(device, &caps.common) }?;
        // SAFETY: caller-owned.
        let notify = unsafe { map_cap(device, &caps.notify) }?;
        let notify_off_multiplier = caps.notify.notify_off_multiplier;
        let device_cap = caps.device_cfg.ok_or(VirtioPciError::NoCommonCfg)?;
        // SAFETY: caller-owned.
        let device_cfg = unsafe { map_cap(device, &device_cap) }?;
        if device_cfg.length < CFG_LEN {
            return Err(VirtioPciError::NoCommonCfg);
        }
        // Shared transport bring-up (#4102) plus F_SHMEM_REGION
        // when offered, so the region form is known, not guessed.
        // SAFETY: caller-owned device.
        let negotiated = unsafe { bring_up(&common, 1u64 << VIRTIO_PMEM_F_SHMEM_REGION) }?;
        let shmem_region = negotiated & (1u64 << VIRTIO_PMEM_F_SHMEM_REGION) != 0;
        // Config read after FEATURES_OK, before DRIVER_OK, as
        // Linux reads start/size in probe. 64-bit fields are read
        // as two LE 32-bit halves.
        // SAFETY: CFG_LEN <= device_cfg.length.
        let start = unsafe {
            u64::from(device_cfg.read32(CFG_START))
                | (u64::from(device_cfg.read32(CFG_START + 4)) << 32)
        };
        // SAFETY: same bound.
        let size = unsafe {
            u64::from(device_cfg.read32(CFG_SIZE))
                | (u64::from(device_cfg.read32(CFG_SIZE + 4)) << 32)
        };
        let region = if shmem_region {
            None
        } else if valid_region(start, size) {
            Some((start, size))
        } else {
            // SAFETY: caller-owned; abandon like a rejected probe.
            unsafe { fail(&common) };
            return Err(VirtioPciError::InvalidArgument);
        };
        // SAFETY: caller-owned device.
        let qmax = unsafe { queue_max(&common, 0) };
        if qmax == 0 {
            return Err(VirtioPciError::QueueTooSmall);
        }
        let mut qsize = 4u16.min(qmax);
        if !qsize.is_power_of_two() {
            qsize = 1 << (15 - qsize.leading_zeros() as u16);
        }
        if qsize == 0 {
            qsize = 1;
        }
        let queue_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_1)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let layout =
            VirtqueueLayout::new(qsize, &queue_buf).ok_or(VirtioPciError::QueueTooSmall)?;
        // SAFETY: caller-owned; NO_VECTOR polled completion.
        let queue_notify_off = unsafe { setup_queue(&common, 0, &layout, 0xFFFF) }?;
        // SAFETY: caller-owned; queue is set up.
        unsafe { driver_ok(&common) };
        // SAFETY: layout over queue_buf, kept alive below.
        let mut queue = unsafe { Virtqueue::new(layout) };
        queue.set_event_idx(negotiated & (1u64 << VIRTIO_RING_F_EVENT_IDX) != 0);
        Ok(Self {
            dma,
            common,
            negotiated,
            parked: IrqSafeSpinLock::new(None),
            notify,
            notify_off_multiplier,
            queue: IrqSafeSpinLock::new(Some(queue)),
            _queue_buf: queue_buf,
            queue_notify_off,
            req_gate: DeviceGate::new(()),
            region,
            shmem_region,
            ready: AtomicBool::new(true),
        })
    }

    /// The recorded config region `(start, size)`, if the device
    /// published one in config space.
    pub fn region(&self) -> Option<(u64, u64)> {
        self.region
    }

    /// Synchronous flush: the device must make prior writes
    /// persistent before completing the request (spec driver
    /// operation). Polled, serialised by the request gate.
    pub fn flush(&self) -> Result<(), VirtioPciError> {
        if !self.ready.load(Ordering::Acquire) {
            return Err(VirtioPciError::NoQueues);
        }
        let _gate = self.req_gate.lock();
        let scratch = narf_io::dma_alloc_coherent(&self.dma, 4096, DomainId::DRIVER_1)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let base = scratch.dma_addr().raw();
        let req = encode_flush_request();
        // SAFETY: scratch is ours; request at +0, response at +64
        // with a 0xFF sentinel so an untouched response can never
        // read as ret == 0.
        unsafe {
            for (j, byte) in req.iter().enumerate() {
                core::ptr::write_volatile(scratch.cpu_mut_ptr_at::<u8>(j as u64), *byte);
            }
            for j in 0..4 {
                core::ptr::write_volatile(scratch.cpu_mut_ptr_at::<u8>(64 + j), 0xFF);
            }
        }
        let descs = [
            VirtqDesc {
                addr: base,
                len: 4,
                flags: 0,
                next: 0,
            },
            VirtqDesc {
                addr: base + 64,
                len: 4,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        ];
        let head = {
            let mut g = self.queue.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            q.add_buffer(&descs)
                .ok_or(VirtioPciError::AddBufferFailed)?
        };
        // SAFETY: notify region mapped at bring-up.
        unsafe {
            self.notify.write16(
                self.notify_off_multiplier as u64 * self.queue_notify_off as u64,
                0,
            );
        }
        let done = narf_scheduler::responsive_spin_until(
            || {
                let mut g = self.queue.lock();
                match g.as_mut() {
                    Some(q) => matches!(q.poll_used(), Some((id, _)) if id == head as u32),
                    None => true,
                }
            },
            narf_time::Deadline::after_ms(5_000),
        );
        if !done {
            // Device may still write the scratch: reset it and poison
            // the controller (re-probe recovers).
            self.ready.store(false, Ordering::Release);
            // SAFETY: live common-cfg mapping owned by this driver.
            unsafe { self.common.write8(CC_DEVICE_STATUS, 0) };
            // The reset is not confirmed, so the scratch outlives it.
            let scratch = keepable(scratch);
            if let Some(q) = self.queue.lock().as_mut() {
                q.abandon(head, Some(scratch));
            }
            return Err(VirtioPciError::CompletionTimeout);
        }
        let mut resp = [0u8; 4];
        for (j, slot) in resp.iter_mut().enumerate() {
            // SAFETY: response area inside scratch, device completed.
            *slot =
                unsafe { core::ptr::read_volatile(scratch.cpu_mut_ptr_at::<u8>(64 + j as u64)) };
        }
        {
            let mut g = self.queue.lock();
            if let Some(q) = g.as_mut() {
                q.free_chain(head as u32);
            }
        }
        if flush_succeeded(&resp) {
            Ok(())
        } else {
            Err(VirtioPciError::DeviceRejectedFeatures)
        }
    }
}

impl VirtioPmemPci {
    /// `virtio_pmem_freeze`, after the flush in progress. A flush gets an error
    /// until the restore.
    pub(crate) fn freeze(&self) -> Result<(), VirtioPciError> {
        let _gate = self.req_gate.lock();
        // SAFETY: the driver owns the device, and the gate keeps flushes out.
        let parked = unsafe { park(&self.common, &[(0, &self.queue)]) }?;
        *self.parked.lock() = Some(parked);
        Ok(())
    }

    /// `virtio_pmem_restore`.
    pub(crate) fn restore(&self) -> Result<(), VirtioPciError> {
        let _gate = self.req_gate.lock();
        let parked = self.parked.lock().take();
        if let Some(parked) = parked {
            // SAFETY: the driver owns the device and the queue memory.
            unsafe { unpark(&self.common, self.negotiated, parked, &[(0, &self.queue)]) }?;
            self.ready.store(true, Ordering::Release);
        }
        Ok(())
    }
}

static CONTROLLER: IrqSafeSpinLock<Option<Arc<VirtioPmemPci>>> = IrqSafeSpinLock::new(None);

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
    let dev = match unsafe { VirtioPmemPci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    *CONTROLLER.lock() = Some(Arc::new(dev));
    let sleep = Calls {
        freeze: || with_controller(VirtioPmemPci::freeze).unwrap_or(Ok(())),
        restore: || with_controller(VirtioPmemPci::restore).unwrap_or(Ok(())),
    };
    crate::sleep::register("virtio-pmem", cap, device, sleep);
    Ok(())
}

/// Register the VirtIO pmem driver (real PCI match, 0x105b).
pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-pmem-pci",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_PMEM_PCI_VENDOR,
            device: VIRTIO_PMEM_PCI_DEVICE,
        },
        probe,
    });
}

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

/// Run `f` on the device. No lock is held meanwhile: a flush waits for
/// the device, for up to five seconds.
pub fn with_controller<R>(f: impl FnOnce(&VirtioPmemPci) -> R) -> Option<R> {
    let dev = CONTROLLER.lock().clone()?;
    Some(f(&dev))
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_virtio_pmem_wire() -> TestResult {
        if encode_flush_request() != [0, 0, 0, 0] {
            return TestResult::Fail("flush request wire bytes wrong");
        }
        if !flush_succeeded(&[0, 0, 0, 0]) || flush_succeeded(&[1, 0, 0, 0]) {
            return TestResult::Fail("flush response decode wrong");
        }
        if flush_succeeded(&[0, 0]) {
            return TestResult::Fail("short flush response accepted");
        }
        if !valid_region(0x1_0000_0000, 0x1000_0000)
            || valid_region(0x1000, 0)
            || valid_region(0x1001, 0x1000)
            || valid_region(u64::MAX - 0xfff, 0x2000)
        {
            return TestResult::Fail("region validation wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/virtio/pmem_pci", smoke_virtio_pmem_wire);
}
