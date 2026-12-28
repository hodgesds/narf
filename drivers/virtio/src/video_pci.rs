// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Config/command layout follows the virtio-video protocol
// (Linux include/uapi/linux/virtio_video.h shape): config
// le32 version/max_caps_length/max_resp_length, command header
// le32 type + le32 stream_id.

//! virtio-video over modern virtio-PCI transport (device type
//! 30, PCI id `0x1040 + 30 = 0x105e`).
//!
//! Two virtqueues: commandq (0) and eventq (1). This slice
//! matches the device, negotiates via the shared transport
//! core, validates and records the config limits, sets up both
//! queues, and implements the synchronous QUERY_CAPABILITY
//! round-trip that initial setup starts from. It does not
//! publish a V4L2/media surface and does not claim stream,
//! resource, or codec state machines: those are the #4105
//! remainder (video last, largest). Completion is polled
//! (NO_VECTOR), disclosed as in virtio-rng/gpio/pmem; eventq
//! buffers are not posted until an event consumer exists.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::pci::{
    bring_up, discover, driver_ok, fail, map_cap, queue_max, setup_queue, VirtioCaps,
    VirtioPciError, VirtioRegion, CC_DEVICE_STATUS, VIRTIO_RING_F_EVENT_IDX,
};
use crate::queue::{keepable, VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_WRITE};
use crate::req_gate::ReqGate;

pub const VIRTIO_VIDEO_PCI_VENDOR: u16 = 0x1AF4;
pub const VIRTIO_VIDEO_PCI_DEVICE: u16 = 0x105E;

/// Queue indices: commandq first, eventq second.
pub const COMMANDQ: u16 = 0;
pub const EVENTQ: u16 = 1;
/// `VIRTIO_VIDEO_CMD_QUERY_CAPABILITY`.
pub const CMD_QUERY_CAPABILITY: u32 = 0x0100;
/// `VIRTIO_VIDEO_RESP_OK_QUERY_CAPABILITY`.
pub const RESP_OK_QUERY_CAPABILITY: u32 = 0x0201;
/// Queue types for QUERY_CAPABILITY.
pub const QUEUE_TYPE_INPUT: u32 = 0x100;
pub const QUEUE_TYPE_OUTPUT: u32 = 0x101;
/// Config offsets (`struct virtio_video_config`).
pub const CFG_VERSION: u64 = 0;
pub const CFG_MAX_CAPS_LENGTH: u64 = 4;
pub const CFG_MAX_RESP_LENGTH: u64 = 8;
pub const CFG_LEN: u64 = 12;
/// Sanity bound on device-claimed response lengths: a config
/// claiming more is refused, never allocated blindly.
pub const MAX_RESP_BYTES: u32 = 1024 * 1024;

/// Validate config limits: protocol version must be 0 (the
/// device MUST set it to 0) and both lengths non-zero and
/// within the allocation bound. Pure, for fixture tests.
pub fn valid_config(version: u32, max_caps_length: u32, max_resp_length: u32) -> bool {
    version == 0
        && max_caps_length != 0
        && max_caps_length <= MAX_RESP_BYTES
        && max_resp_length != 0
        && max_resp_length <= MAX_RESP_BYTES
}

/// Encode `virtio_video_query_capability`: header (le32 type,
/// le32 stream_id 0), le32 queue_type, 4 padding bytes. `None`
/// for a queue type the protocol does not define. Pure.
pub fn encode_query_capability(queue_type: u32) -> Option<[u8; 16]> {
    if queue_type != QUEUE_TYPE_INPUT && queue_type != QUEUE_TYPE_OUTPUT {
        return None;
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&CMD_QUERY_CAPABILITY.to_le_bytes());
    out[8..12].copy_from_slice(&queue_type.to_le_bytes());
    Some(out)
}

/// Whether a response carries the OK_QUERY_CAPABILITY header
/// for stream 0. A short or error response is not success. Pure.
pub fn query_capability_succeeded(resp: &[u8]) -> bool {
    resp.len() >= 8
        && u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]]) == RESP_OK_QUERY_CAPABILITY
        && u32::from_le_bytes([resp[4], resp[5], resp[6], resp[7]]) == 0
}

pub struct VirtioVideoPci {
    dma: DmaDevice,
    common: VirtioRegion,
    notify: VirtioRegion,
    notify_off_multiplier: u32,
    commandq: IrqSafeSpinLock<Option<Virtqueue>>,
    _commandq_buf: DmaBuffer,
    commandq_notify_off: u16,
    _eventq_buf: DmaBuffer,
    req_gate: AtomicBool,
    max_caps_length: u32,
    max_resp_length: u32,
    ready: AtomicBool,
}

impl core::fmt::Debug for VirtioVideoPci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioVideoPci")
            .field("max_caps_length", &self.max_caps_length)
            .field("max_resp_length", &self.max_resp_length)
            .field("ready", &self.ready.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

fn queue_depth(common: &VirtioRegion, q_idx: u16, want: u16) -> Result<u16, VirtioPciError> {
    // SAFETY: caller-owned common-cfg region.
    let qmax = unsafe { queue_max(common, q_idx) };
    if qmax == 0 {
        return Err(VirtioPciError::QueueTooSmall);
    }
    let mut qsize = want.min(qmax);
    if !qsize.is_power_of_two() {
        qsize = 1 << (15 - qsize.leading_zeros() as u16);
    }
    if qsize == 0 {
        qsize = 1;
    }
    Ok(qsize)
}

impl VirtioVideoPci {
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
        // Shared transport bring-up (#4102); no class features
        // are defined for the query-capability slice.
        // SAFETY: caller-owned device.
        let negotiated = unsafe { bring_up(&common, 0) }?;
        // Config read after FEATURES_OK, before DRIVER_OK.
        // SAFETY: CFG_LEN <= device_cfg.length.
        let version = unsafe { device_cfg.read32(CFG_VERSION) };
        // SAFETY: same bound.
        let max_caps_length = unsafe { device_cfg.read32(CFG_MAX_CAPS_LENGTH) };
        // SAFETY: same bound.
        let max_resp_length = unsafe { device_cfg.read32(CFG_MAX_RESP_LENGTH) };
        if !valid_config(version, max_caps_length, max_resp_length) {
            // SAFETY: caller-owned; abandon like a rejected probe.
            unsafe { fail(&common) };
            return Err(VirtioPciError::InvalidArgument);
        }
        let cq_size = queue_depth(&common, COMMANDQ, 16)?;
        let commandq_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_2)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let cq_layout =
            VirtqueueLayout::new(cq_size, &commandq_buf).ok_or(VirtioPciError::QueueTooSmall)?;
        // SAFETY: caller-owned; NO_VECTOR polled completion.
        let commandq_notify_off = unsafe { setup_queue(&common, COMMANDQ, &cq_layout, 0xFFFF) }?;
        // Eventq is set up so the device sees both queues; no
        // buffers are posted until an event consumer exists.
        let eq_size = queue_depth(&common, EVENTQ, 16)?;
        let eventq_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_2)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let eq_layout =
            VirtqueueLayout::new(eq_size, &eventq_buf).ok_or(VirtioPciError::QueueTooSmall)?;
        // SAFETY: caller-owned; NO_VECTOR.
        let _eventq_notify_off = unsafe { setup_queue(&common, EVENTQ, &eq_layout, 0xFFFF) }?;
        // SAFETY: caller-owned; queues are set up.
        unsafe { driver_ok(&common) };
        // SAFETY: cq_layout over commandq_buf, kept alive below.
        let mut commandq = unsafe { Virtqueue::new(cq_layout) };
        commandq.set_event_idx(negotiated & (1u64 << VIRTIO_RING_F_EVENT_IDX) != 0);
        Ok(Self {
            dma,
            common,
            notify,
            notify_off_multiplier,
            commandq: IrqSafeSpinLock::new(Some(commandq)),
            _commandq_buf: commandq_buf,
            commandq_notify_off,
            _eventq_buf: eventq_buf,
            req_gate: AtomicBool::new(false),
            max_caps_length,
            max_resp_length,
            ready: AtomicBool::new(true),
        })
    }

    /// Synchronous QUERY_CAPABILITY for `queue_type`
    /// (INPUT/OUTPUT); returns the raw response (header first),
    /// bounded by the config `max_caps_length`.
    pub fn query_capability(&self, queue_type: u32) -> Result<Vec<u8>, VirtioPciError> {
        if !self.ready.load(Ordering::Acquire) {
            return Err(VirtioPciError::NoQueues);
        }
        let req = encode_query_capability(queue_type).ok_or(VirtioPciError::InvalidArgument)?;
        let resp_len = self.max_caps_length as usize;
        let _gate = ReqGate::acquire(&self.req_gate);
        let scratch =
            narf_io::dma_alloc_coherent(&self.dma, (64 + resp_len).max(4096), DomainId::DRIVER_2)
                .map_err(|_| VirtioPciError::BarMapFailed)?;
        let base = scratch.dma_addr().raw();
        // SAFETY: scratch is ours; request at +0, response at +64
        // with a 0xFF sentinel so an untouched response can never
        // read as an OK header.
        unsafe {
            for (j, byte) in req.iter().enumerate() {
                core::ptr::write_volatile(scratch.cpu_mut_ptr_at::<u8>(j as u64), *byte);
            }
            for j in 0..resp_len {
                core::ptr::write_volatile(scratch.cpu_mut_ptr_at::<u8>((64 + j) as u64), 0xFF);
            }
        }
        let descs = [
            VirtqDesc {
                addr: base,
                len: req.len() as u32,
                flags: 0,
                next: 0,
            },
            VirtqDesc {
                addr: base + 64,
                len: resp_len as u32,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        ];
        let head = {
            let mut g = self.commandq.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            q.add_buffer(&descs)
                .ok_or(VirtioPciError::AddBufferFailed)?
        };
        // SAFETY: notify region mapped at bring-up.
        unsafe {
            self.notify.write16(
                self.notify_off_multiplier as u64 * self.commandq_notify_off as u64,
                COMMANDQ,
            );
        }
        let done = narf_scheduler::responsive_spin_until(
            || {
                let mut g = self.commandq.lock();
                match g.as_mut() {
                    Some(q) => matches!(q.poll_used(), Some((id, _)) if id == head as u32),
                    None => true,
                }
            },
            narf_time::Deadline::after_ms(1_000),
        );
        if !done {
            self.ready.store(false, Ordering::Release);
            // SAFETY: live common-cfg mapping owned by this driver.
            unsafe { self.common.write8(CC_DEVICE_STATUS, 0) };
            // The reset is not confirmed, so the scratch outlives it.
            let scratch = keepable(scratch);
            if let Some(q) = self.commandq.lock().as_mut() {
                q.abandon(head, Some(scratch));
            }
            return Err(VirtioPciError::CompletionTimeout);
        }
        let mut resp = alloc::vec![0u8; resp_len];
        for (j, slot) in resp.iter_mut().enumerate() {
            // SAFETY: response area inside scratch, device completed.
            *slot =
                unsafe { core::ptr::read_volatile(scratch.cpu_mut_ptr_at::<u8>((64 + j) as u64)) };
        }
        {
            let mut g = self.commandq.lock();
            if let Some(q) = g.as_mut() {
                q.free_chain(head as u32);
            }
        }
        if query_capability_succeeded(&resp) {
            Ok(resp)
        } else {
            Err(VirtioPciError::DeviceRejectedFeatures)
        }
    }
}

static CONTROLLER: IrqSafeSpinLock<Option<Arc<VirtioVideoPci>>> = IrqSafeSpinLock::new(None);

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
    let dev = match unsafe { VirtioVideoPci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    *CONTROLLER.lock() = Some(Arc::new(dev));
    Ok(())
}

/// Register the VirtIO Video driver (real PCI match, 0x105e).
pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-video-pci",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_VIDEO_PCI_VENDOR,
            device: VIRTIO_VIDEO_PCI_DEVICE,
        },
        probe,
    });
}

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

/// Run `f` on the device. No lock is held meanwhile: a query waits for
/// the device, for up to a second.
pub fn with_controller<R>(f: impl FnOnce(&VirtioVideoPci) -> R) -> Option<R> {
    let dev = CONTROLLER.lock().clone()?;
    Some(f(&dev))
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_virtio_video_wire() -> TestResult {
        let Some(req) = encode_query_capability(QUEUE_TYPE_INPUT) else {
            return TestResult::Fail("input query encode refused");
        };
        if req[0..4] != [0x00, 0x01, 0, 0] || req[8..12] != [0x00, 0x01, 0, 0] {
            return TestResult::Fail("query capability wire bytes wrong");
        }
        if encode_query_capability(0x102).is_some() {
            return TestResult::Fail("undefined queue type accepted");
        }
        let mut resp = [0u8; 8];
        resp[0..4].copy_from_slice(&RESP_OK_QUERY_CAPABILITY.to_le_bytes());
        if !query_capability_succeeded(&resp) || query_capability_succeeded(&resp[..4]) {
            return TestResult::Fail("query response decode wrong");
        }
        if !valid_config(0, 4096, 4096)
            || valid_config(1, 4096, 4096)
            || valid_config(0, 0, 4096)
            || valid_config(0, MAX_RESP_BYTES + 1, 4096)
        {
            return TestResult::Fail("config validation wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/virtio/video_pci", smoke_virtio_video_wire);
}
