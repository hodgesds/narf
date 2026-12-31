// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Wire format and probe rules follow Linux
// drivers/i2c/busses/i2c-virtio.c and include/uapi/linux/virtio_i2c.h
// (zero-length request mandatory, addr shifted left by one,
// FAIL_NEXT on every message but the last).

//! virtio-i2c over modern virtio-PCI transport (VirtIO 1.2 §5.15,
//! device type 34, PCI id `0x1040 + 34 = 0x1062`).
//!
//! One request virtqueue (queue 0). Each I2C message is one
//! descriptor chain: `virtio_i2c_out_hdr` (device-readable), the
//! message buffer (device-readable for a write, device-writable for
//! a read, absent for a zero-length request), and
//! `virtio_i2c_in_hdr` (device-writable status byte). A combined
//! transfer queues every message before notifying once, with
//! `VIRTIO_I2C_FLAGS_FAIL_NEXT` on all but the last so the device
//! fails the remainder of the transaction if one segment NACKs —
//! the repeated-START semantics `I2cBus::transfer` promises.
//!
//! The probed adapter registers with the I2C core
//! (`narf_drivers_i2c::registry::register_unique`), so i2c-dev,
//! sysfs and client drivers see it like any other adapter. MSI-X is
//! bound best-effort on the request queue; completion waits on the
//! vector when present and polls the used ring either way, so an
//! IRQ-less environment still works.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use narf_bus::{BusDevice, BusDeviceCap, MsixTable};
use narf_capabilities::{Cap, Write};
use narf_drivers_i2c::{I2cBus, I2cError, I2cOp};
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::mutex::Mutex as AsyncMutex;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::device_pm::DevicePmError;

use crate::pci::{
    discover, enable_msix_queue, map_cap, VirtioCaps, VirtioPciError, VirtioRegion,
    CC_DEVICE_STATUS, CC_QUEUE_DESC, CC_QUEUE_DEVICE, CC_QUEUE_DRIVER, CC_QUEUE_ENABLE,
    CC_QUEUE_MSIX_VECTOR, CC_QUEUE_NOTIFY_OFF, CC_QUEUE_SELECT, CC_QUEUE_SIZE,
};
use crate::queue::{
    keepable, settle_abandoned, VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_WRITE,
};
use crate::sleep::{park, pm_error, unpark, Parked, Users, VirtioSleep};
use crate::{
    VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK,
};

pub const VIRTIO_I2C_PCI_VENDOR: u16 = 0x1AF4;
pub const VIRTIO_I2C_PCI_DEVICE: u16 = 0x1062;

/// `VIRTIO_I2C_F_ZERO_LENGTH_REQUEST` (bit 0): the device accepts a
/// request with no buffer descriptor (an address probe / quick
/// command). Linux refuses to probe without it; so do we.
pub const VIRTIO_I2C_F_ZERO_LENGTH_REQUEST: u64 = 0;

/// `VIRTIO_I2C_FLAGS_FAIL_NEXT`: if this segment fails, fail the
/// next queued segment too instead of running it.
pub const VIRTIO_I2C_FLAGS_FAIL_NEXT: u32 = 1 << 0;
/// `VIRTIO_I2C_FLAGS_M_RD`: this segment reads from the target.
pub const VIRTIO_I2C_FLAGS_M_RD: u32 = 1 << 1;

/// `VIRTIO_I2C_MSG_OK` / `VIRTIO_I2C_MSG_ERR` status bytes.
pub const VIRTIO_I2C_MSG_OK: u8 = 0;
pub const VIRTIO_I2C_MSG_ERR: u8 = 1;

/// Scratch bound for one combined transfer: header slots plus data.
/// Linux has no such cap (scatter-gather per message); NARF copies
/// through one coherent scratch allocation, so the cap is stated
/// and enforced with `InvalidArgs` rather than truncating.
pub const MAX_XFER_BYTES: usize = 8192;
/// Most messages in one combined transfer (queue depth bound).
pub const MAX_MSGS: usize = 16;

/// Encode one `virtio_i2c_out_hdr`: le16 `addr << 1` (7-bit address
/// in the high bits, R/W carried by `flags`), le16 padding, le32
/// flags. Pure, so the wire format is testable without a device.
pub fn encode_out_hdr(addr: u8, read: bool, fail_next: bool) -> [u8; 8] {
    let mut flags = 0u32;
    if fail_next {
        flags |= VIRTIO_I2C_FLAGS_FAIL_NEXT;
    }
    if read {
        flags |= VIRTIO_I2C_FLAGS_M_RD;
    }
    let mut out = [0u8; 8];
    out[0..2].copy_from_slice(&((addr as u16) << 1).to_le_bytes());
    out[4..8].copy_from_slice(&flags.to_le_bytes());
    out
}

pub struct VirtioI2cPci {
    dma: DmaDevice,
    common: VirtioRegion,
    negotiated: u64,
    users: Users,
    parked: IrqSafeSpinLock<Option<Parked>>,
    notify: VirtioRegion,
    notify_off_multiplier: u32,
    /// One transfer at a time, as [`I2cBus`] promises: a transfer takes every
    /// completion that it sees for one of its own messages.
    bus: AsyncMutex<()>,
    queue: IrqSafeSpinLock<Option<Virtqueue>>,
    _q_buf: DmaBuffer,
    queue_notify_off: u16,
    irq_vector: Option<u8>,
    _msix: Option<MsixTable>,
    /// Cleared when a transfer times out and the device is reset:
    /// the queue state is gone, so later transfers fail honestly
    /// instead of queueing onto a dead device.
    ready: AtomicBool,
    name: alloc::string::String,
}

impl core::fmt::Debug for VirtioI2cPci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioI2cPci")
            .field("name", &self.name)
            .field("ready", &self.ready.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl VirtioI2cPci {
    /// # Safety
    /// Caller owns the device exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Self, VirtioPciError> {
        // Per-device DMA scoping, as in balloon/rng: attach to the
        // default IOMMU domain in per-domain mode, widen masks to
        // the 64-bit descriptor addresses.
        let mut dma = narf_bus::dma::configure(device).map_err(|_| VirtioPciError::BarMapFailed)?;
        let _ = dma.dma_set_mask_and_coherent(u64::MAX);
        // SAFETY: bounded walk, caller-owned device.
        let caps: VirtioCaps = unsafe { discover(device) }?;
        // SAFETY: caller-owned.
        let common = unsafe { map_cap(device, &caps.common) }?;
        // SAFETY: caller-owned.
        let notify = unsafe { map_cap(device, &caps.notify) }?;
        let notify_off_multiplier = caps.notify.notify_off_multiplier;

        // Shared transport bring-up (#4102): reset+wait, ACK/DRIVER,
        // VERSION_1 + ACCESS_PLATFORM + EVENT_IDX when offered, plus
        // ZERO_LENGTH_REQUEST; FEATURES_OK verified, FAILED on
        // rejection. ZERO_LENGTH_REQUEST is mandatory (Linux probe
        // rule): a device not offering it is failed, not driven.
        // SAFETY: caller-owned device.
        let negotiated =
            unsafe { crate::pci::bring_up(&common, 1u64 << VIRTIO_I2C_F_ZERO_LENGTH_REQUEST) }?;
        if negotiated & (1u64 << VIRTIO_I2C_F_ZERO_LENGTH_REQUEST) == 0 {
            // SAFETY: same region.
            unsafe { crate::pci::fail(&common) };
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let event_idx = negotiated & (1u64 << crate::pci::VIRTIO_RING_F_EVENT_IDX) != 0;

        // Request queue (queue 0), depth enough for MAX_MSGS chains
        // of 3 descriptors where the device allows it.
        // SAFETY: same.
        let qmax = unsafe {
            common.write16(CC_QUEUE_SELECT, 0);
            common.read16(CC_QUEUE_SIZE)
        };
        if qmax < 3 {
            return Err(VirtioPciError::QueueTooSmall);
        }
        let mut qsize = 64u16.min(qmax);
        if !qsize.is_power_of_two() {
            qsize = 1 << (15 - qsize.leading_zeros() as u16);
        }
        let q_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_3)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let layout = VirtqueueLayout::new(qsize, &q_buf).ok_or(VirtioPciError::QueueTooSmall)?;
        // SAFETY: same.
        unsafe {
            common.write16(CC_QUEUE_SIZE, qsize);
            common.write64_split(CC_QUEUE_DESC, layout.desc_table().raw());
            common.write64_split(CC_QUEUE_DRIVER, layout.avail_ring().raw());
            common.write64_split(CC_QUEUE_DEVICE, layout.used_ring().raw());
            common.write16(CC_QUEUE_MSIX_VECTOR, 0xFFFF);
        }
        // MSI-X best-effort: failure leaves the polled path, which
        // `transfer` always runs as the completion authority.
        // SAFETY: caller-owned device and cap.
        let (irq_vector, msix) = match unsafe { enable_msix_queue(&common, cap, device, 0) } {
            Ok((v, table)) => (Some(v), Some(table)),
            Err(_) => (None, None),
        };
        // SAFETY: same.
        let queue_notify_off = unsafe { common.read16(CC_QUEUE_NOTIFY_OFF) };
        // SAFETY: same.
        unsafe {
            common.write16(CC_QUEUE_SELECT, 0);
            common.write16(CC_QUEUE_ENABLE, 1);
            common.write8(
                CC_DEVICE_STATUS,
                (VIRTIO_STATUS_ACKNOWLEDGE
                    | VIRTIO_STATUS_DRIVER
                    | VIRTIO_STATUS_FEATURES_OK
                    | VIRTIO_STATUS_DRIVER_OK) as u8,
            );
        }

        // SAFETY: layout over q_buf, kept alive in the struct.
        let mut queue = unsafe { Virtqueue::new(layout) };
        queue.set_event_idx(event_idx);
        Ok(Self {
            dma,
            common,
            negotiated,
            users: Users::new(),
            parked: IrqSafeSpinLock::new(None),
            notify,
            notify_off_multiplier,
            queue: IrqSafeSpinLock::new(Some(queue)),
            _q_buf: q_buf,
            queue_notify_off,
            irq_vector,
            _msix: msix,
            ready: AtomicBool::new(true),
            bus: AsyncMutex::new(()),
            name: alloc::string::String::from("virtio-i2c"),
        })
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Reset after a wedged transfer so the device cannot write
    /// into scratch that is about to be freed, and mark the adapter
    /// dead. Re-probe is the recovery path.
    fn poison(&self) {
        self.ready.store(false, Ordering::Release);
        // SAFETY: live common-cfg mapping owned by this driver.
        unsafe { self.common.write8(CC_DEVICE_STATUS, 0) };
        let _ = narf_scheduler::responsive_spin_until(
            // SAFETY: same region.
            || unsafe { self.common.read8(CC_DEVICE_STATUS) } == 0,
            narf_time::Deadline::after_ms(1_000),
        );
    }
}

/// The descriptor chains of one transfer, and the memory they name.
///
/// Dropping it frees the chains the device returned and abandons the others:
/// a transfer ends early when its caller drops the future, when the queue
/// fills up half way (what was posted is already the device's), or on a
/// timeout.
struct Chains<'a> {
    queue: &'a IrqSafeSpinLock<Option<Virtqueue>>,
    scratch: Arc<DmaBuffer>,
    posted: Vec<u16>,
    done: Vec<u16>,
}

impl Drop for Chains<'_> {
    fn drop(&mut self) {
        let mut g = self.queue.lock();
        let Some(q) = g.as_mut() else {
            return;
        };
        for head in &self.done {
            q.free_chain(u32::from(*head));
        }
        for head in &self.posted {
            q.abandon(*head, Some(self.scratch.clone()));
        }
    }
}

#[async_trait]
impl I2cBus for VirtioI2cPci {
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        let _user = self.users.enter().ok_or(I2cError::Suspended)?;
        if addr > 0x7F || ops.is_empty() || ops.len() > MAX_MSGS {
            return Err(I2cError::InvalidArgs);
        }
        let data_bytes: usize = ops
            .iter()
            .map(|op| match op {
                I2cOp::Write(b) => b.len(),
                I2cOp::Read(b) => b.len(),
            })
            .sum();
        if data_bytes > MAX_XFER_BYTES {
            return Err(I2cError::InvalidArgs);
        }

        let _bus = self.bus.lock().await;
        // The transfer before may have poisoned the device.
        if !self.is_ready() {
            return Err(I2cError::BadHardware);
        }

        // Scratch layout: one 64-byte header slot per message
        // (out_hdr at +0, in_hdr status at +8), then the data area.
        let hdr_bytes = ops.len() * 64;
        // Free what earlier cancelled transfers left with the device.
        settle_abandoned(&self.queue);
        let scratch = narf_io::dma_alloc_coherent(
            &self.dma,
            (hdr_bytes + data_bytes).max(4096),
            DomainId::DRIVER_3,
        )
        .map_err(|_| I2cError::BadHardware)?;
        let base = scratch.dma_addr().raw();
        let mut data_off = hdr_bytes;
        let scratch = keepable(scratch);
        // However this future ends, what the device still has of it stays
        // allocated.
        let mut chains = Chains {
            queue: &self.queue,
            scratch: scratch.clone(),
            posted: Vec::with_capacity(ops.len()),
            done: Vec::with_capacity(ops.len()),
        };
        let mut data_offsets: Vec<usize> = Vec::with_capacity(ops.len());

        {
            let mut g = self.queue.lock();
            let q = g.as_mut().ok_or(I2cError::BadHardware)?;
            for (i, op) in ops.iter().enumerate() {
                let (read, len) = match op {
                    I2cOp::Write(b) => (false, b.len()),
                    I2cOp::Read(b) => (true, b.len()),
                };
                let hdr = encode_out_hdr(addr, read, i + 1 != ops.len());
                // SAFETY: scratch is ours, slot i is inside it.
                unsafe {
                    for (j, byte) in hdr.iter().enumerate() {
                        core::ptr::write_volatile(
                            scratch.cpu_mut_ptr_at::<u8>((i * 64 + j) as u64),
                            *byte,
                        );
                    }
                    // Status sentinel: anything but MSG_OK after
                    // completion is an error, including untouched.
                    core::ptr::write_volatile(
                        scratch.cpu_mut_ptr_at::<u8>((i * 64 + 8) as u64),
                        0xFF,
                    );
                    if let I2cOp::Write(b) = op {
                        for (j, byte) in b.iter().enumerate() {
                            core::ptr::write_volatile(
                                scratch.cpu_mut_ptr_at::<u8>((data_off + j) as u64),
                                *byte,
                            );
                        }
                    }
                }
                let mut descs = [VirtqDesc {
                    addr: base + (i * 64) as u64,
                    len: 8,
                    flags: 0,
                    next: 0,
                }; 3];
                let mut n = 1;
                if len > 0 {
                    descs[n] = VirtqDesc {
                        addr: base + data_off as u64,
                        len: len as u32,
                        flags: if read { VIRTQ_DESC_F_WRITE } else { 0 },
                        next: 0,
                    };
                    n += 1;
                }
                descs[n] = VirtqDesc {
                    addr: base + (i * 64 + 8) as u64,
                    len: 1,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                };
                n += 1;
                match q.add_buffer(&descs[..n]) {
                    Some(head) => chains.posted.push(head),
                    // Unlocks the queue, then gives `chains` back.
                    None => return Err(I2cError::Busy),
                }
                data_offsets.push(data_off);
                data_off += len;
            }
        }

        // One notify for the whole combined transfer.
        // SAFETY: notify region mapped at bring-up.
        unsafe {
            self.notify.write16(
                self.notify_off_multiplier as u64 * self.queue_notify_off as u64,
                0,
            );
        }

        // Wait for every chain to complete. The used ring is the
        // authority; MSI-X only shortens the wait.
        let deadline = narf_time::Deadline::after_ms(1_000);
        loop {
            {
                let mut g = self.queue.lock();
                if let Some(q) = g.as_mut() {
                    while let Some((id, _len)) = q.poll_used() {
                        let at = chains.posted.iter().position(|h| u32::from(*h) == id);
                        if let Some(at) = at {
                            chains.done.push(chains.posted.swap_remove(at));
                        }
                    }
                }
            }
            if chains.posted.is_empty() {
                break;
            }
            if deadline.expired() {
                // The device may still write the scratch: reset it and
                // poison the adapter (queue state is gone after reset).
                // The reset may not finish either, so `chains` leaves the
                // scratch with the queue.
                self.poison();
                return Err(I2cError::Timeout);
            }
            if let Some(v) = self.irq_vector {
                let _ =
                    narf_interrupts::wait_for_irq_until(v, narf_time::Deadline::after_ms(10)).await;
            } else {
                narf_scheduler::yield_now().await;
            }
        }

        // Collect results; `chains` frees the descriptors on return.
        let mut result = Ok(());
        for (i, op) in ops.iter_mut().enumerate() {
            // SAFETY: scratch slot i, device has completed it.
            let status = unsafe {
                core::ptr::read_volatile(scratch.cpu_mut_ptr_at::<u8>((i * 64 + 8) as u64))
            };
            if status != VIRTIO_I2C_MSG_OK {
                result = Err(I2cError::Nack);
                break;
            }
            if let I2cOp::Read(b) = op {
                // SAFETY: data area for message i inside scratch.
                unsafe {
                    for (j, byte) in b.iter_mut().enumerate() {
                        *byte = core::ptr::read_volatile(
                            scratch.cpu_mut_ptr_at::<u8>((data_offsets[i] + j) as u64),
                        );
                    }
                }
            }
        }
        result
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_name(&self) -> &str {
        // Linux `adap->name` for i2c-virtio.
        "Virtio I2C adapter"
    }
}

/// Longer than a transfer may take before it gives up.
const TRANSFER_MS: u64 = 2_000;

impl VirtioSleep for Arc<VirtioI2cPci> {
    /// `virtio_i2c_freeze`, after the transfers in progress.
    fn freeze(&self) -> Result<(), DevicePmError> {
        if !self.users.close(TRANSFER_MS) {
            return Err(DevicePmError::Busy);
        }
        // SAFETY: the driver owns the device, and nobody uses it.
        match unsafe { park(&self.common, &[(0, &self.queue)]) } {
            Ok(parked) => {
                *self.parked.lock() = Some(parked);
                Ok(())
            }
            Err(error) => {
                self.users.open();
                Err(pm_error(error))
            }
        }
    }

    /// `virtio_i2c_restore`. The adapter gets its queue back after a transfer
    /// that had to reset the device, too.
    fn restore(&self) -> Result<(), DevicePmError> {
        let parked = self.parked.lock().take();
        if let Some(parked) = parked {
            // SAFETY: the driver owns the device and the queue memory.
            unsafe { unpark(&self.common, self.negotiated, parked, &[(0, &self.queue)]) }
                .map_err(pm_error)?;
            self.ready.store(true, Ordering::Release);
        }
        self.users.open();
        Ok(())
    }
}

static CONTROLLER: IrqSafeSpinLock<Option<Arc<VirtioI2cPci>>> = IrqSafeSpinLock::new(None);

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
    // SAFETY: caller-authority, exclusive device.
    let dev = match unsafe { VirtioI2cPci::bring_up(&device, &cap) } {
        Ok(d) => Arc::new(d),
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    *CONTROLLER.lock() = Some(dev.clone());
    crate::sleep::register("virtio-i2c", cap, device, dev.clone());
    narf_drivers_i2c::registry::register_unique(dev);
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("virtio-i2c"),
        kind: narf_drivers::BoundKind::Other,
        pci_vid: Some(VIRTIO_I2C_PCI_VENDOR),
        pci_did: Some(VIRTIO_I2C_PCI_DEVICE),
        domain: narf_drivers::BoundKind::Other.default_domain(),
    });
    Ok(())
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-i2c-pci",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_I2C_PCI_VENDOR,
            device: VIRTIO_I2C_PCI_DEVICE,
        },
        probe,
    });
}

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_virtio_i2c_out_hdr_wire() -> TestResult {
        // Write to 0x50, not last: addr<<1 = 0xA0, FAIL_NEXT set.
        let hdr = encode_out_hdr(0x50, false, true);
        if hdr != [0xA0, 0x00, 0, 0, 0x01, 0, 0, 0] {
            return TestResult::Fail("write out_hdr wire bytes wrong");
        }
        // Read from 0x50, last: M_RD set, FAIL_NEXT clear.
        let hdr = encode_out_hdr(0x50, true, false);
        if hdr != [0xA0, 0x00, 0, 0, 0x02, 0, 0, 0] {
            return TestResult::Fail("read out_hdr wire bytes wrong");
        }
        // Zero-length probe of 0x7F, single message: no flags.
        let hdr = encode_out_hdr(0x7F, false, false);
        if hdr != [0xFE, 0x00, 0, 0, 0, 0, 0, 0] {
            return TestResult::Fail("zero-length out_hdr wire bytes wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/virtio/i2c_pci", smoke_virtio_i2c_out_hdr_wire);
}
