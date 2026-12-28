// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! virtio-scsi over modern virtio-PCI transport (VirtIO 1.2 §5.6).
//!   <https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html>
//!
//! Modern transitional virtio-scsi PCI device id: `0x1040 + 8 = 0x1048`.
//!
//! Live surface: controlq (queue 0) + eventq (queue 1) + the first
//! command queue (queue 2). `command` builds a request / response
//! descriptor chain on a command queue and polls used. `submit_tmf` does
//! the same on the controlq for task-management.
//!
//! Each logical unit found at probe is registered with
//! [`narf_block::scsi_device`], for `/dev/sg*`. LINUX-GAP: none becomes a
//! block device, as there is no `sd` over this driver yet.

use core::sync::atomic::{compiler_fence, AtomicU64, AtomicUsize, Ordering};

extern crate alloc;

use narf_block::scsi_device::{
    self, host_status, ResetScope, ScsiData, ScsiInfo, ScsiResult, ScsiTransport,
};
use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::device_pm::DevicePmError;

use crate::pci::{
    discover, enable_msix_queue_affinity, map_cap, vp_vq_affinity, VirtioCaps, VirtioPciError,
    VirtioRegion, CC_DEVICE_STATUS, CC_NUM_QUEUES, CC_QUEUE_SELECT, CC_QUEUE_SIZE,
};
use crate::queue::{VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_WRITE};
use crate::sleep::{park, pm_error, unpark, Parked, QueueSlot, Users, VirtioSleep};
use crate::{
    VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK,
};

pub const VIRTIO_SCSI_PCI_VENDOR: u16 = 0x1AF4;
pub const VIRTIO_SCSI_PCI_DEVICE: u16 = 0x1048;

pub mod wire;

mod tests;

use wire::{
    decode_cmd_resp, encode_cmd_req, encode_tmf_req, CmdRespDecoded, VirtioScsiCmdReq,
    VirtioScsiCmdResp, VirtioScsiCtrlTmfReq, CDB_SIZE, SENSE_SIZE,
};

const CTRLQ_IDX: u16 = 0;
const EVENTQ_IDX: u16 = 1;
const CMDQ0_IDX: u16 = 2;

/// Feature bits (VirtIO 1.2 §5.6.3). T10_PI (3) is declined: no
/// protection-information path exists, so negotiating it would lie.
pub const VIRTIO_SCSI_F_INOUT: u64 = 0;
pub const VIRTIO_SCSI_F_HOTPLUG: u64 = 1;
pub const VIRTIO_SCSI_F_CHANGE: u64 = 2;
/// Host cap on command queues set up (#4106).
pub const MAX_CMD_QUEUES: u32 = 8;
/// Event buffers posted on the eventq.
const EVENT_BUFFERS: usize = 4;
/// `struct virtio_scsi_event` wire size (event, reason, lun[8]).
const EVENT_LEN: usize = 16;

/// The most data one command carries.
const MAX_TRANSFER: usize = 128 * 1024;

/// One extra command queue beyond cmdq[0].
pub struct ScsiCmdQueue {
    q: IrqSafeSpinLock<Option<Virtqueue>>,
    waits: IrqSafeSpinLock<Waits>,
    _buf: DmaBuffer,
    notify_off: u16,
    idx: u16,
}

impl core::fmt::Debug for ScsiCmdQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScsiCmdQueue")
            .field("idx", &self.idx)
            .finish_non_exhaustive()
    }
}

pub struct VirtioScsiPci {
    common: VirtioRegion,
    notify: VirtioRegion,
    notify_off_multiplier: u32,
    ctrlq: IrqSafeSpinLock<Option<Virtqueue>>,
    eventq: IrqSafeSpinLock<Option<Virtqueue>>,
    cmdq: IrqSafeSpinLock<Option<Virtqueue>>,
    cmd_waits: IrqSafeSpinLock<Waits>,
    ctrl_waits: IrqSafeSpinLock<Waits>,
    dma: DmaDevice,
    next_id: AtomicU64,
    extra_cmdqs: alloc::vec::Vec<ScsiCmdQueue>,
    next_cmdq: AtomicUsize,
    pub config: Option<crate::scsi_config::ScsiConfig>,
    pub negotiated: u64,
    commands: Users,
    parked: IrqSafeSpinLock<Option<Parked>>,
    event_pool: DmaBuffer,
    event_notify_off: u16,
    _ctrl_buf: DmaBuffer,
    _event_buf: DmaBuffer,
    _cmd_buf: DmaBuffer,
    ctrl_notify_off: u16,
    cmd_notify_off: u16,
    pub irq_vector: Option<u8>,
    msix: Option<narf_bus::MsixTable>,
    pub ready: bool,
}

impl core::fmt::Debug for VirtioScsiPci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioScsiPci")
            .field("ready", &self.ready)
            .finish_non_exhaustive()
    }
}

impl VirtioScsiPci {
    /// Full bring-up: walk caps, reset, negotiate VERSION_1,
    /// program controlq + eventq + first cmd queue, DRIVER_OK.
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg-space exclusively.
    pub unsafe fn bring_up(
        device: &BusDevice,
        _cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Self, VirtioPciError> {
        let dma = crate::pci::configure_dma(device)?;
        // SAFETY: bounded cap-list walk.
        let caps: VirtioCaps = unsafe { discover(device) }?;
        // SAFETY: caller-owned BARs.
        let common = unsafe { map_cap(device, &caps.common) }?;
        // SAFETY: same.
        let notify = unsafe { map_cap(device, &caps.notify) }?;
        let notify_off_multiplier = caps.notify.notify_off_multiplier;

        // Shared transport bring-up (#4102): reset+wait, ACK/DRIVER,
        // VERSION_1 + ACCESS_PLATFORM + EVENT_IDX when offered, plus
        // INOUT (a command names the way its data go),
        // HOTPLUG and CHANGE (eventq buffers below) (#4106);
        // FEATURES_OK verified, FAILED on rejection.
        // SAFETY: caller-owned device.
        let negotiated = unsafe {
            crate::pci::bring_up(
                &common,
                (1u64 << VIRTIO_SCSI_F_INOUT)
                    | (1u64 << VIRTIO_SCSI_F_HOTPLUG)
                    | (1u64 << VIRTIO_SCSI_F_CHANGE),
            )
        }?;
        let event_idx = negotiated & (1u64 << crate::pci::VIRTIO_RING_F_EVENT_IDX) != 0;

        // SAFETY: same.
        let n_q = unsafe { common.read16(CC_NUM_QUEUES) };
        if n_q < 3 {
            return Err(VirtioPciError::NoQueues);
        }
        // Device config (§5.6.4) drives the command-queue count
        // and limits via the scsi_config plan (#4106); a missing
        // or broken config falls back to one command queue.
        let config = caps.device_cfg.as_ref().and_then(|cap| {
            // SAFETY: caller-owned device cfg cap.
            let region = unsafe { map_cap(device, cap) }.ok()?;
            let mut buf = [0u8; crate::scsi_config::CONFIG_LEN];
            if (region.length as usize) < crate::scsi_config::CONFIG_LEN {
                return None;
            }
            for (i, slot) in buf.iter_mut().enumerate() {
                // SAFETY: bounded by CONFIG_LEN and region length.
                *slot = unsafe { region.read8(i as u64) };
            }
            crate::scsi_config::decode(&buf)
        });
        let cmd_queues = config
            .map(|cfg| crate::scsi_config::plan(&cfg, MAX_CMD_QUEUES, 128).cmd_queues)
            .unwrap_or(1)
            .min(u32::from(n_q).saturating_sub(2).max(1));

        // SAFETY: identity-mapped MMIO.
        let (ctrl_buf, mut ctrlq, ctrl_notify_off) =
            unsafe { setup_queue(&dma, &common, CTRLQ_IDX) }?;
        // SAFETY: identity-mapped MMIO.
        let (event_buf, mut eventq, event_notify_off) =
            unsafe { setup_queue(&dma, &common, EVENTQ_IDX) }?;
        // SAFETY: identity-mapped MMIO.
        let (cmd_buf, mut cmdq, cmd_notify_off) = unsafe { setup_queue(&dma, &common, CMDQ0_IDX) }?;
        let mut extra_cmdqs = alloc::vec::Vec::new();
        for n in 1..cmd_queues {
            let idx = CMDQ0_IDX + n as u16;
            // SAFETY: identity-mapped MMIO.
            let Ok((buf, mut q, nof)) = (unsafe { setup_queue(&dma, &common, idx) }) else {
                break;
            };
            q.set_event_idx(event_idx);
            extra_cmdqs.push(ScsiCmdQueue {
                q: IrqSafeSpinLock::new(Some(q)),
                waits: IrqSafeSpinLock::new(Waits::default()),
                _buf: buf,
                notify_off: nof,
                idx,
            });
        }

        ctrlq.set_event_idx(event_idx);
        eventq.set_event_idx(event_idx);
        cmdq.set_event_idx(event_idx);
        // SAFETY: same.
        unsafe {
            common.write8(
                CC_DEVICE_STATUS,
                (VIRTIO_STATUS_ACKNOWLEDGE
                    | VIRTIO_STATUS_DRIVER
                    | VIRTIO_STATUS_FEATURES_OK
                    | VIRTIO_STATUS_DRIVER_OK) as u8,
            );
        }

        let event_pool = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_1)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        // SAFETY: page-sized DMA.
        unsafe {
            core::ptr::write_bytes(event_pool.cpu_mut_ptr::<u8>(), 0, 4096);
        }

        let dev = Self {
            common,
            notify,
            notify_off_multiplier,
            ctrlq: IrqSafeSpinLock::new(Some(ctrlq)),
            eventq: IrqSafeSpinLock::new(Some(eventq)),
            cmdq: IrqSafeSpinLock::new(Some(cmdq)),
            cmd_waits: IrqSafeSpinLock::new(Waits::default()),
            ctrl_waits: IrqSafeSpinLock::new(Waits::default()),
            dma,
            next_id: AtomicU64::new(1),
            extra_cmdqs,
            next_cmdq: AtomicUsize::new(0),
            config,
            negotiated,
            commands: Users::new(),
            parked: IrqSafeSpinLock::new(None),
            event_pool,
            event_notify_off,
            _ctrl_buf: ctrl_buf,
            _event_buf: event_buf,
            _cmd_buf: cmd_buf,
            ctrl_notify_off,
            cmd_notify_off,
            irq_vector: None,
            msix: None,
            ready: true,
        };
        dev.post_event_buffers();
        Ok(dev)
    }

    /// Command queues set up (1 + extras).
    pub fn cmd_queue_count(&self) -> usize {
        1 + self.extra_cmdqs.len()
    }

    fn post_event_buffers(&self) {
        let phys = self.event_pool.dma_addr().raw();
        let mut g = self.eventq.lock();
        if let Some(q) = g.as_mut() {
            for i in 0..EVENT_BUFFERS {
                let descs = [VirtqDesc {
                    addr: phys + (i * EVENT_LEN) as u64,
                    len: EVENT_LEN as u32,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                }];
                let _ = q.add_buffer(&descs);
            }
        }
        drop(g);
        compiler_fence(Ordering::SeqCst);
        // SAFETY: identity-mapped notify region; eventq is queue 1
        // (notify offset 0 fallback is harmless if unprogrammed).
        unsafe {
            self.notify.write16(
                (self.event_notify_off as u64) * (self.notify_off_multiplier as u64),
                EVENTQ_IDX,
            );
        }
    }

    /// Every queue with its index.
    fn queues(&self) -> alloc::vec::Vec<(u16, &QueueSlot)> {
        let mut queues = alloc::vec![
            (CTRLQ_IDX, &self.ctrlq),
            (EVENTQ_IDX, &self.eventq),
            (CMDQ0_IDX, &self.cmdq),
        ];
        queues.extend(self.extra_cmdqs.iter().map(|e| (e.idx, &e.q)));
        queues
    }

    /// Drain hotplug/change events from the eventq, reposting
    /// each buffer. Returns `(event, reason)` pairs.
    pub fn poll_events(&self) -> alloc::vec::Vec<(u32, u32)> {
        let mut out = alloc::vec::Vec::new();
        let phys = self.event_pool.dma_addr().raw();
        loop {
            let elem = {
                let mut g = self.eventq.lock();
                g.as_mut().and_then(|q| q.poll_used())
            };
            let Some((id, len)) = elem else { break };
            if len as usize >= 8 {
                let slot = (id as usize % EVENT_BUFFERS) * EVENT_LEN;
                // SAFETY: event pool is live coherent DMA.
                let (event, reason) = unsafe {
                    let p = self.event_pool.cpu_ptr::<u8>().add(slot);
                    (
                        core::ptr::read_volatile(p as *const u32),
                        core::ptr::read_volatile(p.add(4) as *const u32),
                    )
                };
                out.push((event, reason));
            }
            let mut g = self.eventq.lock();
            if let Some(q) = g.as_mut() {
                q.free_chain(id);
                let descs = [VirtqDesc {
                    addr: phys + ((id as usize % EVENT_BUFFERS) * EVENT_LEN) as u64,
                    len: EVENT_LEN as u32,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                }];
                let _ = q.add_buffer(&descs);
            }
        }
        out
    }

    /// Bind the first cmd queue (queue 2) to MSI-X so cmd
    /// completions wake the kernel.
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg-space exclusively.
    pub unsafe fn enable_msix(
        &mut self,
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<u8, VirtioPciError> {
        // Linux `virtscsi_init`: `struct irq_affinity desc = { .pre_vectors =
        // 2 }` over the control, event and request queues, so the first
        // request queue's vector (the third queue vector) is managed.
        let masks = vp_vq_affinity(
            Some(narf_interrupts::group_cpus::IrqAffinity {
                pre_vectors: 2,
                ..Default::default()
            }),
            3,
        );
        let desc = masks.as_ref().and_then(|m| m.get(usize::from(CMDQ0_IDX)));
        // SAFETY: caller-asserted.
        let (v, table) =
            unsafe { enable_msix_queue_affinity(&self.common, cap, device, CMDQ0_IDX, desc)? };
        self.irq_vector = Some(v);
        self.msix = Some(table);
        Ok(v)
    }

    /// Send one command and wait for its response, `timeout_ms` at most. One
    /// that takes longer is aborted.
    pub fn command(
        &self,
        target: u8,
        lun: u16,
        cdb: &[u8],
        data: ScsiData<'_>,
        timeout_ms: u32,
    ) -> Result<VirtioScsiCmdResp, VirtioPciError> {
        const OFF_RESP: usize = 0x80;
        const OFF_DATA: usize = 0x200;
        const REQ_LEN: usize = core::mem::size_of::<VirtioScsiCmdReq>();
        const RESP_LEN: usize = core::mem::size_of::<VirtioScsiCmdResp>();
        const _: () = assert!(REQ_LEN <= OFF_RESP && OFF_RESP + RESP_LEN <= OFF_DATA);

        let len = data.len();
        if cdb.len() > CDB_SIZE || len > MAX_TRANSFER {
            return Err(VirtioPciError::RequestTooLarge);
        }
        let mut full_cdb = [0u8; CDB_SIZE];
        full_cdb[..cdb.len()].copy_from_slice(cdb);
        let timeout = if timeout_ms == 0 { 30_000 } else { timeout_ms };
        let _user = self
            .commands
            .enter_by(narf_time::Deadline::after_ms(timeout.into()))
            .ok_or(VirtioPciError::NoQueues)?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = encode_cmd_req(target, lun, id, wire::VIRTIO_SCSI_S_SIMPLE, full_cdb);

        let buf = narf_io::dma_alloc_coherent(&self.dma, OFF_DATA + len, DomainId::DRIVER_1)
            .map_err(|_| VirtioPciError::OutOfMemory)?;
        // SAFETY: a zeroed buffer of `OFF_DATA + len` bytes that no device has
        // been told of; the packed request is plain bytes.
        unsafe {
            buf.cpu_mut_ptr::<VirtioScsiCmdReq>().write_unaligned(req);
            if let ScsiData::Out(from) = &data {
                core::ptr::copy_nonoverlapping(
                    from.as_ptr(),
                    buf.cpu_mut_ptr::<u8>().add(OFF_DATA),
                    len,
                );
            }
        }
        let desc = |offset: usize, len: usize, flags| VirtqDesc {
            addr: buf.dma_addr_at(offset as u64).raw(),
            len: len as u32,
            flags,
            next: 0,
        };
        // What the device reads comes before what it writes.
        let request = desc(0, REQ_LEN, 0);
        let response = desc(OFF_RESP, RESP_LEN, VIRTQ_DESC_F_WRITE);
        let chain = match &data {
            _ if len == 0 => [Some(request), Some(response), None],
            ScsiData::Out(_) => [Some(request), Some(desc(OFF_DATA, len, 0)), Some(response)],
            _ => [
                Some(request),
                Some(response),
                Some(desc(OFF_DATA, len, VIRTQ_DESC_F_WRITE)),
            ],
        };
        let chain: alloc::vec::Vec<VirtqDesc> = chain.into_iter().flatten().collect();

        // Round-robin across command queues (#4106).
        let sel = self.next_cmdq.fetch_add(1, Ordering::Relaxed) % self.cmd_queue_count();
        let (queue, waits, notify_off, idx) = if sel == 0 {
            (&self.cmdq, &self.cmd_waits, self.cmd_notify_off, CMDQ0_IDX)
        } else {
            let e = &self.extra_cmdqs[sel - 1];
            (&e.q, &e.waits, e.notify_off, e.idx)
        };
        let deadline = narf_time::Deadline::after_ms(timeout.into());
        let head = send(queue, waits, &chain, deadline)?;
        compiler_fence(Ordering::SeqCst);
        // SAFETY: identity-mapped notify region.
        unsafe {
            self.notify.write16(
                u64::from(notify_off) * u64::from(self.notify_off_multiplier),
                idx,
            );
        }
        if !ended_by(queue, waits, head, deadline) {
            // `virtscsi_abort`.
            let _ = self.submit_tmf(wire::VIRTIO_SCSI_T_TMF_ABORT_TASK, target, lun, id);
            let moment = narf_time::Deadline::after_ms(1_000);
            if !ended_by(queue, waits, head, moment) && !give_up(queue, waits, head) {
                // The device may still write there.
                core::mem::forget(buf);
            }
            return Err(VirtioPciError::CompletionTimeout);
        }
        // SAFETY: the device has given the buffer back; both reads are inside
        // it, and any bytes are a valid packed response.
        let resp = unsafe {
            if let ScsiData::In(to) = data {
                core::ptr::copy_nonoverlapping(
                    buf.cpu_ptr::<u8>().add(OFF_DATA),
                    to.as_mut_ptr(),
                    len,
                );
            }
            buf.cpu_ptr::<u8>()
                .add(OFF_RESP)
                .cast::<VirtioScsiCmdResp>()
                .read_unaligned()
        };
        Ok(resp)
    }

    /// Issue a Task-Management Function on the controlq.
    pub fn submit_tmf(
        &self,
        subtype: u32,
        target: u8,
        lun: u16,
        tag: u64,
    ) -> Result<u8, VirtioPciError> {
        const OFF_RESP: usize = 0x40;
        const REQ_LEN: usize = core::mem::size_of::<VirtioScsiCtrlTmfReq>();
        const _: () = assert!(REQ_LEN <= OFF_RESP);

        // A buffer of its own: after a timeout the device still has it.
        let buf = narf_io::dma_alloc_coherent(&self.dma, OFF_RESP + 1, DomainId::DRIVER_1)
            .map_err(|_| VirtioPciError::OutOfMemory)?;
        // SAFETY: a buffer of `OFF_RESP + 1` bytes that no device has been
        // told of; the packed request is plain bytes.
        unsafe {
            buf.cpu_mut_ptr::<VirtioScsiCtrlTmfReq>()
                .write_unaligned(encode_tmf_req(subtype, target, lun, tag));
            buf.cpu_mut_ptr::<u8>().add(OFF_RESP).write(0xff);
        }
        let descs = [
            VirtqDesc {
                addr: buf.dma_addr().raw(),
                len: REQ_LEN as u32,
                flags: 0,
                next: 0,
            },
            VirtqDesc {
                addr: buf.dma_addr_at(OFF_RESP as u64).raw(),
                len: 1,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        ];
        let (queue, waits) = (&self.ctrlq, &self.ctrl_waits);
        let deadline = narf_time::Deadline::after_ms(1_000);
        let head = send(queue, waits, &descs, deadline)?;
        let off = (self.ctrl_notify_off as u64) * (self.notify_off_multiplier as u64);
        compiler_fence(Ordering::SeqCst);
        // SAFETY: identity-mapped notify region.
        unsafe {
            self.notify.write16(off, CTRLQ_IDX);
        }
        if !ended_by(queue, waits, head, deadline) {
            if !give_up(queue, waits, head) {
                // The device may still write there.
                core::mem::forget(buf);
            }
            return Err(VirtioPciError::CompletionTimeout);
        }
        // SAFETY: the device has given the buffer back.
        Ok(unsafe { buf.cpu_ptr::<u8>().add(OFF_RESP).read_volatile() })
    }

    /// Convenience wrapper for REPORT LUNS (SPC-4 §6.33). Allocates
    /// `alloc_len` bytes of inbound data and returns the raw LUN
    /// list along with the response status.
    pub fn report_luns(
        &self,
        target: u8,
        alloc_len: u32,
    ) -> Result<(CmdRespDecoded, alloc::vec::Vec<u8>), VirtioPciError> {
        let cdb = wire::build_report_luns_cdb(alloc_len);
        let mut list = alloc::vec![0u8; alloc_len as usize];
        let resp = self.command(target, 0, &cdb, ScsiData::In(&mut list), 1_000)?;
        Ok((decode_cmd_resp(&resp), list))
    }

    /// The most bytes a command may carry for this device.
    fn max_transfer(&self) -> u32 {
        let sectors = self.config.map_or(0, |c| c.max_sectors);
        match sectors {
            0 => MAX_TRANSFER as u32,
            n => n.saturating_mul(512).min(MAX_TRANSFER as u32),
        }
    }
}

/// `sd`'s limit for a command (`SD_TIMEOUT`), the longest that a sleep waits.
const COMMANDS_MS: u64 = 30_000;

impl VirtioSleep for &'static VirtioScsiPci {
    /// `virtscsi_freeze`, after the commands in progress. A new one waits.
    fn freeze(&self) -> Result<(), DevicePmError> {
        if !self.commands.close(COMMANDS_MS) {
            return Err(DevicePmError::Busy);
        }
        // SAFETY: the driver owns the device, and no command is on its way.
        match unsafe { park(&self.common, &self.queues()) } {
            Ok(parked) => *self.parked.lock() = Some(parked),
            Err(error) => {
                self.commands.open();
                return Err(pm_error(error));
            }
        }
        let extra = self.extra_cmdqs.iter().map(|e| &e.waits);
        for waits in [&self.cmd_waits, &self.ctrl_waits].into_iter().chain(extra) {
            *waits.lock() = Waits::default();
        }
        Ok(())
    }

    /// `virtscsi_restore`.
    fn restore(&self) -> Result<(), DevicePmError> {
        let parked = self.parked.lock().take();
        if let Some(parked) = parked {
            // SAFETY: the driver owns the device and the queue memory.
            unsafe { unpark(&self.common, self.negotiated, parked, &self.queues()) }
                .map_err(pm_error)?;
            self.post_event_buffers();
        }
        self.commands.open();
        Ok(())
    }
}

/// The chains of a queue that somebody waits for, a bit for each head. A
/// queue has 128 descriptors at most. Taken inside the queue's lock.
#[derive(Debug, Default)]
struct Waits {
    /// With the device.
    awaited: u128,
    /// Given back, and not yet seen by who waits.
    ended: u128,
}

/// Take what the device has given back off the queue.
fn collect(q: &mut Virtqueue, waits: &mut Waits) {
    while let Some((head, _)) = q.poll_used() {
        let bit = 1u128.checked_shl(head).unwrap_or(0);
        if waits.awaited & bit != 0 {
            // Whoever waits frees it, so that its number stays taken.
            waits.awaited &= !bit;
            waits.ended |= bit;
        } else {
            // One that was given up.
            q.free_chain(head);
        }
    }
}

/// Put a chain on the queue, once there is room; its head. The device is still
/// to be told.
fn send(
    queue: &QueueSlot,
    waits: &IrqSafeSpinLock<Waits>,
    chain: &[VirtqDesc],
    deadline: narf_time::Deadline,
) -> Result<u16, VirtioPciError> {
    loop {
        {
            let mut g = queue.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            let mut waits = waits.lock();
            collect(q, &mut waits);
            if let Some(head) = q.add_buffer(chain) {
                waits.awaited |= 1 << head;
                return Ok(head);
            }
        }
        if deadline.expired() {
            return Err(VirtioPciError::AddBufferFailed);
        }
        if !narf_scheduler::cooperative_yield() {
            let step = narf_time::Deadline::after_ms(1);
            narf_scheduler::responsive_spin_until(|| false, step);
        }
    }
}

/// Whether the device has given chain `head` back, which is then free.
fn has_ended(queue: &QueueSlot, waits: &IrqSafeSpinLock<Waits>, head: u16) -> bool {
    let mut g = queue.lock();
    let Some(q) = g.as_mut() else { return false };
    let mut waits = waits.lock();
    collect(q, &mut waits);
    let ended = waits.ended & (1 << head) != 0;
    if ended {
        waits.ended &= !(1 << head);
        q.free_chain(head.into());
    }
    ended
}

/// Wait for chain `head` no longer. Returns whether it has ended after all.
fn give_up(queue: &QueueSlot, waits: &IrqSafeSpinLock<Waits>, head: u16) -> bool {
    let mut g = queue.lock();
    let Some(q) = g.as_mut() else { return false };
    let mut waits = waits.lock();
    collect(q, &mut waits);
    let bit = 1u128 << head;
    let ended = waits.ended & bit != 0;
    if ended {
        q.free_chain(head.into());
    }
    waits.awaited &= !bit;
    waits.ended &= !bit;
    ended
}

/// Wait until the device has given chain `head` back, until `deadline` at most.
/// Other tasks run meanwhile: a command may take as long as its sender said.
fn ended_by(
    queue: &QueueSlot,
    waits: &IrqSafeSpinLock<Waits>,
    head: u16,
    deadline: narf_time::Deadline,
) -> bool {
    loop {
        // One that ends right now has ended.
        let late = deadline.expired();
        if has_ended(queue, waits, head) {
            return true;
        }
        if late {
            return false;
        }
        if !narf_scheduler::cooperative_yield() {
            // Nothing to give way to: at boot, for one.
            let step = narf_time::Deadline::after_ms(1);
            if narf_scheduler::responsive_spin_until(|| has_ended(queue, waits, head), step) {
                return true;
            }
        }
    }
}

unsafe fn setup_queue(
    dma: &DmaDevice,
    common: &VirtioRegion,
    idx: u16,
) -> Result<(DmaBuffer, Virtqueue, u16), VirtioPciError> {
    // SAFETY: identity-mapped MMIO.
    let qsize_max = unsafe {
        common.write16(CC_QUEUE_SELECT, idx);
        common.read16(CC_QUEUE_SIZE)
    };
    if qsize_max == 0 {
        return Err(VirtioPciError::QueueTooSmall);
    }
    let qsize = qsize_max.min(64).next_power_of_two() / 2;
    let qsize = if qsize == 0 { 4 } else { qsize.min(qsize_max) };
    let buf = narf_io::dma_alloc_coherent(dma, 4096, DomainId::DRIVER_1)
        .map_err(|_| VirtioPciError::BarMapFailed)?;
    let layout =
        VirtqueueLayout::new(qsize, buf.dma_addr().raw()).ok_or(VirtioPciError::QueueTooSmall)?;
    // Shared queue-setup helper (#4102): size clamp already done
    // above; programming, NO_VECTOR and enable are the core's.
    // SAFETY: identity-mapped MMIO; layout over buf.
    let notify_off = unsafe { crate::pci::setup_queue(common, idx, &layout, 0xFFFF) }?;
    // SAFETY: Virtqueue::new wipes the layout regions.
    let q = unsafe { Virtqueue::new(layout) };
    Ok((buf, q, notify_off))
}

/// One target's logical unit, for [`narf_block::scsi_device`].
struct LogicalUnit {
    host: &'static VirtioScsiPci,
    target: u8,
    lun: u16,
}

/// `virtscsi_complete_cmd`: the result of a command from its response.
fn result_of(resp: &VirtioScsiCmdResp, len: u32) -> ScsiResult {
    let host = match resp.response {
        wire::VIRTIO_SCSI_S_OK => host_status::DID_OK,
        wire::VIRTIO_SCSI_S_ABORTED => host_status::DID_ABORT,
        wire::VIRTIO_SCSI_S_BAD_TARGET | wire::VIRTIO_SCSI_S_TARGET_FAILURE => {
            host_status::DID_BAD_TARGET
        }
        wire::VIRTIO_SCSI_S_RESET => host_status::DID_RESET,
        wire::VIRTIO_SCSI_S_BUSY => host_status::DID_BUS_BUSY,
        wire::VIRTIO_SCSI_S_TRANSPORT_FAILURE => host_status::DID_TRANSPORT_DISRUPTED,
        wire::VIRTIO_SCSI_S_NEXUS_FAILURE => host_status::DID_OK,
        _ => host_status::DID_ERROR,
    };
    let sense_len = (resp.sense_len as usize).min(SENSE_SIZE);
    let sense = resp.sense;
    let mut r = ScsiResult::device(resp.status, resp.residual.min(len), &sense[..sense_len]);
    r.host = host;
    if resp.response == wire::VIRTIO_SCSI_S_NEXUS_FAILURE {
        r.status = narf_block::scsi::STATUS_RESERVATION_CONFLICT;
    }
    r
}

impl ScsiTransport for LogicalUnit {
    fn execute(&self, cdb: &[u8], data: ScsiData<'_>, timeout_ms: u32) -> ScsiResult {
        let len = data.len() as u32;
        match self
            .host
            .command(self.target, self.lun, cdb, data, timeout_ms)
        {
            Ok(resp) => result_of(&resp, len),
            Err(VirtioPciError::CompletionTimeout) => {
                ScsiResult::host(host_status::DID_TIME_OUT, len)
            }
            Err(_) => ScsiResult::host(host_status::DID_ERROR, len),
        }
    }

    fn max_transfer(&self) -> u32 {
        self.host.max_transfer()
    }

    /// `virtscsi_device_reset`, the only reset it has.
    fn reset(&self, scope: ResetScope) -> bool {
        // FUNCTION COMPLETE and FUNCTION SUCCEEDED.
        scope == ResetScope::Device
            && matches!(
                self.host.submit_tmf(
                    wire::VIRTIO_SCSI_T_TMF_LOGICAL_UNIT_RESET,
                    self.target,
                    self.lun,
                    0,
                ),
                Ok(wire::VIRTIO_SCSI_S_OK | wire::VIRTIO_SCSI_S_FUNCTION_SUCCEEDED)
            )
    }
}

/// The logical units in a REPORT LUNS parameter list that this driver can
/// name: those of one level.
fn reported_luns(list: &[u8]) -> alloc::vec::Vec<u16> {
    let Some((header, entries)) = list.split_at_checked(8) else {
        return alloc::vec::Vec::new();
    };
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    entries[..len.min(entries.len())]
        .chunks_exact(8)
        .filter(|e| e[2..] == [0; 6])
        .filter_map(|e| match e[0] >> 6 {
            // Peripheral device addressing on bus 0, and flat space.
            0 if e[0] == 0 => Some(u16::from(e[1])),
            1 => Some(u16::from_be_bytes([e[0] & 0x3f, e[1]])),
            _ => None,
        })
        .collect()
}

/// Look for logical units on every target and register them
/// (`scsi_scan_host`).
fn scan(host: &'static VirtioScsiPci, device: &BusDevice) {
    use narf_filesystem::sysfs::block_host::{self, VirtioDevice};
    let mut template = ScsiInfo {
        host_no: scsi_device::alloc_host_numbers(1),
        host_name: "Virtio SCSI HBA",
        proc_name: "virtio_scsi",
        cmd_per_lun: host
            .config
            .map_or(1, |c| c.cmd_per_lun.clamp(1, u16::MAX.into()) as u16),
        queue_depth: 1,
        sg_tablesize: (host.max_transfer() / 4096).max(1) as u16,
        ..Default::default()
    };
    if let narf_bus::BusAddr::Pcie(pci) = device.addr {
        let index = block_host::alloc_virtio_index();
        template.bus_name = alloc::format!("virtio{index}");
        template.sysfs_parent = block_host::publish_virtio_device(&VirtioDevice {
            pci,
            index,
            device: u32::from(device.id.device - 0x1040),
            vendor: u32::from(device.id.subsystem_vendor),
            driver: "virtio_scsi",
            features: [host.negotiated, 0],
            status: device_status,
        });
    }
    let last_target = host.config.map_or(0, |c| c.max_target.min(255));
    for target in 0..=last_target {
        let target = target as u8;
        let unit = |lun| LogicalUnit { host, target, lun };
        // LUN 0 answers for the target, with a logical unit there or not.
        let mut inquiry = [0u8; 36];
        let r = unit(0).execute(
            &narf_block::scsi::inquiry(false, 0, 36),
            ScsiData::In(&mut inquiry),
            1_000,
        );
        if r.host != host_status::DID_OK {
            continue;
        }
        let mut luns = match host.report_luns(target, 8 + 8 * 256) {
            Ok((resp, list)) if resp.response == wire::VIRTIO_SCSI_S_OK && resp.status == 0 => {
                reported_luns(&list)
            }
            _ => alloc::vec![0],
        };
        luns.sort_unstable();
        luns.dedup();
        for lun in luns {
            let unit = unit(lun);
            let Some(inquiry) = scsi_device::inquire(&unit) else {
                continue;
            };
            let mut info = ScsiInfo {
                id: target.into(),
                lun: lun.into(),
                ..template.clone()
            };
            info.set_inquiry(&inquiry);
            scsi_device::add(info, alloc::sync::Arc::new(unit));
        }
    }
}

/// Live `device_status` of the controller, for sysfs (`vp_get_status`).
fn device_status() -> u8 {
    // SAFETY: the common configuration of an installed controller, which
    // stays mapped.
    with_controller(|c| unsafe { c.common.read8(CC_DEVICE_STATUS) }).unwrap_or(0)
}

/// The controller, which is never taken away once installed.
static CONTROLLER: IrqSafeSpinLock<Option<&'static VirtioScsiPci>> = IrqSafeSpinLock::new(None);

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
    // SAFETY: probe contract.
    let mut dev = match unsafe { VirtioScsiPci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    // SAFETY: same.
    let _ = unsafe { dev.enable_msix(&cap, &device) };
    let host: &'static VirtioScsiPci = alloc::boxed::Box::leak(alloc::boxed::Box::new(dev));
    *CONTROLLER.lock() = Some(host);
    crate::sleep::register("virtio_scsi", cap, device, host);
    scan(host, &device);
    Ok(())
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-scsi-pci",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_SCSI_PCI_VENDOR,
            device: VIRTIO_SCSI_PCI_DEVICE,
        },
        probe,
    });
}

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

pub fn with_controller<R>(f: impl FnOnce(&VirtioScsiPci) -> R) -> Option<R> {
    let host = *CONTROLLER.lock();
    host.map(f)
}
