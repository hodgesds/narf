// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! virtio-scsi over modern virtio-PCI transport (VirtIO 1.2 §5.6).
//!   <https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html>
//!
//! Modern transitional virtio-scsi PCI device id: `0x1040 + 8 = 0x1048`.
//!
//! Live surface: controlq (queue 0) + eventq (queue 1) + the first
//! command queue (queue 2). `submit_cmd` builds a request /
//! response descriptor chain on the cmd queue and polls used.
//! `submit_tmf` does the same on the controlq for task-management.

use core::sync::atomic::{compiler_fence, AtomicUsize, Ordering};

extern crate alloc;

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::pci::{
    discover, enable_msix_queue_affinity, map_cap, vp_vq_affinity, VirtioCaps, VirtioPciError,
    VirtioRegion, CC_DEVICE_STATUS, CC_NUM_QUEUES, CC_QUEUE_SELECT, CC_QUEUE_SIZE,
};
use crate::queue::{VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_WRITE};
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

/// One extra command queue beyond cmdq[0], with its own scratch
/// pool so concurrent submits never share request/response slots.
pub struct ScsiCmdQueue {
    q: IrqSafeSpinLock<Option<Virtqueue>>,
    _buf: DmaBuffer,
    pool: DmaBuffer,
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
    #[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
    eventq: IrqSafeSpinLock<Option<Virtqueue>>,
    cmdq: IrqSafeSpinLock<Option<Virtqueue>>,
    extra_cmdqs: alloc::vec::Vec<ScsiCmdQueue>,
    next_cmdq: AtomicUsize,
    pub config: Option<crate::scsi_config::ScsiConfig>,
    pub negotiated: u64,
    event_pool: DmaBuffer,
    event_notify_off: u16,
    _ctrl_buf: DmaBuffer,
    _event_buf: DmaBuffer,
    _cmd_buf: DmaBuffer,
    /// Per-cmd scratch: 4 KiB enough for one inflight req + resp +
    /// data slot (request at +0, response at +0x800, data at +0x1000).
    pool: DmaBuffer,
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
        // INOUT (submit_cmd already chains data-out + data-in),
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
            let epool = narf_io::dma_alloc_coherent(&dma, 8192, DomainId::DRIVER_0)
                .map_err(|_| VirtioPciError::BarMapFailed)?;
            // SAFETY: page-sized DMA.
            unsafe {
                core::ptr::write_bytes(epool.cpu_mut_ptr::<u8>(), 0, 8192);
            }
            extra_cmdqs.push(ScsiCmdQueue {
                q: IrqSafeSpinLock::new(Some(q)),
                _buf: buf,
                pool: epool,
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

        let event_pool = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_0)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        // SAFETY: page-sized DMA.
        unsafe {
            core::ptr::write_bytes(event_pool.cpu_mut_ptr::<u8>(), 0, 4096);
        }
        let pool = narf_io::dma_alloc_coherent(&dma, 8192, DomainId::DRIVER_0)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        // SAFETY: page-sized DMA.
        unsafe {
            core::ptr::write_bytes(pool.cpu_mut_ptr::<u8>(), 0, 8192);
        }

        let dev = Self {
            common,
            notify,
            notify_off_multiplier,
            ctrlq: IrqSafeSpinLock::new(Some(ctrlq)),
            eventq: IrqSafeSpinLock::new(Some(eventq)),
            cmdq: IrqSafeSpinLock::new(Some(cmdq)),
            extra_cmdqs,
            next_cmdq: AtomicUsize::new(0),
            config,
            negotiated,
            event_pool,
            event_notify_off,
            _ctrl_buf: ctrl_buf,
            _event_buf: event_buf,
            _cmd_buf: cmd_buf,
            pool,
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

    /// Submit a single SCSI command via the first request queue.
    /// `data_in_len` > 0 → the device writes `data_in_len` bytes of
    /// data after the response. Returns the decoded response.
    pub fn submit_cmd(
        &self,
        target: u8,
        lun: u16,
        cdb: &[u8; CDB_SIZE],
        data_in_len: u32,
        data_out: &[u8],
    ) -> Result<(CmdRespDecoded, alloc::vec::Vec<u8>), VirtioPciError> {
        if data_in_len > 4096 || data_out.len() > 4096 {
            return Err(VirtioPciError::QueueTooSmall);
        }
        // Round-robin across command queues (#4106); each extra
        // queue has its own scratch pool.
        if let Some(cfg) = self.config {
            let segs = 2 + u32::from(!data_out.is_empty()) + u32::from(data_in_len > 0);
            if segs > cfg.seg_max {
                return Err(VirtioPciError::QueueTooSmall);
            }
        }
        let sel = self.next_cmdq.fetch_add(1, Ordering::Relaxed) % self.cmd_queue_count();
        let (cmdq_lock, pool, cmd_notify_off, cmd_idx) = if sel == 0 {
            (&self.cmdq, &self.pool, self.cmd_notify_off, CMDQ0_IDX)
        } else {
            let e = &self.extra_cmdqs[sel - 1];
            (&e.q, &e.pool, e.notify_off, e.idx)
        };
        let pool_phys = pool.dma_addr().raw();
        let req_phys = pool_phys;
        let resp_phys = pool_phys + 0x800;
        let data_phys = pool_phys + 0x1000;

        // Build req + resp via the wire helper, then DMA-write the
        // packed struct as raw bytes.
        let req = encode_cmd_req(target, lun, 0xCAFE_BABE, wire::VIRTIO_SCSI_S_SIMPLE, *cdb);
        let req_size = core::mem::size_of::<VirtioScsiCmdReq>();
        // SAFETY: identity-mapped DMA, packed struct is plain old data.
        unsafe {
            let src = &req as *const _ as *const u8;
            for i in 0..req_size {
                core::ptr::write_volatile(
                    narf_memory::PhysAddr::new(req_phys + i as u64).kernel_mut_ptr::<u8>(),
                    *src.add(i),
                );
            }
            core::ptr::write_bytes(
                narf_memory::PhysAddr::new(resp_phys).kernel_mut_ptr::<u8>(),
                0,
                core::mem::size_of::<VirtioScsiCmdResp>(),
            );
            for (i, &b) in data_out.iter().enumerate() {
                core::ptr::write_volatile(
                    narf_memory::PhysAddr::new(data_phys + i as u64).kernel_mut_ptr::<u8>(),
                    b,
                );
            }
        }

        // Build descriptor chain.
        let mut descs: alloc::vec::Vec<VirtqDesc> = alloc::vec::Vec::with_capacity(4);
        descs.push(VirtqDesc {
            addr: req_phys,
            len: req_size as u32,
            flags: 0,
            next: 0,
        });
        if !data_out.is_empty() {
            descs.push(VirtqDesc {
                addr: data_phys,
                len: data_out.len() as u32,
                flags: 0,
                next: 0,
            });
        }
        descs.push(VirtqDesc {
            addr: resp_phys,
            len: core::mem::size_of::<VirtioScsiCmdResp>() as u32,
            flags: VIRTQ_DESC_F_WRITE,
            next: 0,
        });
        if data_in_len > 0 {
            descs.push(VirtqDesc {
                addr: data_phys,
                len: data_in_len,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            });
        }
        let head = {
            let mut g = cmdq_lock.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            q.add_buffer(&descs).ok_or(VirtioPciError::QueueTooSmall)?
        };
        let off = (cmd_notify_off as u64) * (self.notify_off_multiplier as u64);
        compiler_fence(Ordering::SeqCst);
        // SAFETY: identity-mapped notify region.
        unsafe {
            self.notify.write16(off, cmd_idx);
        }

        // responsive_spin_until ticks sleep_pumps so cursor/FB stay alive
        // while waiting for the device to publish a used-ring entry.
        let mut q_err = false;
        let done = narf_scheduler::responsive_spin_until(
            || {
                let elem = {
                    let mut g = cmdq_lock.lock();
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
            return Err(VirtioPciError::QueueTooSmall);
        }
        // Read back response.
        let mut resp = VirtioScsiCmdResp {
            sense_len: 0,
            residual: 0,
            status_qualifier: 0,
            status: 0,
            response: 0,
            sense: [0u8; SENSE_SIZE],
        };
        // SAFETY: identity-mapped DMA.
        unsafe {
            let p = narf_memory::PhysAddr::new(resp_phys).kernel_ptr::<u8>();
            resp.sense_len = core::ptr::read_volatile(p.add(0) as *const u32);
            resp.residual = core::ptr::read_volatile(p.add(4) as *const u32);
            resp.status_qualifier = core::ptr::read_volatile(p.add(8) as *const u16);
            resp.status = core::ptr::read_volatile(p.add(10));
            resp.response = core::ptr::read_volatile(p.add(11));
            for i in 0..SENSE_SIZE {
                resp.sense[i] = core::ptr::read_volatile(p.add(12 + i));
            }
        }
        let decoded = decode_cmd_resp(&resp);

        // Pull data-in if any.
        let mut data_in = alloc::vec![0u8; data_in_len as usize];
        // SAFETY: same.
        unsafe {
            for (i, slot) in data_in.iter_mut().enumerate().take(data_in_len as usize) {
                *slot = core::ptr::read_volatile(
                    narf_memory::PhysAddr::new(data_phys + i as u64).kernel_ptr::<u8>(),
                );
            }
        }
        let mut g = cmdq_lock.lock();
        if let Some(q) = g.as_mut() {
            q.free_chain(head as u32);
        }
        Ok((decoded, data_in))
    }

    /// Issue a Task-Management Function on the controlq.
    pub fn submit_tmf(
        &self,
        subtype: u32,
        target: u8,
        lun: u16,
        tag: u64,
    ) -> Result<u8, VirtioPciError> {
        let req = encode_tmf_req(subtype, target, lun, tag);
        let req_size = core::mem::size_of::<VirtioScsiCtrlTmfReq>();
        let pool_phys = self.pool.dma_addr().raw();
        let req_phys = pool_phys;
        let resp_phys = pool_phys + 0x800;
        // SAFETY: identity-mapped DMA, packed struct.
        unsafe {
            let src = &req as *const _ as *const u8;
            for i in 0..req_size {
                core::ptr::write_volatile(
                    narf_memory::PhysAddr::new(req_phys + i as u64).kernel_mut_ptr::<u8>(),
                    *src.add(i),
                );
            }
            core::ptr::write_volatile(
                narf_memory::PhysAddr::new(resp_phys).kernel_mut_ptr::<u8>(),
                0xFF,
            );
        }
        let descs = [
            VirtqDesc {
                addr: req_phys,
                len: req_size as u32,
                flags: 0,
                next: 0,
            },
            VirtqDesc {
                addr: resp_phys,
                len: 1,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        ];
        let head = {
            let mut g = self.ctrlq.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            q.add_buffer(&descs).ok_or(VirtioPciError::QueueTooSmall)?
        };
        let off = (self.ctrl_notify_off as u64) * (self.notify_off_multiplier as u64);
        compiler_fence(Ordering::SeqCst);
        // SAFETY: identity-mapped notify region.
        unsafe {
            self.notify.write16(off, CTRLQ_IDX);
        }
        // responsive_spin_until ticks sleep_pumps so cursor/FB stay alive
        // while waiting for the device to publish a used-ring entry.
        let mut q_err = false;
        let done = narf_scheduler::responsive_spin_until(
            || {
                let elem = {
                    let mut g = self.ctrlq.lock();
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
            return Err(VirtioPciError::QueueTooSmall);
        }
        // SAFETY: identity-mapped DMA.
        let response = unsafe {
            core::ptr::read_volatile(narf_memory::PhysAddr::new(resp_phys).kernel_ptr::<u8>())
        };
        let mut g = self.ctrlq.lock();
        if let Some(q) = g.as_mut() {
            q.free_chain(head as u32);
        }
        Ok(response)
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
        self.submit_cmd(target, 0, &cdb, alloc_len, &[])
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
    let buf = narf_io::dma_alloc_coherent(dma, 4096, DomainId::DRIVER_0)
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

static CONTROLLER: IrqSafeSpinLock<Option<VirtioScsiPci>> = IrqSafeSpinLock::new(None);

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
    *CONTROLLER.lock() = Some(dev);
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
    CONTROLLER.lock().as_ref().map(f)
}
