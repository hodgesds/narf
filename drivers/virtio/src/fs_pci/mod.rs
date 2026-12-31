// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md#linux-kernel-credits.
// Modified 2026-12-26: separate requester IOVAs from the owned CPU mapping.

//! virtio-fs over modern virtio-PCI transport (VirtIO 1.2 §5.11).
//!   <https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html>
//!
//! Modern virtio-fs PCI device id: `0x1040 + 26 = 0x105A` (§4.1.2,
//! virtio device type 26).
//!
//! Live surface: §5.11.4 device-cfg decode + bring-up of hiprioq
//! (queue 0) + first request queue (queue 1) + FUSE-on-virtio
//! request submission. The FUSE wire format itself is in `fuse.rs`.
//!   <https://www.kernel.org/doc/html/latest/filesystems/fuse.html>

pub mod config;
pub mod fuse;

mod tests;

pub use config::{
    decode_device_config, FsConfig, FS_TAG_LEN, VIRTIO_FS_PCI_DEVICE, VIRTIO_FS_PCI_VENDOR,
};
pub use fuse::{
    FuseEntryOut, FuseInHeader, FuseInitIn, FuseInitOut, FuseOpcode, FuseOutHeader, FuseReadIn,
    FUSE_GETATTR, FUSE_INIT, FUSE_IN_HEADER_LEN, FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION,
    FUSE_LOOKUP, FUSE_OUT_HEADER_LEN, FUSE_READ, FUSE_RELEASE, FUSE_ROOT_ID,
};

extern crate alloc;

use core::sync::atomic::{AtomicUsize, Ordering};

use alloc::vec::Vec;

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::device_pm::DevicePmError;
use narf_scheduler::device_lock::DeviceLock;

use crate::pci::{
    discover, enable_msix_queue_affinity, map_cap, vp_vq_affinity, VirtioCaps, VirtioPciError,
    VirtioRegion, CC_DEVICE_STATUS, CC_NUM_QUEUES, CC_QUEUE_SELECT, CC_QUEUE_SIZE,
};
use crate::queue::{settle_abandoned, VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_WRITE};
use crate::{
    VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK,
};

const HIPRIO_IDX: u16 = 0;
const REQUEST_IDX_0: u16 = 1;
/// `VIRTIO_FS_F_NOTIFICATION` (bit 0): queue 1 is the notification
/// queue and request queues start at 2 (VirtIO 1.2 §5.11).
pub const VIRTIO_FS_F_NOTIFICATION: u64 = 0;
/// Host cap on request queues set up (#4106).
pub const MAX_REQUEST_QUEUES: u32 = 8;
const NOTIFY_BUFFERS: usize = 4;

/// One extra request queue with its own scratch pool.
pub struct FsRequestQueue {
    q: IrqSafeSpinLock<Option<Virtqueue>>,
    _buf: DmaBuffer,
    pool: DmaBuffer,
    notify_off: u16,
    idx: u16,
}

impl core::fmt::Debug for FsRequestQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FsRequestQueue")
            .field("idx", &self.idx)
            .finish_non_exhaustive()
    }
}

pub struct VirtioFsPci {
    common: VirtioRegion,
    notify: VirtioRegion,
    notify_off_multiplier: u32,
    hiprio: IrqSafeSpinLock<Option<Virtqueue>>,
    requestq: IrqSafeSpinLock<Option<Virtqueue>>,
    extra_requestqs: Vec<FsRequestQueue>,
    next_requestq: AtomicUsize,
    /// First request queue index (1, or 2 with notification).
    request_idx_0: u16,
    pub negotiated: u64,
    notifyq: Option<IrqSafeSpinLock<Option<Virtqueue>>>,
    _notify_buf: Option<DmaBuffer>,
    notify_pool: Option<DmaBuffer>,
    notify_notify_off: u16,
    _hiprio_buf: DmaBuffer,
    _request_buf: DmaBuffer,
    /// 8 KiB scratch — request at +0, response at +0x1000.
    pool: DmaBuffer,
    request_notify_off: u16,
    pub config: FsConfig,
    pub irq_vector: Option<u8>,
    msix: Option<narf_bus::MsixTable>,
    pub ready: bool,
}

impl core::fmt::Debug for VirtioFsPci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioFsPci")
            .field("ready", &self.ready)
            .field("num_request_queues", &self.config.num_request_queues)
            .finish_non_exhaustive()
    }
}

impl VirtioFsPci {
    /// Full bring-up: walk caps, reset, negotiate VERSION_1, decode
    /// the §5.11.4 device-cfg, program hiprio (queue 0) + first
    /// request queue (queue 1), DRIVER_OK.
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
        let device_cap = caps.device_cfg.ok_or(VirtioPciError::NoCommonCfg)?;
        // SAFETY: caller-owned BARs.
        let common = unsafe { map_cap(device, &caps.common) }?;
        // SAFETY: caller-owned BARs.
        let notify = unsafe { map_cap(device, &caps.notify) }?;
        // SAFETY: caller-owned BARs.
        let device_region = unsafe { map_cap(device, &device_cap) }?;
        let notify_off_multiplier = caps.notify.notify_off_multiplier;

        // Shared transport bring-up (#4102): reset+wait, ACK/DRIVER,
        // VERSION_1 + ACCESS_PLATFORM + EVENT_IDX when offered, plus
        // F_NOTIFICATION (notification queue + shifted request
        // queues, #4106); FEATURES_OK verified, FAILED on rejection.
        // SAFETY: caller-owned device.
        let negotiated =
            unsafe { crate::pci::bring_up(&common, 1u64 << VIRTIO_FS_F_NOTIFICATION) }?;
        let event_idx = negotiated & (1u64 << crate::pci::VIRTIO_RING_F_EVENT_IDX) != 0;

        // Read device cfg.
        let mut cfg_buf = [0u8; config::FS_CONFIG_LEN + 4];
        // SAFETY: same.
        unsafe {
            for (i, slot) in cfg_buf.iter_mut().enumerate() {
                if (i as u64) < device_region.length {
                    *slot = device_region.read8(i as u64);
                }
            }
        }
        let cfg = decode_device_config(&cfg_buf).ok_or(VirtioPciError::NoCommonCfg)?;

        // SAFETY: same.
        let n_q = unsafe { common.read16(CC_NUM_QUEUES) };
        let has_notify = negotiated & (1u64 << VIRTIO_FS_F_NOTIFICATION) != 0;
        let request_idx_0: u16 = if has_notify { 2 } else { REQUEST_IDX_0 };
        if n_q <= request_idx_0 {
            return Err(VirtioPciError::NoQueues);
        }
        let want_requestqs = cfg
            .num_request_queues
            .clamp(1, MAX_REQUEST_QUEUES)
            .min(u32::from(n_q - request_idx_0));

        // SAFETY: identity-mapped MMIO.
        let (hi_buf, mut hiprio, _) = unsafe { setup_queue(&dma, &common, HIPRIO_IDX) }?;
        let (notify_buf, notifyq, notify_notify_off) = if has_notify {
            // SAFETY: identity-mapped MMIO.
            let (b, mut q, nof) = unsafe { setup_queue(&dma, &common, 1) }?;
            q.set_event_idx(event_idx);
            (Some(b), Some(IrqSafeSpinLock::new(Some(q))), nof)
        } else {
            (None, None, 0)
        };
        let (req_buf, mut requestq, request_notify_off) =
            // SAFETY: identity-mapped MMIO.
            unsafe { setup_queue(&dma, &common, request_idx_0) }?;
        let mut extra_requestqs = Vec::new();
        for n in 1..want_requestqs {
            let idx = request_idx_0 + n as u16;
            // SAFETY: identity-mapped MMIO.
            let Ok((buf, mut q, nof)) = (unsafe { setup_queue(&dma, &common, idx) }) else {
                break;
            };
            q.set_event_idx(event_idx);
            let epool = narf_io::dma_alloc_coherent(&dma, 8192, DomainId::DRIVER_1)
                .map_err(|_| VirtioPciError::BarMapFailed)?;
            // SAFETY: page-sized DMA.
            unsafe {
                core::ptr::write_bytes(epool.cpu_mut_ptr::<u8>(), 0, 8192);
            }
            extra_requestqs.push(FsRequestQueue {
                q: IrqSafeSpinLock::new(Some(q)),
                _buf: buf,
                pool: epool,
                notify_off: nof,
                idx,
            });
        }
        let notify_pool = if has_notify {
            let p = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_1)
                .map_err(|_| VirtioPciError::BarMapFailed)?;
            // SAFETY: page-sized DMA.
            unsafe {
                core::ptr::write_bytes(p.cpu_mut_ptr::<u8>(), 0, 4096);
            }
            Some(p)
        } else {
            None
        };

        hiprio.set_event_idx(event_idx);
        requestq.set_event_idx(event_idx);
        let pool = narf_io::dma_alloc_coherent(&dma, 8192, DomainId::DRIVER_1)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        // SAFETY: page-sized DMA.
        unsafe {
            core::ptr::write_bytes(pool.cpu_mut_ptr::<u8>(), 0, 8192);
        }

        // Nothing may fail from here on: the device would go on using queues
        // and buffers that the error path frees.
        // SAFETY: identity-mapped MMIO.
        unsafe {
            common.write8(
                CC_DEVICE_STATUS,
                (VIRTIO_STATUS_ACKNOWLEDGE
                    | VIRTIO_STATUS_DRIVER
                    | VIRTIO_STATUS_FEATURES_OK
                    | VIRTIO_STATUS_DRIVER_OK) as u8,
            );
        }

        let dev = Self {
            common,
            notify,
            notify_off_multiplier,
            hiprio: IrqSafeSpinLock::new(Some(hiprio)),
            requestq: IrqSafeSpinLock::new(Some(requestq)),
            extra_requestqs,
            next_requestq: AtomicUsize::new(0),
            request_idx_0,
            negotiated,
            notifyq,
            _notify_buf: notify_buf,
            notify_pool,
            notify_notify_off,
            _hiprio_buf: hi_buf,
            _request_buf: req_buf,
            pool,
            request_notify_off,
            config: cfg,
            irq_vector: None,
            msix: None,
            ready: true,
        };
        dev.post_notify_buffers();
        Ok(dev)
    }

    /// Request queues set up (1 + extras).
    pub fn request_queue_count(&self) -> usize {
        1 + self.extra_requestqs.len()
    }

    fn notify_buf_len(&self) -> usize {
        (self.config.notify_buf_size as usize).clamp(64, 1024)
    }

    fn post_notify_buffers(&self) {
        let (Some(lock), Some(pool)) = (&self.notifyq, &self.notify_pool) else {
            return;
        };
        let phys = pool.dma_addr().raw();
        let len = self.notify_buf_len();
        {
            let mut g = lock.lock();
            if let Some(q) = g.as_mut() {
                for i in 0..NOTIFY_BUFFERS {
                    let descs = [VirtqDesc {
                        addr: phys + (i * len) as u64,
                        len: len as u32,
                        flags: VIRTQ_DESC_F_WRITE,
                        next: 0,
                    }];
                    let _ = q.add_buffer(&descs);
                }
            }
        }
        // SAFETY: identity-mapped notify region; notification queue is 1.
        unsafe {
            self.notify.write16(
                (self.notify_notify_off as u64) * (self.notify_off_multiplier as u64),
                1,
            );
        }
    }

    /// Drain FUSE notify messages, reposting each buffer.
    pub fn poll_notifications(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let (Some(lock), Some(pool)) = (&self.notifyq, &self.notify_pool) else {
            return out;
        };
        let phys = pool.dma_addr().raw();
        let len = self.notify_buf_len();
        loop {
            let elem = {
                let mut g = lock.lock();
                g.as_mut().and_then(|q| q.poll_used())
            };
            let Some((id, used)) = elem else { break };
            let slot = (id as usize % NOTIFY_BUFFERS) * len;
            let n = (used as usize).min(len);
            let mut msg = alloc::vec![0u8; n];
            for (i, b) in msg.iter_mut().enumerate() {
                // SAFETY: notify pool is live coherent DMA.
                *b = unsafe { core::ptr::read_volatile(pool.cpu_ptr::<u8>().add(slot + i)) };
            }
            out.push(msg);
            let mut g = lock.lock();
            if let Some(q) = g.as_mut() {
                q.free_chain(id);
                let descs = [VirtqDesc {
                    addr: phys + slot as u64,
                    len: len as u32,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                }];
                let _ = q.add_buffer(&descs);
            }
        }
        out
    }

    /// Bind the first request queue (queue 1) to MSI-X.
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg-space exclusively.
    pub unsafe fn enable_msix(
        &mut self,
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<u8, VirtioPciError> {
        // Linux `virtio_fs_setup_vqs`: `struct irq_affinity desc = {
        // .pre_vectors = VQ_REQUEST }` over the hiprio and request queues,
        // so the first request queue's vector is managed.
        let masks = vp_vq_affinity(
            Some(narf_interrupts::group_cpus::IrqAffinity {
                pre_vectors: u32::from(self.request_idx_0),
                ..Default::default()
            }),
            2,
        );
        let desc = masks
            .as_ref()
            .and_then(|m| m.get(usize::from(self.request_idx_0)));
        // SAFETY: caller-asserted.
        let (v, table) = unsafe {
            enable_msix_queue_affinity(&self.common, cap, device, self.request_idx_0, desc)?
        };
        self.irq_vector = Some(v);
        self.msix = Some(table);
        Ok(v)
    }

    /// Submit a single FUSE request on the first request queue.
    /// `req` is the full request (header + payload); the device
    /// writes its `fuse_out_header` (16 bytes) + payload into the
    /// response slot, capped at `resp_max`.
    pub fn submit_request(&self, req: &[u8], resp_max: usize) -> Result<Vec<u8>, VirtioPciError> {
        if req.is_empty() || req.len() > 0x1000 || resp_max > 0x1000 {
            return Err(VirtioPciError::QueueTooSmall);
        }
        let sel = self.next_requestq.fetch_add(1, Ordering::Relaxed) % self.request_queue_count();
        let (requestq_lock, pool, request_notify_off, request_idx) = if sel == 0 {
            (
                &self.requestq,
                &self.pool,
                self.request_notify_off,
                self.request_idx_0,
            )
        } else {
            let e = &self.extra_requestqs[sel - 1];
            (&e.q, &e.pool, e.notify_off, e.idx)
        };
        // An earlier request that timed out may still have the shared buffer.
        if !settle_abandoned(requestq_lock) {
            return Err(VirtioPciError::CompletionTimeout);
        }
        let pool_phys = pool.dma_addr().raw();
        let req_phys = pool_phys;
        let resp_phys = pool_phys + 0x1000;
        // SAFETY: the owned coherent allocation supplies this in-bounds CPU view.
        unsafe {
            for (i, &b) in req.iter().enumerate() {
                core::ptr::write_volatile(pool.cpu_mut_ptr_at::<u8>(i as u64), b);
            }
            core::ptr::write_bytes(pool.cpu_mut_ptr_at::<u8>(0x1000), 0, resp_max);
        }
        let descs = [
            VirtqDesc {
                addr: req_phys,
                len: req.len() as u32,
                flags: 0,
                next: 0,
            },
            VirtqDesc {
                addr: resp_phys,
                len: resp_max as u32,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        ];
        let head = {
            let mut g = requestq_lock.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            q.add_buffer(&descs).ok_or(VirtioPciError::QueueTooSmall)?
        };
        let off = (request_notify_off as u64) * (self.notify_off_multiplier as u64);
        // SAFETY: identity-mapped notify region.
        unsafe {
            self.notify.write16(off, request_idx);
        }
        // responsive_spin_until ticks sleep_pumps so cursor/FB stay alive
        // while waiting for the device to publish a used-ring entry.
        let mut used_len: u32 = 0;
        let mut q_err = false;
        let done = narf_scheduler::responsive_spin_until(
            || {
                let elem = {
                    let mut g = requestq_lock.lock();
                    match g.as_mut() {
                        Some(q) => q.poll_used(),
                        None => {
                            q_err = true;
                            return true;
                        }
                    }
                };
                if let Some((id, len)) = elem {
                    if id == head as u32 {
                        used_len = len;
                        return true;
                    }
                }
                false
            },
            narf_time::Deadline::after_ms(1_000),
        );
        if q_err {
            return Err(VirtioPciError::NoQueues);
        }
        if !done {
            if let Some(q) = requestq_lock.lock().as_mut() {
                q.abandon(head, None);
            }
            return Err(VirtioPciError::QueueTooSmall);
        }
        let n = (used_len as usize).min(resp_max);
        let mut out = alloc::vec![0u8; n];
        // SAFETY: the owned coherent allocation supplies this in-bounds CPU view.
        unsafe {
            for (i, slot) in out.iter_mut().enumerate().take(n) {
                *slot = core::ptr::read_volatile(pool.cpu_ptr_at::<u8>(0x1000 + i as u64));
            }
        }
        let mut g = requestq_lock.lock();
        if let Some(q) = g.as_mut() {
            q.free_chain(head as u32);
        }
        Ok(out)
    }

    /// FUSE_INIT handshake. Sends a `fuse_init_in` carrying the
    /// driver's protocol version and reads back the device's
    /// `fuse_init_out`. Required first round-trip per FUSE wire docs.
    pub fn fuse_init(&self, unique: u64) -> Result<FuseInitOut, VirtioPciError> {
        let payload = FuseInitIn {
            major: fuse::FUSE_KERNEL_VERSION,
            minor: fuse::FUSE_KERNEL_MINOR_VERSION,
            max_readahead: 0,
            flags: 0,
        }
        .encode();
        let hdr = FuseInHeader::new(
            FuseOpcode::Init,
            unique,
            /*nodeid=*/ 0,
            /*uid=*/ 0,
            /*gid=*/ 0,
            /*pid=*/ 0,
            payload.len() as u32,
        )
        .encode();
        let mut req = Vec::with_capacity(hdr.len() + payload.len());
        req.extend_from_slice(&hdr);
        req.extend_from_slice(&payload);
        let resp = self.submit_request(&req, 0x200)?;
        if resp.len() < FUSE_OUT_HEADER_LEN {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let oh = FuseOutHeader::decode(&resp).ok_or(VirtioPciError::DeviceRejectedFeatures)?;
        if oh.error != 0 {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        FuseInitOut::decode(&resp[FUSE_OUT_HEADER_LEN..])
            .ok_or(VirtioPciError::DeviceRejectedFeatures)
    }

    /// FUSE_LOOKUP: look up `name` under `parent_nodeid`. The name
    /// is passed as a NUL-terminated payload per FUSE wire docs.
    /// Returns the entry's nodeid (the value the host assigns) or
    /// `Err` if the name doesn't exist.
    pub fn fuse_lookup(
        &self,
        unique: u64,
        parent_nodeid: u64,
        name: &[u8],
    ) -> Result<FuseEntryOut, VirtioPciError> {
        if name.is_empty() || name.contains(&0) {
            return Err(VirtioPciError::QueueTooSmall);
        }
        let mut payload = Vec::with_capacity(name.len() + 1);
        payload.extend_from_slice(name);
        payload.push(0);
        let hdr = FuseInHeader::new(
            FuseOpcode::Lookup,
            unique,
            parent_nodeid,
            /*uid=*/ 0,
            /*gid=*/ 0,
            /*pid=*/ 0,
            payload.len() as u32,
        )
        .encode();
        let mut req = Vec::with_capacity(hdr.len() + payload.len());
        req.extend_from_slice(&hdr);
        req.extend_from_slice(&payload);
        let resp = self.submit_request(&req, 0x200)?;
        if resp.len() < FUSE_OUT_HEADER_LEN {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let oh = FuseOutHeader::decode(&resp).ok_or(VirtioPciError::DeviceRejectedFeatures)?;
        if oh.error != 0 {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        FuseEntryOut::decode(&resp[FUSE_OUT_HEADER_LEN..])
            .ok_or(VirtioPciError::DeviceRejectedFeatures)
    }

    /// FUSE_READ: read up to `size` bytes from a previously-opened
    /// file handle `fh` at byte `offset`. Bounded by the response
    /// scratch (≤ 4 KiB minus the 16-byte fuse_out_header).
    pub fn fuse_read(
        &self,
        unique: u64,
        nodeid: u64,
        fh: u64,
        offset: u64,
        size: u32,
    ) -> Result<Vec<u8>, VirtioPciError> {
        let cap = size.min((0x1000 - FUSE_OUT_HEADER_LEN) as u32);
        let payload = FuseReadIn {
            fh,
            offset,
            size: cap,
            read_flags: 0,
            lock_owner: 0,
            flags: 0,
            padding: 0,
        }
        .encode();
        let hdr = FuseInHeader::new(
            FuseOpcode::Read,
            unique,
            nodeid,
            /*uid=*/ 0,
            /*gid=*/ 0,
            /*pid=*/ 0,
            payload.len() as u32,
        )
        .encode();
        let mut req = Vec::with_capacity(hdr.len() + payload.len());
        req.extend_from_slice(&hdr);
        req.extend_from_slice(&payload);
        let resp = self.submit_request(&req, 0x1000)?;
        if resp.len() < FUSE_OUT_HEADER_LEN {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let oh = FuseOutHeader::decode(&resp).ok_or(VirtioPciError::DeviceRejectedFeatures)?;
        if oh.error != 0 {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        Ok(resp[FUSE_OUT_HEADER_LEN..].to_vec())
    }

    /// Drain hiprioq used ring (forget completions).
    pub fn drain_hiprio(&self) -> usize {
        let mut n = 0;
        loop {
            let elem = {
                let mut g = self.hiprio.lock();
                match g.as_mut() {
                    Some(q) => q.poll_used(),
                    None => return n,
                }
            };
            if let Some((id, _)) = elem {
                let mut g = self.hiprio.lock();
                if let Some(q) = g.as_mut() {
                    q.free_chain(id);
                }
                n += 1;
            } else {
                break;
            }
        }
        n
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
    let layout = VirtqueueLayout::new(qsize, &buf).ok_or(VirtioPciError::QueueTooSmall)?;
    // Shared queue-setup helper (#4102): size clamp already done
    // above; programming, NO_VECTOR and enable are the core's.
    // SAFETY: identity-mapped MMIO; layout over buf.
    let notify_off = unsafe { crate::pci::setup_queue(common, idx, &layout, 0xFFFF) }?;
    // SAFETY: Virtqueue::new wipes the layout regions.
    let q = unsafe { Virtqueue::new(layout) };
    Ok((buf, q, notify_off))
}

/// `virtio_fs_freeze`: a device keeps the open files of its mount, and no driver
/// can give them back to it. Linux refuses the sleep, too.
struct Sleep;

impl crate::sleep::VirtioSleep for Sleep {
    fn freeze(&self) -> Result<(), DevicePmError> {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "virtio-fs: suspend/resume not yet supported"
        );
        Err(DevicePmError::NotImplemented)
    }
    fn restore(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
}

/// Held across a request, which the device answers when it likes: so not a
/// spin lock, which would keep interrupts off meanwhile.
static CONTROLLER: DeviceLock<Option<VirtioFsPci>> = DeviceLock::new(None);

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

pub fn with_controller<R>(f: impl FnOnce(&VirtioFsPci) -> R) -> Option<R> {
    CONTROLLER.lock().as_ref().map(f)
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-fs-pci",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_FS_PCI_VENDOR,
            device: VIRTIO_FS_PCI_DEVICE,
        },
        probe,
    });
}

fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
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
    let mut dev = match unsafe { VirtioFsPci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    // SAFETY: same.
    let _ = unsafe { dev.enable_msix(&cap, &device) };
    *CONTROLLER.lock() = Some(dev);
    crate::sleep::register("virtio-fs", cap, device, Sleep);
    Ok(())
}
