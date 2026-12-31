// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! virtio-console over modern virtio-PCI transport (VirtIO 1.2 §5.3).
//!   <https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html>
//!
//! Modern PCI device id = `0x1040 + virtio_device_id`; virtio-console
//! is type 3, so the modern id is `0x1043`. The legacy id `0x1003`
//! is also matched.
//!
//! Two virtqueues without `VIRTIO_CONSOLE_F_MULTIPORT`:
//!   * queue 0 — receiveq(port 0): device→driver bytes
//!   * queue 1 — transmitq(port 0): driver→device bytes
//!
//! Device-specific config (§5.3.4, 16 bytes total at the Device cfg
//! cap window, all little-endian):
//! ```text
//!   +0x00 cols           u16
//!   +0x02 rows           u16
//!   +0x04 max_nr_ports   u32   (only valid with F_MULTIPORT)
//!   +0x08 emerg_wr       u32   (only valid with F_EMERG_WRITE)
//! ```
//!
//! Public surface: `bring_up`, `write_bytes`, `read_bytes`,
//! `cols`/`rows`. `register_pci_driver` registers a probe under
//! both modern and legacy VID/DIDs; `with_console` exposes the
//! singleton for the driver-side console-mux to send through.

extern crate alloc;
use alloc::vec::Vec;

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::device_lock::DeviceLock;

use crate::pci::{
    discover, enable_msix_queue, map_cap, VirtioCaps, VirtioPciError, VirtioRegion,
    CC_DEVICE_STATUS, CC_NUM_QUEUES, CC_QUEUE_SELECT, CC_QUEUE_SIZE,
};
use crate::queue::{
    keepable, settle_abandoned, VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_WRITE,
};
use crate::sleep::{park, unpark, Calls, Parked, QueueSlot};
use crate::{
    VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK,
};

pub const VIRTIO_CONSOLE_PCI_VENDOR: u16 = 0x1AF4;
pub const VIRTIO_CONSOLE_PCI_DEVICE_MODERN: u16 = 0x1043;
pub const VIRTIO_CONSOLE_PCI_DEVICE_LEGACY: u16 = 0x1003;

// §5.3.3 feature bits.
pub const VIRTIO_CONSOLE_F_SIZE: u64 = 0;
pub const VIRTIO_CONSOLE_F_MULTIPORT: u64 = 1;
pub const VIRTIO_CONSOLE_F_EMERG_WRITE: u64 = 2;

// Device-cfg byte offsets within the Device cap window.
pub const CFG_OFF_COLS: u64 = 0x00;
pub const CFG_OFF_ROWS: u64 = 0x02;
pub const CFG_OFF_MAX_NR_PORTS: u64 = 0x04;
pub const CFG_OFF_EMERG_WR: u64 = 0x08;
pub const CFG_LEN: usize = 16;

// Queue indices.
const QIDX_RX: u16 = 0;
const QIDX_TX: u16 = 1;
const QIDX_CTRL_RX: u16 = 2;
const QIDX_CTRL_TX: u16 = 3;
/// Host cap on multiport ports set up (#4106).
pub const MAX_PORTS: u32 = 8;

/// Queue indices for `port`: port 0 is 0/1, control is 2/3, port
/// n>=1 is 2+2n / 3+2n (VirtIO 1.2 §5.3.2).
pub fn port_queue_indices(port: u32) -> (u16, u16) {
    if port == 0 {
        (QIDX_RX, QIDX_TX)
    } else {
        ((2 + 2 * port) as u16, (3 + 2 * port) as u16)
    }
}

/// One extra multiport port (port >= 1) with its queue pair.
pub struct ConsolePort {
    rx_queue: IrqSafeSpinLock<Option<Virtqueue>>,
    tx_queue: IrqSafeSpinLock<Option<Virtqueue>>,
    _rx_buf: DmaBuffer,
    _tx_buf: DmaBuffer,
    rx_pool: DmaBuffer,
    rx_notify_off: u16,
    tx_notify_off: u16,
    port: u32,
}

impl core::fmt::Debug for ConsolePort {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConsolePort")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

// Number of pre-posted RX descriptors (one byte per descriptor —
// chunky RX is built up by aggregating the used ring).
const RX_PREPOST: u16 = 16;
const RX_BUF_LEN: u32 = 64;

/// Decoded device-specific config. `cols`/`rows` are zero unless
/// `F_SIZE` was negotiated; `max_nr_ports` is zero unless
/// `F_MULTIPORT`; `emerg_wr` is the byte offset of the emergency-
/// write register, only meaningful with `F_EMERG_WRITE`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsoleConfig {
    pub cols: u16,
    pub rows: u16,
    pub max_nr_ports: u32,
    pub emerg_wr: u32,
}

impl ConsoleConfig {
    /// Decode a 16-byte device-cfg blob (§5.3.4).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < CFG_LEN {
            return None;
        }
        Some(Self {
            cols: u16::from_le_bytes([bytes[0], bytes[1]]),
            rows: u16::from_le_bytes([bytes[2], bytes[3]]),
            max_nr_ports: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            emerg_wr: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        })
    }

    /// Encode into 16 bytes — round-trip helper for smokes.
    pub fn encode(&self) -> [u8; CFG_LEN] {
        let mut o = [0u8; CFG_LEN];
        o[0..2].copy_from_slice(&self.cols.to_le_bytes());
        o[2..4].copy_from_slice(&self.rows.to_le_bytes());
        o[4..8].copy_from_slice(&self.max_nr_ports.to_le_bytes());
        o[8..12].copy_from_slice(&self.emerg_wr.to_le_bytes());
        o
    }
}

// ── Multiport control message (§5.3.6.5) — pure-data builders ─────

pub const CONTROL_HDR_LEN: usize = 8;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ControlEvent {
    DeviceReady = 0,
    DeviceAdd = 1,
    DeviceRemove = 2,
    PortReady = 3,
    ConsolePort = 4,
    Resize = 5,
    PortOpen = 6,
    PortName = 7,
    Unknown = 0xFFFF,
}

impl ControlEvent {
    pub fn from_raw(b: u16) -> Self {
        match b {
            0 => Self::DeviceReady,
            1 => Self::DeviceAdd,
            2 => Self::DeviceRemove,
            3 => Self::PortReady,
            4 => Self::ConsolePort,
            5 => Self::Resize,
            6 => Self::PortOpen,
            7 => Self::PortName,
            _ => Self::Unknown,
        }
    }
}

/// Encode an 8-byte control header: id(u32 LE) | event(u16 LE) | value(u16 LE).
pub fn build_control(id: u32, event: ControlEvent, value: u16) -> [u8; CONTROL_HDR_LEN] {
    let mut o = [0u8; CONTROL_HDR_LEN];
    o[0..4].copy_from_slice(&id.to_le_bytes());
    let ev = if matches!(event, ControlEvent::Unknown) {
        0xFFFFu16
    } else {
        event as u16
    };
    o[4..6].copy_from_slice(&ev.to_le_bytes());
    o[6..8].copy_from_slice(&value.to_le_bytes());
    o
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ControlMsg {
    pub id: u32,
    pub event: ControlEvent,
    pub value: u16,
}

pub fn decode_control(b: &[u8]) -> Option<ControlMsg> {
    if b.len() < CONTROL_HDR_LEN {
        return None;
    }
    let id = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let ev = u16::from_le_bytes([b[4], b[5]]);
    let value = u16::from_le_bytes([b[6], b[7]]);
    Some(ControlMsg {
        id,
        event: ControlEvent::from_raw(ev),
        value,
    })
}

// ── Live driver state ────────────────────────────────────────────

pub struct VirtioConsolePci {
    dma: DmaDevice,
    common: VirtioRegion,
    notify: VirtioRegion,
    notify_off_multiplier: u32,
    rx_queue: IrqSafeSpinLock<Option<Virtqueue>>,
    tx_queue: IrqSafeSpinLock<Option<Virtqueue>>,
    _rx_buf: DmaBuffer,
    _tx_buf: DmaBuffer,
    /// RX descriptor scratch — RX_PREPOST × RX_BUF_LEN bytes.
    rx_pool: DmaBuffer,
    /// Map of descriptor head index → byte offset into `rx_pool`.
    rx_slots: IrqSafeSpinLock<Vec<u64>>,
    cfg: ConsoleConfig,
    pub negotiated: u64,
    parked: IrqSafeSpinLock<Option<Parked>>,
    device_cfg: Option<VirtioRegion>,
    extra_ports: Vec<ConsolePort>,
    ctrl_rx: Option<IrqSafeSpinLock<Option<Virtqueue>>>,
    ctrl_tx: Option<IrqSafeSpinLock<Option<Virtqueue>>>,
    _ctrl_rx_buf: Option<DmaBuffer>,
    _ctrl_tx_buf: Option<DmaBuffer>,
    ctrl_pool: Option<DmaBuffer>,
    ctrl_rx_notify_off: u16,
    ctrl_tx_notify_off: u16,
    rx_notify_off: u16,
    tx_notify_off: u16,
    /// Allocated MSI-X IDT vector (queue 0 / receiveq); `None` until
    /// `enable_msix` runs. Consumers wait via
    /// `narf_interrupts::wait_for_irq(irq_vector)`.
    pub irq_vector: Option<u8>,
    msix: Option<narf_bus::MsixTable>,
    pub ready: bool,
}

impl core::fmt::Debug for VirtioConsolePci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioConsolePci")
            .field("ready", &self.ready)
            .field("cols", &self.cfg.cols)
            .field("rows", &self.cfg.rows)
            .finish_non_exhaustive()
    }
}

impl VirtioConsolePci {
    /// Bring up the console: port 0 (queues 0 + 1), plus the
    /// multiport control pair and per-port queue pairs when
    /// `F_MULTIPORT` is negotiated (#4106).
    ///
    /// # Safety
    /// Caller owns the device's BAR window exclusively.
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
        // SAFETY: bounded walk against identity-mapped cfg.
        let caps: VirtioCaps = unsafe { discover(device) }?;
        // SAFETY: caller-asserted exclusive ownership.
        let common = unsafe { map_cap(device, &caps.common) }?;
        // SAFETY: same.
        let notify = unsafe { map_cap(device, &caps.notify) }?;
        // `device_cfg` is optional in the spec — without it cols/rows/emerg_wr default to zero.
        let device_cfg = match caps.device_cfg.as_ref() {
            // SAFETY: same (caller-asserted exclusive ownership).
            Some(c) => Some(unsafe { map_cap(device, c) }?),
            None => None,
        };
        let notify_off_multiplier = caps.notify.notify_off_multiplier;

        // Shared transport bring-up (#4102): reset+wait, ACK/DRIVER,
        // VERSION_1 + ACCESS_PLATFORM + EVENT_IDX when offered, plus
        // F_SIZE, F_MULTIPORT (per-port queues + control queues
        // below) and F_EMERG_WRITE (#4106); FEATURES_OK verified,
        // FAILED on rejection.
        // SAFETY: caller-owned device.
        let negotiated = unsafe {
            crate::pci::bring_up(
                &common,
                (1u64 << VIRTIO_CONSOLE_F_SIZE)
                    | (1u64 << VIRTIO_CONSOLE_F_MULTIPORT)
                    | (1u64 << VIRTIO_CONSOLE_F_EMERG_WRITE),
            )
        }?;
        let event_idx = negotiated & (1u64 << crate::pci::VIRTIO_RING_F_EVENT_IDX) != 0;

        // Read device-specific cfg if present.
        let cfg = match device_cfg.as_ref() {
            Some(d) => {
                // SAFETY: identity-mapped MMIO; offsets are within the mapped region.
                unsafe {
                    ConsoleConfig {
                        cols: d.read16(CFG_OFF_COLS),
                        rows: d.read16(CFG_OFF_ROWS),
                        max_nr_ports: d.read32(CFG_OFF_MAX_NR_PORTS),
                        emerg_wr: d.read32(CFG_OFF_EMERG_WR),
                    }
                }
            }
            None => ConsoleConfig::default(),
        };

        // SAFETY: identity-mapped MMIO.
        let n_q = unsafe { common.read16(CC_NUM_QUEUES) };
        if n_q < 2 {
            return Err(VirtioPciError::NoQueues);
        }

        // RX queue (index 0) + TX queue (index 1).
        let (rx_buf, mut rx_q, rx_notify_off) =
            // SAFETY: identity-mapped MMIO.
            unsafe { setup_queue(&common, QIDX_RX, &dma) }?;
        let (tx_buf, mut tx_q, tx_notify_off) =
            // SAFETY: same.
            unsafe { setup_queue(&common, QIDX_TX, &dma) }?;
        // Multiport: control pair (2/3) + per-port pairs.
        let multiport = negotiated & (1u64 << VIRTIO_CONSOLE_F_MULTIPORT) != 0;
        let ports = if multiport && n_q >= 4 {
            cfg.max_nr_ports
                .clamp(1, MAX_PORTS)
                .min(u32::from(n_q.saturating_sub(2) / 2).max(1))
        } else {
            1
        };
        let (ctrl_rx, ctrl_tx, ctrl_rx_buf, ctrl_tx_buf, ctrl_rx_notify_off, ctrl_tx_notify_off) =
            if multiport && n_q >= 4 {
                // SAFETY: identity-mapped MMIO.
                let (rb, mut rq, rno) = unsafe { setup_queue(&common, QIDX_CTRL_RX, &dma) }?;
                // SAFETY: same.
                let (tb, mut tq, tno) = unsafe { setup_queue(&common, QIDX_CTRL_TX, &dma) }?;
                rq.set_event_idx(event_idx);
                tq.set_event_idx(event_idx);
                (
                    Some(IrqSafeSpinLock::new(Some(rq))),
                    Some(IrqSafeSpinLock::new(Some(tq))),
                    Some(rb),
                    Some(tb),
                    rno,
                    tno,
                )
            } else {
                (None, None, None, None, 0, 0)
            };
        let mut extra_ports = Vec::new();
        for port in 1..ports {
            let (rx_idx, tx_idx) = port_queue_indices(port);
            // SAFETY: identity-mapped MMIO.
            let Ok((rb, mut rq, rno)) = (unsafe { setup_queue(&common, rx_idx, &dma) }) else {
                break;
            };
            // SAFETY: same.
            let Ok((tb, mut tq, tno)) = (unsafe { setup_queue(&common, tx_idx, &dma) }) else {
                break;
            };
            rq.set_event_idx(event_idx);
            tq.set_event_idx(event_idx);
            let rx_pool = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_3)
                .map_err(|_| VirtioPciError::BarMapFailed)?;
            // SAFETY: page-sized DMA.
            unsafe {
                core::ptr::write_bytes(rx_pool.cpu_mut_ptr::<u8>(), 0, 4096);
            }
            extra_ports.push(ConsolePort {
                rx_queue: IrqSafeSpinLock::new(Some(rq)),
                tx_queue: IrqSafeSpinLock::new(Some(tq)),
                _rx_buf: rb,
                _tx_buf: tb,
                rx_pool,
                rx_notify_off: rno,
                tx_notify_off: tno,
                port,
            });
        }
        let ctrl_pool = if ctrl_rx.is_some() {
            let p = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_3)
                .map_err(|_| VirtioPciError::BarMapFailed)?;
            // SAFETY: page-sized DMA.
            unsafe {
                core::ptr::write_bytes(p.cpu_mut_ptr::<u8>(), 0, 4096);
            }
            Some(p)
        } else {
            None
        };

        rx_q.set_event_idx(event_idx);
        tx_q.set_event_idx(event_idx);
        // RX pool — pre-post RX_PREPOST descriptors so the device
        // can deliver bytes immediately.
        let rx_pool = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_3)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let rx_pool_phys = rx_pool.dma_addr().raw();
        // SAFETY: page-sized DMA buffer.
        unsafe {
            core::ptr::write_bytes(rx_pool.cpu_mut_ptr::<u8>(), 0, 4096);
        }

        let mut rx_q_lock = IrqSafeSpinLock::new(Some(rx_q));
        let mut rx_slots: Vec<u64> = Vec::with_capacity(RX_PREPOST as usize);
        {
            let mut g = rx_q_lock.lock();
            let q = g.as_mut().unwrap();
            for i in 0..RX_PREPOST {
                let off = (i as u64) * (RX_BUF_LEN as u64);
                let addr = rx_pool_phys + off;
                let descs = [VirtqDesc {
                    addr,
                    len: RX_BUF_LEN,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                }];
                if let Some(_h) = q.add_buffer(&descs) {
                    rx_slots.push(off);
                } else {
                    break;
                }
            }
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

        // Kick the device so it sees the available RX descriptors.
        let off = (rx_notify_off as u64) * (notify_off_multiplier as u64);
        // SAFETY: identity-mapped notify region.
        unsafe {
            notify.write16(off, QIDX_RX);
        }

        // Force the lock guard to drop before moving rx_q_lock.
        // (rx_q_lock contains the populated queue; we move it into self.)
        let _ = &mut rx_q_lock;

        let dev = Self {
            dma,
            common,
            notify,
            notify_off_multiplier,
            rx_queue: rx_q_lock,
            tx_queue: IrqSafeSpinLock::new(Some(tx_q)),
            _rx_buf: rx_buf,
            _tx_buf: tx_buf,
            rx_pool,
            rx_slots: IrqSafeSpinLock::new(rx_slots),
            cfg,
            negotiated,
            parked: IrqSafeSpinLock::new(None),
            device_cfg,
            extra_ports,
            ctrl_rx,
            ctrl_tx,
            _ctrl_rx_buf: ctrl_rx_buf,
            _ctrl_tx_buf: ctrl_tx_buf,
            ctrl_pool,
            ctrl_rx_notify_off,
            ctrl_tx_notify_off,
            rx_notify_off,
            tx_notify_off,
            irq_vector: None,
            msix: None,
            ready: true,
        };
        dev.init_multiport();
        Ok(dev)
    }

    /// Ports set up (1 without F_MULTIPORT).
    pub fn port_count(&self) -> usize {
        1 + self.extra_ports.len()
    }

    fn init_multiport(&self) {
        // Post control-rx buffers and per-port rx buffers, then
        // tell the device we are ready (DEVICE_READY + PORT_READY
        // per port, §5.3.6.5).
        self.fill_control();
        self.fill_extra_ports();
        if self.ctrl_tx.is_some() {
            let _ = self.send_control(0, ControlEvent::DeviceReady, 1);
            for port in 0..self.port_count() as u32 {
                let _ = self.send_control(port, ControlEvent::PortReady, 1);
            }
        }
    }

    fn fill_control(&self) {
        if let (Some(lock), Some(pool)) = (&self.ctrl_rx, &self.ctrl_pool) {
            if let Some(q) = lock.lock().as_mut() {
                q.post_receive(pool.dma_addr().raw(), 8, 64);
            }
            self.kick(self.ctrl_rx_notify_off, QIDX_CTRL_RX);
        }
    }

    fn fill_extra_ports(&self) {
        for port in &self.extra_ports {
            if let Some(q) = port.rx_queue.lock().as_mut() {
                q.post_receive(port.rx_pool.dma_addr().raw(), RX_PREPOST, RX_BUF_LEN);
            }
            self.kick(port.rx_notify_off, port_queue_indices(port.port).0);
        }
    }

    /// Every queue with its index.
    fn queues(&self) -> Vec<(u16, &QueueSlot)> {
        let mut queues = alloc::vec![(QIDX_RX, &self.rx_queue), (QIDX_TX, &self.tx_queue)];
        queues.extend(self.ctrl_rx.iter().map(|q| (QIDX_CTRL_RX, q)));
        queues.extend(self.ctrl_tx.iter().map(|q| (QIDX_CTRL_TX, q)));
        for port in &self.extra_ports {
            let (rx, tx) = port_queue_indices(port.port);
            queues.extend([(rx, &port.rx_queue), (tx, &port.tx_queue)]);
        }
        queues
    }

    /// `virtcons_freeze`. A reader or writer gets `NoQueues` until the restore.
    pub(crate) fn freeze(&self) -> Result<(), VirtioPciError> {
        // SAFETY: the driver owns the device, and its users wait for the
        // controller lock.
        let parked = unsafe { park(&self.common, &self.queues()) }?;
        *self.parked.lock() = Some(parked);
        Ok(())
    }

    /// `virtcons_restore`. The control receive queue comes last, as in Linux.
    pub(crate) fn restore(&self) -> Result<(), VirtioPciError> {
        let Some(parked) = self.parked.lock().take() else {
            return Ok(());
        };
        // SAFETY: the driver owns the device and the queue memory.
        unsafe { unpark(&self.common, self.negotiated, parked, &self.queues()) }?;
        if let Some(q) = self.rx_queue.lock().as_mut() {
            q.post_receive(self.rx_pool.dma_addr().raw(), RX_PREPOST, RX_BUF_LEN);
        }
        self.kick(self.rx_notify_off, QIDX_RX);
        self.fill_extra_ports();
        if self.ctrl_tx.is_some() {
            for port in 0..self.port_count() as u32 {
                self.send_control(port, ControlEvent::PortReady, 1)?;
            }
        }
        self.fill_control();
        Ok(())
    }

    fn kick(&self, notify_off: u16, idx: u16) {
        let off = (notify_off as u64) * (self.notify_off_multiplier as u64);
        // SAFETY: identity-mapped notify region.
        unsafe {
            self.notify.write16(off, idx);
        }
    }

    /// Send one multiport control message on the control tx queue.
    pub fn send_control(
        &self,
        port: u32,
        event: ControlEvent,
        value: u16,
    ) -> Result<(), VirtioPciError> {
        let (Some(lock), Some(pool)) = (&self.ctrl_tx, &self.ctrl_pool) else {
            return Err(VirtioPciError::NoQueues);
        };
        // An earlier request that timed out may still have the shared buffer.
        if !settle_abandoned(lock) {
            return Err(VirtioPciError::CompletionTimeout);
        }
        let msg = build_control(port, event, value);
        // Control tx staging at pool+0x800 (rx slots occupy low half).
        // SAFETY: live coherent DMA.
        unsafe {
            for (i, b) in msg.iter().enumerate() {
                core::ptr::write_volatile(pool.cpu_mut_ptr_at::<u8>(0x800 + i as u64), *b);
            }
        }
        let descs = [VirtqDesc {
            addr: pool.dma_addr().raw() + 0x800,
            len: CONTROL_HDR_LEN as u32,
            flags: 0,
            next: 0,
        }];
        let head = {
            let mut g = lock.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            q.add_buffer(&descs).ok_or(VirtioPciError::QueueTooSmall)?
        };
        self.kick(self.ctrl_tx_notify_off, QIDX_CTRL_TX);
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
        if q_err || !done {
            if let Some(q) = lock.lock().as_mut() {
                q.abandon(head, None);
            }
            return Err(VirtioPciError::QueueTooSmall);
        }
        let mut g = lock.lock();
        if let Some(q) = g.as_mut() {
            q.free_chain(head as u32);
        }
        Ok(())
    }

    /// Drain multiport control messages, reposting buffers.
    pub fn poll_control(&self) -> Vec<ControlMsg> {
        let mut out = Vec::new();
        let (Some(lock), Some(pool)) = (&self.ctrl_rx, &self.ctrl_pool) else {
            return out;
        };
        loop {
            let elem = {
                let mut g = lock.lock();
                g.as_mut().and_then(|q| q.poll_used())
            };
            let Some((id, len)) = elem else { break };
            let slot = (id as usize % 8) * 64;
            let n = (len as usize).min(64);
            let mut buf = [0u8; 64];
            for (i, b) in buf.iter_mut().enumerate().take(n) {
                // SAFETY: live coherent DMA.
                *b = unsafe { core::ptr::read_volatile(pool.cpu_ptr_at::<u8>((slot + i) as u64)) };
            }
            if let Some(msg) = decode_control(&buf[..n]) {
                out.push(msg);
            }
            let mut g = lock.lock();
            if let Some(q) = g.as_mut() {
                q.free_chain(id);
                let descs = [VirtqDesc {
                    addr: pool.dma_addr().raw() + slot as u64,
                    len: 64,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                }];
                let _ = q.add_buffer(&descs);
            }
        }
        out
    }

    /// Emergency-write one byte (F_EMERG_WRITE), refused when
    /// the feature was not negotiated.
    pub fn emerg_write(&self, byte: u8) -> Result<(), VirtioPciError> {
        if self.negotiated & (1u64 << VIRTIO_CONSOLE_F_EMERG_WRITE) == 0 {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let cfg = self
            .device_cfg
            .as_ref()
            .ok_or(VirtioPciError::NoCommonCfg)?;
        // SAFETY: emerg_wr is the config-declared register offset
        // within the mapped device-cfg window.
        unsafe {
            cfg.write8(u64::from(self.cfg.emerg_wr), byte);
        }
        Ok(())
    }

    /// Write to `port` (0 = the console port).
    pub fn write_port(&self, port: u32, data: &[u8]) -> Result<usize, VirtioPciError> {
        if port == 0 {
            return self.write_bytes(data);
        }
        let p = self
            .extra_ports
            .iter()
            .find(|p| p.port == port)
            .ok_or(VirtioPciError::NoQueues)?;
        if data.is_empty() {
            return Ok(0);
        }
        if data.len() > 4096 {
            return Err(VirtioPciError::QueueTooSmall);
        }
        // Free what earlier timed-out writes left with the device.
        settle_abandoned(&p.tx_queue);
        let buf = narf_io::dma_alloc_coherent(&self.dma, 4096, DomainId::DRIVER_3)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        // SAFETY: page-sized DMA.
        unsafe {
            for (i, &b) in data.iter().enumerate() {
                core::ptr::write_volatile(buf.cpu_mut_ptr_at::<u8>(i as u64), b);
            }
        }
        let descs = [VirtqDesc {
            addr: buf.dma_addr().raw(),
            len: data.len() as u32,
            flags: 0,
            next: 0,
        }];
        let head = {
            let mut g = p.tx_queue.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            q.add_buffer(&descs).ok_or(VirtioPciError::QueueTooSmall)?
        };
        self.kick(p.tx_notify_off, port_queue_indices(port).1);
        let mut q_err = false;
        let done = narf_scheduler::responsive_spin_until(
            || {
                let elem = {
                    let mut g = p.tx_queue.lock();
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
        if q_err || !done {
            let buf = keepable(buf);
            if let Some(q) = p.tx_queue.lock().as_mut() {
                q.abandon(head, Some(buf));
            }
            return Err(VirtioPciError::QueueTooSmall);
        }
        let mut g = p.tx_queue.lock();
        if let Some(q) = g.as_mut() {
            q.free_chain(head as u32);
        }
        Ok(data.len())
    }

    /// Read available bytes from `port` (0 = the console port).
    pub fn read_port(&self, port: u32, out: &mut [u8]) -> Result<usize, VirtioPciError> {
        if port == 0 {
            return self.read_bytes(out);
        }
        let p = self
            .extra_ports
            .iter()
            .find(|p| p.port == port)
            .ok_or(VirtioPciError::NoQueues)?;
        let mut written = 0usize;
        while written < out.len() {
            let elem = {
                let mut g = p.rx_queue.lock();
                g.as_mut().and_then(|q| q.poll_used())
            };
            let Some((id, len)) = elem else { break };
            let slot = (id as usize % RX_PREPOST as usize) * RX_BUF_LEN as usize;
            let n = (len as usize)
                .min(out.len() - written)
                .min(RX_BUF_LEN as usize);
            for i in 0..n {
                // SAFETY: live coherent DMA, in-pool offset.
                out[written + i] = unsafe {
                    core::ptr::read_volatile(p.rx_pool.cpu_ptr_at::<u8>((slot + i) as u64))
                };
            }
            written += n;
            let mut g = p.rx_queue.lock();
            if let Some(q) = g.as_mut() {
                q.free_chain(id);
                let descs = [VirtqDesc {
                    addr: p.rx_pool.dma_addr().raw() + slot as u64,
                    len: RX_BUF_LEN,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                }];
                let _ = q.add_buffer(&descs);
            }
        }
        if written > 0 {
            self.kick(p.rx_notify_off, port_queue_indices(port).0);
        }
        Ok(written)
    }

    /// Bind queue 0 (receiveq) to an MSI-X vector so the kernel
    /// gets woken on incoming console bytes.
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg-space exclusively.
    pub unsafe fn enable_msix(
        &mut self,
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<u8, VirtioPciError> {
        // SAFETY: caller-asserted.
        let (v, table) = unsafe { enable_msix_queue(&self.common, cap, device, QIDX_RX)? };
        self.irq_vector = Some(v);
        self.msix = Some(table);
        Ok(v)
    }

    pub fn cols(&self) -> u16 {
        self.cfg.cols
    }
    pub fn rows(&self) -> u16 {
        self.cfg.rows
    }
    pub fn config(&self) -> ConsoleConfig {
        self.cfg
    }

    /// Write `data` to the console (driver → device) via the
    /// transmit queue. Returns the number of bytes accepted on
    /// success — equal to `data.len()` for the polled path.
    pub fn write_bytes(&self, data: &[u8]) -> Result<usize, VirtioPciError> {
        if data.is_empty() {
            return Ok(0);
        }
        if data.len() > 4096 {
            return Err(VirtioPciError::QueueTooSmall);
        }

        // Free what earlier timed-out writes left with the device.
        settle_abandoned(&self.tx_queue);
        // Stage payload in a fresh DMA page.
        let buf = narf_io::dma_alloc_coherent(&self.dma, 4096, DomainId::DRIVER_3)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let phys = buf.dma_addr().raw();
        // SAFETY: page-sized DMA buffer.
        unsafe {
            for (i, &b) in data.iter().enumerate() {
                core::ptr::write_volatile(buf.cpu_mut_ptr_at::<u8>(i as u64), b);
            }
        }
        // TX descriptor: device-readable (no F_WRITE).
        let descs = [VirtqDesc {
            addr: phys,
            len: data.len() as u32,
            flags: 0,
            next: 0,
        }];
        let head = {
            let mut g = self.tx_queue.lock();
            let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
            q.add_buffer(&descs).ok_or(VirtioPciError::QueueTooSmall)?
        };
        let off = (self.tx_notify_off as u64) * (self.notify_off_multiplier as u64);
        // SAFETY: identity-mapped notify region.
        unsafe {
            self.notify.write16(off, QIDX_TX);
        }

        // Poll for completion. responsive_spin_until ticks sleep_pumps so
        // cursor/FB stay alive on a slow / wedged device.
        let mut q_err = false;
        let done = narf_scheduler::responsive_spin_until(
            || {
                let elem = {
                    let mut g = self.tx_queue.lock();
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
            let buf = keepable(buf);
            if let Some(q) = self.tx_queue.lock().as_mut() {
                q.abandon(head, Some(buf));
            }
            return Err(VirtioPciError::QueueTooSmall);
        }
        let mut g = self.tx_queue.lock();
        if let Some(q) = g.as_mut() {
            q.free_chain(head as u32);
        }
        Ok(data.len())
    }

    /// Drain any RX bytes the device wrote into our pre-posted
    /// descriptors. Returns up to `out.len()` bytes; replaces each
    /// consumed descriptor with a fresh one so the receive path
    /// stays primed.
    pub fn read_bytes(&self, out: &mut [u8]) -> Result<usize, VirtioPciError> {
        if out.is_empty() {
            return Ok(0);
        }
        let pool_phys = self.rx_pool.dma_addr().raw();
        let mut written = 0usize;

        loop {
            if written >= out.len() {
                break;
            }
            let elem = {
                let mut g = self.rx_queue.lock();
                let q = g.as_mut().ok_or(VirtioPciError::NoQueues)?;
                q.poll_used()
            };
            let (id, len) = match elem {
                Some(p) => p,
                None => break,
            };
            let slot_off = {
                let slots = self.rx_slots.lock();
                slots.get(id as usize).copied()
            };
            let off = match slot_off {
                Some(o) => o,
                None => break,
            };
            let n = (len as usize)
                .min(out.len() - written)
                .min(RX_BUF_LEN as usize);
            // SAFETY: identity-mapped DMA buffer; offset in-pool.
            unsafe {
                for i in 0..n {
                    out[written + i] =
                        core::ptr::read_volatile(self.rx_pool.cpu_ptr_at::<u8>(off + i as u64));
                }
            }
            written += n;
            // Re-post this descriptor.
            let descs = [VirtqDesc {
                addr: pool_phys + off,
                len: RX_BUF_LEN,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            }];
            let mut g = self.rx_queue.lock();
            if let Some(q) = g.as_mut() {
                q.free_chain(id);
                let _ = q.add_buffer(&descs);
            }
        }

        if written > 0 {
            let off = (self.rx_notify_off as u64) * (self.notify_off_multiplier as u64);
            // SAFETY: identity-mapped notify region.
            unsafe {
                self.notify.write16(off, QIDX_RX);
            }
        }
        Ok(written)
    }
}

/// Helper: select queue `idx`, allocate a 4 KiB backing page, sized
/// power-of-two queue. Returns the backing buf, the live `Virtqueue`,
/// and the queue's `notify_off`.
unsafe fn setup_queue(
    common: &VirtioRegion,
    idx: u16,
    dma: &DmaDevice,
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

    let buf = narf_io::dma_alloc_coherent(dma, 4096, DomainId::DRIVER_3)
        .map_err(|_| VirtioPciError::BarMapFailed)?;
    let layout = VirtqueueLayout::new(qsize, &buf).ok_or(VirtioPciError::QueueTooSmall)?;

    // Shared queue-setup helper (#4102): size clamp already done
    // above; programming, NO_VECTOR and enable are the core's.
    // SAFETY: identity-mapped MMIO; layout over buf.
    let notify_off = unsafe { crate::pci::setup_queue(common, idx, &layout, 0xFFFF) }?;

    // SAFETY: Virtqueue::new wipes the layout regions; dma_alloc_coherent
    // pages are recycled and may carry stale bytes.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let q = unsafe { Virtqueue::new(layout) };
    Ok((buf, q, notify_off))
}

// ── Singleton + PCI driver registration ──────────────────────────

/// Held across a request, which the device answers when it likes: so not a
/// spin lock, which would keep interrupts off meanwhile.
static CONTROLLER: DeviceLock<Option<VirtioConsolePci>> = DeviceLock::new(None);

pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}
pub fn with_controller<R>(f: impl FnOnce(&VirtioConsolePci) -> R) -> Option<R> {
    CONTROLLER.lock().as_ref().map(f)
}

pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLER.lock().is_some() {
        return Ok(());
    }
    // Enable MEM_SPACE + BUS_MASTER so the device can DMA.
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // SAFETY: probe contract — bus hands us exclusive BAR ownership.
    let mut dev = match unsafe { VirtioConsolePci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    // SAFETY: same.
    let _ = unsafe { dev.enable_msix(&cap, &device) }; // best-effort
    *CONTROLLER.lock() = Some(dev);
    let sleep = Calls {
        freeze: || with_controller(VirtioConsolePci::freeze).unwrap_or(Ok(())),
        restore: || with_controller(VirtioConsolePci::restore).unwrap_or(Ok(())),
    };
    crate::sleep::register("vcon0", cap, device, sleep);
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("vcon0"),
        kind: narf_drivers::BoundKind::Other,
        pci_vid: Some(device.id.vendor),
        pci_did: Some(device.id.device),
        domain: narf_drivers::BoundKind::Other.default_domain(),
    });
    Ok(())
}

pub fn register_pci_driver() {
    use narf_bus::{register_pci_driver as reg, MatchKind, PciMatch};
    reg(PciMatch {
        name: "virtio-console-pci-modern",
        kind: MatchKind::VendorDevice {
            vendor: VIRTIO_CONSOLE_PCI_VENDOR,
            device: VIRTIO_CONSOLE_PCI_DEVICE_MODERN,
        },
        probe,
    });
    reg(PciMatch {
        name: "virtio-console-pci-legacy",
        kind: MatchKind::VendorDevice {
            vendor: VIRTIO_CONSOLE_PCI_VENDOR,
            device: VIRTIO_CONSOLE_PCI_DEVICE_LEGACY,
        },
        probe,
    });
}

mod tests;
