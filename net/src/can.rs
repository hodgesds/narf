// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/uapi/linux/can.h, include/uapi/linux/can/raw.h
//   (GPL-2.0-or-later with Linux-syscall-note): frame layouts,
//   sockaddr_can, CAN_RAW option numbering.
// - net/can/af_can.c, net/can/raw.c (GPL-2.0-or-later):
//   PF_CAN/CAN_RAW bind, filter, loopback and error-frame
//   delivery semantics.
// - drivers/net/can/dev.c (GPL-2.0-or-later): the CAN netdev
//   model (ARPHRD_CAN, MTU 16/72, carrier follows bus state).
// Modified for NARF. Attribution updated 2026-12-19.
// Linux kernel credits: see LICENSES.md.

//! CAN bus framework + `PF_CAN`/`CAN_RAW` socket surface
//! (issue #1060).
//!
//! The frame/filter/timing codecs landed earlier in
//! `narf-drivers-net-core`; this module is the live layer they
//! feed: a registry of CAN network devices (`can%d`,
//! `ARPHRD_CAN`, MTU 16 classic / 72 FD), the device-class
//! trait a controller driver implements, receive fan-out to
//! bound sockets with Linux filter/loopback/error-frame
//! semantics, and the per-socket state the syscall layer
//! (`userspace/src/socket/can.rs`) dispatches into.
//!
//! A controller registers with [`register_device`]; opening
//! the netdev (`IFF_UP`) reaches the driver's
//! [`CanDevice::set_up`] through the iface registry's
//! `ndo_open`/`ndo_stop` hook with the configured bitrates,
//! and carrier follows administrative state and bus-off.
//! Received frames enter through [`deliver_rx`]; controller
//! error events through [`deliver_error`].

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;

/// `AF_CAN` / `PF_CAN` (include/linux/socket.h).
pub const AF_CAN: u16 = 29;
/// `CAN_RAW`, the raw protocol `socket(PF_CAN, SOCK_RAW, CAN_RAW)`.
pub const CAN_RAW: u32 = 1;
/// `SOL_CAN_RAW` (include/uapi/linux/can/raw.h).
pub const SOL_CAN_RAW: u32 = 101;
/// `ARPHRD_CAN` (include/uapi/linux/if_arp.h).
pub const ARPHRD_CAN: u16 = 280;
/// `sizeof(struct sockaddr_can)`.
pub const SOCKADDR_CAN_LEN: usize = 24;
/// `CAN_MTU` / `CANFD_MTU`: the netdev MTUs.
pub const CAN_MTU: u32 = 16;
pub const CANFD_MTU: u32 = 72;

/// `can_id` flag bits (include/uapi/linux/can.h).
pub const CAN_EFF_FLAG: u32 = 0x8000_0000;
pub const CAN_RTR_FLAG: u32 = 0x4000_0000;
pub const CAN_ERR_FLAG: u32 = 0x2000_0000;
pub const CAN_SFF_MASK: u32 = 0x0000_07ff;
pub const CAN_EFF_MASK: u32 = 0x1fff_ffff;
/// Inverted-filter flag in a filter's `can_id` word.
pub const CAN_INV_FILTER: u32 = 0x2000_0000;

/// CAN FD frame flags (`canfd_frame.flags`).
pub const CANFD_BRS: u8 = 0x01;
pub const CANFD_ESI: u8 = 0x02;
pub const CANFD_FDF: u8 = 0x04;

pub const CAN_MAX_DLEN: usize = 8;
pub const CANFD_MAX_DLEN: usize = 64;

/// `CAN_RAW_*` socket options (include/uapi/linux/can/raw.h).
pub const CAN_RAW_FILTER: u32 = 1;
pub const CAN_RAW_ERR_FILTER: u32 = 2;
pub const CAN_RAW_LOOPBACK: u32 = 3;
pub const CAN_RAW_RECV_OWN_MSGS: u32 = 4;
pub const CAN_RAW_FD_FRAMES: u32 = 5;
pub const CAN_RAW_JOIN_FILTERS: u32 = 6;

/// Error-frame classes (`CAN_ERR_*`), carried in the low bits
/// of an error frame's `can_id` alongside [`CAN_ERR_FLAG`].
pub mod can_err {
    pub const TX_TIMEOUT: u32 = 0x0000_0001;
    pub const LOSTARB: u32 = 0x0000_0002;
    pub const CTRL: u32 = 0x0000_0004;
    pub const PROT: u32 = 0x0000_0008;
    pub const TRX: u32 = 0x0000_0010;
    pub const ACK: u32 = 0x0000_0020;
    pub const BUSOFF: u32 = 0x0000_0040;
    pub const BUSERROR: u32 = 0x0000_0080;
    pub const RESTARTED: u32 = 0x0000_0100;
    /// Mask of every defined class bit.
    pub const CLASS_MASK: u32 = 0x0000_01ff;
}

/// Linux errno values this layer returns (positive).
pub mod errno {
    pub const ENOENT: i32 = 2;
    pub const ENXIO: i32 = 6;
    pub const EAGAIN: i32 = 11;
    pub const ENOMEM: i32 = 12;
    pub const EBUSY: i32 = 16;
    pub const ENODEV: i32 = 19;
    pub const EINVAL: i32 = 22;
    pub const ENOPROTOOPT: i32 = 92;
    pub const EOPNOTSUPP: i32 = 95;
    pub const ENOBUFS: i32 = 105;
    pub const ENETDOWN: i32 = 100;
    pub const EMSGSIZE: i32 = 90;
}

/// Poll bits of the readiness cell.
pub const POLL_IN: u32 = 0x0001;
pub const POLL_OUT: u32 = 0x0004;
pub const POLL_ERR: u32 = 0x0008;

/// Fault-confinement state (ISO 11898-1), as the controller
/// reports it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CanState {
    ErrorActive,
    ErrorPassive,
    BusOff,
    Stopped,
}

/// One CAN frame, classic or FD, ABI-shaped. `flags` carries
/// the CAN FD flags; [`CANFD_FDF`] set means FD format.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CanFrame {
    pub can_id: u32,
    pub len: u8,
    pub flags: u8,
    pub data: [u8; CANFD_MAX_DLEN],
}

impl CanFrame {
    pub const fn is_extended(&self) -> bool {
        self.can_id & CAN_EFF_FLAG != 0
    }

    pub const fn is_rtr(&self) -> bool {
        self.can_id & CAN_RTR_FLAG != 0
    }

    pub const fn is_error(&self) -> bool {
        self.can_id & CAN_ERR_FLAG != 0
    }

    pub const fn is_fd(&self) -> bool {
        self.flags & CANFD_FDF != 0
    }

    pub const fn id(&self) -> u32 {
        self.can_id
            & if self.is_extended() {
                CAN_EFF_MASK
            } else {
                CAN_SFF_MASK
            }
    }

    pub fn payload(&self) -> &[u8] {
        &self.data[..(self.len as usize).min(CANFD_MAX_DLEN)]
    }

    /// Validate a frame a socket wants to transmit: identifier
    /// inside its format's mask, no error flag, length inside
    /// the format, FD flags known.
    pub fn validate_tx(&self) -> Result<(), i32> {
        if self.is_error() {
            return Err(errno::EINVAL);
        }
        let mask = if self.is_extended() {
            CAN_EFF_MASK
        } else {
            CAN_SFF_MASK
        };
        if self.can_id & !(mask | CAN_EFF_FLAG | CAN_RTR_FLAG) != 0 {
            return Err(errno::EINVAL);
        }
        if self.is_fd() {
            if self.len as usize > CANFD_MAX_DLEN
                || self.flags & !(CANFD_BRS | CANFD_ESI | CANFD_FDF) != 0
            {
                return Err(errno::EINVAL);
            }
        } else if self.len as usize > CAN_MAX_DLEN || self.flags != 0 {
            return Err(errno::EINVAL);
        }
        Ok(())
    }

    /// Serialise as `struct can_frame` (16 bytes) or
    /// `struct canfd_frame` (72 bytes).
    pub fn pack(&self) -> Vec<u8> {
        if self.is_fd() {
            let mut b = alloc::vec![0u8; CANFD_MTU as usize];
            b[0..4].copy_from_slice(&self.can_id.to_ne_bytes());
            b[4] = self.len;
            b[5] = self.flags;
            b[8..8 + CANFD_MAX_DLEN].copy_from_slice(&self.data);
            b
        } else {
            let mut b = alloc::vec![0u8; CAN_MTU as usize];
            b[0..4].copy_from_slice(&self.can_id.to_ne_bytes());
            b[4] = self.len;
            b[7] = self.len; // len8_dlc mirrors len for classic frames
            b[8..8 + CAN_MAX_DLEN].copy_from_slice(&self.data[..CAN_MAX_DLEN]);
            b
        }
    }

    /// Parse a `struct can_frame` / `struct canfd_frame` from a
    /// socket write. Any other length is refused, as
    /// `can_raw_sendmsg` refuses it.
    pub fn unpack(buf: &[u8]) -> Result<Self, i32> {
        let can_id = u32::from_ne_bytes(
            buf.get(..4)
                .and_then(|b| b.try_into().ok())
                .ok_or(errno::EINVAL)?,
        );
        match buf.len() {
            16 => {
                let len = buf[4];
                if len as usize > CAN_MAX_DLEN {
                    return Err(errno::EINVAL);
                }
                let mut data = [0u8; CANFD_MAX_DLEN];
                data[..CAN_MAX_DLEN].copy_from_slice(&buf[8..16]);
                Ok(Self {
                    can_id,
                    len,
                    flags: 0,
                    data,
                })
            }
            72 => {
                let len = buf[4];
                if len as usize > CANFD_MAX_DLEN {
                    return Err(errno::EINVAL);
                }
                let mut data = [0u8; CANFD_MAX_DLEN];
                data.copy_from_slice(&buf[8..72]);
                Ok(Self {
                    can_id,
                    len,
                    flags: buf[5] | CANFD_FDF,
                    data,
                })
            }
            _ => Err(errno::EINVAL),
        }
    }

    /// Build an error frame for `class` (one or more
    /// [`can_err`] bits) with Linux's detail-byte layout.
    pub fn error(class: u32, detail: [u8; CAN_MAX_DLEN]) -> Option<Self> {
        if class == 0 || class & !can_err::CLASS_MASK != 0 {
            return None;
        }
        let mut data = [0u8; CANFD_MAX_DLEN];
        data[..CAN_MAX_DLEN].copy_from_slice(&detail);
        Some(Self {
            can_id: CAN_ERR_FLAG | class,
            len: CAN_MAX_DLEN as u8,
            flags: 0,
            data,
        })
    }

    pub fn error_class(&self) -> Option<u32> {
        self.is_error().then_some(self.can_id & can_err::CLASS_MASK)
    }
}

/// One receive filter, ABI-shaped like Linux
/// `struct can_filter`. Flag bits participate only when set
/// in the mask, exactly as in `can_rcv_filter`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CanFilter {
    pub can_id: u32,
    pub can_mask: u32,
}

impl CanFilter {
    /// Accept-all filter (mask 0 matches every frame).
    pub const ALL: Self = Self {
        can_id: 0,
        can_mask: 0,
    };

    pub fn matches(&self, frame_id: u32) -> bool {
        let inverted = self.can_id & CAN_INV_FILTER != 0;
        let want = self.can_id & !CAN_INV_FILTER;
        (frame_id & self.can_mask == want & self.can_mask) != inverted
    }
}

/// Per-socket `CAN_RAW` option state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CanSocketOptions {
    pub loopback: bool,
    pub recv_own_msgs: bool,
    pub fd_frames: bool,
    pub join_filters: bool,
    pub err_filter: u32,
}

impl Default for CanSocketOptions {
    fn default() -> Self {
        // Linux defaults: loopback on, the rest off.
        Self {
            loopback: true,
            recv_own_msgs: false,
            fd_frames: false,
            join_filters: false,
            err_filter: 0,
        }
    }
}

/// The device class a CAN controller driver implements.
/// `transmit` queues one frame to the wire (refusing with
/// `-ENOBUFS` when the TX FIFO is full, `-ENETDOWN` while
/// stopped or bus-off); `set_up` is `ndo_open`/`ndo_stop`
/// with the configured nominal (and FD data-phase) bitrates.
pub trait CanDevice: Send + Sync + core::fmt::Debug {
    fn transmit(&self, frame: &CanFrame) -> Result<(), i32>;
    fn set_up(&self, up: bool, bitrate: u32, data_bitrate: u32) -> Result<(), i32>;
    fn state(&self) -> CanState;
    /// Manual bus-off restart (`can_restart`); drivers with
    /// automatic recovery may leave the default.
    fn restart(&self) -> Result<(), i32> {
        Ok(())
    }
}

/// Per-device counters (Linux `can_device_stats` shape).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CanStats {
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub bus_off: u64,
    pub error_passive: u64,
}

/// One registered CAN device, as snapshots report it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanDeviceInfo {
    pub name: String,
    pub ifindex: u32,
    pub fd_capable: bool,
    pub up: bool,
    pub bitrate: u32,
    pub data_bitrate: u32,
    pub state: CanState,
    pub stats: CanStats,
}

struct DeviceEntry {
    name: String,
    ifindex: u32,
    fd_capable: bool,
    device: Arc<dyn CanDevice>,
    up: bool,
    bitrate: u32,
    data_bitrate: u32,
    stats: CanStats,
}

impl DeviceEntry {
    fn info(&self) -> CanDeviceInfo {
        CanDeviceInfo {
            name: self.name.clone(),
            ifindex: self.ifindex,
            fd_capable: self.fd_capable,
            up: self.up,
            bitrate: self.bitrate,
            data_bitrate: self.data_bitrate,
            state: self.device.state(),
            stats: self.stats,
        }
    }
}

/// Default nominal bitrate when nothing configured one: the
/// rate Linux CAN examples and `can-utils` default to, stated
/// here rather than invented per driver. [`set_bitrate`]
/// changes it while the device is down.
pub const DEFAULT_BITRATE: u32 = 500_000;
/// Default FD data-phase bitrate.
pub const DEFAULT_DATA_BITRATE: u32 = 2_000_000;

static DEVICES: IrqSafeSpinLock<Vec<DeviceEntry>> = IrqSafeSpinLock::new(Vec::new());

fn can_send_placeholder(_frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    // A CAN netdev has no Ethernet send path; the stack must
    // never route IP traffic onto it (its link layer is not
    // Ethernet, so `iface::primary` and friends skip it).
    Err(())
}

/// `ndo_open` / `ndo_stop` for every CAN netdev: reach the
/// controller with the configured bitrates and publish
/// carrier to match (Linux CAN: carrier on at open, off at
/// stop and on bus-off).
fn can_open_stop(name: &str, up: bool) -> Result<(), i32> {
    let (device, bitrate, data_bitrate) = {
        let devices = DEVICES.lock();
        let entry = devices
            .iter()
            .find(|e| e.name == name)
            .ok_or(errno::ENODEV)?;
        (entry.device.clone(), entry.bitrate, entry.data_bitrate)
    };
    device.set_up(up, bitrate, data_bitrate)?;
    {
        let mut devices = DEVICES.lock();
        if let Some(entry) = devices.iter_mut().find(|e| e.name == name) {
            entry.up = up;
        }
    }
    crate::iface::set_link_metadata(name, up, None, None);
    Ok(())
}

/// Register a CAN controller as a netdev (`can%d` pattern,
/// `ARPHRD_CAN`, MTU 16 or 72 when FD-capable, down at
/// registration as Linux leaves it). Returns the chosen name
/// and ifindex sockets bind by.
pub fn register_device(
    pattern: &str,
    driver: &'static str,
    fd_capable: bool,
    device: Arc<dyn CanDevice>,
) -> Result<(String, u32), i32> {
    let name = crate::iface::register_with_driver(
        pattern,
        [0u8; 6],
        can_send_placeholder,
        driver,
        None,
        String::new(),
    );
    let Some(snapshot) = crate::iface::lookup(&name) else {
        return Err(errno::ENODEV);
    };
    if crate::iface::set_link_layer(&name, crate::iface::LinkLayer::Can).is_err() {
        crate::iface::unregister(&name);
        return Err(errno::ENODEV);
    }
    crate::iface::set_mtu(&name, if fd_capable { CANFD_MTU } else { CAN_MTU });
    let ifindex = snapshot.ifindex;
    {
        let mut devices = DEVICES.lock();
        devices.retain(|e| e.name != name);
        devices.push(DeviceEntry {
            name: name.clone(),
            ifindex,
            fd_capable,
            device,
            up: false,
            bitrate: DEFAULT_BITRATE,
            data_bitrate: if fd_capable { DEFAULT_DATA_BITRATE } else { 0 },
            stats: CanStats::default(),
        });
    }
    crate::iface::set_ndo_open_stop(&name, can_open_stop);
    Ok((name, ifindex))
}

/// Remove a CAN device (controller unbind). Sockets bound to
/// its ifindex keep their binding and simply stop receiving,
/// as Linux sockets bound to a vanished device do.
pub fn unregister_device(name: &str) -> bool {
    let removed = {
        let mut devices = DEVICES.lock();
        let before = devices.len();
        devices.retain(|e| e.name != name);
        devices.len() != before
    };
    if removed {
        crate::iface::unregister(name);
    }
    removed
}

/// Every registered CAN device.
pub fn devices() -> Vec<CanDeviceInfo> {
    DEVICES.lock().iter().map(DeviceEntry::info).collect()
}

/// One device by ifindex.
pub fn device_info(ifindex: u32) -> Option<CanDeviceInfo> {
    DEVICES
        .lock()
        .iter()
        .find(|e| e.ifindex == ifindex)
        .map(DeviceEntry::info)
}

/// Configure nominal (and FD data-phase) bitrate. Linux
/// refuses this while the device is up (`-EBUSY` from
/// `can_changelink`); a data bitrate on a classic-only
/// device is `-EINVAL`.
pub fn set_bitrate(ifindex: u32, bitrate: u32, data_bitrate: u32) -> Result<(), i32> {
    if bitrate == 0 {
        return Err(errno::EINVAL);
    }
    let mut devices = DEVICES.lock();
    let entry = devices
        .iter_mut()
        .find(|e| e.ifindex == ifindex)
        .ok_or(errno::ENODEV)?;
    if entry.up {
        return Err(errno::EBUSY);
    }
    if data_bitrate != 0 && !entry.fd_capable {
        return Err(errno::EINVAL);
    }
    entry.bitrate = bitrate;
    entry.data_bitrate = data_bitrate;
    Ok(())
}

/// Manual bus-off restart for one device (`can_restart`).
pub fn restart_device(ifindex: u32) -> Result<(), i32> {
    let device = {
        let devices = DEVICES.lock();
        devices
            .iter()
            .find(|e| e.ifindex == ifindex)
            .map(|e| e.device.clone())
            .ok_or(errno::ENODEV)?
    };
    device.restart()
}

/// Publish a controller state transition: carrier follows
/// bus-off, counters record it, and sockets with the class
/// in their error filter receive the error frame. Drivers
/// call this from their interrupt/poll path.
pub fn report_state(ifindex: u32, state: CanState) {
    let (name, up) = {
        let mut devices = DEVICES.lock();
        let Some(entry) = devices.iter_mut().find(|e| e.ifindex == ifindex) else {
            return;
        };
        match state {
            CanState::BusOff => entry.stats.bus_off += 1,
            CanState::ErrorPassive => entry.stats.error_passive += 1,
            _ => {}
        }
        (entry.name.clone(), entry.up)
    };
    if up {
        crate::iface::set_link_metadata(&name, state != CanState::BusOff, None, None);
    }
    let class = match state {
        CanState::BusOff => can_err::BUSOFF,
        CanState::ErrorPassive => can_err::CTRL,
        CanState::ErrorActive => can_err::RESTARTED,
        CanState::Stopped => return,
    };
    deliver_error(ifindex, class, [0; CAN_MAX_DLEN]);
}

// ── Sockets ──────────────────────────────────────────────────────

struct SockInner {
    bound_ifindex: u32,
    options: CanSocketOptions,
    filters: Vec<CanFilter>,
    queue: VecDeque<(CanFrame, u32)>,
    rmem: usize,
    rcvbuf: usize,
    released: bool,
}

/// A `PF_CAN`/`CAN_RAW` socket (`struct can_sock` +
/// `struct raw_sock` in Linux).
pub struct CanSock {
    id: u64,
    net_ns_id: u64,
    inner: IrqSafeSpinLock<SockInner>,
    readiness: Readiness,
}

impl core::fmt::Debug for CanSock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CanSock")
            .field("id", &self.id)
            .field("net_ns_id", &self.net_ns_id)
            .finish_non_exhaustive()
    }
}

static NEXT_SOCK_ID: AtomicU64 = AtomicU64::new(1);
static SOCKS: IrqSafeSpinLock<Vec<Weak<CanSock>>> = IrqSafeSpinLock::new(Vec::new());

fn live_socks() -> Vec<Arc<CanSock>> {
    let mut socks = SOCKS.lock();
    socks.retain(|w| w.strong_count() != 0);
    socks.iter().filter_map(Weak::upgrade).collect()
}

impl CanSock {
    /// `can_create` + `raw_create` past the syscall layer's
    /// checks: unbound, loopback on, one accept-all filter.
    pub fn create(net_ns_id: u64, rcvbuf: usize) -> Arc<Self> {
        let sock = Arc::new(Self {
            id: NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed),
            net_ns_id,
            inner: IrqSafeSpinLock::new(SockInner {
                bound_ifindex: 0,
                options: CanSocketOptions::default(),
                filters: alloc::vec![CanFilter::ALL],
                queue: VecDeque::new(),
                rmem: 0,
                rcvbuf,
                released: false,
            }),
            readiness: Readiness::new(POLL_OUT),
        });
        SOCKS.lock().push(Arc::downgrade(&sock));
        sock
    }

    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    pub fn poll_mask(&self) -> u32 {
        let inner = self.inner.lock();
        let mut mask = POLL_OUT;
        if !inner.queue.is_empty() {
            mask |= POLL_IN;
        }
        mask
    }

    /// Bytes queued for receive (`SIOCINQ` shape).
    pub fn inq(&self) -> usize {
        self.inner
            .lock()
            .queue
            .front()
            .map_or(0, |(frame, _)| frame.pack().len())
    }

    pub fn bound_ifindex(&self) -> u32 {
        self.inner.lock().bound_ifindex
    }

    pub fn options(&self) -> CanSocketOptions {
        self.inner.lock().options
    }

    pub fn filters(&self) -> Vec<CanFilter> {
        self.inner.lock().filters.clone()
    }

    /// `raw_bind`: bind to one device by ifindex, or to all
    /// devices with 0. A nonzero ifindex must name a CAN
    /// device in this socket's namespace.
    pub fn bind(&self, ifindex: u32) -> Result<(), i32> {
        if ifindex != 0 && (self.net_ns_id != 0 || device_info(ifindex).is_none()) {
            return Err(errno::ENODEV);
        }
        self.inner.lock().bound_ifindex = ifindex;
        Ok(())
    }

    /// Capabilities options are validated against: the bound
    /// device's, or permissive while unbound (Linux checks
    /// the device at send time then).
    fn caps(&self) -> (bool, bool) {
        let bound = self.bound_ifindex();
        if bound == 0 {
            (true, true)
        } else {
            device_info(bound).map_or((false, false), |info| (info.fd_capable, true))
        }
    }

    /// Apply one boolean `CAN_RAW_*` option.
    pub fn set_bool_option(&self, option: u32, value: bool) -> Result<(), i32> {
        let (fd_capable, _) = self.caps();
        let mut inner = self.inner.lock();
        let mut next = inner.options;
        match option {
            CAN_RAW_LOOPBACK => next.loopback = value,
            CAN_RAW_RECV_OWN_MSGS => next.recv_own_msgs = value,
            CAN_RAW_FD_FRAMES => {
                if value && !fd_capable {
                    return Err(errno::EINVAL);
                }
                next.fd_frames = value;
            }
            CAN_RAW_JOIN_FILTERS => next.join_filters = value,
            _ => return Err(errno::ENOPROTOOPT),
        }
        if next.recv_own_msgs && !next.loopback {
            return Err(errno::EINVAL);
        }
        inner.options = next;
        Ok(())
    }

    pub fn set_err_filter(&self, mask: u32) -> Result<(), i32> {
        let (_, error_frames) = self.caps();
        if mask != 0 && !error_frames {
            return Err(errno::EINVAL);
        }
        self.inner.lock().options.err_filter = mask & can_err::CLASS_MASK;
        Ok(())
    }

    /// Install the receive filter set from `struct can_filter`
    /// bytes (8 bytes each). An empty set receives nothing,
    /// as in Linux.
    pub fn set_filters(&self, bytes: &[u8]) -> Result<(), i32> {
        if bytes.len() % 8 != 0 {
            return Err(errno::EINVAL);
        }
        let mut filters = Vec::with_capacity(bytes.len() / 8);
        for chunk in bytes.chunks_exact(8) {
            filters.push(CanFilter {
                can_id: u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                can_mask: u32::from_ne_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            });
        }
        self.inner.lock().filters = filters;
        Ok(())
    }

    /// `raw_sendmsg`: transmit one frame to `addr_ifindex`
    /// (the sendmsg address) or the bound device. On success
    /// the frame loops back to local sockets per their
    /// loopback options, as `can_send`'s loopback does.
    pub fn send(&self, buf: &[u8], addr_ifindex: Option<u32>) -> Result<usize, i32> {
        let frame = CanFrame::unpack(buf)?;
        frame.validate_tx()?;
        let (bound, options) = {
            let inner = self.inner.lock();
            (inner.bound_ifindex, inner.options)
        };
        let ifindex = addr_ifindex.filter(|i| *i != 0).unwrap_or(bound);
        if ifindex == 0 || self.net_ns_id != 0 {
            return Err(errno::ENXIO);
        }
        if frame.is_fd() && !options.fd_frames {
            return Err(errno::EINVAL);
        }
        let (device, fd_capable, up) = {
            let devices = DEVICES.lock();
            let entry = devices
                .iter()
                .find(|e| e.ifindex == ifindex)
                .ok_or(errno::ENXIO)?;
            (entry.device.clone(), entry.fd_capable, entry.up)
        };
        if frame.is_fd() && !fd_capable {
            return Err(errno::EMSGSIZE);
        }
        if !up {
            return Err(errno::ENETDOWN);
        }
        match device.transmit(&frame) {
            Ok(()) => {
                {
                    let mut devices = DEVICES.lock();
                    if let Some(entry) = devices.iter_mut().find(|e| e.ifindex == ifindex) {
                        entry.stats.tx_frames += 1;
                        entry.stats.tx_bytes += frame.len as u64;
                    }
                }
                deliver_rx(ifindex, &frame, Some(self.id));
                Ok(buf.len())
            }
            Err(e) => {
                let mut devices = DEVICES.lock();
                if let Some(entry) = devices.iter_mut().find(|e| e.ifindex == ifindex) {
                    entry.stats.tx_errors += 1;
                }
                Err(e)
            }
        }
    }

    /// Dequeue one received frame: `(copied, full_len,
    /// ifindex)`. `peek` leaves it queued.
    pub fn recv(&self, buf: &mut [u8], peek: bool) -> Result<(usize, usize, u32), i32> {
        let (frame, ifindex) = {
            let mut inner = self.inner.lock();
            let Some((frame, ifindex)) = inner.queue.front().copied() else {
                return Err(errno::EAGAIN);
            };
            if !peek {
                inner.queue.pop_front();
                inner.rmem = inner
                    .rmem
                    .saturating_sub(frame.pack().len() + crate::raw_sock::SKB_TRUESIZE_OVERHEAD);
                if inner.queue.is_empty() {
                    self.readiness.set(0, POLL_IN);
                }
            }
            (frame, ifindex)
        };
        let packed = frame.pack();
        let copied = packed.len().min(buf.len());
        buf[..copied].copy_from_slice(&packed[..copied]);
        Ok((copied, packed.len(), ifindex))
    }

    /// Queue one frame if this socket's binding, filters and
    /// loopback options admit it. `origin` is the sending
    /// socket's id for locally transmitted frames, `None`
    /// for wire reception.
    fn offer(&self, ifindex: u32, frame: &CanFrame, origin: Option<u64>) {
        if self.net_ns_id != 0 {
            return;
        }
        let mut inner = self.inner.lock();
        if inner.released {
            return;
        }
        if inner.bound_ifindex != 0 && inner.bound_ifindex != ifindex {
            return;
        }
        if frame.is_error() {
            let class = frame.error_class().unwrap_or(0);
            if inner.options.err_filter & class == 0 {
                return;
            }
        } else {
            match origin {
                Some(id) if id == self.id => {
                    if !inner.options.loopback || !inner.options.recv_own_msgs {
                        return;
                    }
                }
                Some(_) => {
                    if !inner.options.loopback {
                        return;
                    }
                }
                None => {}
            }
            // FD frames reach only sockets that opted in.
            if frame.is_fd() && !inner.options.fd_frames {
                return;
            }
            let matched = if inner.options.join_filters {
                !inner.filters.is_empty() && inner.filters.iter().all(|f| f.matches(frame.can_id))
            } else {
                inner.filters.iter().any(|f| f.matches(frame.can_id))
            };
            if !matched {
                return;
            }
        }
        let charge = frame.pack().len() + crate::raw_sock::SKB_TRUESIZE_OVERHEAD;
        if inner.rmem + charge > inner.rcvbuf {
            return;
        }
        inner.rmem += charge;
        inner.queue.push_back((*frame, ifindex));
        drop(inner);
        self.readiness.set(POLL_IN, 0);
    }

    /// `raw_release`: leave the fan-out set.
    pub fn release(&self) {
        {
            let mut inner = self.inner.lock();
            inner.released = true;
            inner.queue.clear();
            inner.rmem = 0;
        }
        self.readiness.set(0, POLL_IN);
        SOCKS
            .lock()
            .retain(|w| w.upgrade().is_some_and(|sock| !core::ptr::eq(&*sock, self)));
    }

    pub fn set_rcvbuf(&self, rcvbuf: usize) {
        self.inner.lock().rcvbuf = rcvbuf;
    }
}

/// A frame arrived from the wire (or looped back from a local
/// transmit, `origin` set): count it and fan out to sockets.
pub fn deliver_rx(ifindex: u32, frame: &CanFrame, origin: Option<u64>) {
    if origin.is_none() {
        let mut devices = DEVICES.lock();
        if let Some(entry) = devices.iter_mut().find(|e| e.ifindex == ifindex) {
            entry.stats.rx_frames += 1;
            entry.stats.rx_bytes += frame.len as u64;
        }
    }
    for sock in live_socks() {
        sock.offer(ifindex, frame, origin);
    }
}

/// A controller error event: sockets whose error filter
/// admits the class receive the error frame.
pub fn deliver_error(ifindex: u32, class: u32, detail: [u8; CAN_MAX_DLEN]) {
    if let Some(frame) = CanFrame::error(class, detail) {
        for sock in live_socks() {
            sock.offer(ifindex, &frame, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc as StdArc;

    #[derive(Debug, Default)]
    struct FakeDevice {
        sent: IrqSafeSpinLock<Vec<CanFrame>>,
        up: IrqSafeSpinLock<bool>,
    }

    impl CanDevice for FakeDevice {
        fn transmit(&self, frame: &CanFrame) -> Result<(), i32> {
            if !*self.up.lock() {
                return Err(errno::ENETDOWN);
            }
            self.sent.lock().push(*frame);
            Ok(())
        }
        fn set_up(&self, up: bool, _bitrate: u32, _data: u32) -> Result<(), i32> {
            *self.up.lock() = up;
            Ok(())
        }
        fn state(&self) -> CanState {
            if *self.up.lock() {
                CanState::ErrorActive
            } else {
                CanState::Stopped
            }
        }
    }

    fn classic(id: u32, data: &[u8]) -> Vec<u8> {
        let mut frame = CanFrame {
            can_id: id,
            len: data.len() as u8,
            flags: 0,
            data: [0; CANFD_MAX_DLEN],
        };
        frame.data[..data.len()].copy_from_slice(data);
        frame.pack()
    }

    #[test]
    fn framework_socket_and_loopback() {
        let device = StdArc::new(FakeDevice::default());
        let (name, ifindex) =
            register_device("can%d", "fake_can", true, device.clone()).expect("register");
        let info = device_info(ifindex).expect("info");
        assert!(info.fd_capable && !info.up);
        assert_eq!(
            crate::iface::lookup(&name).map(|s| s.hatype()),
            Some(ARPHRD_CAN)
        );
        assert_eq!(crate::iface::lookup(&name).map(|s| s.mtu), Some(CANFD_MTU));

        let tx = CanSock::create(0, 1 << 20);
        let rx = CanSock::create(0, 1 << 20);
        tx.bind(ifindex).expect("bind tx");
        rx.bind(ifindex).expect("bind rx");
        // Down device refuses transmit.
        assert_eq!(tx.send(&classic(0x123, &[1]), None), Err(errno::ENETDOWN));
        // Bring the netdev up through the registry: ndo_open
        // reaches the controller.
        assert!(crate::iface::set_link_state(&name, true));
        assert!(*device.up.lock());
        assert!(device_info(ifindex).expect("info").up);

        // Loopback: the other socket receives, the sender does
        // not (recv-own off by default).
        tx.send(&classic(0x123, &[1, 2, 3]), None).expect("send");
        let mut buf = [0u8; 72];
        let (n, full, from) = rx.recv(&mut buf, false).expect("rx recv");
        assert_eq!((n, full, from), (16, 16, ifindex));
        assert_eq!(CanFrame::unpack(&buf[..n]).expect("frame").id(), 0x123);
        assert_eq!(tx.recv(&mut buf, false), Err(errno::EAGAIN));

        // Recv-own on: the sender now sees its own frame.
        tx.set_bool_option(CAN_RAW_RECV_OWN_MSGS, true)
            .expect("recv own");
        tx.send(&classic(0x124, &[4]), None).expect("send2");
        assert!(tx.recv(&mut buf, false).is_ok());
        assert!(rx.recv(&mut buf, false).is_ok());

        // Filters: rx accepts only 0x200 now.
        let mut filter = Vec::new();
        filter.extend_from_slice(&0x200u32.to_ne_bytes());
        filter.extend_from_slice(&CAN_SFF_MASK.to_ne_bytes());
        rx.set_filters(&filter).expect("filters");
        tx.send(&classic(0x123, &[1]), None).expect("send3");
        assert_eq!(rx.recv(&mut buf, false), Err(errno::EAGAIN));
        assert!(tx.recv(&mut buf, false).is_ok());
        // Wire reception honours the same filter.
        let wire = CanFrame::unpack(&classic(0x200, &[9])).expect("wire");
        deliver_rx(ifindex, &wire, None);
        assert!(rx.recv(&mut buf, false).is_ok());

        // Error frames need the error filter.
        deliver_error(ifindex, can_err::BUSOFF, [0; 8]);
        assert_eq!(rx.recv(&mut buf, false), Err(errno::EAGAIN));
        rx.set_err_filter(can_err::BUSOFF).expect("err filter");
        report_state(ifindex, CanState::BusOff);
        let (n, _, _) = rx.recv(&mut buf, false).expect("err frame");
        assert_eq!(
            CanFrame::unpack(&buf[..n]).expect("frame").error_class(),
            Some(can_err::BUSOFF)
        );
        assert_eq!(device_info(ifindex).expect("info").stats.bus_off, 1);

        // FD frames need the socket option, then flow.
        let mut fd = CanFrame {
            can_id: 0x42,
            len: 20,
            flags: CANFD_FDF | CANFD_BRS,
            data: [0x5a; CANFD_MAX_DLEN],
        };
        fd.data[20..].fill(0);
        assert_eq!(tx.send(&fd.pack(), None), Err(errno::EINVAL));
        tx.set_bool_option(CAN_RAW_FD_FRAMES, true).expect("fd on");
        rx.set_bool_option(CAN_RAW_FD_FRAMES, true).expect("fd rx");
        rx.set_filters(&[0u8; 8]).expect("accept all");
        tx.send(&fd.pack(), None).expect("fd send");
        let (n, full, _) = rx.recv(&mut buf, false).expect("fd recv");
        assert_eq!((n, full), (72, 72));

        // Bitrate changes refuse while up, apply while down.
        assert_eq!(set_bitrate(ifindex, 250_000, 1_000_000), Err(errno::EBUSY));
        assert!(crate::iface::set_link_state(&name, false));
        set_bitrate(ifindex, 250_000, 1_000_000).expect("bitrate");
        assert_eq!(device_info(ifindex).expect("info").bitrate, 250_000);

        tx.release();
        rx.release();
        assert!(unregister_device(&name));
    }
}
