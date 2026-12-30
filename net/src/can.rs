// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/uapi/linux/can.h, include/uapi/linux/can/raw.h,
//   include/uapi/linux/can/bcm.h, include/uapi/linux/can/isotp.h,
//   include/uapi/linux/can/j1939.h (GPL-2.0-or-later with
//   Linux-syscall-note): frame layouts, sockaddr_can, and the
//   CAN_RAW / BCM / ISO-TP / J1939 option numbering.
// - net/can/af_can.c, net/can/raw.c, net/can/bcm.c,
//   net/can/isotp.c, net/can/j1939/ (GPL-2.0-or-later):
//   PF_CAN protocol selection, bind/connect, filter, loopback,
//   error-frame, broadcast-manager, ISO 15765-2 transport and
//   SAE J1939 (addressing, TP/ETP) delivery semantics.
// - drivers/net/can/dev.c (GPL-2.0-or-later): the CAN netdev
//   model (ARPHRD_CAN, MTU 16/72, carrier follows bus state).
// Modified for NARF. Attribution updated 2026-12-20.
// Linux kernel credits: see LICENSES.md.

//! CAN bus framework + the whole `PF_CAN` socket surface:
//! `CAN_RAW`, `CAN_BCM`, `CAN_ISOTP` and `CAN_J1939` (the
//! protocols Linux registers; `CAN_TP16`/`CAN_TP20`/`CAN_MCNET`
//! are reserved numbers with no registered protocol, so
//! `can_create` refuses them `-EPROTONOSUPPORT`).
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
//! error events through `deliver_error`.

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::{TcbChunks, TcbMap, TcbQueue};

use narf_lib::byte_queue::ByteQueue;
use narf_lib::readiness::Readiness;
use narf_lib::sync::{lock_with_spare, with_shared_alloc, IrqSafeSpinLock};

use narf_scheduler::narf_time::hrtimer::{
    hrtimer_start_range_ns, ClockId, HrTimer, HrtimerMode, HrtimerRestart,
};

use crate::iface::DevUid;
use crate::netdev_notifier as nn;

/// `AF_CAN` / `PF_CAN` (include/linux/socket.h).
pub const AF_CAN: u16 = 29;
/// `CAN_RAW`, the raw protocol `socket(PF_CAN, SOCK_RAW, CAN_RAW)`.
pub const CAN_RAW: u32 = 1;
/// `CAN_BCM`, the broadcast manager (`SOCK_DGRAM`).
pub const CAN_BCM: u32 = 2;
/// Reserved protocol numbers with no registered Linux
/// protocol; `can_create` refuses them `-EPROTONOSUPPORT`.
pub const CAN_TP16: u32 = 3;
pub const CAN_TP20: u32 = 4;
pub const CAN_MCNET: u32 = 5;
/// `CAN_ISOTP`, ISO 15765-2 transport (`SOCK_DGRAM`).
pub const CAN_ISOTP: u32 = 6;
/// `CAN_J1939`, SAE J1939 (`SOCK_DGRAM`).
pub const CAN_J1939: u32 = 7;
/// `CAN_NPROTO`: protocol numbers at or above this are
/// `-EINVAL` in `can_create`.
pub const CAN_NPROTO: u32 = 8;
/// `SOL_CAN_BASE` (include/uapi/asm-generic/socket.h); each
/// protocol's option level is `SOL_CAN_BASE + protocol`.
pub const SOL_CAN_BASE: u32 = 100;
/// `SOL_CAN_RAW` (include/uapi/linux/can/raw.h).
pub const SOL_CAN_RAW: u32 = SOL_CAN_BASE + CAN_RAW;
/// `SOL_CAN_BCM`.
pub const SOL_CAN_BCM: u32 = SOL_CAN_BASE + CAN_BCM;
/// `SOL_CAN_ISOTP`.
pub const SOL_CAN_ISOTP: u32 = SOL_CAN_BASE + CAN_ISOTP;
/// `SOL_CAN_J1939`.
pub const SOL_CAN_J1939: u32 = SOL_CAN_BASE + CAN_J1939;
/// `NO_CAN_ID`: an unset ISO-TP rx/tx identifier.
pub const NO_CAN_ID: u32 = 0xffff_ffff;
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
    pub const EPERM: i32 = 1;
    pub const EACCES: i32 = 13;
    pub const ECOMM: i32 = 70;
    pub const EPROTO: i32 = 71;
    pub const EBADMSG: i32 = 74;
    pub const EILSEQ: i32 = 84;
    pub const EADDRINUSE: i32 = 98;
    pub const EADDRNOTAVAIL: i32 = 99;
    pub const ENETUNREACH: i32 = 101;
    pub const EISCONN: i32 = 106;
    pub const ENOTCONN: i32 = 107;
    pub const ETIMEDOUT: i32 = 110;
    pub const ECONNREFUSED: i32 = 111;
    pub const EHOSTUNREACH: i32 = 113;
    pub const EALREADY: i32 = 114;
    pub const EDESTADDRREQ: i32 = 89;
    pub const ENOTRECOVERABLE: i32 = 131;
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
    name: narf_lib::tcb_arena::TcbString,
    dev: DevUid,
    /// The device's number in the initial network namespace, where the sockets
    /// are. `None` while it is in another one.
    ifindex: Option<u32>,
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
            name: String::from(self.name.as_str()),
            ifindex: self.ifindex.unwrap_or(0),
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

static DEVICES: IrqSafeSpinLock<TcbVec<DeviceEntry>> = IrqSafeSpinLock::new(TcbVec::new());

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
    narf_memory::debug_assert_shared(&*device);
    let _stack = crate::crossing::into_stack();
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
        let mut devices = lock_with_spare(|| DEVICES.lock(), 1);
        devices.retain(|e| e.name != name);
        devices.push(DeviceEntry {
            name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
            dev: snapshot.uid,
            ifindex: Some(ifindex),
            fd_capable,
            device,
            up: false,
            bitrate: DEFAULT_BITRATE,
            data_bitrate: if fd_capable { DEFAULT_DATA_BITRATE } else { 0 },
            stats: CanStats::default(),
        });
    }
    crate::iface::set_ndo_open_stop(&name, can_open_stop);
    ensure_notifier();
    Ok((name, ifindex))
}

/// What the protocols do when a device is taken down or
/// leaves (`raw_notify`, `bcm_notify`, `isotp_notify`,
/// `j1939_netdev_notify`), by its end or a move to another
/// network namespace, and when one arrives by a move.
fn can_netdev_event(event: u32, info: &nn::NetdevNotifierInfo<'_>) -> i32 {
    let dev = info.dev;
    if dev.hatype() != ARPHRD_CAN || dev.net_ns_id != 0 {
        return nn::NOTIFY_DONE;
    }
    if event == nn::NETDEV_DOWN {
        // `j1939_ecu_unmap_all`.
        J1939_CLAIMS.lock().retain(|c| c.ifindex != dev.ifindex);
        for sock in live_socks() {
            sock.device_down(dev.ifindex);
        }
        return nn::NOTIFY_DONE;
    }
    let number = match event {
        nn::NETDEV_REGISTER => Some(dev.ifindex),
        nn::NETDEV_UNREGISTER => None,
        _ => return nn::NOTIFY_DONE,
    };
    if let Some(entry) = DEVICES.lock().iter_mut().find(|e| e.dev == dev.uid) {
        entry.ifindex = number;
    }
    if number.is_none() {
        J1939_CLAIMS.lock().retain(|c| c.ifindex != dev.ifindex);
        for sock in live_socks() {
            sock.device_gone(dev.ifindex);
        }
    }
    nn::NOTIFY_DONE
}

/// `register_netdevice_notifier(&canraw_notifier)` and the
/// other protocols', with the first device.
fn ensure_notifier() {
    static NOTIFIER: nn::NotifierBlock = nn::NotifierBlock {
        notifier_call: can_netdev_event,
        priority: 0,
    };
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        let _ = nn::register_netdevice_notifier(&NOTIFIER);
    }
}

/// Remove a CAN device (controller unbind).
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
    narf_lib::sync::snapshot_pre_reserved(
        || DEVICES.lock(),
        |devices| devices.len(),
        |devices, infos| infos.extend(devices.iter().map(DeviceEntry::info)),
    )
}

/// One device by its number in the initial network namespace.
pub fn device_info(ifindex: u32) -> Option<CanDeviceInfo> {
    DEVICES
        .lock()
        .iter()
        .find(|e| e.ifindex == Some(ifindex))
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
        .find(|e| e.ifindex == Some(ifindex))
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
            .find(|e| e.ifindex == Some(ifindex))
            .map(|e| e.device.clone())
            .ok_or(errno::ENODEV)?
    };
    device.restart()
}

/// Publish a controller state transition: carrier follows
/// bus-off, counters record it, and sockets with the class
/// in their error filter receive the error frame. Drivers
/// call this from their interrupt/poll path.
pub fn report_state(dev: DevUid, state: CanState) {
    let _stack = crate::crossing::into_stack();
    let (name, up, ifindex) = {
        let mut devices = DEVICES.lock();
        let Some(entry) = devices.iter_mut().find(|e| e.dev == dev) else {
            return;
        };
        match state {
            CanState::BusOff => entry.stats.bus_off += 1,
            CanState::ErrorPassive => entry.stats.error_passive += 1,
            _ => {}
        }
        (String::from(entry.name.as_str()), entry.up, entry.ifindex)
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
    let Some(ifindex) = ifindex else {
        return;
    };
    deliver_error(ifindex, class, [0; CAN_MAX_DLEN]);
}

// ── Protocol addresses and option state ──────────────────────────

/// The `sockaddr_can` union, decoded: `tp.rx_id`/`tp.tx_id`
/// for ISO-TP, `j1939.name`/`j1939.pgn`/`j1939.addr` for
/// J1939, and the interface index every protocol carries.
/// The syscall layer owns the wire layout; this is the
/// decoded form the protocols work in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CanAddr {
    pub ifindex: u32,
    pub rx_id: u32,
    pub tx_id: u32,
    pub name: u64,
    pub pgn: u32,
    pub addr: u8,
}

impl Default for CanAddr {
    fn default() -> Self {
        Self {
            ifindex: 0,
            rx_id: NO_CAN_ID,
            tx_id: NO_CAN_ID,
            name: j1939::NO_NAME,
            pgn: j1939::NO_PGN,
            addr: j1939::NO_ADDR,
        }
    }
}

/// One queued receive message: the payload a `recvmsg`
/// returns plus the address it reports. For `CAN_RAW` the
/// payload is the packed `can_frame`/`canfd_frame`; for BCM
/// a `bcm_msg_head` plus frames; for ISO-TP/J1939 the
/// reassembled transport payload.
#[derive(Clone, Debug)]
struct CanMessage {
    data: Arc<CanData>,
    addr: CanAddr,
}

/// The bytes of a [`CanMessage`]. A reader has a reference to
/// them, and copies them with the socket's lock free.
#[derive(Debug)]
enum CanData {
    Piece(Vec<u8>),
    /// What a J1939 transfer brought frame by frame, which can
    /// be megabytes.
    Blocks(ByteQueue),
}

impl CanData {
    fn piece(data: Vec<u8>) -> Arc<Self> {
        Arc::new(Self::Piece(data))
    }

    fn len(&self) -> usize {
        match self {
            Self::Piece(data) => data.len(),
            Self::Blocks(data) => data.len(),
        }
    }

    /// The first of the bytes, up to the end of the memory
    /// that they are in.
    fn first_part(&self) -> &[u8] {
        match self {
            Self::Piece(data) => data,
            Self::Blocks(data) => data.slices(0, data.len()).next().unwrap_or_default(),
        }
    }

    /// Copies as much as `dst` has room for, and returns how
    /// much that was.
    fn copy_to(&self, dst: &mut [u8]) -> usize {
        match self {
            Self::Piece(data) => {
                let n = data.len().min(dst.len());
                dst[..n].copy_from_slice(&data[..n]);
                n
            }
            Self::Blocks(data) => data.copy_to(0, dst),
        }
    }
}

/// BCM opcodes and flags (include/uapi/linux/can/bcm.h).
pub mod bcm {
    pub const TX_SETUP: u32 = 1;
    pub const TX_DELETE: u32 = 2;
    pub const TX_READ: u32 = 3;
    pub const TX_SEND: u32 = 4;
    pub const RX_SETUP: u32 = 5;
    pub const RX_DELETE: u32 = 6;
    pub const RX_READ: u32 = 7;
    pub const TX_STATUS: u32 = 8;
    pub const TX_EXPIRED: u32 = 9;
    pub const RX_STATUS: u32 = 10;
    pub const RX_TIMEOUT: u32 = 11;
    pub const RX_CHANGED: u32 = 12;

    pub const SETTIMER: u32 = 0x0001;
    pub const STARTTIMER: u32 = 0x0002;
    pub const TX_COUNTEVT: u32 = 0x0004;
    pub const TX_ANNOUNCE: u32 = 0x0008;
    pub const TX_CP_CAN_ID: u32 = 0x0010;
    pub const RX_FILTER_ID: u32 = 0x0020;
    pub const RX_CHECK_DLC: u32 = 0x0040;
    pub const RX_NO_AUTOTIMER: u32 = 0x0080;
    pub const RX_ANNOUNCE_RESUME: u32 = 0x0100;
    pub const TX_RESET_MULTI_IDX: u32 = 0x0200;
    pub const RX_RTR_FRAME: u32 = 0x0400;
    pub const CAN_FD_FRAME: u32 = 0x0800;

    /// `sizeof(struct bcm_msg_head)` on the 64-bit ABIs NARF
    /// runs: three `__u32`, padding, two `bcm_timeval`
    /// (two `long` each), `can_id`, `nframes`.
    pub const MSG_HEAD_LEN: usize = 56;
}

/// ISO-TP option numbers and flags
/// (include/uapi/linux/can/isotp.h).
pub mod isotp {
    pub const OPTS: u32 = 1;
    pub const RECV_FC: u32 = 2;
    pub const TX_STMIN: u32 = 3;
    pub const RX_STMIN: u32 = 4;
    pub const LL_OPTS: u32 = 5;

    pub const LISTEN_MODE: u32 = 0x0001;
    pub const EXTEND_ADDR: u32 = 0x0002;
    pub const TX_PADDING: u32 = 0x0004;
    pub const RX_PADDING: u32 = 0x0008;
    pub const CHK_PAD_LEN: u32 = 0x0010;
    pub const CHK_PAD_DATA: u32 = 0x0020;
    pub const HALF_DUPLEX: u32 = 0x0040;
    pub const FORCE_TXSTMIN: u32 = 0x0080;
    pub const FORCE_RXSTMIN: u32 = 0x0100;
    pub const RX_EXT_ADDR: u32 = 0x0200;
    pub const WAIT_TX_DONE: u32 = 0x0400;
    pub const SF_BROADCAST: u32 = 0x0800;
    pub const CF_BROADCAST: u32 = 0x1000;
    pub const DYN_FC_PARMS: u32 = 0x2000;

    /// `CAN_ISOTP_FRAME_TXTIME_ZERO`: the `frame_txtime` that
    /// means none; 0 leaves it as it is.
    pub const FRAME_TXTIME_ZERO: u32 = 0xffff_ffff;
}

/// `struct can_isotp_options`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IsotpOptions {
    pub flags: u32,
    pub frame_txtime: u32,
    pub ext_address: u8,
    pub txpad_content: u8,
    pub rxpad_content: u8,
    pub rx_ext_address: u8,
}

impl Default for IsotpOptions {
    fn default() -> Self {
        Self {
            flags: 0,
            frame_txtime: ISOTP_FRAME_TXTIME_NS,
            ext_address: 0,
            txpad_content: 0xcc,
            rxpad_content: 0xcc,
            rx_ext_address: 0,
        }
    }
}

/// `struct can_isotp_fc_options`: the flow-control frame
/// this socket sends as a receiver.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct IsotpFcOptions {
    pub bs: u8,
    pub stmin: u8,
    pub wftmax: u8,
}

/// `struct can_isotp_ll_options`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IsotpLlOptions {
    pub mtu: u8,
    pub tx_dl: u8,
    pub tx_flags: u8,
}

impl Default for IsotpLlOptions {
    fn default() -> Self {
        Self {
            mtu: CAN_MTU as u8,
            tx_dl: CAN_MAX_DLEN as u8,
            tx_flags: 0,
        }
    }
}

/// J1939 constants and option numbers
/// (include/uapi/linux/can/j1939.h).
pub mod j1939 {
    pub const NO_NAME: u64 = 0;
    pub const NO_ADDR: u8 = 0xff;
    pub const IDLE_ADDR: u8 = 0xfe;
    pub const NO_PGN: u32 = 0x4_0000;
    pub const PGN_MAX: u32 = 0x3_ffff;
    pub const PGN_PDU1_MAX: u32 = 0x3_ef00;
    pub const PGN_REQUEST: u32 = 0x0_ea00;
    pub const PGN_ADDRESS_CLAIMED: u32 = 0x0_ee00;
    pub const PGN_ADDRESS_COMMANDED: u32 = 0x0_fed8;
    pub const PGN_TP_CM: u32 = 0x0_ec00;
    pub const PGN_TP_DT: u32 = 0x0_eb00;
    pub const PGN_ETP_CM: u32 = 0x0_c800;
    pub const PGN_ETP_DT: u32 = 0x0_c700;
    /// Default send priority (`J1939_PRIO_DEFAULT` is not a
    /// UAPI constant; Linux's socket default is 6).
    pub const PRIO_DEFAULT: u8 = 6;
    pub const PRIO_MAX: u8 = 7;

    pub const SO_FILTER: u32 = 1;
    pub const SO_PROMISC: u32 = 2;
    pub const SO_SEND_PRIO: u32 = 3;
    pub const SO_ERRQUEUE: u32 = 4;
    /// `sizeof(struct j1939_filter)`.
    pub const FILTER_LEN: usize = 32;
}

/// `struct j1939_filter`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct J1939Filter {
    pub name: u64,
    pub name_mask: u64,
    pub pgn: u32,
    pub pgn_mask: u32,
    pub addr: u8,
    pub addr_mask: u8,
}

/// Monotonic nanoseconds, the clock every protocol timer
/// here runs on.
pub fn monotonic_ns() -> u64 {
    narf_scheduler::narf_time::monotonic_ns()
}

fn now_ns() -> u64 {
    monotonic_ns()
}

/// The socket that sent a frame (`can_skb_prv` and the uid of
/// `can_set_skb_uid`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Origin {
    /// [`CanSock::id`].
    sock: u64,
    /// By which the socket knows the frame's echo, 0 when it
    /// does not wait for it.
    uid: u32,
}

impl From<u64> for Origin {
    fn from(sock: u64) -> Self {
        Self { sock, uid: 0 }
    }
}

/// A frame a protocol state machine wants on the wire:
/// `(ifindex, frame, origin)`. State machines
/// collect these under their socket lock and the caller
/// transmits them after dropping it, so a local peer's
/// response (ISO-TP flow control, a J1939 CTS) never
/// re-enters a held lock.
type TxAction = (u32, CanFrame, Option<Origin>);

/// Transmit one frame to a device and loop it back to local
/// sockets, as `can_send` does. The shared tail of every
/// protocol's send path.
fn transmit_frame(ifindex: u32, frame: &CanFrame, origin: Option<Origin>) -> Result<(), i32> {
    frame.validate_tx()?;
    let (device, fd_capable, up) = {
        let devices = DEVICES.lock();
        let entry = devices
            .iter()
            .find(|e| e.ifindex == Some(ifindex))
            .ok_or(errno::ENXIO)?;
        (entry.device.clone(), entry.fd_capable, entry.up)
    };
    if frame.is_fd() && !fd_capable {
        return Err(errno::EMSGSIZE);
    }
    if !up {
        return Err(errno::ENETDOWN);
    }
    match device.transmit(frame) {
        Ok(()) => {
            {
                let mut devices = DEVICES.lock();
                if let Some(entry) = devices.iter_mut().find(|e| e.ifindex == Some(ifindex)) {
                    entry.stats.tx_frames += 1;
                    entry.stats.tx_bytes += frame.len as u64;
                }
            }
            fan_out(ifindex, frame, origin);
            Ok(())
        }
        Err(e) => {
            let mut devices = DEVICES.lock();
            // One that finds no room is tried again, or its sender hears of it.
            let entry = devices.iter_mut().find(|e| e.ifindex == Some(ifindex));
            if let Some(entry) = entry.filter(|_| e != errno::ENOBUFS) {
                entry.stats.tx_errors += 1;
            }
            Err(e)
        }
    }
}

static PENDING_TX: IrqSafeSpinLock<TcbQueue<TxAction>> = IrqSafeSpinLock::new(TcbQueue::new());
static TX_DRAINING: AtomicBool = AtomicBool::new(false);

/// How long the frames of an interface wait for room in its
/// controller. Linux tries one again 100 times, 10 to 25 ms
/// apart (`j1939_tp_txtimer`, J1939_XTP_TX_RETRY_LIMIT).
const TX_RETRY_NS: u64 = 1_000_000_000;
/// The interfaces whose controller has no room, and since when.
static TX_FULL: IrqSafeSpinLock<TcbMap<u32, u64>> = IrqSafeSpinLock::new(TcbMap::new());

/// Queue protocol response frames and drain the queue
/// iteratively. A response that provokes another response
/// (flow control answering consecutive frames answering
/// flow control, over a whole local transfer) extends the
/// queue instead of the call stack. Frames that a controller
/// has no room for stay queued, and the timer goes on with
/// them.
fn queue_tx_actions(actions: impl IntoIterator<Item = TxAction>) {
    PENDING_TX.lock().extend(actions);
    loop {
        if PENDING_TX.lock().is_empty() || TX_DRAINING.swap(true, Ordering::AcqRel) {
            return;
        }
        let held = drain_tx();
        let waiting = held.len();
        {
            let mut pending = PENDING_TX.lock();
            for action in held.into_iter().rev() {
                pending.push_front(action);
            }
        }
        TX_DRAINING.store(false, Ordering::Release);
        if waiting != 0 {
            arm_timer();
        }
        // More than those came from somebody who found this
        // drain running.
        if PENDING_TX.lock().len() <= waiting {
            return;
        }
    }
}

/// Send what is queued. The frames of an interface whose
/// controller is full come back, in their order.
fn drain_tx() -> Vec<TxAction> {
    let mut held: Vec<TxAction> = Vec::new();
    loop {
        let next = PENDING_TX.lock().pop_front();
        let Some((ifindex, frame, origin)) = next else {
            return held;
        };
        if held.iter().any(|(full, _, _)| *full == ifindex) {
            held.push((ifindex, frame, origin));
            continue;
        }
        // A frame that cannot go out for another reason (device
        // down) is dropped; the peer's protocol timer is what
        // recovers, as in Linux.
        if transmit_frame(ifindex, &frame, origin) != Err(errno::ENOBUFS) {
            TX_FULL.lock().remove(&ifindex);
        } else if tx_may_wait(ifindex, now_ns()) {
            held.push((ifindex, frame, origin));
        } else {
            PENDING_TX.lock().retain(|(to, _, _)| *to != ifindex);
            j1939_give_up(ifindex);
        }
    }
}

/// Whether the frames of `ifindex`, whose controller has no
/// room at `now`, may wait longer.
fn tx_may_wait(ifindex: u32, now: u64) -> bool {
    let mut full = TX_FULL.lock();
    let since = *full.get_or_insert(ifindex, now);
    let may = now.saturating_sub(since) < TX_RETRY_NS;
    if !may {
        full.remove(&ifindex);
    }
    may
}

/// `j1939_tp_txtimer` after the last retry: the transfers that
/// the interface's sockets are sending end with ENETUNREACH.
fn j1939_give_up(ifindex: u32) {
    for sock in live_socks() {
        let ended = {
            let mut inner = sock.inner.lock();
            let ended = match &mut inner.proto {
                ProtoState::J1939(state)
                    if state.bound.is_some_and(|bound| bound.ifindex == ifindex) =>
                {
                    state.tx.take().is_some()
                }
                _ => false,
            };
            if ended {
                inner.pending_error = Some(errno::ENETUNREACH);
            }
            ended
        };
        if ended {
            sock.wake_readers();
        }
    }
}

// The protocol timer: one delayed work item ticking every
// socket with an armed deadline (BCM cyclic TX / RX
// timeout and throttle, J1939 TP/ETP pacing and timeouts, address
// claim validation). Armed on demand, disarmed when no
// socket has a deadline.
static TIMER_ARMED: AtomicBool = AtomicBool::new(false);
static CAN_TIMER_WORK: narf_scheduler::workqueue::DelayedWork =
    narf_scheduler::workqueue::DelayedWork::new_in_domain(
        narf_scheduler::workqueue::WorkFn::Sync(can_timer_fn),
        true,
        narf_lib::id::DomainId::DRIVER_0,
    );

fn can_timer_fn(_: narf_scheduler::workqueue::WorkRef) {
    let _stack = crate::crossing::into_stack();
    TIMER_ARMED.store(false, Ordering::Release);
    // What it queues on a socket belongs to the task that reads there.
    tick(now_ns());
}

fn arm_timer() {
    if TIMER_ARMED.swap(true, Ordering::AcqRel) {
        return;
    }
    let delay = narf_scheduler::narf_time::timer::ns_to_jiffies(1_000_000).max(1);
    // SAFETY: the delayed work is a static.
    unsafe {
        narf_scheduler::workqueue::queue_delayed_work(
            narf_scheduler::workqueue::system_power_efficient_wq(),
            &CAN_TIMER_WORK,
            delay,
        )
    };
}

/// Drive every protocol timer to `now` (monotonic ns):
/// fire due BCM transmissions and receive timeouts, ISO-TP
/// pacing and timeouts, J1939 transport pacing, timeouts
/// and address-claim validation. The timer work item calls
/// this; fixtures call it directly with a synthetic clock.
pub fn tick(now: u64) {
    let mut actions = Vec::new();
    let mut any_timer = false;
    for sock in live_socks() {
        actions.extend(sock.tick(now));
        any_timer |= sock.has_timer();
        sock.arm_isotp();
    }
    // Address claims validate on the same tick.
    validate_claims(now);
    queue_tx_actions(actions);
    if any_timer {
        arm_timer();
    }
}

// ── CAN_BCM: the broadcast manager ───────────────────────────────

struct BcmTxTask {
    can_id: u32,
    flags: u32,
    count: u32,
    ival1_ns: u64,
    ival2_ns: u64,
    frames: Vec<CanFrame>,
    fd: bool,
    idx: usize,
    emitted: u32,
    deadline: Option<u64>,
}

struct BcmRxTask {
    can_id: u32,
    flags: u32,
    ival1_ns: u64,
    ival2_ns: u64,
    frames: Vec<CanFrame>,
    fd: bool,
    last: Vec<Option<CanFrame>>,
    timeout_deadline: Option<u64>,
    timed_out: bool,
    last_changed_ns: u64,
    throttle_pending: Option<CanFrame>,
}

#[derive(Default)]
struct BcmState {
    connected_ifindex: Option<u32>,
    tx: Vec<BcmTxTask>,
    rx: Vec<BcmRxTask>,
}

struct BcmHead {
    opcode: u32,
    flags: u32,
    count: u32,
    ival1_ns: u64,
    ival2_ns: u64,
    can_id: u32,
    nframes: u32,
}

fn bcm_timeval_ns(buf: &[u8], offset: usize) -> Result<u64, i32> {
    let sec = i64::from_ne_bytes(
        buf[offset..offset + 8]
            .try_into()
            .map_err(|_| errno::EINVAL)?,
    );
    let usec = i64::from_ne_bytes(
        buf[offset + 8..offset + 16]
            .try_into()
            .map_err(|_| errno::EINVAL)?,
    );
    if sec < 0 || !(0..1_000_000).contains(&usec) {
        return Err(errno::EINVAL);
    }
    Ok((sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add((usec as u64) * 1_000))
}

fn bcm_parse(buf: &[u8]) -> Result<(BcmHead, Vec<CanFrame>), i32> {
    if buf.len() < bcm::MSG_HEAD_LEN {
        return Err(errno::EINVAL);
    }
    let u32_at = |offset: usize| {
        u32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ])
    };
    let head = BcmHead {
        opcode: u32_at(0),
        flags: u32_at(4),
        count: u32_at(8),
        ival1_ns: bcm_timeval_ns(buf, 16)?,
        ival2_ns: bcm_timeval_ns(buf, 32)?,
        can_id: u32_at(48),
        nframes: u32_at(52),
    };
    if head.nframes > 257 {
        return Err(errno::EINVAL);
    }
    let fd = head.flags & bcm::CAN_FD_FRAME != 0;
    let frame_len = if fd {
        CANFD_MTU as usize
    } else {
        CAN_MTU as usize
    };
    if buf.len() != bcm::MSG_HEAD_LEN + head.nframes as usize * frame_len {
        return Err(errno::EINVAL);
    }
    let mut frames = Vec::with_capacity(head.nframes as usize);
    for i in 0..head.nframes as usize {
        let start = bcm::MSG_HEAD_LEN + i * frame_len;
        frames.push(CanFrame::unpack(&buf[start..start + frame_len])?);
    }
    Ok((head, frames))
}

#[allow(clippy::too_many_arguments)]
fn bcm_build(
    opcode: u32,
    flags: u32,
    count: u32,
    ival1_ns: u64,
    ival2_ns: u64,
    can_id: u32,
    frames: &[CanFrame],
    fd: bool,
) -> Vec<u8> {
    let mut buf = alloc::vec![0u8; bcm::MSG_HEAD_LEN];
    let put_u32 = |buf: &mut [u8], offset: usize, value: u32| {
        buf[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    };
    put_u32(&mut buf, 0, opcode);
    put_u32(&mut buf, 4, flags);
    put_u32(&mut buf, 8, count);
    for (offset, ival) in [(16usize, ival1_ns), (32usize, ival2_ns)] {
        buf[offset..offset + 8].copy_from_slice(&((ival / 1_000_000_000) as i64).to_ne_bytes());
        buf[offset + 8..offset + 16]
            .copy_from_slice(&(((ival % 1_000_000_000) / 1_000) as i64).to_ne_bytes());
    }
    put_u32(&mut buf, 48, can_id);
    put_u32(&mut buf, 52, frames.len() as u32);
    for frame in frames {
        if fd {
            let mut frame = *frame;
            frame.flags |= CANFD_FDF;
            buf.extend_from_slice(&frame.pack());
        } else {
            buf.extend_from_slice(&frame.pack());
        }
    }
    buf
}

fn bcm_message(data: Vec<u8>, ifindex: u32) -> CanMessage {
    CanMessage {
        data: CanData::piece(data),
        addr: CanAddr {
            ifindex,
            ..CanAddr::default()
        },
    }
}

/// Schedule a BCM TX task after `emitted` frames of the
/// count phase have gone out at `now`; returns whether the
/// count phase just expired.
fn bcm_tx_schedule(task: &mut BcmTxTask, now: u64) -> bool {
    if task.count > 0 && task.emitted < task.count {
        task.deadline = Some(now.saturating_add(task.ival1_ns));
        false
    } else if task.count > 0 && task.emitted == task.count {
        task.deadline = (task.ival2_ns > 0).then(|| now.saturating_add(task.ival2_ns));
        true
    } else {
        task.deadline = (task.ival2_ns > 0).then(|| now.saturating_add(task.ival2_ns));
        false
    }
}

fn bcm_tx_next_frame(task: &mut BcmTxTask) -> Option<CanFrame> {
    if task.frames.is_empty() {
        return None;
    }
    let frame = task.frames[task.idx % task.frames.len()];
    task.idx = (task.idx + 1) % task.frames.len();
    Some(frame)
}

impl CanSock {
    fn bcm_send(&self, buf: &[u8]) -> Result<usize, i32> {
        let (head, mut frames) = bcm_parse(buf)?;
        let now = now_ns();
        let mut messages: Vec<CanMessage> = Vec::new();
        let mut direct: Vec<CanFrame> = Vec::new();
        let ifindex;
        {
            let mut inner = self.inner.lock();
            if inner.released {
                return Err(errno::ENOTCONN);
            }
            let ProtoState::Bcm(state) = &mut inner.proto else {
                return Err(errno::EINVAL);
            };
            let Some(connected) = state.connected_ifindex else {
                return Err(errno::ENOTCONN);
            };
            ifindex = connected;
            let fd = head.flags & bcm::CAN_FD_FRAME != 0;
            match head.opcode {
                bcm::TX_SETUP => {
                    if frames.is_empty() || frames.len() > 256 {
                        return Err(errno::EINVAL);
                    }
                    if head.flags & bcm::TX_CP_CAN_ID != 0 {
                        for frame in &mut frames {
                            frame.can_id = head.can_id;
                        }
                    }
                    for frame in &frames {
                        frame.validate_tx()?;
                    }
                    let existing = state.tx.iter().position(|t| t.can_id == head.can_id);
                    let changed = existing
                        .map(|i| state.tx[i].frames != frames)
                        .unwrap_or(true);
                    let mut task = match existing {
                        Some(i) => state.tx.remove(i),
                        None => BcmTxTask {
                            can_id: head.can_id,
                            flags: 0,
                            count: 0,
                            ival1_ns: 0,
                            ival2_ns: 0,
                            frames: Vec::new(),
                            fd,
                            idx: 0,
                            emitted: 0,
                            deadline: None,
                        },
                    };
                    task.flags = head.flags;
                    task.frames = frames;
                    task.fd = fd;
                    if head.flags & bcm::SETTIMER != 0 {
                        task.count = head.count;
                        task.ival1_ns = head.ival1_ns;
                        task.ival2_ns = head.ival2_ns;
                    }
                    if head.flags & bcm::TX_RESET_MULTI_IDX != 0 {
                        task.idx = 0;
                    }
                    if head.flags & bcm::STARTTIMER != 0 {
                        task.emitted = 0;
                        if let Some(frame) = bcm_tx_next_frame(&mut task) {
                            direct.push(frame);
                            task.emitted = 1;
                            if bcm_tx_schedule(&mut task, now) && task.flags & bcm::TX_COUNTEVT != 0
                            {
                                messages.push(bcm_message(
                                    bcm_build(
                                        bcm::TX_EXPIRED,
                                        task.flags & bcm::CAN_FD_FRAME,
                                        0,
                                        task.ival1_ns,
                                        task.ival2_ns,
                                        task.can_id,
                                        &direct,
                                        task.fd,
                                    ),
                                    ifindex,
                                ));
                            }
                        }
                    } else if head.flags & bcm::TX_ANNOUNCE != 0 && changed {
                        if let Some(frame) = bcm_tx_next_frame(&mut task) {
                            direct.push(frame);
                        }
                    }
                    state.tx.push(task);
                }
                bcm::TX_DELETE => {
                    let before = state.tx.len();
                    state.tx.retain(|t| t.can_id != head.can_id);
                    if state.tx.len() == before {
                        return Err(errno::EINVAL);
                    }
                }
                bcm::TX_READ => {
                    let Some(task) = state.tx.iter().find(|t| t.can_id == head.can_id) else {
                        return Err(errno::EINVAL);
                    };
                    messages.push(bcm_message(
                        bcm_build(
                            bcm::TX_STATUS,
                            task.flags,
                            task.count.saturating_sub(task.emitted),
                            task.ival1_ns,
                            task.ival2_ns,
                            task.can_id,
                            &task.frames,
                            task.fd,
                        ),
                        ifindex,
                    ));
                }
                bcm::TX_SEND => {
                    if frames.len() != 1 {
                        return Err(errno::EINVAL);
                    }
                    if head.flags & bcm::TX_CP_CAN_ID != 0 {
                        frames[0].can_id = head.can_id;
                    }
                    frames[0].validate_tx()?;
                    direct.push(frames[0]);
                }
                bcm::RX_SETUP => {
                    if head.flags & bcm::RX_FILTER_ID == 0 && frames.is_empty() {
                        return Err(errno::EINVAL);
                    }
                    let existing = state.rx.iter().position(|t| t.can_id == head.can_id);
                    let mut task = match existing {
                        Some(i) => state.rx.remove(i),
                        None => BcmRxTask {
                            can_id: head.can_id,
                            flags: 0,
                            ival1_ns: 0,
                            ival2_ns: 0,
                            frames: Vec::new(),
                            fd,
                            last: Vec::new(),
                            timeout_deadline: None,
                            timed_out: false,
                            last_changed_ns: 0,
                            throttle_pending: None,
                        },
                    };
                    task.flags = head.flags;
                    task.fd = fd;
                    if task.frames != frames {
                        task.last = alloc::vec![None; frames.len().max(1)];
                        task.throttle_pending = None;
                    }
                    task.frames = frames;
                    if head.flags & bcm::SETTIMER != 0 {
                        task.ival1_ns = head.ival1_ns;
                        task.ival2_ns = head.ival2_ns;
                    }
                    if head.flags & bcm::STARTTIMER != 0 && task.ival1_ns > 0 {
                        task.timeout_deadline = Some(now.saturating_add(task.ival1_ns));
                        task.timed_out = false;
                    }
                    state.rx.push(task);
                }
                bcm::RX_DELETE => {
                    let before = state.rx.len();
                    state.rx.retain(|t| t.can_id != head.can_id);
                    if state.rx.len() == before {
                        return Err(errno::EINVAL);
                    }
                }
                bcm::RX_READ => {
                    let Some(task) = state.rx.iter().find(|t| t.can_id == head.can_id) else {
                        return Err(errno::EINVAL);
                    };
                    messages.push(bcm_message(
                        bcm_build(
                            bcm::RX_STATUS,
                            task.flags,
                            0,
                            task.ival1_ns,
                            task.ival2_ns,
                            task.can_id,
                            &task.frames,
                            task.fd,
                        ),
                        ifindex,
                    ));
                }
                _ => return Err(errno::EINVAL),
            }
            for message in messages {
                enqueue_locked(&mut inner, message);
            }
        }
        self.wake_readers();
        let mut result = Ok(buf.len());
        for frame in direct {
            if let Err(e) = transmit_frame(ifindex, &frame, Some(self.id.into())) {
                // TX_SEND reports the failure; a cyclic task
                // stays armed and its timer retries.
                if head.opcode == bcm::TX_SEND {
                    result = Err(e);
                }
            }
        }
        arm_timer();
        result
    }
}

/// Offer one received frame to a BCM socket's subscriptions.
/// Returns queued messages for the caller to enqueue.
fn bcm_offer(state: &mut BcmState, ifindex: u32, frame: &CanFrame, now: u64) -> Vec<CanMessage> {
    let mut messages = Vec::new();
    let Some(connected) = state.connected_ifindex else {
        return messages;
    };
    if connected != 0 && connected != ifindex {
        return messages;
    }
    for task in &mut state.rx {
        if task.can_id != frame.can_id || task.fd != frame.is_fd() {
            continue;
        }
        if frame.is_rtr() && task.flags & bcm::RX_RTR_FRAME == 0 {
            continue;
        }
        let resumed = task.timed_out;
        if task.ival1_ns > 0
            && (task.flags & bcm::RX_NO_AUTOTIMER == 0 || task.timeout_deadline.is_some())
        {
            task.timeout_deadline = Some(now.saturating_add(task.ival1_ns));
        }
        task.timed_out = false;
        // Content comparison: RX_FILTER_ID reports every
        // frame; one filter frame is a data mask; several
        // are a multiplex mask plus per-mux data masks.
        let (index, changed) = if task.flags & bcm::RX_FILTER_ID != 0 || task.frames.is_empty() {
            (0, true)
        } else if task.frames.len() == 1 {
            let mask = task.frames[0].data;
            let changed = match task.last.first().copied().flatten() {
                None => true,
                Some(last) => {
                    (0..CANFD_MAX_DLEN).any(|i| frame.data[i] & mask[i] != last.data[i] & mask[i])
                        || (task.flags & bcm::RX_CHECK_DLC != 0 && frame.len != last.len)
                }
            };
            (0, changed)
        } else {
            let mux_mask = task.frames[0].data;
            let found = (1..task.frames.len()).find(|&i| {
                (0..CAN_MAX_DLEN)
                    .all(|b| frame.data[b] & mux_mask[b] == task.frames[i].data[b] & mux_mask[b])
            });
            match found {
                None => continue,
                Some(i) => {
                    let mask = task.frames[i].data;
                    let changed = match task.last.get(i).copied().flatten() {
                        None => true,
                        Some(last) => {
                            (0..CANFD_MAX_DLEN)
                                .any(|b| frame.data[b] & mask[b] != last.data[b] & mask[b])
                                || (task.flags & bcm::RX_CHECK_DLC != 0 && frame.len != last.len)
                        }
                    };
                    (i, changed)
                }
            }
        };
        if task.last.len() <= index {
            task.last.resize(index + 1, None);
        }
        task.last[index] = Some(*frame);
        let announce = changed || (resumed && task.flags & bcm::RX_ANNOUNCE_RESUME != 0);
        if !announce {
            continue;
        }
        if task.ival2_ns > 0
            && task.last_changed_ns != 0
            && now < task.last_changed_ns.saturating_add(task.ival2_ns)
        {
            // Throttled: the newest content is reported when
            // the throttle interval expires (bcm tick).
            task.throttle_pending = Some(*frame);
            continue;
        }
        task.last_changed_ns = now;
        task.throttle_pending = None;
        messages.push(bcm_message(
            bcm_build(
                bcm::RX_CHANGED,
                if task.fd { bcm::CAN_FD_FRAME } else { 0 },
                0,
                0,
                0,
                task.can_id,
                &[*frame],
                task.fd,
            ),
            ifindex,
        ));
    }
    messages
}

fn bcm_tick(state: &mut BcmState, now: u64, origin: Origin) -> (Vec<TxAction>, Vec<CanMessage>) {
    let mut actions = Vec::new();
    let mut messages = Vec::new();
    let Some(ifindex) = state.connected_ifindex else {
        return (actions, messages);
    };
    for task in &mut state.tx {
        let mut guard = 0;
        while task.deadline.is_some_and(|d| d <= now) && guard < 256 {
            guard += 1;
            let Some(frame) = bcm_tx_next_frame(task) else {
                task.deadline = None;
                break;
            };
            actions.push((ifindex, frame, Some(origin)));
            if task.count > 0 && task.emitted < task.count {
                task.emitted += 1;
            }
            let expired = bcm_tx_schedule(task, now);
            if expired && task.flags & bcm::TX_COUNTEVT != 0 {
                messages.push(bcm_message(
                    bcm_build(
                        bcm::TX_EXPIRED,
                        task.flags & bcm::CAN_FD_FRAME,
                        0,
                        task.ival1_ns,
                        task.ival2_ns,
                        task.can_id,
                        &[frame],
                        task.fd,
                    ),
                    ifindex,
                ));
            }
            if task.deadline.is_some_and(|d| d <= now) && task.ival1_ns == 0 && task.ival2_ns == 0 {
                task.deadline = None;
            }
        }
        // A task that fell far behind resynchronises to now
        // instead of bursting to catch up.
        if task.deadline.is_some_and(|d| d <= now) {
            let interval = if task.count > 0 && task.emitted < task.count {
                task.ival1_ns
            } else {
                task.ival2_ns
            };
            task.deadline = (interval > 0).then(|| now.saturating_add(interval));
        }
    }
    for task in &mut state.rx {
        if task
            .timeout_deadline
            .is_some_and(|d| d <= now && !task.timed_out)
        {
            task.timed_out = true;
            task.timeout_deadline = None;
            let last: Vec<CanFrame> = task.last.iter().filter_map(|f| *f).take(1).collect();
            messages.push(bcm_message(
                bcm_build(
                    bcm::RX_TIMEOUT,
                    if task.fd { bcm::CAN_FD_FRAME } else { 0 },
                    0,
                    task.ival1_ns,
                    task.ival2_ns,
                    task.can_id,
                    &last,
                    task.fd,
                ),
                ifindex,
            ));
        }
        if let Some(frame) = task.throttle_pending {
            if task.last_changed_ns == 0
                || now >= task.last_changed_ns.saturating_add(task.ival2_ns)
            {
                task.throttle_pending = None;
                task.last_changed_ns = now;
                messages.push(bcm_message(
                    bcm_build(
                        bcm::RX_CHANGED,
                        if task.fd { bcm::CAN_FD_FRAME } else { 0 },
                        0,
                        0,
                        0,
                        task.can_id,
                        &[frame],
                        task.fd,
                    ),
                    ifindex,
                ));
            }
        }
    }
    (actions, messages)
}

fn bcm_has_timer(state: &BcmState) -> bool {
    state.tx.iter().any(|t| t.deadline.is_some())
        || state
            .rx
            .iter()
            .any(|t| t.timeout_deadline.is_some() || t.throttle_pending.is_some())
}

// ── CAN_ISOTP: ISO 15765-2 transport ─────────────────────────────

/// `ISOTP_FC_TIMEOUT`: how long either side waits for the
/// other one's next frame.
const ISOTP_FC_TIMEOUT_NS: u64 = 1_000_000_000;
/// `ISOTP_ECHO_TIMEOUT`: how long a frame may take to go out.
const ISOTP_ECHO_TIMEOUT_NS: u64 = 2_000_000_000;
/// `max_pdu_size` as it is unless the module is told otherwise
/// (`DEFAULT_MAX_PDU_SIZE`): the longest message sent or
/// received. The wire format (FD escape length) admits far more.
const ISOTP_MAX_PAYLOAD: usize = 8300;
/// `MAX_12BIT_PDU_SIZE`.
const ISOTP_MAX_12BIT: usize = 4095;
/// `CAN_ISOTP_DEFAULT_FRAME_TXTIME`.
const ISOTP_FRAME_TXTIME_NS: u32 = 50_000;
/// `CAN_ISOTP_DEFAULT_PAD_CONTENT`.
const ISOTP_PAD_CONTENT: u8 = 0xcc;
/// `ISOTP_TX_RESULT_SLOTS`.
const ISOTP_RESULTS: usize = 4;

// N_PCI types, in the high half of the PCI byte.
const N_PCI_SF: u8 = 0x00;
const N_PCI_FF: u8 = 0x10;
const N_PCI_CF: u8 = 0x20;
const N_PCI_FC: u8 = 0x30;

// Flow status of a flow control frame.
const ISOTP_FC_CTS: u8 = 0;
const ISOTP_FC_WT: u8 = 1;
const ISOTP_FC_OVFLW: u8 = 2;
/// `FC_CONTENT_SZ`: flow status, block size and STmin.
const ISOTP_FC_LEN: usize = 3;

/// `so->tx.state` while there is a transfer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum IsotpTxPhase {
    /// `ISOTP_WAIT_FIRST_FC`.
    FirstFc,
    /// `ISOTP_WAIT_FC`.
    Fc,
    /// `ISOTP_SENDING`.
    Sending,
}

/// The message being sent. One of its frames is on its way at
/// a time: the echo of a frame, which comes when the
/// controller has taken it, is what sends the next.
struct IsotpTx {
    data: Vec<u8>,
    idx: usize,
    sn: u8,
    phase: IsotpTxPhase,
    /// Consecutive frames since the last flow control.
    bs: u32,
    /// How many the peer takes before the next one, 0 for all.
    fc_bs: u8,
    /// `tx_gap`: the least time between two of them.
    gap_ns: u64,
    /// `cfecho`: the [`Origin::uid`] of the frame that is on
    /// its way, 0 for none.
    echo: u32,
    /// `txtimer` and `echotimer`: when to give up.
    deadline: Option<u64>,
    /// `txfrtimer`: when to send the next frame.
    send_at: Option<u64>,
}

struct IsotpRx {
    data: Vec<u8>,
    total: usize,
    ll_dl: usize,
    sn: u8,
    /// Consecutive frames since the last flow control.
    bs: u32,
    /// When the last one came, 0 after a flow control.
    last_cf_ns: u64,
    deadline: u64,
}

struct IsotpState {
    /// [`CanSock::id`].
    sock: u64,
    bound: Option<CanAddr>,
    opts: IsotpOptions,
    fc: IsotpFcOptions,
    ll: IsotpLlOptions,
    frame_txtime_ns: u32,
    tx_stmin_ns: u32,
    rx_stmin_ns: u32,
    tx: Option<IsotpTx>,
    rx: Option<IsotpRx>,
    /// The number of the last message sent.
    tx_gen: u32,
    /// What became of the last few: number and errno, 0 for
    /// one that was sent whole.
    tx_results: [(u32, i32); ISOTP_RESULTS],
}

/// What a frame or a timer makes an ISO-TP socket do.
#[derive(Default)]
struct IsotpOut {
    actions: Vec<TxAction>,
    messages: Vec<CanMessage>,
    /// `sk_err`.
    error: Option<i32>,
}

/// `padlen`: the shortest frame that `len` bytes fit in, of
/// at least 8.
fn isotp_padlen(len: usize) -> usize {
    [8, 12, 16, 20, 24, 32, 48]
        .into_iter()
        .find(|size| len <= *size)
        .unwrap_or(CANFD_MAX_DLEN)
}

/// The time that STmin `stmin` of a flow control says; a
/// reserved value is the longest (ISO 15765-2).
fn isotp_stmin_ns(stmin: u8) -> u64 {
    match stmin {
        0x00..=0x7f => u64::from(stmin) * 1_000_000,
        0xf1..=0xf9 => u64::from(stmin - 0xf0) * 100_000,
        _ => 0x7f * 1_000_000,
    }
}

/// `can_set_skb_uid`: a number for a frame whose echo is
/// waited for, never 0.
fn next_frame_uid() -> u32 {
    static LAST: AtomicU32 = AtomicU32::new(0);
    loop {
        let uid = LAST.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if uid != 0 {
            return uid;
        }
    }
}

impl IsotpState {
    fn new(sock: u64) -> Self {
        Self {
            sock,
            bound: None,
            opts: IsotpOptions::default(),
            fc: IsotpFcOptions::default(),
            ll: IsotpLlOptions::default(),
            frame_txtime_ns: ISOTP_FRAME_TXTIME_NS,
            tx_stmin_ns: 0,
            rx_stmin_ns: 0,
            tx: None,
            rx: None,
            tx_gen: 0,
            tx_results: [(0, 0); ISOTP_RESULTS],
        }
    }

    fn has(&self, flag: u32) -> bool {
        self.opts.flags & flag != 0
    }

    /// The bytes before the PCI: the extended address.
    fn ext_len(&self) -> usize {
        usize::from(self.has(isotp::EXTEND_ADDR))
    }

    fn is_fd(&self) -> bool {
        self.ll.mtu == CANFD_MTU as u8
    }

    /// `!isotp_register_rxid`: such a socket only sends.
    fn is_broadcast(&self) -> bool {
        self.has(isotp::SF_BROADCAST | isotp::CF_BROADCAST)
    }

    /// The first `len` of `data` as a frame of this socket.
    fn frame(&self, can_id: u32, len: usize, mut data: [u8; CANFD_MAX_DLEN]) -> CanFrame {
        if self.ext_len() == 1 {
            data[0] = self.opts.ext_address;
        }
        CanFrame {
            can_id,
            len: len as u8,
            flags: if self.is_fd() {
                CANFD_FDF | (self.ll.tx_flags & (CANFD_BRS | CANFD_ESI))
            } else {
                0
            },
            data,
        }
    }

    /// `isotp_fill_dataframe`: a frame with as much of
    /// `payload` as it has room for behind the first `pcilen`
    /// bytes, and how much that is.
    fn data_frame(&self, can_id: u32, pcilen: usize, payload: &[u8]) -> (CanFrame, usize) {
        let space = usize::from(self.ll.tx_dl).saturating_sub(pcilen);
        let taken = payload.len().min(space);
        let mut len = pcilen + taken;
        let mut data = [0u8; CANFD_MAX_DLEN];
        if taken < space {
            if self.has(isotp::TX_PADDING) {
                len = isotp_padlen(len);
                data[..len].fill(self.opts.txpad_content);
            } else if len > CAN_MAX_DLEN {
                // "mandatory padding for CAN FD frames"
                len = isotp_padlen(len);
                data[..len].fill(ISOTP_PAD_CONTENT);
            }
        }
        data[pcilen..pcilen + taken].copy_from_slice(&payload[..taken]);
        (self.frame(can_id, len, data), taken)
    }

    /// The first or only frame of `payload`, whether it is the
    /// only one, and how much it has of it. `None` for a
    /// message that has to fit in one frame and does not.
    fn first_frame(&self, can_id: u32, payload: &[u8]) -> Option<(CanFrame, bool, usize)> {
        let ae = self.ext_len();
        let tx_dl = usize::from(self.ll.tx_dl);
        let size = payload.len();
        // "take care of a potential SF_DL ESC offset for TX_DL > 8"
        let escape = usize::from(tx_dl > CAN_MAX_DLEN);
        if size <= tx_dl - 1 - ae - escape {
            // "SF_DL ESC offset optimization"
            let escape = if size < CAN_MAX_DLEN - ae { 0 } else { escape };
            let (mut frame, taken) = self.data_frame(can_id, 1 + ae + escape, payload);
            if escape == 0 {
                // `N_PCI_SF` is 0.
                frame.data[ae] = size as u8;
            } else {
                frame.data[ae] = N_PCI_SF;
                frame.data[ae + 1] = size as u8;
            }
            return Some((frame, true, taken));
        }
        if self.has(isotp::SF_BROADCAST) {
            return None;
        }
        // `isotp_create_fframe`.
        let mut data = [0u8; CANFD_MAX_DLEN];
        let pci = if size > ISOTP_MAX_12BIT {
            data[ae] = N_PCI_FF;
            data[ae + 2..ae + 6].copy_from_slice(&(size as u32).to_be_bytes());
            6
        } else {
            data[ae] = N_PCI_FF | (size >> 8) as u8;
            data[ae + 1] = size as u8;
            2
        };
        let start = ae + pci;
        let taken = tx_dl - start;
        data[start..tx_dl].copy_from_slice(&payload[..taken]);
        Some((self.frame(can_id, tx_dl, data), false, taken))
    }

    /// `isotp_send_fc`. A classic frame of it is padded to 8
    /// bytes, as one of CAN FD is.
    fn send_fc(&mut self, status: u8) -> Option<TxAction> {
        let bound = self.bound?;
        let ae = self.ext_len();
        let mut data = [0u8; CANFD_MAX_DLEN];
        let mut len = ae + ISOTP_FC_LEN;
        if self.has(isotp::TX_PADDING) {
            len = CAN_MAX_DLEN;
            data[..len].fill(self.opts.txpad_content);
        }
        data[ae] = N_PCI_FC | status;
        data[ae + 1] = self.fc.bs;
        data[ae + 2] = self.fc.stmin;
        if let Some(rx) = &mut self.rx {
            rx.bs = 0;
            rx.last_cf_ns = 0;
        }
        let frame = self.frame(bound.tx_id, len, data);
        Some((bound.ifindex, frame, Some(Origin::from(self.sock))))
    }

    /// `isotp_send_cframe`: the next consecutive frame, whose
    /// echo is waited for from now on.
    fn send_cframe(&mut self, now: u64) -> Option<TxAction> {
        let bound = self.bound?;
        let mut tx = self.tx.take()?;
        let ae = self.ext_len();
        let (mut frame, taken) = self.data_frame(bound.tx_id, 1 + ae, &tx.data[tx.idx..]);
        frame.data[ae] = N_PCI_CF | tx.sn;
        let uid = next_frame_uid();
        tx.idx += taken;
        tx.sn = (tx.sn + 1) % 16;
        tx.bs += 1;
        tx.echo = uid;
        tx.send_at = None;
        tx.deadline = Some(now.saturating_add(ISOTP_ECHO_TIMEOUT_NS));
        self.tx = Some(tx);
        let origin = Origin {
            sock: self.sock,
            uid,
        };
        Some((bound.ifindex, frame, Some(origin)))
    }

    /// The transfer is over, with errno `error` or 0.
    fn end_tx(&mut self, error: i32) {
        if self.tx.take().is_some() {
            self.tx_results[self.tx_gen as usize % ISOTP_RESULTS] = (self.tx_gen, error);
        }
    }

    /// `isotp_tx_gen_done` and `isotp_get_tx_result`: the
    /// errno or 0 of transfer `gen`, once it is over.
    fn tx_result(&self, gen: u32) -> Option<i32> {
        if self.tx.is_some() && self.tx_gen == gen {
            return None;
        }
        let (of, error) = self.tx_results[gen as usize % ISOTP_RESULTS];
        // "report failure rather than risk a false success"
        Some(if of == gen { error } else { errno::ECOMM })
    }

    /// `check_pad`: whether `frame` is filled up from byte
    /// `start` on as this socket wants it.
    fn is_padded(&self, frame: &CanFrame, start: usize) -> bool {
        if !self.has(isotp::CHK_PAD_LEN | isotp::CHK_PAD_DATA) {
            return true;
        }
        let len = usize::from(frame.len);
        if !self.has(isotp::RX_PADDING) {
            // `check_optimized`: no longer than it has to be.
            return self.has(isotp::CHK_PAD_LEN)
                && if len <= CAN_MAX_DLEN {
                    len == start
                } else {
                    len == isotp_padlen(start)
                };
        }
        if self.has(isotp::CHK_PAD_LEN) && len != isotp_padlen(len) {
            return false;
        }
        !self.has(isotp::CHK_PAD_DATA)
            || frame.data[start.min(len)..len]
                .iter()
                .all(|byte| *byte == self.opts.rxpad_content)
    }

    /// `isotp_rcv_echo`: the frame that this socket sent as
    /// `uid` went out.
    fn echo(&mut self, uid: u32, now: u64, out: &mut IsotpOut) {
        let Some(tx) = self.tx.as_mut().filter(|tx| uid != 0 && tx.echo == uid) else {
            return;
        };
        tx.echo = 0;
        tx.deadline = None;
        if tx.phase != IsotpTxPhase::Sending {
            return;
        }
        if tx.idx >= tx.data.len() {
            self.end_tx(0);
        } else if tx.fc_bs != 0 && tx.bs >= u32::from(tx.fc_bs) {
            tx.phase = IsotpTxPhase::Fc;
            tx.deadline = Some(now.saturating_add(ISOTP_FC_TIMEOUT_NS));
        } else if tx.gap_ns == 0 {
            out.actions.extend(self.send_cframe(now));
        } else {
            tx.send_at = Some(now.saturating_add(tx.gap_ns));
        }
    }

    /// `isotp_rcv`: a frame of the bus, or of another socket
    /// of this machine.
    fn receive(&mut self, ifindex: u32, frame: &CanFrame, now: u64, out: &mut IsotpOut) {
        let Some(bound) = self.bound else {
            return;
        };
        if self.is_broadcast()
            || bound.ifindex != ifindex
            || frame.can_id != bound.rx_id
            || frame.is_fd() != self.is_fd()
        {
            return;
        }
        let ae = self.ext_len();
        if ae == 1 && frame.data[0] != self.opts.rx_ext_address {
            return;
        }
        let pci = frame.data[ae];
        let kind = pci & 0xf0;
        if self.has(isotp::HALF_DUPLEX)
            && ((self.tx.is_some() && kind != N_PCI_FC) || (self.rx.is_some() && kind == N_PCI_FC))
        {
            return;
        }
        match kind {
            N_PCI_FC => self.receive_fc(frame, now, out),
            N_PCI_SF if usize::from(frame.len) <= CAN_MAX_DLEN => {
                self.receive_sf(frame, 1 + ae, usize::from(pci & 0x0f), out);
            }
            // In a longer frame only the escape form is valid.
            N_PCI_SF if pci & 0x0f == 0 => {
                self.receive_sf(frame, 2 + ae, usize::from(frame.data[1 + ae]), out);
            }
            N_PCI_FF => self.receive_ff(frame, now, out),
            N_PCI_CF => self.receive_cf(frame, now, out),
            _ => {}
        }
    }

    /// `isotp_rcv_fc`.
    fn receive_fc(&mut self, frame: &CanFrame, now: u64, out: &mut IsotpOut) {
        let ae = self.ext_len();
        let end = ae + ISOTP_FC_LEN;
        let is_good = usize::from(frame.len) >= end && self.is_padded(frame, end);
        let is_dynamic = self.has(isotp::DYN_FC_PARMS);
        let forced = (self.has(isotp::FORCE_TXSTMIN)).then_some(u64::from(self.tx_stmin_ns));
        let txtime = u64::from(self.frame_txtime_ns);
        let Some(tx) = self
            .tx
            .as_mut()
            .filter(|tx| tx.phase != IsotpTxPhase::Sending)
        else {
            return;
        };
        tx.deadline = None;
        if !is_good {
            self.end_tx(errno::EBADMSG);
            out.error = Some(errno::EBADMSG);
            return;
        }
        // "get static/dynamic communication params from first/every FC frame"
        if tx.phase == IsotpTxPhase::FirstFc || is_dynamic {
            tx.fc_bs = frame.data[ae + 1];
            let stmin = forced.unwrap_or_else(|| isotp_stmin_ns(frame.data[ae + 2]));
            tx.gap_ns = txtime + stmin;
            tx.phase = IsotpTxPhase::Fc;
        }
        let error = match frame.data[ae] & 0x0f {
            ISOTP_FC_CTS => {
                tx.bs = 0;
                tx.phase = IsotpTxPhase::Sending;
                out.actions.extend(self.send_cframe(now));
                return;
            }
            ISOTP_FC_WT => {
                tx.deadline = Some(now.saturating_add(ISOTP_FC_TIMEOUT_NS));
                return;
            }
            // "overflow on receiver side - report 'message too long'"
            ISOTP_FC_OVFLW => errno::EMSGSIZE,
            _ => errno::EBADMSG,
        };
        self.end_tx(error);
        out.error = Some(error);
    }

    /// `isotp_rcv_sf`: a message of `len` bytes from byte
    /// `pcilen` on.
    fn receive_sf(&mut self, frame: &CanFrame, pcilen: usize, len: usize, out: &mut IsotpOut) {
        self.rx = None;
        let end = pcilen + len;
        if len == 0 || end > usize::from(frame.len) {
            return;
        }
        if !self.is_padded(frame, end) {
            out.error = Some(errno::EBADMSG);
            return;
        }
        out.messages
            .extend(self.message(frame.data[pcilen..end].to_vec()));
    }

    /// `data` for the reader, from the address that this
    /// socket is bound to.
    fn message(&self, data: Vec<u8>) -> Option<CanMessage> {
        Some(CanMessage {
            data: CanData::piece(data),
            addr: self.bound?,
        })
    }

    /// `isotp_rcv_ff`.
    fn receive_ff(&mut self, frame: &CanFrame, now: u64, out: &mut IsotpOut) {
        self.rx = None;
        let ae = self.ext_len();
        let ll_dl = usize::from(frame.len);
        // "the first frame has to use the entire frame up to LL_DL length"
        if ll_dl != isotp_padlen(ll_dl) {
            return;
        }
        let pci = &frame.data[ae..ae + 6];
        let short = (usize::from(pci[0] & 0x0f) << 8) | usize::from(pci[1]);
        let (total, pci_len) = if short != 0 {
            (short, 2)
        } else {
            let long = u32::from_be_bytes([pci[2], pci[3], pci[4], pci[5]]);
            (long as usize, 6)
        };
        let escape = usize::from(ll_dl > CAN_MAX_DLEN);
        if total + ae + escape + pci_len < ll_dl {
            return;
        }
        let mut data = Vec::new();
        if total > ISOTP_MAX_PAYLOAD || data.try_reserve_exact(total).is_err() {
            out.actions.extend(self.send_fc(ISOTP_FC_OVFLW));
            return;
        }
        let first = &frame.data[ae + pci_len..ll_dl];
        data.extend_from_slice(&first[..first.len().min(total)]);
        self.rx = Some(IsotpRx {
            data,
            total,
            ll_dl,
            sn: 1,
            bs: 0,
            last_cf_ns: 0,
            deadline: now.saturating_add(ISOTP_FC_TIMEOUT_NS),
        });
        if !self.has(isotp::LISTEN_MODE) {
            out.actions.extend(self.send_fc(ISOTP_FC_CTS));
        }
    }

    /// `isotp_rcv_cf`.
    fn receive_cf(&mut self, frame: &CanFrame, now: u64, out: &mut IsotpOut) {
        let ae = self.ext_len();
        let len = usize::from(frame.len);
        let forced = self.has(isotp::FORCE_RXSTMIN);
        let rx_stmin = u64::from(self.rx_stmin_ns);
        let Some(rx) = &mut self.rx else {
            return;
        };
        let missing = rx.total - rx.data.len();
        // Only the last one may be shorter than the first frame.
        if len > rx.ll_dl || (len < rx.ll_dl && missing > rx.ll_dl - ae - 1) {
            return;
        }
        if forced {
            if now.saturating_sub(rx.last_cf_ns) < rx_stmin {
                return;
            }
            rx.last_cf_ns = now;
        }
        if frame.data[ae] & 0x0f != rx.sn {
            self.rx = None;
            out.error = Some(errno::EILSEQ);
            return;
        }
        rx.sn = (rx.sn + 1) % 16;
        let start = ae + 1;
        let end = len.min(start + missing).max(start);
        // Within the room that the first frame made.
        rx.data.extend_from_slice(&frame.data[start..end]);
        if rx.data.len() < rx.total {
            rx.deadline = now.saturating_add(ISOTP_FC_TIMEOUT_NS);
            rx.bs += 1;
            let is_block = self.fc.bs != 0 && rx.bs >= u32::from(self.fc.bs);
            if is_block && !self.has(isotp::LISTEN_MODE) {
                out.actions.extend(self.send_fc(ISOTP_FC_CTS));
            }
            return;
        }
        let Some(rx) = self.rx.take() else {
            return;
        };
        if self.is_padded(frame, end) {
            out.messages.extend(self.message(rx.data));
        } else {
            out.error = Some(errno::EBADMSG);
        }
    }

    /// `isotp_tx_timeout`, `isotp_txfr_timer_handler` and
    /// `isotp_rx_timer_handler`.
    fn tick(&mut self, now: u64) -> IsotpOut {
        let mut out = IsotpOut::default();
        let is_due = |at: Option<u64>| at.is_some_and(|at| at <= now);
        if self.tx.as_ref().is_some_and(|tx| is_due(tx.deadline)) {
            // "report 'communication error on send'"
            self.end_tx(errno::ECOMM);
            out.error = Some(errno::ECOMM);
        } else if self.tx.as_ref().is_some_and(|tx| is_due(tx.send_at)) {
            out.actions.extend(self.send_cframe(now));
        }
        if self.rx.as_ref().is_some_and(|rx| rx.deadline <= now) {
            self.rx = None;
            out.error = Some(errno::ETIMEDOUT);
        }
        out
    }

    /// When [`Self::tick`] has something to do next.
    fn next_timer(&self) -> Option<u64> {
        let (deadline, send_at) =
            (self.tx.as_ref()).map_or((None, None), |tx| (tx.deadline, tx.send_at));
        let rx = self.rx.as_ref().map(|rx| rx.deadline);
        [deadline, send_at, rx].into_iter().flatten().min()
    }
}

/// `txfrtimer`, `echotimer`, `txtimer` and `rxtimer` of every
/// ISO-TP socket: one that expires at the first of their times
/// and has a worker look at the sockets. The gap between two
/// frames is far shorter than the period of the other
/// protocols' timer.
static ISOTP_TIMER: HrTimer =
    HrTimer::new(isotp_timer_fn, ClockId::Monotonic, HrtimerMode::ABS_SOFT);
/// When [`ISOTP_TIMER`] expires, `u64::MAX` when nothing waits.
static ISOTP_TIMER_AT: AtomicU64 = AtomicU64::new(u64::MAX);
static ISOTP_WORK: narf_scheduler::workqueue::WorkStruct =
    narf_scheduler::workqueue::WorkStruct::new_in_domain(
        narf_scheduler::workqueue::WorkFn::Sync(isotp_work_fn),
        narf_lib::id::DomainId::DRIVER_0,
    );

fn isotp_timer_fn(_: &HrTimer) -> HrtimerRestart {
    // SAFETY: the work is a static.
    unsafe {
        narf_scheduler::workqueue::queue_work(
            narf_scheduler::workqueue::system_highpri_wq(),
            &ISOTP_WORK,
        )
    };
    HrtimerRestart::NoRestart
}

fn isotp_work_fn(_: narf_scheduler::workqueue::WorkRef) {
    // Before the look at the sockets, after which their first
    // time is set again.
    ISOTP_TIMER_AT.store(u64::MAX, Ordering::Release);
    // Shared, as in [`can_timer_fn`].
    with_shared_alloc(|| tick(now_ns()));
}

/// Has [`ISOTP_TIMER`] expire at `at` or earlier.
fn arm_isotp_timer(mut at: u64) {
    if ISOTP_TIMER_AT.fetch_min(at, Ordering::AcqRel) <= at {
        return;
    }
    loop {
        // SAFETY: the timer is a static.
        unsafe { hrtimer_start_range_ns(&ISOTP_TIMER, at, 0, HrtimerMode::ABS_SOFT) };
        // Another one's earlier start may have come before this
        // one, which then undid it.
        let first = ISOTP_TIMER_AT.load(Ordering::Acquire);
        if first >= at {
            return;
        }
        at = first;
    }
}

/// Waits until `over` has an answer about the ISO-TP state of
/// a socket, asked again whenever one of its transfers ends.
struct IsotpWait<'a, F> {
    sock: &'a CanSock,
    id: u64,
    over: F,
}

impl<F: FnMut(&IsotpState) -> Option<i32>> IsotpWait<'_, F> {
    fn look(&mut self) -> Option<i32> {
        match &self.sock.inner.lock().proto {
            ProtoState::Isotp(state) => (self.over)(state),
            _ => None,
        }
    }
}

impl<F: FnMut(&IsotpState) -> Option<i32> + Unpin> Future for IsotpWait<'_, F> {
    type Output = i32;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<i32> {
        let this = self.get_mut();
        if let Some(answer) = this.look() {
            return Poll::Ready(answer);
        }
        // The cell may still say what was true before.
        this.sock.wake_readers();
        let level = this.sock.readiness.arm(this.id, POLL_OUT, cx.waker());
        // It may have ended before the waker was there.
        if let Some(answer) = this.look() {
            return Poll::Ready(answer);
        }
        if level.is_ready() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl<F> Drop for IsotpWait<'_, F> {
    fn drop(&mut self) {
        self.sock.readiness.disarm(self.id);
    }
}

impl CanSock {
    /// `isotp_bind`.
    fn isotp_bind(&self, addr: CanAddr) -> Result<(), i32> {
        /// "give feedback on wrong CAN-ID value".
        fn is_can_id(id: u32) -> bool {
            let mask = if id & CAN_EFF_FLAG != 0 {
                CAN_EFF_FLAG | CAN_EFF_MASK
            } else {
                CAN_SFF_MASK
            };
            id & !mask == 0
        }
        let device = device_info(addr.ifindex).filter(|_| self.net_ns_id == 0);
        let is_down = device.as_ref().is_some_and(|device| !device.up);
        {
            let mut inner = self.inner.lock();
            let ProtoState::Isotp(state) = &mut inner.proto else {
                return Err(errno::EINVAL);
            };
            let is_broadcast = state.is_broadcast();
            if !is_can_id(addr.tx_id) || !(is_broadcast || is_can_id(addr.rx_id)) {
                return Err(errno::EINVAL);
            }
            if addr.ifindex == 0 {
                return Err(errno::ENODEV);
            }
            if state.bound.is_some() {
                return Err(errno::EINVAL);
            }
            if !is_broadcast && addr.rx_id == addr.tx_id {
                return Err(errno::EADDRNOTAVAIL);
            }
            let device = device.ok_or(errno::ENODEV)?;
            if state.is_fd() && !device.fd_capable {
                return Err(errno::EINVAL);
            }
            state.bound = Some(CanAddr {
                ifindex: addr.ifindex,
                rx_id: addr.rx_id,
                tx_id: addr.tx_id,
                ..CanAddr::default()
            });
            inner.bound_ifindex = addr.ifindex;
            if is_down {
                inner.pending_error = Some(errno::ENETDOWN);
            }
        }
        if is_down {
            self.wake_readers();
        }
        Ok(())
    }

    fn isotp_wait<F: FnMut(&IsotpState) -> Option<i32> + Unpin>(
        &self,
        over: F,
    ) -> IsotpWait<'_, F> {
        /// Apart from the task ids that others wait under.
        const WAITER: u64 = 1 << 63;
        IsotpWait {
            sock: self,
            id: WAITER | NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed),
            over,
        }
    }

    /// `isotp_sendmsg`: start to send `buf`. With
    /// `CAN_ISOTP_WAIT_TX_DONE` the caller has to wait for the
    /// transfer whose number is returned
    /// ([`Self::isotp_sent`]).
    pub fn isotp_start(&self, buf: &[u8]) -> Result<Option<u32>, i32> {
        let now = now_ns();
        // Copied with the lock free.
        let data = if buf.len() <= ISOTP_MAX_PAYLOAD {
            buf.to_vec()
        } else {
            Vec::new()
        };
        let (ifindex, frame, uid, gen, waits) = {
            let mut inner = self.inner.lock();
            let is_released = inner.released;
            let ProtoState::Isotp(state) = &mut inner.proto else {
                return Err(errno::EINVAL);
            };
            let bound = (state.bound.filter(|_| !is_released)).ok_or(errno::EADDRNOTAVAIL)?;
            if state.tx.is_some() {
                return Err(errno::EAGAIN);
            }
            if data.is_empty() {
                return Err(errno::EINVAL);
            }
            let (frame, is_only, taken) =
                state.first_frame(bound.tx_id, &data).ok_or(errno::EINVAL)?;
            let is_broadcast = state.has(isotp::CF_BROADCAST);
            // "set timer for FC-less operation (STmin = 0)"
            let gap = if state.has(isotp::FORCE_TXSTMIN) {
                state.tx_stmin_ns
            } else {
                state.frame_txtime_ns
            };
            // Only the first frame of a transfer with flow control has no
            // echo that anything waits for.
            let (phase, uid, timeout) = if is_only || is_broadcast {
                (
                    IsotpTxPhase::Sending,
                    next_frame_uid(),
                    ISOTP_ECHO_TIMEOUT_NS,
                )
            } else {
                (IsotpTxPhase::FirstFc, 0, ISOTP_FC_TIMEOUT_NS)
            };
            state.tx_gen = state.tx_gen.wrapping_add(1);
            state.tx = Some(IsotpTx {
                data,
                idx: taken,
                sn: 1,
                phase,
                bs: 0,
                fc_bs: 0,
                gap_ns: u64::from(gap),
                echo: uid,
                deadline: Some(now.saturating_add(timeout)),
                send_at: None,
            });
            let waits = state.has(isotp::WAIT_TX_DONE);
            (bound.ifindex, frame, uid, state.tx_gen, waits)
        };
        self.wake_readers();
        let origin = Origin { sock: self.id, uid };
        if let Err(error) = transmit_frame(ifindex, &frame, Some(origin)) {
            self.isotp_abandon(gen);
            return Err(error);
        }
        self.arm_timers();
        Ok(waits.then_some(gen))
    }

    /// Transfer `gen` goes no further (`err_event_drop`),
    /// unless it is over and another one runs.
    pub fn isotp_abandon(&self, gen: u32) {
        if let ProtoState::Isotp(state) = &mut self.inner.lock().proto {
            if state.tx_gen == gen {
                state.end_tx(errno::ECOMM);
            }
        }
        self.wake_senders();
    }

    /// Waits until transfer `gen` is over, and returns what
    /// became of it.
    pub async fn isotp_sent(&self, gen: u32) -> Result<(), i32> {
        let error = self.isotp_wait(|state| state.tx_result(gen)).await;
        // "drain to avoid stale error for a later poll()/SO_ERROR"
        self.inner.lock().pending_error = None;
        self.wake_readers();
        match error {
            0 => Ok(()),
            error => Err(error),
        }
    }

    /// Whether a message is on its way, for which a close has
    /// to wait ([`Self::isotp_idle`]).
    pub fn is_isotp_sending(&self) -> bool {
        match &self.inner.lock().proto {
            ProtoState::Isotp(state) => state.tx.is_some(),
            _ => false,
        }
    }

    /// `isotp_release`: "wait for a running pdu to finish".
    pub async fn isotp_idle(&self) {
        if self.protocol == CAN_ISOTP {
            self.isotp_wait(|state| state.tx.is_none().then_some(0))
                .await;
        }
    }
}

// ── CAN_J1939: SAE J1939 ─────────────────────────────────────────

/// J1939 transport timeout (T2/T3 in J1939-21 are 1250 ms).
const J1939_TP_TIMEOUT_NS: u64 = 1_250_000_000;
/// BAM inter-packet delay (J1939-21: 50 ms).
const J1939_BAM_DELAY_NS: u64 = 50_000_000;
/// Address-claim validation delay (J1939-81: 250 ms).
const J1939_CLAIM_DELAY_NS: u64 = 250_000_000;
/// How long a sender told to wait (a CTS for no packets)
/// waits for the next CTS (`j1939_xtp_rx_cts_one`).
const J1939_HOLD_TIMEOUT_NS: u64 = 550_000_000;
/// `J1939_MAX_TP_PACKET_SIZE`: longer messages take the
/// extended protocol.
const J1939_MAX_TP: usize = 255 * 7;
/// `J1939_MAX_ETP_PACKET_SIZE`: the longest message of all.
const J1939_MAX_ETP: usize = 0x00ff_ffff * 7;
/// The longest message received. Linux keeps one in a buffer in
/// one piece, which has 4 MiB (`KMALLOC_MAX_SIZE`) with the 320
/// bytes of `struct skb_shared_info` at its end.
const J1939_MAX_RX: usize = (4 << 20) - 320;
// `enum j1939_xtp_abort`.
const J1939_ABORT_BUSY: u8 = 1;
const J1939_ABORT_RESOURCE: u8 = 2;
const J1939_ABORT_TIMEOUT: u8 = 3;
const J1939_ABORT_FAULT: u8 = 5;
const J1939_ABORT_DUP_SEQ: u8 = 8;
/// `J1939_XTP_ABORT_BAD_EDPO_PGN`.
const J1939_ABORT_DPO_PGN: u8 = 10;
/// `J1939_XTP_ABORT_ECTS_UNXPECTED_PGN`.
const J1939_ABORT_CTS_PGN: u8 = 14;
const J1939_ABORT_OTHER: u8 = 250;

/// `j1939_xtp_abort_to_errno`: what the sender's socket reports
/// for a transfer that ended with `reason`.
fn j1939_abort_errno(reason: u8) -> i32 {
    match reason {
        J1939_ABORT_BUSY => errno::EALREADY,
        J1939_ABORT_RESOURCE => errno::EMSGSIZE,
        J1939_ABORT_TIMEOUT => errno::EHOSTUNREACH,
        4 => errno::EBADMSG,
        J1939_ABORT_FAULT => errno::ENOTRECOVERABLE,
        6 => errno::ENOTCONN,
        7 => errno::EILSEQ,
        _ => errno::EPROTO,
    }
}

struct J1939TxSession {
    pgn: u32,
    dest_addr: u8,
    src_addr: u8,
    data: Vec<u8>,
    /// Next packet index to send, 1-based.
    next_packet: u32,
    block_start: u32,
    block_remaining: Option<u32>,
    /// The last CTS let no packet go (`session->last_cmd`
    /// is still that CTS).
    cts_unused: bool,
    etp: bool,
    bam: bool,
    deadline: Option<u64>,
}

struct J1939RxSession {
    pgn: u32,
    src_addr: u8,
    src_name: u64,
    dest_addr: u8,
    total: usize,
    data: ByteQueue,
    /// Next packet index expected, 1-based.
    next_packet: u32,
    block_start: u32,
    since_cts: u32,
    /// How many packets the last CTS granted.
    granted: u32,
    /// The most packets the sender takes a grant of
    /// (`session->pkt.block`).
    block: u32,
    etp: bool,
    bam: bool,
    deadline: Option<u64>,
}

struct J1939State {
    bound: Option<CanAddr>,
    peer: Option<CanAddr>,
    promisc: bool,
    filters: Vec<J1939Filter>,
    prio: u8,
    errqueue: bool,
    broadcast: bool,
    tx: Option<J1939TxSession>,
    rx: Vec<J1939RxSession>,
}

impl Default for J1939State {
    fn default() -> Self {
        Self {
            bound: None,
            peer: None,
            promisc: false,
            filters: Vec::new(),
            prio: j1939::PRIO_DEFAULT,
            errqueue: false,
            broadcast: false,
            tx: None,
            rx: Vec::new(),
        }
    }
}

struct J1939Claim {
    ifindex: u32,
    name: u64,
    addr: u8,
    valid: bool,
    deadline: Option<u64>,
    owner: Option<u64>,
    needs_reclaim: bool,
}

static J1939_CLAIMS: IrqSafeSpinLock<TcbVec<J1939Claim>> = IrqSafeSpinLock::new(TcbVec::new());

fn j1939_claimed_addr(ifindex: u32, name: u64) -> Option<u8> {
    J1939_CLAIMS
        .lock()
        .iter()
        .find(|c| c.ifindex == ifindex && c.name == name && c.valid)
        .map(|c| c.addr)
}

fn j1939_name_for_addr(ifindex: u32, addr: u8) -> u64 {
    J1939_CLAIMS
        .lock()
        .iter()
        .find(|c| c.ifindex == ifindex && c.addr == addr && c.valid)
        .map_or(j1939::NO_NAME, |c| c.name)
}

/// Record an address claim. The lower NAME wins a contested
/// address (J1939-81 arbitration); a local claim that wins
/// is marked for re-transmission by the tick.
fn j1939_register_claim(
    ifindex: u32,
    name: u64,
    addr: u8,
    valid: bool,
    deadline: Option<u64>,
    owner: Option<u64>,
) {
    let mut claims = lock_with_spare(|| J1939_CLAIMS.lock(), 1);
    if let Some(existing) = claims
        .iter_mut()
        .find(|c| c.ifindex == ifindex && c.addr == addr && c.name != name)
    {
        if existing.name < name {
            if existing.owner.is_some() {
                existing.needs_reclaim = true;
            }
            return;
        }
        // The new claim wins; the old NAME loses the address.
        claims.retain(|c| !(c.ifindex == ifindex && c.addr == addr));
    }
    claims.retain(|c| !(c.ifindex == ifindex && c.name == name));
    claims.push(J1939Claim {
        ifindex,
        name,
        addr,
        valid,
        deadline,
        owner,
        needs_reclaim: false,
    });
}

fn validate_claims(now: u64) {
    let mut actions = TcbChunks::new();
    {
        let mut claims = J1939_CLAIMS.lock();
        for claim in &mut *claims {
            if claim.deadline.is_some_and(|d| d <= now) {
                claim.valid = true;
                claim.deadline = None;
            }
            if claim.needs_reclaim {
                claim.needs_reclaim = false;
                claim.valid = false;
                claim.deadline = Some(now.saturating_add(J1939_CLAIM_DELAY_NS));
                let mut data = [0u8; CANFD_MAX_DLEN];
                data[..8].copy_from_slice(&claim.name.to_le_bytes());
                actions.push((
                    claim.ifindex,
                    CanFrame {
                        can_id: j1939_can_id(
                            j1939::PRIO_DEFAULT,
                            j1939::PGN_ADDRESS_CLAIMED,
                            j1939::NO_ADDR,
                            claim.addr,
                        ),
                        len: 8,
                        flags: 0,
                        data,
                    },
                    claim.owner.map(Origin::from),
                ));
            }
        }
    }
    queue_tx_actions(actions);
}

fn j1939_is_pdu1(pgn: u32) -> bool {
    (pgn >> 8) & 0xff < 240
}

fn j1939_can_id(prio: u8, pgn: u32, dest_addr: u8, src_addr: u8) -> u32 {
    let pf = (pgn >> 8) & 0xff;
    let ps = if pf < 240 {
        dest_addr as u32
    } else {
        pgn & 0xff
    };
    CAN_EFF_FLAG
        | ((prio as u32 & 0x7) << 26)
        | (((pgn >> 16) & 0x3) << 24)
        | (pf << 16)
        | (ps << 8)
        | src_addr as u32
}

fn j1939_decode(frame: &CanFrame) -> Option<(u8, u32, u8, u8)> {
    if !frame.is_extended() || frame.is_rtr() || frame.is_error() {
        return None;
    }
    let id = frame.can_id & CAN_EFF_MASK;
    let prio = ((id >> 26) & 0x7) as u8;
    let pf = (id >> 16) & 0xff;
    let ps = ((id >> 8) & 0xff) as u8;
    let src = (id & 0xff) as u8;
    let dp = (id >> 24) & 0x3;
    if pf < 240 {
        Some((prio, (dp << 16) | (pf << 8), ps, src))
    } else {
        Some((
            prio,
            (dp << 16) | (pf << 8) | ps as u32,
            j1939::NO_ADDR,
            src,
        ))
    }
}

fn j1939_frame(prio: u8, pgn: u32, dest: u8, src: u8, payload: &[u8]) -> CanFrame {
    let mut data = [0u8; CANFD_MAX_DLEN];
    let len = payload.len().min(CAN_MAX_DLEN);
    data[..len].copy_from_slice(&payload[..len]);
    CanFrame {
        can_id: j1939_can_id(prio, pgn, dest, src),
        len: len as u8,
        flags: 0,
        data,
    }
}

fn j1939_packets(total: usize) -> u32 {
    total.div_ceil(7) as u32
}

impl J1939State {
    fn local_addr(&self, ifindex: u32) -> Option<u8> {
        let bound = self.bound?;
        if bound.name != j1939::NO_NAME {
            j1939_claimed_addr(ifindex, bound.name)
        } else if bound.addr != j1939::NO_ADDR {
            Some(bound.addr)
        } else {
            None
        }
    }

    fn accepts(&self, ifindex: u32, pgn: u32, src_addr: u8, dest_addr: u8) -> bool {
        let src_name = j1939_name_for_addr(ifindex, src_addr);
        let dest_name = if dest_addr == j1939::NO_ADDR {
            j1939::NO_NAME
        } else {
            j1939_name_for_addr(ifindex, dest_addr)
        };
        if !self.filters.is_empty()
            && !self.filters.iter().any(|f| {
                src_name & f.name_mask == f.name & f.name_mask
                    && pgn & f.pgn_mask == f.pgn & f.pgn_mask
                    && src_addr & f.addr_mask == f.addr & f.addr_mask
            })
        {
            return false;
        }
        if self.promisc {
            return true;
        }
        if dest_addr == j1939::NO_ADDR && !self.broadcast {
            return false;
        }
        if let Some(bound) = self.bound {
            if bound.pgn != j1939::NO_PGN && bound.pgn != pgn {
                return false;
            }
            if dest_addr != j1939::NO_ADDR {
                if bound.name != j1939::NO_NAME {
                    if dest_name != bound.name && self.local_addr(ifindex) != Some(dest_addr) {
                        return false;
                    }
                } else if bound.addr != j1939::NO_ADDR && bound.addr != dest_addr {
                    return false;
                }
            }
        }
        if let Some(peer) = self.peer {
            if peer.name != j1939::NO_NAME && peer.name != src_name {
                return false;
            }
            if peer.name == j1939::NO_NAME && peer.addr != j1939::NO_ADDR && peer.addr != src_addr {
                return false;
            }
        }
        true
    }
}

impl CanSock {
    fn j1939_send(&self, buf: &[u8], addr: Option<CanAddr>) -> Result<usize, i32> {
        if buf.len() > J1939_MAX_ETP {
            return Err(errno::EMSGSIZE);
        }
        let now = now_ns();
        // What a transfer sends from, copied before the lock.
        let mut long = Vec::new();
        if buf.len() > CAN_MAX_DLEN {
            long.try_reserve_exact(buf.len())
                .map_err(|_| errno::ENOBUFS)?;
            long.extend_from_slice(buf);
        }
        let (ifindex, frame, session_started) = {
            let mut inner = self.inner.lock();
            if inner.released {
                return Err(errno::ENOTCONN);
            }
            let ProtoState::J1939(state) = &mut inner.proto else {
                return Err(errno::EINVAL);
            };
            let Some(bound) = state.bound else {
                return Err(errno::ENOTCONN);
            };
            let dest = addr.or(state.peer).ok_or(errno::EDESTADDRREQ)?;
            let pgn = if dest.pgn != j1939::NO_PGN {
                dest.pgn
            } else if let Some(peer) = state.peer {
                peer.pgn
            } else {
                j1939::NO_PGN
            };
            if pgn == j1939::NO_PGN || pgn > j1939::PGN_MAX {
                return Err(errno::EINVAL);
            }
            if j1939_is_pdu1(pgn) && pgn & 0xff != 0 {
                return Err(errno::EINVAL);
            }
            let dest_addr = if dest.name != j1939::NO_NAME {
                j1939_claimed_addr(bound.ifindex, dest.name).ok_or(errno::EADDRNOTAVAIL)?
            } else {
                dest.addr
            };
            if !j1939_is_pdu1(pgn) && dest_addr != j1939::NO_ADDR {
                return Err(errno::EINVAL);
            }
            if dest_addr == j1939::NO_ADDR && !state.broadcast {
                return Err(errno::EACCES);
            }
            // Address claiming is the one send allowed from
            // an unvalidated NAME, using the bind address.
            if pgn == j1939::PGN_ADDRESS_CLAIMED {
                if buf.len() != 8
                    || u64::from_le_bytes(buf.try_into().map_err(|_| errno::EINVAL)?) != bound.name
                    || bound.name == j1939::NO_NAME
                {
                    return Err(errno::EPROTO);
                }
                if bound.addr == j1939::NO_ADDR {
                    return Err(errno::EADDRNOTAVAIL);
                }
                let frame = j1939_frame(j1939::PRIO_DEFAULT, pgn, j1939::NO_ADDR, bound.addr, buf);
                if bound.addr != j1939::IDLE_ADDR {
                    j1939_register_claim(
                        bound.ifindex,
                        bound.name,
                        bound.addr,
                        false,
                        Some(now.saturating_add(J1939_CLAIM_DELAY_NS)),
                        Some(self.id),
                    );
                } else {
                    J1939_CLAIMS
                        .lock()
                        .retain(|c| !(c.ifindex == bound.ifindex && c.name == bound.name));
                }
                (bound.ifindex, frame, false)
            } else {
                let src_addr = state
                    .local_addr(bound.ifindex)
                    .ok_or(errno::EADDRNOTAVAIL)?;
                if buf.len() <= CAN_MAX_DLEN {
                    let frame = j1939_frame(state.prio, pgn, dest_addr, src_addr, buf);
                    if state.errqueue {
                        enqueue_err_locked(
                            &mut inner,
                            CanMessage {
                                data: CanData::piece(buf.to_vec()),
                                addr: CanAddr {
                                    ifindex: bound.ifindex,
                                    name: bound.name,
                                    pgn,
                                    addr: src_addr,
                                    ..CanAddr::default()
                                },
                            },
                        );
                    }
                    (bound.ifindex, frame, false)
                } else {
                    if state.tx.is_some() {
                        return Err(errno::EAGAIN);
                    }
                    let bam = dest_addr == j1939::NO_ADDR;
                    let etp = buf.len() > J1939_MAX_TP;
                    if bam && etp {
                        return Err(errno::EDESTADDRREQ);
                    }
                    let packets = j1939_packets(buf.len());
                    let cm = if etp {
                        let mut payload = alloc::vec![0x14u8];
                        payload.extend_from_slice(&(buf.len() as u32).to_le_bytes());
                        payload.extend_from_slice(&pgn.to_le_bytes()[..3]);
                        j1939_frame(state.prio, j1939::PGN_ETP_CM, dest_addr, src_addr, &payload)
                    } else if bam {
                        let mut payload = alloc::vec![0x20u8];
                        payload.extend_from_slice(&(buf.len() as u16).to_le_bytes());
                        payload.push(packets as u8);
                        payload.push(0xff);
                        payload.extend_from_slice(&pgn.to_le_bytes()[..3]);
                        j1939_frame(
                            state.prio,
                            j1939::PGN_TP_CM,
                            j1939::NO_ADDR,
                            src_addr,
                            &payload,
                        )
                    } else {
                        let mut payload = alloc::vec![0x10u8];
                        payload.extend_from_slice(&(buf.len() as u16).to_le_bytes());
                        payload.push(packets as u8);
                        payload.push(0xff);
                        payload.extend_from_slice(&pgn.to_le_bytes()[..3]);
                        j1939_frame(state.prio, j1939::PGN_TP_CM, dest_addr, src_addr, &payload)
                    };
                    state.tx = Some(J1939TxSession {
                        pgn,
                        dest_addr,
                        src_addr,
                        data: long,
                        next_packet: 1,
                        block_start: 1,
                        block_remaining: None,
                        cts_unused: false,
                        etp,
                        bam,
                        deadline: Some(now.saturating_add(if bam {
                            J1939_BAM_DELAY_NS
                        } else {
                            J1939_TP_TIMEOUT_NS
                        })),
                    });
                    (bound.ifindex, cm, true)
                }
            }
        };
        if let Err(e) = transmit_frame(ifindex, &frame, Some(self.id.into())) {
            if session_started {
                let mut inner = self.inner.lock();
                if let ProtoState::J1939(state) = &mut inner.proto {
                    state.tx = None;
                }
            }
            return Err(e);
        }
        self.wake_readers();
        arm_timer();
        Ok(buf.len())
    }
}

/// A connection abort for the message `pgn` with `reason`
/// (`j1939_xtp_tx_abort`).
fn j1939_abort(prio: u8, etp: bool, dest: u8, src: u8, reason: u8, pgn: u32) -> CanFrame {
    let mut payload = alloc::vec![0xffu8, reason, 0xff, 0xff, 0xff];
    payload.extend_from_slice(&pgn.to_le_bytes()[..3]);
    let cm = if etp {
        j1939::PGN_ETP_CM
    } else {
        j1939::PGN_TP_CM
    };
    j1939_frame(prio, cm, dest, src, &payload)
}

/// Grant the sender of `session` its next packets
/// (`j1939_session_tx_cts`): as many as are left and the
/// sender takes at once.
fn j1939_grant(session: &mut J1939RxSession, prio: u8, src: u8) -> CanFrame {
    let left = (j1939_packets(session.total) + 1).saturating_sub(session.next_packet);
    session.granted = left.min(session.block);
    session.since_cts = 0;
    session.block_start = session.next_packet;
    let first = session.next_packet.to_le_bytes();
    let (cm, mut payload) = if session.etp {
        (
            j1939::PGN_ETP_CM,
            alloc::vec![0x15, session.granted as u8, first[0], first[1], first[2]],
        )
    } else {
        (
            j1939::PGN_TP_CM,
            alloc::vec![0x11, session.granted as u8, first[0], 0xff, 0xff],
        )
    };
    payload.extend_from_slice(&session.pgn.to_le_bytes()[..3]);
    j1939_frame(prio, cm, session.src_addr, src, &payload)
}

/// Data-transfer frames for the granted block of a TX
/// session. ETP blocks are preceded by a DPO frame naming
/// the packet offset.
fn j1939_tx_pump(state: &mut J1939State, now: u64) -> Vec<CanFrame> {
    let mut frames = Vec::new();
    let prio = state.prio;
    let Some(tx) = &mut state.tx else {
        return frames;
    };
    // `j1939_session_tx_dpo`: how many packets follow, which is
    // less than was granted at the end of the message.
    let left = (j1939_packets(tx.data.len()) + 1).saturating_sub(tx.next_packet);
    let following = left.min(tx.block_remaining.unwrap_or(0));
    if tx.etp && following > 0 {
        let mut payload = alloc::vec![0x16u8, following as u8];
        payload.extend_from_slice(&(tx.next_packet - 1).to_le_bytes()[..3]);
        payload.extend_from_slice(&tx.pgn.to_le_bytes()[..3]);
        frames.push(j1939_frame(
            prio,
            j1939::PGN_ETP_CM,
            tx.dest_addr,
            tx.src_addr,
            &payload,
        ));
    }
    loop {
        let Some(tx) = &mut state.tx else {
            break;
        };
        let packets = j1939_packets(tx.data.len());
        if tx.next_packet > packets {
            break;
        }
        if tx.bam {
            // One DT per BAM interval; the tick re-arms.
            tx.deadline = Some(now.saturating_add(J1939_BAM_DELAY_NS));
            if !frames.is_empty() {
                break;
            }
        } else {
            match tx.block_remaining {
                Some(0) | None => {
                    tx.deadline = Some(now.saturating_add(J1939_TP_TIMEOUT_NS));
                    break;
                }
                Some(_) => {}
            }
        }
        let start = (tx.next_packet as usize - 1) * 7;
        let end = (start + 7).min(tx.data.len());
        let wire_seq = if tx.etp {
            tx.next_packet - tx.block_start + 1
        } else {
            tx.next_packet
        };
        let mut payload = alloc::vec![wire_seq as u8];
        payload.extend_from_slice(&tx.data[start..end]);
        while payload.len() < 8 {
            payload.push(0xff);
        }
        let dt_pgn = if tx.etp {
            j1939::PGN_ETP_DT
        } else {
            j1939::PGN_TP_DT
        };
        frames.push(j1939_frame(
            prio,
            dt_pgn,
            tx.dest_addr,
            tx.src_addr,
            &payload,
        ));
        let tx = state.tx.as_mut().expect("tx checked above");
        tx.next_packet += 1;
        if let Some(block) = &mut tx.block_remaining {
            *block = block.saturating_sub(1);
        }
        if tx.next_packet > packets {
            if tx.bam {
                // BAM has no acknowledgement; completion is
                // the last DT leaving.
                let tx = state.tx.take().expect("tx checked above");
                let _ = tx;
            } else {
                tx.deadline = Some(now.saturating_add(J1939_TP_TIMEOUT_NS));
            }
            break;
        }
        if tx.bam {
            break;
        }
    }
    frames
}

type J1939Offer = (Vec<TxAction>, Vec<CanMessage>, Vec<CanMessage>, Option<i32>);

fn j1939_offer(state: &mut J1939State, ifindex: u32, frame: &CanFrame, now: u64) -> J1939Offer {
    let mut actions = Vec::new();
    let mut messages = Vec::new();
    let mut err_messages = Vec::new();
    let mut pending_error = None;
    let Some(bound) = state.bound else {
        return (actions, messages, err_messages, pending_error);
    };
    if bound.ifindex != ifindex {
        return (actions, messages, err_messages, pending_error);
    }
    let Some((prio, pgn, dest_addr, src_addr)) = j1939_decode(frame) else {
        return (actions, messages, err_messages, pending_error);
    };
    let payload = frame.payload();
    let src_name = j1939_name_for_addr(ifindex, src_addr);
    let local = state.local_addr(ifindex);

    // Address claims update the NAME/address registry for
    // every socket, then deliver like any other PGN.
    if pgn == j1939::PGN_ADDRESS_CLAIMED && payload.len() == 8 && src_addr != j1939::IDLE_ADDR {
        let name = u64::from_le_bytes(payload.try_into().expect("8 bytes checked"));
        // Our own claim looped back to a local socket is
        // not bus validation: a pending local claim stays
        // pending until its 250 ms silence expires.
        let local_pending = J1939_CLAIMS.lock().iter().any(|c| {
            c.ifindex == ifindex && c.name == name && c.addr == src_addr && c.owner.is_some()
        });
        if name != j1939::NO_NAME && !local_pending {
            j1939_register_claim(ifindex, name, src_addr, true, None, None);
        }
    }

    match pgn {
        j1939::PGN_TP_CM | j1939::PGN_ETP_CM => {
            let etp = pgn == j1939::PGN_ETP_CM;
            if payload.is_empty() {
                return (actions, messages, err_messages, pending_error);
            }
            let control = payload[0];
            let cm_pgn = if payload.len() >= 8 {
                u32::from_le_bytes([payload[5], payload[6], payload[7], 0])
            } else {
                j1939::NO_PGN
            };
            match control {
                // RTS (TP 0x10, ETP 0x14) and BAM (0x20).
                0x10 | 0x14 | 0x20 => {
                    let bam = control == 0x20;
                    if !bam && local != Some(dest_addr) {
                        return (actions, messages, err_messages, pending_error);
                    }
                    if cm_pgn > j1939::PGN_MAX
                        || !state.accepts(ifindex, cm_pgn, src_addr, dest_addr)
                    {
                        return (actions, messages, err_messages, pending_error);
                    }
                    let total = if etp {
                        if payload.len() < 8 {
                            return (actions, messages, err_messages, pending_error);
                        }
                        u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]])
                            as usize
                    } else {
                        if payload.len() < 8 {
                            return (actions, messages, err_messages, pending_error);
                        }
                        u16::from_le_bytes([payload[1], payload[2]]) as usize
                    };
                    let prio = state.prio;
                    let abort = |reason, pgn| {
                        (
                            ifindex,
                            j1939_abort(prio, etp, src_addr, dest_addr, reason, pgn),
                            None,
                        )
                    };
                    // `j1939_session_match`: one session per address pair and
                    // type, whatever message it carries.
                    let running = state.rx.iter().position(|s| {
                        s.src_addr == src_addr && s.dest_addr == dest_addr && s.etp == etp
                    });
                    // `j1939_xtp_rx_rts_session_active`: another message is
                    // refused and the running one goes on; the same one again
                    // ends the running one, and starts none.
                    if let Some(running) = running {
                        if state.rx[running].pgn == cm_pgn {
                            state.rx.remove(running);
                        }
                        if !bam {
                            actions.push(abort(J1939_ABORT_BUSY, cm_pgn));
                        }
                        return (actions, messages, err_messages, pending_error);
                    }
                    // `j1939_xtp_rx_rts_session_new`: each protocol has its
                    // sizes.
                    let transport = match etp {
                        true => J1939_MAX_TP + 1..=J1939_MAX_ETP,
                        false => CAN_MAX_DLEN + 1..=J1939_MAX_TP,
                    };
                    let refused = if !transport.contains(&total) {
                        Some(J1939_ABORT_FAULT)
                    } else if total > J1939_MAX_RX {
                        Some(J1939_ABORT_RESOURCE)
                    } else {
                        None
                    };
                    if let Some(reason) = refused {
                        if !bam {
                            actions.push(abort(reason, cm_pgn));
                        }
                        return (actions, messages, err_messages, pending_error);
                    }
                    let block = if etp {
                        0xff
                    } else {
                        u32::from(payload[3].min(payload[4]))
                    };
                    let mut session = J1939RxSession {
                        pgn: cm_pgn,
                        src_addr,
                        src_name,
                        dest_addr,
                        total,
                        data: ByteQueue::new(),
                        next_packet: 1,
                        block_start: 1,
                        since_cts: 0,
                        granted: 0,
                        block,
                        etp,
                        bam,
                        deadline: Some(now.saturating_add(J1939_TP_TIMEOUT_NS)),
                    };
                    if !bam {
                        let cts = j1939_grant(&mut session, state.prio, dest_addr);
                        actions.push((ifindex, cts, None));
                    }
                    state.rx.push(session);
                }
                // CTS (TP 0x11, ETP 0x15).
                0x11 | 0x15 => {
                    // `j1939_tp_cmd_recv`: each protocol has its own CTS.
                    if local != Some(dest_addr) || payload.len() < 8 || etp != (control == 0x15) {
                        return (actions, messages, err_messages, pending_error);
                    }
                    // `j1939_session_get_by_addr`: the peer's address and
                    // the session's type. A broadcast is not
                    // flow-controlled.
                    let Some(tx) = state
                        .tx
                        .as_mut()
                        .filter(|tx| tx.dest_addr == src_addr && tx.etp == etp && !tx.bam)
                    else {
                        return (actions, messages, err_messages, pending_error);
                    };
                    let prio = state.prio;
                    let abort =
                        |reason| j1939_abort(prio, etp, src_addr, dest_addr, reason, cm_pgn);
                    // `j1939_xtp_rx_cmd_bad_pgn`: a grant for another
                    // message is refused, and the transfer goes on.
                    if tx.pgn != cm_pgn {
                        actions.push((ifindex, abort(J1939_ABORT_CTS_PGN), None));
                        return (actions, messages, err_messages, pending_error);
                    }
                    let grant = u32::from(payload[1]);
                    let packet = if etp {
                        u32::from_le_bytes([payload[2], payload[3], payload[4], 0])
                    } else {
                        u32::from(payload[2])
                    };
                    // `session->pkt.block`: a TP message has no more than
                    // 255 packets either.
                    let most = j1939_packets(tx.data.len()).min(0xff);
                    // `j1939_xtp_rx_cts_one` cancels the session, with a
                    // reason to the peer and its errno here, for a grant on
                    // top of one that nothing was sent for, for packet 0
                    // (packets count from 1) and for more packets than the
                    // message has.
                    let refused = if tx.cts_unused {
                        Some(J1939_ABORT_DUP_SEQ)
                    } else if packet == 0 || grant > most {
                        Some(J1939_ABORT_FAULT)
                    } else {
                        None
                    };
                    if let Some(reason) = refused {
                        actions.push((ifindex, abort(reason), None));
                        pending_error = Some(j1939_abort_errno(reason));
                        state.tx = None;
                        return (actions, messages, err_messages, pending_error);
                    }
                    tx.block_remaining = Some(grant);
                    tx.next_packet = packet;
                    tx.block_start = packet;
                    let frames = j1939_tx_pump(state, now);
                    if let Some(tx) = state.tx.as_mut() {
                        tx.cts_unused = frames.is_empty();
                        // A grant that starts past the last packet sends
                        // nothing, and the session then times out.
                        tx.deadline = Some(now.saturating_add(if grant == 0 {
                            J1939_HOLD_TIMEOUT_NS
                        } else {
                            J1939_TP_TIMEOUT_NS
                        }));
                    }
                    actions.reserve_exact(frames.len());
                    for frame in frames {
                        actions.push((ifindex, frame, None));
                    }
                }
                // ETP DPO (0x16): packet offset for the DTs
                // that follow.
                0x16 => {
                    if payload.len() < 8 {
                        return (actions, messages, err_messages, pending_error);
                    }
                    let offset = u32::from_le_bytes([payload[2], payload[3], payload[4], 0]);
                    if let Some(session) = state
                        .rx
                        .iter_mut()
                        .find(|s| s.src_addr == src_addr && s.dest_addr == dest_addr && s.etp)
                    {
                        // `j1939_xtp_rx_cmd_bad_pgn`.
                        if session.pgn != cm_pgn {
                            let refusal = j1939_abort(
                                state.prio,
                                true,
                                src_addr,
                                dest_addr,
                                J1939_ABORT_DPO_PGN,
                                cm_pgn,
                            );
                            actions.push((ifindex, refusal, None));
                            return (actions, messages, err_messages, pending_error);
                        }
                        session.next_packet = offset + 1;
                        session.block_start = session.next_packet;
                        session.since_cts = 0;
                        session.deadline = Some(now.saturating_add(J1939_TP_TIMEOUT_NS));
                    }
                }
                // End of message acknowledgement (TP 0x13,
                // ETP 0x17).
                0x13 | 0x17 => {
                    // `j1939_xtp_rx_cmd_bad_pgn`: one for another message is
                    // refused, and the transfer goes on.
                    if payload.len() >= 8
                        && local == Some(dest_addr)
                        && state.tx.as_ref().is_some_and(|tx| {
                            tx.pgn != cm_pgn && tx.dest_addr == src_addr && tx.etp == etp && !tx.bam
                        })
                    {
                        let refusal = j1939_abort(
                            state.prio,
                            etp,
                            src_addr,
                            dest_addr,
                            J1939_ABORT_OTHER,
                            cm_pgn,
                        );
                        actions.push((ifindex, refusal, None));
                    }
                    if let Some(tx) = state
                        .tx
                        .take_if(|tx| tx.pgn == cm_pgn && tx.dest_addr == src_addr)
                    {
                        if state.errqueue {
                            err_messages.push(CanMessage {
                                data: CanData::piece(tx.data),
                                addr: CanAddr {
                                    ifindex,
                                    name: bound.name,
                                    pgn: tx.pgn,
                                    addr: tx.src_addr,
                                    ..CanAddr::default()
                                },
                            });
                        }
                    }
                }
                // Abort (0xff).
                0xff => {
                    state
                        .rx
                        .retain(|s| !(s.src_addr == src_addr && s.pgn == cm_pgn));
                    if state
                        .tx
                        .as_ref()
                        .is_some_and(|tx| tx.pgn == cm_pgn && tx.dest_addr == src_addr)
                    {
                        state.tx = None;
                        let reason = payload.get(1).copied().unwrap_or(J1939_ABORT_OTHER);
                        pending_error = Some(j1939_abort_errno(reason));
                    }
                }
                _ => {}
            }
            return (actions, messages, err_messages, pending_error);
        }
        j1939::PGN_TP_DT | j1939::PGN_ETP_DT => {
            let etp = pgn == j1939::PGN_ETP_DT;
            if payload.is_empty() {
                return (actions, messages, err_messages, pending_error);
            }
            let seq = payload[0] as u32;
            let Some(index) = state.rx.iter().position(|s| {
                s.src_addr == src_addr && s.etp == etp && (s.bam || local == Some(s.dest_addr))
            }) else {
                return (actions, messages, err_messages, pending_error);
            };
            let session = &mut state.rx[index];
            // TP sequence numbers are absolute; ETP sequence
            // numbers restart within each DPO block, which
            // next_packet already tracks absolutely, so the
            // wire byte is compared modulo the block grant.
            let expected_wire = if etp {
                (session.next_packet - session.block_start + 1) as u8
            } else {
                session.next_packet as u8
            };
            if seq as u8 != expected_wire {
                let session = state.rx.remove(index);
                if !session.bam {
                    if let Some(dest) = local {
                        let mut payload = alloc::vec![0xffu8, 1, 0xff, 0xff, 0xff];
                        payload.extend_from_slice(&session.pgn.to_le_bytes()[..3]);
                        actions.push((
                            ifindex,
                            j1939_frame(
                                state.prio,
                                if etp {
                                    j1939::PGN_ETP_CM
                                } else {
                                    j1939::PGN_TP_CM
                                },
                                src_addr,
                                dest,
                                &payload,
                            ),
                            None,
                        ));
                    }
                }
                pending_error = Some(errno::EPROTO);
                return (actions, messages, err_messages, pending_error);
            }
            let take = (payload.len() - 1).min(session.total - session.data.len());
            // Bytes that came, not those that were announced: one
            // frame asks for no more memory than it has data.
            if session.data.push(&payload[1..1 + take]) < take {
                let session = state.rx.remove(index);
                if let Some(dest) = local.filter(|_| !session.bam) {
                    let refusal = j1939_abort(
                        state.prio,
                        etp,
                        src_addr,
                        dest,
                        J1939_ABORT_RESOURCE,
                        session.pgn,
                    );
                    actions.push((ifindex, refusal, None));
                }
                return (actions, messages, err_messages, pending_error);
            }
            session.next_packet += 1;
            session.since_cts += 1;
            session.deadline = Some(now.saturating_add(J1939_TP_TIMEOUT_NS));
            if session.data.len() >= session.total {
                let session = state.rx.remove(index);
                messages.push(CanMessage {
                    data: Arc::new(CanData::Blocks(session.data)),
                    addr: CanAddr {
                        ifindex,
                        name: session.src_name,
                        pgn: session.pgn,
                        addr: src_addr,
                        ..CanAddr::default()
                    },
                });
                if !session.bam {
                    if let Some(dest) = local {
                        let ack = if etp {
                            let mut payload = alloc::vec![0x17u8];
                            payload.extend_from_slice(&(session.total as u32).to_le_bytes());
                            payload.extend_from_slice(&session.pgn.to_le_bytes()[..3]);
                            j1939_frame(state.prio, j1939::PGN_ETP_CM, src_addr, dest, &payload)
                        } else {
                            let mut payload = alloc::vec![0x13u8];
                            payload.extend_from_slice(&(session.total as u16).to_le_bytes());
                            payload.push(j1939_packets(session.total) as u8);
                            payload.push(0xff);
                            payload.extend_from_slice(&session.pgn.to_le_bytes()[..3]);
                            j1939_frame(state.prio, j1939::PGN_TP_CM, src_addr, dest, &payload)
                        };
                        actions.push((ifindex, ack, None));
                    }
                }
            } else if !session.bam && session.since_cts >= session.granted {
                if let Some(src) = local {
                    let cts = j1939_grant(session, state.prio, src);
                    actions.push((ifindex, cts, None));
                }
            }
            return (actions, messages, err_messages, pending_error);
        }
        _ => {}
    }

    if state.accepts(ifindex, pgn, src_addr, dest_addr) {
        let _ = prio;
        messages.push(CanMessage {
            data: CanData::piece(payload.to_vec()),
            addr: CanAddr {
                ifindex,
                name: src_name,
                pgn,
                addr: src_addr,
                ..CanAddr::default()
            },
        });
    }
    (actions, messages, err_messages, pending_error)
}

fn j1939_tick(state: &mut J1939State, now: u64, origin: Origin) -> (Vec<TxAction>, Option<i32>) {
    let mut actions = Vec::new();
    let mut pending_error = None;
    let Some(bound) = state.bound else {
        return (actions, pending_error);
    };
    if state
        .tx
        .as_ref()
        .is_some_and(|tx| tx.deadline.is_some_and(|d| d <= now))
    {
        if state.tx.as_ref().is_some_and(|tx| tx.bam) {
            for frame in j1939_tx_pump(state, now) {
                actions.push((bound.ifindex, frame, Some(origin)));
            }
        } else {
            let tx = state.tx.take().expect("tx checked above");
            pending_error = Some(j1939_abort_errno(J1939_ABORT_TIMEOUT));
            let abort = j1939_abort(
                state.prio,
                tx.etp,
                tx.dest_addr,
                tx.src_addr,
                J1939_ABORT_TIMEOUT,
                tx.pgn,
            );
            actions.push((bound.ifindex, abort, Some(origin)));
        }
    }
    let local = state.local_addr(bound.ifindex);
    let mut i = 0;
    while i < state.rx.len() {
        if state.rx[i].deadline.is_some_and(|d| d <= now) {
            let session = state.rx.remove(i);
            if !session.bam {
                if let Some(dest) = local {
                    let mut payload = alloc::vec![0xffu8, 3, 0xff, 0xff, 0xff];
                    payload.extend_from_slice(&session.pgn.to_le_bytes()[..3]);
                    actions.push((
                        bound.ifindex,
                        j1939_frame(
                            state.prio,
                            if session.etp {
                                j1939::PGN_ETP_CM
                            } else {
                                j1939::PGN_TP_CM
                            },
                            session.src_addr,
                            dest,
                            &payload,
                        ),
                        Some(origin),
                    ));
                }
            }
        } else {
            i += 1;
        }
    }
    (actions, pending_error)
}

fn j1939_has_timer(state: &J1939State) -> bool {
    state.tx.as_ref().is_some_and(|tx| tx.deadline.is_some())
        || state.rx.iter().any(|s| s.deadline.is_some())
}

// ── Socket core ──────────────────────────────────────────────────

enum ProtoState {
    Raw,
    Bcm(BcmState),
    Isotp(IsotpState),
    J1939(J1939State),
}

impl ProtoState {
    fn new(protocol: u32, sock: u64) -> Self {
        match protocol {
            CAN_BCM => Self::Bcm(BcmState::default()),
            CAN_ISOTP => Self::Isotp(IsotpState::new(sock)),
            CAN_J1939 => Self::J1939(J1939State::default()),
            _ => Self::Raw,
        }
    }
}

fn enqueue_locked(inner: &mut SockInner, message: CanMessage) -> bool {
    // `__sock_queue_rcv_skb`: the last one may go over.
    if inner.rmem >= inner.rcvbuf {
        return false;
    }
    let charge = message.data.len() + crate::raw_sock::SKB_TRUESIZE_OVERHEAD;
    inner.rmem += charge;
    narf_memory::debug_assert_shared(&*message.data);
    narf_memory::debug_assert_shared(message.data.first_part());
    inner.queue.push_back(message);
    true
}

fn enqueue_err_locked(inner: &mut SockInner, message: CanMessage) {
    // The error queue is bounded by the same receive buffer
    // accounting in Linux; a full queue drops the report.
    if inner.err_queue.len() < 16 {
        inner.err_queue.push_back(message);
    }
}

impl CanSock {
    pub fn protocol(&self) -> u32 {
        self.protocol
    }

    fn wake_readers(&self) {
        let mask = self.poll_mask();
        self.readiness
            .set(mask, !mask & (POLL_IN | POLL_OUT | POLL_ERR));
    }

    /// A transfer is over: `wake_up_interruptible(&so->wait)`.
    /// Also when another one has begun meanwhile.
    fn wake_senders(&self) {
        self.wake_readers();
        self.readiness.notify(POLL_OUT);
    }

    fn has_timer(&self) -> bool {
        let inner = self.inner.lock();
        if inner.released {
            return false;
        }
        match &inner.proto {
            ProtoState::Raw => false,
            ProtoState::Bcm(state) => bcm_has_timer(state),
            // Its deadlines have a timer of their own.
            ProtoState::Isotp(_) => false,
            ProtoState::J1939(state) => j1939_has_timer(state),
        }
    }

    /// Has the ISO-TP timer look after this socket.
    fn arm_isotp(&self) {
        let next = match &self.inner.lock().proto {
            ProtoState::Isotp(state) => state.next_timer(),
            _ => None,
        };
        if let Some(at) = next {
            arm_isotp_timer(at);
        }
    }

    fn arm_timers(&self) {
        self.arm_isotp();
        if self.has_timer() {
            arm_timer();
        }
    }

    fn tick(&self, now: u64) -> Vec<TxAction> {
        let (actions, queued) = {
            let mut inner = self.inner.lock();
            if inner.released {
                return Vec::new();
            }
            let (actions, messages, err_messages, pending_error) = match &mut inner.proto {
                ProtoState::Raw => (Vec::new(), Vec::new(), Vec::new(), None),
                ProtoState::Bcm(state) => {
                    let (actions, messages) = bcm_tick(state, now, self.id.into());
                    (actions, messages, Vec::new(), None)
                }
                ProtoState::Isotp(state) => {
                    let out = state.tick(now);
                    (out.actions, out.messages, Vec::new(), out.error)
                }
                ProtoState::J1939(state) => {
                    let (actions, pending_error) = j1939_tick(state, now, self.id.into());
                    (actions, Vec::new(), Vec::new(), pending_error)
                }
            };
            let mut queued = false;
            for message in messages {
                queued |= enqueue_locked(&mut inner, message);
            }
            for message in err_messages {
                enqueue_err_locked(&mut inner, message);
                queued = true;
            }
            if pending_error.is_some() {
                inner.pending_error = pending_error;
                queued = true;
            }
            (actions, queued)
        };
        // A transfer that timed out left its error.
        if queued && self.protocol == CAN_ISOTP {
            self.wake_senders();
        } else if queued || !actions.is_empty() {
            self.wake_readers();
        }
        actions
    }

    /// `bind` for every protocol: `CAN_RAW` and `CAN_ISOTP`
    /// and `CAN_J1939` bind; `CAN_BCM` is `sock_no_bind`
    /// (it connects instead).
    pub fn bind_addr(&self, addr: CanAddr) -> Result<(), i32> {
        match self.protocol {
            CAN_RAW => self.bind(addr.ifindex),
            CAN_BCM => Err(errno::EOPNOTSUPP),
            CAN_ISOTP => self.isotp_bind(addr),
            CAN_J1939 => {
                if addr.ifindex == 0 || self.net_ns_id != 0 || device_info(addr.ifindex).is_none() {
                    return Err(errno::ENODEV);
                }
                if addr.pgn != j1939::NO_PGN
                    && (addr.pgn > j1939::PGN_MAX
                        || (j1939_is_pdu1(addr.pgn) && addr.pgn & 0xff != 0))
                {
                    return Err(errno::EINVAL);
                }
                let mut inner = self.inner.lock();
                let ProtoState::J1939(state) = &mut inner.proto else {
                    return Err(errno::EINVAL);
                };
                // Re-binding is the address-claim restart
                // path in Linux, so it replaces the local
                // address and keeps peer/filters.
                state.bound = Some(addr);
                inner.bound_ifindex = addr.ifindex;
                Ok(())
            }
            _ => Err(errno::EINVAL),
        }
    }

    /// `connect` for every protocol: `CAN_BCM` connects to
    /// an interface, `CAN_J1939` sets the default peer;
    /// `CAN_RAW`/`CAN_ISOTP` are `sock_no_connect`.
    pub fn connect_addr(&self, addr: CanAddr) -> Result<(), i32> {
        match self.protocol {
            CAN_BCM => {
                if addr.ifindex != 0 && (self.net_ns_id != 0 || device_info(addr.ifindex).is_none())
                {
                    return Err(errno::ENODEV);
                }
                let mut inner = self.inner.lock();
                let ProtoState::Bcm(state) = &mut inner.proto else {
                    return Err(errno::EINVAL);
                };
                state.connected_ifindex = Some(addr.ifindex);
                inner.bound_ifindex = addr.ifindex;
                Ok(())
            }
            CAN_J1939 => {
                if addr.pgn != j1939::NO_PGN
                    && (addr.pgn > j1939::PGN_MAX
                        || (j1939_is_pdu1(addr.pgn) && addr.pgn & 0xff != 0))
                {
                    return Err(errno::EINVAL);
                }
                let mut inner = self.inner.lock();
                let ProtoState::J1939(state) = &mut inner.proto else {
                    return Err(errno::EINVAL);
                };
                if let Some(bound) = state.bound {
                    if addr.ifindex != 0 && addr.ifindex != bound.ifindex {
                        return Err(errno::EINVAL);
                    }
                }
                state.peer = Some(addr);
                Ok(())
            }
            _ => Err(errno::EOPNOTSUPP),
        }
    }

    /// `can_getname` for the local address.
    pub fn local_addr(&self) -> CanAddr {
        let inner = self.inner.lock();
        match &inner.proto {
            ProtoState::Raw => CanAddr {
                ifindex: inner.bound_ifindex,
                ..CanAddr::default()
            },
            ProtoState::Bcm(state) => CanAddr {
                ifindex: state.connected_ifindex.unwrap_or(0),
                ..CanAddr::default()
            },
            ProtoState::Isotp(state) => state.bound.unwrap_or_default(),
            ProtoState::J1939(state) => {
                let mut addr = state.bound.unwrap_or_default();
                if addr.name != j1939::NO_NAME {
                    if let Some(claimed) = j1939_claimed_addr(addr.ifindex, addr.name) {
                        addr.addr = claimed;
                    }
                }
                addr
            }
        }
    }

    /// `can_getname` for the peer address.
    pub fn peer_addr(&self) -> Result<CanAddr, i32> {
        let inner = self.inner.lock();
        match &inner.proto {
            ProtoState::Bcm(state) => state
                .connected_ifindex
                .map(|ifindex| CanAddr {
                    ifindex,
                    ..CanAddr::default()
                })
                .ok_or(errno::ENOTCONN),
            ProtoState::J1939(state) => state.peer.ok_or(errno::ENOTCONN),
            _ => Err(errno::EOPNOTSUPP),
        }
    }

    /// `sendmsg` for every protocol.
    pub fn send_msg(&self, buf: &[u8], addr: Option<CanAddr>) -> Result<usize, i32> {
        match self.protocol {
            CAN_RAW => self.send(buf, addr.map(|a| a.ifindex)),
            CAN_BCM => self.bcm_send(buf),
            CAN_ISOTP => self.isotp_start(buf).map(|_| buf.len()),
            CAN_J1939 => self.j1939_send(buf, addr),
            _ => Err(errno::EINVAL),
        }
    }

    /// `recvmsg` for every protocol: `(copied, full_len,
    /// peer address)`. With `errqueue`, drains the
    /// `MSG_ERRQUEUE` reports instead of the receive queue.
    pub fn recv_msg(
        &self,
        buf: &mut [u8],
        peek: bool,
        errqueue: bool,
    ) -> Result<(usize, usize, CanAddr), i32> {
        let message = {
            let mut inner = self.inner.lock();
            let queue = if errqueue {
                &mut inner.err_queue
            } else {
                &mut inner.queue
            };
            let Some(message) = queue.front().cloned() else {
                if !errqueue {
                    if let Some(error) = inner.pending_error.take() {
                        return Err(error);
                    }
                }
                return Err(errno::EAGAIN);
            };
            if !peek {
                queue.pop_front();
                if !errqueue {
                    inner.rmem = inner.rmem.saturating_sub(
                        message.data.len() + crate::raw_sock::SKB_TRUESIZE_OVERHEAD,
                    );
                }
            }
            message
        };
        self.wake_readers();
        let copied = message.data.copy_to(buf);
        Ok((copied, message.data.len(), message.addr))
    }

    pub fn set_broadcast(&self, value: bool) {
        let mut inner = self.inner.lock();
        inner.broadcast = value;
        if let ProtoState::J1939(state) = &mut inner.proto {
            state.broadcast = value;
        }
    }

    pub fn broadcast(&self) -> bool {
        self.inner.lock().broadcast
    }

    // ISO-TP options. Linux requires them before bind
    // (`-EISCONN` afterwards).
    pub fn isotp_options(&self) -> Option<IsotpOptions> {
        match &self.inner.lock().proto {
            ProtoState::Isotp(state) => Some(state.opts),
            _ => None,
        }
    }

    pub fn set_isotp_options(&self, mut opts: IsotpOptions) -> Result<(), i32> {
        const BROADCAST: u32 = isotp::SF_BROADCAST | isotp::CF_BROADCAST;
        let mut inner = self.inner.lock();
        let ProtoState::Isotp(state) = &mut inner.proto else {
            return Err(errno::ENOPROTOOPT);
        };
        if state.bound.is_some() {
            return Err(errno::EISCONN);
        }
        // "no separate rx_ext_address is given => use ext_address"
        if opts.flags & isotp::RX_EXT_ADDR == 0 {
            opts.rx_ext_address = opts.ext_address;
        }
        // "these broadcast flags are not allowed together": the
        // options are taken without the second, and refused.
        let is_wrong = opts.flags & BROADCAST == BROADCAST;
        if is_wrong {
            opts.flags &= !isotp::CF_BROADCAST;
        }
        match opts.frame_txtime {
            0 => {}
            isotp::FRAME_TXTIME_ZERO => state.frame_txtime_ns = 0,
            ns => state.frame_txtime_ns = ns,
        }
        state.opts = opts;
        if is_wrong {
            return Err(errno::EINVAL);
        }
        Ok(())
    }

    pub fn isotp_fc_options(&self) -> Option<IsotpFcOptions> {
        match &self.inner.lock().proto {
            ProtoState::Isotp(state) => Some(state.fc),
            _ => None,
        }
    }

    pub fn set_isotp_fc_options(&self, fc: IsotpFcOptions) -> Result<(), i32> {
        let mut inner = self.inner.lock();
        let ProtoState::Isotp(state) = &mut inner.proto else {
            return Err(errno::ENOPROTOOPT);
        };
        if state.bound.is_some() {
            return Err(errno::EISCONN);
        }
        state.fc = fc;
        Ok(())
    }

    pub fn isotp_ll_options(&self) -> Option<IsotpLlOptions> {
        match &self.inner.lock().proto {
            ProtoState::Isotp(state) => Some(state.ll),
            _ => None,
        }
    }

    pub fn set_isotp_ll_options(&self, ll: IsotpLlOptions) -> Result<(), i32> {
        if ll.mtu != CAN_MTU as u8 && ll.mtu != CANFD_MTU as u8 {
            return Err(errno::EINVAL);
        }
        if !matches!(ll.tx_dl, 8 | 12 | 16 | 20 | 24 | 32 | 48 | 64) {
            return Err(errno::EINVAL);
        }
        if ll.mtu == CAN_MTU as u8 && (ll.tx_dl > CAN_MAX_DLEN as u8 || ll.tx_flags != 0) {
            return Err(errno::EINVAL);
        }
        let mut inner = self.inner.lock();
        let ProtoState::Isotp(state) = &mut inner.proto else {
            return Err(errno::ENOPROTOOPT);
        };
        if state.bound.is_some() {
            return Err(errno::EISCONN);
        }
        state.ll = ll;
        Ok(())
    }

    /// `force_tx_stmin` and `force_rx_stmin`, in ns.
    pub fn isotp_stmin(&self) -> Option<(u32, u32)> {
        match &self.inner.lock().proto {
            ProtoState::Isotp(state) => Some((state.tx_stmin_ns, state.rx_stmin_ns)),
            _ => None,
        }
    }

    pub fn set_isotp_stmin(&self, tx: bool, ns: u32) -> Result<(), i32> {
        let mut inner = self.inner.lock();
        let ProtoState::Isotp(state) = &mut inner.proto else {
            return Err(errno::ENOPROTOOPT);
        };
        if state.bound.is_some() {
            return Err(errno::EISCONN);
        }
        if tx {
            state.tx_stmin_ns = ns;
        } else {
            state.rx_stmin_ns = ns;
        }
        Ok(())
    }

    // J1939 options.
    pub fn j1939_filters(&self) -> Option<Vec<J1939Filter>> {
        match &self.inner.lock().proto {
            ProtoState::J1939(state) => Some(state.filters.clone()),
            _ => None,
        }
    }

    pub fn set_j1939_filters(&self, filters: Vec<J1939Filter>) -> Result<(), i32> {
        let mut inner = self.inner.lock();
        let ProtoState::J1939(state) = &mut inner.proto else {
            return Err(errno::ENOPROTOOPT);
        };
        state.filters = filters;
        Ok(())
    }

    pub fn j1939_promisc(&self) -> Option<bool> {
        match &self.inner.lock().proto {
            ProtoState::J1939(state) => Some(state.promisc),
            _ => None,
        }
    }

    pub fn set_j1939_promisc(&self, value: bool) -> Result<(), i32> {
        let mut inner = self.inner.lock();
        let ProtoState::J1939(state) = &mut inner.proto else {
            return Err(errno::ENOPROTOOPT);
        };
        state.promisc = value;
        Ok(())
    }

    pub fn j1939_prio(&self) -> Option<u8> {
        match &self.inner.lock().proto {
            ProtoState::J1939(state) => Some(state.prio),
            _ => None,
        }
    }

    pub fn set_j1939_prio(&self, prio: u8) -> Result<(), i32> {
        if prio > j1939::PRIO_MAX {
            return Err(errno::EINVAL);
        }
        let mut inner = self.inner.lock();
        let ProtoState::J1939(state) = &mut inner.proto else {
            return Err(errno::ENOPROTOOPT);
        };
        state.prio = prio;
        Ok(())
    }

    pub fn j1939_errqueue(&self) -> Option<bool> {
        match &self.inner.lock().proto {
            ProtoState::J1939(state) => Some(state.errqueue),
            _ => None,
        }
    }

    pub fn set_j1939_errqueue(&self, value: bool) -> Result<(), i32> {
        let mut inner = self.inner.lock();
        let ProtoState::J1939(state) = &mut inner.proto else {
            return Err(errno::ENOPROTOOPT);
        };
        state.errqueue = value;
        Ok(())
    }
}

// ── Sockets ──────────────────────────────────────────────────────

struct SockInner {
    bound_ifindex: u32,
    /// `CAN_RAW` receive registration happens at bind in
    /// Linux (`can_rx_register` in `raw_bind`); an unbound
    /// raw socket receives nothing, while bound-to-0
    /// receives from every device.
    raw_bound: bool,
    options: CanSocketOptions,
    filters: Vec<CanFilter>,
    queue: TcbQueue<CanMessage>,
    err_queue: TcbQueue<CanMessage>,
    rmem: usize,
    rcvbuf: usize,
    released: bool,
    broadcast: bool,
    pending_error: Option<i32>,
    proto: ProtoState,
}

/// A `PF_CAN`/`CAN_RAW` socket (`struct can_sock` +
/// `struct raw_sock` in Linux).
pub struct CanSock {
    id: u64,
    net_ns_id: u64,
    protocol: u32,
    inner: IrqSafeSpinLock<SockInner>,
    readiness: Readiness,
}

impl core::fmt::Debug for CanSock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CanSock")
            .field("id", &self.id)
            .field("protocol", &self.protocol)
            .field("net_ns_id", &self.net_ns_id)
            .finish_non_exhaustive()
    }
}

static NEXT_SOCK_ID: AtomicU64 = AtomicU64::new(1);
static SOCKS: IrqSafeSpinLock<TcbVec<Weak<CanSock>>> = IrqSafeSpinLock::new(TcbVec::new());

fn live_socks() -> Vec<Arc<CanSock>> {
    SOCKS.lock().retain(|w| w.strong_count() != 0);
    narf_lib::sync::snapshot_pre_reserved(
        || SOCKS.lock(),
        |socks| socks.len(),
        |socks, live| live.extend(socks.iter().filter_map(Weak::upgrade)),
    )
}

impl CanSock {
    /// `can_create` plus the protocol's create: unbound,
    /// loopback on, one accept-all filter for `CAN_RAW`.
    pub fn create(net_ns_id: u64, rcvbuf: usize) -> Arc<Self> {
        Self::create_proto(net_ns_id, rcvbuf, CAN_RAW)
    }

    pub fn create_proto(net_ns_id: u64, rcvbuf: usize, protocol: u32) -> Arc<Self> {
        let id = NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed);
        let sock = Arc::new(Self {
            id,
            net_ns_id,
            protocol,
            inner: IrqSafeSpinLock::new(SockInner {
                bound_ifindex: 0,
                raw_bound: false,
                options: CanSocketOptions::default(),
                filters: alloc::vec![CanFilter::ALL],
                queue: TcbQueue::new(),
                err_queue: TcbQueue::new(),
                rmem: 0,
                rcvbuf,
                released: false,
                broadcast: false,
                pending_error: None,
                proto: ProtoState::new(protocol, id),
            }),
            readiness: Readiness::new(POLL_OUT),
        });
        lock_with_spare(|| SOCKS.lock(), 1).push(Arc::downgrade(&sock));
        sock
    }

    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    pub fn poll_mask(&self) -> u32 {
        let inner = self.inner.lock();
        let mut mask = 0;
        let tx_busy = match &inner.proto {
            ProtoState::Isotp(state) => state.tx.is_some(),
            ProtoState::J1939(state) => state.tx.is_some(),
            _ => false,
        };
        if !tx_busy {
            mask |= POLL_OUT;
        }
        if !inner.queue.is_empty() {
            mask |= POLL_IN;
        }
        if inner.pending_error.is_some() || !inner.err_queue.is_empty() {
            mask |= POLL_ERR;
        }
        mask
    }

    /// Bytes queued for receive (`SIOCINQ` shape).
    pub fn inq(&self) -> usize {
        self.inner
            .lock()
            .queue
            .front()
            .map_or(0, |message| message.data.len())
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
    /// One that is down reports ENETDOWN at once.
    pub fn bind(&self, ifindex: u32) -> Result<(), i32> {
        let device = device_info(ifindex).filter(|_| self.net_ns_id == 0);
        if ifindex != 0 && device.is_none() {
            return Err(errno::ENODEV);
        }
        let is_down = device.is_some_and(|device| !device.up);
        {
            let mut inner = self.inner.lock();
            inner.bound_ifindex = ifindex;
            inner.raw_bound = true;
            if is_down {
                inner.pending_error = Some(errno::ENETDOWN);
            }
        }
        if is_down {
            self.wake_readers();
        }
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
        let fd_capable = device_info(ifindex).ok_or(errno::ENXIO)?.fd_capable;
        if frame.is_fd() && !fd_capable {
            return Err(errno::EMSGSIZE);
        }
        transmit_frame(ifindex, &frame, Some(self.id.into()))?;
        Ok(buf.len())
    }

    /// Dequeue one received frame: `(copied, full_len,
    /// ifindex)`. `peek` leaves it queued. The `CAN_RAW`
    /// shape of [`Self::recv_msg`].
    pub fn recv(&self, buf: &mut [u8], peek: bool) -> Result<(usize, usize, u32), i32> {
        let (copied, full_len, addr) = self.recv_msg(buf, peek, false)?;
        Ok((copied, full_len, addr.ifindex))
    }

    /// Queue one frame if this socket's protocol admits
    /// it. `origin` is the sending socket's id for locally
    /// transmitted frames, `None` for wire reception.
    /// Protocol responses (flow control, CTS, …) are
    /// transmitted after the socket lock drops.
    fn offer(&self, ifindex: u32, frame: &CanFrame, origin: Option<Origin>) {
        if self.net_ns_id != 0 {
            return;
        }
        // A transport socket never receives its own frames: they
        // tell an ISO-TP one that they went out. BCM
        // subscriptions do see local transmissions, and CAN_RAW
        // decides by its loopback options below.
        let own = origin.filter(|origin| origin.sock == self.id);
        if own.is_some() && self.protocol == CAN_J1939 {
            return;
        }
        let now = now_ns();
        // Whether a transfer is over, for the ones that wait to send.
        let mut ended = false;
        let (mut actions, queued) = {
            let mut inner = self.inner.lock();
            if inner.released {
                return;
            }
            let (actions, messages, err_messages, pending_error) = match &mut inner.proto {
                ProtoState::Raw => {
                    let mut messages = Vec::new();
                    if inner.raw_bound
                        && (inner.bound_ifindex == 0 || inner.bound_ifindex == ifindex)
                    {
                        let admit = if frame.is_error() {
                            let class = frame.error_class().unwrap_or(0);
                            inner.options.err_filter & class != 0
                        } else {
                            let loopback_ok = match (own, origin) {
                                (Some(_), _) => {
                                    inner.options.loopback && inner.options.recv_own_msgs
                                }
                                (None, Some(_)) => inner.options.loopback,
                                (None, None) => true,
                            };
                            let fd_ok = !frame.is_fd() || inner.options.fd_frames;
                            let matched = if inner.options.join_filters {
                                !inner.filters.is_empty()
                                    && inner.filters.iter().all(|f| f.matches(frame.can_id))
                            } else {
                                inner.filters.iter().any(|f| f.matches(frame.can_id))
                            };
                            loopback_ok && fd_ok && matched
                        };
                        if admit {
                            messages.push(CanMessage {
                                data: CanData::piece(frame.pack()),
                                addr: CanAddr {
                                    ifindex,
                                    ..CanAddr::default()
                                },
                            });
                        }
                    }
                    (Vec::new(), messages, Vec::new(), None)
                }
                ProtoState::Bcm(state) => {
                    if frame.is_error() {
                        (Vec::new(), Vec::new(), Vec::new(), None)
                    } else {
                        (
                            Vec::new(),
                            bcm_offer(state, ifindex, frame, now),
                            Vec::new(),
                            None,
                        )
                    }
                }
                ProtoState::Isotp(state) => {
                    let was_sending = state.tx.is_some();
                    let mut out = IsotpOut::default();
                    match own {
                        Some(origin) => state.echo(origin.uid, now, &mut out),
                        None => state.receive(ifindex, frame, now, &mut out),
                    }
                    ended = was_sending && state.tx.is_none();
                    (out.actions, out.messages, Vec::new(), out.error)
                }
                ProtoState::J1939(state) => j1939_offer(state, ifindex, frame, now),
            };
            let mut queued = false;
            for message in messages {
                queued |= enqueue_locked(&mut inner, message);
            }
            for message in err_messages {
                enqueue_err_locked(&mut inner, message);
                queued = true;
            }
            if pending_error.is_some() {
                inner.pending_error = pending_error;
                queued = true;
            }
            (actions, queued)
        };
        for action in &mut actions {
            if action.2.is_none() {
                action.2 = Some(self.id.into());
            }
        }
        if ended {
            self.wake_senders();
        } else if queued || !actions.is_empty() {
            self.wake_readers();
        }
        self.arm_timers();
        queue_tx_actions(actions);
    }

    /// Test-only: whether every domain can read what is queued.
    #[cfg(feature = "kernel-test")]
    pub(crate) fn __queue_is_shared(&self) -> bool {
        let inner = self.inner.lock();
        !inner.queue.is_empty()
            && inner.queue.iter().all(|message| {
                narf_memory::is_shared(&*message.data)
                    && narf_memory::is_shared(message.data.first_part())
            })
    }

    /// Protocol release: leave the fan-out set, cancel
    /// tasks and sessions. A validated J1939 NAME/address
    /// assignment outlives the socket, as in Linux.
    pub fn release(&self) {
        {
            let mut inner = self.inner.lock();
            inner.released = true;
            inner.queue.clear();
            inner.err_queue.clear();
            inner.rmem = 0;
            inner.pending_error = None;
            match &mut inner.proto {
                ProtoState::Raw => {}
                ProtoState::Bcm(state) => {
                    state.tx.clear();
                    state.rx.clear();
                    state.connected_ifindex = None;
                }
                ProtoState::Isotp(state) => {
                    state.end_tx(errno::ECOMM);
                    state.rx = None;
                    state.bound = None;
                }
                ProtoState::J1939(state) => {
                    state.tx = None;
                    state.rx.clear();
                }
            }
        }
        J1939_CLAIMS.lock().iter_mut().for_each(|claim| {
            if claim.owner == Some(self.id) {
                claim.owner = None;
            }
        });
        self.readiness.set(POLL_OUT, POLL_IN | POLL_ERR);
        self.readiness.notify(POLL_OUT);
        SOCKS
            .lock()
            .retain(|w| w.upgrade().is_some_and(|sock| !core::ptr::eq(&*sock, self)));
    }

    /// The device `ifindex` was taken down: a socket bound to
    /// it gets ENETDOWN. J1939 ends its transfers too.
    fn device_down(&self, ifindex: u32) {
        {
            let mut inner = self.inner.lock();
            if inner.released || inner.bound_ifindex != ifindex {
                return;
            }
            inner.pending_error = Some(errno::ENETDOWN);
            if let ProtoState::J1939(state) = &mut inner.proto {
                state.tx = None;
                state.rx.clear();
            }
        }
        self.wake_readers();
    }

    /// The device `ifindex` left: a socket bound to it is
    /// bound no longer and gets ENODEV.
    fn device_gone(&self, ifindex: u32) {
        {
            let mut inner = self.inner.lock();
            if inner.released || inner.bound_ifindex != ifindex {
                return;
            }
            inner.bound_ifindex = 0;
            inner.raw_bound = false;
            // `raw_notify`: `ro->count = 0`.
            inner.filters.clear();
            inner.pending_error = Some(errno::ENODEV);
            match &mut inner.proto {
                ProtoState::Raw => {}
                ProtoState::Bcm(state) => *state = BcmState::default(),
                ProtoState::Isotp(state) => {
                    state.end_tx(errno::ECOMM);
                    state.rx = None;
                    state.bound = None;
                }
                ProtoState::J1939(state) => {
                    state.tx = None;
                    state.rx.clear();
                    state.bound = None;
                }
            }
        }
        self.wake_senders();
    }

    pub fn set_rcvbuf(&self, rcvbuf: usize) {
        self.inner.lock().rcvbuf = rcvbuf;
    }
}

/// A frame arrived from the wire of `dev`: count it and fan
/// out to the sockets.
pub fn deliver_rx(dev: DevUid, frame: &CanFrame) {
    let _stack = crate::crossing::into_stack();
    let ifindex = {
        let mut devices = DEVICES.lock();
        let Some(entry) = devices.iter_mut().find(|e| e.dev == dev) else {
            return;
        };
        entry.stats.rx_frames += 1;
        entry.stats.rx_bytes += frame.len as u64;
        entry.ifindex
    };
    if let Some(ifindex) = ifindex {
        fan_out(ifindex, frame, None);
    }
}

/// A frame of device `ifindex` for the sockets, looped back
/// from a local transmit if `origin` is set.
fn fan_out(ifindex: u32, frame: &CanFrame, origin: Option<Origin>) {
    for sock in live_socks() {
        sock.offer(ifindex, frame, origin);
    }
}

/// A controller error event: sockets whose error filter
/// admits the class receive the error frame.
fn deliver_error(ifindex: u32, class: u32, detail: [u8; CAN_MAX_DLEN]) {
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

    #[derive(Debug)]
    struct FakeDevice {
        sent: IrqSafeSpinLock<Vec<CanFrame>>,
        up: IrqSafeSpinLock<bool>,
    }
    impl Default for FakeDevice {
        fn default() -> Self {
            Self {
                sent: IrqSafeSpinLock::new(Vec::new()),
                up: IrqSafeSpinLock::new(false),
            }
        }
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
        // `raw_bind` reports that the device is down.
        let mut buf = [0u8; 72];
        assert_eq!(tx.recv(&mut buf, false), Err(errno::ENETDOWN));
        assert_eq!(rx.recv(&mut buf, false), Err(errno::ENETDOWN));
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
        let dev = crate::iface::uid_of(&name).expect("uid");
        deliver_rx(dev, &wire);
        assert!(rx.recv(&mut buf, false).is_ok());

        // Error frames need the error filter.
        deliver_error(ifindex, can_err::BUSOFF, [0; 8]);
        assert_eq!(rx.recv(&mut buf, false), Err(errno::EAGAIN));
        rx.set_err_filter(can_err::BUSOFF).expect("err filter");
        report_state(dev, CanState::BusOff);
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
        // `raw_notify` on NETDEV_DOWN.
        assert_eq!(rx.recv(&mut buf, false), Err(errno::ENETDOWN));

        tx.release();
        rx.release();
        assert!(unregister_device(&name));
    }
    fn up_device() -> (String, u32, StdArc<FakeDevice>) {
        let device = StdArc::new(FakeDevice::default());
        let (name, ifindex) =
            register_device("can%d", "fake_can", true, device.clone()).expect("register");
        assert!(crate::iface::set_link_state(&name, true));
        (name, ifindex, device)
    }

    /// Blocking-recv shape for fixtures: a local peer's
    /// response may complete on another thread's drain, so
    /// spin (driving the timer) until the message lands.
    fn recv_eventually(sock: &CanSock, buf: &mut [u8]) -> (usize, usize, CanAddr) {
        for _ in 0..10_000_000 {
            match sock.recv_msg(buf, false, false) {
                Ok(result) => return result,
                Err(errno::EAGAIN) => {
                    tick(now_ns());
                    core::hint::spin_loop();
                }
                Err(e) => panic!("recv failed: {e}"),
            }
        }
        panic!("recv timed out");
    }

    fn wait_tx_idle(sock: &CanSock) {
        for _ in 0..10_000_000 {
            if sock.poll_mask() & POLL_OUT != 0 {
                return;
            }
            tick(now_ns());
            core::hint::spin_loop();
        }
        panic!("tx never went idle");
    }

    fn bcm_msg(
        opcode: u32,
        flags: u32,
        count: u32,
        ival1_ns: u64,
        ival2_ns: u64,
        can_id: u32,
        frames: &[CanFrame],
    ) -> Vec<u8> {
        bcm_build(
            opcode, flags, count, ival1_ns, ival2_ns, can_id, frames, false,
        )
    }

    #[test]
    fn bcm_cyclic_content_filter_and_timeout() {
        let (name, ifindex, device) = up_device();
        let tx = CanSock::create_proto(0, 1 << 20, CAN_BCM);
        let rx = CanSock::create_proto(0, 1 << 20, CAN_BCM);
        // BCM connects; it does not bind.
        assert_eq!(
            tx.bind_addr(CanAddr {
                ifindex,
                ..CanAddr::default()
            }),
            Err(errno::EOPNOTSUPP)
        );
        for sock in [&tx, &rx] {
            sock.connect_addr(CanAddr {
                ifindex,
                ..CanAddr::default()
            })
            .expect("connect");
        }
        // RX content filter: every data byte is relevant,
        // 100 ms absence is a timeout.
        let mut mask = CanFrame {
            can_id: 0x42,
            len: 8,
            flags: 0,
            data: [0; CANFD_MAX_DLEN],
        };
        mask.data[..8].fill(0xff);
        rx.send_msg(
            &bcm_msg(
                bcm::RX_SETUP,
                bcm::SETTIMER,
                0,
                100_000_000,
                0,
                0x42,
                &[mask],
            ),
            None,
        )
        .expect("rx setup");

        let frame = CanFrame::unpack(&classic(0x42, &[1, 2, 3])).expect("frame");
        tx.send_msg(
            &bcm_msg(
                bcm::TX_SETUP,
                bcm::SETTIMER | bcm::STARTTIMER | bcm::TX_COUNTEVT,
                2,
                10_000_000,
                0,
                0x42,
                &[frame],
            ),
            None,
        )
        .expect("tx setup");
        let mut buf = [0u8; 512];
        let (n, _, addr) = recv_eventually(&rx, &mut buf);
        assert_eq!(addr.ifindex, ifindex);
        let (head, frames) = bcm_parse(&buf[..n]).expect("bcm head");
        assert_eq!(head.opcode, bcm::RX_CHANGED);
        assert_eq!(frames[0].payload(), &[1, 2, 3]);

        // The count phase finishes on the tick: a second,
        // unchanged frame (no RX_CHANGED) and TX_EXPIRED.
        // The second cyclic frame may complete on another
        // thread's drain; wait for it on the wire, then
        // confirm it produced no RX_CHANGED.
        for _ in 0..10_000_000 {
            if device.sent.lock().len() >= 2 {
                break;
            }
            tick(now_ns());
            core::hint::spin_loop();
        }
        assert_eq!(device.sent.lock().len(), 2);
        assert_eq!(rx.recv_msg(&mut buf, false, false), Err(errno::EAGAIN));
        let (n, _, _) = recv_eventually(&tx, &mut buf);
        assert_eq!(
            bcm_parse(&buf[..n]).expect("head").0.opcode,
            bcm::TX_EXPIRED
        );

        // Changed content reports again; absence times out.
        let frame = CanFrame::unpack(&classic(0x42, &[9])).expect("frame");
        tx.send_msg(&bcm_msg(bcm::TX_SEND, 0, 0, 0, 0, 0x42, &[frame]), None)
            .expect("tx send");
        let (n, _, _) = recv_eventually(&rx, &mut buf);
        assert_eq!(bcm_parse(&buf[..n]).expect("head").1[0].payload(), &[9]);
        let (n, _, _) = recv_eventually(&rx, &mut buf);
        assert_eq!(
            bcm_parse(&buf[..n]).expect("head").0.opcode,
            bcm::RX_TIMEOUT
        );

        // Read/delete round-trip.
        tx.send_msg(&bcm_msg(bcm::TX_READ, 0, 0, 0, 0, 0x42, &[]), None)
            .expect("tx read");
        let (n, _, _) = recv_eventually(&tx, &mut buf);
        assert_eq!(bcm_parse(&buf[..n]).expect("head").0.opcode, bcm::TX_STATUS);
        tx.send_msg(&bcm_msg(bcm::TX_DELETE, 0, 0, 0, 0, 0x42, &[]), None)
            .expect("tx delete");
        assert_eq!(
            tx.send_msg(&bcm_msg(bcm::TX_DELETE, 0, 0, 0, 0, 0x42, &[]), None),
            Err(errno::EINVAL)
        );
        tx.release();
        rx.release();
        assert!(unregister_device(&name));
    }

    #[test]
    fn isotp_single_and_segmented_transfer() {
        let (name, ifindex, _device) = up_device();
        let a = CanSock::create_proto(0, 1 << 20, CAN_ISOTP);
        let b = CanSock::create_proto(0, 1 << 20, CAN_ISOTP);
        // No pause between the frames, for which a timer would
        // have to run.
        let no_gap = IsotpOptions {
            frame_txtime: isotp::FRAME_TXTIME_ZERO,
            ..IsotpOptions::default()
        };
        a.set_isotp_options(no_gap).expect("a options");
        a.bind_addr(CanAddr {
            ifindex,
            rx_id: 0x124,
            tx_id: 0x123,
            ..CanAddr::default()
        })
        .expect("bind a");
        b.bind_addr(CanAddr {
            ifindex,
            rx_id: 0x123,
            tx_id: 0x124,
            ..CanAddr::default()
        })
        .expect("bind b");
        // Options are pre-bind only.
        assert_eq!(
            a.set_isotp_options(IsotpOptions::default()),
            Err(errno::EISCONN)
        );

        a.send_msg(b"hello", None).expect("sf send");
        let mut buf = [0u8; 8192];
        let (n, full, addr) = recv_eventually(&b, &mut buf);
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(full, 5);
        assert_eq!(addr.rx_id, 0x123);

        // Segmented: FF, FC, CFs and block flow control
        // complete synchronously between local sockets.
        let payload: Vec<u8> = (0..500u32).map(|i| (i % 251) as u8).collect();
        a.send_msg(&payload, None).expect("segmented send");
        let (n, full, _) = recv_eventually(&b, &mut buf);
        assert_eq!(full, payload.len());
        assert_eq!(&buf[..n], &payload[..]);
        wait_tx_idle(&a);

        // FD link layer with escape single frame + segmented.
        let c = CanSock::create_proto(0, 1 << 20, CAN_ISOTP);
        let d = CanSock::create_proto(0, 1 << 20, CAN_ISOTP);
        c.set_isotp_options(no_gap).expect("c options");
        for sock in [&c, &d] {
            sock.set_isotp_ll_options(IsotpLlOptions {
                mtu: CANFD_MTU as u8,
                tx_dl: 64,
                tx_flags: CANFD_BRS,
            })
            .expect("ll opts");
        }
        c.bind_addr(CanAddr {
            ifindex,
            rx_id: 0x322,
            tx_id: 0x321,
            ..CanAddr::default()
        })
        .expect("bind c");
        d.bind_addr(CanAddr {
            ifindex,
            rx_id: 0x321,
            tx_id: 0x322,
            ..CanAddr::default()
        })
        .expect("bind d");
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 241) as u8).collect();
        c.send_msg(&payload, None).expect("fd send");
        let (n, full, _) = recv_eventually(&d, &mut buf);
        assert_eq!(full, payload.len());
        assert_eq!(&buf[..n], &payload[..]);

        a.release();
        b.release();
        c.release();
        d.release();
        assert!(unregister_device(&name));
    }

    #[test]
    fn j1939_static_tp_bam_etp_and_address_claim() {
        let (name, ifindex, _device) = up_device();
        let a = CanSock::create_proto(0, 1 << 20, CAN_J1939);
        let b = CanSock::create_proto(0, 1 << 20, CAN_J1939);
        for (sock, addr) in [(&a, 0x20u8), (&b, 0x21u8)] {
            sock.bind_addr(CanAddr {
                ifindex,
                addr,
                ..CanAddr::default()
            })
            .expect("bind");
            sock.set_broadcast(true);
        }
        let mut buf = [0u8; 8192];

        // Unicast TP: RTS/CTS/DT/EndAck between local sockets.
        let payload: Vec<u8> = (0..100u32).map(|i| i as u8).collect();
        a.send_msg(
            &payload,
            Some(CanAddr {
                ifindex,
                pgn: 0x12300,
                addr: 0x21,
                ..CanAddr::default()
            }),
        )
        .expect("tp send");
        let (n, full, addr) = recv_eventually(&b, &mut buf);
        assert_eq!((full, addr.pgn, addr.addr), (100, 0x12300, 0x20));
        assert_eq!(&buf[..n], &payload[..]);
        wait_tx_idle(&a);

        // ETP above the TP size limit.
        let payload: Vec<u8> = (0..2000u32).map(|i| (i % 253) as u8).collect();
        a.send_msg(
            &payload,
            Some(CanAddr {
                ifindex,
                pgn: 0x12300,
                addr: 0x21,
                ..CanAddr::default()
            }),
        )
        .expect("etp send");
        let (n, full, _) = recv_eventually(&b, &mut buf);
        assert_eq!(full, payload.len());
        assert_eq!(&buf[..n], &payload[..]);

        wait_tx_idle(&a);

        // BAM broadcast, paced by the tick.
        let payload = alloc::vec![0x5au8; 20];
        a.send_msg(
            &payload,
            Some(CanAddr {
                ifindex,
                pgn: 0xfef1,
                addr: j1939::NO_ADDR,
                ..CanAddr::default()
            }),
        )
        .expect("bam send");
        let (n, full, addr) = recv_eventually(&b, &mut buf);
        assert_eq!((full, addr.pgn), (20, 0xfef1));
        assert_eq!(&buf[..n], &payload[..]);

        // Address claim: validate after 250 ms, then a
        // socket bound by NAME alone sends from the claimed
        // address.
        let claimer = CanSock::create_proto(0, 1 << 20, CAN_J1939);
        claimer
            .bind_addr(CanAddr {
                ifindex,
                name: 0x1234_5678,
                addr: 0x30,
                ..CanAddr::default()
            })
            .expect("bind claimer");
        claimer.set_broadcast(true);
        assert_eq!(
            claimer.send_msg(
                &0x9999u64.to_le_bytes(),
                Some(CanAddr {
                    ifindex,
                    pgn: j1939::PGN_ADDRESS_CLAIMED,
                    addr: j1939::NO_ADDR,
                    ..CanAddr::default()
                }),
            ),
            Err(errno::EPROTO)
        );
        claimer
            .send_msg(
                &0x1234_5678u64.to_le_bytes(),
                Some(CanAddr {
                    ifindex,
                    pgn: j1939::PGN_ADDRESS_CLAIMED,
                    addr: j1939::NO_ADDR,
                    ..CanAddr::default()
                }),
            )
            .expect("claim");
        // The claim itself is delivered to broadcast peers.
        let _ = b.recv_msg(&mut buf, false, false);
        // Validation lands 250 ms after the claim.
        for _ in 0..10_000_000 {
            if claimer.local_addr().addr == 0x30
                && j1939_claimed_addr(ifindex, 0x1234_5678) == Some(0x30)
            {
                break;
            }
            tick(now_ns());
            core::hint::spin_loop();
        }
        assert_eq!(j1939_claimed_addr(ifindex, 0x1234_5678), Some(0x30));
        let by_name = CanSock::create_proto(0, 1 << 20, CAN_J1939);
        by_name
            .bind_addr(CanAddr {
                ifindex,
                name: 0x1234_5678,
                addr: j1939::IDLE_ADDR,
                ..CanAddr::default()
            })
            .expect("bind by name");
        by_name
            .send_msg(
                b"named",
                Some(CanAddr {
                    ifindex,
                    pgn: 0x12300,
                    addr: 0x21,
                    ..CanAddr::default()
                }),
            )
            .expect("send by name");
        let (n, _, addr) = recv_eventually(&b, &mut buf);
        assert_eq!(&buf[..n], b"named");
        assert_eq!(addr.addr, 0x30);

        a.release();
        b.release();
        claimer.release();
        by_name.release();
        assert!(unregister_device(&name));
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    //! The J1939 transport's answer to each clear-to-send and
    //! request-to-send, on a socket state that no device can see.

    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const IFINDEX: u32 = 0x4a19;
    const LOCAL: u8 = 0x20;
    const PEER: u8 = 0x21;
    const PGN: u32 = 0x12300;
    const NOW: u64 = 1_000;

    fn state(etp: bool, bam: bool, len: usize) -> J1939State {
        J1939State {
            bound: Some(CanAddr {
                ifindex: IFINDEX,
                addr: LOCAL,
                ..CanAddr::default()
            }),
            tx: Some(J1939TxSession {
                pgn: PGN,
                dest_addr: if bam { j1939::NO_ADDR } else { PEER },
                src_addr: LOCAL,
                data: alloc::vec![0x5a; len],
                next_packet: 1,
                block_start: 1,
                block_remaining: None,
                cts_unused: false,
                etp,
                bam,
                deadline: None,
            }),
            ..J1939State::default()
        }
    }

    fn cts(etp: bool, block: u8, packet: u32) -> CanFrame {
        let number = packet.to_le_bytes();
        let mut payload = if etp {
            alloc::vec![0x15u8, block, number[0], number[1], number[2]]
        } else {
            alloc::vec![0x11u8, block, number[0], 0xff, 0xff]
        };
        payload.extend_from_slice(&PGN.to_le_bytes()[..3]);
        let pgn = if etp {
            j1939::PGN_ETP_CM
        } else {
            j1939::PGN_TP_CM
        };
        j1939_frame(j1939::PRIO_DEFAULT, pgn, LOCAL, PEER, &payload)
    }

    /// `j1939_xtp_rx_cts_one`: a clear-to-send for packet 0 cancels the
    /// transfer, tells the peer, and fails it with ENOTRECOVERABLE.
    fn smoke_j1939_cts_for_packet_zero_cancels() -> TestResult {
        for (etp, len) in [(false, 100), (true, 2000)] {
            let mut st = state(etp, false, len);
            let (actions, _, _, error) = j1939_offer(&mut st, IFINDEX, &cts(etp, 16, 0), NOW);
            if st.tx.is_some() || error != Some(errno::ENOTRECOVERABLE) {
                return TestResult::Fail("the transfer was not cancelled with ENOTRECOVERABLE");
            }
            let [(_, abort, _)] = actions.as_slice() else {
                return TestResult::Fail("want exactly one frame, the abort");
            };
            let Some((_, pgn, dest, src)) = j1939_decode(abort) else {
                return TestResult::Fail("the abort is not a J1939 frame");
            };
            let cm = if etp {
                j1939::PGN_ETP_CM
            } else {
                j1939::PGN_TP_CM
            };
            if (pgn, dest, src) != (cm, PEER, LOCAL)
                || abort.payload() != [0xff, 5, 0xff, 0xff, 0xff, 0x00, 0x23, 0x01]
            {
                return TestResult::Fail("the abort does not name the transfer and its reason");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_j1939_cts_for_packet_zero_cancels);

    /// Clear-to-sends in range send what they grant, one past the end sends
    /// nothing and leaves the transfer to time out, and a broadcast or a
    /// transfer of the other type takes none.
    fn smoke_j1939_cts_sends_the_granted_block() -> TestResult {
        let mut st = state(false, false, 100);
        let (actions, _, _, error) = j1939_offer(&mut st, IFINDEX, &cts(false, 2, 3), NOW);
        let sequence: Vec<u8> = actions.iter().map(|(_, f, _)| f.payload()[0]).collect();
        if sequence != [3, 4] || error.is_some() {
            return TestResult::Fail("a grant of two packets from 3 did not send 3 and 4");
        }
        let (actions, _, _, _) = j1939_offer(&mut st, IFINDEX, &cts(false, 2, 200), NOW);
        if !actions.is_empty() || st.tx.is_none() {
            return TestResult::Fail("a grant past the last packet sent something");
        }
        let (_, error) = j1939_tick(&mut st, NOW + J1939_TP_TIMEOUT_NS, 0u64.into());
        if st.tx.is_some() || error != Some(errno::EHOSTUNREACH) {
            return TestResult::Fail("a transfer with nothing left to send did not time out");
        }
        for (etp, bam) in [(true, false), (false, true)] {
            let mut st = state(etp, bam, 1000);
            for packet in [0, 1] {
                let (actions, _, _, error) =
                    j1939_offer(&mut st, IFINDEX, &cts(false, 16, packet), NOW);
                if !actions.is_empty() || error.is_some() || st.tx.is_none() {
                    return TestResult::Fail("a clear-to-send reached another kind of transfer");
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_j1939_cts_sends_the_granted_block);

    /// `j1939_xtp_rx_cts_one`: a clear-to-send may grant all packets of the
    /// message at once and no more, and one on top of another that nothing
    /// was sent for ends the transfer, whether that one asked to wait or
    /// started past the end.
    fn smoke_j1939_cts_grants_no_more_than_the_message() -> TestResult {
        let mut st = state(false, false, 100);
        let (actions, _, _, error) = j1939_offer(&mut st, IFINDEX, &cts(false, 15, 1), NOW);
        if actions.len() != 15 || error.is_some() {
            return TestResult::Fail("a grant of all 15 packets did not send them");
        }
        let mut st = state(false, false, 100);
        let (actions, _, _, error) = j1939_offer(&mut st, IFINDEX, &cts(false, 16, 1), NOW);
        let abort: [u8; 8] = [0xff, 5, 0xff, 0xff, 0xff, 0x00, 0x23, 0x01];
        if st.tx.is_some()
            || error != Some(errno::ENOTRECOVERABLE)
            || !matches!(actions.as_slice(), [(_, f, _)] if f.payload() == abort)
        {
            return TestResult::Fail("a grant of 16 packets of 15 did not cancel the transfer");
        }
        let mut st = state(false, false, 100);
        let (actions, _, _, error) = j1939_offer(&mut st, IFINDEX, &cts(false, 0, 1), NOW);
        if !actions.is_empty()
            || error.is_some()
            || st.tx.as_ref().and_then(|tx| tx.deadline) != Some(NOW + J1939_HOLD_TIMEOUT_NS)
        {
            return TestResult::Fail("a request to wait did not hold the transfer");
        }
        let (actions, _, _, error) = j1939_offer(&mut st, IFINDEX, &cts(false, 2, 1), NOW);
        let abort: [u8; 8] = [0xff, 8, 0xff, 0xff, 0xff, 0x00, 0x23, 0x01];
        if st.tx.is_some()
            || error != Some(errno::EPROTO)
            || !matches!(actions.as_slice(), [(_, f, _)] if f.payload() == abort)
        {
            return TestResult::Fail("a second grant in a row did not cancel the transfer");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_j1939_cts_grants_no_more_than_the_message);

    /// `j1939_etp_ctl_to_packet`: an extended clear-to-send names the packet
    /// to go on from, and the data packet offset repeats it with the number
    /// of packets that follow.
    fn smoke_j1939_extended_cts_names_the_packet() -> TestResult {
        // 2000 bytes are 286 packets.
        for (grant, packet, follow) in [(3u8, 5u32, 3u8), (16, 285, 2)] {
            let mut st = state(true, false, 2000);
            let frame = cts(true, grant, packet);
            let (actions, _, _, error) = j1939_offer(&mut st, IFINDEX, &frame, NOW);
            let Some(((_, offset, _), data)) = actions.split_first() else {
                return TestResult::Fail("an extended grant sent nothing");
            };
            let before = (packet - 1).to_le_bytes();
            let want: [u8; 8] = [
                0x16, follow, before[0], before[1], before[2], 0x00, 0x23, 0x01,
            ];
            if offset.payload() != want || error.is_some() {
                return TestResult::Fail("the data packet offset is not the one asked for");
            }
            let sequence: Vec<u8> = data.iter().map(|(_, f, _)| f.payload()[0]).collect();
            let expected: Vec<u8> = (1..=follow).collect();
            if sequence != expected {
                return TestResult::Fail("not the packets that were asked for");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_j1939_extended_cts_names_the_packet);

    /// `j1939_xtp_rx_cmd_bad_pgn`: a clear-to-send for a message that is not
    /// being sent is refused and leaves the transfer alone.
    fn smoke_j1939_cts_for_another_message_is_refused() -> TestResult {
        let mut st = state(false, false, 100);
        let other: [u8; 8] = [0x11, 2, 1, 0xff, 0xff, 0x00, 0x24, 0x01];
        let frame = j1939_frame(j1939::PRIO_DEFAULT, j1939::PGN_TP_CM, LOCAL, PEER, &other);
        let (actions, _, _, error) = j1939_offer(&mut st, IFINDEX, &frame, NOW);
        let abort: [u8; 8] = [0xff, 14, 0xff, 0xff, 0xff, 0x00, 0x24, 0x01];
        if st.tx.is_none()
            || error.is_some()
            || !matches!(actions.as_slice(), [(_, f, _)] if f.payload() == abort)
        {
            return TestResult::Fail("a grant for another message was not refused alone");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_j1939_cts_for_another_message_is_refused);

    /// `j1939_session_tx_cts`: a grant is no larger than what is left of the
    /// message and than what the sender takes at once, and names the packet
    /// it starts at.
    fn smoke_j1939_grants_fit_the_message_and_the_sender() -> TestResult {
        for (etp, size, block, want) in [
            (false, 100u32, 0xffu8, [0x11u8, 15, 1, 0xff, 0xff]),
            (false, 100, 4, [0x11, 4, 1, 0xff, 0xff]),
            (true, 2000, 0, [0x15, 255, 1, 0, 0]),
        ] {
            let bytes = size.to_le_bytes();
            let (cm, mut payload) = if etp {
                let rts = alloc::vec![0x14, bytes[0], bytes[1], bytes[2], bytes[3]];
                (j1939::PGN_ETP_CM, rts)
            } else {
                let packets = j1939_packets(size as usize) as u8;
                let rts = alloc::vec![0x10, bytes[0], bytes[1], packets, block];
                (j1939::PGN_TP_CM, rts)
            };
            payload.extend_from_slice(&PGN.to_le_bytes()[..3]);
            let rts = j1939_frame(j1939::PRIO_DEFAULT, cm, LOCAL, PEER, &payload);
            let mut st = state(false, false, 100);
            let (actions, _, _, _) = j1939_offer(&mut st, IFINDEX, &rts, NOW);
            if !matches!(actions.as_slice(), [(_, f, _)] if f.payload()[..5] == want) {
                return TestResult::Fail("the first grant is not what fits");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_j1939_grants_fit_the_message_and_the_sender);

    /// A message larger than one grant passes between two sockets' states:
    /// each side takes what the other sends, to the last packet.
    fn smoke_j1939_transfers_complete_between_two_states() -> TestResult {
        for (etp, len) in [(false, 100), (false, 1785), (true, 2000)] {
            let mut sender = state(etp, false, len);
            let mut receiver = state(false, false, 0);
            receiver.tx = None;
            if let Some(bound) = &mut receiver.bound {
                bound.addr = PEER;
            }
            let bytes = (len as u32).to_le_bytes();
            let mut payload = if etp {
                alloc::vec![0x14, bytes[0], bytes[1], bytes[2], bytes[3]]
            } else {
                alloc::vec![0x10, bytes[0], bytes[1], j1939_packets(len) as u8, 0xff]
            };
            payload.extend_from_slice(&PGN.to_le_bytes()[..3]);
            let cm = if etp {
                j1939::PGN_ETP_CM
            } else {
                j1939::PGN_TP_CM
            };
            let mut to_receiver = TcbQueue::new();
            to_receiver.push_back(j1939_frame(j1939::PRIO_DEFAULT, cm, PEER, LOCAL, &payload));
            let mut received = Vec::new();
            // Every frame there is, and an end should they never stop.
            for _ in 0..1000 {
                let Some(frame) = to_receiver.pop_front() else {
                    break;
                };
                let (replies, messages, _, error) =
                    j1939_offer(&mut receiver, IFINDEX, &frame, NOW);
                if error.is_some() {
                    return TestResult::Fail("the receiver gave the transfer up");
                }
                received.extend(messages);
                for (_, reply, _) in &replies {
                    let (frames, _, _, error) = j1939_offer(&mut sender, IFINDEX, reply, NOW);
                    if error.is_some() {
                        return TestResult::Fail("the sender gave the transfer up");
                    }
                    to_receiver.extend(frames.into_iter().map(|(_, frame, _)| frame));
                }
            }
            let whole = |m: &CanMessage| {
                let mut data = alloc::vec![0; len + 1];
                m.data.copy_to(&mut data) == len && data[..len].iter().all(|b| *b == 0x5a)
            };
            if sender.tx.is_some() || received.len() != 1 || !received.iter().all(whole) {
                return TestResult::Fail("the message did not arrive whole");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_j1939_transfers_complete_between_two_states);

    /// A request-to-send from PEER for `size` bytes of the message `pgn`.
    fn rts(etp: bool, size: u32, pgn: u32) -> CanFrame {
        let bytes = size.to_le_bytes();
        let (cm, mut payload) = if etp {
            let rts = alloc::vec![0x14, bytes[0], bytes[1], bytes[2], bytes[3]];
            (j1939::PGN_ETP_CM, rts)
        } else {
            let packets = j1939_packets(size as usize) as u8;
            let rts = alloc::vec![0x10, bytes[0], bytes[1], packets, 0xff];
            (j1939::PGN_TP_CM, rts)
        };
        payload.extend_from_slice(&pgn.to_le_bytes()[..3]);
        j1939_frame(j1939::PRIO_DEFAULT, cm, LOCAL, PEER, &payload)
    }

    /// Whether `actions` is one abort with `reason` for the message `pgn`.
    fn is_abort(actions: &[TxAction], reason: u8, pgn: u32) -> bool {
        let pgn = pgn.to_le_bytes();
        let want = [0xff, reason, 0xff, 0xff, 0xff, pgn[0], pgn[1], pgn[2]];
        matches!(actions, [(_, f, _)] if f.payload() == want)
    }

    /// `j1939_xtp_rx_rts_session_active`: while a message is coming in from
    /// an address, a request-to-send for another one is refused, and one for
    /// the same message ends the transfer.
    fn smoke_j1939_one_receive_session_per_peer() -> TestResult {
        let mut st = state(false, false, 100);
        let (actions, _, _, _) = j1939_offer(&mut st, IFINDEX, &rts(false, 100, PGN), NOW);
        if actions.len() != 1 || st.rx.len() != 1 {
            return TestResult::Fail("a request-to-send was not answered");
        }
        for i in 1..64u32 {
            let other = PGN + (i << 8);
            let (actions, _, _, _) = j1939_offer(&mut st, IFINDEX, &rts(false, 100, other), NOW);
            if !is_abort(&actions, J1939_ABORT_BUSY, other) {
                return TestResult::Fail("another message was not refused as busy");
            }
        }
        if st.rx.len() != 1 || st.rx[0].pgn != PGN {
            return TestResult::Fail("a refused message disturbed the running transfer");
        }
        let (actions, _, _, _) = j1939_offer(&mut st, IFINDEX, &rts(false, 100, PGN), NOW);
        if !is_abort(&actions, J1939_ABORT_BUSY, PGN) || !st.rx.is_empty() {
            return TestResult::Fail("the same message again did not end the transfer");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_j1939_one_receive_session_per_peer);

    /// `j1939_xtp_rx_rts_session_new`: messages of up to 1785 bytes take the
    /// transport protocol, longer ones the extended one.
    fn smoke_j1939_each_transport_has_its_sizes() -> TestResult {
        for (etp, size, reason) in [
            (false, 8, J1939_ABORT_FAULT),
            (false, 1786, J1939_ABORT_FAULT),
            (true, 1785, J1939_ABORT_FAULT),
            (true, J1939_MAX_ETP + 1, J1939_ABORT_FAULT),
            (true, J1939_MAX_ETP, J1939_ABORT_RESOURCE),
            (true, J1939_MAX_RX + 1, J1939_ABORT_RESOURCE),
        ] {
            let mut st = state(false, false, 100);
            let (actions, _, _, _) =
                j1939_offer(&mut st, IFINDEX, &rts(etp, size as u32, PGN), NOW);
            if !is_abort(&actions, reason, PGN) || !st.rx.is_empty() {
                return TestResult::Fail("a size of the other transport was not refused");
            }
        }
        for (etp, size) in [
            (false, 9),
            (false, 1785),
            (true, 1786),
            (true, J1939_MAX_RX),
        ] {
            let mut st = state(false, false, 100);
            let _ = j1939_offer(&mut st, IFINDEX, &rts(etp, size as u32, PGN), NOW);
            if st.rx.len() != 1 {
                return TestResult::Fail("a size of the transport was refused");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_j1939_each_transport_has_its_sizes);

    /// `j1939_xtp_abort_to_errno`: the sender's socket reports why the peer
    /// ended the transfer. An end of message for another one is refused.
    fn smoke_j1939_aborts_name_their_reason() -> TestResult {
        for (reason, error) in [
            (1u8, errno::EALREADY),
            (2, errno::EMSGSIZE),
            (3, errno::EHOSTUNREACH),
            (5, errno::ENOTRECOVERABLE),
            (250, errno::EPROTO),
        ] {
            let mut st = state(false, false, 100);
            let abort = j1939_abort(j1939::PRIO_DEFAULT, false, LOCAL, PEER, reason, PGN);
            let (_, _, _, got) = j1939_offer(&mut st, IFINDEX, &abort, NOW);
            if st.tx.is_some() || got != Some(error) {
                return TestResult::Fail("an abort does not report its reason");
            }
        }
        let mut st = state(false, false, 100);
        let ack = [0x13u8, 100, 0, 15, 0xff, 0x00, 0x24, 0x01];
        let ack = j1939_frame(j1939::PRIO_DEFAULT, j1939::PGN_TP_CM, LOCAL, PEER, &ack);
        let (actions, _, _, _) = j1939_offer(&mut st, IFINDEX, &ack, NOW);
        if !is_abort(&actions, J1939_ABORT_OTHER, 0x12400) || st.tx.is_none() {
            return TestResult::Fail("an end of another message was not refused alone");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_j1939_aborts_name_their_reason);

    /// A controller with room for `room` frames.
    #[derive(Debug)]
    struct SmallFifo {
        room: core::sync::atomic::AtomicUsize,
        sent: IrqSafeSpinLock<Vec<u8>>,
    }

    impl CanDevice for SmallFifo {
        fn transmit(&self, frame: &CanFrame) -> Result<(), i32> {
            self.room
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |room| {
                    room.checked_sub(1)
                })
                .map_err(|_| errno::ENOBUFS)?;
            self.sent.lock().push(frame.payload()[0]);
            Ok(())
        }
        fn set_up(&self, _up: bool, _bitrate: u32, _data_bitrate: u32) -> Result<(), i32> {
            Ok(())
        }
        fn state(&self) -> CanState {
            CanState::ErrorActive
        }
    }

    /// `j1939_tp_txtimer`: frames that the controller has no room for wait
    /// and go out in their order.
    fn smoke_j1939_frames_wait_for_room() -> TestResult {
        let device = Arc::new(SmallFifo {
            room: core::sync::atomic::AtomicUsize::new(3),
            sent: IrqSafeSpinLock::new(Vec::new()),
        });
        let Ok((name, ifindex)) = register_device("can%d", "small_fifo", false, device.clone())
        else {
            return TestResult::Fail("cannot register a controller");
        };
        let result = (|| {
            if can_open_stop(&name, true).is_err() {
                return TestResult::Fail("cannot bring the controller up");
            }
            let mut st = state(false, false, 100);
            if let Some(bound) = &mut st.bound {
                bound.ifindex = ifindex;
            }
            let (actions, _, _, _) = j1939_offer(&mut st, ifindex, &cts(false, 15, 1), NOW);
            queue_tx_actions(actions);
            if *device.sent.lock() != [1, 2, 3] {
                return TestResult::Fail("not what there was room for was sent");
            }
            device.room.store(100, Ordering::Release);
            // The timer may be at them on another CPU.
            for _ in 0..1_000_000 {
                queue_tx_actions(Vec::new());
                if device.sent.lock().len() == 15 {
                    break;
                }
                core::hint::spin_loop();
            }
            let expected: Vec<u8> = (1..=15).collect();
            if *device.sent.lock() != expected {
                return TestResult::Fail("the frames that waited did not follow in order");
            }
            TestResult::Pass
        })();
        unregister_device(&name);
        result
    }
    kernel_test_in!("net/can", smoke_j1939_frames_wait_for_room);

    /// `raw_notify` for a device that goes to another network namespace: no socket
    /// here is bound to it any more, whatever its number is there, and it can be
    /// bound to again when it is back.
    fn smoke_can_sockets_lose_a_device_that_moves() -> TestResult {
        const NET: u64 = 0x6361_6e00;
        let device = Arc::new(SmallFifo {
            room: core::sync::atomic::AtomicUsize::new(0),
            sent: IrqSafeSpinLock::new(Vec::new()),
        });
        let Ok((name, ifindex)) = register_device("can%d", "small_fifo", false, device) else {
            return TestResult::Fail("cannot register a controller");
        };
        crate::create_network_namespace(NET);
        let sock = CanSock::create(0, 1 << 16);
        let frame = cts(false, 1, 1);
        let mut buf = [0u8; CAN_MTU as usize];
        let result = (|| -> Result<(), &'static str> {
            let dev = crate::iface::uid_of(&name).ok_or("no device")?;
            sock.bind(ifindex).map_err(|_| "bind refused")?;
            if sock.recv(&mut buf, false) != Err(errno::ENETDOWN) {
                return Err("a socket was not told that its device is down");
            }
            if !crate::iface::set_link_state(&name, true) {
                return Err("cannot bring the controller up");
            }
            deliver_rx(dev, &frame);
            if sock.recv(&mut buf, false).map(|got| got.2) != Ok(ifindex) {
                return Err("a bound socket did not get the device's frame");
            }
            crate::iface::dev_change_net_namespace(&name, NET).map_err(|_| "move refused")?;
            if sock.recv(&mut buf, false) != Err(errno::ENODEV) {
                return Err("a socket was not told that its device left");
            }
            deliver_rx(dev, &frame);
            if sock.recv(&mut buf, false) != Err(errno::EAGAIN)
                || sock.bind(ifindex) != Err(errno::ENODEV)
            {
                return Err("a socket has a device of another namespace");
            }
            crate::iface::dev_change_net_namespace(&name, 0).map_err(|_| "move back refused")?;
            let ifindex = crate::iface::ifindex_of(&name).ok_or("the device is gone")?;
            if !crate::iface::set_link_state(&name, true) {
                return Err("cannot bring the controller up after the move");
            }
            // Its filters went with the device.
            sock.bind(ifindex)
                .map_err(|_| "bind after the move refused")?;
            deliver_rx(dev, &frame);
            if sock.recv(&mut buf, false) != Err(errno::EAGAIN) {
                return Err("a socket without filters got a frame");
            }
            sock.set_filters(&[0; 8]).map_err(|_| "no filter")?;
            deliver_rx(dev, &frame);
            if sock.recv(&mut buf, false).map(|got| got.2) != Ok(ifindex) {
                return Err("the device that came back has no frames");
            }
            if !crate::iface::set_link_state(&name, false)
                || sock.recv(&mut buf, false) != Err(errno::ENETDOWN)
            {
                return Err("a socket was not told that its device went down");
            }
            Ok(())
        })();
        sock.release();
        unregister_device(&name);
        crate::release_network_namespace(NET);
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }
    kernel_test_in!("net/can", smoke_can_sockets_lose_a_device_that_moves);

    const TX_ID: u32 = 0x100;
    const RX_ID: u32 = 0x200;

    fn isotp_state(flags: u32) -> IsotpState {
        let mut state = IsotpState::new(1);
        state.opts.flags = flags;
        state.bound = Some(CanAddr {
            ifindex: IFINDEX,
            tx_id: TX_ID,
            rx_id: RX_ID,
            ..CanAddr::default()
        });
        state
    }

    /// One that has sent the first frame of `total` bytes.
    fn isotp_sender(flags: u32, total: usize) -> IsotpState {
        let mut state = isotp_state(flags);
        state.tx_gen = 1;
        state.tx = Some(IsotpTx {
            data: alloc::vec![0x5a; total],
            idx: 6,
            sn: 1,
            phase: IsotpTxPhase::FirstFc,
            bs: 0,
            fc_bs: 0,
            gap_ns: 0,
            echo: 0,
            deadline: Some(NOW + ISOTP_FC_TIMEOUT_NS),
            send_at: None,
        });
        state
    }

    fn isotp_peer_frame(bytes: &[u8]) -> CanFrame {
        let mut data = [0u8; CANFD_MAX_DLEN];
        data[..bytes.len()].copy_from_slice(bytes);
        CanFrame {
            can_id: RX_ID,
            len: bytes.len() as u8,
            flags: 0,
            data,
        }
    }

    fn isotp_receive(state: &mut IsotpState, bytes: &[u8], now: u64) -> IsotpOut {
        let mut out = IsotpOut::default();
        state.receive(IFINDEX, &isotp_peer_frame(bytes), now, &mut out);
        out
    }

    fn isotp_echo(state: &mut IsotpState, uid: u32, now: u64) -> IsotpOut {
        let mut out = IsotpOut::default();
        state.echo(uid, now, &mut out);
        out
    }

    /// The one consecutive frame of `actions`: its number, its bytes and the
    /// uid that its echo has.
    fn one_cframe(actions: &[TxAction]) -> Option<(u8, usize, u32)> {
        match actions {
            [(_, frame, Some(origin))] if frame.data[0] & 0xf0 == N_PCI_CF && origin.uid != 0 => {
                Some((frame.data[0] & 0x0f, usize::from(frame.len) - 1, origin.uid))
            }
            _ => None,
        }
    }

    /// `isotp_rcv_echo` and `isotp_send_cframe`: a long message whose receiver
    /// asks for no pause goes out a frame at a time, each after the echo of the
    /// one before, and stops for the flow control after a block.
    fn smoke_isotp_sends_a_frame_after_the_echo_of_the_last() -> TestResult {
        const BLOCK: u8 = 5;
        let total = ISOTP_MAX_PAYLOAD;
        let mut state = isotp_sender(isotp::FORCE_TXSTMIN, total);
        // No time for the frame itself either, or a timer sends the next.
        state.frame_txtime_ns = 0;
        let mut sent = 6;
        let mut sn = 1;
        while sent < total {
            let mut out = isotp_receive(&mut state, &[0x30, BLOCK, 0], NOW);
            for _ in 0..BLOCK {
                let Some((number, len, uid)) = one_cframe(&out.actions) else {
                    return TestResult::Fail("not one consecutive frame at a time");
                };
                if number != sn {
                    return TestResult::Fail("a wrong sequence number");
                }
                sn = (sn + 1) % 16;
                sent += len;
                // Another frame of this socket went out, or an old one.
                if !isotp_echo(&mut state, 0, NOW).actions.is_empty()
                    || !isotp_echo(&mut state, uid.wrapping_sub(1), NOW)
                        .actions
                        .is_empty()
                {
                    return TestResult::Fail("the echo of another frame sent the next");
                }
                out = isotp_echo(&mut state, uid, NOW);
                if sent >= total {
                    break;
                }
            }
            if !out.actions.is_empty() {
                return TestResult::Fail("a frame was sent past the block");
            }
        }
        if sent != total || state.tx_result(1) != Some(0) {
            return TestResult::Fail("the message was not sent whole");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/can",
        smoke_isotp_sends_a_frame_after_the_echo_of_the_last
    );

    /// `isotp_txfr_timer_handler`: STmin and `frame_txtime` run from the echo.
    fn smoke_isotp_keeps_the_gap_from_the_echo() -> TestResult {
        for (stmin, gap) in [(0u8, 50_000), (0x7f, 127_050_000), (0xf3, 350_000)] {
            let mut state = isotp_sender(0, 100);
            let out = isotp_receive(&mut state, &[0x30, 0, stmin], NOW);
            let Some((_, _, uid)) = one_cframe(&out.actions) else {
                return TestResult::Fail("the flow control sent no frame");
            };
            let echo_at = NOW + 7;
            if !isotp_echo(&mut state, uid, echo_at).actions.is_empty() {
                return TestResult::Fail("the next frame did not wait");
            }
            if state.next_timer() != Some(echo_at + gap) {
                return TestResult::Fail("a wrong gap");
            }
            if !state.tick(echo_at + gap - 1).actions.is_empty() {
                return TestResult::Fail("a frame was sent too early");
            }
            if one_cframe(&state.tick(echo_at + gap).actions).is_none() {
                return TestResult::Fail("no frame was sent after the gap");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_isotp_keeps_the_gap_from_the_echo);

    /// How a transfer ends that does not go through, and that
    /// `isotp_get_tx_result` still knows it when the next one runs.
    fn smoke_isotp_says_why_a_transfer_ended() -> TestResult {
        let ends: [(&[u8], i32); 4] = [
            (&[0x32, 0, 0], errno::EMSGSIZE),
            (&[0x35, 0, 0], errno::EBADMSG),
            (&[0x30, 0], errno::EBADMSG),
            // The receiver takes it, and no echo comes.
            (&[0x30, 0, 0], errno::ECOMM),
        ];
        for (answer, error) in ends {
            let mut state = isotp_sender(0, 100);
            let mut out = isotp_receive(&mut state, answer, NOW);
            if error == errno::ECOMM {
                if state.tick(NOW + ISOTP_ECHO_TIMEOUT_NS - 1).error.is_some() {
                    return TestResult::Fail("a frame had too little time to go out");
                }
                out = state.tick(NOW + ISOTP_ECHO_TIMEOUT_NS);
            }
            if out.error != Some(error) || state.tx_result(1) != Some(error) {
                return TestResult::Fail("a transfer ended with a wrong error");
            }
            state.tx_gen = 2;
            state.tx = isotp_sender(0, 100).tx;
            if state.tx_result(1) != Some(error) || state.tx_result(2).is_some() {
                return TestResult::Fail("the next transfer hides how the last one ended");
            }
        }
        let mut state = isotp_sender(0, 100);
        isotp_receive(&mut state, &[0x31, 0, 0], NOW + 5);
        if state.next_timer() != Some(NOW + 5 + ISOTP_FC_TIMEOUT_NS) {
            return TestResult::Fail("a receiver that asks to wait is not waited for");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_isotp_says_why_a_transfer_ended);

    /// `isotp_sendmsg` between two sockets of a controller: the longest
    /// message arrives, and the controller got each of its frames once.
    fn smoke_isotp_transfers_the_longest_message() -> TestResult {
        // The first frame has 2 bytes of it, the others 7, and the flow
        // control is one more.
        const FRAMES: usize = 2 + (ISOTP_MAX_PAYLOAD - 2).div_ceil(7);
        let device = Arc::new(SmallFifo {
            room: core::sync::atomic::AtomicUsize::new(FRAMES),
            sent: IrqSafeSpinLock::new(Vec::new()),
        });
        let Ok((name, ifindex)) = register_device("can%d", "small_fifo", false, device.clone())
        else {
            return TestResult::Fail("cannot register a controller");
        };
        let sender = CanSock::create_proto(0, 1 << 20, CAN_ISOTP);
        let receiver = CanSock::create_proto(0, 1 << 20, CAN_ISOTP);
        let result = (|| -> Result<(), &'static str> {
            if !crate::iface::set_link_state(&name, true) {
                return Err("cannot bring the controller up");
            }
            sender
                .set_isotp_options(IsotpOptions {
                    flags: isotp::FORCE_TXSTMIN | isotp::WAIT_TX_DONE,
                    frame_txtime: isotp::FRAME_TXTIME_ZERO,
                    ..IsotpOptions::default()
                })
                .map_err(|_| "options refused")?;
            for (sock, tx_id, rx_id) in [(&sender, TX_ID, RX_ID), (&receiver, RX_ID, TX_ID)] {
                let addr = CanAddr {
                    ifindex,
                    tx_id,
                    rx_id,
                    ..CanAddr::default()
                };
                sock.bind_addr(addr).map_err(|_| "bind refused")?;
            }
            let message: Vec<u8> = (0..ISOTP_MAX_PAYLOAD).map(|i| (i % 251) as u8).collect();
            if sender.isotp_start(&message) != Ok(Some(1)) {
                return Err("the message was refused");
            }
            let mut buf = alloc::vec![0u8; ISOTP_MAX_PAYLOAD];
            // Another CPU may be sending the frames.
            for _ in 0..10_000_000 {
                if !sender.is_isotp_sending() {
                    break;
                }
                queue_tx_actions(Vec::new());
                core::hint::spin_loop();
            }
            if sender.is_isotp_sending() {
                return Err("the message did not get through");
            }
            let mut got = Err(errno::EAGAIN);
            for _ in 0..10_000_000 {
                got = receiver
                    .recv_msg(&mut buf, false, false)
                    .map(|(len, _, _)| len);
                if got != Err(errno::EAGAIN) {
                    break;
                }
                core::hint::spin_loop();
            }
            if got != Ok(message.len()) || buf != message {
                return Err("another message arrived");
            }
            if device.sent.lock().len() != FRAMES {
                return Err("a wrong number of frames was sent");
            }
            Ok(())
        })();
        sender.release();
        receiver.release();
        unregister_device(&name);
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }
    kernel_test_in!("net/can", smoke_isotp_transfers_the_longest_message);

    #[derive(Debug, Default)]
    struct WokenFlag(AtomicBool);

    impl alloc::task::Wake for WokenFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    /// `CAN_ISOTP_WAIT_TX_DONE` and `isotp_release`: who waits for the end of
    /// a transfer is woken by it, and hears how it ended.
    fn smoke_isotp_waits_for_the_end_of_a_transfer() -> TestResult {
        let device = Arc::new(SmallFifo {
            room: core::sync::atomic::AtomicUsize::new(100),
            sent: IrqSafeSpinLock::new(Vec::new()),
        });
        let Ok((name, ifindex)) = register_device("can%d", "small_fifo", false, device) else {
            return TestResult::Fail("cannot register a controller");
        };
        let sock = CanSock::create_proto(0, 1 << 16, CAN_ISOTP);
        let result = (|| -> Result<(), &'static str> {
            let dev = crate::iface::uid_of(&name).ok_or("no device")?;
            if !crate::iface::set_link_state(&name, true) {
                return Err("cannot bring the controller up");
            }
            sock.set_isotp_options(IsotpOptions {
                flags: isotp::WAIT_TX_DONE,
                ..IsotpOptions::default()
            })
            .map_err(|_| "options refused")?;
            sock.bind_addr(CanAddr {
                ifindex,
                tx_id: TX_ID,
                rx_id: RX_ID,
                ..CanAddr::default()
            })
            .map_err(|_| "bind refused")?;
            // One frame is out as soon as the controller has it.
            if sock.isotp_start(&[1; 7]) != Ok(Some(1)) || sock.is_isotp_sending() {
                return Err("a single frame did not go out");
            }
            if sock.isotp_start(&[1; 100]) != Ok(Some(2)) {
                return Err("a long message was refused");
            }
            if sock.isotp_start(&[1; 100]) != Err(errno::EAGAIN) {
                return Err("two messages at a time");
            }
            let woken = Arc::new(WokenFlag::default());
            let waker = core::task::Waker::from(woken.clone());
            let mut cx = Context::from_waker(&waker);
            let mut sent = core::pin::pin!(sock.isotp_sent(2));
            let mut idle = core::pin::pin!(sock.isotp_idle());
            if sent.as_mut().poll(&mut cx).is_ready() || idle.as_mut().poll(&mut cx).is_ready() {
                return Err("the end of the transfer was not waited for");
            }
            deliver_rx(dev, &isotp_peer_frame(&[0x32, 0, 0]));
            if !woken.0.load(Ordering::Acquire) {
                return Err("the end of the transfer woke nobody");
            }
            if sent.as_mut().poll(&mut cx) != Poll::Ready(Err(errno::EMSGSIZE))
                || idle.as_mut().poll(&mut cx).is_pending()
            {
                return Err("the refusal did not end the transfer");
            }
            // The sender has the error, so the next read has not.
            if sock.recv(&mut [0u8; 8], false) != Err(errno::EAGAIN) {
                return Err("an error was reported twice");
            }
            Ok(())
        })();
        sock.release();
        unregister_device(&name);
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }
    kernel_test_in!("net/can", smoke_isotp_waits_for_the_end_of_a_transfer);

    /// `isotp_bind`: which addresses it takes, and that a controller which is
    /// down is reported by the next read.
    fn smoke_isotp_bind_checks_its_address() -> TestResult {
        let device = Arc::new(SmallFifo {
            room: core::sync::atomic::AtomicUsize::new(0),
            sent: IrqSafeSpinLock::new(Vec::new()),
        });
        let Ok((name, ifindex)) = register_device("can%d", "small_fifo", false, device) else {
            return TestResult::Fail("cannot register a controller");
        };
        let sock = CanSock::create_proto(0, 1 << 16, CAN_ISOTP);
        let bind = |ifindex: u32, tx_id: u32, rx_id: u32| {
            sock.bind_addr(CanAddr {
                ifindex,
                tx_id,
                rx_id,
                ..CanAddr::default()
            })
        };
        let result = [
            (bind(ifindex, 0x800, RX_ID), Err(errno::EINVAL)),
            (bind(ifindex, TX_ID, NO_CAN_ID), Err(errno::EINVAL)),
            (bind(0, TX_ID, RX_ID), Err(errno::ENODEV)),
            (bind(ifindex, TX_ID, TX_ID), Err(errno::EADDRNOTAVAIL)),
            (bind(ifindex, TX_ID, RX_ID), Ok(())),
            (bind(ifindex, TX_ID, RX_ID), Err(errno::EINVAL)),
            (
                sock.recv(&mut [0u8; 8], false).map(|_| ()),
                Err(errno::ENETDOWN),
            ),
        ];
        sock.release();
        unregister_device(&name);
        if result.iter().any(|(got, want)| got != want) {
            return TestResult::Fail("a bind had another result than on Linux");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_isotp_bind_checks_its_address);

    /// `isotp_rcv_ff`: a message of `max_pdu_size` bytes is asked for, with
    /// the 32-bit length on a classic link too, and a longer one is refused
    /// with the overflow status.
    fn smoke_isotp_takes_messages_up_to_its_limit() -> TestResult {
        for (total, status) in [(ISOTP_MAX_PAYLOAD, 0x30), (ISOTP_MAX_PAYLOAD + 1, 0x32)] {
            let mut state = isotp_state(0);
            let mut first = [0u8; CAN_MAX_DLEN];
            first[0] = 0x10;
            first[2..6].copy_from_slice(&(total as u32).to_be_bytes());
            let out = isotp_receive(&mut state, &first, NOW);
            let answer = out.actions.first().map(|(_, frame, _)| frame.data[0]);
            if answer != Some(status) || out.error.is_some() {
                return TestResult::Fail("a wrong flow control for the size");
            }
            if state.rx.is_some() != (status == 0x30) {
                return TestResult::Fail("the size does not decide what is received");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("net/can", smoke_isotp_takes_messages_up_to_its_limit);
}
