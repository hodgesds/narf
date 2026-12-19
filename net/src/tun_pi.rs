// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! tun/tap device (#4092): Linux `drivers/net/tun.c` and
//! `include/uapi/linux/if_tun.h`.
//!
//! `TUNSETIFF` flag validation, interface-name rules (including
//! the `%d` template), the packet-information header codec, and
//! multi-queue attach rules, plus the device itself: netdev
//! registration, the transmit queue the chardev reads, and
//! packet injection on chardev write. The `/dev/net/tun` chardev
//! binding is the remaining wiring.

use alloc::string::String;

/// `IFF_TUN`: IP packet device.
pub const IFF_TUN: u16 = 0x0001;
/// `IFF_TAP`: Ethernet frame device.
pub const IFF_TAP: u16 = 0x0002;
/// `IFF_NO_PI`: no packet-information header.
pub const IFF_NO_PI: u16 = 0x1000;
/// `IFF_ONE_QUEUE`: single queue (legacy).
pub const IFF_ONE_QUEUE: u16 = 0x2000;
/// `IFF_VNET_HDR`: virtio-net header present.
pub const IFF_VNET_HDR: u16 = 0x4000;
/// `IFF_TUN_EXCL`: exclusive device creation.
pub const IFF_TUN_EXCL: u16 = 0x8000;
/// `IFF_MULTI_QUEUE`: multi-queue device.
pub const IFF_MULTI_QUEUE: u16 = 0x0100;
/// `IFF_ATTACH_QUEUE`: attach to an existing queue.
pub const IFF_ATTACH_QUEUE: u16 = 0x0200;
/// `IFF_DETACH_QUEUE`: detach from a queue.
pub const IFF_DETACH_QUEUE: u16 = 0x0400;

const KNOWN_FLAGS: u16 = IFF_TUN
    | IFF_TAP
    | IFF_NO_PI
    | IFF_ONE_QUEUE
    | IFF_VNET_HDR
    | IFF_TUN_EXCL
    | IFF_MULTI_QUEUE
    | IFF_ATTACH_QUEUE
    | IFF_DETACH_QUEUE;

/// Device kind from `TUNSETIFF` flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunKind {
    /// Layer-3 IP device.
    Tun,
    /// Layer-2 Ethernet device.
    Tap,
}

/// Why a `TUNSETIFF` request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunError {
    /// Neither or both of IFF_TUN/IFF_TAP.
    BadKind,
    /// Unknown flag bits.
    UnknownFlags,
    /// Attach and detach in one request.
    AttachDetach,
    /// Multi-queue flags without IFF_MULTI_QUEUE.
    QueueFlagsWithoutMulti,
    /// Name too long, empty, or with illegal characters.
    BadName,
}

/// Validate `TUNSETIFF` flags, returning the device kind.
pub fn validate_flags(flags: u16) -> Result<TunKind, TunError> {
    if flags & !KNOWN_FLAGS != 0 {
        return Err(TunError::UnknownFlags);
    }
    let kind = match (flags & IFF_TUN != 0, flags & IFF_TAP != 0) {
        (true, false) => TunKind::Tun,
        (false, true) => TunKind::Tap,
        _ => return Err(TunError::BadKind),
    };
    if flags & IFF_ATTACH_QUEUE != 0 && flags & IFF_DETACH_QUEUE != 0 {
        return Err(TunError::AttachDetach);
    }
    if flags & (IFF_ATTACH_QUEUE | IFF_DETACH_QUEUE) != 0 && flags & IFF_MULTI_QUEUE == 0 {
        return Err(TunError::QueueFlagsWithoutMulti);
    }
    Ok(kind)
}

/// Validate an interface name for `TUNSETIFF`: at most 15 bytes
/// (`IFNAMSIZ - 1`), no slash/space/control characters, and at
/// most one `%d` unit template.
pub fn validate_name(name: &str) -> Result<(), TunError> {
    if name.is_empty() || name.len() > 15 {
        return Err(TunError::BadName);
    }
    if name.bytes().any(|b| b <= b' ' || b == b'/' || b == 0x7f) {
        return Err(TunError::BadName);
    }
    if name.matches("%d").count() > 1 || (name.contains('%') && !name.contains("%d")) {
        return Err(TunError::BadName);
    }
    Ok(())
}

/// Expand a `%d` name template with the allocated unit number.
pub fn expand_name(template: &str, unit: u32) -> String {
    match template.split_once("%d") {
        Some((before, after)) => alloc::format!("{before}{unit}{after}"),
        None => String::from(template),
    }
}

/// Packet-information header (`struct tun_pi`): flags + protocol,
/// both big-endian on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketInfo {
    /// `TUN_PKT_STRIP` and friends.
    pub flags: u16,
    /// EtherType of the payload (e.g. 0x0800 IPv4, 0x86dd IPv6).
    pub proto: u16,
}

impl PacketInfo {
    /// Encode the 4-byte header.
    pub fn encode(self) -> [u8; 4] {
        let f = self.flags.to_be_bytes();
        let p = self.proto.to_be_bytes();
        [f[0], f[1], p[0], p[1]]
    }

    /// Decode a header from the front of a packet.
    pub fn decode(data: &[u8]) -> Option<PacketInfo> {
        if data.len() < 4 {
            return None;
        }
        Some(PacketInfo {
            flags: u16::from_be_bytes([data[0], data[1]]),
            proto: u16::from_be_bytes([data[2], data[3]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_validation() {
        assert_eq!(validate_flags(IFF_TUN | IFF_NO_PI), Ok(TunKind::Tun));
        assert_eq!(validate_flags(IFF_TAP), Ok(TunKind::Tap));
        assert_eq!(validate_flags(IFF_TUN | IFF_TAP), Err(TunError::BadKind));
        assert_eq!(validate_flags(0), Err(TunError::BadKind));
        assert_eq!(
            validate_flags(IFF_TUN | 0x0004),
            Err(TunError::UnknownFlags)
        );
        assert_eq!(
            validate_flags(IFF_TUN | IFF_ATTACH_QUEUE),
            Err(TunError::QueueFlagsWithoutMulti)
        );
        assert!(validate_flags(IFF_TUN | IFF_MULTI_QUEUE | IFF_ATTACH_QUEUE).is_ok());
    }

    #[test]
    fn name_rules() {
        assert!(validate_name("tun0").is_ok());
        assert!(validate_name("tun%d").is_ok());
        assert_eq!(validate_name(""), Err(TunError::BadName));
        assert_eq!(validate_name("a/b"), Err(TunError::BadName));
        assert_eq!(validate_name("tun%d%d"), Err(TunError::BadName));
        assert_eq!(validate_name("0123456789abcdef"), Err(TunError::BadName));
        assert_eq!(expand_name("tun%d", 3), "tun3");
        assert_eq!(expand_name("wg0", 3), "wg0");
    }

    #[test]
    fn pi_header_codec() {
        let pi = PacketInfo {
            flags: 0,
            proto: 0x86dd,
        };
        assert_eq!(pi.encode(), [0, 0, 0x86, 0xdd]);
        assert_eq!(PacketInfo::decode(&pi.encode()), Some(pi));
        assert_eq!(PacketInfo::decode(&[0, 0]), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_tun_pi() -> TestResult {
        if validate_flags(IFF_TUN | IFF_NO_PI) != Ok(TunKind::Tun)
            || validate_name("tun%d").is_err()
        {
            return TestResult::Fail("tun ABI validation wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tun", smoke_tun_pi);
}

// ── device + datapath ────────────────────────────────────────────
//
// `tun_create_device` / `tun_net_xmit` / `tun_get_user`: a tun/tap
// device is an ordinary interface in the registry. Frames the stack
// transmits on it are queued for the chardev reader
// (`tun_queue_packet`); packets the chardev writes are injected as
// received frames (`netif_rx` on the device). TAP carries whole
// Ethernet frames; TUN carries IP packets, wrapped in a synthetic
// Ethernet header on injection and stripped on queueing, with the
// `tun_pi` protocol field naming the EtherType unless `IFF_NO_PI`.
//
// The `/dev/net/tun` chardev binding (open → TUNSETIFF → read/write
// on the queue below) is the remaining wiring; the queue API here
// is exactly what it binds to.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::iface;

const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const EEXIST: i32 = 17;
const EOPNOTSUPP: i32 = 95;
const EMSGSIZE: i32 = 90;
const EAGAIN: i32 = 11;

/// `TUNSETIFF` ioctl number.
pub const TUNSETIFF: u64 = 0x4004_54ca;
/// `TUNGETIFF`.
pub const TUNGETIFF: u64 = 0x8004_54d2;
/// `TUNSETPERSIST`.
pub const TUNSETPERSIST: u64 = 0x4004_54cb;
/// `TUNSETOWNER`.
pub const TUNSETOWNER: u64 = 0x4004_54cc;
/// `TUNSETGROUP`.
pub const TUNSETGROUP: u64 = 0x4004_54ce;
/// `TUNGETFEATURES`.
pub const TUNGETFEATURES: u64 = 0x8004_54cf;
/// `TUNSETOFFLOAD`.
pub const TUNSETOFFLOAD: u64 = 0x4004_54d0;
/// `TUNSETTXFILTER`.
pub const TUNSETTXFILTER: u64 = 0x4004_54d1;
/// `TUNSETVNETHDRSZ`.
pub const TUNSETVNETHDRSZ: u64 = 0x4004_54d8;
/// `TUNGETVNETHDRSZ`.
pub const TUNGETVNETHDRSZ: u64 = 0x8004_54d9;
/// `TUNSETQUEUE`.
pub const TUNSETQUEUE: u64 = 0x4004_54d9 + 1;
/// `TUNSETIFINDEX`.
pub const TUNSETIFINDEX: u64 = 0x4004_54da;
/// `TUNGETFILTER`.
pub const TUNGETFILTER: u64 = 0x8004_54db;
/// `TUNSETVNETLE`.
pub const TUNSETVNETLE: u64 = 0x4004_54dc;
/// `TUNGETVNETLE`.
pub const TUNGETVNETLE: u64 = 0x8004_54dd;
/// `TUNSETVNETBE`.
pub const TUNSETVNETBE: u64 = 0x4004_54de;
/// `TUNGETVNETBE`.
pub const TUNGETVNETBE: u64 = 0x8004_54df;
/// `TUNSETCARRIER`.
pub const TUNSETCARRIER: u64 = 0x4004_54e5;

const QUEUE_MAX: usize = 256;

#[derive(Clone, Debug)]
struct TunDev {
    id: u64,
    name: String,
    kind: TunKind,
    flags: u16,
    persist: bool,
    owner: u32,
    group: u32,
    queue: Vec<Vec<u8>>,
}

static DEVS: IrqSafeSpinLock<Vec<TunDev>> = IrqSafeSpinLock::new(Vec::new());
static NR_DEVS: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn active() -> bool {
    NR_DEVS.load(Ordering::Acquire) != 0
}

/// Whether `name` is a tun/tap device.
pub fn is_tun(name: &str) -> bool {
    active() && DEVS.lock().iter().any(|d| d.name == name)
}

/// `tun_set_iff`: create (or attach to) the device named by the
/// template. Returns the concrete name. `IFF_TUN_EXCL` refuses an
/// existing device; without it an existing tun/tap of the same kind
/// is attached to.
pub fn tun_set_iff(name_template: &str, flags: u16, net_ns_id: u64) -> Result<String, i32> {
    let kind = validate_flags(flags).map_err(|_| EINVAL)?;
    if flags & IFF_VNET_HDR != 0 {
        // No virtio-net header datapath yet; refuse rather than
        // silently misframe.
        return Err(EOPNOTSUPP);
    }
    let template = if name_template.is_empty() {
        match kind {
            TunKind::Tun => "tun%d",
            TunKind::Tap => "tap%d",
        }
    } else {
        name_template
    };
    validate_name(template).map_err(|_| EINVAL)?;
    if !template.contains("%d") {
        if let Some(existing) = DEVS.lock().iter().find(|d| d.name == template) {
            if flags & IFF_TUN_EXCL != 0 || existing.kind != kind {
                return Err(EEXIST);
            }
            return Ok(existing.name.clone());
        }
        if iface::lookup(template).is_some() {
            return Err(EEXIST);
        }
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mac = match kind {
        TunKind::Tap => {
            let mut mac = [0u8; 6];
            if narf_crypto::try_fill_random_bytes(&mut mac).is_err() {
                mac = [0x02, 0, 0, 0, (id >> 8) as u8, id as u8];
            }
            mac[0] = (mac[0] & 0xfe) | 0x02;
            mac
        }
        // TUN devices have no Ethernet address (ARPHRD_NONE in
        // Linux); the registry carries the zero address.
        TunKind::Tun => [0; 6],
    };
    let name = iface::try_register_with_context(template, mac, id, tun_xmit_ctx, 0)?;
    iface::set_send_info(&name, id, tun_hard_start_xmit);
    if net_ns_id != 0 {
        if let Err(e) = iface::dev_change_net_namespace(&name, net_ns_id) {
            iface::unregister(&name);
            return Err(e);
        }
    }
    iface::set_driver_info(
        &name,
        match kind {
            TunKind::Tun => "tun",
            TunKind::Tap => "tap",
        },
        None,
        String::new(),
    );
    iface::set_offloads(&name, crate::OffloadCapabilities::default());
    iface::set_link_metadata(&name, true, None, None);
    {
        let mut g = DEVS.lock();
        g.push(TunDev {
            id,
            name: name.clone(),
            kind,
            flags,
            persist: false,
            owner: u32::MAX,
            group: u32::MAX,
            queue: Vec::new(),
        });
        NR_DEVS.store(g.len(), Ordering::Release);
    }
    Ok(name)
}

/// Delete a tun/tap device (`tun_free_netdev` / dellink).
pub fn tun_delete(name: &str) -> Result<(), i32> {
    {
        let mut g = DEVS.lock();
        let at = g.iter().position(|d| d.name == name).ok_or(ENODEV)?;
        g.remove(at);
        NR_DEVS.store(g.len(), Ordering::Release);
    }
    iface::unregister(name);
    Ok(())
}

/// `TUNSETPERSIST` / `TUNSETOWNER` / `TUNSETGROUP` state.
pub fn tun_set_persist(name: &str, persist: bool) -> Result<(), i32> {
    let mut g = DEVS.lock();
    let dev = g.iter_mut().find(|d| d.name == name).ok_or(ENODEV)?;
    dev.persist = persist;
    Ok(())
}

pub fn tun_set_owner_group(name: &str, owner: Option<u32>, group: Option<u32>) -> Result<(), i32> {
    let mut g = DEVS.lock();
    let dev = g.iter_mut().find(|d| d.name == name).ok_or(ENODEV)?;
    if let Some(owner) = owner {
        dev.owner = owner;
    }
    if let Some(group) = group {
        dev.group = group;
    }
    Ok(())
}

/// `(kind, flags, persist)` for `TUNGETIFF`.
pub fn tun_get_iff(name: &str) -> Option<(TunKind, u16, bool)> {
    DEVS.lock()
        .iter()
        .find(|d| d.name == name)
        .map(|d| (d.kind, d.flags, d.persist))
}

fn tun_xmit_ctx(cookie: u64, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    tun_hard_start_xmit(cookie, frame, meta, iface::TxSkbInfo::default())
}

/// `tun_net_xmit`: queue the frame for the chardev reader.
fn tun_hard_start_xmit(
    cookie: u64,
    frame: &[u8],
    _meta: crate::TxMeta,
    _info: iface::TxSkbInfo,
) -> Result<(), ()> {
    if !active() {
        return Err(());
    }
    let mut g = DEVS.lock();
    let Some(dev) = g.iter_mut().find(|d| d.id == cookie) else {
        return Err(());
    };
    if dev.queue.len() >= QUEUE_MAX {
        return Err(());
    }
    let packet = match dev.kind {
        TunKind::Tap => frame.to_vec(),
        TunKind::Tun => {
            if frame.len() < crate::pkt::ETH_HDR_LEN {
                return Err(());
            }
            let proto = u16::from_be_bytes([frame[12], frame[13]]);
            let ip = &frame[crate::pkt::ETH_HDR_LEN..];
            if dev.flags & IFF_NO_PI != 0 {
                ip.to_vec()
            } else {
                let mut out = Vec::with_capacity(4 + ip.len());
                out.extend_from_slice(&PacketInfo { flags: 0, proto }.encode());
                out.extend_from_slice(ip);
                out
            }
        }
    };
    dev.queue.push(packet);
    Ok(())
}

/// Chardev read: one queued packet (`tun_do_read`), -EAGAIN when
/// empty. A packet larger than `buf` is truncated as Linux does
/// (the rest is dropped).
pub fn tun_read(name: &str, buf: &mut [u8]) -> Result<usize, i32> {
    let mut g = DEVS.lock();
    let dev = g.iter_mut().find(|d| d.name == name).ok_or(ENODEV)?;
    if dev.queue.is_empty() {
        return Err(EAGAIN);
    }
    let packet = dev.queue.remove(0);
    let n = packet.len().min(buf.len());
    buf[..n].copy_from_slice(&packet[..n]);
    Ok(n)
}

/// Packets queued for the chardev reader (poll readiness).
pub fn tun_readable(name: &str) -> bool {
    active()
        && DEVS
            .lock()
            .iter()
            .any(|d| d.name == name && !d.queue.is_empty())
}

/// Chardev write: inject one packet as a received frame
/// (`tun_get_user` → `netif_rx`).
pub fn tun_write(name: &str, packet: &[u8]) -> Result<usize, i32> {
    let dev = DEVS
        .lock()
        .iter()
        .find(|d| d.name == name)
        .cloned()
        .ok_or(ENODEV)?;
    let frame: Vec<u8> = match dev.kind {
        TunKind::Tap => {
            if packet.len() < crate::pkt::ETH_HDR_LEN {
                return Err(EINVAL);
            }
            packet.to_vec()
        }
        TunKind::Tun => {
            let (proto, ip) = if dev.flags & IFF_NO_PI != 0 {
                if packet.is_empty() {
                    return Err(EINVAL);
                }
                let proto = match packet[0] >> 4 {
                    4 => 0x0800,
                    6 => 0x86dd,
                    _ => return Err(EINVAL),
                };
                (proto, packet)
            } else {
                let pi = PacketInfo::decode(packet).ok_or(EINVAL)?;
                (pi.proto, &packet[4..])
            };
            if ip.len() > 65535 {
                return Err(EMSGSIZE);
            }
            let mac = iface::lookup(name).map_or([0; 6], |d| d.mac);
            let mut frame = Vec::with_capacity(crate::pkt::ETH_HDR_LEN + ip.len());
            frame.extend_from_slice(&mac);
            frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
            frame.extend_from_slice(&proto.to_be_bytes());
            frame.extend_from_slice(ip);
            frame
        }
    };
    if iface::lookup(name).is_some_and(|d| d.link_up) {
        let mut buf = frame;
        iface::on_native_rx_frame(name, &mut buf);
    }
    Ok(packet.len())
}

/// Every tun/tap device, for tests.
#[doc(hidden)]
pub fn __reset_for_test() {
    let names: Vec<String> = DEVS.lock().iter().map(|d| d.name.clone()).collect();
    for name in names {
        let _ = tun_delete(&name);
    }
}
