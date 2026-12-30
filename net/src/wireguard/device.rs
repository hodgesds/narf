// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/net/wireguard/device.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/device.c
//   Original authors: Jason A. Donenfeld
// - drivers/net/wireguard/peer.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/peer.c
//   Original authors: Jason A. Donenfeld
// - drivers/net/wireguard/socket.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/socket.c
//   Original authors: Jason A. Donenfeld
// - drivers/net/wireguard/send.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/send.c
//   Original authors: Jason A. Donenfeld
// - drivers/net/wireguard/receive.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/receive.c
//   Original authors: Jason A. Donenfeld
// - drivers/net/wireguard/queueing.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/queueing.h
//   Original authors: Jason A. Donenfeld
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The `wireguard` network device: `ip link add wg0 type wireguard`.
//!
//! Device-level behaviour follows Linux's driver: the default MTU is 1420
//! (1500 less the 80 bytes of IPv6 + UDP + WireGuard overhead); the UDP
//! socket lives in the namespace that created the device, keeps living
//! there when the device moves to another namespace, and goes away with
//! that namespace (`wg_netns_pre_exit`); a device whose port is 0 binds a
//! random one; packets for a peer with no session are staged (at most
//! 128, oldest dropped) while a handshake runs; bringing the device down
//! drops every session and staged packet.
//!
//! The protocol is in [`super::noise`], [`super::cookie`] and
//! [`super::timers`].
//!
//! ## NARF specifics
//!
//! * NARF's stack is Ethernet-framed throughout, so the device presents
//!   itself to the stack as an Ethernet device whose neighbours never need
//!   resolution (Linux's `IFF_NOARP`: [`noarp_ha`] answers the ARP / ND
//!   lookups) and strips / adds the link header at the device boundary.
//!   Programs see a device of the type `ARPHRD_NONE`, and packet sockets no
//!   link header (`crate::iface::flags::setup_headerless`).
//! * The outer UDP socket is an encapsulation hook in front of the UDP
//!   demultiplexers ([`encap_rcv_v4`] / [`encap_rcv_v6`], Linux's
//!   `encap_rcv`); the IPv4 port is also reserved in the in-kernel socket
//!   table so a random port is never shared.
//! * Handshake messages are processed off the receive path, on a
//!   workqueue (Linux's per-device handshake queue); transport data is
//!   decrypted in the receive path and encrypted in the transmit path,
//!   with no lock held during the AEAD.
//! * `fwmark` is the mark of the outer packets (`skb->mark = wg->fwmark`), by
//!   which rules can lead them past the device.

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};
use narf_lib::tcb_arena::{TcbDeque, TcbVec};

use narf_lib::sync::{lock_with_spare, lock_with_spare_in, snapshot_pre_reserved, IrqSafeSpinLock};
use zeroize::Zeroizing;

use super::addr::{Endpoint, IpAddr};
use super::allowedips::{AllowedIp, AllowedIps, PeerId};
use super::cookie::{self, CookieChecker, CookieMaker, MacState};
use super::noise::{self, Handshake, HandshakeState, Keypair, Keypairs, StaticIdentity};
use super::ratelimiter::{source_key, Ratelimiter};
use super::timers::{self, Action, PeerTimers};
use crate::iface::flags::IFF_POINTOPOINT;
use crate::iface::DevUid;
use crate::netlink_route::IFF_NOARP;

pub const EPERM: i32 = 1;
pub const E2BIG: i32 = 7;
pub const ENOMEM: i32 = 12;
pub const EEXIST: i32 = 17;
pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;
pub const EBADR: i32 = 53;
pub const EOPNOTSUPP: i32 = 95;
pub const EPFNOSUPPORT: i32 = 96;
pub const EADDRINUSE: i32 = 98;
pub const ELOOP: i32 = 40;

/// The link kind.
pub const KIND: &str = "wireguard";
/// 1500 − (IPv6 40 + UDP 8 + WireGuard header 16 + tag 16).
pub const DEFAULT_MTU: u32 = 1420;
/// The largest MTU: 65535 − the IPv4 overhead (20 + 8 + 32).
pub const MAX_MTU: u32 = 65535 - 60;
/// `IPV4_MIN_MTU`.
pub const MIN_MTU: u32 = 68;
pub const MAX_STAGED_PACKETS: usize = 128;
pub const MAX_QUEUED_INCOMING_HANDSHAKES: usize = 4096;
pub const MAX_PEERS_PER_DEVICE: usize = 1 << 20;
const UNDER_LOAD_AFTER_TIME_NS: u64 = 1_000_000_000;
/// `creating_net` once that namespace is gone.
const NO_NET: u64 = u64::MAX;
const ETH_HLEN: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;

// ── clock ───────────────────────────────────────────────────────────────

/// Added to the monotonic clock: tests move the device's notion of time.
static CLOCK_SKEW_NS: AtomicU64 = AtomicU64::new(0);

/// The device's monotonic clock (ns).
pub fn now_ns() -> u64 {
    narf_scheduler::narf_time::monotonic_ns() + CLOCK_SKEW_NS.load(Ordering::Relaxed)
}

/// Move the device clock forward (tests).
#[doc(hidden)]
pub fn __advance_clock_for_test(ns: u64) {
    CLOCK_SKEW_NS.fetch_add(ns, Ordering::Relaxed);
}

/// Wall clock as (seconds, nanoseconds) since the Unix epoch.
fn wall_now() -> (u64, u32) {
    let w = narf_scheduler::narf_time::now_wall();
    let skew = CLOCK_SKEW_NS.load(Ordering::Relaxed);
    let ns = u64::from(w.nanos) + skew % 1_000_000_000;
    let secs = u64::try_from(w.secs).unwrap_or(0) + skew / 1_000_000_000 + ns / 1_000_000_000;
    (secs, (ns % 1_000_000_000) as u32)
}

/// Random handshake-timer jitter below `REKEY_TIMEOUT_JITTER_MAX_NS`.
fn jitter() -> u64 {
    let mut b = [0u8; 8];
    crate::ip_output::get_random_bytes(&mut b);
    u64::from_ne_bytes(b) % timers::REKEY_TIMEOUT_JITTER_MAX_NS
}

// ── device and peer ─────────────────────────────────────────────────────

/// What a receiver index names (`index_hashtable_entry`).
#[derive(Clone, Debug)]
enum IndexEntry {
    Handshake(TcbArc<Peer>),
    Keypair(TcbArc<Peer>, TcbArc<Keypair>),
}

impl IndexEntry {
    fn peer(&self) -> &TcbArc<Peer> {
        match self {
            Self::Handshake(p) | Self::Keypair(p, _) => p,
        }
    }
}

/// The device's configuration and lookup tables (`device_update_lock`
/// and what it guards).
#[derive(Debug, Default)]
struct DevConfig {
    incoming_port: u16,
    fwmark: u32,
    /// Peers in creation order (`peer_list`).
    peers: TcbVec<TcbArc<Peer>>,
    by_key: TcbMap<[u8; 32], TcbArc<Peer>>,
    by_id: TcbMap<PeerId, TcbArc<Peer>>,
    allowedips: AllowedIps,
    index: TcbMap<u32, IndexEntry>,
    /// The IPv4 port reservation while the device is up.
    socket: Option<Arc<crate::udp_sock::UdpSocket>>,
    /// The port actually bound while up.
    bound_port: u16,
    next_peer_id: PeerId,
    next_keypair_id: u64,
}

/// A queued handshake message (`handshake_queue`).
#[derive(Debug)]
struct QueuedHandshake {
    dev: TcbArc<WgDevice>,
    src: Endpoint,
    msg: Vec<u8>,
}

/// One `wireguard` device (`struct wg_device`).
#[derive(Debug)]
pub struct WgDevice {
    pub uid: DevUid,
    token: u64,
    mac: [u8; 6],
    creating_net: AtomicU64,
    identity: IrqSafeSpinLock<TcbArc<StaticIdentity>>,
    cfg: IrqSafeSpinLock<DevConfig>,
    cookie_checker: IrqSafeSpinLock<CookieChecker>,
    ratelimiter: IrqSafeSpinLock<Ratelimiter>,
    last_under_load: AtomicU64,
    running: AtomicBool,
    dead: AtomicBool,
    /// `device_update_gen`: moves on every configuration change (dump
    /// consistency).
    update_gen: AtomicU32,
}

/// Per-peer mutable state (`handshake.lock`, `keypairs.keypair_update_lock`,
/// `endpoint_lock` and the staged queue, as one lock).
#[derive(Debug)]
struct PeerState {
    handshake: Handshake,
    keypairs: Keypairs,
    endpoint: Option<Endpoint>,
    timers: PeerTimers,
    cookie: CookieMaker,
    staged: narf_lib::tcb_arena::TcbDeque<Vec<u8>>,
    /// Wall time of the last completed handshake.
    last_handshake: (u64, u32),
}

/// A peer (`struct wg_peer`).
#[repr(C)]
pub struct Peer {
    /// First field: the timer callback's `TimerRef` is the `Arc` payload.
    timer: narf_scheduler::narf_time::timer::TimerList,
    pub id: PeerId,
    pub public_key: [u8; 32],
    dev: TcbWeak<WgDevice>,
    state: IrqSafeSpinLock<PeerState>,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    dead: AtomicBool,
}

impl core::fmt::Debug for Peer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Peer")
            .field("id", &self.id)
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

static DEVICES: IrqSafeSpinLock<TcbVec<TcbArc<WgDevice>>> = IrqSafeSpinLock::new(TcbVec::new());
static DEVICE_COUNT: AtomicU32 = AtomicU32::new(0);
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

/// `wg_vm_notification`: this machine may be a copy of one that sends on the same
/// sessions with the same counters. Every peer gets a new session first.
pub fn expire_all_sessions() {
    let devices = snapshot_pre_reserved(
        || DEVICES.lock(),
        |devices| devices.len(),
        |devices, listed| listed.extend(devices.iter().cloned()),
    );
    for device in &devices {
        for peer in &device.peers() {
            device.expire_peer(peer);
        }
    }
}

/// The device `uid`.
pub fn by_uid(uid: DevUid) -> Option<TcbArc<WgDevice>> {
    if DEVICE_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    DEVICES.lock().iter().find(|d| d.uid == uid).cloned()
}

fn by_token(token: u64) -> Option<TcbArc<WgDevice>> {
    DEVICES.lock().iter().find(|d| d.token == token).cloned()
}

/// The device that programs call `name` in `net_ns_id`.
pub fn by_name_in(net_ns_id: u64, name: &str) -> Option<TcbArc<WgDevice>> {
    by_uid(crate::iface::dev_get_by_name(net_ns_id, name)?.uid)
}

/// Whether `name` is a `wireguard` device.
pub fn is_wireguard(name: &str) -> bool {
    if DEVICE_COUNT.load(Ordering::Acquire) == 0 {
        return false;
    }
    crate::iface::lookup(name).is_some_and(|d| by_uid(d.uid).is_some())
}

/// `IFF_NOARP` for the neighbour layers: a `wireguard` device's neighbours
/// resolve at once, to the device's own address, so the stack never sends
/// ARP or neighbour solicitations through the tunnel.
pub fn noarp_ha(iface_name: &str) -> Option<[u8; 6]> {
    if DEVICE_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    by_uid(crate::iface::lookup(iface_name)?.uid).map(|d| d.mac)
}

impl WgDevice {
    /// The device's current name.
    pub fn name(&self) -> Option<String> {
        crate::iface::lookup_uid(self.uid).map(|d| alloc::string::String::from(&d.name))
    }

    /// The namespace holding the device's socket (`creating_net`), `None`
    /// once it is gone.
    pub fn creating_net(&self) -> Option<u64> {
        let n = self.creating_net.load(Ordering::Acquire);
        (n != NO_NET).then_some(n)
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn update_gen(&self) -> u32 {
        self.update_gen.load(Ordering::Acquire)
    }

    fn bump_gen(&self) {
        self.update_gen.fetch_add(1, Ordering::AcqRel);
    }

    fn identity(&self) -> TcbArc<StaticIdentity> {
        self.identity.lock().clone()
    }

    fn mtu(&self) -> usize {
        crate::iface::lookup_uid(self.uid).map_or(DEFAULT_MTU as usize, |d| d.mtu as usize)
    }

    fn peer_by_id(&self, id: PeerId) -> Option<TcbArc<Peer>> {
        self.cfg.lock().by_id.get(&id).cloned()
    }

    /// Allocate a fresh random receiver index for `entry`.
    fn index_insert(cfg: &mut DevConfig, entry: IndexEntry) -> u32 {
        loop {
            let mut b = [0u8; 4];
            crate::ip_output::get_random_bytes(&mut b);
            let idx = u32::from_ne_bytes(b);
            if let crate::tcb_map::Entry::Vacant(v) = cfg.index.entry(idx) {
                v.insert(entry);
                return idx;
            }
        }
    }

    /// Drop the index entries of keypairs that left a peer's set.
    fn index_remove_keypairs(&self, gone: &[TcbArc<Keypair>]) {
        if gone.is_empty() {
            return;
        }
        let mut cfg = self.cfg.lock();
        for kp in gone {
            kp.invalidate();
            if matches!(cfg.index.get(&kp.local_index), Some(IndexEntry::Keypair(_, k)) if TcbArc::ptr_eq(k, kp))
            {
                cfg.index.remove(&kp.local_index);
            }
        }
    }

    /// Drop the handshake index entry `idx` if it still names `peer`'s
    /// handshake.
    fn index_remove_handshake(&self, peer: &TcbArc<Peer>, idx: u32) {
        let mut cfg = self.cfg.lock();
        if matches!(cfg.index.get(&idx), Some(IndexEntry::Handshake(p)) if TcbArc::ptr_eq(p, peer))
        {
            cfg.index.remove(&idx);
        }
    }
}

// ── link kind ───────────────────────────────────────────────────────────

/// `wg_link_ops`.
pub static WG_LINK_OPS: crate::netlink_route::link_ops::RtnlLinkOps =
    crate::netlink_route::link_ops::RtnlLinkOps {
        kind: KIND,
        validate: wg_validate,
        newlink: wg_newlink,
        changelink: None,
        dellink: Some(wg_dellink),
        owns: is_wireguard,
        fill_info: |_| None,
        get_iflink: |name| crate::iface::lookup(name).map(|d| d.ifindex),
        get_link_net: |_| None,
    };

fn wg_validate(
    req: &crate::netlink_route::link_ops::LinkReq<'_>,
    _data: Option<&[u8]>,
) -> Result<(), i32> {
    if let Some(mtu) = req.mtu {
        if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
            return Err(EINVAL);
        }
    }
    Ok(())
}

static WG_NOTIFIER: crate::netdev_notifier::NotifierBlock = crate::netdev_notifier::NotifierBlock {
    notifier_call: wg_netdev_event,
    priority: 0,
};

fn ensure_notifier() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if !DONE.swap(true, Ordering::AcqRel) {
        let _ = crate::netdev_notifier::register_netdevice_notifier(&WG_NOTIFIER);
    }
}

/// `NETDEV_UNREGISTER` of a `wireguard` device, by whatever path
/// (`ip link del`, its namespace going away): `wg_destruct`.
fn wg_netdev_event(event: u32, info: &crate::netdev_notifier::NetdevNotifierInfo<'_>) -> i32 {
    // A namespace move also sends NETDEV_UNREGISTER, while the device is
    // still registered; only a device that is gone is destroyed.
    if event == crate::netdev_notifier::NETDEV_UNREGISTER
        && DEVICE_COUNT.load(Ordering::Acquire) != 0
        && crate::iface::lookup_uid(info.dev.uid).is_none()
    {
        let gone = {
            let mut devs = DEVICES.lock();
            let pos = devs.iter().position(|d| d.uid == info.dev.uid);
            pos.map(|p| devs.remove(p))
        };
        if let Some(dev) = gone {
            DEVICE_COUNT.fetch_sub(1, Ordering::AcqRel);
            destruct(&dev);
        }
    }
    crate::netdev_notifier::NOTIFY_DONE
}

/// `rtnl_newlink` for kind `wireguard` (`wg_newlink`).
fn wg_newlink(
    req: &crate::netlink_route::link_ops::LinkReq<'_>,
    _data: Option<&[u8]>,
) -> Result<String, i32> {
    create(
        req.ifname,
        req.net_ns_id,
        req.dev_net(),
        req.mtu,
        req.ifindex,
    )
}

/// Create a device in namespace `dev_net` whose socket is in `net_ns_id`
/// (`ip link add <name> type wireguard`).
fn create(
    name: Option<&str>,
    net_ns_id: u64,
    dev_net: u64,
    mtu: Option<u32>,
    ifindex: u32,
) -> Result<String, i32> {
    let pattern = name.unwrap_or("wireguard%d");
    ensure_notifier();
    let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
    // A locally administered address no one else uses; NARF's stack is
    // Ethernet-framed, the address never leaves the host.
    let mut mac = [0u8; 6];
    crate::ip_output::get_random_bytes(&mut mac);
    mac[0] = (mac[0] & 0xfe) | 0x02;
    let name =
        crate::iface::try_register_with_context(dev_net, pattern, mac, token, wg_xmit, ifindex)?;
    let Some(uid) = crate::iface::uid_of(&name) else {
        crate::iface::unregister(&name);
        return Err(ENOMEM);
    };
    crate::iface::set_sw_netstats(&name, true);
    crate::iface::set_software_gro(&name, true);
    crate::iface::set_mtu(&name, mtu.unwrap_or(DEFAULT_MTU));
    let dev = TcbArc::new(WgDevice {
        uid,
        token,
        mac,
        creating_net: AtomicU64::new(net_ns_id),
        identity: IrqSafeSpinLock::new(TcbArc::new(StaticIdentity::default())),
        cfg: IrqSafeSpinLock::new(DevConfig {
            allowedips: AllowedIps::new(),
            next_peer_id: 1,
            next_keypair_id: 1,
            ..DevConfig::default()
        }),
        cookie_checker: IrqSafeSpinLock::new(CookieChecker::default()),
        ratelimiter: IrqSafeSpinLock::new(Ratelimiter::new()),
        last_under_load: AtomicU64::new(0),
        running: AtomicBool::new(false),
        dead: AtomicBool::new(false),
        update_gen: AtomicU32::new(1),
    });
    lock_with_spare(|| DEVICES.lock(), 1).push(dev);
    DEVICE_COUNT.fetch_add(1, Ordering::AcqRel);
    crate::iface::set_ndo_open_stop(&name, wg_open_stop);
    // `wg_setup`.
    crate::iface::flags::setup_headerless(&name, IFF_POINTOPOINT | IFF_NOARP);
    // A software tunnel has carrier whenever it is up.
    crate::iface::starts_with_carrier(&name);
    crate::iface::set_link_metadata(&name, true, None, None);
    Ok(name)
}

/// `ip link del` (`rtnl_dellink` → `unregister_netdevice`); the notifier
/// tears the device down.
fn wg_dellink(name: &str) -> Result<(), i32> {
    if !is_wireguard(name) {
        return Err(EOPNOTSUPP);
    }
    crate::iface::unregister(name);
    Ok(())
}

/// `wg_destruct`: stop everything and drop every peer.
fn destruct(dev: &TcbArc<WgDevice>) {
    dev.dead.store(true, Ordering::Release);
    stop(dev);
    let peers: TcbVec<TcbArc<Peer>> = {
        let mut cfg = dev.cfg.lock();
        cfg.by_key.clear();
        cfg.by_id.clear();
        cfg.index.clear();
        cfg.allowedips.clear();
        core::mem::take(&mut cfg.peers)
    };
    for p in peers {
        peer_kill(&p);
    }
    dev.bump_gen();
}

/// `wg_netns_pre_exit`: namespace `net_ns_id` is going away. Its devices
/// go with it; devices elsewhere whose socket lived there lose it.
pub fn netns_pre_exit(net_ns_id: u64) {
    let devs: Vec<TcbArc<WgDevice>> = narf_lib::sync::snapshot_pre_reserved(
        || DEVICES.lock(),
        |devs| devs.len(),
        |devs, all| all.extend(devs.iter().cloned()),
    );
    for dev in devs {
        if dev.creating_net() != Some(net_ns_id) {
            continue;
        }
        let here = crate::iface::lookup_uid(dev.uid).is_some_and(|d| d.net_ns_id == net_ns_id);
        dev.creating_net.store(NO_NET, Ordering::Release);
        if here {
            if let Some(name) = dev.name() {
                crate::iface::unregister(&name);
            }
        } else {
            socket_close(&dev);
        }
    }
}

// ── open / stop and the socket ──────────────────────────────────────────

fn wg_open_stop(name: &str, up: bool) -> Result<(), i32> {
    let Some(dev) = crate::iface::lookup(name).and_then(|d| by_uid(d.uid)) else {
        return Ok(());
    };
    if up {
        open(&dev)
    } else {
        stop(&dev);
        Ok(())
    }
}

/// Reserve the port in the socket's namespace (`wg_socket_init`); port 0
/// picks a random free one.
fn socket_init(dev: &WgDevice, port: u16) -> Result<(), i32> {
    let Some(ns) = dev.creating_net() else {
        return Err(ENODEV);
    };
    let sock = crate::udp_sock::udp_bind_in(
        ns,
        crate::udp_sock::SocketAddrV4::new([0; 4], port),
        crate::udp_sock::UdpOptions::default(),
    )
    .map_err(|e| match e {
        crate::udp_sock::UdpError::AddrInUse | crate::udp_sock::UdpError::NoEphemeral => EADDRINUSE,
        _ => EINVAL,
    })?;
    let bound = sock.local.port;
    let old = {
        let mut cfg = dev.cfg.lock();
        cfg.bound_port = bound;
        cfg.incoming_port = bound;
        cfg.socket.replace(sock)
    };
    if let Some(old) = old {
        crate::udp_sock::udp_close(&old);
    }
    Ok(())
}

fn socket_close(dev: &WgDevice) {
    let old = {
        let mut cfg = dev.cfg.lock();
        cfg.bound_port = 0;
        cfg.socket.take()
    };
    if let Some(old) = old {
        crate::udp_sock::udp_close(&old);
    }
}

/// `wg_open`.
fn open(dev: &TcbArc<WgDevice>) -> Result<(), i32> {
    if dev.creating_net().is_none() {
        return Err(ENODEV);
    }
    let port = dev.cfg.lock().incoming_port;
    socket_init(dev, port)?;
    dev.running.store(true, Ordering::Release);
    let peers = dev.peers();
    for p in &peers {
        let keepalive = {
            let mut st = p.state.lock();
            st.timers.start();
            st.timers.persistent_keepalive_interval != 0
        };
        if keepalive {
            send_keepalive(dev, p);
        }
        send_staged(dev, p);
    }
    Ok(())
}

/// `wg_stop`: every session, handshake and staged packet goes; the next
/// initiation is not held back.
fn stop(dev: &TcbArc<WgDevice>) {
    dev.running.store(false, Ordering::Release);
    let peers = dev.peers();
    for p in &peers {
        let (gone, hs_idx) = {
            let mut st = p.state.lock();
            st.timers.stop();
            st.staged.clear();
            let idx =
                (st.handshake.state != HandshakeState::Zeroed).then_some(st.handshake.local_index);
            st.handshake.zero();
            (st.keypairs.clear(), idx)
        };
        dev.index_remove_keypairs(&gone);
        if let Some(i) = hs_idx {
            dev.index_remove_handshake(p, i);
        }
        peer_timer_disarm(p);
    }
    socket_close(dev);
}

// ── peers ───────────────────────────────────────────────────────────────

fn peer_timer_fn(r: narf_scheduler::narf_time::timer::TimerRef) {
    // SAFETY: only `Peer`s use this callback, and `timer` is the first field
    // of the repr(C) `Arc` payload. The pending timer held one strong
    // reference (`peer_timer_arm`); take it.
    let peer = unsafe { TcbArc::from_raw(r.as_ptr() as *const Peer) };
    if let Some(dev) = peer.dev.upgrade() {
        peer_tick(&dev, &peer, now_ns());
    }
    drop(peer);
}

/// Arm the peer's kernel timer for its next deadline.
fn peer_timer_arm(peer: &TcbArc<Peer>, at_ns: u64) {
    use narf_scheduler::narf_time::timer;
    let real = at_ns.saturating_sub(CLOCK_SKEW_NS.load(Ordering::Relaxed));
    let j = timer::ns_to_jiffies(real).max(timer::jiffies() + 1);
    let pending = TcbArc::into_raw(peer.clone());
    // SAFETY: `peer` and the prospective pending reference keep the timer
    // alive.
    if unsafe { timer::mod_timer_checked(&peer.timer, j, false) } != 0 {
        // SAFETY: a re-arm already had its reference, and a shut-down timer
        // took none: give back the one taken above.
        drop(unsafe { Arc::from_raw(pending) });
    }
}

fn peer_timer_disarm(peer: &TcbArc<Peer>) {
    if narf_scheduler::narf_time::timer::del_timer(&peer.timer) {
        // SAFETY: the dequeued timer's reference; `peer` is another.
        unsafe { TcbArc::decrement_strong_count(TcbArc::as_ptr(peer)) };
    }
}

/// Re-arm the kernel timer after the timer state changed.
fn peer_timer_sync(peer: &TcbArc<Peer>) {
    let next = peer.state.lock().timers.next_deadline();
    match next {
        Some(at) => peer_timer_arm(peer, at),
        None => peer_timer_disarm(peer),
    }
}

/// `wg_peer_remove` / `peer_make_dead` + `peer_remove_after_dead`.
fn peer_kill(peer: &TcbArc<Peer>) {
    peer.dead.store(true, Ordering::Release);
    {
        let mut st = peer.state.lock();
        st.timers.stop();
        st.staged.clear();
        st.handshake.zero();
        for kp in st.keypairs.clear() {
            kp.invalidate();
        }
    }
    if narf_scheduler::narf_time::timer::timer_shutdown(&peer.timer) {
        // SAFETY: the dequeued timer's reference; `peer` is another.
        unsafe { TcbArc::decrement_strong_count(TcbArc::as_ptr(peer)) };
    }
}

/// Run the peer's due timers at `now` and do the work they ask for
/// (`wg_expired_*`). Tests call this with the test clock.
pub fn peer_tick(dev: &TcbArc<WgDevice>, peer: &TcbArc<Peer>, now: u64) {
    if peer.dead.load(Ordering::Acquire) {
        return;
    }
    let actions = peer.state.lock().timers.expire(now);
    for a in actions.iter() {
        match a {
            Action::HandshakeInitiation { retry } => send_handshake_initiation(dev, peer, retry),
            Action::Keepalive => send_keepalive(dev, peer),
            Action::ZeroKeyMaterial => {
                let (gone, idx) = {
                    let mut st = peer.state.lock();
                    let idx = (st.handshake.state != HandshakeState::Zeroed)
                        .then_some(st.handshake.local_index);
                    st.handshake.zero();
                    (st.keypairs.clear(), idx)
                };
                dev.index_remove_keypairs(&gone);
                if let Some(i) = idx {
                    dev.index_remove_handshake(peer, i);
                }
            }
            Action::PurgeStaged => {
                let n = {
                    let mut st = peer.state.lock();
                    let n = st.staged.len();
                    st.staged.clear();
                    n
                };
                if let Some(name) = dev.name() {
                    crate::iface::note_tx_dropped(&name, n as u64);
                }
            }
            Action::ClearEndpointSource => {
                if let Some(ep) = peer.state.lock().endpoint.as_mut() {
                    ep.src = None;
                    ep.src_ifindex = 0;
                }
            }
        }
    }
    peer_timer_sync(peer);
}

/// Run every peer's due timers on `dev` at `now` (tests).
pub fn tick_all(dev: &TcbArc<WgDevice>, now: u64) {
    let peers = dev.peers();
    for p in &peers {
        peer_tick(dev, p, now);
    }
}

// ── transmit ────────────────────────────────────────────────────────────

/// The device's transmit hook (`wg_xmit`): an Ethernet frame the stack
/// built; its IP packet goes to the peer its destination routes to.
fn wg_xmit(token: u64, frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    let Some(dev) = by_token(token) else {
        return Err(());
    };
    let name = dev.name().unwrap_or_default();
    if frame.len() <= ETH_HLEN {
        crate::iface::note_tx_dropped(&name, 1);
        return Ok(());
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let packet = &frame[ETH_HLEN..];
    let len = match (ethertype, packet[0] >> 4) {
        (ETHERTYPE_IPV4, 4) if packet.len() >= 20 => {
            usize::from(u16::from_be_bytes([packet[2], packet[3]])).min(packet.len())
        }
        (ETHERTYPE_IPV6, 6) if packet.len() >= 40 => {
            (40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]))).min(packet.len())
        }
        _ => {
            // ARP and anything not IP: nothing to tunnel.
            crate::iface::note_tx_dropped(&name, 1);
            return Ok(());
        }
    };
    xmit_packet(&dev, &packet[..len]);
    Ok(())
}

/// Route an IP packet to its peer and send it (or stage it).
pub fn xmit_packet(dev: &TcbArc<WgDevice>, packet: &[u8]) {
    let name = dev.name().unwrap_or_default();
    let peer = {
        let cfg = dev.cfg.lock();
        cfg.allowedips
            .lookup_dst(packet)
            .and_then(|id| cfg.by_id.get(&id).cloned())
    };
    let Some(peer) = peer else {
        // -ENOKEY: "No peer has allowed IPs matching".
        crate::iface::note_tx_errors(&name, 1);
        return;
    };
    let has_endpoint = peer.state.lock().endpoint.is_some();
    if !has_endpoint {
        // -EDESTADDRREQ: the peer has no endpoint.
        crate::iface::note_tx_errors(&name, 1);
        return;
    }
    let packet = packet.to_vec();
    let dropped = {
        let mut st = peer.state.lock();
        st.staged.push_back(packet);
        let mut n = 0;
        while st.staged.len() > MAX_STAGED_PACKETS {
            st.staged.pop_front();
            n += 1;
        }
        n
    };
    if dropped != 0 {
        crate::iface::note_tx_dropped(&name, dropped);
    }
    send_staged(dev, &peer);
}

/// Queue a keepalive (an empty packet) unless packets are already staged,
/// then send what is staged (`wg_packet_send_keepalive`).
pub fn send_keepalive(dev: &TcbArc<WgDevice>, peer: &TcbArc<Peer>) {
    {
        let mut st = peer.state.lock();
        if st.staged.is_empty() {
            st.staged.push_back(Vec::new());
        }
    }
    send_staged(dev, peer);
}

/// Encrypt and send the staged packets with the current session; without
/// a usable one, keep them and start a handshake
/// (`wg_packet_send_staged_packets`).
fn send_staged(dev: &TcbArc<WgDevice>, peer: &TcbArc<Peer>) {
    if !dev.is_running() || peer.dead.load(Ordering::Acquire) {
        return;
    }
    let now = now_ns();
    let (kp, packets) = {
        let mut st = peer.state.lock();
        if st.staged.is_empty() {
            return;
        }
        match st.keypairs.current.clone() {
            Some(kp) if kp.can_send(now) => (Some(kp), core::mem::take(&mut st.staged)),
            _ => (None, narf_lib::tcb_arena::TcbDeque::new()),
        }
    };
    let Some(kp) = kp else {
        send_handshake_initiation(dev, peer, false);
        return;
    };
    let mtu = dev.mtu();
    let mut packets = packets;
    let mut sent_data = false;
    let mut sent_any = false;
    while let Some(p) = packets.pop_front() {
        match kp.encrypt(&p, mtu, now) {
            Ok(msg) => {
                if send_to_peer(dev, peer, &msg).is_ok() {
                    sent_any = true;
                    sent_data |= !p.is_empty();
                    if !p.is_empty() {
                        if let Some(name) = dev.name() {
                            crate::iface::dev_sw_netstats_tx_add(&name, 1, p.len());
                        }
                    }
                } else if let Some(name) = dev.name() {
                    crate::iface::note_tx_errors(&name, 1);
                }
            }
            Err(noise::EncryptError::Expired) => {
                // Put this and the rest back, in order, and re-key.
                packets.push_front(p);
                let mut st = peer.state.lock();
                while let Some(q) = packets.pop_back() {
                    st.staged.push_front(q);
                }
                drop(st);
                send_handshake_initiation(dev, peer, false);
                break;
            }
        }
    }
    if sent_any {
        let mut st = peer.state.lock();
        st.timers.any_authenticated_packet_traversal(now);
        st.timers.any_authenticated_packet_sent();
        if sent_data {
            st.timers.data_sent(now, jitter());
        }
    }
    peer_timer_sync(peer);
    // `keep_key_fresh` after sending.
    if kp.wants_rekey_on_send(now) {
        send_handshake_initiation(dev, peer, false);
    }
}

/// Send a buffer to the peer's endpoint from the device's socket
/// (`wg_socket_send_buffer_to_peer`).
fn send_to_peer(dev: &TcbArc<WgDevice>, peer: &Peer, msg: &[u8]) -> Result<(), i32> {
    let ep = peer.state.lock().endpoint.ok_or(EINVAL)?;
    send_to_endpoint(dev, &ep, msg)?;
    peer.tx_bytes.fetch_add(msg.len() as u64, Ordering::Relaxed);
    Ok(())
}

/// The outer UDP datagram, from the device's port in its socket's
/// namespace. A route back into a `wireguard` device is refused (it would
/// recurse).
fn send_to_endpoint(dev: &TcbArc<WgDevice>, ep: &Endpoint, msg: &[u8]) -> Result<(), i32> {
    let ns = dev.creating_net().ok_or(ENODEV)?;
    let (port, mark) = {
        let cfg = dev.cfg.lock();
        (cfg.bound_port, cfg.fwmark)
    };
    if port == 0 {
        return Err(ENODEV);
    }
    let by = crate::route::RouteBy {
        mark,
        ..Default::default()
    };
    match ep.addr.unmapped() {
        IpAddr::V4(ip) => {
            let src = match ep.src {
                Some(IpAddr::V4(src)) => {
                    Some(src).filter(|src| crate::iface::is_local_addr_in(ns, *src))
                }
                _ => None,
            };
            let sent = crate::route::SocketFlow {
                by,
                src: src.unwrap_or([0; 4]),
                proto: crate::pkt::IP_PROTO_UDP,
                sport: port,
                dport: ep.port,
            };
            let flow = crate::route::Flow4::sent(ns, ip, &sent);
            let egress = crate::iface::ethernet_route_for(flow, 0)?;
            if by_uid(egress.dev.uid).is_some() {
                return Err(ELOOP);
            }
            let opts = crate::udp_sock::UdpOptions {
                mark,
                ip_src_override: src,
                ..Default::default()
            };
            crate::udp_sock::udp_send_from(
                ns,
                port,
                crate::udp_sock::SocketAddrV4::new(ip, ep.port),
                msg,
                &opts,
                None,
            )
            .map(|_| ())
            .map_err(|_| ENODEV)
        }
        IpAddr::V6(ip) => {
            let src = match ep.src {
                Some(IpAddr::V6(s)) if crate::ipv6::addrs::is_local_in(ns, &s) => Some(s),
                _ => None,
            };
            let route_src = src.unwrap_or([0; 16]);
            let flow = crate::ipv6::route::Flow6 {
                by,
                src: route_src,
                proto: crate::pkt::IP_PROTO_UDP,
                sport: port,
                dport: ep.port,
                ..Default::default()
            };
            let out = match crate::ipv6::route::lookup_flow_in(ns, &ip, None, &flow) {
                crate::ipv6::route::NextHop::Direct(i)
                | crate::ipv6::route::NextHop::Gateway { iface: i, .. } => i,
                crate::ipv6::route::NextHop::Unreachable => return Err(ENODEV),
            };
            if crate::iface::lookup_in(ns, &out).is_some_and(|d| by_uid(d.uid).is_some()) {
                return Err(ELOOP);
            }
            crate::ipv6_stack::send_udp(
                ns,
                src,
                port,
                ip,
                ep.port,
                msg,
                0,
                64,
                0,
                None,
                0,
                false,
                crate::ipv6_stack::Udp6TxOpts {
                    route_src,
                    mark,
                    device_hop_limit: true,
                    auto_label: crate::ipv6::flowlabel::Auto::Never,
                    ..Default::default()
                },
            )
            .map(|_| ())
            .map_err(|_| ENODEV)
        }
    }
}

// ── handshake send ──────────────────────────────────────────────────────

/// Send a handshake initiation unless one went out within Rekey-Timeout
/// (`wg_packet_send_queued_handshake_initiation`).
pub fn send_handshake_initiation(dev: &TcbArc<WgDevice>, peer: &TcbArc<Peer>, retry: bool) {
    if !dev.is_running() || peer.dead.load(Ordering::Acquire) {
        return;
    }
    let now = now_ns();
    let old_idx = {
        let mut st = peer.state.lock();
        if !st.timers.may_initiate(now, retry) {
            return;
        }
        (st.handshake.state != HandshakeState::Zeroed).then_some(st.handshake.local_index)
    };
    if let Some(i) = old_idx {
        dev.index_remove_handshake(peer, i);
    }
    let identity = dev.identity();
    let idx = {
        let mut cfg = dev.cfg.lock();
        WgDevice::index_insert(&mut cfg, IndexEntry::Handshake(peer.clone()))
    };
    let (wall_s, wall_ns) = wall_now();
    let ts = noise::tai64n(wall_s, wall_ns);
    let msg = {
        let mut st = peer.state.lock();
        if !st.timers.may_initiate(now, true) {
            None
        } else {
            let m = st.handshake.create_initiation(&identity, idx, &ts);
            if m.is_none() && !crate::ip_output::random_ready() {
                // Linux waits for the random pool. Here the retransmit timer
                // tries again.
                st.timers.initiation_sent(now, jitter());
            }
            m.map(|mut m| {
                st.cookie.add_macs(&mut m, now);
                st.timers.initiation_sent(now, jitter());
                m
            })
        }
    };
    let Some(msg) = msg else {
        dev.index_remove_handshake(peer, idx);
        peer_timer_sync(peer);
        return;
    };
    let _ = send_to_peer(dev, peer, &msg);
    peer_timer_sync(peer);
}

// ── receive ─────────────────────────────────────────────────────────────

/// Messages that are not well-formed WireGuard are left to the socket
/// table; a device's own port is consumed either way.
fn find_by_port(net_ns_id: u64, port: u16) -> Option<TcbArc<WgDevice>> {
    if DEVICE_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    let devs = DEVICES.lock();
    devs.iter()
        .find(|d| {
            d.creating_net() == Some(net_ns_id) && d.is_running() && d.cfg.lock().bound_port == port
        })
        .cloned()
}

/// Whether a running device of `net_ns_id` sends its packets from UDP `port`.
pub(crate) fn owns_udp_port(net_ns_id: u64, port: u16) -> bool {
    find_by_port(net_ns_id, port).is_some()
}

/// The UDP encapsulation hook for IPv4 (Linux `encap_rcv`): `datagram` is
/// the UDP header onward. Returns whether a `wireguard` device's socket
/// took it.
pub fn encap_rcv_v4(
    net_ns_id: u64,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    datagram: &[u8],
    in_ifindex: u32,
) -> bool {
    encap_rcv(
        net_ns_id,
        IpAddr::V4(src_ip),
        IpAddr::V4(dst_ip),
        datagram,
        in_ifindex,
    )
}

/// The UDP encapsulation hook for IPv6.
pub fn encap_rcv_v6(
    net_ns_id: u64,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    datagram: &[u8],
    in_ifindex: u32,
) -> bool {
    encap_rcv(
        net_ns_id,
        IpAddr::V6(src_ip),
        IpAddr::V6(dst_ip),
        datagram,
        in_ifindex,
    )
}

fn encap_rcv(net_ns_id: u64, src: IpAddr, dst: IpAddr, datagram: &[u8], in_ifindex: u32) -> bool {
    if datagram.len() < 8 {
        return false;
    }
    let dst_port = u16::from_be_bytes([datagram[2], datagram[3]]);
    let Some(dev) = find_by_port(net_ns_id, dst_port) else {
        return false;
    };
    let src_port = u16::from_be_bytes([datagram[0], datagram[1]]);
    let len = usize::from(u16::from_be_bytes([datagram[4], datagram[5]])).min(datagram.len());
    if len < 8 {
        return true;
    }
    let mut ep = Endpoint::new(src.unmapped(), src_port);
    ep.src = Some(dst.unmapped());
    ep.src_ifindex = in_ifindex;
    receive(&dev, ep, &datagram[8..len]);
    true
}

/// Whether handshake processing is deferred to the workqueue (production)
/// or done inline (tests, and before the workqueue pools exist).
static DEFER_HANDSHAKES: AtomicBool = AtomicBool::new(true);
static HANDSHAKE_QUEUE: IrqSafeSpinLock<TcbDeque<QueuedHandshake>> =
    IrqSafeSpinLock::new(TcbDeque::new());
static HANDSHAKE_WORK: narf_scheduler::workqueue::WorkStruct =
    narf_scheduler::workqueue::WorkStruct::new(narf_scheduler::workqueue::WorkFn::Sync(
        handshake_work_fn,
    ));

/// Process handshakes inline instead of on the workqueue (tests).
#[doc(hidden)]
pub fn __set_inline_handshakes_for_test(inline: bool) {
    DEFER_HANDSHAKES.store(!inline, Ordering::Release);
}

/// Process every queued handshake now.
pub fn process_handshake_queue() {
    loop {
        let (job, remaining) = {
            let mut q = HANDSHAKE_QUEUE.lock();
            let job = q.pop_front();
            (job, q.len())
        };
        let Some(job) = job else {
            return;
        };
        receive_handshake(&job.dev, &job.src, &job.msg, remaining);
    }
}

fn handshake_work_fn(_: narf_scheduler::workqueue::WorkRef) {
    process_handshake_queue();
}

/// `wg_packet_receive`: dispatch one decapsulated message.
pub fn receive(dev: &TcbArc<WgDevice>, src: Endpoint, msg: &[u8]) {
    let Some(&ty) = msg.first() else {
        return;
    };
    if msg.len() < 4 || msg[1..4] != [0, 0, 0] {
        return;
    }
    match (ty, msg.len()) {
        (1, noise::layout::INIT_LEN) | (2, noise::layout::RESP_LEN) | (3, cookie::REPLY_LEN) => {
            {
                let mut q = HANDSHAKE_QUEUE.lock();
                if q.len() >= MAX_QUEUED_INCOMING_HANDSHAKES {
                    return;
                }
                q.push_back(QueuedHandshake {
                    dev: dev.clone(),
                    src,
                    msg: msg.to_vec(),
                });
            }
            let deferred = DEFER_HANDSHAKES.load(Ordering::Acquire) && {
                // SAFETY: `HANDSHAKE_WORK` is a static: it never moves
                // or goes away.
                unsafe {
                    narf_scheduler::workqueue::queue_work(
                        narf_scheduler::workqueue::system_unbound_wq(),
                        &HANDSHAKE_WORK,
                    );
                }
                HANDSHAKE_WORK.is_pending()
            };
            if !deferred {
                process_handshake_queue();
            }
        }
        (4, n) if n >= crate::wireguard::TRANSPORT_DATA_MIN_LEN => {
            let mut buf = msg.to_vec();
            receive_data(dev, &src, &mut buf);
        }
        _ => {}
    }
}

/// Whether the device is under load (`wg_packet_handshake_receive_worker`):
/// a backlog of an eighth of the queue, and for a second after one.
fn under_load(dev: &WgDevice, backlog: usize, now: u64) -> bool {
    if backlog >= MAX_QUEUED_INCOMING_HANDSHAKES / 8 {
        dev.last_under_load.store(now.max(1), Ordering::Release);
        return true;
    }
    let last = dev.last_under_load.load(Ordering::Acquire);
    last != 0 && now.saturating_sub(last) < UNDER_LOAD_AFTER_TIME_NS
}

/// Roam: the peer's endpoint becomes where this authenticated packet came
/// from (`wg_socket_set_peer_endpoint_from_skb`).
fn roam(st: &mut PeerState, src: &Endpoint) {
    match st.endpoint.as_mut() {
        Some(ep) if ep.same_remote(src) => {
            ep.src = src.src;
            ep.src_ifindex = src.src_ifindex;
        }
        _ => st.endpoint = Some(*src),
    }
}

/// `wg_receive_handshake_packet`.
fn receive_handshake(dev: &TcbArc<WgDevice>, src: &Endpoint, msg: &[u8], backlog: usize) {
    if dev.dead.load(Ordering::Acquire) || !dev.is_running() {
        return;
    }
    let now = now_ns();
    if msg[0] == 3 {
        receive_cookie_reply(dev, msg, now);
        return;
    }
    let loaded = under_load(dev, backlog, now);
    let ns = dev.creating_net().unwrap_or(0);
    let state = {
        let key = source_key(&src.addr);
        let mut checker = dev.cookie_checker.lock();
        checker.validate(msg, src, loaded, now, || {
            dev.ratelimiter.lock().allow(ns, key, now)
        })
    };
    let needs_cookie = match (loaded, state) {
        (true, MacState::ValidMacWithCookie) | (false, MacState::ValidMacButNoCookie) => false,
        (true, MacState::ValidMacButNoCookie) => true,
        _ => return,
    };
    if needs_cookie {
        let sender = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let reply = dev
            .cookie_checker
            .lock()
            .create_reply(msg, sender, src, now);
        if let Some(reply) = reply {
            let _ = send_to_endpoint(dev, src, &reply);
        }
        return;
    }
    match msg[0] {
        1 => receive_initiation(dev, src, msg, now),
        2 => receive_response(dev, src, msg, now),
        _ => {}
    }
}

fn receive_cookie_reply(dev: &TcbArc<WgDevice>, msg: &[u8], now: u64) {
    let Some(idx) = cookie::reply_receiver(msg) else {
        return;
    };
    let peer = dev.cfg.lock().index.get(&idx).map(|e| e.peer().clone());
    if let Some(peer) = peer {
        peer.state.lock().cookie.consume_reply(msg, now);
    }
}

fn receive_initiation(dev: &TcbArc<WgDevice>, src: &Endpoint, msg: &[u8], now: u64) {
    let identity = dev.identity();
    let Some(partial) = noise::begin_consume_initiation(&identity, msg) else {
        return;
    };
    let Some(peer) = dev.cfg.lock().by_key.get(&partial.remote_static).cloned() else {
        return;
    };
    let old_idx = {
        let mut st = peer.state.lock();
        let old =
            (st.handshake.state != HandshakeState::Zeroed).then_some(st.handshake.local_index);
        if !st.handshake.consume_initiation(partial, msg, now) {
            return;
        }
        roam(&mut st, src);
        st.timers.any_authenticated_packet_received();
        st.timers.any_authenticated_packet_traversal(now);
        old
    };
    if let Some(i) = old_idx {
        dev.index_remove_handshake(&peer, i);
    }
    peer.rx_bytes.fetch_add(msg.len() as u64, Ordering::Relaxed);
    // `wg_packet_send_handshake_response`.
    let idx = {
        let mut cfg = dev.cfg.lock();
        WgDevice::index_insert(&mut cfg, IndexEntry::Handshake(peer.clone()))
    };
    let kp_id = {
        let mut cfg = dev.cfg.lock();
        cfg.next_keypair_id += 1;
        cfg.next_keypair_id
    };
    let out = {
        let mut st = peer.state.lock();
        match st.handshake.create_response(idx) {
            Some(mut resp) => {
                st.cookie.add_macs(&mut resp, now);
                st.timers.any_authenticated_packet_traversal(now);
                st.timers.any_authenticated_packet_sent();
                let kp = st.handshake.derive_keypair(now, kp_id).map(TcbArc::new);
                let gone = kp
                    .as_ref()
                    .map(|k| st.keypairs.add(k.clone()))
                    .unwrap_or_default();
                if kp.is_some() {
                    st.timers.session_derived(now);
                }
                Some((resp, kp, gone))
            }
            None => None,
        }
    };
    let Some((resp, kp, gone)) = out else {
        dev.index_remove_handshake(&peer, idx);
        return;
    };
    if let Some(kp) = kp {
        let mut cfg = dev.cfg.lock();
        cfg.index.insert(idx, IndexEntry::Keypair(peer.clone(), kp));
    }
    dev.index_remove_keypairs(&gone);
    let _ = send_to_peer(dev, &peer, &resp);
    peer_timer_sync(&peer);
}

fn receive_response(dev: &TcbArc<WgDevice>, src: &Endpoint, msg: &[u8], now: u64) {
    let receiver = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);
    let peer = match dev.cfg.lock().index.get(&receiver) {
        Some(IndexEntry::Handshake(p)) => p.clone(),
        _ => return,
    };
    let identity = dev.identity();
    let kp_id = {
        let mut cfg = dev.cfg.lock();
        cfg.next_keypair_id += 1;
        cfg.next_keypair_id
    };
    let (kp, gone) = {
        let mut st = peer.state.lock();
        if st.handshake.local_index != receiver || !st.handshake.consume_response(&identity, msg) {
            return;
        }
        roam(&mut st, src);
        st.timers.any_authenticated_packet_received();
        st.timers.any_authenticated_packet_traversal(now);
        st.timers.handshake_complete();
        st.last_handshake = wall_now();
        let Some(kp) = st.handshake.derive_keypair(now, kp_id).map(TcbArc::new) else {
            return;
        };
        let gone = st.keypairs.add(kp.clone());
        st.timers.session_derived(now);
        (kp, gone)
    };
    peer.rx_bytes.fetch_add(msg.len() as u64, Ordering::Relaxed);
    {
        let mut cfg = dev.cfg.lock();
        cfg.index
            .insert(receiver, IndexEntry::Keypair(peer.clone(), kp));
    }
    dev.index_remove_keypairs(&gone);
    // Key confirmation for the responder: staged packets, or a keepalive.
    send_keepalive(dev, &peer);
}

/// Validate an inner IP packet's header and return its length
/// (`prepare_skb_header` / `wg_packet_consume_data_done`).
fn inner_len(p: &[u8]) -> Option<(usize, u16)> {
    match p.first()? >> 4 {
        4 if p.len() >= 20 => {
            let ihl = usize::from(p[0] & 0x0f) * 4;
            let tot = usize::from(u16::from_be_bytes([p[2], p[3]]));
            (ihl >= 20 && tot >= ihl && tot <= p.len()).then_some((tot, ETHERTYPE_IPV4))
        }
        6 if p.len() >= 40 => {
            let tot = 40 + usize::from(u16::from_be_bytes([p[4], p[5]]));
            (tot <= p.len()).then_some((tot, ETHERTYPE_IPV6))
        }
        _ => None,
    }
}

/// `wg_packet_consume_data` + `wg_packet_consume_data_done`.
fn receive_data(dev: &TcbArc<WgDevice>, src: &Endpoint, msg: &mut [u8]) {
    let receiver = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
    let (peer, kp) = match dev.cfg.lock().index.get(&receiver) {
        Some(IndexEntry::Keypair(p, k)) => (p.clone(), k.clone()),
        _ => return,
    };
    let name = dev.name().unwrap_or_default();
    let now = now_ns();
    let Some((_counter, range)) = kp.decrypt(msg, now) else {
        crate::iface::note_rx_errors(&name, 1);
        return;
    };
    peer.rx_bytes.fetch_add(msg.len() as u64, Ordering::Relaxed);
    let plain = &msg[range];
    let (gone, rekey) = {
        let mut st = peer.state.lock();
        let (confirmed, gone) = st.keypairs.received_with(&kp);
        if confirmed {
            st.timers.handshake_complete();
            st.last_handshake = wall_now();
        }
        roam(&mut st, src);
        // `keep_key_fresh` on receive: an initiator whose session is about
        // to expire re-keys once.
        let rekey = st.keypairs.current.as_ref().is_some_and(|c| {
            c.is_initiator && now.saturating_sub(c.birthdate_ns) > timers::REKEY_ON_RECEIVE_AGE_NS
        }) && !st.timers.sent_lastminute_handshake;
        if rekey {
            st.timers.sent_lastminute_handshake = true;
        }
        st.timers.any_authenticated_packet_received();
        st.timers.any_authenticated_packet_traversal(now);
        if !plain.is_empty() {
            st.timers.data_received(now);
        }
        (gone, rekey)
    };
    dev.index_remove_keypairs(gone.as_slice());
    if rekey {
        send_handshake_initiation(dev, &peer, false);
    }
    peer_timer_sync(&peer);
    if plain.is_empty() {
        // A keepalive.
        return;
    }
    let Some((len, ethertype)) = inner_len(plain) else {
        crate::iface::note_rx_errors(&name, 1);
        return;
    };
    let plain = &plain[..len];
    let allowed = dev.cfg.lock().allowedips.lookup_src(plain) == Some(peer.id);
    if !allowed {
        // "Packet has unallowed src IP".
        crate::iface::note_rx_errors(&name, 1);
        return;
    }
    deliver(dev, plain, ethertype);
}

/// Hand a decrypted packet to the stack on the device (`napi_gro_receive`):
/// after the encrypted one, when that is still being received.
fn deliver(dev: &WgDevice, packet: &[u8], ethertype: u16) {
    let Some(ndev) = crate::iface::lookup_uid(dev.uid) else {
        return;
    };
    if !ndev.link_up {
        return;
    }
    let mut frame = Vec::with_capacity(ETH_HLEN + packet.len());
    frame.extend_from_slice(&dev.mac);
    frame.extend_from_slice(&dev.mac);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(packet);
    crate::softnet::netif_rx(&ndev, frame, crate::softnet::Entry::Tunnel);
}

// ── configuration (netlink) ─────────────────────────────────────────────

/// A peer as `WG_CMD_GET_DEVICE` reports it.
#[derive(Clone, Debug)]
pub struct PeerSnapshot {
    pub id: PeerId,
    pub public_key: [u8; 32],
    pub preshared_key: Zeroizing<[u8; 32]>,
    pub endpoint: Option<Endpoint>,
    pub persistent_keepalive: u16,
    /// `struct __kernel_timespec` of the last handshake (0, 0: never).
    pub last_handshake: (i64, i64),
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Each with its place ([`AllowedIps::entries_from`]).
    pub allowed_ips: Vec<(u64, AllowedIp)>,
}

/// Where a listing of a device's peers goes on: behind the peer `peer`, and in
/// the one after that behind the allowed IP `ip` of `ip_of`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerPlace {
    pub peer: PeerId,
    pub ip_of: PeerId,
    pub ip: u64,
}

/// The device as `WG_CMD_GET_DEVICE` reports it.
#[derive(Clone, Debug)]
pub struct DeviceSnapshot {
    /// The number in the device's network namespace.
    pub ifindex: u32,
    pub name: String,
    pub listen_port: u16,
    pub fwmark: u32,
    pub private_key: Option<Zeroizing<[u8; 32]>>,
    pub public_key: Option<[u8; 32]>,
    /// Those behind the place that was asked for.
    pub peers: Vec<PeerSnapshot>,
    pub update_gen: u32,
    /// The peer the listing stopped at is gone: it ends there, as in
    /// Linux, and `peers` is empty.
    pub ended: bool,
}

impl WgDevice {
    /// What a dump reports: the device, and of its peers behind `place` more than
    /// fit in `room` bytes, unless there are no more.
    pub fn snapshot(&self, place: PeerPlace, room: usize) -> DeviceSnapshot {
        /// What a peer and an allowed IP take in the message at least.
        const PEER_BYTES: usize = 40;
        const IP_BYTES: usize = 28;
        let ndev = crate::iface::lookup_uid(self.uid);
        let identity = self.identity();
        let update_gen = self.update_gen();
        let mut taken = 0;
        let cfg = self.cfg.lock();
        // A listing that stopped at a peer since removed ends there
        // (`wg_get_device_dump`); it does not go on with the next peer.
        let gone = |id: PeerId| id != 0 && !cfg.peers.iter().any(|p| p.id == id);
        if gone(place.peer) || gone(place.ip_of) {
            return DeviceSnapshot {
                ifindex: ndev.as_ref().map_or(0, |d| d.ifindex),
                name: ndev.map(|d| d.name).unwrap_or_default(),
                listen_port: cfg.incoming_port,
                fwmark: cfg.fwmark,
                private_key: identity
                    .has_identity()
                    .then(|| Zeroizing::new(*identity.private())),
                public_key: identity.has_identity().then(|| *identity.public()),
                peers: Vec::new(),
                update_gen,
                ended: true,
            };
        }
        // The numbers of the peers go up.
        let first = cfg.peers.partition_point(|p| p.id <= place.peer);
        let peers = cfg.peers[first..]
            .iter()
            .map_while(|p| {
                if taken > room {
                    return None;
                }
                taken += PEER_BYTES;
                let last = if p.id == place.ip_of { place.ip } else { 0 };
                let ips = room.saturating_sub(taken) / IP_BYTES + 1;
                let allowed_ips: Vec<_> =
                    cfg.allowedips.entries_from(p.id, last).take(ips).collect();
                taken += allowed_ips.len() * IP_BYTES;
                let st = p.state.lock();
                Some(PeerSnapshot {
                    id: p.id,
                    public_key: p.public_key,
                    preshared_key: Zeroizing::new(st.handshake.preshared_key),
                    endpoint: st.endpoint,
                    persistent_keepalive: st.timers.persistent_keepalive_interval,
                    last_handshake: (st.last_handshake.0 as i64, i64::from(st.last_handshake.1)),
                    rx_bytes: p.rx_bytes.load(Ordering::Relaxed),
                    tx_bytes: p.tx_bytes.load(Ordering::Relaxed),
                    allowed_ips,
                })
            })
            .collect();
        DeviceSnapshot {
            ifindex: ndev.as_ref().map_or(0, |d| d.ifindex),
            name: ndev.map(|d| d.name).unwrap_or_default(),
            listen_port: cfg.incoming_port,
            fwmark: cfg.fwmark,
            private_key: identity
                .has_identity()
                .then(|| Zeroizing::new(*identity.private())),
            public_key: identity.has_identity().then(|| *identity.public()),
            peers,
            update_gen,
            ended: false,
        }
    }

    /// `WGDEVICE_A_FWMARK`.
    pub fn set_fwmark(&self, mark: u32) {
        let peers = {
            let mut cfg = self.cfg.lock();
            cfg.fwmark = mark;
            cfg.peers.clone()
        };
        for p in peers {
            if let Some(ep) = p.state.lock().endpoint.as_mut() {
                ep.src = None;
            }
        }
        self.bump_gen();
    }

    /// `WGDEVICE_A_LISTEN_PORT` (`set_port`): rebinds at once while up.
    pub fn set_listen_port(&self, port: u16) -> Result<(), i32> {
        let (same, peers) = {
            let cfg = self.cfg.lock();
            (cfg.incoming_port == port, cfg.peers.clone())
        };
        if same {
            return Ok(());
        }
        for p in peers {
            if let Some(ep) = p.state.lock().endpoint.as_mut() {
                ep.src = None;
            }
        }
        if !self.is_running() {
            self.cfg.lock().incoming_port = port;
            self.bump_gen();
            return Ok(());
        }
        socket_init(self, port)?;
        self.bump_gen();
        Ok(())
    }

    /// `WGDEVICE_F_REPLACE_PEERS` (`wg_peer_remove_all`).
    pub fn remove_all_peers(&self) {
        let peers = {
            let mut cfg = self.cfg.lock();
            cfg.by_key.clear();
            cfg.by_id.clear();
            cfg.index.clear();
            cfg.allowedips.clear();
            core::mem::take(&mut cfg.peers)
        };
        for p in &peers {
            peer_kill(p);
        }
        self.bump_gen();
    }

    /// `WGDEVICE_A_PRIVATE_KEY`: a new identity. A peer with the new
    /// public key is removed first; every peer's static-static secret is
    /// recomputed and its current sessions stop sending.
    pub fn set_private_key(dev: &TcbArc<Self>, key: &[u8; 32]) {
        if dev.identity().private() == key {
            return;
        }
        let mut new = StaticIdentity::default();
        new.set_private(key);
        if new.has_identity() {
            let clash = dev.cfg.lock().by_key.get(new.public()).cloned();
            if let Some(p) = clash {
                dev.remove_peer(&p);
            }
        }
        let send_staged_now =
            !dev.identity().has_identity() && dev.is_running() && new.has_identity();
        let new = TcbArc::new(new);
        *dev.identity.lock() = new.clone();
        dev.cookie_checker
            .lock()
            .precompute_device_keys(new.has_identity().then(|| new.public()));
        let peers = dev.peers();
        for p in &peers {
            p.state.lock().handshake.precompute_static_static(&new);
            dev.expire_peer(p);
            if send_staged_now {
                send_staged(dev, p);
            }
        }
        dev.bump_gen();
    }

    /// `wg_noise_expire_current_peer_keypairs`: nothing more is sent on the
    /// peer's sessions, a handshake under way is given up, and the next one may
    /// start at once.
    fn expire_peer(&self, peer: &TcbArc<Peer>) {
        let index = {
            let mut st = peer.state.lock();
            let index =
                (st.handshake.state != HandshakeState::Zeroed).then_some(st.handshake.local_index);
            st.handshake.zero();
            st.timers.forget_last_initiation();
            st.keypairs.expire_current();
            index
        };
        if let Some(index) = index {
            self.index_remove_handshake(peer, index);
        }
    }

    /// `wg_peer_remove`.
    pub fn remove_peer(&self, peer: &TcbArc<Peer>) {
        {
            let mut cfg = self.cfg.lock();
            cfg.peers.retain(|p| !TcbArc::ptr_eq(p, peer));
            cfg.by_key.remove(&peer.public_key);
            cfg.by_id.remove(&peer.id);
            cfg.allowedips.remove_by_peer(peer.id);
            cfg.index.retain(|_, e| !TcbArc::ptr_eq(e.peer(), peer));
        }
        peer_kill(peer);
        self.bump_gen();
    }

    /// The peer with public key `key`.
    pub fn peer_by_key(&self, key: &[u8; 32]) -> Option<TcbArc<Peer>> {
        self.cfg.lock().by_key.get(key).cloned()
    }

    /// `wg_peer_create`.
    pub fn create_peer(
        dev: &TcbArc<Self>,
        public_key: &[u8; 32],
        preshared_key: Option<&[u8; 32]>,
    ) -> Result<TcbArc<Peer>, i32> {
        let identity = dev.identity();
        let mut cfg = lock_with_spare_in(|| dev.cfg.lock(), |cfg| &mut cfg.peers, 1);
        if cfg.peers.len() >= MAX_PEERS_PER_DEVICE {
            return Err(E2BIG);
        }
        let id = cfg.next_peer_id;
        cfg.next_peer_id += 1;
        let mut timers = PeerTimers::new();
        if dev.is_running() {
            timers.start();
        }
        let peer = TcbArc::new(Peer {
            timer: narf_scheduler::narf_time::timer::TimerList::new(peer_timer_fn, 0),
            id,
            public_key: *public_key,
            dev: TcbArc::downgrade(dev),
            state: IrqSafeSpinLock::new(PeerState {
                handshake: Handshake::new(&identity, public_key, preshared_key),
                keypairs: Keypairs::default(),
                endpoint: None,
                timers,
                cookie: CookieMaker::new(public_key),
                staged: narf_lib::tcb_arena::TcbDeque::new(),
                last_handshake: (0, 0),
            }),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            dead: AtomicBool::new(false),
        });
        cfg.peers.push(peer.clone());
        cfg.by_key.insert(*public_key, peer.clone());
        cfg.by_id.insert(id, peer.clone());
        drop(cfg);
        dev.bump_gen();
        Ok(peer)
    }

    /// Whether the device has an identity whose public key is `key`.
    pub fn is_own_public_key(&self, key: &[u8; 32]) -> bool {
        let id = self.identity();
        id.has_identity() && id.public() == key
    }

    /// Allowed-IP changes for `peer` (`set_allowedip`).
    pub fn allowedip_insert(&self, peer: &Peer, ip: AllowedIp) -> Result<(), i32> {
        let mut cfg = self.cfg.lock();
        match ip {
            AllowedIp::V4(a, c) => cfg.allowedips.insert_v4(a, c, peer.id),
            AllowedIp::V6(a, c) => cfg.allowedips.insert_v6(a, c, peer.id),
        }
    }

    pub fn allowedip_remove(&self, peer: &Peer, ip: AllowedIp) -> Result<(), i32> {
        let mut cfg = self.cfg.lock();
        match ip {
            AllowedIp::V4(a, c) => cfg.allowedips.remove_v4(a, c, peer.id),
            AllowedIp::V6(a, c) => cfg.allowedips.remove_v6(a, c, peer.id),
        }
    }

    /// `WGPEER_F_REPLACE_ALLOWEDIPS`.
    pub fn allowedips_clear_peer(&self, peer: &Peer) {
        self.cfg.lock().allowedips.remove_by_peer(peer.id);
    }

    /// The peer whose allowed IPs contain the IP packet's destination.
    pub fn peer_for_dst(&self, packet: &[u8]) -> Option<TcbArc<Peer>> {
        let id = self.cfg.lock().allowedips.lookup_dst(packet)?;
        self.peer_by_id(id)
    }

    /// Every peer, in creation order.
    pub fn peers(&self) -> Vec<TcbArc<Peer>> {
        snapshot_pre_reserved(
            || self.cfg.lock(),
            |cfg| cfg.peers.len(),
            |cfg, peers| peers.extend(cfg.peers.iter().cloned()),
        )
    }

    /// Treat the device as under load for the next `ns` of device time
    /// (tests); 0 clears it.
    #[doc(hidden)]
    pub fn __force_under_load_for_test(&self, ns: u64) {
        // `under_load` counts a second from the last overload; a time
        // in the future extends that.
        let until = if ns == 0 {
            0
        } else {
            (now_ns() + ns).saturating_sub(UNDER_LOAD_AFTER_TIME_NS)
        };
        self.last_under_load.store(until, Ordering::Release);
    }

    pub fn configuration_changed(&self) {
        self.bump_gen();
    }
}

impl Peer {
    /// `WGPEER_A_PRESHARED_KEY`.
    pub fn set_preshared_key(&self, psk: &[u8; 32]) {
        self.state.lock().handshake.preshared_key = *psk;
    }

    /// `WGPEER_A_ENDPOINT` (`wg_socket_set_peer_endpoint`).
    pub fn set_endpoint(&self, ep: Endpoint) {
        self.state.lock().endpoint = Some(ep);
    }

    pub fn endpoint(&self) -> Option<Endpoint> {
        self.state.lock().endpoint
    }

    /// `WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL`: returns whether a
    /// keepalive should go out now.
    pub fn set_persistent_keepalive(&self, interval: u16) -> bool {
        self.state.lock().timers.set_persistent_keepalive(interval)
    }

    pub fn rx_bytes(&self) -> u64 {
        self.rx_bytes.load(Ordering::Relaxed)
    }

    pub fn tx_bytes(&self) -> u64 {
        self.tx_bytes.load(Ordering::Relaxed)
    }

    /// Whether the peer has a session it can send on (tests).
    pub fn has_current_session(&self) -> bool {
        self.state
            .lock()
            .keypairs
            .current
            .as_ref()
            .is_some_and(|k| k.can_send(now_ns()))
    }

    /// Packets waiting for a session.
    pub fn staged_len(&self) -> usize {
        self.state.lock().staged.len()
    }

    /// The peer's timer deadlines (tests).
    pub fn timer_deadlines(&self) -> [Option<u64>; 5] {
        self.state.lock().timers.deadlines()
    }

    /// Whether a usable cookie is held for this peer (tests).
    pub fn has_cookie(&self) -> bool {
        self.state.lock().cookie.has_cookie(now_ns())
    }

    /// The last handshake's wall time.
    pub fn last_handshake(&self) -> (u64, u32) {
        self.state.lock().last_handshake
    }
}

/// After a `WG_CMD_SET_DEVICE` touched `peer` on a running device: send
/// what is staged (`wg_packet_send_staged_packets`), and a keepalive if
/// persistent keepalive was just turned on.
pub fn after_peer_update(dev: &TcbArc<WgDevice>, peer: &TcbArc<Peer>, keepalive: bool) {
    if !dev.is_running() {
        return;
    }
    if keepalive {
        send_keepalive(dev, peer);
    }
    send_staged(dev, peer);
}
