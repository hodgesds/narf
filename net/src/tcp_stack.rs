// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel-side TCP stack — production grade.
//!
//! This file is the public entrypoint. The substantive TCP work
//! lives in `tcp/` submodules:
//!
//! - `tcp::state_machine`  — RFC 9293 §3.3.2 11-state FSM.
//! - `tcp::retransmit`     — RFC 6298 RTO + RTT smoothing + Karn.
//! - `tcp::congestion`     — CUBIC (RFC 9438) + NewReno (RFC 5681) + BBR v1 (Linux tcp_bbr).
//! - `tcp::sack`           — RFC 2018 selective ACK.
//! - `tcp::options`        — MSS, Window Scale (RFC 7323),
//!   Timestamps (RFC 7323), SACK-Permitted.
//! - `tcp::socket_buf`     — send + reassembly buffers.
//! - `tcp::core`           — TCB, segment-arrival dispatch, public
//!   API surface.
//!
//! ## What this file owns
//!
//! - Per-device ARP resolution and the neighbour output queue.
//! - The L2 → L3 RX dispatch that routes incoming frames to
//!   `tcp::core::handle_segment` (for TCP), `dhcp` (for UDP/68),
//!   and the IPv6 stack.
//! - The sleep-pump that drives the retransmit / persist /
//!   keepalive / delayed-ACK / TIME-WAIT timers between RX events.

use crate::tcb_map::TcbMap;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::SharedRegistryLock;

use crate::arp_cache;
use crate::arp_rules;
use crate::iface;
use crate::ip_mib::{self, Ip};
use crate::ip_srr::SourceRoute;
use crate::nexthop::Gateway;
use crate::pkt::{
    self, parse_arp, parse_ipv4, ARP_OP_REPLY, ARP_OP_REQUEST, ETHERTYPE_ARP, ETHERTYPE_IPV4,
    ETHERTYPE_IPV6, ETH_HDR_LEN, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP,
};

pub use crate::tcp::core::OwnHeaders;
pub use crate::tcp::core::{
    accept, at_urgent_mark, close, close_linger, close_linger_wait, connect, connect6_errno_in,
    connect6_errno_with_options_in, connect6_start_in, connect6_start_with, connect_errno_in,
    connect_in, connect_start_in, connect_status, connect_unheard_in, connect_wait, endpoints,
    endpoints6, getsockopt_cong, getsockopt_int, has_peer_name, listen, listen6_in,
    listen_has_pending, listen_in, listen_on_in, lookup_tcb, loopback_answer_passes,
    loopback_handshake_passes, loopback_is_hooked, poll_err_hup, poll_rdhup, poll_state,
    push_pending, readable, recv, recv_errno, recv_oob_errno, recv_peek_errno, release, remove_tcb,
    send, send_errno, send_errno_more, send_oob_errno, set_oobinline, setsockopt_int,
    setsockopt_str, shutdown, shutdown_errno, take_sigurg, take_sock_error, tick_retransmit,
    writable, ConnectStatus, PollState, Tcb, TCP_CONGESTION, TCP_CORK, TCP_DEFER_ACCEPT,
    TCP_KEEPALIVE, TCP_KEEPCNT, TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_LINGER2, TCP_MAXSEG, TCP_NODELAY,
    TCP_NOTSENT_LOWAT, TCP_QUICKACK, TCP_RTO_MAX_MS, TCP_RTO_MIN_US, TCP_SYNCNT, TCP_THIN_DUPACK,
    TCP_THIN_LINEAR_TIMEOUTS, TCP_USER_TIMEOUT, TCP_WINDOW_CLAMP,
};
pub use crate::tcp::core::{recv_errno_tstamp, send_errno_sockc, set_rx_tstamp, tskey_base};
pub use crate::tcp::core::{set_tls_tx, tls_sock_info, TlsSockInfo};
pub use crate::tcp::state_machine::{DropCause, Shutdown, TcpState};

/// Send an ARP request for `target_ip` via the iface that owns the
/// route to `target_ip`. Wave-47: prior code went out the boot-time
/// primary, which on multi-NIC / capture-iface setups missed the
/// subnet that actually contains the target.
pub fn send_arp_request(target_ip: [u8; 4]) -> Result<(), ()> {
    send_arp_request_in(0, target_ip)
}

pub fn send_arp_request_in(net_ns_id: u64, target_ip: [u8; 4]) -> Result<(), ()> {
    let iface = iface::for_dst_in(net_ns_id, target_ip).ok_or(())?;
    xmit_arp_request(&iface, target_ip)
}

/// `arp_xmit`: an ARP frame built straight in a buffer of the device's
/// zero-copy pool when it has one (`NetIfaceSnapshot::tx_buf`; ARP has no
/// flow, so the queue is the one its EtherType hashes to), else in memory.
pub(crate) fn arp_xmit(
    dev: &iface::NetIfaceSnapshot,
    build: impl FnOnce(&mut [u8]) -> Option<usize>,
) -> Result<(), ()> {
    const ARP_PROBE: [u8; 14] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x06];
    let mut frame = dev.tx_buf(60, &ARP_PROBE, iface::TxSkbInfo::default());
    let Some(n) = build(&mut frame) else {
        frame.discard(dev);
        return Err(());
    };
    frame.truncate(n);
    frame.xmit(dev, crate::TxMeta::plain(), iface::TxSkbInfo::default())
}

/// `arp_solicit` on a given device: the neighbour table is per device, so
/// a request for a next hop goes out the device the route chose, from that
/// device's address.
pub fn send_arp_request_on(net_ns_id: u64, iface_name: &str, target_ip: [u8; 4]) -> Result<(), ()> {
    let iface = iface::lookup_in(net_ns_id, iface_name).ok_or(())?;
    xmit_arp_request(&iface, target_ip)
}

fn xmit_arp_request(iface: &iface::NetIfaceSnapshot, target_ip: [u8; 4]) -> Result<(), ()> {
    let asks = arp_cache::question(&iface.name, target_ip);
    if asks == arp_cache::Question::Programs {
        crate::netlink_route::ask_programs(iface.net_ns_id, &iface.name, &target_ip);
        return Ok(());
    }
    let asked_for = arp_cache::get_entry(&iface.name, target_ip).map_or([0; 4], |e| e.asked_for);
    let src = if arp_rules::announces(iface.net_ns_id, &iface.name, target_ip, asked_for) {
        asked_for
    } else {
        match crate::route::iface_src_for(&iface.name, target_ip.into()) {
            crate::ipv4::Ipv4Addr::UNSPECIFIED => iface.ipv4,
            src => src.0,
        }
    };
    arp_xmit(iface, |frame| {
        let n = pkt::build_arp_request(frame, iface.mac, src, target_ip)?;
        if let arp_cache::Question::Known(mac) = asks {
            frame[..6].copy_from_slice(&mac);
        }
        Some(n)
    })
}

/// `neigh_output` / `neigh_resolve_output` for an IPv4 next hop: run `cont`
/// with the MAC now if the neighbour is known, otherwise queue it on the
/// neighbour (`__neigh_event_send`) and start resolution — never wait. The
/// ARP reply runs the queued continuations ([`neigh_resolved`]); the
/// neighbour timer ([`neigh_tick`]) retransmits the request and, once the
/// probes are spent, runs them with `None` (`arp_error_report`). The next
/// send starts a fresh solicitation. `len` counts against `unres_qlen_bytes`.
pub fn neigh_output_in(net_ns_id: u64, nexthop: [u8; 4], len: usize, cont: arp_cache::NeighCont) {
    let Some(name) = iface::for_dst_in(net_ns_id, nexthop).map(|i| i.name) else {
        cont(None);
        return;
    };
    neigh_output_on(net_ns_id, &name, nexthop, len, cont);
}

/// [`neigh_output_in`] for a next hop in `iface_name`'s neighbour table (a
/// route with `flowi4_oif`): only that device's entry answers, and the
/// request goes out that device. A router with an IPv6 address is one of its IPv6
/// neighbours (`ip_neigh_for_gw`).
///
/// Inlined, as [`neigh_output_for`] is.
#[inline(always)]
pub fn neigh_output_on(
    net_ns_id: u64,
    iface_name: &str,
    next_hop: impl Into<Gateway>,
    len: usize,
    cont: arp_cache::NeighCont,
) {
    neigh_output_for(net_ns_id, iface_name, next_hop, [0; 4], (len, cont));
}

/// [`neigh_output_on`] for a packet whose source is `source`: a request for the next hop
/// may have it (`arp_announce`). `packet` is its length and what sends it.
///
/// Inlined, as it only tells the two families apart: what a neighbour's answer sends is
/// received below this on a loopback device, where every frame on the way counts.
#[inline(always)]
pub(crate) fn neigh_output_for(
    net_ns_id: u64,
    iface_name: &str,
    next_hop: impl Into<Gateway>,
    source: [u8; 4],
    packet: (usize, arp_cache::NeighCont),
) {
    let (len, cont) = packet;
    match next_hop.into() {
        Gateway::V4(ip) => neigh_output4(net_ns_id, iface_name, ip.0, source, (len, cont)),
        Gateway::V6(router) => match router6(net_ns_id, iface_name, &router) {
            Router6::Known(mac) => cont(Some(mac)),
            Router6::AskFrom(source) => {
                crate::ipv6_stack::neigh_output6(net_ns_id, iface_name, source, router, len, cont);
            }
            Router6::OutOfReach => cont(None),
        },
    }
}

/// What is known of a router with an IPv6 address that an IPv4 packet goes to.
enum Router6 {
    /// Its link-layer address.
    Known([u8; 6]),
    /// The address of the link to ask for that from.
    AskFrom([u8; 16]),
    /// The link has no address to ask from.
    OutOfReach,
}

/// `ip_neigh_gw6`, but for the question and the wait for its answer.
#[inline(never)]
fn router6(net_ns_id: u64, iface_name: &str, router: &[u8; 16]) -> Router6 {
    if let Some(mac) = arp_cache::lookup(iface_name, Gateway::V6(*router)) {
        return Router6::Known(mac);
    }
    crate::ipv6::addrs::pick_source_in(net_ns_id, iface_name, router)
        .map_or(Router6::OutOfReach, Router6::AskFrom)
}

/// [`neigh_output_for`] for a next hop with an IPv4 address.
fn neigh_output4(
    net_ns_id: u64,
    iface_name: &str,
    nexthop: [u8; 4],
    source: [u8; 4],
    packet: (usize, arp_cache::NeighCont),
) {
    let (len, cont) = packet;
    if let Some(mac) = arp_cache::lookup(iface_name, nexthop) {
        cont(Some(mac));
        return;
    }
    // Queue before asking so a reply cannot overtake this frame.
    arp_cache::queue_pending(net_ns_id, iface_name, nexthop, len, cont);
    if let Some(mac) = neigh_start_for(net_ns_id, iface_name, nexthop, source) {
        neigh_resolved(net_ns_id, iface_name, nexthop, mac);
    }
}

/// Start resolving `nexthop` unless that is already under way, without
/// waiting: the cached MAC if it is known, else `None` after the request is
/// out. For callers with their own queue of frames for the neighbour.
pub fn neigh_start_in(net_ns_id: u64, nexthop: [u8; 4]) -> Option<[u8; 6]> {
    let name = iface::for_dst_in(net_ns_id, nexthop)?.name;
    neigh_start_on(net_ns_id, &name, nexthop)
}

/// [`neigh_start_in`] for a next hop on a known output device (a route with
/// `flowi4_oif`, e.g. SO_BINDTODEVICE): the neighbour is `iface_name`'s
/// (`__ipv4_neigh_lookup_noref(dev, nexthop)`), so only that device's cache
/// answers and the request goes out that device. `None` once the request is
/// out, the MAC if the device already knows it.
pub fn neigh_start_on(net_ns_id: u64, iface_name: &str, nexthop: [u8; 4]) -> Option<[u8; 6]> {
    neigh_start_for(net_ns_id, iface_name, nexthop, [0; 4])
}

fn neigh_start_for(
    net_ns_id: u64,
    iface_name: &str,
    nexthop: [u8; 4],
    source: [u8; 4],
) -> Option<[u8; 6]> {
    if let Some(mac) = arp_cache::lookup(iface_name, nexthop) {
        return Some(mac);
    }
    let begun = arp_cache::begin_resolution(iface_name, nexthop);
    if source != [0; 4] {
        arp_cache::note_source(iface_name, nexthop, source);
    }
    match begun {
        arp_cache::Resolution::Started => {
            neigh_add_timer(net_ns_id, iface_name, nexthop);
            let _ = send_arp_request_on(net_ns_id, iface_name, nexthop);
        }
        // What waits for it goes, and nobody is told.
        arp_cache::Resolution::Refused => {
            drop(arp_cache::take_pending(net_ns_id, iface_name, nexthop));
        }
        arp_cache::Resolution::UnderWay => {}
    }
    arp_cache::lookup(iface_name, nexthop)
}

/// An ARP packet taught us `ip`'s MAC on `iface_name`: send everything that
/// was waiting for it (`neigh_update` → `neigh_update_process_arp_queue`).
pub fn neigh_resolved(net_ns_id: u64, iface_name: &str, ip: [u8; 4], mac: [u8; 6]) {
    // `neigh_update` to NUD_REACHABLE: the resolution timer stops.
    neigh_del_timer(iface_name, ip);
    for cont in arp_cache::take_pending(net_ns_id, iface_name, ip) {
        cont(Some(mac));
    }
}

// ── Neighbour timers (`neigh_timer_handler`) ────────────────────
//
// Linux arms `neigh->timer` while a neighbour resolves (NUD_INCOMPLETE /
// NUD_PROBE): every RETRANS_TIME it re-sends the request, and once the probe
// budget is spent it marks the neighbour FAILED and fails its queue
// (`neigh_invalidate`). NARF keeps one wheel timer per resolving neighbour,
// keyed by (interface, address), outside the ARP entry (entries are copied
// out of the cache by value).
//
// Lifetime is reference counted, as `neigh_hold` / `neigh_release` around
// `neigh_add_timer` / `neigh_del_timer`: the map holds one `Arc`, a pending
// timer holds one more (taken when it goes idle → pending, returned by its
// callback or by a delete), so the callback may drop the last reference.

/// One resolving neighbour's timer.
#[repr(C)]
struct NeighTimer {
    /// First field: the callback's `TimerRef` is the `Arc` payload pointer.
    timer: narf_scheduler::narf_time::timer::TimerList,
    net_ns_id: u64,
    name: alloc::string::String,
    ip: [u8; 4],
}

type NeighKey = (alloc::string::String, [u8; 4]);

/// Shared, names and timers included: a driver's task may be the one that
/// transmits, and the timer wheel links a timer with those of every protection
/// domain.
static NEIGH_TIMERS: SharedRegistryLock<TcbMap<NeighKey, alloc::sync::Arc<NeighTimer>>> =
    SharedRegistryLock::new(TcbMap::new());

/// Arm `nt` for monotonic `at_ns` (`neigh_add_timer`).
fn neigh_timer_arm(nt: &alloc::sync::Arc<NeighTimer>, at_ns: u64) {
    use narf_scheduler::narf_time::timer;
    let j = timer::ns_to_jiffies(at_ns).max(timer::jiffies() + 1);
    // The callback or a concurrent shutdown can take the new pending
    // reference as soon as mod_timer_checked publishes the timer.
    let pending = alloc::sync::Arc::into_raw(nt.clone());
    // SAFETY: nt and the prospective pending reference keep the timer alive.
    if unsafe { timer::mod_timer_checked(&nt.timer, j, false) } != 0 {
        // SAFETY: a re-arm already had its reference, and a shut-down timer
        // took none. Reclaim the reference acquired by this invocation.
        drop(unsafe { alloc::sync::Arc::from_raw(pending) });
    }
}

/// `neigh_del_timer` + forget the neighbour's timer: dequeue it, give back
/// the pending reference, refuse later arms. A callback already running
/// finishes with its own reference.
fn neigh_timer_stop(nt: alloc::sync::Arc<NeighTimer>) {
    if narf_scheduler::narf_time::timer::timer_shutdown(&nt.timer) {
        // SAFETY: the dequeued timer's reference; `nt` is another, so this
        // is never the last.
        unsafe { alloc::sync::Arc::decrement_strong_count(alloc::sync::Arc::as_ptr(&nt)) };
    }
}

/// Start (or restart) the resolution timer of `(name, ip)` for the
/// retransmit deadline `mark_incomplete` just set.
pub(super) fn neigh_add_timer(net_ns_id: u64, name: &str, ip: [u8; 4]) {
    let Some(at) = arp_cache::retrans_deadline(name, ip) else {
        return;
    };
    let nt = {
        let mut m = NEIGH_TIMERS.lock();
        m.entry((alloc::string::String::from(name), ip))
            .or_insert_with(|| {
                alloc::sync::Arc::new(NeighTimer {
                    timer: narf_scheduler::narf_time::timer::TimerList::new(neigh_timer_fn, 0),
                    net_ns_id,
                    name: alloc::string::String::from(name),
                    ip,
                })
            })
            .clone()
    };
    neigh_timer_arm(&nt, at);
}

/// The neighbour resolved or went away: its timer stops.
fn neigh_del_timer(name: &str, ip: [u8; 4]) {
    let mut timers = NEIGH_TIMERS.lock();
    if arp_cache::retrans_deadline(name, ip).is_some() {
        return; // A new resolution or use of the learned STALE mapping raced the update.
    }
    let nt = timers.remove(&(alloc::string::String::from(name), ip));
    drop(timers);
    if let Some(nt) = nt {
        neigh_timer_stop(nt);
    }
}

/// Every resolution timer on `name` stops (the interface is going away).
/// Out of line: `iface::unregister` is on a deep device teardown path.
#[inline(never)]
pub(crate) fn neigh_del_timers_on(name: &str) {
    /// So many are taken with the lock over the timers held.
    const TAKEN: usize = 32;
    loop {
        let gone: alloc::vec::Vec<alloc::sync::Arc<NeighTimer>> = {
            let mut m = NEIGH_TIMERS.lock();
            let on_it = m.keys().filter(|(n, _)| n == name).take(TAKEN);
            let keys: alloc::vec::Vec<NeighKey> = on_it.cloned().collect();
            keys.iter().filter_map(|k| m.remove(k)).collect()
        };
        if gone.is_empty() {
            return;
        }
        for nt in gone {
            neigh_timer_stop(nt);
        }
    }
}

fn neigh_timer_fn(r: narf_scheduler::narf_time::timer::TimerRef) {
    // SAFETY: only `NeighTimer`s use this callback, and `timer` is the first
    // field of the repr(C) `Arc` payload, so this is `Arc::as_ptr`. The
    // pending timer held one strong reference (`neigh_timer_arm`); take it.
    let nt = unsafe { alloc::sync::Arc::from_raw(r.as_ptr() as *const NeighTimer) };
    neigh_timer_handler(&nt);
    // May free the timer; nothing touches it afterwards.
    drop(nt);
}

/// `neigh_timer_handler` for one neighbour: retransmit, or give up and fail
/// the queue, or release the queue of a neighbour no longer resolving. Re-arms
/// while the resolution continues; otherwise the timer is forgotten.
fn neigh_timer_handler(nt: &alloc::sync::Arc<NeighTimer>) {
    let (net_ns_id, name, ip) = (nt.net_ns_id, nt.name.as_str(), nt.ip);
    let mut failed = alloc::vec::Vec::new();
    let step = arp_cache::poll_resolution_with_failure(name, ip, || {
        failed = arp_cache::take_pending(net_ns_id, name, ip);
    });
    match step {
        arp_cache::ResolutionStep::Retransmit => {
            // The retransmission goes out the device this neighbour belongs to.
            let _ = send_arp_request_on(net_ns_id, name, ip);
        }
        arp_cache::ResolutionStep::GaveUp => {}
        arp_cache::ResolutionStep::Wait => {
            if let Some(entry) = arp_cache::get_entry(name, ip) {
                if matches!(
                    entry.state,
                    arp_cache::ArpState::Reachable | arp_cache::ArpState::Stale
                ) {
                    neigh_resolved(net_ns_id, name, ip, entry.mac);
                }
            }
        }
    }
    for cont in failed {
        cont(None);
    }
    match arp_cache::retrans_deadline(name, ip) {
        Some(at) => {
            // Still resolving, and still this neighbour's timer.
            let ours = NEIGH_TIMERS
                .lock()
                .get(&(alloc::string::String::from(name), ip))
                .is_some_and(|m| alloc::sync::Arc::ptr_eq(m, nt));
            if ours {
                neigh_timer_arm(nt, at);
            }
        }
        None => {
            let mut m = NEIGH_TIMERS.lock();
            let key = (alloc::string::String::from(name), ip);
            if m.get(&key).is_some_and(|x| alloc::sync::Arc::ptr_eq(x, nt))
                && arp_cache::retrans_deadline(name, ip).is_none()
            {
                // The map's reference; the caller still holds its own.
                m.remove(&key);
            }
        }
    }
}

/// Run every neighbour timer's handler now, whatever its deadline (tests
/// that drive ARP time by hand; normal operation runs each from its timer).
pub fn neigh_tick() {
    let all: alloc::vec::Vec<alloc::sync::Arc<NeighTimer>> = narf_lib::sync::snapshot_pre_reserved(
        || NEIGH_TIMERS.lock(),
        |timers| timers.len(),
        |timers, all| all.extend(timers.values().cloned()),
    );
    for nt in all {
        neigh_timer_handler(&nt);
    }
}

/// Neighbours with a resolution timer (tests).
#[doc(hidden)]
pub fn __neigh_timer_pending(name: &str, ip: [u8; 4]) -> Option<bool> {
    NEIGH_TIMERS
        .lock()
        .get(&(alloc::string::String::from(name), ip))
        .map(|nt| nt.timer.is_pending())
}

// ── RX dispatch ─────────────────────────────────────────────────

/// Top-level RX path called by the iface registry. Parses the
/// L2 header and routes by ethertype.
///
/// `frame` is `&mut` because the bypass classifier runs the attached XDP
/// program, which may rewrite bytes in place. Once `classify` returns the
/// frame is only re-borrowed immutably (parse, deliver, and — for `XDP_TX`/
/// `XDP_REDIRECT` — retransmit), so downstream code sees the *possibly-
/// modified* frame, which is exactly what those verdicts must reflect.
pub fn rx_handler(iface_name: &str, frame: &mut [u8]) {
    rx_handler_inner(iface_name, frame, false, &bytes_only(None), None)
}
pub fn rx_handler_native(iface_name: &str, frame: &mut [u8], timestamp: Option<u64>) {
    rx_handler_inner(iface_name, frame, true, &bytes_only(timestamp), None)
}
/// [`rx_handler_native`] for a caller that already holds the ingress device
/// (`iface::RxBatch`): no registry lookup and no allocation per frame.
pub fn rx_handler_native_resolved(
    dev: &iface::NetIfaceSnapshot,
    frame: &mut [u8],
    timestamp: Option<u64>,
) {
    rx_handler_with(
        Some(dev),
        dev.name.as_str(),
        frame,
        true,
        &bytes_only(timestamp),
        None,
    )
}
/// The metadata receive entry (`iface::install_rx_meta_handler`): the
/// skb fields the driver set — a stripped VLAN tag (`skb->vlan_tci`), the
/// checksum verdict (`ip_summed` / `csum_level`), the hash
/// (`skb_set_hash`), the hardware timestamp — and the recorded RX queue
/// (`skb_record_rx_queue`).
pub fn rx_handler_meta(
    dev: Option<&iface::NetIfaceSnapshot>,
    iface_name: &str,
    frame: &mut [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
    native: bool,
) {
    match dev {
        Some(dev) => rx_handler_with(Some(dev), iface_name, frame, native, meta, queue),
        None => rx_handler_inner(iface_name, frame, native, meta, queue),
    }
}
/// What a bytes-only receive entry knows about a frame: its hardware
/// timestamp at most.
fn bytes_only(timestamp: Option<u64>) -> crate::RxMeta {
    crate::RxMeta {
        timestamp_ns: timestamp,
        ..crate::RxMeta::default()
    }
}
fn rx_handler_inner(
    iface_name: &str,
    frame: &mut [u8],
    native: bool,
    meta: &crate::RxMeta,
    queue: Option<u16>,
) {
    let ingress = if iface_name.is_empty() {
        None
    } else {
        iface::lookup(iface_name)
    };
    rx_handler_with(ingress.as_ref(), iface_name, frame, native, meta, queue)
}
/// Where every driver's frame enters the stack. The driver may run in its own
/// protection domain, but what the stack keeps of the frame (a new connection,
/// a listener's accept queue, received data, a held GRO segment) is used by
/// whichever task has the socket, so it is shared memory. The rights stay the
/// driver's: the frame is in its buffer.
fn rx_handler_with(
    ingress: Option<&iface::NetIfaceSnapshot>,
    iface_name: &str,
    frame: &mut [u8],
    native: bool,
    meta: &crate::RxMeta,
    queue: Option<u16>,
) {
    let _stack = crate::crossing::into_stack();
    if frame.len() < ETH_HDR_LEN {
        return;
    }
    // Ingress iface for ARP replies (empty = unknown).
    let _iface_name = if iface_name.is_empty() {
        None
    } else {
        Some(iface_name)
    };
    // Kernel-bypass classifier. Runs before any L2 parse so a
    // whole-NIC daemon attach sees the raw frame; per-flow claims
    // get their 5-tuple from the frame's IPv4+L4 headers. On a
    // Consumed verdict the frame is already staged into the
    // claimant's UMEM → RX ring and we MUST NOT continue down the
    // kernel stack — that would double-deliver the frame.
    //
    // Linux ref: linux/net/core/dev.c::netif_receive_skb_core
    // installs the XDP/AF_XDP hook ahead of the protocol-stack
    // dispatch; same shape.
    let net_ns_id = ingress.map_or(0, |entry| entry.net_ns_id);
    let primary;
    let bypass_iface: &str = match ingress {
        Some(entry) => entry.name.as_str(),
        // A frame handed in without its device (the legacy single-NIC RX
        // path) arrived on the primary NIC: the first non-loopback device.
        None => {
            primary = iface::snapshot_all()
                .into_iter()
                .find(|nic| nic.name != "lo")
                .map(|nic| nic.name)
                .unwrap_or_default();
            primary.as_str()
        }
    };
    // `classify` runs any attached XDP program, which may resize the frame
    // (`bpf_xdp_adjust_head`/`_tail`). The effective packet is `frame[..len]`;
    // everything below transmits or delivers that window rather than the
    // original slice.
    // The recorded RX queue reaches the claims, so a socket bound to one
    // queue sees only that queue's frames (`xsk_rcv_check`).
    let (verdict, len) = if native {
        (
            crate::bypass::classifier::classify_after_xdp_on(net_ns_id, bypass_iface, frame, queue),
            frame.len(),
        )
    } else {
        crate::bypass::classifier::classify_on(net_ns_id, bypass_iface, frame, queue)
    };
    match verdict {
        crate::bypass::classifier::Verdict::Consumed => return,
        crate::bypass::classifier::Verdict::Dropped => return,
        // XDP_TX: reflect the (possibly-rewritten, possibly-resized) frame back
        // out the iface it arrived on. `classify` returns this *after* releasing
        // its `XDP_PROGS` lock, so transmitting here does not run with that lock
        // held or IRQs masked by it — and the `&mut` borrow the program held is
        // gone, so this immutable re-borrow sees the bytes it wrote. A send
        // failure (link down, driver full) drops the frame — the same fate
        // XDP_TX has in Linux when the ring cannot take it — and is counted so it
        // is visible rather than silent.
        crate::bypass::classifier::Verdict::Transmit => {
            if iface::send_on(bypass_iface, &frame[..len]).is_err() {
                crate::bypass::classifier::count_xdp_tx_drop();
            }
            return;
        }
        // XDP_REDIRECT: send the (possibly-rewritten, possibly-resized) frame out
        // the program-chosen iface, resolved from the ifindex `bpf_redirect`
        // stashed. An unknown ifindex or a driver error drops the frame (a
        // redirect to a down/absent device is a drop in Linux too) and is
        // counted.
        // `xdp_do_generic_redirect`: an unknown ifindex is -EINVAL, then
        // `xdp_ok_fwd_dev` (target down, past MTU + 18), then
        // `generic_xdp_tx` through the target's ordinary transmit.
        crate::bypass::classifier::Verdict::Redirect { ifindex } => {
            if crate::bypass::classifier::xdp_do_generic_redirect(
                ifindex,
                bypass_iface,
                &frame[..len],
            )
            .is_err()
            {
                crate::bypass::classifier::count_xdp_tx_drop();
            }
            return;
        }
        // XDP_REDIRECT with BPF_F_BROADCAST: fan the (possibly-rewritten,
        // possibly-resized) frame out every devmap port the program staged.
        // Sent here, after `classify` released `XDP_PROGS`, like the single
        // `Redirect`. `BPF_F_EXCLUDE_INGRESS` skips the iface the frame arrived
        // on, resolved from its name since only this side knows the ingress.
        // Each failed port is counted a drop, matching the single-target path.
        crate::bypass::classifier::Verdict::Broadcast => {
            let mut ports = [0u32; crate::bypass::classifier::MAX_XDP_BROADCAST_PORTS];
            let (n, exclude_ingress) = crate::bypass::classifier::take_xdp_broadcast(&mut ports);
            let ingress = if exclude_ingress {
                iface::port_of(bypass_iface)
            } else {
                None
            };
            // `dev_map_redirect_multi`: ports failing `xdp_ok_fwd_dev` are
            // skipped.
            crate::bypass::classifier::xdp_do_generic_redirect_multi(
                &ports[..n],
                ingress,
                bypass_iface,
                &frame[..len],
            );
            return;
        }
        crate::bypass::classifier::Verdict::PassThrough => {}
    }
    // The kernel stack likewise sees only the effective packet window: a
    // resizing program's `[data, data_end)` is `frame[..len]`.
    let frame = &mut frame[..len];

    // `napi_gro_receive` (software GRO), then `netif_receive_skb` for what
    // it releases: RPS, then `__netif_receive_skb_core` — `eth_type_trans`,
    // `skb_vlan_untag`, the AF_PACKET taps (tagged with the device the frame
    // arrived on: `sll_ifindex = skb->dev->ifindex`), `check_vlan_id`, the
    // protocol-specific hooks, then `l3_receive` below.
    let looked_up;
    let tap_dev = match ingress {
        Some(dev) => Some(dev),
        None => {
            looked_up = iface::lookup_in(net_ns_id, bypass_iface);
            looked_up.as_ref()
        }
    };
    // `skb_defer_rx_timestamp` (Linux: in `netif_receive_skb_internal`,
    // after GRO, which never merges the PTP frames it takes): a PHY
    // timestamper may hold a PTP frame and hand it back stamped.
    if crate::sock_tstamp::skb_defer_rx_timestamp(bypass_iface, frame, meta) {
        return;
    }
    crate::gro::napi_gro_receive(tap_dev, _iface_name, net_ns_id, frame, meta, queue);
}

/// `netif_rx` for a frame a PHY timestamper deferred
/// (`skb_complete_rx_timestamp`): it continues where
/// `skb_defer_rx_timestamp` stopped it.
pub(crate) fn phy_rx_reinject(name: &str, frame: &mut [u8], meta: &crate::RxMeta) {
    // Shared, as in [`rx_handler_with`].
    let _stack = crate::crossing::into_stack();
    let dev = iface::lookup(name);
    let net_ns_id = dev.as_ref().map_or(0, |d| d.net_ns_id);
    crate::rx_core::netif_receive_skb(dev.as_ref(), Some(name), net_ns_id, frame, meta, None);
}

/// The protocol handlers' half of `__netif_receive_skb_core`
/// (`deliver_ptype_list_skb` reaching `arp_rcv` / `ip_rcv` / `ipv6_rcv`)
/// for a frame the receive core finished with (software GRO ran before it,
/// in [`crate::gro::napi_gro_receive`]). `iface_name` is the ingress the
/// handlers see; `otherhost` that the frame is `PACKET_OTHERHOST` (by its
/// destination MAC or `check_vlan_id`).
pub(crate) fn l3_receive(
    iface_name: Option<&str>,
    net_ns_id: u64,
    skb: &crate::rx_core::RxSkb<'_>,
    otherhost: bool,
) {
    // "When the interface is in promisc. mode, drop all the crap that it
    // receives, do not try to analyse it": `ip_rcv_core` and `ipv6_rcv`
    // drop a `PACKET_OTHERHOST` frame and count `rx_otherhost_dropped`
    // (`dev_core_stats_rx_otherhost_dropped_inc`); `arp_rcv` drops it
    // silently. The packet taps already saw it.
    if otherhost {
        if matches!(skb.protocol, ETHERTYPE_IPV4 | ETHERTYPE_IPV6) {
            if let Some(name) = iface_name {
                iface::note_rx_otherhost_dropped(name, 1);
            }
        }
        return;
    }
    let csum = RxCsum {
        rx_queue: skb.queue,
        ..RxCsum::from_meta(&skb.meta)
    };
    // `skb->hash` while the handlers run: `sock_rps_save_rxhash`.
    let rfs = crate::rps::rfs_needed();
    if rfs {
        crate::rps::set_current_rx_hash(skb.meta.rx_hash);
    }
    // `skb_hwtstamps(skb)` while the handlers run, for the sockets that
    // queue the frame (`sock_recv_timestamp`, `tcp_recv_timestamp`).
    let _hwtstamp = crate::sock_tstamp::RxTstampScope::enter(skb.meta.timestamp_ns);
    dispatch_l3_proto(
        iface_name,
        net_ns_id,
        skb.protocol,
        &skb.frame,
        skb.net_off,
        csum,
    );
    if rfs {
        crate::rps::set_current_rx_hash(0);
    }
}

/// The checksum state a received frame reaches the protocol handlers with.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct RxCsum {
    /// `skb_csum_unnecessary`: the transport checksum need not be verified
    /// (GRO validated it, or the driver set `CHECKSUM_UNNECESSARY`). The
    /// IPv4 header is always summed (`ip_rcv_core`).
    l4: bool,
    /// `skb_get_rx_queue`: the RX queue the driver recorded
    /// (`skb_record_rx_queue`), which a forwarded packet's transmit queue
    /// follows (`skb_tx_hash`).
    rx_queue: Option<u16>,
    /// What GRO made the packet of. If it is forwarded, it leaves as those
    /// segments again (`ip_finish_output_gso`).
    merged: Option<crate::gso::Merged>,
}

impl RxCsum {
    /// The driver's verdict: `CHECKSUM_UNNECESSARY` covers the transport
    /// checksum, never the IPv4 header.
    fn from_meta(meta: &crate::RxMeta) -> Self {
        Self {
            l4: meta.csum_unnecessary(),
            rx_queue: None,
            merged: crate::gso::Merged::of(meta),
        }
    }
}

fn drops_unicast_in_l2_multicast(net_ns_id: u64, iface: &str) -> bool {
    use narf_lib::sysctl::ipv6::{device_in, Key};
    device_in(net_ns_id, iface, Key::DropUnicastInL2Multicast) != 0
}

/// Hand the frame to the ARP, IPv4 or IPv6 protocol handler for its
/// `skb->protocol`, with `body` its network header onward (the receive core
/// set both). Shared by the direct path and GRO, so a coalesced frame goes
/// through the identical sequence. `csum` is Linux's `CHECKSUM_UNNECESSARY`
/// state: GRO already validated the IPv4 header and TCP checksums, and a
/// driver may have verified the transport checksum, so those are not summed
/// a second time.
fn dispatch_l3_proto(
    iface_name: Option<&str>,
    net_ns_id: u64,
    protocol: u16,
    frame: &[u8],
    net_off: usize,
    csum: RxCsum,
) {
    let Some(body) = frame.get(net_off..) else {
        return;
    };
    let Some((mut eth, _)) = pkt::parse_eth_header(frame) else {
        return;
    };
    eth.ethertype = protocol;
    let _link = crate::reuseport::received::frame(&eth, iface_name);
    match protocol {
        ETHERTYPE_ARP => handle_arp_input(body, net_ns_id, iface_name, Some(eth.dst)),
        ETHERTYPE_IPV4 => {
            handle_ipv4(body, net_ns_id, iface_name.unwrap_or(""), &eth, csum);
        }
        ETHERTYPE_IPV6 => {
            // A unicast packet whose destination is not assigned
            // to this node is transit, mirroring the IPv4
            // `deliver_locally_in` gate in `handle_ipv4` — without it
            // the host would answer Echo Requests addressed to other
            // nodes. Transit goes to `ip6_forward` (#2034): route
            // lookup, hop-limit Time Exceeded, egress-MTU Packet Too
            // Big, or emission with the hop limit decremented, all
            // gated on the ingress interface's forwarding sysctl
            // (default off: silent drop, as a non-forwarding host).
            // Multicast (ff00::/8: NDP/RA/MLD) and loopback (::1)
            // always pass to local delivery, where `rx_frame` drops a
            // `::1` that did not arrive on `lo`. That part is told what the
            // frame was sent to (`skb->pkt_type`): a packet to many has no
            // error for an answer (RFC 4443 §2.4(e.4)).
            let iface = iface_name.unwrap_or("");
            // `ip6_rcv_core`: a packet to one host in a frame to many is forged on
            // 802.11, where every station has the key of the group.
            if eth.dst[0] & 1 != 0
                && body.get(24).is_some_and(|to| *to != 0xff)
                && drops_unicast_in_l2_multicast(net_ns_id, iface)
            {
                return;
            }
            // `l3mdev_ip6_rcv`, as in `handle_ipv4`.
            if let Some(l3s) = crate::ipvlan::l3_rcv(iface, ETHERTYPE_IPV6, body) {
                let _ = crate::ipv6_stack::rx_l3s(net_ns_id, iface, &l3s, body, csum.l4);
            } else if ipv6_deliver_locally(net_ns_id, iface, body) {
                let l2_dst = crate::ipv6_stack::L2Dst::from_mac(eth.dst);
                let _ = crate::ipv6_stack::rx_frame_to(net_ns_id, iface, body, l2_dst, csum.l4);
            } else if eth.dst[0] & 1 == 0 {
                // RFC 4443 §2.4(e.3) companion at L2: never forward
                // or answer a frame that arrived by link-layer
                // multicast/broadcast.
                forward_merged(body, ETHERTYPE_IPV6, csum.merged, |packet, merged| {
                    let rx = crate::ip_forward::Received {
                        csum_valid: csum.l4,
                        merged,
                    };
                    let _ = crate::ip_forward::try_forward6_from(net_ns_id, iface, packet, rx);
                });
            }
        }
        _ => {}
    }
}

/// Hand the IP packet `packet` to `forward` with what GRO made it of. IPsec
/// takes the segments one by one.
fn forward_merged(
    packet: &[u8],
    protocol: u16,
    merged: Option<crate::gso::Merged>,
    mut forward: impl FnMut(&[u8], Option<crate::gso::Merged>),
) {
    let cut = merged
        .filter(|_| crate::xfrm::active())
        .and_then(|merged| merged.cut(packet, 0, protocol, &mut |segment| forward(&segment, None)));
    if cut.is_none() {
        forward(packet, merged);
    }
}

/// True iff an IPv6 packet in `body` (frame after the Ethernet header) is
/// addressed to this node: multicast, loopback, an address in the
/// interface address table for `net_ns_id`, or an anycast address that
/// this node shares. Malformed headers return
/// false (`rx_frame` would reject them too).
fn ipv6_deliver_locally(net_ns_id: u64, iface: &str, body: &[u8]) -> bool {
    if body.len() < crate::pkt_ipv6::IPV6_HDR_LEN || body[0] >> 4 != 6 {
        return false;
    }
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&body[24..40]);
    dst[0] == 0xff
        || dst == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        || crate::ipv6::addrs::is_local_in(net_ns_id, &dst)
        || crate::ipv6::anycast::is_for(net_ns_id, iface, &dst)
}

/// Flush this CPU's held GRO flows. Drivers call this at NAPI-complete / when
/// the RX pump parks, so coalesced data is never stranded waiting for the next
/// segment that may not arrive.
pub fn gro_flush() {
    let _stack = crate::crossing::into_stack();
    crate::gro::gro_flush();
}

/// ARP handler with optional ingress-iface context. When `iface_name`
/// is Some the sender MAC is also recorded in the per-iface arp_cache
/// state-machine — the multi-NIC-correct path so a reply arriving on
/// iface1 doesn't populate iface2's cache.
/// Ref: Linux `arp_rcv()` in `net/ipv4/arp.c`.
pub fn handle_arp_on(body: &[u8], iface_name: Option<&str>) {
    handle_arp_on_in(body, 0, iface_name);
}

pub fn handle_arp_on_in(body: &[u8], net_ns_id: u64, iface_name: Option<&str>) {
    handle_arp_input(body, net_ns_id, iface_name, None);
}

fn handle_arp_input(
    body: &[u8],
    net_ns_id: u64,
    iface_name: Option<&str>,
    ethernet_dst: Option<[u8; 6]>,
) {
    arp_process(body, net_ns_id, iface_name, ethernet_dst, false);
}

/// `arp_process`. `again` for a request that has waited (`LOCALLY_ENQUEUED`).
fn arp_process(
    body: &[u8],
    net_ns_id: u64,
    iface_name: Option<&str>,
    ethernet_dst: Option<[u8; 6]>,
    again: bool,
) {
    let Some(arp) = parse_arp(body) else { return };
    if !matches!(arp.op, ARP_OP_REQUEST | ARP_OP_REPLY)
        || arp.tpa[0] & 0xf0 == 0xe0
        || (arp.tpa[0] == 127 && !narf_lib::sysctl::ipv4::route_localnet(iface_name.unwrap_or("")))
    {
        return;
    }
    let dev = match iface_name {
        Some(name) => iface::lookup_in(net_ns_id, name),
        None => {
            iface::for_local_addr_in(net_ns_id, arp.tpa).or_else(|| iface::primary_in(net_ns_id))
        }
    };
    let Some(dev) = dev else { return };
    if iface::flags::is_noarp(&dev.name) {
        return; // `arp_rcv`: IFF_NOARP.
    }
    if ethernet_dst.is_some_and(|dst| dst[0] & 1 == 0 && dst != dev.mac) {
        return; // arp_rcv ignores PACKET_OTHERHOST (including promiscuous taps).
    }
    // Two ports on the same LAN can receive each other's ARP broadcasts.
    // With accept_local off, a request carrying our own source address
    // must not create a neighbour or elicit a reply. DAD uses a zero source.
    if arp.op == ARP_OP_REQUEST
        && arp.spa != [0; 4]
        && iface::is_local_addr_in(net_ns_id, arp.spa)
        && !narf_lib::sysctl::ipv4::accept_local(&dev.name)
    {
        return;
    }
    if arp.spa == arp.tpa && arp_rules::drops_gratuitous(&dev.name) {
        return;
    }
    let is_request = arp.op == ARP_OP_REQUEST;
    // `ip_route_input_noref`: a request from where `rp_filter` lets nobody in is no request,
    // but may still tell of a neighbour that is known.
    let let_in = is_request && (arp.spa == [0; 4] || may_ask(net_ns_id, &dev.name, &arp));
    let for_us = let_in && iface::is_local_addr_in(net_ns_id, arp.tpa);
    // What is not answered teaches nothing either.
    if for_us && !arp_rules::answers(net_ns_id, &dev.name, arp.spa, arp.tpa) {
        return;
    }
    let by_proxy = !for_us
        && let_in
        && arp.spa != [0; 4]
        && arp_rules::answers_for_another(net_ns_id, &dev.name, arp.spa, arp.tpa);
    let answered = for_us || by_proxy;
    if arp.spa != [0; 4] {
        let confirmed = arp.op == ARP_OP_REPLY && ethernet_dst.unwrap_or(arp.tha) == dev.mac;
        let state = if confirmed {
            arp_cache::ArpState::Reachable
        } else {
            arp_cache::ArpState::Stale
        };
        let of_a_host = || {
            arp.spa[0] & 0xf0 != 0xe0
                && !iface::is_local_addr_in(net_ns_id, arp.spa)
                && !iface::is_broadcast_in(net_ns_id, arp.spa)
        };
        let announced = arp.spa == arp.tpa && (is_request || arp.tha == arp.sha) && of_a_host();
        let new = || {
            arp_rules::accepts_unasked(&dev.name, arp.spa)
                && (announced || (!is_request && of_a_host()))
                && arp_cache::entry_state(&dev.name, arp.spa).is_none()
        };
        let mode = if answered || new() {
            arp_cache::MappingUpdate::CreateOrReplace
        } else if announced {
            arp_cache::MappingUpdate::AnnounceExisting
        } else {
            arp_cache::MappingUpdate::RefreshExisting
        };
        if arp_cache::update_mapping(&dev.name, arp.spa, arp.sha, state, mode) {
            neigh_resolved(net_ns_id, &dev.name, arp.spa, arp.sha);
        }
    }
    // RFC 2131 probes (sender 0.0.0.0) also reach this reply path, without
    // creating a neighbour. With arp_ignore=0 the receiving interface can
    // answer for any local address, using its own MAC.
    if !answered {
        return;
    }
    // The node itself, or another that answers for it, comes first (`pneigh_enqueue`).
    let to_all = ethernet_dst.is_none_or(|dst| dst != dev.mac);
    if by_proxy && to_all && !again && crate::arp_proxy::waits(&dev) {
        crate::arp_proxy::answer_later(&dev, &arp);
        return;
    }
    let _ = arp_xmit(&dev, |frame| {
        pkt::build_arp_reply(frame, dev.mac, arp.tpa, &arp)
    });
}

/// `parp_redo`: a request that `dev` answers for another has waited long enough.
pub(crate) fn answer_now(net_ns_id: u64, dev: &str, body: &[u8]) {
    arp_process(body, net_ns_id, Some(dev), None, true);
}

/// `fib_validate_source` for a request: `rp_filter` lets its sender in on `dev`, as if it
/// had sent a packet to the address that it asks for.
fn may_ask(net_ns_id: u64, dev: &str, arp: &pkt::ArpPacket) -> bool {
    let mut header = [0u8; pkt::IPV4_HDR_LEN];
    header[0] = 0x45;
    header[12..16].copy_from_slice(&arp.spa);
    header[16..20].copy_from_slice(&arp.tpa);
    crate::ip_local::martian(net_ns_id, dev, arp.spa, arp.tpa, 0).is_none()
        && reverse_path_ok(net_ns_id, dev, &header, 0)
}

/// True iff this is a UDP datagram to the DHCP client port.
///
/// A DHCPOFFER/DHCPACK is addressed to the address being *offered*, which by
/// definition is not configured yet, so the routing decision above would drop
/// it and the lease could never be taken up. Linux never hits this because
/// its DHCP clients receive on AF_PACKET, below the routing decision; NARF's
/// client is in-kernel on the UDP path (`dhcp::on_udp_in_in`, reached from
/// `handle_udp`), so the exception has to be made here instead.
fn is_dhcp_client_datagram(body: &[u8]) -> bool {
    const DHCP_CLIENT_PORT: u16 = 68;
    if body.len() < crate::netfilter::IPV4_MIN_HDR_LEN {
        return false;
    }
    if body[9] != IP_PROTO_UDP {
        return false;
    }
    // Fragments past the first carry no L4 header: offset is the low 13 bits
    // of the flags/fragment word.
    if u16::from_be_bytes([body[6], body[7]]) & 0x1FFF != 0 {
        return false;
    }
    let ihl = ((body[0] & 0x0F) as usize) * 4;
    if ihl < crate::netfilter::IPV4_MIN_HDR_LEN || body.len() < ihl + 4 {
        return false;
    }
    u16::from_be_bytes([body[ihl + 2], body[ihl + 3]]) == DHCP_CLIENT_PORT
}

/// Receive-side checksum failures, Linux's `Ip InHdrErrors` and
/// `Tcp InCsumErrors`. Those of UDP are in [`crate::udp_rx`].
pub mod rx_csum {
    use core::sync::atomic::AtomicU64;

    /// IPv4 headers dropped for a bad header checksum.
    pub static IP_HDR_ERRORS: AtomicU64 = AtomicU64::new(0);
    /// TCP segments dropped for a bad checksum.
    pub static TCP_CSUM_ERRORS: AtomicU64 = AtomicU64::new(0);
}

/// `ip_rcv`: `body` came in on `iface_in`.
fn handle_ipv4(body: &[u8], net_ns_id: u64, iface_in: &str, eth: &pkt::EthHeader, csum: RxCsum) {
    if ip_mib::received(net_ns_id, body) {
        ip_rcv_finish(body, net_ns_id, iface_in, eth, csum);
    } else if body.len() >= pkt::IPV4_HDR_LEN {
        let ihl = usize::from(body[0] & 0x0f) * 4;
        let is_wrong = body
            .get(..ihl)
            .is_none_or(|header| ihl < pkt::IPV4_HDR_LEN || pkt::ip_checksum(header) != 0);
        if is_wrong {
            rx_csum::IP_HDR_ERRORS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// `ip_rcv` behind `ip_rcv_core`: `body` begins with a whole, right header.
fn ip_rcv_finish(body: &[u8], net_ns_id: u64, iface_in: &str, eth: &pkt::EthHeader, csum: RxCsum) {
    // ── Netfilter PRE_ROUTING + LOCAL_IN dispatch ──
    //
    // The hooks only READ the packet (conntrack parses the tuple, filter
    // matches rules) unless a NAT/mangle rule actually rewrites it, so we
    // hand them a copy-on-write borrow (`new_ipv4_ref`) instead of
    // eagerly copying every frame into a scratch buffer. With no mutating
    // rule (the common server case) this is zero-copy on the per-frame
    // forwarder hot path; only a NAT rewrite triggers a single clone. One
    // `PktCtx` carries the packet across both hook points so a PRE_ROUTING
    // mutation is visible at LOCAL_IN. If either returns Drop, drop here.
    //
    // Matches Linux's NF_HOOK call from `ip_rcv_core()` →
    // `ip_rcv_finish()` in `net/ipv4/ip_input.c`.
    if body.len() < crate::netfilter::IPV4_MIN_HDR_LEN {
        return;
    }
    let mut ctx = crate::netfilter::PktCtx::new_ipv4_ref(
        crate::netfilter::HookPoint::PreRouting,
        iface_in,
        "",
        body,
    )
    .with_net_ns(net_ns_id);
    ctx.csum_unnecessary = csum.l4;
    if iface_in == "lo" {
        ctx.ct = crate::netfilter::conntrack::looped(net_ns_id, body);
    }
    // A fragment may stay in PRE_ROUTING, to come out as a whole datagram with
    // the last one.
    if crate::netfilter::nf_dispatch(&mut ctx) != crate::netfilter::Verdict::Accept {
        return;
    }
    // ── Input routing decision ──
    //
    // Linux runs `ip_route_input_noref()` here, between PRE_ROUTING and
    // LOCAL_IN, and only RTN_LOCAL / RTN_BROADCAST / RTN_MULTICAST reach
    // `ip_local_deliver`. Anything else is forwarded or dropped. The order
    // matters: PRE_ROUTING (and any DNAT in it) runs first, so the decision
    // must read the possibly-rewritten packet, not the frame as it arrived.
    //
    // A destination that is not ours goes to `ip_forward::try_forward`,
    // which routes it on when `net.ipv4.ip_forward` allows and otherwise
    // drops. Without this step every packet reaching the stack was
    // delivered as if addressed to us.
    //
    // `l3mdev_ip_rcv`: what is for an ipvlan device in mode `l3s` is routed and
    // delivered in that device's namespace, after LOCAL_IN of this one.
    let l3s = crate::ipvlan::l3_rcv(iface_in, ETHERTYPE_IPV4, ctx.packet());
    let (to_ns, to_dev) = l3s
        .as_ref()
        .map_or((net_ns_id, iface_in), |(ns, name)| (*ns, &**name));
    let mut sent_to = None;
    {
        use crate::ip_local::{handle_martian, martian, Martian};
        let mut decided = ctx.packet();
        if let Some((ip, _)) = parse_ipv4(decided) {
            // `ip_route_input_slow` → `martian_source` /
            // `martian_destination`, then `fib_validate_source`, for local
            // delivery and forwarding alike.
            let (src, dst) = (ip.src_ip, ip.dst_ip);
            // `ip_route_input_rcu`: a packet for a group is for this host where the device is
            // in it, and somebody there wants to hear its source.
            let is_igmp = ip.protocol == crate::igmp::PROTOCOL;
            if crate::ip_local::is_multicast(dst)
                && crate::igmp::is_member(to_ns, to_dev, &dst, &src, is_igmp) == Some(false)
            {
                return;
            }
            if let Some(why) = martian(to_ns, to_dev, src, dst, ip.protocol) {
                handle_martian(why, iface_in, eth, src, dst);
                return;
            }
            if !reverse_path_ok(to_ns, to_dev, decided, ctx.mark) {
                RP_FILTER_DROPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                handle_martian(Martian::Source, iface_in, eth, src, dst);
                return;
            }
            let mut source_route = SourceRoute::Nothing;
            let mut options = Default::default();
            // `ip_rcv_options`.
            if decided[0] & 0x0f > 5 {
                let arrival = crate::ip_srr::Arrival {
                    net_ns_id: to_ns,
                    dev: to_dev,
                    for_us: eth.dst[0] & 1 == 0,
                    mark: ctx.mark,
                    about: ctx.ct.as_ref(),
                };
                let Some(mut packet) = crate::packet_memory::copy_of(decided) else {
                    ip_mib::count(to_ns, Ip::InDiscards);
                    return;
                };
                let Some(received) = crate::ip_srr::receive(&arrival, &mut packet) else {
                    return;
                };
                source_route = received.way;
                options = received.options;
                sent_to = Some(received.dst).filter(|now| *now != dst);
                if options.changed {
                    // The packet says that it was here.
                    ctx.packet_mut().copy_from_slice(&packet);
                    decided = ctx.packet();
                }
            }
            ip_mib::has_a_way_in(to_ns, dst, usize::from(ip.total_len));
            if !crate::ip_input_rules::takes(to_ns, to_dev, eth.dst, decided) {
                return;
            }
            let to_all = crate::ip_input_rules::passes_on_to_all(to_ns, to_dev, dst);
            let for_us =
                crate::ip_local::deliver_locally_in(to_ns, dst) || is_dhcp_client_datagram(decided);
            if to_all || !for_us || matches!(source_route, SourceRoute::Onward { .. }) {
                // `ip_forward`: PACKET_HOST. Every router of the link has a frame for many.
                if eth.dst[0] & 1 != 0 {
                    if !to_all && !narf_lib::sysctl::ipv4::device_forwarding(to_dev) {
                        ip_mib::count(to_ns, Ip::InAddrErrors);
                    }
                    return;
                }
                forward_merged(decided, ETHERTYPE_IPV4, csum.merged, |packet, merged| {
                    let passing = crate::ip_forward::Passing {
                        mark: ctx.mark,
                        rx_queue: csum.rx_queue,
                        frag_max_size: ctx.frag_max_size,
                        rx: crate::ip_forward::Received {
                            csum_valid: ctx.csum_unnecessary,
                            merged,
                        },
                        ct: ctx.ct.clone(),
                        source_route,
                        options,
                        to_all,
                    };
                    crate::ip_forward::try_forward_from(to_ns, to_dev, packet, passing);
                });
                return;
            }
        }
    }
    if let Some(dst) = sent_to {
        // The packet has been at every address of its source route that is of this host.
        let packet = ctx.packet_mut();
        packet[16..20].copy_from_slice(&dst);
        let header = usize::from(packet[0] & 0x0f) * 4;
        packet[10..12].fill(0);
        let sum = pkt::ip_checksum(&packet[..header]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
    }

    // ── ip_local_deliver: reassembly ──
    //
    // `ip_local_deliver` calls `ip_defrag(..., IP_DEFRAG_LOCAL_DELIVER)` when
    // `ip_is_fragment()`, after the routing decision (so forwarded fragments
    // above are not reassembled) and before NF LOCAL_IN, which sees the
    // whole datagram. Where connections are tracked, PRE_ROUTING did it. A
    // non-fragment pays one branch on the frag_off word.
    if crate::ip_fragment::is_fragment(ctx.packet()) {
        let Some(crate::ip_fragment::Reassembled {
            packet: mut whole,
            csum_unnecessary,
            frag_max_size,
            ..
        }) = crate::ip_fragment::ip_defrag_csum(net_ns_id, iface_in, ctx.packet(), csum.l4)
        else {
            return;
        };
        let mark = ctx.mark;
        drop(ctx);
        let mut ctx = crate::netfilter::PktCtx::new_ipv4(
            crate::netfilter::HookPoint::LocalIn,
            iface_in,
            "",
            &mut whole,
        )
        .with_net_ns(net_ns_id);
        ctx.mark = mark;
        if crate::netfilter::nf_dispatch(&mut ctx) == crate::netfilter::Verdict::Drop {
            return;
        }
        // `inet_frag_reasm_finish`: the datagram is `CHECKSUM_UNNECESSARY`
        // only when every fragment was, else `CHECKSUM_NONE` and the
        // transport verifies its checksum over the whole payload.
        if l3s.is_some() {
            crate::ipvlan::nf_input(to_dev, ctx.packet().len());
        }
        let packet = Local {
            mark: ctx.mark,
            frag_max_size,
            body: ctx.packet(),
        };
        local_deliver_finish(to_ns, to_dev, eth, packet, csum_unnecessary);
        return;
    }

    ctx.hook = crate::netfilter::HookPoint::LocalIn;
    if crate::netfilter::nf_dispatch(&mut ctx) == crate::netfilter::Verdict::Drop {
        return;
    }
    if l3s.is_some() {
        crate::ipvlan::nf_input(to_dev, ctx.packet().len());
    }
    let packet = Local {
        mark: ctx.mark,
        frag_max_size: ctx.frag_max_size,
        body: ctx.packet(),
    };
    local_deliver_finish(to_ns, to_dev, eth, packet, ctx.csum_unnecessary);
}

/// Packets dropped by reverse-path filtering (Linux `LINUX_MIB_IPRPFILTER`,
/// `IPReversePathFilter`).
pub static RP_FILTER_DROPS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// `fib_validate_source` for `packet`, which arrived on `iface_in`. With the
/// device's `rp_filter` mode at 0 every source passes.
/// Strict (1): the best route back to `src` must leave through `iface_in`.
/// Loose (2 and above, `rpf == 1` being the only strict test): a route
/// back must exist. Loopback and the unspecified source (DHCP, which
/// `ip_route_input_slow` sends to `brd_input` unvalidated) are not checked. The
/// packet's `mark` counts where `src_valid_mark` says so (`IN_DEV_SRC_VMARK`).
pub(crate) fn reverse_path_ok(net_ns_id: u64, iface_in: &str, packet: &[u8], mark: u32) -> bool {
    if iface_in.is_empty() || iface_in == "lo" || packet[12..16] == [0; 4] {
        return true;
    }
    let mode = narf_lib::sysctl::ipv4::rp_filter_mode(iface_in);
    if mode == 0 {
        return true;
    }
    // `fib_lookup` alone: a packet that comes in takes no part in the choice
    // between equal default routes (`fib_select_default`).
    let flow = crate::route::Flow4::received(net_ns_id, iface_in, packet, mark);
    // A rule can tell the way back of a packet that is passed on by the device
    // it is to leave by.
    let onward = crate::route::has_rules_in(net_ns_id)
        && !crate::ip_local::deliver_locally_in(net_ns_id, flow.dst.0);
    let out = onward.then(|| crate::route::lookup_raw(&flow)).flatten();
    let marked = mark != 0 && narf_lib::sysctl::ipv4::src_valid_mark(iface_in);
    let back = crate::route::Flow4 {
        mark: if marked { mark } else { 0 },
        ..flow.reversed(out.as_ref().map(|alias| alias.route.iface.as_str()))
    };
    match crate::route::find(&back) {
        // `last_resort`: no route back fails both modes.
        Err(_) => false,
        // `fib_info_nh_uses_dev`: any of its next hops will do.
        Ok(alias) => mode != 1 || alias.leaves_by(iface_in),
    }
}

/// `ip_local_deliver_finish`: hand a whole, LOCAL_IN-accepted datagram to
/// its transport protocol. `csum_verified` is the driver/GRO
/// `CHECKSUM_UNNECESSARY` verdict; it never covers a reassembled datagram.
/// Re-enter IPv4 receive with a packet IPsec decapsulated
/// (`xfrm4_rcv_encap_finish`); `csum_unnecessary` as for a driver. In transport mode it is the
/// packet that came in, which has been counted.
pub(crate) fn xfrm_rcv_ipv4(
    body: &[u8],
    net_ns_id: u64,
    iface_in: &str,
    eth: &pkt::EthHeader,
    csum_unnecessary: bool,
) {
    let csum = RxCsum {
        l4: csum_unnecessary,
        rx_queue: None,
        merged: None,
    };
    let path = crate::xfrm::input::current();
    let is_same = path
        .entries()
        .last()
        .is_some_and(|last| last.mode == crate::xfrm::uapi::XFRM_MODE_TRANSPORT);
    if is_same {
        ip_rcv_finish(body, net_ns_id, iface_in, eth, csum);
    } else {
        handle_ipv4(body, net_ns_id, iface_in, eth, csum);
    }
}

/// A whole packet for this host.
struct Local<'a> {
    body: &'a [u8],
    /// `IPCB(skb)->frag_max_size`.
    frag_max_size: usize,
    /// `skb->mark`.
    mark: u32,
}

/// `inet_protos[protocol]`: whether somebody but raw sockets takes packets of `protocol`.
fn has_receiver(net_ns_id: u64, protocol: u8) -> bool {
    use crate::xfrm::uapi::{IPPROTO_AH, IPPROTO_COMP, IPPROTO_ESP, IPPROTO_IPIP, IPPROTO_IPV6};
    match protocol {
        IP_PROTO_TCP | IP_PROTO_UDP | IP_PROTO_ICMP | crate::igmp::PROTOCOL => true,
        IPPROTO_ESP | IPPROTO_AH | IPPROTO_COMP => {
            crate::xfrm::active() && crate::xfrm::net_if_exists(net_ns_id).is_some()
        }
        IPPROTO_IPIP | IPPROTO_IPV6 => {
            crate::xfrm::active()
                && crate::xfrm::net_if_exists(net_ns_id).is_some_and(|n| n.has_tunnel(IPPROTO_IPIP))
        }
        _ => false,
    }
}

fn local_deliver_finish(
    net_ns_id: u64,
    iface_in: &str,
    eth: &pkt::EthHeader,
    packet: Local<'_>,
    csum_verified: bool,
) {
    let Local {
        body,
        frag_max_size,
        mark,
    } = packet;
    let (ip, payload) = match parse_ipv4(body) {
        Some(t) => t,
        None => return,
    };
    let _headers = (ip.protocol != IP_PROTO_TCP)
        .then(|| crate::rx_headers::RxHeadersScope::of_ipv4(frag_max_size as u32));
    let ihl = usize::from(body[0] & 0xf) * 4;
    let _received = crate::reuseport::received::packet(body, ihl, ip.protocol);
    // Linux raw_local_deliver runs before the transport validates its
    // header. UDP datagram sockets still receive through handle_udp.
    let whole = &body[..usize::from(ip.total_len)];
    let raw = crate::icmp_sock::raw::deliver_rx(net_ns_id, iface_in, eth, whole);
    // `ip_protocol_deliver_rcu` counts it whatever its receiver does about it.
    if raw || has_receiver(net_ns_id, ip.protocol) {
        ip_mib::count(net_ns_id, Ip::InDelivers);
    }
    // IPsec: ESP / AH / ESP-in-UDP, and the inbound policy check.
    if crate::xfrm::active()
        && crate::xfrm::input::local_deliver4(
            net_ns_id,
            iface_in,
            eth,
            &body[..usize::from(ip.total_len)],
        )
    {
        return;
    }
    // TTL is at byte offset 8 in the raw IPv4 header, TOS at offset 1.
    let ttl = if body.len() >= 9 { body[8] } else { 64 };
    let tos = if body.len() >= 2 { body[1] } else { 0 };
    match ip.protocol {
        IP_PROTO_TCP => {
            // `tcp_v4_rcv` → `skb_checksum_init`: a segment whose checksum
            // fails is dropped (TCP_MIB_CSUMERRORS) and the peer retransmits.
            if !csum_verified
                && crate::pkt_tcp::ipv4_pseudo_checksum(ip.src_ip, ip.dst_ip, payload) != 0
            {
                rx_csum::TCP_CSUM_ERRORS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                crate::tcp::snmp::received_corrupt(net_ns_id, payload);
                return;
            }
            // The arrival device (`inet_iif`) for SO_BINDTODEVICE matching.
            crate::tcp::core::handle_segment_from(
                net_ns_id,
                ip.src_ip,
                ip.dst_ip,
                payload,
                crate::tcp::ip_fields::Arrived {
                    dif: iface::ifindex_of(iface_in).unwrap_or(0),
                    ttl,
                    tos,
                    flow_label: 0,
                    mark,
                },
            )
        }
        IP_PROTO_UDP => {
            let packet = crate::udp_rx::Packet {
                net_ns_id,
                iface: iface_in,
                ip: &ip,
                whole,
                mark,
                for_us: eth.dst[0] & 1 == 0,
                csum_unnecessary: csum_verified,
            };
            crate::udp_rx::receive(&packet, payload, (ttl, tos));
        }
        // `icmp_rcv` → `skb_checksum_simple_validate`: skipped under
        // `CHECKSUM_UNNECESSARY`.
        IP_PROTO_ICMP => crate::icmp_sock::on_icmp_rx_csum(
            net_ns_id,
            ip.src_ip,
            ip.dst_ip,
            payload,
            crate::icmp_sock::EchoRxMeta {
                ttl,
                tos,
                ifindex: iface::ifindex_of(iface_in).unwrap_or(0),
                dst: ip.dst_ip,
                mark,
                options: crate::ip_options::RxOptions::new(ip.src_ip, crate::ip_options::of(body)),
                ..Default::default()
            },
            csum_verified,
        ),
        crate::igmp::PROTOCOL => {
            // PACKET_MULTICAST or PACKET_BROADCAST.
            let for_many = eth.dst[0] & 1 != 0;
            crate::igmp::receive(net_ns_id, iface_in, for_many, payload, csum_verified);
        }
        // `ip_protocol_deliver_rcu`: neither a protocol nor a raw socket wants it.
        _ if !raw => {
            let for_us = eth.dst[0] & 1 == 0;
            crate::ip_unknown::tell_sender(net_ns_id, iface_in, (&ip, whole), mark, for_us);
        }
        _ => {}
    }
}

// ── ICMP error signalling (called by icmp_sock) ─────────────────

/// Notify the TCP connection identified by
/// `(local_addr, local_port, remote_addr, remote_port)` of an ICMP error
/// about the segment with sequence number `seq`. Linux `tcp_v4_err`
/// semantics — see `tcp::core::signal_icmp_error_in`: fatal (abort with the
/// ICMP-derived errno) only during the handshake, a soft error otherwise.
pub fn signal_icmp_error(
    local_addr: [u8; 4],
    local_port: u16,
    remote_addr: [u8; 4],
    remote_port: u16,
    icmp_type: u8,
    icmp_code: u8,
    seq: u32,
) {
    crate::tcp::core::signal_icmp_error(
        remote_addr,
        remote_port,
        local_addr,
        local_port,
        icmp_type,
        icmp_code,
        seq,
    );
}

/// `dif` is the device the error arrived on, 0 if that is not known. Returns whether there is
/// such a connection.
#[allow(clippy::too_many_arguments)]
pub fn signal_icmp_error_in(
    net_ns_id: u64,
    dif: u32,
    local_addr: [u8; 4],
    local_port: u16,
    remote_addr: [u8; 4],
    remote_port: u16,
    icmp_type: u8,
    icmp_code: u8,
    seq: u32,
) -> bool {
    crate::tcp::core::signal_icmp_error_in(
        net_ns_id,
        dif,
        remote_addr,
        remote_port,
        local_addr,
        local_port,
        icmp_type,
        icmp_code,
        seq,
    )
}

// ── Timers ──────────────────────────────────────────────────────
//
// Every network timer runs on the timer wheel: TCP's per connection, IPv4
// fragment expiry per queue, neighbour resolution per neighbour (above), and
// the neighbour table's garbage collection (`neigh_periodic_work`, in
// `arp_cache`), started here once.

static TIMER_PUMP_INSTALLED: AtomicUsize = AtomicUsize::new(0);

// ── Init ────────────────────────────────────────────────────────

/// Wire the RX handler into the kernel scaffolding and start the neighbour
/// table's garbage collection and the bridge and VXLAN tables' ageing. Called
/// once at boot.
pub fn init() {
    iface::install_rx_handler(rx_handler);
    iface::install_native_rx_handler(rx_handler_native);
    iface::install_native_rx_resolved_handler(rx_handler_native_resolved);
    iface::install_rx_meta_handler(rx_handler_meta);
    crate::sock_tstamp::install_rx_reinject(phy_rx_reinject);
    // Register default netfilter hooks: conntrack at PRE_ROUTING &
    // LOCAL_OUT, filter at all five points, NAT at PRE_ROUTING /
    // POST_ROUTING. Idempotent — calling twice double-registers, so
    // `init()` is only run once at boot.
    crate::netfilter::filter::init_all_default_hooks();
    // `tls_register` → `tls_device_init`.
    crate::ktls::device::tls_device_init();
    if TIMER_PUMP_INSTALLED
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        arp_cache::start_periodic_gc();
        crate::l2_fdb::start_ageing();
        crate::gro::register_cpu_dead();
    }
}

/// MTU we plan on per outbound frame. Kept at the legacy surface;
/// the tcp::core path computes its own per-MSS budget.
pub const TCP_MTU: usize = 1500;

pub use crate::tcp::core::ConnectOptions;
pub use crate::tcp::core::TcpInfoSnapshot;

pub fn tcp_info(id: u32) -> Option<TcpInfoSnapshot> {
    crate::tcp::core::tcp_info(id)
}

pub fn connect_errno_with_options_in(
    net_ns_id: u64,
    addr: [u8; 4],
    port: u16,
    options: ConnectOptions,
) -> Result<u32, i32> {
    crate::tcp::core::connect_errno_with_options_in(net_ns_id, addr, port, options)
}

/// Run the netfilter LOCAL_OUT + POST_ROUTING hooks against an
/// outbound L3 packet. Callers building outbound IPv4 frames (TCP
/// stack, UDP socket layer, raw socket layer) should run this just
/// before handing the frame off to `iface::send`. The packet is
/// mutated in place — NAT rewrites src/dst + recomputes checksums.
/// Returns `Verdict::Accept` to mean "send", any other verdict to
/// mean "don't".
///
/// Matches the Linux outbound flow `__ip_local_out()` →
/// `ip_output()` in `net/ipv4/ip_output.c`.
pub fn nf_tx_filter(iface_out: &str, ipv4_packet: &mut [u8]) -> crate::netfilter::Verdict {
    nf_tx_filter_in(0, iface_out, ipv4_packet)
}

pub fn nf_tx_filter_in(
    net_ns_id: u64,
    iface_out: &str,
    ipv4_packet: &mut [u8],
) -> crate::netfilter::Verdict {
    nf_tx_filter_csum_in(net_ns_id, iface_out, ipv4_packet, false)
}

/// [`nf_tx_filter_in`] for a packet whose transport checksum the device will
/// finish, if `csum_partial` ([`crate::TxMeta::csum_l4`]).
pub(crate) fn nf_tx_filter_csum_in(
    net_ns_id: u64,
    iface_out: &str,
    ipv4_packet: &mut [u8],
    csum_partial: bool,
) -> crate::netfilter::Verdict {
    nf_tx_filter_ct_in(net_ns_id, iface_out, ipv4_packet, csum_partial, None)
}

/// [`nf_tx_filter_csum_in`] for a packet that is known to be of the flow `ct`, if
/// any (`nf_ct_attach`).
pub(crate) fn nf_tx_filter_ct_in(
    net_ns_id: u64,
    iface_out: &str,
    ipv4_packet: &mut [u8],
    csum_partial: bool,
    ct: Option<crate::netfilter::conntrack::CtRef>,
) -> crate::netfilter::Verdict {
    // `__ip_local_out`.
    ip_mib::count(net_ns_id, Ip::OutRequests);
    let ct = {
        let mut ctx = crate::netfilter::PktCtx::new_ipv4(
            crate::netfilter::HookPoint::LocalOut,
            "",
            iface_out,
            ipv4_packet,
        )
        .with_net_ns(net_ns_id)
        .with_conntrack(ct);
        let v = crate::netfilter::nf_dispatch(&mut ctx);
        if v != crate::netfilter::Verdict::Accept {
            return v;
        }
        ctx.ct
    };
    let v = {
        let mut ctx = crate::netfilter::PktCtx::new_ipv4(
            crate::netfilter::HookPoint::PostRouting,
            "",
            iface_out,
            ipv4_packet,
        )
        .with_net_ns(net_ns_id)
        .with_conntrack(ct);
        ctx.csum_partial = csum_partial;
        crate::netfilter::nf_dispatch(&mut ctx)
    };
    // IPsec output: a packet an outbound policy covers leaves transformed.
    if v == crate::netfilter::Verdict::Accept && crate::xfrm::active() {
        let mtu = iface::lookup_in(net_ns_id, iface_out).map_or(0, |d| d.mtu);
        if crate::xfrm::output::local_out4(net_ns_id, iface_out, ipv4_packet, mtu)
            == crate::xfrm::output::Out::Consumed
        {
            return crate::netfilter::Verdict::Stolen;
        }
    }
    if v == crate::netfilter::Verdict::Accept {
        // Every caller goes on with `ip_finish_output`.
        ip_mib::sent(net_ns_id, ipv4_packet);
    }
    v
}
