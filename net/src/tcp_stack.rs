//! Kernel-side TCP stack — production grade.
//!
//! This file is the public entrypoint. The substantive TCP work
//! lives in `tcp/` submodules:
//!
//! - `tcp::state_machine`  — RFC 9293 §3.3.2 11-state FSM.
//! - `tcp::retransmit`     — RFC 6298 RTO + RTT smoothing + Karn.
//! - `tcp::congestion`     — CUBIC (RFC 9438) + NewReno (RFC 5681).
//! - `tcp::sack`           — RFC 2018 selective ACK.
//! - `tcp::options`        — MSS, Window Scale (RFC 7323),
//!   Timestamps (RFC 7323), SACK-Permitted.
//! - `tcp::socket_buf`     — send + reassembly buffers.
//! - `tcp::core`           — TCB, segment-arrival dispatch, public
//!   API surface.
//!
//! ## What this file owns
//!
//! - The legacy ARP cache + the neighbour output queue
//!   (`neigh_output_in`, never waiting on a reply) (kept so the
//!   existing `arp_cache`, `dhcp`, `udp_sock`, `icmp_sock`, and
//!   `ipv6_stack` modules keep compiling without churn).
//! - The L2 → L3 RX dispatch that routes incoming frames to
//!   `tcp::core::handle_segment` (for TCP), `dhcp` (for UDP/68),
//!   and the IPv6 stack.
//! - The sleep-pump that drives the retransmit / persist /
//!   keepalive / delayed-ACK / TIME-WAIT timers between RX events.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::arp_cache;
use crate::iface;
use crate::pkt::{
    self, parse_arp, parse_ipv4, ARP_OP_REPLY, ARP_OP_REQUEST, ETHERTYPE_ARP, ETHERTYPE_IPV4,
    ETHERTYPE_IPV6, ETH_HDR_LEN, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP,
};

pub use crate::tcp::core::{
    accept, close, close_linger, connect, connect6_errno_in, connect6_errno_with_options_in,
    connect6_start_in, connect_errno_in, connect_in, connect_start_in, connect_status,
    connect_wait, endpoints, endpoints6, getsockopt_cong, getsockopt_int, has_peer_name, listen,
    listen6_in, listen_has_pending, listen_in, listen_on_in, lookup_tcb, poll_err_hup, readable,
    recv, recv_errno, recv_peek_errno, release, remove_tcb, send, send_errno, setsockopt_int,
    setsockopt_str, shutdown, shutdown_errno, take_sock_error, tick_retransmit, writable,
    ConnectStatus, Tcb, TCP_CONGESTION, TCP_CORK, TCP_DEFER_ACCEPT, TCP_KEEPALIVE, TCP_KEEPCNT,
    TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_MAXSEG, TCP_NODELAY, TCP_NOTSENT_LOWAT, TCP_QUICKACK,
    TCP_SYNCNT, TCP_THIN_DUPACK, TCP_THIN_LINEAR_TIMEOUTS, TCP_USER_TIMEOUT,
};
pub use crate::tcp::core::{recv_errno_tstamp, send_errno_sockc, set_rx_tstamp, tskey_base};
pub use crate::tcp::state_machine::{DropCause, Shutdown, TcpState};

// ── ARP legacy cache (kept for compat with non-TCP callers) ─────

type ArpCache = BTreeMap<(u64, [u8; 4]), [u8; 6]>;
static ARP_CACHE: IrqSafeSpinLock<Option<ArpCache>> = IrqSafeSpinLock::new(None);

fn arp_lookup_local(net_ns_id: u64, ip: [u8; 4]) -> Option<[u8; 6]> {
    let g = ARP_CACHE.lock();
    g.as_ref().and_then(|m| m.get(&(net_ns_id, ip)).copied())
}

fn arp_insert_local(net_ns_id: u64, ip: [u8; 4], mac: [u8; 6]) {
    let mut g = ARP_CACHE.lock();
    let m = g.get_or_insert_with(BTreeMap::new);
    m.insert((net_ns_id, ip), mac);
}

/// Record `ip → mac` in the namespace's next-hop cache (an administrator's
/// RTM_NEWNEIGH).
pub(crate) fn arp_insert_in(net_ns_id: u64, ip: [u8; 4], mac: [u8; 6]) {
    arp_insert_local(net_ns_id, ip, mac);
}

/// Forget `ip` in the namespace's next-hop cache (RTM_DELNEIGH).
pub(crate) fn arp_remove_in(net_ns_id: u64, ip: [u8; 4]) {
    if let Some(cache) = ARP_CACHE.lock().as_mut() {
        cache.remove(&(net_ns_id, ip));
    }
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    if let Some(cache) = ARP_CACHE.lock().as_mut() {
        cache.retain(|(namespace, _), _| *namespace != net_ns_id);
    }
}

/// Public shim so `arp::arp_insert_from_rx` can populate the
/// legacy BTreeMap cache without a circular dep.
#[doc(hidden)]
pub fn __arp_insert_legacy(ip: [u8; 4], mac: [u8; 6]) {
    arp_insert_local(0, ip, mac);
}

/// Send an ARP request for `target_ip` via the iface that owns the
/// route to `target_ip`. Wave-47: prior code went out the boot-time
/// primary, which on multi-NIC / capture-iface setups missed the
/// subnet that actually contains the target.
pub fn send_arp_request(target_ip: [u8; 4]) -> Result<(), ()> {
    send_arp_request_in(0, target_ip)
}

pub fn send_arp_request_in(net_ns_id: u64, target_ip: [u8; 4]) -> Result<(), ()> {
    let iface = iface::for_dst_in(net_ns_id, target_ip).ok_or(())?;
    let mut frame = [0u8; 60];
    let n = pkt::build_arp_request(&mut frame, iface.mac, iface.ipv4, target_ip).ok_or(())?;
    iface.xmit(&frame[..n])
}

/// `arp_solicit` on a given device: the neighbour table is per device, so
/// a request for a next hop goes out the device the route chose, from that
/// device's address.
pub fn send_arp_request_on(net_ns_id: u64, iface_name: &str, target_ip: [u8; 4]) -> Result<(), ()> {
    let iface = iface::lookup_in(net_ns_id, iface_name).ok_or(())?;
    let mut frame = [0u8; 60];
    let n = pkt::build_arp_request(&mut frame, iface.mac, iface.ipv4, target_ip).ok_or(())?;
    iface.xmit(&frame[..n])
}

/// Non-blocking neighbour lookup: the cached MAC for `ip`, or `None`.
/// For RX-path callers (e.g. a TCP reset) that must never spin on ARP.
pub(crate) fn arp_cached_in(net_ns_id: u64, ip: [u8; 4]) -> Option<[u8; 6]> {
    arp_lookup_local(net_ns_id, ip)
}

/// `neigh_output` / `neigh_resolve_output` for an IPv4 next hop: run `cont`
/// with the MAC now if the neighbour is known, otherwise queue it on the
/// neighbour (`__neigh_event_send`) and start resolution — never wait. The
/// ARP reply runs the queued continuations ([`neigh_resolved`]); the
/// neighbour timer ([`neigh_tick`]) retransmits the request and, once the
/// probes are spent, runs them with `None` (`arp_error_report`). A
/// neighbour already given up on (NUD_FAILED) fails at once. `len` is the
/// frame's size, for the `unres_qlen_bytes` bound.
pub fn neigh_output_in(net_ns_id: u64, nexthop: [u8; 4], len: usize, cont: arp_cache::NeighCont) {
    if let Some(mac) = arp_lookup_local(net_ns_id, nexthop) {
        cont(Some(mac));
        return;
    }
    let Some(name) = iface::for_dst_in(net_ns_id, nexthop).map(|i| i.name) else {
        cont(None);
        return;
    };
    if arp_cache::resolution_failed(&name, nexthop) {
        cont(None);
        return;
    }
    let resolving = matches!(
        arp_cache::entry_state(&name, nexthop),
        Some(arp_cache::ArpState::Incomplete)
    );
    // Queue before asking, so a reply cannot overtake the transmit.
    arp_cache::queue_pending(net_ns_id, &name, nexthop, len, cont);
    if !resolving {
        arp_cache::mark_incomplete(&name, nexthop);
        neigh_add_timer(net_ns_id, &name, nexthop);
        let _ = send_arp_request_in(net_ns_id, nexthop);
    }
    // Resolved between the lookup and the queueing: flush now.
    if let Some(mac) = arp_lookup_local(net_ns_id, nexthop) {
        neigh_resolved(net_ns_id, &name, nexthop, mac);
    }
}

/// [`neigh_output_in`] for a next hop in `iface_name`'s neighbour table (a
/// route with `flowi4_oif`): only that device's entry answers, and the
/// request goes out that device.
pub fn neigh_output_on(
    net_ns_id: u64,
    iface_name: &str,
    nexthop: [u8; 4],
    len: usize,
    cont: arp_cache::NeighCont,
) {
    if let Some(mac) = arp_cache::lookup(iface_name, nexthop) {
        cont(Some(mac));
        return;
    }
    if arp_cache::resolution_failed(iface_name, nexthop) {
        cont(None);
        return;
    }
    let resolving = matches!(
        arp_cache::entry_state(iface_name, nexthop),
        Some(arp_cache::ArpState::Incomplete)
    );
    arp_cache::queue_pending(net_ns_id, iface_name, nexthop, len, cont);
    if !resolving {
        arp_cache::mark_incomplete(iface_name, nexthop);
        neigh_add_timer(net_ns_id, iface_name, nexthop);
        let _ = send_arp_request_on(net_ns_id, iface_name, nexthop);
    }
    if let Some(mac) = arp_cache::lookup(iface_name, nexthop) {
        neigh_resolved(net_ns_id, iface_name, nexthop, mac);
    }
}

/// Start resolving `nexthop` unless that is already under way, without
/// waiting: the cached MAC if it is known, else `None` after the request is
/// out. For callers with their own queue of frames for the neighbour.
pub fn neigh_start_in(net_ns_id: u64, nexthop: [u8; 4]) -> Option<[u8; 6]> {
    if let Some(mac) = arp_lookup_local(net_ns_id, nexthop) {
        return Some(mac);
    }
    let name = iface::for_dst_in(net_ns_id, nexthop)?.name;
    if arp_cache::resolution_failed(&name, nexthop)
        || matches!(
            arp_cache::entry_state(&name, nexthop),
            Some(arp_cache::ArpState::Incomplete)
        )
    {
        return None;
    }
    arp_cache::mark_incomplete(&name, nexthop);
    neigh_add_timer(net_ns_id, &name, nexthop);
    let _ = send_arp_request_on(net_ns_id, &name, nexthop);
    arp_lookup_local(net_ns_id, nexthop)
}

/// [`neigh_start_in`] for a next hop on a known output device (a route with
/// `flowi4_oif`, e.g. SO_BINDTODEVICE): the neighbour is `iface_name`'s
/// (`__ipv4_neigh_lookup_noref(dev, nexthop)`), so only that device's cache
/// answers and the request goes out that device. `None` once the request is
/// out, the MAC if the device already knows it.
pub fn neigh_start_on(net_ns_id: u64, iface_name: &str, nexthop: [u8; 4]) -> Option<[u8; 6]> {
    if let Some(mac) = arp_cache::lookup(iface_name, nexthop) {
        return Some(mac);
    }
    if arp_cache::resolution_failed(iface_name, nexthop)
        || matches!(
            arp_cache::entry_state(iface_name, nexthop),
            Some(arp_cache::ArpState::Incomplete)
        )
    {
        return None;
    }
    arp_cache::mark_incomplete(iface_name, nexthop);
    neigh_add_timer(net_ns_id, iface_name, nexthop);
    let _ = send_arp_request_on(net_ns_id, iface_name, nexthop);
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
    crate::udp_sock::neighbor_resolved(net_ns_id, iface_name, ip, mac);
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

static NEIGH_TIMERS: IrqSafeSpinLock<BTreeMap<NeighKey, alloc::sync::Arc<NeighTimer>>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// Arm `nt` for monotonic `at_ns` (`neigh_add_timer`).
fn neigh_timer_arm(nt: &alloc::sync::Arc<NeighTimer>, at_ns: u64) {
    use narf_scheduler::narf_time::timer;
    let j = timer::ns_to_jiffies(at_ns).max(timer::jiffies() + 1);
    // SAFETY: the timer lives in the `Arc` allocation, which a pending timer
    // keeps alive through the reference taken below.
    if unsafe { timer::mod_timer_checked(&nt.timer, j, false) } == 0 {
        // SAFETY: `nt` is a live `Arc` (the caller holds it), so the count
        // is non-zero; the callback or a delete gives this one back.
        unsafe { alloc::sync::Arc::increment_strong_count(alloc::sync::Arc::as_ptr(nt)) };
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
fn neigh_add_timer(net_ns_id: u64, name: &str, ip: [u8; 4]) {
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
    let nt = NEIGH_TIMERS
        .lock()
        .remove(&(alloc::string::String::from(name), ip));
    if let Some(nt) = nt {
        neigh_timer_stop(nt);
    }
}

/// Every resolution timer on `name` stops (the interface is going away).
pub(crate) fn neigh_del_timers_on(name: &str) {
    let gone: alloc::vec::Vec<alloc::sync::Arc<NeighTimer>> = {
        let mut m = NEIGH_TIMERS.lock();
        let keys: alloc::vec::Vec<NeighKey> =
            m.keys().filter(|(n, _)| n == name).cloned().collect();
        keys.iter().filter_map(|k| m.remove(k)).collect()
    };
    for nt in gone {
        neigh_timer_stop(nt);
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
    match arp_cache::poll_resolution(name, ip) {
        arp_cache::ResolutionStep::Retransmit => {
            // The retransmission goes out the device this neighbour belongs to.
            let _ = send_arp_request_on(net_ns_id, name, ip);
        }
        arp_cache::ResolutionStep::GaveUp => {
            for cont in arp_cache::take_pending(net_ns_id, name, ip) {
                cont(None);
            }
            crate::udp_sock::neighbor_failed(net_ns_id, name, ip);
        }
        arp_cache::ResolutionStep::Wait => {
            // A neighbour that is no longer resolving (resolved by a path
            // that did not flush, or evicted) releases its queue.
            if !matches!(
                arp_cache::entry_state(name, ip),
                Some(arp_cache::ArpState::Incomplete)
            ) {
                match arp_cache::lookup(name, ip) {
                    Some(mac) => neigh_resolved(net_ns_id, name, ip, mac),
                    None => {
                        for cont in arp_cache::take_pending(net_ns_id, name, ip) {
                            cont(None);
                        }
                        crate::udp_sock::neighbor_failed(net_ns_id, name, ip);
                    }
                }
            }
        }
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
            if m.get(&key).is_some_and(|x| alloc::sync::Arc::ptr_eq(x, nt)) {
                // The map's reference; the caller still holds its own.
                m.remove(&key);
            }
        }
    }
}

/// Run every neighbour timer's handler now, whatever its deadline (tests
/// that drive ARP time by hand; normal operation runs each from its timer).
pub fn neigh_tick() {
    let all: alloc::vec::Vec<alloc::sync::Arc<NeighTimer>> =
        NEIGH_TIMERS.lock().values().cloned().collect();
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
fn rx_handler_with(
    ingress: Option<&iface::NetIfaceSnapshot>,
    iface_name: &str,
    frame: &mut [u8],
    native: bool,
    meta: &crate::RxMeta,
    queue: Option<u16>,
) {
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
            crate::bypass::classifier::classify_after_xdp_on(bypass_iface, frame, queue),
            frame.len(),
        )
    } else {
        crate::bypass::classifier::classify_on(bypass_iface, frame, queue)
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
            if crate::bypass::classifier::xdp_do_generic_redirect(ifindex, &frame[..len]).is_err() {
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
                iface::ifindex_of(bypass_iface)
            } else {
                None
            };
            // `dev_map_redirect_multi`: ports failing `xdp_ok_fwd_dev` are
            // skipped.
            crate::bypass::classifier::xdp_do_generic_redirect_multi(
                &ports[..n],
                ingress,
                &frame[..len],
            );
            return;
        }
        crate::bypass::classifier::Verdict::PassThrough => {}
    }
    // The kernel stack likewise sees only the effective packet window: a
    // resizing program's `[data, data_end)` is `frame[..len]`.
    let frame = &mut frame[..len];

    // `netif_receive_skb` → `__netif_receive_skb_core`: `eth_type_trans`,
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
    // `netif_receive_skb_internal` → `skb_defer_rx_timestamp`: a PHY
    // timestamper may hold a PTP frame and hand it back stamped.
    if crate::sock_tstamp::skb_defer_rx_timestamp(bypass_iface, frame, meta) {
        return;
    }
    crate::rx_core::netif_receive_skb(tap_dev, _iface_name, net_ns_id, frame, meta, queue);
}

/// `netif_rx` for a frame a PHY timestamper deferred
/// (`skb_complete_rx_timestamp`): it continues where
/// `skb_defer_rx_timestamp` stopped it.
pub(crate) fn phy_rx_reinject(name: &str, frame: &mut [u8], meta: &crate::RxMeta) {
    let dev = iface::lookup(name);
    let net_ns_id = dev.as_ref().map_or(0, |d| d.net_ns_id);
    crate::rx_core::netif_receive_skb(dev.as_ref(), Some(name), net_ns_id, frame, meta, None);
}

/// The protocol handlers' half of `__netif_receive_skb_core`
/// (`deliver_ptype_list_skb` reaching `arp_rcv` / `ip_rcv` / `ipv6_rcv`)
/// for a frame the receive core finished with. `dev` is the device the
/// frame arrived on, `iface_name` the ingress the handlers see.
pub(crate) fn l3_receive(
    dev: Option<&iface::NetIfaceSnapshot>,
    iface_name: Option<&str>,
    net_ns_id: u64,
    skb: &crate::rx_core::RxSkb<'_>,
) {
    // `check_vlan_id` made it `PACKET_OTHERHOST`: `ip_rcv_core` and
    // `ipv6_rcv` drop it and count `rx_otherhost_dropped`
    // (`dev_core_stats_rx_otherhost_dropped_inc`); `arp_rcv` drops it.
    if skb.vlan_otherhost {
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

    // Software GRO coalesces in-order TCP segments into one large frame before
    // L3 dispatch, cutting per-segment stack work on the receive side. It holds
    // state across frames, so two paths bypass it and dispatch inline — a
    // byte-for-byte match for the pre-GRO code:
    //   * loopback, which has no poll loop to flush held flows; and
    //   * interfaces that have not opted in (GRO stays disabled by default).
    // GRO keys the flow by the tags the frame arrived with (`vlan_all` and
    // the in-frame headers `vlan_gro_receive` compares), so tagged frames
    // coalesce only with their own VLAN.
    // `skb->hash` while the handlers run: `sock_rps_save_rxhash`.
    let rfs = crate::rps::rfs_needed();
    if rfs {
        crate::rps::set_current_rx_hash(skb.meta.rx_hash);
    }
    // `skb_hwtstamps(skb)` while the handlers run, for the sockets that
    // queue the frame (`sock_recv_timestamp`, `tcp_recv_timestamp`).
    let _hwtstamp = crate::sock_tstamp::RxTstampScope::enter(skb.meta.timestamp_ns);
    let name = iface_name.unwrap_or("");
    if dev.is_some_and(|dev| dev.software_gro)
        && !name.is_empty()
        && name != "lo"
        && skb.protocol == ETHERTYPE_IPV4
    {
        gro_rx::offer(skb, name, net_ns_id, csum);
    } else {
        dispatch_l3_proto(iface_name, net_ns_id, skb.protocol, skb.network(), csum);
    }
    if rfs {
        crate::rps::set_current_rx_hash(0);
    }
}

/// The checksum state a received frame reaches the protocol handlers with.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct RxCsum {
    /// GRO already summed the IPv4 header (software GRO only: Linux
    /// always re-verifies it in `ip_rcv_core`).
    hdr: bool,
    /// `skb_csum_unnecessary`: the transport checksum need not be verified
    /// (GRO validated it, or the driver set `CHECKSUM_UNNECESSARY`).
    l4: bool,
    /// `skb_get_rx_queue`: the RX queue the driver recorded
    /// (`skb_record_rx_queue`), which a forwarded packet's transmit queue
    /// follows (`skb_tx_hash`).
    rx_queue: Option<u16>,
}

impl RxCsum {
    /// GRO's verdict: header and TCP checksum both summed.
    const GRO: Self = Self {
        hdr: true,
        l4: true,
        rx_queue: None,
    };

    /// The driver's verdict: `CHECKSUM_UNNECESSARY` covers the transport
    /// checksum, never the IPv4 header.
    fn from_meta(meta: &crate::RxMeta) -> Self {
        Self {
            hdr: false,
            l4: meta.csum_unnecessary(),
            rx_queue: None,
        }
    }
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
    body: &[u8],
    csum: RxCsum,
) {
    match protocol {
        ETHERTYPE_ARP => handle_arp_on_in(body, net_ns_id, iface_name),
        ETHERTYPE_IPV4 => {
            handle_ipv4(body, net_ns_id, iface_name.unwrap_or(""), csum);
        }
        ETHERTYPE_IPV6 => {
            // The IPv6 stack resolves its namespace from the iface name
            // (`iface::lookup`, as in `handle_tcp6`/`handle_udp6`), so the
            // arm passes the same `iface_name.unwrap_or("")` the IPv4 arm
            // uses. There is no IPv6 forwarding path (cf. #2034), so a
            // unicast packet whose destination is not assigned to this
            // node is dropped here, mirroring the IPv4
            // `deliver_locally_in` gate in `handle_ipv4` — without it the
            // host would answer Echo Requests addressed to other nodes.
            // Multicast (ff00::/8: NDP/RA/MLD) and loopback (::1) always
            // pass. NOTE: this calls `rx_frame`, not `rx_frame_l2` — the
            // `L2Dst` threading lives on open draft #2038 and does not
            // exist on main yet; switching the arm once #2038 lands is a
            // one-line follow-up.
            if ipv6_deliver_locally(net_ns_id, body) {
                let _ = crate::ipv6_stack::rx_frame_csum(iface_name.unwrap_or(""), body, csum.l4);
            }
        }
        _ => {}
    }
}

/// True iff an IPv6 packet in `body` (frame after the Ethernet header) is
/// addressed to this node: multicast, loopback, or an address in the
/// interface address table for `net_ns_id`. Malformed headers return
/// false (`rx_frame` would reject them too).
fn ipv6_deliver_locally(net_ns_id: u64, body: &[u8]) -> bool {
    if body.len() < crate::pkt_ipv6::IPV6_HDR_LEN || body[0] >> 4 != 6 {
        return false;
    }
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&body[24..40]);
    dst[0] == 0xff
        || dst == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        || crate::ipv6::addrs::is_local_in(net_ns_id, &dst)
}

/// Per-CPU software GRO (receive-side coalescing). Off by default; enabling
/// changes what the protocol stack observes, so it is opt-in until exercised
/// on real multi-queue hardware. One coalescer per CPU keeps the receive flow
/// of data L1/L2-local and lock-free across cores; the per-CPU lock guards
/// against a mid-poll task migration or a nested RX only.
mod gro_rx {
    use super::{dispatch_l3_proto, IrqSafeSpinLock, RxCsum};
    use crate::gro::{Disposition, Gro, GroSkb, Released};
    use crate::pkt::ETHERTYPE_IPV4;

    const MAX_CPUS: usize = narf_lib::percpu::MAX_CPUS;
    static TABLES: [IrqSafeSpinLock<Gro>; MAX_CPUS] =
        [const { IrqSafeSpinLock::new(Gro::new()) }; MAX_CPUS];

    fn cpu() -> usize {
        narf_lib::percpu::current_cpu().min(MAX_CPUS - 1)
    }

    /// Deliver a frame GRO released: every one passed its IPv4 header and
    /// TCP checksum validation (or the driver's), and carries the interface
    /// and namespace it was offered under.
    fn deliver(r: &Released) {
        dispatch_l3_proto(
            Some(&r.iface),
            r.net_ns_id,
            ETHERTYPE_IPV4,
            r.frame.get(r.net_off..).unwrap_or(&[]),
            RxCsum {
                rx_queue: r.queue,
                ..RxCsum::GRO
            },
        );
    }

    /// Offer one received frame to this CPU's coalescer (`napi_gro_receive`
    /// → `dev_gro_receive`) and dispatch whatever it releases now (0 when
    /// the frame was merged/held, 1–2 on a flush). The lock is dropped before
    /// dispatch so the protocol handlers never run under it. The flow's
    /// identity is `gro_list_prepare`'s: the device, the tags the frame
    /// arrived with (`vlan_all` and the in-frame headers), the hash and the
    /// MAC header; the driver's `CHECKSUM_UNNECESSARY` spares the TCP sum.
    pub fn offer(skb: &crate::rx_core::RxSkb<'_>, iface_name: &str, net_ns_id: u64, csum: RxCsum) {
        let gro_skb = GroSkb {
            iface: iface_name,
            net_ns_id,
            tags: skb.wire_tags,
            hash: skb.meta.rx_hash,
            queue: skb.queue,
            net_off: skb.net_off,
            csum_unnecessary: csum.l4,
        };
        // An empty Vec does not allocate: a frame GRO neither holds nor
        // flushes for costs no copy and no allocation.
        let mut released = alloc::vec::Vec::new();
        let disposition = TABLES[cpu()]
            .lock()
            .offer_skb(&gro_skb, &skb.frame, &mut released);
        for r in &released {
            deliver(r);
        }
        if let Disposition::Deliver { verified } = disposition {
            let csum = if verified {
                RxCsum {
                    rx_queue: csum.rx_queue,
                    ..RxCsum::GRO
                }
            } else {
                csum
            };
            dispatch_l3_proto(
                Some(iface_name),
                net_ns_id,
                skb.protocol,
                skb.network(),
                csum,
            );
        }
    }

    /// Drain every held flow on this CPU (NAPI-complete / RX-pump park).
    /// Each frame goes to the interface and namespace it was held for, since
    /// a drain can span flows from several ifaces handled on this core.
    pub fn flush() {
        let drained = TABLES[cpu()].lock().flush();
        for r in &drained {
            deliver(r);
        }
    }
}

/// Flush this CPU's held GRO flows. Drivers call this at NAPI-complete / when
/// the RX pump parks, so coalesced data is never stranded waiting for the next
/// segment that may not arrive.
pub fn gro_flush() {
    gro_rx::flush();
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
    let arp = match parse_arp(body) {
        Some(a) => a,
        None => return,
    };
    // `arp_process`: a request for a multicast or loopback target is
    // dropped before anything is learned or answered.
    if arp.tpa[0] & 0xf0 == 0xe0 || arp.tpa[0] == 127 {
        return;
    }
    // RFC 2131 duplicate address detection (sender 0.0.0.0): a probe for
    // one of our addresses is answered so the prober sees the conflict, and
    // nothing is learned from it (`if (sip == 0) { ... goto out_consume_skb; }`).
    if arp.spa == [0; 4] {
        if arp.op == ARP_OP_REQUEST {
            arp_reply_from_ingress(net_ns_id, iface_name, &arp);
        }
        return;
    }
    // arp_process routes a request through ip_route_input_noref. With
    // accept_local off, fib_validate_source rejects a sender owned by this
    // namespace. A new DHCP address can announce itself on one NIC and have
    // the broadcast loop back through another NIC on the same LAN.
    if arp.op == ARP_OP_REQUEST && iface::is_local_addr_in(net_ns_id, arp.spa) {
        return;
    }
    arp_insert_local(net_ns_id, arp.spa, arp.sha);
    // Per-iface cache: record on the ingress interface if known.
    if let Some(name) = iface_name {
        arp_cache::insert(name, arp.spa, arp.sha);
        neigh_resolved(net_ns_id, name, arp.spa, arp.sha);
    }
    if arp.op == ARP_OP_REQUEST {
        arp_reply_from_ingress(net_ns_id, iface_name, &arp);
    }
    let _ = ARP_OP_REPLY;
}

/// `arp_process` with the defaults arp_ignore=0 and arp_filter=0: a request
/// for any address local to the namespace (`ip_route_input_noref` →
/// RTN_LOCAL) is answered from the device it arrived on, with that device's
/// own address — `arp_send_dst(ARPOP_REPLY, ETH_P_ARP, sip, dev, tip, sha,
/// dev->dev_addr, sha)` — never from the device that owns the address. Two
/// NICs on one subnet therefore both answer for each other's addresses (ARP
/// flux), as Linux does. A legacy caller with no ingress device answers from
/// the owner of the address.
fn arp_reply_from_ingress(net_ns_id: u64, iface_name: Option<&str>, arp: &pkt::ArpPacket) {
    if !iface::is_local_addr_in(net_ns_id, arp.tpa) {
        return;
    }
    let dev = match iface_name {
        Some(name) => iface::lookup_in(net_ns_id, name),
        None => iface::for_local_addr_in(net_ns_id, arp.tpa),
    };
    let Some(dev) = dev else {
        return;
    };
    let mut frame = [0u8; 60];
    if let Some(n) = pkt::build_arp_reply(&mut frame, dev.mac, arp.tpa, arp) {
        let _ = dev.xmit(&frame[..n]);
    }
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

/// Receive-side checksum failures, Linux's `Ip InHdrErrors`,
/// `Tcp InCsumErrors` and `Udp InCsumErrors`.
pub mod rx_csum {
    use core::sync::atomic::AtomicU64;

    /// IPv4 headers dropped for a bad header checksum.
    pub static IP_HDR_ERRORS: AtomicU64 = AtomicU64::new(0);
    /// TCP segments dropped for a bad checksum.
    pub static TCP_CSUM_ERRORS: AtomicU64 = AtomicU64::new(0);
    /// UDP datagrams dropped for a bad (nonzero) checksum.
    pub static UDP_CSUM_ERRORS: AtomicU64 = AtomicU64::new(0);
}

fn handle_ipv4(body: &[u8], net_ns_id: u64, iface_in: &str, csum: RxCsum) {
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
    // `ip_rcv_core`: `if (unlikely(ip_fast_csum((u8 *)iph, iph->ihl)))
    // goto csum_error;` — before any hook sees the packet.
    let ihl = (body[0] & 0x0f) as usize * 4;
    if ihl < pkt::IPV4_HDR_LEN
        || body.len() < ihl
        || (!csum.hdr && pkt::ip_checksum(&body[..ihl]) != 0)
    {
        rx_csum::IP_HDR_ERRORS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        return;
    }
    let mut ctx = crate::netfilter::PktCtx::new_ipv4_ref(
        crate::netfilter::HookPoint::PreRouting,
        iface_in,
        "",
        body,
    )
    .with_net_ns(net_ns_id);
    if crate::netfilter::nf_dispatch(&mut ctx) == crate::netfilter::Verdict::Drop {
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
    {
        let decided = ctx.packet();
        if let Some((ip, _)) = parse_ipv4(decided) {
            // `ip_route_input_slow` → `fib_validate_source`, for local
            // delivery and forwarding alike.
            if !reverse_path_ok(net_ns_id, iface_in, ip.src_ip) {
                RP_FILTER_DROPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                return;
            }
            if !crate::ip_local::deliver_locally_in(net_ns_id, ip.dst_ip)
                && !is_dhcp_client_datagram(decided)
            {
                crate::ip_forward::try_forward_from(net_ns_id, iface_in, decided, csum.rx_queue);
                return;
            }
        }
    }

    // ── ip_local_deliver: reassembly ──
    //
    // `ip_local_deliver` calls `ip_defrag(..., IP_DEFRAG_LOCAL_DELIVER)` when
    // `ip_is_fragment()`, after the routing decision (so forwarded fragments
    // above are never reassembled) and before NF LOCAL_IN, which sees the
    // whole datagram. A non-fragment pays one branch on the frag_off word.
    if crate::ip_fragment::is_fragment(ctx.packet()) {
        let Some(crate::ip_fragment::Reassembled {
            packet: mut whole,
            csum_unnecessary,
            ..
        }) = crate::ip_fragment::ip_defrag_csum(net_ns_id, iface_in, ctx.packet(), csum.l4)
        else {
            return;
        };
        drop(ctx);
        let mut ctx = crate::netfilter::PktCtx::new_ipv4(
            crate::netfilter::HookPoint::LocalIn,
            iface_in,
            "",
            &mut whole,
        )
        .with_net_ns(net_ns_id);
        if crate::netfilter::nf_dispatch(&mut ctx) == crate::netfilter::Verdict::Drop {
            return;
        }
        // `inet_frag_reasm_finish`: the datagram is `CHECKSUM_UNNECESSARY`
        // only when every fragment was, else `CHECKSUM_NONE` and the
        // transport verifies its checksum over the whole payload.
        local_deliver_finish(net_ns_id, iface_in, ctx.packet(), csum_unnecessary);
        return;
    }

    ctx.hook = crate::netfilter::HookPoint::LocalIn;
    ctx.conntrack_id = None;
    if crate::netfilter::nf_dispatch(&mut ctx) == crate::netfilter::Verdict::Drop {
        return;
    }
    local_deliver_finish(net_ns_id, iface_in, ctx.packet(), csum.l4);
}

/// Packets dropped by reverse-path filtering (Linux `LINUX_MIB_IPRPFILTER`,
/// `IPReversePathFilter`).
pub static RP_FILTER_DROPS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// `fib_validate_source` for a packet from `src` that arrived on
/// `iface_in`. With the device's `rp_filter` mode at 0 every source passes.
/// Strict (1): the best route back to `src` must leave through `iface_in`.
/// Loose (2 and above, `rpf == 1` being the only strict test): a route
/// back must exist. Loopback and the unspecified source (DHCP, which
/// `ip_route_input_slow` sends to `brd_input` unvalidated) are not checked.
fn reverse_path_ok(net_ns_id: u64, iface_in: &str, src: [u8; 4]) -> bool {
    if iface_in.is_empty() || iface_in == "lo" || src == [0; 4] {
        return true;
    }
    let mode = narf_lib::sysctl::ipv4::rp_filter_mode(iface_in);
    if mode == 0 {
        return true;
    }
    match crate::route::route_lookup_in(net_ns_id, crate::ipv4::Ipv4Addr(src)) {
        // `last_resort`: no route back fails both modes.
        None => false,
        Some(route) => mode != 1 || route.iface == iface_in,
    }
}

/// `ip_local_deliver_finish`: hand a whole, LOCAL_IN-accepted datagram to
/// its transport protocol. `csum_verified` is the driver/GRO
/// `CHECKSUM_UNNECESSARY` verdict; it never covers a reassembled datagram.
fn local_deliver_finish(net_ns_id: u64, iface_in: &str, body: &[u8], csum_verified: bool) {
    let (ip, payload) = match parse_ipv4(body) {
        Some(t) => t,
        None => return,
    };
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
                return;
            }
            // The arrival device (`inet_iif`) for SO_BINDTODEVICE matching.
            crate::tcp::core::handle_segment_on(
                net_ns_id,
                ip.src_ip,
                ip.dst_ip,
                payload,
                iface::ifindex_of(iface_in).unwrap_or(0),
            )
        }
        IP_PROTO_UDP => handle_udp(
            net_ns_id,
            ip.src_ip,
            ip.dst_ip,
            payload,
            crate::udp_sock::RxIpMeta { ttl, tos },
            // The arrival interface, Linux's `dif`. `handle_ipv4` has
            // carried the NAME all along; only the index was missing, which
            // is why SO_BINDTODEVICE could not be checked on receive.
            iface::ifindex_of(iface_in).unwrap_or(0),
            csum_verified,
        ),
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
                ..Default::default()
            },
            csum_verified,
        ),
        _ => {}
    }
}

fn handle_udp(
    net_ns_id: u64,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    datagram: &[u8],
    meta: crate::udp_sock::RxIpMeta,
    in_ifindex: u32,
    csum_unnecessary: bool,
) {
    if datagram.len() < 8 {
        return;
    }
    let src_port = u16::from_be_bytes([datagram[0], datagram[1]]);
    let dst_port = u16::from_be_bytes([datagram[2], datagram[3]]);
    let length = u16::from_be_bytes([datagram[4], datagram[5]]) as usize;
    let end = length.min(datagram.len());
    if end < 8 {
        return;
    }
    let payload = &datagram[8..end];
    // `udp4_csum_init`: a zero checksum means the sender computed none
    // (RFC 768); any other value must verify over the whole datagram,
    // unless the driver set `CHECKSUM_UNNECESSARY`
    // (`__skb_checksum_validate_needed`).
    if !csum_unnecessary
        && datagram[6..8] != [0, 0]
        && crate::pkt_tcp::ipv4_pseudo_checksum_proto(
            src_ip,
            dst_ip,
            IP_PROTO_UDP,
            &datagram[..end],
        ) != 0
    {
        rx_csum::UDP_CSUM_ERRORS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        return;
    }
    // Deliver to registered UDP sockets (udp_sock layer).
    // `in_ifindex` is Linux's `dif`: SO_BINDTODEVICE is enforced against
    // the interface the datagram ARRIVED on.
    crate::udp_sock::deliver_in(net_ns_id, src_ip, dst_ip, datagram, meta, in_ifindex);
    // Legacy per-protocol consumers.
    if dst_port == 68 {
        crate::dhcp::on_udp_in_in(net_ns_id, src_ip, dst_ip, src_port, dst_port, payload);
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

#[allow(clippy::too_many_arguments)]
pub fn signal_icmp_error_in(
    net_ns_id: u64,
    local_addr: [u8; 4],
    local_port: u16,
    remote_addr: [u8; 4],
    remote_port: u16,
    icmp_type: u8,
    icmp_code: u8,
    seq: u32,
) {
    crate::tcp::core::signal_icmp_error_in(
        net_ns_id,
        remote_addr,
        remote_port,
        local_addr,
        local_port,
        icmp_type,
        icmp_code,
        seq,
    );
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
/// table's garbage collection. Called once at boot.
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
    if TIMER_PUMP_INSTALLED
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        arp_cache::start_periodic_gc();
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
    {
        let mut ctx = crate::netfilter::PktCtx::new_ipv4(
            crate::netfilter::HookPoint::LocalOut,
            "",
            iface_out,
            ipv4_packet,
        )
        .with_net_ns(net_ns_id);
        let v = crate::netfilter::nf_dispatch(&mut ctx);
        if v != crate::netfilter::Verdict::Accept {
            return v;
        }
    }
    let mut ctx = crate::netfilter::PktCtx::new_ipv4(
        crate::netfilter::HookPoint::PostRouting,
        "",
        iface_out,
        ipv4_packet,
    )
    .with_net_ns(net_ns_id);
    crate::netfilter::nf_dispatch(&mut ctx)
}
