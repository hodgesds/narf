// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! TCB + segment-arrival processing + the public stack API.
//!
//! This is the orchestrator that ties together:
//! - the FSM ([`state_machine`])
//! - the RTO timer ([`retransmit`])
//! - the congestion controller ([`congestion`])
//! - the SACK book ([`sack`])
//! - the option negotiation state ([`options`])
//! - the socket buffers ([`socket_buf`])
//!
//! Public entrypoints map to the user-space socket layer's
//! expected API:
//!
//! ```text
//!   listen      / accept     / connect
//!   send        / recv       / shutdown / close
//!   setsockopt  / getsockopt
//! ```
//!
//! All entrypoints take a `TcbId: u32` token returned by
//! `listen` / `connect` / `accept`. The TCB table maps tokens to
//! `TcbArc<IrqSafeSpinLock<Tcb>>` so callers can share connection
//! handles without juggling lifetimes.
//!
//! Linux refs (with the structural map to where we put each
//! routine):
//!
//! - `tcp_v4_rcv` → [`handle_segment`]
//! - `tcp_rcv_state_process` → [`process_in_state`]
//! - `tcp_data_queue` → [`enqueue_recv`]
//! - `tcp_write_xmit` → [`pump_send`]
//! - `tcp_retransmit_timer` → [`fire_retransmit`]
//! - `tcp_send_fin` / `tcp_close` → [`do_shutdown`]

#![allow(dead_code, clippy::too_many_arguments)]

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::ops::Bound;
use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbBox, TcbVec};
use narf_lib::tcb_map::{TcbChunks, TcbQueue};

use narf_capabilities::{Cap, Grant};
use narf_lib::errno;
use narf_lib::sync::{
    lock_with_spare_in, with_shared_alloc, IrqSafeSpinLock, IrqSafeSpinLockGuard,
};
use narf_lib::sysctl::tcp::{Namespace, Tunables};
use narf_lib::sysctl::tcp_mib::TcpMib;
use narf_lib::sysctl::{ipv4_net, ipv6_net};
use narf_memory::SockMemcg;

use crate::iface;
use crate::ipv6::addrs::AddrScope;
use crate::ipv6::tx_headers::{Front, TxHeaders};
use crate::local_ports::{LocalPorts, PortSet};
use crate::nexthop::Gateway;
use crate::pkt::{
    self, write_eth_header, write_ipv4_header, ETHERTYPE_IPV4, ETH_HDR_LEN, IPV4_HDR_LEN,
    IP_PROTO_TCP,
};
use crate::pkt_tcp::{
    ipv4_pseudo_checksum, TcpHeader, FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN, FLAG_URG,
    TCP_HDR_MIN,
};
use crate::sk_mem::SkMem;
use crate::txq::TxRefusal;

use super::backlog::{self, WithinHost};
use super::comp_sack;
use super::congestion::{
    default_cc, install as install_cc, seq_geq, seq_gt, seq_leq, seq_lt, AckSample, Bbr, Cc,
    CcError, CcState, CongestionControl, Cubic, Reno,
};
use super::defer::{self, SynAckTimer};
use super::delack::{self, rcv_mss};
use super::dst;
use super::ext_headers::{self, routed_to, ExtHeaders};
use super::metrics;
use super::mtu_probe;
use super::options::{
    encode_data_options, encode_syn_options, OptionsState, ParsedOptions, SynOptionPolicy,
    DEFAULT_PEER_MSS, TCP_MIN_MSS,
};
use super::port_users::{self, PortSharing};
use super::rate::{self, Push};
use super::recovery::{
    self, AckFlags, CaState, Delivered, LossProbe, LossState, ProbeAction, Rexmit, RtoAction,
    XmitTimer,
};
use super::retransmit::{OutSeg, RttEstimator};
use super::snmp;

// ── RX→TX in-guest latency instrument (boot flag `rxtx_hist`) ───────────
// Measures, per redis-style request/response, the cycles from a DATA segment
// arriving on an established connection (a PING) to the DATA segment we emit in
// reply (the PONG). This is the whole in-guest path: RX forwarder → stack →
// epoll wake → redis scheduled → read → compute → write → pump_send. If this
// histogram is TIGHT while the client-observed p99 is wide, the tail is
// host-side (QEMU/SLIRP); if this shows the same ~435µs tail, it's NARF-inbound
// scheduling. Dumped every DUMP_EVERY samples to keep serial writes off the
// measured path. Default off — zero cost unless `rxtx_hist` is set at boot.
static RXTX_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static RXTX_RX_CYC: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static RXTX_SAMPLES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static RXTX_MAX_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Bucket upper bounds in µs; last bucket is the overflow (>= last bound).
const RXTX_BOUNDS_US: [u64; 9] = [50, 100, 150, 200, 250, 300, 400, 600, 1000];
static RXTX_HIST: [core::sync::atomic::AtomicU64; 10] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 10];
const RXTX_DUMP_EVERY: u64 = 20_000;

/// Enable the RX→TX in-guest latency histogram (boot param `rxtx_hist`).
pub fn set_rxtx_hist(on: bool) {
    RXTX_ENABLED.store(on, Ordering::Relaxed);
}

/// Tap: a DATA segment arrived on an established connection (request in).
#[inline]
fn rxtx_note_rx() {
    if RXTX_ENABLED.load(Ordering::Relaxed) {
        RXTX_RX_CYC.store(narf_scheduler::narf_time::now_cycles(), Ordering::Relaxed);
    }
}

/// Tap: a DATA segment is being emitted (response out). Records the RX→TX
/// latency and periodically dumps the histogram.
#[inline]
fn rxtx_note_tx() {
    if !RXTX_ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let rx = RXTX_RX_CYC.swap(0, Ordering::Relaxed);
    if rx == 0 {
        return;
    }
    let now = narf_scheduler::narf_time::now_cycles();
    let us = narf_scheduler::narf_time::cycles_to_ns(now.wrapping_sub(rx)) / 1000;
    let mut idx = RXTX_BOUNDS_US.len();
    for (i, b) in RXTX_BOUNDS_US.iter().enumerate() {
        if us < *b {
            idx = i;
            break;
        }
    }
    RXTX_HIST[idx].fetch_add(1, Ordering::Relaxed);
    RXTX_MAX_US.fetch_max(us, Ordering::Relaxed);
    let n = RXTX_SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if n % RXTX_DUMP_EVERY == 0 {
        let mut counts = [0u64; 10];
        for (i, c) in RXTX_HIST.iter().enumerate() {
            counts[i] = c.load(Ordering::Relaxed);
        }
        narf_console::klog!(
            "[rxtx] n={} <50:{} <100:{} <150:{} <200:{} <250:{} <300:{} <400:{} <600:{} <1000:{} >=1000:{} max={}us",
            n, counts[0], counts[1], counts[2], counts[3], counts[4],
            counts[5], counts[6], counts[7], counts[8], counts[9],
            RXTX_MAX_US.load(Ordering::Relaxed)
        );
    }
}
use super::fin_wait;
use super::flow_label::{self, ConnLabel, SocketLabel};
use super::ip_fields::{self, Arrived, IpFields};
use super::keepalive;
use super::listeners::{self, listener_for};
use super::mib::{self, Mib};
use super::peer_fin;
use super::pkt_options::{self, Packets};
use super::sack::{SackBlock, SackBook, SenderScoreboard};
use super::socket_buf::{RecvBuf, SendBuf, DEFAULT_RCV_BUF, DEFAULT_SND_BUF};
use super::state_machine::{DropCause, Shutdown, TcpState};
use super::syncookies;
use super::tunables;
use super::tw::{self, Flow};
use super::txhash::{self, TxHash};
use super::way;
use super::window::{self, Place};

// ── Configuration constants ─────────────────────────────────────────

/// 2*MSL TIME-WAIT timer. RFC 9293 §3.4.2 suggests 2*MSL; "typical"
/// MSL of 30 s gives 60 s; we hold that.
pub const TIME_WAIT_NS: u64 = 60_000_000_000;
/// Delayed-ACK ceiling — RFC 5681 §4.2 recommends ≤ 500 ms; Linux
/// uses 40 ms, we follow.
pub const DELAYED_ACK_NS: u64 = 40_000_000;
/// Nagle ceiling — bound how long we'll hold a partial segment
/// waiting for more bytes before flushing it. Matches
/// `TCP_NAGLE_OFF` flush latency in practice.
pub const NAGLE_HOLD_NS: u64 = 40_000_000;
/// Records the retransmit queue holds with one segment each. Past that,
/// segments sent close together share a record, as they share an skb in
/// Linux: the memory and the walk over the queue stay small however large the
/// window is.
pub const MAX_OUTSTANDING: usize = 256;
/// Records after which segments share one whatever their distance in time.
pub(crate) const MAX_RECORDS: usize = 1024;
/// Most bytes in a shared record (`GSO_LEGACY_MAX_SIZE`).
const MAX_SHARED_LEN: u32 = 65_536;

// ── Setsockopt option keys ──────────────────────────────────────────
//
// We keep the option ABI inline here since userspace and the
// stack agree on numeric values out of this module.

pub const TCP_NODELAY: i32 = 1;
/// Internal key for SOL_SOCKET/SO_KEEPALIVE; kept outside TCP optname space
/// because Linux TCP_DEFER_ACCEPT also has numeric value 9 at IPPROTO_TCP.
pub const TCP_KEEPALIVE: i32 = 0x1_0009;
pub const TCP_KEEPIDLE: i32 = 4;
pub const TCP_KEEPINTVL: i32 = 5;
pub const TCP_KEEPCNT: i32 = 6;
pub const TCP_USER_TIMEOUT: i32 = 18;
pub const TCP_LINGER2: i32 = 8;
pub const TCP_CONGESTION: i32 = 13;
pub const TCP_QUICKACK: i32 = 12;
pub const TCP_MAXSEG: i32 = 2;
pub const TCP_CORK: i32 = 3;
pub const TCP_SYNCNT: i32 = 7;
pub const TCP_DEFER_ACCEPT: i32 = 9;
pub const TCP_WINDOW_CLAMP: i32 = 10;
pub const TCP_THIN_LINEAR_TIMEOUTS: i32 = 16;
pub const TCP_THIN_DUPACK: i32 = 17;
pub const TCP_NOTSENT_LOWAT: i32 = 25;
pub const TCP_RTO_MAX_MS: i32 = 44;
pub const TCP_RTO_MIN_US: i32 = 45;

// ── TCB ─────────────────────────────────────────────────────────────

/// Per-connection state. Carried inside `TcbArc<IrqSafeSpinLock<_>>`
/// so the table and any caller share the same lock.
pub struct Tcb {
    /// The connection's wheel timer, armed for the earliest of its timer
    /// deadlines below (Linux's per-socket `icsk_retransmit_timer`,
    /// `icsk_delack_timer`, `sk_timer` and the TIME-WAIT timer, folded into
    /// one `timer_list`). See [`TcpTimer`].
    timer: TcpTimerHandle,
    pub id: u32,
    pub net_ns_id: u64,
    /// `sock_net(sk)->ipv4`: the sysctls of that namespace.
    pub ctl: Namespace,
    /// The metrics of the route.
    pub(super) dst: crate::route::metrics::Held,
    /// How far it fills its congestion window.
    pub(super) usage: rate::Usage,
    pub(super) traffic: super::traffic::Traffic,
    pub(crate) txhash: TxHash,
    pub(super) delivery: super::delivery::Delivery,
    /// What size of segment the path takes.
    pub(super) mtup: mtu_probe::Search,
    /// [`remove_tcb`] ran: the connection is in no table any more.
    pub removed: bool,
    /// Address family discriminator. IPv4 addresses remain in the compact
    /// fields below; IPv6 TCBs use `local_addr6` / `remote_addr6`.
    pub is_ipv6: bool,
    /// The socket is an AF_INET6 one although the segments are IPv4
    /// (`ipv6_mapped`): it is connected to or bound to a v4-mapped address, or
    /// was accepted by a listener on `::`. The addresses are in the IPv4
    /// fields.
    pub v4_mapped: bool,
    /// `sk_ipv6only`: without it a listener on `::` takes IPv4 connections as
    /// well. A connection has that of the socket that accepts or opened it.
    pub v6only: bool,
    pub local_addr: [u8; 4],
    pub local_port: u16,
    pub remote_addr: [u8; 4],
    pub local_addr6: [u8; 16],
    pub remote_addr6: [u8; 16],
    /// `fl6->saddr` of the IPv6 route lookups, by which one of several equal
    /// routes is taken: 0 for a connection whose source came from its route.
    pub(super) route_src6: [u8; 16],
    /// [`ConnectOptions::srcprefs6`], which counts while there is no such source.
    srcprefs6: u32,
    /// The extension headers of its segments.
    pub(super) ext_headers: ExtHeaders,
    pub remote_port: u16,
    /// The next hop's MAC; all-zero until the neighbour resolves, in which
    /// case `emit_tcb_frame` queues frames on it (`neigh_output`).
    pub remote_mac: [u8; 6],
    /// The next hop of an IPv4 connection that `remote_mac` belongs to (the
    /// route's gateway, or the peer itself on-link — `ip_neigh_for_gw`).
    pub nexthop: Gateway,
    /// What the table of neighbours is told of the next hop, and when.
    pub(super) neigh: super::neigh::Neighbour,
    /// What the routes were like when it looked for its way.
    pub(super) way: way::Cookie,
    /// `sk_bound_dev_if`: only segments that arrive on this device match the
    /// socket, and a connection's segments leave through it, to a next hop
    /// among that device's neighbours; 0 is any device, and routes each
    /// segment by destination. An IPv6 connection with a link-local peer is
    /// made bound: the peer's address means something on one link only.
    pub oif: u32,
    /// `sk->sk_priority` (`SO_PRIORITY`, `IP_TOS` through
    /// `rt_tos2priority`): every segment's `skb->priority`
    /// (`__ip_queue_xmit`, `ip_build_and_send_pkt`), inherited by a
    /// passive child from its listener (`sk_clone_lock`).
    pub priority: u32,
    /// `sk_mark`, `sk_uid` and `sk_tos`, by which the rules route the segments.
    /// A passive child has those of its listener (`inet_csk_route_req`).
    pub route_by: crate::route::RouteBy,
    /// The flow labels of its IPv6 segments.
    pub(super) label6: ConnLabel,
    /// What the socket says for IP headers. A passive child has that of its
    /// listener ([`IpFields::of_child`]).
    pub ip: IpFields,
    /// What `IP_PKTOPTIONS` and `IPV6_2292PKTOPTIONS` say.
    pub(super) packets: Packets,
    /// `inet->inet_id`: the identification of the next IPv4 segment.
    pub(super) ip_id: AtomicU16,
    /// The type of service or traffic class of the segment that came last.
    pub(super) rcv_tos: u8,
    /// `sk->sk_incoming_cpu`: the CPU of the last segment that came, or what
    /// SO_INCOMING_CPU has set since. -1 before either.
    incoming_cpu: i32,
    /// Who may be bound to the local port beside this connection.
    pub port_sharing: PortSharing,
    /// The local port came from a bind(), this connection's or its
    /// listener's.
    pub port_bound: bool,
    /// `sk->sk_max_pacing_rate` (`SO_MAX_PACING_RATE`): the ceiling on
    /// the pacing rate, `u64::MAX` when unset. Inherited by a passive
    /// child from its listener (`sk_clone_lock`).
    pub max_pacing_rate: u64,
    /// `sk->sk_pacing_rate`: the rate EDT stamps are spaced by
    /// (`tcp_update_pacing_rate`), `u64::MAX` before the first sample.
    pub pacing_rate: u64,
    /// `tp->tcp_wstamp_ns`: the next segment's earliest departure
    /// before the `max(now, ...)` of `tcp_set_skb_tstamp`.
    pub wstamp_ns: u64,
    pub state: TcpState,

    // ── Sequence space (RFC 9293 §3.3.1) ──
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub snd_wnd: u32,
    pub iss: u32,
    pub rcv_nxt: u32,
    pub rcv_wnd: u32,
    pub irs: u32,
    /// snd.wl1/snd.wl2 — sequence numbers used to update snd.wnd
    /// per RFC 9293 §3.10.7.4 — drop stale window updates.
    pub snd_wl1: u32,
    pub snd_wl2: u32,

    // ── Send / receive buffers ──
    pub send_buf: SendBuf,
    pub recv_buf: RecvBuf,
    /// The pages held for the two, and the memory cgroup they are charged to.
    pub mem: SkMem,
    /// When a writer that found no memory should try again
    /// (`sk_stream_wait_memory`), in cycles; 0 when none waits.
    pub mem_wait_deadline_cycles: u64,
    /// The next ACK is for data that there was no memory for
    /// (`ICSK_ACK_NOMEM`): it closes the window.
    pub(super) ack_no_memory: bool,
    /// One of the connections `tcp_max_orphans` is about.
    orphan_mark: Option<super::mem::Orphan>,
    /// Sequence number of the pending urgent byte to mark with
    /// URG + urgent pointer on the segment carrying it (#4124).
    pub urg_send_seq: Option<u32>,
    /// Receiver urgent state (mark, held byte, inline mode).
    pub urgent: crate::urgent_state::UrgentState,
    /// A new urgent mark advanced: SIGURG owed to the socket owner.
    pub sigurg_pending: bool,
    /// Receive-buffer autotuning (`tcp_rcv_space_adjust`) and the user's
    /// `SO_RCVBUF` lock.
    pub rcv_space: super::autotune::RcvSpace,
    /// `SOCK_SNDBUF_LOCK`: the application set `SO_SNDBUF`, so
    /// `tcp_sndbuf_expand` leaves the send buffer alone.
    pub sndbuf_locked: bool,
    /// The device transmit queue this connection's flow maps to and its
    /// bytes there (TCP Small Queues). `None` until the first data segment
    /// on an egress whose driver implements `txq::TxBackpressure`.
    pub tx_bind: Option<TxBinding>,
    /// `pump_send` is running for this connection on a backpressure-aware
    /// egress. A refused segment is un-sent by taking `snd_nxt` back, which is
    /// only sound with one pumper; a second caller leaves what it asks for in
    /// `xmit_again` and the owner goes round once more with that (Linux: the
    /// socket lock, with `TCP_TSQ_DEFERRED` for a wake that finds it held).
    pub xmit_owner: bool,
    pub(super) xmit_again: Option<Push>,
    /// When `pump_send` stopped for the device (queue stopped or TSQ limit);
    /// 0 when it is not waiting. Drives the lost-wake probe.
    pub tx_wait_since_cycles: u64,
    /// Refusals since the connection last got a segment into its device.
    pub tx_refused_in_row: u32,
    /// The MTU of the way to the peer that an ICMP error told us, and when it is
    /// forgotten.
    pub path_mtu: Option<crate::ip_pmtu::PathMtu>,
    /// [`crate::ip_pmtu::generation`] when that was looked up.
    pub path_mtu_seen: u32,
    /// `!ip6_sk_accept_pmtu`: IPV6_PMTUDISC_{INTERFACE,OMIT} is set, and no
    /// Packet Too Big is believed.
    pub ignores_path_mtu: bool,
    /// When the current wait for the device began (cycles); 0 when not
    /// waiting. Unlike `tx_wait_since_cycles` the probe does not restart it.
    pub tx_wait_start_cycles: u64,

    // ── Retransmit ──
    pub rtt: RttEstimator,
    pub retx_queue: TcbQueue<OutSeg>,
    /// Cycles at which the transmit timer should fire (`icsk_timeout`);
    /// [`LossState::timer`] says what it stands for. 0 = not armed.
    pub retx_deadline_cycles: u64,
    /// Number of back-to-back RTOs without a fresh ACK (Linux
    /// `icsk_retransmits`).
    pub rto_count: u32,
    /// The congestion state machine and the transmit timer
    /// ([`super::recovery`]).
    pub loss: LossState,
    /// Segments retransmitted over the connection's lifetime (Linux
    /// `tp->total_retrans`, `tcpi_total_retrans`), tail loss probes too.
    pub total_retrans: u32,

    // ── Congestion control ──
    /// Per-socket cc state (cwnd and ssthresh in segments, what CUBIC and BBR know).
    /// Algorithm-agnostic data; the policy lives in `cc`.
    pub cong: CcState,
    /// Pluggable cc algorithm. Defaults to CUBIC for fresh TCBs;
    /// swap via `set_congestion_control` (cap-gated on `Cap<Cc, Grant>`).
    pub cc: Box<dyn CongestionControl>,
    /// Bytes of the records in the retransmit queue.
    pub flightsize: u32,
    /// Sender-side SACK scoreboard.
    pub scoreboard: SenderScoreboard,
    /// RACK loss-detection state (RFC 8985 §6; Linux `struct tcp_rack`).
    pub rack: super::rack::Rack,
    /// Receiver-side SACK book.
    pub sack_book: SackBook,

    // ── Option negotiation ──
    pub opts: OptionsState,

    // ── Delayed ACK ──
    /// Cycles at which the pending delayed ACK should fire. 0 if
    /// none pending.
    pub delayed_ack_deadline_cycles: u64,
    /// `tp->rcv_wup`: `rcv_nxt` when the last window was advertised (every
    /// outbound ACK). In-order bytes since then decide an immediate ACK.
    pub rcv_wup: u32,
    /// The right edge of that window, `rcv_wup + rcv_wnd`: what the peer may
    /// send ends here ([`super::window`]).
    pub rcv_adv: u32,
    /// `tp->rcv_mwnd_seq`: the furthest right edge that any window had, which is
    /// behind the last one only with `net.ipv4.tcp_shrink_window`.
    pub rcv_mwnd_seq: Option<u32>,
    /// `tp->rcv_ssthresh`: the most that the next window offers. It grows with
    /// the data that arrives.
    pub rcv_ssthresh: u32,
    /// `TCP_WINDOW_CLAMP`: the most that any window offers, 0 for no limit of
    /// its own.
    pub window_clamp: u32,
    /// `icsk_ack.rcv_mss`: the peer's segment size as measured on receive
    /// (`tcp_measure_rcv_mss`), 0 until the first data segment arrives.
    pub rcv_mss_seen: u32,

    // ── Segment validation ──
    /// `tp->max_window`: the largest window the peer ever advertised.
    pub max_window: u32,
    /// `tp->bytes_acked`: bytes the peer has acknowledged so far.
    pub bytes_acked: u64,
    /// `tp->last_oow_ack_time`: when the last rate-limited reply to an
    /// unacceptable segment went out (cycles), 0 for never. See
    /// `oow_rate_limited`.
    pub last_oow_ack_cycles: u64,
    /// `snt_tsval_first` and `snt_tsval_last`: the timestamps of the first and
    /// the latest SYN or SYN-ACK sent, between which an answer's echo lies.
    pub syn_tsval: Option<(u32, u32)>,

    // ── Persist (zero-window probe) ──
    /// `icsk_timeout` while `icsk_pending` is `ICSK_TIME_PROBE0`; 0 when it
    /// is not. The counts are in [`LossState`].
    pub persist_deadline_cycles: u64,

    // ── Keepalive ──
    pub keepalive_enabled: bool,
    /// `keepalive_time`, `keepalive_intvl` and `keepalive_probes`; 0 takes that of
    /// the sysctl.
    pub keepalive_idle_ns: u64,
    pub keepalive_intvl_ns: u64,
    pub keepalive_cnt: u8,
    /// `rcv_tstamp`: the last acceptable ACK.
    pub last_progress_cycles: u64,
    /// `icsk_ack.lrcvtime`: the last data.
    pub last_data_cycles: u64,
    /// When its timer expires ([`super::keepalive`]); 0 while it does not run.
    pub keepalive_deadline_cycles: u64,

    // ── Per-connection knobs ──
    pub nagle_enabled: bool,
    pub cork_enabled: bool,
    pub quickack_left: u8,
    /// `ICSK_ACK_NOW`: the ACK for the segment in hand is not delayed.
    pub ack_now: bool,
    /// The rest of `icsk_ack`.
    pub ack: delack::AckState,
    /// The ACKs for data past a gap that wait for more of it.
    pub sacks: comp_sack::State,
    /// `sk_rcvlowat` (`SO_RCVLOWAT`), 1 at least.
    pub rcvlowat: u32,
    pub user_timeout_ns: u64,
    /// `TCP_LINGER2` (`tp->linger2`, seconds): orphan FIN-WAIT-2
    /// lifetime; negative disables the timeout, 0 takes `tcp_fin_timeout`.
    pub linger2_secs: i32,
    /// `icsk_syn_retries` (`TCP_SYNCNT`): SYN and SYN-ACK retransmissions; 0
    /// takes `tcp_syn_retries` / `tcp_synack_retries`.
    pub syn_retries: u8,
    /// `TCP_NOTSENT_LOWAT`; 0 takes `tcp_notsent_lowat`.
    pub notsent_lowat: u32,
    pub thin_linear_timeouts: bool,
    /// `rskq_defer_accept` (`TCP_DEFER_ACCEPT`): for how many timeouts of its
    /// SYN-ACK a connection of this listener waits for data ([`super::defer`]).
    pub defer_accept: u8,

    // ── After our FIN ──
    /// When an orphan in FIN-WAIT-2 goes on without its socket, or ends
    /// ([`super::fin_wait`]); 0 for none.
    pub fin_wait2_deadline_cycles: u64,
    /// The application closed its socket (Linux `SOCK_DEAD` / orphan).
    pub orphan: bool,

    // ── FIN tracking ──
    /// `true` after we put a FIN on the wire.
    pub fin_sent: bool,
    /// Sequence number of our FIN (snd_nxt at the moment we sent
    /// it). When snd_una reaches `fin_seq + 1`, peer acked it.
    pub fin_seq: u32,
    /// `true` after we received and ack'd a peer FIN.
    pub fin_received: bool,

    // ── Listen-queue + accept-queue (passive open) ──
    /// When this TCB is in LISTEN state: queue of fully-established
    /// child TCB ids waiting for `tcp_accept`.
    pub accept_queue: TcbQueue<u32>,
    /// The connections from within the host that wait at this listener too.
    pub within_host: Option<TcbArc<WithinHost>>,
    /// By what a listener is chosen among others on its port.
    pub choice: Option<Box<listeners::Choice>>,
    /// `sk_max_ack_backlog`, the `listen(2)` backlog: both the accept queue
    /// and the SYN queue are full with more than this many entries.
    pub backlog: usize,
    /// When this TCB is in LISTEN state: its SYN-RECEIVED children
    /// (`reqsk_queue_len`), those that wait for data among them.
    /// Incremented when a SYN is admitted, decremented exactly once per
    /// child when it goes to the accept queue or is removed (see
    /// `in_syn_queue`).
    pub syn_queue_len: usize,
    /// Those of them whose SYN-ACK has not timed out yet
    /// (`reqsk_queue_len_young`, see `syn_young`).
    pub syn_queue_young: usize,
    /// `synflood_warned`: this listener has logged that its SYN queue
    /// overflowed.
    pub synflood_warned: bool,
    /// When this listener, or another of its `SO_REUSEPORT` group, last
    /// answered a SYN with a cookie (`tcp_synq_overflow`, monotonic ns, to the
    /// second), 0 for never: only then does an ACK get to prove a cookie.
    pub synq_overflow_ns: u64,
    /// Listener teardown has begun (`remove_tcb` claimed it): no new
    /// SYN may claim a queue slot and no child may join the accept
    /// queue, so the child purge cannot be outrun by a routed SYN.
    pub listen_stopped: bool,
    /// On a passive-open child: the listener that owns it until
    /// `accept` hands it to a socket — SYN-RECEIVED and accept-queued
    /// children all carry it, so listener teardown can reap every
    /// not-yet-accepted child and a dead child's id can be pruned from
    /// the queue it sat in. `None` for listeners, active opens, and
    /// accepted children.
    pub parent_listener: Option<u32>,
    /// This child is currently charged to its parent listener's
    /// `syn_queue_len`. Taken (cleared) by whichever path first moves
    /// it to the accept queue or removes it, so the charge is released
    /// exactly once.
    pub in_syn_queue: bool,
    /// This child also counts in its parent listener's `syn_queue_young`.
    pub syn_young: bool,
    /// `inet_rsk(req)->acked`: the peer has answered this child's SYN-ACK, and
    /// the child waits for data ([`super::defer`]) or for room in the accept
    /// queue.
    pub synack_acked: bool,

    // ── Drop cause + waker bookkeeping ──
    pub drop_cause: Option<DropCause>,
    /// Last error from a setsockopt / get path.
    pub last_error: i32,
    /// Linux `sk->sk_err`: the hard error that ended the connection, as a
    /// positive errno (0 = none). Reported once, then cleared, by the next
    /// `recv_errno` / `send_errno` / `take_sock_error` (Linux `sock_error`).
    pub sk_err: i32,
    /// Linux `sk->sk_err_soft`: the last non-fatal (ICMP) error on an
    /// established connection. Surfaces only via `SO_ERROR`, or as the
    /// errno of a later timeout (`tcp_write_err`).
    pub sk_err_soft: i32,
    /// Linux `RCV_SHUTDOWN`: the user shut down the read side. Queued data
    /// stays readable; once it is drained, reads return 0.
    pub rcv_shutdown: bool,
    /// Linux `SEND_SHUTDOWN`: the user shut down the write side.
    /// Recorded even in SYN-SENT (where no FIN can go out yet) so
    /// establishment queues the FIN instead of silently dropping
    /// the shutdown (`inet_shutdown` records the bit first).
    pub send_shutdown: bool,

    /// Output device selected with the IPv4 next hop at active or passive
    /// open. IPv6 fills this on first data send. Data segments reuse the
    /// snapshot without taking the route-table and interface-registry locks.
    pub egress: Option<CachedEgress>,
    /// A connect of this host to itself that the netfilter hooks do not let
    /// through ([`connect_unheard_in`]): its segments meet the hooks on `lo`
    /// and go nowhere.
    pub(super) unheard: bool,
    /// Nobody listens there: a reset is what answers a SYN that they let through.
    refused: bool,
    /// Told of each SYN that is sent again ([`ConnectOptions::on_syn`]).
    on_syn: Option<fn(u32)>,
    /// `SO_TIMESTAMPING`: the requests of unacknowledged sends and the
    /// receive timestamps of unread data ([`super::tstamp`]).
    pub tstamp: Option<Box<super::tstamp::TcpTstamp>>,
    /// kTLS device offload of the transmit side (`sk_validate_xmit_skb`
    /// plus `icsk_clean_acked`): every data segment's payload passes
    /// through it before the frame is built, and acknowledgements trim
    /// its record list.
    pub tls_tx: Option<Arc<crate::ktls::device::TlsDevCtx>>,
}

/// Cached per-connection egress: the chosen NIC's source MAC and its
/// frame-emit function, captured when the connection selects an interface.
#[derive(Clone, Debug)]
pub struct CachedEgress {
    pub name: Arc<str>,
    pub mac: [u8; 6],
    pub dev: iface::NetIfaceSnapshot,
}

impl From<iface::NetIfaceSnapshot> for CachedEgress {
    fn from(dev: iface::NetIfaceSnapshot) -> Self {
        Self {
            name: Arc::from(dev.name.as_str()),
            mac: dev.mac,
            dev,
        }
    }
}

/// How the segments of a connection, or an answer to one of no connection, are
/// routed, besides their addresses and ports.
#[derive(Copy, Clone, Debug, Default)]
pub(super) struct Way {
    pub(super) net_ns_id: u64,
    /// `sk_bound_dev_if`.
    pub(super) oif: u32,
    /// Of equal routes the one on this device is taken: that of the segment
    /// which is answered, or of the route so far. 0 for none.
    pub(super) dif: u32,
    pub(super) by: crate::route::RouteBy,
    /// The type of service or traffic class of an answer. A reset has that of the
    /// segment which is answered, without the ECN bits.
    pub(super) tos: u8,
    /// The flow label of an answer over IPv6, 0 for none of its own.
    pub(super) flow_label: u32,
    /// The transmit hash of its connection, 0 for none.
    pub(super) txhash: u32,
}

impl Way {
    /// `ip_send_unicast_reply`, `tcp_v6_send_response`: an answer has the hash of its
    /// connection.
    fn skb_info(&self) -> crate::iface::TxSkbInfo {
        crate::iface::TxSkbInfo {
            hash: self.txhash,
            ..Default::default()
        }
    }

    /// The device that packets to `peer` are for (`fl6->flowi6_oif`): a
    /// link-local address means something only where the segment that is
    /// answered came in.
    fn oif6(&self, peer: &[u8; 16]) -> u32 {
        match crate::ipv6::addrs::scope_of(peer) {
            AddrScope::LinkLocal if self.oif == 0 => self.dif,
            _ => self.oif,
        }
    }

    /// `IP4_REPLY_MARK`, `IP6_REPLY_MARK`: the way of an answer to the segment that arrived as
    /// `rx` says, over IPv6 with `v6`. It goes by the mark of that if `fwmark_reflect` says so.
    pub(super) fn of_answer(mut self, v6: bool, rx: &Arrived) -> Self {
        let reflects = || match v6 {
            true => ipv6_net::is_on(self.net_ns_id, ipv6_net::NetKey::FwmarkReflect),
            false => ipv4_net::is_on(self.net_ns_id, ipv4_net::NetKey::FwmarkReflect),
        };
        if rx.mark != 0 && reflects() {
            self.by.mark = rx.mark;
        }
        self
    }
}

/// The segments from `local` to `peer`, each an address and a port.
fn flow4(way: &Way, local: ([u8; 4], u16), peer: ([u8; 4], u16)) -> crate::route::Flow4<'static> {
    let sent = crate::route::SocketFlow {
        by: way.by,
        src: local.0,
        proto: crate::pkt::IP_PROTO_TCP,
        sport: local.1,
        dport: peer.1,
    };
    crate::route::Flow4::sent(way.net_ns_id, peer.0, &sent)
}

/// A route resolves to one device and one next hop on that device. Looking
/// up the gateway as a second destination can select another Ethernet port.
fn ipv4_tcp_route(
    way: &Way,
    local: ([u8; 4], u16),
    peer: ([u8; 4], u16),
) -> Result<iface::Ipv4Egress, i32> {
    let named = |ifindex: u32| {
        let dev = (ifindex != 0).then(|| iface::by_index_in(way.net_ns_id, ifindex));
        dev.flatten()
    };
    let bound = named(way.oif);
    if way.oif != 0 && bound.is_none() {
        return Err(errno::ENODEV as i32);
    }
    let ingress = named(way.dif);
    let route = crate::route::route_output(&crate::route::Flow4 {
        oif: bound.as_ref().map(|dev| dev.name.as_str()),
        preferred: ingress.as_ref().map(|dev| dev.name.as_str()),
        ..flow4(way, local, peer)
    })
    .map_err(crate::route::no_route_errno)?;
    let dev = match bound {
        Some(dev) => dev,
        None => iface::lookup_in(way.net_ns_id, &route.iface).ok_or(errno::ENETUNREACH as i32)?,
    };
    Ok(iface::Ipv4Egress::from_route(dev, route))
}

/// `sk->sk_gso_max_size` of a connection over `dev` (`sk_setup_caps`): the
/// longest TSO frame that the device cuts itself, 0 if it cuts none.
pub(super) fn tso_max(dev: &iface::NetIfaceSnapshot, v6: bool) -> u32 {
    if v6 {
        dev.offloads.max_tso6_bytes
    } else {
        dev.offloads.max_tso_bytes
    }
}

/// The TX offload metadata for a frame emitted on `dev`: TSO (which implies L4
/// checksum) when `tso_mss` is set, which only a device that supports it gets,
/// else L4 checksum alone when advertised, else none. Must agree with the
/// `offload_csum` argument the frame was built with.
fn offload_meta(dev: &iface::NetIfaceSnapshot, tso_mss: Option<u16>, more: bool) -> crate::TxMeta {
    let meta = match tso_mss {
        Some(mss) => crate::TxMeta::with_tso(mss),
        _ if dev.offloads.tx_checksum => crate::TxMeta::with_csum(crate::L4CsumKind::Tcp),
        _ => crate::TxMeta::plain(),
    };
    meta.with_more(more)
}

/// Resolve and cache the immutable egress selection before the sender chooses
/// its first segment size. `pump_send` needs that ordering: choosing chunks
/// while `Tcb::egress` is still `None` makes the first congestion window use
/// MSS-sized software segments even when the selected NIC supports TSO.
///
/// Out of line: the senders have one [`CachedEgress`] on the stack under the device's
/// transmit path, and not those that this makes it from.
#[inline(never)]
fn cached_egress_for_tcb(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) -> Option<CachedEgress> {
    {
        let mut t = arc.lock();
        if !way::is_obsolete(&mut t) {
            if let Some(egress) = &t.egress {
                return Some(egress.clone());
            }
        }
    }
    let resolved = CachedEgress::from(way_out(arc)?);
    let mut t = arc.lock();
    Some(t.egress.get_or_insert(resolved).clone())
}

/// A connection's place in its egress device: the queue its flow hashes to
/// and the account its queued bytes are charged to.
#[derive(Clone, Debug)]
pub struct TxBinding {
    pub queue: u16,
    /// The transmit hash that it was picked by.
    pub hash: u32,
    pub account: Arc<crate::txq::TxAccount>,
    /// `sk_tx_queue_mapping_jiffies`: when it was chosen (monotonic ns).
    pub chosen_ns: u64,
}

impl TxBinding {
    /// `sk_tx_queue_get`: whether the queue is to be chosen again.
    fn is_old(&self, now_ns: u64, sysctls: &Namespace) -> bool {
        let after_ms = sysctls.txq_reselection_ms.get().max(0) as u64;
        after_ms != 0 && now_ns.saturating_sub(self.chosen_ns) > after_ms * 1_000_000
    }
}

/// How long a connection waits for a transmit wake before it probes the
/// device itself. A liveness bound for a wake that never arrives, not a
/// rate: a waiting connection costs one refused offer per interval.
const TX_WAIT_PROBE_NS: u64 = 10_000_000;

/// An egress frame the stack built, either as a plain `Vec` (classic copy TX)
/// or directly in a DMA buffer from the iface's TX pool (zero-copy TX, P-F).
/// `emit_tcb_frame` dispatches each to the matching driver hand-off.
// The frame is held by value: boxing it would add an allocation to every
// zero-copy segment.
#[allow(clippy::large_enum_variant)]
enum TxFrame {
    Owned(Vec<u8>),
    Dma(crate::Frame),
}

impl TxFrame {
    fn len(&self) -> usize {
        match self {
            TxFrame::Owned(v) => v.len(),
            TxFrame::Dma(f) => f.len() as usize,
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            TxFrame::Owned(v) => v.as_slice(),
            TxFrame::Dma(f) => f.payload(),
        }
    }

    /// Mutable view of the frame bytes — the TX netfilter hook rewrites these
    /// in place for both buffer kinds.
    fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            TxFrame::Owned(v) => v.as_mut_slice(),
            TxFrame::Dma(f) => f.payload_mut(),
        }
    }
}

/// Where the TCP header of the IPv6 packet in `frame` is.
#[inline]
pub(super) fn tcp_header6(frame: &[u8]) -> Option<usize> {
    let eth = crate::pkt::ETH_HDR_LEN;
    if *frame.get(eth + 6)? == IP_PROTO_TCP {
        return Some(eth + crate::pkt_ipv6::IPV6_HDR_LEN);
    }
    let (_, at, _) = crate::ipv6::exthdrs::skip(&frame[eth..])?;
    Some(eth + at)
}

/// The sequence number of a TCP segment frame and where its payload lies:
/// `(seq, payload offset, payload length)`.
pub(super) fn segment_span(frame: &[u8], v6: bool) -> Option<(u32, usize, usize)> {
    let eth = crate::pkt::ETH_HDR_LEN;
    let (tcp, end) = if v6 {
        let plen = usize::from(u16::from_be_bytes([
            *frame.get(eth + 4)?,
            *frame.get(eth + 5)?,
        ]));
        (tcp_header6(frame)?, eth + 40 + plen)
    } else {
        let ihl = usize::from(*frame.get(eth)? & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([
            *frame.get(eth + 2)?,
            *frame.get(eth + 3)?,
        ]));
        (eth + ihl, eth + total)
    };
    let seq = u32::from_be_bytes(frame.get(tcp + 4..tcp + 8)?.try_into().ok()?);
    let doff = usize::from(*frame.get(tcp + 12)? >> 4) * 4;
    let off = tcp + doff;
    let end = end.min(frame.len());
    (off <= end).then_some((seq, off, end - off))
}

/// What [`emit_tcb_frame_on`] is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sending {
    /// A segment without data, or data without the TSQ charge.
    Plain,
    /// Data with the TSQ charge.
    Charged,
    /// Data that was sent before (`__tcp_retransmit_skb`).
    Again,
}

fn emit_tcb_frame(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    dev: &iface::NetIfaceSnapshot,
    frame: TxFrame,
    meta: crate::TxMeta,
) {
    let _ = emit_tcb_frame_on(arc, dev, frame, meta, None, Sending::Plain);
}

/// What the neighbour does with `frame` once it has an address, or none.
///
/// Out of line, as [`nexthop6`] is: a device is copied into it, which would be on the
/// stack while the neighbour is asked for, and everything that this sends.
#[inline(never)]
fn send_when_resolved(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    dev: &iface::NetIfaceSnapshot,
    frame: TxFrame,
    meta: crate::TxMeta,
    info: crate::iface::TxSkbInfo,
    tstamp: Option<crate::sock_tstamp::TxReq>,
) -> crate::arp_cache::NeighCont {
    let mut v = match frame {
        TxFrame::Owned(v) => v,
        // A DMA pool buffer must not sit on a neighbour queue: the queue
        // holds a copy and the buffer goes back to its pool.
        TxFrame::Dma(f) => {
            let v = f.payload().to_vec();
            dev.tx_return(f);
            v
        }
    };
    let tcb = arc.clone();
    let dev = dev.clone();
    Box::new(move |mac| match mac {
        Some(mac) => {
            {
                let mut t = tcb.lock();
                if t.remote_mac == [0u8; 6] {
                    t.remote_mac = mac;
                }
            }
            v[..6].copy_from_slice(&mac);
            let _ = crate::sock_tstamp::xmit_tstamped(&dev, &v, meta, info, tstamp.as_ref());
        }
        None => neigh_failed(&tcb, &v),
    })
}

/// Emit one frame and report what the device did with it.
///
/// With `queued` the frame is offered to that transmit queue through the
/// driver's backpressure contract and may come back [`TxRefusal::Busy`]:
/// nothing was transmitted and the caller must not account it as sent, nor is it
/// in the counters of `/proc/net/snmp`: those are the caller's then.
/// [`Sending::Charged`] attaches the connection's TSQ charge to an owned frame.
/// Without `queued` the interface's ordinary hook is used: the driver takes
/// the frame while it has descriptors and otherwise drops it, reported as
/// [`TxRefusal::Dropped`]. A frame a netfilter rule discarded, the
/// neighbour layer queued or a device without a link lost counts as taken.
fn emit_tcb_frame_on(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    dev: &iface::NetIfaceSnapshot,
    mut frame: TxFrame,
    meta: crate::TxMeta,
    queued: Option<(&dyn crate::txq::TxBackpressure, &TxBinding)>,
    sending: Sending,
) -> Result<(), TxRefusal> {
    let charge = sending == Sending::Charged;
    let iface_name = dev.name.as_str();
    let (net_ns_id, is_ipv6, mut info, tstamp, unheard, now_ns, looks_at_neighbour) = {
        let mut tcb = arc.lock();
        // `tcp_clock_cache`, for what is stamped with it.
        let now_ns = match charge || tcb.tstamp.is_some() {
            true => narf_scheduler::narf_time::monotonic_ns(),
            false => 0,
        };
        if queued.is_none() {
            let again = sending == Sending::Again;
            snmp::sending(&tcb, frame.bytes(), meta.tso_mss, again);
            let len = segment_span(frame.bytes(), tcb.is_ipv6).map_or(0, |(_, _, len)| len);
            super::traffic::sent(&mut tcb, len, meta.tso_mss, again);
        }
        // The `SO_TIMESTAMPING` request of the key this segment holds.
        let tstamp = if tcb.tstamp.is_some() {
            let v6 = tcb.is_ipv6;
            let edt = tcb.wstamp_ns.max(now_ns);
            segment_span(frame.bytes(), v6).and_then(|(seq, off, len)| {
                let payload = &frame.bytes()[off..off + len];
                super::tstamp::segment_tstamp(&mut tcb, seq, payload, edt)
            })
        } else {
            None
        };
        (
            tcb.net_ns_id,
            tcb.is_ipv6,
            // `skb->priority = sk->sk_priority` (`__ip_queue_xmit`), and
            // `skb_set_hash_from_sk`.
            tcb_skb_info(&tcb),
            tstamp,
            tcb.unheard.then_some((tcb.id, tcb.refused, tcb.on_syn)),
            now_ns,
            super::neigh::is_due(&tcb),
        )
    };
    // A frame that is not transmitted gives its pool buffer back to the pool
    // it came from (`NetIfaceSnapshot::tx_return`); dropped, the buffer was
    // freed and the queue's zero-copy pool shrank for good.
    let discard = |frame: TxFrame| {
        if let TxFrame::Dma(f) = frame {
            dev.tx_return(f);
        }
    };
    if frame.len() < crate::pkt::ETH_HDR_LEN {
        discard(frame);
        return Ok(());
    }
    if let Some((id, refused, on_syn)) = unheard {
        let packet = &frame.bytes()[crate::pkt::ETH_HDR_LEN..];
        if crate::netfilter::loopback_passes(net_ns_id, packet) {
            match on_syn {
                Some(arrived) => arrived(id),
                None => super::within_host::answer_lost(net_ns_id, refused, true),
            }
        }
        discard(frame);
        return Ok(());
    }
    let accepted = if is_ipv6 {
        let packet = &frame.bytes()[crate::pkt::ETH_HDR_LEN..];
        let out = &crate::netfilter::HOOKS_OUT;
        // IPsec output for IPv6 (IPv4's is in `nf_tx_filter_in`).
        crate::netfilter::ipv6_passes(net_ns_id, out, "", iface_name, packet)
            && !(crate::xfrm::active()
                && crate::xfrm::output::local_out(net_ns_id, packet, dev.mtu)
                    == crate::xfrm::output::Out::Consumed)
    } else {
        crate::tcp_stack::nf_tx_filter_csum_in(
            net_ns_id,
            iface_name,
            &mut frame.bytes_mut()[crate::pkt::ETH_HDR_LEN..],
            meta.csum_l4.is_some(),
        ) == crate::netfilter::Verdict::Accept
    };
    if !accepted {
        discard(frame);
        return Ok(());
    }
    if looks_at_neighbour {
        if let Some(mac) = super::neigh::output(arc, dev) {
            frame.bytes_mut()[..6].copy_from_slice(&mac);
        }
    }
    // `ip_finish_output2` → `neigh_output`: an unresolved next hop queues the
    // frame on the neighbour instead of waiting for it.
    let unresolved = {
        let tcb = arc.lock();
        (tcb.remote_mac == [0u8; 6]).then_some((
            tcb.nexthop,
            tcb.is_ipv6
                .then(|| (tcb.local_addr6, routed_to(&tcb), tcb.oif, flow6(&tcb))),
        ))
    };
    if let Some((nexthop, flow6)) = unresolved {
        let len = frame.len();
        let source = crate::pkt::source_of(frame.bytes());
        let cont = send_when_resolved(arc, dev, frame, meta, info, tstamp);
        match flow6 {
            None => {
                let packet = (len, cont);
                crate::tcp_stack::neigh_output_for(net_ns_id, iface_name, nexthop, source, packet);
            }
            // It comes back to this host, which takes no connection for an address that
            // it shares (`tcp_v6_conn_request`).
            Some((_, remote, ..))
                if crate::ipv6::anycast::is_for(net_ns_id, iface_name, &remote) => {}
            Some((local, remote, oif, flow)) => {
                let nexthop = nexthop6(net_ns_id, iface_name, &remote, oif, &flow);
                crate::ipv6_stack::neigh_output6(net_ns_id, iface_name, local, nexthop, len, cont);
            }
        }
        return Ok(());
    }
    // `netif_xmit_frozen_or_stopped`: a stopped queue is not offered the
    // frame; the connection waits for its wake.
    if queued.is_some_and(|(_, bind)| bind.account.queue().xmit_stopped()) {
        discard(frame);
        return Err(TxRefusal::Busy);
    }
    // A segment with a timestamp request leaves as an owned frame carrying
    // it (`skb_shinfo(skb)->tx_flags`), whatever buffer it was built in.
    let frame = match (frame, tstamp) {
        (TxFrame::Dma(mut f), Some(req)) => {
            crate::sock_tstamp::attach_tstamp(dev, &mut f, &req);
            TxFrame::Dma(f)
        }
        (TxFrame::Owned(v), Some(req)) => match crate::sock_tstamp::tstamp_frame(dev, &v, &req) {
            Some(f) => TxFrame::Dma(f),
            None => TxFrame::Owned(v),
        },
        (frame, None) => frame,
    };
    // EDT pacing (`tcp_write_xmit` -> `tcp_set_skb_tstamp`): a new
    // data segment on the queued path is stamped from the pacing
    // rate; `fq` honours the stamp, other qdiscs ignore it as in
    // Linux. ACKs, SYNs and retransmissions (`charge` false) are
    // stamped due-now, so they are never paced. A busy refusal
    // rolls the stamp back: the segment was not sent.
    let mut wstamp_before = None;
    if charge && queued.is_some() {
        let mut tcb = arc.lock();
        let rate = rate::pacing_rate(&tcb);
        tcb.pacing_rate = rate;
        wstamp_before = Some(tcb.wstamp_ns);
        info.edt_ns = crate::txq::edt_stamp(&mut tcb.wstamp_ns, now_ns, frame.len() as u32, rate);
    }
    let result = match (frame, queued) {
        (TxFrame::Dma(mut f), Some((driver, bind))) => {
            if charge {
                f.set_tx_charge(bind.account.charge(f.len()));
            }
            dev.try_xmit_frame(driver, bind.queue, f, meta, info)
        }
        (TxFrame::Owned(v), Some((driver, bind))) => {
            // A frame the driver copies occupies the device queue just as
            // an owned one does. Uncharged, a connection whose pool was
            // empty escaped the per-connection limit altogether.
            if dev.zero_copy_tx() {
                // Built in a `Vec` although the device has a zero-copy
                // pool: the pool had no buffer.
                let empties = crate::txq::stats::POOL_EMPTY.fetch_add(1, Ordering::Relaxed) + 1;
                if crate::txq::report_allowed() {
                    narf_console::klog!(
                        "[tcp] {}: transmit pool empty, {} byte frame copied (pool_empty={})",
                        dev.name,
                        v.len(),
                        empties
                    );
                }
            }
            let charge = charge.then(|| bind.account.charge(v.len() as u32));
            dev.try_xmit_copy(driver, bind.queue, &v, meta, charge, info)
        }
        (TxFrame::Owned(v), None) => dev
            .xmit_meta_info(&v, meta, info)
            .map_err(|()| TxRefusal::Dropped),
        (TxFrame::Dma(f), None) => dev
            .xmit_frame_info(f, meta, info)
            .map_err(|()| TxRefusal::Dropped),
    };
    match result {
        Err(TxRefusal::Busy) => {
            if let Some(wstamp) = wstamp_before {
                arc.lock().wstamp_ns = wstamp;
            }
        }
        // `__tcp_transmit_skb`: `if (err > 0) tcp_enter_cwr(sk)`, whatever
        // the segment was. A handshake has no window to reduce.
        Err(TxRefusal::Dropped) => {
            let mut t = arc.lock();
            if !matches!(
                t.state,
                TcpState::SynSent | TcpState::SynReceived | TcpState::TimeWait | TcpState::Closed
            ) {
                recovery::enter_cwr(&mut t);
            }
            drop(t);
            // A device that is down or has no carrier has `noop_qdisc`, whose
            // answer is `NET_XMIT_CN`: lost, but sent as far as the sender is
            // concerned (`net_xmit_eval`). It retransmits with back-off, for
            // as long as `tcp_retries2` allows.
            let running = iface::lookup_uid(dev.uid).is_some_and(|dev| {
                dev.net_ns_id == net_ns_id && dev.link_up && (dev.carrier || !dev.carrier_known)
            });
            if !running {
                return Ok(());
            }
        }
        Ok(()) => {}
    }
    result
}

/// The segments from port `sport` to port `dport`, of a connection bound to
/// `src` (`tcp_v6_connect`, `inet6_csk_route_socket`). `by.tos` is IPV6_TCLASS as
/// it was at connect(2), and `hash` the transmit hash of the connection.
fn segments6(
    by: crate::route::RouteBy,
    src: [u8; 16],
    sport: u16,
    dport: u16,
    hash: u32,
) -> crate::ipv6::route::Flow6<'static> {
    crate::ipv6::route::Flow6 {
        by,
        src,
        proto: crate::pkt::IP_PROTO_TCP,
        sport,
        dport,
        mp_hash: txhash::path(hash),
        ..Default::default()
    }
}

pub(super) fn flow6(t: &Tcb) -> crate::ipv6::route::Flow6<'static> {
    let (local, peer) = (t.local_port, t.remote_port);
    crate::ipv6::route::Flow6 {
        prefs: t.srcprefs6,
        ..segments6(t.route_by, t.route_src6, local, peer, t.txhash.hash)
    }
}

/// `inet6_csk_route_req`, `inet6_csk_route_socket`: the device and the next hop
/// on it that `flow` takes to `remote`. Every lookup for one connection gives
/// the same, so that both are of one route. With `oif` (`sk_bound_dev_if`) only
/// the routes out of that device count, and unlike IPv4 a peer without one is
/// not taken to be on its link.
fn route6(
    net_ns_id: u64,
    remote: &[u8; 16],
    oif: u32,
    flow: &crate::ipv6::route::Flow6<'_>,
) -> Result<(iface::NetIfaceSnapshot, [u8; 16]), i32> {
    use crate::ipv6::route::{find_in, find_on_in, NextHop};
    let unreachable = errno::ENETUNREACH as i32;
    let lost = || crate::ipv6::mib::no_route(net_ns_id);
    let found = match oif {
        0 => find_in(net_ns_id, remote, None, flow),
        oif => {
            let bound = iface::by_index_in(net_ns_id, oif).ok_or(unreachable)?;
            find_on_in(net_ns_id, remote, &bound.name, flow)
        }
    };
    let found = found.map_err(|why| {
        if why.is_none() {
            lost();
        }
        crate::route::no_route_errno(why)
    });
    let (device, nexthop) = match found? {
        NextHop::Direct(device) => (device, *remote),
        NextHop::Gateway { iface, gateway } => (iface, gateway),
        NextHop::Unreachable => {
            lost();
            return Err(unreachable);
        }
    };
    let mut device = iface::lookup_in(net_ns_id, &device).ok_or(unreachable)?;
    // `dst_mtu`: that of IPv6 on the device may be smaller.
    device.mtu = crate::ipv6::conf::mtu(&device);
    Ok((device, nexthop))
}

/// The neighbour that packets for `remote` go to on `device`; the rest as in
/// [`route6`].
#[inline(never)]
pub(super) fn nexthop6(
    net_ns_id: u64,
    device: &str,
    remote: &[u8; 16],
    oif: u32,
    flow: &crate::ipv6::route::Flow6<'_>,
) -> [u8; 16] {
    match route6(net_ns_id, remote, oif, flow) {
        Ok((found, nexthop)) if found.name == device => nexthop,
        _ => *remote,
    }
}

/// `arp_error_report` → `ipv4_link_failure`, `ndisc_error_report` →
/// `ip6_link_failure`: a segment whose next hop could not be resolved comes
/// back to its socket as an ICMP host, or ICMPv6 address, unreachable
/// (`tcp_v4_err`, `tcp_v6_err`): fatal in SYN-SENT (connect fails with
/// EHOSTUNREACH), a soft error once established. The error for a packet to the node of a
/// routing header names that, and so finds no socket.
fn neigh_failed(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, frame: &[u8]) {
    let (v6, unknown) = {
        let t = arc.lock();
        (t.is_ipv6, ext_headers::lead_elsewhere(&t))
    };
    if unknown {
        return;
    }
    let Some((seq, ..)) = segment_span(frame, v6) else {
        return;
    };
    if let Some(id) = super::icmp_error::opening(arc, seq) {
        let net_ns_id = arc.lock().net_ns_id;
        super::icmp_error::next_hop_failed(net_ns_id, id, &frame[ETH_HDR_LEN..]);
    }
    apply_icmp_error(arc, errno::EHOSTUNREACH as i32, seq, true);
}

// ── per-connection timer (timer_list) ─────────────────────────────

/// A connection's wheel timer (Linux `sk_reset_timer` / `sk_stop_timer`
/// discipline). While the timer is pending it owns one strong reference to
/// the TCB's `TcbArc` (`sock_hold`), taken when it goes from idle to pending
/// and given back when it fires (the handler consumes it) or is deleted.
/// So a TCB is never freed while its timer is queued, and a TCB freed by
/// the handler's own reference drop frees the timer only after the wheel
/// let go of it (the callback gets a pointer, not a borrow).
///
/// Deadlines live in the TCB (`retx_deadline_cycles` and friends); every
/// write that sets one calls [`Tcb::tcp_timer_reduce`], which pulls the timer
/// in to the earliest deadline (`timer_reduce`). A deadline that moved later
/// or was cleared leaves the timer early: the handler then finds nothing due
/// and re-arms for the real earliest one, as Linux's `tcp_write_timer`
/// does with `icsk_timeout`.
#[repr(C)]
struct TcpTimer {
    timer: narf_scheduler::narf_time::timer::TimerList,
    /// `TcbArc::as_ptr` of the owning TCB; null until it is published.
    owner: core::sync::atomic::AtomicPtr<IrqSafeSpinLock<Tcb>>,
    /// `compressed_ack_timer`, which has a reference of its own.
    sacks: comp_sack::Timer,
}

/// Owning handle to a [`TcpTimer`]. Not a `Box`: the wheel updates the
/// timer while the TCB is borrowed mutably, so the timer lives outside the
/// TCB's memory.
#[derive(Copy, Clone)]
struct TcpTimerHandle(core::ptr::NonNull<TcpTimer>);

// SAFETY: `TcpTimer` is atomics plus timers and a work, which are Send + Sync.
unsafe impl Send for TcpTimerHandle {}
// SAFETY: as above.
unsafe impl Sync for TcpTimerHandle {}

impl TcpTimerHandle {
    fn new() -> Self {
        // Shared: the wheel links it with the timers of every protection
        // domain.
        let b = with_shared_alloc(|| {
            Box::new(TcpTimer {
                timer: narf_scheduler::narf_time::timer::TimerList::new(tcp_timer_fn, 0),
                owner: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
                sacks: comp_sack::Timer::new(),
            })
        });
        Self(core::ptr::NonNull::from(Box::leak(b)))
    }

    fn get(&self) -> &TcpTimer {
        // SAFETY: allocated in `new`, freed only by `Tcb`'s drop, which runs
        // once the timer is neither pending nor referenced by a handler.
        unsafe { self.0.as_ref() }
    }

    fn set_owner(&self, owner: *const IrqSafeSpinLock<Tcb>) {
        self.get().owner.store(owner as *mut _, Ordering::Release);
        self.get().sacks.set_owner(owner);
    }

    /// `sk_reset_timer` with reduce semantics: pending no later than jiffy
    /// `expires`. Takes the pending reference on idle → pending.
    fn reduce(&self, expires: u64) {
        let tt = self.get();
        let owner = tt.owner.load(Ordering::Acquire);
        if owner.is_null() {
            return;
        }
        // SAFETY: `tt` lives until the TCB drops, which a pending timer's
        // reference prevents; it never moves.
        // 0: this call armed it (-1, refused after shutdown, takes nothing).
        if unsafe { narf_scheduler::narf_time::timer::mod_timer_checked(&tt.timer, expires, true) }
            == 0
        {
            // SAFETY: the caller holds a reference to the TCB (it has the
            // TCB locked), so the count is non-zero.
            unsafe { TcbArc::increment_strong_count(owner) };
        }
    }

    /// `sk_reset_timer`: pending at jiffy `expires`.
    fn reset(&self, expires: u64) {
        let tt = self.get();
        let owner = tt.owner.load(Ordering::Acquire);
        if owner.is_null() {
            return;
        }
        // SAFETY: as in `reduce`.
        if unsafe { narf_scheduler::narf_time::timer::mod_timer_checked(&tt.timer, expires, false) }
            == 0
        {
            // SAFETY: as in `reduce`.
            unsafe { TcbArc::increment_strong_count(owner) };
        }
    }

    /// `sk_stop_timer` + `timer_shutdown`: dequeue, return the pending
    /// reference, and refuse any later arm. Does not wait for a running
    /// handler (which may be the caller).
    fn shutdown(&self) {
        let tt = self.get();
        let owner = tt.owner.load(Ordering::Acquire);
        if narf_scheduler::narf_time::timer::timer_shutdown(&tt.timer) && !owner.is_null() {
            // SAFETY: the dequeued timer's reference; the caller holds its
            // own, so this is never the last one.
            unsafe { TcbArc::decrement_strong_count(owner) };
        }
        tt.sacks.stop();
    }
}

impl Drop for Tcb {
    fn drop(&mut self) {
        // The timer is not pending (that would hold a reference) and a
        // handler that dropped the last reference no longer uses it.
        // SAFETY: allocated by `TcpTimerHandle::new`; this is its owner.
        drop(unsafe { Box::from_raw(self.timer.0.as_ptr()) });
    }
}

/// Jiffy by which cycle deadline `c` has passed (rounded up, so the timer
/// never fires before the deadline its handler checks).
fn deadline_jiffy(c: u64) -> u64 {
    let ns = narf_scheduler::narf_time::deadline_cycles_to_ns(c);
    narf_scheduler::narf_time::timer::ns_to_jiffies(ns)
}

impl Tcb {
    /// Earliest timer deadline (cycles), mirroring what the handler
    /// ([`tick_retransmit`]) acts on.
    fn next_timer_cycles(&self) -> Option<u64> {
        let mut next = u64::MAX;
        let mut at = |c: u64| {
            if c != 0 {
                next = next.min(c);
            }
        };
        if !self.retx_queue.is_empty() {
            at(self.retx_deadline_cycles);
        }
        at(self.delayed_ack_deadline_cycles);
        at(self.persist_deadline_cycles);
        at(self.mem_wait_deadline_cycles);
        at(self.fin_wait2_deadline_cycles);
        if self.tx_wait_since_cycles != 0 {
            at(self
                .tx_wait_since_cycles
                .saturating_add(narf_scheduler::narf_time::ns_to_cycles(TX_WAIT_PROBE_NS)));
        }
        at(self.keepalive_deadline_cycles);
        (next != u64::MAX).then_some(next)
    }

    /// Pull the connection timer in to the earliest deadline. Called after
    /// every write that sets a deadline.
    pub(crate) fn tcp_timer_reduce(&mut self) {
        if let Some(c) = self.next_timer_cycles() {
            self.timer.reduce(deadline_jiffy(c));
        }
    }

    /// The timer of the ACKs that [`comp_sack`] holds back.
    pub(super) fn sack_timer(&self) -> &comp_sack::Timer {
        &self.timer.get().sacks
    }

    /// Whether the connection timer is queued (tests).
    #[doc(hidden)]
    pub fn __timer_pending(&self) -> bool {
        self.timer.get().timer.is_pending()
    }

    /// Jiffy the connection timer is queued for (tests).
    #[doc(hidden)]
    pub fn __timer_expires(&self) -> u64 {
        self.timer.get().timer.expires()
    }
}

/// The connection timer's callback (`tcp_write_timer` and friends): take
/// back the pending reference, run every due timer, re-arm for the next.
fn tcp_timer_fn(r: narf_scheduler::narf_time::timer::TimerRef) {
    // SAFETY: only `TcpTimer`s use this callback; `timer` is the first field
    // of the repr(C) struct.
    let tt = unsafe { &*(r.as_ptr() as *const TcpTimer) };
    let owner = tt.owner.load(Ordering::Acquire);
    if owner.is_null() {
        return;
    }
    // SAFETY: the pending timer owned this reference (taken on arm).
    let arc = unsafe { TcbArc::from_raw(owner) };
    tick_retransmit(&arc);
    {
        let t = arc.lock();
        if let Some(c) = t.next_timer_cycles() {
            let now = narf_scheduler::narf_time::timer::jiffies();
            t.timer.reset(deadline_jiffy(c).max(now + 1));
        }
    }
    // May free the TCB and with it `tt`; nothing touches `tt` after this.
    drop(arc);
}

impl core::fmt::Debug for Tcb {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tcb")
            .field("id", &self.id)
            .field("state", &self.state)
            .field("snd_una", &self.snd_una)
            .field("snd_nxt", &self.snd_nxt)
            .field("rcv_nxt", &self.rcv_nxt)
            .field("snd_wnd", &self.snd_wnd)
            .field("rcv_wnd", &self.rcv_wnd)
            .field("cong.cwnd", &self.cong.cwnd)
            .field("cong.ssthresh", &self.cong.ssthresh)
            .finish_non_exhaustive()
    }
}

impl Tcb {
    #[inline(never)]
    pub fn new_active(
        id: u32,
        local_addr: [u8; 4],
        local_port: u16,
        remote_addr: [u8; 4],
        remote_port: u16,
        remote_mac: [u8; 6],
        iss: u32,
    ) -> Self {
        Self {
            timer: TcpTimerHandle::new(),
            id,
            net_ns_id: 0,
            ctl: Namespace::Initial,
            dst: Default::default(),
            usage: Default::default(),
            traffic: Default::default(),
            txhash: Default::default(),
            delivery: Default::default(),
            mtup: Default::default(),
            removed: false,
            is_ipv6: false,
            v4_mapped: false,
            v6only: false,
            local_addr,
            local_port,
            remote_addr,
            local_addr6: [0; 16],
            remote_addr6: [0; 16],
            route_src6: [0; 16],
            srcprefs6: 0,
            ext_headers: ExtHeaders::default(),
            remote_port,
            remote_mac,
            nexthop: remote_addr.into(),
            neigh: Default::default(),
            way: Default::default(),
            oif: 0,
            priority: 0,
            route_by: crate::route::RouteBy::default(),
            label6: ConnLabel::new(SocketLabel::default()),
            ip: IpFields::default(),
            packets: Packets::default(),
            ip_id: AtomicU16::new(crate::ip_output::get_random_u16()),
            rcv_tos: 0,
            incoming_cpu: -1,
            port_sharing: PortSharing::default(),
            port_bound: false,
            max_pacing_rate: u64::MAX,
            pacing_rate: u64::MAX,
            wstamp_ns: 0,
            state: TcpState::Closed,
            snd_una: iss,
            snd_nxt: iss,
            snd_wnd: 0,
            iss,
            rcv_nxt: 0,
            rcv_wnd: DEFAULT_RCV_BUF as u32,
            irs: 0,
            snd_wl1: 0,
            snd_wl2: 0,
            send_buf: SendBuf::new(DEFAULT_SND_BUF, iss.wrapping_add(1)),
            recv_buf: RecvBuf::new(DEFAULT_RCV_BUF),
            mem: SkMem::new(&crate::sk_mem::TCP_MEM, 0, SockMemcg::default()),
            mem_wait_deadline_cycles: 0,
            ack_no_memory: false,
            orphan_mark: None,
            rcv_space: super::autotune::RcvSpace::default(),
            sndbuf_locked: false,
            tx_bind: None,
            xmit_owner: false,
            xmit_again: None,
            tx_wait_since_cycles: 0,
            tx_refused_in_row: 0,
            path_mtu: None,
            path_mtu_seen: 0,
            ignores_path_mtu: false,
            tx_wait_start_cycles: 0,
            rtt: RttEstimator::new(),
            retx_queue: TcbQueue::new(),
            retx_deadline_cycles: 0,
            rto_count: 0,
            loss: LossState::new(iss),
            total_retrans: 0,
            cong: CcState::default(),
            cc: default_cc(),
            flightsize: 0,
            scoreboard: SenderScoreboard::new(),
            rack: super::rack::Rack::new(),
            sack_book: SackBook::with_capacity(),
            opts: OptionsState::new(),
            delayed_ack_deadline_cycles: 0,
            rcv_wup: 0,
            rcv_adv: 0,
            rcv_mwnd_seq: None,
            rcv_ssthresh: u32::MAX,
            window_clamp: 0,
            rcv_mss_seen: 0,
            max_window: 0,
            bytes_acked: 0,
            last_oow_ack_cycles: 0,
            syn_tsval: None,
            persist_deadline_cycles: 0,
            keepalive_enabled: false,
            keepalive_idle_ns: 0,
            keepalive_intvl_ns: 0,
            keepalive_cnt: 0,
            last_progress_cycles: 0,
            last_data_cycles: 0,
            keepalive_deadline_cycles: 0,
            nagle_enabled: true,
            cork_enabled: false,
            quickack_left: 0,
            ack_now: false,
            ack: delack::AckState::default(),
            sacks: comp_sack::State::default(),
            rcvlowat: 1,
            user_timeout_ns: 0,
            linger2_secs: 0,
            syn_retries: 0,
            notsent_lowat: 0,
            thin_linear_timeouts: false,
            defer_accept: 0,
            fin_wait2_deadline_cycles: 0,
            orphan: false,
            fin_sent: false,
            fin_seq: 0,
            fin_received: false,
            accept_queue: TcbQueue::new(),
            within_host: None,
            choice: None,
            backlog: 0,
            syn_queue_len: 0,
            syn_queue_young: 0,
            synflood_warned: false,
            synq_overflow_ns: 0,
            listen_stopped: false,
            parent_listener: None,
            in_syn_queue: false,
            syn_young: false,
            synack_acked: false,
            drop_cause: None,
            last_error: 0,
            sk_err: 0,
            sk_err_soft: 0,
            rcv_shutdown: false,
            send_shutdown: false,
            egress: None,
            unheard: false,
            refused: false,
            on_syn: None,
            tstamp: None,
            tls_tx: None,
            urg_send_seq: None,
            urgent: crate::urgent_state::UrgentState::new(),
            sigurg_pending: false,
        }
    }

    /// RCV.NXT is known: the first window, which a SYN or SYN-ACK of ours
    /// carries, starts there.
    pub(crate) fn first_window_advertised(&mut self) {
        window::first_offer(self);
    }

    pub fn new_listener(id: u32, local_addr: [u8; 4], local_port: u16, backlog: usize) -> Self {
        let mut t = Self::new_active(id, local_addr, local_port, [0; 4], 0, [0; 6], 0);
        t.state = TcpState::Listen;
        t.backlog = backlog;
        t
    }

    pub fn new_active6(
        id: u32,
        local_addr: [u8; 16],
        local_port: u16,
        remote_addr: [u8; 16],
        remote_port: u16,
        remote_mac: [u8; 6],
        iss: u32,
    ) -> Self {
        let mut t = Self::new_active(id, [0; 4], local_port, [0; 4], remote_port, remote_mac, iss);
        t.is_ipv6 = true;
        t.local_addr6 = local_addr;
        t.remote_addr6 = remote_addr;
        // IPv6 has a 40-byte base header (rather than IPv4's 20), so the
        // minimum-route MSS advertised before a more specific PMTU is known
        // is 1500 - 40 - 20 = 1440.
        t.opts.our_mss = 1440;
        t
    }

    pub fn new_listener6(id: u32, local_addr: [u8; 16], local_port: u16, backlog: usize) -> Self {
        let mut t = Self::new_active6(id, local_addr, local_port, [0; 16], 0, [0; 6], 0);
        t.state = TcpState::Listen;
        t.backlog = backlog;
        t.v6only = true;
        t
    }

    /// `sk->sk_family == AF_INET6`.
    pub fn is_inet6(&self) -> bool {
        self.is_ipv6 || self.v4_mapped
    }

    /// The local and the peer's address of an AF_INET6 socket
    /// (`sk_v6_rcv_saddr`, `sk_v6_daddr`).
    fn names6(&self) -> ([u8; 16], [u8; 16]) {
        if self.is_ipv6 {
            return (self.local_addr6, self.remote_addr6);
        }
        let mapped = |addr: [u8; 4]| core::net::Ipv4Addr::from(addr).to_ipv6_mapped().octets();
        let remote = match self.state {
            TcpState::Listen => [0; 16],
            _ => mapped(self.remote_addr),
        };
        (mapped(self.local_addr), remote)
    }

    /// The address on which this takes IPv4 connections if it is a listener
    /// (`sk_rcv_saddr`), `None` for one that takes none (`ipv6_only_sock`).
    fn listens4(&self) -> Option<[u8; 4]> {
        if !self.is_ipv6 {
            return Some(self.local_addr);
        }
        (self.local_addr6 == [0; 16] && !self.v6only).then_some([0; 4])
    }

    /// `sk_acceptq_is_full` for a listener.
    fn acceptq_is_full(&self) -> bool {
        backlog::at(self).established > self.backlog
    }

    /// Take a child's place in its listener's SYN queue, once: whether it is
    /// a young one, `None` when it has none.
    fn take_syn_charge(&mut self) -> Option<bool> {
        let young = core::mem::take(&mut self.syn_young);
        core::mem::take(&mut self.in_syn_queue).then_some(young)
    }

    /// `reqsk_queue_removed` for a listener, with what
    /// [`Self::take_syn_charge`] took from the child.
    fn uncharge_syn(&mut self, young: bool) {
        self.syn_queue_len = self.syn_queue_len.saturating_sub(1);
        self.syn_queue_young = self.syn_queue_young.saturating_sub(usize::from(young));
    }

    /// The connection or listener that `make` returns, in network namespace `net_ns_id`
    /// and on the heap.
    pub(super) fn boxed(net_ns_id: u64, make: impl FnOnce() -> Self) -> Box<Self> {
        /// A connection has some kilobytes, which are on the stack in this frame alone: a
        /// SYN is taken, and answered, deep in the receive path.
        #[inline(never)]
        fn on_heap(make: impl FnOnce() -> Tcb) -> Box<Tcb> {
            Box::new(make())
        }
        let mut tcb = on_heap(make);
        tcb.net_ns_id = net_ns_id;
        tcb.ctl = narf_lib::sysctl::tcp::of(net_ns_id);
        tcb.mem.set_net_ns(net_ns_id);
        tcb.way = way::Cookie::now(net_ns_id, tcb.is_ipv6);
        tunables::init_sock(&mut tcb);
        super::pmtu::look(&mut tcb);
        tcb
    }

    /// `self` behind its lock, whose class is that of the caller's line. This moves it by way
    /// of the stack, in a frame of its own as [`Self::boxed`] does, into the arena
    /// allocation.
    #[inline(never)]
    #[track_caller]
    fn share(self: Box<Self>) -> TcbArc<IrqSafeSpinLock<Self>> {
        TcbArc::new(IrqSafeSpinLock::new(*self))
    }

    /// Effective send window from RFC 9293 §3.10.7.4 — min of the peer's
    /// advertised window and of what the segments make that our congestion
    /// window has room for besides those in flight (`tcp_cwnd_test`). SACKed
    /// segments take no room in it (`tcp_packets_in_flight`). It goes out in
    /// pieces of half the congestion window at most ([`rate::next_cut`]).
    pub fn usable_send_window(&self) -> u32 {
        let room = self.cong.cwnd.saturating_sub(recovery::in_flight(self));
        let bytes = room.saturating_mul(send_mss(self));
        recovery::receiver_room(self, self.snd_nxt).min(bytes)
    }

    /// The socket is in TCP_CLOSE. One whose connection is in TIME-WAIT is too:
    /// [`super::tw`] has the rest of that, and the socket what is left to read.
    pub(super) fn is_over(&self) -> bool {
        matches!(self.state, TcpState::Closed | TcpState::TimeWait)
    }

    /// `true` once we transition into a state where the user
    /// can read inbound data.
    pub fn user_can_read(&self) -> bool {
        // Exactly when `recv_errno` would not return EAGAIN (Linux
        // `tcp_poll`: EPOLLIN on data, RCV_SHUTDOWN, or a pending error).
        self.recv_buf.has_data()
            || self.fin_received
            || self.rcv_shutdown
            || self.sk_err != 0
            || matches!(
                self.state,
                TcpState::CloseWait | TcpState::Closed | TcpState::TimeWait
            )
            || self.drop_cause.is_some()
    }

    /// `true` when `send_errno` would complete immediately instead of
    /// returning `EAGAIN`: there is queue space, or a terminal condition is
    /// ready to report to the caller.
    pub fn user_can_write(&self) -> bool {
        match self.state {
            TcpState::Established | TcpState::CloseWait => {
                self.sk_err != 0
                    || self.fin_sent
                    || (self.mem_wait_deadline_cycles == 0
                        && self.send_buf.len() < self.send_buf.limit
                        && self.send_buf.unsent_len() < tunables::notsent_lowat(self) as usize)
            }
            TcpState::SynSent | TcpState::SynReceived => self.sk_err != 0,
            // Every other state makes send_errno return EPIPE immediately.
            _ => true,
        }
    }
}

// ── TCB table ───────────────────────────────────────────────────────

/// Number of by-id TCB-table shards (power of two). The by-id table is the
/// authoritative registry (lifecycle, timer sweep, /proc, and the syscall
/// `send`/`recv`/`readable` handle-resolution path). Under an 8-worker
/// server each worker resolves its own connections' ids via `lookup_tcb`
/// on EVERY read/write/poll — a single global lock there serialized all
/// workers (the 8-thread mt-echo wedge: a CPU spinning in
/// `run_lock_spin_hook`). Sharding by id (ids are sequential, so `id & MASK`
/// round-robins them) means distinct connections almost never share a shard
/// lock. Mirrors the already-sharded `CONN_INDEX`.
const TCB_SHARDS: usize = 32;

#[allow(clippy::type_complexity)]
type TcbShard = IrqSafeSpinLock<Option<TcbMap<u32, TcbArc<IrqSafeSpinLock<Tcb>>>>>;
static TCB_TABLE: [TcbShard; TCB_SHARDS] = [const { IrqSafeSpinLock::new(None) }; TCB_SHARDS];

#[inline]
fn tcb_shard(id: u32) -> usize {
    (id as usize) & (TCB_SHARDS - 1)
}

static NEXT_TCB_ID: AtomicU32 = AtomicU32::new(1);

// ── Fast TCB lookup indexes (off the global by-id TCB_TABLE lock) ────
//
// `handle_segment` (the RX hot path) and the accept-enqueue path must
// find a TCB by its 4-tuple / listen (addr,port) WITHOUT holding
// `TCB_TABLE` across an O(N) `values().find()` scan. That scan locked
// every TCB while the BSP RX forwarder held the one global lock —
// serializing it against every AP worker's by-id `send`/`recv` lookup
// (which also takes `TCB_TABLE`). These indexes give O(1) lookups: the
// connected index is sharded so RX dispatch for different connections
// never shares a lock, and the by-id `TCB_TABLE` is no longer on the
// per-segment path at all (it stays the authoritative registry for
// lifecycle, the timer sweep, and syscall handle resolution).
//
// Maintained centrally by `install_tcb`/`remove_tcb`, keyed off
// immutable TCB fields (a TCB's 4-tuple and LISTEN role never change
// after construction) and the device a connection is bound to, which only
// `set_bound_device` changes, so the indexes cannot drift from the by-id
// table.

/// Number of connected-index shards (power of two).
const CONN_SHARDS: usize = 32;

/// Connected-TCB key: (remote_ip, remote_port, local_ip, local_port),
/// IPs packed big-endian. Together with the device it is bound to it
/// uniquely identifies a non-LISTEN TCB.
type ConnKey = (u64, u32, u16, u32, u16);
type ConnKey6 = (u64, [u8; 16], u16, [u8; 16], u16);

/// Connected TCBs by 4-tuple and bound device (`Tcb::oif`, 0 for none). The
/// same 4-tuple on two devices is two connections (`inet_match` compares the
/// device).
type ConnMap<K> = TcbMap<(K, u32), TcbArc<IrqSafeSpinLock<Tcb>>>;

/// The connection that takes a segment for `key` that arrived on `dif`
/// (`inet_sk_bound_dev_eq`): one bound to no device, or to that one. 0 is an
/// arrival device the caller does not know, and matches any.
fn conn_map_get<K: Ord + Copy>(
    map: &ConnMap<K>,
    key: K,
    dif: u32,
) -> Option<TcbArc<IrqSafeSpinLock<Tcb>>> {
    map.get(&(key, 0))
        .or_else(|| match dif {
            0 => map
                .range((key, 1)..=(key, u32::MAX))
                .next()
                .map(|(_, arc)| arc),
            _ => map.get(&(key, dif)),
        })
        .cloned()
}

/// The device `arc` is filed under in `map`.
fn conn_map_device<K: Ord + Copy>(
    map: &ConnMap<K>,
    key: K,
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
) -> Option<u32> {
    map.range((key, 0)..=(key, u32::MAX))
        .find(|(_, entry)| TcbArc::ptr_eq(entry, arc))
        .map(|((_, oif), _)| *oif)
}

/// Take `arc` out of `map`, and no other connection.
fn conn_map_remove<K: Ord + Copy>(
    map: &mut ConnMap<K>,
    key: K,
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
) {
    if let Some(oif) = conn_map_device(map, key, arc) {
        map.remove(&(key, oif));
    }
}

/// File `arc` under the device `oif` instead. Where another connection has
/// that place already, that one goes on taking the segments.
fn conn_map_rebind<K: Ord + Copy>(
    map: &mut ConnMap<K>,
    key: K,
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    oif: u32,
) {
    if let Some(old) = conn_map_device(map, key, arc) {
        if let Some(entry) = map.remove(&(key, old)) {
            map.entry((key, oif)).or_insert(entry);
        }
    }
}

#[inline]
pub(super) fn conn_key(
    net_ns_id: u64,
    remote: [u8; 4],
    remote_port: u16,
    local: [u8; 4],
    local_port: u16,
) -> ConnKey {
    (
        net_ns_id,
        u32::from_be_bytes(remote),
        remote_port,
        u32::from_be_bytes(local),
        local_port,
    )
}

#[inline]
fn conn_shard(k: &ConnKey) -> usize {
    // FNV-1a over the tuple, masked to the shard count.
    let mut h: u32 = 0x811c_9dc5;
    let mut mix = |v: u32| {
        for b in v.to_le_bytes() {
            h = (h ^ b as u32).wrapping_mul(0x0100_0193);
        }
    };
    mix(k.0 as u32);
    mix((k.0 >> 32) as u32);
    mix(k.1);
    mix(k.2 as u32);
    mix(k.3);
    mix(k.4 as u32);
    (h as usize) & (CONN_SHARDS - 1)
}

static CONN_INDEX: [IrqSafeSpinLock<Option<ConnMap<ConnKey>>>; CONN_SHARDS] =
    [const { IrqSafeSpinLock::new(None) }; CONN_SHARDS];

static CONN_INDEX6: IrqSafeSpinLock<Option<ConnMap<ConnKey6>>> = IrqSafeSpinLock::new(None);

/// Listener index: (local_ip, local_port) → SO_REUSEPORT group. Far
/// lower frequency than the connected path (per-SYN, not per-segment),
/// so a single lock is fine.
#[allow(clippy::type_complexity)]
static LISTEN_INDEX: IrqSafeSpinLock<
    Option<TcbMap<(u64, u32, u16), TcbVec<TcbArc<IrqSafeSpinLock<Tcb>>>>>,
> = IrqSafeSpinLock::new(None);

#[allow(clippy::type_complexity)]
static LISTEN_INDEX6: IrqSafeSpinLock<
    Option<TcbMap<(u64, [u8; 16], u16), TcbVec<TcbArc<IrqSafeSpinLock<Tcb>>>>>,
> = IrqSafeSpinLock::new(None);

fn conn_index6_insert(key: ConnKey6, oif: u32, arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    CONN_INDEX6
        .lock()
        .get_or_insert_with(TcbMap::new)
        .insert((key, oif), arc.clone());
}

fn conn_index6_remove(key: ConnKey6, arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    if let Some(map) = CONN_INDEX6.lock().as_mut() {
        conn_map_remove(map, key, arc);
    }
}

/// [`conn_index6_on`] for an arrival device that is not known.
fn conn_index6_lookup(key: ConnKey6) -> Option<TcbArc<IrqSafeSpinLock<Tcb>>> {
    conn_index6_on(key, 0)
}

/// See [`conn_map_get`].
pub(super) fn conn_index6_on(key: ConnKey6, dif: u32) -> Option<TcbArc<IrqSafeSpinLock<Tcb>>> {
    CONN_INDEX6
        .lock()
        .as_ref()
        .and_then(|map| conn_map_get(map, key, dif))
}

fn listen_index6_insert(
    net_ns_id: u64,
    local: [u8; 16],
    local_port: u16,
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
) {
    let key = (net_ns_id, local, local_port);
    // As in [`listen_index_insert`].
    let mut index = lock_with_spare_in(
        || LISTEN_INDEX6.lock(),
        |index| {
            index
                .get_or_insert_with(TcbMap::new)
                .entry(key)
                .or_default()
        },
        1,
    );
    index
        .get_or_insert_with(TcbMap::new)
        .entry(key)
        .or_default()
        .push(arc.clone());
}

fn listen_index6_remove(
    net_ns_id: u64,
    local: [u8; 16],
    local_port: u16,
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
) {
    let key = (net_ns_id, local, local_port);
    let mut index = LISTEN_INDEX6.lock();
    if let Some(map) = index.as_mut() {
        if let Some(group) = map.get_mut(&key) {
            group.retain(|entry| !TcbArc::ptr_eq(entry, arc));
            if group.is_empty() {
                map.remove(&key);
            }
        }
    }
}

pub(super) fn listen_index6_group(
    net_ns_id: u64,
    dst: [u8; 16],
    port: u16,
) -> alloc::vec::Vec<TcbArc<IrqSafeSpinLock<Tcb>>> {
    let keys = [(net_ns_id, dst, port), (net_ns_id, [0; 16], port)];
    let keys = &keys[usize::from(dst == [0; 16])..];
    narf_lib::sync::snapshot_pre_reserved(
        || LISTEN_INDEX6.lock(),
        |index| {
            let groups = keys.iter().filter_map(|key| index.as_ref()?.get(key));
            groups.map(|group| group.len()).sum()
        },
        |index, out| {
            for group in keys.iter().filter_map(|key| index.as_ref()?.get(key)) {
                out.extend(group.iter().cloned());
            }
        },
    )
}

fn conn_index_insert(key: ConnKey, oif: u32, arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let mut g = CONN_INDEX[conn_shard(&key)].lock();
    g.get_or_insert_with(TcbMap::new)
        .insert((key, oif), arc.clone());
}

fn conn_index_remove(key: ConnKey, arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let mut g = CONN_INDEX[conn_shard(&key)].lock();
    if let Some(m) = g.as_mut() {
        conn_map_remove(m, key, arc);
    }
}

/// [`conn_index_on`] for an arrival device that is not known.
fn conn_index_lookup(key: ConnKey) -> Option<TcbArc<IrqSafeSpinLock<Tcb>>> {
    conn_index_on(key, 0)
}

/// See [`conn_map_get`].
pub(super) fn conn_index_on(key: ConnKey, dif: u32) -> Option<TcbArc<IrqSafeSpinLock<Tcb>>> {
    let g = CONN_INDEX[conn_shard(&key)].lock();
    g.as_ref().and_then(|m| conn_map_get(m, key, dif))
}

fn listen_index_insert(
    net_ns_id: u64,
    local: [u8; 4],
    local_port: u16,
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
) {
    let key = (net_ns_id, u32::from_be_bytes(local), local_port);
    // As many as there are sockets may listen on a port with SO_REUSEPORT.
    let mut g = lock_with_spare_in(
        || LISTEN_INDEX.lock(),
        |g| g.get_or_insert_with(TcbMap::new).entry(key).or_default(),
        1,
    );
    g.get_or_insert_with(TcbMap::new)
        .entry(key)
        .or_default()
        .push(arc.clone());
}

fn listen_index_remove(
    net_ns_id: u64,
    local: [u8; 4],
    local_port: u16,
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
) {
    let key = (net_ns_id, u32::from_be_bytes(local), local_port);
    let mut g = LISTEN_INDEX.lock();
    if let Some(m) = g.as_mut() {
        if let Some(v) = m.get_mut(&key) {
            // Identity compare by TcbArc pointer — no TCB lock taken under
            // the LISTEN_INDEX lock (avoids a lock-ordering hazard).
            v.retain(|a| !TcbArc::ptr_eq(a, arc));
            if v.is_empty() {
                m.remove(&key);
            }
        }
    }
}

/// All LISTEN TCBs that match an inbound packet to (dst, port): a
/// concrete-addr listener bound to `dst` plus an INADDR_ANY (0.0.0.0)
/// listener on the same port, AF_INET6 ones that take IPv4 among them. Order
/// is deterministic (concrete then wildcard, install order within each) so
/// that `listener_for` answers the same for every segment of a flow.
pub(super) fn listen_index_group(
    net_ns_id: u64,
    dst: [u8; 4],
    port: u16,
) -> alloc::vec::Vec<TcbArc<IrqSafeSpinLock<Tcb>>> {
    let dst = u32::from_be_bytes(dst);
    let keys = [(net_ns_id, dst, port), (net_ns_id, 0, port)];
    let keys = &keys[usize::from(dst == 0)..];
    // Any number of listeners can share a port with SO_REUSEPORT.
    narf_lib::sync::snapshot_pre_reserved(
        || LISTEN_INDEX.lock(),
        |index| {
            let groups = keys.iter().filter_map(|key| index.as_ref()?.get(key));
            groups.map(|group| group.len()).sum()
        },
        |index, out| {
            for group in keys.iter().filter_map(|key| index.as_ref()?.get(key)) {
                out.extend(group.iter().cloned());
            }
        },
    )
}

/// Internal: register a TCB and return its id.
fn install_tcb(mut tcb: Box<Tcb>) -> (u32, TcbArc<IrqSafeSpinLock<Tcb>>) {
    let id = tcb.id;
    // Compute the index key from immutable fields BEFORE moving `tcb`.
    let is_listen = tcb.state == TcpState::Listen;
    if is_listen {
        tcb.choice.get_or_insert_with(Box::default);
    }
    let oif = tcb.oif;
    let conn_k = (!is_listen && !tcb.is_ipv6).then(|| {
        conn_key(
            tcb.net_ns_id,
            tcb.remote_addr,
            tcb.remote_port,
            tcb.local_addr,
            tcb.local_port,
        )
    });
    let conn_k6 = (!is_listen && tcb.is_ipv6).then_some((
        tcb.net_ns_id,
        tcb.remote_addr6,
        tcb.remote_port,
        tcb.local_addr6,
        tcb.local_port,
    ));
    let port_user = (!is_listen).then_some((tcb.net_ns_id, tcb.local_port, tcb.port_bound));
    let listen_k = tcb
        .listens4()
        .filter(|_| is_listen)
        .map(|addr| (tcb.net_ns_id, addr, tcb.local_port));
    let listen_k6 =
        (is_listen && tcb.is_ipv6).then_some((tcb.net_ns_id, tcb.local_addr6, tcb.local_port));
    let arc = tcb.share();
    {
        // The timer's reference names the TCB from now on; arm it for any
        // deadline set before publication.
        let mut t = arc.lock();
        t.timer.set_owner(TcbArc::as_ptr(&arc));
        t.tcp_timer_reduce();
    }
    // Before the table: whoever finds the connection there may remove it, and
    // then from here too.
    if let Some((ns, port, bound)) = port_user {
        port_users::insert(ns, port, id, bound, &arc);
    }
    {
        let mut g = TCB_TABLE[tcb_shard(id)].lock();
        let m = g.get_or_insert_with(TcbMap::new);
        m.insert(id, arc.clone());
    }
    // Maintain the fast lookup index (outside the TCB_TABLE lock).
    if let Some(k) = conn_k {
        conn_index_insert(k, oif, &arc);
    }
    if let Some(k) = conn_k6 {
        conn_index6_insert(k, oif, &arc);
    }
    if let Some((ns, la, lp)) = listen_k {
        listen_index_insert(ns, la, lp, &arc);
    }
    if let Some((ns, la, lp)) = listen_k6 {
        listen_index6_insert(ns, la, lp, &arc);
    }
    (id, arc)
}

/// An id that no connection has. The numbers wrap in the end, and 0 is for a
/// child that is never entered in the tables.
fn fresh_tcb_id() -> u32 {
    loop {
        let id = NEXT_TCB_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 && lookup_tcb(id).is_none() {
            return id;
        }
    }
}

/// `secure_ipv4_port_ephemeral` (net/core/secure_seq.c): the keyed hash
/// [`LocalPorts::connect_port`] starts from. The word count keeps it apart from
/// [`secure_tcp_seq`] under the same key.
fn ipv4_port_offset(net_ns_id: u64, saddr: [u8; 4], daddr: [u8; 4], dport: u16) -> u64 {
    crate::ip_output::siphash24(
        &TCP_SEQ_KEY.get(),
        &[
            u64::from(u32::from_be_bytes(saddr)) | u64::from(u32::from_be_bytes(daddr)) << 32,
            u64::from(dport),
            net_ns_id,
            0,
        ],
    )
}

/// `secure_ipv6_port_ephemeral`.
fn ipv6_port_offset(net_ns_id: u64, saddr: [u8; 16], daddr: [u8; 16], dport: u16) -> u64 {
    let [s0, s1] = addr6_words(&saddr);
    let [d0, d1] = addr6_words(&daddr);
    crate::ip_output::siphash24(
        &TCP_SEQ_KEY.get(),
        &[s0, s1, d0, d1, u64::from(dport), net_ns_id, 0],
    )
}

/// An IPv6 address as two hash words.
fn addr6_words(addr: &[u8; 16]) -> [u64; 2] {
    let word = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap_or([0; 8]));
    [word(&addr[..8]), word(&addr[8..])]
}

/// Serialises an active open's last look at its 4-tuple with its index
/// insertion.
static CONNECT_BIND_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// The port `connect()` gives `local`'s end of a connection to
/// `remote:rport`, of those that are not `taken` (`tcp_v4_connect` →
/// `inet_hash_connect`): see [`LocalPorts::connect_port`].
pub fn connect_port4(
    net_ns_id: u64,
    port_range: u32,
    local: [u8; 4],
    remote: [u8; 4],
    rport: u16,
    taken: impl FnMut(u16) -> bool,
) -> Option<u16> {
    LocalPorts::of(net_ns_id, port_range)
        .connect_port(ipv4_port_offset(net_ns_id, local, remote, rport), taken)
}

/// [`connect_port4`] for IPv6 (`tcp_v6_connect` → `inet6_hash_connect`).
pub fn connect_port6(
    net_ns_id: u64,
    port_range: u32,
    local: [u8; 16],
    remote: [u8; 16],
    rport: u16,
    taken: impl FnMut(u16) -> bool,
) -> Option<u16> {
    LocalPorts::of(net_ns_id, port_range)
        .connect_port(ipv6_port_offset(net_ns_id, local, remote, rport), taken)
}

/// IPv4 port choice for [`connect_start_in`]. A TIME-WAIT connection holds its
/// 4-tuple unless `net.ipv4.tcp_tw_reuse` gives it to the new one.
fn pick_local_port4(
    net_ns_id: u64,
    options: &ConnectOptions,
    local: [u8; 4],
    remote: [u8; 4],
    rport: u16,
) -> Option<u16> {
    let bound = ports_bound_in(net_ns_id);
    connect_port4(
        net_ns_id,
        options.port_range,
        local,
        remote,
        rport,
        |port| {
            bound.contains(port)
                || port_users::is_bound(net_ns_id, port)
                || local_port4_in_use(net_ns_id, local, remote, rport, port)
        },
    )
}

/// Whether `port` cannot be `local`'s end of a new connection to
/// `remote:rport`.
fn local_port4_in_use(
    net_ns_id: u64,
    local: [u8; 4],
    remote: [u8; 4],
    rport: u16,
    port: u16,
) -> bool {
    let flow = Flow::new(net_ns_id, (remote, rport), (local, port));
    conn_index_lookup(conn_key(net_ns_id, remote, rport, local, port)).is_some()
        || tw::is_taken(&flow, 0, true)
        || !listen_index_group(net_ns_id, local, port).is_empty()
}

#[doc(hidden)]
pub fn __secure_tcp_seq_for_test(
    net_ns_id: u64,
    saddr: [u8; 4],
    daddr: [u8; 4],
    sport: u16,
    dport: u16,
) -> u32 {
    secure_tcp_seq(net_ns_id, saddr, daddr, sport, dport)
}

#[doc(hidden)]
pub fn __secure_tcpv6_seq_for_test(
    saddr: [u8; 16],
    daddr: [u8; 16],
    sport: u16,
    dport: u16,
) -> u32 {
    secure_tcpv6_seq(0, saddr, daddr, sport, dport)
}

#[doc(hidden)]
pub fn __local_port4_in_use_for_test(
    net_ns_id: u64,
    local: [u8; 4],
    remote: [u8; 4],
    rport: u16,
    port: u16,
) -> bool {
    local_port4_in_use(net_ns_id, local, remote, rport, port)
}

#[doc(hidden)]
pub fn __pick_local_port4_for_test(
    net_ns_id: u64,
    local: [u8; 4],
    remote: [u8; 4],
    rport: u16,
) -> Option<u16> {
    pick_local_port4(net_ns_id, &ConnectOptions::default(), local, remote, rport)
}

/// IPv6 port choice for [`connect6_start_in`].
fn pick_local_port6(
    net_ns_id: u64,
    options: &ConnectOptions,
    local: [u8; 16],
    remote: [u8; 16],
    rport: u16,
) -> Option<u16> {
    let bound = ports_bound_in(net_ns_id);
    connect_port6(
        net_ns_id,
        options.port_range,
        local,
        remote,
        rport,
        |port| {
            bound.contains(port)
                || port_users::is_bound(net_ns_id, port)
                || conn_index6_lookup((net_ns_id, remote, rport, local, port)).is_some()
                || tw::is_taken(
                    &Flow::new(net_ns_id, (remote, rport), (local, port)),
                    0,
                    true,
                )
                || !listen_index6_group(net_ns_id, local, port).is_empty()
        },
    )
}

/// Look up a TCB by id.
pub fn lookup_tcb(id: u32) -> Option<TcbArc<IrqSafeSpinLock<Tcb>>> {
    let g = TCB_TABLE[tcb_shard(id)].lock();
    g.as_ref().and_then(|m| m.get(&id).cloned())
}

/// `(local addr, local port, remote addr, remote port)` of an IPv4 TCB —
/// what `inet_getname` reads out of `inet_rcv_saddr`/`inet_sport` and
/// `inet_daddr`/`inet_dport`, also for an AF_INET6 socket that carries IPv4.
/// `None` for an IPv6 TCB or one that is gone.
pub fn endpoints(id: u32) -> Option<([u8; 4], u16, [u8; 4], u16)> {
    let tcb = lookup_tcb(id)?;
    let tcb = tcb.lock();
    (!tcb.is_ipv6).then_some((
        tcb.local_addr,
        tcb.local_port,
        tcb.remote_addr,
        tcb.remote_port,
    ))
}

/// [`endpoints`] of an AF_INET6 socket (`inet6_getname`): v4-mapped addresses
/// for one that carries IPv4. `None` for an AF_INET one.
pub fn endpoints6(id: u32) -> Option<([u8; 16], u16, [u8; 16], u16)> {
    let tcb = lookup_tcb(id)?;
    let tcb = tcb.lock();
    let (local, remote) = tcb.names6();
    tcb.is_inet6()
        .then_some((local, tcb.local_port, remote, tcb.remote_port))
}

/// What a listener does with a SYN ([`admit_syn`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SynAdmission {
    /// Queue a SYN-RECEIVED child of this listener; its slot is charged.
    Queue(u32),
    /// Answer with a SYN cookie and keep nothing.
    Cookie,
    /// Drop it; the peer's SYN retransmit is the retry.
    Drop,
}

/// Decide on a SYN for `listen_arc`, as `tcp_conn_request` does. With more
/// half-open children than the `listen(2)` backlog, or with
/// `net.ipv4.tcp_syncookies` = 2, the answer is a cookie; with
/// `tcp_syncookies` = 0 there is none, and the last quarter of
/// `net.ipv4.tcp_max_syn_backlog` is for peers that are `proven`: those a
/// connection was open to in the last hour. A SYN that `reopens` a
/// TIME-WAIT connection comes from a real peer and is not limited by the SYN
/// queue. A listener that is stopping, or whose accept queue is full, takes
/// nothing. The check and the charge are one critical section, so concurrent
/// SYNs cannot over-admit.
fn admit_syn(
    listen_arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    reopens: bool,
    proven: &dyn Fn() -> bool,
) -> SynAdmission {
    let mut l = listen_arc.lock();
    let syncookies = l.ctl.syncookies.unsigned();
    let max_syn_backlog = i64::from(l.ctl.max_syn_backlog.int());
    if l.state != TcpState::Listen || l.listen_stopped {
        return SynAdmission::Drop;
    }
    // `inet_csk_reqsk_queue_is_full`.
    let half_open = backlog::at(&l).half_open;
    let overflow = !reopens && (syncookies == 2 || half_open > l.backlog);
    let mut warn = false;
    let mut share_overflow = false;
    if overflow {
        // `tcp_syn_flood_action`.
        let stat = match syncookies {
            0 => Mib::ReqQFullDrop,
            _ => Mib::ReqQFullDoCookies,
        };
        mib::count(&l, stat, 1);
        warn = syncookies != 2 && !core::mem::replace(&mut l.synflood_warned, true);
    }
    let free = max_syn_backlog - half_open as i64;
    let admission = if overflow && syncookies == 0 {
        SynAdmission::Drop
    } else if l.acceptq_is_full() {
        mib::count(&l, Mib::ListenOverflows, 1);
        SynAdmission::Drop
    } else if overflow {
        // `tcp_synq_overflow`, written once a second.
        let now = narf_scheduler::narf_time::monotonic_ns().max(1);
        let last = l.synq_overflow_ns;
        if last == 0 || now.saturating_sub(last) > 1_000_000_000 {
            l.synq_overflow_ns = now;
            share_overflow = true;
        }
        mib::count(&l, Mib::SyncookiesSent, 1);
        SynAdmission::Cookie
    } else if !reopens && syncookies == 0 && free < max_syn_backlog >> 2 && !proven() {
        SynAdmission::Drop
    } else {
        l.syn_queue_len += 1;
        l.syn_queue_young += 1;
        SynAdmission::Queue(l.id)
    };
    if admission == SynAdmission::Drop {
        // `tcp_listendrop`.
        mib::count(&l, Mib::ListenDrops, 1);
    }
    drop(l);
    if share_overflow {
        share_synq_overflow(listen_arc);
    }
    if warn {
        warn_syn_flood(listen_arc, syncookies != 0);
    }
    admission
}

/// `reuse->synq_overflow_ts`: the listeners of a `SO_REUSEPORT` group have the
/// time of their last cookie in common. Each may get the ACK that returns a
/// cookie another one sent, once a listener has joined or left the group.
#[inline(never)]
fn share_synq_overflow(listen_arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let mut group = listeners::others_of_group(listen_arc);
    if group.is_empty() {
        return;
    }
    group.push(listen_arc.clone());
    let last = group.iter().map(|l| l.lock().synq_overflow_ns).max();
    for listener in &group {
        let mut l = listener.lock();
        l.synq_overflow_ns = l.synq_overflow_ns.max(last.unwrap_or(0));
    }
}

/// The log line of `tcp_syn_flood_action`, once for each listener.
#[cold]
#[inline(never)]
fn warn_syn_flood(listen_arc: &TcbArc<IrqSafeSpinLock<Tcb>>, cookies: bool) {
    if !crate::txq::report_allowed() {
        return;
    }
    let (ipv6, addr, addr6, port) = {
        let l = listen_arc.lock();
        (l.is_inet6(), l.local_addr, l.names6().0, l.local_port)
    };
    let action = match cookies {
        true => "Sending cookies",
        false => "Dropping request",
    };
    if ipv6 {
        narf_console::klog!(
            "TCP: request_sock_TCPv6: Possible SYN flooding on port [{}]:{port}. {action}.",
            core::net::Ipv6Addr::from(addr6)
        );
    } else {
        narf_console::klog!(
            "TCP: request_sock_TCP: Possible SYN flooding on port {}:{port}. {action}.",
            core::net::Ipv4Addr::from(addr)
        );
    }
}

/// `exit_overflow` of `tcp_v4_syn_recv_sock`: whether a handshake that
/// completes now finds the accept queue of `listen_arc` full, counted if so.
fn acceptq_overflows(listen_arc: &TcbArc<IrqSafeSpinLock<Tcb>>) -> bool {
    let l = listen_arc.lock();
    let full = l.acceptq_is_full();
    if full {
        count_acceptq_overflow(&l);
    }
    full
}

fn count_acceptq_overflow(listener: &Tcb) {
    mib::count(listener, Mib::ListenOverflows, 1);
    mib::count(listener, Mib::ListenDrops, 1);
}

/// How often the unanswered SYN-ACK of the half-open child `arc` is sent again
/// before it is given up (`reqsk_timer_handler`), and how long one waits for
/// data ([`SynAckTimer::new`]). `None` for a connection that is in no SYN queue. The
/// listener is locked before its children, so the caller must not have `arc`
/// locked.
#[inline(never)]
fn synack_retry_limit(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) -> Option<SynAckTimer> {
    let parent = {
        let t = arc.lock();
        t.parent_listener.filter(|_| t.in_syn_queue)
    };
    let listener = lookup_tcb(parent?)?;
    ext_headers::follow_listener(&listener, arc);
    let l = listener.lock();
    let waiting = backlog::at(&l);
    let timer = SynAckTimer::new(l.syn_retries, &l.ctl, l.backlog, waiting, l.defer_accept);
    Some(timer)
}

/// `req->num_timeout++ == 0`: the first timeout of a SYN-ACK ends the child's
/// time as a young entry of the SYN queue.
fn syn_timed_out(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let parent = {
        let mut t = arc.lock();
        if !core::mem::take(&mut t.syn_young) {
            return;
        }
        t.parent_listener
    };
    if let Some(parent) = parent.and_then(lookup_tcb) {
        let mut l = parent.lock();
        l.syn_queue_young = l.syn_queue_young.saturating_sub(1);
    }
}

/// `cookie_v4_check` / `cookie_v6_check` up to the request sock: the options
/// of the connection `hdr` completes, if its acknowledgement number returns a
/// cookie this listener or its group sent for `flow` a short while ago.
fn cookie_check(
    listen_arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    flow: syncookies::Flow,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
) -> Option<OptionsState> {
    let (ctl, overflow) = {
        let l = listen_arc.lock();
        (l.ctl.clone(), l.synq_overflow_ns)
    };
    if !ctl.syncookies.is_on() {
        return None;
    }
    // `tcp_synq_no_recent_overflow`.
    let now = narf_scheduler::narf_time::monotonic_ns();
    if overflow == 0 || now.saturating_sub(overflow) > syncookies::TCP_SYNCOOKIE_VALID_NS {
        return None;
    }
    let cookie = hdr.acknowledgement.wrapping_sub(1);
    let mss = flow.check(cookie, hdr.sequence.wrapping_sub(1));
    let parsed = &mss.map_or(*parsed, |_| flow.on_clock(*parsed));
    let counter = match mss {
        Some(_) => Mib::SyncookiesRecv,
        None => Mib::SyncookiesFailed,
    };
    mib::count(&listen_arc.lock(), counter, 1);
    syncookies::decode_options(parsed, mss?, ctl.window_scale(), &ctl)
}

/// Whether the ACK that the half-open child `arc` refuses returns a cookie.
/// The peer then has the listener's answer to an earlier SYN, sent while the
/// SYN queue was full, and is not reset: Linux takes the cookie, finds that
/// the connection exists (`inet_ehash_nolisten`, `found_dup_sk`) and drops the
/// segment.
#[inline(never)]
fn returns_cookie(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
) -> bool {
    if hdr.flags & FLAG_SYN != 0 {
        return false;
    }
    let (flow, listener) = {
        let t = arc.lock();
        let (ns, peer_port, port) = (t.net_ns_id, t.remote_port, t.local_port);
        let flow = if t.is_ipv6 {
            syncookies::Flow::v6(ns, t.remote_addr6, t.local_addr6, peer_port, port)
        } else {
            syncookies::Flow::v4(ns, t.remote_addr, t.local_addr, peer_port, port)
        };
        (flow, t.parent_listener)
    };
    listener
        .and_then(lookup_tcb)
        .is_some_and(|listener| cookie_check(&listener, flow, hdr, parsed).is_some())
}

/// The cookie answer to the SYN that `child` was built from: a SYN-ACK whose
/// sequence number and timestamp carry what `child` holds. Nothing keeps
/// `child` afterwards (`tcp_conn_request`, `want_cookie`).
#[inline(never)]
fn send_cookie_synack(child: &TcbArc<IrqSafeSpinLock<Tcb>>, flow: syncookies::Flow) {
    let (tsval, way6) = {
        let mut t = child.lock();
        syncookies::clear_unkept_options(&mut t.opts);
        t.iss = flow.init_sequence(t.irs, t.opts.peer_mss);
        // "Use the cookie as txhash so the SYN-ACK and the later full socket make the same
        // egress choice."
        t.txhash = TxHash::of(t.iss);
        // Nothing is open yet: a next hop that does not answer ends nothing.
        t.state = TcpState::Closed;
        t.opts.ts_offset = super::ts_offset::of(&t);
        let clock = syncookies::init_timestamp(&t.opts, tsval_now());
        let way6 = (t.net_ns_id, routed_to(&t), t.oif, flow6(&t));
        (t.opts.tsval(clock), t.is_ipv6.then_some(way6))
    };
    // The route of that hash.
    if let Some((ns, remote, oif, flow)) = way6 {
        if let Ok((dev, neighbor)) = route6(ns, &remote, oif, &flow) {
            let mac = crate::ipv6::ndp::neigh_lookup_in(ns, &dev.name, &neighbor);
            child.lock().remote_mac = mac.unwrap_or([0; 6]);
        }
    }
    emit_syn(child, true, tsval);
}

/// `tcp_get_cookie_sock`: enter the connection a returned cookie proved.
/// `child` becomes what it would be had it waited in the SYN queue for this
/// ACK, which the caller then processes. `None` if another copy of the ACK
/// opened the connection first.
#[inline(never)]
fn install_cookie_child(
    mut child: Box<Tcb>,
    hdr: &TcpHeader,
    opts: OptionsState,
) -> Option<TcbArc<IrqSafeSpinLock<Tcb>>> {
    child.irs = hdr.sequence.wrapping_sub(1);
    child.rcv_nxt = hdr.sequence;
    child.txhash = TxHash::of(child.iss);
    // The SYN-ACK is sent and not outstanding: the ACK in hand covers it.
    child.snd_nxt = child.iss.wrapping_add(1);
    child.snd_wnd = u32::from(hdr.window) << opts.peer_wscale;
    child.opts = OptionsState {
        our_mss: child.opts.our_mss,
        user_mss: child.opts.user_mss,
        ..opts
    };
    // The window of the SYN-ACK.
    let link = iface_for_tcb(&child).map(|dev| dev.mtu);
    dst::begin(&mut child, link);
    child.first_window_advertised();
    let mss = known_mss(&child);
    child.cong.set_mss(mss);
    // The lookup and the insertion are one step, as for an active open.
    let _bind = CONNECT_BIND_LOCK.lock();
    let (peer, local) = (child.remote_port, child.local_port);
    let taken = if child.is_ipv6 {
        let key = (
            child.net_ns_id,
            child.remote_addr6,
            child.remote_port,
            child.local_addr6,
            child.local_port,
        );
        let ends = ((child.remote_addr6, peer), (child.local_addr6, local));
        tw::waits(&Flow::new(child.net_ns_id, ends.0, ends.1), child.oif)
            || conn_index6_on(key, child.oif).is_some()
    } else {
        let key = conn_key(
            child.net_ns_id,
            child.remote_addr,
            child.remote_port,
            child.local_addr,
            child.local_port,
        );
        let ends = ((child.remote_addr, peer), (child.local_addr, local));
        tw::waits(&Flow::new(child.net_ns_id, ends.0, ends.1), child.oif)
            || conn_index_on(key, child.oif).is_some()
    };
    (!taken).then(|| install_child(child))
}

/// Enter a passive child in the tables. Only here it takes an id: the answer
/// to a SYN with a cookie uses none up.
fn install_child(mut child: Box<Tcb>) -> TcbArc<IrqSafeSpinLock<Tcb>> {
    child.id = fresh_tcb_id();
    install_tcb(child).1
}

/// Reset and reap a not-yet-accepted child (accept-queue overflow,
/// listener teardown): Linux `tcp_abort_on_overflow` /
/// `inet_csk_listen_stop` semantics — the peer gets an RST instead of a
/// hung connection, and no TCB or tombstone is left behind for a socket
/// that never existed. A half-open child of a listener that goes away is
/// dropped without a word, as Linux leaves its request to the timer: what
/// the peer sends next finds no listener and is reset.
///
/// The child is claimed by taking `parent_listener` under its lock, so
/// a racing `accept` (which clears the same field) or a second purge
/// cannot also take it. `expected_parent` is the listener that must
/// still own it; `None` accepts any owning listener (the overflow
/// path, where `SO_REUSEPORT` steering may have moved ownership).
fn reset_and_remove_child(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, expected_parent: Option<u32>) {
    let (id, state, owner, syn_charge) = {
        let mut t = arc.lock();
        match (expected_parent, t.parent_listener) {
            (Some(want), Some(owner)) if want == owner => {}
            (None, Some(_)) => {}
            _ => return,
        }
        let owner = t.parent_listener.take();
        let syn_charge = t.take_syn_charge();
        (t.id, t.state, owner, syn_charge)
    };
    // `parent_listener` is already taken, so `remove_tcb` cannot find
    // the listener to release a SYN-queue charge; do it here.
    if let Some(young) = syn_charge {
        if let Some(parent) = owner.and_then(lookup_tcb) {
            parent.lock().uncharge_syn(young);
        }
    }
    let silent = state == TcpState::SynReceived && expected_parent.is_some();
    if !silent && !matches!(state, TcpState::Closed | TcpState::TimeWait) {
        send_active_reset(arc);
    }
    {
        let mut t = arc.lock();
        snmp::closed(&t);
        t.state = TcpState::Closed;
        t.drop_cause = Some(DropCause::PeerReset);
    }
    remove_tcb(id);
    // No socket ever owned this child; drop any tombstone so the id
    // leaves nothing behind.
    release(id);
}

/// The connections of one part of [`TCB_TABLE`], in the order of their ids. Whoever
/// goes through the table looks at them with the part's lock free: `accept` has a
/// listener's lock when it looks up a child, so a connection's lock comes first.
fn connections_of(shard: &TcbShard) -> Vec<TcbArc<IrqSafeSpinLock<Tcb>>> {
    narf_lib::sync::snapshot_pre_reserved(
        || shard.lock(),
        |table| table.as_ref().map_or(0, |table| table.len()),
        |table, arcs| {
            if let Some(table) = table.as_ref() {
                arcs.extend(table.values().cloned());
            }
        },
    )
}

/// `inet_csk_listen_stop`'s queue purge: every not-yet-accepted child
/// of `listen_id` — SYN-RECEIVED and accept-queued — is reaped, and those
/// in the accept queue are reset, unless another listener takes them over
/// (`tcp::migrate`). Accepted children have `parent_listener`
/// cleared and are untouched. Called from `remove_tcb` after the
/// listener leaves the listen index (no new SYN can be routed to it)
/// and `listen_stopped` is claimed (no in-flight SYN can claim a
/// queue slot, and a second teardown does not purge twice).
fn purge_listener_children(listen_id: u32, accept_queue: &[u32]) {
    let mut children: Vec<TcbArc<IrqSafeSpinLock<Tcb>>> = Vec::new();
    for shard in TCB_TABLE.iter() {
        // Clone the arcs out under the shard lock; lock TCBs only
        // after dropping it (no shard → TCB nesting).
        for arc in connections_of(shard) {
            if arc.lock().parent_listener == Some(listen_id) {
                children.push(arc);
            }
        }
    }
    for &child_id in accept_queue {
        if child_id != listen_id && !children.iter().any(|c| c.lock().id == child_id) {
            if let Some(arc) = lookup_tcb(child_id) {
                children.push(arc);
            }
        }
    }
    super::migrate::give_away(listen_id, &mut children, accept_queue);
    for child in &children {
        reset_and_remove_child(child, Some(listen_id));
    }
}

/// Remove a TCB from the table (and its fast-lookup index entry).
///
/// Removing a listener also purges its not-yet-accepted children
/// (reset and reaped), so every listener teardown path — close, shutdown,
/// disconnect, namespace removal — drops them as Linux
/// `inet_csk_listen_stop` does. Removing a child prunes its id from
/// its parent listener's accept queue and releases its SYN-queue
/// charge, so `accept`/`poll` never see a dead id.
pub fn remove_tcb(id: u32) {
    // Resolve the TCB first so we can drop its index entry by its
    // (immutable) key. Read fields under the per-TCB lock, then DROP
    // that lock before touching the indexes (no nested locking).
    let mut accept_queue = Vec::new();
    let mut parent_listener = None;
    let mut syn_charge = None;
    let mut purge_children = false;
    if let Some(arc) = lookup_tcb(id) {
        let (ns, ipv6, is_listen, listens4, la, la6, lp, ra, ra6, rp) = {
            // Room for its accept queue, made with the lock free.
            let mut t = narf_lib::sync::lock_with_room(
                || arc.lock(),
                &mut accept_queue,
                |t| t.accept_queue.len(),
            );
            let was_listen = t.state == TcpState::Listen;
            if was_listen && !t.listen_stopped {
                // Claim teardown before the purge: a SYN already
                // routed to this listener must not claim a slot (and
                // leak a child) once teardown has scanned for
                // children, and a racing second `remove_tcb` must
                // not purge again.
                t.listen_stopped = true;
                purge_children = true;
                accept_queue.extend(t.accept_queue.iter().copied());
            }
            parent_listener = t.parent_listener;
            syn_charge = t.take_syn_charge();
            (
                t.net_ns_id,
                t.is_ipv6,
                was_listen,
                t.listens4(),
                t.local_addr,
                t.local_addr6,
                t.local_port,
                t.remote_addr,
                t.remote_addr6,
                t.remote_port,
            )
        };
        if !is_listen {
            port_users::remove(ns, lp, u64::from(id));
        }
        if is_listen {
            if ipv6 {
                listen_index6_remove(ns, la6, lp, &arc);
            }
            if let Some(addr) = listens4 {
                listen_index_remove(ns, addr, lp, &arc);
            }
        } else if ipv6 {
            conn_index6_remove((ns, ra6, rp, la6, lp), &arc);
        } else {
            conn_index_remove(conn_key(ns, ra, rp, la, lp), &arc);
        }
        if purge_children {
            purge_listener_children(id, &accept_queue);
        }
    }
    if let Some(parent_id) = parent_listener {
        if parent_id != id {
            if let Some(parent) = lookup_tcb(parent_id) {
                let mut l = parent.lock();
                l.accept_queue.retain(|&queued| queued != id);
                if let Some(young) = syn_charge {
                    l.uncharge_syn(young);
                }
            }
        }
    }
    if let Some(arc) = lookup_tcb(id) {
        // `sk_stop_timer` + no re-arm: the connection is gone. A handler
        // already running finishes with its own reference.
        let timer = {
            let mut t = arc.lock();
            if !t.removed {
                snmp::closed(&t);
            }
            t.removed = true;
            t.timer
        };
        timer.shutdown();
    }
    {
        let mut g = TCB_TABLE[tcb_shard(id)].lock();
        if let Some(m) = g.as_mut() {
            m.remove(&id);
        }
    }
    // `tcp_set_state(sk, TCP_CLOSE)` → `sk->sk_prot->unhash`.
    crate::tcp_bpf::unhash(id);
}

/// `tcp_done` of a connection whose socket the application still has: its
/// segments are not its own any more, and others may have its port.
pub(super) fn unhash_connection(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let (id, ns, ipv6, local, remote) = {
        let t = arc.lock();
        (
            t.id,
            t.net_ns_id,
            t.is_ipv6,
            (t.local_addr, t.local_addr6, t.local_port),
            (t.remote_addr, t.remote_addr6, t.remote_port),
        )
    };
    if ipv6 {
        conn_index6_remove((ns, remote.1, remote.2, local.1, local.2), arc);
    } else {
        conn_index_remove(conn_key(ns, remote.0, remote.2, local.0, local.2), arc);
    }
    port_users::remove(ns, local.2, u64::from(id));
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    let mut ids = Vec::new();
    for shard in TCB_TABLE.iter() {
        for arc in connections_of(shard) {
            let (of, id) = {
                let t = arc.lock();
                (t.net_ns_id, t.id)
            };
            if of == net_ns_id {
                ids.push(id);
            }
        }
    }
    for id in ids {
        remove_tcb(id);
    }
    tw::remove_namespace(net_ns_id);
    super::mib::remove_namespace(net_ns_id);
}

// ── Dead-connection tombstones ──────────────────────────────────────
//
// Linux keeps `struct sock` — with its `sk_err` and `SOCK_DONE` — alive
// until the owning fd is closed, so a read or write after a reset or a
// timeout still reports why the connection died. NARF frees the TCB at
// teardown, so what the socket API still needs is parked here, keyed by TCB
// id, until the socket is closed (`close` / `release`): the error, the FIN,
// what `tcp_get_info` tells of it, and the received bytes the application had
// not read yet — `tcp_done`
// leaves `sk_receive_queue` alone, and `tcp_recvmsg_locked` drains it before
// it looks at `SOCK_DONE` or `sk_err`. Bounded: a connection nobody ever
// accepts or closes cannot grow it without limit (the oldest entry is
// evicted).

#[derive(Debug)]
struct Tombstone {
    /// Pending `sk_err` (positive errno; 0 once reported).
    err: i32,
    /// Linux `SOCK_DONE`: the peer's FIN had been received.
    done: bool,
    /// Received bytes still unread when the connection died.
    unread: RecvBuf,
    /// What is held for them.
    mem: SkMem,
    /// What TCP_INFO tells of it.
    last: TcbBox<super::traffic::Ended>,
}

const MAX_TOMBSTONES: usize = 4096;

static TOMBSTONES: IrqSafeSpinLock<Option<TcbMap<u32, Tombstone>>> = IrqSafeSpinLock::new(None);

/// Linux `tcp_done_with_error`: record `err` as the socket error, move to
/// CLOSED, and free the TCB. `err` is a positive errno from
/// `narf_lib::errno`; 0 ends the connection without one. Unread received
/// bytes stay readable until the socket is closed.
pub(super) fn abort_tcb(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, err: i32, cause: DropCause) {
    let (id, last, done, unread, mut mem, on_syn) = {
        let mut t = arc.lock();
        t.sk_err = err;
        t.drop_cause = Some(cause);
        snmp::done(&t);
        t.state = TcpState::Closed;
        // No socket will ask about a child that was not accepted, or about a
        // connection after its `close`.
        let owned = t.parent_listener.is_none() && !t.orphan;
        let last = owned.then(|| super::traffic::Ended::new(&mut t));
        // A closed (orphaned) socket has no reader left to drain it.
        let unread = match t.orphan {
            false => core::mem::take(&mut t.recv_buf),
            true => RecvBuf::default(),
        };
        let mem = t.mem.take();
        (t.id, last, t.fin_received, unread, mem, t.on_syn.take())
    };
    mem.release_to(unread.capacity(), 0);
    if let Some(last) = last {
        let mut g = TOMBSTONES.lock();
        let m = g.get_or_insert_with(TcbMap::new);
        if m.len() >= MAX_TOMBSTONES {
            m.pop_first();
        }
        m.insert(
            id,
            Tombstone {
                err,
                done,
                unread,
                mem,
                last,
            },
        );
    }
    remove_tcb(id);
    if let Some(over) = on_syn {
        over(id);
    }
    // A reader or writer parked on this socket must wake to see the error.
    crate::readiness::notify(id as u64);
}

/// Take a dead connection's pending error (Linux `sock_error`: report
/// once, then clear; 0 once reported). `None` if the id has no tombstone.
fn take_tombstone(id: u32) -> Option<i32> {
    let mut g = TOMBSTONES.lock();
    let ts = g.as_mut()?.get_mut(&id)?;
    Some(core::mem::take(&mut ts.err))
}

/// `tcp_recvmsg_locked` on a connection that is gone: the unread bytes
/// first, then — with nothing left — 0 after the peer's FIN (`SOCK_DONE`),
/// else the pending error once, else 0 (`RCV_SHUTDOWN`).
fn recv_dead(id: u32, buf: &mut [u8], peek: bool) -> Result<usize, i32> {
    let mut g = TOMBSTONES.lock();
    let Some(ts) = g.as_mut().and_then(|m| m.get_mut(&id)) else {
        return Ok(0);
    };
    let n = match peek {
        true => ts.unread.peek(buf),
        false => ts.unread.read(buf),
    };
    ts.mem.release_to(ts.unread.capacity(), 0);
    if n > 0 || ts.done || ts.err == 0 {
        return Ok(n);
    }
    Err(core::mem::take(&mut ts.err))
}

/// `tcp_inq` on a connection that is gone: its unread bytes.
fn inq_dead(id: u32) -> u32 {
    TOMBSTONES
        .lock()
        .as_ref()
        .and_then(|m| m.get(&id))
        .map_or(0, |t| t.unread.in_order_len().min(i32::MAX as usize) as u32)
}

/// What TCP_INFO tells of connection `id`, which is gone while its socket is open.
pub(super) fn ended(id: u32) -> Option<super::traffic::Ended> {
    TOMBSTONES
        .lock()
        .as_ref()
        .and_then(|m| m.get(&id))
        .map(|t| *t.last)
}

/// Forget everything about `id`. Called when the owning socket closes.
pub fn release(id: u32) {
    if let Some(m) = TOMBSTONES.lock().as_mut() {
        m.remove(&id);
    }
}

/// Test-only: drop every TCB.
#[doc(hidden)]
pub fn __reset_for_test() {
    tw::__clear();
    port_users::clear();
    metrics::__reset_for_test();
    if let Some(m) = TOMBSTONES.lock().as_mut() {
        m.clear();
    }
    for shard in TCB_TABLE.iter() {
        // Their timers end too: the ids are given out again, and what a connection does by
        // its id is for the one that has it then.
        for arc in connections_of(shard) {
            let timer = {
                let mut t = arc.lock();
                t.removed = true;
                t.timer
            };
            timer.shutdown();
        }
        let mut g = shard.lock();
        if let Some(m) = g.as_mut() {
            m.clear();
        }
    }
    for shard in CONN_INDEX.iter() {
        let mut g = shard.lock();
        if let Some(m) = g.as_mut() {
            m.clear();
        }
    }
    {
        let mut g = LISTEN_INDEX.lock();
        if let Some(m) = g.as_mut() {
            m.clear();
        }
    }
    if let Some(m) = CONN_INDEX6.lock().as_mut() {
        m.clear();
    }
    if let Some(m) = LISTEN_INDEX6.lock().as_mut() {
        m.clear();
    }
    NEXT_TCB_ID.store(1, Ordering::Relaxed);
}

pub use super::listing::{RowKind, Tcb6Snapshot, TcbSnapshot};

/// Authoritative subset of Linux `struct tcp_info`. Fields absent here are
/// deliberately reported as zero by the socket ABI rather than fabricated.
#[derive(Copy, Clone, Debug)]
pub struct TcpInfoSnapshot {
    pub state: u8,
    pub ca_state: u8,
    pub retransmits: u8,
    pub probes: u8,
    pub backoff: u8,
    pub options: u8,
    pub snd_wscale: u8,
    pub rcv_wscale: u8,
    pub rto_us: u32,
    pub ato_us: u32,
    pub snd_mss: u32,
    pub rcv_mss: u32,
    pub unacked: u32,
    pub pmtu: u32,
    pub rtt_us: u32,
    pub rttvar_us: u32,
    pub snd_ssthresh: u32,
    pub snd_cwnd: u32,
    pub advmss: u32,
    pub reordering: u32,
    pub rcv_space: u32,
    pub total_retrans: u32,
    pub notsent_bytes: u32,
    pub snd_wnd: u32,
    pub rcv_wnd: u32,
    pub rcv_ssthresh: u32,
}

/// `tcp_get_info` of connection `id`, or of how it was at its end while the socket that had
/// it is open.
pub fn tcp_info(id: u32) -> Option<TcpInfoSnapshot> {
    match lookup_tcb(id) {
        Some(arc) => Some(info_of(&arc.lock())),
        None => ended(id).map(|last| last.tcp),
    }
}

/// The same of `t`, which the caller has locked.
pub(super) fn info_of(t: &Tcb) -> TcpInfoSnapshot {
    let mut options = 0u8;
    if t.opts.timestamps_active {
        options |= 1;
    }
    if t.opts.sack_active {
        options |= 2;
    }
    if t.opts.wscale_active {
        options |= 4;
    }
    TcpInfoSnapshot {
        state: match t.is_over() {
            true => tcp_state_code(TcpState::Closed),
            false => tcp_state_code(t.state),
        },
        ca_state: t.loss.ca_state as u8,
        retransmits: t.rto_count.min(u8::MAX as u32) as u8,
        probes: t.loss.probes_out.min(u32::from(u8::MAX)) as u8,
        backoff: t.rtt.backoff_count.min(u8::MAX as u32) as u8,
        options,
        snd_wscale: if t.opts.wscale_active {
            t.opts.peer_wscale
        } else {
            0
        },
        rcv_wscale: if t.opts.wscale_active {
            t.opts.our_wscale
        } else {
            0
        },
        rto_us: (t.rtt.current_rto() / 1_000).min(u32::MAX as u64) as u32,
        ato_us: t.ack.ato_us(),
        snd_mss: send_mss(t),
        rcv_mss: rcv_mss(t),
        unacked: t.loss.packets_out,
        pmtu: super::pmtu::mtu(t).unwrap_or(1500),
        rtt_us: (t.rtt.srtt_ns / 1_000).min(u32::MAX as u64) as u32,
        // `tp->mdev_us >> 2`.
        rttvar_us: (t.rtt.mdev_ns / 4_000).min(u32::MAX as u64) as u32,
        snd_ssthresh: if t.cong.ssthresh == u32::MAX {
            // `TCP_INFINITE_SSTHRESH`.
            0x7fff_ffff
        } else {
            t.cong.ssthresh
        },
        snd_cwnd: t.cong.cwnd,
        advmss: window::advmss(t),
        reordering: t.rack.reordering,
        rcv_space: t.recv_buf.limit.min(u32::MAX as usize) as u32,
        total_retrans: t.total_retrans,
        notsent_bytes: t.send_buf.len().min(u32::MAX as usize) as u32,
        snd_wnd: t.snd_wnd,
        rcv_wnd: t.rcv_wnd,
        rcv_ssthresh: t.rcv_ssthresh.min(window::clamp(t)),
    }
}

/// The byte counts Linux `tcp_ioctl` reports for one connection.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TcpQueueIoctl {
    /// `SIOCINQ` / `FIONREAD`: bytes readable now (`tcp_inq`).
    Inq,
    /// `SIOCOUTQ` / `TIOCOUTQ`: `write_seq - snd_una`, queued bytes not yet
    /// acknowledged (sent or not).
    Outq,
    /// `SIOCOUTQNSD`: `write_seq - snd_nxt`, queued bytes not yet sent.
    OutqNsd,
}

/// Linux `tcp_ioctl` for SIOCINQ / SIOCOUTQ / SIOCOUTQNSD: `Err(EINVAL)` on a
/// listener, 0 during the handshake. A connection already torn down (no
/// TCB) has nothing left to send, only its unread received bytes.
///
/// For a socket in a sockmap `SIOCINQ` also counts the bytes waiting for
/// its reader outside TCP, and leaves out TCP's own while a verdict judges
/// them first (`tcp_bpf_ioctl`).
pub fn queue_ioctl(id: u32, which: TcpQueueIoctl) -> Result<u32, i32> {
    if which == TcpQueueIoctl::Inq {
        if let Some((queued, judged_first)) = crate::tcp_bpf::inq(id) {
            let own = if judged_first {
                0
            } else {
                tcp_queue_ioctl(id, which)?
            };
            return Ok(own.saturating_add(queued));
        }
    }
    tcp_queue_ioctl(id, which)
}

fn tcp_queue_ioctl(id: u32, which: TcpQueueIoctl) -> Result<u32, i32> {
    let Some(arc) = lookup_tcb(id) else {
        return Ok(match which {
            TcpQueueIoctl::Inq => inq_dead(id),
            TcpQueueIoctl::Outq | TcpQueueIoctl::OutqNsd => 0,
        });
    };
    let t = arc.lock();
    if t.state == TcpState::Listen {
        return Err(errno::EINVAL as i32);
    }
    if matches!(t.state, TcpState::SynSent | TcpState::SynReceived) {
        return Ok(0);
    }
    // `write_seq` counts the FIN once `tcp_send_fin` queued it.
    let fin_queued = t.fin_sent as u32;
    Ok(match which {
        // `tcp_inq`: `rcv_nxt - copied_seq`, less the FIN. The FIN is never
        // stored in the receive buffer, so the buffered bytes are exactly it.
        TcpQueueIoctl::Inq => t.recv_buf.in_order_len().min(i32::MAX as usize) as u32,
        TcpQueueIoctl::Outq => {
            let fin = fin_queued & seq_lt(t.snd_una, t.fin_seq.wrapping_add(1)) as u32;
            (t.send_buf.len() as u32).saturating_add(fin)
        }
        TcpQueueIoctl::OutqNsd => {
            let fin = fin_queued & seq_leq(t.snd_nxt, t.fin_seq) as u32;
            (t.send_buf.unsent_len() as u32).saturating_add(fin)
        }
    })
}

/// Snapshot every TCB in the table. Cheap: a few cycles per entry
/// to copy 16 bytes plus the state byte.
pub fn snapshot() -> alloc::vec::Vec<TcbSnapshot> {
    snapshot_in(0)
}

pub fn snapshot_in(net_ns_id: u64) -> alloc::vec::Vec<TcbSnapshot> {
    // In pieces: a shard is locked, and there are as many as programs make.
    let mut out = TcbChunks::new();
    for shard in TCB_TABLE.iter() {
        for arc in connections_of(shard) {
            let t = arc.lock();
            if t.net_ns_id != net_ns_id || t.is_inet6() || t.is_over() {
                continue;
            }
            out.push(TcbSnapshot::of(&t, t.id, t.local_addr, t.remote_addr));
        }
    }
    let mut out: alloc::vec::Vec<_> = out.into_iter().collect();
    out.extend(tw::list4(net_ns_id));
    out
}

/// `TCP_MIB_CURRESTAB`: how many connections of a namespace are in ESTABLISHED or
/// CLOSE-WAIT.
pub fn established_in(net_ns_id: u64) -> usize {
    let open = |tcb: &TcbArc<IrqSafeSpinLock<Tcb>>| {
        let t = tcb.lock();
        t.net_ns_id == net_ns_id && matches!(t.state, TcpState::Established | TcpState::CloseWait)
    };
    let mut count = 0;
    for shard in TCB_TABLE.iter() {
        let connections = connections_of(shard);
        count += connections.iter().filter(|tcb| open(tcb)).count();
    }
    count
}

pub fn snapshot6_in(net_ns_id: u64) -> alloc::vec::Vec<Tcb6Snapshot> {
    let mut out = Vec::new();
    let mut place = TcbPlace::default();
    while let Some(connections) = connections_from(net_ns_id, true, place) {
        for (at, connection) in connections {
            place = at;
            out.extend(connection);
        }
    }
    out
}

/// A place in the table of connections and listeners, for a listing that is made
/// in pieces: behind the one with the id `last` of `shard`. The default is before
/// the first. What is left of connections that are over comes behind the last shard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcbPlace {
    shard: usize,
    last: u32,
    waiting: tw::Place,
}

/// The next few entries behind `place`, each with the place behind it, and `None`
/// when there are no more. One that is not of the namespace or of the family
/// (AF_INET6 with `ipv6`), or whose connection is over, is there without what it
/// is. An IPv4 address is in the first word of the field, as in
/// `inet_diag_sockid`, and v4-mapped for an AF_INET6 socket.
pub fn connections_from(
    net_ns_id: u64,
    ipv6: bool,
    place: TcbPlace,
) -> Option<Vec<(TcbPlace, Option<Tcb6Snapshot>)>> {
    /// So many are taken with the lock over the shard held.
    const TAKEN: usize = 32;
    let mut from = place;
    let taken = loop {
        let Some(shard) = TCB_TABLE.get(from.shard) else {
            let waiting = tw::list_from(net_ns_id, ipv6, from.waiting)?.into_iter();
            let behind = |(waiting, row)| (TcbPlace { waiting, ..from }, row);
            return Some(waiting.map(behind).collect());
        };
        let table = shard.lock();
        let behind: (Bound<u32>, Bound<u32>) = (Bound::Excluded(from.last), Bound::Unbounded);
        let entries = table.iter().flat_map(|table| table.range(behind));
        let taken: Vec<_> = entries
            .take(TAKEN)
            .map(|(id, tcb)| (*id, tcb.clone()))
            .collect();
        if !taken.is_empty() {
            break taken;
        }
        from = TcbPlace {
            shard: from.shard + 1,
            ..TcbPlace::default()
        };
    };
    let widen = |addr: [u8; 4]| {
        let mut wide = [0; 16];
        wide[..4].copy_from_slice(&addr);
        wide
    };
    let of = |(id, tcb): (u32, TcbArc<IrqSafeSpinLock<Tcb>>)| {
        let tcb = tcb.lock();
        let (local_addr, remote_addr) = if ipv6 {
            tcb.names6()
        } else {
            (widen(tcb.local_addr), widen(tcb.remote_addr))
        };
        let wanted = tcb.net_ns_id == net_ns_id && tcb.is_inet6() == ipv6 && !tcb.is_over();
        let connection = wanted.then(|| TcbSnapshot::of(&tcb, id, local_addr, remote_addr));
        (TcbPlace { last: id, ..from }, connection)
    };
    Some(taken.into_iter().map(of).collect())
}

/// Map the in-tree `TcpState` enum onto Linux's tcp_state numbering
/// from `include/net/tcp_states.h`. The numeric values are what
/// netstat / ss parse from /proc/net/tcp's `st` column.
pub(super) fn tcp_state_code(s: TcpState) -> u8 {
    match s {
        TcpState::Established => 0x01,
        TcpState::SynSent => 0x02,
        TcpState::SynReceived => 0x03,
        TcpState::FinWait1 => 0x04,
        TcpState::FinWait2 => 0x05,
        TcpState::TimeWait => 0x06,
        TcpState::Closed => 0x07,
        TcpState::CloseWait => 0x08,
        TcpState::LastAck => 0x09,
        TcpState::Listen => 0x0A,
        TcpState::Closing => 0x0B,
    }
}

// ── Public API: listen / accept ─────────────────────────────────────

pub fn listen(local_addr: [u8; 4], local_port: u16, backlog: usize) -> Result<u32, ()> {
    listen_in(0, local_addr, local_port, backlog)
}

pub fn listen_in(
    net_ns_id: u64,
    local_addr: [u8; 4],
    local_port: u16,
    backlog: usize,
) -> Result<u32, ()> {
    listen_on_in(net_ns_id, local_addr, local_port, backlog, 0)
}

/// Publish an IPv4 listener with its current SO_BINDTODEVICE selection.
pub fn listen_on_in(
    net_ns_id: u64,
    local_addr: [u8; 4],
    local_port: u16,
    backlog: usize,
    oif: u32,
) -> Result<u32, ()> {
    let id = fresh_tcb_id();
    // `net.core.somaxconn` caps the backlog, as `__sys_listen_socket` does
    // before handing it to the protocol. The AF_INET path in `narf-userspace`
    // routes its listen here too, so this is the one place it has to happen.
    let backlog = narf_lib::sysctl::tcp::of(net_ns_id).clamp_backlog(backlog);
    let mut tcb = Tcb::boxed(net_ns_id, || {
        Tcb::new_listener(id, local_addr, local_port, backlog)
    });
    tcb.oif = oif;
    let (id, arc) = install_tcb(tcb);
    share_synq_overflow(&arc);
    Ok(id)
}

pub fn listen6_in(
    net_ns_id: u64,
    local_addr: [u8; 16],
    local_port: u16,
    backlog: usize,
) -> Result<u32, ()> {
    listen6_on_in(net_ns_id, local_addr, local_port, backlog, 0)
}

/// Publish an IPv6 listener with its current SO_BINDTODEVICE selection.
pub fn listen6_on_in(
    net_ns_id: u64,
    local_addr: [u8; 16],
    local_port: u16,
    backlog: usize,
    oif: u32,
) -> Result<u32, ()> {
    listen_inet6_in(net_ns_id, local_addr, local_port, backlog, oif, true)
}

/// Publish the listener of an AF_INET6 socket. One on `::` takes IPv4
/// connections as well unless it is `v6only` (`IPV6_V6ONLY`), and one on a
/// v4-mapped address takes nothing else.
pub fn listen_inet6_in(
    net_ns_id: u64,
    local_addr: [u8; 16],
    local_port: u16,
    backlog: usize,
    oif: u32,
    v6only: bool,
) -> Result<u32, ()> {
    let id = fresh_tcb_id();
    let backlog = narf_lib::sysctl::tcp::of(net_ns_id).clamp_backlog(backlog);
    let mapped = core::net::Ipv6Addr::from(local_addr).to_ipv4_mapped();
    let mut tcb = Tcb::boxed(net_ns_id, || match mapped {
        Some(addr) => Tcb::new_listener(id, addr.octets(), local_port, backlog),
        None => Tcb::new_listener6(id, local_addr, local_port, backlog),
    });
    tcb.v4_mapped = !tcb.is_ipv6;
    tcb.v6only = v6only;
    tcb.oif = oif;
    let (id, arc) = install_tcb(tcb);
    share_synq_overflow(&arc);
    Ok(id)
}

/// `__inet_listen_sk` on a socket that listens already: only the backlog
/// changes.
pub fn set_backlog(id: u32, backlog: usize) {
    if let Some(arc) = lookup_tcb(id) {
        let mut t = arc.lock();
        t.backlog = t.ctl.clamp_backlog(backlog);
    }
}

/// Is `child_id` still a live, unaccepted child of `listen_id`?
/// Dead ids — aborted/removed children, or one a listener purge has
/// claimed — are pruned by `accept` and `listen_has_pending` instead
/// of being handed to userspace as a bogus fd or keeping `poll`
/// readable on a corpse. Caller holds the listener lock (lock order
/// listener → child).
fn accept_child_live(listen_id: u32, child_id: u32) -> Option<TcbArc<IrqSafeSpinLock<Tcb>>> {
    let child = lookup_tcb(child_id)?;
    let live = {
        let t = child.lock_nested(1);
        t.parent_listener == Some(listen_id) && t.state != TcpState::Closed
    };
    live.then_some(child)
}

/// Non-blocking accept. Returns Ok(Some(child_id)) when a new
/// connection is ready, Ok(None) if the queue is empty. Dead queued
/// ids are skipped (and dropped) in favour of the next live child.
pub fn accept(listen_id: u32) -> Result<Option<u32>, ()> {
    let arc = lookup_tcb(listen_id).ok_or(())?;
    let mut t = arc.lock();
    if t.state != TcpState::Listen {
        return Err(());
    }
    while let Some(child_id) = t.accept_queue.pop_front() {
        if let Some(child) = accept_child_live(listen_id, child_id) {
            // Ownership passes to the accepting socket: listener
            // teardown must no longer purge this connection.
            child.lock_nested(1).parent_listener = None;
            return Ok(Some(child_id));
        }
    }
    Ok(None)
}

/// Non-destructive accept-readiness check: true iff the listener has at
/// least one completed connection waiting in its accept-queue. Used by
/// `poll`/`epoll` so an event-driven server (e.g. redis) wakes on an
/// inbound off-box connection without consuming it. Dead ids at the
/// head of the queue are pruned so readiness never sticks on one.
pub fn listen_has_pending(listen_id: u32) -> bool {
    let Some(arc) = lookup_tcb(listen_id) else {
        return false;
    };
    let mut t = arc.lock();
    if t.state != TcpState::Listen {
        return false;
    }
    while let Some(&child_id) = t.accept_queue.front() {
        if accept_child_live(listen_id, child_id).is_some() {
            return true;
        }
        t.accept_queue.pop_front();
    }
    false
}

// ── Public API: connect ─────────────────────────────────────────────

pub fn connect(remote_addr: [u8; 4], remote_port: u16) -> Result<u32, ()> {
    connect_in(0, remote_addr, remote_port)
}

pub fn connect_in(net_ns_id: u64, remote_addr: [u8; 4], remote_port: u16) -> Result<u32, ()> {
    connect_errno_in(net_ns_id, remote_addr, remote_port).map_err(|_| ())
}

#[derive(Copy, Clone, Debug, Default)]
pub struct ConnectOptions {
    /// `TCP_SYNCNT`; 0 takes `net.ipv4.tcp_syn_retries`.
    pub syn_retries: u8,
    /// `inet->inet_saddr` of a bound socket; `None` takes the route's.
    pub local_addr: Option<[u8; 4]>,
    /// `sk->sk_v6_rcv_saddr` of a bound AF_INET6 socket, for an IPv6 peer.
    pub local_addr6: Option<[u8; 16]>,
    /// `inet->inet_num` of a bound socket, kept by `inet_hash_connect`; 0
    /// picks an ephemeral port.
    pub local_port: u16,
    /// IP_LOCAL_PORT_RANGE of the connecting socket, see [`LocalPorts::of`].
    pub port_range: u32,
    /// `sk->sk_bound_dev_if`: only this device's routes count and the
    /// connection leaves through it; 0 routes freely.
    pub oif: u32,
    /// `sk->sk_priority` of the connecting socket: the SYN's
    /// `skb->priority` already.
    pub priority: u32,
    /// `sk_mark`, `sk_uid` and `sk_tos` of the connecting socket.
    pub route_by: crate::route::RouteBy,
    /// `IPV6_ADDR_PREFERENCES` of an AF_INET6 one
    /// ([`crate::ipv6::addrs::source_preferring`]).
    pub srcprefs6: u32,
    /// What that socket says for IP headers.
    pub ip: IpFields,
    /// Who may be bound to the local port beside the connection.
    pub port_sharing: PortSharing,
    /// The connecting socket is an AF_INET6 one. An IPv4 peer is one at a
    /// v4-mapped address then.
    pub inet6: bool,
    /// `sk_ipv6only` of that socket.
    pub v6only: bool,
    /// `TCP_WINDOW_CLAMP`, 0 if it is not set.
    pub window_clamp: u32,
    /// `SO_RCVBUF` as `getsockopt` reports it, if the application set it.
    pub rcvbuf: Option<u32>,
    /// For [`connect_unheard_in`]: nobody listens at the remote port.
    pub refused: bool,
    /// For [`connect_unheard_in`]: the listener has no room yet. This is called with the
    /// connection for each SYN that is sent again, with none of it locked and perhaps in
    /// an interrupt, and ends the wait by [`super::within_host::connect_finished`] or
    /// [`super::within_host::connect_refused`]. It is called once more when the connect has
    /// failed ([`super::within_host::connect_waits`]).
    pub on_syn: Option<fn(u32)>,
}

/// The ports of a namespace that sockets above this stack were bound to.
pub type BoundPorts = fn(u64) -> PortSet;

static BOUND_PORTS: IrqSafeSpinLock<Option<BoundPorts>> = IrqSafeSpinLock::new(None);

/// Let the socket layer say which ports are bound. The choice of a port for
/// an active open passes over them, whoever they connect to
/// (`tb->fastreuse >= 0` in `__inet_hash_connect`). Returns what did before.
pub fn set_bound_ports(ports: Option<BoundPorts>) -> Option<BoundPorts> {
    core::mem::replace(&mut *BOUND_PORTS.lock(), ports)
}

fn ports_bound_in(net_ns_id: u64) -> PortSet {
    let ports = *BOUND_PORTS.lock();
    ports.map(|ports| ports(net_ns_id)).unwrap_or_default()
}

/// Active open. On failure returns the errno Linux's `connect(2)` reports
/// for the same cause:
///
/// - `ENETUNREACH` — no route (`fib_lookup` → `-ENETUNREACH`,
///   include/net/ip_fib.h; returned by `ip_route_connect` in
///   `tcp_v4_connect`).
/// - `EHOSTUNREACH` — the next hop's link-layer address cannot be
///   resolved (`ipv4_link_failure` sends ICMP_HOST_UNREACH, which
///   `tcp_v4_err` maps via `icmp_err_convert` and applies in SYN-SENT).
/// - `ECONNREFUSED` — RST in reply to the SYN (`tcp_reset`, SYN-SENT).
/// - the ICMP-derived errno for an ICMP error in SYN-SENT (`tcp_v4_err`).
/// - `ETIMEDOUT` — no answer (`tcp_write_err`, or the soft ICMP error).
pub fn connect_errno_in(
    net_ns_id: u64,
    remote_addr: [u8; 4],
    remote_port: u16,
) -> Result<u32, i32> {
    connect_errno_with_options_in(
        net_ns_id,
        remote_addr,
        remote_port,
        ConnectOptions::default(),
    )
}

pub fn connect_errno_with_options_in(
    net_ns_id: u64,
    remote_addr: [u8; 4],
    remote_port: u16,
    options: ConnectOptions,
) -> Result<u32, i32> {
    let id = connect_start_in(net_ns_id, remote_addr, remote_port, options)?;
    connect_wait(id, options)
}

/// `tcp_v4_connect`: route, choose the port and ISN, install the SYN-SENT
/// TCB and send the SYN, then return its id without waiting — the
/// handshake completes (or fails) from RX and the TCP timers, and
/// [`connect_status`] reports it. Failures known before the SYN is sent are
/// returned as the errnos [`connect_errno_with_options_in`] lists.
pub fn connect_start_in(
    net_ns_id: u64,
    remote_addr: [u8; 4],
    remote_port: u16,
    options: ConnectOptions,
) -> Result<u32, i32> {
    let way = Way {
        net_ns_id,
        oif: options.oif,
        by: options.route_by,
        ..Way::default()
    };
    let peer = (remote_addr, remote_port);
    let bound_addr = options.local_addr.unwrap_or([0; 4]);
    let routes = way::Cookie::now(net_ns_id, false);
    let iface::Ipv4Egress {
        dev: mut iface,
        mut nexthop,
        src,
        ..
    } = ipv4_tcp_route(&way, (bound_addr, options.local_port), peer)
        // `tcp_v4_connect`.
        .inspect_err(|errno| crate::ip_mib::no_route(net_ns_id, *errno))?;
    // A bound source address is kept (`inet->inet_saddr`).
    let local_addr = if bound_addr == [0; 4] {
        src
    } else {
        bound_addr
    };
    let id = fresh_tcb_id();
    let (id, arc) = loop {
        let local_port = if options.local_port != 0 {
            options.local_port
        } else {
            pick_local_port4(net_ns_id, &options, local_addr, remote_addr, remote_port)
                .ok_or(errno::EADDRNOTAVAIL as i32)?
        };
        // `ip_route_newports`: another port than the route was looked up for.
        if options.local_port == 0 && crate::route::ports_count_in(net_ns_id) {
            let again = ipv4_tcp_route(&way, (local_addr, local_port), peer)?;
            (iface, nexthop) = (again.dev, again.nexthop);
        }
        let mac = crate::arp_cache::lookup(&iface.name, nexthop).unwrap_or([0; 6]);
        // The last look at the 4-tuple and its insertion are one step, so two
        // racing connects to the same destination cannot both take a port.
        // The walk that found the port, which can be long, is not under the
        // lock; whoever lost the race walks on.
        let _bind = CONNECT_BIND_LOCK.lock();
        let key = conn_key(net_ns_id, remote_addr, remote_port, local_addr, local_port);
        let flow = Flow::new(net_ns_id, peer, (local_addr, local_port));
        let picked = options.local_port == 0;
        let before = match conn_index_on(key, options.oif) {
            Some(_) => Err(()),
            None => tw::take_over(&flow, options.oif, picked),
        };
        let Ok(before) = before else {
            // `inet_hash_connect`: a bound port is kept unless its 4-tuple is
            // taken (`__inet_check_established` → -EADDRNOTAVAIL).
            if !picked {
                return Err(errno::EADDRNOTAVAIL as i32);
            }
            continue;
        };
        let iss = before.map_or_else(
            || secure_tcp_seq(net_ns_id, local_addr, remote_addr, local_port, remote_port),
            |before| before.iss,
        );
        let mut tcb = Tcb::boxed(net_ns_id, || {
            Tcb::new_active(
                id,
                local_addr,
                local_port,
                remote_addr,
                remote_port,
                mac,
                iss,
            )
        });
        tcb.nexthop = nexthop;
        tcb.way = routes;
        tcb.oif = options.oif;
        tcb.priority = options.priority;
        window::configure(&mut tcb, options.window_clamp, options.rcvbuf);
        tcb.route_by = options.route_by;
        ip_fields::set(&mut tcb, options.ip);
        tcb.port_bound = options.local_port != 0;
        tcb.port_sharing = options.port_sharing;
        tcb.v4_mapped = options.inet6;
        tcb.egress = Some(iface.into());
        tcb.state = TcpState::SynSent;
        tcb.syn_retries = options.syn_retries.min(127);
        if let Some(before) = before {
            before.apply(&mut tcb.opts);
        }
        break install_tcb(tcb);
    };

    // Emit the SYN with our negotiation options.
    send_syn(&arc, false);
    Ok(id)
}

/// The blocking wait of an in-kernel caller: drive RX and the SYN timer
/// until the handshake ends. Linux TCP_SYNCNT counts SYN retransmits, which
/// `tcp_syn_linear_timeouts` adds to.
/// Userspace `connect(2)` does not come here: it parks on the socket's
/// readiness instead (`inet_wait_for_connect`), so the CPU idles.
pub fn connect_wait(id: u32, options: ConnectOptions) -> Result<u32, i32> {
    let Some(arc) = lookup_tcb(id) else {
        return match connect_status(id) {
            ConnectStatus::Failed(e) => Err(e),
            _ => Err(errno::ECONNABORTED as i32),
        };
    };
    let ctl = arc.lock().ctl.clone();
    // The SYN timer ends the attempt (`tcp_write_timeout`). This bound is
    // for a caller whose timers do not run, so it leaves a second over.
    let deadline = narf_scheduler::narf_time::Deadline::after_ns(
        recovery::syn_timeout_ns(options.syn_retries, &ctl).saturating_add(1_000_000_000),
    );
    let _ = narf_scheduler::responsive_spin_until(
        || {
            while iface::drain_pump() {}
            // The neighbour's resolution timer and this connection's timer
            // are wheel timers; the spin's sleep pumps run executor rounds,
            // which expire them, so a lost ARP request or SYN is retried
            // before the deadline. The direct call keeps a SYN retry on
            // time where the spin runs with no executor step pump.
            tick_retransmit(&arc);
            !matches!(arc.lock().state, TcpState::SynSent | TcpState::SynReceived)
        },
        deadline,
    );
    let (st, sk_err, soft) = {
        let t = arc.lock();
        (t.state, t.sk_err, t.sk_err_soft)
    };
    match st {
        TcpState::Established => Ok(id),
        _ => {
            remove_tcb(id);
            release(id);
            // An abort recorded its errno; otherwise we gave up waiting.
            Err(if sk_err != 0 {
                sk_err
            } else if soft != 0 {
                soft
            } else {
                errno::ETIMEDOUT as i32
            })
        }
    }
}

/// Where an active open stands, for a `connect(2)` that does not block on
/// it (`__inet_stream_connect` after `inet_wait_for_connect`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectStatus {
    /// SYN-SENT / SYN-RECEIVED: the handshake is still running.
    InProgress,
    /// The connection is established (or has moved on from there).
    Connected,
    /// TCP_CLOSE: `sock_error()` — the reset / timeout / ICMP errno, taken
    /// once — or `ECONNABORTED` when there is none left to report.
    Failed(i32),
}

/// See [`ConnectStatus`]. A `Failed` result consumes the pending error, as
/// `sock_error` does.
pub fn connect_status(id: u32) -> ConnectStatus {
    let aborted = errno::ECONNABORTED as i32;
    match lookup_tcb(id) {
        Some(arc) => {
            let mut t = arc.lock();
            match t.state {
                TcpState::SynSent | TcpState::SynReceived => ConnectStatus::InProgress,
                TcpState::Closed | TcpState::Listen => {
                    ConnectStatus::Failed(take_sk_err(&mut t).unwrap_or(aborted))
                }
                _ => ConnectStatus::Connected,
            }
        }
        None => ConnectStatus::Failed(take_tombstone(id).filter(|&e| e != 0).unwrap_or(aborted)),
    }
}

/// `inet_getname(peer = 1)`: a peer name exists unless the socket is
/// TCP_SYN_SENT or TCP_CLOSE (gone, or finished into TIME-WAIT — Linux's
/// socket is TCP_CLOSE once `tcp_time_wait` takes over); otherwise ENOTCONN.
pub fn has_peer_name(id: u32) -> bool {
    lookup_tcb(id).is_some_and(|arc| {
        !matches!(
            arc.lock().state,
            TcpState::SynSent | TcpState::Closed | TcpState::TimeWait
        )
    })
}

/// Whether an abort in `state` sends a reset (`tcp_need_reset`), which with something
/// `unsent` it does in two states more (`tcp_disconnect`).
fn needs_reset(state: TcpState, unsent: bool) -> bool {
    match state {
        TcpState::Established
        | TcpState::CloseWait
        | TcpState::FinWait1
        | TcpState::FinWait2
        | TcpState::SynReceived => true,
        TcpState::Closing | TcpState::LastAck => unsent,
        _ => false,
    }
}

/// `tcp_disconnect`: whether a socket that lets go of the connection `id` has an
/// ECONNRESET then. It resets the connection, or gives up opening it.
pub fn disconnect_is_an_error(id: u32) -> bool {
    lookup_tcb(id).is_some_and(|arc| {
        let t = arc.lock();
        let unsent = t.send_buf.unsent_len() != 0;
        t.state == TcpState::SynSent || needs_reset(t.state, unsent)
    })
}

/// `tcp_poll`'s EPOLLERR / EPOLLHUP inputs: `(sk_err pending, TCP_CLOSE)`.
/// A connection that is gone is TCP_CLOSE; its error is the tombstone's.
pub fn poll_err_hup(id: u32) -> (bool, bool) {
    match lookup_tcb(id) {
        Some(arc) => {
            let t = arc.lock();
            (t.sk_err != 0, t.is_over())
        }
        None => (
            TOMBSTONES
                .lock()
                .as_ref()
                .and_then(|m| m.get(&id))
                .is_some_and(|t| t.err != 0),
            true,
        ),
    }
}

/// `tcp_poll`'s EPOLLRDHUP input: the receive side is shut down
/// (`RCV_SHUTDOWN`), whether by the peer's FIN, a local `shutdown(SHUT_RD)`,
/// or teardown (`tcp_done` shuts both ways). This is distinct from
/// EPOLLHUP, which is TCP_CLOSE only: a peer that half-closed with
/// `shutdown(SHUT_WR)` leaves this end in CLOSE-WAIT, still able to send
/// (a WebSocket close reply, say), and must report RDHUP without HUP or
/// event loops tear the connection down before flushing that reply.
/// A reaped connection was shut down by `tcp_done`, so it reports RDHUP
/// alongside the HUP from [`poll_err_hup`].
pub fn poll_rdhup(id: u32) -> bool {
    poll_state(id).rdhup
}

/// Every `tcp_poll` input for one connection, sampled under one TCB lock.
/// The readiness wake path runs per RX event; sampling readable, writable,
/// error, hangup and RDHUP through separate lookups multiplied that cost.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollState {
    pub readable: bool,
    /// In-order bytes buffered for the reader (`rcv_nxt - copied_seq`):
    /// `tcp_poll` compares it against `SO_RCVLOWAT`, and `SIOCINQ`
    /// reports it.
    pub rcv_bytes: usize,
    /// A reader must not wait for `SO_RCVLOWAT`: no more comes before it has read
    /// something.
    pub rcv_full: bool,
    pub writable: bool,
    pub err: bool,
    pub hup: bool,
    pub rdhup: bool,
    /// EPOLLPRI: an out-of-band urgent byte is held.
    pub pri: bool,
}

/// See [`PollState`]. A reaped connection is readable and writable (the
/// retry reports EOF/EPIPE), hung up, and RDHUP, with the tombstone's
/// error if one is still pending.
pub fn poll_state(id: u32) -> PollState {
    let mut p = poll_state_tcp(id);
    // An ESP-in-TCP stream polls its IKE queue (`espintcp_poll`).
    if let Some((readable, writable, err)) = crate::xfrm::espintcp::poll(id) {
        p.readable = readable;
        p.writable &= writable;
        p.err |= err;
    }
    // `sk_is_readable`: what a sockmap verdict or redirect left to read.
    if let Some((queued, blocked)) = crate::tcp_bpf::poll(id) {
        if blocked {
            // The peer's FIN is behind those bytes, so it is not here yet.
            p.readable = false;
            p.rcv_bytes = 0;
            p.rdhup = false;
        }
        if queued != 0 {
            p.readable = true;
            p.rcv_bytes = p.rcv_bytes.saturating_add(queued);
        }
    }
    p
}

/// In-order bytes waiting in connection `id`'s receive queue.
pub(crate) fn queued_bytes(id: u32) -> usize {
    match lookup_tcb(id) {
        Some(t) => t.lock().recv_buf.in_order_len(),
        None => inq_dead(id) as usize,
    }
}

/// `sk->sk_err = err` for connection `id`, which reports it once; 0 takes it back.
pub fn set_sk_err(id: u32, err: i32) {
    if let Some(t) = lookup_tcb(id) {
        t.lock().sk_err = err;
    } else if let Some(ts) = TOMBSTONES.lock().as_mut().and_then(|m| m.get_mut(&id)) {
        ts.err = err;
    }
}

fn poll_state_tcp(id: u32) -> PollState {
    match lookup_tcb(id) {
        Some(arc) => {
            let t = arc.lock();
            PollState {
                readable: t.user_can_read(),
                rcv_bytes: t.recv_buf.in_order_len(),
                rcv_full: window::needs_a_read(&t),
                writable: t.user_can_write(),
                err: t.sk_err != 0,
                hup: t.is_over(),
                rdhup: t.fin_received
                    || t.rcv_shutdown
                    || matches!(
                        t.state,
                        TcpState::CloseWait | TcpState::Closed | TcpState::TimeWait
                    ),
                pri: t.urgent.poll_pri(),
            }
        }
        None => PollState {
            readable: true,
            rcv_bytes: 0,
            rcv_full: false,
            writable: true,
            err: TOMBSTONES
                .lock()
                .as_ref()
                .and_then(|m| m.get(&id))
                .is_some_and(|t| t.err != 0),
            hup: true,
            rdhup: true,
            pri: false,
        },
    }
}

pub fn connect6_errno_with_options_in(
    net_ns_id: u64,
    remote_addr: [u8; 16],
    remote_port: u16,
    options: ConnectOptions,
) -> Result<u32, i32> {
    let id = connect6_start_in(net_ns_id, remote_addr, remote_port, options)?;
    connect_wait(id, options)
}

/// [`connect_start_in`] for IPv6 (`tcp_v6_connect`). A link-local peer needs
/// `options.oif`.
pub fn connect6_start_in(
    net_ns_id: u64,
    remote_addr: [u8; 16],
    remote_port: u16,
    options: ConnectOptions,
) -> Result<u32, i32> {
    connect6_start_with(net_ns_id, remote_addr, remote_port, options, None)
}

/// [`connect6_start_in`] for a socket with the extension headers `headers`. With a routing
/// header the way is that to the node which it names first.
pub fn connect6_start_with(
    net_ns_id: u64,
    remote_addr: [u8; 16],
    remote_port: u16,
    options: ConnectOptions,
    headers: Option<&TxHeaders>,
) -> Result<u32, i32> {
    let first_hop = ext_headers::first_hop(headers, &remote_addr);
    // The caller has looked for a listener on this host's own addresses, or
    // for a socket bound to a device on the addresses of that device: what it
    // asks for here is a closed port. No neighbour answers for them.
    let own = match options.oif {
        0 => {
            first_hop == [0; 16]
                || first_hop == crate::ipv6::addrs::LOOPBACK
                || crate::ipv6::addrs::is_local_in(net_ns_id, &first_hop)
        }
        oif => iface::by_index_in(net_ns_id, oif).is_some_and(|dev| {
            crate::ipv6::addrs::is_local_on_in(net_ns_id, &dev.name, &first_hop)
        }),
    };
    if own {
        return Err(errno::ECONNREFUSED as i32);
    }
    // A bound source address is kept (`sk->sk_v6_rcv_saddr`).
    let bound_addr = options.local_addr6.filter(|a| *a != [0; 16]);
    let route_src = bound_addr.unwrap_or([0; 16]);
    let txhash = TxHash::default();
    let route = |local_port: u16| {
        let by = options.route_by;
        let flow = crate::ipv6::route::Flow6 {
            prefs: options.srcprefs6,
            ..segments6(by, route_src, local_port, remote_port, txhash.hash)
        };
        route6(net_ns_id, &first_hop, options.oif, &flow)
    };
    let routes = way::Cookie::now(net_ns_id, true);
    let (mut dev, mut neighbor) = route(options.local_port)?;
    // `ip6_dst_lookup_tail`: an IPv4 source reaches no IPv6 address.
    if core::net::Ipv6Addr::from(route_src)
        .to_ipv4_mapped()
        .is_some()
    {
        return Err(errno::EAFNOSUPPORT as i32);
    }
    let local_addr = bound_addr
        .or_else(|| {
            let (by, port) = (options.route_by, options.local_port);
            let flow = crate::ipv6::route::Flow6 {
                prefs: options.srcprefs6,
                ..segments6(by, route_src, port, remote_port, txhash.hash)
            };
            crate::ipv6::route::source_in(net_ns_id, &first_hop, &dev.name, &flow)
        })
        .ok_or(errno::EADDRNOTAVAIL as i32)?;
    let id = fresh_tcb_id();
    let (id, arc) = loop {
        let local_port = if options.local_port != 0 {
            options.local_port
        } else {
            pick_local_port6(net_ns_id, &options, local_addr, remote_addr, remote_port)
                .ok_or(errno::EADDRNOTAVAIL as i32)?
        };
        // The route that the segments are going to take, by this port too.
        if options.local_port == 0 && crate::ipv6::route::ports_count_in(net_ns_id) {
            (dev, neighbor) = route(local_port)?;
        }
        // An unknown neighbour is asked for when the SYN is sent, which waits
        // for its answer; the connect fails when there is none.
        let mac =
            crate::ipv6::ndp::neigh_lookup_in(net_ns_id, &dev.name, &neighbor).unwrap_or([0; 6]);
        // As in `connect_start_in`.
        let _bind = CONNECT_BIND_LOCK.lock();
        // `inet6_hash_connect`, `__inet6_check_established`.
        let key = (net_ns_id, remote_addr, remote_port, local_addr, local_port);
        let flow = Flow::new(net_ns_id, (key.1, key.2), (key.3, key.4));
        let picked = options.local_port == 0;
        let before = match conn_index6_on(key, options.oif) {
            Some(_) => Err(()),
            None => tw::take_over(&flow, options.oif, picked),
        };
        let Ok(before) = before else {
            if !picked {
                return Err(errno::EADDRNOTAVAIL as i32);
            }
            continue;
        };
        let iss = before.map_or_else(
            || secure_tcpv6_seq(net_ns_id, local_addr, remote_addr, local_port, remote_port),
            |before| before.iss,
        );
        let mut tcb = Tcb::boxed(net_ns_id, || {
            Tcb::new_active6(
                id,
                local_addr,
                local_port,
                remote_addr,
                remote_port,
                mac,
                iss,
            )
        });
        tcb.way = routes;
        tcb.route_src6 = route_src;
        tcb.txhash = txhash;
        tcb.v6only = options.v6only;
        tcb.srcprefs6 = options.srcprefs6;
        tcb.ext_headers = ExtHeaders::new(headers.map(ext_headers::shared));
        tcb.oif = options.oif;
        tcb.route_by = options.route_by;
        tcb.label6 = ConnLabel::new(options.ip.label);
        ip_fields::set(&mut tcb, options.ip);
        tcb.priority = options.priority;
        window::configure(&mut tcb, options.window_clamp, options.rcvbuf);
        tcb.port_bound = options.local_port != 0;
        tcb.port_sharing = options.port_sharing;
        tcb.state = TcpState::SynSent;
        tcb.syn_retries = options.syn_retries.min(127);
        if let Some(before) = before {
            before.apply(&mut tcb.opts);
        }
        break install_tcb(tcb);
    };
    send_syn(&arc, false);
    Ok(id)
}

/// The ends of a connection of this host to itself, IPv4-mapped addresses as
/// IPv4. A source of the other IP version cannot be the packet's.
fn loopback_ends(from: SocketAddr, to: SocketAddr) -> (SocketAddr, SocketAddr) {
    let (mut src, dst) = (from.ip().to_canonical(), to.ip().to_canonical());
    if src.is_ipv4() != dst.is_ipv4() {
        src = dst;
    }
    (
        SocketAddr::new(src, from.port()),
        SocketAddr::new(dst, to.port()),
    )
}

/// Whether netfilter chains of namespace `net_ns_id` see packets to `to`.
pub fn loopback_is_hooked(net_ns_id: u64, to: IpAddr) -> bool {
    if to.to_canonical().is_ipv4() {
        crate::netfilter::filter::meets_ipv4(net_ns_id)
    } else {
        crate::netfilter::filter::meets_ipv6(net_ns_id)
    }
}

/// What a socket has for the headers of its packets, before a connection has it.
#[derive(Clone, Debug, Default)]
pub struct OwnHeaders {
    pub ip: IpFields,
    /// The extension headers of an AF_INET6 socket, for packets of IPv6.
    pub extension: Option<Arc<TxHeaders>>,
}

impl OwnHeaders {
    /// The length of the extension headers in a packet, of IPv6 with `v6`.
    fn extension_len(&self, v6: bool) -> usize {
        let extension = self.extension.as_ref().filter(|_| v6);
        extension.map_or(0, |headers| headers.len())
    }
}

/// Whether the handshake of a connection of this host to itself gets through, which the
/// socket layer makes without segments on `lo`: the SYN and its answer, a reset where
/// there is no `listener`, each out of `lo` and back in. `ours` and `listener` say what the
/// two sockets put into IP headers. The netfilter hooks may drop a packet, and this host
/// one whose extension headers it does not take.
///
/// The last ACK is not shown to them: connection tracking would then keep the
/// connection for days, since no FIN follows it.
pub fn loopback_handshake_passes(
    net_ns_id: u64,
    from: SocketAddr,
    to: SocketAddr,
    ours: &OwnHeaders,
    listener: Option<&OwnHeaders>,
) -> bool {
    let (from, to) = loopback_ends(from, to);
    let len = |own: &OwnHeaders| own.extension_len(to.is_ipv6());
    let extension = [len(ours), listener.map_or(0, len)];
    if extension == [0; 2] && !loopback_is_hooked(net_ns_id, to.ip()) {
        count_loopback_handshake(net_ns_id, from, to, extension, listener.is_some());
        return true;
    }
    let iss = tsval_now();
    let passes = loopback_segment_passes(net_ns_id, from, to, iss, 0, FLAG_SYN, ours)
        && loopback_answered(net_ns_id, from, to, iss, ours, listener);
    if passes {
        count_loopback_handshake(net_ns_id, from, to, extension, listener.is_some());
    }
    passes
}

/// Count the packets of a handshake that the socket layer makes without
/// segments: the SYN, its answer, and the last ACK if there was a listener. Those of the
/// one who connects have extension headers of the length `ours`, and that answer
/// ones of the length `theirs`.
fn count_loopback_handshake(
    net_ns_id: u64,
    from: SocketAddr,
    to: SocketAddr,
    [ours, theirs]: [usize; 2],
    listening: bool,
) {
    /// The headers of IPv6 and TCP, with the options of a SYN and of any other segment.
    const SYN: usize = 40 + 40;
    const RST: usize = 40 + 20;
    const ACK: usize = 40 + 32;
    let (from, to) = match (from.ip(), to.ip()) {
        (IpAddr::V6(from), IpAddr::V6(to)) => (from, to),
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            // Its header is half as long.
            let count = |to: core::net::Ipv4Addr, len: usize| {
                let packet = (1, len - 20);
                crate::ip_mib::within_host(net_ns_id, to.octets(), packet, 0, Some(true));
            };
            count(to, SYN);
            count(from, if listening { SYN } else { RST });
            if listening {
                count(to, ACK);
            }
            return;
        }
        _ => return,
    };
    let (from, to) = (from.octets(), to.octets());
    let count = |to: &[u8; 16], len| {
        crate::ipv6::mib::within_host(net_ns_id, to, (1, len), 0, Some(true));
    };
    count(&to, SYN + ours);
    if listening {
        count(&from, SYN + theirs);
        count(&to, ACK + ours);
    } else {
        count(&from, RST);
    }
}

/// Whether a segment without data gets out of `lo` and back in.
fn loopback_segment_passes(
    net_ns_id: u64,
    from: SocketAddr,
    to: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    own: &OwnHeaders,
) -> bool {
    let (options, window) = if flags & FLAG_SYN != 0 {
        let ctl = narf_lib::sysctl::tcp::of(net_ns_id);
        let policy = SynOptionPolicy::from_sysctls(&ctl);
        let mss = u16::MAX - 40;
        let tsval = tsval_now().wrapping_add(super::ts_offset::between(&ctl, net_ns_id, from, to));
        let options = encode_syn_options(mss, ctl.window_scale(), tsval, 0, policy);
        (options, u16::MAX)
    } else {
        (Vec::new(), 0)
    };
    let (sport, dport) = (from.port(), to.port());
    let mac = [0; 6];
    let extension = own.extension.as_ref();
    let extension = extension.filter(|headers| to.is_ipv6() && !headers.is_empty());
    let mut frame = match (from.ip(), to.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => build_frame(
            mac,
            mac,
            src.octets(),
            dst.octets(),
            sport,
            dport,
            seq,
            ack,
            flags,
            window,
            options,
            &[],
            false,
            0,
        ),
        (IpAddr::V6(src), IpAddr::V6(dst)) => build_frame6(
            mac,
            mac,
            src.octets(),
            dst.octets(),
            sport,
            dport,
            seq,
            ack,
            flags,
            window,
            crate::ipv6::conf::hop_limit(net_ns_id, "lo"),
            options,
            &[],
            false,
            0,
            extension
                .map(|headers| headers.front(&dst.octets(), IP_PROTO_TCP))
                .as_ref(),
        ),
        // `loopback_ends` leaves none of these.
        _ => return false,
    };
    own.ip.write(net_ns_id, &mut frame[ETH_HDR_LEN..]);
    let packet = &frame[ETH_HDR_LEN..];
    let passes = crate::netfilter::loopback_passes(net_ns_id, packet)
        && (extension.is_none() || crate::ipv6::exthdrs::reaches_tcp(net_ns_id, packet, to.ip()));
    if !passes && flags & FLAG_ACK != 0 {
        super::within_host::answer_lost(net_ns_id, flags & FLAG_RST != 0, false);
    }
    passes
}

/// [`loopback_handshake_passes`] for the answer alone, to the SYN of the connection `id`
/// that was sent again.
pub fn loopback_answer_passes(
    id: u32,
    from: SocketAddr,
    to: SocketAddr,
    ours: &OwnHeaders,
    listener: Option<&OwnHeaders>,
) -> bool {
    let Some((net_ns_id, iss)) = lookup_tcb(id).map(|arc| {
        let t = arc.lock();
        (t.net_ns_id, t.iss)
    }) else {
        return false;
    };
    let (from, to) = loopback_ends(from, to);
    let plain = listener.is_none_or(|own| own.extension_len(to.is_ipv6()) == 0);
    if plain && !loopback_is_hooked(net_ns_id, to.ip()) {
        return true;
    }
    loopback_answered(net_ns_id, from, to, iss, ours, listener)
}

/// Whether what answers the SYN with `iss` gets through.
fn loopback_answered(
    net_ns_id: u64,
    from: SocketAddr,
    to: SocketAddr,
    iss: u32,
    ours: &OwnHeaders,
    listener: Option<&OwnHeaders>,
) -> bool {
    let v6 = to.is_ipv6();
    let (answer, seq, theirs) = match listener {
        Some(own) => {
            let syn_tos = if v6 { ours.ip.tclass } else { ours.ip.tos };
            let own = OwnHeaders {
                ip: own.ip.of_child(net_ns_id, v6, syn_tos),
                extension: own.extension.clone(),
            };
            (FLAG_SYN | FLAG_ACK, tsval_now(), own)
        }
        None => {
            let own = OwnHeaders {
                ip: ours.ip.of_reset(),
                extension: None,
            };
            (FLAG_RST | FLAG_ACK, 0, own)
        }
    };
    let ack = iss.wrapping_add(1);
    loopback_segment_passes(net_ns_id, to, from, seq, ack, answer, &theirs)
}

/// [`connect_start_in`] for a connection of this host to itself whose
/// handshake the netfilter hooks have just dropped
/// ([`loopback_handshake_passes`]), or whose listener has no room
/// ([`ConnectOptions::on_syn`]). The SYN is sent again as any unanswered
/// one is, to the hooks alone, and the connect ends with `ETIMEDOUT`.
pub fn connect_unheard_in(
    net_ns_id: u64,
    from: SocketAddr,
    to: SocketAddr,
    options: ConnectOptions,
) -> Result<u32, i32> {
    let (from, to) = loopback_ends(from, to);
    let (sport, dport) = (from.port(), to.port());
    let id = fresh_tcb_id();
    let (id, arc) = {
        let _bind = CONNECT_BIND_LOCK.lock();
        let (taken, mut tcb) = match (from.ip(), to.ip()) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let (src, dst) = (src.octets(), dst.octets());
                let key = conn_key(net_ns_id, dst, dport, src, sport);
                let iss = secure_tcp_seq(net_ns_id, src, dst, sport, dport);
                let tcb = Tcb::boxed(net_ns_id, || {
                    Tcb::new_active(id, src, sport, dst, dport, [0; 6], iss)
                });
                (conn_index_lookup(key).is_some(), tcb)
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let (src, dst) = (src.octets(), dst.octets());
                let key = (net_ns_id, dst, dport, src, sport);
                let iss = secure_tcpv6_seq(net_ns_id, src, dst, sport, dport);
                let tcb = Tcb::boxed(net_ns_id, || {
                    Tcb::new_active6(id, src, sport, dst, dport, [0; 6], iss)
                });
                (conn_index6_lookup(key).is_some(), tcb)
            }
            _ => return Err(errno::ENETUNREACH as i32),
        };
        let flow = Flow::new(net_ns_id, (to.ip(), dport), (from.ip(), sport));
        if taken || tw::take_over(&flow, 0, options.local_port == 0).is_err() {
            return Err(errno::EADDRNOTAVAIL as i32);
        }
        tcb.unheard = true;
        tcb.refused = options.refused;
        tcb.on_syn = options.on_syn;
        tcb.v4_mapped = options.inet6 && !tcb.is_ipv6;
        tcb.v6only = options.v6only;
        tcb.priority = options.priority;
        ip_fields::set(&mut tcb, options.ip);
        window::configure(&mut tcb, options.window_clamp, options.rcvbuf);
        tcb.port_bound = options.local_port != 0;
        tcb.port_sharing = options.port_sharing;
        tcb.state = TcpState::SynSent;
        tcb.syn_retries = options.syn_retries.min(127);
        install_tcb(tcb)
    };
    // The first SYN has met the hooks: it counts as sent, as in `send_syn`.
    let mut t = arc.lock();
    t.ctl.mib.count(TcpMib::ActiveOpens);
    t.ctl.mib.count(TcpMib::OutSegs);
    record_syn(&mut t, FLAG_SYN);
    Ok(id)
}

pub fn connect6_errno_in(
    net_ns_id: u64,
    remote_addr: [u8; 16],
    remote_port: u16,
) -> Result<u32, i32> {
    connect6_errno_with_options_in(
        net_ns_id,
        remote_addr,
        remote_port,
        ConnectOptions::default(),
    )
}

/// `net_secret`: the boot-random SipHash key behind every ISN
/// (`net_secret_init` → `net_get_random_once`).
static TCP_SEQ_KEY: crate::ip_output::OnceKey = crate::ip_output::OnceKey::new();

/// `seq_scale`: add a 64 ns clock (period 274 s), so one 4-tuple's ISNs keep
/// increasing across incarnations. A peer's TIME-WAIT accepts a new SYN only
/// when its sequence number is past the old connection's (RFC 6528;
/// `tcp_timewait_state_process`), so a reused tuple must start above where
/// it left off. Linux reads `ktime_get_real_ns`; the monotonic clock never
/// steps backwards when the wall clock is set, which this property needs.
fn seq_scale(hash: u32) -> u32 {
    hash.wrapping_add((narf_scheduler::narf_time::monotonic_ns() >> 6) as u32)
}

/// The initial sequence number of `secure_tcp_seq_and_ts_off(saddr, daddr,
/// sport, dport)` (net/core/secure_seq.c): [`tcp_ends_hash`], then `seq_scale`.
fn secure_tcp_seq(net_ns_id: u64, saddr: [u8; 4], daddr: [u8; 4], sport: u16, dport: u16) -> u32 {
    seq_scale(tcp_ends_hash(net_ns_id, saddr, daddr, sport, dport) as u32)
}

/// `siphash_3u32(saddr, daddr, sport << 16 | dport, net_secret)`. Our side is
/// `saddr`/`sport` for an active and a passive open alike (`tcp_v4_connect`,
/// `tcp_v4_init_seq_and_ts_off`). The namespace id is hashed too, since the
/// namespaces share one secret.
pub(super) fn tcp_ends_hash(
    net_ns_id: u64,
    saddr: [u8; 4],
    daddr: [u8; 4],
    sport: u16,
    dport: u16,
) -> u64 {
    let ports = u64::from(sport) << 16 | u64::from(dport);
    crate::ip_output::siphash24(
        &TCP_SEQ_KEY.get(),
        &[
            u64::from(u32::from_be_bytes(saddr)) | u64::from(u32::from_be_bytes(daddr)) << 32,
            ports | (net_ns_id & 0xFFFF_FFFF) << 32,
            net_ns_id >> 32,
        ],
    )
}

/// `secure_tcpv6_seq`: the same over the IPv6 4-tuple.
fn secure_tcpv6_seq(
    net_ns_id: u64,
    saddr: [u8; 16],
    daddr: [u8; 16],
    sport: u16,
    dport: u16,
) -> u32 {
    seq_scale(tcpv6_ends_hash(net_ns_id, saddr, daddr, sport, dport) as u32)
}

/// [`tcp_ends_hash`] over the IPv6 4-tuple.
pub(super) fn tcpv6_ends_hash(
    net_ns_id: u64,
    saddr: [u8; 16],
    daddr: [u8; 16],
    sport: u16,
    dport: u16,
) -> u64 {
    let word = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap_or([0; 8]));
    crate::ip_output::siphash24(
        &TCP_SEQ_KEY.get(),
        &[
            word(&saddr[..8]),
            word(&saddr[8..]),
            word(&daddr[..8]),
            word(&daddr[8..]),
            u64::from(sport) << 16 | u64::from(dport),
            net_ns_id,
        ],
    )
}

// ── Public API: send / recv ─────────────────────────────────────────

pub fn send(id: u32, buf: &[u8]) -> Result<usize, ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    let n = {
        let mut t = arc.lock();
        if !t.state.can_send_data() {
            return Err(());
        }
        let before = t.send_buf.unsent_len();
        let n = super::mem::queue_to_send(&mut t, buf);
        rate::queued(&mut t, before, n);
        n
    };
    if n > 0 {
        pump_send(&arc);
    }
    Ok(n)
}

pub fn recv(id: u32, buf: &mut [u8]) -> Result<usize, ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    let (n, window_update) = {
        let mut t = arc.lock();
        let n = t.recv_buf.read(buf);
        if n > 0 {
            super::mem::settle(&mut t);
            rcv_space_adjust(&mut t, n);
        }
        (n, n > 0 && delack::is_due_after_read(&mut t, n))
    };
    if window_update {
        send_ack(&arc, 0);
    }
    Ok(n)
}

/// `true` if a `recv` on this TCB would return immediately — either
/// inbound data is buffered, or the peer has closed / the connection
/// is dead (so a read returns EOF/error rather than blocking). Drives
/// `POLL_IN` for kernel-TCP (`InetWired`) sockets so epoll/poll/select
/// can wake on incoming data. An unknown id (TCB already reaped) is
/// reported readable so a poller proceeds to a read that returns EOF
/// instead of hanging.
pub fn readable(id: u32) -> bool {
    if let Some((readable, _, _)) = crate::xfrm::espintcp::poll(id) {
        return readable;
    }
    match crate::tcp_bpf::poll(id) {
        Some((queued, _)) if queued != 0 => return true,
        Some((_, true)) => return false,
        _ => {}
    }
    match lookup_tcb(id) {
        Some(arc) => arc.lock().user_can_read(),
        None => true,
    }
}

/// `true` if a `send_errno` on this TCB would return immediately, either by
/// accepting at least one byte or by reporting a pending/terminal error.
/// An unknown id is writable in this readiness sense: the retry returns
/// `EPIPE` instead of blocking forever on a TCB that has already been reaped.
pub fn writable(id: u32) -> bool {
    match lookup_tcb(id) {
        Some(arc) => arc.lock().user_can_write(),
        None => true,
    }
}

// ── Public API: errno-returning socket calls ─────────────────────────
//
// These mirror what Linux's TCP returns to `send(2)` / `recv(2)` /
// `shutdown(2)` / `getsockopt(SO_ERROR)` for the same state, errors being
// positive errnos from `narf_lib::errno`. Non-blocking: where Linux would
// sleep, these return `EAGAIN` and the socket layer parks and retries.

/// Linux `tcp_sendmsg_locked` (net/ipv4/tcp.c) + `sk_stream_error`
/// (net/core/stream.c):
/// - not ESTABLISHED / CLOSE-WAIT: `sk_stream_wait_connect` — the pending
///   error, else `EPIPE` (or `EAGAIN` while the handshake is in progress);
/// - `sk_err` set or `SEND_SHUTDOWN`: `EPIPE`, which `sk_stream_error`
///   replaces with the pending error if there is one;
/// - send buffer full: `EAGAIN` (`sk_stream_wait_memory`, non-blocking).
///
/// The caller raises `SIGPIPE` for `EPIPE` (unless `MSG_NOSIGNAL`).
pub fn send_errno(id: u32, buf: &[u8]) -> Result<usize, i32> {
    send_errno_more(id, buf, false)
}

/// [`send_errno`], with `MSG_MORE` if `more`: the end of the data that fills no
/// segment waits for the next send, or for an ACK, and 200 ms at least if none is on
/// its way.
pub fn send_errno_more(id: u32, buf: &[u8], more: bool) -> Result<usize, i32> {
    send_errno_sockc(id, buf, more, None)
}

/// [`send_errno_more`] with the send's `SO_TIMESTAMPING` cookie (the socket and
/// `tcp_sendmsg_locked`'s `sockc`): once bytes are queued,
/// `tcp_tx_timestamp` keys the request on the last of them.
pub fn send_errno_sockc(
    id: u32,
    buf: &[u8],
    more: bool,
    tstamp: Option<(
        &Arc<crate::sock_tstamp::SockTstamp>,
        &crate::sock_tstamp::Sockcm,
    )>,
) -> Result<usize, i32> {
    let sent = send_now(id, buf, more, tstamp);
    if sent == Err(errno::EAGAIN as i32)
        && lookup_tcb(id).is_some_and(|arc| super::mem::made_room(&arc))
    {
        return send_now(id, buf, more, tstamp);
    }
    sent
}

/// [`send_errno_sockc`] with the memory that there is.
fn send_now(
    id: u32,
    buf: &[u8],
    more: bool,
    tstamp: Option<(
        &Arc<crate::sock_tstamp::SockTstamp>,
        &crate::sock_tstamp::Sockcm,
    )>,
) -> Result<usize, i32> {
    let epipe = errno::EPIPE as i32;
    let Some(arc) = lookup_tcb(id) else {
        // TCP_CLOSE: `sk_stream_wait_connect` → `sock_error` ?: -EPIPE.
        return Err(take_tombstone(id).filter(|&e| e != 0).unwrap_or(epipe));
    };
    let (n, push) = {
        let mut t = arc.lock();
        match t.state {
            TcpState::Established | TcpState::CloseWait => {}
            TcpState::SynSent | TcpState::SynReceived => {
                // `SEND_SHUTDOWN` recorded during the handshake:
                // Linux `sk_stream_error` answers EPIPE, not EAGAIN.
                if t.send_shutdown {
                    return Err(take_sk_err(&mut t).unwrap_or(epipe));
                }
                return Err(take_sk_err(&mut t).unwrap_or(errno::EAGAIN as i32));
            }
            _ => return Err(take_sk_err(&mut t).unwrap_or(epipe)),
        }
        if t.sk_err != 0 || t.fin_sent {
            return Err(take_sk_err(&mut t).unwrap_or(epipe));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let queued = t.send_buf.unsent_len().min(u32::MAX as usize) as u32;
        let lowat = tunables::notsent_lowat(&t);
        if queued >= lowat {
            return Err(errno::EAGAIN as i32);
        }
        let room = (lowat - queued) as usize;
        rate::restart_after_idle(&mut t);
        super::delivery::writes(&mut t);
        let before = t.send_buf.unsent_len();
        let n = super::mem::queue_to_send(&mut t, &buf[..buf.len().min(room)]);
        rate::queued(&mut t, before, n);
        if let (true, Some((sk, sockc))) = (n > 0, tstamp) {
            let write_seq = t
                .send_buf
                .unacked_head_seq
                .wrapping_add(t.send_buf.len() as u32);
            super::tstamp::tcp_tx_timestamp(&arc, &mut t, sk, sockc, write_seq.wrapping_sub(1));
        }
        if n > 0 && rate::autocorks(&mut t) {
            return Ok(n);
        }
        let push = match more {
            // `wait_for_space`: the rest has no room before this has left, and there is
            // no whole segment in it.
            _ if n < buf.len() && t.send_buf.unsent_len() < send_mss(&t) as usize => Push::All,
            true => Push::More,
            false => Push::Pending,
        };
        (n, push)
    };
    if n == 0 {
        return Err(errno::EAGAIN as i32);
    }
    pump_send_as(&arc, push);
    Ok(n)
}

/// `tcp_push_pending_frames`: after TCP_NODELAY was set or TCP_CORK was cleared, what
/// waited because of it is sent at once.
pub fn push_pending(id: u32) {
    let Some(arc) = lookup_tcb(id) else {
        return;
    };
    let waits = {
        let t = arc.lock();
        // Before that the handshake is what it waits for.
        !matches!(
            t.state,
            TcpState::Closed | TcpState::Listen | TcpState::SynSent | TcpState::SynReceived
        ) && recovery::send_head(&t) != 0
    };
    if waits {
        pump_send(&arc);
    }
}

/// `send(MSG_OOB)` on a wired connection: queue the bytes and mark
/// the last queued byte urgent; the segment carrying it goes out
/// with URG and an urgent pointer naming it (Linux
/// `tcp_sendmsg_locked` MSG_OOB path, #4124).
pub fn send_oob_errno(id: u32, buf: &[u8]) -> Result<usize, i32> {
    if buf.is_empty() {
        return send_errno(id, buf);
    }
    let arc = lookup_tcb(id).ok_or(errno::EPIPE as i32)?;
    // `tcp_mark_urg` comes before `tcp_push`: the segment that carries the byte is
    // to have the pointer. Only the whole buffer has the last byte.
    let marked = {
        let mut t = arc.lock();
        let end = t
            .send_buf
            .unacked_head_seq
            .wrapping_add((t.send_buf.len() + buf.len()) as u32);
        t.urg_send_seq.replace(end.wrapping_sub(1))
    };
    let sent = send_errno(id, buf);
    if sent != Ok(buf.len()) {
        arc.lock().urg_send_seq = marked;
    }
    sent
}

/// `recv(MSG_OOB)` on a wired connection (`tcp_recv_urg`): the held
/// urgent byte, or `EINVAL` when none waits / inline mode.
pub fn recv_oob_errno(id: u32, peek: bool) -> Result<u8, i32> {
    let arc = lookup_tcb(id).ok_or(errno::EINVAL as i32)?;
    let mut t = arc.lock();
    if t.urgent.inline() {
        return Err(errno::EINVAL as i32);
    }
    if peek {
        // UrgentState has no peek; poll_pri + held byte via recv on
        // a copy keeps the real state untouched.
        let mut copy = t.urgent;
        return copy.recv_oob().ok_or(errno::EINVAL as i32);
    }
    t.urgent.recv_oob().ok_or(errno::EINVAL as i32)
}

/// `SIOCATMARK` on a wired connection: read position at the mark.
pub fn at_urgent_mark(id: u32) -> bool {
    match lookup_tcb(id) {
        Some(arc) => {
            let t = arc.lock();
            // Bytes ahead of the urgent byte still unread means not
            // yet at the mark; mark offset is relative to irs+1.
            let copied = t
                .rcv_nxt
                .wrapping_sub(t.recv_buf.in_order_len() as u32)
                .wrapping_sub(u32::from(t.fin_received));
            let read_offset = copied.wrapping_sub(t.irs.wrapping_add(1)) as u64;
            t.urgent.at_mark(read_offset)
        }
        None => false,
    }
}

/// Set `SO_OOBINLINE` on a wired connection.
pub fn set_oobinline(id: u32, inline: bool) {
    if let Some(arc) = lookup_tcb(id) {
        arc.lock().urgent.set_inline(inline);
    }
}

/// Take the owed SIGURG notification, if a new urgent mark arrived.
pub fn take_sigurg(id: u32) -> bool {
    match lookup_tcb(id) {
        Some(arc) => core::mem::take(&mut arc.lock().sigurg_pending),
        None => false,
    }
}

/// What `sock_set_timestamping` reads off connection `id` for
/// `SOF_TIMESTAMPING_OPT_ID`: whether it is `TCP_CLOSE` / `TCP_LISTEN`,
/// `snd_una` and `write_seq`. `None` when the connection is gone.
pub fn tskey_base(id: u32) -> Option<crate::sock_tstamp::TcpTskeyBase> {
    let arc = lookup_tcb(id)?;
    let t = arc.lock();
    Some(crate::sock_tstamp::TcpTskeyBase {
        closed_or_listen: matches!(t.state, TcpState::Closed | TcpState::Listen),
        snd_una: t.snd_una,
        write_seq: t
            .send_buf
            .unacked_head_seq
            .wrapping_add(t.send_buf.len() as u32),
    })
}

/// Linux `tcp_recvmsg_locked` (net/ipv4/tcp.c). Queued data is returned
/// first, whatever the state. With nothing queued, in Linux's order:
/// `SOCK_DONE` (peer FIN received) → 0; pending `sk_err` → that errno
/// (once); `RCV_SHUTDOWN` → 0; CLOSED → `ENOTCONN`; otherwise `EAGAIN`.
/// A connection torn down by `tcp_done` has `RCV_SHUTDOWN` set, so after
/// its error has been reported, reads return 0.
pub fn recv_errno(id: u32, buf: &mut [u8]) -> Result<usize, i32> {
    recv_errno_flags(id, buf, false, None)
}

/// Bytes read and, when the socket asked for it, the segment's
/// `(software ns, hardware ns)` receive stamp.
pub type RecvTstamp = (usize, Option<(i64, Option<u64>)>);

/// [`recv_errno`] / [`recv_peek_errno`] that also returns the receive
/// timestamps of the last segment the read copied from
/// (`tcp_update_recv_tstamps`: `skb->tstamp` and the hardware stamp), for
/// `tcp_recv_timestamp`.
pub fn recv_errno_tstamp(id: u32, buf: &mut [u8], peek: bool) -> Result<RecvTstamp, i32> {
    let mut stamp = None;
    let n = recv_errno_flags(id, buf, peek, Some(&mut stamp))?;
    Ok((n, stamp))
}

/// The socket on connection `id` wants receive timestamps (`on`), or no
/// longer does: from now on every queued segment keeps its arrival and
/// hardware stamps until read.
pub fn set_rx_tstamp(id: u32, on: bool) {
    if let Some(arc) = lookup_tcb(id) {
        super::tstamp::set_rx_enabled(&mut arc.lock(), on);
    }
}

/// [`recv_errno`] with `MSG_PEEK`: queued bytes are copied but stay queued
/// (`tcp_recvmsg_locked` with `MSG_PEEK` leaves `copied_seq` alone), so no
/// window update follows. EOF and error reporting are the same.
pub fn recv_peek_errno(id: u32, buf: &mut [u8]) -> Result<usize, i32> {
    recv_errno_flags(id, buf, true, None)
}

fn recv_errno_flags(
    id: u32,
    buf: &mut [u8],
    peek: bool,
    stamp: Option<&mut Option<(i64, Option<u64>)>>,
) -> Result<usize, i32> {
    let Some(arc) = lookup_tcb(id) else {
        // `tcp_done` set RCV_SHUTDOWN. SOCK_DONE is checked before
        // `sk_err`, so after a FIN the error stays pending (for a send).
        return recv_dead(id, buf, peek);
    };
    let mut t = arc.lock();
    if t.state == TcpState::Listen {
        return Err(errno::ENOTCONN as i32);
    }
    // `inet_recvmsg` → `sock_rps_record_flow(sk)` (TCP_ESTABLISHED only).
    if t.state == TcpState::Established {
        crate::rps::sock_rps_record_flow(id);
    }
    if buf.is_empty() {
        return Ok(0);
    }
    // A reader that wants the stamps has the connection keep them from now
    // on (an `SO_TIMESTAMP` set after the connection was wired).
    if stamp.is_some() && t.tstamp.as_ref().is_none_or(|s| !s.rx_enabled()) {
        super::tstamp::set_rx_enabled(&mut t, true);
    }
    // `copied_seq`: the first unread byte (`rcv_nxt` counts a received
    // FIN's sequence number too).
    let copied_seq = t
        .rcv_nxt
        .wrapping_sub(t.recv_buf.in_order_len() as u32)
        .wrapping_sub(u32::from(t.fin_received));
    if peek {
        let n = t.recv_buf.peek(buf);
        if n > 0 {
            if let Some(stamp) = stamp {
                let last = copied_seq.wrapping_add(n as u32 - 1);
                *stamp = super::tstamp::rx_tstamp(&mut t, last, None);
            }
            return Ok(n);
        }
    }
    let n = if peek { 0 } else { t.recv_buf.read(buf) };
    if n > 0 {
        // A consuming read forgets the segments it finished, with or
        // without a reader that wants their stamps.
        let last = copied_seq.wrapping_add(n as u32 - 1);
        let found = super::tstamp::rx_tstamp(&mut t, last, Some(copied_seq.wrapping_add(n as u32)));
        if let Some(stamp) = stamp {
            *stamp = found;
        }
        super::mem::settle(&mut t);
        rcv_space_adjust(&mut t, n);
        let ack = delack::is_due_after_read(&mut t, n);
        drop(t);
        if ack {
            send_ack(&arc, 0);
        }
        return Ok(n);
    }
    if t.fin_received {
        return Ok(0);
    }
    if let Some(e) = take_sk_err(&mut t) {
        return Err(e);
    }
    if t.rcv_shutdown || t.state == TcpState::TimeWait {
        return Ok(0);
    }
    if t.state == TcpState::Closed {
        return Err(errno::ENOTCONN as i32);
    }
    Err(errno::EAGAIN as i32)
}

/// Linux `inet_shutdown` (net/ipv4/af_inet.c) + `tcp_shutdown`: a socket
/// whose connection is gone (TCP_CLOSE — including one in TIME-WAIT, whose
/// user socket `tcp_time_wait` has already closed) reports `ENOTCONN`;
/// otherwise the shutdown bits are applied and a FIN is queued for
/// `SHUT_WR` / `SHUT_RDWR`. `how` validation (`EINVAL`) is the caller's.
pub fn shutdown_errno(id: u32, how: Shutdown) -> Result<(), i32> {
    let enotconn = errno::ENOTCONN as i32;
    let Some(arc) = lookup_tcb(id) else {
        return Err(enotconn);
    };
    let state = {
        let mut t = arc.lock();
        if matches!(t.state, TcpState::Closed | TcpState::TimeWait) {
            return Err(enotconn);
        }
        if matches!(how, Shutdown::Read | Shutdown::Both) {
            t.rcv_shutdown = true;
        }
        if matches!(how, Shutdown::Write | Shutdown::Both) {
            do_shutdown(&mut t, Shutdown::Write);
        }
        t.state
    };
    if matches!(state, TcpState::FinWait1 | TcpState::LastAck) {
        pump_send(&arc);
    }
    crate::readiness::notify(id as u64);
    Ok(())
}

/// `getsockopt(SO_ERROR)` (Linux `sk_getsockopt`, net/core/sock.c):
/// `sock_error()`, else the soft error, each cleared once read. 0 if none.
pub fn take_sock_error(id: u32) -> i32 {
    match lookup_tcb(id) {
        Some(arc) => {
            let mut t = arc.lock();
            if let Some(e) = take_sk_err(&mut t) {
                return e;
            }
            core::mem::take(&mut t.sk_err_soft)
        }
        None => take_tombstone(id).unwrap_or(0),
    }
}

/// Linux `sock_error`: the pending hard error, cleared on read.
fn take_sk_err(t: &mut Tcb) -> Option<i32> {
    let e = core::mem::take(&mut t.sk_err);
    (e != 0).then_some(e)
}

// ── Public API: shutdown / close ────────────────────────────────────

pub fn shutdown(id: u32, how: Shutdown) -> Result<(), ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    let mut t = arc.lock();
    do_shutdown(&mut t, how);
    let state = t.state;
    drop(t);
    if matches!(state, TcpState::FinWait1 | TcpState::LastAck) {
        // Make sure the FIN actually goes on the wire.
        pump_send(&arc);
    }
    Ok(())
}

fn do_shutdown(t: &mut Tcb, how: Shutdown) {
    match how {
        Shutdown::Read => {
            t.rcv_shutdown = true;
            t.recv_buf = RecvBuf::new(t.recv_buf.limit);
            super::mem::settle(t);
        }
        Shutdown::Write | Shutdown::Both => {
            t.send_shutdown = true;
            if !t.fin_sent
                && matches!(
                    t.state,
                    TcpState::Established | TcpState::SynReceived | TcpState::CloseWait
                )
            {
                t.fin_sent = true;
                // The FIN follows the LAST queued byte, not the last byte
                // already on the wire: data still in the send buffer goes
                // out first (RFC 9293 §3.10.4 "queue this until all
                // preceding SENDs have been segmentized"). Using `snd_nxt`
                // placed the FIN inside the unsent data, so it was never
                // sent and the peer's ACK of that data was mistaken for
                // the ACK of our FIN.
                t.fin_seq = t.snd_nxt.wrapping_add(t.send_buf.unsent_len() as u32);
                t.state = match t.state {
                    TcpState::CloseWait => TcpState::LastAck,
                    _ => TcpState::FinWait1,
                };
            }
            if matches!(how, Shutdown::Both) {
                t.rcv_shutdown = true;
                t.recv_buf = RecvBuf::new(t.recv_buf.limit);
                super::mem::settle(t);
            }
        }
    }
}

pub fn close(id: u32) -> Result<(), ()> {
    close_linger(id, false)
}

/// `SO_LINGER {1, secs>0}` close (#4083 item 6): Linux `tcp_close`
/// waits up to `linger` seconds for unsent/unacked data to be
/// ACKed before returning. Wait (pumping RX/timers like
/// `connect_wait`) until the send queue drains or the deadline
/// passes, then the normal FIN close. `{1,0}` keeps the RST path.
pub fn close_linger_wait(id: u32, linger_on: bool, linger_secs: u32) -> Result<(), ()> {
    if linger_on && linger_secs > 0 {
        if let Some(arc) = lookup_tcb(id) {
            let drained = |arc: &TcbArc<IrqSafeSpinLock<Tcb>>| {
                let t = arc.lock();
                t.send_buf.is_empty() && t.snd_una == t.snd_nxt
                    || matches!(t.state, TcpState::Closed | TcpState::TimeWait)
            };
            if !drained(&arc) {
                let deadline = narf_scheduler::narf_time::Deadline::after_ns(
                    u64::from(linger_secs).saturating_mul(1_000_000_000),
                );
                let _ = narf_scheduler::responsive_spin_until(
                    || {
                        while iface::drain_pump() {}
                        tick_retransmit(&arc);
                        drained(&arc)
                    },
                    deadline,
                );
            }
        }
    }
    close_linger(id, linger_on && linger_secs == 0)
}

/// Linux `tcp_close` for the last reference to a socket. `zero_linger` is
/// `SO_LINGER {1, 0}`.
///
/// - A listener, a connect that has not succeeded and a connection that is over
///   are gone at once, without a word.
/// - Unread received data is tossed and the connection reset
///   (`data_was_unread` → `tcp_send_active_reset`): the peer learns its
///   data was never consumed instead of seeing a clean FIN.
/// - Otherwise a zero linger time aborts (`tcp_disconnect`, which resets
///   every state `tcp_need_reset` names, and one with something unsent).
/// - Otherwise the normal FIN close; the connection is orphaned, so
///   FIN-WAIT-2 is bounded by `tcp_fin_timeout` (60 s) rather than waiting
///   for the peer's FIN forever ([`super::fin_wait`]).
pub fn close_linger(id: u32, zero_linger: bool) -> Result<(), ()> {
    // `sock_map_close` runs before `tcp_close`: what a sockmap verdict still
    // has to judge is not unread data.
    crate::tcp_bpf::unhash(id);
    release(id);
    let arc = lookup_tcb(id).ok_or(())?;
    let (gone, reset) = {
        let mut t = arc.lock();
        let quiet = matches!(t.state, TcpState::Listen | TcpState::SynSent) || t.is_over();
        let unread = !quiet && t.recv_buf.has_data();
        let unsent = t.send_buf.unsent_len() != 0 || (t.fin_sent && seq_leq(t.snd_nxt, t.fin_seq));
        let need_reset = needs_reset(t.state, unsent);
        if unread {
            mib::count(&t, Mib::AbortOnClose, 1);
        } else if zero_linger && !t.is_over() && t.state != TcpState::Listen {
            mib::count(&t, Mib::AbortOnData, 1);
        }
        let gone = quiet || unread || zero_linger;
        if !gone {
            t.orphan = true;
            do_shutdown(&mut t, Shutdown::Both);
            t.orphan_mark = Some(super::mem::Orphan::new());
        }
        (gone, unread || need_reset)
    };
    if gone {
        if reset {
            send_active_reset(&arc);
        }
        {
            // `remove_tcb` ends a listener by its state.
            let mut t = arc.lock();
            if t.state != TcpState::Listen {
                snmp::closed(&t);
                t.state = TcpState::Closed;
                t.drop_cause = Some(DropCause::PeerReset);
            }
        }
        remove_tcb(id);
        return Ok(());
    }
    if fin_wait::closed(&arc) {
        return Ok(());
    }
    pump_send(&arc);
    abort_orphan_past_limits(&arc);
    Ok(())
}

/// `tcp_check_oom` for orphan `arc`, in `tcp_close` and whenever it sends
/// something again (`tcp_out_of_resources`): past the limits its connection is
/// reset and gone. Whether that happened.
fn abort_orphan_past_limits(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) -> bool {
    let past = orphan_past_limits(&mut arc.lock());
    if past {
        reset_orphan(arc);
    }
    past
}

/// Whether `t` is an orphan past the limits, for [`reset_orphan`] to end. It is
/// not one of the counted any more then.
fn orphan_past_limits(t: &mut Tcb) -> bool {
    // One that the network has complained about goes earlier.
    let shift = u32::from(t.sk_err_soft != 0);
    let past = t.orphan_mark.is_some() && super::mem::orphan_must_go(t, shift);
    if past {
        t.orphan_mark = None;
    }
    past
}

pub(super) fn reset_orphan(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    send_active_reset(arc);
    let id = {
        let mut t = arc.lock();
        t.state = TcpState::Closed;
        t.drop_cause = Some(DropCause::RetransmitGiveUp);
        t.id
    };
    remove_tcb(id);
}

/// `tcp_send_active_reset`: tell the peer that the connection is over.
pub(super) fn send_active_reset(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let (seq, ack) = {
        let t = arc.lock();
        (acceptable_seq(&t), t.rcv_nxt)
    };
    send_rst(arc, seq, ack, true);
}

// ── Public API: setsockopt / getsockopt ─────────────────────────────

/// Store an option of the connection. It sends nothing: [`push_pending`] does after
/// TCP_NODELAY and TCP_CORK.
pub fn setsockopt_int(id: u32, opt: i32, val: i32) -> Result<(), ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    let mut t = arc.lock();
    match opt {
        TCP_NODELAY => rate::set_nodelay(&mut t, val != 0),
        TCP_KEEPALIVE => {
            keepalive::switch(&mut t, val != 0);
        }
        TCP_KEEPIDLE => {
            t.keepalive_idle_ns = (val as u64).saturating_mul(1_000_000_000);
            keepalive::idle_time_set(&mut t);
        }
        TCP_KEEPINTVL => {
            t.keepalive_intvl_ns = (val as u64).saturating_mul(1_000_000_000);
        }
        TCP_KEEPCNT => {
            t.keepalive_cnt = val.clamp(0, 255) as u8;
        }
        TCP_USER_TIMEOUT => {
            t.user_timeout_ns = (val as u64).saturating_mul(1_000_000);
            t.tcp_timer_reduce();
        }
        TCP_LINGER2 => {
            // Linux `tcp_sock_set_linger2`: negative disables,
            // positive clamps to TCP_FIN_TIMEOUT_MAX/HZ (120 s).
            t.linger2_secs = if val < 0 { -1 } else { val.min(120) };
        }
        TCP_QUICKACK => delack::set_quickack(&mut t, val),
        TCP_MAXSEG => {
            // `tcp_sock_set_maxseg`.
            t.opts.user_mss = match val {
                0 => 0,
                val => val.clamp(i32::from(TCP_MIN_MSS), 32_767) as u16,
            };
        }
        TCP_CORK => rate::set_cork(&mut t, val != 0),
        // 0 is a socket that did not set it (`icsk_syn_retries`).
        TCP_SYNCNT => t.syn_retries = val.clamp(0, 127) as u8,
        TCP_RTO_MAX_MS => {
            if !(1_000..=120_000).contains(&val) {
                return Err(());
            }
            t.rtt.rto_max_ns = val as u64 * 1_000_000;
        }
        TCP_RTO_MIN_US => {
            // At least `TCP_TIMEOUT_MIN`, two jiffies.
            if !(2_000..=200_000).contains(&val) {
                return Err(());
            }
            t.rtt.rto_min_ns = val as u64 * 1_000;
        }
        TCP_DEFER_ACCEPT => t.defer_accept = defer::secs_to_retrans(val),
        TCP_WINDOW_CLAMP => window::set_clamp(&mut t, val),
        TCP_THIN_LINEAR_TIMEOUTS => t.thin_linear_timeouts = val != 0,
        // Current Linux retains this legacy option as an accepted no-op.
        TCP_THIN_DUPACK => {}
        TCP_NOTSENT_LOWAT => t.notsent_lowat = val as u32,
        _ => return Err(()),
    }
    Ok(())
}

/// Apply a user-locked `SO_SNDBUF` / `SO_RCVBUF` (`sk_userlocks`) to the
/// connection's queues. `snd` is `sk_sndbuf`, the doubled value
/// getsockopt reports: Linux queues send data while `sk_wmem_queued <
/// sk_sndbuf`, and large writes cost about their payload. `rcv` is
/// `sk_rcvbuf`; Linux advertises `tcp_win_from_space(sk_rcvbuf)`, half of it
/// at the default scaling ratio (`TCP_DEFAULT_SCALING_RATIO`), so that half
/// is the receive buffer here. A smaller receive buffer than what is queued
/// just closes the window until the reader catches up.
pub fn set_buffer_limits(id: u32, snd: Option<u32>, rcv: Option<u32>) -> Result<(), ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    let notify = {
        let mut t = arc.lock();
        let before = t.user_can_write();
        // `sock_setsockopt` sets SOCK_SNDBUF_LOCK / SOCK_RCVBUF_LOCK with
        // the size: autotuning never overrides an explicit request.
        if let Some(snd) = snd {
            t.send_buf.limit = (snd as usize).max(1);
            t.sndbuf_locked = true;
        }
        if let Some(rcv) = rcv {
            t.recv_buf.limit = ((rcv / 2) as usize).max(1);
            t.rcv_space.locked = true;
        }
        !before && t.user_can_write()
    };
    if notify {
        crate::readiness::notify(id as u64);
    }
    Ok(())
}

/// `SO_RCVLOWAT`: a reader waits for `bytes`, 1 at least.
pub fn set_rcvlowat(id: u32, bytes: i32) -> Result<(), ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    window::set_rcvlowat(&mut arc.lock(), bytes.max(1) as u32);
    // It may wait for less now (`tcp_data_ready`).
    crate::readiness::notify(id as u64);
    Ok(())
}

pub fn setsockopt_str(id: u32, opt: i32, val: &str) -> Result<(), ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    let mut t = arc.lock();
    match opt {
        TCP_CONGESTION => {
            // `TCP_CONGESTION` is a name-keyed install. The Linux
            // surface is uncapped; we bootstrap an authority here so
            // the cap-gated install path runs on every setsockopt.
            // Userspace gating happens at the syscall boundary (a
            // future Wave-I will pass an explicit cap through).
            let cap = Cap::<Cc, Grant>::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)");
            let boxed: Box<dyn CongestionControl> = match val {
                "cubic" => install_cc(&cap, Cubic).map_err(|_| ())?,
                "reno" => install_cc(&cap, Reno).map_err(|_| ())?,
                "bbr" => install_cc(&cap, Bbr).map_err(|_| ())?,
                _ => return Err(()),
            };
            // The one that it has goes on with what it knows.
            if t.cc.name() != val {
                let (now, snd_nxt) = (narf_scheduler::narf_time::monotonic_ns(), t.snd_nxt);
                t.cong.reset_model(now, snd_nxt);
                t.cc = boxed;
            }
            Ok(())
        }
        _ => Err(()),
    }
}

pub fn getsockopt_int(id: u32, opt: i32) -> Result<i32, ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    let t = arc.lock();
    let v = match opt {
        TCP_NODELAY => (!t.nagle_enabled) as i32,
        TCP_KEEPALIVE => t.keepalive_enabled as i32,
        TCP_KEEPIDLE => (tunables::keepalive_idle_ns(&t) / 1_000_000_000) as i32,
        TCP_KEEPINTVL => (tunables::keepalive_intvl_ns(&t) / 1_000_000_000) as i32,
        TCP_KEEPCNT => i32::from(tunables::keepalive_probes(&t)),
        TCP_USER_TIMEOUT => (t.user_timeout_ns / 1_000_000) as i32,
        TCP_LINGER2 => tunables::linger2_secs(&t),
        TCP_MAXSEG => dst::shown_mss(&t),
        TCP_QUICKACK => i32::from(!delack::in_pingpong_mode(&t)),
        TCP_CORK => t.cork_enabled as i32,
        TCP_SYNCNT => match t.syn_retries {
            0 => t.ctl.syn_retries.int(),
            n => i32::from(n),
        },
        TCP_RTO_MAX_MS => (t.rtt.rto_max_ns / 1_000_000) as i32,
        TCP_RTO_MIN_US => (t.rtt.rto_min_ns / 1_000) as i32,
        TCP_DEFER_ACCEPT => defer::retrans_to_secs(t.defer_accept),
        TCP_WINDOW_CLAMP => window::clamp(&t) as i32,
        TCP_THIN_LINEAR_TIMEOUTS => t.thin_linear_timeouts as i32,
        TCP_THIN_DUPACK => 0,
        TCP_NOTSENT_LOWAT => t.notsent_lowat as i32,
        _ => return Err(()),
    };
    Ok(v)
}

pub fn getsockopt_cong(id: u32) -> Result<&'static str, ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    let t = arc.lock();
    Ok(t.cc.name())
}

/// Cap-gated, per-socket cc install. Replaces the boxed policy on the
/// named TCB. `cap` is checked for liveness; revoking the install
/// cap disables further swaps on every TCB.
pub fn set_congestion_control<C: CongestionControl>(
    id: u32,
    cap: &Cap<Cc, Grant>,
    cc: C,
) -> Result<(), CcError> {
    let arc = lookup_tcb(id).ok_or(CcError::AuthorityRevoked)?;
    let boxed = install_cc(cap, cc)?;
    let mut t = arc.lock();
    t.cc = boxed;
    Ok(())
}

// ── Segment build / send ────────────────────────────────────────────

/// Construct the bytes for an Ethernet+IPv4+TCP frame carrying
/// `payload`. Used by every outbound path.
/// Total bytes an IPv4 TCP frame with `opt_len` option bytes and `payload_len`
/// data occupies — the size to allocate / acquire before building.
fn ipv4_frame_len(opt_len: usize, payload_len: usize) -> usize {
    ETH_HDR_LEN + IPV4_HDR_LEN + TCP_HDR_MIN + opt_len + payload_len
}

/// Build a complete Ethernet/IPv4/TCP frame into `out` (which must be at least
/// [`ipv4_frame_len`] bytes). The zero-copy TX path builds straight into a DMA
/// buffer's payload here; the `Vec`-returning [`build_frame`] wraps it.
#[allow(clippy::too_many_arguments)]
fn build_frame_into(
    out: &mut [u8],
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: Vec<u8>,
    payload: &[u8],
    offload_csum: bool,
    urgent_ptr: u16,
) {
    let opt_len = options.len();
    let tcp_hdr_len = TCP_HDR_MIN + opt_len;
    let total = ipv4_frame_len(opt_len, payload.len());
    let frame = &mut out[..total];
    let ip_total = (IPV4_HDR_LEN + tcp_hdr_len + payload.len()) as u16;
    let _ = write_eth_header(frame, dst_mac, src_mac, ETHERTYPE_IPV4);
    let _ = write_ipv4_header(
        &mut frame[ETH_HDR_LEN..],
        ip_total,
        IP_PROTO_TCP,
        src_ip,
        dst_ip,
    );
    pkt::set_ipv4_checksum(&mut frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]);
    let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
    let hdr = TcpHeader {
        src_port,
        dst_port,
        sequence: seq,
        acknowledgement: ack,
        header_len: tcp_hdr_len as u8,
        flags,
        window,
        checksum: 0,
        urgent_ptr,
        options,
    };
    let bytes = hdr.encode();
    frame[tcp_off..tcp_off + bytes.len()].copy_from_slice(&bytes);
    frame[tcp_off + bytes.len()..tcp_off + bytes.len() + payload.len()].copy_from_slice(payload);
    // Patch the 2-byte TCP checksum in place (offset 16 of the TCP header).
    // With checksum offload (egress advertises tx_checksum), write only the
    // cheap pseudo-header seed and let hardware fold in the payload sum; the
    // field then satisfies `ip_checksum(segment_with_seed) == full checksum`.
    // Otherwise compute the full software checksum over the whole segment.
    let cs = if offload_csum {
        crate::pkt_tcp::ipv4_tcp_pseudo_seed(src_ip, dst_ip, (tcp_hdr_len + payload.len()) as u16)
    } else {
        let segment = &frame[tcp_off..tcp_off + tcp_hdr_len + payload.len()];
        ipv4_pseudo_checksum(src_ip, dst_ip, segment)
    };
    frame[tcp_off + 16..tcp_off + 18].copy_from_slice(&cs.to_be_bytes());
}

#[allow(clippy::too_many_arguments)]
fn build_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: Vec<u8>,
    payload: &[u8],
    offload_csum: bool,
    urgent_ptr: u16,
) -> Vec<u8> {
    let mut frame = vec![0u8; ipv4_frame_len(options.len(), payload.len())];
    build_frame_into(
        &mut frame,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        window,
        options,
        payload,
        offload_csum,
        urgent_ptr,
    );
    frame
}

/// Total bytes an Ethernet/IPv6/TCP frame occupies — the size to allocate /
/// acquire before building.
fn ipv6_frame_len(opt_len: usize, payload_len: usize) -> usize {
    ETH_HDR_LEN + crate::pkt_ipv6::IPV6_HDR_LEN + TCP_HDR_MIN + opt_len + payload_len
}

/// Build a complete Ethernet/IPv6/TCP frame into `out` (≥ [`ipv6_frame_len`]
/// bytes) — the IPv6 counterpart to [`build_frame_into`]. Writes the L2 header,
/// the IPv6 fixed header, then the TCP header + payload, and patches the TCP
/// checksum over the segment. The zero-copy TX path builds straight into a DMA
/// buffer here; [`build_frame6`] wraps it for the `Vec` path. The extension
/// headers in `front`, if there are any, are in addition to that length.
#[allow(clippy::too_many_arguments)]
fn build_frame6_into(
    out: &mut [u8],
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    hop_limit: u8,
    options: Vec<u8>,
    payload: &[u8],
    offload_csum: bool,
    urgent_ptr: u16,
    front: Option<&Front>,
) {
    use crate::pkt_ipv6::{Ipv6Header, IPV6_HDR_LEN, NEXT_HEADER_TCP};
    let tcp_hdr_len = TCP_HDR_MIN + options.len();
    let seg_len = tcp_hdr_len + payload.len();
    let (first_hop, next_header, headers) = match front {
        Some(front) => (front.first_hop, front.next_header, &front.bytes[..]),
        None => (dst_ip, NEXT_HEADER_TCP, &[][..]),
    };
    let seg_off = ETH_HDR_LEN + IPV6_HDR_LEN + headers.len();
    let total = seg_off + seg_len;
    let frame = &mut out[..total];
    let _ = write_eth_header(frame, dst_mac, src_mac, crate::pkt::ETHERTYPE_IPV6);
    let ip = Ipv6Header {
        version: 6,
        traffic_class: 0,
        flow_label: 0,
        payload_length: (headers.len() + seg_len) as u16,
        next_header,
        hop_limit,
        src_ip,
        dst_ip: first_hop,
    };
    frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV6_HDR_LEN].copy_from_slice(&ip.encode());
    frame[ETH_HDR_LEN + IPV6_HDR_LEN..seg_off].copy_from_slice(headers);
    let hdr = TcpHeader {
        src_port,
        dst_port,
        sequence: seq,
        acknowledgement: ack,
        header_len: tcp_hdr_len as u8,
        flags,
        window,
        checksum: 0,
        urgent_ptr,
        options,
    };
    let bytes = hdr.encode();
    frame[seg_off..seg_off + bytes.len()].copy_from_slice(&bytes);
    frame[seg_off + bytes.len()..seg_off + bytes.len() + payload.len()].copy_from_slice(payload);
    // See `build_frame_into`: offload writes only the pseudo-header seed.
    let checksum = if offload_csum {
        crate::pkt_ipv6::pseudo_seed(src_ip, dst_ip, NEXT_HEADER_TCP, seg_len as u32)
    } else {
        crate::pkt_ipv6::pseudo_checksum(
            src_ip,
            dst_ip,
            NEXT_HEADER_TCP,
            &frame[seg_off..seg_off + seg_len],
        )
    };
    frame[seg_off + 16..seg_off + 18].copy_from_slice(&checksum.to_be_bytes());
}

#[allow(clippy::too_many_arguments)]
fn build_frame6(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    hop_limit: u8,
    options: Vec<u8>,
    payload: &[u8],
    offload_csum: bool,
    urgent_ptr: u16,
    front: Option<&Front>,
) -> Vec<u8> {
    let headers = front.map_or(0, |front| front.bytes.len());
    let mut frame = vec![0u8; ipv6_frame_len(options.len(), payload.len()) + headers];
    build_frame6_into(
        &mut frame,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        window,
        hop_limit,
        options,
        payload,
        offload_csum,
        urgent_ptr,
        front,
    );
    frame
}

/// The skb fields a connection's segments carry for queue selection and
/// the qdisc: `skb->priority = sk->sk_priority`, the transmit hash and the
/// queue that the connection is on.
fn tcb_skb_info(t: &Tcb) -> crate::iface::TxSkbInfo {
    crate::iface::TxSkbInfo {
        priority: t.priority,
        hash: t.txhash.hash,
        queue: t.tx_bind.as_ref().map(|bind| bind.queue),
        ..Default::default()
    }
}

/// `SO_PRIORITY` (and `IP_TOS` through `rt_tos2priority`) on a connection:
/// `sk->sk_priority`, read by every segment sent from now on. A connection
/// bound to a transmit queue keeps it (`sk_tx_queue_get`), as Linux keeps
/// the socket's cached queue.
pub fn set_priority(id: u32, priority: u32) -> Result<(), ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    arc.lock().priority = priority;
    Ok(())
}

/// `SO_INCOMING_CPU` of the connection `id`: the CPU that its last segment came in on,
/// if [`set_incoming_cpu`] was not called since; -1 when there is neither.
pub fn incoming_cpu(id: u32) -> Option<i32> {
    Some(lookup_tcb(id)?.lock().incoming_cpu)
}

/// `setsockopt(SO_INCOMING_CPU)` on the connection `id`. It counts until a segment comes.
pub fn set_incoming_cpu(id: u32, cpu: i32) {
    if let Some(arc) = lookup_tcb(id) {
        arc.lock().incoming_cpu = cpu;
    }
}

/// `IP_TTL`, `IP_TOS`, `IP_MINTTL`, `IP_MTU_DISCOVER` and what IPv6 has for them,
/// on a connection or a listener: for every segment from now on.
pub fn set_ip_fields(id: u32, fields: IpFields) {
    if let Some(arc) = lookup_tcb(id) {
        ip_fields::set(&mut arc.lock(), fields);
    }
}

/// The mark of connection or listener `id` (`sk_mark`).
pub fn mark_of(id: u32) -> Option<u32> {
    lookup_tcb(id).map(|arc| arc.lock().route_by.mark)
}

/// What connection or listener `id` has for them.
pub fn ip_fields_of(id: u32) -> Option<IpFields> {
    lookup_tcb(id).map(|arc| arc.lock().ip)
}

/// Charge connection `id` to the memory cgroup of its socket: the one that
/// connected or listened, or that `accept` made (`sk->sk_memcg`).
pub fn set_memcg(id: u32, memcg: SockMemcg) {
    if let Some(arc) = lookup_tcb(id) {
        arc.lock().mem.adopt(memcg);
    }
}

/// SO_REUSEADDR, SO_REUSEPORT and the owner of a connection or a listener:
/// who may be bound to its port beside it.
pub fn set_port_sharing(id: u32, sharing: PortSharing) -> Result<(), ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    let mut t = arc.lock();
    t.port_sharing = sharing;
    if t.state != TcpState::Listen {
        port_users::set_reuseaddr(t.net_ns_id, t.local_port, id, sharing.reuseaddr);
    }
    Ok(())
}

/// `SO_MARK` and `IP_TOS` on a connection: the rules may route it another way
/// from now on (`sk_dst_reset`, `inet_csk_rebuild_route`). An IPv6 one keeps the
/// traffic class that it has.
pub fn set_route_by(id: u32, mut by: crate::route::RouteBy) -> Result<(), ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    {
        let mut t = arc.lock();
        if t.is_ipv6 && t.remote_port != 0 {
            by.tos = t.route_by.tos;
        }
        if t.route_by == by {
            return Ok(());
        }
        t.route_by = by;
        if t.remote_port == 0 || t.unheard {
            return Ok(());
        }
    }
    // One that finds no route looks again with each segment.
    let _ = dst_reset(&arc);
    Ok(())
}

fn way_of(t: &Tcb) -> Way {
    Way {
        net_ns_id: t.net_ns_id,
        oif: t.oif,
        by: t.route_by,
        // A listener has none.
        txhash: match t.state {
            TcpState::Listen => 0,
            _ => t.txhash.hash,
        },
        ..Way::default()
    }
}

/// The device connection or listener `id` is bound to (`sk_bound_dev_if`), 0
/// for none.
pub fn bound_device(id: u32) -> u32 {
    lookup_tcb(id).map_or(0, |arc| arc.lock().oif)
}

/// `SO_BINDTODEVICE` on a socket the stack holds (`sock_bindtoindex_locked`):
/// from now on it takes only what arrives on the device `oif`, or on any for
/// 0. A connection leaves by the route it has with that (`sk_dst_reset`), to
/// the neighbour on it.
pub fn set_bound_device(id: u32, oif: u32) {
    let Some(arc) = lookup_tcb(id) else {
        return;
    };
    let (net_ns_id, is_ipv6, local, remote, local6, remote6) = {
        let mut t = arc.lock();
        if t.oif == oif {
            return;
        }
        t.oif = oif;
        if t.state == TcpState::Listen {
            drop(t);
            // It has the cookies of another group now.
            share_synq_overflow(&arc);
            return;
        }
        (
            t.net_ns_id,
            t.is_ipv6,
            (t.local_addr, t.local_port),
            (t.remote_addr, t.remote_port),
            t.local_addr6,
            t.remote_addr6,
        )
    };
    // One that finds no route looks again with each segment.
    let _ = dst_reset(&arc);
    if is_ipv6 {
        let key = (net_ns_id, remote6, remote.1, local6, local.1);
        if let Some(map) = CONN_INDEX6.lock().as_mut() {
            conn_map_rebind(map, key, &arc, oif);
        }
    } else {
        let key = conn_key(net_ns_id, remote.0, remote.1, local.0, local.1);
        if let Some(map) = CONN_INDEX[conn_shard(&key)].lock().as_mut() {
            conn_map_rebind(map, key, &arc, oif);
        }
    }
}

/// `SO_MAX_PACING_RATE` on a connection: `sk->sk_max_pacing_rate`,
/// the ceiling `tcp_update_pacing_rate` applies from the next segment
/// (`sk->sk_pacing_rate` is also pulled down at once, as
/// `sk_setsockopt` does).
pub fn set_max_pacing_rate(id: u32, rate: u64) -> Result<(), ()> {
    let arc = lookup_tcb(id).ok_or(())?;
    let mut t = arc.lock();
    t.max_pacing_rate = rate;
    t.pacing_rate = t.pacing_rate.min(rate);
    Ok(())
}

fn iface_for_tcb(t: &Tcb) -> Option<crate::iface::NetIfaceSnapshot> {
    if t.unheard {
        return iface::lookup_in(t.net_ns_id, "lo");
    }
    if let Some(egress) = &t.egress {
        let dev = iface::lookup_uid(egress.dev.uid);
        let mut dev = dev.filter(|dev| dev.net_ns_id == t.net_ns_id)?;
        if t.is_ipv6 {
            // As in [`route6`].
            dev.mtu = crate::ipv6::conf::mtu(&dev);
            ext_headers::limit_offloads(t, &mut dev);
        }
        return Some(dev);
    }
    if !t.is_ipv6 {
        if t.oif != 0 {
            return iface::by_index_in(t.net_ns_id, t.oif);
        }
        let (local, peer) = ((t.local_addr, t.local_port), (t.remote_addr, t.remote_port));
        let route = iface::ethernet_route_for(flow4(&way_of(t), local, peer), 0);
        return route.ok().map(|route| route.dev);
    }
    let (mut dev, _) = route6(t.net_ns_id, &routed_to(t), t.oif, &flow6(t)).ok()?;
    ext_headers::limit_offloads(t, &mut dev);
    Some(dev)
}

/// `__sk_dst_check`, `__ip_queue_xmit`, `inet6_csk_xmit`: the device that the next segment
/// leaves by. If the routes have changed since the connection found its way, or its device is
/// gone, it looks for one again, and one that finds none does so with each segment.
fn way_out(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) -> Option<iface::NetIfaceSnapshot> {
    {
        let mut t = arc.lock();
        if t.unheard {
            return iface_for_tcb(&t);
        }
        if !t.neigh.route_is_lost && !way::is_obsolete(&mut t) {
            let dev = iface_for_tcb(&t);
            if dev.is_some() {
                return dev;
            }
        }
    }
    let found = dst_reset(arc);
    let mut t = arc.lock();
    let Err(errno) = found else {
        return iface_for_tcb(&t);
    };
    if t.is_ipv6 {
        // [`route6`] has counted the segment.
        t.sk_err_soft = errno;
    } else if t.state != TcpState::TimeWait {
        // `ip_send_unicast_reply` counts none.
        crate::ip_mib::count(t.net_ns_id, crate::ip_mib::Ip::OutNoRoutes);
    }
    None
}

/// What the headers of a connection's segments say, taken from it before a frame
/// is built: a super-frame is long, and encrypted here for kTLS, so that is done
/// with the connection unlocked.
struct FrameEnds {
    tls_tx: Option<Arc<crate::ktls::device::TlsDevCtx>>,
    /// The transmit queue it is bound to.
    tx_queue: Option<u16>,
    info: crate::iface::TxSkbInfo,
    is_ipv6: bool,
    local_addr: [u8; 4],
    local_addr6: [u8; 16],
    local_port: u16,
    remote_addr: [u8; 4],
    remote_addr6: [u8; 16],
    remote_port: u16,
    remote_mac: [u8; 6],
    /// The extension headers of the socket, where the segment has them.
    headers: Option<Arc<TxHeaders>>,
}

impl FrameEnds {
    /// Those of a segment of `t`. If it `answers` one, with none of what the socket has for
    /// its packets, there are no extension headers (`tcp_v6_send_response`).
    fn of(t: &Tcb, answers: bool) -> Self {
        Self {
            tls_tx: t.tls_tx.clone(),
            tx_queue: t.tx_bind.as_ref().map(|bind| bind.queue),
            info: tcb_skb_info(t),
            is_ipv6: t.is_ipv6,
            local_addr: t.local_addr,
            local_addr6: t.local_addr6,
            local_port: t.local_port,
            remote_addr: t.remote_addr,
            remote_addr6: t.remote_addr6,
            remote_port: t.remote_port,
            remote_mac: t.remote_mac,
            headers: match answers {
                true => None,
                false => t.ext_headers.get().filter(|_| t.is_ipv6),
            },
        }
    }

    /// What is between the headers of IPv6 and TCP.
    fn front(&self) -> Option<Front> {
        let headers = self.headers.as_deref()?;
        (!headers.is_empty()).then(|| headers.front(&self.remote_addr6, IP_PROTO_TCP))
    }
}

#[allow(clippy::too_many_arguments)]
fn build_tcb_frame(
    dev: &iface::NetIfaceSnapshot,
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    src_mac: [u8; 6],
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: Vec<u8>,
    payload: &[u8],
    offload_csum: bool,
    urgent_ptr: u16,
) -> TxFrame {
    let ends = {
        let t = arc.lock();
        FrameEnds::of(&t, ip_fields::is_request(&t) && flags & FLAG_SYN == 0)
    };
    let mut frame = build_unstamped_frame(
        dev,
        &ends,
        src_mac,
        seq,
        ack,
        flags,
        window,
        options,
        payload,
        offload_csum,
        urgent_ptr,
    );
    ip_fields::stamp(&arc.lock(), flags, false, frame.bytes_mut());
    frame
}

/// [`build_tcb_frame`] with the IP header of a socket that says nothing for it.
#[allow(clippy::too_many_arguments)]
fn build_unstamped_frame(
    dev: &iface::NetIfaceSnapshot,
    t: &FrameEnds,
    src_mac: [u8; 6],
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: Vec<u8>,
    payload: &[u8],
    offload_csum: bool,
    urgent_ptr: u16,
) -> TxFrame {
    // `sk_validate_xmit_skb` (kTLS device offload): the offloading device
    // gets the plaintext through its driver step, any other device the
    // software-encrypted record bytes; a segment that cannot be encrypted
    // is dropped (an empty frame is discarded by the emitter) and TCP
    // retransmits what is still unacknowledged.
    let tls_payload;
    let payload = match t.tls_tx.as_ref() {
        Some(ctx) if !payload.is_empty() => match ctx.validate_xmit(dev, seq, payload) {
            Ok(Some(p)) => {
                tls_payload = p;
                &tls_payload[..]
            }
            Ok(None) => payload,
            Err(_) => return TxFrame::Owned(Vec::new()),
        },
        _ => payload,
    };
    // When the egress iface offers zero-copy TX and a pool buffer is big
    // enough for this frame, build straight into it — no copy before the DMA.
    // A TSO super-frame larger than the pool buffer, or a non-zero-copy iface,
    // falls through to the `Vec` path (byte-for-byte the pre-P-F behaviour).
    // Both v4 and v6 take the zero-copy path; they differ only in the builder.
    let front = t.front();
    let headers = front.as_ref().map_or(0, |front| front.bytes.len());
    let hop_limit = if t.is_ipv6 {
        if crate::ipv6_stack::is_discarded(dev) {
            return TxFrame::Owned(Vec::new());
        }
        // `ip6_xmit`.
        let len = ipv6_frame_len(options.len(), payload.len()) + headers - ETH_HDR_LEN;
        crate::ipv6::mib::of(dev.net_ns_id, &dev.name).sent(len, false, true);
        crate::ipv6::conf::hop_limit(dev.net_ns_id, &dev.name)
    } else {
        0
    };
    let total = if t.is_ipv6 {
        ipv6_frame_len(options.len(), payload.len()) + headers
    } else {
        ipv4_frame_len(options.len(), payload.len())
    };
    if dev.zero_copy_tx() {
        // A connection bound to a transmit queue builds in that queue's
        // pool: the frame is posted on that queue's ring and its buffer
        // recycled there, so each pool covers only its own ring. Before the
        // binding exists (the handshake and the first data segment) the
        // pool is the one of the queue the driver will post the flow on —
        // the queue the binding then takes — as Linux picks a socket's
        // queue once (`netdev_pick_tx`) for every skb it sends.
        let bound = t
            .tx_queue
            .filter(|&queue| usize::from(queue) < dev.tx_pool_queues());
        let frame = if let Some(queue) = bound {
            dev.tx_acquire_on_queue(total, queue)
        } else if t.is_ipv6 {
            dev.tx_acquire_ipv6_flow(
                total,
                t.local_addr6,
                t.remote_addr6,
                t.local_port,
                t.remote_port,
                t.info,
            )
        } else {
            dev.tx_acquire_ipv4_flow(
                total,
                t.local_addr,
                t.remote_addr,
                t.local_port,
                t.remote_port,
                t.info,
            )
        };
        if let Some(mut f) = frame {
            if t.is_ipv6 {
                build_frame6_into(
                    f.payload_mut(),
                    src_mac,
                    t.remote_mac,
                    t.local_addr6,
                    t.remote_addr6,
                    t.local_port,
                    t.remote_port,
                    seq,
                    ack,
                    flags,
                    window,
                    hop_limit,
                    options,
                    payload,
                    offload_csum,
                    urgent_ptr,
                    front.as_ref(),
                );
            } else {
                build_frame_into(
                    f.payload_mut(),
                    src_mac,
                    t.remote_mac,
                    t.local_addr,
                    t.remote_addr,
                    t.local_port,
                    t.remote_port,
                    seq,
                    ack,
                    flags,
                    window,
                    options,
                    payload,
                    offload_csum,
                    urgent_ptr,
                );
            }
            return TxFrame::Dma(f);
        }
    }
    if t.is_ipv6 {
        TxFrame::Owned(build_frame6(
            src_mac,
            t.remote_mac,
            t.local_addr6,
            t.remote_addr6,
            t.local_port,
            t.remote_port,
            seq,
            ack,
            flags,
            window,
            hop_limit,
            options,
            payload,
            offload_csum,
            urgent_ptr,
            front.as_ref(),
        ))
    } else {
        TxFrame::Owned(build_frame(
            src_mac,
            t.remote_mac,
            t.local_addr,
            t.remote_addr,
            t.local_port,
            t.remote_port,
            seq,
            ack,
            flags,
            window,
            options,
            payload,
            offload_csum,
            urgent_ptr,
        ))
    }
}

/// `tcp_parse_options` for the peer's SYN or SYN-ACK. Without an MSS option it
/// takes segments of 536 bytes, over IPv6 of the 1220 that its least MTU leaves
/// (`mss_clamp`).
fn take_syn_options(t: &mut Tcb, parsed: &ParsedOptions) {
    let least = if t.is_ipv6 {
        1280 - 60
    } else {
        DEFAULT_PEER_MSS
    };
    t.opts.peer_mss = match t.opts.user_mss {
        // `tcp_connect_init`: "If user gave his TCP_MAXSEG, record it to clamp".
        own if own != 0 && t.state == TcpState::SynSent => own,
        _ => least,
    };
    let wscale = t.opts.our_wscale;
    t.opts.negotiate(parsed, wscale, &t.ctl);
    if let Some((tsval, _)) = parsed.timestamps {
        t.opts
            .store_ts_recent(tsval, narf_scheduler::narf_time::now_cycles());
    }
    // `tcp_sync_mss`.
    let mss = known_mss(t);
    t.cong.set_mss(mss);
}

/// The timestamp for a SYN or SYN-ACK about to be sent, noted for the check of
/// its echo.
fn syn_tsval(t: &mut Tcb) -> u32 {
    let first = t.syn_tsval.is_none();
    if first {
        t.opts.ts_offset = super::ts_offset::of(t);
    }
    let mut tsval = t.opts.tsval(tsval_now());
    if first && t.in_syn_queue && tsval == 0 {
        // `tcp_synack_options`: the echo of 0 would be none.
        tsval = u32::MAX;
    }
    t.syn_tsval = Some((t.syn_tsval.map_or(tsval, |(first, _)| first), tsval));
    tsval
}

/// Send our SYN, or with `ack_too` the SYN-ACK, for the first time or again.
/// `false` when the connection has no device to send on.
fn send_syn(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, ack_too: bool) -> bool {
    // Recorded before it is sent: over a loopback the answer is processed
    // before the transmission returns. The timer runs whatever becomes of the
    // frame (`tcp_connect`, `tcp_conn_request`): a connection that has lost its
    // route must end too.
    let tsval = {
        let mut t = arc.lock();
        if !ack_too && t.retx_queue.is_empty() {
            t.ctl.mib.count(TcpMib::ActiveOpens);
        }
        record_syn(&mut t, syn_flags(ack_too));
        syn_tsval(&mut t)
    };
    emit_syn(arc, ack_too, tsval)
}

fn syn_flags(ack_too: bool) -> u8 {
    if ack_too {
        FLAG_SYN | FLAG_ACK
    } else {
        FLAG_SYN
    }
}

/// Send a SYN, or with `ack_too` a SYN-ACK, whose timestamp is `our_ts`.
/// `false` when the connection has no device to send on.
fn emit_syn(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, ack_too: bool, our_ts: u32) -> bool {
    let Some(iface) = way_out(arc) else {
        return false;
    };
    let (our_iss, ack, mss, our_wscale, peer_tsval, policy) = {
        let mut t = arc.lock();
        // A listener's child has done so with the SYN that it answers.
        if !ack_too || t.total_retrans != 0 {
            dst::begin(&mut t, Some(iface.mtu));
        }
        (
            t.iss,
            t.rcv_nxt,
            t.opts.our_mss,
            t.opts.our_wscale,
            t.opts.ts_recent,
            // A SYN offers whatever the sysctls allow. A SYN-ACK may only echo what
            // the peer's SYN carried — `negotiate` ran before this and already
            // applied those same sysctls to it.
            match ack_too {
                true => SynOptionPolicy::for_synack(&t.opts),
                false => SynOptionPolicy::from_sysctls(&t.ctl),
            },
        )
    };
    // The TSecr of a SYN-ACK must echo the peer's most recent TSval
    // (captured into `ts_recent` from the incoming SYN), NOT the ACK
    // sequence number; that of a SYN is 0, or what the connection before this
    // one heard last (`tcp_twsk_unique`). A wrong TSecr makes a strict peer (a
    // real Linux host over tap; SLIRP regenerates timestamps so it masked this)
    // reject the SYN-ACK and RST the handshake.
    let opts = encode_syn_options(mss, our_wscale, our_ts, peer_tsval, policy);
    let window = window::syn_field(&arc.lock(), ack_too);
    let frame = build_tcb_frame(
        &iface,
        arc,
        iface.mac,
        our_iss,
        if ack_too { ack } else { 0 },
        syn_flags(ack_too),
        window,
        opts,
        &[],
        iface.offloads.tx_checksum,
        0,
    );
    emit_tcb_frame(arc, &iface, frame, offload_meta(&iface, None, false));
    true
}

/// Track our SYN or SYN-ACK in the retransmit queue (`tcp_connect`). Sent
/// again, by the timer or as the SYN-ACK of a simultaneous open
/// (`tcp_send_synack`), it has its record.
fn record_syn(t: &mut Tcb, flags: u8) {
    let iss = t.iss;
    let end = iss.wrapping_add(1);
    if let Some(syn) = t.retx_queue.front_mut() {
        syn.sent_at_cycles = narf_scheduler::narf_time::now_cycles();
        return;
    }
    if flags & FLAG_ACK == 0 {
        recovery::syn_sent(t);
    }
    t.snd_nxt = end;
    recovery::packets_sent(t, 1);
    queue_retransmit(t, iss, 1, flags, None);
}

pub(super) fn send_ack(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, extra_flags: u8) {
    let iface = match way_out(arc) {
        Some(i) => i,
        None => return,
    };
    let (seq, ack, window, opt_bytes, dsack, straight) = {
        let mut t = arc.lock();
        let window = window::select(&mut t);
        let dsack = t.sack_book.dsack();
        let blocks = t.sack_book.take_blocks();
        let opts = encode_data_options(&t.opts, tsval_now(), &blocks);
        delack::sent(&mut t);
        let straight = ip_fields::is_request(&t) && ext_headers::lead_elsewhere(&t);
        (acceptable_seq(&t), t.rcv_nxt, window, opts, dsack, straight)
    };
    if straight {
        // `tcp_v6_reqsk_send_ack`.
        let reply = Reply {
            seq,
            ack,
            flags: FLAG_ACK | extra_flags,
            window,
            options: opt_bytes,
        };
        answer_straight(arc, reply);
        return;
    }
    let frame = build_tcb_frame(
        &iface,
        arc,
        iface.mac,
        seq,
        ack,
        FLAG_ACK | extra_flags,
        window,
        opt_bytes,
        &[],
        iface.offloads.tx_checksum,
        0,
    );
    let refused = emit_tcb_frame_on(
        arc,
        &iface,
        frame,
        offload_meta(&iface, None, false),
        None,
        Sending::Plain,
    )
    .is_err();
    if refused && iface.tx_backpressure().is_some() {
        // Linux queues an ACK behind a stopped device queue in the qdisc;
        // there is none here, so do what `__tcp_send_ack` does when it
        // cannot send: leave the ACK owed and let the delayed-ACK timer
        // retry it.
        let mut t = arc.lock();
        t.sack_book.put_back(dsack);
        if t.delayed_ack_deadline_cycles == 0 {
            delack::send_in(&mut t, DELAYED_ACK_NS);
        }
    }
}

/// `tcp_acceptable_seq`: the sequence number of a segment without data. That
/// is SND.NXT, unless the peer has shrunk its window to end before it, by more
/// than the window scale rounds off: then the end of the window.
fn acceptable_seq(t: &Tcb) -> u32 {
    let wnd_end = t.snd_una.wrapping_add(t.snd_wnd);
    if seq_leq(t.snd_nxt, wnd_end) || t.snd_nxt.wrapping_sub(wnd_end) < (1u32 << t.opts.peer_wscale)
    {
        t.snd_nxt
    } else {
        wnd_end
    }
}

/// `tcp_v6_send_response`: `reply` of a connection whose routing header leads its segments
/// to another node first. An answer has no such header, and the way to the peer.
#[inline(never)]
fn answer_straight(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, reply: Reply) {
    let (way, peer, local, hdr) = {
        let t = arc.lock();
        let way = Way {
            tos: t.rcv_tos & !ip_fields::ECN_MASK,
            flow_label: match reply.flags & FLAG_RST {
                0 => 0,
                _ => flow_label::of_answer(&t),
            },
            ..way_of(&t)
        };
        let hdr = TcpHeader {
            src_port: t.remote_port,
            dst_port: t.local_port,
            ..TcpHeader::default()
        };
        (way, t.remote_addr6, t.local_addr6, hdr)
    };
    send_reply6(&way, peer, local, &hdr, reply);
}

/// `tcp_send_active_reset`.
pub(super) fn send_rst(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, seq: u32, ack: u32, ack_flag: bool) {
    send_rst_as(arc, seq, ack, ack_flag, false);
}

/// `tcp_v4_send_reset`, `tcp_v6_send_reset`: a reset as the answer to the segment
/// that came last.
pub(super) fn answer_rst(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, seq: u32, ack: u32, ack_flag: bool) {
    send_rst_as(arc, seq, ack, ack_flag, true);
}

fn send_rst_as(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    seq: u32,
    ack: u32,
    ack_flag: bool,
    answers: bool,
) {
    let flags = if ack_flag {
        FLAG_RST | FLAG_ACK
    } else {
        FLAG_RST
    };
    if answers && ext_headers::lead_elsewhere(&arc.lock()) {
        let reply = Reply {
            seq,
            ack,
            flags,
            window: 0,
            options: Vec::new(),
        };
        answer_straight(arc, reply);
        return;
    }
    let iface = match way_out(arc) {
        Some(i) => i,
        None => return,
    };
    let ends = FrameEnds::of(&arc.lock(), answers);
    let mut frame = build_unstamped_frame(
        &iface,
        &ends,
        iface.mac,
        seq,
        ack,
        flags,
        0,
        Vec::new(),
        &[],
        iface.offloads.tx_checksum,
        0,
    );
    ip_fields::stamp(&arc.lock(), flags, answers, frame.bytes_mut());
    emit_tcb_frame(arc, &iface, frame, offload_meta(&iface, None, false));
}

/// Urgent pointer for a segment at `seq` carrying `payload_len`
/// bytes: nonzero (with URG) when the pending urgent byte lies in
/// this segment. Linux `tcp_urg` reads the mark as
/// `seq + urg_ptr - 1`, so the pointer is offset+1.
fn segment_urgent_ptr(t: &Tcb, seq: u32, payload_len: usize) -> u16 {
    match t.urg_send_seq {
        Some(urg) if seq_leq(seq, urg) && seq_lt(urg, seq.wrapping_add(payload_len as u32)) => {
            (urg.wrapping_sub(seq) + 1).min(u16::MAX as u32) as u16
        }
        _ => 0,
    }
}

/// Build & send one segment of new data carrying `payload` from sequence
/// number `seq`. Honours options (timestamps when negotiated) and
/// updates the retransmit queue. `false` if the local queue or device
/// dropped it: it is not sent then, and in no retransmit queue
/// (`tcp_write_xmit` stops at an error of `tcp_transmit_skb`).
fn send_data(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    seq: u32,
    payload: &[u8],
    extra_flags: u8,
    tso_mss: Option<u16>,
    more: bool,
) -> bool {
    if !payload.is_empty() {
        rxtx_note_tx();
    }
    // Egress (NIC src MAC + emit fn): use the per-connection memoized cache;
    // resolve `iface::for_dst` (global ROUTE_TABLE + IFACES locks) only on
    // the first segment, then reuse — keeping those locks off the hot path.
    let egress = match cached_egress_for_tcb(arc) {
        Some(egress) => egress,
        None => return false,
    };
    let (ack, window, opt_bytes, v6) = {
        let mut t = arc.lock();
        let window = window::select(&mut t);
        let blocks = t.sack_book.take_blocks();
        let opts = encode_data_options(&t.opts, tsval_now(), &blocks);
        delack::sent(&mut t);
        if !payload.is_empty() {
            delack::data_sent(&mut t);
        }
        (t.rcv_nxt, window, opts, t.is_ipv6)
    };
    // TSO super-frame: only when this is a multi-MSS payload AND the egress
    // can segment it. TSO implies L4 checksum offload, so the frame carries
    // the checksum seed in either offload case.
    let tso = tso_mss.filter(|_| tso_max(&egress.dev, v6) > 0);
    let csum_off = tso.is_some() || egress.dev.offloads.tx_checksum;
    let urgent_ptr = segment_urgent_ptr(&arc.lock(), seq, payload.len());
    let urg_flag = if urgent_ptr != 0 { FLAG_URG } else { 0 };
    let frame = build_tcb_frame(
        &egress.dev,
        arc,
        egress.mac,
        seq,
        ack,
        FLAG_ACK | extra_flags | urg_flag,
        window,
        opt_bytes,
        payload,
        csum_off,
        urgent_ptr,
    );
    let sent = emit_tcb_frame_on(
        arc,
        &egress.dev,
        frame,
        offload_meta(&egress.dev, tso, more),
        None,
        Sending::Plain,
    );
    if sent.is_err() {
        return false;
    }
    let mut t = arc.lock();
    let mut seq_len = payload.len() as u32;
    if extra_flags & FLAG_FIN != 0 {
        seq_len = seq_len.saturating_add(1);
    }
    queue_retransmit(&mut t, seq, seq_len, FLAG_ACK | extra_flags, tso_mss);
    true
}

/// Payload bytes per segment: Linux `tcp_current_mss`. The MSS the peer
/// announced bounds the whole TCP payload *after* the fixed 20-byte header,
/// so the options every data segment carries come out of it — 12 bytes of
/// timestamps once negotiated (`tcp_header_len`), plus the SACK blocks the
/// next segment will carry. Sending `peer_mss` bytes of payload WITH those
/// options built 1512-byte IPv4 packets on a 1500-byte path: a real switch
/// or NIC drops them, and the connection stalls into RTO.
///
/// The MTU of the way to the peer bounds it too, and the largest window that the peer
/// ever offered (`tcp_sync_mss`).
pub(crate) fn send_mss(t: &Tcb) -> u32 {
    let len = |blocks| super::options::data_options_len(&t.opts, blocks) as u32;
    let (fixed, opts) = (len(0), len(t.sack_book.pending()));
    bound_to_half_window(t, path_mss(t).saturating_sub(fixed), fixed)
        .saturating_sub(opts - fixed)
        .max(1)
}

/// `tcp_bound_to_half_wnd`: `mss`, or half of the largest window of the peer, or all of one
/// that is tiny. A segment waits for a window that it fits in, so a larger one would go
/// out by the timer that asks for a window only. `options` is the length of those that
/// every segment has.
pub(super) fn bound_to_half_window(t: &Tcb, mss: u32, options: u32) -> u32 {
    let window = t.max_window.max(t.snd_wnd);
    match window > u32::from(DEFAULT_PEER_MSS) {
        true => mss.min(window / 2),
        false if window != 0 => mss.min(window.max(68 - TCP_HDR_MIN as u32 - options)),
        false => mss,
    }
}

/// [`send_mss`] with the options counted in: what the peer and the path take.
pub(crate) fn path_mss(t: &Tcb) -> u32 {
    let mss = known_mss(t);
    match t.loss.mtup_mss {
        0 => mss,
        // `tcp_sync_mss`: at most `icsk_mtup.search_low` while probing.
        low => mss.min(low),
    }
}

/// [`path_mss`] by what the peer and the route say, whatever got through until now.
pub(super) fn known_mss(t: &Tcb) -> u32 {
    let mut mss = u32::from(t.opts.peer_mss).saturating_sub(t.ext_headers.len());
    // Before its device is known, a connection sends no more than it announced.
    mss = mss.min(match super::pmtu::mtu(t) {
        Some(mtu) => super::pmtu::mss_of(t, mtu),
        None => u32::from(t.opts.our_mss),
    });
    mss.max(t.ctl.min_snd_mss.unsigned())
}

/// Microsecond clock for receive-buffer autotuning (`tp->tcp_mstamp`).
fn mstamp_us() -> u64 {
    narf_scheduler::narf_time::monotonic_ns() / 1000
}

/// Linux `tcp_rcv_space_adjust`, called as `tcp_recvmsg_locked` does: every
/// time `copied` bytes were handed to the application. A reader that takes
/// more per round trip than the round before gets a larger receive window,
/// up to `tcp_rmem[2]`, so the sender's rate is bounded by the path rather
/// than by the first buffer. The new limit is advertised by the
/// window update the caller already sends when the window opened by an MSS.
fn rcv_space_adjust(t: &mut Tcb, copied: usize) {
    t.rcv_space.copied = t.rcv_space.copied.wrapping_add(copied as u32);
    let inq = t.recv_buf.in_order_len().min(u32::MAX as usize) as u32;
    let ooo_span = t.recv_buf.ooo_span();
    let advmss = window::advmss(t);
    let limit = t.recv_buf.limit.min(u32::MAX as usize) as u32;
    let Some(grown) = t
        .rcv_space
        .adjust(mstamp_us(), inq, ooo_span, advmss, limit, &t.ctl)
    else {
        return;
    };
    // A window the negotiated scale cannot express is never advertised.
    let representable = if t.opts.wscale_active {
        (u16::MAX as u32) << t.opts.our_wscale
    } else {
        u16::MAX as u32
    };
    let grown = grown.min(representable);
    if grown > limit {
        t.recv_buf.limit = grown as usize;
        // "Make the window clamp follow along."
        t.window_clamp = 0;
    }
}

/// Feed the receiver's round-trip estimate from an arriving data segment:
/// `tcp_rcv_rtt_measure_ts` from the echoed timestamp, before the segment is
/// queued.
fn rcv_rtt_measure_ts(t: &mut Tcb, tsecr: u32, segment_len: usize) {
    let queue_empty = t.recv_buf.in_order_len() == 0;
    let mss = rcv_mss(t);
    t.rcv_space.measure_ts(
        tsecr,
        tsval_now(),
        segment_len.min(u32::MAX as usize) as u32,
        mss,
        queue_empty,
    );
}

/// `tcp_clock_ts`: the clock of the timestamps, before
/// [`OptionsState::ts_offset`] is added.
pub(crate) fn tsval_now() -> u32 {
    // 1 ms resolution, wrapping at 32 bits.
    (narf_scheduler::narf_time::monotonic_ns() / 1_000_000) as u32
}

// ── Retransmit queue ────────────────────────────────────────────────

/// Record a segment of new data the device was given, or a frame that it cuts into
/// segments of `tso` bytes (`tcp_event_new_data_sent`). [`recovery::packets_sent`] has
/// counted them.
fn queue_retransmit(t: &mut Tcb, seq: u32, seq_len: u32, flags: u8, tso: Option<u16>) {
    // The record is made after the frame was handed to the device, without
    // the connection lock. An ACK that got in first has already released
    // everything it covers; a record added now would never be released,
    // and with nothing left to acknowledge its timer would fire with
    // nothing to resend.
    if seq_len == 0 {
        return;
    }
    let phantom = u32::from(flags & (FLAG_SYN | FLAG_FIN) != 0);
    let data = |len: u32| len.saturating_sub(phantom);
    let segments = |len: u32| snmp::segments(data(len) as usize, tso);
    let seglen = data(seq_len);
    // What the device cuts is no longer than that.
    let seglen = tso.map_or(seglen, |mss| seglen.min(u32::from(mss)));
    let sent = segments(seq_len);
    let end = seq.wrapping_add(seq_len);
    if seq_leq(end, t.snd_una) {
        recovery::not_sent(t, sent);
        return;
    }
    let seq = match seq_lt(seq, t.snd_una) {
        true => t.snd_una,
        false => seq,
    };
    let seq_len = end.wrapping_sub(seq);
    let segs = segments(seq_len);
    recovery::not_sent(t, sent - segs);
    let now = narf_scheduler::narf_time::now_cycles();
    t.flightsize = t.flightsize.saturating_add(seq_len);
    let first = t.retx_queue.is_empty();
    rate::sent(t, first);
    let mark = super::delivery::mark(t, first, now);
    recovery::count_prr_out(t, segs);
    if share_record(t, seq, seq_len, flags, now) {
        if let Some(back) = t.retx_queue.back_mut() {
            back.segs = back.segs.saturating_add(segs);
            back.seglen = back.seglen.max(seglen);
        }
        recovery::new_data_sent(t, false);
        return;
    }
    let seg = OutSeg {
        seq,
        len: seq_len,
        sent_at_cycles: now,
        spread_cycles: 0,
        retransmitted: false,
        lost: false,
        resent: false,
        // An ACK that got in first may have SACKed it.
        sacked: t.scoreboard.covers(seq, end),
        flags,
        delivered: t.loss.delivered,
        segs,
        seglen,
        mark,
    };
    // In sequence order, as `tcp_rtx_queue`: two CPUs that send at once may
    // get here in either order.
    let mut at = t.retx_queue.len();
    while at > 0 && seq_gt(t.retx_queue[at - 1].seq, seq) {
        at -= 1;
    }
    t.retx_queue.insert(at, seg);
    recovery::new_data_sent(t, first);
}

/// Add the segment `[seq, seq + len)`, sent at `now`, to the newest record of
/// a long queue. The coverage, and so the flightsize and what loss recovery
/// resends, is that of two records. Only the time gets coarser: by an eighth
/// of a round trip at most, unless the queue is very long. The record is as
/// old as its newest part, or RACK would find that lost before its time.
fn share_record(t: &mut Tcb, seq: u32, len: u32, flags: u8, now: u64) -> bool {
    let records = t.retx_queue.len();
    if records < MAX_OUTSTANDING {
        return false;
    }
    let srtt_ns = t.rtt.srtt_ns;
    let Some(back) = t.retx_queue.back_mut() else {
        return false;
    };
    let plain = !back.sacked && !back.lost && !back.retransmitted;
    if back.end_seq() != seq || back.flags & (FLAG_SYN | FLAG_FIN) != 0 || !plain {
        return false;
    }
    // Another CPU's clock may be a little behind.
    let later = (now.wrapping_sub(back.sent_at_cycles) as i64).max(0) as u64;
    let spread = back.spread_cycles.saturating_add(later);
    let close = narf_scheduler::narf_time::cycles_to_ns(spread) <= srtt_ns / 8
        && back.len.saturating_add(len) <= MAX_SHARED_LEN;
    if !close && records < MAX_RECORDS {
        return false;
    }
    back.len = back.len.saturating_add(len);
    back.flags |= flags;
    back.sent_at_cycles = back.sent_at_cycles.wrapping_add(later);
    back.spread_cycles = spread;
    true
}

/// What to resend from the head of the unacknowledged range: up to one MSS
/// of data starting at `snd_una`, plus the FIN when it directly follows
/// that data and is already on the wire. Returns `(seq, payload, FIN flag)`.
fn retransmit_head(t: &Tcb) -> (u32, Vec<u8>, u8) {
    retransmit_at(t, t.snd_una)
}

/// A copy of the next `take` bytes to send ([`copy_stream`]).
fn copy_unsent(t: &Tcb, take: usize, mss: usize) -> Vec<u8> {
    let take = take.min(t.send_buf.unsent_len());
    copy_stream(t, t.send_buf.sent_offset, take, mss)
}

/// A copy of the `take` bytes of the send queue from `offset` on. It is made
/// under the connection lock, where there may be no memory for all of a
/// super-frame: then it is fewer segments of `mss`, or a part of one.
fn copy_stream(t: &Tcb, offset: usize, mut take: usize, mss: usize) -> Vec<u8> {
    let mut copy = Vec::new();
    while copy.try_reserve_exact(take).is_err() {
        take = match take > mss {
            true => (take / 2).next_multiple_of(mss.max(1)),
            false => take / 2,
        };
    }
    for piece in t.send_buf.bytes_at(offset, take) {
        copy.extend_from_slice(piece);
    }
    copy
}

/// [`retransmit_head`] at an arbitrary unacknowledged sequence number.
///
/// Only what was sent before: bytes past `snd_nxt` that Nagle or the window
/// holds back are no part of a retransmission. Sent along, they were
/// acknowledged past SND.NXT and the ACK was refused. And only what the
/// peer's window takes (`__tcp_retransmit_skb`: "If receiver has shrunk his
/// window, and skb is out of new window, do not retransmit it"), except that
/// the head goes into a closed window as its probe.
///
/// The bytes are looked up by `seq`, never taken from the buffer's head for a
/// record that starts elsewhere: that put wrong data under a sequence number.
fn retransmit_at(t: &Tcb, seq: u32) -> (u32, Vec<u8>, u8) {
    let off = seq.wrapping_sub(t.send_buf.unacked_head_seq) as usize;
    let sent = match seq_lt(seq, t.snd_nxt) {
        true => t.snd_nxt.wrapping_sub(seq) as usize,
        false => 0,
    };
    let room = match recovery::receiver_room(t, seq) as usize {
        0 if seq == t.snd_una => usize::MAX,
        room => room,
    };
    let n = t
        .send_buf
        .len()
        .saturating_sub(off)
        .min(recovery::resend_len(t, seq, send_mss(t)) as usize)
        .min(sent)
        .min(room)
        // Up to the next range the peer already has.
        .min(t.scoreboard.run_from(seq).unwrap_or(u32::MAX) as usize);
    let payload = copy_stream(t, off, n, n);
    let n = payload.len();
    let end = seq.wrapping_add(n as u32);
    let fin_on_wire = t
        .retx_queue
        .iter()
        .any(|r| r.flags & FLAG_FIN != 0 && r.end_seq() == t.fin_seq.wrapping_add(1));
    let fin = if t.fin_sent && fin_on_wire && end == t.fin_seq && n < room {
        FLAG_FIN
    } else {
        0
    };
    (seq, payload, fin)
}

/// `tcp_rack_reo_timeout`: the reordering window is over.
fn rack_reo_timeout(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, mut t: IrqSafeSpinLockGuard<'_, Tcb>) {
    let lost = recovery::rack_reo_timeout(&mut t);
    drop(t);
    if lost {
        retransmit_lost(arc);
    }
    let mut t = arc.lock();
    // An ACK may have armed it meanwhile.
    if t.loss.timer != XmitTimer::Rto && t.retx_deadline_cycles == 0 {
        recovery::rearm_rto(&mut t);
    }
}

/// `tcp_send_loss_probe`: two round trips without an ACK. New data, if the
/// peer's window takes it, else the last segment again, to get an ACK that
/// shows what is missing before the timeout does.
fn send_loss_probe(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, mut t: IrqSafeSpinLockGuard<'_, Tcb>) {
    let probe = recovery::loss_probe(&mut t);
    drop(t);
    match probe {
        LossProbe::None => {}
        LossProbe::NewData => {
            pump_send(arc);
            let mut t = arc.lock();
            if !t.xmit_owner {
                t.loss.tlp_new_data = false;
            }
            if t.loss.timer == XmitTimer::LossProbe && t.retx_deadline_cycles == 0 {
                // Nothing was sent, and no ACK armed the timer meanwhile.
                recovery::rearm_rto(&mut t);
            }
        }
        LossProbe::Tail(seq) => {
            let sent = resend_segment(arc, Some(seq));
            recovery::loss_probe_sent(&mut arc.lock(), sent);
        }
    }
}

/// Linux `tcp_write_err` (net/ipv4/tcp_timer.c): a timed-out connection
/// reports `sk_err_soft ?: ETIMEDOUT`.
pub(super) fn write_err(t: &Tcb) -> i32 {
    if t.sk_err_soft != 0 {
        t.sk_err_soft
    } else {
        errno::ETIMEDOUT as i32
    }
}

/// `tcp_write_timer_handler`: one timer that stands for the retransmission
/// timeout, the tail loss probe or the reordering window (`icsk_pending`).
///
/// The handler decides in the lock hold that takes the deadline. A second
/// caller finds nothing due, and an ACK that arms the timer again comes either
/// before, and it is not due any more, or after the decision. Only the limit
/// of a half-open child is asked for before that lock hold.
fn write_timer(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let mut t = arc.lock();
    let deadline = t.retx_deadline_cycles;
    if deadline == 0 || narf_scheduler::narf_time::now_cycles() < deadline {
        return;
    }
    let mut synack = None;
    if t.in_syn_queue {
        drop(t);
        synack = synack_retry_limit(arc);
        t = arc.lock();
        if t.retx_deadline_cycles != deadline {
            return;
        }
    }
    // The handler arms the timer again.
    t.retx_deadline_cycles = 0;
    let timer = t.loss.timer;
    match timer {
        XmitTimer::Rto => fire_retransmit(arc, t, synack),
        XmitTimer::LossProbe => send_loss_probe(arc, t),
        XmitTimer::Reo => rack_reo_timeout(arc, t),
    }
}

/// Run whatever is due on this connection.
pub fn tick_retransmit(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    write_timer(arc);
    // A connection still waiting on its device after the probe interval
    // tries again by itself.
    tick_tx_wait(arc);
    delack::tick(arc);
    // Persist timer for zero-window probing.
    tick_persist(arc);
    tick_memory_wait(arc);
    keepalive::tick(arc);
    // An orphan that waits for the peer's FIN.
    fin_wait::tick(arc);
}

/// `__sk_dst_reset`: look the route up again, as it has not worked for a while or the routes
/// have changed. The metrics and the MTU are those of the new one. The errno if there is none:
/// nothing is sent then ([`way_out`]).
#[inline(never)]
pub(super) fn dst_reset(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) -> Result<(), i32> {
    let (way, local, peer, before) = {
        let mut t = arc.lock();
        t.loss.route_stale = false;
        t.way = way::Cookie::now(t.net_ns_id, t.is_ipv6);
        let before = super::pmtu::mtu(&t);
        dst::refresh(&mut t);
        if t.unheard {
            return Ok(());
        }
        if t.is_ipv6 {
            let (ns, remote, oif, flow) = (t.net_ns_id, routed_to(&t), t.oif, flow6(&t));
            drop(t);
            let found = route6(ns, &remote, oif, &flow).map(|(dev, neighbor)| {
                // The segment that is sent next asks for an unknown neighbour.
                let mac = crate::ipv6::ndp::neigh_lookup_in(ns, &dev.name, &neighbor);
                (CachedEgress::from(dev), mac.unwrap_or([0; 6]))
            });
            let mut t = arc.lock();
            t.neigh.reset();
            // The queue belongs to the device (`sk_tx_queue_clear`).
            t.tx_bind = None;
            return match found {
                Ok((mut egress, mac)) => {
                    ext_headers::limit_offloads(&t, &mut egress.dev);
                    t.remote_mac = mac;
                    // Its MTU bounds the segment that is resent next.
                    t.egress = Some(egress);
                    way::follow_mtu(&mut t, before);
                    Ok(())
                }
                Err(errno) => {
                    t.egress = None;
                    t.neigh.route_is_lost = true;
                    Err(errno)
                }
            };
        }
        // Of equal routes the one on the present device is kept: a passive
        // open answers on the device its SYN came in on.
        let way = Way {
            dif: t.egress.as_ref().map_or(0, |egress| egress.dev.ifindex),
            ..way_of(&t)
        };
        let ends = ((t.local_addr, t.local_port), (t.remote_addr, t.remote_port));
        (way, ends.0, ends.1, before)
    };
    let found =
        ipv4_tcp_route(&way, local, peer).map(|iface::Ipv4Egress { dev, nexthop, .. }| {
            let mac = crate::arp_cache::lookup(&dev.name, nexthop).unwrap_or([0; 6]);
            (CachedEgress::from(dev), nexthop, mac)
        });
    let mut t = arc.lock();
    let (egress, nexthop, mac) = match found {
        Ok(found) => found,
        Err(errno) => {
            t.egress = None;
            t.tx_bind = None;
            t.neigh.reset();
            t.neigh.route_is_lost = true;
            return Err(errno);
        }
    };
    let uid = t.egress.as_ref().map(|egress| egress.dev.uid);
    let same_dev = uid == Some(egress.dev.uid);
    if same_dev && t.nexthop == nexthop {
        t.neigh.forget_progress();
    } else {
        t.nexthop = nexthop;
        t.remote_mac = mac;
        t.neigh.reset();
    }
    if !same_dev {
        t.tx_bind = None;
    }
    // Also the same device may have another MTU or another address now.
    t.egress = Some(egress);
    way::follow_mtu(&mut t, before);
    Ok(())
}

/// Whether this is a listener's half-open child whose peer has not answered
/// the SYN-ACK yet.
fn awaits_synack(t: &Tcb) -> bool {
    t.state == TcpState::SynReceived && t.in_syn_queue && !t.synack_acked
}

/// `tcp_retransmit_timer`: resend the oldest segment and back off, or give
/// the connection up. The decisions are in `tcp::recovery`; for a half-open
/// child [`synack_retry_limit`] is part of them.
fn fire_retransmit(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    mut t: IrqSafeSpinLockGuard<'_, Tcb>,
    synack: Option<SynAckTimer>,
) {
    match recovery::retransmit_timer(&mut t, synack) {
        RtoAction::Idle => return,
        RtoAction::Wait => {
            let una = t.snd_una;
            drop(t);
            syn_timed_out(arc);
            recovery::rto_sent(&mut arc.lock(), una, false);
            return;
        }
        RtoAction::GiveUp => {
            // A listener's half-open child is dropped without a word.
            let err = match t.state == TcpState::SynReceived && t.parent_listener.is_some() {
                true => 0,
                false => write_err(&t),
            };
            drop(t);
            abort_tcb(arc, err, DropCause::RetransmitGiveUp);
            return;
        }
        RtoAction::Retransmit if orphan_past_limits(&mut t) => {
            drop(t);
            reset_orphan(arc);
            return;
        }
        RtoAction::Retransmit => {}
    }
    // A window that is closed is no reason to go another way.
    if !t.loss.zero_window {
        txhash::timed_out(&mut t);
    }
    let (una, stale) = (t.snd_una, t.loss.route_stale);
    let head = t.retx_queue.front();
    let syn = head.is_some_and(|head| head.flags & FLAG_SYN != 0);
    drop(t);
    if stale {
        let _ = dst_reset(arc);
    }
    if syn {
        syn_timed_out(arc);
        let ack_too = {
            let mut t = arc.lock();
            let iss = t.iss;
            recovery::note_retransmit(&mut t, iss, iss.wrapping_add(1), false);
            t.state == TcpState::SynReceived
        };
        if send_syn(arc, ack_too) {
            mib::count(&arc.lock(), Mib::SynRetrans, 1);
        } else if awaits_synack(&arc.lock()) {
            // `reqsk_timer_handler`: a request whose SYN-ACK cannot be sent
            // again ends here.
            abort_tcb(arc, 0, DropCause::RetransmitGiveUp);
            return;
        }
        recovery::rto_sent(&mut arc.lock(), una, false);
        return;
    }
    // Data, a FIN, or both: resend the head of the unacknowledged range.
    let (seq, end, payload, fin, ack, window, opt_bytes) = {
        let mut t = arc.lock();
        let head = t.retx_queue.front();
        if head.is_none_or(|head| !head.needs_resend()) {
            // Another CPU was quicker: an ACK for it, or one that had it
            // resent.
            recovery::rto_sent(&mut t, una, false);
            return;
        }
        if recovery::resend_is_early(&mut t, una) {
            // The timer backs off all the same.
            recovery::rto_sent(&mut t, una, false);
            return;
        }
        let (seq, payload, fin) = retransmit_head(&t);
        if payload.is_empty() && fin == 0 {
            recovery::rearm_rto(&mut t);
            return;
        }
        // Recorded before it is sent: the ACK may be processed before the
        // connection is locked again.
        let end = seq
            .wrapping_add(payload.len() as u32)
            .wrapping_add(u32::from(fin != 0));
        recovery::note_retransmit(&mut t, seq, end, false);
        let blocks = t.sack_book.take_blocks();
        let opts = encode_data_options(&t.opts, tsval_now(), &blocks);
        let window = window::select(&mut t);
        delack::sent(&mut t);
        if !payload.is_empty() {
            delack::data_sent(&mut t);
        }
        (seq, end, payload, fin, t.rcv_nxt, window, opts)
    };
    let iface = way_out(arc);
    // Without a route nothing is sent, and the timer backs off as if it had
    // been (`tcp_retransmit_skb` returns a negative error).
    let (sent, refused) = match iface {
        None => (false, false),
        Some(iface) => {
            let frame = build_tcb_frame(
                &iface,
                arc,
                iface.mac,
                seq,
                ack,
                FLAG_ACK | FLAG_PSH | fin,
                window,
                opt_bytes,
                &payload,
                iface.offloads.tx_checksum,
                0,
            );
            let meta = offload_meta(&iface, None, false);
            let sent = emit_tcb_frame_on(arc, &iface, frame, meta, None, Sending::Again).is_ok();
            (sent, !sent && iface.tx_backpressure().is_some())
        }
    };
    let mut t = arc.lock();
    if !sent {
        recovery::retransmit_refused(&mut t, seq, end, false);
    }
    recovery::rto_sent(&mut t, una, refused);
}

/// `tcp_probe_timer` and `tcp_write_wakeup`: ask the peer for its window, or
/// give the connection up.
fn tick_persist(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let (action, open, err) = {
        let mut t = arc.lock();
        let deadline = t.persist_deadline_cycles;
        if deadline == 0 || narf_scheduler::narf_time::now_cycles() < deadline {
            return;
        }
        // Taken: a second caller does not probe again.
        t.persist_deadline_cycles = 0;
        let action = recovery::probe_timer(&mut t);
        let open = recovery::receiver_room(&t, t.snd_nxt) != 0;
        (action, open, write_err(&t))
    };
    match action {
        ProbeAction::Idle => return,
        ProbeAction::GiveUp => {
            abort_tcb(arc, err, DropCause::RetransmitGiveUp);
            return;
        }
        ProbeAction::Probe if abort_orphan_past_limits(arc) => return,
        ProbeAction::Probe => {}
    }
    if open {
        // Data fits: it is the probe. Still unsent, the device dropped it. As
        // for a retransmission, only a device with a transmit queue is known
        // to do that for want of room; any other may be unable to send for a
        // while, and the interval backs off.
        let iface = iface_for_tcb(&arc.lock());
        let congested = iface.is_some_and(|iface| iface.tx_backpressure().is_some());
        arc.lock().loss.wakeup = true;
        pump_send(arc);
        let mut t = arc.lock();
        // Another sender that is at it goes on from there.
        if !t.xmit_owner {
            t.loss.wakeup = false;
        }
        recovery::probe_sent(&mut t, congested);
        return;
    }
    // Counted before it is sent: the answer may be processed before the connection is
    // locked again.
    recovery::probe_sent(&mut arc.lock(), false);
    if send_probe(arc, Mib::WinProbe) {
        recovery::probe_refused(&mut arc.lock());
    }
}

/// `tcp_xmit_probe_skb`: a segment without data and with an old sequence number, one
/// before SND.UNA (RFC 9293 §3.8.4), which the peer has to answer with an ACK and its
/// window. Whether the device had no room for it. Without a route it counts as sent.
pub(super) fn send_probe(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, counter: Mib) -> bool {
    let (seq, window, opt_bytes, ack) = {
        let mut t = arc.lock();
        mib::count(&t, counter, 1);
        let window = window::select(&mut t);
        let blocks = t.sack_book.take_blocks();
        let opts = encode_data_options(&t.opts, tsval_now(), &blocks);
        delack::sent(&mut t);
        (t.snd_una.wrapping_sub(1), window, opts, t.rcv_nxt)
    };
    let Some(iface) = way_out(arc) else {
        return false;
    };
    let frame = build_tcb_frame(
        &iface,
        arc,
        iface.mac,
        seq,
        ack,
        FLAG_ACK,
        window,
        opt_bytes,
        &[],
        iface.offloads.tx_checksum,
        0,
    );
    let refused = emit_tcb_frame_on(
        arc,
        &iface,
        frame,
        offload_meta(&iface, None, false),
        None,
        Sending::Plain,
    )
    .is_err();
    refused && iface.tx_backpressure().is_some()
}

/// A writer that found no memory may try again.
fn tick_memory_wait(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let id = {
        let mut t = arc.lock();
        if t.mem_wait_deadline_cycles == 0 {
            return;
        }
        super::mem::end_memory_wait(&mut t, narf_scheduler::narf_time::now_cycles());
        if !t.user_can_write() {
            return;
        }
        t.id
    };
    crate::readiness::notify(id as u64);
}

// ── Sender pipeline ─────────────────────────────────────────────────

/// What may be sent now: the lesser window, or for a tail loss probe one
/// segment that only the peer's window bounds (`tcp_write_xmit`: "Force out
/// a loss probe pkt."). 0 where the next segment, with the FIN that goes with it, does
/// not fit the peer's window (`tcp_snd_wnd_test`): only a `wakeup` is cut to that.
fn usable_window(t: &Tcb, probe: bool, wakeup: bool, mss: u32) -> u32 {
    let room = recovery::receiver_room(t, t.snd_nxt);
    match probe || wakeup {
        true => room.min(mss),
        false if room < recovery::send_head(t) => 0,
        false => t.usable_send_window(),
    }
}

/// Drain the send buffer to the wire, honouring cwnd / receiver
/// window / MSS. Called on each `tcp_send` and after each ACK. It sends new
/// data only; [`retransmit_lost`] resends.
pub fn pump_send(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    pump_send_as(arc, Push::Pending);
}

/// [`pump_send`], where the short end of the data waits as `push` says
/// (`__tcp_push_pending_frames`).
fn pump_send_as(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, push: Push) {
    let (id, writable_before, first) = {
        let mut t = arc.lock();
        super::pmtu::refresh(&mut t);
        (t.id, t.user_can_write(), t.snd_nxt)
    };
    // Cache the selected interface before segment sizing below. Otherwise the
    // first call to `send_data` resolves it only after this loop chose MSS
    // chunks, delaying TSO until a later ACK-driven pump.
    let Some(egress) = cached_egress_for_tcb(arc) else {
        // `tcp_write_xmit` sent nothing: the timer tries again.
        recovery::check_probe_timer(&mut arc.lock());
        return;
    };
    // A driver that implements the transmit-queue contract can refuse a
    // segment; that needs the one-segment-at-a-time sender below. Every
    // other egress keeps the batch sender, whose device drops what it
    // cannot take.
    if let Some(driver) = egress.dev.tx_backpressure() {
        pump_send_queued(arc, &egress, driver.as_ref(), push);
        let writable_after = sender_stops(arc, first);
        if !writable_before && writable_after {
            crate::readiness::notify(id as u64);
        }
        return;
    }
    loop {
        let wakeup;
        let (chunks, seq, fin_flag, tso_arg, probe) = {
            let mut t = arc.lock();
            let mss = send_mss(&t);
            let probe = core::mem::take(&mut t.loss.tlp_new_data);
            wakeup = core::mem::take(&mut t.loss.wakeup) && t.retx_queue.is_empty();
            let usable = usable_window(&t, probe, wakeup, mss);
            // TSO: if the memoized egress can segment, build one super-frame of
            // up to `max_tso_bytes` (less header headroom) per emit and let the
            // NIC cut it into MSS segments; otherwise emit MSS segments as
            // before. `tso_arg` carries the MSS down to `send_data`.
            // `max_tso_bytes` is about IPv4 only: over IPv6 a device has to
            // name `max_tso6_bytes`.
            let tso_max = t.egress.as_ref().map_or(0, |e| tso_max(&e.dev, t.is_ipv6));
            if usable == 0 {
                // Arm persist only when the RECEIVER's window is closed.
                // Running out of cwnd (or filling a still-open window) is
                // not a zero-window condition — ACKs for the data in flight
                // re-open it, and the RTO covers their loss. Arming here
                // sent probes in the middle of fast recovery.
                recovery::check_probe_timer(&mut t);
                break;
            }
            let unsent = t.send_buf.unsent_len() as u32;
            // A probe does not wait for more data (`TCP_NAGLE_OFF`).
            let holds = !probe && !wakeup && rate::nagle_holds(&t, push);
            if holds && unsent < mss {
                // With nothing in flight, for so long as that timer runs.
                recovery::check_probe_timer(&mut t);
                break;
            }
            let Some(cut) = rate::next_cut(&mut t, usable, tso_max, mss, probe || wakeup) else {
                break;
            };
            let tso_arg = (tso_max > 0 && !cut.probes).then_some(mss as u16);
            if unsent == 0 {
                // Maybe just FIN to send.
                if t.fin_sent && t.snd_nxt == t.fin_seq {
                    let seq = t.fin_seq;
                    t.snd_nxt = t.snd_nxt.wrapping_add(1);
                    recovery::packets_sent(&mut t, 1);
                    if probe {
                        recovery::loss_probe_starts(&mut t, false);
                    }
                    (Vec::<Vec<u8>>::new(), seq, FLAG_FIN, None, probe)
                } else {
                    break;
                }
            } else {
                // What is beyond so many segments goes out in the next round, so that
                // the lock is not held for a whole window of small ones.
                let most = cut.piece.saturating_mul(MAX_OUTSTANDING as u32);
                let mut remaining = unsent.min(cut.room).min(most);
                if !probe && !wakeup && !cut.probes {
                    remaining = rate::fitting(&t, remaining, cut.piece, mss, holds);
                }
                // Pre-reserved to the segment count: the pushes
                // below run under the TCB lock and must not grow
                // the vec there.
                // The copies are made there too: without memory for one,
                // what was copied before it goes out, as when
                // `tcp_write_xmit` cannot clone a segment.
                let mut chunks: Vec<Vec<u8>> = Vec::new();
                let count = remaining.div_ceil(cut.piece.max(1)) as usize;
                if chunks.try_reserve_exact(count).is_err() {
                    remaining = 0;
                }
                let starting_seq = t.send_buf.seq_at_sent_offset();
                while remaining > 0 {
                    let take = remaining.min(cut.piece) as usize;
                    let chunk = copy_unsent(&t, take, mss as usize);
                    if chunk.is_empty() {
                        break;
                    }
                    t.send_buf.mark_sent(chunk.len());
                    remaining = match chunk.len() == take {
                        true => remaining.saturating_sub(take as u32),
                        false => 0,
                    };
                    chunks.push(chunk);
                }
                if chunks.is_empty() {
                    recovery::check_probe_timer(&mut t);
                    break;
                }
                let total: u32 = chunks.iter().map(|c| c.len() as u32).sum();
                if cut.probes && total == cut.room {
                    mtu_probe::sent(&mut t, starting_seq, total);
                }
                t.snd_nxt = t.snd_nxt.wrapping_add(total);
                recovery::packets_sent(&mut t, segments_in(&chunks, tso_arg));
                rate::note_short(&mut t, total, mss);
                let drained = t.send_buf.unsent_len() == 0;
                let attach_fin = drained
                    && t.fin_sent
                    && t.snd_nxt == t.fin_seq
                    // What the window is probed with is cut to it.
                    && (!wakeup || recovery::receiver_room(&t, starting_seq) > total);
                if attach_fin {
                    t.snd_nxt = t.snd_nxt.wrapping_add(1);
                }
                if probe {
                    recovery::loss_probe_starts(&mut t, false);
                }
                (
                    chunks,
                    starting_seq,
                    if attach_fin { FLAG_FIN } else { 0 },
                    tso_arg,
                    probe,
                )
            }
        };
        if chunks.is_empty() {
            if fin_flag != 0 {
                // Pure FIN segment.
                let sent = send_data(arc, seq, &[], FLAG_FIN, None, false)
                    || !take_back(arc, seq, &[], true, None);
                if probe {
                    recovery::loss_probe_sent(&mut arc.lock(), sent);
                }
                break;
            }
            break;
        }
        let mut cur_seq = seq;
        let mut sent = true;
        for (i, c) in chunks.iter().enumerate() {
            let last = i == chunks.len() - 1;
            let extra = if last && fin_flag != 0 {
                FLAG_FIN | FLAG_PSH
            } else {
                FLAG_PSH
            };
            // A chunk larger than one MSS is a TSO super-frame; `send_data`
            // requests hardware segmentation. `tso_arg` is `Some(mss)` only
            // for a TSO-capable egress, so a single-MSS chunk or a non-TSO
            // egress sends normally.
            let seg_tso = tso_arg.filter(|&m| c.len() > m as usize);
            if !send_data(arc, cur_seq, c, extra, seg_tso, !last)
                && take_back(arc, cur_seq, &chunks[i..], fin_flag != 0, tso_arg)
            {
                sent = false;
                break;
            }
            cur_seq = cur_seq.wrapping_add(c.len() as u32);
        }
        if probe {
            recovery::loss_probe_sent(&mut arc.lock(), sent);
        }
        // `tcp_write_wakeup` sends one segment.
        if fin_flag != 0 || !sent || wakeup {
            break;
        }
    }
    let writable_after = sender_stops(arc, first);
    if !writable_before && writable_after {
        crate::readiness::notify(id as u64);
    }
}

/// `pump_send`, which found SND.NXT at `first`, is done for now. Whether there is
/// room for more to send.
fn sender_stops(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, first: u32) -> bool {
    let mut t = arc.lock();
    let sent = t.snd_nxt != first;
    rate::validate(&mut t, sent);
    super::delivery::stops(&mut t, sent);
    t.user_can_write()
}

/// How many segments `chunks` are, which a device cuts into segments of `tso` bytes. A FIN
/// alone, without any, is one.
fn segments_in(chunks: &[Vec<u8>], tso: Option<u16>) -> u32 {
    let of = |chunk: &Vec<u8>| snmp::segments(chunk.len(), tso);
    chunks.iter().map(of).sum::<u32>().max(1)
}

/// The local queue dropped the first of `chunks`, which start at `seq` and
/// were marked sent together, with the FIN after them if `fin`: all of them
/// are unsent again. The next ACK sends them, or with nothing in flight the
/// probe timer. `false` if another sender has gone on from their end
/// meanwhile: then the first one counts as sent, and is repaired as if the
/// network had lost it.
fn take_back(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    seq: u32,
    chunks: &[Vec<u8>],
    fin: bool,
    tso: Option<u16>,
) -> bool {
    let mut t = arc.lock();
    let len: u32 = chunks.iter().map(|c| c.len() as u32).sum();
    if unsend(&mut t, seq, len, fin) {
        recovery::not_sent(&mut t, segments_in(chunks, tso));
        recovery::check_probe_timer(&mut t);
        return true;
    }
    match chunks.first() {
        Some(c) => queue_retransmit(&mut t, seq, c.len() as u32, FLAG_ACK | FLAG_PSH, tso),
        None => queue_retransmit(&mut t, seq, 1, FLAG_ACK | FLAG_FIN, None),
    }
    false
}

// ── Sending through a transmit queue that can push back ─────────────

/// One segment `pump_send_queued` marked as sent and is about to offer.
struct Marked {
    seq: u32,
    payload: Vec<u8>,
    fin: bool,
    tso: Option<u16>,
    /// It is a tail loss probe.
    probe: bool,
}

/// `tcp_write_xmit` for an egress with transmit backpressure.
///
/// One caller owns the transmit at a time. It takes one segment per lock
/// hold, applies the TSQ limit (`tcp_small_queue_check`), marks the segment
/// sent and offers it to the device queue. If the queue refuses, the mark is
/// undone — the segment was never sent, so it is in no retransmit queue and
/// no timer covers it — and the connection waits for the queue's wake. The
/// send order on the wire is the order in the send buffer.
///
/// Out of line: the batch sender, which goes on into the device's transmit path, does not
/// have the locals of this one on the stack too.
#[inline(never)]
fn pump_send_queued(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    egress: &CachedEgress,
    driver: &dyn crate::txq::TxBackpressure,
    mut push: Push,
) {
    {
        let mut t = arc.lock();
        if t.xmit_owner {
            t.xmit_again = t.xmit_again.max(Some(push));
            return;
        }
        t.xmit_owner = true;
    }
    loop {
        pump_send_queued_once(arc, egress, driver, push);
        let mut t = arc.lock();
        if let Some(asked) = t.xmit_again.take() {
            push = asked;
            continue;
        }
        t.xmit_owner = false;
        break;
    }
}

fn pump_send_queued_once(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    egress: &CachedEgress,
    driver: &dyn crate::txq::TxBackpressure,
    push: Push,
) {
    // Segments the device refused or dropped during this call. One immediate
    // re-offer is allowed, for a wake that raced the refusal; after that the
    // sender parks whatever the queue's flag says and is resumed by the wake
    // pass or the probe timer. It never re-offers in a loop.
    let mut refusals = 0u32;
    loop {
        let wakeup;
        let marked = {
            let mut t = arc.lock();
            let mss = send_mss(&t);
            let probe = core::mem::take(&mut t.loss.tlp_new_data);
            wakeup = core::mem::take(&mut t.loss.wakeup) && t.retx_queue.is_empty();
            let usable = usable_window(&t, probe, wakeup, mss);
            let tso_max = tso_max(&egress.dev, t.is_ipv6);
            if usable == 0 {
                // Same rule as the batch sender: persist only for a closed
                // receive window.
                recovery::check_probe_timer(&mut t);
                return;
            }
            let unsent = t.send_buf.unsent_len() as u32;
            // A probe does not wait for more data (`TCP_NAGLE_OFF`).
            let holds = !probe && !wakeup && rate::nagle_holds(&t, push);
            if holds && unsent < mss {
                recovery::check_probe_timer(&mut t);
                return;
            }
            let Some(cut) = rate::next_cut(&mut t, usable, tso_max, mss, probe || wakeup) else {
                return;
            };
            let fin_only = unsent == 0;
            if fin_only && !(t.fin_sent && t.snd_nxt == t.fin_seq) {
                return;
            }
            let mut take = unsent.min(cut.room).min(cut.piece);
            if !probe && !wakeup && !cut.probes {
                take = rate::fitting(&t, take, cut.piece, mss, holds);
            }
            if !fin_only {
                let throttled = t.tx_bind.as_ref().is_some_and(|bind| {
                    let limit = crate::txq::tsq_limit(
                        take,
                        rate::pacing_rate(&t),
                        t.ctl.limit_output_bytes.unsigned(),
                    );
                    // "Always send skb if rtx queue is empty or has one
                    // skb": never wait for completions that may be late
                    // when little is outstanding.
                    t.retx_queue.len() > 1 && bind.account.throttle(limit)
                });
                if throttled {
                    if t.tx_wait_since_cycles == 0 {
                        t.tx_wait_since_cycles = narf_scheduler::narf_time::now_cycles().max(1);
                        t.tcp_timer_reduce();
                    }
                    return;
                }
            }
            // Ask the queue before building anything: a frame offered to a
            // stopped queue costs a payload copy, a frame build and the
            // packet taps, and then is not sent (Linux tests
            // `netif_xmit_frozen_or_stopped` before `dev_hard_start_xmit`).
            // A connection that has already waited a probe interval first
            // checks that its queue still is the driver's: `ethtool -G/-L`
            // replaces the queue objects, and a flag nobody clears any more
            // would park it for good.
            let stopped = match t.tx_bind.as_ref() {
                Some(bind) if bind.account.queue().xmit_stopped() => {
                    if t.tx_wait_since_cycles != 0 && !binding_current(driver, bind) {
                        None
                    } else {
                        Some(bind.account.queue().wait(&bind.account))
                    }
                }
                _ => Some(false),
            };
            match stopped {
                None => t.tx_bind = None,
                Some(true) => {
                    tx_park(&mut t);
                    return;
                }
                Some(false) => {}
            }
            let (seq, payload) = if fin_only {
                (t.fin_seq, Vec::new())
            } else {
                let seq = t.send_buf.seq_at_sent_offset();
                let payload = copy_unsent(&t, take as usize, mss as usize);
                if payload.is_empty() {
                    recovery::check_probe_timer(&mut t);
                    return;
                }
                t.send_buf.mark_sent(payload.len());
                if cut.probes && payload.len() == take as usize {
                    mtu_probe::sent(&mut t, seq, take);
                }
                (seq, payload)
            };
            let len = payload.len() as u32;
            t.snd_nxt = t.snd_nxt.wrapping_add(len);
            rate::note_short(&mut t, len, mss);
            let fin = fin_only
                || (t.send_buf.unsent_len() == 0
                    && t.fin_sent
                    && t.snd_nxt == t.fin_seq
                    && (!wakeup || recovery::receiver_room(&t, seq) > len));
            if fin {
                t.snd_nxt = t.snd_nxt.wrapping_add(1);
            }
            if probe {
                recovery::loss_probe_starts(&mut t, false);
            }
            let tso = (tso_max > 0 && len > mss && !cut.probes).then_some(mss as u16);
            recovery::packets_sent(&mut t, snmp::segments(payload.len(), tso));
            Marked {
                seq,
                payload,
                fin,
                tso,
                probe,
            }
        };
        let flags = match (marked.payload.is_empty(), marked.fin) {
            (true, _) => FLAG_FIN,
            (false, true) => FLAG_FIN | FLAG_PSH,
            (false, false) => FLAG_PSH,
        };
        let sent = send_data_queued(arc, egress, driver, &marked, flags);
        if marked.probe {
            recovery::loss_probe_sent(&mut arc.lock(), sent.is_ok());
        }
        if sent.is_err() {
            let mut t = arc.lock();
            let len = marked.payload.len() as u32;
            let _ = unsend(&mut t, marked.seq, len, marked.fin);
            recovery::not_sent(&mut t, snmp::segments(len as usize, marked.tso));
            refusals += 1;
        }
        if sent == Err(TxRefusal::Busy) {
            let mut t = arc.lock();
            t.tx_refused_in_row = t.tx_refused_in_row.saturating_add(1);
            if t.tx_refused_in_row % TX_REFUSALS_REPORT == 0 {
                crate::txq::stats::REOFFER_STORMS.fetch_add(1, Ordering::Relaxed);
                report_tx_stuck(&t, "refusals in a row", u64::from(t.tx_refused_in_row));
            }
            // The queue the driver refused on is not the one this
            // connection is bound to (replaced by a resize): drop the
            // binding, so the next offer selects a queue again, and park.
            if t.tx_bind
                .as_ref()
                .is_some_and(|bind| !binding_current(driver, bind))
            {
                t.tx_bind = None;
            }
            // Listed on the queue before its stopped flag is read: a wake
            // that ran in between shows here as "not stopped" and the
            // segment is offered once more.
            let still_stopped = t
                .tx_bind
                .as_ref()
                .is_none_or(|bind| bind.account.queue().wait(&bind.account));
            if still_stopped || refusals > 1 {
                tx_park(&mut t);
                return;
            }
            continue;
        }
        if sent == Err(TxRefusal::Dropped) {
            let mut t = arc.lock();
            // A queue index the driver no longer has is dropped every time:
            // select a queue again and offer the segment once more.
            if t.tx_bind
                .as_ref()
                .is_some_and(|bind| !binding_current(driver, bind))
            {
                t.tx_bind = None;
                if refusals == 1 {
                    continue;
                }
            }
            recovery::check_probe_timer(&mut t);
            return;
        }
        // `tcp_write_wakeup` sends one segment.
        if marked.fin || wakeup {
            return;
        }
    }
}

/// The sender stops for its device queue: the wake pass resumes it, or
/// `tick_tx_wait` after the probe interval.
fn tx_park(t: &mut Tcb) {
    let now = narf_scheduler::narf_time::now_cycles().max(1);
    if t.tx_wait_since_cycles == 0 {
        t.tx_wait_since_cycles = now;
        t.tcp_timer_reduce();
    }
    if t.tx_wait_start_cycles == 0 {
        t.tx_wait_start_cycles = now;
    }
}

/// Refusals in a row that are counted and reported as one storm.
const TX_REFUSALS_REPORT: u32 = 64;
/// How long a connection waits for its queue before that is reported.
const TX_WAIT_REPORT_NS: u64 = 1_000_000_000;

/// One rate-limited line describing a connection that is not getting its
/// data into the device, with what is needed to tell why.
fn report_tx_stuck(t: &Tcb, what: &str, amount: u64) {
    if !crate::txq::report_allowed() {
        return;
    }
    let (queue, stopped, queued) = t.tx_bind.as_ref().map_or((-1, false, 0), |bind| {
        (
            i32::from(bind.queue),
            bind.account.queue().xmit_stopped(),
            bind.account.queued(),
        )
    });
    narf_console::klog!(
        "[tcp] conn {} port {}: {} {}; txq={} stopped={} queued={} unsent={} inflight={} storms={} long_waits={}",
        t.id,
        t.local_port,
        what,
        amount,
        queue,
        stopped,
        queued,
        t.send_buf.unsent_len(),
        t.snd_nxt.wrapping_sub(t.snd_una),
        crate::txq::stats::REOFFER_STORMS.load(Ordering::Relaxed),
        crate::txq::stats::LONG_WAITS.load(Ordering::Relaxed)
    );
}

/// Whether `bind` still names the queue object the driver uses for that
/// index. Slow path only: asked after a refusal, a drop, or a probe interval
/// spent waiting.
fn binding_current(driver: &dyn crate::txq::TxBackpressure, bind: &TxBinding) -> bool {
    driver
        .tx_queue(bind.queue)
        .is_some_and(|queue| TcbArc::ptr_eq(&queue, bind.account.queue()))
}

/// `len` bytes from `seq` on, and the FIN after them if `fin`, were marked
/// sent and the device did not take them: they are unsent again, and `snd_nxt`
/// goes back over them. Not (`false`) if something was sent after them, which
/// two senders at once can do where the device has no transmit queue.
///
/// A peer can acknowledge up to `snd_nxt` while the segment is being offered,
/// bytes it cannot have received included. What it acknowledged is gone from
/// the send buffer; the rest starts at `snd_una`.
fn unsend(t: &mut Tcb, seq: u32, len: u32, fin: bool) -> bool {
    let data_end = seq.wrapping_add(len);
    let end = data_end.wrapping_add(u32::from(fin));
    if t.snd_nxt != end {
        return false;
    }
    let start = if seq_lt(seq, t.snd_una) {
        t.snd_una
    } else {
        seq
    };
    if !seq_lt(start, end) {
        return true;
    }
    t.snd_nxt = start;
    mtu_probe::unsent(t, start);
    if seq_lt(start, data_end) {
        t.send_buf
            .unmark_sent(data_end.wrapping_sub(start) as usize);
    }
    // A timeout or a loss during the offer took the bytes for sent.
    if seq_lt(start, t.loss.high_seq) {
        t.loss.high_seq = start;
    }
    true
}

/// `skb->ooo_okay`: nothing of `t` is in the device any more, or all of it has arrived, so that
/// the next segment may take another queue without overtaking one: that of the transmit hash
/// that `t` has now, or of this CPU by XPS.
pub(super) fn may_change_queue(t: &mut Tcb) {
    let empty = t.retx_queue.is_empty();
    let hash = t.txhash.hash;
    let leaves = t.tx_bind.as_ref().is_some_and(|bind| {
        (bind.hash != hash || crate::xps::xps_needed()) && (empty || bind.account.queued() == 0)
    });
    if leaves {
        t.tx_bind = None;
    }
}

/// The connection's transmit-queue binding, made from the first frame it
/// sends: `netdev_pick_tx` (XPS, else `skb_tx_hash` of the transmit hash)
/// maps the connection to a queue and it keeps that
/// (`sk_tx_queue_set`), so its waits and its byte account are on the queue its
/// frames actually use. It chooses again when [`may_change_queue`] lets it, and after
/// `net.core.txq_reselection_ms`; frames that are in the queue it had stay on that
/// one's account.
fn tx_binding(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    dev: crate::iface::DevUid,
    driver: &dyn crate::txq::TxBackpressure,
    frame: &[u8],
) -> Option<TxBinding> {
    let now = narf_scheduler::narf_time::monotonic_ns();
    let info = {
        let t = arc.lock();
        let kept = t.tx_bind.as_ref().filter(|bind| !bind.is_old(now, &t.ctl));
        if let Some(bind) = kept {
            return Some(bind.clone());
        }
        // `queue_index != new_index`: the queue that it leaves has no say.
        crate::iface::TxSkbInfo {
            queue: None,
            ..tcb_skb_info(&t)
        }
    };
    let queue = crate::xps::netdev_pick_tx(dev, driver, frame, info);
    let state = driver.tx_queue(queue)?;
    let mut t = arc.lock();
    let same = t
        .tx_bind
        .as_mut()
        .filter(|bind| bind.queue == queue && TcbArc::ptr_eq(bind.account.queue(), &state));
    if let Some(bind) = same {
        bind.hash = info.hash;
        bind.chosen_ns = now;
        return Some(bind.clone());
    }
    let bind = TxBinding {
        queue,
        hash: info.hash,
        account: crate::txq::TxAccount::new(t.id, state),
        chosen_ns: now,
    };
    t.tx_bind = Some(bind.clone());
    Some(bind)
}

/// `send_data` through the driver's backpressure contract. On
/// [`TxRefusal::Busy`] nothing was sent: no retransmit record, no timer,
/// and the acknowledgement the segment would have carried is still owed.
fn send_data_queued(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    egress: &CachedEgress,
    driver: &dyn crate::txq::TxBackpressure,
    marked: &Marked,
    extra_flags: u8,
) -> Result<(), TxRefusal> {
    let payload = marked.payload.as_slice();
    let (seq, tso_mss) = (marked.seq, marked.tso);
    if !payload.is_empty() {
        rxtx_note_tx();
    }
    let (ack, window, opt_bytes, offer, owed, dsack, v6) = {
        let mut t = arc.lock();
        may_change_queue(&mut t);
        let offer = window::last_offer(&t);
        let dsack = t.sack_book.dsack();
        let window = window::select(&mut t);
        let blocks = t.sack_book.take_blocks();
        let opts = encode_data_options(&t.opts, tsval_now(), &blocks);
        let owed = delack::sent(&mut t);
        if !payload.is_empty() {
            delack::data_sent(&mut t);
        }
        (t.rcv_nxt, window, opts, offer, owed, dsack, t.is_ipv6)
    };
    let tso = tso_mss.filter(|_| tso_max(&egress.dev, v6) > 0);
    let csum_off = tso.is_some() || egress.dev.offloads.tx_checksum;
    let urgent_ptr = segment_urgent_ptr(&arc.lock(), seq, payload.len());
    let urg_flag = if urgent_ptr != 0 { FLAG_URG } else { 0 };
    let frame = build_tcb_frame(
        &egress.dev,
        arc,
        egress.mac,
        seq,
        ack,
        FLAG_ACK | extra_flags | urg_flag,
        window,
        opt_bytes,
        payload,
        csum_off,
        urgent_ptr,
    );
    let bind = tx_binding(arc, egress.dev.uid, driver, frame.bytes());
    let sending = match payload.is_empty() {
        true => Sending::Plain,
        false => Sending::Charged,
    };
    let result = emit_tcb_frame_on(
        arc,
        &egress.dev,
        frame,
        offload_meta(&egress.dev, tso, false),
        bind.as_ref().map(|bind| (driver, bind)),
        sending,
    );
    let mut t = arc.lock();
    if result == Err(TxRefusal::Busy) {
        if t.rcv_wup == ack {
            window::take_back(&mut t, offer);
        }
        t.sack_book.put_back(dsack);
        delack::not_sent(&mut t, owed);
        return result;
    }
    if bind.is_some() {
        t.ctl
            .mib
            .add(TcpMib::OutSegs, snmp::segments(payload.len(), tso));
        super::traffic::sent(&mut t, payload.len(), tso, false);
    }
    // Taken or dropped, the device does not keep the connection waiting.
    t.tx_wait_since_cycles = 0;
    t.tx_wait_start_cycles = 0;
    t.tx_refused_in_row = 0;
    result?;
    let mut seq_len = payload.len() as u32;
    if extra_flags & FLAG_FIN != 0 {
        seq_len = seq_len.saturating_add(1);
    }
    queue_retransmit(&mut t, seq, seq_len, FLAG_ACK | extra_flags, tso_mss);
    result
}

/// The wake pass resumes a connection: its queue has room again or its own
/// bytes completed (`tcp_tsq_handler`). What is lost goes first
/// (`tcp_tsq_write`). A connection that has gone is skipped.
pub(crate) fn tx_resume(id: u32) {
    let Some(arc) = lookup_tcb(id) else {
        return;
    };
    if let Some(bind) = arc.lock().tx_bind.as_ref() {
        bind.account.resumed();
    }
    retransmit_lost(&arc);
    pump_send(&arc);
}

/// The bound on a lost wake: a connection that has waited a full probe
/// interval offers its next segment again. If the queue is still stopped it
/// is refused and keeps waiting; if the wake was lost it resumes.
fn tick_tx_wait(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let now = narf_scheduler::narf_time::now_cycles();
    let due = {
        let mut t = arc.lock();
        let due = t.tx_wait_since_cycles != 0
            && now.saturating_sub(t.tx_wait_since_cycles)
                >= narf_scheduler::narf_time::ns_to_cycles(TX_WAIT_PROBE_NS);
        if due {
            t.tx_wait_since_cycles = now.max(1);
            t.tcp_timer_reduce();
            let waited = now.saturating_sub(t.tx_wait_start_cycles);
            if t.tx_wait_start_cycles != 0
                && waited >= narf_scheduler::narf_time::ns_to_cycles(TX_WAIT_REPORT_NS)
            {
                t.tx_wait_start_cycles = now.max(1);
                crate::txq::stats::LONG_WAITS.fetch_add(1, Ordering::Relaxed);
                report_tx_stuck(
                    &t,
                    "ms waiting for its transmit queue",
                    narf_scheduler::narf_time::cycles_to_ns(waited) / 1_000_000,
                );
            }
        }
        due
    };
    if due {
        retransmit_lost(arc);
        pump_send(arc);
    }
}

// ── Segment-arrival processing ──────────────────────────────────────

/// Top-level dispatch from the RX path. Handles passive open
/// (LISTEN → SYN-RECEIVED) and per-connection arrivals alike.
pub fn handle_segment(src: [u8; 4], dst: [u8; 4], segment: &[u8]) {
    handle_segment_in(0, src, dst, segment);
}

pub fn handle_segment_in(net_ns_id: u64, src: [u8; 4], dst: [u8; 4], segment: &[u8]) {
    handle_segment_on(net_ns_id, src, dst, segment, 0);
}

/// [`handle_segment_in`] for a segment that arrived on device `dif`.
pub fn handle_segment_on(net_ns_id: u64, src: [u8; 4], dst: [u8; 4], segment: &[u8], dif: u32) {
    handle_segment_from(net_ns_id, src, dst, segment, Arrived::on(dif));
}

/// [`handle_segment_in`] for a segment that arrived as `rx` says (`tcp_v4_rcv`).
pub fn handle_segment_from(
    net_ns_id: u64,
    src: [u8; 4],
    dst: [u8; 4],
    segment: &[u8],
    rx: Arrived,
) {
    let dif = rx.dif;
    let Some(hdr) = snmp::received(net_ns_id, segment) else {
        return;
    };
    // Find a connected-TCB match first (O(1) sharded 4-tuple index, no
    // global lock); on miss, look further.
    let key = conn_key(net_ns_id, src, hdr.src_port, dst, hdr.dst_port);
    if let Some(arc) = conn_index_on(key, dif) {
        if ip_fields::refuses(&arc, false, rx.ttl) {
            return;
        }
        // `tcp_v4_do_rcv` → `sock_rps_save_rxhash(sk, skb)`.
        if crate::rps::rfs_needed() {
            crate::rps::sock_rps_save_rxhash(arc.lock().id);
        }
        process_in_state(&arc, src, dst, &hdr, segment, rx);
        // An ESP-in-TCP stream (`TCP_ULP` "espintcp") parses what came in.
        if crate::xfrm::espintcp::any() {
            let id = arc.lock().id;
            crate::xfrm::espintcp::after_segment(id, dif);
        }
        // `sk_data_ready` / `sk_write_space` of a socket in a sockmap.
        if crate::tcp_bpf::any() {
            let id = arc.lock().id;
            crate::tcp_bpf::after_segment(id);
        }
        return;
    }
    handle_unconnected(net_ns_id, src, dst, &hdr, segment, rx);
}

/// A segment that belongs to no connection. Out of line, so that a segment of
/// one pays nothing for it on the stack.
#[inline(never)]
fn handle_unconnected(
    net_ns_id: u64,
    src: [u8; 4],
    dst: [u8; 4],
    hdr: &TcpHeader,
    segment: &[u8],
    rx: Arrived,
) {
    let dif = rx.dif;
    // What is left of a connection answers for it, and says whether a SYN may
    // open the next one.
    let listener = || listener_for(net_ns_id, src.into(), dst.into(), hdr, segment, rx);
    let flow = Flow::new(net_ns_id, (src, hdr.src_port), (dst, hdr.dst_port));
    let isn = match tw::receive(&flow, rx, hdr, segment, || listener().is_some()) {
        tw::Arrival::Taken => return,
        tw::Arrival::Unknown => None,
        tw::Arrival::Reopens(isn) => Some(isn),
    };
    // LISTEN bucket: a listener on (dst | 0.0.0.0, dst_port) drives the
    // passive open and owns the connection until it is accepted.
    if let Some(listen_arc) = listener() {
        accept_into_listen(&listen_arc, src, dst, hdr, segment, rx, isn);
        return;
    }
    // No connection and no listener: the port is CLOSED.
    let payload_len = segment.len().saturating_sub(hdr.header_len as usize);
    let way = Way {
        net_ns_id,
        dif,
        tos: rx.tos,
        ..Way::default()
    };
    let way = way.of_answer(false, &rx);
    send_stateless_rst(&way, src, dst, hdr, payload_len);
}

/// An IPv6 segment that arrived on device `dif`; 0 when that is not known.
/// `inet6_lookup_listener` and `inet6_match` compare the device a socket is
/// bound to.
pub fn handle_segment6_on(net_ns_id: u64, src: [u8; 16], dst: [u8; 16], segment: &[u8], dif: u32) {
    handle_segment6_from(net_ns_id, src, dst, segment, Arrived::on(dif));
}

/// [`handle_segment6_on`] for a segment that arrived as `rx` says (`tcp_v6_rcv`).
pub fn handle_segment6_from(
    net_ns_id: u64,
    src: [u8; 16],
    dst: [u8; 16],
    segment: &[u8],
    rx: Arrived,
) {
    let dif = rx.dif;
    let Some(hdr) = snmp::received(net_ns_id, segment) else {
        return;
    };
    let key = (net_ns_id, src, hdr.src_port, dst, hdr.dst_port);
    if let Some(arc) = conn_index6_on(key, dif) {
        if ip_fields::refuses(&arc, true, rx.ttl) {
            return;
        }
        if crate::rps::rfs_needed() {
            crate::rps::sock_rps_save_rxhash(arc.lock().id);
        }
        // The segment that opens a connection for a listener is not looked at.
        let looked_at = pkt_options::wanted() && !is_opened_by_listener(&arc.lock());
        process_in_state(&arc, [0; 4], [0; 4], &hdr, segment, rx);
        if looked_at {
            let payload_len = segment.len().saturating_sub(hdr.header_len as usize);
            let end = hdr.sequence.wrapping_add(seg_len(&hdr, payload_len));
            pkt_options::after_segment(&arc, end, rx);
        }
        if crate::xfrm::espintcp::any() {
            let id = arc.lock().id;
            crate::xfrm::espintcp::after_segment(id, dif);
        }
        if crate::tcp_bpf::any() {
            let id = arc.lock().id;
            crate::tcp_bpf::after_segment(id);
        }
        return;
    }
    handle_unconnected6(net_ns_id, src, dst, &hdr, segment, rx);
}

/// [`handle_unconnected`] for IPv6.
#[inline(never)]
fn handle_unconnected6(
    net_ns_id: u64,
    src: [u8; 16],
    dst: [u8; 16],
    hdr: &TcpHeader,
    segment: &[u8],
    rx: Arrived,
) {
    let dif = rx.dif;
    let listener = || listener_for(net_ns_id, src.into(), dst.into(), hdr, segment, rx);
    let flow = Flow::new(net_ns_id, (src, hdr.src_port), (dst, hdr.dst_port));
    let isn = match tw::receive(&flow, rx, hdr, segment, || listener().is_some()) {
        tw::Arrival::Taken => return,
        tw::Arrival::Unknown => None,
        tw::Arrival::Reopens(isn) => Some(isn),
    };
    if let Some(listener) = listener() {
        accept_into_listen6(&listener, src, dst, hdr, segment, rx, isn);
        return;
    }
    let way = Way {
        net_ns_id,
        dif,
        tos: rx.tos,
        flow_label: flow_label::of_reset(net_ns_id, rx.flow_label),
        ..Way::default()
    };
    let way = way.of_answer(true, &rx);
    let payload_len = segment.len().saturating_sub(hdr.header_len as usize);
    send_stateless_rst6(&way, src, dst, hdr, payload_len);
}

/// A segment without data, sent by nobody's connection in answer to one.
pub(super) struct Reply {
    pub(super) seq: u32,
    pub(super) ack: u32,
    pub(super) flags: u8,
    pub(super) window: u16,
    pub(super) options: Vec<u8>,
}

impl Reply {
    /// The reset for a segment with `payload_len` bytes: `<SEQ=SEG.ACK>` if it
    /// carries an ACK, otherwise `<SEQ=0><ACK=SEG.SEQ+SEG.LEN>`.
    fn reset(hdr: &TcpHeader, payload_len: usize) -> Self {
        let (seq, ack, flags) = match hdr.flags & FLAG_ACK != 0 {
            true => (hdr.acknowledgement, 0, FLAG_RST),
            false => {
                let end = hdr.sequence.wrapping_add(seg_len(hdr, payload_len));
                (0, end, FLAG_RST | FLAG_ACK)
            }
        };
        Self {
            seq,
            ack,
            flags,
            window: 0,
            options: Vec::new(),
        }
    }
}

/// `tcp_v6_send_reset`: answer a segment that belongs to no connection. `oif`
/// is the device of the listener it reached, if any, and `dif` the one it
/// arrived on, which is where a link-local peer is.
pub(super) fn send_stateless_rst6(
    way: &Way,
    src: [u8; 16],
    dst: [u8; 16],
    hdr: &TcpHeader,
    payload_len: usize,
) {
    if hdr.flags & FLAG_RST != 0 || src[0] == 0xff || dst[0] == 0xff {
        return;
    }
    // The answer has the traffic class of the segment without the ECN bits.
    let way = Way {
        tos: way.tos & !3,
        ..*way
    };
    send_reply6(&way, src, dst, hdr, Reply::reset(hdr, payload_len));
}

/// What the neighbour does with the answer `frame` on `iface` once it has an address. Out
/// of line, as [`send_when_resolved`] is.
#[inline(never)]
fn answer_when_resolved(
    iface: iface::NetIfaceSnapshot,
    mut frame: Vec<u8>,
    info: iface::TxSkbInfo,
) -> crate::arp_cache::NeighCont {
    Box::new(move |mac| {
        if let Some(mac) = mac {
            frame[..6].copy_from_slice(&mac);
            let _ = iface.xmit_meta_info(&frame, crate::TxMeta::plain(), info);
        }
    })
}

/// `tcp_v6_send_response`: `reply` to the segment `hdr` from `src` to `dst`.
#[inline(never)]
pub(super) fn send_reply6(way: &Way, src: [u8; 16], dst: [u8; 16], hdr: &TcpHeader, reply: Reply) {
    let net_ns_id = way.net_ns_id;
    // `tcp_v6_send_response`, `inet6_csk_route_req`: no traffic class.
    let by = crate::route::RouteBy { tos: 0, ..way.by };
    let oif = way.oif6(&src);
    let preferred = (oif != 0)
        .then(|| iface::by_index_in(net_ns_id, oif))
        .flatten();
    let flow = segments6(by, dst, hdr.dst_port, hdr.src_port, way.txhash);
    let next_hop = match &preferred {
        Some(dev) => crate::ipv6::route::find_preferring_in(net_ns_id, &src, &dev.name, &flow),
        None => crate::ipv6::route::find_in(net_ns_id, &src, None, &flow),
    };
    let (iface_name, neighbor) = match next_hop {
        Ok(crate::ipv6::route::NextHop::Direct(iface)) => (iface, src),
        Ok(crate::ipv6::route::NextHop::Gateway { iface, gateway }) => (iface, gateway),
        _ => return,
    };
    let Some(iface) = iface::lookup_in(net_ns_id, &iface_name) else {
        return;
    };
    let flags = reply.flags;
    let route = crate::ipv6::route::packet_metrics_in(net_ns_id, &src, &iface.name, &flow);
    let mut frame = build_frame6(
        iface.mac,
        [0; 6],
        dst,
        src,
        hdr.dst_port,
        hdr.src_port,
        reply.seq,
        reply.ack,
        reply.flags,
        reply.window,
        crate::ipv6::conf::hop_limit(net_ns_id, &iface.name),
        reply.options,
        &[],
        false,
        0,
        None,
    );
    let fields = (way.tos, way.flow_label, way.txhash);
    ip_fields::stamp_answer(net_ns_id, fields, &route, &mut frame[ETH_HDR_LEN..]);
    snmp::replied(net_ns_id, flags);
    if !crate::netfilter::ipv6_passes(
        net_ns_id,
        &crate::netfilter::HOOKS_OUT,
        "",
        &iface.name,
        &frame[ETH_HDR_LEN..],
    ) {
        return;
    }
    // It waits for an unknown neighbour, as every packet does.
    let len = frame.len();
    let cont = answer_when_resolved(iface, frame, way.skb_info());
    crate::ipv6_stack::neigh_output6(net_ns_id, &iface_name, dst, neighbor, len, cont);
}

/// Answer a segment that matches no connection with a reset, per RFC 9293
/// §3.10.7.1 (CLOSED) and §3.10.7.2 (LISTEN, bad ACK): if the segment
/// carried an ACK, `<SEQ=SEG.ACK><CTL=RST>`; otherwise
/// `<SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>`. Without it a SYN to a
/// closed port goes unanswered and the peer's `connect` retransmits until
/// it times out instead of failing with `ECONNREFUSED`, and a peer still
/// sending on a connection we dropped never learns it is dead.
///
/// Never answers a RST (no reset storms), and never a segment addressed to
/// broadcast / multicast.
///
/// Linux ref: `net/ipv4/tcp_ipv4.c::tcp_v4_send_reset`.
pub(super) fn send_stateless_rst(
    way: &Way,
    src: [u8; 4],
    dst: [u8; 4],
    hdr: &TcpHeader,
    payload_len: usize,
) {
    if hdr.flags & FLAG_RST != 0
        || crate::ip_local::is_limited_broadcast(dst)
        || crate::ip_local::is_multicast(dst)
    {
        return;
    }
    // The answer has the type of service of the segment without the ECN bits, and is
    // routed by it.
    let tos = way.tos & !3;
    let way = Way {
        by: crate::route::RouteBy { tos, ..way.by },
        tos,
        ..*way
    };
    send_reply(&way, src, dst, hdr, Reply::reset(hdr, payload_len));
}

/// `ip_send_unicast_reply`: `reply` to the segment `hdr` from `src` to `dst`.
#[inline(never)]
pub(super) fn send_reply(way: &Way, src: [u8; 4], dst: [u8; 4], hdr: &TcpHeader, reply: Reply) {
    let Ok(iface::Ipv4Egress {
        dev: iface,
        nexthop,
        metrics: route,
        ..
    }) = ipv4_tcp_route(way, (dst, hdr.dst_port), (src, hdr.src_port))
    else {
        return;
    };
    let known = crate::arp_cache::lookup(&iface.name, nexthop);
    let flags = reply.flags;
    let mut frame = build_frame(
        iface.mac,
        known.unwrap_or([0; 6]),
        dst,
        src,
        hdr.dst_port,
        hdr.src_port,
        reply.seq,
        reply.ack,
        reply.flags,
        reply.window,
        reply.options,
        &[],
        false,
        0,
    );
    let fields = (way.tos, 0, 0);
    ip_fields::stamp_answer(way.net_ns_id, fields, &route, &mut frame[ETH_HDR_LEN..]);
    snmp::replied(way.net_ns_id, flags);
    let verdict = crate::tcp_stack::nf_tx_filter_in(
        way.net_ns_id,
        &iface.name,
        &mut frame[crate::pkt::ETH_HDR_LEN..],
    );
    if verdict != crate::netfilter::Verdict::Accept {
        if verdict == crate::netfilter::Verdict::Drop {
            // `ip_send_skb`.
            crate::ip_mib::count(way.net_ns_id, crate::ip_mib::Ip::OutDiscards);
        }
        return;
    }
    let info = way.skb_info();
    if known.is_some() {
        let sent = iface.xmit_meta_info(&frame, crate::TxMeta::plain(), info);
        let _ = crate::ip_mib::sent_or_discarded(way.net_ns_id, sent);
        return;
    }
    // It waits for an unknown neighbour, as every packet does.
    let (name, len) = (iface.name.clone(), frame.len());
    let cont = answer_when_resolved(iface, frame, info);
    crate::tcp_stack::neigh_output_on(way.net_ns_id, &name, nexthop, len, cont);
}

/// The timer options a child takes over from its listener
/// (`inet_csk_clone_lock` copies the whole `inet_connection_sock`).
#[derive(Copy, Clone, Debug)]
struct InheritedTimers {
    syn_retries: u8,
    rto_min_ns: u64,
    rto_max_ns: u64,
    user_timeout_ns: u64,
    keepalive_enabled: bool,
    keepalive_idle_ns: u64,
    keepalive_intvl_ns: u64,
    keepalive_cnt: u8,
}

impl InheritedTimers {
    fn of(listener: &Tcb) -> Self {
        Self {
            syn_retries: listener.syn_retries,
            rto_min_ns: listener.rtt.rto_min_ns,
            rto_max_ns: listener.rtt.rto_max_ns,
            user_timeout_ns: listener.user_timeout_ns,
            keepalive_enabled: listener.keepalive_enabled,
            keepalive_idle_ns: listener.keepalive_idle_ns,
            keepalive_intvl_ns: listener.keepalive_intvl_ns,
            keepalive_cnt: listener.keepalive_cnt,
        }
    }

    fn apply(self, child: &mut Tcb) {
        child.syn_retries = self.syn_retries;
        child.rtt.rto_min_ns = self.rto_min_ns;
        child.rtt.rto_max_ns = self.rto_max_ns;
        child.user_timeout_ns = self.user_timeout_ns;
        child.keepalive_enabled = self.keepalive_enabled;
        child.keepalive_idle_ns = self.keepalive_idle_ns;
        child.keepalive_intvl_ns = self.keepalive_intvl_ns;
        child.keepalive_cnt = self.keepalive_cnt;
    }
}

/// A segment for a listener, by its flags (`tcp_v4_cookie_check` and
/// `tcp_rcv_state_process`, TCP_LISTEN; RFC 9293 §3.10.7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListenStep {
    /// It opens nothing and gets no answer.
    Ignore,
    /// It acknowledges something in a state that sent nothing: reset.
    Reset,
    /// An ACK without SYN: it may return a cookie, else as `Reset`.
    Ack,
    /// A connection request.
    Syn,
}

fn listen_step(flags: u8) -> ListenStep {
    if flags & FLAG_RST != 0 {
        ListenStep::Ignore
    } else if flags & FLAG_ACK != 0 {
        match flags & FLAG_SYN != 0 {
            true => ListenStep::Reset,
            false => ListenStep::Ack,
        }
    } else if flags & (FLAG_SYN | FLAG_FIN) == FLAG_SYN {
        ListenStep::Syn
    } else {
        ListenStep::Ignore
    }
}

/// What a passive child takes from its listener, and from the TIME-WAIT
/// connection it replaces.
#[derive(Clone, Debug)]
struct ListenerParams {
    id: u32,
    /// The child is an AF_INET6 socket, also when the peer is an IPv4 one
    /// (`tcp_v6_mapped_child`).
    inet6: bool,
    v6only: bool,
    /// How the listener's answers to the peer are routed.
    way: Way,
    priority: u32,
    max_pacing_rate: u64,
    window_clamp: u32,
    rcvbuf: Option<u32>,
    port_sharing: PortSharing,
    /// The flow labels of the child.
    label6: ConnLabel,
    /// `TCP_MAXSEG` of the listener (`rx_opt.user_mss`).
    user_mss: u16,
    timers: InheritedTimers,
    /// Those of the child.
    ip: IpFields,
    /// How the SYN arrived.
    arrived: Arrived,
    /// `ir_mark`: the mark of the child.
    mark: u32,
    /// Its transmit hash (`tcp_conn_request`).
    txhash: TxHash,
    /// `TCP_SKB_CB(skb)->tcp_tw_isn`: our initial sequence number when the SYN
    /// reopens a TIME-WAIT connection.
    tw_isn: Option<u32>,
    /// What the routes are like before the child looks for its way.
    routes: way::Cookie,
    /// The extension headers of the child.
    headers: Option<Arc<TxHeaders>>,
}

impl ListenerParams {
    /// For a segment, of IPv6 with `v6`, that arrived as `rx` says.
    fn of(
        listen_arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
        v6: bool,
        rx: Arrived,
        tw_isn: Option<u32>,
    ) -> Self {
        let l = listen_arc.lock();
        Self {
            id: l.id,
            inet6: l.is_inet6(),
            v6only: l.v6only,
            way: Way {
                dif: rx.dif,
                tos: rx.tos,
                ..way_of(&l)
            },
            ip: l.ip.of_child(l.net_ns_id, v6, rx.tos),
            arrived: rx,
            // `inet_request_mark`.
            mark: match l.route_by.mark {
                0 if l.ctl.fwmark_accept.is_on() => rx.mark,
                own => own,
            },
            txhash: TxHash::default(),
            priority: l.priority,
            max_pacing_rate: l.max_pacing_rate,
            window_clamp: l.window_clamp,
            rcvbuf: window::own_rcvbuf(&l),
            port_sharing: l.port_sharing,
            label6: ConnLabel::of_child(l.ip.label, rx.flow_label),
            user_mss: l.opts.user_mss,
            timers: InheritedTimers::of(&l),
            tw_isn,
            routes: way::Cookie::now(l.net_ns_id, v6),
            headers: l.ext_headers.get().filter(|_| v6),
        }
    }

    fn apply(&self, child: &mut Tcb) {
        child.v4_mapped = self.inet6 && !child.is_ipv6;
        child.v6only = self.v6only;
        child.oif = self.way.oif;
        child.way = self.routes;
        child.route_by = self.way.by;
        child.label6 = self.label6;
        child.ext_headers = ExtHeaders::new(self.headers.clone());
        child.ip = self.ip;
        child.txhash = self.txhash;
        let headers = crate::rx_headers::current();
        child.packets = Packets::of_syn(self.ip.wanted, child.is_ipv6, self.arrived, &headers);
        child.priority = self.priority;
        child.max_pacing_rate = self.max_pacing_rate;
        child.opts.user_mss = self.user_mss;
        window::configure(child, self.window_clamp, self.rcvbuf);
        // `__inet_inherit_port`.
        child.port_sharing = self.port_sharing;
        child.port_bound = true;
        self.timers.apply(child);
        child.state = TcpState::SynReceived;
    }
}

pub(super) fn segment_options(hdr: &TcpHeader, segment: &[u8]) -> ParsedOptions {
    let end = (hdr.header_len as usize).min(segment.len());
    match end > TCP_HDR_MIN {
        true => ParsedOptions::parse(&segment[TCP_HDR_MIN..end]),
        false => ParsedOptions::default(),
    }
}

fn accept_into_listen(
    listen_arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    src: [u8; 4],
    dst: [u8; 4],
    hdr: &TcpHeader,
    segment: &[u8],
    rx: Arrived,
    tw_isn: Option<u32>,
) {
    if ip_fields::refuses(listen_arc, false, rx.ttl) {
        return;
    }
    let mut listener = ListenerParams::of(listen_arc, false, rx, tw_isn);
    let step = listen_step(hdr.flags);
    match step {
        ListenStep::Ignore => {}
        ListenStep::Syn => {
            listener.way.by.mark = listener.mark;
            answer_syn4(listen_arc, &listener, src, dst, hdr, segment);
        }
        ListenStep::Reset | ListenStep::Ack => {
            // An ACK reaching a listener belongs to no connection we know
            // (e.g. one already torn down) unless it returns a cookie.
            if step == ListenStep::Ack {
                let ns = listener.way.net_ns_id;
                let flow = syncookies::Flow::v4(ns, src, dst, hdr.src_port, hdr.dst_port);
                let parsed = segment_options(hdr, segment);
                if let Some(opts) = cookie_check(listen_arc, flow, hdr, &parsed) {
                    if acceptq_overflows(listen_arc) {
                        return;
                    }
                    listener.way.by.mark = listener.mark;
                    if let Some(child) = open_cookie_child4(&listener, src, dst, hdr, opts) {
                        process_in_state(&child, src, dst, hdr, segment, rx);
                    }
                    return;
                }
            }
            let payload_len = segment.len().saturating_sub(hdr.header_len as usize);
            let way = listener.way.of_answer(false, &rx);
            send_stateless_rst(&way, src, dst, hdr, payload_len);
        }
    }
}

/// `tcp_listendrop`, for a connection request that [`admit_syn`] never sees.
fn listen_drop(listen_arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    mib::count(&listen_arc.lock(), Mib::ListenDrops, 1);
}

/// `tcp_v4_conn_request`.
#[inline(never)]
fn answer_syn4(
    listen_arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    listener: &ListenerParams,
    src: [u8; 4],
    dst: [u8; 4],
    hdr: &TcpHeader,
    segment: &[u8],
) {
    let parsed = segment_options(hdr, segment);
    let (local, peer) = ((dst, hdr.dst_port), (src, hdr.src_port));
    // `inet_csk_route_req`.
    let found = ipv4_tcp_route(&listener.way, local, peer).inspect_err(|_| {
        crate::ip_mib::count(listener.way.net_ns_id, crate::ip_mib::Ip::OutNoRoutes)
    });
    let Ok(egress) = found else {
        return listen_drop(listen_arc);
    };
    // "Never answer to SYNs send to broadcast or multicast".
    if crate::ip_local::is_broadcast_or_multicast_on(&egress.dev.name, dst) {
        return listen_drop(listen_arc);
    }
    let way = &listener.way;
    let (here, peer) = ((dst, hdr.dst_port).into(), (src, hdr.src_port).into());
    let proven = || metrics::peer_is_proven(way.net_ns_id, way.by, way.oif, here, peer, 0);
    let admission = admit_syn(listen_arc, listener.tw_isn.is_some(), &proven);
    if admission == SynAdmission::Drop {
        return;
    }
    let ns = listener.way.net_ns_id;
    // `tcp_v4_init_seq`: our address and port first.
    let iss = listener
        .tw_isn
        .unwrap_or_else(|| secure_tcp_seq(ns, dst, src, hdr.dst_port, hdr.src_port));
    let child = passive_child4(listener, egress, src, dst, hdr, iss);
    let child = take_syn(admission, hdr, &parsed, child);
    let flow = syncookies::Flow::v4(ns, src, dst, hdr.src_port, hdr.dst_port);
    answer_syn(&child, admission, flow);
}

/// The child of a returned cookie, entered in the tables. `None` when there
/// is no way back to the peer or the connection exists already.
#[inline(never)]
fn open_cookie_child4(
    listener: &ListenerParams,
    src: [u8; 4],
    dst: [u8; 4],
    hdr: &TcpHeader,
    opts: OptionsState,
) -> Option<TcbArc<IrqSafeSpinLock<Tcb>>> {
    let (local, peer) = ((dst, hdr.dst_port), (src, hdr.src_port));
    // `inet_csk_route_child_sock`.
    let egress = ipv4_tcp_route(&listener.way, local, peer)
        .inspect_err(|_| {
            crate::ip_mib::count(listener.way.net_ns_id, crate::ip_mib::Ip::OutNoRoutes)
        })
        .ok()?;
    let iss = hdr.acknowledgement.wrapping_sub(1);
    let mut child = passive_child4(listener, egress, src, dst, hdr, iss);
    child.parent_listener = Some(listener.id);
    install_cookie_child(child, hdr, opts)
}

/// A SYN-RECEIVED child of `listener` for the peer at `src`, reached through
/// `egress`. It gets its id with its place in the tables ([`install_child`]).
#[inline(never)]
fn passive_child4(
    listener: &ListenerParams,
    egress: iface::Ipv4Egress,
    src: [u8; 4],
    dst: [u8; 4],
    hdr: &TcpHeader,
    iss: u32,
) -> Box<Tcb> {
    let iface::Ipv4Egress { dev, nexthop, .. } = egress;
    // Resolution may be pending; the SYN-ACK queues on the route's device.
    let mac = crate::arp_cache::lookup(&dev.name, nexthop).unwrap_or([0; 6]);
    let mut child = Tcb::boxed(listener.way.net_ns_id, || {
        Tcb::new_active(0, dst, hdr.dst_port, src, hdr.src_port, mac, iss)
    });
    child.nexthop = nexthop;
    child.egress = Some(dev.into());
    listener.apply(&mut child);
    child
}

/// Take the SYN into `child` (`tcp_conn_request`): one that is queued is
/// entered in the tables, one that is answered with a cookie is not.
///
/// Out of line, and done before the SYN-ACK is sent: nothing of this lies on
/// the stack under the transmit path, which can itself deliver another segment.
#[inline(never)]
fn take_syn(
    admission: SynAdmission,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
    mut child: Box<Tcb>,
) -> TcbArc<IrqSafeSpinLock<Tcb>> {
    child.irs = hdr.sequence;
    child.rcv_nxt = hdr.sequence.wrapping_add(1);
    // The window of a SYN is never scaled (RFC 7323 §2.2).
    child.snd_wnd = u32::from(hdr.window);
    take_syn_options(&mut child, parsed);
    // The handshake advertises the first window at this rcv_nxt.
    let link = iface_for_tcb(&child).map(|dev| dev.mtu);
    dst::begin(&mut child, link);
    let mss = known_mss(&child);
    child.cong.set_mss(mss);
    child.first_window_advertised();
    if let SynAdmission::Queue(parent_listener) = admission {
        child.parent_listener = Some(parent_listener);
        child.in_syn_queue = true;
        child.syn_young = true;
        return install_child(child);
    }
    child.share()
}

/// Send the SYN-ACK of `child`, from the SYN queue or as a cookie.
fn answer_syn(
    child: &TcbArc<IrqSafeSpinLock<Tcb>>,
    admission: SynAdmission,
    flow: syncookies::Flow,
) {
    match admission {
        SynAdmission::Queue(_) => {
            send_syn(child, true);
        }
        SynAdmission::Cookie => send_cookie_synack(child, flow),
        SynAdmission::Drop => {}
    }
}

fn accept_into_listen6(
    listen_arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    src: [u8; 16],
    dst: [u8; 16],
    hdr: &TcpHeader,
    segment: &[u8],
    rx: Arrived,
    tw_isn: Option<u32>,
) {
    if ip_fields::refuses(listen_arc, true, rx.ttl) {
        return;
    }
    let mut listener = ListenerParams::of(listen_arc, true, rx, tw_isn);
    listener.way.flow_label = listener.label6.own();
    // `tcp_v6_init_req`: a link-local peer is one only on the device its SYN
    // arrived on, so the connection is bound to that.
    listener.way.oif = listener.way.oif6(&src);
    // `tcp_v6_send_response`, `inet6_csk_route_req`: no traffic class.
    listener.way.by.tos = 0;
    let step = listen_step(hdr.flags);
    match step {
        ListenStep::Ignore => {}
        ListenStep::Syn => {
            listener.way.by.mark = listener.mark;
            answer_syn6(listen_arc, &listener, src, dst, hdr, segment);
        }
        ListenStep::Reset | ListenStep::Ack => {
            if step == ListenStep::Ack {
                let ns = listener.way.net_ns_id;
                let flow = syncookies::Flow::v6(ns, src, dst, hdr.src_port, hdr.dst_port);
                let parsed = segment_options(hdr, segment);
                if let Some(opts) = cookie_check(listen_arc, flow, hdr, &parsed) {
                    if acceptq_overflows(listen_arc) {
                        return;
                    }
                    listener.way.by.mark = listener.mark;
                    if let Some(child) = open_cookie_child6(&listener, src, dst, hdr, opts) {
                        process_in_state(&child, [0; 4], [0; 4], hdr, segment, rx);
                    }
                    return;
                }
            }
            let payload_len = segment.len().saturating_sub(hdr.header_len as usize);
            let way = listener.way.of_answer(true, &rx);
            send_stateless_rst6(&way, src, dst, hdr, payload_len);
        }
    }
}

/// `tcp_v6_conn_request`.
#[inline(never)]
fn answer_syn6(
    listen_arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    listener: &ListenerParams,
    src: [u8; 16],
    dst: [u8; 16],
    hdr: &TcpHeader,
    segment: &[u8],
) {
    // `ipv6_unicast_destination`.
    if dst[0] == 0xff {
        return listen_drop(listen_arc);
    }
    // An IPv4 address is no source of an IPv6 packet.
    if core::net::Ipv6Addr::from(src).to_ipv4_mapped().is_some() {
        return;
    }
    let parsed = segment_options(hdr, segment);
    let Some(mac) = nexthop_mac6(listener, src, dst, hdr, listener.txhash.hash) else {
        return listen_drop(listen_arc);
    };
    let way = &listener.way;
    let (here, peer) = ((dst, hdr.dst_port).into(), (src, hdr.src_port).into());
    let (oif, hash) = (way.oif6(&src), listener.txhash.hash);
    let proven = || metrics::peer_is_proven(way.net_ns_id, way.by, oif, here, peer, hash);
    let admission = admit_syn(listen_arc, listener.tw_isn.is_some(), &proven);
    if admission == SynAdmission::Drop {
        return;
    }
    let ns = listener.way.net_ns_id;
    let iss = listener
        .tw_isn
        .unwrap_or_else(|| secure_tcpv6_seq(ns, dst, src, hdr.dst_port, hdr.src_port));
    let child = passive_child6(listener, mac, src, dst, hdr, iss);
    let child = take_syn(admission, hdr, &parsed, child);
    let flow = syncookies::Flow::v6(ns, src, dst, hdr.src_port, hdr.dst_port);
    answer_syn(&child, admission, flow);
}

/// IPv6 counterpart of [`open_cookie_child4`].
#[inline(never)]
fn open_cookie_child6(
    listener: &ListenerParams,
    src: [u8; 16],
    dst: [u8; 16],
    hdr: &TcpHeader,
    opts: OptionsState,
) -> Option<TcbArc<IrqSafeSpinLock<Tcb>>> {
    let iss = hdr.acknowledgement.wrapping_sub(1);
    let mac = nexthop_mac6(listener, src, dst, hdr, iss)?;
    let mut child = passive_child6(listener, mac, src, dst, hdr, iss);
    child.parent_listener = Some(listener.id);
    install_cookie_child(child, hdr, opts)
}

/// The MAC of the next hop towards the peer at `src`, zero while the neighbour
/// is not known: the SYN-ACK waits for it (`emit_tcb_frame_on`). `None` without
/// a route out of the listener's device (`inet6_csk_route_req`): the SYN is
/// dropped. `hash` is the transmit hash of the child.
fn nexthop_mac6(
    listener: &ListenerParams,
    src: [u8; 16],
    dst: [u8; 16],
    hdr: &TcpHeader,
    hash: u32,
) -> Option<[u8; 6]> {
    let way = &listener.way;
    let flow = segments6(way.by, dst, hdr.dst_port, hdr.src_port, hash);
    let first_hop = ext_headers::first_hop(listener.headers.as_deref(), &src);
    let (dev, neighbor) = route6(way.net_ns_id, &first_hop, way.oif, &flow).ok()?;
    let mac = crate::ipv6::ndp::neigh_lookup_in(way.net_ns_id, &dev.name, &neighbor);
    Some(mac.unwrap_or([0; 6]))
}

/// IPv6 counterpart of [`passive_child4`].
#[inline(never)]
fn passive_child6(
    listener: &ListenerParams,
    mac: [u8; 6],
    src: [u8; 16],
    dst: [u8; 16],
    hdr: &TcpHeader,
    iss: u32,
) -> Box<Tcb> {
    let mut child = Tcb::boxed(listener.way.net_ns_id, || {
        Tcb::new_active6(0, dst, hdr.dst_port, src, hdr.src_port, mac, iss)
    });
    child.route_src6 = dst;
    listener.apply(&mut child);
    child
}

/// Whether `t` is a connection that a listener has not opened yet.
fn is_opened_by_listener(t: &Tcb) -> bool {
    t.state == TcpState::SynReceived && t.parent_listener.is_some()
}

/// State-aware processing of an arrived segment.
fn process_in_state(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    src: [u8; 4],
    dst: [u8; 4],
    hdr: &TcpHeader,
    segment: &[u8],
    rx: Arrived,
) {
    let _ = (src, dst);
    let payload_off = hdr.header_len as usize;
    let payload = if segment.len() > payload_off {
        &segment[payload_off..]
    } else {
        &[][..]
    };
    let opts_raw = if hdr.header_len as usize > TCP_HDR_MIN {
        &segment[TCP_HDR_MIN..payload_off]
    } else {
        &[][..]
    };
    let mut parsed = ParsedOptions::parse(opts_raw);

    // ── RST handling (RFC 9293 §3.10.7.3) ──
    if hdr.flags & FLAG_RST != 0 {
        {
            let mut t = arc.lock();
            super::traffic::received(&mut t, payload.len());
            t.incoming_cpu = narf_lib::percpu::current_cpu() as i32;
        }
        handle_rst(arc, hdr, payload.len(), parsed.timestamps);
        return;
    }

    // ── `tcp_check_req`, then `tcp_validate_incoming` ──
    //
    // A segment refused here changes nothing, `ts_recent` included.
    let verdict = {
        let mut t = arc.lock();
        super::traffic::received(&mut t, payload.len());
        t.rcv_tos = rx.tos;
        t.txhash.arrived = rx.flow_label;
        super::tstamp::arrived(&mut t, rx.ttl);
        // `sk_incoming_cpu_update`.
        t.incoming_cpu = narf_lib::percpu::current_cpu() as i32;
        if is_opened_by_listener(&t) {
            let v6 = t.is_ipv6;
            t.packets.open(v6, rx);
        }
        match check_req(&t, hdr, payload.len(), parsed.timestamps) {
            ReqCheck::Pass => {
                let tsval = parsed.timestamps.map(|(tsval, _)| tsval);
                validate_incoming(&mut t, hdr, payload.len(), tsval)
            }
            ReqCheck::Reset => {
                drop(t);
                if !returns_cookie(arc, hdr, &parsed) {
                    answer_rst(arc, hdr.acknowledgement, 0, false);
                }
                return;
            }
            ReqCheck::Ack => Incoming::Ack(Mib::AckSkippedSynRecv),
            ReqCheck::Challenge => Incoming::Challenge,
            ReqCheck::RepeatedSyn => {
                drop(t);
                answer_repeated_syn(arc);
                return;
            }
            ReqCheck::Embryonic => {
                drop(t);
                embryonic_reset(arc, hdr, payload.len());
                return;
            }
        }
    };
    match verdict {
        Incoming::Accept => {}
        Incoming::Drop => return,
        Incoming::Ack(skipped) => {
            answer_unacceptable(arc, hdr, payload.len(), skipped);
            return;
        }
        Incoming::Challenge => {
            send_challenge_ack(arc);
            return;
        }
    }

    let state = {
        let t = arc.lock();
        // "rcv_tsecr -= tp->tsoffset": from here on the echo is a time on our
        // clock.
        if let Some((_, tsecr)) = &mut parsed.timestamps {
            *tsecr = t.opts.echoed_clock(*tsecr);
        }
        t.state
    };
    match state {
        TcpState::SynSent => handle_in_syn_sent(arc, hdr, &parsed, payload),
        TcpState::SynReceived => handle_in_syn_received(arc, hdr, &parsed, payload),
        TcpState::Established => handle_in_established(arc, hdr, &parsed, payload),
        TcpState::FinWait1 => handle_in_fin_wait1(arc, hdr, &parsed, payload),
        TcpState::FinWait2 => handle_in_fin_wait2(arc, hdr, &parsed, payload),
        TcpState::CloseWait => handle_in_close_wait(arc, hdr, &parsed, payload.len()),
        TcpState::Closing => handle_in_closing(arc, hdr, &parsed, payload.len()),
        TcpState::LastAck => handle_in_last_ack(arc, hdr, &parsed, payload.len()),
        TcpState::TimeWait | TcpState::Listen | TcpState::Closed => {}
    }
}

/// `TCP_SKB_CB(skb)->end_seq - seq`: the sequence space a segment takes.
pub(super) fn seg_len(hdr: &TcpHeader, payload_len: usize) -> u32 {
    (payload_len as u32)
        .wrapping_add(u32::from(hdr.flags & FLAG_SYN != 0))
        .wrapping_add(u32::from(hdr.flags & FLAG_FIN != 0))
}

/// [`validate_incoming`]'s verdict on a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Incoming {
    /// Process the segment.
    Accept,
    /// Discard it without an answer.
    Drop,
    /// Discard it and answer with our current ACK (`tcp_send_dupack`), or
    /// count it here if that comes too soon after the last one.
    Ack(Mib),
    /// Discard it and answer with a challenge ACK (RFC 5961).
    Challenge,
}

/// Linux `tcp_validate_incoming` and the ACK check at the head of `tcp_ack`
/// (`net/ipv4/tcp_input.c`): whether a segment without RST for a connection
/// may be processed. IPv4 and IPv6 share it. In order: PAWS, the sequence
/// number, no SYN on a synchronised connection (RFC 5961 §4.2), and an
/// acknowledgement number the peer can have sent (§5.2). `ts_recent` takes
/// the segment's `tsval` only when all of them passed.
fn validate_incoming(
    t: &mut Tcb,
    hdr: &TcpHeader,
    payload_len: usize,
    tsval: Option<u32>,
) -> Incoming {
    match t.state {
        // SYN-SENT judges its answer itself: `handle_in_syn_sent`.
        TcpState::SynSent => return Incoming::Accept,
        // The connection has just ended; the segment was on its way to it.
        TcpState::Listen | TcpState::Closed | TcpState::TimeWait => return Incoming::Drop,
        _ => {}
    }
    let syn = hdr.flags & FLAG_SYN != 0;
    let has_ack = hdr.flags & FLAG_ACK != 0;
    // A half-open child has passed `tcp_check_req` already, PAWS included.
    let half_open_child = t.state == TcpState::SynReceived && t.in_syn_queue;
    if !half_open_child && !has_ack && !syn {
        return Incoming::Drop;
    }
    let now = narf_scheduler::narf_time::now_cycles();
    // `tcp_validate_incoming` reaches PAWS through `tcp_paws_discard`, which
    // passes TCP_PAWS_WINDOW — a one-tick replay tolerance, so a segment the
    // peer emitted a hair behind its own clock is not treated as a stale
    // duplicate.
    let paws_win = super::options::TCP_PAWS_WINDOW;
    if let Some(tsv) = tsval.filter(|&tsv| t.opts.paws_reject(tsv, now, paws_win)) {
        if let Some(refused) = paws_failed(t, hdr, payload_len, tsv) {
            return refused;
        }
    }
    let seq = hdr.sequence;
    let end_seq = seq.wrapping_add(seg_len(hdr, payload_len));
    let current = if half_open_child {
        // `tcp_check_req`: not before the segment has completed the handshake
        // ([`handle_in_syn_received`]).
        false
    } else {
        let place = window::place(t, hdr, payload_len);
        if place != Place::Fits {
            if syn {
                return syn_challenge(t);
            }
            if place == Place::Beyond {
                mib::count(t, Mib::BeyondWindow, 1);
            }
            return Incoming::Ack(Mib::AckSkippedSeq);
        }
        // Only the SYN-ACK of a simultaneous open still carries one.
        let crossed_synack = t.state == TcpState::SynReceived
            && has_ack
            && end_seq == t.rcv_nxt
            && end_seq == seq.wrapping_add(1)
            && hdr.acknowledgement == t.iss.wrapping_add(1);
        if syn && !crossed_synack {
            return syn_challenge(t);
        }
        match ack_check(t, hdr.acknowledgement) {
            AckCheck::Current => true,
            AckCheck::Old => false,
            AckCheck::Unsent | AckCheck::TooOld => return Incoming::Challenge,
        }
    };
    // `tcp_replace_ts_recent`: only from a segment that starts at or before
    // the left edge of the last advertised window (`!after(seq, rcv_wup)`,
    // RFC 7323 §4.3). Taking it from an out-of-order segment further right
    // raised ts_recent past the TSval of the earlier segments still in
    // flight, so PAWS then discarded those reordered segments as stale
    // duplicates.
    if let Some(tsv) = tsval.filter(|_| current && seq_leq(seq, t.rcv_wup)) {
        t.opts.update_ts_recent(tsv, now);
    }
    Incoming::Accept
}

/// `syn_challenge` in `tcp_validate_incoming`.
fn syn_challenge(t: &Tcb) -> Incoming {
    if t.state == TcpState::Established {
        // `syn_inerr`, which `tcp_rcv_established` alone asks for.
        t.ctl.mib.count(TcpMib::InErrs);
    }
    mib::count(t, Mib::SynChallenge, 1);
    Incoming::Challenge
}

/// What becomes of a segment whose `tsval` fails PAWS: `None` when it is
/// processed after all (`tcp_disordered_ack_check`), as a repetition of the
/// latest ACK overtaken by a newer segment.
#[cold]
#[inline(never)]
fn paws_failed(t: &mut Tcb, hdr: &TcpHeader, payload_len: usize, tsval: u32) -> Option<Incoming> {
    let (seq, ack) = (hdr.sequence, hdr.acknowledgement);
    let bare_ack = hdr.flags & FLAG_ACK != 0 && seg_len(hdr, payload_len) == 0;
    if bare_ack && seq == t.rcv_nxt && ack == t.snd_una {
        let wnd = t.opts.decode_peer_window(hdr.window);
        // `tcp_tsval_replay`: one RTO of a timestamp clock of up to 1200 Hz.
        let replay = (t.rtt.current_rto() / 1_000_000 * 1_200 / 1_000) as i32;
        if !may_update_send_window(t.snd_una, t.snd_wl1, ack, seq, t.snd_wnd, wnd)
            && t.opts.ts_recent.wrapping_sub(tsval) as i32 <= replay
        {
            return None;
        }
    }
    if hdr.flags & FLAG_SYN != 0 {
        return Some(syn_challenge(t));
    }
    if bare_ack && seq_lt(seq, t.rcv_nxt) {
        // "Old ACK are common, increment PAWS_OLD_ACK and do not send a
        // dupack."
        mib::count(t, Mib::PawsOldAck, 1);
        return Some(Incoming::Drop);
    }
    mib::count(t, Mib::PawsEstab, 1);
    Some(Incoming::Ack(Mib::AckSkippedPaws))
}

/// [`ack_check`]'s verdict on an acknowledgement number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckCheck {
    /// It covers what is outstanding, or repeats SND.UNA.
    Current,
    /// An old duplicate, late but plausible: its segment is still processed.
    Old,
    /// It covers data that was never sent.
    Unsent,
    /// It is older than any ACK the peer can still have on its way.
    TooOld,
}

/// The range check at the head of `tcp_ack`. RFC 5961 §5.2 accepts
/// `SND.UNA - MAX.SND.WND <= SEG.ACK <= SND.NXT`; as Linux does, the lower
/// bound also never reaches below what was acknowledged at all.
fn ack_check(t: &mut Tcb, ack: u32) -> AckCheck {
    if t.state == TcpState::SynReceived {
        // `handle_in_syn_received` takes the exact acknowledgement of our SYN
        // and resets any other.
        return match ack == t.iss.wrapping_add(1) {
            true => AckCheck::Current,
            false => AckCheck::Old,
        };
    }
    // Every window the peer advertised was `snd_wnd` when the segment after
    // it arrived.
    t.max_window = t.max_window.max(t.snd_wnd);
    if seq_lt(ack, t.snd_una) {
        let reach = u64::from(t.max_window).min(t.bytes_acked) as u32;
        return match seq_lt(ack, t.snd_una.wrapping_sub(reach)) {
            true => AckCheck::TooOld,
            false => AckCheck::Old,
        };
    }
    match ack != t.snd_una && seq_gt(ack, t.snd_nxt) {
        true => AckCheck::Unsent,
        false => AckCheck::Current,
    }
}

/// `__tcp_oow_rate_limited`: whether this connection answered an
/// unacceptable segment less than `net.ipv4.tcp_invalid_ratelimit` ago,
/// counted as `skipped` if so. If not, the caller answers this one. Two ends
/// that each find the other's ACKs unacceptable would otherwise trade them
/// without pause.
fn oow_rate_limited(t: &mut Tcb, skipped: Mib) -> bool {
    let limited = answered_lately(&mut t.last_oow_ack_cycles, &t.ctl);
    if limited {
        mib::count(t, skipped, 1);
    }
    limited
}

/// Whether `last` is less than `net.ipv4.tcp_invalid_ratelimit` ago, by the
/// sysctls `ctl`. If not, it is now.
pub(super) fn answered_lately(last: &mut u64, ctl: &Tunables) -> bool {
    let now = narf_scheduler::narf_time::now_cycles().max(1);
    let gap = narf_scheduler::narf_time::ns_to_cycles(ctl.invalid_ratelimit_ns());
    if *last != 0 && now.wrapping_sub(*last) < gap {
        return true;
    }
    *last = now;
    false
}

/// `tcp_oow_rate_limited`, then `tcp_send_dupack`: our current ACK for a
/// segment that was refused. "Data packets without SYNs are not likely part of
/// an ACK loop" and always get one.
fn answer_unacceptable(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    payload_len: usize,
    skipped: Mib,
) {
    let len = seg_len(hdr, payload_len);
    let (limited, repath) = {
        let mut t = arc.lock();
        let limited = (hdr.flags & FLAG_SYN != 0 || len == 0) && oow_rate_limited(&mut t, skipped);
        let named = t.opts.sack_active && t.ctl.dsack.is_on();
        let end = hdr.sequence.wrapping_add(len);
        let repath = !limited && old_data_seen(&mut t, hdr.sequence, end, named);
        (limited, repath)
    };
    if repath {
        let _ = dst_reset(arc);
    }
    if !limited {
        send_ack(arc, 0);
    }
}

/// `tcp_send_challenge_ack`: our current ACK, within the limits of the
/// connection (`net.ipv4.tcp_invalid_ratelimit`) and of the namespace
/// (`net.ipv4.tcp_challenge_ack_limit`).
fn send_challenge_ack(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let allowed = {
        let mut t = arc.lock();
        let allowed = !oow_rate_limited(&mut t, Mib::AckSkippedChallenge)
            && tunables::challenge_ack_allowed(&t.ctl);
        if allowed {
            mib::count(&t, Mib::ChallengeAck, 1);
        }
        allowed
    };
    if allowed {
        send_ack(arc, 0);
    }
}

/// [`check_req`]'s verdict on a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReqCheck {
    /// Process the segment.
    Pass,
    /// It acknowledges something we never sent: answer with a reset and
    /// keep the half-open child for the segment that completes it.
    Reset,
    /// It lies outside the window the SYN-ACK advertised: answer with an ACK
    /// and drop it.
    Ack,
    /// A reset in the window that is not at exactly the number expected next:
    /// drop it and answer with a challenge ACK (`tcp_reqsk_send_challenge_ack`).
    Challenge,
    /// The peer sent its SYN again: repeat the SYN-ACK.
    RepeatedSyn,
    /// Another SYN in the window: the peer has begun anew. Answer with a reset
    /// and drop the child (`embryonic_reset`).
    Embryonic,
}

/// Linux `tcp_check_req` (`net/ipv4/tcp_minisocks.c`), the checks a segment
/// for a listener's half-open child must pass before it can complete, reset
/// or otherwise change it. Shared by IPv4 and IPv6. Only the exact
/// acknowledgement of our SYN-ACK (`snt_isn + 1`) passes; a segment with no
/// ACK flag is left to [`handle_in_syn_received`], which ignores it. A RST
/// passes with any acknowledgement number, but only at exactly `rcv_nxt`, and
/// the caller answers one for no verdict but [`ReqCheck::Challenge`].
/// `timestamps` are the segment's `(TSval, TSecr)`, as the peer sent them.
fn check_req(
    t: &Tcb,
    hdr: &TcpHeader,
    payload_len: usize,
    timestamps: Option<(u32, u32)>,
) -> ReqCheck {
    if t.state != TcpState::SynReceived || !t.in_syn_queue {
        return ReqCheck::Pass;
    }
    let now = narf_scheduler::narf_time::now_cycles();
    let rst = hdr.flags & FLAG_RST != 0;
    let paws = timestamps.is_some_and(|(tsval, _)| t.opts.paws_reject_strict(tsval, now, rst));
    // "Check for pure retransmitted SYN."
    let flags = hdr.flags & (FLAG_SYN | FLAG_ACK | FLAG_RST);
    if flags == FLAG_SYN && hdr.sequence == t.irs && !paws {
        return ReqCheck::RepeatedSyn;
    }
    if flags & (FLAG_ACK | FLAG_RST) == FLAG_ACK && hdr.acknowledgement != t.iss.wrapping_add(1) {
        return ReqCheck::Reset;
    }
    // `tcp_in_window` against the window field of the SYN-ACK
    // (`tcp_synack_window`).
    let seq = hdr.sequence;
    let end_seq = seq.wrapping_add(seg_len(hdr, payload_len));
    let win_end = t.rcv_nxt.wrapping_add(t.rcv_wnd.min(u32::from(u16::MAX)));
    if paws {
        mib::count(t, Mib::PawsEstab, 1);
        return ReqCheck::Ack;
    }
    // Nor can the peer echo a timestamp that no SYN-ACK of ours carried.
    let echo = timestamps.map(|(_, tsecr)| tsecr);
    if let (true, Some(echo), Some((first, last))) = (t.opts.timestamps_active, echo, t.syn_tsval) {
        if echo != 0 && !between(echo, first, last) {
            mib::count(t, Mib::TsecrRejected, 1);
            return ReqCheck::Ack;
        }
    }
    let in_window = seq == t.rcv_nxt
        || (seq_gt(end_seq, t.rcv_nxt) && seq_lt(seq, win_end))
        || (seq == win_end && seq == end_seq);
    if !in_window {
        return ReqCheck::Ack;
    }
    // RFC 9293 §3.10.7.4, RFC 5961 §3.2.
    if rst && seq != t.rcv_nxt {
        return ReqCheck::Challenge;
    }
    // "Fourth, check the SYN bit". One at the peer's first number is the SYN
    // we have; what follows it is new.
    if flags & (FLAG_SYN | FLAG_RST) == FLAG_SYN && seq != t.irs {
        return ReqCheck::Embryonic;
    }
    ReqCheck::Pass
}

/// `between`: whether sequence number or timestamp `x` lies in `from..=to`.
fn between(x: u32, from: u32, to: u32) -> bool {
    to.wrapping_sub(from) >= x.wrapping_sub(from)
}

/// `tcp_rtx_synack` for a peer that sent its SYN again: it has not seen our
/// SYN-ACK, so it gets another one now, and the timer starts over.
#[inline(never)]
fn answer_repeated_syn(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let tsval = {
        let mut t = arc.lock();
        if oow_rate_limited(&mut t, Mib::AckSkippedSynRecv) {
            return;
        }
        let iss = t.iss;
        recovery::note_retransmit(&mut t, iss, iss.wrapping_add(1), false);
        syn_tsval(&mut t)
    };
    if emit_syn(arc, true, tsval) {
        let mut t = arc.lock();
        mib::count(&t, Mib::SynRetrans, 1);
        // Over a loopback its answer may have been processed already.
        if t.state == TcpState::SynReceived {
            recovery::head_resent(&mut t);
        }
    }
}

/// `embryonic_reset` in `tcp_check_req`: answer the segment with a reset
/// (`tcp_v4_send_reset`) and drop the half-open child it was for.
#[cold]
#[inline(never)]
fn embryonic_reset(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, hdr: &TcpHeader, payload_len: usize) {
    {
        let mut t = arc.lock();
        if t.state != TcpState::SynReceived || !t.in_syn_queue {
            return;
        }
        // From here on no other segment can complete the handshake.
        t.state = TcpState::Closed;
        t.ctl.mib.count(TcpMib::AttemptFails);
        mib::count(&t, Mib::EmbryonicRsts, 1);
    }
    if hdr.flags & FLAG_ACK != 0 {
        answer_rst(arc, hdr.acknowledgement, 0, false);
    } else {
        let end_seq = hdr.sequence.wrapping_add(seg_len(hdr, payload_len));
        answer_rst(arc, 0, end_seq, true);
    }
    abort_tcb(arc, 0, DropCause::PeerReset);
}

/// The head of `tcp_rcv_synsent_state_process`: whether a segment with an ACK
/// answers our SYN. It acknowledges exactly that, since nothing else is
/// outstanding, and echoes a timestamp that one of our SYNs carried, the one of
/// `tsecr` on our clock.
fn answers_our_syn(t: &mut Tcb, hdr: &TcpHeader, tsecr: Option<u32>) -> bool {
    if hdr.acknowledgement != t.iss.wrapping_add(1) {
        // The peer still holds an earlier connection, which our reset ends.
        recovery::hasten_syn(t);
        return false;
    }
    let (_, ts_ok, _) = t.ctl.options();
    if let (true, Some(echo), Some((first, _))) = (ts_ok, tsecr, t.syn_tsval) {
        if echo != 0 && !between(t.opts.tsval(echo), first, t.opts.tsval(tsval_now())) {
            mib::count(t, Mib::PawsActive, 1);
            return false;
        }
    }
    true
}

fn handle_rst(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    payload_len: usize,
    timestamps: Option<(u32, u32)>,
) {
    let mut t = arc.lock();
    if t.is_over() {
        return;
    }
    // A half-open child of a listener takes a reset only from a segment
    // `tcp_check_req` accepts.
    match check_req(&t, hdr, payload_len, timestamps) {
        ReqCheck::Pass => {}
        ReqCheck::Challenge => {
            drop(t);
            send_challenge_ack(arc);
            return;
        }
        _ => return,
    }
    // SYN-SENT (RFC 9293 §3.10.7.3, `tcp_rcv_synsent_state_process`): a
    // reset counts only when it acknowledges our SYN.
    let tsecr = timestamps.map(|(_, tsecr)| t.opts.echoed_clock(tsecr));
    if t.state == TcpState::SynSent
        && (hdr.flags & FLAG_ACK == 0 || !answers_our_syn(&mut t, hdr, tsecr))
    {
        return;
    }
    // Synchronised states and a simultaneous open's SYN-RECEIVED (a listener's
    // child was judged above), RFC 5961 §3.2 as Linux `tcp_validate_incoming`
    // applies it: a reset at exactly RCV.NXT (or RCV.NXT - 1 once the peer's
    // FIN was taken, `tcp_reset_check`) resets; one elsewhere that `tcp_sequence`
    // lets pass gets a challenge ACK; any other is dropped silently.
    // Checking only "in the window" both reset on any in-window guess and,
    // with the receive buffer full (a zero window), refused even the exact
    // RST — a peer's abort never landed while we were not reading.
    if t.state.is_synchronised() || (t.state == TcpState::SynReceived && !t.in_syn_queue) {
        let seg = hdr.sequence;
        // ...or at the right edge of the highest SACK block we hold.
        let max_sack =
            t.sack_book
                .blocks()
                .iter()
                .map(|b| b.right)
                .reduce(|m, r| if seq_gt(r, m) { r } else { m });
        let fits = window::place(&t, hdr, payload_len) == Place::Fits;
        let after_fin = seg == t.rcv_nxt.wrapping_sub(1)
            && matches!(
                t.state,
                TcpState::CloseWait | TcpState::LastAck | TcpState::Closing
            );
        let sacked = t.opts.sack_active && max_sack == Some(seg);
        if !after_fin && !(fits && (seg == t.rcv_nxt || sacked)) {
            drop(t);
            if fits {
                send_challenge_ack(arc);
            }
            return;
        }
    }
    // Linux `tcp_reset` (net/ipv4/tcp_input.c): "the right error as BSD
    // sees it" — SYN-SENT → ECONNREFUSED, CLOSE-WAIT → EPIPE, anything else
    // → ECONNRESET.
    let err = match t.state {
        TcpState::SynSent => errno::ECONNREFUSED,
        TcpState::CloseWait => errno::EPIPE,
        _ => errno::ECONNRESET,
    } as i32;
    if t.in_syn_queue {
        t.ctl.mib.count(TcpMib::AttemptFails);
        mib::count(&t, Mib::EmbryonicRsts, 1);
    }
    drop(t);
    abort_tcb(arc, err, DropCause::PeerReset);
}

fn handle_in_syn_sent(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
    payload: &[u8],
) {
    // RFC 9293 §3.10.7.3, `tcp_rcv_synsent_state_process`: "first check the
    // ACK bit". An acknowledgement of anything but our SYN is reset and leaves
    // the open waiting for its answer.
    if hdr.flags & FLAG_ACK != 0 {
        let tsecr = parsed.timestamps.map(|(_, tsecr)| tsecr);
        let answered = answers_our_syn(&mut arc.lock(), hdr, tsecr);
        if !answered {
            answer_rst(arc, hdr.acknowledgement, 0, false);
            return;
        }
    }
    // Then expect SYN+ACK.
    let is_synack = hdr.flags & (FLAG_SYN | FLAG_ACK) == (FLAG_SYN | FLAG_ACK);
    if !is_synack {
        // Simultaneous open: bare SYN → SYN-RECEIVED.
        if hdr.flags & FLAG_SYN != 0 {
            let mut t = arc.lock();
            // The peer's clock was further on in the connection that this one
            // replaces ([`tw::take_over`]).
            let known = OptionsState {
                timestamps_active: true,
                ..t.opts
            };
            let now = narf_scheduler::narf_time::now_cycles();
            if parsed
                .timestamps
                .is_some_and(|(tsval, _)| known.paws_reject(tsval, now, 0))
            {
                return;
            }
            t.irs = hdr.sequence;
            t.rcv_nxt = hdr.sequence.wrapping_add(1);
            // The handshake advertises the first window at this rcv_nxt.
            t.first_window_advertised();
            // "The window in SYN & SYN/ACK segments is never scaled."
            t.snd_wnd = u32::from(hdr.window);
            take_syn_options(&mut t, parsed);
            t.state = TcpState::SynReceived;
            drop(t);
            // SYN-ACK.
            send_syn(arc, true);
        }
        return;
    }
    {
        let mut t = arc.lock();
        t.snd_una = hdr.acknowledgement;
        t.rto_count = 0;
        t.irs = hdr.sequence;
        t.rcv_nxt = hdr.sequence.wrapping_add(1);
        // The handshake advertises the first window at this rcv_nxt.
        t.first_window_advertised();
        // "The window in SYN & SYN/ACK segments is never scaled."
        t.snd_wnd = u32::from(hdr.window);
        t.snd_wl1 = hdr.sequence;
        t.snd_wl2 = hdr.acknowledgement;
        take_syn_options(&mut t, parsed);
        let una = t.snd_una;
        t.send_buf.unacked_head_seq = una;
        t.state = TcpState::Established;
        // A shutdown(SHUT_WR) recorded in SYN-SENT/SYN-RECEIVED
        // (`SEND_SHUTDOWN`, #4083 item 5) queues its FIN now that
        // the connection exists, instead of being lost.
        if t.send_shutdown && !t.fin_sent {
            do_shutdown(&mut t, Shutdown::Write);
        }
        t.tcp_timer_reduce();
        // An RTT sample from the SYN's queue entry.
        recovery::syn_acked(&mut t, parsed.timestamps.map(|(_, tsecr)| tsecr));
        t.last_progress_cycles = narf_scheduler::narf_time::now_cycles();
        keepalive::connected(&mut t);
        window::opened(&mut t);
        t.tcp_timer_reduce();
    }
    // Final ACK of the handshake.
    if !defer::holds_back_ack(arc) {
        send_ack(arc, 0);
    }
    if arc.lock().fin_sent {
        pump_send(arc);
    }
    let _ = payload; // SYN+ACK shouldn't carry data
                     // `tcp_finish_connect` → `sk_state_change`: wake a connect(2) parked on
                     // this socket (`inet_wait_for_connect`) and pollers waiting for POLLOUT.
    let id = arc.lock().id as u64;
    crate::readiness::notify(id);
}

fn handle_in_syn_received(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
    payload: &[u8],
) {
    // Expecting ACK of our SYN.
    if hdr.flags & FLAG_ACK == 0 {
        return;
    }
    // `tcp_check_req`, `listen_overflow`: with no room in the accept queue the
    // child stays half-open, and the peer's answer to the next SYN-ACK is the
    // retry; with `net.ipv4.tcp_abort_on_overflow` it is reset.
    let half_open_on = {
        let t = arc.lock();
        t.parent_listener.filter(|_| t.in_syn_queue)
    };
    if let Some(listener) = half_open_on.and_then(lookup_tcb) {
        let end_seq = hdr.sequence.wrapping_add(seg_len(hdr, payload.len()));
        if defer::waits_for_data(&listener, arc, end_seq) {
            return;
        }
        if acceptq_overflows(&listener) {
            if arc.lock().ctl.abort_on_overflow.is_on() {
                embryonic_reset(arc, hdr, payload.len());
            } else {
                arc.lock().synack_acked = true;
            }
            return;
        }
        ext_headers::follow_listener(&listener, arc);
    }
    {
        let mut t = arc.lock();
        if t.state != TcpState::SynReceived {
            // Another copy of the ACK, a reset or the timer was first.
            return;
        }
        // Nothing but our SYN is outstanding, so only its exact
        // acknowledgement establishes; anything else is reset
        // (`tcp_rcv_state_process`, TCP_SYN_RECV).
        if hdr.acknowledgement != t.iss.wrapping_add(1) {
            drop(t);
            answer_rst(arc, hdr.acknowledgement, 0, false);
            return;
        }
        t.snd_una = hdr.acknowledgement;
        t.rto_count = 0;
        t.snd_wnd = (hdr.window as u32) << t.opts.peer_wscale;
        t.snd_wl1 = hdr.sequence;
        t.snd_wl2 = hdr.acknowledgement;
        t.send_buf.unacked_head_seq = t.snd_una;
        t.state = TcpState::Established;
        if t.parent_listener.is_some() {
            // `tcp_create_openreq_child`.
            t.ctl.mib.count(TcpMib::PassiveOpens);
        }
        let tsval = parsed.timestamps.map(|(tsval, _)| tsval);
        if let Some(tsval) = tsval.filter(|_| seq_leq(hdr.sequence, t.rcv_nxt)) {
            let now = narf_scheduler::narf_time::now_cycles();
            t.opts.update_ts_recent(tsval, now);
        }
        // A shutdown(SHUT_WR) recorded in SYN-SENT/SYN-RECEIVED
        // (`SEND_SHUTDOWN`, #4083 item 5) queues its FIN now that
        // the connection exists, instead of being lost.
        if t.send_shutdown && !t.fin_sent {
            do_shutdown(&mut t, Shutdown::Write);
        }
        t.tcp_timer_reduce();
        recovery::syn_acked(&mut t, parsed.timestamps.map(|(_, tsecr)| tsecr));
        t.last_progress_cycles = narf_scheduler::narf_time::now_cycles();
        keepalive::connected(&mut t);
        window::opened(&mut t);
        t.tcp_timer_reduce();
    }
    note_urgent(arc, hdr, payload);
    let mut advanced = false;
    if !payload.is_empty() {
        advanced = enqueue_recv(arc, hdr, payload, None);
    }
    if advanced || hdr.flags & FLAG_FIN != 0 {
        peer_fin::receive(arc, hdr, payload.len());
    }
    pump_send(arc);
    delack::check(arc);
    if let Some(listener_id) = add_to_listener_accept_queue(arc) {
        crate::readiness::notify(listener_id as u64);
    }
    // A simultaneous open is an active connect(2) completing here.
    let id = arc.lock().id as u64;
    crate::readiness::notify(id);
}

/// Put a completed passive open on its listener's accept queue and return
/// that listener's TCB id (for the targeted accept-ready wake).
fn add_to_listener_accept_queue(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) -> Option<u32> {
    // Only a passive-open child joins an accept queue. A simultaneous
    // open completing here is an active connect(2) owned by its
    // socket; queueing (or overflow-resetting) it would steal it.
    let (id, parent) = {
        let t = arc.lock();
        (t.id, t.parent_listener?)
    };
    let Some(listen_arc) = lookup_tcb(parent) else {
        // The listener is gone (closed mid-handshake, purge already
        // claimed or about to claim this child): reset and reap it
        // rather than leaving an established orphan with no owner.
        reset_and_remove_child(arc, None);
        return None;
    };
    let mut l = listen_arc.lock();
    if l.state == TcpState::Listen && !l.listen_stopped {
        let mut child = arc.lock_nested(1);
        // The SYN-queue slot is free for the next SYN. The child of a SYN
        // cookie never had one.
        if let Some(young) = child.take_syn_charge() {
            l.uncharge_syn(young);
        }
        drop(child);
        if !l.acceptq_is_full() {
            l.accept_queue.push_back(id);
            return Some(l.id);
        }
        count_acceptq_overflow(&l);
    }
    // The last place was taken after `handle_in_syn_received` looked (or the
    // listener is stopping): reset and reap the child instead of leaving
    // an established TCB with no owner and no reaping timer, and do
    // not notify the listener as if a connection had queued.
    drop(l);
    reset_and_remove_child(arc, None);
    None
}

/// `tcp_urg`: record an URG segment's urgent byte/mark and owe
/// SIGURG when the mark advances (#4124).
fn note_urgent(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, hdr: &TcpHeader, payload: &[u8]) {
    if hdr.flags & FLAG_URG == 0 {
        return;
    }
    // `tcp_check_urg`: the byte before the one that the pointer names, or that one as
    // RFC 1122 has it with `net.ipv4.tcp_stdurg`.
    let before = u32::from(!arc.lock().ctl.stdurg.is_on());
    let urg_seq = hdr
        .sequence
        .wrapping_add(u32::from(hdr.urgent_ptr).saturating_sub(before));
    let idx = urg_seq.wrapping_sub(hdr.sequence) as usize;
    let Some(&byte) = payload.get(idx) else {
        return;
    };
    let mut t = arc.lock();
    let offset = urg_seq.wrapping_sub(t.irs.wrapping_add(1)) as u64;
    let (_how, sig) = t.urgent.on_urgent(offset, byte);
    if sig {
        t.sigurg_pending = true;
    }
}

fn handle_in_established(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
    payload: &[u8],
) {
    handle_ack(arc, hdr, parsed, payload.len());
    note_urgent(arc, hdr, payload);
    comp_sack::before_queueing(arc, hdr, payload.len());
    let mut advanced = false;
    if !payload.is_empty() {
        rxtx_note_rx();
        advanced = enqueue_recv(arc, hdr, payload, parsed.timestamps.map(|(_, tsecr)| tsecr));
    }
    if advanced || hdr.flags & FLAG_FIN != 0 {
        peer_fin::receive(arc, hdr, payload.len());
    }
    // Data first, so that it takes the ACK along.
    pump_send(arc);
    delack::check(arc);
    // Data (or a FIN → EOF) just became visible to the application —
    // wake any task parked in epoll_wait/poll on this socket NOW instead
    // of leaving it to its next wheel deadline. Done after all locks are
    // released; best-effort (no correctness dependency).
    if !payload.is_empty() || hdr.flags & FLAG_FIN != 0 {
        // Key the wake by THIS connection's TCB id so only its owning
        // task wakes (no thundering herd).
        let id = arc.lock().id as u64;
        crate::readiness::notify(id);
    }
}

/// `tcp_done`: the connection goes on without its socket ([`super::tw`]), which
/// is TCP_CLOSE from now on.
///
/// The send side is fully acknowledged (our FIN was), so its buffer, retransmit
/// queue and SACK state are dead weight, and connection churn in the style of
/// HTTP/1.1 would hold tens of megabytes of kernel heap with their grown
/// capacity until the applications close their sockets. Received bytes the
/// application has not read yet stay until it reads them or closes the socket.
pub(super) fn over_for_socket(t: &mut Tcb) {
    t.state = TcpState::TimeWait;
    t.fin_wait2_deadline_cycles = 0;
    let limit = t.send_buf.limit;
    t.send_buf = SendBuf::new(limit, t.snd_nxt);
    t.retx_queue = TcbQueue::new();
    t.loss.packets_out = 0;
    t.flightsize = 0;
    t.retx_deadline_cycles = 0;
    t.persist_deadline_cycles = 0;
    t.scoreboard = SenderScoreboard::new();
    t.sack_book = SackBook::new();
    if !t.recv_buf.has_data() {
        t.recv_buf = RecvBuf::new(t.recv_buf.limit);
    }
    super::mem::settle(t);
    t.mem_wait_deadline_cycles = 0;
    t.delayed_ack_deadline_cycles = 0;
    t.keepalive_deadline_cycles = 0;
    t.orphan_mark = None;
    t.egress = None;
    t.tx_bind = None;
}

fn handle_in_fin_wait1(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
    payload: &[u8],
) {
    handle_ack(arc, hdr, parsed, payload.len());
    // Check whether peer's ACK covered our FIN.
    let acked = our_fin_acked(&arc.lock());
    if acked && fin_wait::fin_acked(arc, hdr, payload.len()) {
        return;
    }
    receive_after_our_fin(arc, hdr, parsed, payload);
}

/// Whether the peer has acknowledged our FIN.
fn our_fin_acked(t: &Tcb) -> bool {
    t.fin_sent && seq_geq(t.snd_una, t.fin_seq.wrapping_add(1))
}

/// What a segment brings in FIN-WAIT-1 and FIN-WAIT-2 besides its ACK.
fn receive_after_our_fin(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
    payload: &[u8],
) {
    if fin_wait::refuses_data(arc, hdr, payload.len()) {
        return;
    }
    note_urgent(arc, hdr, payload);
    comp_sack::before_queueing(arc, hdr, payload.len());
    let mut advanced = false;
    if !payload.is_empty() {
        advanced = enqueue_recv(arc, hdr, payload, parsed.timestamps.map(|(_, tsecr)| tsecr));
    }
    if (advanced || hdr.flags & FLAG_FIN != 0)
        && peer_fin::receive(arc, hdr, payload.len())
        && fin_wait::fin_received(arc)
    {
        return;
    }
    // Data queued before close() is still draining as ACKs open the window.
    pump_send(arc);
    delack::check(arc);
    notify_rx(arc, hdr, payload);
}

/// Wake the socket's reader when a segment brought data or a FIN (EOF).
///
/// A half-closed connection (we sent our FIN: FIN-WAIT-1 / FIN-WAIT-2) still
/// receives — the request/response shape where the client shuts down its
/// write side and then reads the answer. Only ESTABLISHED used to wake, so a
/// reader parked in FIN-WAIT never learned of new data or of the peer's FIN
/// and slept forever with a full receive queue.
fn notify_rx(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, hdr: &TcpHeader, payload: &[u8]) {
    if !payload.is_empty() || hdr.flags & FLAG_FIN != 0 {
        let id = arc.lock().id as u64;
        crate::readiness::notify(id);
    }
}

fn handle_in_fin_wait2(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
    payload: &[u8],
) {
    handle_ack(arc, hdr, parsed, payload.len());
    receive_after_our_fin(arc, hdr, parsed, payload);
}

fn handle_in_close_wait(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
    payload_len: usize,
) {
    handle_ack(arc, hdr, parsed, payload_len);
    if fin_wait::refuses_data(arc, hdr, payload_len) {
        return;
    }
    seen_before_the_fin(arc, hdr, payload_len);
    pump_send(arc);
    delack::check(arc);
}

fn handle_in_closing(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
    payload_len: usize,
) {
    handle_ack(arc, hdr, parsed, payload_len);
    if our_fin_acked(&arc.lock()) {
        tw::enter(arc, TcpState::TimeWait, 0);
        return;
    }
    if fin_wait::refuses_data(arc, hdr, payload_len) {
        return;
    }
    seen_before_the_fin(arc, hdr, payload_len);
    // Data queued before close() is still draining (`tcp_data_snd_check`
    // at the end of `tcp_rcv_state_process`).
    pump_send(arc);
    delack::check(arc);
}

fn handle_in_last_ack(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
    payload_len: usize,
) {
    handle_ack(arc, hdr, parsed, payload_len);
    if our_fin_acked(&arc.lock()) {
        // What an application that only shut down its side has not read yet
        // stays.
        metrics::update(&arc.lock());
        abort_tcb(arc, 0, DropCause::Graceful);
        return;
    }
    if fin_wait::refuses_data(arc, hdr, payload_len) {
        return;
    }
    seen_before_the_fin(arc, hdr, payload_len);
    // Data queued before close() is still draining.
    pump_send(arc);
    delack::check(arc);
}

// ── ACK + retransmit queue cleanup ──────────────────────────────────

fn handle_ack(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    parsed: &ParsedOptions,
    payload_len: usize,
) {
    if hdr.flags & FLAG_ACK == 0 {
        return;
    }
    let ack = hdr.acknowledgement;
    let mut t = arc.lock();
    let id = t.id;
    let prior_una = t.snd_una;
    let writable_before = t.user_can_write();
    // Linux SOCK_NOSPACE: the writer has filled the send buffer.
    let sndbuf_full = t.send_buf.len() >= t.send_buf.limit;
    // RFC 5681 §2 "DUPLICATE ACKNOWLEDGMENT": only a segment that carries no
    // data, no SYN/FIN, and leaves the advertised window unchanged counts.
    // Without the payload / window conditions, reverse-direction data (which
    // piggy-backs an unchanged ACK) and pure window updates were counted as
    // duplicates and triggered spurious fast retransmits on full-duplex
    // connections.
    let dup_candidate = payload_len == 0
        && hdr.flags & (FLAG_SYN | FLAG_FIN) == 0
        && (hdr.window as u32) << t.opts.peer_wscale == t.snd_wnd;
    // Linux validates the ACK before its `tcp_may_update_window` decision.
    // Preserve that ordering: an out-of-range ACK must not gain authority
    // over SND.WND simply because it carries a fresh segment sequence.
    let ack_in_range = seq_geq(ack, t.snd_una) && seq_leq(ack, t.snd_nxt);
    // `tcp_ack`: any acceptable ACK — the bare one answering a keepalive
    // probe included — clears `icsk_probes_out` and stamps `rcv_tstamp`, the
    // idle clock `tcp_keepalive_timer` measures. Counting only ACKs that
    // advanced SND.UNA killed every idle connection after `keepcnt` probes
    // however promptly the peer answered them.
    if ack_in_range {
        // "We passed data and got it acked, remove any soft error log. Something
        // worked..."
        t.sk_err_soft = 0;
        t.loss.probes_out = 0;
        t.last_progress_cycles = narf_scheduler::narf_time::now_cycles();
        t.tcp_timer_reduce();
    }
    // Window update.  Follow Linux `tcp_may_update_window`: a newly
    // cumulative ACK is authoritative even if reverse-direction data made
    // SEG.SEQ older than SND.WL1; with the same SEG.SEQ, only a larger window
    // (or a zero-window advertisement) may replace the current one.  The
    // older RFC 793 WL1/WL2 comparison used here rejected the former and
    // accepted a stale shrinking window, either of which can strand a
    // full-duplex sender behind an obsolete window.
    let new_wnd = (hdr.window as u32) << t.opts.peer_wscale;
    if ack_in_range
        && may_update_send_window(t.snd_una, t.snd_wl1, ack, hdr.sequence, t.snd_wnd, new_wnd)
    {
        t.snd_wnd = new_wnd;
        t.snd_wl1 = hdr.sequence;
        t.snd_wl2 = ack;
    }
    let idle = t.retx_queue.is_empty();
    let now = narf_scheduler::narf_time::now_cycles();
    let now_ns = narf_scheduler::narf_time::monotonic_ns();
    let mut flags = AckFlags {
        advanced: ack_in_range && ack != prior_una,
        not_dup: !dup_candidate || (ack_in_range && ack != prior_una),
        tsecr: parsed
            .timestamps
            .map(|(_, tsecr)| tsecr)
            .filter(|&tsecr| t.opts.timestamps_active && tsecr != 0),
        ..AckFlags::default()
    };
    let mss = send_mss(&t);
    let (prior_delivered, prior_lost) = (t.loss.delivered, t.loss.lost);
    let prior_fack = recovery::highest_sack_seq(&t);
    // `tcp_sacktag_write_queue`, before the cumulative part: what was
    // already SACKed is not delivered again when SND.UNA passes it.
    let mut delivered = Delivered::default();
    let blocks: Vec<SackBlock> = match t.opts.sack_active {
        true => parsed.sack_iter().collect(),
        false => Vec::new(),
    };
    let dsack = recovery::check_dsack(&mut t, &blocks, ack, &mut flags);
    if let Some((block, segs)) = dsack.filter(|&(_, segs)| segs != 0) {
        recovery::note_dsack(&mut t, block, segs, prior_una);
    }
    // An ACK older than SND.UNA is good for its SACK blocks
    // (`tcp_ack`'s `old_ack`).
    let old_ack = seq_lt(ack, prior_una);
    if ack_in_range || old_ack {
        // `tcp_is_sackblock_valid`: past SND.UNA and no further than what
        // was sent.
        let (una, high) = (if old_ack { prior_una } else { ack }, t.snd_nxt);
        let fresh: Vec<SackBlock> = blocks[usize::from(dsack.is_some())..]
            .iter()
            .copied()
            .filter(|b| seq_lt(una, b.left) && seq_lt(b.left, b.right) && seq_leq(b.right, high))
            .collect();
        recovery::sacktag(&mut t, &fresh, now, &mut flags, &mut delivered);
    }
    // Cumulative ACK math.
    let mut acked_tstamps = Default::default();
    if flags.advanced {
        t.snd_una = ack;
        t.bytes_acked = t
            .bytes_acked
            .saturating_add(u64::from(ack.wrapping_sub(prior_una)));
        // `icsk_clean_acked` (`tls_tcp_clean_acked`).
        if let Some(tls) = t.tls_tx.as_ref() {
            tls.clean_acked(ack);
        }
        // `tcp_clean_rtx_queue` → `tcp_ack_tstamp`.
        if t.tstamp.is_some() {
            acked_tstamps = super::tstamp::ack_tstamps(&mut t, prior_una, ack);
        }
        // Release ack'd bytes from send buffer + cong control.
        t.send_buf.ack(ack);
        super::mem::settle(&mut t);
        super::delivery::made_room(&mut t);
        t.mem_wait_deadline_cycles = 0;
        t.cong.cycles_per_ms = narf_scheduler::narf_time::ns_to_cycles(1_000_000).max(1);
        let was = (prior_una, prior_fack);
        let released = recovery::clean_rtx_queue(&mut t, now, was, &mut flags, &mut delivered);
        mtu_probe::acknowledged(&mut t);
        t.flightsize = t.flightsize.saturating_sub(released);
        t.rto_count = 0;
        t.last_progress_cycles = now;
        t.tcp_timer_reduce();
    }
    if ack_in_range && idle {
        recovery::ack_probe(&mut t);
    }
    // `tcp_ack_update_rtt`: Karn's rule for an ACK of resent data, then a
    // SACKed segment's time, then the echoed timestamp.
    let head_since = t
        .retx_queue
        .front()
        .map(|head| narf_scheduler::narf_time::cycles_to_ns(now.wrapping_sub(head.sent_at_cycles)));
    let sample_rtt_ns = delivered
        .rtt_ns
        .filter(|_| !delivered.retrans_acked)
        .or(delivered.sack_rtt_ns)
        .or_else(|| recovery::tsecr_rtt_ns(&t, flags.tsecr).filter(|_| flags.advanced))
        .filter(|&rtt| rtt > 0);
    if let Some(rtt) = sample_rtt_ns.filter(|_| ack_in_range) {
        let high = t.snd_nxt;
        let acked = ack.wrapping_sub(prior_una);
        let delayed = delivered.may_be_delayed(acked, mss, t.loss.delivered);
        rate::measured(&mut t, rtt, delayed);
        t.rtt.sample_acked(rtt, ack, high);
        rate::pkts_acked(&mut t, delivered.last_rtt_ns(now).unwrap_or(rtt), now);
    }
    flags.dupack = dup_candidate
        && ack_in_range
        && ack == prior_una
        && !flags.dsack
        && !t.retx_queue.is_empty();
    // "Do not re-arm RTO if the sack RTT is measured from data sent after
    // when the head was last (re)transmitted. Otherwise the timeout may
    // continue to extend in loss recovery."
    flags.set_timer = flags.advanced
        || delivered
            .sack_age_ns
            .is_some_and(|age| head_since.is_some_and(|since| age > since));
    let mut rexmit = Rexmit::None;
    if ack_in_range {
        recovery::update_reo_wnd(&mut t, &delivered);
        recovery::process_tlp_ack(&mut t, ack, &flags);
    }
    // `tcp_ack_is_dubious`, or an old ACK with SACK blocks.
    let dubious =
        !flags.not_dup || flags.data_sacked || flags.dsack || t.loss.ca_state != CaState::Open;
    if (ack_in_range && dubious) || (old_ack && !blocks.is_empty()) {
        rexmit = recovery::fastretrans_alert(&mut t, &mut flags, prior_una);
    }
    // `FLAG_FORWARD_PROGRESS`, or an ACK that says again what is known: the way works.
    if ack_in_range && !idle && (flags.advanced || flags.data_sacked || !flags.not_dup) {
        t.neigh.confirm();
    }
    super::delivery::acked(&mut t, delivered.newest_mark(), prior_delivered, now);
    if t.loss.ca_state != CaState::Loss {
        super::traffic::recovered(&mut t);
    }
    // "If needed, reset TLP/RTO timer when RACK doesn't set."
    if flags.set_timer && ack_in_range {
        recovery::set_xmit_timer(&mut t);
    }
    // `tcp_newly_delivered`; without SACK the duplicate ACKs count.
    let acked = t.loss.delivered.wrapping_sub(prior_delivered);
    // `tcp_may_raise_cwnd`: "If reordering is high then always grow cwnd whenever data is
    // delivered regardless of its ordering."
    let reorders = t.rack.reordering > t.ctl.reordering.unsigned();
    let may_raise = flags.advanced || (ack_in_range && reorders && flags.data_sacked);
    // `tcp_cong_control`.
    if ack_in_range && !t.cc.has_cong_control() && recovery::in_cwnd_reduction(&t) {
        let lost = t.loss.lost != prior_lost;
        recovery::cwnd_reduction(&mut t, acked, lost, flags.advanced);
    } else if may_raise {
        let sample = AckSample {
            acked,
            rtt_ns: sample_rtt_ns,
            inflight: recovery::in_flight(&t),
            now_ns,
            now_cycles: now,
        };
        let tcb: &mut Tcb = &mut t;
        if tcb.cc.has_cong_control() || rate::is_limited(tcb) {
            tcb.cc.on_ack_sample(&mut tcb.cong, sample);
            tcb.cong.clamp();
        }
    }
    // `tcp_check_space` → `tcp_new_space`: a writer that ran out of
    // buffer gets room for twice the congestion window
    // (`tcp_sndbuf_expand`), unless it pinned SO_SNDBUF or the window is
    // still full (`tcp_should_expand_sndbuf`; Linux tests that after
    // the ACK released new data, here it is before `pump_send`). A fixed
    // 256 KiB buffer otherwise bounds the flight, and so the rate, at
    // 256 KiB per RTT.
    if flags.advanced
        && sndbuf_full
        && !t.sndbuf_locked
        && super::mem::may_expand_sndbuf(&t)
        && recovery::in_flight(&t) < t.cong.cwnd
    {
        let mss = send_mss(&t);
        let cwnd = t.cong.cwnd.saturating_mul(mss);
        if let Some(limit) = super::autotune::sndbuf_for(cwnd, mss, t.send_buf.limit, &t.ctl) {
            t.send_buf.limit = limit;
        }
    }
    let writable_after = t.user_can_write();
    drop(t);
    super::tstamp::report_acked(acked_tstamps);
    if !writable_before && writable_after {
        crate::readiness::notify(id as u64);
    }
    // `tcp_xmit_recovery`.
    match rexmit {
        Rexmit::None => {}
        Rexmit::Lost => {
            retransmit_lost(arc);
            pump_send(arc);
        }
        Rexmit::New => {
            arc.lock().loss.nagle_off = true;
            pump_send(arc);
            let failed = {
                let mut t = arc.lock();
                t.loss.nagle_off = false;
                // Nothing went out: "fall back to the conventional recovery".
                let failed = !seq_gt(t.snd_nxt, t.loss.high_seq);
                if failed {
                    t.loss.frto = false;
                }
                failed
            };
            if failed {
                retransmit_lost(arc);
            }
        }
    }
}

/// Linux `tcp_may_update_window`, expressed over NARF's TCB state.
///
/// `ack_seq` is the incoming segment's sequence number and `new_wnd` is its
/// already-window-scale-adjusted advertised window.  Keeping this separate
/// from packet handling makes the RFC 9293 / Linux ordering rule testable at
/// the exact boundary that matters for bidirectional streams.
#[inline]
pub(crate) fn may_update_send_window(
    snd_una: u32,
    snd_wl1: u32,
    ack: u32,
    ack_seq: u32,
    snd_wnd: u32,
    new_wnd: u32,
) -> bool {
    seq_lt(snd_una, ack)
        || seq_lt(snd_wl1, ack_seq)
        || (snd_wl1 == ack_seq && (new_wnd > snd_wnd || new_wnd == 0))
}

/// `tcp_xmit_retransmit_queue`: resend what is lost, oldest first, as far as
/// the congestion window allows. The next ACK goes on where it stops.
pub(super) fn retransmit_lost(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    for _ in 0..MAX_OUTSTANDING {
        if !resend_segment(arc, None) {
            return;
        }
    }
}

/// Resend one MSS: from `tail` on as a tail loss probe, or without that the
/// oldest lost segment the congestion window has room for. Whether there was
/// one and the device took it.
fn resend_segment(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, tail: Option<u32>) -> bool {
    let probe = tail.is_some();
    let (seq, end, payload, fin, window, ack, opt_bytes, counter) = {
        let mut t = arc.lock();
        // Chosen and marked without letting go of the lock, or two CPUs that
        // process ACKs send the same segment.
        let Some(seq) = tail.or_else(|| recovery::next_resend(&t)) else {
            return false;
        };
        let counter = match t.loss.ca_state {
            CaState::Loss => super::mib::Mib::SlowStartRetrans,
            _ => super::mib::Mib::FastRetrans,
        };
        if !probe && recovery::resend_is_early(&mut t, seq) {
            return false;
        }
        let (seq, payload, fin) = retransmit_at(&t, seq);
        if payload.is_empty() && fin == 0 {
            return false;
        }
        // Recorded before it is sent: the ACK may be processed before the
        // connection is locked again.
        let end = seq
            .wrapping_add(payload.len() as u32)
            .wrapping_add(u32::from(fin != 0));
        recovery::note_retransmit(&mut t, seq, end, probe);
        if probe {
            recovery::loss_probe_starts(&mut t, true);
        } else if seq == t.snd_una {
            recovery::head_resent(&mut t);
        }
        let blocks = t.sack_book.take_blocks();
        let opts = encode_data_options(&t.opts, tsval_now(), &blocks);
        let window = window::select(&mut t);
        delack::sent(&mut t);
        if !payload.is_empty() {
            delack::data_sent(&mut t);
        }
        (seq, end, payload, fin, window, t.rcv_nxt, opts, counter)
    };
    let iface = way_out(arc);
    let sent = iface.is_some_and(|iface| {
        let frame = build_tcb_frame(
            &iface,
            arc,
            iface.mac,
            seq,
            ack,
            FLAG_ACK | FLAG_PSH | fin,
            window,
            opt_bytes,
            &payload,
            iface.offloads.tx_checksum,
            0,
        );
        let meta = offload_meta(&iface, None, false);
        emit_tcb_frame_on(arc, &iface, frame, meta, None, Sending::Again).is_ok()
    });
    if !sent {
        recovery::retransmit_refused(&mut arc.lock(), seq, end, probe);
    } else if !probe {
        super::mib::count(&arc.lock(), counter, 1);
    }
    sent
}

/// `tcp_dsack_set`: `block` arrived twice, and the next segment we send says
/// so (RFC 2883).
pub(super) fn dsack_set(t: &mut Tcb, block: SackBlock) {
    let on = t.ctl.dsack.is_on();
    if !on || !t.opts.sack_active {
        return;
    }
    let counter = match seq_lt(block.left, t.rcv_nxt) {
        true => super::mib::Mib::DsackOldSent,
        false => super::mib::Mib::DsackOfoSent,
    };
    super::mib::count(t, counter, 1);
    t.sack_book.set_dsack(Some(block));
}

/// A segment `[seq, end)` starts below RCV.NXT and is not queued: our ACK for
/// it was lost, or the peer resent it for nothing (`tcp_send_dupack`). The ACK
/// of a half-open child carries no D-SACK (`tcp_v4_send_ack`).
///
/// With `may_repath` it may show that our ACKs do not arrive. Whether they take another way
/// from now on, for which the caller looks the route up ([`dst_reset`]).
fn old_data_seen(t: &mut Tcb, seq: u32, end: u32, may_repath: bool) -> bool {
    if t.state == TcpState::SynReceived && t.in_syn_queue {
        return false;
    }
    let mut repath = false;
    if seq_lt(seq, end) && seq_lt(seq, t.rcv_nxt) {
        mib::count(t, Mib::DelayedAckLost, 1);
        delack::enter_quickack_mode(t);
        repath = may_repath && txhash::came_again(t);
        let right = if seq_lt(t.rcv_nxt, end) {
            t.rcv_nxt
        } else {
            end
        };
        dsack_set(t, SackBlock { left: seq, right });
    }
    repath
}

/// Queue an arrived payload. Returns `true` if it advanced `rcv_nxt`
/// (in-order new data); `false` for out-of-order or duplicate data.
fn enqueue_recv(
    arc: &TcbArc<IrqSafeSpinLock<Tcb>>,
    hdr: &TcpHeader,
    payload: &[u8],
    tsecr: Option<u32>,
) -> bool {
    let seq = hdr.sequence;
    let mut t = arc.lock();
    if let Some(tsecr) = tsecr.filter(|_| t.opts.timestamps_active) {
        rcv_rtt_measure_ts(&mut t, tsecr, payload.len());
    }
    let len = payload.len() as u32;
    let end = seq.wrapping_add(len);
    if !window::admits(&mut t, seq, end)
        || !super::mem::may_queue_segment(&mut t, seq, payload.len())
    {
        // A D-SACK is about the latest segment. What of this one was here
        // already is named all the same.
        t.sack_book.set_dsack(None);
        if let Some(block) = window::known_part(&t, seq) {
            dsack_set(&mut t, block);
        }
        return false;
    }
    let before = t.rcv_nxt;
    // `TCP_SKB_CB(skb)->has_rxtstamp`: `skb->tstamp` / `skb_hwtstamps`.
    super::tstamp::note_rx(&mut t, seq, payload.len());
    // `tp->rx_opt.dsack = 0`: a D-SACK is about the latest segment.
    t.sack_book.set_dsack(None);
    let gap = t.recv_buf.ooo_span() != 0;
    let queued = t.recv_buf.queue(seq, payload, before);
    let new_rcv = queued.rcv_nxt;
    super::mem::settle(&mut t);
    if queued.sack.is_some() {
        super::traffic::out_of_order(&mut t);
        mib::count(&t, Mib::OfoQueue, 1);
    }
    if queued.ofo_merged != 0 {
        mib::count(&t, Mib::OfoMerge, queued.ofo_merged);
    }
    if new_rcv != before {
        // "RFC5681. 4.2. SHOULD send immediate ACK, when gap in queue is
        // filled", in part too (`__tcp_ack_snd_check`), and one that says that
        // there is no memory left.
        t.ack_now |= gap;
        // Contiguous bytes advanced — clear SACK ranges fully
        // covered.
        t.sack_book.prune_to(new_rcv);
        // `tcp_event_data_recv` → `tcp_rcv_rtt_measure`: one advertised
        // window of in-sequence data takes at least a round trip to arrive.
        let wnd = t.rcv_wnd;
        t.rcv_space.measure_window(new_rcv, wnd, mstamp_us());
        delack::data_received(&mut t, hdr, len);
        t.txhash.keep_label();
        if len >= 128 {
            window::grow(&mut t, len);
        }
    } else if let Some((left, right)) = queued.sack {
        // Out-of-order segment: report what is held of it.
        delack::schedule(&mut t);
        t.txhash.keep_label();
        t.sack_book.add_range(left, right);
        window::grow(&mut t, len);
    } else if seq_lt(before, end) {
        // There was no memory to hold any of it: the ACK tells the peer that it is
        // still missing.
        t.ack_now = true;
        delack::schedule(&mut t);
    }
    t.rcv_nxt = new_rcv;
    let mut repath = false;
    if !seq_lt(before, end) {
        repath = old_data_seen(&mut t, seq, end, true);
        delack::schedule(&mut t);
    } else if let Some((left, right)) = queued.dup {
        dsack_set(&mut t, SackBlock { left, right });
    }
    drop(t);
    if repath {
        let _ = dst_reset(arc);
    }
    new_rcv != before
}

/// `tcp_data_queue` past the peer's FIN (CLOSE-WAIT, CLOSING, LAST-ACK): only what
/// came before can come again, the FIN too. The peer never got our ACK of it.
fn seen_before_the_fin(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, hdr: &TcpHeader, payload_len: usize) {
    let mut t = arc.lock();
    let (seq, len) = (hdr.sequence, seg_len(hdr, payload_len));
    if len != 0 && seq_lt(seq, t.rcv_nxt) {
        let repath = old_data_seen(&mut t, seq, seq.wrapping_add(len), true);
        delack::schedule(&mut t);
        drop(t);
        if repath {
            let _ = dst_reset(arc);
        }
    }
}

// ── Test-only injection hook ────────────────────────────────────────

/// Test-only: inject a synthesized inbound TCP segment as if it
/// came off the wire. Bypasses the iface drain and IP parse so
/// FSM tests can run without driver scaffolding.
#[doc(hidden)]
pub fn __inject_segment(src: [u8; 4], dst: [u8; 4], segment: &[u8]) {
    handle_segment(src, dst, segment);
}

/// Test-only: create a TCB pre-installed in a given state so a
/// per-feature smoke (e.g. RTO) can skip the 3WHS.
#[doc(hidden)]
pub fn __install_test_tcb(
    local_addr: [u8; 4],
    local_port: u16,
    remote_addr: [u8; 4],
    remote_port: u16,
    state: TcpState,
) -> u32 {
    __install_test_tcb_in(0, local_addr, local_port, remote_addr, remote_port, state)
}

#[doc(hidden)]
pub fn __install_test_tcb_in(
    net_ns_id: u64,
    local_addr: [u8; 4],
    local_port: u16,
    remote_addr: [u8; 4],
    remote_port: u16,
    state: TcpState,
) -> u32 {
    let id = fresh_tcb_id();
    let iss = 0x10000;
    let mut tcb = Tcb::boxed(net_ns_id, || {
        let mac = [0x52, 0x54, 0, 0, 0, 1];
        Tcb::new_active(
            id,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            mac,
            iss,
        )
    });
    tcb.state = state;
    tcb.snd_una = iss;
    tcb.snd_nxt = iss;
    tcb.rcv_nxt = 0x20000;
    tcb.rcv_adv = tcb.rcv_nxt.wrapping_add(tcb.rcv_wnd);
    if !matches!(state, TcpState::SynSent | TcpState::Listen) {
        // Its handshake has agreed on no option.
        tcb.opts.our_wscale = 0;
    }
    tcb.snd_wnd = 65535;
    tcb.send_buf.unacked_head_seq = iss;
    let (id, _arc) = install_tcb(tcb);
    id
}

/// Test-only: have TCB `id` send its peer a bare RST at its `snd_nxt` — the
/// exact reset `tcp_validate_incoming` accepts on the far side.
#[doc(hidden)]
pub fn __send_rst_for_test(id: u32) -> Option<()> {
    let arc = lookup_tcb(id)?;
    let seq = arc.lock().snd_nxt;
    send_rst(&arc, seq, 0, false);
    Some(())
}

/// What kTLS reads of a connection when it offloads a direction
/// (`tls_set_device_offload{,_rx}`, `tls_device_rx_resync_new_rec`).
#[derive(Clone, Debug)]
pub struct TlsSockInfo {
    /// Network namespace.
    pub net_ns_id: u64,
    /// `tp->write_seq`: sequence number of the next byte written.
    pub write_seq: u32,
    /// `tp->copied_seq`: sequence number of the next byte read.
    pub copied_seq: u32,
    /// `tcp_inq`: bytes readable now.
    pub inq: u32,
    /// The device the connection's segments leave through
    /// (`get_netdev_for_sock`); `None` without a route.
    pub egress: Option<iface::NetIfaceSnapshot>,
    /// The 4-tuple.
    pub flow: crate::ktls::device::TlsFlow,
}

/// [`TlsSockInfo`] of connection `id`.
pub fn tls_sock_info(id: u32) -> Option<TlsSockInfo> {
    let arc = lookup_tcb(id)?;
    let t = arc.lock();
    let egress = match &t.egress {
        Some(e) => Some(e.dev.clone()),
        None => iface_for_tcb(&t),
    };
    let inq = t.recv_buf.in_order_len() as u32;
    let mut flow = crate::ktls::device::TlsFlow {
        ipv6: t.is_ipv6,
        sport: t.local_port,
        dport: t.remote_port,
        ..Default::default()
    };
    if t.is_ipv6 {
        flow.saddr = t.local_addr6;
        flow.daddr = t.remote_addr6;
    } else {
        flow.saddr[..4].copy_from_slice(&t.local_addr);
        flow.daddr[..4].copy_from_slice(&t.remote_addr);
    }
    Some(TlsSockInfo {
        net_ns_id: t.net_ns_id,
        write_seq: t
            .send_buf
            .unacked_head_seq
            .wrapping_add(t.send_buf.len() as u32),
        copied_seq: t.rcv_nxt.wrapping_sub(inq),
        inq,
        egress,
        flow,
    })
}

/// Install (or with `None` remove) connection `id`'s kTLS transmit
/// offload hook (`sk_validate_xmit_skb` + `icsk_clean_acked`). Returns
/// `false` for an unknown connection.
pub fn set_tls_tx(id: u32, ctx: Option<Arc<crate::ktls::device::TlsDevCtx>>) -> bool {
    let Some(arc) = lookup_tcb(id) else {
        return false;
    };
    // Dropped outside the connection lock: the context's last reference
    // may go with it.
    let old = core::mem::replace(&mut arc.lock().tls_tx, ctx);
    drop(old);
    true
}

/// Test-only: borrow the TCB lock for assertion.
#[doc(hidden)]
pub fn __with_tcb<R>(id: u32, f: impl FnOnce(&Tcb) -> R) -> Option<R> {
    let arc = lookup_tcb(id)?;
    let t = arc.lock();
    Some(f(&t))
}

#[doc(hidden)]
pub fn __with_tcb_mut<R>(id: u32, f: impl FnOnce(&mut Tcb) -> R) -> Option<R> {
    let arc = lookup_tcb(id)?;
    let mut t = arc.lock();
    Some(f(&mut t))
}

/// Test-only: build `t`'s next segment for `dev` as every sender does
/// (`build_tcb_frame`) and report the transmit queue whose zero-copy pool
/// the frame was built in, with the frame's bytes. `None` when no pool
/// buffer was available and the frame was built in a `Vec`. The pool
/// buffer goes straight back to the pool it came from.
#[doc(hidden)]
pub fn __tcb_frame_pool_queue_for_test(
    dev: &iface::NetIfaceSnapshot,
    t: &Tcb,
) -> Option<(u16, Vec<u8>)> {
    let mut frame = build_unstamped_frame(
        dev,
        &FrameEnds::of(t, false),
        dev.mac,
        t.snd_nxt,
        t.rcv_nxt,
        FLAG_ACK,
        0,
        Vec::new(),
        &[],
        false,
        0,
    );
    ip_fields::stamp(t, FLAG_ACK, false, frame.bytes_mut());
    match frame {
        TxFrame::Dma(f) => {
            let bytes = f.payload().to_vec();
            let (buf, _offset, _len, queue) = f.into_parts_with_offset_and_queue();
            iface::tx_release_on(&dev.name, queue, buf);
            Some((queue, bytes))
        }
        TxFrame::Owned(_) => None,
    }
}

// ── Public timer-sweep + ICMP-error glue ────────────────────────────

/// Interval-stamp (monotonic cycles) of the last `tick_all` scan, CAS-gated so
/// exactly one CPU runs the O(all-TCBs) scan per interval.
static LAST_TICK_ALL_CYCLES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Run every live TCB's timer handler now, whatever its deadlines. The
/// timers themselves run from each connection's wheel timer ([`TcpTimer`]);
/// this sweep is for tests and benchmarks that drive TCP time by hand.
pub fn tick_all() {
    // `sleep_pumps::run()` calls this on EVERY executor idle round on EVERY
    // CPU, so ungated all CPUs concurrently scan and lock every TCB — 16×
    // redundant work plus cross-CPU lock contention on each connection.
    // Profiled (after the fire_due wheel-lock fix) as the top busy cost at 256
    // connections. TCP timers are coarse (RTO / delayed-ACK ~200 ms; persist /
    // keepalive / TIME-WAIT coarser), so a ~1 ms scan cadence is ample. CAS the
    // interval stamp so exactly ONE CPU runs the scan per window; the rest of
    // the CPUs (and the sub-interval re-entries) return immediately.
    let now = narf_scheduler::narf_time::now_cycles();
    let interval = narf_scheduler::narf_time::ns_to_cycles(1_000_000); // 1 ms
    let last = LAST_TICK_ALL_CYCLES.load(Ordering::Relaxed);
    if now.wrapping_sub(last) < interval
        || LAST_TICK_ALL_CYCLES
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    // Count first, reserve outside the shard locks, then fill:
    // extending a growing vec under a shard lock allocates there,
    // on a pump path every CPU runs. A table that grows between
    // the count and the fill re-reserves unlocked per shard, so
    // the fill itself never grows the vec under a lock.
    let counted: usize = TCB_TABLE
        .iter()
        .map(|shard| shard.lock().as_ref().map_or(0, |m| m.len()))
        .sum();
    let mut ids: Vec<u32> = Vec::with_capacity(counted);
    for shard in TCB_TABLE.iter() {
        loop {
            let guard = shard.lock();
            let Some(m) = guard.as_ref() else { break };
            if ids.len() + m.len() > ids.capacity() {
                let want = ids.len() + m.len();
                drop(guard);
                ids.reserve(want - ids.len());
                continue;
            }
            assert!(ids.len() + m.len() <= ids.capacity());
            ids.extend(m.keys().copied());
            break;
        }
    }
    for id in ids {
        if let Some(arc) = lookup_tcb(id) {
            tick_retransmit(&arc);
        }
    }
}

/// ICMP message types TCP reacts to (include/uapi/linux/icmp.h).
const ICMP_DEST_UNREACH: u8 = 3;
const ICMP_SOURCE_QUENCH: u8 = 4;
const ICMP_REDIRECT: u8 = 5;
const ICMP_TIME_EXCEEDED: u8 = 11;
const ICMP_PARAMETERPROB: u8 = 12;
/// Destination-unreachable code: fragmentation needed and DF set.
const ICMP_FRAG_NEEDED: u8 = 4;
/// Highest destination-unreachable code (`NR_ICMP_UNREACH`).
const NR_ICMP_UNREACH: u8 = 15;

/// Linux `icmp_err_convert[code].errno` (net/ipv4/icmp.c), indexed by the
/// destination-unreachable code 0..=NR_ICMP_UNREACH. Shared with
/// `udp_sock::icmp_err_convert`.
pub const ICMP_UNREACH_ERRNO: [i64; 16] = [
    errno::ENETUNREACH,  // ICMP_NET_UNREACH
    errno::EHOSTUNREACH, // ICMP_HOST_UNREACH
    errno::ENOPROTOOPT,  // ICMP_PROT_UNREACH
    errno::ECONNREFUSED, // ICMP_PORT_UNREACH
    errno::EMSGSIZE,     // ICMP_FRAG_NEEDED (handled as PMTU, never used)
    errno::EOPNOTSUPP,   // ICMP_SR_FAILED
    errno::ENETUNREACH,  // ICMP_NET_UNKNOWN
    errno::EHOSTDOWN,    // ICMP_HOST_UNKNOWN
    errno::ENONET,       // ICMP_HOST_ISOLATED
    errno::ENETUNREACH,  // ICMP_NET_ANO
    errno::EHOSTUNREACH, // ICMP_HOST_ANO
    errno::ENETUNREACH,  // ICMP_NET_UNR_TOS
    errno::EHOSTUNREACH, // ICMP_HOST_UNR_TOS
    errno::EHOSTUNREACH, // ICMP_PKT_FILTERED
    errno::EHOSTUNREACH, // ICMP_PREC_VIOLATION
    errno::EHOSTUNREACH, // ICMP_PREC_CUTOFF
];

/// Linux `icmp_err_convert[code].fatal`, the hard/soft column of the same
/// table (`udp_err` uses it as `harderr`; `tcp_v4_err` does not).
pub const ICMP_UNREACH_FATAL: [bool; 16] = [
    false, false, true, true, false, false, true, true, true, true, true, false, false, true, true,
    true,
];

/// Apply an ICMP error about one of our segments to its connection.
/// `seq` is the sequence number of the quoted (offending) TCP header.
///
/// Mirrors Linux `tcp_v4_err` (net/ipv4/tcp_ipv4.c):
/// - ignored unless `snd_una <= seq <= snd_nxt` (stale / forged ICMP);
/// - REDIRECT and SOURCE_QUENCH are ignored here; FRAG_NEEDED is PMTU
///   discovery, not an error ([`super::pmtu::fragmentation_needed`]);
/// - PARAMETERPROB → EPROTO; DEST_UNREACH → `icmp_err_convert[code]`;
///   TIME_EXCEEDED → EHOSTUNREACH; anything else is ignored;
/// - SYN-SENT / SYN-RECEIVED: fatal — the connection is aborted with that
///   errno (`tcp_done_with_error`), which is what `connect` reports;
/// - otherwise it is only a soft error (`sk_err_soft`, RFC 1122 §4.2.3.9):
///   the connection keeps retrying, and the error surfaces via SO_ERROR or
///   as the errno if it later times out. A socket with IP_RECVERR has it as
///   `sk_err` at once ([`super::icmp_error`]).
pub fn signal_icmp_error(
    remote_ip: [u8; 4],
    remote_port: u16,
    local_ip: [u8; 4],
    local_port: u16,
    icmp_type: u8,
    icmp_code: u8,
    seq: u32,
) {
    signal_icmp_error_in(
        0,
        0,
        remote_ip,
        remote_port,
        local_ip,
        local_port,
        icmp_type,
        icmp_code,
        seq,
    );
}

/// [`signal_icmp_error`] in a namespace, for an error that arrived on the
/// device `dif` (`inet_iif` in `tcp_v4_err`), 0 if that is not known. Returns whether there
/// is such a connection.
#[allow(clippy::too_many_arguments)]
pub fn signal_icmp_error_in(
    net_ns_id: u64,
    dif: u32,
    remote_ip: [u8; 4],
    remote_port: u16,
    local_ip: [u8; 4],
    local_port: u16,
    icmp_type: u8,
    icmp_code: u8,
    seq: u32,
) -> bool {
    let key = conn_key(net_ns_id, remote_ip, remote_port, local_ip, local_port);
    let Some(arc) = conn_index_on(key, dif) else {
        return false;
    };
    let err = match icmp_type {
        ICMP_REDIRECT | ICMP_SOURCE_QUENCH => return true,
        ICMP_PARAMETERPROB => errno::EPROTO,
        ICMP_DEST_UNREACH => {
            if icmp_code > NR_ICMP_UNREACH || icmp_code == ICMP_FRAG_NEEDED {
                return true;
            }
            ICMP_UNREACH_ERRNO[icmp_code as usize]
        }
        ICMP_TIME_EXCEEDED => errno::EHOSTUNREACH,
        _ => return true,
    } as i32;
    // `ICMP_NET_UNREACH`, `ICMP_HOST_UNREACH`.
    let hard = icmp_type != ICMP_DEST_UNREACH || icmp_code <= 1;
    apply_icmp_error(&arc, err, seq, hard);
    true
}

/// `tcp_v4_err` for ICMP_REDIRECT: a gateway tells of a better one for a segment with the
/// sequence number `seq` that went from the first of `ends` to the second. The connection
/// that has sent it, and is still about that number, goes by the new gateway
/// (`ip_do_redirect`). Returns whether there is one.
pub(crate) fn redirected(
    net_ns_id: u64,
    dif: u32,
    ends: (([u8; 4], u16), ([u8; 4], u16)),
    seq: u32,
    said: &crate::route::redirect::Redirect<'_>,
) -> bool {
    let (local, peer) = ends;
    let key = conn_key(net_ns_id, peer.0, peer.1, local.0, local.1);
    let Some(arc) = conn_index_on(key, dif) else {
        return false;
    };
    let way = {
        let t = arc.lock();
        if t.state == TcpState::Closed || !(seq_geq(seq, t.snd_una) && seq_leq(seq, t.snd_nxt)) {
            return true;
        }
        way_of(&t)
    };
    let bound = (way.oif != 0).then(|| iface::by_index_in(net_ns_id, way.oif));
    let bound = bound.flatten();
    let flow = crate::route::Flow4 {
        oif: bound.as_ref().map(|dev| dev.name.as_str()),
        ..flow4(&way, local, peer)
    };
    let Some(gateway) = crate::route::redirect::heard(&flow, said) else {
        return true;
    };
    let mut t = arc.lock();
    if t.nexthop == Gateway::from(said.from) {
        t.nexthop = gateway.into();
        t.remote_mac = [0; 6];
        t.egress = None;
        t.tx_bind = None;
    }
    true
}

/// Apply an ICMPv6 error about one of our IPv6 TCP segments to its
/// connection (`tcp_v6_err`, `net/ipv6/tcp_ipv6.c`). `dif` is the device the
/// error arrived on.
#[allow(clippy::too_many_arguments)]
pub(crate) fn signal_icmp6_error_in(
    net_ns_id: u64,
    dif: u32,
    remote_ip: [u8; 16],
    remote_port: u16,
    local_ip: [u8; 16],
    local_port: u16,
    icmp_type: u8,
    icmp_code: u8,
    seq: u32,
) {
    let key = (net_ns_id, remote_ip, remote_port, local_ip, local_port);
    let Some(arc) = conn_index6_on(key, dif) else {
        return;
    };
    // Linux `icmpv6_err_convert` (`net/ipv6/icmp.c:1305-1369`).
    const ICMPV6_UNREACH_ERRNO: [i64; 7] = [
        errno::ENETUNREACH,  // ICMPV6_NOROUTE (0)
        errno::EACCES,       // ICMPV6_ADM_PROHIBITED (1)
        errno::EHOSTUNREACH, // ICMPV6_BEYOND_SCOPE (2)
        errno::EHOSTUNREACH, // ICMPV6_ADDR_UNREACH (3)
        errno::ECONNREFUSED, // ICMPV6_PORT_UNREACH (4)
        errno::EACCES,       // ICMPV6_POLICY_FAIL (5)
        errno::EACCES,       // ICMPV6_REJECT_ROUTE (6)
    ];
    let err = match icmp_type {
        crate::pkt_ipv6::ICMPV6_DESTINATION_UNREACHABLE => ICMPV6_UNREACH_ERRNO
            .get(icmp_code as usize)
            .copied()
            .unwrap_or(errno::EPROTO),
        crate::pkt_ipv6::ICMPV6_TIME_EXCEEDED => errno::EHOSTUNREACH,
        crate::pkt_ipv6::ICMPV6_PARAMETER_PROBLEM => errno::EPROTO,
        _ => return,
    } as i32;
    let (_, hard) = crate::ipv6_stack::icmpv6_err_convert(icmp_type, icmp_code);
    apply_icmp_error(&arc, err, seq, hard);
}

/// `IPV6_MTU_DISCOVER` on a connection (`ip6_sk_accept_pmtu`).
pub fn set_pmtudisc6(id: u32, pmtudisc: u32) {
    const IPV6_PMTUDISC_INTERFACE: u32 = 4;
    if let Some(arc) = lookup_tcb(id) {
        arc.lock().ignores_path_mtu = pmtudisc >= IPV6_PMTUDISC_INTERFACE;
    }
}

/// A Packet Too Big quotes the segment `seq` of the connection `flow`:
/// (namespace, remote address and port, local address and port). It arrived on
/// the device `dif`. If that segment can be on its way
/// (`between(seq, snd_una, snd_nxt)` in `tcp_v6_err`) and `mtu` makes the
/// segments smaller, the connection takes it until `expires_ns` and resends what
/// went out in larger ones (`tcp_v6_mtu_reduced`). Returns whether it did: only
/// then does the path MTU change (`inet6_csk_update_pmtu`).
#[inline(never)]
pub(crate) fn packet_too_big6(
    flow: ConnKey6,
    dif: u32,
    seq: u32,
    mtu: u32,
    expires_ns: u64,
) -> bool {
    let Some(arc) = conn_index6_on(flow, dif) else {
        return false;
    };
    let resend = {
        let mut t = arc.lock();
        // "We are not interested in TCP_LISTEN and open_requests (SYN-ACKs send
        // out by Linux are always <576bytes so they should go through
        // unfragmented)."
        let half_open_child = t.state == TcpState::SynReceived && t.in_syn_queue;
        if t.ignores_path_mtu
            || half_open_child
            || matches!(
                t.state,
                TcpState::Closed | TcpState::Listen | TcpState::TimeWait
            )
            || !(seq_geq(seq, t.snd_una) && seq_leq(seq, t.snd_nxt))
            || super::pmtu::mtu(&t).is_some_and(|known| known <= mtu)
        {
            return false;
        }
        let before = send_mss(&t);
        let known = t.path_mtu.replace(crate::ip_pmtu::PathMtu {
            mtu,
            locked: false,
            expires_ns,
        });
        // "Drop requests trying to increase our current mss." In SYN-SENT the
        // peer has not said yet what bounds it.
        if t.state != TcpState::SynSent && send_mss(&t) >= before {
            t.path_mtu = known;
            return false;
        }
        let mss = super::pmtu::mss_of(&t, mtu);
        t.state != TcpState::SynSent && recovery::simple_retransmit(&mut t, mss)
    };
    if resend {
        retransmit_lost(&arc);
    }
    true
}

fn apply_icmp_error(arc: &TcbArc<IrqSafeSpinLock<Tcb>>, err: i32, seq: u32, hard: bool) {
    use super::icmp_error::{worth, Worth};
    let mut t = arc.lock();
    match worth(&t, seq, hard) {
        Worth::Nothing => {}
        Worth::End => {
            drop(t);
            abort_tcb(arc, err, DropCause::IcmpError);
        }
        Worth::Told { at_once: false } => t.sk_err_soft = err,
        Worth::Told { at_once: true } => {
            t.sk_err = err;
            let id = t.id;
            drop(t);
            crate::readiness::notify(id as u64);
        }
    }
}

/// `SO_LINGER` close decision (#4083; TCP_LINGER2 and
/// keepalive-in-CLOSE-WAIT are already wired), pure for the
/// close path: linger off closes gracefully in the
/// background; linger on with a zero timeout aborts with
/// RST when data is unsent/unacked (Linux `tcp_close` ->
/// `tcp_disconnect`); linger on with a timeout waits up to
/// it for the send queue to drain, then aborts.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LingerClose {
    /// Graceful FIN, close returns immediately.
    Graceful,
    /// Abortive RST now.
    Reset,
    /// Block up to this many seconds for drain, then abort.
    WaitSecs(u32),
}

pub fn linger_close_decision(
    linger_on: bool,
    linger_secs: i32,
    unsent_or_unacked: bool,
) -> LingerClose {
    if !linger_on {
        return LingerClose::Graceful;
    }
    if linger_secs <= 0 {
        return if unsent_or_unacked {
            LingerClose::Reset
        } else {
            LingerClose::Graceful
        };
    }
    if unsent_or_unacked {
        LingerClose::WaitSecs(linger_secs as u32)
    } else {
        LingerClose::Graceful
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod syn_queue_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    /// `reqsk_timer_handler`: a half-open child gets the SYN-ACK retries of
    /// `net.ipv4.tcp_synack_retries` or of its listener's `TCP_SYNCNT`, and
    /// fewer the more of a half-full SYN queue is old.
    fn synack_retries_shrink_as_the_syn_queue_ages() -> TestResult {
        const LOCAL: [u8; 4] = [10, 0, 128, 1];
        const PEER: [u8; 4] = [10, 0, 128, 2];
        const PORT: u16 = 7_801;
        __reset_for_test();
        narf_lib::sysctl::ipv4::__reset_for_test();
        let Ok(listener) = listen(LOCAL, PORT, 16) else {
            return TestResult::Fail("setup: listen failed");
        };
        let child = __install_test_tcb(LOCAL, PORT, PEER, 45_300, TcpState::SynReceived);
        __with_tcb_mut(child, |t| {
            t.parent_listener = Some(listener);
            t.in_syn_queue = true;
            t.syn_young = true;
        });
        let Some(arc) = lookup_tcb(child) else {
            return TestResult::Fail("setup: no half-open child");
        };
        let limit = |queued, young| {
            __with_tcb_mut(listener, |t| {
                t.syn_queue_len = queued;
                t.syn_queue_young = young;
            });
            synack_retry_limit(&arc)
        };
        // Up to half full nothing is taken away, then a retry for each
        // doubling of the young entries that the queue still exceeds.
        for (queued, young, want) in [
            (1, 1, 5),
            (8, 0, 5),
            (9, 9, 5),
            (9, 4, 4),
            (9, 1, 2),
            (9, 0, 2),
        ] {
            let got = limit(queued, young);
            let got = got.map(|timer| timer.retries);
            kt_assert_eq!((queued, young, got), (queued, young, Some(want)));
        }
        kt_assert_eq!(setsockopt_int(listener, TCP_SYNCNT, 9), Ok(()));
        kt_assert_eq!(limit(1, 1).map(|timer| timer.retries), Some(9));

        // The first timeout, and only that one, makes the child old.
        syn_timed_out(&arc);
        syn_timed_out(&arc);
        kt_assert_eq!(__with_tcb(listener, |t| t.syn_queue_young), Some(0));
        __with_tcb_mut(listener, |t| t.syn_queue_young = 3);
        remove_tcb(child);
        let left = __with_tcb(listener, |t| (t.syn_queue_len, t.syn_queue_young));
        kt_assert_eq!(left, Some((0, 3)));

        // Out of the SYN queue it does not go by the listener.
        kt_assert_eq!(synack_retry_limit(&arc), None);
        remove_tcb(listener);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/core", synack_retries_shrink_as_the_syn_queue_ages);

    /// The listeners of a `SO_REUSEPORT` group share a port's flows, each
    /// flow with one of them; a listener on the address goes before one on
    /// any address.
    fn one_listener_owns_a_flow() -> TestResult {
        const LOCAL: [u8; 4] = [10, 0, 129, 1];
        const PORT: u16 = 7_802;
        __reset_for_test();
        let made = [[0; 4], [0; 4]].map(|addr| listen(addr, PORT, 4));
        let [Ok(a), Ok(b)] = made else {
            return TestResult::Fail("setup: listen failed");
        };
        let pick = |src_port| {
            let hdr = TcpHeader {
                src_port,
                dst_port: PORT,
                sequence: 0,
                acknowledgement: 0,
                header_len: 20,
                flags: FLAG_SYN,
                window: 0,
                checksum: 0,
                urgent_ptr: 0,
                options: Vec::new(),
            };
            let (src, dst) = (IpAddr::from([10, 0, 129, 2]), IpAddr::from(LOCAL));
            listener_for(0, src, dst, &hdr, &hdr.encode(), Arrived::on(0)).map(|l| l.lock().id)
        };
        // Without a group it is the first of the chain, the newest one.
        kt_assert_eq!([pick(1), pick(2)], [Some(b); 2]);
        let group = crate::reuseport::Group::of(u64::from(a), -1);
        group.add(u64::from(b), -1);
        for id in [a, b] {
            let choice = listeners::Choice {
                group: Some(group.clone()),
                key: u64::from(id),
                ..Default::default()
            };
            listeners::set_choice(id, choice);
        }
        let picked: Vec<_> = (1..65).map(pick).collect();
        kt_assert_eq!(picked, (1..65).map(pick).collect::<Vec<_>>());
        kt_assert!(
            [a, b].iter().all(|id| picked.contains(&Some(*id))),
            "one listener of the group takes every flow"
        );
        let Ok(exact) = listen(LOCAL, PORT, 4) else {
            return TestResult::Fail("setup: listen failed");
        };
        kt_assert_eq!([pick(1), pick(2), pick(3)], [Some(exact); 3]);
        for id in [a, b, exact] {
            remove_tcb(id);
        }
        kt_assert_eq!(pick(0), None);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/core", one_listener_owns_a_flow);

    /// A cookie that one listener of a `SO_REUSEPORT` group sends may come
    /// back to any other one, also to one that joins later.
    fn a_listener_group_shares_its_cookie_time() -> TestResult {
        const LOCAL: [u8; 4] = [10, 0, 140, 1];
        const PORT: u16 = 7_806;
        __reset_for_test();
        narf_lib::sysctl::ipv4::__reset_for_test();
        let made = [LOCAL, LOCAL, [0; 4]].map(|addr| listen(addr, PORT, 0));
        let [Ok(a), Ok(b), Ok(other)] = made else {
            return TestResult::Fail("setup: listen failed");
        };
        __with_tcb_mut(a, |t| {
            t.syn_queue_len = 1;
            t.synflood_warned = true;
        });
        let Some(arc) = lookup_tcb(a) else {
            return TestResult::Fail("setup: no listener");
        };
        kt_assert_eq!(admit_syn(&arc, false, &|| false), SynAdmission::Cookie);
        let sent = |id| __with_tcb(id, |t| t.synq_overflow_ns != 0);
        kt_assert_eq!(
            [a, b, other].map(sent),
            [Some(true), Some(true), Some(false)]
        );
        remove_tcb(a);
        let Ok(joined) = listen(LOCAL, PORT, 0) else {
            return TestResult::Fail("setup: listen failed");
        };
        kt_assert_eq!(sent(joined), Some(true));
        for id in [b, other, joined] {
            remove_tcb(id);
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/core", a_listener_group_shares_its_cookie_time);

    /// A SYN-ACK that finds no device to leave on is due again like any other.
    /// If there is none at its timeout either, the half-open child ends, unless
    /// its peer has answered and it waits for room in the accept queue.
    fn a_synack_without_a_device_is_timed() -> TestResult {
        const LOCAL: [u8; 4] = [10, 0, 141, 1];
        const PEER: [u8; 4] = [10, 0, 141, 2];
        const PORT: u16 = 7_807;
        __reset_for_test();
        narf_lib::sysctl::ipv4::__reset_for_test();
        let Ok(listener) = listen(LOCAL, PORT, 4) else {
            return TestResult::Fail("setup: listen failed");
        };
        for (acked, pport) in [(false, 45_301), (true, 45_302)] {
            __with_tcb_mut(listener, |t| {
                t.syn_queue_len = 1;
                t.syn_queue_young = 1;
            });
            let child = __install_test_tcb(LOCAL, PORT, PEER, pport, TcpState::SynReceived);
            // No interface has this index.
            __with_tcb_mut(child, |t| {
                t.egress = None;
                t.oif = u32::MAX;
                t.parent_listener = Some(listener);
                t.in_syn_queue = true;
                t.syn_young = true;
                t.synack_acked = acked;
            });
            let Some(arc) = lookup_tcb(child) else {
                return TestResult::Fail("setup: no half-open child");
            };
            if send_syn(&arc, true) {
                return TestResult::Fail("setup: the SYN-ACK found a device");
            }
            let timed = || __with_tcb(child, |t| (t.retx_queue.len(), t.retx_deadline_cycles != 0));
            kt_assert_eq!(timed(), Some((1, true)));
            __with_tcb_mut(child, |t| t.retx_deadline_cycles = 1);
            tick_retransmit(&arc);
            kt_assert_eq!(timed(), acked.then_some((1, true)));
            let queued = __with_tcb(listener, |t| (t.syn_queue_len, t.syn_queue_young));
            kt_assert_eq!(queued, Some((usize::from(acked), 0)));
            remove_tcb(child);
        }
        remove_tcb(listener);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/core", a_synack_without_a_device_is_timed);

    /// The numbers of connections wrap: one that a connection has is not given
    /// out again, and neither is 0.
    fn a_connection_id_is_given_out_once() -> TestResult {
        const LOCAL: [u8; 4] = [10, 0, 144, 1];
        const PEER: [u8; 4] = [10, 0, 144, 2];
        __reset_for_test();
        let first = __install_test_tcb(LOCAL, 7_810, PEER, 45_303, TcpState::Established);
        NEXT_TCB_ID.store(u32::MAX, Ordering::Relaxed);
        let next = [fresh_tcb_id(), fresh_tcb_id()];
        remove_tcb(first);
        kt_assert_eq!((first, next), (1, [u32::MAX, 2]));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/core", a_connection_id_is_given_out_once);

    /// Two copies of the ACK that completes a handshake put one connection on
    /// the accept queue.
    fn a_handshake_completes_once() -> TestResult {
        const LOCAL: [u8; 4] = [10, 0, 145, 1];
        const PEER: [u8; 4] = [10, 0, 145, 2];
        const PORT: u16 = 7_811;
        __reset_for_test();
        let Ok(listener) = listen(LOCAL, PORT, 4) else {
            return TestResult::Fail("setup: listen failed");
        };
        let child = __install_test_tcb(LOCAL, PORT, PEER, 45_304, TcpState::SynReceived);
        __with_tcb_mut(child, |t| {
            t.snd_nxt = t.iss.wrapping_add(1);
            t.parent_listener = Some(listener);
        });
        let Some(arc) = lookup_tcb(child) else {
            return TestResult::Fail("setup: no half-open child");
        };
        let (iss, rcv_nxt) = {
            let t = arc.lock();
            (t.iss, t.rcv_nxt)
        };
        let ack = TcpHeader {
            src_port: 45_304,
            dst_port: PORT,
            sequence: rcv_nxt,
            acknowledgement: iss.wrapping_add(1),
            header_len: TCP_HDR_MIN as u8,
            flags: FLAG_ACK,
            window: 65535,
            checksum: 0,
            urgent_ptr: 0,
            options: Vec::new(),
        };
        for _ in 0..2 {
            handle_in_syn_received(&arc, &ack, &ParsedOptions::default(), &[]);
        }
        let state = __with_tcb(child, |t| t.state);
        let queued = __with_tcb(listener, |t| t.accept_queue.len());
        for id in [child, listener] {
            remove_tcb(id);
        }
        kt_assert_eq!((state, queued), (Some(TcpState::Established), Some(1)));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/core", a_handshake_completes_once);
}

#[cfg(test)]
mod w2l5_linger_close_tests {
    use super::{linger_close_decision, LingerClose};

    #[test]
    fn linger_decision() {
        assert_eq!(linger_close_decision(false, 0, true), LingerClose::Graceful);
        assert_eq!(linger_close_decision(true, 0, true), LingerClose::Reset);
        assert_eq!(linger_close_decision(true, 0, false), LingerClose::Graceful);
        assert_eq!(
            linger_close_decision(true, 5, true),
            LingerClose::WaitSecs(5)
        );
        assert_eq!(linger_close_decision(true, 5, false), LingerClose::Graceful);
    }
}
