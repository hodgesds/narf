// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IPv4 fragment reassembly for locally delivered datagrams.
//!
//! Linux ref: `net/ipv4/ip_fragment.c` (`ip_defrag`, `ip_frag_queue`,
//! `ip_frag_reasm`, `ip_expire`) and `net/ipv4/inet_fragment.c`
//! (`inet_frag_find`, `inet_frag_queue_insert`). `ip_local_deliver` calls
//! `ip_defrag(net, skb, IP_DEFRAG_LOCAL_DELIVER)` when `ip_is_fragment()`,
//! after the input routing decision and before `NF_INET_LOCAL_IN`, so
//! LOCAL_IN sees the whole datagram and forwarded fragments are not
//! reassembled. [`crate::tcp_stack`]'s `handle_ipv4` calls [`ip_defrag`] at the
//! same point. Where connections are tracked, every fragment is reassembled
//! earlier, before tracking (`nf_defrag_ipv4`, [`ip_defrag_user`]), and a
//! forwarded datagram is fragmented again.
//!
//! What is mirrored, in Linux's order:
//!
//! * Queue key `(saddr, daddr, id, protocol)` per network namespace. The
//!   `user` part of Linux's key is [`DefragUser`], and
//!   `vif` is the L3 master device index, which NARF does not have (0).
//! * `ipfrag_high_thresh` (4 MiB): once the namespace's fragment memory is
//!   above it, `inet_frag_find` refuses every fragment — new or for an
//!   existing queue — and `ip_defrag` counts a ReasmFails. Queues that stop
//!   receiving then die by timeout. `ipfrag_low_thresh` (3 MiB) has no
//!   datapath effect in Linux since the evictor was removed; it is kept as
//!   the documented default only.
//! * `ipfrag_time` (30 s) from queue creation. On expiry ReasmFails and
//!   ReasmTimeout are counted and, if the offset-0 fragment arrived, an ICMP
//!   Time Exceeded / fragment reassembly time exceeded is sent quoting it.
//! * `ip_frag_queue`: a last fragment ending short of data already seen, or
//!   disagreeing with an earlier last fragment, discards the queue; a
//!   non-last fragment's length is TRUNCATED to a multiple of 8 (Linux does
//!   not drop it), and one reaching past a known end discards the queue; a
//!   fragment left with no data discards the queue.
//! * `inet_frag_queue_insert`, including its fragment-run structure: a
//!   fragment entirely inside one existing run is `IPFRAG_DUP` (dropped,
//!   queue kept), any other overlap is `IPFRAG_OVERLAP` and discards the
//!   whole queue (RFC 5722, the CVE-2018-5391 hardening). So does a fragment
//!   that came through other IPsec SAs than the ones before it
//!   (`IPFRAG_MIXED_SECPATH`): the datagram has one security path.
//! * `ip_frag_reasm`: invalid ECN mixes and a reassembled length above
//!   65535 fail; the result carries the first fragment's header with total
//!   length fixed, MF/offset cleared (DF kept only when the largest fragment
//!   had DF), ECN CE folded in, and a recomputed header checksum.
//!
//! The non-fragment fast path is [`is_fragment`]: one branch on the
//! flags/offset word, no lock, no allocation.

use crate::tcb_map::TcbMap;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock};
use narf_lib::tcb_map::TcbChunks;

use crate::pkt::ip_checksum;
use crate::pkt_icmp_extra::ICMP_ERROR_QUOTE_MAX;
use crate::xfrm::input::{current_sas, SecPathSas};

/// `IP_FRAG_TIME` — fragment lifetime (`include/net/ip.h`: `30 * HZ`).
pub const IPFRAG_TIME_NS: u64 = 30_000_000_000;
/// `net->ipv4.fqdir->high_thresh` default (`ipv4_frags_init_net`).
pub const IPFRAG_HIGH_THRESH: usize = 4 * 1024 * 1024;
/// `net->ipv4.fqdir->low_thresh` default. Sysctl-only in Linux: nothing in
/// the datapath reads it.
pub const IPFRAG_LOW_THRESH: usize = 3 * 1024 * 1024;

const IP_DF: u16 = 0x4000;
const IP_MF: u16 = 0x2000;
const IP_OFFSET: u16 = 0x1FFF;
const IPV4_MIN_HDR: usize = 20;

/// Stand-in for `skb->truesize`'s fixed part: `SKB_DATA_ALIGN(sizeof(struct
/// sk_buff)) + SKB_DATA_ALIGN(sizeof(struct skb_shared_info))` on x86_64
/// (256 + 320). Each queued fragment is charged its bytes plus this, so the
/// 4 MiB threshold bounds roughly the same fragment count it does in Linux.
const SKB_TRUESIZE_OVERHEAD: usize = 576;

// `IPFRAG_ECN_*` (`include/net/inet_frag.h`).
const IPFRAG_ECN_NOT_ECT: u8 = 0x01;
const IPFRAG_ECN_ECT_1: u8 = 0x02;
const IPFRAG_ECN_ECT_0: u8 = 0x04;
const IPFRAG_ECN_CE: u8 = 0x08;
const INET_ECN_CE: u8 = 3;

/// `ip_frag_ecn_table` (`net/ipv4/inet_fragment.c`): the ECN bits to OR into
/// the reassembled header, or `0xff` for a mix that must be dropped.
fn ip_frag_ecn_table(seen: u8) -> u8 {
    let not_ect = seen & IPFRAG_ECN_NOT_ECT != 0;
    let ce = seen & IPFRAG_ECN_CE != 0;
    let ect = seen & (IPFRAG_ECN_ECT_0 | IPFRAG_ECN_ECT_1) != 0;
    if not_ect && (ce || ect) {
        0xff
    } else if ce && ect {
        INET_ECN_CE
    } else {
        0
    }
}

/// `ip_is_fragment()`: MF set or a nonzero offset. `packet` is an IPv4
/// packet already validated by `parse_ipv4`.
#[inline]
pub fn is_fragment(packet: &[u8]) -> bool {
    packet.len() >= IPV4_MIN_HDR
        && u16::from_be_bytes([packet[6], packet[7]]) & (IP_MF | IP_OFFSET) != 0
}

/// `struct frag_v4_compare_key`, minus `vif` (constant here), plus the
/// namespace that owns the `fqdir`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FragKey {
    saddr: [u8; 4],
    daddr: [u8; 4],
    id: u16,
    protocol: u8,
    /// `user`: whose queue.
    user: DefragUser,
}

/// `enum ip_defrag_users` (those NARF reassembles for).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DefragUser {
    /// `IP_DEFRAG_LOCAL_DELIVER`: `ip_local_deliver`.
    LocalDeliver,
    /// `IP_DEFRAG_AF_PACKET`: a `PACKET_FANOUT_FLAG_DEFRAG` group
    /// (`ip_check_defrag`). Its queues send no ICMP on expiry
    /// (`frag_expire_skip_icmp`).
    AfPacket,
    /// `IP_DEFRAG_MACVLAN`: multicast on a device with macvlans
    /// (`ip_check_defrag`). It also keeps the MAC header and sends no ICMP, as
    /// `icmp_send` sends none about a multicast.
    Macvlan,
    /// `IP_DEFRAG_CONNTRACK_IN`: tracking, at PRE_ROUTING.
    ConntrackIn,
    /// `IP_DEFRAG_CONNTRACK_OUT`: tracking, at LOCAL_OUT.
    ConntrackOut,
    /// `IP_DEFRAG_CALL_RA_CHAIN`: a packet with a Router Alert that a program asks for.
    RouterAlert,
}

impl DefragUser {
    /// Whether the user is one of [`ip_check_defrag`].
    fn has_frames(self) -> bool {
        matches!(self, Self::AfPacket | Self::Macvlan)
    }
}

/// The runs of contiguous fragments of one datagram by offset
/// (`q->rb_fragments`), non-overlapping.
pub(crate) type Runs = BTreeMap<usize, Run>;

/// `FRAG_CB(head)->frag_run_len` and the skbs chained behind it, joined into
/// pieces. Fragments come under the lock of the queues, which has no memory for
/// 64 KiB in one piece to give.
#[derive(Debug, Default)]
pub(crate) struct Run {
    pieces: Vec<Vec<u8>>,
    len: usize,
}

impl Run {
    /// Fragments are joined up to this length.
    const PIECE: usize = 16 * 1024;

    /// Add `data` to the end. `false`, and nothing has changed, where there is no
    /// memory for it.
    fn append(&mut self, data: &[u8]) -> bool {
        let fits = |last: &&mut Vec<u8>| last.len() + data.len() <= Self::PIECE;
        if let Some(last) = self.pieces.last_mut().filter(fits) {
            if last.try_reserve(data.len()).is_err() {
                return false;
            }
            last.extend_from_slice(data);
        } else {
            let mut pieces = Vec::new();
            for bytes in data.chunks(Self::PIECE) {
                let mut piece = Vec::new();
                if piece.try_reserve_exact(bytes.len()).is_err() || pieces.try_reserve(1).is_err() {
                    return false;
                }
                piece.extend_from_slice(bytes);
                pieces.push(piece);
            }
            if self.pieces.try_reserve(pieces.len()).is_err() {
                return false;
            }
            self.pieces.append(&mut pieces);
        }
        self.len += data.len();
        true
    }

    /// The most that one allocation of it holds.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn longest_piece(&self) -> usize {
        self.pieces.iter().map(Vec::capacity).max().unwrap_or(0)
    }
}

/// `inet_frag_reasm_finish`: `head` and the `len` bytes of all `runs` behind it in
/// one buffer. It may take 64 KiB, so no lock is held here.
pub(crate) fn assemble(head: &[u8], runs: &Runs, len: usize) -> Option<Vec<u8>> {
    let mut whole = Vec::new();
    whole.try_reserve_exact(head.len() + len).ok()?;
    whole.extend_from_slice(head);
    for piece in runs.values().flat_map(|run| &run.pieces) {
        whole.extend_from_slice(piece);
    }
    Some(whole)
}

/// `struct ipq` / `struct inet_frag_queue`.
#[derive(Debug)]
struct Queue {
    /// The last run holds `fragments_tail`: fragments inserted by the
    /// rb-tree search always lie below it.
    runs: Runs,
    /// `q.len`: the datagram length implied so far.
    len: usize,
    /// `q.meat`: bytes actually queued.
    meat: usize,
    first_in: bool,
    last_in: bool,
    /// The offset-0 fragment's IP header (options included) — the head of
    /// the reassembled datagram and of the ICMP quote.
    head_hdr: Vec<u8>,
    /// Payload length of the offset-0 fragment (what `ip_expire` quotes).
    head_len: usize,
    /// `qp->iif`: the interface the latest fragment arrived on.
    iif: String,
    /// `qp->ecn`: `IPFRAG_ECN_*` bits seen.
    ecn: u8,
    max_size: usize,
    max_df_size: usize,
    created_ns: u64,
    /// This queue's share of the namespace's fragment memory.
    mem: usize,
    /// `q->timer`: fires `ip_expire` `ipfrag_time` after creation.
    timer: FragTimerHandle,
    /// The offset-0 fragment's MAC header, for an `IP_DEFRAG_AF_PACKET`
    /// queue: the reassembled skb keeps the head's (`skb_morph`).
    head_mac: Vec<u8>,
    /// The IPsec SAs that every fragment here came through.
    sec_path: SecPathSas,
    /// A queued fragment arrived without `CHECKSUM_UNNECESSARY`: the
    /// reassembled datagram is `CHECKSUM_NONE` (`inet_frag_reasm_finish`:
    /// `head->ip_summed != fp->ip_summed` sets `CHECKSUM_NONE`).
    csum_none: bool,
}

/// A datagram [`ip_defrag_csum`] completed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reassembled {
    /// The IPv4 datagram, header included.
    pub packet: Vec<u8>,
    /// `skb->ip_summed == CHECKSUM_UNNECESSARY` on the reassembled skb:
    /// every fragment arrived with it.
    pub csum_unnecessary: bool,
    /// The head fragment's MAC header (AF_PACKET queues only).
    pub head_mac: Vec<u8>,
    /// `IPCB(skb)->frag_max_size`: the length of the largest fragment.
    pub frag_max_size: usize,
}

/// A queue's expiry timer (`inet_frag_queue::timer`). It names its queue by
/// key, not by pointer: queues move inside the map.
///
/// Ownership follows the wheel. Dropping the queue's handle shuts the timer
/// down; if its callback is not running the handle frees it, otherwise the
/// running callback does once it returns from the queue lookup. A callback
/// that runs therefore always frees its own timer — it either finds its
/// queue (and expires it, dropping the handle while the callback runs) or
/// finds the queue already gone. Linux gets the same from the queue
/// refcount the timer holds.
#[repr(C)]
struct FragTimer {
    timer: narf_scheduler::narf_time::timer::TimerList,
    net_ns_id: u64,
    key: FragKey,
}

/// Owning handle in the queue (a pointer, not a `Box`: the wheel touches the
/// timer while the queue map is borrowed mutably).
struct FragTimerHandle(core::ptr::NonNull<FragTimer>);

// SAFETY: `FragTimer` is a `TimerList` (Send + Sync) and plain data.
unsafe impl Send for FragTimerHandle {}

impl core::fmt::Debug for FragTimerHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("FragTimerHandle").finish()
    }
}

impl FragTimerHandle {
    /// A queue's timer, armed for `ipfrag_time` from now.
    fn armed(net_ns_id: u64, key: FragKey) -> Self {
        use narf_scheduler::narf_time::timer;
        // Shared: the wheel links it with the timers of every protection
        // domain.
        let ft = alloc::boxed::Box::leak(with_shared_alloc(|| {
            alloc::boxed::Box::new(FragTimer {
                timer: timer::TimerList::new(frag_timer_fn, 0),
                net_ns_id,
                key,
            })
        }));
        // SAFETY: leaked, so it stays put; freed by the handle's drop or by
        // the callback (see `FragTimer`).
        unsafe {
            timer::mod_timer(
                &ft.timer,
                timer::jiffies() + timer::ns_to_jiffies(IPFRAG_TIME_NS),
            )
        };
        Self(core::ptr::NonNull::from(ft))
    }
}

impl Drop for FragTimerHandle {
    fn drop(&mut self) {
        use narf_scheduler::narf_time::timer;
        // SAFETY: live until freed below or by its running callback.
        let t = unsafe { &self.0.as_ref().timer };
        timer::timer_shutdown(t);
        if timer::try_to_del_timer_sync(t) != -1 {
            // Neither pending nor running, and shut down: nothing can touch
            // it again.
            // SAFETY: leaked by `armed`; this is the last owner.
            drop(unsafe { alloc::boxed::Box::from_raw(self.0.as_ptr()) });
        }
    }
}

/// `ip_expire`: the queue's timer fired.
fn frag_timer_fn(r: narf_scheduler::narf_time::timer::TimerRef) {
    let me = r.as_ptr() as *mut FragTimer;
    // SAFETY: only `FragTimer`s use this callback (`timer` is the first field
    // of the repr(C) struct); a running callback's timer is freed by nobody
    // but itself.
    let (net_ns_id, key) = unsafe { ((*me).net_ns_id, (*me).key) };
    let owed = {
        let mut all = FQDIRS.lock();
        all.get_mut(&net_ns_id).and_then(|dir| {
            let ours = dir
                .queues
                .get(&key)
                .is_some_and(|q| q.timer.0.as_ptr() == me);
            // Dropping the queue's handle here sees this callback running and
            // leaves the free to it.
            ours.then(|| expire_queue(net_ns_id, dir, &key)).flatten()
        })
    };
    if let Some(e) = owed {
        send_reasm_timeout(&e);
    }
    // SAFETY: the callback owns its timer (see `FragTimer`); nothing touches
    // it after this.
    drop(unsafe { alloc::boxed::Box::from_raw(me) });
}

/// `/proc/net/snmp` reassembly counters (`IPSTATS_MIB_REASM*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReasmStats {
    pub reqds: u64,
    pub oks: u64,
    pub fails: u64,
    pub timeout: u64,
    /// `ReasmOverlaps` of `/proc/net/netstat`.
    pub overlaps: u64,
}

/// Per-namespace `struct fqdir`.
#[derive(Debug)]
struct Fqdir {
    queues: TcbMap<FragKey, Queue>,
    mem: usize,
    high_thresh: usize,
    stats: ReasmStats,
}

impl Fqdir {
    fn new() -> Self {
        Self {
            queues: TcbMap::new(),
            mem: 0,
            high_thresh: IPFRAG_HIGH_THRESH,
            stats: ReasmStats::default(),
        }
    }

    /// `inet_frag_kill` + the final `inet_frag_putn`: unhash and free.
    fn kill(&mut self, key: &FragKey) {
        if let Some(q) = self.queues.remove(key) {
            self.mem = self.mem.saturating_sub(q.mem);
            QUEUE_COUNT.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

static FQDIRS: IrqSafeSpinLock<TcbMap<u64, Fqdir>> = IrqSafeSpinLock::new(TcbMap::new());
/// Live queues across all namespaces (diagnostic).
static QUEUE_COUNT: AtomicUsize = AtomicUsize::new(0);

/// `inet_frag_queue_insert` results.
pub(crate) enum Insert {
    Ok,
    Dup,
    Overlap,
    /// The fragments before it came through other SAs.
    MixedSecPath,
    /// There is no memory for the fragment. As when `alloc_skb` fails, it is
    /// lost, and the others wait for it to come again.
    NoMemory,
}

/// `inet_frag_queue_insert` over the flattened runs. IPv6 reassembly
/// (`ipv6_stack`) uses it too. `sec_path` is what this fragment came through,
/// `queue_path` what those in `runs` did.
pub(crate) fn queue_insert(
    runs: &mut Runs,
    queue_path: &mut SecPathSas,
    sec_path: SecPathSas,
    offset: usize,
    end: usize,
    data: &[u8],
) -> Insert {
    let Some(tail_end) = runs.last_key_value().map(|(&at, run)| at + run.len) else {
        // First fragment.
        *queue_path = sec_path;
        return new_run(runs, offset, data);
    };
    // The reassembled datagram has the path of one of them. A fragment in clear
    // text must not pass for one that IPsec has checked.
    if *queue_path != sec_path {
        return Insert::MixedSecPath;
    }
    if tail_end < end {
        // The common case: the fragment goes to the end.
        if offset < tail_end {
            return Insert::Overlap;
        }
        if offset == tail_end {
            // `fragrun_append_to_last`.
            if let Some(mut last) = runs.last_entry() {
                if !last.get_mut().append(data) {
                    return Insert::NoMemory;
                }
            }
            return Insert::Ok;
        }
    } else if let Some((&at, run)) = runs.range(..end).next_back() {
        // The rb-tree search. Runs never overlap, so only the last run that
        // starts before the fragment's end can intersect it: wholly inside
        // that run it is a duplicate, anything else is an overlap.
        let run_end = at + run.len;
        if offset < run_end {
            return match offset >= at && end <= run_end {
                true => Insert::Dup,
                false => Insert::Overlap,
            };
        }
    }
    // Inserted here a fragment always starts a run of its own.
    new_run(runs, offset, data)
}

/// `fragrun_create`.
fn new_run(runs: &mut Runs, offset: usize, data: &[u8]) -> Insert {
    let mut run = Run::default();
    if !run.append(data) {
        return Insert::NoMemory;
    }
    runs.insert(offset, run);
    Insert::Ok
}

/// Reassemble `packet` (an IPv4 packet for which [`is_fragment`] holds,
/// already routed to local delivery) that arrived on `iface_in`.
///
/// Returns the reassembled datagram once the last missing piece arrives;
/// `None` while the datagram is incomplete or when the fragment was dropped
/// (`ip_defrag` returning nonzero — the skb is consumed either way).
pub fn ip_defrag(net_ns_id: u64, iface_in: &str, packet: &[u8]) -> Option<Vec<u8>> {
    ip_defrag_csum(net_ns_id, iface_in, packet, false).map(|r| r.packet)
}

/// [`ip_defrag`] for a fragment whose skb is `CHECKSUM_UNNECESSARY`
/// (`csum_unnecessary`) or `CHECKSUM_NONE`. The reassembled datagram keeps
/// `CHECKSUM_UNNECESSARY` only when every fragment had it: `ip_frag_queue`
/// leaves an UNNECESSARY skb alone even when it trims it to a multiple of
/// 8, and `inet_frag_reasm_finish` drops the head to `CHECKSUM_NONE` at the
/// first fragment whose `ip_summed` differs.
pub fn ip_defrag_csum(
    net_ns_id: u64,
    iface_in: &str,
    packet: &[u8],
    csum_unnecessary: bool,
) -> Option<Reassembled> {
    let now = narf_scheduler::narf_time::monotonic_ns();
    ip_defrag_at_csum(now, net_ns_id, iface_in, packet, csum_unnecessary)
}

/// [`ip_defrag_csum`] in the queues of `user`.
pub fn ip_defrag_user(
    net_ns_id: u64,
    user: DefragUser,
    iface_in: &str,
    packet: &[u8],
    csum_unnecessary: bool,
) -> Option<Reassembled> {
    let now = narf_scheduler::narf_time::monotonic_ns();
    defrag(
        now,
        net_ns_id,
        user,
        iface_in,
        packet,
        csum_unnecessary,
        &[],
    )
}

/// [`ip_defrag`] with an explicit clock, so the timeout can be exercised
/// deterministically.
#[doc(hidden)]
pub fn ip_defrag_at(now_ns: u64, net_ns_id: u64, iface_in: &str, packet: &[u8]) -> Option<Vec<u8>> {
    ip_defrag_at_csum(now_ns, net_ns_id, iface_in, packet, false).map(|r| r.packet)
}

/// [`ip_defrag_csum`] with an explicit clock.
#[doc(hidden)]
pub fn ip_defrag_at_csum(
    now_ns: u64,
    net_ns_id: u64,
    iface_in: &str,
    packet: &[u8],
    csum_unnecessary: bool,
) -> Option<Reassembled> {
    defrag(
        now_ns,
        net_ns_id,
        DefragUser::LocalDeliver,
        iface_in,
        packet,
        csum_unnecessary,
        &[],
    )
}

/// What [`ip_check_defrag`] did with a frame.
#[derive(Debug, PartialEq, Eq)]
pub enum CheckDefrag {
    /// Not an IPv4 fragment (or not a well-formed one): use the frame as is.
    Pass,
    /// A fragment of an incomplete datagram (or a dropped one): the caller
    /// stops (`ip_check_defrag` returning NULL).
    Stolen,
    /// The reassembled datagram behind the head fragment's MAC header.
    Whole(Vec<u8>),
}

/// `ip_check_defrag(net, skb, user)` for `frame` (from its
/// MAC header) with `protocol` and the network header at `net_off`.
pub fn ip_check_defrag(
    net_ns_id: u64,
    iface_in: &str,
    frame: &[u8],
    net_off: usize,
    protocol: u16,
    user: DefragUser,
) -> CheckDefrag {
    if protocol != 0x0800 {
        return CheckDefrag::Pass;
    }
    let Some(iph) = frame.get(net_off..net_off + IPV4_MIN_HDR) else {
        return CheckDefrag::Pass;
    };
    let ihl = usize::from(iph[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HDR || iph[0] >> 4 != 4 {
        return CheckDefrag::Pass;
    }
    let len = usize::from(u16::from_be_bytes([iph[2], iph[3]]));
    if frame.len() < net_off + len || len < ihl {
        return CheckDefrag::Pass;
    }
    let word = u16::from_be_bytes([iph[6], iph[7]]);
    if word & (IP_MF | IP_OFFSET) == 0 {
        return CheckDefrag::Pass;
    }
    // `pskb_trim_rcsum(skb, netoff + len)`, then `ip_defrag`.
    let now = narf_scheduler::narf_time::monotonic_ns();
    match defrag(
        now,
        net_ns_id,
        user,
        iface_in,
        &frame[net_off..net_off + len],
        false,
        &frame[..net_off],
    ) {
        Some(r) => {
            let mut whole = r.head_mac;
            whole.extend_from_slice(&r.packet);
            CheckDefrag::Whole(whole)
        }
        None => CheckDefrag::Stolen,
    }
}

/// `ip_defrag(net, skb, user)`; `mac` is the fragment's MAC header (kept
/// for an AF_PACKET queue's head).
fn defrag(
    now_ns: u64,
    net_ns_id: u64,
    user: DefragUser,
    iface_in: &str,
    packet: &[u8],
    csum_unnecessary: bool,
    mac: &[u8],
) -> Option<Reassembled> {
    let (hdr, payload) = split(packet)?;
    let key = FragKey {
        saddr: [hdr[12], hdr[13], hdr[14], hdr[15]],
        daddr: [hdr[16], hdr[17], hdr[18], hdr[19]],
        id: u16::from_be_bytes([hdr[4], hdr[5]]),
        protocol: hdr[9],
        user,
    };

    let mut all = FQDIRS.lock();
    let dir = all.entry(net_ns_id).or_insert_with(Fqdir::new);
    dir.stats.reqds += 1;

    // `inet_frag_find`: over the high threshold, nothing is looked up or
    // created.
    if dir.high_thresh == 0 || dir.mem > dir.high_thresh {
        dir.stats.fails += 1;
        return None;
    }
    if let crate::tcb_map::Entry::Vacant(slot) = dir.queues.entry(key) {
        // `inet_frag_alloc` charges the queue itself (`f->qsize`).
        let qsize = core::mem::size_of::<Queue>();
        slot.insert(Queue {
            runs: Runs::new(),
            len: 0,
            meat: 0,
            first_in: false,
            last_in: false,
            head_hdr: Vec::new(),
            head_len: 0,
            iif: String::new(),
            ecn: 0,
            max_size: 0,
            max_df_size: 0,
            created_ns: now_ns,
            mem: qsize,
            timer: FragTimerHandle::armed(net_ns_id, key),
            head_mac: Vec::new(),
            sec_path: SecPathSas::default(),
            csum_none: false,
        });
        dir.mem += qsize;
        QUEUE_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    let whole = frag_queue(dir, key, iface_in, hdr, payload, csum_unnecessary, mac)?;
    drop(all);
    ip_frag_reasm(net_ns_id, whole)
}

/// Split a validated IPv4 packet into header and (Total-Length-trimmed)
/// payload.
fn split(packet: &[u8]) -> Option<(&[u8], &[u8])> {
    if packet.len() < IPV4_MIN_HDR {
        return None;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if ihl < IPV4_MIN_HDR || total < ihl || total > packet.len() {
        return None;
    }
    Some((&packet[..ihl], &packet[ihl..total]))
}

/// `ip_frag_queue`. Returns the queue, which is unhashed then, once all of the
/// datagram is there.
fn frag_queue(
    dir: &mut Fqdir,
    key: FragKey,
    iface_in: &str,
    hdr: &[u8],
    payload: &[u8],
    csum_unnecessary: bool,
    mac: &[u8],
) -> Option<Queue> {
    let ihl = hdr.len();
    let tos = hdr[1];
    let frag_word = u16::from_be_bytes([hdr[6], hdr[7]]);
    let ecn = 1u8 << (tos & 0x03);
    let offset = ((frag_word & IP_OFFSET) as usize) << 3;
    let mut end = offset + payload.len();

    let q = dir.queues.get_mut(&key)?;
    let mut discard = false;
    if frag_word & IP_MF == 0 {
        // The final fragment: data already beyond its end, or a different
        // end from an earlier final fragment, is corruption.
        if end < q.len || (q.last_in && end != q.len) {
            discard = true;
        } else {
            q.last_in = true;
            q.len = end;
        }
    } else {
        // Non-final fragments carry a multiple of 8 bytes; Linux trims the
        // excess rather than dropping the fragment.
        end &= !7;
        if end > q.len {
            if q.last_in {
                discard = true;
            } else {
                q.len = end;
            }
        }
    }
    if !discard && end == offset {
        discard = true;
    }
    if discard {
        dir.kill(&key);
        dir.stats.fails += 1;
        return None;
    }
    let data = &payload[..end - offset];

    // What this machine sends came through no SA.
    let sec_path = match key.user {
        DefragUser::ConntrackOut => SecPathSas::default(),
        _ => current_sas(),
    };
    match queue_insert(&mut q.runs, &mut q.sec_path, sec_path, offset, end, data) {
        Insert::Ok => {}
        // `IPFRAG_DUP`: drop the skb, keep the queue.
        Insert::Dup | Insert::NoMemory => return None,
        // `IPFRAG_OVERLAP`: ReasmOverlaps (netstat) and the whole queue goes.
        Insert::Overlap | Insert::MixedSecPath => {
            dir.stats.overlaps += 1;
            dir.kill(&key);
            dir.stats.fails += 1;
            return None;
        }
    }

    if q.iif != iface_in {
        q.iif = String::from(iface_in);
    }
    q.meat += data.len();
    q.ecn |= ecn;
    q.csum_none |= !csum_unnecessary;
    let charge = ihl + data.len() + SKB_TRUESIZE_OVERHEAD;
    q.mem += charge;
    dir.mem += charge;
    if offset == 0 {
        q.first_in = true;
        q.head_hdr = hdr.to_vec();
        q.head_len = data.len();
        if key.user.has_frames() {
            q.head_mac = mac.to_vec();
        }
    }
    let fragsize = data.len() + ihl;
    if fragsize > q.max_size {
        q.max_size = fragsize;
    }
    if frag_word & IP_DF != 0 && fragsize > q.max_df_size {
        q.max_df_size = fragsize;
    }

    if !(q.first_in && q.last_in && q.meat == q.len) {
        return None;
    }

    let q = dir.queues.remove(&key)?;
    dir.mem = dir.mem.saturating_sub(q.mem);
    QUEUE_COUNT.fetch_sub(1, Ordering::Relaxed);
    Some(q)
}

/// `ip_frag_reasm`: the datagram whose fragments are all in `q`, counted
/// (ReasmOKs, ReasmFails).
fn ip_frag_reasm(net_ns_id: u64, q: Queue) -> Option<Reassembled> {
    let whole = whole_datagram(q);
    if let Some(dir) = FQDIRS.lock().get_mut(&net_ns_id) {
        match whole {
            Some(_) => dir.stats.oks += 1,
            None => dir.stats.fails += 1,
        }
    }
    whole
}

fn whole_datagram(q: Queue) -> Option<Reassembled> {
    let ecn_bits = ip_frag_ecn_table(q.ecn);
    if ecn_bits == 0xff {
        return None;
    }
    let head_ihl = q.head_hdr.len();
    let len = head_ihl + q.len;
    if len > 65535 {
        // `-E2BIG`: "Oversized IP packet".
        return None;
    }
    let mut out = assemble(&q.head_hdr, &q.runs, q.len)?;
    out[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    out[1] |= ecn_bits;
    // DF survives only when the largest fragment carried it, so a forwarded
    // refragmentation never emits DF pieces bigger than the sender's.
    let frag_off = if q.max_df_size == q.max_size {
        IP_DF
    } else {
        0
    };
    out[6..8].copy_from_slice(&frag_off.to_be_bytes());
    out[10..12].copy_from_slice(&[0, 0]);
    let cs = ip_checksum(&out[..head_ihl]);
    out[10..12].copy_from_slice(&cs.to_be_bytes());
    Some(Reassembled {
        packet: out,
        csum_unnecessary: !q.csum_none,
        head_mac: q.head_mac,
        frag_max_size: q.max_size,
    })
}

/// One expired queue that owes the sender an ICMP error.
#[derive(Debug)]
struct Expired {
    net_ns_id: u64,
    iif: String,
    /// The offset-0 fragment as received: header + its own payload, as far as an
    /// error quotes it.
    head: Vec<u8>,
}

/// The locked half of `ip_expire` for the queue at `key`: unhash it, count
/// the timeout, and return the ICMP error it owes the sender, if any.
fn expire_queue(net_ns_id: u64, dir: &mut Fqdir, key: &FragKey) -> Option<Expired> {
    let mut q = dir.queues.remove(key)?;
    dir.mem = dir.mem.saturating_sub(q.mem);
    QUEUE_COUNT.fetch_sub(1, Ordering::Relaxed);
    dir.stats.fails += 1;
    dir.stats.timeout += 1;
    // `frag_expire_skip_icmp(IP_DEFRAG_AF_PACKET)`.
    if !q.first_in || key.user.has_frames() {
        return None;
    }
    // The head is the lowest run; offset 0 is in it.
    let first = q.runs.get(&0)?.pieces.first()?;
    let mut head = q.head_hdr.clone();
    head.extend_from_slice(&first[..q.head_len.min(first.len()).min(ICMP_ERROR_QUOTE_MAX)]);
    Some(Expired {
        net_ns_id,
        iif: core::mem::take(&mut q.iif),
        head,
    })
}

/// `ip_expire` for every queue created at least [`IPFRAG_TIME_NS`] before
/// `now_ns`, whatever its timer says (tests drive the clock by hand; the
/// queues' own timers expire them in normal operation). Returns how many
/// queues expired.
#[doc(hidden)]
pub fn expire_at(now_ns: u64) -> usize {
    let mut owed: TcbChunks<Expired> = TcbChunks::new();
    let mut expired = 0;
    {
        let mut all = FQDIRS.lock();
        for (&net_ns_id, dir) in all.iter_mut() {
            let dead: TcbChunks<FragKey> = dir
                .queues
                .iter()
                .filter(|(_, q)| now_ns.saturating_sub(q.created_ns) >= IPFRAG_TIME_NS)
                .map(|(k, _)| *k)
                .collect();
            for key in dead {
                if !dir.queues.contains_key(&key) {
                    continue;
                }
                expired += 1;
                if let Some(e) = expire_queue(net_ns_id, dir, &key) {
                    owed.push(e);
                }
            }
        }
    }
    // Sent with the lock dropped: the ICMP path takes the iface and ARP
    // locks and transmits.
    for e in owed {
        send_reasm_timeout(&e);
    }
    expired
}

/// The tail of `ip_expire`: re-route the head, then `icmp_send(head,
/// ICMP_TIME_EXCEEDED, ICMP_EXC_FRAGTIME, 0)` with `__icmp_send`'s gates.
fn send_reasm_timeout(e: &Expired) {
    use crate::pkt_icmp_extra::{build_time_exceeded, TE_FRAGMENT_REASSEMBLY_TIMEOUT};
    let head = &e.head;
    if head.len() < IPV4_MIN_HDR {
        return;
    }
    let ihl = ((head[0] & 0x0F) as usize) * 4;
    let src = [head[12], head[13], head[14], head[15]];
    let dst = [head[16], head[17], head[18], head[19]];
    // `head->dev = dev_get_by_index_rcu(net, qp->iif)`: gone → no ICMP.
    match crate::iface::lookup_in(e.net_ns_id, &e.iif) {
        Some(dev) if dev.net_ns_id == e.net_ns_id => {}
        _ => return,
    }
    // `ip_route_input_noref` again: only an end host answers, which this is
    // not for what it forwards.
    if !crate::ip_local::deliver_locally_in(e.net_ns_id, dst) {
        return;
    }
    // `__icmp_send`: no errors about broadcast/multicast destinations ...
    if crate::ip_local::is_limited_broadcast(dst)
        || crate::ip_local::is_multicast(dst)
        || crate::ip_local::is_broadcast_or_multicast_on(&e.iif, dst)
    {
        return;
    }
    // ... nor about non-first fragments, bogus sources, or ICMP errors.
    if !crate::ip_forward::icmp_error_permitted(head, ihl) {
        return;
    }
    let tell = crate::ip_forward::Tell {
        net_ns_id: e.net_ns_id,
        to: crate::ipv4::Ipv4Addr(src),
        from: Some(dst),
        iif: Some(&e.iif),
        mark: 0,
        about: None,
        known: crate::ip_srr::ALL,
    };
    let error = build_time_exceeded(TE_FRAGMENT_REASSEMBLY_TIMEOUT, head);
    crate::ip_forward::send_icmp_error(&tell, error);
}

/// `/proc/net/snmp` reassembly counters for `net_ns_id`.
pub fn stats_in(net_ns_id: u64) -> ReasmStats {
    FQDIRS
        .lock()
        .get(&net_ns_id)
        .map(|d| d.stats)
        .unwrap_or_default()
}

/// `fqdir_exit`: a dead namespace's queues are freed without ICMP.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    let dir = FQDIRS.lock().remove(&net_ns_id);
    if let Some(dir) = dir {
        QUEUE_COUNT.fetch_sub(dir.queues.len(), Ordering::Relaxed);
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    crate::icmp_limit::__reset_for_test();
    FQDIRS.lock().clear();
    QUEUE_COUNT.store(0, Ordering::Relaxed);
}

/// Write `net.ipv4.ipfrag_high_thresh` for `net_ns_id`.
#[doc(hidden)]
pub fn __set_high_thresh_for_test(net_ns_id: u64, bytes: usize) {
    FQDIRS
        .lock()
        .entry(net_ns_id)
        .or_insert_with(Fqdir::new)
        .high_thresh = bytes;
}

/// Datagrams of `net_ns_id` that wait for more fragments, and their bytes.
pub fn usage_in(net_ns_id: u64) -> (usize, usize) {
    FQDIRS
        .lock()
        .get(&net_ns_id)
        .map_or((0, 0), |d| (d.queues.len(), d.mem))
}
