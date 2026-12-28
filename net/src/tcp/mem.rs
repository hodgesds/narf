// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp_input.c (tcp_try_rmem_schedule,
// tcp_prune_queue, tcp_prune_ofo_queue, tcp_data_queue), net/ipv4/tcp.c
// (tcp_wmem_schedule, tcp_orphan_count_sum, tcp_check_oom), net/ipv4/tcp_timer.c
// (tcp_out_of_resources), net/core/stream.c (sk_stream_wait_memory).

//! What the buffers of a connection may take.
//!
//! A connection holds pages ([`crate::sk_mem`]) for the storage of its two
//! buffers, not for the bytes in them: a buffer that has room takes more without
//! asking, and [`super::socket_buf::ring_trim`] frees what an emptied one has.
//! Whoever lets a buffer grow asks here first, whoever took something out calls
//! [`settle`].
//!
//! - A send that gets no memory queues what fits, and up to `tcp_wmem[0]` in any
//!   case, so that every connection goes on. A writer that got nothing waits for
//!   an ACK, or for up to a fifth of a second.
//! - A segment that `sk_rcvbuf` has no room for, with what the pieces past a gap
//!   take, has those joined that touch. If that is not enough, or there is no
//!   memory, it costs the out-of-order data after it. If that is not enough
//!   either it is dropped, unless the reader has nothing at all to read, and the
//!   ACK closes the window: the peer probes, and does not take it for a loss.

use core::sync::atomic::{AtomicI64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4::{TCP_MAX_ORPHANS, TCP_WMEM_MIN};
use narf_memory::PAGE_SIZE;
use narf_scheduler::narf_time;

use super::congestion::seq_leq;
use super::core::Tcb;
use super::mib::{self, Mib};
use super::socket_buf::OFO_RUN_OVERHEAD;
use crate::sk_mem::{count, MemMib, Want, TCP_MEM};

/// `HZ / 5`, the longest wait of `sk_stream_wait_memory` for memory alone.
const MEMORY_WAIT_NS: u64 = 200_000_000;

/// Storage of both buffers.
fn held(t: &Tcb) -> usize {
    t.send_buf.capacity() + t.recv_buf.capacity()
}

/// The buffers changed: hold what they take now.
pub(super) fn settle(t: &mut Tcb) {
    let held = held(t);
    t.mem.hold_anyway(held);
    t.mem.release_to(held, 0);
}

#[doc(hidden)]
pub fn __settle_for_test(t: &mut Tcb) {
    settle(t);
}

/// `tcp_sendmsg_locked`'s copy into the send buffer: queue as much of `data` as
/// `SO_SNDBUF` and the memory allow. Returns how much that was.
pub(super) fn queue_to_send(t: &mut Tcb, data: &[u8]) -> usize {
    let mut n = data
        .len()
        .min(t.send_buf.limit.saturating_sub(t.send_buf.len()));
    let mut capacity = t.send_buf.capacity_for(n);
    loop {
        let growth = capacity - t.send_buf.capacity();
        if growth == 0 {
            break;
        }
        let total = held(t) + growth;
        let want = Want::Send {
            queued: t.send_buf.len(),
            size: n,
            sndbuf: &mut t.send_buf.limit,
            locked: t.sndbuf_locked,
        };
        if t.mem.hold(total, want) {
            t.send_buf.reserve(capacity);
            break;
        }
        // Less, and without room for more.
        let need = t.send_buf.len() + n;
        if capacity > need {
            capacity = need;
        } else if n > PAGE_SIZE as usize {
            n /= 2;
            capacity = (t.send_buf.len() + n).max(t.send_buf.capacity());
        } else {
            // `tcp_wmem_schedule`: a connection with less than `tcp_wmem[0]`
            // queued gets that much, or it might never go on.
            let len = t.send_buf.len();
            let least = TCP_WMEM_MIN.load(Ordering::Relaxed) as usize;
            n = n.min((t.send_buf.capacity() - len).max(least.saturating_sub(len)));
            t.send_buf.reserve(len + n);
            break;
        }
    }
    if n != 0 {
        t.mem_wait_deadline_cycles = 0;
    } else if !data.is_empty() && t.send_buf.len() < t.send_buf.limit {
        wait_for_memory(t);
    }
    t.send_buf.push(&data[..n]);
    settle(t);
    n
}

/// `sk_stream_wait_memory` with room in the send buffer: the writer waits for an
/// ACK or a while, whichever is first.
#[cold]
fn wait_for_memory(t: &mut Tcb) {
    let now = narf_time::now_cycles();
    let wait = narf_time::ns_to_cycles(MEMORY_WAIT_NS / 100 + now % MEMORY_WAIT_NS);
    t.mem_wait_deadline_cycles = now.wrapping_add(wait).max(1);
    t.tcp_timer_reduce();
}

/// For a writer that got nothing, and holds no lock: whether it found no memory
/// ([`wait_for_memory`]) and there is some now, because its cgroup gave clean
/// page cache back. Linux reclaims within the charge (GFP_KERNEL).
#[cold]
pub(super) fn made_room(t: &IrqSafeSpinLock<Tcb>) -> bool {
    /// Pages for [`super::socket_buf`]'s next growth, or a part of it.
    const ROOM: u32 = 16;
    let memcg = {
        let t = t.lock();
        if t.mem_wait_deadline_cycles == 0 {
            return false;
        }
        t.mem.memcg()
    };
    memcg.make_room(ROOM)
}

/// The wait for memory is over, if there was one.
pub(super) fn end_memory_wait(t: &mut Tcb, now_cycles: u64) {
    if t.mem_wait_deadline_cycles != 0 && now_cycles >= t.mem_wait_deadline_cycles {
        t.mem_wait_deadline_cycles = 0;
    }
}

/// `tcp_data_queue`: whether `len` bytes from `seq` on, which are about to be
/// queued, may be. `false` drops the segment, and an ACK says that it has not
/// arrived and that the window is closed.
pub(super) fn may_queue_segment(t: &mut Tcb, seq: u32, len: usize) -> bool {
    if seq_leq(seq.wrapping_add(len as u32), t.rcv_nxt) {
        // Nothing new, so nothing to queue.
        return true;
    }
    let in_order = seq_leq(seq, t.rcv_nxt);
    let window = t.recv_buf.window();
    if !in_order && seq.wrapping_sub(t.rcv_nxt) >= window {
        // Out of the window, so it is not queued either.
        return true;
    }
    let len = len.min(window as usize);
    let mut capacity = t.recv_buf.capacity_for(len);
    if t.mem.under_pressure() {
        capacity = capacity.min(t.recv_buf.in_order_capacity().max(need_in_order(t, len)));
    }
    let growth = if in_order {
        capacity - t.recv_buf.in_order_capacity()
    } else {
        len + OFO_RUN_OVERHEAD
    };
    let ok = hold_for_segment(t, seq, len, growth, in_order);
    if ok && in_order {
        t.recv_buf.reserve(capacity);
    }
    ok
}

/// The storage that `len` more bytes in order need at least.
fn need_in_order(t: &Tcb, len: usize) -> usize {
    t.recv_buf.in_order_len() + len
}

/// [`count`] for the connection `t`. One that was removed counts nothing: its
/// namespace may be gone, and the counters would come back and stay.
fn count_for(t: &Tcb, f: impl FnOnce(&mut MemMib)) {
    if !t.removed {
        count(t.net_ns_id, f);
    }
}

/// Whether the buffer may take a segment of `len` bytes, for which it needs
/// `growth` bytes more: its memory is held then.
fn has_room(t: &mut Tcb, len: usize, growth: usize, in_order: bool) -> bool {
    let total = held(t) + growth;
    let queued = t.recv_buf.queued();
    t.recv_buf.can_ingest(len, in_order) && t.mem.hold(total, Want::Receive { queued })
}

/// `tcp_try_rmem_schedule`, and what its callers do when it fails.
fn hold_for_segment(t: &mut Tcb, seq: u32, len: usize, growth: usize, in_order: bool) -> bool {
    if has_room(t, len, growth, in_order) {
        return true;
    }
    count_for(t, |c| c.tcp_prune_called += 1);
    // `tcp_prune_queue`.
    if !t.recv_buf.can_ingest(len, in_order) {
        let joined = t.recv_buf.collapse_out_of_order();
        if joined != 0 {
            mib::count(t, Mib::RcvCollapsed, joined);
            settle(t);
            if has_room(t, len, growth, in_order) {
                return true;
            }
        }
    }
    // `tcp_prune_ofo_queue`.
    let mut pruned = false;
    while t.recv_buf.prune_out_of_order(seq, t.rcv_nxt) {
        if !pruned {
            pruned = true;
            count_for(t, |c| c.tcp_ofo_pruned += 1);
        }
        // `tcp_sack_reset`: a peer must not count on what is gone, and to go
        // through all that is left would cost as much as there is of it.
        t.sack_book.clear();
        settle(t);
        if has_room(t, len, growth, in_order) {
            return true;
        }
    }
    count_for(t, |c| c.tcp_rcv_pruned += 1);
    if in_order && !t.recv_buf.has_data() {
        // `sk_forced_mem_schedule`: or the connection would never go on.
        let total = held(t) + growth;
        t.mem.hold_anyway(total);
        return true;
    }
    // `ICSK_ACK_NOMEM`.
    t.ack_no_memory = in_order;
    count_for(t, |c| {
        if in_order {
            c.tcp_rcvq_drop += 1;
        } else {
            c.tcp_ofo_drop += 1;
        }
    });
    false
}

/// `__tcp_select_window`: the window to offer. Short of memory it does not grow
/// past four segments while the buffer is half full, but what has been offered
/// stays so.
pub(super) fn offered_window(t: &Tcb) -> u32 {
    let free = t.recv_buf.window();
    if free as usize >= t.recv_buf.limit / 2 || !t.mem.under_pressure() {
        return free;
    }
    let offered = t.rcv_adv.wrapping_sub(t.rcv_nxt);
    let offered = if (offered as i32) < 0 { 0 } else { offered };
    let few = 4 * u32::from(t.opts.our_mss);
    free.min(few.max(offered))
}

/// `tcp_should_expand_sndbuf`, as far as memory goes.
pub(super) fn may_expand_sndbuf(t: &Tcb) -> bool {
    !t.mem.under_pressure() && TCP_MEM.below_low_mark()
}

// ── Orphans ─────────────────────────────────────────────────────────

/// `tcp_orphan_count`.
static ORPHANS: AtomicI64 = AtomicI64::new(0);

/// A connection that its process has closed and that still has data or a FIN to
/// send. TIME-WAIT, and FIN-WAIT-2 with a deadline, are not among them.
#[derive(Debug)]
pub struct Orphan(());

impl Orphan {
    pub(super) fn new() -> Self {
        ORPHANS.fetch_add(1, Ordering::Relaxed);
        Self(())
    }
}

impl Drop for Orphan {
    fn drop(&mut self) {
        ORPHANS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// `tcp_orphan_count_sum`.
pub fn orphans() -> u64 {
    ORPHANS.load(Ordering::Relaxed).max(0) as u64
}

/// `tcp_check_oom`: whether orphan `t` has to go, because there are more than
/// `tcp_max_orphans` or it has data and the connections hold more than
/// `tcp_mem[2]`. With a `shift` of 1 it goes at half as many. Counted when so.
pub(super) fn orphan_must_go(t: &Tcb, shift: u32) -> bool {
    // `SOCK_MIN_SNDBUF`.
    const LEAST: usize = 4608;
    let too_many = orphans() << shift > u64::from(TCP_MAX_ORPHANS.load(Ordering::Relaxed));
    let must = too_many || (t.send_buf.len() > LEAST && TCP_MEM.past_hard_limit());
    if must {
        count_for(t, |c| c.tcp_abort_on_memory += 1);
    }
    must
}
