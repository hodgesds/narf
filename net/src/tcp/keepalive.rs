// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/tcp_timer.c (tcp_keepalive_timer, tcp_set_keepalive),
// net/ipv4/tcp.c (tcp_sock_set_keepidle_locked), include/net/tcp.h
// (keepalive_time_elapsed) of v7.4.

//! `SO_KEEPALIVE`: whether a peer that has been quiet for long is still there.
//!
//! A connection that has had neither data nor an ACK for `TCP_KEEPIDLE` seconds sends a
//! probe, and then one every `TCP_KEEPINTVL` seconds. Any answer ends that. Without one,
//! `TCP_KEEPCNT` probes or `TCP_USER_TIMEOUT` end the connection: it is reset, and the
//! application gets `ETIMEDOUT`, or what the network said about the peer. In every state
//! in which a connection is open, also after our FIN.
//!
//! While something of ours is on its way or waits to be sent there are no probes. The
//! retransmission and the window probes notice a peer that is gone.

use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time;

use super::core::{self as tcp_core, Tcb};
use super::mib::{self, Mib};
use super::recovery::{self, RESOURCE_PROBE_INTERVAL_NS};
use super::state_machine::{DropCause, TcpState};
use super::tunables;

/// `tcp_reset_keepalive_timer`.
fn expire_in(t: &mut Tcb, ns: u64) {
    t.keepalive_deadline_cycles = narf_time::now_cycles()
        .wrapping_add(narf_time::ns_to_cycles(ns))
        .max(1);
    t.tcp_timer_reduce();
}

/// `keepalive_time_elapsed`: since the peer was last heard from.
fn elapsed_ns(t: &Tcb) -> u64 {
    let now = narf_time::now_cycles();
    let since = |stamp: u64| now.wrapping_sub(stamp);
    let ack = since(t.last_progress_cycles);
    narf_time::cycles_to_ns(ack.min(since(t.last_data_cycles)))
}

/// Whether the timer runs in this state, once something arms it.
fn runs(t: &Tcb) -> bool {
    !matches!(
        t.state,
        TcpState::Closed | TcpState::Listen | TcpState::TimeWait
    )
}

/// The connection is open from now on (`tcp_finish_connect`,
/// `tcp_create_openreq_child`).
pub(super) fn connected(t: &mut Tcb) {
    t.last_data_cycles = narf_time::now_cycles();
    super::traffic::connected(t);
    let idle = tunables::keepalive_idle_ns(t);
    if t.keepalive_enabled {
        expire_in(t, idle);
    }
}

/// `SO_KEEPALIVE` (`tcp_set_keepalive`).
pub(super) fn switch(t: &mut Tcb, on: bool) {
    let idle = tunables::keepalive_idle_ns(t);
    let was = core::mem::replace(&mut t.keepalive_enabled, on);
    if !on {
        t.keepalive_deadline_cycles = 0;
    } else if !was && runs(t) {
        expire_in(t, idle);
    }
}

/// `TCP_KEEPIDLE` has a new value (`tcp_sock_set_keepidle_locked`).
pub(super) fn idle_time_set(t: &mut Tcb) {
    if t.keepalive_enabled && runs(t) {
        let left = tunables::keepalive_idle_ns(t).saturating_sub(elapsed_ns(t));
        expire_in(t, left);
    }
}

/// What the timer finds when it expires.
enum Due {
    Nothing,
    Probe,
    /// The peer is gone.
    Dead,
}

/// The timer's decision. It is armed again here, unless a probe follows.
fn decide(t: &mut Tcb) -> Due {
    if t.keepalive_deadline_cycles == 0 || narf_time::now_cycles() < t.keepalive_deadline_cycles {
        return Due::Nothing;
    }
    t.keepalive_deadline_cycles = 0;
    let waits_for_fin = t.state == TcpState::FinWait2 && t.orphan;
    if !t.keepalive_enabled || !runs(t) || t.state == TcpState::SynSent || waits_for_fin {
        return Due::Nothing;
    }
    let idle = tunables::keepalive_idle_ns(t);
    if !t.retx_queue.is_empty() || recovery::send_head(t) != 0 {
        // "It is alive without keepalive 8)"
        expire_in(t, idle);
        return Due::Nothing;
    }
    let elapsed = elapsed_ns(t);
    if elapsed < idle {
        expire_in(t, idle - elapsed);
        return Due::Nothing;
    }
    // "If the TCP_USER_TIMEOUT option is enabled, use that to determine when to
    // timeout instead."
    let dead = match t.user_timeout_ns {
        0 => t.loss.probes_out >= u32::from(tunables::keepalive_probes(t)),
        most => elapsed >= most && t.loss.probes_out > 0,
    };
    match dead {
        true => Due::Dead,
        false => Due::Probe,
    }
}

/// `tcp_keepalive_timer` of a connection that is open.
pub(super) fn tick(arc: &TcbArc<IrqSafeSpinLock<Tcb>>) {
    let due = decide(&mut arc.lock());
    match due {
        Due::Nothing => {}
        Due::Dead => {
            tcp_core::send_active_reset(arc);
            let err = {
                let t = arc.lock();
                mib::count(&t, Mib::AbortOnTimeout, 1);
                tcp_core::write_err(&t)
            };
            tcp_core::abort_tcb(arc, err, DropCause::KeepaliveDead);
        }
        Due::Probe => {
            // Counted before it is sent: the answer may be processed before the
            // connection is locked again.
            {
                let mut t = arc.lock();
                t.loss.probes_out = t.loss.probes_out.saturating_add(1);
                let next = tunables::keepalive_intvl_ns(&t);
                expire_in(&mut t, next);
            }
            if tcp_core::send_probe(arc, Mib::KeepAlive) {
                // "If keepalive was lost due to local congestion, try harder."
                let mut t = arc.lock();
                if t.keepalive_enabled && t.loss.probes_out != 0 {
                    t.loss.probes_out -= 1;
                    expire_in(&mut t, RESOURCE_PROBE_INTERVAL_NS);
                }
            }
        }
    }
}

/// Test-only: the peer has been quiet for `ns`, and the timer expires.
#[doc(hidden)]
pub fn __quiet_for(t: &mut Tcb, ns: u64) {
    // Subtraction wraps, as the timer's does: the machine may not have been up for as
    // long.
    let stamp = narf_time::now_cycles().wrapping_sub(narf_time::ns_to_cycles(ns));
    t.last_progress_cycles = stamp;
    t.last_data_cycles = stamp;
    t.keepalive_deadline_cycles = 1;
}
