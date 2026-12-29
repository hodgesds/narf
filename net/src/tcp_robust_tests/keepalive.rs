// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `SO_KEEPALIVE`: when a quiet peer is asked for a sign of life, and when it is given up.

use narf_lib::errno;

use super::*;
use crate::tcp::core::{TCP_KEEPALIVE, TCP_KEEPIDLE, TCP_USER_TIMEOUT};
use crate::tcp::keepalive::__quiet_for;
use crate::tcp::state_machine::Shutdown;

const LOCAL: [u8; 4] = [10, 0, 138, 1];
const PORT: u16 = 40_320;
/// SND.UNA and RCV.NXT of a connection of [`established`].
const UNA: u32 = 0x10000;
const RCV: u32 = 0x20000;
const SECOND: u64 = 1_000_000_000;

/// Run `test` on a connection of a fresh stack that probes after a second, given the peer
/// and its id.
fn on_connection(
    name: &'static str,
    test: fn([u8; 4], u32) -> Result<(), &'static str>,
) -> TestResult {
    let peer = reset(name, LOCAL);
    let id = established(LOCAL, PORT, peer, 80);
    keepalive_idle(id);
    let result = test(peer, id);
    tcp_core::release(id);
    tcp_core::__reset_for_test();
    iface::unregister(name);
    let _ = drain();
    verdict(result)
}

/// The peer has been quiet for `secs` seconds when the timer expires. The answer is what
/// was sent: sequence numbers, flags, and how much data.
fn expire(id: u32, secs: u64) -> Vec<(u32, u8, usize)> {
    let _ = drain();
    let _ = __with_tcb_mut(id, |t| __quiet_for(t, secs * SECOND));
    tick(id);
    let frames = drain();
    tcp_frames(&frames)
        .iter()
        .map(|f| (frame_seq_ack(f).0, frame_flags(f), frame_payload_len(f)))
        .collect()
}

/// Milliseconds until the timer expires.
fn timer(id: u32) -> Option<u64> {
    let now = narf_scheduler::narf_time::now_cycles();
    __with_tcb(id, |t| t.keepalive_deadline_cycles)
        .filter(|&deadline| deadline != 0)
        .map(|at| narf_scheduler::narf_time::cycles_to_ns(at.saturating_sub(now)) / 1_000_000)
}

/// A bare ACK of the peer.
fn answer(peer: [u8; 4], ack: u32) {
    inject(Seg {
        flags: FLAG_ACK,
        ack,
        ..syn(LOCAL, PORT, peer, 80, RCV)
    });
}

/// `tcp_keepalive_timer` in FIN-WAIT-2: an application that only shut down its side still
/// learns that the peer is gone. The peer is told with a reset.
fn smoke_keepalive_runs_after_our_fin() -> TestResult {
    on_connection("tcp-rob-kafin", |peer, id| {
        let _ = tcp_core::shutdown(id, Shutdown::Write);
        answer(peer, UNA + 1);
        check(
            __with_tcb(id, |t| t.state) == Some(TcpState::FinWait2),
            "setup: the FIN was not acknowledged",
        )?;
        for _ in 0..3 {
            check(
                expire(id, 10) == [(UNA, FLAG_ACK, 0)],
                "no probe with an old sequence number in FIN-WAIT-2",
            )?;
        }
        let mut sent = Vec::new();
        let grown = counted([Mib::AbortOnTimeout, Mib::KeepAlive], || {
            sent = expire(id, 10);
        });
        check(
            grown == [1, 0] && sent == [(UNA + 1, FLAG_RST | FLAG_ACK, 0)],
            "a peer that is gone was not given up with a reset",
        )?;
        check(
            recv_errno(id, &mut [0u8; 4]) == Err(errno::ETIMEDOUT as i32),
            "the application was not told of the timeout",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_keepalive_runs_after_our_fin);

/// "It is alive without keepalive": while something of ours is unacknowledged nothing is
/// probed, and the timer starts over. Data from the peer is a sign of life as an ACK is.
fn smoke_keepalive_waits_for_what_is_outstanding() -> TestResult {
    on_connection("tcp-rob-kaout", |peer, id| {
        let _ = send(id, b"data");
        check(
            expire(id, 10).is_empty() && matches!(timer(id), Some(900..=1_000)),
            "a probe went out with data outstanding, or the timer stopped",
        )?;
        answer(peer, UNA + 4);
        check(
            expire(id, 10) == [(UNA + 3, FLAG_ACK, 0)],
            "no probe once everything was acknowledged",
        )?;
        let _ = __with_tcb_mut(id, |t| {
            t.loss.probes_out = 0;
            __quiet_for(t, 10 * SECOND);
            t.last_data_cycles = narf_scheduler::narf_time::now_cycles();
        });
        let _ = drain();
        tick(id);
        check(
            drain().is_empty() && matches!(timer(id), Some(900..=1_000)),
            "a peer that sent data a moment ago was probed",
        )
    })
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_keepalive_waits_for_what_is_outstanding
);

/// With `TCP_USER_TIMEOUT` the time decides and not the number of probes: the connection
/// lasts until it is over, and then ends with one unanswered probe.
fn smoke_user_timeout_bounds_keepalive() -> TestResult {
    on_connection("tcp-rob-kauto", |_, id| {
        let _ = tcp_core::setsockopt_int(id, TCP_USER_TIMEOUT, 20_000);
        for _ in 0..6 {
            check(
                expire(id, 19).len() == 1 && lookup_tcb(id).is_some(),
                "the number of probes ended a connection with TCP_USER_TIMEOUT",
            )?;
        }
        let _ = __with_tcb_mut(id, |t| t.loss.probes_out = 0);
        check(
            expire(id, 21) == [(UNA - 1, FLAG_ACK, 0)] && lookup_tcb(id).is_some(),
            "the peer was given up without a single probe",
        )?;
        let _ = expire(id, 21);
        check(
            lookup_tcb(id).is_none(),
            "a connection outlived TCP_USER_TIMEOUT",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_user_timeout_bounds_keepalive);

/// `SO_KEEPALIVE` starts the timer and stops it, `TCP_KEEPIDLE` sets it again. A
/// connection that nobody has accepted yet has both from its listener.
fn smoke_keepalive_options_drive_the_timer() -> TestResult {
    on_connection("tcp-rob-kaopt", |peer, id| {
        let set = |id, name, value| tcp_core::setsockopt_int(id, name, value);
        let _ = set(id, TCP_KEEPALIVE, 0);
        check(
            timer(id).is_none(),
            "the timer runs on without SO_KEEPALIVE",
        )?;
        let _ = __with_tcb_mut(id, |t| __quiet_for(t, 0));
        let _ = set(id, TCP_KEEPALIVE, 1);
        let _ = set(id, TCP_KEEPIDLE, 100);
        check(
            matches!(timer(id), Some(99_000..=100_000)),
            "TCP_KEEPIDLE did not set the timer",
        )?;
        let listener =
            tcp_core::listen_on_in(0, [0; 4], 7_971, 4, 0).map_err(|()| "setup: listen failed")?;
        let _ = set(listener, TCP_KEEPALIVE, 1);
        let _ = set(listener, TCP_KEEPIDLE, 50);
        check(
            timer(listener).is_none(),
            "a listener has a keepalive timer",
        )?;
        let _ = drain();
        inject(syn(LOCAL, 7_971, peer, 81, 100));
        let frames = drain();
        let iss = match tcp_frames(&frames)[..] {
            [f] => frame_seq_ack(f).0,
            _ => return Err("setup: no SYN-ACK"),
        };
        inject(Seg {
            flags: FLAG_ACK,
            ack: iss.wrapping_add(1),
            ..syn(LOCAL, 7_971, peer, 81, 101)
        });
        let child = tcp_core::accept(listener)
            .ok()
            .flatten()
            .ok_or("setup: no connection")?;
        check(
            matches!(timer(child), Some(49_000..=50_000)),
            "a connection does not have the keepalive timer of its listener",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_keepalive_options_drive_the_timer);
