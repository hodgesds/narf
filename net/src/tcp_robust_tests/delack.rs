// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! When what arrived is acknowledged: at once, with data of ours, or by the timer.

use narf_lib::sysctl::tcp as sysctls;

use super::*;
use crate::pkt_tcp::FLAG_PSH;
use crate::tcp::core::TCP_QUICKACK;
use crate::tcp::delack::__in_use;
use crate::tcp::state_machine::Shutdown;

const LOCAL: [u8; 4] = [10, 0, 140, 1];
const PORT: u16 = 40_340;
/// SND.UNA and RCV.NXT of a connection of [`established`].
const UNA: u32 = 0x10000;
const RCV: u32 = 0x20000;

/// Run `test` on a connection of a fresh stack, given the peer and its id.
fn on_connection(
    name: &'static str,
    test: fn([u8; 4], u32) -> Result<(), &'static str>,
) -> TestResult {
    let peer = reset(name, LOCAL);
    let id = established(LOCAL, PORT, peer, 80);
    let _ = __with_tcb_mut(id, |t| {
        t.rcv_wup = t.rcv_nxt;
        t.nagle_enabled = false;
    });
    let result = test(peer, id);
    sysctls::__reset_for_test();
    tcp_core::__reset_for_test();
    iface::unregister(name);
    let _ = drain();
    verdict(result)
}

/// What was sent since the last look: flags, bytes of data, and how much of the peer's
/// stream each segment acknowledges.
fn sent() -> Vec<(u8, usize, u32)> {
    let frames = drain();
    tcp_frames(&frames)
        .iter()
        .map(|f| {
            let ack = frame_seq_ack(f).1.wrapping_sub(RCV);
            (frame_flags(f), frame_payload_len(f), ack)
        })
        .collect()
}

/// The peer sends `len` bytes from `at` on. The answer is what goes out at once.
fn arrive(peer: [u8; 4], at: u32, len: usize, flags: u8) -> Vec<(u8, usize, u32)> {
    let data = [0x21; 1_460];
    let _ = drain();
    inject(Seg {
        flags: FLAG_ACK | flags,
        ack: UNA,
        payload: &data[..len],
        ..syn(LOCAL, PORT, peer, 80, RCV + at)
    });
    sent()
}

/// Cycle at which the timer sends the ACK.
fn timer(id: u32) -> Option<u64> {
    __with_tcb(id, |t| t.delayed_ack_deadline_cycles).filter(|&deadline| deadline != 0)
}

/// `tcp_event_data_recv`: the first sixteen segments are acknowledged one by one. The next
/// waits for `TCP_ATO_MIN`, 40 ms, and when nothing takes its ACK along until then, later
/// ones wait for twice as long.
fn smoke_first_segments_are_acknowledged_at_once() -> TestResult {
    use narf_scheduler::narf_time::{now_cycles, ns_to_cycles};

    on_connection("tcp-rob-quick", |peer, id| {
        for i in 0..16 {
            check(
                arrive(peer, 10 * i, 10, FLAG_PSH) == [(FLAG_ACK, 0, 10 * i + 10)],
                "one of the first segments had to wait for its ACK",
            )?;
        }
        // A gap between 20 and 40 ms grows the ATO. Give the peer a
        // known gap and check the deadline across the receive operation.
        let _ = __with_tcb_mut(id, |t| {
            t.last_data_cycles = now_cycles().saturating_sub(ns_to_cycles(50_000_000));
        });
        let wait = ns_to_cycles(40_000_000);
        let earliest = now_cycles() + wait;
        let reply = arrive(peer, 160, 10, FLAG_PSH);
        let latest = now_cycles() + wait;
        check(
            reply.is_empty() && timer(id).is_some_and(|at| (earliest..=latest).contains(&at)),
            "quick mode does not end, or the ACK does not wait for 40 ms",
        )?;
        let grown = counted([Mib::DelayedAcks], || send_owed_ack(id));
        check(
            grown == [1] && sent() == [(FLAG_ACK, 0, 170)] && timer(id).is_none(),
            "the timer did not send the ACK",
        )?;
        check(
            tcp_core::tcp_info(id).map(|info| info.ato_us) == Some(80_000),
            "an ACK that the timer had to send does not make the next wait longer",
        )
    })
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_first_segments_are_acknowledged_at_once
);

/// `tcp_event_data_sent`: once `tcp_pingpong_thresh` answers have followed the peer's data
/// at once, the ACKs wait for the next. `TCP_QUICKACK` reads as whether that is so, and
/// setting it sends the ACK that waits.
fn smoke_answers_take_the_acks_along() -> TestResult {
    on_connection("tcp-rob-pingpong", |peer, id| {
        let quick = || tcp_core::getsockopt_int(id, TCP_QUICKACK);
        let set = |value| tcp_core::setsockopt_int(id, TCP_QUICKACK, value);
        sysctls::INITIAL.pingpong_thresh.set(2);
        for (at, acks, after) in [(0, 1, 1), (10, 1, 0), (20, 0, 0)] {
            check(
                arrive(peer, at, 10, FLAG_PSH).len() == acks,
                "ping-pong mode does not go by tcp_pingpong_thresh",
            )?;
            let _ = send(id, b"reply");
            check(
                matches!(sent()[..], [(_, 5, ack)] if ack == at + 10) && quick() == Ok(after),
                "the answer did not take the ACK along",
            )?;
        }
        check(
            arrive(peer, 30, 10, FLAG_PSH).is_empty()
                && recv_errno(id, &mut [0; 64]) == Ok(40)
                && sent().is_empty()
                && set(1) == Ok(()),
            "an ACK in ping-pong mode did not wait",
        )?;
        let grown = counted([Mib::DelayedAcks], || tick(id));
        check(
            grown == [0] && sent() == [(FLAG_ACK, 0, 40)] && quick() == Ok(1),
            "TCP_QUICKACK did not send the ACK",
        )?;
        check(
            set(0) == Ok(()) && quick() == Ok(0) && arrive(peer, 40, 10, FLAG_PSH).is_empty(),
            "TCP_QUICKACK 0 did not enter ping-pong mode",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_answers_take_the_acks_along);

/// `__tcp_ack_snd_check` and `__tcp_cleanup_rbuf`: every second full segment is
/// acknowledged at once if the window moves on with it, and otherwise by the read that
/// makes room. A read that takes the last of a message sends its ACK.
fn smoke_acks_go_with_the_window_and_the_reader() -> TestResult {
    on_connection("tcp-rob-ackread", |peer, id| {
        let window = |bytes: u32, limit| {
            let _ = __with_tcb_mut(id, |t| {
                __in_use(t);
                t.recv_buf.limit = limit;
                t.rcv_space.locked = true;
                t.rcv_ssthresh = bytes;
                t.rcv_wnd = bytes;
                t.rcv_adv = t.rcv_nxt.wrapping_add(bytes);
                t.rcv_mwnd_seq = None;
            });
        };
        window(64_000, 256_000);
        check(
            arrive(peer, 0, 1_460, 0).is_empty()
                && arrive(peer, 1_460, 1_460, 0) == [(FLAG_ACK, 0, 2_920)],
            "the ACK of every second segment waits, or that of each does not",
        )?;
        let mut buf = vec![0; 4_000];
        check(
            recv_errno(id, &mut buf) == Ok(2_920) && sent().is_empty(),
            "a read acknowledged again what was acknowledged",
        )?;

        window(64_000, 64_000);
        check(
            arrive(peer, 2_920, 1_460, 0).is_empty() && arrive(peer, 4_380, 1_460, 0).is_empty(),
            "an ACK went out although the window does not move on",
        )?;
        check(
            recv_errno(id, &mut buf) == Ok(2_920) && sent() == [(FLAG_ACK, 0, 5_840)],
            "the read that made room sent no ACK",
        )?;

        check(
            arrive(peer, 5_840, 10, FLAG_PSH).is_empty(),
            "a short segment was acknowledged at once",
        )?;
        check(
            recv_errno(id, &mut buf[..4]) == Ok(4)
                && sent().is_empty()
                && recv_errno(id, &mut buf) == Ok(6)
                && sent() == [(FLAG_ACK, 0, 5_850)],
            "the ACK of a message does not go out with the read of its end",
        )?;

        window(64_000, 64_000);
        let _ = __with_tcb_mut(id, |t| t.rcvlowat = 10_000);
        check(
            arrive(peer, 5_850, 1_460, 0).is_empty()
                && arrive(peer, 7_310, 1_460, 0) == [(FLAG_ACK, 0, 8_770)],
            "a reader that waits for SO_RCVLOWAT keeps the ACKs back",
        )
    })
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_acks_go_with_the_window_and_the_reader
);

/// `tcp_fin`: the ACK of the peer's FIN waits a moment for our own.
fn smoke_ack_of_a_fin_goes_with_ours() -> TestResult {
    on_connection("tcp-rob-finack", |peer, id| {
        let _ = __with_tcb_mut(id, __in_use);
        check(
            arrive(peer, 0, 0, FLAG_FIN).is_empty() && timer(id).is_some(),
            "the ACK of a FIN did not wait",
        )?;
        let _ = tcp_core::shutdown(id, Shutdown::Write);
        let sent = sent();
        check(
            matches!(sent[..], [(flags, 0, 1)] if flags & FLAG_FIN != 0) && timer(id).is_none(),
            "our FIN did not take the ACK of the peer's along",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_ack_of_a_fin_goes_with_ours);
