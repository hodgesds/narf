// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACKs for data past a gap: the first three at once, then one for several segments.

use narf_lib::sysctl::tcp as sysctls;
use narf_scheduler::narf_time::monotonic_ns;

use super::*;
use crate::tcp::comp_sack::delay_ns;
use crate::tcp::delack::__in_use;

const LOCAL: [u8; 4] = [10, 0, 141, 1];
const PORT: u16 = 40_360;

/// Run `test` on a connection of a fresh stack that takes SACKs and is not in quick mode,
/// given the peer and its id.
fn on_connection(
    name: &'static str,
    test: fn([u8; 4], u32) -> Result<(), &'static str>,
) -> TestResult {
    let peer = reset(name, LOCAL);
    let id = established(LOCAL, PORT, peer, 80);
    let _ = __with_tcb_mut(id, |t| {
        t.opts.sack_active = true;
        t.nagle_enabled = false;
        t.rcv_wup = t.rcv_nxt;
        __in_use(t);
    });
    let result = test(peer, id);
    sysctls::__reset_for_test();
    tcp_core::__reset_for_test();
    iface::unregister(name);
    let _ = drain();
    verdict(result)
}

/// The SACK blocks of each segment in `frames`, counted from the peer's first byte.
fn blocks(frames: &[Vec<u8>]) -> Vec<Vec<(u32, u32)>> {
    tcp_frames(frames)
        .into_iter()
        .filter_map(|f| sacks_of(core::slice::from_ref(f)))
        .collect()
}

/// The peer sends ten bytes from `at` on. The answer is what goes out at once.
fn arrive(peer: [u8; 4], at: u32) -> Vec<Vec<(u32, u32)>> {
    let _ = drain();
    inject(Seg {
        flags: FLAG_ACK,
        ack: 0x10000,
        payload: &[0x33; 10],
        ..syn(LOCAL, PORT, peer, 80, 0x20000 + at)
    });
    blocks(&drain())
}

/// How many ACKs wait.
fn held(id: u32) -> Option<u8> {
    __with_tcb(id, |t| t.sacks.__held())
}

/// The first three segments past a gap, each of which is acknowledged at once.
fn first_three(peer: [u8; 4]) -> Result<(), &'static str> {
    for at in [100, 110, 120] {
        check(
            arrive(peer, at) == [vec![(100, at + 10)]],
            "one of the first segments past a gap was not acknowledged at once",
        )?;
    }
    Ok(())
}

/// `__tcp_ack_snd_check` and `tcp_compressed_ack_kick`: after three duplicate ACKs the
/// segments past a gap wait for a timer, which sends one ACK for all of them. A new gap has
/// three of its own.
fn smoke_one_sack_stands_for_several_segments() -> TestResult {
    on_connection("tcp-rob-compsack", |peer, id| {
        first_three(peer)?;
        for at in [130, 140, 150] {
            check(
                arrive(peer, at).is_empty(),
                "a later segment past a gap was acknowledged at once",
            )?;
        }
        check(held(id) == Some(3), "the ACKs that wait are not counted")?;
        let mut acks = Vec::new();
        let grown = counted([Mib::AckCompressed], || {
            // However slowly the other tasks of a round run.
            let end = monotonic_ns() + 20_000_000_000;
            while acks.is_empty() && monotonic_ns() < end {
                let _ = narf_scheduler::poll_one_round();
                acks = blocks(&drain());
                core::hint::spin_loop();
            }
        });
        check(!acks.is_empty(), "the timer sent no ACK")?;
        check(
            acks == [vec![(100, 160)]],
            "the timer did not send one ACK for the segments that waited",
        )?;
        check(
            grown == [2] && held(id) == Some(0),
            "the ACKs that one stands for are not counted, or still wait",
        )?;
        check(
            arrive(peer, 0) == [vec![(100, 160)]],
            "data before the gap was not acknowledged at once",
        )?;
        check(
            arrive(peer, 160) == [vec![(100, 170)]],
            "a new gap has no duplicate ACKs of its own",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_one_sack_stands_for_several_segments);

/// An ACK waits for `tcp_comp_sack_rtt_percent` of the round trip as the receiver sees it,
/// or the sender if that is shorter, and `tcp_comp_sack_delay_ns` at most.
fn smoke_compressed_sacks_wait_for_a_part_of_the_round_trip() -> TestResult {
    on_connection("tcp-rob-comprtt", |_, id| {
        for (percent, received_us, sent_ns, wait) in [
            (33, 0, 5_000_000, 0),
            (33, 1_000, 0, 330_000),
            (33, 1_000, 400_000, 132_000),
            (33, 1_000, 20_000_000, 330_000),
            (33, 10_000, 0, 1_000_000),
            (5, 10_000, 0, 500_000),
            (1000, 50, 0, 500_000),
        ] {
            sysctls::INITIAL.comp_sack_rtt_percent.set(percent);
            let delay = __with_tcb_mut(id, |t| {
                t.rcv_space.rtt_us8 = 8 * received_us;
                t.rtt.srtt_ns = sent_ns;
                delay_ns(t)
            });
            check(
                delay == Some(wait),
                "the ACK of several segments waits for another time than Linux's",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_compressed_sacks_wait_for_a_part_of_the_round_trip
);

/// `tcp_event_ack_sent`: a segment of ours takes the ACKs along that wait, and
/// `tcp_comp_sack_nr` says how many segments may wait for one.
fn smoke_compressed_sacks_go_with_data_and_have_a_limit() -> TestResult {
    on_connection("tcp-rob-compnr", |peer, id| {
        first_three(peer)?;
        let _ = (arrive(peer, 130), arrive(peer, 140));
        let grown = counted([Mib::AckCompressed], || {
            let _ = send(id, b"data");
        });
        check(
            grown == [2] && held(id) == Some(0) && tcp_frames(&drain()).len() == 1,
            "our data did not take the ACKs along",
        )?;
        sysctls::INITIAL.comp_sack_nr.set(1);
        check(
            arrive(peer, 150).is_empty() && arrive(peer, 160) == [vec![(100, 170)]],
            "more ACKs wait than tcp_comp_sack_nr allows",
        )?;
        sysctls::INITIAL.comp_sack_nr.set(0);
        check(
            arrive(peer, 170) == [vec![(100, 180)]],
            "with tcp_comp_sack_nr 0 an ACK waits",
        )
    })
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_compressed_sacks_go_with_data_and_have_a_limit
);

/// `tcp_sack_new_ofo_skb`: no range gets to the third place among the blocks before an ACK
/// has named it in the first two.
fn smoke_no_range_is_moved_back_unreported() -> TestResult {
    on_connection("tcp-rob-comprange", |peer, id| {
        for at in [100, 200, 300] {
            check(
                arrive(peer, at).len() == 1,
                "one of the first segments past a gap was not acknowledged at once",
            )?;
        }
        check(
            arrive(peer, 400).is_empty(),
            "the fourth segment did not wait",
        )?;
        check(
            arrive(peer, 500) == [vec![(400, 410), (300, 310), (200, 210), (100, 110)]]
                && held(id) == Some(1),
            "a fifth range did not send the ACK that waits",
        )?;
        check(
            arrive(peer, 510).is_empty() && held(id) == Some(2),
            "more of the latest range sent the ACK that waits",
        )?;
        check(
            arrive(peer, 310) == [vec![(500, 520), (400, 410), (300, 310), (200, 210)]]
                && held(id) == Some(1),
            "a range from the third place did not send the ACK that waits",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_no_range_is_moved_back_unreported);
