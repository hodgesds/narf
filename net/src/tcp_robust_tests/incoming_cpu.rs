// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/net/sock.h (sk_incoming_cpu_update),
// net/ipv4/tcp_ipv4.c (tcp_v4_rcv) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! SO_INCOMING_CPU of a connection.

use super::*;

/// The CPU of a connection is that of the segment which came last, whatever was set
/// before it.
fn smoke_a_segment_says_its_cpu() -> TestResult {
    const LOCAL: [u8; 4] = [10, 0, 151, 1];
    const PORT: u16 = 7_974;
    /// No machine of the tests has this CPU.
    const SET: i32 = 30_000;
    let peer = reset("tcp-rob-cpu", LOCAL);
    let Ok(listener) = listen(LOCAL, PORT, 4) else {
        return TestResult::Fail("setup: listen failed");
    };
    let segment = |flags, seq, ack| Seg {
        flags,
        ack,
        ..syn(LOCAL, PORT, peer, 45_951, seq)
    };
    inject(syn(LOCAL, PORT, peer, 45_951, 100));
    let frames = drain();
    let iss = tcp_frames(&frames)
        .into_iter()
        .rfind(|f| frame_flags(f) & FLAG_SYN != 0)
        .map(|f| frame_seq_ack(f).0);
    let ack = iss.unwrap_or(0).wrapping_add(1);
    inject(segment(FLAG_ACK, 101, ack));
    let child = tcp_core::accept(listener).ok().flatten();
    let known = |cpu: Option<i32>| cpu.is_some_and(|cpu| (0..SET).contains(&cpu));
    let result = match child {
        None => TestResult::Fail("setup: the handshake did not complete"),
        Some(id) => {
            let first = tcp_core::incoming_cpu(id);
            tcp_core::set_incoming_cpu(id, SET);
            let set = tcp_core::incoming_cpu(id);
            inject(segment(FLAG_ACK, 101, ack));
            let last = tcp_core::incoming_cpu(id);
            tcp_core::remove_tcb(id);
            if !known(first) {
                TestResult::Fail("a new connection does not know the CPU of its segments")
            } else if set != Some(SET) {
                TestResult::Fail("SO_INCOMING_CPU cannot be set")
            } else if !known(last) {
                TestResult::Fail("a segment did not say its CPU")
            } else {
                TestResult::Pass
            }
        }
    };
    tcp_core::remove_tcb(listener);
    let _ = drain();
    result
}
kernel_test_in!("net/tcp/robust", smoke_a_segment_says_its_cpu);
