// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The counters of the `Tcp` line of `/proc/net/snmp`: what each segment and each end
//! of a connection adds to them.

use narf_lib::sysctl::tcp::{self as sysctl, Tunables};
use narf_lib::sysctl::tcp_mib::TcpMib;

use super::*;
use crate::tcp::core::ConnectOptions;

const LOCAL: [u8; 4] = [10, 0, 149, 1];

/// In the order of the file, without `CurrEstab`.
const COUNTERS: [TcpMib; 10] = [
    TcpMib::ActiveOpens,
    TcpMib::PassiveOpens,
    TcpMib::AttemptFails,
    TcpMib::EstabResets,
    TcpMib::InSegs,
    TcpMib::OutSegs,
    TcpMib::RetransSegs,
    TcpMib::InErrs,
    TcpMib::OutRsts,
    TcpMib::InCsumErrors,
];

/// What `run` adds to the counters of the namespace with `ctl`, if it goes well.
fn added(
    ctl: &Tunables,
    run: impl FnOnce() -> Result<(), &'static str>,
) -> Result<[u64; 10], &'static str> {
    let before = COUNTERS.map(|counter| ctl.mib.get(counter));
    run()?;
    let mut grown = COUNTERS.map(|counter| ctl.mib.get(counter));
    for (now, before) in grown.iter_mut().zip(before) {
        *now -= before;
    }
    Ok(grown)
}

fn on_fresh_stack(name: &'static str, test: fn([u8; 4]) -> Result<(), &'static str>) -> TestResult {
    let peer = reset(name, LOCAL);
    let result = test(peer);
    tcp_core::__reset_for_test();
    iface::unregister(name);
    let _ = drain();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// A connection to `peer`:`rport` that is being opened: its id, its port and the
/// number of its SYN.
fn opening(peer: [u8; 4], rport: u16) -> Result<(u32, u16, u32), &'static str> {
    let id = tcp_core::connect_start_in(0, peer, rport, ConnectOptions::default())
        .map_err(|_| "setup: connect_start_in failed")?;
    let (port, iss) =
        __with_tcb(id, |t| (t.local_port, t.iss)).ok_or("setup: the connection is gone")?;
    Ok((id, port, iss))
}

/// The number of the SYN-ACK that was sent last.
fn synack_number() -> Result<u32, &'static str> {
    let frames = drain();
    let synack = tcp_frames(&frames)
        .into_iter()
        .rfind(|f| frame_flags(f) == FLAG_SYN | FLAG_ACK)
        .ok_or("setup: no SYN-ACK")?;
    Ok(frame_seq_ack(synack).0)
}

/// `tcp_connect`, `tcp_done`, `tcp_set_state`: an open that is refused is a failed
/// attempt, a reset later the reset of an established connection.
fn smoke_active_opens_and_their_ends_are_counted() -> TestResult {
    on_fresh_stack("tcp-snmp-active", |peer| {
        let refused = added(&sysctl::INITIAL, || {
            let (_, port, iss) = opening(peer, 8_101)?;
            inject(Seg {
                flags: FLAG_RST | FLAG_ACK,
                ack: iss.wrapping_add(1),
                ..syn(LOCAL, port, peer, 8_101, 0)
            });
            Ok(())
        })?;
        if refused != [1, 0, 1, 0, 1, 1, 0, 0, 0, 0] {
            return Err("a refused connection has other counters");
        }
        let open_before = tcp_core::established_in(0);
        let was_reset = added(&sysctl::INITIAL, || {
            let (_, port, iss) = opening(peer, 8_102)?;
            let from_peer = |flags, seq| {
                inject(Seg {
                    flags,
                    ack: iss.wrapping_add(1),
                    ..syn(LOCAL, port, peer, 8_102, seq)
                });
            };
            from_peer(FLAG_SYN | FLAG_ACK, 500);
            if tcp_core::established_in(0) != open_before + 1 {
                return Err("an open connection is not in CurrEstab");
            }
            from_peer(FLAG_RST, 501);
            Ok(())
        })?;
        if was_reset != [1, 0, 0, 1, 2, 2, 0, 0, 0, 0] {
            return Err("a connection that its peer reset has other counters");
        }
        if tcp_core::established_in(0) != open_before {
            return Err("a connection that is gone is in CurrEstab");
        }
        // Closed before the answer: nobody's attempt fails any more.
        let given_up = added(&sysctl::INITIAL, || {
            let (id, _, _) = opening(peer, 8_103)?;
            tcp_core::close_linger(id, true).map_err(|()| "setup: close failed")
        })?;
        if given_up[2..4] != [0, 0] {
            return Err("an open that its socket gave up counts as failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/tcp/snmp",
    smoke_active_opens_and_their_ends_are_counted
);

/// `tcp_check_req`, `tcp_create_openreq_child`, `tcp_make_synack`: a request that is
/// reset is a failed attempt, one that completes a passive open; each SYN-ACK is a
/// segment that was sent, a repeated one a retransmission too.
fn smoke_passive_opens_and_their_ends_are_counted() -> TestResult {
    on_fresh_stack("tcp-snmp-passive", |peer| {
        const PORT: u16 = 7_971;
        let listener = listen(LOCAL, PORT, 4).map_err(|()| "setup: listen failed")?;
        let reset_by_peer = added(&sysctl::INITIAL, || {
            inject(syn(LOCAL, PORT, peer, 45_901, 100));
            inject(Seg {
                flags: FLAG_RST,
                ..syn(LOCAL, PORT, peer, 45_901, 101)
            });
            Ok(())
        })?;
        if reset_by_peer != [0, 0, 1, 0, 2, 1, 0, 0, 0, 0] {
            return Err("a half-open connection that was reset has other counters");
        }
        let begun_anew = added(&sysctl::INITIAL, || {
            inject(syn(LOCAL, PORT, peer, 45_902, 100));
            inject(syn(LOCAL, PORT, peer, 45_902, 100));
            inject(syn(LOCAL, PORT, peer, 45_902, 150));
            Ok(())
        })?;
        if begun_anew != [0, 0, 1, 0, 3, 3, 1, 0, 1, 0] {
            return Err("a repeated and a new SYN have other counters");
        }
        let _ = drain();
        let aborted = added(&sysctl::INITIAL, || {
            inject(syn(LOCAL, PORT, peer, 45_903, 100));
            let iss = synack_number()?;
            inject(Seg {
                flags: FLAG_ACK,
                ack: iss.wrapping_add(1),
                ..syn(LOCAL, PORT, peer, 45_903, 101)
            });
            let Ok(Some(child)) = tcp_core::accept(listener) else {
                return Err("setup: the handshake did not complete");
            };
            tcp_core::close_linger(child, true).map_err(|()| "setup: close failed")
        })?;
        if aborted != [0, 1, 0, 1, 2, 2, 0, 0, 1, 0] {
            return Err("an accepted connection that was aborted has other counters");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/tcp/snmp",
    smoke_passive_opens_and_their_ends_are_counted
);

/// `tcp_v4_rcv`, `tcp_v4_send_reset`, `__tcp_retransmit_skb`: bad segments, those for no
/// connection and data that is sent again, each for the namespace where it is.
fn smoke_segments_are_counted_by_what_they_are() -> TestResult {
    on_fresh_stack("tcp-snmp-segs", |peer| {
        const PORT: u16 = 40_149;
        let id = established(LOCAL, PORT, peer, 80);
        let second_syn = added(&sysctl::INITIAL, || {
            inject(syn(LOCAL, PORT, peer, 80, 0x20000));
            Ok(())
        })?;
        if second_syn != [0, 0, 0, 0, 1, 1, 0, 1, 0, 0] {
            return Err("a SYN on an open connection has other counters");
        }
        let resent = added(&sysctl::INITIAL, || {
            if send(id, b"data") != Ok(4) {
                return Err("setup: send failed");
            }
            let _ = __with_tcb_mut(id, |t| t.retx_deadline_cycles = 1);
            tick(id);
            Ok(())
        })?;
        if resent != [0, 0, 0, 0, 0, 1, 1, 0, 0, 0] {
            return Err("data that was sent again has other counters");
        }
        let unknown = added(&sysctl::INITIAL, || {
            inject(syn(LOCAL, 7_972, peer, 45_904, 100));
            Ok(())
        })?;
        if unknown != [0, 0, 0, 0, 1, 1, 0, 0, 1, 0] {
            return Err("a segment for no connection has other counters");
        }
        // Another namespace has counters of its own.
        const OTHER: u64 = 0x736e_6d70;
        sysctl::init_namespace(OTHER, 0);
        let ctl = sysctl::of(OTHER);
        let bytes = tcp_bytes(syn(LOCAL, PORT, peer, 80, 0x20000));
        let mut elsewhere = Ok([0; 10]);
        let here = added(&sysctl::INITIAL, || {
            elsewhere = added(&ctl, || {
                let mut short_header = bytes.clone();
                short_header[12] = 4 << 4;
                tcp_core::handle_segment_in(OTHER, peer, LOCAL, &short_header);
                tcp_core::handle_segment_in(OTHER, peer, LOCAL, &bytes[..10]);
                crate::tcp::snmp::received_corrupt(OTHER, &bytes);
                crate::tcp::snmp::received_corrupt(OTHER, &short_header);
                Ok(())
            });
            Ok(())
        });
        sysctl::remove_namespace(OTHER);
        if elsewhere? != [0, 0, 0, 0, 4, 0, 0, 3, 0, 1] {
            return Err("bad segments have other counters");
        }
        if here? != [0; 10] {
            return Err("the segments of a namespace count in another");
        }
        Ok(())
    })
}
kernel_test_in!("net/tcp/snmp", smoke_segments_are_counted_by_what_they_are);
