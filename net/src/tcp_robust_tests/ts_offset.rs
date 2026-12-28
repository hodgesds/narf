// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The offset that the timestamps of a connection have, in each segment from its
//! SYN to TIME-WAIT, and what the peer's echoes of them are taken for.

use core::sync::atomic::Ordering;

use narf_lib::sysctl::ipv4::{self as sysctl, TCP_TIMESTAMPS};

use super::*;
use crate::tcp::core::{tsval_now, ConnectOptions};

const LOCAL: [u8; 4] = [10, 0, 147, 1];
/// No test here takes as long, in milliseconds.
const A_WHILE: u32 = 60_000;

fn on_fresh_stack(name: &'static str, test: fn([u8; 4]) -> Result<(), &'static str>) -> TestResult {
    let peer = reset(name, LOCAL);
    let result = test(peer);
    sysctl::__reset_for_test();
    tcp_core::__reset_for_test();
    iface::unregister(name);
    let _ = drain();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// How far the timestamp of a TCP frame is ahead of the clock, and the timestamp.
fn ahead(frame: &[u8]) -> Option<(u32, u32)> {
    let hdr_len = usize::from(frame[TCP_OFF + 12] >> 4) * 4;
    let options = ParsedOptions::parse(&frame[TCP_OFF + 20..TCP_OFF + hdr_len]);
    let (tsval, _) = options.timestamps?;
    Some((tsval.wrapping_sub(tsval_now()), tsval))
}

/// Whether two results of [`ahead`] are of one offset: the clock went on between
/// each segment and the look at it.
fn same(a: u32, b: u32) -> bool {
    a.wrapping_sub(b).wrapping_add(A_WHILE) <= 2 * A_WHILE
}

/// The round trip measured on connection `id` is no longer than the test takes.
fn measured(id: u32) -> bool {
    let within = 1..u64::from(A_WHILE) * 1_000_000;
    __with_tcb(id, |t| within.contains(&t.rtt.srtt_ns)) == Some(true)
}

/// Every segment that a connection to `peer`:`rport` sends from its SYN to
/// TIME-WAIT is ahead of the clock by the same time, which this returns.
fn offset_of_a_life(peer: [u8; 4], rport: u16) -> Result<u32, &'static str> {
    let _ = drain();
    let id = tcp_core::connect_start_in(0, peer, rport, ConnectOptions::default())
        .map_err(|_| "setup: connect_start_in failed")?;
    let (lport, iss) =
        __with_tcb(id, |t| (t.local_port, t.iss)).ok_or("setup: the connection is gone")?;
    let mut offset = None;
    // Look at what was sent; the latest timestamp, for the peer to echo.
    let mut sent = |what: &'static str| -> Result<u32, &'static str> {
        let frames = drain();
        let mut last = Err(what);
        for frame in tcp_frames(&frames) {
            let (by, tsval) = ahead(frame).ok_or("a segment without a timestamp")?;
            if !same(*offset.get_or_insert(by), by) {
                return Err("the offset of a connection changed");
            }
            last = Ok(tsval);
        }
        last
    };
    let from_peer = |seq, ack: u32, flags, options| {
        inject(Seg {
            flags,
            ack: iss.wrapping_add(ack),
            window: 60_000,
            options,
            ..syn(LOCAL, lport, peer, rport, seq)
        });
    };
    let echo = sent("setup: no SYN")?;
    let offer = encode_syn_options(1_300, 3, 700, echo, SynOptionPolicy::ALL);
    from_peer(500, 1, FLAG_SYN | FLAG_ACK, offer);
    sent("the handshake was not acknowledged")?;
    if !measured(id) {
        return Err("the echo of the SYN gave a wrong round trip");
    }
    if send(id, b"data") != Ok(4) {
        return Err("setup: send failed");
    }
    let echo = sent("no data was sent")?;
    from_peer(501, 5, FLAG_ACK, ts_option(701, echo));
    if !measured(id) {
        return Err("the echo of data gave a wrong round trip");
    }
    close(id).map_err(|()| "setup: close failed")?;
    let echo = sent("no FIN was sent")?;
    from_peer(501, 6, FLAG_ACK | FLAG_FIN, ts_option(702, echo));
    let echo = sent("the peer's FIN was not acknowledged")?;
    // In TIME-WAIT the FIN comes again.
    from_peer(501, 6, FLAG_ACK | FLAG_FIN, ts_option(703, echo));
    sent("TIME-WAIT did not answer a FIN")?;
    offset.ok_or("setup: nothing was sent")
}

/// `secure_tcp_seq_and_ts_off`: all segments of a connection have the offset of its
/// two ends, round trips are measured without it, and with `tcp_timestamps` 2 there
/// is none.
fn smoke_a_connection_keeps_its_timestamp_offset() -> TestResult {
    on_fresh_stack("tcp-tsoff-life", |peer| {
        TCP_TIMESTAMPS.store(1, Ordering::Relaxed);
        let offsets = [
            offset_of_a_life(peer, 8_001)?,
            offset_of_a_life(peer, 8_002)?,
            offset_of_a_life(peer, 8_003)?,
        ];
        // By chance two of them are as close once in 35,000 times, and all three
        // once in a billion.
        if same(offsets[0], offsets[1]) && same(offsets[1], offsets[2]) {
            return Err("connections to several ports have one offset");
        }
        TCP_TIMESTAMPS.store(2, Ordering::Relaxed);
        match same(offset_of_a_life(peer, 8_004)?, 0) {
            true => Ok(()),
            false => Err("tcp_timestamps 2 did not leave the offset out"),
        }
    })
}
kernel_test_in!(
    "net/tcp/ts_offset",
    smoke_a_connection_keeps_its_timestamp_offset
);

/// A SYN from `peer`:`pport` with timestamps, and the ACK that echoes the one of
/// the SYN-ACK: the offset of the SYN-ACK, and that of the next segment.
fn offsets_of_an_accepted_one(
    listener: u32,
    port: u16,
    peer: [u8; 4],
    pport: u16,
) -> Result<(u32, u32), &'static str> {
    let _ = drain();
    inject(Seg {
        options: encode_syn_options(1_300, 3, 2_000, 0, SynOptionPolicy::ALL),
        ..syn(LOCAL, port, peer, pport, 100)
    });
    let frames = drain();
    let sent = tcp_frames(&frames);
    let [synack] = sent.as_slice() else {
        return Err("setup: expected one SYN-ACK");
    };
    let iss = frame_seq_ack(synack).0;
    let (before, tsval) = ahead(synack).ok_or("a SYN-ACK without a timestamp")?;
    inject(Seg {
        flags: FLAG_ACK,
        ack: iss.wrapping_add(1),
        window: 1_000,
        options: ts_option(2_001, tsval),
        ..syn(LOCAL, port, peer, pport, 101)
    });
    let Ok(Some(child)) = tcp_core::accept(listener) else {
        return Err("the echo of the SYN-ACK did not complete the handshake");
    };
    let settled = __with_tcb(child, |t| {
        (t.opts.peer_wscale, t.opts.sack_active, t.snd_wnd)
    });
    if settled != Some((3, true, 8_000)) {
        return Err("the connection lost what the SYN offered");
    }
    if !measured(child) {
        return Err("the echo of the SYN-ACK gave a wrong round trip");
    }
    let _ = drain();
    if send(child, b"hi") != Ok(2) {
        return Err("setup: send failed");
    }
    let frames = drain();
    let sent = tcp_frames(&frames);
    let (after, next) = sent
        .last()
        .and_then(|frame| ahead(frame))
        .ok_or("setup: no data was sent")?;
    if next.wrapping_sub(tsval) > A_WHILE {
        return Err("the timestamps of a connection went back");
    }
    tcp_core::remove_tcb(child);
    Ok((before, after))
}

/// `tcp_conn_request`, `cookie_v4_check`: an accepted connection has the offset that
/// its SYN-ACK had, whether it waited in the SYN queue or came from a SYN cookie,
/// and both ways it is that of the two ends.
fn smoke_accepted_connections_have_the_offset_of_their_synack() -> TestResult {
    on_fresh_stack("tcp-tsoff-accept", |peer| {
        const PORT: u16 = 7_970;
        TCP_TIMESTAMPS.store(1, Ordering::Relaxed);
        let listener = listen(LOCAL, PORT, 4).map_err(|()| "setup: listen failed")?;
        let mut offsets = Vec::new();
        for pport in [45_800, 45_801, 45_802] {
            for cookies in [0, 2] {
                sysctl::TCP_SYNCOOKIES.store(cookies, Ordering::Relaxed);
                let (synack, data) = offsets_of_an_accepted_one(listener, PORT, peer, pport)?;
                if !same(synack, data) {
                    return Err("a connection has another offset than its SYN-ACK");
                }
                offsets.push(data);
            }
        }
        if offsets.chunks(2).any(|pair| !same(pair[0], pair[1])) {
            return Err("a SYN cookie changed the offset of two ends");
        }
        if offsets.iter().all(|&one| same(one, offsets[0])) {
            return Err("connections from several ports have one offset");
        }
        Ok(())
    })
}
kernel_test_in!(
    "net/tcp/ts_offset",
    smoke_accepted_connections_have_the_offset_of_their_synack
);
