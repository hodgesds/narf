// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_output.c (tcp_connect_init, tcp_advertise_mss),
// net/ipv4/tcp_minisocks.c (tcp_openreq_init_rwin), net/ipv4/route.c
// (ipv4_default_advmss), net/ipv4/tcp_input.c (tcp_parse_options) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The largest segment that each end of a connection announces, and what it sends.

use super::*;
use crate::tcp::core::{setsockopt_int, ConnectOptions, TCP_MAXSEG};

const IFACE: &str = "tcp-rob-advmss";
const LOCAL: [u8; 4] = [10, 0, 150, 1];
const PORT: u16 = 7_973;

/// The MSS option of the last SYN or SYN-ACK that went out, and its number.
fn announced() -> Result<(u16, u32), &'static str> {
    let frames = drain();
    let syn = tcp_frames(&frames)
        .into_iter()
        .rfind(|f| frame_flags(f) & FLAG_SYN != 0)
        .ok_or("setup: no SYN went out")?;
    match syn.get(TCP_OFF + 20..TCP_OFF + 24) {
        Some(&[2, 4, high, low]) => Ok((u16::from_be_bytes([high, low]), frame_seq_ack(syn).0)),
        _ => Err("a SYN has no MSS option first"),
    }
}

/// What a connect and a listener with `TCP_MAXSEG` `own` announce on a device with the
/// MTU `mtu`, and the segments that the accepted connection sends a peer which takes
/// `theirs`.
fn sizes(peer: [u8; 4], mtu: u32, own: i32, theirs: u16) -> Result<[u32; 3], &'static str> {
    iface::set_mtu(IFACE, mtu);
    let client = tcp_core::connect_start_in(0, peer, 80, ConnectOptions::default())
        .map_err(|_| "setup: connect_start_in failed")?;
    let (connects, _) = announced()?;
    tcp_core::remove_tcb(client);

    let listener = listen(LOCAL, PORT, 4).map_err(|()| "setup: listen failed")?;
    setsockopt_int(listener, TCP_MAXSEG, own).map_err(|()| "setup: TCP_MAXSEG was refused")?;
    let [high, low] = theirs.to_be_bytes();
    inject(Seg {
        options: vec![2, 4, high, low],
        ..syn(LOCAL, PORT, peer, 45_950, 100)
    });
    let (answers, iss) = announced()?;
    inject(Seg {
        flags: FLAG_ACK,
        ack: iss.wrapping_add(1),
        ..syn(LOCAL, PORT, peer, 45_950, 101)
    });
    let child = tcp_core::accept(listener).ok().flatten();
    let sends = child.and_then(|id| __with_tcb(id, |t| tcp_core::path_mss(t)));
    if let Some(id) = child {
        tcp_core::remove_tcb(id);
    }
    tcp_core::remove_tcb(listener);
    let _ = drain();
    let sends = sends.ok_or("setup: the handshake did not complete")?;
    Ok([u32::from(connects), u32::from(answers), sends])
}

/// A socket without `TCP_MAXSEG` announces what its device takes, however large that is,
/// and one with it no more than that. Its own segments are as long as its device and the
/// peer take, and no longer than its `TCP_MAXSEG`.
fn smoke_the_device_says_what_is_announced() -> TestResult {
    let peer = reset(IFACE, LOCAL);
    let mut wrong = None;
    for (mtu, own, theirs, want) in [
        (1500, 0, 1460, [1460, 1460, 1460]),
        (9000, 0, 8960, [8960, 8960, 8960]),
        (9000, 0, 1460, [8960, 8960, 1460]),
        (9000, 0, 65_000, [8960, 8960, 8960]),
        (9000, 4000, 8960, [8960, 4000, 4000]),
        (1500, 4000, 8960, [1460, 1460, 1460]),
        // `ip_rt_min_advmss`.
        (200, 0, 1460, [256, 256, 160]),
    ] {
        match sizes(peer, mtu, own, theirs) {
            Ok(got) if got == want => {}
            Ok(_) => wrong = Some("a segment size does not go by the device and TCP_MAXSEG"),
            Err(why) => wrong = Some(why),
        }
    }
    iface::set_mtu(IFACE, 1500);
    tcp_core::__reset_for_test();
    iface::unregister(IFACE);
    let _ = drain();
    match wrong {
        None => TestResult::Pass,
        Some(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("net/tcp/robust", smoke_the_device_says_what_is_announced);
