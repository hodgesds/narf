// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The peer's FIN when some of the data before it is still missing.

use super::*;

const LOCAL: [u8; 4] = [10, 0, 139, 1];
const PORT: u16 = 40_330;

/// Run `test` on a connection of a fresh stack that uses SACK, given the peer and its id.
fn on_connection(
    name: &'static str,
    test: fn([u8; 4], u32) -> Result<(), &'static str>,
) -> TestResult {
    let peer = reset(name, LOCAL);
    let id = established(LOCAL, PORT, peer, 80);
    let _ = __with_tcb_mut(id, |t| t.opts.sack_active = true);
    let result = test(peer, id);
    tcp_core::__reset_for_test();
    iface::unregister(name);
    let _ = drain();
    verdict(result)
}

/// `len` bytes of the peer from `at` on, counted from its first. The answer is the
/// acknowledgement number of what goes out at once, and its SACK blocks, counted alike.
fn arrive(peer: [u8; 4], at: u32, len: usize, flags: u8) -> Option<(u32, Vec<(u32, u32)>)> {
    let data = [0x5a; 200];
    let _ = drain();
    inject(Seg {
        flags: FLAG_ACK | flags,
        ack: 0x10000,
        payload: &data[..len],
        ..syn(LOCAL, PORT, peer, 80, 0x20000 + at)
    });
    let frames = drain();
    let ack = frame_seq_ack(tcp_frames(&frames).first()?).1;
    Some((ack.wrapping_sub(0x20000), sacks_of(&frames)?))
}

fn state(id: u32) -> Option<TcpState> {
    __with_tcb(id, |t| t.state)
}

/// `tcp_data_queue_ofo` and `tcp_ofo_queue`: a FIN whose segment comes before other data is
/// kept and named in the SACK block of its data. The segment that fills the gap ends the
/// stream, and one ACK covers it all.
fn smoke_fin_with_data_past_a_gap_is_kept() -> TestResult {
    on_connection("tcp-rob-finwait", |peer, id| {
        check(
            arrive(peer, 100, 100, FLAG_FIN) == Some((0, vec![(100, 201)]))
                && state(id) == Some(TcpState::Established),
            "the SACK block does not cover the FIN, or the FIN counted at once",
        )?;
        check(
            arrive(peer, 100, 100, FLAG_FIN) == Some((0, vec![(100, 201), (100, 201)])),
            "the D-SACK block of the same segment does not cover the FIN",
        )?;
        check(
            arrive(peer, 0, 100, 0) == Some((201, vec![]))
                && state(id) == Some(TcpState::CloseWait),
            "the stream did not end once the gap was filled",
        )?;
        let mut data = [0; 300];
        check(
            recv_errno(id, &mut data) == Ok(200) && recv_errno(id, &mut data) == Ok(0),
            "the application did not read all of the data and then the end",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_fin_with_data_past_a_gap_is_kept);

/// The same for a FIN without data, which takes its place among the data past the gap. The
/// FIN itself and the data before it may come in any order.
fn smoke_bare_fin_past_a_gap_is_kept() -> TestResult {
    on_connection("tcp-rob-barefin", |peer, id| {
        let grown = counted([Mib::OfoQueue, Mib::OfoMerge], || {
            let _ = arrive(peer, 200, 0, FLAG_FIN);
        });
        check(grown == [1, 0], "a FIN past a gap was not queued")?;
        check(
            arrive(peer, 200, 0, FLAG_FIN) == Some((0, vec![(200, 201), (200, 201)])),
            "a FIN that came twice was not named in a D-SACK block",
        )?;
        check(
            arrive(peer, 100, 100, 0) == Some((0, vec![(100, 201)])),
            "data and the FIN after it are not one block",
        )?;
        check(
            arrive(peer, 0, 100, 0) == Some((201, vec![]))
                && state(id) == Some(TcpState::CloseWait),
            "the stream did not end once the gap was filled",
        )
    })
}
kernel_test_in!("net/tcp/robust", smoke_bare_fin_past_a_gap_is_kept);

/// In FIN-WAIT-2 the segment that fills the gap brings TIME-WAIT, whatever its flags.
fn smoke_filled_gap_before_a_fin_brings_time_wait() -> TestResult {
    on_connection("tcp-rob-finfw2", |peer, id| {
        let _ = __with_tcb_mut(id, |t| t.state = TcpState::FinWait2);
        let _ = arrive(peer, 100, 100, FLAG_FIN);
        check(
            arrive(peer, 0, 100, 0) == Some((201, vec![])),
            "the data and the FIN were not acknowledged",
        )?;
        check(
            state(id) == Some(TcpState::TimeWait) && tw::count_in(0) == 1,
            "the connection is not in TIME-WAIT",
        )?;
        check(
            recv_errno(id, &mut [0; 300]) == Ok(200),
            "the data was lost with the connection",
        )
    })
}
kernel_test_in!(
    "net/tcp/robust",
    smoke_filled_gap_before_a_fin_brings_time_wait
);
