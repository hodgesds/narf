// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp.c (tcp_set_state, tcp_done), net/ipv4/tcp_output.c
// (__tcp_transmit_skb, tcp_make_synack), net/ipv4/tcp_ipv4.c (tcp_v4_rcv,
// tcp_v4_send_reset, tcp_v4_send_ack), net/ipv6/tcp_ipv6.c (tcp_v6_rcv) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! Where TCP counts for the `Tcp` line of `/proc/net/snmp`
//! ([`narf_lib::sysctl::tcp_mib`]).

use narf_lib::sysctl::tcp::of;
use narf_lib::sysctl::tcp_mib::TcpMib;

use crate::pkt::ETH_HDR_LEN;
use crate::pkt_tcp::{TcpError, TcpHeader, FLAG_ACK, FLAG_RST, FLAG_SYN};

use super::core::{segment_span, tcp_header6, Tcb};
use super::state_machine::TcpState;

/// `tcp_v4_rcv`, `tcp_v6_rcv`: `segment` came in, "count it even if it's bad". Its
/// header, or `None` for one that is dropped without an answer.
pub(super) fn received(net_ns_id: u64, segment: &[u8]) -> Option<TcpHeader> {
    let ctl = of(net_ns_id);
    ctl.mib.count(TcpMib::InSegs);
    match TcpHeader::decode(segment) {
        Ok((hdr, _)) => Some(hdr),
        Err(error) => {
            // One that is merely shorter than it says is no `bad_packet`.
            if error == TcpError::BadDataOffset {
                ctl.mib.count(TcpMib::InErrs);
            }
            None
        }
    }
}

/// `csum_error` there: `segment` came in with a wrong checksum.
#[cold]
pub(crate) fn received_corrupt(net_ns_id: u64, segment: &[u8]) {
    // The checks of the header come first.
    if received(net_ns_id, segment).is_some() {
        let ctl = of(net_ns_id);
        ctl.mib.count(TcpMib::InCsumErrors);
        ctl.mib.count(TcpMib::InErrs);
    }
}

/// `tcp_set_state(sk, TCP_CLOSE)`: connection `t` ends.
pub(super) fn closed(t: &Tcb) {
    if matches!(t.state, TcpState::Established | TcpState::CloseWait) {
        t.ctl.mib.count(TcpMib::EstabResets);
    }
}

/// `tcp_done`: the peer, the network or a timeout ends connection `t`. A half-open one
/// of a listener is a request there and no socket: `tcp_check_req` counts it. Nor is
/// there one any more that was closed before its SYN was answered.
pub(super) fn done(t: &Tcb) {
    let opening = matches!(t.state, TcpState::SynSent | TcpState::SynReceived);
    if opening && !t.in_syn_queue && !t.orphan {
        t.ctl.mib.count(TcpMib::AttemptFails);
    }
    closed(t);
}

/// `tcp_v4_send_reset`, `tcp_v4_send_ack`: a segment with `flags` goes out without a
/// connection, a reset or an ACK of one that is over for its socket.
pub(super) fn replied(net_ns_id: u64, flags: u8) {
    let ctl = of(net_ns_id);
    ctl.mib.count(TcpMib::OutSegs);
    if flags & FLAG_RST != 0 {
        ctl.mib.count(TcpMib::OutRsts);
    }
}

/// `tcp_skb_pcount`: the segments that a device cuts out of a frame with `payload` bytes
/// of data, with `mss` for one that it does cut.
pub(super) fn segments(payload: usize, mss: Option<u16>) -> u32 {
    match mss {
        Some(mss) if mss != 0 => payload.div_ceil(usize::from(mss)).max(1) as u32,
        _ => 1,
    }
}

/// `__tcp_transmit_skb`, `tcp_make_synack`: connection `t` sends `frame`, which the device
/// cuts with `mss`. With `again` it is data that was sent before.
// Not part of the frame of its caller, below which a transmission nests deeply.
#[inline(never)]
pub(super) fn sending(t: &Tcb, frame: &[u8], mss: Option<u16>, again: bool) {
    let mib = &t.ctl.mib;
    let tcp = match t.is_ipv6 {
        true => tcp_header6(frame).unwrap_or(frame.len()),
        false => ETH_HDR_LEN + usize::from(frame.get(ETH_HDR_LEN).map_or(0, |b| b & 0x0f)) * 4,
    };
    let flags = frame.get(tcp + 13).copied().unwrap_or(0);
    let syn = flags & FLAG_SYN != 0;
    let repeated = |t: &Tcb| t.retx_queue.front().is_some_and(|syn| syn.retransmitted);
    let again = again || (syn && repeated(t));
    if again {
        mib.count(TcpMib::RetransSegs);
    }
    // `tcp_make_synack` counts each SYN-ACK of a listener, repeated ones too. That of a
    // simultaneous open has the number of the SYN before it, and is not counted.
    let new = match syn && flags & FLAG_ACK != 0 {
        true => t.state != TcpState::SynReceived || t.in_syn_queue,
        false => !again,
    };
    if new {
        let payload = match mss {
            Some(_) => segment_span(frame, t.is_ipv6).map_or(0, |(_, _, len)| len),
            None => 0,
        };
        mib.add(TcpMib::OutSegs, segments(payload, mss));
    }
    if flags & FLAG_RST != 0 {
        mib.count(TcpMib::OutRsts);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

    use super::segments;

    /// A frame counts as the segments that the device makes of it.
    fn a_frame_counts_as_its_segments() -> TestResult {
        for (payload, mss, count) in [
            (0, None, 1),
            (1400, None, 1),
            (0, Some(1400), 1),
            (1400, Some(1400), 1),
            (1401, Some(1400), 2),
            (64_000, Some(1400), 46),
        ] {
            kt_assert_eq!(segments(payload, mss), count);
        }
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/snmp", a_frame_counts_as_its_segments);
}
