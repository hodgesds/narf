// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_output.c (tcp_mtu_probe, tcp_mtup_init,
// tcp_mtu_check_reprobe), net/ipv4/tcp_input.c (tcp_mtup_probe_success,
// tcp_mtup_probe_failed), net/ipv4/tcp_timer.c (tcp_mtu_probing) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What size of segment the path takes, found out by sending larger ones (RFC 4821).
//!
//! `net.ipv4.tcp_mtu_probing` 1 begins with it when segments do not get through, 2 with
//! the connection. It then sends segments of `tcp_base_mss`, which is
//! [`LossState::mtup_mss`], and looks for the largest size between that and what the peer
//! and the route take: one segment in the middle at a time, which moves the lower bound
//! up if it arrives, and the upper one down if it is lost.
//!
//! [`LossState::mtup_mss`]: super::recovery::LossState::mtup_mss

use narf_scheduler::narf_time::monotonic_ns;

use super::congestion::seq_leq;
use super::core::{known_mss, path_mss, send_mss, Tcb};
use super::mib::{self, Mib};
use super::recovery::{self, CaState};

/// What a connection knows of the size. All sizes are of the data of a segment and its
/// options.
#[derive(Clone, Copy, Debug, Default)]
pub struct Search {
    /// `icsk_mtup.search_high`: larger ones got lost. 0 is not known.
    high: u32,
    /// The larger segment that is on its way.
    probe: Option<Probe>,
    /// `icsk_mtup.probe_timestamp`: when the search began.
    since_ns: u64,
}

/// `icsk_mtup.probe_size`, and `tp->mtu_probe`: its sequence numbers.
#[derive(Clone, Copy, Debug)]
struct Probe {
    size: u32,
    start: u32,
    end: u32,
}

/// What may be sent next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cut {
    /// How many bytes in all.
    pub(super) room: u32,
    /// How many at once.
    pub(super) piece: u32,
    /// They are one segment, larger than the path is known to take.
    pub(super) probes: bool,
}

/// The options that every segment of the connection has.
fn fixed_options(t: &Tcb) -> u32 {
    match t.opts.timestamps_active {
        true => 12,
        false => 0,
    }
}

/// Segments of `tcp_base_mss` get through, larger ones will be tried.
fn start(t: &mut Tcb) {
    let base = t.ctl.base_mss.int().max(1) as u32;
    t.loss.mtup_mss = base.saturating_add(fixed_options(t));
    t.mtup = Search {
        since_ns: monotonic_ns(),
        ..Search::default()
    };
}

/// `tcp_mtup_init`: the connection is open.
pub(super) fn begin(t: &mut Tcb) {
    if t.ctl.mtu_probing.get() > 1 {
        start(t);
    }
}

/// `tcp_mtu_probing`: segments do not get through, which may be because they are too
/// large. Then it goes on with `tcp_base_mss`, and with half of what it is for each time
/// after, down to `tcp_mtu_probe_floor` and `tcp_min_snd_mss`.
pub(super) fn black_hole(t: &mut Tcb) {
    if !t.ctl.mtu_probing.is_on() {
        return;
    }
    if t.loss.mtup_mss == 0 {
        start(t);
        return;
    }
    let fixed = fixed_options(t);
    let half = t.loss.mtup_mss.saturating_sub(fixed) >> 1;
    let base = t.ctl.base_mss.int().max(0) as u32;
    let least = t.ctl.mtu_probe_floor.unsigned();
    let least = least.max(t.ctl.min_snd_mss.unsigned());
    t.loss.mtup_mss = half.min(base).max(least).saturating_add(fixed);
}

/// `tcp_mtu_check_reprobe`: `tcp_probe_interval` seconds after the search began it
/// begins again, from what is known to get through.
fn begin_again_if_due(t: &mut Tcb) {
    let interval = u64::from(t.ctl.probe_interval.unsigned()) * 1_000_000_000;
    let now = monotonic_ns();
    if now.saturating_sub(t.mtup.since_ns) >= interval {
        t.mtup = Search {
            since_ns: now,
            ..Search::default()
        };
    }
}

/// `tcp_mtu_probe`: what goes out next of `plain`, unless a larger segment is to be
/// tried. `None` if that has to wait for an ACK.
pub(super) fn next(t: &mut Tcb, plain: Cut) -> Option<Cut> {
    let low = t.loss.mtup_mss;
    let mss = send_mss(t);
    // "Not currently probing/verifying, not in recovery, have enough cwnd, and not
    // SACKing (the variable headers throw things off)."
    if low == 0
        || t.mtup.probe.is_some()
        || t.loss.ca_state != CaState::Open
        || t.cong.cwnd < 11
        || t.sack_book.pending() != 0
    {
        return Some(plain);
    }
    let known = known_mss(t);
    let high = match t.mtup.high {
        0 => known,
        high => high.min(known),
    };
    let size = ((high + low) / 2).saturating_sub(fixed_options(t));
    let threshold = i64::from(t.ctl.probe_threshold.int()).max(1);
    if i64::from(high) - i64::from(low) < threshold {
        begin_again_if_due(t);
        return Some(plain);
    }
    // Enough after it that its loss shows.
    let after = t.rack.reordering.saturating_add(1).saturating_mul(mss);
    let needed = size.saturating_add(after);
    if t.send_buf.unsent_len() < needed as usize || t.snd_wnd < needed {
        return Some(plain);
    }
    if recovery::receiver_room(t, t.snd_nxt) < needed {
        return None;
    }
    let in_flight = recovery::in_flight(t);
    if in_flight.saturating_add(2) > t.cong.cwnd {
        // "With none in flight, don't stall."
        return (in_flight == 0).then_some(plain);
    }
    Some(Cut {
        room: size,
        piece: size,
        probes: true,
    })
}

/// The segment `[start, start + len)` is the larger one, and is about to leave. "Decrement
/// cwnd here because we are sending effectively two packets."
pub(super) fn sent(t: &mut Tcb, start: u32, len: u32) {
    t.cong.cwnd = t.cong.cwnd.saturating_sub(1).max(1);
    t.mtup.probe = Some(Probe {
        size: len.saturating_add(fixed_options(t)),
        start,
        end: start.wrapping_add(len),
    });
}

/// Something is sent again, so the larger segment says nothing ("Inconclusive MTU
/// probe").
pub(super) fn forget(t: &mut Tcb) {
    t.mtup.probe = None;
}

/// The segment at `start` did not leave after all.
pub(super) fn unsent(t: &mut Tcb, start: u32) {
    if t.mtup.probe.is_some_and(|probe| probe.start == start) {
        t.mtup.probe = None;
        t.cong.cwnd = t.cong.cwnd.saturating_add(1);
    }
}

/// `tcp_mtup_probe_success`: SND.UNA moved, and if the larger segment arrived the next
/// ones have its size, and the congestion window is for fewer of them.
pub(super) fn acknowledged(t: &mut Tcb) {
    let una = t.snd_una;
    let Some(probe) = t.mtup.probe.filter(|probe| seq_leq(probe.end, una)) else {
        return;
    };
    // `net_header_len`, `struct tcphdr` and `icsk_ext_hdr_len` (`tcp_mss_to_mtu`).
    let headers = t.ext_headers.len() + if t.is_ipv6 { 60 } else { 40 };
    t.loss.prior_ssthresh = recovery::current_ssthresh(t);
    let bytes = u64::from(t.cong.cwnd) * u64::from(path_mss(t) + headers);
    t.cong.cwnd = (bytes / u64::from(probe.size + headers)).max(1) as u32;
    t.cong.cwnd_cnt = 0;
    t.cong.ssthresh = recovery::current_ssthresh(t);
    t.loss.mtup_mss = probe.size;
    t.mtup.probe = None;
    // `tcp_sync_mss`.
    let mss = path_mss(t);
    t.cong.set_mss(mss);
    mib::count(t, Mib::MtuProbeSuccess, 1);
}

/// `tcp_mtup_probe_failed`: a segment is lost, and it is the larger one: that is no
/// congestion, and what it carried goes again in segments that get through. Whether it
/// was that.
pub(super) fn lost(t: &mut Tcb) -> bool {
    let una = t.snd_una;
    let first = t.mtup.probe.filter(|probe| probe.start == una);
    let Some(probe) = first.filter(|_| t.loss.ca_state < CaState::Cwr) else {
        return false;
    };
    t.mtup.high = probe.size - 1;
    t.mtup.probe = None;
    mib::count(t, Mib::MtuProbeFail, 1);
    // "Restores the reduction we did in tcp_mtup_probe()".
    t.cong.cwnd = t.cong.cwnd.saturating_add(1);
    recovery::simple_retransmit(t, u32::MAX);
    true
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use alloc::vec::Vec;

    use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};
    use narf_lib::sysctl::tcp::{__reset_for_test, INITIAL};

    use super::super::core::{__install_test_tcb, __with_tcb_mut, remove_tcb};
    use super::super::state_machine::TcpState;
    use super::*;

    /// `f` of a connection to a peer that takes 1460 bytes, with room for 100 segments
    /// and data for as many.
    fn with_connection<R>(probing: i64, f: impl FnOnce(&mut Tcb) -> R) -> Option<R> {
        __reset_for_test();
        INITIAL.mtu_probing.set(probing);
        let [here, there] = [[10, 0, 79, 1], [10, 0, 79, 2]];
        let id = __install_test_tcb(here, 40_301, there, 80, TcpState::Established);
        let result = __with_tcb_mut(id, |t| {
            t.opts.peer_mss = 1460;
            t.cong.set_mss(1460);
            t.cong.cwnd = 100;
            t.snd_wnd = 146_000;
            t.send_buf.push(&alloc::vec![0; 146_000]);
            f(t)
        });
        remove_tcb(id);
        __reset_for_test();
        result
    }

    const PLAIN: Cut = Cut {
        room: 30_000,
        piece: 1024,
        probes: false,
    };

    /// The size of the segment that is sent now if it is a larger one. It arrives if the
    /// path takes `limit` bytes.
    fn step(t: &mut Tcb, limit: u32) -> Option<u32> {
        let cut = next(t, PLAIN).filter(|cut| cut.probes)?;
        let una = t.snd_una;
        sent(t, una, cut.room);
        // One at a time.
        if next(t, PLAIN) != Some(PLAIN) {
            return None;
        }
        if cut.room > limit {
            let found = lost(t);
            t.loss.ca_state = CaState::Open;
            return found.then_some(cut.room);
        }
        t.snd_una = una.wrapping_add(cut.room);
        t.snd_nxt = t.snd_una;
        acknowledged(t);
        (t.loss.mtup_mss == cut.room).then_some(cut.room)
    }

    /// `tcp_mtu_probe`: a binary search between `tcp_base_mss` and what the peer takes,
    /// until the bounds are `tcp_probe_threshold` apart, and again after
    /// `tcp_probe_interval`. The window is for as many bytes as before when the segments
    /// become larger, less the segment that the search took each time.
    fn the_largest_size_is_found() -> TestResult {
        let found = with_connection(2, |t| {
            let counts = || {
                [
                    mib::get(0, Mib::MtuProbeSuccess),
                    mib::get(0, Mib::MtuProbeFail),
                ]
            };
            let before = counts();
            begin(t);
            let first = path_mss(t);
            let sizes: Vec<u32> = core::iter::from_fn(|| step(t, 1300)).take(20).collect();
            let after = counts();
            INITIAL.probe_interval.set(0);
            let again = (next(t, PLAIN), next(t, PLAIN).map(|cut| cut.room));
            let window = t.cong.cwnd;
            let counted = [after[0] - before[0], after[1] - before[1]];
            (first, sizes, path_mss(t), window, counted, again)
        });
        let Some((first, sizes, last, window, counted, again)) = found else {
            return TestResult::Fail("setup: no connection");
        };
        kt_assert_eq!(first, 1024);
        kt_assert_eq!(sizes, [1242, 1351, 1296, 1323, 1309, 1302]);
        kt_assert_eq!(last, 1296);
        // 99 * 1064 / 1282 is 82, and 81 * 1282 / 1336 is 77.
        kt_assert_eq!(window, 77);
        kt_assert_eq!(counted, [2, 4]);
        kt_assert_eq!(again, (Some(PLAIN), Some((1460 + 1296) / 2)));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/mtu_probe", the_largest_size_is_found);

    /// `tcp_mtu_probing`: each time that segments do not get through they become smaller,
    /// down to the least, and not at all with `net.ipv4.tcp_mtu_probing` 0.
    fn segments_that_get_lost_become_smaller() -> TestResult {
        let sizes = |probing: i64, floor: i64| {
            with_connection(probing, |t| {
                INITIAL.mtu_probe_floor.set(floor);
                begin(t);
                [(); 6].map(|()| {
                    black_hole(t);
                    path_mss(t)
                })
            })
        };
        kt_assert_eq!(sizes(0, 48), Some([1460; 6]));
        kt_assert_eq!(sizes(1, 48), Some([1024, 512, 256, 128, 64, 48]));
        kt_assert_eq!(sizes(1, 200), Some([1024, 512, 256, 200, 200, 200]));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/mtu_probe", segments_that_get_lost_become_smaller);

    /// `net.ipv4.tcp_min_snd_mss`: a peer that asks for smaller segments gets these.
    fn no_segment_is_smaller_than_the_least() -> TestResult {
        let size = |asked: u16, least: i64| {
            with_connection(0, |t| {
                INITIAL.min_snd_mss.set(least);
                t.opts.peer_mss = asked;
                path_mss(t)
            })
        };
        kt_assert_eq!(size(100, 48), Some(100));
        kt_assert_eq!(size(8, 48), Some(48));
        kt_assert_eq!(size(100, 500), Some(500));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/mtu_probe", no_segment_is_smaller_than_the_least);
}
