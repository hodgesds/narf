// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp.c (tcp_init_sock), include/net/tcp.h
// (keepalive_time_when, tcp_fin_time, tcp_notsent_lowat), net/ipv4/tcp_input.c
// (tcp_send_challenge_ack, tcp_init_buffer_space) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What a connection takes from the sysctls of its network namespace
//! ([`Tcb::ctl`]): what it starts with, and the numbers that hold while no socket
//! option says another one.

use alloc::boxed::Box;
use core::sync::atomic::Ordering;

use narf_lib::sysctl::tcp::Tunables;
use narf_scheduler::narf_time;

use crate::ip_output::{get_random_u32, get_random_u32_below};

use super::congestion::{Bbr, CongestionControl, Cubic, Reno};
use super::core::{send_mss, Tcb};
use super::rack::Rack;
use super::recovery;

const SECOND_NS: u64 = 1_000_000_000;

/// `tcp_init_sock`, once the connection has [`Tcb::ctl`]. The window that a receive
/// buffer gives is half of it (see [`super::autotune`]).
#[inline(never)]
pub(super) fn init_sock(t: &mut Tcb) {
    t.rtt = recovery::init_rtt(&t.ctl);
    t.rack = Rack::with_reordering(t.ctl.reordering.unsigned());
    t.cc = congestion_control(t.ctl.congestion_control_name());
    t.send_buf.limit = t.ctl.wmem[1].unsigned() as usize;
    t.recv_buf.limit = (t.ctl.rmem[1].unsigned() / 2).max(1) as usize;
    t.rcv_wnd = t.recv_buf.window();
    t.opts.our_wscale = t.ctl.window_scale();
}

/// `tcp_assign_congestion_control`.
pub(super) fn congestion_control(name: &str) -> Box<dyn CongestionControl> {
    match name {
        "cubic" => Box::new(Cubic),
        "bbr" => Box::new(Bbr),
        _ => Box::new(Reno),
    }
}

/// `tcp_init_buffer_space`: the connection is open, and its send buffer is for the
/// first window at least, unless `SO_SNDBUF` was set.
pub(super) fn init_buffer_space(t: &mut Tcb) {
    if t.sndbuf_locked {
        return;
    }
    // `tcp_sndbuf_expand`: what two windows take as skbs, with `MAX_TCP_HEADER` and
    // `struct skb_shared_info` (320 bytes each) and `struct sk_buff`.
    let mss = send_mss(t);
    let of_segment = (mss + 640).next_power_of_two() + 256;
    let segments = (t.cong.cwnd / mss)
        .max(10)
        .max(t.rack.reordering.saturating_add(1));
    let wanted = 2 * u64::from(of_segment) * u64::from(segments);
    let most = u64::from(t.ctl.wmem[2].unsigned());
    t.send_buf.limit = t.send_buf.limit.max(wanted.min(most) as usize);
}

/// Seconds as `proc_dointvec_jiffies` keeps them. A negative number of jiffies is a
/// large one where it is compared with the time that went by.
fn seconds(value: i64) -> u64 {
    match u64::try_from(value) {
        Ok(seconds) => seconds.saturating_mul(SECOND_NS),
        Err(_) => u64::from(u32::MAX) * 1_000_000,
    }
}

/// `keepalive_time_when`.
pub(super) fn keepalive_idle_ns(t: &Tcb) -> u64 {
    match t.keepalive_idle_ns {
        0 => seconds(t.ctl.keepalive_time.get()),
        own => own,
    }
}

/// `keepalive_intvl_when`.
pub(super) fn keepalive_intvl_ns(t: &Tcb) -> u64 {
    match t.keepalive_intvl_ns {
        0 => seconds(t.ctl.keepalive_intvl.get()),
        own => own,
    }
}

/// `keepalive_probes`.
pub(super) fn keepalive_probes(t: &Tcb) -> u8 {
    match t.keepalive_cnt {
        0 => t.ctl.keepalive_probes.get().clamp(0, 255) as u8,
        own => own,
    }
}

/// `tcp_notsent_lowat`.
pub(super) fn notsent_lowat(t: &Tcb) -> u32 {
    match t.notsent_lowat {
        0 => t.ctl.notsent_lowat.unsigned(),
        own => own,
    }
}

/// What `TCP_LINGER2` reads as: `tcp_fin_timeout` unless it was set.
pub(super) fn linger2_secs(t: &Tcb) -> i32 {
    match t.linger2_secs {
        0 => t.ctl.fin_timeout.int(),
        own => own,
    }
}

/// `tcp_fin_time`: how long a connection that no process has any more waits for the
/// peer's FIN, three and a half timeouts at least. `None` with `TCP_LINGER2` below 0.
pub(super) fn fin_time_ns(t: &Tcb) -> Option<u64> {
    fin_time_of(t.linger2_secs, &t.ctl, t.rtt.current_rto())
}

/// The same for a connection with this `TCP_LINGER2`, 0 without one, and timeout.
pub(super) fn fin_time_of(linger2: i32, ctl: &Tunables, rto_ns: u64) -> Option<u64> {
    let secs = match linger2 {
        ..0 => return None,
        0 => ctl.fin_timeout.int(),
        own => own,
    };
    let own = u64::try_from(secs).unwrap_or(0) * SECOND_NS;
    Some(own.max(rto_ns / 2 * 7))
}

/// `get_random_u32_inclusive(half, ack_limit + half - 1)` in `tcp_challenge_ack_allowed`:
/// the least that a second may have with `tcp_challenge_ack_limit` as the `u32` that it
/// is there, and how many numbers from there on are drawn from, 0 for all. The sums
/// wrap, so that 0 and numbers below it leave next to no limit.
fn challenge_acks(limit: u32) -> (u32, u32) {
    (limit.wrapping_add(1) >> 1, limit)
}

/// Take one of the challenge ACKs that a namespace may send in this second
/// (`net.ipv4.tcp_challenge_ack_limit`). How many these are varies around the limit
/// from second to second, so that nobody can tell from it how many were sent.
pub(super) fn challenge_ack_allowed(ctl: &Tunables) -> bool {
    let limit = ctl.challenge_ack_limit.unsigned();
    if limit == i32::MAX as u32 {
        return true;
    }
    let second = narf_time::monotonic_ns() / SECOND_NS;
    if ctl.challenge_second.swap(second, Ordering::Relaxed) != second {
        let (least, span) = challenge_acks(limit);
        let more = match span {
            0 => get_random_u32(),
            _ => get_random_u32_below(span),
        };
        ctl.challenge_count
            .store(least.wrapping_add(more), Ordering::Relaxed);
    }
    let left = &ctl.challenge_count;
    left.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
        .is_ok()
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
    use narf_lib::sysctl::tcp;

    use super::*;

    /// `tcp_challenge_ack_allowed` of v7.4, whose `ack_limit` is a `u32`: the range for
    /// limits above, at and below 0, and with 0 a number of all of them.
    fn a_second_has_the_challenge_acks_of_its_limit() -> TestResult {
        for (limit, range) in [
            (1, (1, 1)),
            (1000, (500, 1000)),
            (0, (0, 0)),
            (-1, (0, u32::MAX)),
            (-5, (0x7fff_fffe, 0xffff_fffb)),
            (i32::MIN, (0x4000_0000, 0x8000_0000)),
        ] {
            kt_assert_eq!(challenge_acks(limit as u32), range);
        }
        // Not a namespace that is there: these are its own values, and nobody else's.
        let ctl = tcp::of(0x6368_6c67);
        let second = || {
            ctl.challenge_second.store(u64::MAX, Ordering::Relaxed);
            let allowed = challenge_ack_allowed(&ctl);
            (allowed, ctl.challenge_count.load(Ordering::Relaxed))
        };
        ctl.challenge_ack_limit.set(0);
        // Four numbers below 65536 in a row come once in 2^64 times.
        let drawn = [second(), second(), second(), second()];
        kt_assert!(
            drawn
                .iter()
                .any(|&(allowed, left)| allowed && left >= 65_535),
            "a limit of 0 does not draw a number"
        );
        ctl.challenge_ack_limit.set(1);
        kt_assert_eq!(second(), (true, 0));
        TestResult::Pass
    }
    kernel_test_in!(
        "net/tcp/tunables",
        a_second_has_the_challenge_acks_of_its_limit
    );
}
