// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The end of the data that fills no segment, with TCP_CORK, MSG_MORE and TCP_NODELAY,
//! and in a window that it does not fit in with the FIN, or that is small.

use narf_scheduler::narf_time::{now_cycles, ns_to_cycles};

use super::*;
use crate::tcp::core::{push_pending, send_errno_more, setsockopt_int, TCP_CORK, TCP_NODELAY};
use crate::tcp::state_machine::Shutdown;

const LOCAL: [u8; 4] = [10, 128, 0, 1];
const PORT: u16 = 40_281;

/// Run `test` on a connection of a fresh stack with Nagle's algorithm and nothing in
/// flight, given its id and the size of its segments.
fn on_connection(
    name: &'static str,
    test: fn(u32, usize) -> Result<(), &'static str>,
) -> TestResult {
    let (id, _, mss) = sack_conn(name, LOCAL, PORT);
    let _ = __with_tcb_mut(id, |t| t.nagle_enabled = true);
    let _ = drain();
    let result = test(id, mss);
    tcp_core::remove_tcb(id);
    iface::unregister(name);
    let _ = drain();
    verdict(result)
}

/// The lengths of the data segments that went out since the last call.
fn lengths() -> Vec<usize> {
    data_sent().into_iter().map(|(_, len)| len).collect()
}

/// setsockopt(2) of one of the two options.
fn set(id: u32, option: i32, on: bool) {
    let _ = setsockopt_int(id, option, i32::from(on));
    push_pending(id);
}

/// `len` bytes are written, with MSG_MORE if `more`. The timers wait for [`probe`],
/// however slowly the test runs.
fn write(id: u32, len: usize, more: bool) {
    let _ = send_errno_more(id, &pattern(len), more);
    hold_timer(id);
    let _ = __with_tcb_mut(id, |t| {
        if t.persist_deadline_cycles != 0 {
            t.persist_deadline_cycles = u64::MAX / 2;
        }
    });
}

/// The timer that asks for a window is due.
fn probe(id: u32) {
    let _ = __with_tcb_mut(id, |t| {
        if t.persist_deadline_cycles != 0 {
            t.persist_deadline_cycles = 1;
        }
    });
    tick(id);
}

/// `tcp_nagle_test`, `tcp_check_probe_timer`: with TCP_CORK the short end waits with
/// nothing in flight too, until the timer of the window probe sends it.
fn a_corked_end_waits_for_the_probe_timer() -> TestResult {
    on_connection("tcpcork", |id, mss| {
        set(id, TCP_CORK, true);
        write(id, 2 * mss + 100, false);
        check(
            lengths() == [mss, mss],
            "want the whole segments and no more",
        )?;
        let before = now_cycles();
        ack_of(id, 2 * mss as u32, Vec::new());
        let after = now_cycles();
        check(lengths().is_empty(), "an ACK sent the corked end")?;
        let timer = __with_tcb(id, |t| {
            let wait = ns_to_cycles(t.rtt.current_rto().max(200_000_000));
            (t.persist_deadline_cycles, wait)
        });
        let (due, wait) = timer.ok_or("the connection is gone")?;
        check(
            (before + wait..=after + wait).contains(&due),
            "the corked end does not wait for a timeout, and 200 ms at least",
        )?;
        write(id, 10, false);
        check(lengths().is_empty(), "a corked write went out by itself")?;
        probe(id);
        check(lengths() == [110], "the timer did not send the corked end")
    })
}
kernel_test_in!("net/tcp/cork", a_corked_end_waits_for_the_probe_timer);

/// `__tcp_sock_set_cork`, `__tcp_sock_set_nodelay`: the end of TCP_CORK sends what
/// waits, unless Nagle's algorithm holds it, and TCP_NODELAY what is queued by then.
fn options_send_what_waits() -> TestResult {
    on_connection("tcpuncork", |id, _| {
        set(id, TCP_CORK, true);
        write(id, 7, false);
        check(lengths().is_empty(), "a corked write went out")?;
        set(id, TCP_CORK, false);
        check(
            lengths() == [7],
            "the end of TCP_CORK did not send what waited",
        )?;

        // The seven bytes are on their way.
        set(id, TCP_CORK, true);
        write(id, 8, false);
        set(id, TCP_CORK, false);
        check(lengths().is_empty(), "the end of TCP_CORK overrode Nagle")?;
        ack_of(id, 7, Vec::new());
        check(lengths() == [8], "an ACK did not send what Nagle held")?;
        write(id, 9, false);
        check(lengths().is_empty(), "Nagle sends a second short segment")?;
        set(id, TCP_NODELAY, true);
        check(lengths() == [9], "TCP_NODELAY did not send what waited")?;

        // Only what is queued by then.
        set(id, TCP_CORK, true);
        write(id, 10, false);
        check(
            lengths().is_empty(),
            "TCP_NODELAY is stronger than TCP_CORK",
        )?;
        set(id, TCP_NODELAY, true);
        check(lengths() == [10], "TCP_NODELAY left what TCP_CORK held")?;
        write(id, 11, false);
        check(lengths().is_empty(), "TCP_NODELAY ended TCP_CORK")?;
        set(id, TCP_CORK, false);
        check(
            lengths() == [11],
            "with TCP_NODELAY the end of TCP_CORK waits",
        )
    })
}
kernel_test_in!("net/tcp/cork", options_send_what_waits);

/// `tcp_push`: MSG_MORE holds the short end of one write, with TCP_NODELAY too. The next
/// write without it takes it along, and an ACK sends it.
fn msg_more_holds_the_end_of_a_write() -> TestResult {
    on_connection("tcpmore", |id, mss| {
        set(id, TCP_NODELAY, true);
        write(id, 20, true);
        check(lengths().is_empty(), "a write with MSG_MORE went out")?;
        let armed = __with_tcb(id, |t| t.persist_deadline_cycles != 0);
        check(armed == Some(true), "no timer sends what MSG_MORE holds")?;
        write(id, 30, false);
        check(
            lengths() == [50],
            "the next write did not take the held bytes along",
        )?;
        ack_of(id, 50, Vec::new());
        write(id, mss + 60, true);
        check(
            lengths() == [mss],
            "MSG_MORE holds more, or less, than the end",
        )?;
        ack_of(id, 50 + mss as u32, Vec::new());
        check(lengths() == [60], "an ACK did not send what MSG_MORE held")
    })
}
kernel_test_in!("net/tcp/cork", msg_more_holds_the_end_of_a_write);

/// `tcp_snd_wnd_test`, `tcp_write_wakeup`: a FIN counts in the peer's window. The last
/// segment waits if it does not fit with it, until the timer sends the data alone.
fn a_fin_takes_room_in_the_window() -> TestResult {
    on_connection("tcpfinwnd", |id, _| {
        set(id, TCP_CORK, true);
        write(id, 100, false);
        let _ = __with_tcb_mut(id, |t| t.snd_wnd = 100);
        let sent = || -> Vec<(bool, usize)> {
            let frames = drain();
            let frames = tcp_frames(&frames);
            let shown = |f: &&Vec<u8>| (frame_flags(f) & FLAG_FIN != 0, frame_payload_len(f));
            frames.iter().map(shown).collect()
        };
        let _ = tcp_core::shutdown(id, Shutdown::Write);
        check(sent().is_empty(), "a FIN went past the window")?;
        probe(id);
        check(sent() == [(false, 100)], "want the data without the FIN")?;
        ack_of(id, 100, Vec::new());
        check(
            sent() == [(true, 0)],
            "the FIN did not follow into the open window",
        )
    })
}
kernel_test_in!("net/tcp/cork", a_fin_takes_room_in_the_window);

/// `tcp_bound_to_half_wnd`: data goes to a peer whose window is smaller than a segment could
/// be, without the timer that asks for a larger one.
fn a_small_window_takes_segments_at_once() -> TestResult {
    on_connection("tcpsmallwnd", |id, mss| {
        check(mss > 900, "setup: the segments are small already")?;
        let _ = __with_tcb_mut(id, |t| {
            t.max_window = 900;
            t.snd_wnd = 900;
        });
        write(id, 2_000, false);
        check(
            lengths() == [450, 450],
            "want two segments in a window of 900 bytes",
        )
    })
}
kernel_test_in!("net/tcp/cork", a_small_window_takes_segments_at_once);
