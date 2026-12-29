// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_input.c (tcp_rcv_space_adjust, tcp_rcvbuf_grow,
// tcp_rcv_rtt_measure, tcp_init_buffer_space), net/core/sock.c (__sock_set_rcvbuf),
// net/ipv4/tcp.c (tcp_set_window_clamp) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The receive window of an end of a TCP connection within the host, by which the other end
//! makes its segments, and with it how much this one can write before it is read.
//!
//! It starts as what `sk_rcvbuf` gives, 64 KiB by default, and grows while the reader takes
//! more in each round trip (`narf_net::tcp::autotune`), unless SO_RCVBUF was set. The round
//! trip of such a connection is the time in which a window of data comes.

use narf_net::tcp::autotune::RcvSpace;
use narf_net::tcp::within_host::End;
use narf_scheduler::narf_time::monotonic_ns;

use super::{RingInner, SocketFile, RING_CAP};

const SOCK_RCVBUF_LOCK: i32 = 2;

pub(super) struct Window {
    /// `tcp_win_from_space(sk_rcvbuf)`.
    limit: u32,
    /// `window_clamp`.
    clamp: u32,
    space: RcvSpace,
}

impl Window {
    pub(super) fn new() -> Self {
        Self {
            limit: RING_CAP as u32,
            clamp: u32::MAX,
            space: RcvSpace::default(),
        }
    }

    /// What the other end sees.
    fn bytes(&self) -> u32 {
        self.limit.min(self.clamp)
    }

    /// How much waits for the reader at most. What is past a small window waits in the send
    /// buffer of the other end (`sk_sndbuf`), which is part of the ring here.
    pub(super) fn room(&self) -> usize {
        self.bytes().max(RING_CAP as u32) as usize
    }
}

fn now_us() -> u64 {
    monotonic_ns() / 1000
}

impl RingInner {
    /// `rcv_rtt_est` in microseconds and `rcvq_space.space`.
    pub(super) fn tcp_space(&self) -> (u32, u32) {
        let Window { space, .. } = &self.window;
        let of_reader = match space.space {
            // `tcp_init_buffer_space`.
            0 => self.window.bytes(),
            of_reader => of_reader,
        };
        (space.rtt_us8 >> 3, of_reader)
    }

    /// `tcp_event_data_recv`: data of the other end has come in.
    pub(super) fn data_came(&mut self) {
        let window = self.window.bytes();
        let came = self.stream_write_seq as u32;
        self.window.space.measure_window(came, window, now_us());
    }

    /// `tcp_rcv_space_adjust`: the reader has taken `n` bytes that `writer` had sent.
    pub(super) fn data_read(&mut self, n: usize, writer: &End) {
        let waiting = self.buf.len() as u32;
        let window = &mut self.window;
        window.space.copied = window.space.copied.wrapping_add(n as u32);
        let grown = writer.adjust_window(&mut window.space, now_us(), waiting, window.limit);
        if let Some(limit) = grown {
            // "Make the window clamp follow along."
            (window.limit, window.clamp) = (limit, u32::MAX);
        }
    }
}

impl SocketFile {
    /// The receive window of this end of a connection within the host, which `begins` or
    /// for which SO_RCVBUF or TCP_WINDOW_CLAMP was set, by the options of the socket. The
    /// options are not locked.
    pub(super) fn window_within_host(&self, begins: bool) {
        let Some((rx, tx)) = self.loopback_rings() else {
            return;
        };
        let (rcvbuf, locked, clamp) = {
            let opts = self.options.lock();
            let locked = opts.ext.buf_lock & SOCK_RCVBUF_LOCK != 0;
            (opts.rcvbuf, locked, opts.tcp_window_clamp)
        };
        let window = {
            let mut g = rx.inner.lock();
            let window = &mut g.window;
            if begins || locked {
                window.limit = (rcvbuf / 2).max(1);
            }
            window.space.locked = locked;
            window.clamp = match clamp {
                0 => u32::MAX,
                clamp => clamp,
            };
            window.bytes()
        };
        if let Some(end) = &tx.writer {
            end.set_window(window);
        }
        if !begins {
            // There may be room for the other end now.
            rx.sync_readiness(narf_filesystem::POLL_OUT);
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use core::net::Ipv4Addr;

    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::super::{RingBuf, SockMemcg};
    use super::*;

    /// A reader that takes more in each round trip gets a larger window, and one with
    /// SO_RCVBUF keeps its own.
    fn a_window_within_the_host_grows() -> TestResult {
        for locked in [false, true] {
            let [end, _] = End::pair(0, Ipv4Addr::LOCALHOST.into(), RING_CAP, [0; 2]);
            let mss = end.mss();
            let ring = RingBuf::new_tcp(0, SockMemcg::default(), end.clone());
            {
                let mut g = ring.inner.lock();
                // A round trip of a microsecond, and 40000 bytes read in the last one.
                g.window.space.rtt_us8 = 8;
                g.window.space.space = 40_000;
                g.window.space.locked = locked;
            }
            let data = alloc::vec![7; 200_000];
            let mut read = alloc::vec![0; 200_000];
            kt_assert_eq!(ring.write(&data, false).ok(), Some(RING_CAP));
            kt_assert_eq!(ring.read(&mut read, false), RING_CAP);
            // Twice that, and a thousandth of it more.
            let window = match locked {
                true => RING_CAP,
                false => 131_072 + 131,
            };
            kt_assert_eq!(ring.inner.lock().window.room(), window);
            kt_assert_eq!(ring.write(&data, false).ok(), Some(window));
            kt_assert_eq!(ring.read(&mut read, false), window);
            kt_assert!(
                read[..window] == data[..window],
                "a large write came out as another one"
            );
            // `tcp_bound_to_half_wnd`: the segments of the writer grow with it.
            kt_assert_eq!(end.mss() > mss, !locked);
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/tcp_window", a_window_within_the_host_grows);
}
