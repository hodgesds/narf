// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! TCP urgent-data (out-of-band) receiver state (#4124 remainder).
//!
//! The loopback path reports `EPOLLPRI` and honours `SO_OOBINLINE`;
//! what remains is the wired-TCB urgent pointer, `SIOCATMARK`, and
//! `SIGURG`. This module is the pure state machine those three
//! share, in Linux `net/ipv4/tcp.c` terms: the urgent mark is a
//! stream offset, `tcp_at_mark` compares the read position against
//! it, a new mark beyond the old one raises `SIGURG` to the socket
//! owner, and inline mode delivers the urgent byte in sequence
//! instead of holding it for `recv(MSG_OOB)`. Wiring it into the
//! wired TCB receive path remains the remainder.

/// Receiver-side urgent state for one TCP socket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UrgentState {
    /// Stream offset one past the urgent byte (Linux `urg_data`
    /// sequence position), when urgent data is pending.
    mark: Option<u64>,
    /// `SO_OOBINLINE`: deliver the urgent byte in the normal stream.
    inline: bool,
    /// The urgent byte itself, held for `recv(MSG_OOB)` when not
    /// inline. `None` once consumed or when inline.
    held_byte: Option<u8>,
}

/// What the receive path should do with a newly arrived urgent byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrgArrival {
    /// Hold it out of band; `EPOLLPRI` becomes ready and
    /// `recv(MSG_OOB)` returns it.
    HoldOutOfBand,
    /// Deliver it inline at its stream position; no `EPOLLPRI`.
    DeliverInline,
}

impl UrgentState {
    /// Fresh state: no mark, out-of-band delivery.
    pub const fn new() -> Self {
        Self {
            mark: None,
            inline: false,
            held_byte: None,
        }
    }

    /// Set/clear `SO_OOBINLINE`. Switching to inline with a byte
    /// already held keeps it held (Linux does not retroactively
    /// splice it into the stream); the next urgent byte is inline.
    pub fn set_inline(&mut self, inline: bool) {
        self.inline = inline;
    }

    /// Is `SO_OOBINLINE` set?
    pub const fn inline(&self) -> bool {
        self.inline
    }

    /// Record an urgent byte arriving at stream offset `offset`
    /// (the byte's own position; the mark sits one past it).
    /// Returns the delivery decision and whether `SIGURG` should be
    /// raised: Linux signals when the new mark advances past any
    /// previous mark, not on retransmitted urgent pointers.
    pub fn on_urgent(&mut self, offset: u64, byte: u8) -> (UrgArrival, bool) {
        let new_mark = offset.saturating_add(1);
        let advance = self.mark.is_none_or(|old| new_mark > old);
        if advance {
            self.mark = Some(new_mark);
        }
        if self.inline {
            (UrgArrival::DeliverInline, advance)
        } else {
            if advance {
                self.held_byte = Some(byte);
            }
            (UrgArrival::HoldOutOfBand, advance)
        }
    }

    /// `SIOCATMARK`: the read position `read_offset` is at the
    /// urgent mark, so the next byte is the urgent byte (or it has
    /// just been consumed inline).
    pub fn at_mark(&self, read_offset: u64) -> bool {
        self.mark.is_some_and(|mark| read_offset + 1 == mark)
    }

    /// Should poll/epoll report `EPOLLPRI`? Only while an
    /// out-of-band byte is actually held for `recv(MSG_OOB)`.
    pub const fn poll_pri(&self) -> bool {
        self.held_byte.is_some()
    }

    /// `recv(MSG_OOB)`: take the held byte, clearing the mark.
    /// `None` is Linux's `-EINVAL` when no urgent data waits.
    pub fn recv_oob(&mut self) -> Option<u8> {
        let byte = self.held_byte.take()?;
        self.mark = None;
        Some(byte)
    }

    /// The read position moved to `read_offset` consuming normal
    /// data. Passing the mark without reading the urgent byte
    /// discards it (Linux drops stale urgent data once the stream
    /// reads past it).
    pub fn on_read(&mut self, read_offset: u64) {
        if self.mark.is_some_and(|mark| read_offset >= mark) {
            self.mark = None;
            self.held_byte = None;
        }
    }

    /// Current mark, for diagnostics.
    pub const fn mark(&self) -> Option<u64> {
        self.mark
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oob_hold_poll_and_recv() {
        let mut u = UrgentState::new();
        assert!(!u.poll_pri());
        let (how, sig) = u.on_urgent(100, b'!');
        assert_eq!(how, UrgArrival::HoldOutOfBand);
        assert!(sig);
        assert!(u.poll_pri());
        assert!(u.at_mark(100));
        assert!(!u.at_mark(99));
        assert_eq!(u.recv_oob(), Some(b'!'));
        assert!(!u.poll_pri());
        assert_eq!(u.recv_oob(), None);
    }

    #[test]
    fn retransmitted_mark_does_not_resignal() {
        let mut u = UrgentState::new();
        assert!(u.on_urgent(100, b'a').1);
        assert!(!u.on_urgent(100, b'a').1);
        assert!(!u.on_urgent(50, b'b').1);
        assert!(u.on_urgent(200, b'c').1);
        assert_eq!(u.recv_oob(), Some(b'c'));
    }

    #[test]
    fn inline_delivers_without_pri() {
        let mut u = UrgentState::new();
        u.set_inline(true);
        let (how, sig) = u.on_urgent(10, b'x');
        assert_eq!(how, UrgArrival::DeliverInline);
        assert!(sig);
        assert!(!u.poll_pri());
        assert!(u.at_mark(10));
        assert_eq!(u.recv_oob(), None);
    }

    #[test]
    fn reading_past_mark_discards() {
        let mut u = UrgentState::new();
        u.on_urgent(100, b'!');
        u.on_read(100);
        assert!(u.poll_pri(), "at the mark, byte still held");
        u.on_read(101);
        assert!(!u.poll_pri());
        assert_eq!(u.mark(), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_urgent_state() -> TestResult {
        let mut u = UrgentState::new();
        u.on_urgent(7, b'u');
        if !u.poll_pri() || !u.at_mark(7) || u.recv_oob() != Some(b'u') {
            return TestResult::Fail("urgent hold/at-mark/recv wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/urgent", smoke_urgent_state);
}
