// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UDP cork coalescing state (#4093 remainder).
//!
//! `SO_RCVLOWAT` readiness landed; `UDP_CORK` still returns
//! `-ENOPROTOOPT`. Linux `net/ipv4/udp.c` corking accumulates
//! `sendmsg` payloads (with `MSG_MORE` as the per-call form)
//! into one datagram until uncork, a send without `MSG_MORE`,
//! or the datagram would exceed the maximum size. This module
//! is that accumulation state machine: feed it sends and cork
//! toggles, it says buffer, flush-as-one-datagram, or refuse
//! with `-EMSGSIZE`. Wiring it into the UDP send path and the
//! remaining stored-only sockopts remain the #4093 remainder.

/// Largest UDP payload (65535 - 20 IP - 8 UDP).
pub const MAX_UDP_PAYLOAD: usize = 65_507;

/// What the send path should do with a send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorkAction {
    /// Buffer the payload; nothing goes on the wire yet.
    Buffer,
    /// Flush the accumulated bytes as one datagram of this size
    /// (including the current send, if any).
    Flush(usize),
    /// The datagram would exceed the maximum: `-EMSGSIZE`, and
    /// the cork state is unchanged.
    TooBig,
}

/// Cork accumulation state for one UDP socket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CorkState {
    corked: bool,
    buffered: usize,
}

impl CorkState {
    /// Fresh socket: uncorked, nothing buffered.
    pub const fn new() -> Self {
        Self {
            corked: false,
            buffered: 0,
        }
    }

    /// Bytes currently buffered under the cork.
    pub const fn buffered(&self) -> usize {
        self.buffered
    }

    /// Is `UDP_CORK` set?
    pub const fn corked(&self) -> bool {
        self.corked
    }

    /// `setsockopt(UDP_CORK)`. Uncorking flushes whatever is
    /// buffered; corking an already-corked socket is a no-op.
    pub fn set_cork(&mut self, on: bool) -> CorkAction {
        if on {
            self.corked = true;
            CorkAction::Buffer
        } else {
            self.corked = false;
            self.flush()
        }
    }

    /// One `sendmsg` of `len` bytes; `msg_more` is `MSG_MORE`.
    pub fn send(&mut self, len: usize, msg_more: bool) -> CorkAction {
        if len > MAX_UDP_PAYLOAD || self.buffered + len > MAX_UDP_PAYLOAD {
            return CorkAction::TooBig;
        }
        if self.corked || msg_more {
            self.buffered += len;
            CorkAction::Buffer
        } else {
            let total = self.buffered + len;
            self.buffered = 0;
            CorkAction::Flush(total)
        }
    }

    /// Flush buffered bytes without changing the cork flag
    /// (socket close / disconnect path). Empty flush is a no-op
    /// reported as `Buffer` so callers send nothing.
    pub fn flush(&mut self) -> CorkAction {
        if self.buffered == 0 {
            CorkAction::Buffer
        } else {
            let total = self.buffered;
            self.buffered = 0;
            CorkAction::Flush(total)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncorked_sends_flush_immediately() {
        let mut c = CorkState::new();
        assert_eq!(c.send(100, false), CorkAction::Flush(100));
        assert_eq!(c.buffered(), 0);
    }

    #[test]
    fn cork_accumulates_until_uncork() {
        let mut c = CorkState::new();
        assert_eq!(c.set_cork(true), CorkAction::Buffer);
        assert_eq!(c.send(100, false), CorkAction::Buffer);
        assert_eq!(c.send(50, false), CorkAction::Buffer);
        assert_eq!(c.buffered(), 150);
        assert_eq!(c.set_cork(false), CorkAction::Flush(150));
        assert_eq!(c.buffered(), 0);
    }

    #[test]
    fn msg_more_coalesces_without_cork() {
        let mut c = CorkState::new();
        assert_eq!(c.send(10, true), CorkAction::Buffer);
        assert_eq!(c.send(10, true), CorkAction::Buffer);
        assert_eq!(c.send(10, false), CorkAction::Flush(30));
    }

    #[test]
    fn oversize_refused_state_unchanged() {
        let mut c = CorkState::new();
        c.set_cork(true);
        assert_eq!(c.send(MAX_UDP_PAYLOAD, false), CorkAction::Buffer);
        assert_eq!(c.send(1, false), CorkAction::TooBig);
        assert_eq!(c.buffered(), MAX_UDP_PAYLOAD);
        assert_eq!(c.set_cork(false), CorkAction::Flush(MAX_UDP_PAYLOAD));
        assert_eq!(c.send(MAX_UDP_PAYLOAD + 1, false), CorkAction::TooBig);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_udp_cork() -> TestResult {
        let mut c = CorkState::new();
        c.set_cork(true);
        c.send(10, false);
        if c.set_cork(false) != CorkAction::Flush(10) {
            return TestResult::Fail("udp cork flush wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/udp", smoke_udp_cork);
}
