// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/xfrm/xfrm_replay.c (the IPsec
// anti-replay bitmap; same RFC 4303 §3.4.3 algorithm, written here from
// the RFC).
// Linux kernel credits: see LICENSES.md.

//! Receive-side sliding replay window (spec §3.6).
//!
//! The RFC 4303 §3.4.3 anti-replay window: the highest sequence number
//! accepted so far (`top`) and a bitmap of which of the [`WINDOW`]
//! numbers ending at `top` have been accepted. A number above `top` is
//! new; one inside the window is new unless its bit is set; one below
//! the window is refused as too old.
//!
//! Checking and recording are separate steps, as RFC 4303 requires:
//! [`ReplayWindow::check`] runs before the AEAD open (a cheap early
//! refusal), and [`ReplayWindow::commit`] runs only after the record
//! authenticated, so a forged record can never advance or poison the
//! window.
//!
//! <https://datatracker.ietf.org/doc/html/rfc4303#section-3.4.3>

/// Window width in sequence numbers.
pub const WINDOW: u64 = 128;

/// Why [`ReplayWindow::check`] refused a sequence number.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Replay {
    /// The number was already accepted.
    Duplicate,
    /// The number is [`WINDOW`] or more below the highest accepted one.
    TooOld,
}

/// Sliding anti-replay window over 64-bit sequence numbers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayWindow {
    /// Highest accepted sequence number (meaningless while `seen` is
    /// false).
    top: u64,
    /// Bit `i` set: `top - i` was accepted.
    bits: u128,
    /// Whether any number has been accepted.
    seen: bool,
}

impl ReplayWindow {
    /// An empty window: every sequence number is new.
    pub const fn new() -> Self {
        Self {
            top: 0,
            bits: 0,
            seen: false,
        }
    }

    /// Whether `seq` would be accepted. Does not change the window.
    pub fn check(&self, seq: u64) -> Result<(), Replay> {
        if !self.seen || seq > self.top {
            return Ok(());
        }
        let off = self.top - seq;
        if off >= WINDOW {
            return Err(Replay::TooOld);
        }
        if (self.bits >> off) & 1 == 1 {
            Err(Replay::Duplicate)
        } else {
            Ok(())
        }
    }

    /// Record `seq` as accepted. Call only after the record carrying it
    /// authenticated and after [`ReplayWindow::check`] passed.
    pub fn commit(&mut self, seq: u64) {
        if !self.seen {
            self.seen = true;
            self.top = seq;
            self.bits = 1;
            return;
        }
        if seq > self.top {
            let shift = seq - self.top;
            self.bits = if shift >= WINDOW {
                0
            } else {
                self.bits << shift
            };
            self.bits |= 1;
            self.top = seq;
        } else {
            let off = self.top - seq;
            if off < WINDOW {
                self.bits |= 1u128 << off;
            }
        }
    }

    /// Highest accepted sequence number, if any.
    pub fn top(&self) -> Option<u64> {
        self.seen.then_some(self.top)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_and_duplicates() {
        let mut w = ReplayWindow::new();
        for s in 0..300 {
            assert_eq!(w.check(s), Ok(()));
            w.commit(s);
            assert_eq!(w.check(s), Err(Replay::Duplicate));
        }
        assert_eq!(w.top(), Some(299));
        assert_eq!(w.check(299 - (WINDOW - 1)), Err(Replay::Duplicate));
        assert_eq!(w.check(299 - WINDOW), Err(Replay::TooOld));
    }

    #[test]
    fn reorder_within_window() {
        let mut w = ReplayWindow::new();
        w.commit(10);
        w.commit(5);
        assert_eq!(w.check(5), Err(Replay::Duplicate));
        assert_eq!(w.check(7), Ok(()));
        w.commit(200);
        // 200 - 127 = 73 is the oldest still tracked.
        assert_eq!(w.check(73), Ok(()));
        assert_eq!(w.check(72), Err(Replay::TooOld));
        assert_eq!(w.check(10), Err(Replay::TooOld));
        w.commit(73);
        assert_eq!(w.check(73), Err(Replay::Duplicate));
    }

    #[test]
    fn jump_clears_bitmap() {
        let mut w = ReplayWindow::new();
        w.commit(0);
        w.commit(1_000_000);
        assert_eq!(w.check(1_000_000 - 1), Ok(()));
        assert_eq!(w.check(0), Err(Replay::TooOld));
        w.commit(u64::MAX);
        assert_eq!(w.check(u64::MAX), Err(Replay::Duplicate));
        assert_eq!(w.check(u64::MAX - 1), Ok(()));
    }

    #[test]
    fn check_does_not_mutate() {
        let mut w = ReplayWindow::new();
        w.commit(3);
        let before = w.clone();
        let _ = w.check(4);
        let _ = w.check(3);
        assert_eq!(w, before);
    }
}
