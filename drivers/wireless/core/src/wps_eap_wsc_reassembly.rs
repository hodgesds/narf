// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! WPS EAP-WSC fragmentation reassembly (Refs #2986).
//!
//! F17 WPS: EAP-WSC messages larger than the EAP MTU are
//! fragmented with the WSC flags byte (more-fragments,
//! length-included) and reassembled by the enrollee before
//! the WPS state machine sees them. NARF's EAPOL passthrough
//! is Key-only on the in-driver families, so EAP-WSC never
//! reaches a reassembler at all. Linux mac80211 delivers
//! EAPOL to userspace, where wpa_supplicant reassembles; an
//! in-driver WPS enrollee needs the same logic in-kernel.
//!
//! This module is the reassembler, pure and bounded: fragment
//! admission, sequence/duplicate handling, total-length
//! enforcement, and timeout abandonment. The EAPOL routing
//! slice feeds it fragments; it emits exactly one complete
//! message or a counted refusal.

/// WSC flags bit: more fragments follow.
pub const WSC_FLAG_MORE: u8 = 1 << 0;
/// WSC flags bit: total length field present (first fragment).
pub const WSC_FLAG_LENGTH: u8 = 1 << 1;
/// Maximum reassembled WPS message length.
pub const WSC_MAX_MESSAGE: usize = 8192;
/// Reassembly timeout: fragments arriving later abandon the
/// partial message (peer restarted the exchange).
pub const WSC_REASSEMBLY_TIMEOUT_MS: u64 = 5_000;

/// One EAP-WSC fragment as delivered by EAPOL routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WscFragment<'a> {
    /// WSC flags byte.
    pub flags: u8,
    /// Total message length, present when WSC_FLAG_LENGTH.
    pub total_len: Option<u16>,
    /// Fragment payload (WPS attributes chunk).
    pub payload: &'a [u8],
    /// Arrival time, monotonic milliseconds.
    pub now_ms: u64,
}

/// Reassembly outcome for one fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReassemblyOutcome {
    /// Fragment accepted; more expected.
    Pending {
        /// Bytes buffered so far.
        buffered: usize,
        /// Total expected, when known.
        total: Option<usize>,
    },
    /// Message complete; `len` bytes are in the output buffer.
    Complete {
        /// Complete message length.
        len: usize,
    },
    /// Fragment refused; reassembly state unchanged unless
    /// the refusal is an abandonment (see counters).
    Refused {
        /// Why.
        reason: RefuseReason,
    },
}

/// Why a fragment was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefuseReason {
    /// Declared total length exceeds the maximum.
    MessageTooLarge,
    /// Fragment would overrun the declared total.
    Overrun,
    /// Continuation fragment with no reassembly in progress.
    UnexpectedContinuation,
    /// New first fragment while one is in progress and not
    /// yet timed out (peer confusion; the old one is kept
    /// until timeout so a retransmit cannot hijack).
    AlreadyInProgress,
    /// Empty payload fragment that is not a terminator.
    EmptyFragment,
}

/// Bounded EAP-WSC reassembler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WscReassembler {
    buffer: [u8; WSC_MAX_MESSAGE],
    buffered: usize,
    total: Option<usize>,
    started_ms: u64,
    in_progress: bool,
    /// Messages completed (diagnostic).
    pub completed: u32,
    /// Partial messages abandoned on timeout (diagnostic).
    pub abandoned: u32,
}

impl WscReassembler {
    /// New reassembler, idle.
    pub const fn new() -> Self {
        Self {
            buffer: [0; WSC_MAX_MESSAGE],
            buffered: 0,
            total: None,
            started_ms: 0,
            in_progress: false,
            completed: 0,
            abandoned: 0,
        }
    }

    /// Whether a reassembly is in progress.
    pub const fn in_progress(&self) -> bool {
        self.in_progress
    }

    fn reset(&mut self) {
        self.buffered = 0;
        self.total = None;
        self.in_progress = false;
    }

    fn timed_out(&self, now_ms: u64) -> bool {
        self.in_progress && now_ms.saturating_sub(self.started_ms) > WSC_REASSEMBLY_TIMEOUT_MS
    }

    /// Feed one fragment. On `Complete`, copy the message out
    /// with [`WscReassembler::message`] before feeding more.
    pub fn feed(&mut self, fragment: WscFragment<'_>) -> ReassemblyOutcome {
        let first = fragment.flags & WSC_FLAG_LENGTH != 0 || !self.in_progress;
        if self.timed_out(fragment.now_ms) {
            self.reset();
            self.abandoned = self.abandoned.saturating_add(1);
        }
        if first && self.in_progress {
            return ReassemblyOutcome::Refused {
                reason: RefuseReason::AlreadyInProgress,
            };
        }
        if !first && !self.in_progress {
            return ReassemblyOutcome::Refused {
                reason: RefuseReason::UnexpectedContinuation,
            };
        }
        if fragment.payload.is_empty() && fragment.flags & WSC_FLAG_MORE != 0 {
            return ReassemblyOutcome::Refused {
                reason: RefuseReason::EmptyFragment,
            };
        }
        if first {
            if let Some(total) = fragment.total_len {
                if total as usize > WSC_MAX_MESSAGE {
                    return ReassemblyOutcome::Refused {
                        reason: RefuseReason::MessageTooLarge,
                    };
                }
                self.total = Some(total as usize);
            }
            self.started_ms = fragment.now_ms;
            self.in_progress = true;
            self.buffered = 0;
        }
        let limit = self.total.unwrap_or(WSC_MAX_MESSAGE);
        if self.buffered + fragment.payload.len() > limit {
            // Overrun poisons the exchange: reset so the next
            // first fragment starts clean.
            self.reset();
            return ReassemblyOutcome::Refused {
                reason: RefuseReason::Overrun,
            };
        }
        self.buffer[self.buffered..self.buffered + fragment.payload.len()]
            .copy_from_slice(fragment.payload);
        self.buffered += fragment.payload.len();
        let more = fragment.flags & WSC_FLAG_MORE != 0;
        let reached_total = self.total.map(|t| self.buffered >= t).unwrap_or(false);
        if !more || reached_total {
            let len = self.buffered;
            self.completed = self.completed.saturating_add(1);
            // Keep the buffer readable until the next feed;
            // mark idle so a following fragment starts fresh.
            self.in_progress = false;
            self.buffered = 0;
            self.total = None;
            return ReassemblyOutcome::Complete { len };
        }
        ReassemblyOutcome::Pending {
            buffered: self.buffered,
            total: self.total,
        }
    }

    /// The most recently completed message. Valid after
    /// `Complete` until the next `feed`.
    pub fn message(&self, len: usize) -> &[u8] {
        &self.buffer[..len.min(WSC_MAX_MESSAGE)]
    }
}

impl Default for WscReassembler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment<'a>(flags: u8, total: Option<u16>, payload: &'a [u8], now: u64) -> WscFragment<'a> {
        WscFragment {
            flags,
            total_len: total,
            payload,
            now_ms: now,
        }
    }

    #[test]
    fn single_fragment_message_completes() {
        let mut r = WscReassembler::new();
        let outcome = r.feed(fragment(WSC_FLAG_LENGTH, Some(4), b"wps!", 0));
        assert_eq!(outcome, ReassemblyOutcome::Complete { len: 4 });
        assert_eq!(r.message(4), b"wps!");
        assert_eq!(r.completed, 1);
    }

    #[test]
    fn multi_fragment_reassembly() {
        let mut r = WscReassembler::default();
        let outcome = r.feed(fragment(
            WSC_FLAG_LENGTH | WSC_FLAG_MORE,
            Some(6),
            b"abc",
            0,
        ));
        assert_eq!(
            outcome,
            ReassemblyOutcome::Pending {
                buffered: 3,
                total: Some(6)
            }
        );
        let outcome = r.feed(fragment(WSC_FLAG_MORE, None, b"de", 10));
        assert_eq!(
            outcome,
            ReassemblyOutcome::Pending {
                buffered: 5,
                total: Some(6)
            }
        );
        let outcome = r.feed(fragment(0, None, b"f", 20));
        assert_eq!(outcome, ReassemblyOutcome::Complete { len: 6 });
        assert_eq!(r.message(6), b"abcdef");
    }

    #[test]
    fn oversize_and_overrun_refused() {
        let mut r = WscReassembler::new();
        assert_eq!(
            r.feed(fragment(WSC_FLAG_LENGTH, Some(9000), b"x", 0)),
            ReassemblyOutcome::Refused {
                reason: RefuseReason::MessageTooLarge
            }
        );
        let mut r = WscReassembler::new();
        r.feed(fragment(
            WSC_FLAG_LENGTH | WSC_FLAG_MORE,
            Some(4),
            b"abc",
            0,
        ));
        assert_eq!(
            r.feed(fragment(0, None, b"def", 10)),
            ReassemblyOutcome::Refused {
                reason: RefuseReason::Overrun
            }
        );
        assert!(!r.in_progress());
    }

    #[test]
    fn timeout_abandons_partial() {
        let mut r = WscReassembler::new();
        r.feed(fragment(
            WSC_FLAG_LENGTH | WSC_FLAG_MORE,
            Some(6),
            b"abc",
            0,
        ));
        // New first fragment after timeout: old partial abandoned.
        let outcome = r.feed(fragment(
            WSC_FLAG_LENGTH,
            Some(2),
            b"hi",
            WSC_REASSEMBLY_TIMEOUT_MS + 1,
        ));
        assert_eq!(outcome, ReassemblyOutcome::Complete { len: 2 });
        assert_eq!(r.abandoned, 1);
    }

    #[test]
    fn competing_first_fragment_refused_until_timeout() {
        let mut r = WscReassembler::new();
        r.feed(fragment(
            WSC_FLAG_LENGTH | WSC_FLAG_MORE,
            Some(6),
            b"abc",
            0,
        ));
        assert_eq!(
            r.feed(fragment(
                WSC_FLAG_LENGTH | WSC_FLAG_MORE,
                Some(6),
                b"xyz",
                100
            )),
            ReassemblyOutcome::Refused {
                reason: RefuseReason::AlreadyInProgress
            }
        );
    }
}
