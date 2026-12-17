// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2016 Tom Herbert <tom@herbertland.com>
// Linux sources for portions of this file:
// - net/strparser/strparser.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/strparser/strparser.c
//   Original authors: Tom Herbert
//   __strp_recv message assembly: the parse_msg contract (0 more header,
//   negative error, positive full length), the -EMSGSIZE and -EPROTO length
//   rules, the abort-and-stop on error, pause, and the statistics.
// Related Linux source (v7.3-rc4): include/net/strparser.h,
// Documentation/networking/strparser.rst.
// Modified for NARF (Rust rewrite over a byte stream). Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! Stream parser: cut an in-order byte stream into application messages.
//!
//! The owner feeds stream bytes in whatever chunks they arrive
//! ([`StrParser::process`]); a [`StrpCallbacks::parse_msg`] callback reads
//! the head of the message in progress and says how long the whole message
//! is, and [`StrpCallbacks::rcv_msg`] receives each complete message.
//! sockmap's `BPF_SK_SKB_STREAM_PARSER` program is one `parse_msg`
//! (`narf_net::skmsg`); a TLS record reader can be another — the module
//! knows nothing about either.
//!
//! Linux assembles a message as a chain of cloned skbs; NARF's sockets hand
//! over plain byte slices, so the message in progress is one contiguous
//! buffer. The rules are `__strp_recv`'s:
//!
//! * `parse_msg` returning `0` needs more header: the bytes are kept and the
//!   next chunk is appended before asking again.
//! * A negative return is an error. The parser aborts: it stops, forgets the
//!   message in progress and reports the error ([`StrParser::error`]); a
//!   stopped parser eats nothing.
//! * A length above `max_msg_size` is `-EMSGSIZE`, and a length that the bytes
//!   held *before* this chunk already cover is `-EPROTO` (the length must
//!   reach into the new data, so a parser cannot report a message it was
//!   already shown).
//! * Bytes past the end of a message are the start of the next one, and are
//!   parsed in the same call.
//!
//! The buffer for the message in progress never grows past `max_msg_size`
//! bytes: header bytes that would need more than that to yield a length are
//! `-EMSGSIZE`, which is the bound Linux gets from the receive buffer.
//!
//! // LINUX-GAP: no receive timer. Linux aborts a message that stays
//! incomplete longer than `sk_rcvtimeo` (`strp_msg_timeout`, `-ETIMEDOUT`);
//! here an incomplete message waits for its bytes indefinitely.

use alloc::vec::Vec;

/// `-EMSGSIZE`.
const EMSGSIZE: i32 = 90;
/// `-EPROTO`.
const EPROTO: i32 = 71;
/// `-ENOMEM`.
const ENOMEM: i32 = 12;

/// The two upcalls (`struct strp_callbacks`, less the lock and timeout hooks).
pub trait StrpCallbacks {
    /// Length of the message whose first bytes are `head`: positive for the
    /// full length in bytes, `0` for "not enough header yet", negative for an
    /// errno that aborts the parser.
    fn parse_msg(&mut self, head: &[u8]) -> i64;
    /// One complete message, exactly as long as `parse_msg` said.
    fn rcv_msg(&mut self, msg: Vec<u8>);
}

/// `struct strp_stats`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct StrpStats {
    /// Complete messages delivered.
    pub msgs: u64,
    /// Stream bytes consumed.
    pub bytes: u64,
    /// Allocation failures.
    pub mem_fail: u64,
    /// `parse_msg` calls that needed more header.
    pub need_more_hdr: u64,
    /// Messages longer than `max_msg_size`.
    pub msg_too_big: u64,
    /// Lengths the earlier bytes already covered.
    pub bad_hdr_len: u64,
    /// Aborts, any cause.
    pub aborts: u64,
}

/// A stream parser over one byte stream (`struct strparser`).
#[derive(Debug)]
pub struct StrParser {
    /// The message in progress, from its first byte.
    buf: Vec<u8>,
    /// Its length once `parse_msg` has given one; `0` while unknown.
    full_len: usize,
    max_msg_size: usize,
    stopped: bool,
    paused: bool,
    /// The errno that stopped the parser (positive), `0` while running.
    err: i32,
    stats: StrpStats,
}

impl StrParser {
    /// A parser that accepts messages of at most `max_msg_size` bytes.
    #[must_use]
    pub const fn new(max_msg_size: usize) -> Self {
        Self {
            buf: Vec::new(),
            full_len: 0,
            max_msg_size,
            stopped: false,
            paused: false,
            err: 0,
            stats: StrpStats {
                msgs: 0,
                bytes: 0,
                mem_fail: 0,
                need_more_hdr: 0,
                msg_too_big: 0,
                bad_hdr_len: 0,
                aborts: 0,
            },
        }
    }

    /// Feed `data`, the next bytes of the stream, and return how many were
    /// consumed: all of them unless the parser is stopped or paused (then
    /// none) or stopped part-way by an error or by `rcv_msg` pausing it.
    pub fn process(&mut self, data: &[u8], cb: &mut dyn StrpCallbacks) -> usize {
        if self.stopped || self.paused {
            return 0;
        }
        let mut eaten = 0;
        while eaten < data.len() {
            let cand = &data[eaten..];
            let prev = self.buf.len();
            let take = if self.full_len == 0 {
                cand.len().min(self.max_msg_size.saturating_sub(prev))
            } else {
                cand.len().min(self.full_len - prev)
            };
            if self.buf.try_reserve(take).is_err() {
                self.stats.mem_fail += 1;
                self.abort(ENOMEM);
                break;
            }
            self.buf.extend_from_slice(&cand[..take]);
            if self.full_len == 0 {
                let len = cb.parse_msg(&self.buf);
                if len == 0 {
                    self.stats.need_more_hdr += 1;
                    if take < cand.len() {
                        // `max_msg_size` bytes and still no length: no
                        // message this parser may accept can start here.
                        self.stats.msg_too_big += 1;
                        self.abort(EMSGSIZE);
                        break;
                    }
                    eaten += take;
                    continue;
                }
                if len < 0 {
                    self.abort(i32::try_from(-len).unwrap_or(EPROTO));
                    break;
                }
                let len = usize::try_from(len).unwrap_or(usize::MAX);
                if len > self.max_msg_size {
                    self.stats.msg_too_big += 1;
                    self.abort(EMSGSIZE);
                    break;
                }
                if len <= prev {
                    self.stats.bad_hdr_len += 1;
                    self.abort(EPROTO);
                    break;
                }
                self.full_len = len;
            }
            if self.buf.len() < self.full_len {
                // Not complete: everything taken belongs to this message.
                eaten += take;
                continue;
            }
            // Bytes past `full_len` start the next message.
            let extra = self.buf.len() - self.full_len;
            self.buf.truncate(self.full_len);
            eaten += take - extra;
            self.full_len = 0;
            self.stats.msgs += 1;
            let msg = core::mem::take(&mut self.buf);
            cb.rcv_msg(msg);
            if self.paused || self.stopped {
                break;
            }
        }
        self.stats.bytes += eaten as u64;
        eaten
    }

    /// `strp_abort_strp`: stop, drop the message in progress, latch `err`.
    fn abort(&mut self, err: i32) {
        self.stats.aborts += 1;
        self.buf = Vec::new();
        self.full_len = 0;
        if !self.stopped {
            self.stopped = true;
            self.err = err;
        }
    }

    /// `strp_pause`: eat nothing until [`Self::unpause`].
    pub fn pause(&mut self) {
        self.paused = true;
    }

    /// `strp_unpause`.
    pub fn unpause(&mut self) {
        self.paused = false;
    }

    /// `strp_stop`: stop for good, as on socket teardown.
    pub fn stop(&mut self) {
        self.stopped = true;
        self.buf = Vec::new();
        self.full_len = 0;
    }

    /// Whether the parser has stopped (an error, or [`Self::stop`]).
    #[must_use]
    pub const fn stopped(&self) -> bool {
        self.stopped
    }

    /// The positive errno that aborted the parser, or `0`.
    #[must_use]
    pub const fn error(&self) -> i32 {
        self.err
    }

    /// Bytes of the message in progress.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.buf.len()
    }

    /// The counters.
    #[must_use]
    pub const fn stats(&self) -> StrpStats {
        self.stats
    }
}
