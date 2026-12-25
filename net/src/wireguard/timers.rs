// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/net/wireguard/timers.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/timers.c
//   Original authors: Jason A. Donenfeld
// - drivers/net/wireguard/timers.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/timers.h
//   Original authors: Jason A. Donenfeld
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The per-peer timer state machine of whitepaper §6.
//!
//! Pure and clock-free: every event takes the current monotonic time (and
//! the random jitter where the protocol wants one), [`PeerTimers::expire`]
//! returns the work due by a given time, and [`PeerTimers::next_deadline`]
//! is when the device's kernel timer must next fire. The device performs
//! the returned [`Action`]s outside its locks.
//!
//! | timer | armed by | fires |
//! |---|---|---|
//! | retransmit handshake | an initiation sent (Rekey-Timeout + jitter) | resend, until the attempts run out; then drop staged packets and schedule key zeroing |
//! | send keepalive | a data packet received with nothing sent back (Keepalive-Timeout) | an empty data packet |
//! | new handshake | a data packet sent with nothing received (Keepalive-Timeout + Rekey-Timeout + jitter) | a fresh initiation |
//! | zero key material | a session derived (3 × Reject-After-Time) | every key and handshake state zeroed |
//! | persistent keepalive | any authenticated packet in either direction (the configured interval) | an empty data packet |
//!
//! Timers are only armed while the device runs; stopping the device or
//! removing the peer disarms them all ([`PeerTimers::stop`]).

const NSEC_PER_SEC: u64 = 1_000_000_000;

/// Rekey-After-Messages.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// Reject-After-Messages.
pub const REJECT_AFTER_MESSAGES: u64 = super::replay::REJECT_AFTER_MESSAGES;
/// Rekey-After-Time.
pub const REKEY_AFTER_TIME_NS: u64 = 120 * NSEC_PER_SEC;
/// Reject-After-Time.
pub const REJECT_AFTER_TIME_NS: u64 = 180 * NSEC_PER_SEC;
/// Rekey-Attempt-Time.
pub const REKEY_ATTEMPT_TIME_NS: u64 = 90 * NSEC_PER_SEC;
/// Rekey-Timeout.
pub const REKEY_TIMEOUT_NS: u64 = 5 * NSEC_PER_SEC;
/// Keepalive-Timeout.
pub const KEEPALIVE_TIMEOUT_NS: u64 = 10 * NSEC_PER_SEC;
/// The upper bound of the random jitter added to handshake timers.
pub const REKEY_TIMEOUT_JITTER_MAX_NS: u64 = NSEC_PER_SEC / 3;
/// Retransmissions of one initiation before giving up.
pub const MAX_TIMER_HANDSHAKES: u32 = (REKEY_ATTEMPT_TIME_NS / REKEY_TIMEOUT_NS) as u32;
/// When the initiator of a session re-keys on receive: Reject-After-Time
/// − Keepalive-Timeout − Rekey-Timeout of session age.
pub const REKEY_ON_RECEIVE_AGE_NS: u64 =
    REJECT_AFTER_TIME_NS - KEEPALIVE_TIMEOUT_NS - REKEY_TIMEOUT_NS;

/// Work a timer expiry asks of the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send a handshake initiation (`retry`: a retransmission, which keeps
    /// the attempt count).
    HandshakeInitiation { retry: bool },
    /// Send an empty data packet.
    Keepalive,
    /// Zero every keypair and the handshake state.
    ZeroKeyMaterial,
    /// Drop the packets staged for a handshake that never completed.
    PurgeStaged,
    /// Forget the cached local source address of the endpoint (the route
    /// may have changed).
    ClearEndpointSource,
}

/// One peer's timers.
#[derive(Clone, Debug, Default)]
pub struct PeerTimers {
    retransmit_handshake: Option<u64>,
    send_keepalive: Option<u64>,
    new_handshake: Option<u64>,
    zero_key_material: Option<u64>,
    persistent_keepalive: Option<u64>,
    /// Retransmissions of the current initiation so far.
    pub handshake_attempts: u32,
    need_another_keepalive: bool,
    /// Whether the receive-side "session about to expire" re-key has
    /// already been sent for the current session.
    pub sent_lastminute_handshake: bool,
    /// The configured persistent keepalive, seconds (0: off).
    pub persistent_keepalive_interval: u16,
    /// When the last initiation went out.
    last_sent_handshake: Option<u64>,
    /// Timers may be armed (device running, peer alive).
    running: bool,
}

impl PeerTimers {
    pub fn new() -> Self {
        Self::default()
    }

    /// The device came up: timers may be armed again.
    pub fn start(&mut self) {
        self.running = true;
    }

    /// The device went down or the peer is going away: disarm everything.
    /// The next initiation is not held back by the last one.
    pub fn stop(&mut self) {
        self.running = false;
        self.retransmit_handshake = None;
        self.send_keepalive = None;
        self.new_handshake = None;
        self.zero_key_material = None;
        self.persistent_keepalive = None;
        self.need_another_keepalive = false;
        self.last_sent_handshake = None;
    }

    /// `wg_noise_reset_last_sent_handshake`: the last initiation does not hold
    /// the next one back.
    pub fn forget_last_initiation(&mut self) {
        self.last_sent_handshake = None;
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    fn arm(&self, at: u64) -> Option<u64> {
        self.running.then_some(at)
    }

    /// The earliest armed deadline.
    pub fn next_deadline(&self) -> Option<u64> {
        [
            self.retransmit_handshake,
            self.send_keepalive,
            self.new_handshake,
            self.zero_key_material,
            self.persistent_keepalive,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    // ── events ────────────────────────────────────────────────────────

    /// A data packet (not a keepalive) went out.
    pub fn data_sent(&mut self, now: u64, jitter: u64) {
        if self.new_handshake.is_none() {
            self.new_handshake = self.arm(now + KEEPALIVE_TIMEOUT_NS + REKEY_TIMEOUT_NS + jitter);
        }
    }

    /// A data packet (not a keepalive) arrived.
    pub fn data_received(&mut self, now: u64) {
        if !self.running {
            return;
        }
        if self.send_keepalive.is_none() {
            self.send_keepalive = self.arm(now + KEEPALIVE_TIMEOUT_NS);
        } else {
            self.need_another_keepalive = true;
        }
    }

    /// Any authenticated packet (data, keepalive or handshake) went out.
    pub fn any_authenticated_packet_sent(&mut self) {
        self.send_keepalive = None;
    }

    /// Any authenticated packet arrived.
    pub fn any_authenticated_packet_received(&mut self) {
        self.new_handshake = None;
    }

    /// An authenticated packet went either way.
    pub fn any_authenticated_packet_traversal(&mut self, now: u64) {
        if self.persistent_keepalive_interval != 0 {
            self.persistent_keepalive =
                self.arm(now + u64::from(self.persistent_keepalive_interval) * NSEC_PER_SEC);
        }
    }

    /// An initiation went out.
    pub fn handshake_initiated(&mut self, now: u64, jitter: u64) {
        self.retransmit_handshake = self.arm(now + REKEY_TIMEOUT_NS + jitter);
    }

    /// A handshake completed (response received, or first data on a
    /// session we responded to).
    pub fn handshake_complete(&mut self) {
        self.retransmit_handshake = None;
        self.handshake_attempts = 0;
        self.sent_lastminute_handshake = false;
    }

    /// New session keys were derived.
    pub fn session_derived(&mut self, now: u64) {
        self.zero_key_material = self.arm(now + 3 * REJECT_AFTER_TIME_NS);
    }

    /// Whether an initiation may go out now. A fresh (non-retry) request
    /// restarts the attempt count; either kind is held back within
    /// Rekey-Timeout of the last initiation.
    pub fn may_initiate(&mut self, now: u64, retry: bool) -> bool {
        if !retry {
            self.handshake_attempts = 0;
        }
        self.last_sent_handshake
            .is_none_or(|t| now >= t + REKEY_TIMEOUT_NS)
    }

    /// An initiation was sent at `now`: the rate limit restarts and the
    /// retransmit timer runs.
    pub fn initiation_sent(&mut self, now: u64, jitter: u64) {
        self.last_sent_handshake = Some(now);
        self.any_authenticated_packet_traversal(now);
        self.any_authenticated_packet_sent();
        self.handshake_initiated(now, jitter);
    }

    /// Change the persistent keepalive interval. Returns whether a
    /// keepalive should go out now (it was off and is now on).
    pub fn set_persistent_keepalive(&mut self, interval: u16) -> bool {
        let send = self.persistent_keepalive_interval == 0 && interval != 0 && self.running;
        self.persistent_keepalive_interval = interval;
        if interval == 0 {
            self.persistent_keepalive = None;
        }
        send
    }

    // ── expiry ────────────────────────────────────────────────────────

    /// Run every timer due at `now`, returning the work in the order the
    /// device should do it.
    pub fn expire(&mut self, now: u64) -> heapless_actions::Actions {
        let mut out = heapless_actions::Actions::default();
        let due = |t: Option<u64>| t.is_some_and(|t| t <= now);

        if due(self.retransmit_handshake) {
            self.retransmit_handshake = None;
            if self.handshake_attempts > MAX_TIMER_HANDSHAKES {
                self.send_keepalive = None;
                out.push(Action::PurgeStaged);
                if self.zero_key_material.is_none() {
                    self.zero_key_material = self.arm(now + 3 * REJECT_AFTER_TIME_NS);
                }
            } else {
                self.handshake_attempts += 1;
                out.push(Action::ClearEndpointSource);
                out.push(Action::HandshakeInitiation { retry: true });
            }
        }
        if due(self.send_keepalive) {
            self.send_keepalive = None;
            out.push(Action::Keepalive);
            if self.need_another_keepalive {
                self.need_another_keepalive = false;
                self.send_keepalive = self.arm(now + KEEPALIVE_TIMEOUT_NS);
            }
        }
        if due(self.new_handshake) {
            self.new_handshake = None;
            out.push(Action::ClearEndpointSource);
            out.push(Action::HandshakeInitiation { retry: false });
        }
        if due(self.zero_key_material) {
            self.zero_key_material = None;
            out.push(Action::ZeroKeyMaterial);
        }
        if due(self.persistent_keepalive) {
            self.persistent_keepalive = None;
            if self.persistent_keepalive_interval != 0 {
                out.push(Action::Keepalive);
            }
        }
        out
    }

    /// Test view of the armed deadlines: (retransmit, keepalive,
    /// new-handshake, zero-keys, persistent).
    #[allow(clippy::type_complexity)]
    pub fn deadlines(&self) -> [Option<u64>; 5] {
        [
            self.retransmit_handshake,
            self.send_keepalive,
            self.new_handshake,
            self.zero_key_material,
            self.persistent_keepalive,
        ]
    }
}

/// A fixed-capacity list of [`Action`]s (no allocation on the timer path).
pub mod heapless_actions {
    use super::Action;

    /// At most eight actions come out of one expiry.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Actions {
        items: [Option<Action>; 8],
        len: usize,
    }

    impl Actions {
        pub fn push(&mut self, a: Action) {
            if self.len < self.items.len() {
                self.items[self.len] = Some(a);
                self.len += 1;
            }
        }

        pub fn len(&self) -> usize {
            self.len
        }

        pub fn is_empty(&self) -> bool {
            self.len == 0
        }

        pub fn contains(&self, a: Action) -> bool {
            self.iter().any(|x| x == a)
        }

        pub fn iter(&self) -> impl Iterator<Item = Action> + '_ {
            self.items[..self.len].iter().flatten().copied()
        }
    }
}
