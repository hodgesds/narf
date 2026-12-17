// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/net/wireguard/receive.c
// Linux kernel credits: see LICENSES.md.

//! Transport-data nonce replay protection (whitepaper §5.4.6).
//!
//! The window is RFC 6479's: a ring of 32 64-bit blocks (2048 bits), of
//! which the newest block is the one being filled, so the guaranteed
//! acceptance window is 2048 − 64 = 1984 counters behind the highest seen.
//! Moving forward clears the blocks the window slides past; a counter
//! older than the window, or one already seen, is rejected; and a counter
//! at or past `REJECT_AFTER_MESSAGES` is never accepted.
//!
//! References (public only): RFC 6479, "IPsec Anti-Replay Algorithm
//! without Bit Shifting"; the WireGuard whitepaper §5.4.6 and §6.

/// Bits per ring block.
const BLOCK_BITS: u64 = 64;
/// Ring size in bits (2048).
pub const COUNTER_BITS_TOTAL: u64 = 2048;
const BLOCKS: u64 = COUNTER_BITS_TOTAL / BLOCK_BITS;
/// Counters behind the highest seen that are still accepted.
pub const COUNTER_WINDOW_SIZE: u64 = COUNTER_BITS_TOTAL - BLOCK_BITS;
/// Reject-After-Messages (whitepaper §6.1): 2^64 − 2^13 − 1.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

/// One receiving key's replay state.
#[derive(Clone, Debug)]
pub struct ReplayCounter {
    /// One past the highest counter accepted (0: none yet).
    next: u64,
    ring: [u64; BLOCKS as usize],
}

impl Default for ReplayCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayCounter {
    pub const fn new() -> Self {
        Self {
            next: 0,
            ring: [0; BLOCKS as usize],
        }
    }

    /// One past the highest counter accepted.
    pub fn next(&self) -> u64 {
        self.next
    }

    /// Whether `counter` would be accepted, without recording it.
    pub fn would_accept(&self, counter: u64) -> bool {
        let mut probe = self.clone();
        probe.check_and_update(counter)
    }

    /// Accept `counter` and record it, or refuse it as a replay, too old,
    /// or past `REJECT_AFTER_MESSAGES`.
    pub fn check_and_update(&mut self, counter: u64) -> bool {
        if self.next > REJECT_AFTER_MESSAGES || counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        // Shift by one so counter 0 (a valid first nonce) is distinct from
        // "nothing seen".
        let their = counter + 1;
        if their + COUNTER_WINDOW_SIZE < self.next {
            return false;
        }
        let index = their / BLOCK_BITS;
        if their > self.next {
            let current = self.next / BLOCK_BITS;
            let span = (index - current).min(BLOCKS);
            for i in 1..=span {
                self.ring[((current + i) % BLOCKS) as usize] = 0;
            }
            self.next = their;
        }
        let slot = (index % BLOCKS) as usize;
        let bit = 1u64 << (their % BLOCK_BITS);
        if self.ring[slot] & bit != 0 {
            return false;
        }
        self.ring[slot] |= bit;
        true
    }
}
