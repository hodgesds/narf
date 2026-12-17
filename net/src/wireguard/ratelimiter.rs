// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/net/wireguard/ratelimiter.c
// Linux kernel credits: see LICENSES.md.

//! Handshake rate limiting by source address (whitepaper §5.3, "under
//! load").
//!
//! A token bucket per source: IPv4 sources by address, IPv6 sources by
//! their /64 (one host usually owns a whole /64), each in its network
//! namespace. A source may send `PACKETS_PER_SECOND` handshake messages a
//! second with a burst of `PACKETS_BURST`; a bucket idle for a second is
//! forgotten. Past `MAX_ENTRIES` tracked sources, new ones are refused
//! rather than evicting a busy one.

extern crate alloc;

use alloc::collections::BTreeMap;

pub const PACKETS_PER_SECOND: u64 = 20;
pub const PACKETS_BURST: u64 = 5;
const NSEC_PER_SEC: u64 = 1_000_000_000;
const PACKET_COST: u64 = NSEC_PER_SEC / PACKETS_PER_SECOND;
const TOKEN_MAX: u64 = PACKET_COST * PACKETS_BURST;
/// Sources tracked at once.
pub const MAX_ENTRIES: usize = 8192;
/// Idle time after which a source's bucket is dropped.
const ENTRY_TTL_NS: u64 = NSEC_PER_SEC;

/// A rate-limited source: (namespace, address key).
type Key = (u64, [u8; 16]);

#[derive(Clone, Copy, Debug)]
struct Bucket {
    last_ns: u64,
    tokens: u64,
}

/// The handshake rate limiter.
#[derive(Debug, Default)]
pub struct Ratelimiter {
    table: BTreeMap<Key, Bucket>,
    last_gc_ns: u64,
}

/// The rate-limit key of a source address: the IPv4 address, or the
/// IPv6 /64.
pub fn source_key(addr: &super::addr::IpAddr) -> [u8; 16] {
    let mut k = [0u8; 16];
    match addr {
        super::addr::IpAddr::V4(a) => {
            k[..4].copy_from_slice(a);
            k[15] = 4;
        }
        super::addr::IpAddr::V6(a) => {
            k[..8].copy_from_slice(&a[..8]);
            k[15] = 6;
        }
    }
    k
}

impl Ratelimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop buckets idle for longer than a second.
    pub fn gc(&mut self, now_ns: u64) {
        self.table
            .retain(|_, b| now_ns.saturating_sub(b.last_ns) <= ENTRY_TTL_NS);
        self.last_gc_ns = now_ns;
    }

    /// Whether one more handshake message from `key` may be processed now.
    pub fn allow(&mut self, net_ns_id: u64, key: [u8; 16], now_ns: u64) -> bool {
        if now_ns.saturating_sub(self.last_gc_ns) >= ENTRY_TTL_NS {
            self.gc(now_ns);
        }
        if let Some(b) = self.table.get_mut(&(net_ns_id, key)) {
            let earned = now_ns.saturating_sub(b.last_ns);
            b.tokens = (b.tokens + earned).min(TOKEN_MAX);
            b.last_ns = now_ns;
            if b.tokens >= PACKET_COST {
                b.tokens -= PACKET_COST;
                return true;
            }
            return false;
        }
        if self.table.len() >= MAX_ENTRIES {
            return false;
        }
        self.table.insert(
            (net_ns_id, key),
            Bucket {
                last_ns: now_ns,
                tokens: TOKEN_MAX - PACKET_COST,
            },
        );
        true
    }

    /// Sources tracked.
    pub fn len(&self) -> usize {
        self.table.len()
    }

    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }
}
