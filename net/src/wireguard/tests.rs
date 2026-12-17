// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/net/wireguard/allowedips.c,
//   drivers/net/wireguard/ratelimiter.c, drivers/net/wireguard/timers.c
// Linux kernel credits: see LICENSES.md.

//! WireGuard smokes (subsystem `net/wireguard`): the cryptokey routing
//! trie, the replay window, the handshake rate limiter and the timer
//! state machine. Each pure smoke also runs as a host unit test.

extern crate alloc;

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use super::addr::IpAddr;
use super::allowedips::{AllowedIp, AllowedIps};
use super::ratelimiter::{source_key, Ratelimiter, PACKETS_BURST};
use super::replay::{ReplayCounter, COUNTER_WINDOW_SIZE, REJECT_AFTER_MESSAGES};
use super::timers::{
    Action, PeerTimers, KEEPALIVE_TIMEOUT_NS, MAX_TIMER_HANDSHAKES, REJECT_AFTER_TIME_NS,
    REKEY_TIMEOUT_NS,
};

const SEC: u64 = 1_000_000_000;

// ── allowed IPs ──────────────────────────────────────────────────────

fn smoke_wg_allowedips_longest_prefix() -> TestResult {
    let mut t = AllowedIps::new();
    kt_assert!(t.insert_v4([10, 0, 0, 0], 8, 1).is_ok());
    kt_assert!(t.insert_v4([10, 1, 0, 0], 16, 2).is_ok());
    kt_assert!(t.insert_v4([10, 1, 2, 3], 32, 3).is_ok());
    kt_assert!(t.insert_v4([0, 0, 0, 0], 0, 4).is_ok());
    kt_assert_eq!(t.lookup_v4([10, 9, 9, 9]), Some(1));
    kt_assert_eq!(t.lookup_v4([10, 1, 9, 9]), Some(2));
    kt_assert_eq!(t.lookup_v4([10, 1, 2, 3]), Some(3));
    kt_assert_eq!(t.lookup_v4([10, 1, 2, 4]), Some(2));
    kt_assert_eq!(t.lookup_v4([192, 168, 0, 1]), Some(4));
    // Siblings that diverge mid-byte.
    kt_assert!(t.insert_v4([172, 16, 0, 0], 12, 5).is_ok());
    kt_assert!(t.insert_v4([172, 32, 0, 0], 12, 6).is_ok());
    kt_assert_eq!(t.lookup_v4([172, 17, 1, 1]), Some(5));
    kt_assert_eq!(t.lookup_v4([172, 47, 1, 1]), Some(6));
    kt_assert_eq!(t.lookup_v4([172, 48, 1, 1]), Some(4));
    kt_assert!(t.insert_v4([1, 2, 3, 4], 33, 1).is_err());
    kt_assert_eq!(t.len(), 6);
    TestResult::Pass
}
kernel_test_in!("net/wireguard", smoke_wg_allowedips_longest_prefix);

fn smoke_wg_allowedips_v6() -> TestResult {
    let mut t = AllowedIps::new();
    let db8 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut host = db8;
    host[15] = 1;
    host[7] = 0x42;
    kt_assert!(t.insert_v6([0; 16], 0, 1).is_ok());
    kt_assert!(t.insert_v6(db8, 32, 2).is_ok());
    kt_assert!(t.insert_v6(host, 128, 3).is_ok());
    kt_assert!(t.insert_v6(host, 64, 4).is_ok());
    kt_assert_eq!(t.lookup_v6(host), Some(3));
    let mut neighbour = host;
    neighbour[15] = 2;
    kt_assert_eq!(t.lookup_v6(neighbour), Some(4));
    let mut other = db8;
    other[5] = 9;
    kt_assert_eq!(t.lookup_v6(other), Some(2));
    kt_assert_eq!(
        t.lookup_v6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        Some(1)
    );
    // Families do not mix.
    kt_assert_eq!(t.lookup_v4([1, 2, 3, 4]), None);
    kt_assert!(t.insert_v6(host, 129, 1).is_err());
    TestResult::Pass
}
kernel_test_in!("net/wireguard", smoke_wg_allowedips_v6);

fn smoke_wg_allowedips_mask_move_remove() -> TestResult {
    let mut t = AllowedIps::new();
    // Host bits are cleared on insert.
    kt_assert!(t.insert_v4([192, 168, 1, 77], 24, 1).is_ok());
    kt_assert_eq!(t.entries(1), [AllowedIp::V4([192, 168, 1, 0], 24)]);
    // The same prefix for another peer moves it.
    let seq = t.seq();
    kt_assert!(t.insert_v4([192, 168, 1, 0], 24, 2).is_ok());
    kt_assert!(t.seq() != seq);
    kt_assert!(t.entries(1).is_empty());
    kt_assert_eq!(t.lookup_v4([192, 168, 1, 5]), Some(2));
    // REMOVE_ME by a peer that does not own it is a no-op.
    let seq = t.seq();
    kt_assert!(t.remove_v4([192, 168, 1, 0], 24, 1).is_ok());
    kt_assert_eq!(t.seq(), seq);
    kt_assert_eq!(t.lookup_v4([192, 168, 1, 5]), Some(2));
    // A covering prefix survives removal of the narrower one.
    kt_assert!(t.insert_v4([192, 168, 0, 0], 16, 1).is_ok());
    kt_assert!(t.remove_v4([192, 168, 1, 99], 24, 2).is_ok());
    kt_assert_eq!(t.lookup_v4([192, 168, 1, 5]), Some(1));
    kt_assert!(t.entries(2).is_empty());
    // remove_by_peer.
    kt_assert!(t.insert_v4([10, 0, 0, 1], 32, 1).is_ok());
    kt_assert!(t.insert_v6([0xfd; 16], 128, 1).is_ok());
    kt_assert!(t.insert_v4([10, 0, 0, 2], 32, 3).is_ok());
    t.remove_by_peer(1);
    kt_assert!(t.entries(1).is_empty());
    kt_assert_eq!(t.lookup_v4([10, 0, 0, 2]), Some(3));
    kt_assert_eq!(t.lookup_v4([10, 0, 0, 1]), None);
    kt_assert_eq!(t.len(), 1);
    TestResult::Pass
}
kernel_test_in!("net/wireguard", smoke_wg_allowedips_mask_move_remove);

fn smoke_wg_allowedips_listing_order() -> TestResult {
    let mut t = AllowedIps::new();
    kt_assert!(t.insert_v4([10, 0, 0, 3], 32, 1).is_ok());
    kt_assert!(t.insert_v6([0xfd; 16], 128, 1).is_ok());
    kt_assert!(t.insert_v4([10, 0, 0, 1], 32, 1).is_ok());
    kt_assert!(t.insert_v4([10, 0, 0, 2], 32, 1).is_ok());
    // Re-assigning moves the prefix to the end of the list.
    kt_assert!(t.insert_v4([10, 0, 0, 3], 32, 1).is_ok());
    kt_assert_eq!(
        t.entries(1),
        [
            AllowedIp::V6([0xfd; 16], 128),
            AllowedIp::V4([10, 0, 0, 1], 32),
            AllowedIp::V4([10, 0, 0, 2], 32),
            AllowedIp::V4([10, 0, 0, 3], 32),
        ]
    );
    // Packet lookups read the right header fields.
    let mut v4 = [0u8; 20];
    v4[0] = 0x45;
    v4[12..16].copy_from_slice(&[10, 0, 0, 2]);
    v4[16..20].copy_from_slice(&[10, 0, 0, 1]);
    kt_assert_eq!(t.lookup_dst(&v4), Some(1));
    kt_assert_eq!(t.lookup_src(&v4), Some(1));
    v4[16..20].copy_from_slice(&[10, 0, 0, 9]);
    kt_assert_eq!(t.lookup_dst(&v4), None);
    let mut v6 = [0u8; 40];
    v6[0] = 0x60;
    v6[24..40].copy_from_slice(&[0xfd; 16]);
    kt_assert_eq!(t.lookup_dst(&v6), Some(1));
    kt_assert_eq!(t.lookup_src(&v6), None);
    kt_assert_eq!(t.lookup_dst(&v6[..39]), None);
    TestResult::Pass
}
kernel_test_in!("net/wireguard", smoke_wg_allowedips_listing_order);

/// xorshift64* for the randomized cross-check.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

fn mask_ref<const N: usize>(a: &[u8; N], cidr: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for i in 0..usize::from(cidr) {
        if a[i / 8] & (0x80 >> (i % 8)) != 0 {
            out[i / 8] |= 0x80 >> (i % 8);
        }
    }
    out
}

fn smoke_wg_allowedips_random_vs_linear() -> TestResult {
    // Insert / move / remove random prefixes and compare every lookup with
    // a linear longest-prefix scan of a reference list.
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut t = AllowedIps::new();
    let mut reference: Vec<([u8; 4], u8, u64)> = Vec::new();
    for round in 0..600u32 {
        let r = rng.next();
        let ip = [
            (r >> 8) as u8 & 0x1f,
            (r >> 16) as u8,
            (r >> 24) as u8,
            (r >> 32) as u8,
        ];
        let cidr = (r % 33) as u8;
        let peer = (r >> 40) % 7;
        let key = mask_ref(&ip, cidr);
        if round % 5 == 4 {
            kt_assert!(t.remove_v4(ip, cidr, peer).is_ok());
            if let Some(pos) = reference
                .iter()
                .position(|(k, c, p)| *k == key && *c == cidr && *p == peer)
            {
                reference.remove(pos);
            }
        } else {
            kt_assert!(t.insert_v4(ip, cidr, peer).is_ok());
            reference.retain(|(k, c, _)| !(*k == key && *c == cidr));
            reference.push((key, cidr, peer));
        }
    }
    kt_assert_eq!(t.len(), reference.len());
    for _ in 0..2000 {
        let r = rng.next();
        let probe = [
            (r >> 8) as u8 & 0x1f,
            (r >> 16) as u8,
            (r >> 24) as u8,
            (r >> 32) as u8,
        ];
        let want = reference
            .iter()
            .filter(|(k, c, _)| mask_ref(&probe, *c) == *k)
            .max_by_key(|(_, c, _)| *c)
            .map(|(_, _, p)| *p);
        kt_assert_eq!(t.lookup_v4(probe), want);
    }
    for peer in 0..7u64 {
        let mut want: Vec<AllowedIp> = reference
            .iter()
            .filter(|(_, _, p)| *p == peer)
            .map(|(k, c, _)| AllowedIp::V4(*k, *c))
            .collect();
        let mut got = t.entries(peer);
        kt_assert_eq!(got.len(), want.len());
        want.sort_by_key(|a| match a {
            AllowedIp::V4(k, c) => (*k, *c),
            AllowedIp::V6(..) => ([0; 4], 0),
        });
        got.sort_by_key(|a| match a {
            AllowedIp::V4(k, c) => (*k, *c),
            AllowedIp::V6(..) => ([0; 4], 0),
        });
        kt_assert!(got == want);
    }
    TestResult::Pass
}
kernel_test_in!("net/wireguard", smoke_wg_allowedips_random_vs_linear);

// ── replay window ────────────────────────────────────────────────────

fn smoke_wg_replay_window() -> TestResult {
    let mut c = ReplayCounter::new();
    // Counter 0 is the first valid nonce.
    kt_assert!(c.check_and_update(0));
    kt_assert!(!c.check_and_update(0));
    kt_assert!(c.check_and_update(1));
    kt_assert!(c.check_and_update(3));
    kt_assert!(c.check_and_update(2));
    kt_assert!(!c.check_and_update(2));
    // Out of order, inside the window.
    kt_assert!(c.check_and_update(1000));
    kt_assert!(c.check_and_update(500));
    kt_assert!(!c.check_and_update(500));
    // The oldest counter the window keeps, and one past it.
    let top = 1 + COUNTER_WINDOW_SIZE + 64;
    kt_assert!(c.check_and_update(top));
    kt_assert!(c.would_accept(top - COUNTER_WINDOW_SIZE));
    kt_assert!(!c.would_accept(top - COUNTER_WINDOW_SIZE - 1));
    kt_assert!(c.check_and_update(top - COUNTER_WINDOW_SIZE));
    kt_assert!(!c.check_and_update(top - COUNTER_WINDOW_SIZE));
    // Every counter of a full window in reverse order, then all replays.
    let mut r = ReplayCounter::new();
    let base = 5000u64;
    kt_assert!(r.check_and_update(base + COUNTER_WINDOW_SIZE));
    for i in (0..COUNTER_WINDOW_SIZE).rev() {
        kt_assert!(r.check_and_update(base + i));
    }
    for i in 0..=COUNTER_WINDOW_SIZE {
        kt_assert!(!r.check_and_update(base + i));
    }
    // A jump of more than the ring clears it.
    kt_assert!(r.check_and_update(base + 100_000));
    kt_assert!(r.check_and_update(base + 100_000 - 1));
    kt_assert!(!r.check_and_update(base + COUNTER_WINDOW_SIZE));
    // Reject-After-Messages.
    let mut e = ReplayCounter::new();
    kt_assert!(e.check_and_update(REJECT_AFTER_MESSAGES - 1));
    kt_assert!(!e.check_and_update(REJECT_AFTER_MESSAGES));
    kt_assert!(!e.check_and_update(u64::MAX));
    kt_assert!(e.check_and_update(REJECT_AFTER_MESSAGES - 2));
    TestResult::Pass
}
kernel_test_in!("net/wireguard", smoke_wg_replay_window);

// ── ratelimiter ──────────────────────────────────────────────────────

fn smoke_wg_ratelimiter_buckets() -> TestResult {
    let mut rl = Ratelimiter::new();
    let a = source_key(&IpAddr::V4([192, 0, 2, 1]));
    let b = source_key(&IpAddr::V4([192, 0, 2, 2]));
    let t0 = 10 * SEC;
    for _ in 0..PACKETS_BURST {
        kt_assert!(rl.allow(0, a, t0));
    }
    kt_assert!(!rl.allow(0, a, t0));
    // Another source and another namespace have their own buckets.
    kt_assert!(rl.allow(0, b, t0));
    kt_assert!(rl.allow(7, a, t0));
    // One packet's worth of tokens after 1/20 s.
    kt_assert!(!rl.allow(0, a, t0 + SEC / 40));
    kt_assert!(rl.allow(0, a, t0 + SEC / 20 + SEC / 40));
    kt_assert!(!rl.allow(0, a, t0 + SEC / 20 + SEC / 40));
    // IPv6 sources share their /64.
    let mut v6a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
    let k1 = source_key(&IpAddr::V6(v6a));
    v6a[15] = 2;
    let k2 = source_key(&IpAddr::V6(v6a));
    kt_assert_eq!(k1, k2);
    // Idle buckets are forgotten after a second.
    kt_assert!(rl.len() >= 3);
    rl.gc(t0 + 3 * SEC);
    kt_assert!(rl.is_empty());
    TestResult::Pass
}
kernel_test_in!("net/wireguard", smoke_wg_ratelimiter_buckets);

// ── timers ───────────────────────────────────────────────────────────

fn smoke_wg_timers_keepalive_and_new_handshake() -> TestResult {
    let mut t = PeerTimers::new();
    // Nothing arms while the device is down.
    t.data_received(0);
    t.data_sent(0, 0);
    kt_assert_eq!(t.next_deadline(), None);
    t.start();
    let t0 = 100 * SEC;
    // Data received, nothing sent back: a keepalive after 10 s.
    t.data_received(t0);
    kt_assert_eq!(t.next_deadline(), Some(t0 + KEEPALIVE_TIMEOUT_NS));
    kt_assert!(t.expire(t0 + KEEPALIVE_TIMEOUT_NS - 1).is_empty());
    // A second receive while it is pending asks for another one.
    t.data_received(t0 + SEC);
    let a = t.expire(t0 + KEEPALIVE_TIMEOUT_NS);
    kt_assert_eq!(a.len(), 1);
    kt_assert!(a.contains(Action::Keepalive));
    kt_assert_eq!(t.next_deadline(), Some(t0 + 2 * KEEPALIVE_TIMEOUT_NS));
    // Sending anything authenticated cancels it.
    t.any_authenticated_packet_sent();
    kt_assert_eq!(t.next_deadline(), None);
    // Data sent, nothing received: a new handshake after 15 s + jitter.
    t.data_sent(t0, 7);
    let due = t0 + KEEPALIVE_TIMEOUT_NS + REKEY_TIMEOUT_NS + 7;
    kt_assert_eq!(t.next_deadline(), Some(due));
    // Sending more does not push it back.
    t.data_sent(t0 + SEC, 0);
    kt_assert_eq!(t.next_deadline(), Some(due));
    let a = t.expire(due);
    kt_assert!(a.contains(Action::HandshakeInitiation { retry: false }));
    kt_assert!(a.contains(Action::ClearEndpointSource));
    // Any authenticated receive cancels the new-handshake timer.
    t.data_sent(t0 + 20 * SEC, 0);
    t.any_authenticated_packet_received();
    kt_assert_eq!(t.next_deadline(), None);
    TestResult::Pass
}
kernel_test_in!("net/wireguard", smoke_wg_timers_keepalive_and_new_handshake);

fn smoke_wg_timers_retransmit_and_give_up() -> TestResult {
    let mut t = PeerTimers::new();
    t.start();
    let mut now = 50 * SEC;
    kt_assert!(t.may_initiate(now, false));
    t.initiation_sent(now, 0);
    // Held back within Rekey-Timeout of the last initiation.
    kt_assert!(!t.may_initiate(now + REKEY_TIMEOUT_NS - 1, false));
    let mut sent = 1u32;
    loop {
        now += REKEY_TIMEOUT_NS;
        kt_assert_eq!(t.next_deadline(), Some(now));
        let a = t.expire(now);
        if a.contains(Action::PurgeStaged) {
            break;
        }
        kt_assert!(a.contains(Action::HandshakeInitiation { retry: true }));
        kt_assert!(t.may_initiate(now, true));
        t.initiation_sent(now, 0);
        sent += 1;
        kt_assert!(sent < 100);
    }
    // The first initiation plus MAX_TIMER_HANDSHAKES + 1 retransmissions.
    kt_assert_eq!(sent, MAX_TIMER_HANDSHAKES + 2);
    // Key material is zeroed 3 × Reject-After-Time later.
    kt_assert_eq!(t.next_deadline(), Some(now + 3 * REJECT_AFTER_TIME_NS));
    let a = t.expire(now + 3 * REJECT_AFTER_TIME_NS);
    kt_assert!(a.contains(Action::ZeroKeyMaterial));
    // A completed handshake stops retransmission and resets the count.
    t.initiation_sent(now, 0);
    t.handshake_attempts = 4;
    t.handshake_complete();
    kt_assert_eq!(t.handshake_attempts, 0);
    kt_assert_eq!(t.deadlines()[0], None);
    // A fresh request resets the attempts too.
    t.handshake_attempts = 3;
    kt_assert!(!t.may_initiate(now + 1, false));
    kt_assert_eq!(t.handshake_attempts, 0);
    TestResult::Pass
}
kernel_test_in!("net/wireguard", smoke_wg_timers_retransmit_and_give_up);

fn smoke_wg_timers_session_and_persistent() -> TestResult {
    let mut t = PeerTimers::new();
    // Turning persistent keepalive on while down sends nothing.
    kt_assert!(!t.set_persistent_keepalive(25));
    t.start();
    kt_assert!(!t.set_persistent_keepalive(25));
    kt_assert!(!t.set_persistent_keepalive(0));
    kt_assert!(t.set_persistent_keepalive(25));
    let now = 7 * SEC;
    t.any_authenticated_packet_traversal(now);
    kt_assert_eq!(t.next_deadline(), Some(now + 25 * SEC));
    let a = t.expire(now + 25 * SEC);
    kt_assert_eq!(a.len(), 1);
    kt_assert!(a.contains(Action::Keepalive));
    t.session_derived(now);
    kt_assert_eq!(t.next_deadline(), Some(now + 3 * REJECT_AFTER_TIME_NS));
    // Stop disarms everything.
    t.data_received(now);
    t.stop();
    kt_assert_eq!(t.next_deadline(), None);
    kt_assert!(t.may_initiate(now, false));
    TestResult::Pass
}
kernel_test_in!("net/wireguard", smoke_wg_timers_session_and_persistent);

#[cfg(test)]
mod host {
    use super::*;

    #[test]
    fn wireguard_pure_smokes() {
        for (name, f) in [
            (
                "allowedips_lpm",
                smoke_wg_allowedips_longest_prefix as fn() -> TestResult,
            ),
            ("allowedips_v6", smoke_wg_allowedips_v6),
            ("allowedips_mask", smoke_wg_allowedips_mask_move_remove),
            ("allowedips_order", smoke_wg_allowedips_listing_order),
            ("allowedips_random", smoke_wg_allowedips_random_vs_linear),
            ("replay", smoke_wg_replay_window),
            ("ratelimiter", smoke_wg_ratelimiter_buckets),
            (
                "timers_keepalive",
                smoke_wg_timers_keepalive_and_new_handshake,
            ),
            ("timers_retransmit", smoke_wg_timers_retransmit_and_give_up),
            ("timers_session", smoke_wg_timers_session_and_persistent),
        ] {
            assert_eq!(f(), TestResult::Pass, "{name}");
        }
    }
}
