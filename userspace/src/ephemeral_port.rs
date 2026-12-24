// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux sources (v7.4-rc5):
// - net/ipv4/inet_hashtables.c
//   https://github.com/torvalds/linux/blob/v7.4-rc5/net/ipv4/inet_hashtables.c
// - net/ipv4/udp.c
//   https://github.com/torvalds/linux/blob/v7.4-rc5/net/ipv4/udp.c

//! Local-port allocator for sockets that leave the port to the kernel:
//! UDP autobind and `bind()` to port 0. (`connect()` on an unbound TCP socket
//! picks its port in `narf_net::tcp::core`, per destination.)
//!
//! References (clean-room):
//! - RFC 6056 §3.3.1 Algorithm 1: <https://www.rfc-editor.org/rfc/rfc6056>
//!
//! Pool is keyed on `(local_ip, protocol)`; each pool is a bitmap over
//! `net.ipv4.ip_local_port_range`'s default, 32768..=60999. IPv4 and IPv6
//! share it, as they share Linux's bind hash. Every allocation starts its
//! scan at a fresh random port (`inet_csk_find_open_port`,
//! `udp_lib_get_port`), so one port says nothing about the next.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

/// `net.ipv4.ip_local_port_range` (`inet_init_net`).
pub const EPHEMERAL_MIN: u16 = 32768;
pub const EPHEMERAL_MAX: u16 = 60999;
pub const EPHEMERAL_COUNT: usize = (EPHEMERAL_MAX as usize) - (EPHEMERAL_MIN as usize) + 1;

/// Transport protocol selector. Carved out here so the allocator
/// can keep TCP and UDP pools independent (a UDP socket on port
/// 50000 doesn't block TCP from using the same number).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SocketProto {
    Tcp,
    Udp,
}

/// The ports of one pool that are taken, one bit each.
struct Taken(Vec<u64>);

impl Taken {
    fn new() -> Self {
        Self(vec![0; EPHEMERAL_COUNT.div_ceil(64)])
    }

    /// Take port `idx`; `false` if it was taken already.
    fn take(&mut self, idx: usize) -> bool {
        let (word, bit) = (&mut self.0[idx / 64], 1u64 << (idx % 64));
        let free = *word & bit == 0;
        *word |= bit;
        free
    }

    fn give_back(&mut self, idx: usize) {
        self.0[idx / 64] &= !(1u64 << (idx % 64));
    }
}

static EPHEMERAL: IrqSafeSpinLock<BTreeMap<(u32, SocketProto), Taken>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// `reciprocal_scale(get_random_u32(), EPHEMERAL_COUNT)`.
fn random_start() -> usize {
    let mut b = [0u8; 4];
    narf_net::ip_output::get_random_bytes(&mut b);
    ((u64::from(u32::from_ne_bytes(b)) * EPHEMERAL_COUNT as u64) >> 32) as usize
}

/// Allocate an unused ephemeral port for `(local_ip, protocol)`; a socket of
/// either family draws from the same pool.
/// Returns `None` if every port in the range is taken.
pub fn alloc(local_ip: u32, protocol: SocketProto) -> Option<u16> {
    let start = random_start();
    let mut pools = EPHEMERAL.lock();
    let taken = pools.entry((local_ip, protocol)).or_insert_with(Taken::new);
    let idx = (0..EPHEMERAL_COUNT)
        .map(|step| (start + step) % EPHEMERAL_COUNT)
        .find(|&idx| taken.take(idx))?;
    Some(EPHEMERAL_MIN + idx as u16)
}

/// Return `port` to the pool for `(local_ip, protocol)`.
/// Silently ignored if `port` is outside the range or the
/// pool has never been touched.
pub fn free(local_ip: u32, protocol: SocketProto, port: u16) {
    if !(EPHEMERAL_MIN..=EPHEMERAL_MAX).contains(&port) {
        return;
    }
    if let Some(taken) = EPHEMERAL.lock().get_mut(&(local_ip, protocol)) {
        taken.give_back((port - EPHEMERAL_MIN) as usize);
    }
}

// ── Tests ───────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

fn count_in_use(local_ip: u32, protocol: SocketProto) -> usize {
    EPHEMERAL
        .lock()
        .get(&(local_ip, protocol))
        .map_or(0, |taken| {
            taken.0.iter().map(|word| word.count_ones() as usize).sum()
        })
}

/// Successive ports are drawn independently: hardly ever does one follow the
/// other, whichever protocol asks.
fn smoke_ephemeral_port_does_not_follow_the_last() -> TestResult {
    let ip = 0x0700_007fu32;
    let mut last = None;
    let mut following = 0;
    let mut held = alloc::vec::Vec::new();
    for i in 0..64u16 {
        let proto = match i % 2 {
            0 => SocketProto::Udp,
            _ => SocketProto::Tcp,
        };
        let Some(port) = alloc(ip, proto) else {
            break;
        };
        if last.is_some_and(|last: u16| port.wrapping_sub(last) <= 2) {
            following += 1;
        }
        last = Some(port);
        held.push((proto, port));
    }
    for &(proto, port) in &held {
        free(ip, proto, port);
    }
    if held.len() != 64 {
        return TestResult::Fail("alloc returned None");
    }
    if following > 4 {
        return TestResult::Fail("a port follows from the one before it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/ephemeral_port",
    smoke_ephemeral_port_does_not_follow_the_last
);

fn smoke_ephemeral_port_alloc_returns_in_local_port_range() -> TestResult {
    let ip = 0x0100_007fu32;
    for _ in 0..64 {
        let p = match alloc(ip, SocketProto::Tcp) {
            Some(p) => p,
            None => return TestResult::Fail("alloc returned None"),
        };
        if !(EPHEMERAL_MIN..=EPHEMERAL_MAX).contains(&p) {
            return TestResult::Fail("port outside ip_local_port_range");
        }
        free(ip, SocketProto::Tcp, p);
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/ephemeral_port",
    smoke_ephemeral_port_alloc_returns_in_local_port_range
);

fn smoke_ephemeral_port_alloc_unique_until_exhausted() -> TestResult {
    let ip = 0x0200_007fu32;
    let mut seen = alloc::collections::BTreeSet::new();
    for _ in 0..EPHEMERAL_COUNT {
        let p = match alloc(ip, SocketProto::Tcp) {
            Some(p) => p,
            None => return TestResult::Fail("alloc exhausted early"),
        };
        if !seen.insert(p) {
            for q in &seen {
                free(ip, SocketProto::Tcp, *q);
            }
            return TestResult::Fail("duplicate port issued");
        }
    }
    for p in &seen {
        free(ip, SocketProto::Tcp, *p);
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/ephemeral_port",
    smoke_ephemeral_port_alloc_unique_until_exhausted
);

fn smoke_ephemeral_port_alloc_exhausted_returns_none() -> TestResult {
    let ip = 0x0300_007fu32;
    let mut ports = alloc::vec::Vec::with_capacity(EPHEMERAL_COUNT);
    for _ in 0..EPHEMERAL_COUNT {
        match alloc(ip, SocketProto::Tcp) {
            Some(p) => ports.push(p),
            None => {
                for p in &ports {
                    free(ip, SocketProto::Tcp, *p);
                }
                return TestResult::Fail("alloc exhausted early");
            }
        }
    }
    let extra = alloc(ip, SocketProto::Tcp);
    for p in &ports {
        free(ip, SocketProto::Tcp, *p);
    }
    if let Some(p) = extra {
        free(ip, SocketProto::Tcp, p);
        return TestResult::Fail("alloc returned Some past exhaustion");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/ephemeral_port",
    smoke_ephemeral_port_alloc_exhausted_returns_none
);

fn smoke_ephemeral_port_free_recycles_port() -> TestResult {
    let ip = 0x0400_007fu32;
    let before = count_in_use(ip, SocketProto::Tcp);
    let p = match alloc(ip, SocketProto::Tcp) {
        Some(p) => p,
        None => return TestResult::Fail("alloc returned None"),
    };
    if count_in_use(ip, SocketProto::Tcp) != before + 1 {
        free(ip, SocketProto::Tcp, p);
        return TestResult::Fail("count did not rise after alloc");
    }
    free(ip, SocketProto::Tcp, p);
    if count_in_use(ip, SocketProto::Tcp) != before {
        return TestResult::Fail("count did not recover after free");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/ephemeral_port",
    smoke_ephemeral_port_free_recycles_port
);

fn smoke_ephemeral_port_different_local_ips_have_independent_pools() -> TestResult {
    let ip_a = 0x0500_007fu32;
    let ip_b = 0x0600_007fu32;
    let pa = match alloc(ip_a, SocketProto::Tcp) {
        Some(p) => p,
        None => return TestResult::Fail("alloc A failed"),
    };
    let pb = match alloc(ip_b, SocketProto::Tcp) {
        Some(p) => p,
        None => {
            free(ip_a, SocketProto::Tcp, pa);
            return TestResult::Fail("alloc B failed");
        }
    };
    let ok = (EPHEMERAL_MIN..=EPHEMERAL_MAX).contains(&pa)
        && (EPHEMERAL_MIN..=EPHEMERAL_MAX).contains(&pb);
    free(ip_a, SocketProto::Tcp, pa);
    free(ip_b, SocketProto::Tcp, pb);
    if !ok {
        return TestResult::Fail("alloc result out of range");
    }
    // Reserve a port in pool A; pool B must still be able to alloc
    // the *same numeric port* because pools are keyed on local_ip.
    let ra = match alloc(ip_a, SocketProto::Tcp) {
        Some(p) => p,
        None => return TestResult::Fail("alloc A re-acq failed"),
    };
    let target = ra;
    let mut held = alloc::vec::Vec::new();
    let got = loop {
        match alloc(ip_b, SocketProto::Tcp) {
            Some(p) if p == target => break true,
            Some(p) => held.push(p),
            None => break false,
        }
    };
    free(ip_a, SocketProto::Tcp, ra);
    for p in &held {
        free(ip_b, SocketProto::Tcp, *p);
    }
    if got {
        free(ip_b, SocketProto::Tcp, target);
        TestResult::Pass
    } else {
        TestResult::Fail("pool B never produced the colliding port")
    }
}
kernel_test_in!(
    "userspace/ephemeral_port",
    smoke_ephemeral_port_different_local_ips_have_independent_pools
);
