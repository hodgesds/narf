// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: net/ipv4/syncookies.c, net/ipv6/syncookies.c (v7.4).

//! SYN cookies: a handshake that keeps nothing until its last ACK.
//!
//! A listener whose SYN queue is full still answers a SYN, but the state the
//! half-open connection would hold travels in the SYN-ACK and comes back in
//! the peer's ACK:
//!
//! - the initial sequence number is a keyed hash of the addresses and ports,
//!   the peer's initial sequence number, a minute counter and an index into a
//!   table of common MSS values;
//! - when the peer sent timestamps, the low bits of our TSval carry the
//!   window scale and SACK it offered. Without timestamps the connection has
//!   neither, as nothing could bring them back.
//!
//! Only an ACK that returns a cookie at most [`MAX_SYNCOOKIE_AGE`] minutes
//! old opens a connection.
//!
//! Linux ref: `net/ipv4/syncookies.c`, `net/ipv6/syncookies.c`.

use narf_lib::sysctl::tcp::Tunables;

use super::options::{OptionsState, ParsedOptions};
use super::ts_offset;
use crate::ip_output::OnceKey;

/// `COOKIEBITS`: the low bits hold the second hash and the MSS index, the
/// bits above them the minute counter.
const COOKIEBITS: u32 = 24;
const COOKIEMASK: u32 = (1 << COOKIEBITS) - 1;
/// `MAX_SYNCOOKIE_AGE`: cookie periods a cookie stays good for.
pub(super) const MAX_SYNCOOKIE_AGE: u32 = 2;
/// `TCP_SYNCOOKIE_PERIOD`: the minute counter's step.
const TCP_SYNCOOKIE_PERIOD_NS: u64 = 60_000_000_000;
/// `TCP_SYNCOOKIE_VALID`: how long after its last cookie a listener still
/// looks for one in an ACK.
pub(super) const TCP_SYNCOOKIE_VALID_NS: u64 = MAX_SYNCOOKIE_AGE as u64 * TCP_SYNCOOKIE_PERIOD_NS;

/// `msstab`, IPv4 and IPv6.
const MSSTAB4: [u16; 4] = [536, 1300, 1440, 1460];
const MSSTAB6: [u16; 4] = [1280 - 60, 1480 - 60, 1500 - 60, 9000 - 60];

/// `TSBITS`, `TS_OPT_WSCALE_MASK`, `TS_OPT_SACK`.
const TSBITS: u32 = 6;
const TS_OPT_WSCALE_MASK: u32 = 0xf;
const TS_OPT_SACK: u32 = 1 << 4;

/// `syncookie_secret`: one key for each of a cookie's two hashes. A cookie that
/// was made with a key from before the random pool was seeded is not taken back
/// once there is a better one.
static SYNCOOKIE_SECRET: [OnceKey; 2] = [OnceKey::new(), OnceKey::new()];

/// `tcp_cookie_time`.
fn cookie_time() -> u32 {
    (narf_scheduler::narf_time::monotonic_ns() / TCP_SYNCOOKIE_PERIOD_NS) as u32
}

/// The connection a cookie belongs to, as the peer's segments name it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Flow {
    /// Peer address, then ours.
    addrs: [u64; 4],
    /// Peer port << 16 | our port.
    ports: u32,
    net_ns_id: u64,
    v6: bool,
}

impl Flow {
    pub(super) fn v4(net_ns_id: u64, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Self {
        Self {
            addrs: [
                u64::from(u32::from_be_bytes(src)),
                0,
                u64::from(u32::from_be_bytes(dst)),
                0,
            ],
            ports: u32::from(sport) << 16 | u32::from(dport),
            net_ns_id,
            v6: false,
        }
    }

    pub(super) fn v6(net_ns_id: u64, src: [u8; 16], dst: [u8; 16], sport: u16, dport: u16) -> Self {
        let word = |b: &[u8]| u64::from_be_bytes(b.try_into().unwrap_or([0; 8]));
        Self {
            addrs: [
                word(&src[..8]),
                word(&src[8..]),
                word(&dst[..8]),
                word(&dst[8..]),
            ],
            ports: u32::from(sport) << 16 | u32::from(dport),
            net_ns_id,
            v6: true,
        }
    }

    /// `cookie_hash`. The namespace and the family are hashed too: one pair
    /// of keys serves them all.
    fn hash(&self, count: u32, which: usize) -> u32 {
        let [s0, s1, d0, d1] = self.addrs;
        crate::ip_output::siphash24(
            &SYNCOOKIE_SECRET[which].get(),
            &[
                s0,
                s1,
                d0,
                d1,
                u64::from(self.ports) | u64::from(count) << 32,
                self.net_ns_id,
                u64::from(self.v6),
            ],
        ) as u32
    }

    /// `cookie_v4_check`, `cookie_v6_check`: `parsed`, the options of the ACK that
    /// returned a cookie, with the timestamp that it echoes as [`init_timestamp`]
    /// made it.
    pub(super) fn on_clock(&self, mut parsed: ParsedOptions) -> ParsedOptions {
        if let Some((tsval, tsecr)) = parsed.timestamps.filter(|&(_, tsecr)| tsecr != 0) {
            parsed.ts_offset = self.ts_offset();
            parsed.timestamps = Some((tsval, tsecr.wrapping_sub(parsed.ts_offset)));
        }
        parsed
    }

    /// The offset of our timestamps to this peer.
    fn ts_offset(&self) -> u32 {
        use core::net::{IpAddr, SocketAddr};
        let [p0, p1, l0, l1] = self.addrs;
        let addr = |high: u64, low: u64| -> IpAddr {
            match self.v6 {
                true => (u128::from(high) << 64 | u128::from(low))
                    .to_be_bytes()
                    .into(),
                false => (high as u32).to_be_bytes().into(),
            }
        };
        ts_offset::between(
            &narf_lib::sysctl::tcp::of(self.net_ns_id),
            self.net_ns_id,
            SocketAddr::new(addr(l0, l1), self.ports as u16),
            SocketAddr::new(addr(p0, p1), (self.ports >> 16) as u16),
        )
    }

    fn msstab(&self) -> &'static [u16; 4] {
        if self.v6 {
            &MSSTAB6
        } else {
            &MSSTAB4
        }
    }

    /// `__cookie_v4_init_sequence` / `__cookie_v6_init_sequence`: our initial
    /// sequence number for a SYN numbered `sseq` from a peer that takes
    /// segments of `mss` bytes.
    pub(super) fn init_sequence(&self, sseq: u32, mss: u16) -> u32 {
        self.secure_cookie(sseq, mss, cookie_time())
    }

    /// `secure_tcp_syn_cookie` at minute `count`.
    fn secure_cookie(&self, sseq: u32, mss: u16, count: u32) -> u32 {
        let mssind = self
            .msstab()
            .iter()
            .rposition(|&entry| mss >= entry)
            .unwrap_or(0);
        self.hash(0, 0)
            .wrapping_add(sseq)
            .wrapping_add(count << COOKIEBITS)
            .wrapping_add(self.hash(count, 1).wrapping_add(mssind as u32) & COOKIEMASK)
    }

    /// `__cookie_v4_check` / `__cookie_v6_check`: the MSS `cookie` stands for
    /// if we issued it for a SYN numbered `sseq` and it is not too old.
    pub(super) fn check(&self, cookie: u32, sseq: u32) -> Option<u16> {
        self.check_at(cookie, sseq, cookie_time())
    }

    /// `check_tcp_syn_cookie` at minute `count`.
    fn check_at(&self, cookie: u32, sseq: u32, count: u32) -> Option<u16> {
        // What is left is (count << 24) + (second hash + MSS index).
        let cookie = cookie.wrapping_sub(self.hash(0, 0)).wrapping_sub(sseq);
        let age = count.wrapping_sub(cookie >> COOKIEBITS) & (u32::MAX >> COOKIEBITS);
        if age >= MAX_SYNCOOKIE_AGE {
            return None;
        }
        let mssind = cookie.wrapping_sub(self.hash(count.wrapping_sub(age), 1)) & COOKIEMASK;
        self.msstab().get(mssind as usize).copied()
    }
}

/// `tcp_clear_options` for a peer without timestamps: what a cookie cannot
/// bring back is not negotiated.
pub(super) fn clear_unkept_options(opts: &mut OptionsState) {
    if !opts.timestamps_active {
        opts.wscale_active = false;
        opts.our_wscale = 0;
        opts.peer_wscale = 0;
        opts.sack_active = false;
    }
}

/// `cookie_init_timestamp`: the TSval of a cookie's SYN-ACK before the offset of
/// the connection is added, the latest one not after `now` whose low bits hold what
/// the peer offered.
pub(super) fn init_timestamp(opts: &OptionsState, now: u32) -> u32 {
    let mut options = if opts.wscale_active {
        u32::from(opts.peer_wscale) & TS_OPT_WSCALE_MASK
    } else {
        TS_OPT_WSCALE_MASK
    };
    if opts.sack_active {
        options |= TS_OPT_SACK;
    }
    let ts = (now >> TSBITS) << TSBITS | options;
    if ts > now {
        ts.wrapping_sub(1 << TSBITS)
    } else {
        ts
    }
}

/// `cookie_timestamp_decode`: the options the handshake settled on, read back
/// from the ACK that returned a cookie for `mss` ([`Flow::on_clock`]). `None` when
/// it echoes an option this host has since switched off.
pub(super) fn decode_options(
    parsed: &ParsedOptions,
    mss: u16,
    our_wscale: u8,
    ctl: &Tunables,
) -> Option<OptionsState> {
    let mut opts = OptionsState::new();
    opts.peer_mss = mss;
    // Without the peer's word for it nothing is scaled.
    opts.our_wscale = 0;
    let Some((tsval, tsecr)) = parsed.timestamps else {
        return Some(opts);
    };
    let (ws_ok, ts_ok, sack_ok) = ctl.options();
    if !ts_ok {
        return None;
    }
    opts.timestamps_active = true;
    opts.ts_offset = parsed.ts_offset;
    opts.store_ts_recent(tsval, narf_scheduler::narf_time::now_cycles());
    if tsecr & TS_OPT_SACK != 0 {
        if !sack_ok {
            return None;
        }
        opts.sack_active = true;
    }
    let wscale = tsecr & TS_OPT_WSCALE_MASK;
    if wscale != TS_OPT_WSCALE_MASK {
        if !ws_ok {
            return None;
        }
        opts.wscale_active = true;
        opts.peer_wscale = wscale as u8;
        opts.our_wscale = our_wscale;
    }
    Some(opts)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
    use narf_lib::sysctl::tcp::INITIAL;

    /// A cookie returns the MSS it was made for, rounded down to the table,
    /// for as long as it lives, and for no other connection, peer sequence
    /// number or namespace.
    fn cookie_answers_only_its_own_connection() -> TestResult {
        let (a, b) = ([192, 0, 2, 7], [192, 0, 2, 1]);
        let flow = Flow::v4(3, a, b, 40_000, 443);
        // The counter's low 8 bits travel in the cookie; start at their wrap.
        for minute in [0u32, 255, 256, 70_000] {
            for (mss, want) in [
                (100, 536),
                (536, 536),
                (1400, 1300),
                (1448, 1440),
                (1460, 1460),
            ] {
                let cookie = flow.secure_cookie(0xffff_fff0, mss, minute);
                kt_assert_eq!(flow.check_at(cookie, 0xffff_fff0, minute), Some(want));
                kt_assert_eq!(flow.check_at(cookie, 0xffff_fff0, minute + 1), Some(want));
                kt_assert_eq!(flow.check_at(cookie, 0xffff_fff0, minute + 2), None);
            }
        }
        let cookie = flow.secure_cookie(100, 1460, 9);
        let others = [
            Flow::v4(4, a, b, 40_000, 443),
            Flow::v4(3, b, a, 40_000, 443),
            Flow::v4(3, a, b, 40_001, 443),
            Flow::v4(3, a, b, 40_000, 444),
        ];
        kt_assert!(others.iter().all(|f| f.check_at(cookie, 100, 9).is_none()));
        for off in [1u32, 2, 0x100, 0x100_0000, 0x8000_0000] {
            kt_assert_eq!(flow.check_at(cookie.wrapping_add(off), 100, 9), None);
        }
        for sseq in [356u32, 0x100_0064, 0x8000_0064] {
            kt_assert_eq!(flow.check_at(cookie, sseq, 9), None);
        }
        let six = Flow::v6(3, [1; 16], [2; 16], 40_000, 443);
        let cookie = six.secure_cookie(100, 1500, 9);
        kt_assert_eq!(six.check_at(cookie, 100, 9), Some(1440));
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/syncookies", cookie_answers_only_its_own_connection);

    /// The options in a cookie's timestamp come back as they were, and the
    /// timestamp is never ahead of the clock.
    fn cookie_timestamp_round_trips_options() -> TestResult {
        for (wscale, sack) in [
            (None, false),
            (None, true),
            (Some(0u8), false),
            (Some(14), true),
        ] {
            let mut opts = OptionsState::new();
            opts.timestamps_active = true;
            opts.sack_active = sack;
            opts.wscale_active = wscale.is_some();
            opts.peer_wscale = wscale.unwrap_or(0);
            for now in [0u32, 5, 63, 64, 1_000_003, u32::MAX] {
                let ts = init_timestamp(&opts, now);
                kt_assert!(now.wrapping_sub(ts) < 1 << TSBITS);
                let parsed = ParsedOptions {
                    timestamps: Some((77, ts)),
                    ..ParsedOptions::default()
                };
                let Some(back) = decode_options(&parsed, 1440, 7, &INITIAL) else {
                    return TestResult::Fail("the options of a cookie were refused");
                };
                kt_assert_eq!(back.peer_mss, 1440);
                kt_assert_eq!(back.ts_recent, 77);
                kt_assert!(back.timestamps_active);
                kt_assert_eq!(back.sack_active, sack);
                kt_assert_eq!(back.wscale_active, wscale.is_some());
                kt_assert_eq!(back.peer_wscale, wscale.unwrap_or(0));
                kt_assert_eq!(back.our_wscale, if wscale.is_some() { 7 } else { 0 });
            }
        }
        // No timestamps: nothing but the MSS.
        let Some(back) = decode_options(&ParsedOptions::default(), 536, 7, &INITIAL) else {
            return TestResult::Fail("an ACK without options was refused");
        };
        kt_assert!(!back.timestamps_active && !back.sack_active && !back.wscale_active);
        kt_assert_eq!(back.our_wscale, 0);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/syncookies", cookie_timestamp_round_trips_options);
}
