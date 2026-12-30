// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Temporary addresses (RFC 8981; `ipv6_create_tempaddr`, `manage_tempaddrs`,
//! net/ipv6/addrconf.c of v7.4): beside a public address that has
//! [`IFA_F_MANAGETEMPADDR`] the device has one with a random identifier for its own
//! connections, and another one before that is deprecated.

use alloc::string::String;

use narf_lib::sysctl::ipv6::{self as sysctl, Key};
use narf_lib::tcb_map::TcbChunks;

use super::addrs::{
    self, AddrState, Dad, Ipv6IfAddr, NamespacedAddr, ADDRS, FOREVER_NS, IFA_F_OPTIMISTIC,
};
use super::{conf, timer};
use crate::iface::walk::{changed, Counted};
use crate::netlink_route::{rtmsg_ifaddr6, RTM_NEWADDR};

const SECOND_NS: u64 = 1_000_000_000;

fn seconds(net_ns_id: u64, iface: &str, key: Key) -> u64 {
    u64::try_from(sysctl::device_in(net_ns_id, iface, key)).unwrap_or(0) * SECOND_NS
}

/// `ipv6_get_regen_advance`: how long before a temporary address is deprecated the next
/// one is made: every attempt at one may take its duplicate address detection.
pub(super) fn regen_advance_ns(net_ns_id: u64, iface: &str) -> u64 {
    let count = |key| u64::try_from(sysctl::device_in(net_ns_id, iface, key)).unwrap_or(0);
    let probe_ms = super::ndp::retrans_ns(net_ns_id, iface) / 1_000_000;
    let attempts = count(Key::RegenMaxRetry).saturating_mul(count(Key::DadTransmits));
    (count(Key::RegenMinAdvance) + attempts.saturating_mul(probe_ms) / 1000)
        .saturating_mul(SECOND_NS)
}

/// When an address ends, and when it is deprecated (monotonic ns).
#[derive(Clone, Copy, Debug)]
pub(super) struct Ends {
    pub(super) valid_ns: u64,
    pub(super) preferred_ns: u64,
}

/// `manage_tempaddrs`: the public address `public` lives until `ends` now, and so do the
/// temporary ones that were made for it, but none longer than `temp_valid_lft` and
/// `temp_prefered_lft` after it was made. The newest one may have a successor again while
/// the public one is preferred. One is made for a new public address (`create`), and where
/// the device has none.
#[inline(never)]
pub(super) fn manage(
    net_ns_id: u64,
    iface: &str,
    public: &[u8; 16],
    ends: Ends,
    create: bool,
    now_ns: u64,
) {
    let longest_valid = seconds(net_ns_id, iface, Key::TempValidLft);
    let desync = u64::from(conf::get(net_ns_id, iface).desync_s) * SECOND_NS;
    let longest_preferred = seconds(net_ns_id, iface, Key::TempPreferedLft).saturating_sub(desync);
    let mut has_one = false;
    // They are by age, the newest first.
    let renewed = ends.preferred_ns > now_ns;
    let mut renews = renewed;
    let mut refreshed = TcbChunks::new();
    for e in ADDRS
        .of(net_ns_id)
        .lock()
        .iter_mut()
        .filter(|e| e.addr.iface == iface && e.addr.temporary)
    {
        has_one = true;
        if e.public.as_ref() != Some(public) {
            continue;
        }
        if core::mem::take(&mut renews) {
            e.regen_count = 0;
        }
        let a = &mut e.addr;
        a.valid_deadline_ns = ends.valid_ns.min(e.cstamp_ns.saturating_add(longest_valid));
        a.preferred_deadline_ns = ends
            .preferred_ns
            .min(e.cstamp_ns.saturating_add(longest_preferred))
            .min(a.valid_deadline_ns);
        e.tstamp_ns = now_ns;
        if a.state == AddrState::Deprecated && now_ns < a.preferred_deadline_ns {
            a.state = AddrState::Preferred;
        }
        if a.state != AddrState::Tentative {
            refreshed.push(e.shown());
        }
    }
    for ifa in &refreshed {
        changed(net_ns_id, Counted::Ipv6);
        rtmsg_ifaddr6(net_ns_id, RTM_NEWADDR, ifa);
    }
    if create || (!has_one && ends.valid_ns > now_ns) {
        make(net_ns_id, iface, public, now_ns);
    }
    let first = ends.preferred_ns.min(ends.valid_ns);
    if first < FOREVER_NS {
        timer::arm_at(first);
    }
    if renewed && has_one {
        // `addrconf_verify`: its successor may be due.
        timer::arm_tick();
    }
}

/// `ipv6_create_tempaddr`: another temporary address in the prefix of `public`. After
/// `regen_max_retry` that other nodes had, the device makes no more.
#[inline(never)]
pub(super) fn make(net_ns_id: u64, iface: &str, public: &[u8; 16], now_ns: u64) {
    if sysctl::device_in(net_ns_id, iface, Key::UseTempaddr) <= 0 {
        return;
    }
    let limit = sysctl::device_in(net_ns_id, iface, Key::RegenMaxRetry);
    let found = {
        let table = ADDRS.of(net_ns_id);
        let mut table = table.lock();
        let found = table
            .iter_mut()
            .find(|e| e.addr.iface == iface && &e.addr.addr == public);
        let Some(e) = found else {
            return;
        };
        let tried = e.regen_count;
        e.regen_count = tried.saturating_add(1);
        (tried < limit).then(|| (e.addr.clone(), e.flags & IFA_F_OPTIMISTIC))
    };
    let Some((base, flags)) = found else {
        sysctl::give_up_tempaddr(iface);
        return;
    };
    let advance = regen_advance_ns(net_ns_id, iface);
    let longest = seconds(net_ns_id, iface, Key::TempPreferedLft);
    let desync = conf::desync_ns(net_ns_id, iface, longest.saturating_sub(advance));
    let valid_deadline_ns = base.valid_deadline_ns.min(now_ns.saturating_add(seconds(
        net_ns_id,
        iface,
        Key::TempValidLft,
    )));
    let mut preferred_deadline_ns = now_ns
        .saturating_add(longest.saturating_sub(desync))
        .min(base.preferred_deadline_ns)
        .min(valid_deadline_ns);
    // "A temporary address is created only if this calculated Preferred Lifetime is
    // greater than REGEN_ADVANCE time units."
    let least = now_ns.saturating_add(advance);
    if preferred_deadline_ns <= least {
        preferred_deadline_ns = least.saturating_add(SECOND_NS);
        if preferred_deadline_ns > valid_deadline_ns.min(base.preferred_deadline_ns) {
            return;
        }
    }
    let addr = Ipv6IfAddr {
        iface: String::from(iface),
        addr: random(public),
        prefix_len: base.prefix_len,
        state: AddrState::Tentative,
        scope: base.scope,
        preferred_deadline_ns,
        valid_deadline_ns,
        temporary: true,
    };
    let mut dad = Dad::begin(net_ns_id, iface, false, 0);
    if let Some(dad) = dad.as_mut().filter(|_| flags != 0) {
        dad.next_ns = 0;
    }
    let mut new = NamespacedAddr::new(net_ns_id, addr, dad, now_ns);
    new.public = Some(*public);
    if dad.is_some() {
        new.flags = flags;
    }
    addrs::push(new, iface);
    timer::arm_at(preferred_deadline_ns.saturating_sub(advance));
}

/// `ipv6_gen_rnd_iid`: a random address in the /64 of `prefix`, not one that is
/// reserved.
fn random(prefix: &[u8; 16]) -> [u8; 16] {
    let mut addr = *prefix;
    loop {
        let mut id = [0u8; 8];
        crate::ip_output::get_random_bytes(&mut id);
        // Those of ISATAP (RFC 5214 §6.1).
        let isatap = id[0] & !0x02 == 0 && id[1..4] == [0, 0x5e, 0xfe];
        if !isatap && !super::ifid::is_reserved(&id) {
            addr[8..].copy_from_slice(&id);
            return addr;
        }
    }
}
