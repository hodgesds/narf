// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The settings of IGMP and of ICMP in `net.ipv4`, and `fwmark_reflect`, which each network
//! namespace has its own of (`struct netns_ipv4`, `inet_init_net`, `icmp_sk_init`,
//! `ipv4_net_table` of Linux v7.4). The limit of the
//! host for ICMP messages, `icmp_msgs_per_sec` and `icmp_msgs_burst`, and
//! `icmp_echo_enable_probe` are those of ICMPv6 too.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::sync::SharedRegistryLock;

/// A value that every network namespace has its own of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NetKey {
    /// Routers are told of groups of 224.0.0.0/24 too.
    IgmpLinkLocalMcastReports,
    /// How many groups a socket can be in.
    IgmpMaxMemberships,
    /// How many sources a socket can have in the filter of a group.
    IgmpMaxMsf,
    /// How often a change of the groups is reported where no querier says that.
    IgmpQrv,
    IcmpEchoEnableProbe,
    IcmpErrorsUseInboundIfaddr,
    /// Bits of `ICMP_ERR_EXT_*`.
    IcmpErrorsExtensionMask,
    /// Milliseconds.
    IcmpRatelimit,
    /// A bit for each ICMP type whose messages are limited.
    IcmpRatemask,
    IcmpMsgsPerSec,
    IcmpMsgsBurst,
    /// What the host answers without a socket has the mark of the packet that it is about.
    FwmarkReflect,
    /// No echo request is answered.
    IcmpEchoIgnoreAll,
    /// None is answered that is for many hosts.
    IcmpEchoIgnoreBroadcasts,
    /// The log does not tell of ICMP errors about packets for many hosts.
    IcmpIgnoreBogusErrorResponses,
}

/// How many there are.
const COUNT: usize = NetKey::IcmpIgnoreBogusErrorResponses as usize + 1;
type Values = [i32; COUNT];

/// A file below `/proc/sys/net/ipv4/`, with what a namespace starts with and the least and
/// the most that a write may set.
#[derive(Clone, Copy, Debug)]
pub struct File {
    pub path: &'static str,
    pub key: NetKey,
    starts_at: i32,
    bounds: (i32, i32),
}

const fn file(path: &'static str, key: NetKey, starts_at: i32, bounds: (i32, i32)) -> File {
    File {
        path,
        key,
        starts_at,
        bounds,
    }
}

const INT: (i32, i32) = (i32::MIN, i32::MAX);
const ON_OFF: (i32, i32) = (0, 1);
const COUNTED: (i32, i32) = (0, i32::MAX);

/// Every file, in the order of [`NetKey`].
pub const FILES: [File; COUNT] = [
    // `proc_dou8vec_minmax` without bounds of its own.
    file(
        "igmp_link_local_mcast_reports",
        NetKey::IgmpLinkLocalMcastReports,
        1,
        (0, 255),
    ),
    file("igmp_max_memberships", NetKey::IgmpMaxMemberships, 20, INT),
    file("igmp_max_msf", NetKey::IgmpMaxMsf, 10, INT),
    file("igmp_qrv", NetKey::IgmpQrv, 2, (1, i32::MAX)),
    file(
        "icmp_echo_enable_probe",
        NetKey::IcmpEchoEnableProbe,
        0,
        ON_OFF,
    ),
    file(
        "icmp_errors_use_inbound_ifaddr",
        NetKey::IcmpErrorsUseInboundIfaddr,
        0,
        ON_OFF,
    ),
    // `icmp_errors_extension_mask_all`.
    file(
        "icmp_errors_extension_mask",
        NetKey::IcmpErrorsExtensionMask,
        0,
        ON_OFF,
    ),
    file("icmp_ratelimit", NetKey::IcmpRatelimit, 1000, INT),
    // Destination Unreachable, Source Quench, Time Exceeded, Parameter Problem.
    file("icmp_ratemask", NetKey::IcmpRatemask, 0x1818, INT),
    file("icmp_msgs_per_sec", NetKey::IcmpMsgsPerSec, 10_000, COUNTED),
    file("icmp_msgs_burst", NetKey::IcmpMsgsBurst, 10_000, COUNTED),
    // `proc_dou8vec_minmax` without bounds of its own.
    file("fwmark_reflect", NetKey::FwmarkReflect, 0, (0, 255)),
    file("icmp_echo_ignore_all", NetKey::IcmpEchoIgnoreAll, 0, ON_OFF),
    // On, so that nobody makes a whole network answer to another's address.
    file(
        "icmp_echo_ignore_broadcasts",
        NetKey::IcmpEchoIgnoreBroadcasts,
        1,
        ON_OFF,
    ),
    file(
        "icmp_ignore_bogus_error_responses",
        NetKey::IcmpIgnoreBogusErrorResponses,
        1,
        ON_OFF,
    ),
];

const DEFAULTS: Values = {
    let mut values = [0; COUNT];
    let mut at = 0;
    while at < COUNT {
        values[FILES[at].key as usize] = FILES[at].starts_at;
        at += 1;
    }
    values
};

/// What the values of a namespace take, for its maker to be charged.
pub(super) const NAMESPACE_MEMORY: usize = size_of::<Values>();

struct State {
    initial: Values,
    /// The other namespaces from when they are made until they end.
    others: BTreeMap<u64, Values>,
}

static STATE: SharedRegistryLock<State> = SharedRegistryLock::new(State {
    initial: DEFAULTS,
    others: BTreeMap::new(),
});

/// A bit for each [`NetKey`] that has had another value than its default anywhere: packets
/// ask for them, which takes no lock while nobody has changed them.
static UNUSUAL: AtomicU32 = AtomicU32::new(0);

/// The value of `key` in namespace `net_ns_id`.
pub fn get(net_ns_id: u64, key: NetKey) -> i32 {
    let at = key as usize;
    if UNUSUAL.load(Ordering::Relaxed) & (1 << at) == 0 {
        return DEFAULTS[at];
    }
    let state = STATE.lock();
    let own = state.others.get(&net_ns_id).filter(|_| net_ns_id != 0);
    match own {
        Some(values) => values[at],
        None if net_ns_id == 0 => state.initial[at],
        None => DEFAULTS[at],
    }
}

/// Whether `key` is not 0.
pub fn is_on(net_ns_id: u64, key: NetKey) -> bool {
    get(net_ns_id, key) != 0
}

/// `igmp_max_msf` as it is compared: less than 0 is no limit.
pub fn igmp_max_msf(net_ns_id: u64) -> usize {
    usize::try_from(get(net_ns_id, NetKey::IgmpMaxMsf)).unwrap_or(usize::MAX)
}

/// Set `key` in namespace `net_ns_id` to `v`, whatever its bounds are. Returns whether the
/// namespace is there.
pub fn set(net_ns_id: u64, key: NetKey, v: i32) -> bool {
    let at = key as usize;
    if v != DEFAULTS[at] {
        UNUSUAL.fetch_or(1 << at, Ordering::Relaxed);
    }
    let mut state = STATE.lock();
    let state = &mut *state;
    let values = match net_ns_id {
        0 => Some(&mut state.initial),
        id => state.others.get_mut(&id),
    };
    let Some(values) = values else {
        return false;
    };
    values[at] = v;
    true
}

/// Whether the namespace is there.
pub fn has_namespace(net_ns_id: u64) -> bool {
    net_ns_id == 0 || STATE.lock().others.contains_key(&net_ns_id)
}

/// `icmp_sk_init`: a namespace starts with the defaults.
pub(super) fn init_namespace(net_ns_id: u64) {
    STATE.lock().others.insert(net_ns_id, DEFAULTS);
}

pub(super) fn remove_namespace(net_ns_id: u64) {
    STATE.lock().others.remove(&net_ns_id);
}

impl File {
    /// A write of `v`: `None` where it is out of its bounds (EINVAL), else whether the
    /// namespace is there.
    pub fn write(&self, net_ns_id: u64, v: i32) -> Option<bool> {
        let (least, most) = self.bounds;
        (least..=most)
            .contains(&v)
            .then(|| set(net_ns_id, self.key, v))
    }
}

/// Every value of the initial namespace back at its default. Test-only.
pub fn __reset_for_test() {
    STATE.lock().initial = DEFAULTS;
}
