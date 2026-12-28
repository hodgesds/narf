// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `net.ipv6.*` but for `conf` and `neigh`: `struct netns_sysctl_ipv6` of Linux v6.17
//! (`ipv6_table_template`, net/ipv6/sysctl_net_ipv6.c, with those of `route`, `icmp` and
//! the reassembly, and `inet6_net_init`).
//!
//! Each network namespace has its own and starts with Linux's defaults. The IPv6 stack
//! reads them here, and `narf-filesystem` publishes them.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};

use crate::sync::SharedRegistryLock;

/// A value that every network namespace has its own of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NetKey {
    AnycastSrcEchoReply,
    FlowlabelConsistency,
    AutoFlowlabels,
    FwmarkReflect,
    IdgenRetries,
    /// Seconds.
    IdgenDelay,
    FlowlabelStateRanges,
    IpNonlocalBind,
    FlowlabelReflect,
    MaxDstOptsNumber,
    MaxHbhOptsNumber,
    MaxDstOptsLength,
    MaxHbhLength,
    FibMultipathHashPolicy,
    FibMultipathHashFields,
    Seg6Flowlabel,
    FibNotifyOnFlagChange,
    Ioam6Id,
    Ioam6IdWide,
    RouteMaxSize,
    RouteGcThresh,
    /// Milliseconds.
    RouteGcMinInterval,
    /// Seconds, as the next and `RouteMtuExpires`.
    RouteGcTimeout,
    RouteGcInterval,
    RouteGcElasticity,
    RouteMtuExpires,
    RouteMinAdvMss,
    RouteSkipNotifyOnDevDown,
    /// Milliseconds.
    IcmpRatelimit,
    IcmpEchoIgnoreAll,
    IcmpEchoIgnoreMulticast,
    IcmpEchoIgnoreAnycast,
    IcmpErrorAnycastAsUnicast,
    /// Bits of `ICMP_ERR_EXT_*`.
    IcmpErrorsExtensionMask,
    /// Bytes, as the next.
    FragHighThresh,
    FragLowThresh,
    /// Seconds.
    FragTime,
    Xfrm6GcThresh,
}

/// How many there are.
const COUNT: usize = NetKey::Xfrm6GcThresh as usize + 1;
type Values = [i64; COUNT];

const INT: (i64, i64) = (i32::MIN as i64, i32::MAX as i64);
/// `proc_dou8vec_minmax` without bounds of its own.
const U8: (i64, i64) = (0, 255);
const ON_OFF: (i64, i64) = (0, 1);
/// `proc_dointvec_jiffies`: seconds that an int has room for in jiffies (HZ 1000).
const SECONDS: (i64, i64) = (-(i32::MAX as i64) / 1000, i32::MAX as i64 / 1000);
const BYTES: (i64, i64) = (0, i64::MAX);

/// `IOAM6_DEFAULT_ID` and `IOAM6_DEFAULT_ID_WIDE`: 24 and 56 bits, all of them set.
pub const IOAM6_DEFAULT_ID: i64 = 0xff_ffff;
pub const IOAM6_DEFAULT_ID_WIDE: i64 = 0xff_ffff_ffff_ffff;

/// Every value in the order of [`NetKey`]: what a namespace starts with, and what a
/// write may set.
const TABLE: [(i64, (i64, i64)); COUNT] = [
    (0, U8),
    (1, U8),
    // `IP6_AUTO_FLOW_LABEL_OPTOUT`, up to `IP6_AUTO_FLOW_LABEL_MAX`.
    (1, (0, 3)),
    (0, U8),
    (3, INT),
    (1, SECONDS),
    (0, U8),
    (0, U8),
    // `FLOWLABEL_REFLECT_ESTABLISHED`, `_TCP_RESET`, `_ICMPV6_ECHO_REPLIES`.
    (0, (0, 7)),
    // `IP6_DEFAULT_MAX_DST_OPTS_CNT`, `_HBH_OPTS_CNT`; `_LEN` for the next two.
    (8, INT),
    (8, INT),
    (i32::MAX as i64, INT),
    (i32::MAX as i64, INT),
    (0, (0, 3)),
    (7, (1, 0xfff)),
    (0, INT),
    (0, (0, 2)),
    (IOAM6_DEFAULT_ID, (0, IOAM6_DEFAULT_ID)),
    (IOAM6_DEFAULT_ID_WIDE, (0, IOAM6_DEFAULT_ID_WIDE)),
    // `ip6_route_net_init`.
    (i32::MAX as i64, INT),
    (1024, INT),
    (500, INT),
    (60, SECONDS),
    (30, SECONDS),
    (9, INT),
    (600, SECONDS),
    // `IPV6_MIN_MTU` less an IPv6 and a TCP header.
    (1220, INT),
    (0, ON_OFF),
    (1000, INT),
    (0, U8),
    (0, U8),
    (0, U8),
    (0, ON_OFF),
    // `icmpv6_errors_extension_mask_all`.
    (0, (0, 1)),
    // `IPV6_FRAG_HIGH_THRESH`, `IPV6_FRAG_LOW_THRESH`, `IPV6_FRAG_TIMEOUT`.
    (4 << 20, BYTES),
    (3 << 20, BYTES),
    (60, SECONDS),
    (32_768, INT),
];

const DEFAULTS: Values = {
    let mut values = [0; COUNT];
    let mut at = 0;
    while at < COUNT {
        values[at] = TABLE[at].0;
        at += 1;
    }
    values
};

impl NetKey {
    /// The values a write may set.
    pub fn bounds(self) -> (i64, i64) {
        TABLE[self as usize].1
    }

    /// What a namespace starts with.
    pub fn starts_at(self) -> i64 {
        TABLE[self as usize].0
    }
}

/// `net.ipv6.icmp.ratemask`: a bit for each ICMPv6 type whose messages are limited.
pub type RateMask = [u64; 4];

/// The errors but Packet Too Big, without which nobody would find the MTU of a path
/// (`icmpv6_net_init`).
const DEFAULT_RATEMASK: RateMask = [!(1 << 2), u64::MAX, 0, 0];

#[derive(Clone, Copy, Debug)]
struct Net {
    values: Values,
    ratemask: RateMask,
}

const LINUX: Net = Net {
    values: DEFAULTS,
    ratemask: DEFAULT_RATEMASK,
};

/// What the values of a namespace take, for its maker to be charged.
pub const NAMESPACE_MEMORY: usize = size_of::<Net>();

struct State {
    initial: Net,
    /// The other namespaces from when they are made until they end.
    others: BTreeMap<u64, Net>,
}

impl State {
    fn net(&self, net_ns_id: u64) -> &Net {
        if net_ns_id == 0 {
            return &self.initial;
        }
        self.others.get(&net_ns_id).unwrap_or(&LINUX)
    }

    fn net_mut(&mut self, net_ns_id: u64) -> Option<&mut Net> {
        if net_ns_id == 0 {
            return Some(&mut self.initial);
        }
        self.others.get_mut(&net_ns_id)
    }
}

static STATE: SharedRegistryLock<State> = SharedRegistryLock::new(State {
    initial: LINUX,
    others: BTreeMap::new(),
});

/// A bit for each [`NetKey`] that has had another value than its default anywhere, the
/// last one for the mask. Packets ask for some of them, which takes no lock while nobody
/// has changed them.
static UNUSUAL: AtomicU64 = AtomicU64::new(0);
const RATEMASK_BIT: u64 = 1 << 63;

/// The value of `key` in namespace `net_ns_id`.
pub fn get(net_ns_id: u64, key: NetKey) -> i64 {
    if UNUSUAL.load(Ordering::Relaxed) & (1 << key as u32) == 0 {
        return DEFAULTS[key as usize];
    }
    STATE.lock().net(net_ns_id).values[key as usize]
}

/// [`get`] for a key that is an int in Linux.
pub fn int(net_ns_id: u64, key: NetKey) -> i32 {
    i32::try_from(get(net_ns_id, key)).unwrap_or(i32::MAX)
}

/// Whether `key` is not 0.
pub fn is_on(net_ns_id: u64, key: NetKey) -> bool {
    get(net_ns_id, key) != 0
}

/// A key that is a time in seconds, in nanoseconds; less than none is none.
pub fn seconds_ns(net_ns_id: u64, key: NetKey) -> u64 {
    u64::try_from(get(net_ns_id, key)).unwrap_or(0) * 1_000_000_000
}

/// The smallest value of `key` in any namespace.
pub fn least(key: NetKey) -> i64 {
    if UNUSUAL.load(Ordering::Relaxed) & (1 << key as u32) == 0 {
        return DEFAULTS[key as usize];
    }
    let state = STATE.lock();
    let others = state.others.values().map(|net| net.values[key as usize]);
    others.fold(state.initial.values[key as usize], i64::min)
}

/// Set `key` in namespace `net_ns_id` to `v`, whatever its bounds are. Returns whether
/// the namespace is there.
pub fn set(net_ns_id: u64, key: NetKey, v: i64) -> bool {
    if v != DEFAULTS[key as usize] {
        UNUSUAL.fetch_or(1 << key as u32, Ordering::Relaxed);
    }
    let mut state = STATE.lock();
    let Some(net) = state.net_mut(net_ns_id) else {
        return false;
    };
    net.values[key as usize] = v;
    true
}

/// `icmpv6_mask_allow`: whether messages of the ICMPv6 type `kind` are limited.
pub fn is_rate_limited(net_ns_id: u64, kind: u8) -> bool {
    let mask = ratemask(net_ns_id);
    mask[usize::from(kind) / 64] & (1 << (kind % 64)) != 0
}

pub fn ratemask(net_ns_id: u64) -> RateMask {
    if UNUSUAL.load(Ordering::Relaxed) & RATEMASK_BIT == 0 {
        return DEFAULT_RATEMASK;
    }
    STATE.lock().net(net_ns_id).ratemask
}

/// Set the mask. Returns whether the namespace is there.
pub fn set_ratemask(net_ns_id: u64, mask: RateMask) -> bool {
    UNUSUAL.fetch_or(RATEMASK_BIT, Ordering::Relaxed);
    let mut state = STATE.lock();
    let Some(net) = state.net_mut(net_ns_id) else {
        return false;
    };
    net.ratemask = mask;
    true
}

/// Whether the namespace is there.
pub fn has_namespace(net_ns_id: u64) -> bool {
    net_ns_id == 0 || STATE.lock().others.contains_key(&net_ns_id)
}

/// `inet6_net_init`: whatever the host has set, a namespace starts with the defaults.
pub(super) fn init_namespace(net_ns_id: u64) {
    STATE.lock().others.insert(net_ns_id, LINUX);
}

pub(super) fn remove_namespace(net_ns_id: u64) {
    STATE.lock().others.remove(&net_ns_id);
}

/// `ip6_frags_secret_interval_unused`: the initial namespace's alone, and without effect
/// since the tables of fragments keep their secret.
pub static FRAG_SECRET_INTERVAL: AtomicI32 = AtomicI32::new(0);

// ── net.ipv6.route.flush ────────────────────────────────────────────────

/// Has the routes of a namespace looked over for those that ended.
pub type Flusher = fn(net_ns_id: u64);

static FLUSHER: AtomicUsize = AtomicUsize::new(0);

/// Have [`flush_routes`] go to the IPv6 stack.
pub fn install_flusher(flusher: Flusher) {
    FLUSHER.store(flusher as usize, Ordering::Release);
}

/// `ipv6_sysctl_rtcache_flush`.
pub fn flush_routes(net_ns_id: u64) {
    let flusher = FLUSHER.load(Ordering::Acquire);
    if flusher != 0 {
        // SAFETY: only `install_flusher` stores there, a `Flusher`, and it is not 0.
        let flusher = unsafe { core::mem::transmute::<usize, Flusher>(flusher) };
        flusher(net_ns_id);
    }
}

// ── The files ───────────────────────────────────────────────────────────

/// Which namespaces have a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Where {
    Everywhere,
    /// Those that belong to the initial user namespace: "Don't export sysctls to
    /// unprivileged users".
    HostUsers,
    /// The initial one alone.
    Initial,
}

/// A file below `/proc/sys/net/ipv6/`.
#[derive(Clone, Copy, Debug)]
pub struct File {
    pub path: &'static str,
    pub key: NetKey,
    /// How many of what is kept one of the file's is: `gc_min_interval` is in seconds.
    pub unit: i64,
    pub place: Where,
}

const fn file(path: &'static str, key: NetKey) -> File {
    File {
        path,
        key,
        unit: 1,
        place: Where::Everywhere,
    }
}

const fn route(path: &'static str, key: NetKey) -> File {
    File {
        path,
        key,
        unit: 1,
        place: Where::HostUsers,
    }
}

/// Every file that holds one number.
pub const FILES: &[File] = &[
    file("anycast_src_echo_reply", NetKey::AnycastSrcEchoReply),
    file("flowlabel_consistency", NetKey::FlowlabelConsistency),
    file("auto_flowlabels", NetKey::AutoFlowlabels),
    file("fwmark_reflect", NetKey::FwmarkReflect),
    file("idgen_retries", NetKey::IdgenRetries),
    file("idgen_delay", NetKey::IdgenDelay),
    file("flowlabel_state_ranges", NetKey::FlowlabelStateRanges),
    file("ip_nonlocal_bind", NetKey::IpNonlocalBind),
    file("flowlabel_reflect", NetKey::FlowlabelReflect),
    file("max_dst_opts_number", NetKey::MaxDstOptsNumber),
    file("max_hbh_opts_number", NetKey::MaxHbhOptsNumber),
    file("max_dst_opts_length", NetKey::MaxDstOptsLength),
    file("max_hbh_length", NetKey::MaxHbhLength),
    file("fib_multipath_hash_policy", NetKey::FibMultipathHashPolicy),
    file("fib_multipath_hash_fields", NetKey::FibMultipathHashFields),
    file("seg6_flowlabel", NetKey::Seg6Flowlabel),
    file("fib_notify_on_flag_change", NetKey::FibNotifyOnFlagChange),
    file("ioam6_id", NetKey::Ioam6Id),
    file("ioam6_id_wide", NetKey::Ioam6IdWide),
    file("route/max_size", NetKey::RouteMaxSize),
    route("route/gc_thresh", NetKey::RouteGcThresh),
    File {
        unit: 1000,
        ..route("route/gc_min_interval", NetKey::RouteGcMinInterval)
    },
    route("route/gc_timeout", NetKey::RouteGcTimeout),
    route("route/gc_interval", NetKey::RouteGcInterval),
    route("route/gc_elasticity", NetKey::RouteGcElasticity),
    route("route/mtu_expires", NetKey::RouteMtuExpires),
    route("route/min_adv_mss", NetKey::RouteMinAdvMss),
    route("route/gc_min_interval_ms", NetKey::RouteGcMinInterval),
    route(
        "route/skip_notify_on_dev_down",
        NetKey::RouteSkipNotifyOnDevDown,
    ),
    file("icmp/ratelimit", NetKey::IcmpRatelimit),
    file("icmp/echo_ignore_all", NetKey::IcmpEchoIgnoreAll),
    file(
        "icmp/echo_ignore_multicast",
        NetKey::IcmpEchoIgnoreMulticast,
    ),
    file("icmp/echo_ignore_anycast", NetKey::IcmpEchoIgnoreAnycast),
    file(
        "icmp/error_anycast_as_unicast",
        NetKey::IcmpErrorAnycastAsUnicast,
    ),
    file(
        "icmp/errors_extension_mask",
        NetKey::IcmpErrorsExtensionMask,
    ),
    file("ip6frag_high_thresh", NetKey::FragHighThresh),
    file("ip6frag_low_thresh", NetKey::FragLowThresh),
    file("ip6frag_time", NetKey::FragTime),
    File {
        place: Where::Initial,
        ..file("xfrm6_gc_thresh", NetKey::Xfrm6GcThresh)
    },
];

impl File {
    /// What the file shows.
    pub fn read(&self, net_ns_id: u64) -> i64 {
        get(net_ns_id, self.key) / self.unit
    }

    /// A write of `v`: whether the file takes it (EINVAL), and else whether the
    /// namespace is there.
    pub fn write(&self, net_ns_id: u64, v: i64) -> Option<bool> {
        let (mut least, mut most) = self.key.bounds();
        // `ip6_frags_ns_sysctl_register`: neither goes past the other.
        match self.key {
            NetKey::FragHighThresh => least = get(net_ns_id, NetKey::FragLowThresh),
            NetKey::FragLowThresh => most = get(net_ns_id, NetKey::FragHighThresh),
            _ => {}
        }
        let v = v.checked_mul(self.unit)?;
        (least..=most)
            .contains(&v)
            .then(|| set(net_ns_id, self.key, v))
    }
}

/// Every value of the initial namespace back at its default. Test-only.
pub fn __reset_for_test() {
    STATE.lock().initial = LINUX;
}
