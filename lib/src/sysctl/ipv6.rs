// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `net.ipv6.conf.{all,default,<dev>}.*` (Linux `ipv6_devconf`, `net/ipv6/addrconf.c`
//! of v7.4).
//!
//! The values live here because the IPv6 stack in `narf-net` reads them and
//! `narf-filesystem` publishes them. Each network namespace has its own `all` and
//! `default` (`addrconf_init_net`), and a device the values that the `default` of its
//! namespace had when it came (`ipv6_add_dev`). What a write does beside the value,
//! such as taking the addresses of a device away, is the stack's ([`install_writer`]).

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::sync::SharedRegistryLock;
use crate::tcb_map::TcbChunks;

/// A key. Its number is its place in `IFLA_INET6_CONF` (`DEVCONF_*`), or from
/// [`DEVCONF_MAX`] on where Linux shows it in the files alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Key {
    Forwarding = 0,
    HopLimit = 1,
    Mtu = 2,
    AcceptRa = 3,
    AcceptRedirects = 4,
    Autoconf = 5,
    DadTransmits = 6,
    /// Seconds, as the next two and the maximum interval.
    RtrSolicits = 7,
    RtrSolicitInterval = 8,
    RtrSolicitDelay = 9,
    UseTempaddr = 10,
    TempValidLft = 11,
    TempPreferedLft = 12,
    RegenMaxRetry = 13,
    MaxDesyncFactor = 14,
    MaxAddresses = 15,
    ForceMldVersion = 16,
    AcceptRaDefrtr = 17,
    AcceptRaPinfo = 18,
    AcceptRaRtrPref = 19,
    /// Seconds.
    RtrProbeInterval = 20,
    AcceptRaRtInfoMaxPlen = 21,
    /// The device answers for proxy neighbours.
    ProxyNdp = 22,
    OptimisticDad = 23,
    /// Which source routes the device follows: below 0 none of those that mobile nodes use.
    AcceptSourceRoute = 24,
    /// How many programs route multicast packets, which nobody writes.
    McForwarding = 25,
    DisableIpv6 = 26,
    AcceptDad = 27,
    ForceTllao = 28,
    NdiscNotify = 29,
    /// Milliseconds, as the next.
    Mldv1UnsolicitedReportInterval = 30,
    Mldv2UnsolicitedReportInterval = 31,
    SuppressFragNdisc = 32,
    AcceptRaFromLocal = 33,
    UseOptimistic = 34,
    AcceptRaMtu = 35,
    UseOifAddrsOnly = 37,
    AcceptRaMinHopLimit = 38,
    IgnoreRoutesWithLinkdown = 39,
    DropUnicastInL2Multicast = 40,
    DropUnsolicitedNa = 41,
    KeepAddrOnDown = 42,
    RtrSolicitMaxInterval = 43,
    /// The device takes packets by segment routing, if all do.
    Seg6Enabled = 44,
    Seg6RequireHmac = 45,
    EnhancedDad = 46,
    AddrGenMode = 47,
    DisablePolicy = 48,
    AcceptRaRtInfoMinPlen = 49,
    NdiscTclass = 50,
    /// The device takes the source routes of low-power networks, if all do.
    RplSegEnabled = 51,
    RaDefrtrMetric = 52,
    /// The device takes in-situ telemetry, and what it is called there.
    Ioam6Enabled = 53,
    Ioam6Id = 54,
    /// [`Key::is_unsigned`].
    Ioam6IdWide = 55,
    NdiscEvictNocarrier = 56,
    AcceptUntrackedNa = 57,
    AcceptRaMinLft = 58,
    ForceForwarding = 59,
    RaHonorPioLife = 60,
    RaHonorPioPflag = 61,
    RegenMinAdvance = 62,
}

/// `DEVCONF_MAX`: how many values `IFLA_INET6_CONF` has.
pub const DEVCONF_MAX: usize = 60;
const SLOTS: usize = 63;

/// `IN6_ADDR_GEN_MODE_*`: how the link-local address of a device, and the
/// identifier of its other automatic ones, is made.
pub const GEN_MODE_EUI64: i32 = 0;
pub const GEN_MODE_NONE: i32 = 1;
pub const GEN_MODE_STABLE_PRIVACY: i32 = 2;
pub const GEN_MODE_RANDOM: i32 = 3;

const ANY: (i32, i32) = (i32::MIN, i32::MAX);
/// `proc_dointvec_jiffies`: seconds that an int has room for in jiffies (HZ 1000).
const SECONDS: (i32, i32) = (-(i32::MAX / 1000), i32::MAX / 1000);
const BOOL: (i32, i32) = (0, 1);

/// Every key in the order of `addrconf_sysctl`: its file, what it starts at
/// (`ipv6_devconf_dflt`) and the values that a write may set.
const TABLE: &[(Key, &str, i32, (i32, i32))] = &[
    (Key::Forwarding, "forwarding", 0, ANY),
    (Key::HopLimit, "hop_limit", 64, (1, 255)),
    // At most the MTU of the device, which the stack checks.
    (Key::Mtu, "mtu", 1280, (1280, i32::MAX)),
    (Key::AcceptRa, "accept_ra", 1, ANY),
    (Key::AcceptRedirects, "accept_redirects", 1, ANY),
    (Key::Autoconf, "autoconf", 1, ANY),
    (Key::DadTransmits, "dad_transmits", 1, ANY),
    (Key::RtrSolicits, "router_solicitations", -1, (-1, i32::MAX)),
    (
        Key::RtrSolicitInterval,
        "router_solicitation_interval",
        4,
        SECONDS,
    ),
    (
        Key::RtrSolicitMaxInterval,
        "router_solicitation_max_interval",
        3600,
        SECONDS,
    ),
    (
        Key::RtrSolicitDelay,
        "router_solicitation_delay",
        1,
        SECONDS,
    ),
    (Key::ForceMldVersion, "force_mld_version", 0, ANY),
    (
        Key::Mldv1UnsolicitedReportInterval,
        "mldv1_unsolicited_report_interval",
        10_000,
        ANY,
    ),
    (
        Key::Mldv2UnsolicitedReportInterval,
        "mldv2_unsolicited_report_interval",
        1000,
        ANY,
    ),
    (Key::UseTempaddr, "use_tempaddr", 0, ANY),
    (Key::TempValidLft, "temp_valid_lft", 7 * 86_400, ANY),
    (Key::TempPreferedLft, "temp_prefered_lft", 86_400, ANY),
    (Key::RegenMinAdvance, "regen_min_advance", 2, ANY),
    (Key::RegenMaxRetry, "regen_max_retry", 3, ANY),
    (Key::MaxDesyncFactor, "max_desync_factor", 600, ANY),
    (Key::MaxAddresses, "max_addresses", 16, ANY),
    (Key::AcceptRaDefrtr, "accept_ra_defrtr", 1, ANY),
    // Up to `u32::MAX`, see [`Key::is_unsigned`].
    (Key::RaDefrtrMetric, "ra_defrtr_metric", 1024, (1, -1)),
    (Key::AcceptRaMinHopLimit, "accept_ra_min_hop_limit", 1, ANY),
    (Key::AcceptRaMinLft, "accept_ra_min_lft", 0, ANY),
    (Key::AcceptRaPinfo, "accept_ra_pinfo", 1, ANY),
    (Key::RaHonorPioLife, "ra_honor_pio_life", 0, BOOL),
    (Key::RaHonorPioPflag, "ra_honor_pio_pflag", 0, BOOL),
    (Key::AcceptRaRtrPref, "accept_ra_rtr_pref", 1, ANY),
    (Key::RtrProbeInterval, "router_probe_interval", 60, SECONDS),
    (
        Key::AcceptRaRtInfoMinPlen,
        "accept_ra_rt_info_min_plen",
        0,
        ANY,
    ),
    (
        Key::AcceptRaRtInfoMaxPlen,
        "accept_ra_rt_info_max_plen",
        0,
        ANY,
    ),
    (Key::ProxyNdp, "proxy_ndp", 0, ANY),
    (Key::AcceptSourceRoute, "accept_source_route", 0, ANY),
    (Key::OptimisticDad, "optimistic_dad", 0, ANY),
    (Key::UseOptimistic, "use_optimistic", 0, ANY),
    (Key::McForwarding, "mc_forwarding", 0, ANY),
    (Key::DisableIpv6, "disable_ipv6", 0, ANY),
    // 0 for all, and -1 for a device that asks no neighbours.
    (Key::AcceptDad, "accept_dad", 1, ANY),
    (Key::ForceTllao, "force_tllao", 0, ANY),
    (Key::NdiscNotify, "ndisc_notify", 0, ANY),
    (Key::SuppressFragNdisc, "suppress_frag_ndisc", 1, ANY),
    (Key::AcceptRaFromLocal, "accept_ra_from_local", 0, ANY),
    (Key::AcceptRaMtu, "accept_ra_mtu", 1, ANY),
    (Key::UseOifAddrsOnly, "use_oif_addrs_only", 0, ANY),
    (
        Key::IgnoreRoutesWithLinkdown,
        "ignore_routes_with_linkdown",
        0,
        ANY,
    ),
    (
        Key::DropUnicastInL2Multicast,
        "drop_unicast_in_l2_multicast",
        0,
        ANY,
    ),
    (Key::DropUnsolicitedNa, "drop_unsolicited_na", 0, ANY),
    (Key::KeepAddrOnDown, "keep_addr_on_down", 0, ANY),
    (Key::Seg6Enabled, "seg6_enabled", 0, ANY),
    (Key::Seg6RequireHmac, "seg6_require_hmac", 0, ANY),
    (Key::EnhancedDad, "enhanced_dad", 1, ANY),
    (Key::AddrGenMode, "addr_gen_mode", GEN_MODE_EUI64, (0, 3)),
    (Key::DisablePolicy, "disable_policy", 0, ANY),
    (Key::NdiscTclass, "ndisc_tclass", 0, (0, 255)),
    (Key::RplSegEnabled, "rpl_seg_enabled", 0, BOOL),
    (Key::Ioam6Enabled, "ioam6_enabled", 0, BOOL),
    // `IOAM6_DEFAULT_IF_ID`, `IOAM6_DEFAULT_IF_ID_WIDE`: every bit is set.
    (Key::Ioam6Id, "ioam6_id", 0xffff, (0, 0xffff)),
    (Key::Ioam6IdWide, "ioam6_id_wide", -1, (0, -1)),
    (Key::NdiscEvictNocarrier, "ndisc_evict_nocarrier", 1, BOOL),
    (Key::AcceptUntrackedNa, "accept_untracked_na", 0, (0, 2)),
    (Key::ForceForwarding, "force_forwarding", 0, BOOL),
];

impl Key {
    /// Every key, in procfs order.
    pub fn all() -> impl Iterator<Item = Key> {
        TABLE.iter().map(|(key, ..)| *key)
    }

    /// The file name under `conf/<dev>/`.
    pub fn name(self) -> &'static str {
        self.row().1
    }

    /// Whether its files are there to be read alone.
    pub fn is_read_only(self) -> bool {
        self == Self::McForwarding
    }

    /// Whether its values, and its bounds, are the bits of a `u32` (`proc_douintvec`).
    pub fn is_unsigned(self) -> bool {
        matches!(self, Self::Ioam6IdWide | Self::RaDefrtrMetric)
    }

    /// Whether a write may set `v` (the key's `proc_handler` and its bounds).
    pub fn takes(self, v: i32) -> bool {
        let (least, most) = self.row().3;
        if self.is_unsigned() {
            return (least as u32..=most as u32).contains(&(v as u32));
        }
        (least..=most).contains(&v)
    }

    fn row(self) -> &'static (Key, &'static str, i32, (i32, i32)) {
        TABLE
            .iter()
            .find(|(key, ..)| *key == self)
            .unwrap_or(&TABLE[0])
    }
}

/// `struct ipv6_devconf`.
#[derive(Clone, Copy, Debug)]
struct Conf {
    values: [i32; SLOTS],
    /// `stable_secret`: what the stable identifiers of RFC 7217 are made with.
    secret: Option<[u8; 16]>,
}

/// `ipv6_devconf_dflt`.
const LINUX_DEFAULT: Conf = {
    let mut values = [0; SLOTS];
    let mut at = 0;
    while at < TABLE.len() {
        values[TABLE[at].0 as usize] = TABLE[at].2;
        at += 1;
    }
    Conf {
        values,
        secret: None,
    }
};

/// `ipv6_devconf`.
const LINUX_ALL: Conf = {
    let mut conf = LINUX_DEFAULT;
    conf.values[Key::AcceptDad as usize] = 0;
    conf
};

/// What the settings of a namespace and of its `lo` take, for its maker to be charged.
pub const NAMESPACE_MEMORY: usize = size_of::<NetConf>()
    + size_of::<DevConf>()
    + super::neigh::NAMESPACE_MEMORY
    + super::ipv6_net::NAMESPACE_MEMORY;
/// The same for a device.
pub const DEVICE_MEMORY: usize = size_of::<DevConf>() + super::neigh::DEVICE_MEMORY;

/// `net->ipv6.devconf_all`, `net->ipv6.devconf_dflt`.
#[derive(Clone, Copy, Debug)]
struct NetConf {
    all: Conf,
    default: Conf,
}

const LINUX: NetConf = NetConf {
    all: LINUX_ALL,
    default: LINUX_DEFAULT,
};

/// `inet6_dev->cnf`.
#[derive(Clone, Copy, Debug)]
struct DevConf {
    net_ns_id: u64,
    conf: Conf,
}

struct State {
    /// Those of a namespace that is not here are [`LINUX`].
    nets: BTreeMap<u64, NetConf>,
    /// By the kernel's own name of the device ([`key_of`]).
    devices: BTreeMap<String, DevConf>,
}

impl State {
    fn net(&self, net_ns_id: u64) -> &NetConf {
        self.nets.get(&net_ns_id).unwrap_or(&LINUX)
    }

    fn net_mut(&mut self, net_ns_id: u64) -> &mut NetConf {
        self.nets.entry(net_ns_id).or_insert(LINUX)
    }

    fn device(&self, net_ns_id: u64, iface: &str, key: Key) -> i32 {
        match self.devices.get(&*key_of(net_ns_id, iface)) {
            Some(dev) => dev.conf.values[key as usize],
            None => seeded(self.net(net_ns_id), iface).values[key as usize],
        }
    }

    fn device_mut(&mut self, net_ns_id: u64, iface: &str) -> &mut DevConf {
        let conf = seeded(self.net(net_ns_id), iface);
        self.devices
            .entry(key_of(net_ns_id, iface).into_owned())
            .or_insert(DevConf { net_ns_id, conf })
    }
}

/// A bit for each [`Key`] that has had another value than its default anywhere. Packets
/// ask for some of them, which takes no lock while nobody has changed them.
static UNUSUAL: AtomicU64 = AtomicU64::new(0);

/// `v` is about to be a value of `key`.
fn note(key: Key, v: i32) {
    if v != LINUX_DEFAULT.values[key as usize] {
        UNUSUAL.fetch_or(1 << key as u32, Ordering::Relaxed);
    }
}

/// The value of `key` for every device but `lo`, if it has never been another.
fn usual(iface: &str, key: Key) -> Option<i32> {
    let unusual = UNUSUAL.load(Ordering::Relaxed) & (1 << key as u32) != 0;
    // `lo` starts with others ([`seeded`]).
    (!unusual && iface != "lo").then_some(LINUX_DEFAULT.values[key as usize])
}

/// Whoever registers a device or makes a namespace, its values are read in every
/// protection domain: what is allocated under this lock is shared.
static STATE: SharedRegistryLock<State> = SharedRegistryLock::new(State {
    nets: BTreeMap::new(),
    devices: BTreeMap::new(),
});

/// Every namespace has a device `lo`; those of the others go by another key here.
pub(super) fn key_of(net_ns_id: u64, iface: &str) -> Cow<'_, str> {
    if net_ns_id != 0 && iface == "lo" {
        alloc::format!("lo::{net_ns_id}").into()
    } else {
        iface.into()
    }
}

/// `ipv6_add_dev`: what a device of the namespace starts with.
fn seeded(net: &NetConf, iface: &str) -> Conf {
    let mut conf = net.default;
    // Until [`init_device_conf`] says that of the device.
    conf.values[Key::Mtu as usize] = i32::MAX;
    if iface == "lo" {
        conf.values[Key::Mtu as usize] = 65_536;
        conf.values[Key::AcceptDad as usize] = -1;
        conf.values[Key::UseTempaddr as usize] = -1;
    }
    if conf.secret.is_some() {
        conf.values[Key::AddrGenMode as usize] = GEN_MODE_STABLE_PRIVACY;
    }
    conf
}

/// `conf.all.<key>` of namespace `net_ns_id`.
pub fn all(net_ns_id: u64, key: Key) -> i32 {
    STATE.lock().net(net_ns_id).all.values[key as usize]
}

/// `conf.default.<key>` of namespace `net_ns_id`, which seeds its new devices.
pub fn default_value(net_ns_id: u64, key: Key) -> i32 {
    STATE.lock().net(net_ns_id).default.values[key as usize]
}

/// Set `conf.default.<key>` and nothing else.
pub fn set_default(net_ns_id: u64, key: Key, v: i32) {
    note(key, v);
    STATE.lock().net_mut(net_ns_id).default.values[key as usize] = v;
}

/// Set `conf.all.<key>`, and the values of `conf.default` and of every device of the
/// namespace with it where Linux does that. `force_forwarding` is no setting for new
/// devices, and ends on every device when `forwarding` does. Returns the devices, by the kernel's own
/// names, whose value was off and is on now, or the other way round.
pub fn set_all(net_ns_id: u64, key: Key, v: i32) -> Vec<String> {
    note(key, v);
    let mut state = STATE.lock();
    let net = state.net_mut(net_ns_id);
    net.all.values[key as usize] = v;
    // Collected under the lock, and there may be any number of devices.
    let mut changed = TcbChunks::new();
    // `addrconf_fixup_forwarding`, `addrconf_disable_ipv6`, `addrconf_fixup_linkdown`,
    // `addrconf_sysctl_addr_gen_mode`, `addrconf_sysctl_force_forwarding`.
    if !matches!(
        key,
        Key::DisableIpv6
            | Key::Forwarding
            | Key::IgnoreRoutesWithLinkdown
            | Key::AddrGenMode
            | Key::ForceForwarding
    ) {
        return Vec::new();
    }
    if key != Key::ForceForwarding {
        net.default.values[key as usize] = v;
    }
    for (name, dev) in &mut state.devices {
        if dev.net_ns_id != net_ns_id {
            continue;
        }
        // `addrconf_forward_change`.
        if key == Key::Forwarding && v == 0 {
            dev.conf.values[Key::ForceForwarding as usize] = 0;
        }
        let old = core::mem::replace(&mut dev.conf.values[key as usize], v);
        let differs = if key == Key::AddrGenMode {
            old != v
        } else {
            (old != 0) != (v != 0)
        };
        if differs {
            let iface = if name.starts_with("lo::") {
                "lo"
            } else {
                name.as_str()
            };
            changed.push(String::from(iface));
        }
    }
    drop(state);
    changed.into_iter().collect()
}

/// `<dev>`'s value of `key`, `conf.default`'s for an unseeded device. `lo` is that of
/// the initial namespace.
pub fn device(iface: &str, key: Key) -> i32 {
    device_in(0, iface, key)
}

/// [`device`] for a device of namespace `net_ns_id`.
pub fn device_in(net_ns_id: u64, iface: &str, key: Key) -> i32 {
    if let Some(v) = usual(iface, key) {
        return v;
    }
    STATE.lock().device(net_ns_id, iface, key)
}

/// Every value of the device by its `DEVCONF_*` number (`ipv6_store_devconf`): the
/// times of router solicitation and of the probes of routers in milliseconds.
pub fn devconf(net_ns_id: u64, iface: &str) -> [i32; DEVCONF_MAX] {
    let state = STATE.lock();
    let conf = match state.devices.get(&*key_of(net_ns_id, iface)) {
        Some(dev) => dev.conf,
        None => seeded(state.net(net_ns_id), iface),
    };
    drop(state);
    let mut out = [0; DEVCONF_MAX];
    out.copy_from_slice(&conf.values[..DEVCONF_MAX]);
    for key in [
        Key::RtrSolicitInterval,
        Key::RtrSolicitMaxInterval,
        Key::RtrSolicitDelay,
        Key::RtrProbeInterval,
    ] {
        out[key as usize] = out[key as usize].saturating_mul(1000);
    }
    out
}

/// Set `<dev>`'s `key` and nothing else.
pub fn set_device(iface: &str, key: Key, v: i32) {
    set_device_in(0, iface, key, v);
}

/// [`set_device`] for a device of namespace `net_ns_id`. Returns the value it had.
pub fn set_device_in(net_ns_id: u64, iface: &str, key: Key, v: i32) -> i32 {
    note(key, v);
    let mut state = STATE.lock();
    let values = &mut state.device_mut(net_ns_id, iface).conf.values;
    core::mem::replace(&mut values[key as usize], v)
}

/// Seed `iface` of namespace `net_ns_id` from its `conf.default`, and its `mtu` from
/// the device's (`ipv6_add_dev`: `ndev->cnf.mtu6 = dev->mtu`).
pub fn init_device_conf(net_ns_id: u64, iface: &str, mtu: u32) {
    let mtu = i32::try_from(mtu).unwrap_or(i32::MAX);
    note(Key::Mtu, mtu);
    super::neigh6::ND.device_came(net_ns_id, iface);
    let mut state = STATE.lock();
    if state.devices.contains_key(&*key_of(net_ns_id, iface)) {
        return;
    }
    state.device_mut(net_ns_id, iface).conf.values[Key::Mtu as usize] = mtu;
}

/// `grab_header`: whether the device `iface` is one of namespace `net_ns_id` now. A file
/// that is open may be that of one that is gone or has moved.
pub fn has_device(net_ns_id: u64, iface: &str) -> bool {
    let state = STATE.lock();
    let dev = state.devices.get(&*key_of(net_ns_id, iface));
    dev.is_some_and(|dev| dev.net_ns_id == net_ns_id)
}

/// Drop `iface`'s values when it goes away.
pub fn forget_device_conf(iface: &str) {
    super::neigh6::ND.device_went(iface);
    STATE.lock().devices.remove(iface);
}

/// `addrconf_init_net`: the namespace `net_ns_id`, made by a task of namespace
/// `creator`, starts with what `net.core.devconf_inherit_init_net` says, and with a
/// device `lo`.
pub fn init_namespace(net_ns_id: u64, creator: u64) {
    super::ipv6_net::init_namespace(net_ns_id);
    super::neigh6::ND.namespace_came(net_ns_id);
    let from = match super::core::DEVCONF_INHERIT_INIT_NET.load(Ordering::Relaxed) {
        1 => Some(0),
        3 => Some(creator),
        _ => None,
    };
    let mut state = STATE.lock();
    let mut conf = from.map_or(LINUX, |from| *state.net(from));
    // "Do not inherit" the secrets.
    conf.all.secret = None;
    conf.default.secret = None;
    // The defaults of the module, whoever is inherited from.
    for key in [Key::Autoconf, Key::DisableIpv6] {
        conf.default.values[key as usize] = LINUX_DEFAULT.values[key as usize];
    }
    state.nets.insert(net_ns_id, conf);
    state.device_mut(net_ns_id, "lo");
}

/// Namespace `net_ns_id` ended.
pub fn remove_namespace(net_ns_id: u64) {
    super::ipv6_net::remove_namespace(net_ns_id);
    super::neigh6::ND.namespace_went(net_ns_id);
    let mut state = STATE.lock();
    state.nets.remove(&net_ns_id);
    state.devices.remove(&*key_of(net_ns_id, "lo"));
}

// ── stable_secret ───────────────────────────────────────────────────────

/// `conf.default.stable_secret` or, with `iface`, the device's.
pub fn secret(net_ns_id: u64, iface: Option<&str>) -> Option<[u8; 16]> {
    let state = STATE.lock();
    match iface {
        Some(iface) => state.devices.get(&*key_of(net_ns_id, iface))?.conf.secret,
        None => state.net(net_ns_id).default.secret,
    }
}

/// `addrconf_sysctl_stable_secret`: with a secret, a device makes its identifiers
/// with it ([`GEN_MODE_STABLE_PRIVACY`]), and so do all of the namespace with one for
/// `conf.default`. Returns whether the namespace, or the device in it, is there.
pub fn set_secret(net_ns_id: u64, iface: Option<&str>, secret: [u8; 16]) -> bool {
    note(Key::AddrGenMode, GEN_MODE_STABLE_PRIVACY);
    let mut state = STATE.lock();
    let Some(iface) = iface else {
        if net_ns_id != 0 && !state.nets.contains_key(&net_ns_id) {
            return false;
        }
        state.net_mut(net_ns_id).default.secret = Some(secret);
        let devices = state.devices.values_mut();
        for dev in devices.filter(|dev| dev.net_ns_id == net_ns_id) {
            dev.conf.values[Key::AddrGenMode as usize] = GEN_MODE_STABLE_PRIVACY;
        }
        return true;
    };
    let dev = state.devices.get_mut(&*key_of(net_ns_id, iface));
    let Some(dev) = dev.filter(|dev| dev.net_ns_id == net_ns_id) else {
        return false;
    };
    dev.conf.secret = Some(secret);
    dev.conf.values[Key::AddrGenMode as usize] = GEN_MODE_STABLE_PRIVACY;
    true
}

/// `ipv6_gen_mode_random_init`: give the device `secret` unless it has one.
pub fn init_random_secret(net_ns_id: u64, iface: &str, secret: [u8; 16]) {
    let mut state = STATE.lock();
    let conf = &mut state.device_mut(net_ns_id, iface).conf;
    conf.secret = conf.secret.or(Some(secret));
}

// ── Writes to the files ─────────────────────────────────────────────────

/// Whose values a file under `net/ipv6/conf/` shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target<'a> {
    All,
    Default,
    Device(&'a str),
}

/// Sets a value and does what goes with it. An error is an errno.
pub type Writer = fn(net_ns_id: u64, target: Target<'_>, key: Key, v: i32) -> Result<(), i32>;

static WRITER: AtomicUsize = AtomicUsize::new(0);

/// Have [`write`] go through the IPv6 stack.
pub fn install_writer(writer: Writer) {
    WRITER.store(writer as usize, Ordering::Release);
}

/// A write of `v`, which is within [`Key::bounds`], to a file. ENOENT once the
/// namespace is gone.
pub fn write(net_ns_id: u64, target: Target<'_>, key: Key, v: i32) -> Result<(), i32> {
    if net_ns_id != 0 && !STATE.lock().nets.contains_key(&net_ns_id) {
        return Err(crate::errno::ENOENT as i32);
    }
    let writer = WRITER.load(Ordering::Acquire);
    if writer == 0 {
        store(net_ns_id, target, key, v);
        return Ok(());
    }
    // SAFETY: only `install_writer` stores there, a `Writer`, and it is not 0.
    let writer = unsafe { core::mem::transmute::<usize, Writer>(writer) };
    writer(net_ns_id, target, key, v)
}

/// Set a value of `target`, and those that go with it for all.
pub fn store(net_ns_id: u64, target: Target<'_>, key: Key, v: i32) {
    match target {
        Target::All => {
            set_all(net_ns_id, key, v);
        }
        Target::Default => set_default(net_ns_id, key, v),
        Target::Device(iface) => {
            set_device_in(net_ns_id, iface, key, v);
        }
    }
}

// ── What the stack asks ─────────────────────────────────────────────────

/// The larger of `conf.all`'s and the device's value, for a key that is on where
/// either is.
pub fn either(net_ns_id: u64, iface: &str, key: Key) -> i32 {
    let state = STATE.lock();
    let all = state.net(net_ns_id).all.values[key as usize];
    all.max(state.device(net_ns_id, iface, key))
}

/// Whether `key` is set for all or for the device.
pub fn is_on(net_ns_id: u64, iface: &str, key: Key) -> bool {
    let state = STATE.lock();
    let all = state.net(net_ns_id).all.values[key as usize];
    all != 0 || state.device(net_ns_id, iface, key) != 0
}

/// `in6_dev->cnf.hop_limit`: what packets out of `iface` start with.
pub fn hop_limit(net_ns_id: u64, iface: &str) -> u8 {
    // A write is within 1 to 255.
    u8::try_from(device_in(net_ns_id, iface, Key::HopLimit)).unwrap_or(64)
}

/// `in6_dev->cnf.forwarding`: `iface` acts as a router towards its link.
pub fn device_forwarding(iface: &str) -> bool {
    device(iface, Key::Forwarding) != 0
}

/// `ip6_forward`: packets that come in on `iface` are forwarded, because the
/// namespace forwards or the device does so whatever the namespace does.
pub fn forwards(net_ns_id: u64, iface: &str) -> bool {
    let state = STATE.lock();
    state.net(net_ns_id).all.values[Key::Forwarding as usize] != 0
        || state.device(net_ns_id, iface, Key::ForceForwarding) != 0
}

/// `ipv6_accept_ra`: whether `iface` listens to routers. One that is a router itself
/// does with `accept_ra` 2 alone.
pub fn accept_ra(iface: &str) -> bool {
    let state = STATE.lock();
    match state.device(0, iface, Key::AcceptRa) {
        0 => false,
        2 => true,
        _ => state.device(0, iface, Key::Forwarding) == 0,
    }
}

/// Whether the addresses of `iface` without an end stay when it is set down:
/// `keep_addr_on_down` for all or, where that is 0, of the device is above 0,
/// and IPv6 is not disabled for it (`addrconf_ifdown`).
pub fn keep_addr_on_down(net_ns_id: u64, iface: &str) -> bool {
    let keep = match all(net_ns_id, Key::KeepAddrOnDown) {
        0 => device_in(net_ns_id, iface, Key::KeepAddrOnDown),
        keep => keep,
    };
    keep > 0 && device_in(net_ns_id, iface, Key::DisableIpv6) == 0
}

/// `ip6_ignore_linkdown`: whether IPv6 routes out of `iface` go unused while it
/// has no carrier.
pub fn ignores_routes_with_linkdown(iface: &str) -> bool {
    device(iface, Key::IgnoreRoutesWithLinkdown) != 0
}

/// `net.ipv6.conf.{all,<dev>}.disable_policy`: whether an address that `iface` gets now is
/// one that packets come to without a look at the IPsec policies.
pub fn disables_policy(net_ns_id: u64, iface: &str) -> bool {
    // Neither has ever been on.
    if usual("", Key::DisablePolicy).is_some() {
        return false;
    }
    is_on(net_ns_id, iface, Key::DisablePolicy)
}

/// `in6_dev->cnf.use_tempaddr`: above 0, SLAAC adds RFC 8981 temporary
/// addresses.
pub fn use_tempaddr(iface: &str) -> i32 {
    device(iface, Key::UseTempaddr)
}

/// `in6_dev->cnf.accept_redirects`: whether a router's Redirect changes
/// the first hop of a destination (RFC 4861 §8.3).
pub fn accept_redirects(iface: &str) -> bool {
    device(iface, Key::AcceptRedirects) != 0
}

/// `in6_dev->cnf.max_addresses`: with this many addresses, `iface` takes
/// no more from router advertisements; 0 sets no limit.
pub fn max_addresses(iface: &str) -> i32 {
    device(iface, Key::MaxAddresses)
}

/// Turn RFC 8981 addresses off for `iface`: no random identifier was
/// free (`ipv6_create_tempaddr` past `regen_max_retry`).
pub fn give_up_tempaddr(iface: &str) {
    set_device(iface, Key::UseTempaddr, -1);
}

/// What the kernel's own tests run with: they count the frames, addresses and routes
/// of their devices, which therefore take no link-local address by themselves, in
/// namespaces made later neither, unless a test sets `addr_gen_mode`, and ask at once
/// whether another node has an address.
pub fn configure_for_tests() {
    super::core::DEVCONF_INHERIT_INIT_NET.store(1, Ordering::Relaxed);
    set_default(0, Key::AddrGenMode, GEN_MODE_NONE);
    set_default(0, Key::RtrSolicitDelay, 0);
}

/// Every value of the initial namespace and of the devices back where the tests
/// start. Test-only.
pub fn __reset_for_test() {
    let mut state = STATE.lock();
    state.nets.remove(&0);
    state.devices.clear();
    drop(state);
    configure_for_tests();
}
