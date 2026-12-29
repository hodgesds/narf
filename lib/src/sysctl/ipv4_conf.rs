// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The settings that IPv4 has for each device (`struct ipv4_devconf`, net/ipv4/devinet.c of
//! v7.4), by their numbers, as `IFLA_INET_CONF` has them. All have a file under
//! `net.ipv4.conf`. `bootp_relay` and `tag` have no effect, as on Linux: nothing asks for them.
//! Each network namespace has its `conf.all`, its `conf.default` and its `lo`.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use super::ipv4;
use crate::sync::SharedRegistryLock;

/// `IPV4_DEVCONF_MAX`: how many settings a device has.
pub const MAX: usize = 33;

/// The settings, with their numbers (`IPV4_DEVCONF_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Key {
    Forwarding = 1,
    McForwarding = 2,
    ProxyArp = 3,
    AcceptRedirects = 4,
    SecureRedirects = 5,
    SendRedirects = 6,
    SharedMedia = 7,
    RpFilter = 8,
    AcceptSourceRoute = 9,
    BootpRelay = 10,
    LogMartians = 11,
    Tag = 12,
    ArpFilter = 13,
    MediumId = 14,
    NoXfrm = 15,
    NoPolicy = 16,
    ForceIgmpVersion = 17,
    ArpAnnounce = 18,
    ArpIgnore = 19,
    PromoteSecondaries = 20,
    ArpAccept = 21,
    ArpNotify = 22,
    AcceptLocal = 23,
    SrcValidMark = 24,
    ProxyArpPvlan = 25,
    RouteLocalnet = 26,
    /// Milliseconds, as the next.
    Igmpv2UnsolicitedReportInterval = 27,
    Igmpv3UnsolicitedReportInterval = 28,
    IgnoreLinkdown = 29,
    DropUnicastInL2Multicast = 30,
    DropGratuitousArp = 31,
    BcForwarding = 32,
    ArpEvictNocarrier = 33,
}

/// `ipv4_devconf`, or with `default` `ipv4_devconf_dflt`.
const fn compiled(default: bool) -> [u32; MAX] {
    let mut values = [0; MAX];
    // ACCEPT_REDIRECTS, SECURE_REDIRECTS, SEND_REDIRECTS, SHARED_MEDIA and
    // ARP_EVICT_NOCARRIER.
    values[3] = 1;
    values[4] = 1;
    values[5] = 1;
    values[6] = 1;
    values[32] = 1;
    // IGMPV2_ and IGMPV3_UNSOLICITED_REPORT_INTERVAL, in milliseconds.
    values[26] = 10_000;
    values[27] = 1000;
    if default {
        // ACCEPT_SOURCE_ROUTE.
        values[8] = 1;
    }
    values
}

const fn cells(values: [u32; MAX]) -> [AtomicU32; MAX] {
    let mut cells = [const { AtomicU32::new(0) }; MAX];
    let mut at = 0;
    while at < MAX {
        cells[at] = AtomicU32::new(values[at]);
        at += 1;
    }
    cells
}

/// `conf.all` and `conf.default` of the initial namespace, but for what [`ipv4`] has.
static ALL: [AtomicU32; MAX] = cells(compiled(false));
static DEFAULT: [AtomicU32; MAX] = cells(compiled(true));

/// `conf.all` of the setting at `at`, one less than its number.
fn all_cell(at: usize) -> &'static AtomicU32 {
    match at + 1 {
        1 => &ipv4::IP_FORWARD,
        6 => &ipv4::SEND_REDIRECTS_ALL,
        8 => &ipv4::RP_FILTER_ALL,
        11 => &ipv4::LOG_MARTIANS_ALL,
        23 => &ipv4::ACCEPT_LOCAL_ALL,
        24 => &ipv4::SRC_VALID_MARK_ALL,
        26 => &ipv4::ROUTE_LOCALNET_ALL,
        29 => &ipv4::IGNORE_LINKDOWN_ALL,
        _ => &ALL[at],
    }
}

/// The same of `conf.default`.
fn default_cell(at: usize) -> &'static AtomicU32 {
    match at + 1 {
        1 => &ipv4::IP_FORWARD_DEFAULT,
        6 => &ipv4::SEND_REDIRECTS_DEFAULT,
        8 => &ipv4::RP_FILTER_DEFAULT,
        11 => &ipv4::LOG_MARTIANS_DEFAULT,
        23 => &ipv4::ACCEPT_LOCAL_DEFAULT,
        24 => &ipv4::SRC_VALID_MARK_DEFAULT,
        26 => &ipv4::ROUTE_LOCALNET_DEFAULT,
        29 => &ipv4::IGNORE_LINKDOWN_DEFAULT,
        _ => &DEFAULT[at],
    }
}

/// Every setting in the order of the numbers.
const KEYS: [Key; MAX] = [
    Key::Forwarding,
    Key::McForwarding,
    Key::ProxyArp,
    Key::AcceptRedirects,
    Key::SecureRedirects,
    Key::SendRedirects,
    Key::SharedMedia,
    Key::RpFilter,
    Key::AcceptSourceRoute,
    Key::BootpRelay,
    Key::LogMartians,
    Key::Tag,
    Key::ArpFilter,
    Key::MediumId,
    Key::NoXfrm,
    Key::NoPolicy,
    Key::ForceIgmpVersion,
    Key::ArpAnnounce,
    Key::ArpIgnore,
    Key::PromoteSecondaries,
    Key::ArpAccept,
    Key::ArpNotify,
    Key::AcceptLocal,
    Key::SrcValidMark,
    Key::ProxyArpPvlan,
    Key::RouteLocalnet,
    Key::Igmpv2UnsolicitedReportInterval,
    Key::Igmpv3UnsolicitedReportInterval,
    Key::IgnoreLinkdown,
    Key::DropUnicastInL2Multicast,
    Key::DropGratuitousArp,
    Key::BcForwarding,
    Key::ArpEvictNocarrier,
];

const _: () = {
    let mut at = 0;
    while at < MAX {
        assert!(KEYS[at] as usize == at + 1);
        at += 1;
    }
};

/// What a link request may set a setting to (`inet_devconf_policy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settable {
    /// Any 32 bits.
    Any,
    /// As a number with a sign.
    Within(i64, i64),
    Nothing,
}

impl Key {
    fn at(self) -> usize {
        self as usize - 1
    }

    /// The setting with this number.
    pub fn of_number(number: usize) -> Option<Self> {
        KEYS.get(number.checked_sub(1)?).copied()
    }

    /// `inet_devconf_policy` for this setting. A write to its file has no such bounds.
    pub fn settable(self) -> Settable {
        match self {
            Self::McForwarding => Settable::Nothing,
            Self::Tag
            | Self::Igmpv2UnsolicitedReportInterval
            | Self::Igmpv3UnsolicitedReportInterval => Settable::Any,
            Self::MediumId => Settable::Within(-1, i32::MAX as i64),
            Self::RpFilter | Self::ArpAnnounce | Self::ArpAccept => Settable::Within(0, 2),
            Self::ForceIgmpVersion => Settable::Within(0, 3),
            Self::ArpIgnore => Settable::Within(0, 8),
            _ => Settable::Within(0, 1),
        }
    }
}

/// `net->ipv4.devconf_all`, `net->ipv4.devconf_dflt`.
#[derive(Clone, Copy, Debug)]
struct NetConf {
    all: [u32; MAX],
    default: [u32; MAX],
}

impl NetConf {
    /// Those of the initial namespace.
    fn initial() -> Self {
        Self {
            all: core::array::from_fn(|at| all_cell(at).load(Ordering::Relaxed)),
            default: core::array::from_fn(|at| default_cell(at).load(Ordering::Relaxed)),
        }
    }
}

/// `in_dev->cnf`.
#[derive(Clone, Copy, Debug)]
struct DevConf {
    net_ns_id: u64,
    values: [u32; MAX],
    /// `cnf->state`: a bit for each that was set for the device alone, which another
    /// `conf.default` no longer changes.
    set: u64,
}

/// What the settings of a namespace and of its `lo` take, for its maker to be charged, those
/// of [`super::ipv4_net`] with them.
pub const NAMESPACE_MEMORY: usize = size_of::<NetConf>()
    + size_of::<DevConf>()
    + super::neigh::NAMESPACE_MEMORY
    + super::ipv4_net::NAMESPACE_MEMORY;
/// The same for a device.
pub const DEVICE_MEMORY: usize = size_of::<DevConf>() + super::neigh::DEVICE_MEMORY;

struct State {
    /// Those of the namespaces but the initial one.
    nets: BTreeMap<u64, NetConf>,
    /// By the kernel's own name of the device ([`key_of`]).
    devices: BTreeMap<String, DevConf>,
}

/// Whoever registers a device or makes a namespace, its values are read in every
/// protection domain: what is allocated under this lock is shared.
static STATE: SharedRegistryLock<State> = SharedRegistryLock::new(State {
    nets: BTreeMap::new(),
    devices: BTreeMap::new(),
});

/// What the name of every namespace's own `lo` begins with among the devices, before its
/// number.
const OWN_LO: &str = "lo::";

/// The `lo` of another namespace than the initial one goes by a key of its own.
fn key_of(net_ns_id: u64, iface: &str) -> Cow<'_, str> {
    if net_ns_id != 0 && iface == "lo" {
        alloc::format!("{OWN_LO}{net_ns_id}").into()
    } else {
        iface.into()
    }
}

/// Devices whose own `rp_filter`, and whose `ignore_routes_with_linkdown`, is not 0, and
/// the namespaces but the initial one where that is so for all or for new devices: a
/// packet looks for no device while there is none, as at first.
pub(super) static RP_FILTER_DEVICES: AtomicU32 = AtomicU32::new(0);
pub(super) static IGNORE_LINKDOWN_DEVICES: AtomicU32 = AtomicU32::new(0);
/// The same of `bc_forwarding`.
static BC_FORWARDING_DEVICES: AtomicU32 = AtomicU32::new(0);

impl State {
    fn net(&self, net_ns_id: u64) -> NetConf {
        let own = self.nets.get(&net_ns_id).copied();
        own.unwrap_or_else(NetConf::initial)
    }

    fn all(&self, net_ns_id: u64, at: usize) -> u32 {
        let own = self.nets.get(&net_ns_id).map(|net| net.all[at]);
        own.unwrap_or_else(|| all_cell(at).load(Ordering::Relaxed))
    }

    /// Returns the value before, `None` where the namespace is gone.
    fn set_all(&mut self, net_ns_id: u64, at: usize, v: u32) -> Option<u32> {
        if net_ns_id == 0 {
            return Some(all_cell(at).swap(v, Ordering::Relaxed));
        }
        let net = self.nets.get_mut(&net_ns_id)?;
        Some(core::mem::replace(&mut net.all[at], v))
    }

    /// The same for `conf.default`.
    fn set_default(&mut self, net_ns_id: u64, at: usize, v: u32) -> Option<u32> {
        if net_ns_id == 0 {
            return Some(default_cell(at).swap(v, Ordering::Relaxed));
        }
        let net = self.nets.get_mut(&net_ns_id)?;
        Some(core::mem::replace(&mut net.default[at], v))
    }

    /// `inetdev_init`, `inetdev_event`: what a device of the namespace starts with.
    fn seeded(&self, net_ns_id: u64, iface: &str) -> DevConf {
        let mut conf = DevConf {
            net_ns_id,
            values: self.net(net_ns_id).default,
            set: 0,
        };
        if iface == "lo" {
            for key in [Key::NoXfrm, Key::NoPolicy] {
                conf.values[key.at()] = 1;
            }
            // It has its address from the start ([`settle`]).
            conf.set = u64::MAX;
        }
        conf
    }

    /// The device as it is, or as it would start.
    fn device(&self, net_ns_id: u64, iface: &str) -> DevConf {
        let known = self.devices.get(&*key_of(net_ns_id, iface)).copied();
        known.unwrap_or_else(|| self.seeded(net_ns_id, iface))
    }

    /// Count again what [`RP_FILTER_DEVICES`] and those behind it count.
    fn count(&self) {
        for (key, cell) in [
            (Key::RpFilter, &RP_FILTER_DEVICES),
            (Key::IgnoreLinkdown, &IGNORE_LINKDOWN_DEVICES),
            (Key::BcForwarding, &BC_FORWARDING_DEVICES),
        ] {
            let at = key.at();
            let devices = self.devices.values().filter(|dev| dev.values[at] != 0);
            let nets = self.nets.values();
            let nets = nets.filter(|net| net.all[at] != 0 || net.default[at] != 0);
            cell.store((devices.count() + nets.count()) as u32, Ordering::Release);
        }
    }
}

/// The value of `key` for the device `iface`. `lo` is that of the initial namespace.
pub fn device(iface: &str, key: Key) -> u32 {
    device_in(0, iface, key)
}

/// [`device`] for a device of namespace `net_ns_id`.
pub fn device_in(net_ns_id: u64, iface: &str, key: Key) -> u32 {
    STATE.lock().device(net_ns_id, iface).values[key.at()]
}

/// The value of `key` for all devices of the namespace that `iface` is in, and its own
/// (`IN_DEV_ORCONF`, `IN_DEV_MAXCONF`).
pub(super) fn both(iface: &str, key: Key) -> (u32, u32) {
    let state = STATE.lock();
    let dev = state.device(0, iface);
    let all = state.all(dev.net_ns_id, key.at());
    (all, dev.values[key.at()])
}

/// `IN_DEV_ORCONF`: `key` is on for all devices of the namespace of `iface`, or for itself.
pub fn either(iface: &str, key: Key) -> bool {
    let (all, own) = both(iface, key);
    all != 0 || own != 0
}

/// [`either`] for a device of namespace `net_ns_id`, which may be its own `lo`.
pub fn either_in(net_ns_id: u64, iface: &str, key: Key) -> bool {
    let state = STATE.lock();
    let own = state.device(net_ns_id, iface).values[key.at()];
    own != 0 || state.all(net_ns_id, key.at()) != 0
}

/// `IN_DEV_ANDCONF`: `key` is on for all devices and for `iface`.
pub fn everywhere(iface: &str, key: Key) -> bool {
    let (all, own) = both(iface, key);
    all != 0 && own != 0
}

/// `IN_DEV_BFORWARD`: whether `iface` passes on what is for all hosts of a subnet. Every
/// packet may ask: it takes no lock while no device has the setting.
pub fn passes_on_broadcasts(iface: &str) -> bool {
    BC_FORWARDING_DEVICES.load(Ordering::Acquire) != 0 && everywhere(iface, Key::BcForwarding)
}

/// `IN_DEV_MAXCONF`: the larger of the value for all devices and that of `iface`.
pub fn larger(iface: &str, key: Key) -> i32 {
    let (all, own) = both(iface, key);
    (all as i32).max(own as i32)
}

/// Set the value at `at` of the device `iface` alone (`ipv4_devconf_set`). Returns the one
/// that it had.
fn set_at(net_ns_id: u64, iface: &str, at: usize, v: u32) -> u32 {
    let mut state = STATE.lock();
    let mut conf = state.device(net_ns_id, iface);
    conf.set |= 1 << at;
    let old = core::mem::replace(&mut conf.values[at], v);
    let key = key_of(net_ns_id, iface).into_owned();
    state.devices.insert(key, conf);
    state.count();
    old
}

/// Set `key` for the device `iface` and nothing else.
pub fn set_device(iface: &str, key: Key, v: u32) {
    set_at(0, iface, key.at(), v);
}

/// `inet_fill_link_af`: the values of a device of namespace `net_ns_id` in the order of
/// their numbers.
pub fn devconf(net_ns_id: u64, iface: &str) -> [u32; MAX] {
    STATE.lock().device(net_ns_id, iface).values
}

/// `conf.all.<key>` of namespace `net_ns_id`.
pub fn all(net_ns_id: u64, key: Key) -> u32 {
    STATE.lock().all(net_ns_id, key.at())
}

/// `conf.default.<key>` of namespace `net_ns_id`.
pub fn default_value(net_ns_id: u64, key: Key) -> u32 {
    STATE.lock().net(net_ns_id).default[key.at()]
}

/// Give `iface` the values of `conf.default` when it comes to namespace `net_ns_id`.
pub fn init_device(net_ns_id: u64, iface: &str) {
    super::neigh4::ARP.device_came(net_ns_id, iface);
    let mut state = STATE.lock();
    let key = key_of(net_ns_id, iface);
    if !state.devices.contains_key(&*key) {
        let conf = state.seeded(net_ns_id, iface);
        state.devices.insert(key.into_owned(), conf);
        state.count();
    }
}

/// Whether `iface` has settings of its own in namespace `net_ns_id`: from the time that it
/// comes there until it goes.
pub fn has_device(net_ns_id: u64, iface: &str) -> bool {
    let state = STATE.lock();
    let dev = state.devices.get(&*key_of(net_ns_id, iface));
    dev.is_some_and(|dev| dev.net_ns_id == net_ns_id)
}

/// `iface` goes.
pub fn forget_device(iface: &str) {
    super::neigh4::ARP.device_went(iface);
    let mut state = STATE.lock();
    state.devices.remove(iface);
    state.count();
}

/// `devinet_init_net`: the namespace `net_ns_id`, made by a task of namespace `creator`,
/// starts with what `net.core.devconf_inherit_init_net` says, and with a device `lo`.
pub fn init_namespace(net_ns_id: u64, creator: u64) {
    super::ipv4_net::init_namespace(net_ns_id);
    super::neigh4::ARP.namespace_came(net_ns_id);
    let inherit = super::core::DEVCONF_INHERIT_INIT_NET.load(Ordering::Relaxed);
    let mut state = STATE.lock();
    let conf = match inherit {
        2 => NetConf {
            all: compiled(false),
            default: compiled(true),
        },
        3 => state.net(creator),
        _ => NetConf::initial(),
    };
    state.nets.insert(net_ns_id, conf);
    let lo = state.seeded(net_ns_id, "lo");
    let key = key_of(net_ns_id, "lo").into_owned();
    state.devices.insert(key, lo);
    state.count();
}

/// Namespace `net_ns_id` ended, and its `lo` with it.
pub fn remove_namespace(net_ns_id: u64) {
    super::ipv4_net::remove_namespace(net_ns_id);
    super::neigh4::ARP.namespace_went(net_ns_id);
    let mut state = STATE.lock();
    state.nets.remove(&net_ns_id);
    state.devices.remove(&*key_of(net_ns_id, "lo"));
    state.count();
}

/// `ipv4_devconf_setall`: the device of namespace `net_ns_id` has an address of its own
/// now, and `conf.default` changes nothing for it any more.
pub fn settle(net_ns_id: u64, iface: &str) {
    let mut state = STATE.lock();
    if let Some(conf) = state.devices.get_mut(&*key_of(net_ns_id, iface)) {
        conf.set = u64::MAX;
    }
}

// ── Writes to the files ─────────────────────────────────────────────────

/// Whose value a file under `net/ipv4/conf/` shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target<'a> {
    All,
    Default,
    Device(&'a str),
}

/// Hears of a setting that a write to a file or a link request of namespace `net_ns_id` has
/// changed.
pub type Listener = fn(net_ns_id: u64, target: Target<'_>, key: Key);

static LISTENER: AtomicUsize = AtomicUsize::new(0);

/// Have the IPv4 stack hear of changes.
pub fn install_listener(listener: Listener) {
    LISTENER.store(listener as usize, Ordering::Release);
}

fn tell(net_ns_id: u64, target: Target<'_>, key: Key) {
    let listener = LISTENER.load(Ordering::Acquire);
    if listener != 0 {
        // SAFETY: only `install_listener` stores there, a `Listener`, and it is not 0.
        let listener = unsafe { core::mem::transmute::<usize, Listener>(listener) };
        listener(net_ns_id, target, key);
    }
}

/// A write of `v` to a file of namespace `net_ns_id` (`devinet_conf_proc`,
/// `devinet_sysctl_forward`), or for a device what a link request does (`inet_set_link_af`).
/// One to `conf.default` changes the devices too for which nobody has set the value. Returns
/// whether the namespace is there.
pub fn write(net_ns_id: u64, target: Target<'_>, key: Key, v: u32) -> bool {
    let at = key.at();
    // Those that a device has from its start, whatever `conf.default` says after that.
    let from_the_start = matches!(
        key,
        Key::Forwarding
            | Key::NoXfrm
            | Key::NoPolicy
            | Key::PromoteSecondaries
            | Key::DropUnicastInL2Multicast
    );
    let old = match target {
        Target::All if key == Key::Forwarding => return forward_all(net_ns_id, v),
        Target::All => {
            let mut state = STATE.lock();
            let old = state.set_all(net_ns_id, at, v);
            state.count();
            old
        }
        Target::Default => {
            let mut state = STATE.lock();
            let old = state.set_default(net_ns_id, at, v);
            // `devinet_conf_proc`; `devinet_sysctl_forward` has nothing of it.
            if !from_the_start {
                let devices = state.devices.values_mut();
                let own = devices.filter(|dev| dev.net_ns_id == net_ns_id);
                for dev in own.filter(|dev| dev.set & (1 << at) == 0) {
                    dev.values[at] = v;
                }
            }
            state.count();
            old
        }
        Target::Device(iface) => Some(set_at(net_ns_id, iface, at, v)),
    };
    if old.is_some_and(|old| old != v) {
        tell(net_ns_id, target, key);
    }
    old.is_some()
}

/// `inet_forward_change`: `conf.all.forwarding` of the namespace is stamped on its
/// `conf.default` and on each of its devices, also on those that were turned off by hand.
/// The value that is there already changes nothing. A router takes no redirects by
/// `conf.all`. Returns whether the namespace is there.
pub fn forward_all(net_ns_id: u64, v: u32) -> bool {
    let key = Key::Forwarding;
    let mut names = Vec::new();
    {
        let mut state = STATE.lock();
        match state.set_all(net_ns_id, key.at(), v) {
            None => return false,
            Some(old) if old == v => return true,
            Some(_) => {}
        }
        state.set_default(net_ns_id, key.at(), v);
        let accepts = u32::from(v == 0);
        state.set_all(net_ns_id, Key::AcceptRedirects.at(), accepts);
        for (name, dev) in &mut state.devices {
            if dev.net_ns_id == net_ns_id {
                dev.values[key.at()] = v;
                dev.set |= 1 << key.at();
                names.push(name.clone());
            }
        }
    }
    tell(net_ns_id, Target::All, key);
    tell(net_ns_id, Target::Default, key);
    for name in &names {
        let own_lo = name.starts_with(OWN_LO);
        let iface = if own_lo { "lo" } else { name.as_str() };
        tell(net_ns_id, Target::Device(iface), key);
    }
    true
}

/// Every value of the initial namespace and of the devices back where the kernel starts.
/// Test-only.
pub fn __reset_for_test() {
    for (cells, values) in [(&ALL, compiled(false)), (&DEFAULT, compiled(true))] {
        for (cell, v) in cells.iter().zip(values) {
            cell.store(v, Ordering::Relaxed);
        }
    }
    let mut state = STATE.lock();
    state.devices.clear();
    state.count();
}
