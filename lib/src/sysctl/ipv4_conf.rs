// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The settings that IPv4 has for each device (`struct ipv4_devconf`, net/ipv4/devinet.c of
//! v6.17), by their numbers, as `IFLA_INET_CONF` has them.
//!
//! What the stack asks for is in [`super::ipv4`], and those have a file under
//! `net.ipv4.conf`. A device has the others too: they are kept as they were set, and shown.
//! `conf.all` and `conf.default` hold for the machine; each device has its own values, and
//! so has the `lo` of each network namespace.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use super::ipv4;
use crate::sync::SharedRegistryLock;

/// `IPV4_DEVCONF_MAX`: how many settings a device has.
pub const MAX: usize = 33;

/// Those that the kernel itself speaks of, with their numbers (`IPV4_DEVCONF_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Key {
    Forwarding = 1,
    McForwarding = 2,
    ProxyArp = 3,
    AcceptRedirects = 4,
    SendRedirects = 6,
    RpFilter = 8,
    LogMartians = 11,
    NoXfrm = 15,
    NoPolicy = 16,
    AcceptLocal = 23,
    SrcValidMark = 24,
    RouteLocalnet = 26,
    IgnoreLinkdown = 29,
    BcForwarding = 32,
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

/// `conf.all` and `conf.default`, but for what [`ipv4`] has.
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

impl Key {
    fn at(self) -> usize {
        self as usize - 1
    }
}

/// `in_dev->cnf`.
#[derive(Clone, Copy, Debug)]
struct DevConf {
    values: [u32; MAX],
    /// `cnf->state`: a bit for each that was set for the device alone, which another
    /// `conf.default` no longer changes.
    set: u64,
}

/// `inetdev_init`, `inetdev_event`: what a device starts with.
fn seeded(iface: &str) -> DevConf {
    let mut conf = DevConf {
        values: core::array::from_fn(|at| default_cell(at).load(Ordering::Relaxed)),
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

/// The settings of the devices that are there, by the kernel's own names ([`key_of`]).
/// Absent means what `conf.default` says.
static DEVICES: SharedRegistryLock<BTreeMap<String, DevConf>> =
    SharedRegistryLock::new(BTreeMap::new());

/// What the name of every namespace's own `lo` begins with in [`DEVICES`], before its number.
const OWN_LO: &str = "lo::";

/// The `lo` of another namespace than the initial one goes by a key of its own.
fn key_of(net_ns_id: u64, iface: &str) -> Cow<'_, str> {
    if net_ns_id != 0 && iface == "lo" {
        alloc::format!("{OWN_LO}{net_ns_id}").into()
    } else {
        iface.into()
    }
}

/// Devices whose own `rp_filter`, and whose `ignore_routes_with_linkdown`, is not 0: a
/// packet looks for no device while there is none, as at first.
pub(super) static RP_FILTER_DEVICES: AtomicU32 = AtomicU32::new(0);
pub(super) static IGNORE_LINKDOWN_DEVICES: AtomicU32 = AtomicU32::new(0);

/// Count those again.
fn count(devices: &BTreeMap<String, DevConf>) {
    for (key, cell) in [
        (Key::RpFilter, &RP_FILTER_DEVICES),
        (Key::IgnoreLinkdown, &IGNORE_LINKDOWN_DEVICES),
    ] {
        let on = devices.values().filter(|conf| conf.values[key.at()] != 0);
        cell.store(on.count() as u32, Ordering::Release);
    }
}

/// The value of `key` for the device `iface`. `lo` is that of the initial namespace.
pub fn device(iface: &str, key: Key) -> u32 {
    device_in(0, iface, key)
}

/// [`device`] for a device of namespace `net_ns_id`.
pub fn device_in(net_ns_id: u64, iface: &str, key: Key) -> u32 {
    let value = |conf: &DevConf| conf.values[key.at()];
    let known = DEVICES.lock().get(&*key_of(net_ns_id, iface)).map(value);
    known.unwrap_or_else(|| value(&seeded(iface)))
}

/// Set the value at `at` of the device `iface` alone (`ipv4_devconf_set`). Returns the one
/// that it had.
fn set_at(net_ns_id: u64, iface: &str, at: usize, v: u32) -> u32 {
    let mut devices = DEVICES.lock();
    let conf = devices
        .entry(key_of(net_ns_id, iface).into_owned())
        .or_insert_with(|| seeded(iface));
    conf.set |= 1 << at;
    let old = core::mem::replace(&mut conf.values[at], v);
    count(&devices);
    old
}

/// Set `key` for the device `iface` and nothing else.
pub fn set_device(iface: &str, key: Key, v: u32) {
    set_at(0, iface, key.at(), v);
}

/// [`set_device`] by the number of the setting, for a device of namespace `net_ns_id`
/// (`inet_set_link_af`). A number that means none sets nothing.
pub fn set_number(net_ns_id: u64, iface: &str, number: usize, v: u32) {
    if (1..=MAX).contains(&number) {
        set_at(net_ns_id, iface, number - 1, v);
    }
}

/// `inet_fill_link_af`: the values of a device of namespace `net_ns_id` in the order of
/// their numbers.
pub fn devconf(net_ns_id: u64, iface: &str) -> [u32; MAX] {
    let known = DEVICES.lock().get(&*key_of(net_ns_id, iface)).copied();
    known.unwrap_or_else(|| seeded(iface)).values
}

/// `conf.all.<key>`.
pub fn all(key: Key) -> u32 {
    all_cell(key.at()).load(Ordering::Relaxed)
}

/// `conf.default.<key>`.
pub fn default_value(key: Key) -> u32 {
    default_cell(key.at()).load(Ordering::Relaxed)
}

/// Give `iface` the values of `conf.default` when it comes.
pub fn init_device(iface: &str) {
    let mut devices = DEVICES.lock();
    if !devices.contains_key(iface) {
        devices.insert(String::from(iface), seeded(iface));
        count(&devices);
    }
}

/// Whether `iface` has settings of its own: from its registration until it goes.
pub fn has_device(iface: &str) -> bool {
    DEVICES.lock().contains_key(iface)
}

/// `iface` goes.
pub fn forget_device(iface: &str) {
    let mut devices = DEVICES.lock();
    devices.remove(iface);
    count(&devices);
}

/// Namespace `net_ns_id` ended, and its `lo` with it.
pub fn remove_namespace(net_ns_id: u64) {
    forget_device(&key_of(net_ns_id, "lo"));
}

/// `ipv4_devconf_setall`: the device of namespace `net_ns_id` has an address of its own
/// now, and `conf.default` changes nothing for it any more.
pub fn settle(net_ns_id: u64, iface: &str) {
    if let Some(conf) = DEVICES.lock().get_mut(&*key_of(net_ns_id, iface)) {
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

/// Hears of a setting that a write to a file has changed.
pub type Listener = fn(target: Target<'_>, key: Key);

static LISTENER: AtomicUsize = AtomicUsize::new(0);

/// Have the IPv4 stack hear of changes.
pub fn install_listener(listener: Listener) {
    LISTENER.store(listener as usize, Ordering::Release);
}

fn tell(target: Target<'_>, key: Key) {
    let listener = LISTENER.load(Ordering::Acquire);
    if listener != 0 {
        // SAFETY: only `install_listener` stores there, a `Listener`, and it is not 0.
        let listener = unsafe { core::mem::transmute::<usize, Listener>(listener) };
        listener(target, key);
    }
}

/// A write of `v` to a file (`devinet_conf_proc`, `devinet_sysctl_forward`). One to
/// `conf.default` changes the devices too for which nobody has set the value.
pub fn write(target: Target<'_>, key: Key, v: u32) {
    let at = key.at();
    let old = match target {
        Target::All if key == Key::Forwarding => return forward_all(v),
        Target::All => all_cell(at).swap(v, Ordering::Relaxed),
        Target::Default => {
            let old = default_cell(at).swap(v, Ordering::Relaxed);
            // `devinet_sysctl_forward` has nothing of it.
            if key != Key::Forwarding {
                let mut devices = DEVICES.lock();
                for conf in devices
                    .values_mut()
                    .filter(|conf| conf.set & (1 << at) == 0)
                {
                    conf.values[at] = v;
                }
                count(&devices);
            }
            old
        }
        Target::Device(iface) => set_at(0, iface, at, v),
    };
    if old != v {
        tell(target, key);
    }
}

/// `inet_forward_change`: `conf.all.forwarding` is stamped on `conf.default` and on every
/// device, also on those that were turned off by hand. The value that is there already
/// changes nothing. A router takes no redirects by `conf.all`.
pub fn forward_all(v: u32) {
    let key = Key::Forwarding;
    if all_cell(key.at()).swap(v, Ordering::Relaxed) == v {
        return;
    }
    default_cell(key.at()).store(v, Ordering::Relaxed);
    all_cell(Key::AcceptRedirects.at()).store(u32::from(v == 0), Ordering::Relaxed);
    let mut names = Vec::new();
    for (name, conf) in DEVICES.lock().iter_mut() {
        // The initial namespace has no say over the `lo` of another.
        if !name.starts_with(OWN_LO) {
            conf.values[key.at()] = v;
            conf.set |= 1 << key.at();
            names.push(name.clone());
        }
    }
    tell(Target::All, key);
    tell(Target::Default, key);
    for name in &names {
        tell(Target::Device(name), key);
    }
}

/// Every value back where the kernel starts. Test-only.
pub fn __reset_for_test() {
    for (cells, values) in [(&ALL, compiled(false)), (&DEFAULT, compiled(true))] {
        for (cell, v) in cells.iter().zip(values) {
            cell.store(v, Ordering::Relaxed);
        }
    }
    let mut devices = DEVICES.lock();
    devices.clear();
    count(&devices);
}
