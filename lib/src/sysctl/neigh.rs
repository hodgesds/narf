// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `net.ipv4.neigh` and `net.ipv6.neigh` have in common: `struct neigh_table` and its
//! `struct neigh_parms` (net/core/neighbour.c of Linux v7.4). Each network namespace has a
//! table of its own, which starts with what the initial one has now, or with Linux's
//! values where `net.core.neigh_inherit_init_net` says so. Each device has its own values,
//! which start with those of `neigh.default`: a change of it is one for every device of
//! the namespace that has not been given its own value.
//!
//! Times are kept in milliseconds, which are Linux's jiffies at `HZ` 1000.

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::ipv6::key_of;
use crate::sync::SharedRegistryLock;

/// `NEIGH_VAR_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Var {
    McastSolicit,
    UcastSolicit,
    AppSolicit,
    McastResolicit,
    RetransTime,
    BaseReachableTime,
    DelayFirstProbeTime,
    IntervalProbeTime,
    GcStaleTime,
    UnresQlenBytes,
    ProxyQlen,
    AnycastDelay,
    ProxyDelay,
    Locktime,
}

pub(super) const VARS: usize = Var::Locktime as usize + 1;

/// `gc_interval` of the table, in milliseconds, and `gc_thresh1` to 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gc {
    Interval,
    Thresh1,
    Thresh2,
    Thresh3,
}

/// `struct neigh_statistics`, but for what the table itself knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stat {
    Allocs,
    ResFailed,
    Lookups,
    Hits,
    RcvProbesMcast,
    RcvProbesUcast,
    PeriodicGcRuns,
    ForcedGcRuns,
    TableFulls,
    UnresDiscards,
}

pub const STATS: usize = Stat::UnresDiscards as usize + 1;

/// What a file has its value in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// Itself, from 0 on.
    Count,
    /// Itself.
    Int,
    Seconds,
    /// Hundredths of a second (`USER_HZ`).
    Ticks,
    Millis,
    /// Milliseconds, from a second to a day (`NTBL_PARM_MS_MIN`, `NTBL_PARM_MS_MAX`).
    SomeMillis,
    /// Packets that fill an Ethernet frame (`proc_unres_qlen`).
    Packets,
}

/// What `interval_probe_time_ms` takes.
pub const PROBE_MS: core::ops::RangeInclusive<i64> = 1000..=86_400_000;

/// `SKB_TRUESIZE(ETH_FRAME_LEN)`.
pub const PACKET_BYTES: i32 = 1514 + 576;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Var(Var),
    /// In `neigh.default` alone.
    Gc(Gc),
}

/// A file of `neigh/{default,<dev>}`.
#[derive(Debug)]
pub struct File {
    pub name: &'static str,
    pub what: What,
    unit: Unit,
}

const fn var(name: &'static str, var: Var, unit: Unit) -> File {
    File {
        name,
        what: What::Var(var),
        unit,
    }
}

const fn gc(name: &'static str, gc: Gc, unit: Unit) -> File {
    File {
        name,
        what: What::Gc(gc),
        unit,
    }
}

/// `neigh_sysctl_template`, where `retrans_time` has its value in `retrans`.
pub(super) const fn files(retrans: Unit) -> [File; 21] {
    [
        var("mcast_solicit", Var::McastSolicit, Unit::Count),
        var("ucast_solicit", Var::UcastSolicit, Unit::Count),
        var("app_solicit", Var::AppSolicit, Unit::Count),
        var("mcast_resolicit", Var::McastResolicit, Unit::Count),
        var("retrans_time", Var::RetransTime, retrans),
        var("base_reachable_time", Var::BaseReachableTime, Unit::Seconds),
        var(
            "delay_first_probe_time",
            Var::DelayFirstProbeTime,
            Unit::Seconds,
        ),
        var(
            "interval_probe_time_ms",
            Var::IntervalProbeTime,
            Unit::SomeMillis,
        ),
        var("gc_stale_time", Var::GcStaleTime, Unit::Seconds),
        var("unres_qlen_bytes", Var::UnresQlenBytes, Unit::Count),
        var("proxy_qlen", Var::ProxyQlen, Unit::Count),
        var("anycast_delay", Var::AnycastDelay, Unit::Ticks),
        var("proxy_delay", Var::ProxyDelay, Unit::Ticks),
        var("locktime", Var::Locktime, Unit::Ticks),
        var("unres_qlen", Var::UnresQlenBytes, Unit::Packets),
        var("retrans_time_ms", Var::RetransTime, Unit::Millis),
        var(
            "base_reachable_time_ms",
            Var::BaseReachableTime,
            Unit::Millis,
        ),
        gc("gc_interval", Gc::Interval, Unit::Seconds),
        gc("gc_thresh1", Gc::Thresh1, Unit::Count),
        gc("gc_thresh2", Gc::Thresh2, Unit::Count),
        gc("gc_thresh3", Gc::Thresh3, Unit::Count),
    ]
}

impl File {
    /// `v` as the file shows it.
    fn shown(&self, v: i32) -> i32 {
        match self.unit {
            Unit::Count | Unit::Int | Unit::Millis | Unit::SomeMillis => v,
            Unit::Seconds => v / 1000,
            Unit::Ticks => v / 10,
            Unit::Packets => v / PACKET_BYTES,
        }
    }

    /// The value for a written `v`, `None` (EINVAL) if that is out of bounds.
    fn taken(&self, v: i64) -> Option<i32> {
        let v = match self.unit {
            Unit::Int => v,
            Unit::Count | Unit::Millis => v.max(-1),
            Unit::SomeMillis if !PROBE_MS.contains(&v) => -1,
            Unit::SomeMillis => v,
            // Before now means now, and that is allowed.
            Unit::Seconds => return i32::try_from(v).ok()?.checked_mul(1000),
            // `clock_t_to_jiffies`, cut to an int.
            Unit::Ticks => return v.checked_mul(10).map(|v| v as i32),
            Unit::Packets => return i32::try_from(v.max(-1)).ok()?.checked_mul(PACKET_BYTES),
        };
        let v = i32::try_from(v).ok()?;
        (v >= 0 || self.unit == Unit::Int).then_some(v)
    }
}

/// `struct neigh_parms` of a device.
#[derive(Debug)]
struct Parms {
    net_ns_id: u64,
    values: [i32; VARS],
    /// `data_state`: a bit for each value that is the device's own.
    own: u32,
    /// `reachable_time`, once it has been drawn.
    reachable_ms: Option<u32>,
}

/// What a device takes in a table, for its maker to be charged.
pub(super) const DEVICE_MEMORY: usize = size_of::<Parms>();
/// The same for a namespace, and for its `lo`.
pub(super) const NAMESPACE_MEMORY: usize = size_of::<Net>() + DEVICE_MEMORY;

/// The table of a network namespace.
#[derive(Clone, Copy, Debug)]
struct Net {
    /// `tbl->parms`.
    default: [i32; VARS],
    gc: [i32; 4],
    reachable_ms: Option<u32>,
    /// `last_flush`: when `neigh_forced_gc` last ran (monotonic).
    flushed_ns: u64,
    stats: [u32; STATS],
}

impl Net {
    const fn new(default: [i32; VARS], gc: [i32; 4]) -> Self {
        Self {
            default,
            gc,
            reachable_ms: None,
            flushed_ns: 0,
            stats: [0; STATS],
        }
    }
}

#[derive(Debug)]
struct State {
    initial: Net,
    /// Those of the other namespaces.
    nets: BTreeMap<u64, Net>,
    /// By the kernel's own name of the device, as those of `net.ipv6.conf`.
    devices: BTreeMap<String, Parms>,
}

impl State {
    fn net(&self, net_ns_id: u64) -> &Net {
        self.nets.get(&net_ns_id).unwrap_or(&self.initial)
    }

    /// `None` for a namespace that has ended, or has not begun.
    fn net_mut(&mut self, net_ns_id: u64) -> Option<&mut Net> {
        if net_ns_id == 0 {
            return Some(&mut self.initial);
        }
        self.nets.get_mut(&net_ns_id)
    }
}

/// `ndisc_ifinfo_sysctl_change`: tells of the new times of a device.
pub type Notifier = fn(net_ns_id: u64, iface: &str);

/// `arp_tbl` or `nd_tbl`, of every namespace.
#[derive(Debug)]
pub struct Table {
    linux: [i32; VARS],
    linux_gc: [i32; 4],
    /// Whoever registers a device or makes a namespace, the values are read in every
    /// protection domain: what is allocated under this lock is shared.
    state: SharedRegistryLock<State>,
    notifier: AtomicUsize,
    /// The files of `neigh/default`. A device has those without `gc_*`.
    pub files: &'static [File; 21],
}

impl Table {
    pub(super) const fn new(
        linux: [i32; VARS],
        linux_gc: [i32; 4],
        files: &'static [File; 21],
    ) -> Self {
        Self {
            linux,
            linux_gc,
            state: SharedRegistryLock::new(State {
                initial: Net::new(linux, linux_gc),
                nets: BTreeMap::new(),
                devices: BTreeMap::new(),
            }),
            notifier: AtomicUsize::new(0),
            files,
        }
    }

    /// `notifier` is told when a file has changed RETRANS_TIME or BASE_REACHABLE_TIME of a
    /// device.
    pub fn install_notifier(&self, notifier: Notifier) {
        self.notifier.store(notifier as usize, Ordering::Release);
    }

    fn changed(&self, net_ns_id: u64, iface: &str) {
        let notifier = self.notifier.load(Ordering::Acquire);
        if notifier != 0 {
            // SAFETY: only `install_notifier` stores there, a `Notifier`, and it is not 0.
            let notifier = unsafe { core::mem::transmute::<usize, Notifier>(notifier) };
            notifier(net_ns_id, iface);
        }
    }

    /// What `file` of `iface`, or of `neigh.default`, shows.
    pub fn read(&self, file: &File, net_ns_id: u64, iface: Option<&str>) -> i32 {
        let v = match (file.what, iface) {
            (What::Gc(gc), _) => self.gc_value(net_ns_id, gc),
            (What::Var(var), Some(iface)) => self.get(net_ns_id, iface, var),
            (What::Var(var), None) => self.default_value(net_ns_id, var),
        };
        file.shown(v)
    }

    /// Take a value written to `file`; `None` (EINVAL) for one that is out of bounds.
    pub fn write(&self, file: &File, net_ns_id: u64, iface: Option<&str>, v: i64) -> Option<()> {
        let v = file.taken(v).filter(|v| {
            // `extra1`: no fewer than none.
            file.unit != Unit::Packets || *v >= 0
        })?;
        match (file.what, iface) {
            (What::Gc(gc), _) => self.set_gc(net_ns_id, gc, v),
            (What::Var(var), None) => self.write_default(net_ns_id, var, v),
            (What::Var(var), Some(iface)) => {
                self.set(net_ns_id, iface, var, v);
                if matches!(var, Var::RetransTime | Var::BaseReachableTime) {
                    self.changed(net_ns_id, iface);
                }
            }
        }
        Some(())
    }

    pub fn gc_value(&self, net_ns_id: u64, gc: Gc) -> i32 {
        self.state.lock().net(net_ns_id).gc[gc as usize]
    }

    pub fn set_gc(&self, net_ns_id: u64, gc: Gc, v: i32) {
        if let Some(net) = self.state.lock().net_mut(net_ns_id) {
            net.gc[gc as usize] = v;
        }
    }

    /// `gc_thresh1` to 3.
    pub fn threshold(&self, net_ns_id: u64, gc: Gc) -> usize {
        usize::try_from(self.gc_value(net_ns_id, gc)).unwrap_or(0)
    }

    /// `NEIGH_VAR(&tbl->parms, …)`.
    pub fn default_value(&self, net_ns_id: u64, var: Var) -> i32 {
        self.state.lock().net(net_ns_id).default[var as usize]
    }

    /// `NEIGH_VAR_SET(&tbl->parms, …)`, which no device follows.
    pub fn set_default(&self, net_ns_id: u64, var: Var, v: i32) {
        if let Some(net) = self.state.lock().net_mut(net_ns_id) {
            net.default[var as usize] = v;
            if var == Var::BaseReachableTime {
                net.reachable_ms = None;
            }
        }
    }

    /// The least that any namespace has of `var` in its `default`.
    pub fn least_default(&self, var: Var) -> i32 {
        let state = self.state.lock();
        let others = state.nets.values().map(|net| net.default[var as usize]);
        others.fold(state.initial.default[var as usize], i32::min)
    }

    /// `NEIGH_VAR(p, …)` of the device.
    pub fn get(&self, net_ns_id: u64, iface: &str, var: Var) -> i32 {
        let state = self.state.lock();
        let dev = state.devices.get(&*key_of(net_ns_id, iface));
        dev.map_or(&state.net(net_ns_id).default, |dev| &dev.values)[var as usize]
    }

    /// Every value of the device, or of `default`.
    pub fn values(&self, net_ns_id: u64, iface: Option<&str>) -> [i32; VARS] {
        let state = self.state.lock();
        let dev = iface.and_then(|iface| state.devices.get(&*key_of(net_ns_id, iface)));
        dev.map_or(state.net(net_ns_id).default, |dev| dev.values)
    }

    /// The namespace of the device that the kernel calls `iface`, the initial one for one
    /// that has no values here.
    pub fn namespace_of(&self, iface: &str) -> u64 {
        let state = self.state.lock();
        state.devices.get(iface).map_or(0, |dev| dev.net_ns_id)
    }

    /// `last_flush`: when neighbours of the namespace last made room for others.
    pub fn flushed_ns(&self, net_ns_id: u64) -> u64 {
        self.state.lock().net(net_ns_id).flushed_ns
    }

    /// They do now.
    pub fn flushes(&self, net_ns_id: u64, now_ns: u64) {
        if let Some(net) = self.state.lock().net_mut(net_ns_id) {
            net.flushed_ns = now_ns;
            let runs = &mut net.stats[Stat::ForcedGcRuns as usize];
            *runs = runs.wrapping_add(1);
        }
    }

    /// Whether `iface` has values of its own in namespace `net_ns_id`.
    pub fn has_device(&self, net_ns_id: u64, iface: &str) -> bool {
        let state = self.state.lock();
        let dev = state.devices.get(&*key_of(net_ns_id, iface));
        dev.is_some_and(|dev| dev.net_ns_id == net_ns_id)
    }

    /// How many there are to be of `var`, or how many milliseconds: none for a value
    /// below 0.
    pub fn count(&self, net_ns_id: u64, iface: &str, var: Var) -> u32 {
        u32::try_from(self.get(net_ns_id, iface, var)).unwrap_or(0)
    }

    /// `NEIGH_VAR_SET`.
    pub fn set(&self, net_ns_id: u64, iface: &str, var: Var, v: i32) {
        let mut state = self.state.lock();
        if let Some(dev) = state.devices.get_mut(&*key_of(net_ns_id, iface)) {
            dev.values[var as usize] = v;
            dev.own |= 1 << var as u32;
            if var == Var::BaseReachableTime {
                dev.reachable_ms = None;
            }
        }
    }

    /// `neigh_copy_dflt_parms`.
    fn write_default(&self, net_ns_id: u64, var: Var, v: i32) {
        self.set_default(net_ns_id, var, v);
        for dev in self.state.lock().devices.values_mut() {
            if dev.net_ns_id == net_ns_id && dev.own & (1 << var as u32) == 0 {
                dev.values[var as usize] = v;
            }
        }
    }

    /// `parms->reachable_time`: how long a neighbour of the device, or with `None` one of
    /// no device, counts as reachable once it has answered. `None` while that has not been
    /// drawn ([`Self::draw_reachable_ms`]).
    pub fn reachable_ms(&self, net_ns_id: u64, iface: Option<&str>) -> Option<u32> {
        let state = self.state.lock();
        match iface {
            Some(iface) => {
                let dev = state.devices.get(&*key_of(net_ns_id, iface));
                dev.and_then(|dev| dev.reachable_ms)
            }
            None => state.net(net_ns_id).reachable_ms,
        }
    }

    /// `neigh_rand_reach_time`: between a half of BASE_REACHABLE_TIME and one and a half
    /// of it, so that the hosts of a link do not ask all at once. `random` is any number.
    pub fn draw_reachable_ms(&self, net_ns_id: u64, iface: Option<&str>, random: u32) -> u32 {
        let base = match iface {
            Some(iface) => self.get(net_ns_id, iface, Var::BaseReachableTime),
            None => self.default_value(net_ns_id, Var::BaseReachableTime),
        };
        let base = u32::try_from(base).unwrap_or(0);
        let below = (u64::from(random) * u64::from(base)) >> 32;
        let drawn = (below as u32).saturating_add(base / 2);
        let mut state = self.state.lock();
        match iface {
            Some(iface) => {
                if let Some(dev) = state.devices.get_mut(&*key_of(net_ns_id, iface)) {
                    dev.reachable_ms = Some(drawn);
                }
            }
            None => {
                if let Some(net) = state.net_mut(net_ns_id) {
                    net.reachable_ms = Some(drawn);
                }
            }
        }
        drawn
    }

    /// `neigh_periodic_work`: the reachable time of every device is drawn anew.
    pub fn redraw_reachable_times(&self) {
        let mut state = self.state.lock();
        state.initial.reachable_ms = None;
        for net in state.nets.values_mut() {
            net.reachable_ms = None;
        }
        for dev in state.devices.values_mut() {
            dev.reachable_ms = None;
        }
    }

    /// `NEIGH_CACHE_STAT_INC`, `n` times.
    pub fn add_stat(&self, net_ns_id: u64, stat: Stat, n: usize) {
        if let Some(net) = self.state.lock().net_mut(net_ns_id) {
            let count = &mut net.stats[stat as usize];
            *count = count.wrapping_add(n as u32);
        }
    }

    /// `neigh_periodic_work` runs, for every namespace at once.
    pub fn count_periodic_run(&self) {
        let mut state = self.state.lock();
        let runs = |net: &mut Net| {
            let runs = &mut net.stats[Stat::PeriodicGcRuns as usize];
            *runs = runs.wrapping_add(1);
        };
        runs(&mut state.initial);
        state.nets.values_mut().for_each(runs);
    }

    /// What has been counted, by [`Stat`].
    pub fn stats(&self, net_ns_id: u64) -> [u32; STATS] {
        self.state.lock().net(net_ns_id).stats
    }

    /// `neigh_table_register`: the table of the new namespace `net_ns_id`.
    pub(super) fn namespace_came(&self, net_ns_id: u64) {
        let inherits = super::core::NEIGH_INHERIT_INIT_NET.load(Ordering::Relaxed) != 0;
        {
            let mut state = self.state.lock();
            let net = if inherits {
                Net::new(state.initial.default, state.initial.gc)
            } else {
                Net::new(self.linux, self.linux_gc)
            };
            state.nets.insert(net_ns_id, net);
        }
        self.device_came(net_ns_id, "lo");
    }

    /// `neigh_table_unregister`.
    pub(super) fn namespace_went(&self, net_ns_id: u64) {
        self.device_went(&key_of(net_ns_id, "lo"));
        self.state.lock().nets.remove(&net_ns_id);
    }

    /// `neigh_parms_alloc`.
    pub(super) fn device_came(&self, net_ns_id: u64, iface: &str) {
        let mut state = self.state.lock();
        let values = state.net(net_ns_id).default;
        let key = key_of(net_ns_id, iface).into_owned();
        state.devices.entry(key).or_insert(Parms {
            net_ns_id,
            values,
            own: 0,
            reachable_ms: None,
        });
    }

    /// `neigh_parms_release`, by the name that `net.ipv6.conf` has the device under.
    pub(super) fn device_went(&self, key: &str) {
        self.state.lock().devices.remove(key);
    }

    #[doc(hidden)]
    pub fn __reset_for_test(&self) {
        let mut state = self.state.lock();
        state.initial = Net::new(self.linux, self.linux_gc);
        for net in state.nets.values_mut() {
            *net = Net::new(self.linux, self.linux_gc);
        }
        for dev in state.devices.values_mut() {
            dev.values = self.linux;
            dev.own = 0;
            dev.reachable_ms = None;
        }
    }
}
