// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `net.ipv6.neigh.*`: `nd_tbl` (net/ipv6/ndisc.c) and its `struct neigh_parms`
//! (net/core/neighbour.c) of Linux v6.17. Each device has its own values, which start with
//! those of `neigh.default`. That is the initial namespace's: a change of it is one for
//! every device there that has not been given its own value, by a file or by a router.
//! What collects neighbours (`gc_*`) is one for the machine.
//!
//! Times are kept in milliseconds, which are Linux's jiffies at `HZ` 1000.

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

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

const VARS: usize = Var::Locktime as usize + 1;

/// `nd_tbl.parms`.
const LINUX: [i32; VARS] = [
    3, 3, 0, 0, 1000, 30_000, 5000, 5000, 60_000, 212_992, 64, 1000, 800, 0,
];

/// `nd_tbl.gc_interval`, in milliseconds, and `gc_thresh1` to 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gc {
    Interval,
    Thresh1,
    Thresh2,
    Thresh3,
}

const LINUX_GC: [i32; 4] = [30_000, 128, 512, 1024];

static GC: [AtomicI32; 4] = [
    AtomicI32::new(LINUX_GC[0]),
    AtomicI32::new(LINUX_GC[1]),
    AtomicI32::new(LINUX_GC[2]),
    AtomicI32::new(LINUX_GC[3]),
];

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
    /// Milliseconds, and no fewer than one.
    SomeMillis,
    /// Packets that fill an Ethernet frame (`proc_unres_qlen`).
    Packets,
}

/// `SKB_TRUESIZE(ETH_FRAME_LEN)`.
const PACKET_BYTES: i32 = 1514 + 576;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Var(Var),
    /// In `neigh.default` alone.
    Gc(Gc),
}

/// A file of `net.ipv6.neigh.{default,<dev>}`.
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

/// `neigh_sysctl_template`.
pub static FILES: [File; 21] = [
    var("mcast_solicit", Var::McastSolicit, Unit::Count),
    var("ucast_solicit", Var::UcastSolicit, Unit::Count),
    var("app_solicit", Var::AppSolicit, Unit::Count),
    var("mcast_resolicit", Var::McastResolicit, Unit::Count),
    // `ndisc_ifinfo_sysctl_change`: in jiffies.
    var("retrans_time", Var::RetransTime, Unit::Int),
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
];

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
            Unit::SomeMillis if v < 1 => -1,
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

    /// What the file of `iface`, or of `neigh.default`, shows.
    pub fn read(&self, net_ns_id: u64, iface: Option<&str>) -> i32 {
        let v = match (self.what, iface) {
            (What::Gc(gc), _) => gc_value(gc),
            (What::Var(var), Some(iface)) => get(net_ns_id, iface, var),
            (What::Var(var), None) => default_value(var),
        };
        self.shown(v)
    }

    /// Take a written value; `None` (EINVAL) for one that is out of bounds.
    pub fn write(&self, net_ns_id: u64, iface: Option<&str>, v: i64) -> Option<()> {
        let v = self.taken(v).filter(|v| {
            // `extra1`: no fewer than none.
            self.unit != Unit::Packets || *v >= 0
        })?;
        match (self.what, iface) {
            (What::Gc(gc), _) => GC[gc as usize].store(v, Ordering::Relaxed),
            (What::Var(var), None) => set_default(var, v),
            (What::Var(var), Some(iface)) => {
                set(net_ns_id, iface, var, v);
                if matches!(var, Var::RetransTime | Var::BaseReachableTime) {
                    changed(net_ns_id, iface);
                }
            }
        }
        Some(())
    }
}

/// `struct neigh_parms`.
#[derive(Debug)]
struct Parms {
    net_ns_id: u64,
    values: [i32; VARS],
    /// `data_state`: a bit for each value that is the device's own.
    own: u32,
    /// `reachable_time`, once it has been drawn.
    reachable_ms: Option<u32>,
}

/// What a device takes, for its maker to be charged.
pub(super) const DEVICE_MEMORY: usize = size_of::<Parms>();

#[derive(Debug)]
struct State {
    default: [i32; VARS],
    /// By the kernel's own name of the device, as those of `net.ipv6.conf`.
    devices: BTreeMap<String, Parms>,
}

/// Whoever registers a device, its values are read in every protection domain: what is
/// allocated under this lock is shared.
static STATE: SharedRegistryLock<State> = SharedRegistryLock::new(State {
    default: LINUX,
    devices: BTreeMap::new(),
});

/// `ndisc_ifinfo_sysctl_change`: tells of the new times of a device.
type Notifier = fn(net_ns_id: u64, iface: &str);
static NOTIFIER: AtomicUsize = AtomicUsize::new(0);

/// `notifier` is told when a file has changed RETRANS_TIME or BASE_REACHABLE_TIME of a
/// device.
pub fn install_notifier(notifier: Notifier) {
    NOTIFIER.store(notifier as usize, Ordering::Release);
}

fn changed(net_ns_id: u64, iface: &str) {
    let notifier = NOTIFIER.load(Ordering::Acquire);
    if notifier != 0 {
        // SAFETY: only `install_notifier` stores there, a `Notifier`, and it is not 0.
        let notifier = unsafe { core::mem::transmute::<usize, Notifier>(notifier) };
        notifier(net_ns_id, iface);
    }
}

pub fn gc_value(gc: Gc) -> i32 {
    GC[gc as usize].load(Ordering::Relaxed)
}

/// `gc_thresh1` to 3.
pub fn threshold(gc: Gc) -> usize {
    usize::try_from(gc_value(gc)).unwrap_or(0)
}

/// `NEIGH_VAR(&nd_tbl.parms, …)`.
pub fn default_value(var: Var) -> i32 {
    STATE.lock().default[var as usize]
}

/// `NEIGH_VAR(idev->nd_parms, …)`.
pub fn get(net_ns_id: u64, iface: &str, var: Var) -> i32 {
    let state = STATE.lock();
    let dev = state.devices.get(&*key_of(net_ns_id, iface));
    dev.map_or(&state.default, |dev| &dev.values)[var as usize]
}

/// How many there are to be of `var`, or how many milliseconds: none for a value below 0.
pub fn count(net_ns_id: u64, iface: &str, var: Var) -> u32 {
    u32::try_from(get(net_ns_id, iface, var)).unwrap_or(0)
}

/// `NEIGH_VAR_SET`.
pub fn set(net_ns_id: u64, iface: &str, var: Var, v: i32) {
    let mut state = STATE.lock();
    if let Some(dev) = state.devices.get_mut(&*key_of(net_ns_id, iface)) {
        dev.values[var as usize] = v;
        dev.own |= 1 << var as u32;
        if var == Var::BaseReachableTime {
            dev.reachable_ms = None;
        }
    }
}

/// `neigh_copy_dflt_parms`.
fn set_default(var: Var, v: i32) {
    let mut state = STATE.lock();
    state.default[var as usize] = v;
    for dev in state.devices.values_mut() {
        if dev.net_ns_id == 0 && dev.own & (1 << var as u32) == 0 {
            dev.values[var as usize] = v;
        }
    }
}

/// `parms->reachable_time`: how long a neighbour of the device counts as reachable once it
/// has answered, `None` while that has not been drawn ([`draw_reachable_ms`]).
pub fn reachable_ms(net_ns_id: u64, iface: &str) -> Option<u32> {
    let state = STATE.lock();
    let dev = state.devices.get(&*key_of(net_ns_id, iface));
    dev.and_then(|dev| dev.reachable_ms)
}

/// `neigh_rand_reach_time`: between a half of BASE_REACHABLE_TIME and one and a half of
/// it, so that the hosts of a link do not ask all at once. `random` is any number.
pub fn draw_reachable_ms(net_ns_id: u64, iface: &str, random: u32) -> u32 {
    let base = count(net_ns_id, iface, Var::BaseReachableTime);
    let below = (u64::from(random) * u64::from(base)) >> 32;
    let drawn = (below as u32).saturating_add(base / 2);
    let mut state = STATE.lock();
    if let Some(dev) = state.devices.get_mut(&*key_of(net_ns_id, iface)) {
        dev.reachable_ms = Some(drawn);
    }
    drawn
}

/// `neigh_periodic_work`: the reachable time of every device is drawn anew.
pub fn redraw_reachable_times() {
    for dev in STATE.lock().devices.values_mut() {
        dev.reachable_ms = None;
    }
}

/// `neigh_parms_alloc`.
pub(super) fn device_came(net_ns_id: u64, iface: &str) {
    let mut state = STATE.lock();
    let values = state.default;
    let key = key_of(net_ns_id, iface).into_owned();
    state.devices.entry(key).or_insert(Parms {
        net_ns_id,
        values,
        own: 0,
        reachable_ms: None,
    });
}

/// `neigh_parms_release`, by the name that `net.ipv6.conf` has the device under.
pub(super) fn device_went(key: &str) {
    STATE.lock().devices.remove(key);
}

#[doc(hidden)]
pub fn __reset_for_test() {
    let mut state = STATE.lock();
    state.default = LINUX;
    for dev in state.devices.values_mut() {
        dev.values = LINUX;
        dev.own = 0;
        dev.reachable_ms = None;
    }
    for (value, linux) in GC.iter().zip(LINUX_GC) {
        value.store(linux, Ordering::Relaxed);
    }
}
