// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001 Russell King
//           (C) 2002 - 2003 Dominik Brodowski <linux@brodo.de>
//           (C) 2013 Viresh Kumar <viresh.kumar@linaro.org>
// Linux sources for portions of this file:
// - drivers/cpufreq/cpufreq.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/cpufreq.c
// - drivers/cpufreq/cpufreq_governor_attr_set.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/cpufreq/cpufreq_governor_attr_set.c
//   Original author: Rafael J. Wysocki
// Linux kernel credits: see LICENSES.md.

//! `/sys/devices/system/cpu/cpufreq/`: a directory for each policy, the tunables of
//! the governors, and `boost`
//! (Documentation/admin-guide/pm/cpufreq.rst).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write as _;
use core::sync::atomic::Ordering;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_attr_mode, kobject_add_fallible_attr,
    kobject_add_fallible_writable_attr, kobject_add_writable_attr, kobject_guard_attrs,
    kobject_remove_attr, Kobject,
};
use narf_filesystem::FsError;
use narf_lib::cpumask::CpuMask;
use narf_lib::mutex::MutexGuard;

use super::{dbs, schedutil, stats};
use super::{Core, CpuPolicy, Frequency, Governor, Running, State, USER_MAX, USER_MIN};
use crate::cpufreq_common::{
    kstrtobool, kstrtouint, kstrtoul, policy_linux_name, store_error, wait_for,
};
use crate::freq_scale::{self, NoAverage};

/// What reads a file of a driver.
pub type Show = Arc<dyn Fn() -> Result<String, FsError> + Send + Sync>;
/// What is written to it.
pub type Store = Arc<dyn Fn(&[u8]) -> Result<(), FsError> + Send + Sync>;

/// A file that a driver adds to its policies (`struct freq_attr`). Its functions run
/// with the policy locked, one at a time.
pub struct Attribute {
    pub name: &'static str,
    pub show: Show,
    /// `None` for one that cannot be written.
    pub store: Option<Store>,
}

impl core::fmt::Debug for Attribute {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Attribute")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

// ── The tunables of the governors ──────────────────────────────────

/// The tunables of one governor (`struct gov_attr_set`).
#[derive(Debug)]
struct Set<T> {
    tunables: Option<Arc<T>>,
    users: usize,
}

impl<T> Set<T> {
    const fn new() -> Self {
        Self {
            tunables: None,
            users: 0,
        }
    }

    /// `gov_attr_set_get`: the tunables, and whether they are new.
    fn get(&mut self, make: impl FnOnce() -> T) -> (Arc<T>, bool) {
        self.users += 1;
        let new = self.tunables.is_none();
        let tunables = self.tunables.get_or_insert_with(|| Arc::new(make()));
        (tunables.clone(), new)
    }

    /// `gov_attr_set_put`: whether that was the last user.
    fn put(&mut self) -> bool {
        self.users = self.users.saturating_sub(1);
        if self.users == 0 {
            self.tunables = None;
        }
        self.users == 0
    }
}

/// The tunables that all policies share (`global_tunables` and `gdbs_data`).
#[derive(Debug)]
pub(super) struct SharedTunables {
    schedutil: Set<schedutil::Tunables>,
    ondemand: Set<dbs::Tunables>,
    conservative: Set<dbs::Tunables>,
}

impl SharedTunables {
    pub(super) const fn new() -> Self {
        Self {
            schedutil: Set::new(),
            ondemand: Set::new(),
            conservative: Set::new(),
        }
    }

    fn dbs(&mut self, kind: Governor) -> &mut Set<dbs::Tunables> {
        match kind {
            Governor::Ondemand => &mut self.ondemand,
            _ => &mut self.conservative,
        }
    }
}

/// `get_governor_parent_kobj`: where the directory with the tunables is.
fn governor_parent(policy: &CpuPolicy) -> Option<TcbArc<Kobject>> {
    match policy.core.flags.governor_per_policy {
        true => policy.dir.get()?.upgrade(),
        false => Some(cpufreq_dir(&policy.core)),
    }
}

fn cpufreq_dir(core: &Core) -> TcbArc<Kobject> {
    get_or_create_child(&core.cpu_dir, "cpufreq")
}

fn remove_governor_dir(policy: &CpuPolicy, kind: Governor) {
    if let Some(parent) = governor_parent(policy) {
        parent.remove_child(policy_linux_name(kind));
    }
}

/// The tunables for `ondemand` or `conservative` on `policy`, with their files.
pub(super) fn take_dbs_tunables(
    policy: &CpuPolicy,
    kind: Governor,
    make: impl FnOnce() -> dbs::Tunables,
) -> Arc<dbs::Tunables> {
    let mut shared = None;
    let (tunables, new) = match policy.core.flags.governor_per_policy {
        true => (Arc::new(make()), true),
        false => shared
            .insert(wait_for(&policy.core.tunables))
            .dbs(kind)
            .get(make),
    };
    if new {
        if let Some(parent) = governor_parent(policy) {
            let dir = get_or_create_child(&parent, policy_linux_name(kind));
            for &file in tunables.files() {
                let (shown, stored) = (tunables.clone(), tunables.clone());
                kobject_add_writable_attr(
                    &dir,
                    file,
                    move || format!("{}\n", shown.show(file)),
                    move |data| stored.store(file, data),
                );
            }
        }
    }
    tunables
}

pub(super) fn put_dbs_tunables(policy: &CpuPolicy, kind: Governor) {
    let mut shared = None;
    let last = policy.core.flags.governor_per_policy
        || shared
            .insert(wait_for(&policy.core.tunables))
            .dbs(kind)
            .put();
    if last {
        remove_governor_dir(policy, kind);
    }
}

/// The tunables of `schedutil` for `policy`, with their file.
pub(super) fn take_schedutil_tunables(
    policy: &CpuPolicy,
    make: impl FnOnce() -> schedutil::Tunables,
) -> Arc<schedutil::Tunables> {
    let mut shared = None;
    let (tunables, new) = match policy.core.flags.governor_per_policy {
        true => (Arc::new(make()), true),
        false => shared
            .insert(wait_for(&policy.core.tunables))
            .schedutil
            .get(make),
    };
    if new {
        if let Some(parent) = governor_parent(policy) {
            let dir = get_or_create_child(&parent, policy_linux_name(Governor::Balanced));
            let (shown, stored) = (tunables.clone(), tunables.clone());
            kobject_add_writable_attr(
                &dir,
                "rate_limit_us",
                move || format!("{}\n", shown.rate_limit_us.load(Ordering::Relaxed)),
                // `rate_limit_us_store`: decimal only.
                move |data| {
                    let us = decimal(data).ok_or(FsError::InvalidData)?;
                    stored.rate_limit_us.store(us, Ordering::Relaxed);
                    Ok(())
                },
            );
        }
    }
    tunables
}

pub(super) fn put_schedutil_tunables(policy: &CpuPolicy) {
    let mut shared = None;
    let last = policy.core.flags.governor_per_policy
        || shared
            .insert(wait_for(&policy.core.tunables))
            .schedutil
            .put();
    if last {
        remove_governor_dir(policy, Governor::Balanced);
    }
}

/// `kstrtouint` with base 10.
fn decimal(data: &[u8]) -> Option<u32> {
    let text = core::str::from_utf8(data).ok()?;
    text.strip_suffix('\n').unwrap_or(text).parse().ok()
}

// ── The files of a policy ──────────────────────────────────────────

/// `cpufreq_show_cpus`.
pub(crate) fn cpu_list(cpus: &CpuMask) -> String {
    let mut out = String::new();
    for cpu in cpus.iter() {
        let gap = if out.is_empty() { "" } else { " " };
        let _ = write!(out, "{gap}{cpu}");
    }
    out.push('\n');
    out
}

/// `show_available_freqs`.
fn frequency_list(policy: &CpuPolicy, boost: bool) -> String {
    let mut out = String::new();
    let shown = |frequency: &Frequency| frequency.boost == boost;
    for frequency in policy.table.iter().filter(shown) {
        let _ = write!(out, "{} ", frequency.khz);
    }
    out.push('\n');
    out
}

/// `cpufreq_for_each_governor`: those that are compiled in.
const GOVERNORS: [Governor; 6] = [
    Governor::Conservative,
    Governor::Ondemand,
    Governor::Userspace,
    Governor::Powersave,
    Governor::Performance,
    Governor::Balanced,
];

impl CpuPolicy {
    /// `show_cpuinfo_avg_freq`.
    fn average_khz(&self) -> Result<u32, NoAverage> {
        let online = self.online.load(Ordering::Acquire);
        freq_scale::average_khz(self.cpu() as usize, &online)
    }

    /// The policy, locked, for a file that needs an online CPU (`show` and `store`).
    fn lock_active(&self) -> Result<MutexGuard<'_, State>, FsError> {
        let state = self.lock();
        match self.is_inactive() {
            true => Err(FsError::Busy),
            false => Ok(state),
        }
    }

    /// `store_scaling_governor`: the first word names it.
    fn store_governor(self: &Arc<Self>, data: &[u8]) -> Result<(), FsError> {
        let text = core::str::from_utf8(data).map_err(|_| FsError::InvalidData)?;
        let name = text.split_ascii_whitespace().next();
        let kind = name
            .and_then(super::governor_from_name)
            .ok_or(FsError::InvalidData)?;
        let mut state = self.lock_active()?;
        // `cpufreq_set_policy`: the governor that is there already goes on.
        if state.governor.as_ref().map(Running::kind) == Some(kind) {
            self.refresh_limits(&mut state);
            return Ok(());
        }
        self.set_limits(&state);
        self.switch_governor(&mut state, kind).map_err(store_error)
    }

    /// `show_scaling_setspeed`.
    fn show_speed(&self) -> String {
        match self.lock().governor {
            // `show_speed` of the `userspace` governor.
            Some(Running::Userspace { .. }) => format!("{}\n", self.current_khz()),
            _ => String::from("<unsupported>\n"),
        }
    }

    /// `store_local_boost`.
    fn store_boost(&self, data: &[u8]) -> Result<(), FsError> {
        let on = kstrtobool(data)?;
        if !self.core.boost.load(Ordering::Acquire) || !self.boost_supported {
            return Err(FsError::InvalidData);
        }
        self.set_boost(&mut self.lock(), on).map_err(store_error)
    }
}

/// `cpufreq_attrs`, `cpufreq_add_dev_interface` and `cpufreq_stats_create_table`.
pub(super) fn add_files(policy: &Arc<CpuPolicy>) {
    let cpus = policy.related.iter().map(|cpu| cpu as u32);
    let dir = crate::sysfs_bridge::cpufreq_policy_dir(&policy.core.cpu_dir, policy.number, cpus);
    let _ = policy.dir.set(TcbArc::downgrade(&dir));

    let number = |name: &'static str, value: fn(&CpuPolicy) -> u32| {
        let of = policy.clone();
        kobject_add_attr(&dir, name, move || format!("{}\n", value(&of)));
    };
    number("cpuinfo_min_freq", |of| of.range().0);
    number("cpuinfo_max_freq", |of| of.range().1);
    number("cpuinfo_transition_latency", |of| of.transition_latency_ns);
    number("scaling_cur_freq", CpuPolicy::current_khz);

    let limit = |name: &'static str, which: usize| {
        let (shown, stored) = (policy.clone(), policy.clone());
        kobject_add_writable_attr(
            &dir,
            name,
            move || {
                let (min, max) = shown.limits();
                format!("{}\n", if which == USER_MAX { max } else { min })
            },
            move |data| {
                let khz = kstrtoul(data)?;
                let mut state = stored.lock();
                let set = stored.store_user_limit(&mut state, which, khz);
                set.map_err(store_error)
            },
        );
    };
    limit("scaling_min_freq", USER_MIN);
    limit("scaling_max_freq", USER_MAX);

    let of = policy.clone();
    kobject_add_attr(&dir, "affected_cpus", move || {
        cpu_list(&of.online.load(Ordering::Acquire))
    });
    let of = policy.clone();
    kobject_add_attr(&dir, "related_cpus", move || cpu_list(&of.related));

    let (shown, stored) = (policy.clone(), policy.clone());
    kobject_add_fallible_writable_attr(
        &dir,
        "scaling_governor",
        move || {
            let kind = shown.lock().governor.as_ref().map(Running::kind);
            let kind = kind.ok_or(FsError::InvalidData)?;
            Ok(format!("{}\n", policy_linux_name(kind)))
        },
        move |data| stored.store_governor(data),
    );
    let name = policy.core.driver.name();
    kobject_add_attr(&dir, "scaling_driver", move || format!("{name}\n"));
    kobject_add_attr(&dir, "scaling_available_governors", || {
        let mut out = String::new();
        for kind in GOVERNORS {
            let _ = write!(out, "{} ", policy_linux_name(kind));
        }
        out.push('\n');
        out
    });
    let (shown, stored) = (policy.clone(), policy.clone());
    kobject_add_writable_attr(
        &dir,
        "scaling_setspeed",
        move || shown.show_speed(),
        move |data| {
            let mut state = stored.lock();
            if !matches!(state.governor, Some(Running::Userspace { .. })) {
                return Err(FsError::InvalidData);
            }
            let khz = kstrtouint(data)?;
            stored.set_speed(&mut state, khz).map_err(store_error)
        },
    );

    if !policy.table.is_empty() {
        let of = policy.clone();
        kobject_add_attr(&dir, "scaling_available_frequencies", move || {
            frequency_list(&of, false)
        });
        let of = policy.clone();
        kobject_add_attr(&dir, "scaling_boost_frequencies", move || {
            frequency_list(&of, true)
        });
    }
    for Attribute { name, show, store } in policy.ops.attributes(policy) {
        let of = policy.clone();
        let show = move || {
            let _state = of.lock_active()?;
            show()
        };
        let Some(store) = store else {
            kobject_add_fallible_attr(&dir, name, show);
            continue;
        };
        let of = policy.clone();
        kobject_add_fallible_writable_attr(&dir, name, show, move |data| {
            let _state = of.lock_active()?;
            store(data)
        });
    }
    let of = policy.clone();
    kobject_add_attr_mode(&dir, "cpuinfo_cur_freq", 0o400, move || {
        let state = of.lock_active();
        match state.map_or(0, |_state| of.verify_current(true)) {
            0 => String::from("<unknown>\n"),
            khz => format!("{khz}\n"),
        }
    });
    // `cpufreq_avg_freq_supported`.
    if policy.average_khz() != Err(NoAverage::Unsupported) {
        let of = policy.clone();
        kobject_add_fallible_attr(&dir, "cpuinfo_avg_freq", move || match of.average_khz() {
            Ok(0) => Err(FsError::InvalidData),
            Ok(khz) => Ok(format!("{khz}\n")),
            Err(NoAverage::Idle) => Err(FsError::TryAgain),
            Err(NoAverage::Unsupported) => Err(FsError::OperationNotSupported),
        });
    }
    let (shown, stored) = (policy.clone(), policy.clone());
    kobject_add_writable_attr(
        &dir,
        "boost",
        move || format!("{}\n", u8::from(shown.boost.load(Ordering::Acquire))),
        move |data| stored.store_boost(data),
    );
    stats::add_files(&dir, policy);

    // `show` and `store`: a policy without a CPU shows nothing.
    for dir in [Some(dir.clone()), dir.get_child("stats")]
        .into_iter()
        .flatten()
    {
        let of = policy.clone();
        kobject_guard_attrs(&dir, move || match of.is_inactive() {
            true => Err(FsError::Busy),
            false => Ok(()),
        });
    }
}

/// The directory of a policy that did not come up, and the symlinks to it.
pub(super) fn remove_files(policy: &CpuPolicy) {
    cpufreq_dir(&policy.core).remove_child(&format!("policy{}", policy.number));
    for cpu in policy.related.iter() {
        if let Some(device) = policy.core.cpu_dir.get_child(&format!("cpu{cpu}")) {
            device.remove_symlink("cpufreq");
        }
    }
}

/// `create_boost_sysfs_file`.
pub(super) fn add_boost(core: &Arc<Core>) {
    let (shown, stored) = (core.clone(), core.clone());
    kobject_add_writable_attr(
        &cpufreq_dir(core),
        "boost",
        move || format!("{}\n", u8::from(shown.boost.load(Ordering::Acquire))),
        move |data| {
            let on = kstrtobool(data)?;
            // `store_boost` makes it `-EINVAL`, whatever failed.
            stored.trigger_boost(on).map_err(|_| FsError::InvalidData)
        },
    );
}

/// `remove_boost_sysfs_file`.
pub(super) fn remove_boost(core: &Core) {
    kobject_remove_attr(&cpufreq_dir(core), "boost");
}
