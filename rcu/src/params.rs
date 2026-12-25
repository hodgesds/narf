// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `rcutree.` parameters of `kernel/rcu/tree.c` that have a meaning here:
//! how many destructors run at once, and when a grace period is pushed.
//!
//! `/sys/module/rcutree/parameters/` publishes [`PARAMS`], and registering
//! them there applies the boot command line. The reclamation paths read the
//! values with relaxed loads, so a change counts from the next batch or report
//! on.
//!
//! One grace-period kthread in Linux scans for quiescent states, first after
//! `jiffies_till_first_fqs`, then every `jiffies_till_next_fqs`. Here every
//! report scans. The two keep their part in when CPUs are asked for a quiescent
//! state ([`sched_qs_ns`], [`overloaded_ns`]).

use core::sync::atomic::{AtomicI32, AtomicI64, AtomicU64, Ordering::Relaxed};

use narf_time::timer::{jiffies_to_ns, HZ};

/// `DEFAULT_RCU_BLIMIT`, `DEFAULT_RCU_QHIMARK`, `DEFAULT_RCU_QLOMARK` and
/// `DEFAULT_RCU_QOVLD`.
pub(crate) const DEFAULT_BLIMIT: usize = 10;
pub(crate) const DEFAULT_QHIMARK: usize = 10_000;
const DEFAULT_QLOWMARK: usize = 100;
pub(crate) const DEFAULT_QOVLD: usize = 2 * DEFAULT_QHIMARK;
const DEFAULT_DIVISOR: i32 = 7;

/// A jiffies parameter that was not given (`ULONG_MAX`).
const UNSET: u64 = u64::MAX;

static BLIMIT: AtomicI64 = AtomicI64::new(DEFAULT_BLIMIT as i64);
static QHIMARK: AtomicI64 = AtomicI64::new(DEFAULT_QHIMARK as i64);
static QLOWMARK: AtomicI64 = AtomicI64::new(DEFAULT_QLOWMARK as i64);
static QOVLD: AtomicI64 = AtomicI64::new(DEFAULT_QOVLD as i64);
static DIVISOR: AtomicI32 = AtomicI32::new(DEFAULT_DIVISOR);
static RESCHED_NS: AtomicI64 = AtomicI64::new(3_000_000);
static TILL_SCHED_QS: AtomicU64 = AtomicU64::new(UNSET);
static TILL_FIRST_FQS: AtomicU64 = AtomicU64::new(UNSET);
static TILL_NEXT_FQS: AtomicU64 = AtomicU64::new(UNSET);

fn at_least_zero(value: i64) -> usize {
    usize::try_from(value).unwrap_or(0)
}

/// Destructors an inline batch runs before it leaves the rest for the next one.
pub(crate) fn blimit() -> usize {
    at_least_zero(BLIMIT.load(Relaxed))
}

/// Entries that make a flood: a longer queue ignores [`blimit`], and a list
/// that grew by as many has its grace period pushed.
pub(crate) fn qhimark() -> usize {
    at_least_zero(QHIMARK.load(Relaxed))
}

/// Entries at which a flood is over.
pub(crate) fn qlowmark() -> usize {
    at_least_zero(QLOWMARK.load(Relaxed))
}

/// Waiting entries from which the grace period is pushed all the time
/// (`qovld_calc`): negative stands for twice [`qhimark`], zero for never.
pub(crate) fn qovld() -> usize {
    match QOVLD.load(Relaxed) {
        0 => usize::MAX,
        value if value < 0 => qhimark().saturating_mul(2),
        value => at_least_zero(value),
    }
}

/// An inline batch runs at least one in `1 << divisor` of the ready entries, so
/// that a long queue shrinks.
pub(crate) fn divisor() -> u32 {
    match DIVISOR.load(Relaxed) {
        value if value < 0 => DEFAULT_DIVISOR as u32,
        value => (value as u32).min(i64::BITS - 2),
    }
}

/// How long the worker's turn and a long inline batch may take: from 1 ms to
/// 1 s.
pub(crate) fn resched_ns() -> u64 {
    RESCHED_NS.load(Relaxed).clamp(1_000_000, 1_000_000_000) as u64
}

/// One jiffy more for this many CPUs (`RCU_JIFFIES_FQS_DIV`).
fn extra_jiffies() -> u64 {
    narf_lib::smp::cpu_id_bound() as u64 / 256
}

/// What `rcu_init_geometry` fills in for the two scan delays:
/// `RCU_JIFFIES_TILL_FORCE_QS`, and more on a large machine.
fn or_default_fqs(jiffies: u64) -> u64 {
    match jiffies {
        UNSET => 1 + (HZ > 250) as u64 + (HZ > 500) as u64 + extra_jiffies(),
        given => given,
    }
}

fn till_first_fqs() -> u64 {
    or_default_fqs(TILL_FIRST_FQS.load(Relaxed))
}

fn till_next_fqs() -> u64 {
    or_default_fqs(TILL_NEXT_FQS.load(Relaxed))
}

/// `adjust_jiffies_till_sched_qs`.
fn to_sched_qs() -> u64 {
    match TILL_SCHED_QS.load(Relaxed) {
        UNSET => (till_first_fqs() + 2 * till_next_fqs()).max(HZ / 10 + extra_jiffies()),
        given => given,
    }
}

/// The age at which a grace period's missing CPUs are asked for a quiescent
/// state (`jiffies_to_sched_qs`): a tenth of a second or more.
pub(crate) fn sched_qs_ns() -> u64 {
    jiffies_to_ns(to_sched_qs())
}

/// The same while a list is longer than [`qovld`] (`rcu_gp_fqs_loop` under
/// `rcu_state.cbovld`): a third of the scan interval.
pub(crate) fn overloaded_ns() -> u64 {
    jiffies_to_ns(till_next_fqs().div_ceil(3).max(1))
}

/// One `rcutree.` parameter.
#[derive(Clone, Copy, Debug)]
pub struct Param {
    /// Its name behind `rcutree.`.
    pub name: &'static str,
    /// Its file's mode.
    pub mode: u16,
    /// The values its C type holds, first and last.
    pub range: (i128, i128),
    /// The value in use.
    pub get: fn() -> i128,
    /// Set a value inside `range`.
    pub set: fn(i128),
}

const INT: (i128, i128) = (i32::MIN as i128, i32::MAX as i128);
const LONG: (i128, i128) = (i64::MIN as i128, i64::MAX as i128);
const ULONG: (i128, i128) = (0, u64::MAX as i128);

/// The parameters, with the modes and limits of `tree.c`.
pub static PARAMS: [Param; 10] = [
    Param {
        name: "blimit",
        mode: 0o444,
        range: LONG,
        get: || BLIMIT.load(Relaxed).into(),
        set: |v| BLIMIT.store(v as i64, Relaxed),
    },
    Param {
        name: "qhimark",
        mode: 0o444,
        range: LONG,
        get: || QHIMARK.load(Relaxed).into(),
        set: |v| QHIMARK.store(v as i64, Relaxed),
    },
    Param {
        name: "qlowmark",
        mode: 0o444,
        range: LONG,
        get: || QLOWMARK.load(Relaxed).into(),
        set: |v| QLOWMARK.store(v as i64, Relaxed),
    },
    Param {
        name: "qovld",
        mode: 0o444,
        range: LONG,
        get: || QOVLD.load(Relaxed).into(),
        set: |v| QOVLD.store(v as i64, Relaxed),
    },
    Param {
        name: "rcu_divisor",
        mode: 0o644,
        range: INT,
        get: || DIVISOR.load(Relaxed).into(),
        set: |v| DIVISOR.store(v as i32, Relaxed),
    },
    Param {
        name: "rcu_resched_ns",
        mode: 0o644,
        range: LONG,
        get: || RESCHED_NS.load(Relaxed).into(),
        set: |v| RESCHED_NS.store(v as i64, Relaxed),
    },
    Param {
        name: "jiffies_till_sched_qs",
        mode: 0o444,
        range: ULONG,
        get: || TILL_SCHED_QS.load(Relaxed).into(),
        set: |v| TILL_SCHED_QS.store(v as u64, Relaxed),
    },
    // "Display only!"
    Param {
        name: "jiffies_to_sched_qs",
        mode: 0o444,
        range: ULONG,
        get: || to_sched_qs().into(),
        set: |_| {},
    },
    Param {
        name: "jiffies_till_first_fqs",
        mode: 0o644,
        range: ULONG,
        get: || till_first_fqs().into(),
        set: |v| TILL_FIRST_FQS.store((v as u64).min(HZ), Relaxed),
    },
    Param {
        name: "jiffies_till_next_fqs",
        mode: 0o644,
        range: ULONG,
        get: || till_next_fqs().into(),
        set: |v| TILL_NEXT_FQS.store((v as u64).clamp(1, HZ), Relaxed),
    },
];

/// Test-only: replace the three delays, `u64::MAX` standing for one that was not
/// given, and return the old ones. ([`Param::get`] does not tell those apart.)
#[doc(hidden)]
pub fn __test_swap_jiffies(new: [u64; 3]) -> [u64; 3] {
    [
        TILL_SCHED_QS.swap(new[0], Relaxed),
        TILL_FIRST_FQS.swap(new[1], Relaxed),
        TILL_NEXT_FQS.swap(new[2], Relaxed),
    ]
}
