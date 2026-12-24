// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/ucount.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/ucount.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-11. The counts of the resource limits are adapted
// from that file; those of /proc/sys/user are not there.

//! What a user has, counted against resource limits that hold for the user and
//! not for one process: Linux `struct ucounts`.
//!
//! A credential names its user's counts (`cred::Cred::ucounts`): those of its
//! real uid in its user namespace. Whatever is counted there is also counted
//! for the user who made the namespace, in the one above, as far as that user's
//! limit was when it was made. So a user cannot get around a limit with a
//! namespace.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicI64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

/// `enum rlimit_type`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Counted {
    /// Tasks, against RLIMIT_NPROC.
    Tasks,
    /// Siginfos that wait in a queue and POSIX timers, against
    /// RLIMIT_SIGPENDING.
    Signals,
    /// Files sent over AF_UNIX and not received yet, against RLIMIT_NOFILE.
    /// Linux has this in `struct user_struct` (`unix_inflight`), a user's in
    /// all namespaces, so it is counted in the initial one.
    RightsInFlight,
}

const COUNTED: usize = 3;

/// A limit for each [`Counted`]. `i64::MAX` is none.
pub(crate) type Limits = [i64; COUNTED];

#[cfg(feature = "container")]
pub(crate) const NO_LIMITS: Limits = [i64::MAX; COUNTED];

/// Who made a user namespace, and how much all of it may have
/// (`user_namespace::ucounts` and `rlimit_max`).
#[derive(Debug)]
pub(crate) struct Above {
    pub(crate) owner: Ucounts,
    pub(crate) limits: Limits,
}

#[derive(Debug)]
struct Counts {
    /// The user namespace, 0 for the initial one.
    ns: u64,
    uid: u32,
    /// `None` in the initial namespace.
    above: Option<Arc<Above>>,
    counts: [AtomicI64; COUNTED],
}

static ROOT: Counts = Counts {
    ns: 0,
    uid: 0,
    above: None,
    counts: [const { AtomicI64::new(0) }; COUNTED],
};

/// A reference to the counts of one user.
#[derive(Clone, Debug)]
pub(crate) struct Ucounts(
    /// `None` for root in the initial namespace.
    Option<Arc<Counts>>,
);

type Shard = IrqSafeSpinLock<BTreeMap<(u64, u32), Weak<Counts>>>;
const SHARDS: usize = 32;

/// Every user's counts that something refers to (`ucounts_hashtable`).
static USERS: [Shard; SHARDS] = [const { IrqSafeSpinLock::new(BTreeMap::new()) }; SHARDS];

fn shard(ns: u64, uid: u32) -> &'static Shard {
    let hash = (ns.rotate_left(32) ^ u64::from(uid)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 59;
    &USERS[hash as usize & (SHARDS - 1)]
}

impl Drop for Counts {
    fn drop(&mut self) {
        let mut users = shard(self.ns, self.uid).lock();
        // Someone may have looked for this user since, and made new ones.
        let key = (self.ns, self.uid);
        if (users.get(&key)).is_some_and(|user| core::ptr::eq(user.as_ptr(), self)) {
            users.remove(&key);
        }
    }
}

impl Ucounts {
    pub(crate) const ROOT: Self = Self(None);

    /// `alloc_ucounts`: those of `uid` in the namespace `ns`, which `above`
    /// belongs to.
    pub(crate) fn of(ns: u64, uid: u32, above: Option<&Arc<Above>>) -> Self {
        if (ns, uid) == (ROOT.ns, ROOT.uid) {
            return Self::ROOT;
        }
        let new = Arc::new(Counts {
            ns,
            uid,
            above: above.cloned(),
            counts: Default::default(),
        });
        let found = {
            let mut users = shard(ns, uid).lock();
            let slot = users.entry((ns, uid)).or_default();
            let found = slot.upgrade();
            if found.is_none() {
                *slot = Arc::downgrade(&new);
            }
            found
        };
        Self(Some(found.unwrap_or(new)))
    }

    fn counts(&self) -> &Counts {
        self.0.as_deref().unwrap_or(&ROOT)
    }

    /// Whether these are the counts of `uid` in `ns`.
    pub(crate) fn is(&self, ns: u64, uid: u32) -> bool {
        (self.counts().ns, self.counts().uid) == (ns, uid)
    }

    /// `get_rlimit_value`.
    pub(crate) fn get(&self, what: Counted) -> i64 {
        self.counts().counts[what as usize].load(Ordering::Relaxed)
    }

    /// These, then those of the owners of the namespaces around, each with the
    /// limit that its namespace has for it.
    fn chain(&self) -> impl Iterator<Item = (&Self, Option<&Limits>)> {
        core::iter::successors(Some((self, None)), |(user, _)| {
            let above = user.counts().above.as_deref()?;
            Some((&above.owner, Some(&above.limits)))
        })
    }

    /// `inc_rlimit_ucounts`.
    pub(crate) fn add(&self, what: Counted) {
        for (user, _) in self.chain() {
            user.counts().counts[what as usize].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// `dec_rlimit_ucounts`.
    pub(crate) fn sub(&self, what: Counted) {
        for (user, _) in self.chain() {
            let before = user.counts().counts[what as usize].fetch_sub(1, Ordering::Relaxed);
            debug_assert!(before > 0, "a user's count went below zero");
        }
    }

    /// `is_rlimit_overlimit`, with `more` of them.
    pub(crate) fn is_over(&self, what: Counted, limit: u64, more: i64) -> bool {
        self.chain().any(|(user, above)| {
            let limit = above.map_or(limit, |limits| limits[what as usize] as u64);
            (user.get(what) + more) as u64 > limit
        })
    }

    /// `inc_rlimit_get_ucounts`: count one for as long as the [`Charge`] lives.
    /// `None` if that is more than `limit` or than a namespace may have. No
    /// limit is `None`.
    pub(crate) fn charge(&self, what: Counted, limit: Option<u64>) -> Option<Charge> {
        let charge = Charge {
            user: self.clone(),
            what,
        };
        self.add(what);
        match limit {
            Some(limit) if self.is_over(what, limit, 0) => None,
            _ => Some(charge),
        }
    }
}

impl PartialEq for Ucounts {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.counts(), other.counts())
    }
}

/// One thing counted for a user.
#[derive(Debug)]
pub(crate) struct Charge {
    user: Ucounts,
    what: Counted,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.user.sub(self.what);
    }
}

use narf_kernel_test::{kernel_test_in, TestResult};

/// Users are told apart by namespace, a namespace's count for its owner too,
/// and a limit holds at every level.
fn smoke_ucounts_count_per_user_and_namespace() -> TestResult {
    const NS: u64 = u64::MAX - 7;
    let owner = Ucounts::of(0, 990_001, None);
    let above = Arc::new(Above {
        owner: owner.clone(),
        limits: [i64::MAX, 3, i64::MAX],
    });
    let inside = Ucounts::of(NS, 990_001, Some(&above));
    let other = Ucounts::of(NS, 990_002, Some(&above));
    let what = Counted::Signals;
    if inside == owner || inside == other || Ucounts::of(NS, 990_002, Some(&above)) != other {
        return TestResult::Fail("a user is its uid in its namespace");
    }
    let first = inside.charge(what, Some(2));
    let second = inside.charge(what, Some(2));
    if first.is_none() || second.is_none() || inside.charge(what, Some(2)).is_some() {
        return TestResult::Fail("a limit of two allows two");
    }
    if (inside.get(what), other.get(what), owner.get(what)) != (2, 0, 2) {
        return TestResult::Fail("what was refused stayed in a count, or the owner's lacks it");
    }
    let third = other.charge(what, Some(2));
    if third.is_none() || other.charge(what, Some(2)).is_some() {
        return TestResult::Fail("all of a namespace has one limit");
    }
    if other.charge(what, None).is_none() || owner.get(what) != 3 {
        return TestResult::Fail("a charge without limits was refused, or stayed");
    }
    if owner.get(Counted::Tasks) != 0 {
        return TestResult::Fail("one kind was counted as another");
    }
    drop((first, second, third));
    if [&inside, &other, &owner].map(|user| user.get(what)) != [0; 3] {
        return TestResult::Fail("a charge was not given back");
    }
    let weak = other.0.as_ref().map(Arc::downgrade);
    drop(other);
    if weak.is_none_or(|weak| weak.strong_count() != 0)
        || shard(NS, 990_002).lock().contains_key(&(NS, 990_002))
    {
        return TestResult::Fail("the counts of a user that is gone stayed");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_ucounts_count_per_user_and_namespace);
