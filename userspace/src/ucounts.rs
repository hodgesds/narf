// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/ucount.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/ucount.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-11 and 2026-12-24. The counts of the resource limits
// and those of `Held` are adapted from that file; the namespaces that
// `crate::ns_ucount` counts are not there.

//! What a user has, counted against resource limits and sysctls that hold for
//! the user and not for one process: Linux `struct ucounts`.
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

/// `enum ucount_type`: what a sysctl limits for each user.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Held {
    /// `user.max_user_namespaces`.
    #[cfg(feature = "container")]
    UserNamespaces,
    /// `fs.inotify.max_user_instances`.
    InotifyInstances,
    /// `fs.inotify.max_user_watches`.
    InotifyWatches,
    /// `fs.fanotify.max_user_groups`.
    FanotifyGroups,
    /// `fs.fanotify.max_user_marks`.
    FanotifyMarks,
    /// `fs.epoll.max_user_watches`. Linux has this in `struct user_struct`
    /// (`epoll_watches`), so it is counted as [`Counted::RightsInFlight`] is.
    EpollWatches,
}

const HELD: usize = 6;

impl Held {
    /// The sysctl. LINUX-GAP: it is one for all user namespaces. Linux has one
    /// in each, where a user is counted against its own namespace's, and the
    /// owner of that namespace against the one above's.
    fn max(self) -> i64 {
        use narf_filesystem::procfs::sys_fs;
        let max = match self {
            #[cfg(feature = "container")]
            Self::UserNamespaces => {
                let index = crate::ns_ucount::NsKind::User.ucount_index();
                return narf_filesystem::procfs::stubs::ucount_max(index);
            }
            Self::InotifyInstances => sys_fs::inotify_max_user_instances(),
            Self::InotifyWatches => sys_fs::inotify_max_user_watches(),
            Self::FanotifyGroups => sys_fs::fanotify_max_user_groups(),
            Self::FanotifyMarks => sys_fs::fanotify_max_user_marks(),
            Self::EpollWatches => sys_fs::epoll_max_user_watches(),
        };
        i64::try_from(max).unwrap_or(i64::MAX)
    }
}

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
    held: [AtomicI64; HELD],
}

static ROOT: Counts = Counts {
    ns: 0,
    uid: 0,
    above: None,
    counts: [const { AtomicI64::new(0) }; COUNTED],
    held: [const { AtomicI64::new(0) }; HELD],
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
            held: Default::default(),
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

    /// How many of `what` the user has.
    pub(crate) fn held(&self, what: Held) -> i64 {
        self.counts().held[what as usize].load(Ordering::Relaxed)
    }

    /// `inc_ucount`: count one for as long as the [`Holding`] lives. `None` if
    /// the user, or the owner of a user namespace around, has as many as the
    /// sysctl allows.
    pub(crate) fn hold(&self, what: Held) -> Option<Holding> {
        let max = what.max();
        for (level, (user, _)) in self.chain().enumerate() {
            let one_more = |held: i64| (held < max).then_some(held + 1);
            let held = &user.counts().held[what as usize];
            if (held.fetch_update(Ordering::Relaxed, Ordering::Relaxed, one_more)).is_err() {
                self.let_go(what, level);
                return None;
            }
        }
        Some(Holding {
            user: self.clone(),
            what,
        })
    }

    /// `dec_ucount`, for the first `levels` users that were counted.
    fn let_go(&self, what: Held, levels: usize) {
        for (user, _) in self.chain().take(levels) {
            let before = user.counts().held[what as usize].fetch_sub(1, Ordering::Relaxed);
            debug_assert!(before > 0, "a user's count went below zero");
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

/// One thing that a sysctl limits, counted for a user.
#[derive(Debug)]
pub(crate) struct Holding {
    user: Ucounts,
    what: Held,
}

impl Holding {
    /// Another one for the same user, whoever asks: `inc_inotify_watches` and
    /// the marks of a fanotify group go to the user who made the instance.
    pub(crate) fn another(&self, what: Held) -> Option<Self> {
        self.user.hold(what)
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        self.user.let_go(self.what, usize::MAX);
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

/// What a sysctl limits is counted for the user and for the owner of its
/// namespace, and one that is refused is in neither count.
fn smoke_ucounts_hold_up_to_the_sysctl() -> TestResult {
    use narf_filesystem::procfs::sys_fs::INOTIFY_MAX_USER_INSTANCES as LIMIT;
    const NS: u64 = u64::MAX - 8;
    let owner = Ucounts::of(0, 990_003, None);
    let above = Arc::new(Above {
        owner: owner.clone(),
        limits: [i64::MAX; COUNTED],
    });
    let one = Ucounts::of(NS, 990_003, Some(&above));
    let other = Ucounts::of(NS, 990_004, Some(&above));
    let what = Held::InotifyInstances;
    let counts = || [&one, &other, &owner].map(|user| user.held(what));
    let restore = LIMIT.swap(2, Ordering::Relaxed);
    let first = one.hold(what);
    let second = other.hold(what);
    let refused = one.hold(what).is_none();
    let full = counts();
    let watch = first
        .as_ref()
        .and_then(|held| held.another(Held::InotifyWatches));
    let watches = (one.held(Held::InotifyWatches), one.held(what));
    drop(second);
    let again = one.hold(what).is_some();
    LIMIT.store(restore, Ordering::Relaxed);
    if first.is_none() || !refused || full != [1, 1, 2] {
        return TestResult::Fail("two are allowed in a namespace, and each is counted once");
    }
    if watch.is_none() || watches != (1, 1) {
        return TestResult::Fail("a watch goes to the user of its instance, in a count of its own");
    }
    if !again {
        return TestResult::Fail("one that is gone still counted");
    }
    drop((first, watch));
    if counts() != [0; 3] || owner.held(Held::InotifyWatches) != 0 {
        return TestResult::Fail("a count was not given back");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_ucounts_hold_up_to_the_sysctl);
