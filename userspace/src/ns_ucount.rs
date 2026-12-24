// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-user namespace counts against `max_*_namespaces` (#4120).
//!
//! Linux `kernel/ucount.c` counts each namespace a user creates
//! against that user's `ucounts`, bounded by the
//! `/proc/sys/user/max_<kind>_namespaces` sysctls (default
//! `INT_MAX`); creation past the limit fails `-ENOSPC`. The sysctl
//! surface and the generic ucount charging exist; this module is
//! the namespace-kind accounting core: the kind table with its
//! sysctl names, per-(uid, kind) counts, and charge/release with
//! the limit check at charge time. Both creation paths charge
//! here: `unshare(2)` and `clone(2)`/`clone3(2)` via
//! [`charge_for_flags`], but for user namespaces: those are counted for as long
//! as they exist, in [`crate::ucounts`].

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

/// A namespace kind with a `max_*_namespaces` sysctl.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NsKind {
    /// `CLONE_NEWUSER`.
    User,
    /// `CLONE_NEWPID`.
    Pid,
    /// `CLONE_NEWNET`.
    Net,
    /// `CLONE_NEWNS` (mount).
    Mnt,
    /// `CLONE_NEWUTS`.
    Uts,
    /// `CLONE_NEWIPC`.
    Ipc,
    /// `CLONE_NEWCGROUP`.
    Cgroup,
    /// `CLONE_NEWTIME`.
    Time,
}

impl NsKind {
    /// Every kind, in sysctl-table order.
    pub const ALL: [NsKind; 8] = [
        NsKind::User,
        NsKind::Pid,
        NsKind::Net,
        NsKind::Mnt,
        NsKind::Uts,
        NsKind::Ipc,
        NsKind::Cgroup,
        NsKind::Time,
    ];

    /// The `/proc/sys/user/` file bounding this kind.
    pub const fn sysctl_name(self) -> &'static str {
        match self {
            NsKind::User => "max_user_namespaces",
            NsKind::Pid => "max_pid_namespaces",
            NsKind::Net => "max_net_namespaces",
            NsKind::Mnt => "max_mnt_namespaces",
            NsKind::Uts => "max_uts_namespaces",
            NsKind::Ipc => "max_ipc_namespaces",
            NsKind::Cgroup => "max_cgroup_namespaces",
            NsKind::Time => "max_time_namespaces",
        }
    }

    fn index(self) -> usize {
        match self {
            NsKind::User => 0,
            NsKind::Pid => 1,
            NsKind::Net => 2,
            NsKind::Mnt => 3,
            NsKind::Uts => 4,
            NsKind::Ipc => 5,
            NsKind::Cgroup => 6,
            NsKind::Time => 7,
        }
    }
}

/// Linux default for every `max_*_namespaces`: `INT_MAX`.
pub const DEFAULT_LIMIT: i64 = i32::MAX as i64;

#[derive(Clone, Copy, Debug)]
struct Entry {
    uid: u32,
    counts: [i64; 8],
}

/// Per-user namespace counts plus the sysctl limits.
#[derive(Clone, Debug)]
pub struct NsUcounts {
    limits: [i64; 8],
    entries: Vec<Entry>,
}

impl Default for NsUcounts {
    fn default() -> Self {
        Self::new()
    }
}

impl NsUcounts {
    /// Empty counts, Linux default limits.
    pub fn new() -> Self {
        Self {
            limits: [DEFAULT_LIMIT; 8],
            entries: Vec::new(),
        }
    }

    /// Current limit for `kind`.
    pub fn limit(&self, kind: NsKind) -> i64 {
        self.limits[kind.index()]
    }

    /// Store a sysctl value. Linux clamps to `0..=INT_MAX`; a
    /// negative store is `-EINVAL`, modelled as `false`.
    pub fn set_limit(&mut self, kind: NsKind, value: i64) -> bool {
        if !(0..=DEFAULT_LIMIT).contains(&value) {
            return false;
        }
        self.limits[kind.index()] = value;
        true
    }

    /// How many `kind` namespaces `uid` currently holds.
    pub fn count(&self, uid: u32, kind: NsKind) -> i64 {
        self.entries
            .iter()
            .find(|e| e.uid == uid)
            .map_or(0, |e| e.counts[kind.index()])
    }

    /// Charge one new `kind` namespace to `uid`. `false` is
    /// Linux's `-ENOSPC`: the count already reaches the limit
    /// (a limit of 0 therefore refuses every creation, which is
    /// how unprivileged namespace creation is switched off).
    pub fn charge(&mut self, uid: u32, kind: NsKind) -> bool {
        if self.count(uid, kind) >= self.limit(kind) {
            return false;
        }
        let entry = match self.entries.iter_mut().find(|e| e.uid == uid) {
            Some(e) => e,
            None => {
                self.entries.push(Entry {
                    uid,
                    counts: [0; 8],
                });
                self.entries.last_mut().expect("just pushed")
            }
        };
        entry.counts[kind.index()] += 1;
        true
    }

    /// Release one `kind` namespace held by `uid` (namespace
    /// teardown). Releasing an uncharged namespace is a no-op,
    /// never a negative count.
    pub fn release(&mut self, uid: u32, kind: NsKind) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.uid == uid) {
            let c = &mut e.counts[kind.index()];
            *c = (*c - 1).max(0);
        }
    }
}

/// Process-global counts charged by the creation paths.
static GLOBAL: IrqSafeSpinLock<Option<NsUcounts>> = IrqSafeSpinLock::new(None);

impl NsKind {
    /// Ucount index matching the sysctl table order in
    /// `narf_filesystem::procfs::stubs::ucount_max`.
    pub const fn ucount_index(self) -> usize {
        match self {
            NsKind::User => 0,
            NsKind::Pid => 1,
            NsKind::Net => 2,
            NsKind::Mnt => 3,
            NsKind::Ipc => 4,
            NsKind::Uts => 5,
            NsKind::Cgroup => 6,
            NsKind::Time => 7,
        }
    }
}

/// Charge one creation of `kind` by real `uid` against `limit`
/// (the current sysctl value). `false` is `-ENOSPC`.
pub fn charge_global(uid: u32, kind: NsKind, limit: i64) -> bool {
    let mut global = GLOBAL.lock();
    let counts = global.get_or_insert_with(NsUcounts::new);
    counts.set_limit(kind, limit);
    counts.charge(uid, kind)
}

/// The kinds of namespaces that are counted here, by the `CLONE_NEW*` flag that
/// makes one.
const BY_FLAG: [(u64, NsKind); 7] = [
    (0x2000_0000, NsKind::Pid),
    (0x4000_0000, NsKind::Net),
    (0x0002_0000, NsKind::Mnt),
    (0x0800_0000, NsKind::Ipc),
    (0x0400_0000, NsKind::Uts),
    (0x0200_0000, NsKind::Cgroup),
    (0x0000_0080, NsKind::Time),
];

/// Charge every namespace kind named by `flags` (`CLONE_NEW*`, but for
/// CLONE_NEWUSER)
/// for real `uid` against the live `max_*_namespaces` sysctls,
/// rolling back on the first refusal. `false` is `-ENOSPC`
/// (Linux `inc_ucount` in `create_new_namespaces` /
/// `unshare_nsproxy_namespaces`).
pub fn charge_for_flags(uid: u32, flags: u64) -> bool {
    let mut charged: [Option<NsKind>; BY_FLAG.len()] = [None; BY_FLAG.len()];
    for (i, (flag, kind)) in BY_FLAG.into_iter().enumerate() {
        if flags & flag == 0 {
            continue;
        }
        let limit = narf_filesystem::procfs::stubs::ucount_max(kind.ucount_index());
        if !charge_global(uid, kind, limit) {
            for kind in charged.into_iter().flatten() {
                release_global(uid, kind);
            }
            return false;
        }
        charged[i] = Some(kind);
    }
    true
}

/// Undo [`charge_for_flags`], for namespaces that are not made after all.
pub fn release_for_flags(uid: u32, flags: u64) {
    for (flag, kind) in BY_FLAG {
        if flags & flag != 0 {
            release_global(uid, kind);
        }
    }
}

/// Release a charge made by [`charge_global`]: rollback, or a time namespace
/// that is gone.
pub fn release_global(uid: u32, kind: NsKind) {
    if let Some(counts) = GLOBAL.lock().as_mut() {
        counts.release(uid, kind);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysctl_names() {
        assert_eq!(NsKind::User.sysctl_name(), "max_user_namespaces");
        assert_eq!(NsKind::Time.sysctl_name(), "max_time_namespaces");
        assert_eq!(NsKind::ALL.len(), 8);
    }

    #[test]
    fn limit_enforced_per_uid_and_kind() {
        let mut u = NsUcounts::new();
        assert!(u.set_limit(NsKind::User, 2));
        assert!(u.charge(1000, NsKind::User));
        assert!(u.charge(1000, NsKind::User));
        assert!(!u.charge(1000, NsKind::User), "third exceeds limit 2");
        assert!(u.charge(1001, NsKind::User), "other uid unaffected");
        assert!(u.charge(1000, NsKind::Net), "other kind unaffected");
        u.release(1000, NsKind::User);
        assert!(u.charge(1000, NsKind::User));
        assert_eq!(u.count(1000, NsKind::User), 2);
    }

    #[test]
    fn zero_limit_refuses_and_bad_stores_rejected() {
        let mut u = NsUcounts::new();
        assert!(u.set_limit(NsKind::Net, 0));
        assert!(!u.charge(0, NsKind::Net));
        assert!(!u.set_limit(NsKind::Net, -1));
        assert!(!u.set_limit(NsKind::Net, DEFAULT_LIMIT + 1));
        assert_eq!(u.limit(NsKind::Net), 0);
    }

    #[test]
    fn release_never_negative() {
        let mut u = NsUcounts::new();
        u.release(42, NsKind::Pid);
        assert_eq!(u.count(42, NsKind::Pid), 0);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_ns_ucount() -> TestResult {
        let mut u = NsUcounts::new();
        u.set_limit(NsKind::User, 1);
        if !u.charge(7, NsKind::User) || u.charge(7, NsKind::User) {
            return TestResult::Fail("namespace limit not enforced");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/ns-ucount", smoke_ns_ucount);
}
