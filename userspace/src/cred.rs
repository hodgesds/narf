// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): include/linux/cred.h (`struct
// cred`), kernel/cred.c (`init_cred`, `copy_creds`, `prepare_creds`,
// `commit_creds`), kernel/exit.c (`release_task`).

//! Task credentials: Linux `struct cred`.
//!
//! A [`Cred`] never changes once it is published. Every
//! [`Task`](crate::task::Task) holds its own counted reference to one. Clone
//! and fork copy the reference ([`share`]), so the threads of a process start
//! out with one object. A change makes a new object and replaces the
//! reference of the calling thread alone ([`update`], `prepare_creds` and
//! `commit_creds`): setuid(2) is per thread in the kernel, and libc carries it
//! to the other threads itself.
//!
//! The reference is the task's and goes with it. A main thread that exits
//! before the others, and any process nobody has waited for yet, still answers
//! for its process with the credentials it had.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::handlers::Caps;
use crate::keyring::CredKeys;
use crate::landlock::Domain;
use crate::ucounts::{Counted, Held, Holding, Ucounts};

/// The user and group ids of a [`Cred`], kernel-global (`kuid_t`, `kgid_t`).
/// The default is root, as in `init_cred`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UidGid {
    /// Real uid/gid.
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// Effective uid/gid (geteuid/getegid).
    pub(crate) euid: u32,
    pub(crate) egid: u32,
    /// Saved set-user-ID / set-group-ID (`struct cred`'s `suid`/`sgid`).
    ///
    /// This is not bookkeeping for `getresuid` alone — it is an INPUT to
    /// the permission rule. `kernel/sys.c::__sys_setuid` lets a caller
    /// WITHOUT CAP_SETUID switch only to `old->uid` or `new->suid`, which
    /// is precisely how a set-uid program drops privilege and later
    /// regains it. Reporting the effective id in this slot (the previous
    /// behaviour) made that rule unstatable.
    pub(crate) suid: u32,
    pub(crate) sgid: u32,
    /// Filesystem uid/gid (setfsuid/setfsgid). Tracks the effective id
    /// unless overridden by setfs*id.
    pub(crate) fsuid: u32,
    pub(crate) fsgid: u32,
}

/// `cred_jar`: a new credential is a copy (`prepare_creds`), and the memory cgroup of the task
/// that makes it is charged for it.
pub(crate) struct CredMemory {
    _charge: narf_memory::KernelCharge,
}

impl Clone for CredMemory {
    fn clone(&self) -> Self {
        Self {
            _charge: narf_memory::KernelCharge::current_anyway(size_of::<Cred>() as u64),
        }
    }
}

/// What a task may do. Immutable once published.
#[derive(Clone)]
pub(crate) struct Cred {
    pub(crate) ids: UidGid,
    pub(crate) caps: Caps,
    /// What the real uid has in this user namespace. [`update`] keeps it right.
    pub(crate) ucounts: Ucounts,
    /// Supplementary groups (`group_info`); `None` for an empty list.
    pub(crate) groups: Option<Arc<[u32]>>,
    /// The keyrings (`CONFIG_KEYS`).
    pub(crate) keys: CredKeys,
    /// `None` for the initial user namespace.
    #[cfg(feature = "container")]
    pub(crate) user_ns: Option<Arc<crate::namespaces::UserNamespace>>,
    /// `landlock_cred(cred)->domain`; `None` when not restricted. Only
    /// [`set_landlock`] changes it, for other threads too.
    landlock: Option<Arc<Domain>>,
    /// Who pays for this.
    _memory: CredMemory,
}

/// `init_cred`: what a task has before anything gave it a credential.
static INIT_CRED: Cred = Cred {
    ids: UidGid {
        uid: 0,
        gid: 0,
        euid: 0,
        egid: 0,
        suid: 0,
        sgid: 0,
        fsuid: 0,
        fsgid: 0,
    },
    caps: Caps::boot(),
    ucounts: Ucounts::ROOT,
    groups: None,
    keys: CredKeys::NONE,
    #[cfg(feature = "container")]
    user_ns: None,
    landlock: None,
    _memory: CredMemory {
        _charge: narf_memory::KernelCharge::NONE,
    },
};

/// A task's reference to its credential (`task_struct::real_cred`).
pub(crate) struct CredSlot(IrqSafeSpinLock<Slot>);

struct Slot {
    /// `None` is [`INIT_CRED`], which the process count leaves out.
    cred: Option<Arc<Cred>>,
    /// The task is released and no longer counts as one of its user's.
    released: bool,
}

impl CredSlot {
    /// The slot of the new task `tid`, with what was set for that id before
    /// the task existed, and its effective uid and gid.
    pub(crate) fn new(tid: u64) -> (Self, (u32, u32)) {
        let cred = with_unbound(|unbound| unbound.remove(&tid)).flatten();
        let ids = cred.as_deref().unwrap_or(&INIT_CRED).ids;
        let slot = Self(IrqSafeSpinLock::new(Slot {
            cred,
            released: false,
        }));
        (slot, (ids.euid, ids.egid))
    }

    /// `release_task`: the task stops counting against RLIMIT_NPROC. Its
    /// credential stays for whoever still holds the task.
    pub(crate) fn release(&self) {
        let mut slot = self.0.lock();
        if !slot.released {
            slot.released = true;
            count(slot.cred.as_deref(), None);
        }
    }
}

/// A clone that failed before its task could run never reaches `release_task`.
impl Drop for CredSlot {
    fn drop(&mut self) {
        self.release();
    }
}

/// Credentials of ids without a `Task`: boot, and system-call tests.
static UNBOUND: IrqSafeSpinLock<BTreeMap<u64, Arc<Cred>>> = IrqSafeSpinLock::new(BTreeMap::new());
/// Entries in [`UNBOUND`], written under its lock, so that a task's creation
/// and the lookups that find nothing skip the lock.
static UNBOUND_LEN: AtomicUsize = AtomicUsize::new(0);

/// Run `f` on the credentials without a task, unless there are none.
fn with_unbound<R>(f: impl FnOnce(&mut BTreeMap<u64, Arc<Cred>>) -> R) -> Option<R> {
    if UNBOUND_LEN.load(Ordering::Acquire) == 0 {
        return None;
    }
    let mut unbound = UNBOUND.lock();
    let result = f(&mut unbound);
    UNBOUND_LEN.store(unbound.len(), Ordering::Release);
    Some(result)
}

/// Move one task from its old user's process count to its new one's. Called
/// with the lock that guards the task's reference held, so the count never
/// disagrees with the credentials.
fn count(old: Option<&Cred>, new: Option<&Cred>) {
    let (old, new) = (old.map(|c| &c.ucounts), new.map(|c| &c.ucounts));
    if old == new {
        return;
    }
    if let Some(user) = new {
        user.add(Counted::Tasks);
    }
    if let Some(user) = old {
        user.sub(Counted::Tasks);
    }
}

/// `set_cred_ucounts`.
fn set_ucounts(cred: &mut Cred) {
    cred.ucounts = ucounts_of(cred, cred.ids.uid);
}

/// What `uid` has in the user namespace of `cred`.
fn ucounts_of(cred: &Cred, uid: u32) -> Ucounts {
    #[cfg(feature = "container")]
    let (ns, above) = match cred.user_ns.as_deref() {
        Some(ns) if !ns.is_initial() => (ns.id(), ns.above()),
        _ => (0, None),
    };
    #[cfg(not(feature = "container"))]
    let (ns, above) = (0, None);
    if cred.ucounts.is(ns, uid) {
        cred.ucounts.clone()
    } else {
        Ucounts::of(ns, uid, above)
    }
}

/// `inc_ucount(current_user_ns(), current_euid(), what)`, for what `task` makes.
/// `None` is -EMFILE or -ENOSPC, as the caller has it.
pub(crate) fn hold(task: u64, what: Held) -> Option<Holding> {
    let cred = snapshot(task);
    ucounts_of(&cred, cred.ids.euid).hold(what)
}

/// The credential of `task`; `None` is [`INIT_CRED`].
fn get(task: u64) -> Option<Arc<Cred>> {
    crate::task::with_task_local(task, |t| t.cred.0.lock().cred.clone())
        .unwrap_or_else(|| with_unbound(|unbound| unbound.get(&task).cloned()).flatten())
}

/// `get_task_cred`: the credential of `task` as it is now, to answer several
/// questions from one object.
pub(crate) fn snapshot(task: u64) -> Arc<Cred> {
    get(task).unwrap_or_else(|| Arc::new(INIT_CRED.clone()))
}

/// The credential a file was opened with (`file::f_cred`).
#[derive(Clone)]
pub(crate) struct FileCred(Option<Arc<Cred>>);

impl FileCred {
    /// `get_cred(current_cred())`, for a file that `task` is opening.
    pub(crate) fn of(task: u64) -> Self {
        Self(get(task))
    }

    /// `file->f_cred == current_cred()`: the same object, not equal values. A
    /// task that has changed its credential since is no longer the opener,
    /// and nor is another process that was handed the descriptor. A forked
    /// child still counts while it shares its parent's credential, which
    /// Linux copies at fork: the two are equal, so nothing is gained by it.
    pub(crate) fn is_current(&self, task: u64) -> bool {
        match (&self.0, &get(task)) {
            (None, None) => true,
            (Some(opener), Some(current)) => Arc::ptr_eq(opener, current),
            _ => false,
        }
    }

    /// `file->f_cred->user_ns`; `None` for the initial user namespace.
    #[cfg(feature = "container")]
    pub(crate) fn user_ns(&self) -> Option<&Arc<crate::namespaces::UserNamespace>> {
        self.0.as_ref()?.user_ns.as_ref()
    }

    /// `file_ns_capable(file, &init_user_ns, cap)`.
    pub(crate) fn capable(&self, cap: u32) -> bool {
        let cred = self.0.as_deref().unwrap_or(&INIT_CRED);
        #[cfg(feature = "container")]
        if cred.user_ns.as_ref().is_some_and(|ns| !ns.is_initial()) {
            return false;
        }
        cred.caps.effective & (1u64 << cap) != 0
    }
}

/// Read `task`'s credential. `read` runs with a spin lock held, so it should
/// only copy something small out; [`groups`] is for the list. That spares the
/// threads of a process a shared reference count.
pub(crate) fn read<R>(task: u64, read: impl Fn(&Cred) -> R) -> R {
    crate::task::with_task_local(task, |t| {
        read(t.cred.0.lock().cred.as_deref().unwrap_or(&INIT_CRED))
    })
    .or_else(|| with_unbound(|unbound| unbound.get(&task).map(|cred| read(cred))).flatten())
    .unwrap_or_else(|| read(&INIT_CRED))
}

/// The user that `task` counts for (`task_ucounts`), from an interrupt: no
/// reference to the task or its credential is taken. `None` if it is gone.
pub(crate) fn ucounts_irq(task: u64) -> Option<Ucounts> {
    crate::task::with_task_ref(task, |t| {
        let slot = t.cred.0.lock();
        slot.cred.as_deref().unwrap_or(&INIT_CRED).ucounts.clone()
    })
    .or_else(|| with_unbound(|unbound| Some(unbound.get(&task)?.ucounts.clone())).flatten())
}

/// The supplementary groups of `task`.
pub(crate) fn groups(task: u64) -> Option<Arc<[u32]>> {
    get(task)?.groups.clone()
}

/// `commit_creds`: make `next` the credential of `task`.
fn publish(task: u64, next: Option<Arc<Cred>>) {
    let old = exchange(task, |_| next);
    // Outside the lock: it may be the last reference to a user namespace.
    drop(old);
}

/// Replace the credential of `task` by what `next` makes of it, and return the
/// one it had. `next` runs with a spin lock held.
fn exchange(
    task: u64,
    next: impl FnOnce(Option<&Arc<Cred>>) -> Option<Arc<Cred>>,
) -> Option<Arc<Cred>> {
    let mut next = Some(next);
    let old = crate::task::with_task_local(task, |t| exchange_of(t, next.take()));
    match (old, next) {
        (None, Some(next)) => exchange_unbound(task, next),
        (old, _) => old.flatten(),
    }
}

/// [`exchange`] for the task `t`.
fn exchange_of(
    t: &crate::task::Task,
    next: Option<impl FnOnce(Option<&Arc<Cred>>) -> Option<Arc<Cred>>>,
) -> Option<Arc<Cred>> {
    let mut slot = t.cred.0.lock();
    let next = next.and_then(|next| next(slot.cred.as_ref()));
    if !slot.released {
        count(slot.cred.as_deref(), next.as_deref());
    }
    let ids = next.as_deref().unwrap_or(&INIT_CRED).ids;
    t.cache_effective_ids((ids.euid, ids.egid));
    core::mem::replace(&mut slot.cred, next)
}

fn exchange_unbound(
    task: u64,
    next: impl FnOnce(Option<&Arc<Cred>>) -> Option<Arc<Cred>>,
) -> Option<Arc<Cred>> {
    let mut unbound = UNBOUND.lock();
    let next = next(unbound.get(&task));
    count(unbound.get(&task).map(Arc::as_ref), next.as_deref());
    let old = match next {
        Some(next) => unbound.insert(task, next),
        None => unbound.remove(&task),
    };
    UNBOUND_LEN.store(unbound.len(), Ordering::Release);
    old
}

/// [`publish`] for a credential that was made from an earlier one of `task`.
/// Another thread may have changed the Landlock domain since
/// (`landlock_restrict_self(LANDLOCK_RESTRICT_SELF_TSYNC)`); that must not be
/// undone.
fn publish_change(task: u64, next: Cred) {
    let mut next = Arc::new(next);
    let old = exchange(task, |current| {
        let domain = current.and_then(|current| current.landlock.as_ref());
        if next.landlock.as_ref().map(Arc::as_ptr) != domain.map(Arc::as_ptr) {
            // Nobody else has seen it yet, so there is one reference.
            if let Some(next) = Arc::get_mut(&mut next) {
                next.landlock = domain.cloned();
            }
        }
        Some(next)
    });
    drop(old);
}

/// The Landlock domain of `task` (`landlock_get_task_domain`).
pub(crate) fn landlock(task: u64) -> Option<Arc<Domain>> {
    read(task, |cred| cred.landlock.clone())
}

/// Ask something about the domain of `task`, without a reference to it: for
/// code that may not close a file. `ask` runs with a spin lock held.
pub(crate) fn with_landlock<R>(task: u64, ask: impl Fn(Option<&Arc<Domain>>) -> R) -> R {
    read(task, |cred| ask(cred.landlock.as_ref()))
}

fn in_domain(current: Option<&Arc<Cred>>, domain: Option<Arc<Domain>>) -> Option<Arc<Cred>> {
    let mut next = current.map_or(&INIT_CRED, Arc::as_ref).clone();
    next.landlock = domain;
    Some(Arc::new(next))
}

/// Put the calling `task` into `domain`. Returns the credential that had the
/// domain before, to be dropped where files may be closed.
pub(crate) fn set_landlock(task: u64, domain: Option<Arc<Domain>>) -> Option<Arc<Cred>> {
    exchange(task, |current| in_domain(current, domain))
}

/// [`set_landlock`] for another thread of the process. `None` if it is gone:
/// then nothing is left behind for its id.
pub(crate) fn set_thread_landlock(
    thread: u64,
    domain: Option<Arc<Domain>>,
) -> Option<Option<Arc<Cred>>> {
    crate::task::with_task_local(thread, |t| {
        exchange_of(
            t,
            Some(|current: Option<&Arc<Cred>>| in_domain(current, domain)),
        )
    })
}

/// Give `task` a changed copy of its credential (`prepare_creds`, then
/// `commit_creds`). `change` runs without a lock and may look anything up.
///
/// As in Linux, a task's credential is changed only by itself, or while it
/// cannot run: before a child starts, and for a main thread that an exec
/// brings back.
pub(crate) fn update(task: u64, change: impl FnOnce(&mut Cred)) {
    // Kept until the end, so that nothing it has is let go under a lock.
    let old = snapshot(task);
    let mut next = Cred::clone(&old);
    change(&mut next);
    set_ucounts(&mut next);
    publish_change(task, next);
}

/// [`update`] for a system call that the task itself makes: one that gives it
/// another effective or file system id, or a capability it did not have, also
/// makes its memory private to root and forgets the parent-death signal
/// (`commit_creds`).
pub(crate) fn commit(task: u64, change: impl FnOnce(&mut Cred)) {
    let old = snapshot(task);
    let mut next = Cred::clone(&old);
    change(&mut next);
    set_ucounts(&mut next);
    // Before the new credential is there: who may trace the task with it must
    // find it private already.
    if old.is_left_by(&next) {
        crate::handlers::forget_trust(task);
    }
    next.keys.follow_ids(&old.ids, &next.ids);
    publish_change(task, next);
}

impl Cred {
    /// Tells `user_ns` from every other user namespace.
    pub(crate) fn user_ns_id(&self) -> u64 {
        #[cfg(feature = "container")]
        {
            use crate::namespaces::init_ns_id;
            (self.user_ns.as_ref()).map_or(init_ns_id::USER, |ns| ns.id())
        }
        #[cfg(not(feature = "container"))]
        {
            0
        }
    }

    /// The test in `commit_creds`.
    fn is_left_by(&self, next: &Self) -> bool {
        let ids = |cred: &Self| {
            let ids = cred.ids;
            (ids.euid, ids.egid, ids.fsuid, ids.fsgid)
        };
        ids(self) != ids(next) || !self.covers(next)
    }

    /// `cred_cap_issubset(self, next)`. Every capability in a user namespace is
    /// no more than what its owner has in the parent.
    fn covers(&self, next: &Self) -> bool {
        #[cfg(feature = "container")]
        {
            use crate::namespaces::UserNamespace;
            let id = |ns: Option<&Arc<UserNamespace>>| {
                ns.filter(|ns| !ns.is_initial()).map_or(0, |ns| ns.id())
            };
            let own = id(self.user_ns.as_ref());
            if own != id(next.user_ns.as_ref()) {
                let mut ns = next.user_ns.as_ref();
                while let Some((inner, parent)) = ns.and_then(|ns| Some((ns, ns.parent()?))) {
                    if own == id(Some(parent)) && inner.owner_uid() == self.ids.euid {
                        return true;
                    }
                    ns = Some(parent);
                }
                return false;
            }
        }
        next.caps.permitted & !self.caps.permitted == 0
    }
}

/// `copy_creds`: `to` gets `from`'s credential, the same object.
pub(crate) fn share(from: u64, to: u64) {
    loop {
        let cred = get(from);
        publish(to, cred.clone());
        // Another thread of the process may have put both into a domain in the
        // meantime ([`set_landlock`]), and `to` is out of it again now.
        let now = get(from);
        if now.as_ref().map(Arc::as_ptr) == cred.as_ref().map(Arc::as_ptr) {
            return;
        }
    }
}

/// The id `task` is gone. Only an id without a `Task` has anything left
/// here; a task's credential goes with the task.
pub(crate) fn forget_unbound(task: u64) {
    drop(with_unbound(|unbound| {
        let gone = unbound.remove(&task);
        count(gone.as_deref(), None);
        gone
    }));
}

fn all_ids() -> Vec<u64> {
    let mut ids = crate::task::task_ids();
    let unbound = narf_lib::sync::lock_with_room(|| UNBOUND.lock(), &mut ids, |u| u.len());
    ids.extend(unbound.keys());
    drop(unbound);
    ids
}

/// Back to boot: every task has [`INIT_CRED`]. The kernel-test harness boots
/// the same tables again for every case.
pub(crate) fn reset_all() {
    for task in all_ids() {
        publish(task, None);
    }
}

/// Test hook: change the credential of every task that has its own.
#[doc(hidden)]
pub(crate) fn update_all(change: impl Fn(&mut Cred)) {
    for task in all_ids() {
        if get(task).is_some() {
            update(task, &change);
        }
    }
}

/// How many tasks have the real uid `uid`, counted one by one: the definition
/// the maintained process count must agree with.
#[doc(hidden)]
pub(crate) fn __test_count(uid: u32) -> u64 {
    let has_uid = |&task: &u64| get(task).is_some_and(|cred| cred.ids.uid == uid);
    all_ids().iter().filter(|task| has_uid(task)).count() as u64
}
