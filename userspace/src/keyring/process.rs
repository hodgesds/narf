// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): security/keys/process_keys.c,
// security/keys/persistent.c, kernel/cred.c (`copy_creds`,
// `prepare_exec_creds`), security/keys/keyctl.c (`keyctl_session_to_parent`).

//! The keyrings of threads, processes, sessions and users, and what a serial
//! number in a system call stands for.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::mutex::Mutex;
use narf_lib::sync::IrqSafeSpinLock;

use super::key::{
    self, owner, possessor, Index, Key, Kind, Need, Quota, State, ALL, CONSTRUCTING, LINK, READ,
    SEARCH, SETATTR, VIEW, WRITE,
};
use super::request::Auth;
use super::ring::{self, exclusive, KeyRef, Search, Wanted};
use crate::cred::Cred;
use crate::errno::*;
use crate::handlers::current_task_id;

/// The keyrings of a credential (the `CONFIG_KEYS` part of `struct cred`).
#[derive(Clone, Debug)]
pub(crate) struct CredKeys {
    thread: Option<Arc<Key>>,
    process: Option<Arc<Key>>,
    session: Option<Arc<Key>>,
    /// `request_key_auth`: the authority that the task has assumed.
    pub(super) authority: Option<Arc<Key>>,
    /// `jit_keyring`: where `request_key(2)` links a key that it had made.
    pub(super) default_ring: DefaultRing,
}

impl CredKeys {
    /// `init_cred`.
    pub(crate) const NONE: Self = Self {
        thread: None,
        process: None,
        session: None,
        authority: None,
        default_ring: DefaultRing::Default,
    };

    /// `prepare_exec_creds`: the new program starts without the keyrings of
    /// the thread and the process.
    pub(crate) fn leave_program(&mut self) {
        self.thread = None;
        self.process = None;
    }

    /// `set_cred_user_ns`: an authority is worth nothing in another namespace.
    #[cfg(feature = "container")]
    pub(crate) fn enter_user_ns(&mut self) {
        self.authority = None;
    }

    /// `key_fsuid_changed` and `key_fsgid_changed`.
    pub(crate) fn follow_ids(&self, old: &crate::cred::UidGid, new: &crate::cred::UidGid) {
        let Some(ring) = &self.thread else {
            return;
        };
        if old.fsuid != new.fsuid {
            ring.set_uid(new.fsuid);
        }
        if old.fsgid != new.fsgid {
            ring.set_gid(new.fsgid);
        }
    }

    /// What `call_sbin_request_key` starts its program with.
    pub(super) fn of_helper(session: Arc<Key>) -> Self {
        Self {
            session: Some(session),
            default_ring: DefaultRing::Thread,
            ..Self::NONE
        }
    }

    pub(super) fn thread(&self) -> Option<&Arc<Key>> {
        self.thread.as_ref()
    }

    pub(super) fn process(&self) -> Option<&Arc<Key>> {
        self.process.as_ref()
    }

    pub(super) fn session(&self) -> Option<&Arc<Key>> {
        self.session.as_ref()
    }
}

/// `KEY_REQKEY_DEFL_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DefaultRing {
    Default = 0,
    Thread = 1,
    Process = 2,
    Session = 3,
    User = 4,
    UserSession = 5,
    Requestor = 7,
}

impl DefaultRing {
    /// 6 is `KEY_REQKEY_DEFL_GROUP_KEYRING`, which Linux never had.
    pub(super) fn from_user(value: i32) -> Result<Self, i64> {
        Ok(match value {
            0 => Self::Default,
            1 => Self::Thread,
            2 => Self::Process,
            3 => Self::Session,
            4 => Self::User,
            5 => Self::UserSession,
            7 => Self::Requestor,
            _ => return Err(EINVAL),
        })
    }
}

// ── user namespaces ──────────────────────────────────────────────

/// The keyrings that a user namespace keeps for its users.
#[derive(Debug)]
pub(crate) struct NsKeyrings {
    /// `user_keyring_register`.
    users: IrqSafeSpinLock<Option<Arc<Key>>>,
    /// `persistent_keyring_register`.
    persistent: IrqSafeSpinLock<Option<Arc<Key>>>,
}

impl NsKeyrings {
    pub(crate) const fn new() -> Self {
        Self {
            users: IrqSafeSpinLock::new(None),
            persistent: IrqSafeSpinLock::new(None),
        }
    }
}

static INITIAL_NS: NsKeyrings = NsKeyrings::new();

/// Test hook: the initial user namespace has no keyrings yet.
pub(super) fn reset() {
    let users = INITIAL_NS.users.lock().take();
    let persistent = INITIAL_NS.persistent.lock().take();
    drop((users, persistent));
}

/// `keyring_sem`: a user gets one keyring of each kind, whoever asks first.
static REGISTERS: Mutex<()> = Mutex::new(());

/// The user namespace of `cred`, unless it is the initial one.
#[cfg(feature = "container")]
fn user_ns(cred: &Cred) -> Option<&crate::namespaces::UserNamespace> {
    cred.user_ns.as_deref().filter(|ns| !ns.is_initial())
}

/// The registers of `cred`'s user namespace, and who made that.
fn registers(cred: &Cred) -> (&NsKeyrings, u32) {
    #[cfg(feature = "container")]
    if let Some(ns) = user_ns(cred) {
        return (ns.keyrings(), ns.owner_uid());
    }
    let _ = cred;
    (&INITIAL_NS, 0)
}

/// 0 for the initial user namespace.
pub(super) fn ns_id(cred: &Cred) -> u64 {
    #[cfg(feature = "container")]
    if let Some(ns) = user_ns(cred) {
        return ns.id();
    }
    let _ = cred;
    0
}

/// `from_kuid`, which is `(uid_t)-1` for a user that the namespace has not.
pub(super) fn from_kuid(cred: &Cred, uid: u32) -> u32 {
    #[cfg(feature = "container")]
    if let Some(ns) = user_ns(cred) {
        return ns.translate_uid_from_host(uid).unwrap_or(u32::MAX);
    }
    let _ = cred;
    uid
}

/// `from_kgid`.
fn from_kgid(cred: &Cred, gid: u32) -> u32 {
    #[cfg(feature = "container")]
    if let Some(ns) = user_ns(cred) {
        return ns.translate_gid_from_host(gid).unwrap_or(u32::MAX);
    }
    let _ = cred;
    gid
}

/// `kuid_has_mapping`.
pub(super) fn has_uid(cred: &Cred, uid: u32) -> bool {
    from_kuid(cred, uid) != u32::MAX
}

/// `overflowuid` and `overflowgid`.
const OVERFLOW: u32 = 65534;

/// `from_kuid_munged`.
pub(super) fn show_uid(cred: &Cred, uid: u32) -> u32 {
    match from_kuid(cred, uid) {
        u32::MAX => OVERFLOW,
        uid => uid,
    }
}

/// `from_kgid_munged`. A key without a group has one that is mapped nowhere.
pub(super) fn show_gid(cred: &Cred, gid: u32) -> u32 {
    match from_kgid(cred, gid) {
        u32::MAX => OVERFLOW,
        gid => gid,
    }
}

// ── the keyrings of a user ───────────────────────────────────────

/// `_uid.N` and `_uid_ses.N`.
pub(super) struct UserRings {
    pub(super) user: Arc<Key>,
    pub(super) session: Arc<Key>,
}

/// The keyring `description` in the register `reg`.
fn registered(reg: &Arc<Key>, description: &str, cred: &Cred) -> Result<KeyRef, i64> {
    let index = Index::new(Kind::Keyring, description.as_bytes());
    ring::search(
        &KeyRef {
            key: reg.clone(),
            possessed: true,
        },
        &Search {
            wanted: Wanted::Named(&index),
            cred,
            usable: true,
            skip_expired: false,
            recurse: false,
        },
    )
}

/// `look_up_user_keyrings`: the default keyrings of `cred`'s real uid, made
/// when first asked for.
pub(super) fn user_rings(cred: &Cred) -> Result<UserRings, i64> {
    let (rings, ns_owner) = registers(cred);
    let ns = ns_id(cred);
    let uid = from_kuid(cred, cred.ids.uid);
    let _serial = exclusive(&REGISTERS);
    let reg = rings.users.lock().clone();
    let reg = match reg {
        Some(reg) => reg,
        None => {
            // `get_user_register`.
            let perm = possessor(WRITE | SEARCH) | owner(VIEW | READ);
            let spec = ring::spec_of_user(ns_owner, perm, Quota::Within);
            let reg = ring::alloc(b".user_reg", &spec, ns, None)?;
            *rings.users.lock() = Some(reg.clone());
            reg
        }
    };
    let mut spec = ring::spec_of_user(
        cred.ids.uid,
        possessor(ALL & !SETATTR) | owner(ALL),
        Quota::Within,
    );
    spec.of_user = true;
    let name = format!("_uid.{uid}");
    let user = match registered(&reg, &name, cred) {
        Ok(found) => found.key,
        Err(EAGAIN) => ring::alloc(name.as_bytes(), &spec, ns, Some(&reg))?,
        Err(errno) => return Err(errno),
    };
    let name = format!("_uid_ses.{uid}");
    let session = match registered(&reg, &name, cred) {
        Ok(found) => found.key,
        Err(EAGAIN) => {
            let session = ring::alloc(name.as_bytes(), &spec, ns, None)?;
            ring::link(&session, &user)?;
            ring::link(&reg, &session)?;
            session
        }
        Err(errno) => return Err(errno),
    };
    Ok(UserRings { user, session })
}

/// `get_user_session_keyring_rcu`: the user's default session keyring, if it
/// is there already.
fn user_session(cred: &Cred) -> Option<Arc<Key>> {
    let reg = registers(cred).0.users.lock().clone()?;
    let name = format!("_uid_ses.{}", from_kuid(cred, cred.ids.uid));
    registered(&reg, &name, cred).ok().map(|found| found.key)
}

/// `key_get_persistent`: the keyring that `uid` keeps from login to login,
/// linked into `into`.
pub(super) fn persistent(cred: &Cred, uid: u32, into: &Arc<Key>) -> Result<Arc<Key>, i64> {
    let (rings, _) = registers(cred);
    let ns = ns_id(cred);
    let perm = possessor(ALL & !SETATTR) | owner(VIEW | READ);
    let index = Index::new(
        Kind::Keyring,
        format!("_persistent.{}", from_kuid(cred, uid)).as_bytes(),
    );
    let (found, created) = {
        let _serial = exclusive(&REGISTERS);
        let reg = rings.persistent.lock().clone();
        let reg = match reg {
            Some(reg) => reg,
            None => {
                let spec = ring::spec(0, 0, perm, Quota::Outside);
                let reg = ring::alloc(b".persistent_register", &spec, ns, None)?;
                *rings.persistent.lock() = Some(reg.clone());
                reg
            }
        };
        let current = ring::begin(&reg, &index)?.current();
        match current {
            Some(ring) => (ring, false),
            None => {
                let spec = ring::spec_of_user(uid, perm, Quota::Outside);
                (
                    ring::alloc(&index.description, &spec, ns, Some(&reg))?,
                    true,
                )
            }
        }
    };
    let linked = found
        .permits(true, cred, Need::Rights(LINK))
        .and_then(|()| ring::link(into, &found));
    if linked.is_ok() || created {
        found.set_timeout(narf_filesystem::procfs::keys::persistent_expiry());
    }
    linked.map(|()| found)
}

// ── the keyrings of a task ───────────────────────────────────────

/// `install_thread_keyring_to_cred`.
fn new_thread_ring(cred: &Cred) -> Result<Arc<Key>, i64> {
    own_ring("_tid", cred, owner(VIEW), Quota::Overrun)
}

fn own_ring(name: &str, cred: &Cred, for_owner: u32, quota: Quota) -> Result<Arc<Key>, i64> {
    let perm = possessor(ALL) | for_owner;
    let spec = ring::spec(cred.ids.uid, cred.ids.gid, perm, quota);
    ring::alloc(name.as_bytes(), &spec, ns_id(cred), None)
}

/// The thread keyring of `task`, whose credential is `cred`.
pub(super) fn thread_ring(task: u64, cred: &Cred) -> Result<Arc<Key>, i64> {
    if let Some(ring) = cred.keys.thread() {
        return Ok(ring.clone());
    }
    let ring = new_thread_ring(cred)?;
    crate::cred::update(task, |cred| cred.keys.thread = Some(ring.clone()));
    Ok(ring)
}

/// `install_process_keyring`. The other threads of the process share it only
/// if they start later: a credential is changed by its own thread alone.
pub(super) fn process_ring(task: u64, cred: &Cred) -> Result<Arc<Key>, i64> {
    if let Some(ring) = cred.keys.process() {
        return Ok(ring.clone());
    }
    let ring = own_ring("_pid", cred, owner(VIEW), Quota::Overrun)?;
    crate::cred::update(task, |cred| cred.keys.process = Some(ring.clone()));
    Ok(ring)
}

/// `key_session_mutex`: two tasks that join a session keyring by the same new
/// name get the same one.
static SESSIONS: Mutex<()> = Mutex::new(());

/// `join_session_keyring`.
pub(super) fn join_session(task: u64, cred: &Cred, name: Option<&[u8]>) -> Result<Arc<Key>, i64> {
    let join = |ring: &Arc<Key>| {
        let ring = Some(ring.clone());
        crate::cred::update(task, |cred| cred.keys.session = ring);
    };
    let Some(name) = name else {
        // The first session of all is free, or a user at the limit could not
        // log in.
        let quota = match cred.keys.session() {
            Some(_) => Quota::Within,
            None => Quota::Overrun,
        };
        let ring = own_ring("_ses", cred, owner(VIEW | READ), quota)?;
        join(&ring);
        return Ok(ring);
    };
    let _serial = exclusive(&SESSIONS);
    let ring = match ring::find_named(name, cred) {
        Ok(ring) => ring,
        Err(ENOKEY) => {
            let perm = possessor(ALL) | owner(VIEW | READ | LINK);
            let spec = ring::spec(cred.ids.uid, cred.ids.gid, perm, Quota::Within);
            ring::alloc(name, &spec, ns_id(cred), None)?
        }
        Err(errno) => return Err(errno),
    };
    if !cred
        .keys
        .session()
        .is_some_and(|own| Arc::ptr_eq(own, &ring))
    {
        join(&ring);
    }
    Ok(ring)
}

/// The keyring half of `copy_creds`, once `child` has the credential of
/// `parent` and before it runs. A thread gets a keyring of its own if the
/// thread that made it has one, and a process neither that nor the process
/// keyring.
pub(crate) fn fork(child: u64, thread: bool) {
    let (has_thread, has_process) = crate::cred::read(child, |cred| {
        (cred.keys.thread.is_some(), cred.keys.process.is_some())
    });
    if !has_thread && (thread || !has_process) {
        return;
    }
    let own = match thread {
        true => new_thread_ring(&crate::cred::snapshot(child)).ok(),
        false => None,
    };
    crate::cred::update(child, |cred| {
        cred.keys.thread = own;
        if !thread {
            cred.keys.process = None;
        }
    });
}

// ── a session for the parent ─────────────────────────────────────

/// `key_change_session_keyring` work: the session keyring that a child gave to
/// a task (`KEYCTL_SESSION_TO_PARENT`). Linux runs the work before the parent
/// is back in user space. Here the parent takes it up in [`settle`], which
/// comes before everything that its session keyring makes a difference to.
static GIFTS: IrqSafeSpinLock<BTreeMap<u64, Arc<Key>>> = IrqSafeSpinLock::new(BTreeMap::new());
/// Entries in [`GIFTS`], written under its lock.
static GIFT_COUNT: AtomicUsize = AtomicUsize::new(0);

fn with_gifts<R>(f: impl FnOnce(&mut BTreeMap<u64, Arc<Key>>) -> R) -> R {
    let mut gifts = GIFTS.lock();
    let result = f(&mut gifts);
    GIFT_COUNT.store(gifts.len(), Ordering::Release);
    result
}

/// `task` joins the last session keyring that a child gave it.
pub(crate) fn settle(task: u64) {
    if GIFT_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    if let Some(ring) = with_gifts(|gifts| gifts.remove(&task)) {
        crate::cred::update(task, |cred| cred.keys.session = Some(ring));
    }
}

/// `task` is gone and joins nothing any more.
pub(crate) fn forget(task: u64) {
    if GIFT_COUNT.load(Ordering::Acquire) != 0 {
        drop(with_gifts(|gifts| gifts.remove(&task)));
    }
}

/// `keyctl_session_to_parent`.
pub(super) fn session_to_parent(task: u64, cred: &Cred) -> Result<(), i64> {
    let ring = lookup(SESSION, false, false, Need::Rights(LINK))?.key;
    let pid = crate::handlers::task_to_pid_raw(task).unwrap_or(task);
    let parent = crate::handlers::parent_of_get(pid).ok_or(EPERM)?;
    let parent_pid = crate::handlers::task_to_pid_raw(parent).unwrap_or(parent);
    if parent_pid <= 1 || crate::handlers::thread_group_live_count(parent_pid) != 1 {
        return Err(EPERM);
    }
    let theirs = crate::cred::snapshot(parent);
    // What it has joined, or is about to.
    let session =
        with_gifts(|gifts| gifts.get(&parent).cloned()).or_else(|| theirs.keys.session().cloned());
    if session.as_ref().is_some_and(|own| Arc::ptr_eq(own, &ring)) {
        return Ok(());
    }
    // `cred_ids_allow_control`: none of its ids is anybody else's.
    let (own, ids) = (&cred.ids, &theirs.ids);
    let same = [ids.uid, ids.euid, ids.suid] == [own.euid; 3]
        && [ids.gid, ids.egid, ids.sgid] == [own.egid; 3];
    if !same || ring.uid() != own.euid || session.is_some_and(|session| session.uid() != own.euid) {
        return Err(EPERM);
    }
    let old = with_gifts(|gifts| gifts.insert(parent, ring));
    drop(old);
    // A task that exits first gives its children away and then forgets its
    // gifts. This one may have come after that.
    if crate::handlers::parent_of_get(pid) != Some(parent) {
        forget(parent);
        return Err(EPERM);
    }
    Ok(())
}

// ── searches ─────────────────────────────────────────────────────

/// `search_cred_keyrings_rcu`: the thread's keyring, then the process's, then
/// the session's or the user's default session.
pub(super) fn search_cred(search: &Search<'_>) -> Result<KeyRef, i64> {
    let keys = &search.cred.keys;
    let session = keys.session.clone().or_else(|| user_session(search.cred));
    let mut missing = None;
    let mut refused = EAGAIN;
    let rings = [keys.thread.clone(), keys.process.clone(), session];
    for key in rings.into_iter().flatten() {
        let ring = KeyRef {
            key,
            possessed: true,
        };
        match ring::search(&ring, search) {
            Ok(found) => return Ok(found),
            Err(EAGAIN) => {
                missing.get_or_insert(EAGAIN);
            }
            // A negative key says more than none at all.
            Err(ENOKEY) => missing = Some(ENOKEY),
            Err(errno) => refused = errno,
        }
    }
    Err(missing.unwrap_or(refused))
}

/// The authority that `cred` has assumed, unless it has ended.
pub(super) fn authority(cred: &Cred) -> Option<Arc<Auth>> {
    let key = cred.keys.authority.as_ref()?;
    key.validate().ok()?;
    key.authority()
}

/// `search_process_keyrings_rcu`: also the keyrings of the task that a key is
/// being made for.
pub(super) fn search_process(search: &Search<'_>) -> Result<KeyRef, i64> {
    let own = match search_cred(search) {
        Ok(found) => return Ok(found),
        Err(errno) => errno,
    };
    let mut theirs = EACCES;
    if search.kind() != Kind::Authority {
        if let Some(auth) = authority(search.cred) {
            let search = Search {
                cred: &auth.cred,
                ..*search
            };
            match search_cred(&search) {
                Ok(found) => return Ok(found),
                Err(errno) => theirs = errno,
            }
        }
    }
    Err(match (own, theirs) {
        (ENOKEY, _) | (_, ENOKEY) => ENOKEY,
        (EACCES, _) => theirs,
        _ => own,
    })
}

/// Whether `cred` holds `key` through one of its keyrings, whatever state the
/// key is in.
fn possesses(cred: &Cred, key: &Arc<Key>) -> bool {
    search_process(&holding(cred, key)).is_ok()
}

/// The search for one key by whoever may hold it.
pub(super) fn holding<'a>(cred: &'a Cred, key: &'a Arc<Key>) -> Search<'a> {
    Search {
        wanted: Wanted::This(key),
        cred,
        usable: false,
        skip_expired: false,
        recurse: true,
    }
}

// ── what a number stands for ─────────────────────────────────────

/// `KEY_SPEC_*`.
pub(super) const THREAD: i32 = -1;
pub(super) const PROCESS: i32 = -2;
pub(super) const SESSION: i32 = -3;
pub(super) const USER: i32 = -4;
pub(super) const USER_SESSION: i32 = -5;
pub(super) const GROUP: i32 = -6;
pub(super) const AUTHORITY: i32 = -7;
pub(super) const REQUESTOR: i32 = -8;
/// The keyrings for the signatures of BPF programs, dm-verity and fs-verity,
/// down to this one.
const FS_VERITY: i32 = -11;

/// `wait_for_key_construction`. A signal ends the wait with `ERESTARTSYS` if
/// it is `interruptible`.
pub(super) fn wait_constructed(key: &Key, interruptible: bool) -> Result<(), i64> {
    if let (true, Some(constructed)) = (key.has(CONSTRUCTING), key.constructed()) {
        let task = current_task_id();
        let signalled = || interruptible && crate::handlers::has_interrupting_signal(task);
        let slept = crate::user_task::own_stack_wait(
            true,
            || !key.has(CONSTRUCTING) || signalled(),
            |waker| {
                let _ = constructed.arm(task, 1, waker);
                if interruptible {
                    crate::handlers::register_signal_waker(task, waker.clone());
                }
            },
        );
        constructed.disarm(task);
        if interruptible {
            crate::handlers::drop_signal_waker(task);
        }
        if !slept || key.has(CONSTRUCTING) {
            return Err(ERESTARTSYS);
        }
    }
    if let State::Negative(errno) = key.state() {
        return Err(errno);
    }
    key.validate()
}

/// `lookup_user_key` for the calling task: the key that `id` stands for, if the
/// caller may do `need` with it. `create` makes a keyring of the caller that is
/// not there yet (`KEY_LOOKUP_CREATE`), and `partial` takes a key without
/// contents too (`KEY_LOOKUP_PARTIAL`).
pub(super) fn lookup(id: i32, create: bool, partial: bool, need: Need) -> Result<KeyRef, i64> {
    let task = current_task_id();
    let cred = crate::cred::snapshot(task);
    let keys = &cred.keys;
    let (key, possessed) = match id {
        THREAD if create => (thread_ring(task, &cred)?, true),
        THREAD => (keys.thread.clone().ok_or(ENOKEY)?, true),
        PROCESS if create => (process_ring(task, &cred)?, true),
        PROCESS => (keys.process.clone().ok_or(ENOKEY)?, true),
        SESSION => (session_ring(task, &cred, create).map_err(|_| ENOKEY)?, true),
        USER => (user_rings(&cred).map_err(|_| ENOKEY)?.user, true),
        USER_SESSION => (user_rings(&cred).map_err(|_| ENOKEY)?.session, true),
        AUTHORITY => (keys.authority.clone().ok_or(ENOKEY)?, true),
        REQUESTOR => {
            let key = keys.authority.as_ref().ok_or(ENOKEY)?;
            let auth = key.authority().ok_or(EKEYREVOKED)?;
            (auth.into_ring.clone().ok_or(ENOKEY)?, true)
        }
        FS_VERITY..GROUP => return Err(ENOKEY),
        ..=0 => return Err(EINVAL),
        serial => {
            let key = key::find(serial)?;
            let possessed = possesses(&cred, &key);
            (key, possessed)
        }
    };
    let found = KeyRef { key, possessed };
    let key = &found.key;
    if need != Need::Unlink {
        // The caller of these two looks at the state for itself.
        let forgiving = matches!(need, Need::Authority | Need::Later);
        if partial {
            if need != Need::Later {
                key.validate()?;
            }
        } else {
            match wait_constructed(key, true) {
                Err(errno) if errno == ERESTARTSYS || !forgiving => return Err(errno),
                _ => {}
            }
            if key.state() == State::Uninstantiated {
                return Err(EIO);
            }
        }
    }
    found.permits(&cred, need)?;
    Ok(found)
}

/// The session keyring of `task`. To add something, a task needs one of its
/// own: the user's default session is every session's.
fn session_ring(task: u64, cred: &Cred, create: bool) -> Result<Arc<Key>, i64> {
    match cred.keys.session() {
        Some(ring) if !(create && ring.of_user) => Ok(ring.clone()),
        Some(_) => join_session(task, cred, None),
        None => {
            let default = user_rings(cred)?.session;
            match create {
                true => join_session(task, cred, None),
                false => Ok(default),
            }
        }
    }
}
