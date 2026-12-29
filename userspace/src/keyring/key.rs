// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): security/keys/key.c,
// security/keys/permission.c, security/keys/user_defined.c,
// include/linux/key.h.

//! One key: what it is called, whose it is, who may do what with it and what
//! it holds. Also the index of all keys by serial number, and what each user
//! has of them.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicI64, AtomicU32, AtomicU64, Ordering};

use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;
use zeroize::Zeroizing;

use super::request::Auth;
use crate::cred::Cred;
use crate::errno::*;

/// `KEY_MAX_DESC_SIZE`, the terminator included.
pub(super) const MAX_DESCRIPTION: usize = 4096;
/// `KEYQUOTA_LINK_BYTES`: what a link costs the owner of the keyring.
pub(super) const LINK_BYTES: usize = 4;
/// `INVALID_GID`: the key belongs to no group.
pub(super) const NO_GROUP: u32 = u32::MAX;
/// [`Key::named_in`] of a key that is on no list.
pub(super) const NO_NAMESPACE: u64 = u64::MAX;
/// `TIME64_MAX`: the key does not expire.
pub(super) const NEVER: i64 = i64::MAX;

// ── permissions ──────────────────────────────────────────────────

/// The six rights of `key_perm_t`, as they stand in each of its four bytes.
pub(super) const VIEW: u32 = 0x01;
pub(super) const READ: u32 = 0x02;
pub(super) const WRITE: u32 = 0x04;
pub(super) const SEARCH: u32 = 0x08;
pub(super) const LINK: u32 = 0x10;
pub(super) const SETATTR: u32 = 0x20;
pub(super) const ALL: u32 = 0x3f;

/// `rights` for whoever possesses the key (`KEY_POS_*`).
pub(super) const fn possessor(rights: u32) -> u32 {
    rights << 24
}

/// `rights` for the key's owner (`KEY_USR_*`).
pub(super) const fn owner(rights: u32) -> u32 {
    rights << 16
}

/// `enum key_need_perm`: what the caller is about to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Need {
    /// All of these rights.
    Rights(u32),
    /// `KEY_NEED_UNLINK`: the right that counts is the one on the keyring.
    Unlink,
    /// `KEY_AUTHTOKEN_OVERRIDE`: the caller is about to instantiate the key.
    Authority,
    /// `KEY_DEFER_PERM_CHECK`: the caller checks for itself.
    Later,
}

// ── types ────────────────────────────────────────────────────────

/// `struct key_type`. Keyrings sort first: a keyring lists those in it
/// without looking at the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    Keyring,
    User,
    /// Like [`Kind::User`], but user space never gets it back.
    Logon,
    /// `.request_key_auth`: the right to instantiate another key.
    Authority,
}

impl Kind {
    /// `key_type_lookup`: the types that user space can name.
    pub(super) fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"keyring" => Some(Kind::Keyring),
            b"user" => Some(Kind::User),
            b"logon" => Some(Kind::Logon),
            _ => None,
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Kind::Keyring => "keyring",
            Kind::User => "user",
            Kind::Logon => "logon",
            Kind::Authority => ".request_key_auth",
        }
    }

    /// The type has a `read` operation.
    pub(super) fn reads(self) -> bool {
        self != Kind::Logon
    }

    /// The type has an `update` operation.
    pub(super) fn updates(self) -> bool {
        matches!(self, Kind::User | Kind::Logon)
    }

    /// What `key_create_or_update` and `construct_alloc_key` give a new key.
    pub(super) fn default_perm(self) -> u32 {
        let mut rights = VIEW | SEARCH | LINK | SETATTR;
        if self.reads() {
            rights |= READ;
        }
        if self == Kind::Keyring || self.updates() {
            rights |= WRITE;
        }
        possessor(rights) | owner(VIEW)
    }

    /// `preparse`: what `data` becomes in a key of this type.
    pub(super) fn parse(self, data: Zeroizing<Vec<u8>>) -> Result<Payload, i64> {
        match self {
            Kind::User | Kind::Logon if (1..=32767).contains(&data.len()) => {
                Ok(Payload::Data(Arc::new(data)))
            }
            Kind::Keyring if data.is_empty() => Ok(Payload::None),
            _ => Err(EINVAL),
        }
    }
}

/// `struct keyring_index_key`: a keyring holds one key of each.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Index {
    pub(super) kind: Kind,
    pub(super) description: Arc<[u8]>,
}

impl Index {
    pub(super) fn new(kind: Kind, description: &[u8]) -> Self {
        Self {
            kind,
            description: Arc::from(description),
        }
    }
}

// ── the key ──────────────────────────────────────────────────────

/// What a key holds, besides the links of a keyring.
pub(super) enum Payload {
    None,
    /// Shared with whoever reads it, so that nobody copies it under the lock.
    Data(Arc<Zeroizing<Vec<u8>>>),
    Authority(Arc<Auth>),
}

/// The part of a key that its lock guards (`key->sem`).
///
/// Lock order: the key service's mutexes, then a keyring, then a key that is
/// no keyring, then [`INDEX`], [`USERS`] and the list of names. Two keyrings
/// at once only in `ring::shift`, the lower serial number first. Nothing here
/// sleeps.
pub(super) struct Body {
    /// Whose quota the key counts against (`key->user`). The owner that the
    /// permissions go by can be another: that of a thread keyring follows the
    /// thread's file system uid.
    user: u32,
    /// What it counts there.
    quota: usize,
    /// The share of it that the contents have (`key->datalen`).
    pub(super) data_len: usize,
    pub(super) payload: Payload,
    /// The links of a keyring.
    pub(super) links: BTreeMap<Index, Arc<Key>>,
    /// `restrict_link_reject`: nothing more is linked here. No type of ours
    /// has a restriction of its own (`lookup_restriction`).
    pub(super) sealed: bool,
}

/// `KEY_FLAG_REVOKED`.
pub(super) const REVOKED: u32 = 1;
/// `KEY_FLAG_INVALIDATED`.
pub(super) const INVALIDATED: u32 = 2;
/// `KEY_FLAG_USER_CONSTRUCT`: somebody has been asked for the contents.
pub(super) const CONSTRUCTING: u32 = 4;

/// `key_read_state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum State {
    Uninstantiated,
    Positive,
    /// There is no such key, and this is the error that says so.
    Negative(i64),
}

/// A key. What a permission check or a search looks at is atomic, so that
/// neither takes the lock of a key.
pub(super) struct Key {
    pub(super) serial: i32,
    pub(super) index: Index,
    uid: AtomicU32,
    gid: AtomicU32,
    perm: AtomicU32,
    /// Wall-clock seconds.
    expiry: AtomicI64,
    /// 0 uninstantiated, 1 positive, or the errno of a negative key below 0.
    state: AtomicI32,
    flags: AtomicU32,
    in_quota: bool,
    /// `KEY_FLAG_UID_KEYRING`: one of a user's two default keyrings.
    pub(super) of_user: bool,
    pub(super) body: IrqSafeSpinLock<Body>,
    /// The user namespace whose list has the name of this keyring.
    pub(super) named_in: AtomicU64,
    /// Its place among the keyrings of that name there, the oldest first.
    pub(super) named_at: AtomicU64,
    /// Level 1 once the key is constructed. `None` if nobody was asked to.
    constructed: Option<Readiness>,
}

impl core::fmt::Debug for Key {
    /// Neither the contents nor the name.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Key")
            .field("serial", &self.serial)
            .field("kind", &self.index.kind)
            .finish_non_exhaustive()
    }
}

/// How a new key counts against its owner's quota (`KEY_ALLOC_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Quota {
    /// `KEY_ALLOC_IN_QUOTA`.
    Within,
    /// `KEY_ALLOC_QUOTA_OVERRUN`: it counts, and is made all the same.
    Overrun,
    /// `KEY_ALLOC_NOT_IN_QUOTA`.
    Outside,
}

/// What [`Key::alloc`] needs besides the name.
#[derive(Clone, Copy)]
pub(super) struct Spec {
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) perm: u32,
    pub(super) quota: Quota,
    pub(super) of_user: bool,
    pub(super) constructing: bool,
}

impl Spec {
    /// The key that `cred` makes for itself.
    pub(super) fn by(cred: &Cred, kind: Kind) -> Self {
        Self {
            uid: cred.ids.fsuid,
            gid: cred.ids.fsgid,
            perm: kind.default_perm(),
            quota: Quota::Within,
            of_user: false,
            constructing: false,
        }
    }
}

/// `ktime_get_real_seconds`.
pub(super) fn now() -> i64 {
    narf_scheduler::narf_time::now_wall().secs
}

impl Key {
    /// `key_alloc`: a key without contents that nothing links to yet.
    pub(super) fn alloc(index: Index, spec: &Spec) -> Result<Arc<Self>, i64> {
        let description = &*index.description;
        if description.is_empty() || description.len() >= MAX_DESCRIPTION {
            return Err(EINVAL);
        }
        // `logon_vet_description`: "service:name".
        if index.kind == Kind::Logon
            && !matches!(description.iter().position(|&b| b == b':'), Some(1..))
        {
            return Err(EINVAL);
        }
        let in_quota = spec.quota != Quota::Outside;
        let quota = description.len() + 1;
        with_users(spec.uid, |usage| {
            if in_quota {
                let (keys, bytes) = narf_filesystem::procfs::keys::quota_of(spec.uid);
                if spec.quota == Quota::Within
                    && (usage.quota_keys + 1 > keys || usage.quota_bytes + quota > bytes)
                {
                    return Err(EDQUOT);
                }
                usage.quota_keys += 1;
                usage.quota_bytes += quota;
            }
            usage.keys += 1;
            Ok(())
        })?;
        let key = Arc::new(Self {
            serial: reserve_serial(),
            index,
            uid: AtomicU32::new(spec.uid),
            gid: AtomicU32::new(spec.gid),
            perm: AtomicU32::new(spec.perm),
            expiry: AtomicI64::new(NEVER),
            state: AtomicI32::new(0),
            flags: AtomicU32::new(if spec.constructing { CONSTRUCTING } else { 0 }),
            in_quota,
            of_user: spec.of_user,
            body: IrqSafeSpinLock::new(Body {
                user: spec.uid,
                quota: if in_quota { quota } else { 0 },
                data_len: 0,
                payload: Payload::None,
                links: BTreeMap::new(),
                sealed: false,
            }),
            named_in: AtomicU64::new(NO_NAMESPACE),
            named_at: AtomicU64::new(0),
            constructed: spec.constructing.then(|| Readiness::new(0)),
        });
        INDEX.lock().insert(key.serial, Arc::downgrade(&key));
        Ok(key)
    }

    pub(super) fn is_ring(&self) -> bool {
        self.index.kind == Kind::Keyring
    }

    pub(super) fn uid(&self) -> u32 {
        self.uid.load(Ordering::Relaxed)
    }

    pub(super) fn gid(&self) -> u32 {
        self.gid.load(Ordering::Relaxed)
    }

    /// `key_fsuid_changed`: the owner goes on, the quota stays.
    pub(super) fn set_uid(&self, uid: u32) {
        self.uid.store(uid, Ordering::Relaxed);
    }

    pub(super) fn set_gid(&self, gid: u32) {
        self.gid.store(gid, Ordering::Relaxed);
    }

    pub(super) fn perm(&self) -> u32 {
        self.perm.load(Ordering::Relaxed)
    }

    /// `keyctl_setperm_key` by the owner `uid`, or by whom `is_admin` says is
    /// above that.
    pub(super) fn set_perm(&self, perm: u32, uid: u32, is_admin: bool) -> Result<(), i64> {
        // Nobody else gets the key in between.
        let _body = self.body.lock();
        if self.uid() != uid && !is_admin {
            return Err(EACCES);
        }
        self.perm.store(perm, Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn expiry(&self) -> i64 {
        self.expiry.load(Ordering::Relaxed)
    }

    pub(super) fn is_in_quota(&self) -> bool {
        self.in_quota
    }

    /// `test_bit` for any of `flags`.
    pub(super) fn has(&self, flags: u32) -> bool {
        self.flags.load(Ordering::Acquire) & flags != 0
    }

    pub(super) fn state(&self) -> State {
        match self.state.load(Ordering::Acquire) {
            0 => State::Uninstantiated,
            errno if errno < 0 => State::Negative(-i64::from(errno)),
            _ => State::Positive,
        }
    }

    /// `key_validate`.
    pub(super) fn validate(&self) -> Result<(), i64> {
        if self.has(INVALIDATED) {
            return Err(ENOKEY);
        }
        if self.has(REVOKED) {
            return Err(EKEYREVOKED);
        }
        if self.has_expired(now()) {
            return Err(EKEYEXPIRED);
        }
        Ok(())
    }

    pub(super) fn has_expired(&self, now: i64) -> bool {
        now >= self.expiry()
    }

    /// `key_task_permission`.
    pub(super) fn permits(&self, possessed: bool, cred: &Cred, need: Need) -> Result<(), i64> {
        let Need::Rights(rights) = need else {
            return Ok(());
        };
        let perm = self.perm();
        let gid = self.gid();
        let in_group = || {
            gid != NO_GROUP
                && perm & (ALL << 8) != 0
                && (gid == cred.ids.fsgid || cred.groups.as_ref().is_some_and(|g| g.contains(&gid)))
        };
        let mut granted = if self.uid() == cred.ids.fsuid {
            perm >> 16
        } else if in_group() {
            perm >> 8
        } else {
            perm
        };
        if possessed {
            granted |= perm >> 24;
        }
        if granted & rights == rights {
            Ok(())
        } else {
            Err(EACCES)
        }
    }

    /// `key_payload_reserve`: the contents of the key are now `len` bytes.
    pub(super) fn reserve(&self, body: &mut Body, len: usize) -> Result<(), i64> {
        if self.in_quota && len != body.data_len {
            let next = body.quota - body.data_len + len;
            with_users(body.user, |usage| {
                let bytes = usage.quota_bytes - body.quota + next;
                let (_, limit) = narf_filesystem::procfs::keys::quota_of(body.user);
                if next > body.quota && bytes > limit {
                    return Err(EDQUOT);
                }
                usage.quota_bytes = bytes;
                Ok(())
            })?;
            body.quota = next;
        }
        body.data_len = len;
        Ok(())
    }

    /// The key gets its contents (`__key_instantiate_and_link` without the
    /// link). Whoever waits for them is woken by [`Key::wake`].
    pub(super) fn instantiate(&self, body: &mut Body, payload: Payload) -> Result<(), i64> {
        if self.state() != State::Uninstantiated {
            return Err(EBUSY);
        }
        if let Payload::Data(data) = &payload {
            self.reserve(body, data.len())?;
        }
        body.payload = payload;
        self.settle(body, 1);
        Ok(())
    }

    /// The key is a negative one with `error` for `timeout` seconds
    /// (`key_reject_and_link` without the link).
    pub(super) fn reject(&self, body: &mut Body, timeout: u32, error: i64) -> Result<(), i64> {
        if self.state() != State::Uninstantiated {
            return Err(EBUSY);
        }
        self.settle(body, -(error as i32));
        self.set_expiry(now().saturating_add(i64::from(timeout)));
        Ok(())
    }

    /// `mark_key_instantiated`, and no more construction.
    fn settle(&self, body: &Body, state: i32) {
        with_users(body.user, |usage| usage.instantiated += 1);
        self.state.store(state, Ordering::Release);
        self.flags.fetch_and(!CONSTRUCTING, Ordering::AcqRel);
    }

    /// `wake_up_bit(&key->flags, KEY_FLAG_USER_CONSTRUCT)`.
    pub(super) fn wake(&self) {
        if let Some(constructed) = &self.constructed {
            constructed.set(1, 0);
        }
    }

    pub(super) fn constructed(&self) -> Option<&Readiness> {
        self.constructed.as_ref()
    }

    /// `user_update`: new contents, which make a negative key a positive one
    /// and end its timeout.
    pub(super) fn update(&self, payload: Payload) -> Result<(), i64> {
        let old = {
            let mut body = self.body.lock();
            if let Payload::Data(data) = &payload {
                self.reserve(&mut body, data.len())?;
            }
            self.set_expiry(NEVER);
            self.state.store(1, Ordering::Release);
            core::mem::replace(&mut body.payload, payload)
        };
        drop(old);
        Ok(())
    }

    /// `key_revoke`: the contents are gone at once.
    pub(super) fn revoke(&self) {
        let mut body = self.body.lock();
        if self.flags.fetch_or(REVOKED, Ordering::AcqRel) & REVOKED != 0 {
            return;
        }
        let payload = core::mem::replace(&mut body.payload, Payload::None);
        let links = core::mem::take(&mut body.links);
        // Less than before is always granted.
        let _ = self.reserve(&mut body, 0);
        drop(body);
        drop((payload, links));
    }

    /// `key_invalidate`: nobody finds the key any more, and its links go.
    pub(super) fn invalidate(&self) {
        if self.flags.fetch_or(INVALIDATED, Ordering::AcqRel) & INVALIDATED == 0 {
            super::gc::schedule(0);
        }
    }

    /// `key_set_timeout`: `seconds` from now, or never for 0.
    pub(super) fn set_timeout(&self, seconds: u32) {
        self.set_expiry(match seconds {
            0 => NEVER,
            _ => now().saturating_add(i64::from(seconds)),
        });
    }

    fn set_expiry(&self, expiry: i64) {
        self.expiry.store(expiry, Ordering::Relaxed);
        if expiry != NEVER {
            super::gc::schedule(expiry.saturating_add(gc_delay()));
        }
    }

    /// `key_is_dead`: a keyring has no more use for a link to it at `now`.
    pub(super) fn is_dead(&self, now: i64) -> bool {
        self.has(INVALIDATED) || self.expiry().saturating_add(gc_delay()) <= now
    }

    /// The locked half of `keyctl_chown_key`: another owner, if there is room
    /// for the key in that one's quota, and another group. `may` says whether
    /// the caller may do that to the key as it is.
    pub(super) fn chown(
        &self,
        uid: Option<u32>,
        gid: Option<u32>,
        may: impl FnOnce(&Self) -> bool,
    ) -> Result<(), i64> {
        let mut body = self.body.lock();
        if !may(self) {
            return Err(EACCES);
        }
        if let Some(uid) = uid.filter(|&uid| uid != self.uid()) {
            self.change_owner(&mut body, uid)?;
        }
        if let Some(gid) = gid {
            self.set_gid(gid);
        }
        Ok(())
    }

    fn change_owner(&self, body: &mut Body, uid: u32) -> Result<(), i64> {
        let instantiated = usize::from(self.state() != State::Uninstantiated);
        let quota = body.quota;
        with_users(uid, |usage| {
            if self.in_quota {
                let (keys, bytes) = narf_filesystem::procfs::keys::quota_of(uid);
                if usage.quota_keys + 1 > keys || usage.quota_bytes + quota > bytes {
                    return Err(EDQUOT);
                }
                usage.quota_keys += 1;
                usage.quota_bytes += quota;
            }
            usage.keys += 1;
            usage.instantiated += instantiated;
            Ok(())
        })?;
        leave_user(body.user, instantiated, self.in_quota.then_some(quota));
        body.user = uid;
        self.set_uid(uid);
        Ok(())
    }

    /// The contents of a `user` or `logon` key.
    pub(super) fn data(&self) -> Option<Arc<Zeroizing<Vec<u8>>>> {
        match &self.body.lock().payload {
            Payload::Data(data) => Some(data.clone()),
            _ => None,
        }
    }

    /// What a `.request_key_auth` key stands for, until it is revoked.
    pub(super) fn authority(&self) -> Option<Arc<Auth>> {
        match &self.body.lock().payload {
            Payload::Authority(auth) => Some(auth.clone()),
            _ => None,
        }
    }
}

fn gc_delay() -> i64 {
    i64::from(narf_filesystem::procfs::keys::gc_delay())
}

impl Drop for Key {
    /// `key_put` of the last reference, and `key_gc_unused_keys`.
    fn drop(&mut self) {
        INDEX.lock().remove(&self.serial);
        if self.is_ring() {
            super::ring::forget_name(self);
        }
        let instantiated = usize::from(self.state() != State::Uninstantiated);
        let mut body = self.body.lock();
        leave_user(body.user, instantiated, self.in_quota.then_some(body.quota));
        let links = core::mem::take(&mut body.links);
        drop(body);
        // The keys that nothing else holds go one after the other. Each
        // dropping its own links would take more stack the deeper somebody
        // nests their keyrings.
        let mut unlinked: Vec<Arc<Key>> = links.into_values().collect();
        while let Some(key) = unlinked.pop() {
            if let Some(last) = Arc::into_inner(key) {
                let links = core::mem::take(&mut last.body.lock().links);
                unlinked.extend(links.into_values());
            }
        }
    }
}

// ── the index ────────────────────────────────────────────────────

/// `key_serial_tree`. A number is taken before its key exists, and until the
/// key is gone. Never drop a key with this held: that takes it too.
static INDEX: IrqSafeSpinLock<BTreeMap<i32, Weak<Key>>> = IrqSafeSpinLock::new(BTreeMap::new());

/// `key_alloc_serial`: a random number, so that nobody can tell from theirs
/// how many keys the others make.
fn reserve_serial() -> i32 {
    let mut random = [0u8; 4];
    narf_filesystem::csprng::fill(&mut random);
    let mut serial = ((u32::from_ne_bytes(random) >> 1) as i32).max(3);
    let mut index = INDEX.lock();
    while index.contains_key(&serial) {
        serial = serial.checked_add(1).unwrap_or(3);
    }
    index.insert(serial, Weak::new());
    serial
}

/// `key_lookup`.
pub(super) fn find(serial: i32) -> Result<Arc<Key>, i64> {
    let found = INDEX.lock().get(&serial).and_then(Weak::upgrade);
    found.ok_or(ENOKEY)
}

/// Every key there is, by serial number.
pub(super) fn all() -> Vec<Arc<Key>> {
    narf_lib::sync::snapshot_pre_reserved(
        || INDEX.lock(),
        |index| index.len(),
        |index, keys| keys.extend(index.values().filter_map(Weak::upgrade)),
    )
}

// ── the users ────────────────────────────────────────────────────

/// `struct key_user`.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Usage {
    pub(super) keys: usize,
    pub(super) instantiated: usize,
    pub(super) quota_keys: usize,
    pub(super) quota_bytes: usize,
}

/// `key_user_tree`: the users who have keys.
static USERS: IrqSafeSpinLock<BTreeMap<u32, Usage>> = IrqSafeSpinLock::new(BTreeMap::new());

fn with_users<R>(uid: u32, f: impl FnOnce(&mut Usage) -> R) -> R {
    let mut users = USERS.lock();
    let usage = users.entry(uid).or_default();
    let result = f(usage);
    if usage.keys == 0 {
        users.remove(&uid);
    }
    result
}

/// A key of `uid` is gone or goes to someone else.
fn leave_user(uid: u32, instantiated: usize, quota: Option<usize>) {
    with_users(uid, |usage| {
        usage.keys -= 1;
        usage.instantiated -= instantiated;
        if let Some(bytes) = quota {
            usage.quota_keys -= 1;
            usage.quota_bytes -= bytes;
        }
    });
}

/// Count a key of `bytes` bytes that lives outside this service for `uid`;
/// `false` when that is more than their quota.
pub(super) fn charge(uid: u32, bytes: usize) -> bool {
    let (max_keys, max_bytes) = narf_filesystem::procfs::keys::quota_of(uid);
    with_users(uid, |usage| {
        if usage.quota_keys + 1 > max_keys || usage.quota_bytes + bytes > max_bytes {
            return false;
        }
        usage.keys += 1;
        usage.instantiated += 1;
        usage.quota_keys += 1;
        usage.quota_bytes += bytes;
        true
    })
}

/// The key that [`charge`] counted is gone.
pub(super) fn uncharge(uid: u32, bytes: usize) {
    leave_user(uid, 1, Some(bytes));
}

/// What each user has, for `/proc/key-users`.
pub(super) fn usage() -> Vec<(u32, Usage)> {
    narf_lib::sync::snapshot_pre_reserved(
        || USERS.lock(),
        |users| users.len(),
        |users, usage| usage.extend(users.iter().map(|(&uid, &u)| (uid, u))),
    )
}
