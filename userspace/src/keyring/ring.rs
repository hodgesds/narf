// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): security/keys/keyring.c.

//! Keyrings: links, searches through nested keyrings, and names.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

use super::key::{
    Body, Index, Key, Kind, Need, Payload, Spec, State, INVALIDATED, LINK_BYTES, NO_GROUP,
    NO_NAMESPACE, REVOKED, SEARCH,
};
use crate::cred::Cred;
use crate::errno::*;

/// `KEYRING_SEARCH_MAX_DEPTH`.
const MAX_DEPTH: usize = 6;

/// `keyring_serialise_link_lock`: one link from a keyring to a keyring at a
/// time, so that two of them cannot close a circle together.
static RING_LINKS: Mutex<()> = Mutex::new(());

/// Take one of the key service's mutexes. No signal ends the wait.
pub(super) fn exclusive(mutex: &'static Mutex<()>) -> MutexGuard<'static, ()> {
    loop {
        if let Some(guard) = crate::handlers::poll_blocking(mutex.lock()) {
            return guard;
        }
    }
}

fn serialise(key: &Key) -> Option<MutexGuard<'static, ()>> {
    key.is_ring().then(|| exclusive(&RING_LINKS))
}

/// A key as somebody came to it (`key_ref_t`). Who holds it through one of
/// their own keyrings possesses it.
#[derive(Clone)]
pub(super) struct KeyRef {
    pub(super) key: Arc<Key>,
    pub(super) possessed: bool,
}

impl KeyRef {
    pub(super) fn permits(&self, cred: &Cred, need: Need) -> Result<(), i64> {
        self.key.permits(self.possessed, cred, need)
    }
}

// ── links ────────────────────────────────────────────────────────

/// A link about to be made (`assoc_array_edit`), with the keyring locked and
/// the link paid for. Dropped without [`Edit::finish`], it never was.
pub(super) struct Edit<'a> {
    ring: &'a Key,
    body: IrqSafeSpinLockGuard<'a, Body>,
    index: Index,
    /// It takes the place of another key of that name.
    displaces: bool,
    done: bool,
}

/// Room for a link by the name `index` in the locked keyring, paid for by its
/// owner. `true` if there is one already, which the new one displaces for free.
fn pay(ring: &Key, body: &mut Body, index: &Index) -> Result<bool, i64> {
    if ring.has(REVOKED) {
        return Err(EKEYREVOKED);
    }
    if body.links.contains_key(index) {
        return Ok(true);
    }
    let len = body.data_len + LINK_BYTES;
    ring.reserve(body, len)?;
    Ok(false)
}

/// The owner of the locked keyring gets back what `links` links cost.
fn refund(ring: &Key, body: &mut Body, links: usize) {
    let len = body.data_len.saturating_sub(links * LINK_BYTES);
    // Less than before is always granted.
    let _ = ring.reserve(body, len);
}

/// `__key_link_lock` and `__key_link_begin`.
pub(super) fn begin<'a>(ring: &'a Key, index: &Index) -> Result<Edit<'a>, i64> {
    if !ring.is_ring() {
        return Err(ENOTDIR);
    }
    let mut body = ring.body.lock();
    let displaces = pay(ring, &mut body, index)?;
    Ok(Edit {
        ring,
        body,
        index: index.clone(),
        displaces,
        done: false,
    })
}

impl Edit<'_> {
    /// `__key_link_check_restriction`.
    pub(super) fn check_seal(&self) -> Result<(), i64> {
        if self.body.sealed {
            Err(EPERM)
        } else {
            Ok(())
        }
    }

    /// `find_key_to_update`: the key that has the name now, if it still counts.
    pub(super) fn current(&self) -> Option<Arc<Key>> {
        let key = self.body.links.get(&self.index)?;
        (!key.has(INVALIDATED | REVOKED)).then(|| key.clone())
    }

    /// `__key_link`. The key that `key` takes the place of is the caller's to
    /// drop.
    pub(super) fn finish(mut self, key: Arc<Key>) -> Option<Arc<Key>> {
        self.done = true;
        let index = self.index.clone();
        self.body.links.insert(index, key)
    }
}

impl Drop for Edit<'_> {
    fn drop(&mut self) {
        if !self.done && !self.displaces {
            refund(self.ring, &mut self.body, 1);
        }
    }
}

/// `key_link`.
pub(super) fn link(ring: &Arc<Key>, key: &Arc<Key>) -> Result<(), i64> {
    if !ring.is_ring() {
        return Err(ENOTDIR);
    }
    let _serial = serialise(key);
    if key.is_ring() {
        // The search locks the keyrings itself.
        begin(ring, &key.index)?.check_seal()?;
        find_circle(ring, key)?;
    }
    let edit = begin(ring, &key.index)?;
    edit.check_seal()?;
    let displaced = edit.finish(key.clone());
    drop(displaced);
    Ok(())
}

/// Whether the locked keyring has a link to `key` itself, and not to another
/// key of its name.
fn has_link(body: &Body, key: &Arc<Key>) -> bool {
    body.links
        .get(&key.index)
        .is_some_and(|linked| Arc::ptr_eq(linked, key))
}

/// Take the link to `key` out of the locked keyring.
fn take(ring: &Key, body: &mut Body, key: &Arc<Key>) -> Result<Arc<Key>, i64> {
    if !has_link(body, key) {
        return Err(ENOENT);
    }
    let link = body.links.remove(&key.index).ok_or(ENOENT)?;
    refund(ring, body, 1);
    Ok(link)
}

/// `key_unlink`.
pub(super) fn unlink(ring: &Arc<Key>, key: &Arc<Key>) -> Result<(), i64> {
    if !ring.is_ring() {
        return Err(ENOTDIR);
    }
    let link = take(ring, &mut ring.body.lock(), key)?;
    drop(link);
    Ok(())
}

/// `key_move`. With `exclusive_name` a key of that name in `to` stays.
pub(super) fn shift(
    key: &Arc<Key>,
    from: &Arc<Key>,
    to: &Arc<Key>,
    exclusive_name: bool,
) -> Result<(), i64> {
    if Arc::ptr_eq(from, to) {
        return Ok(());
    }
    if !from.is_ring() || !to.is_ring() {
        return Err(ENOTDIR);
    }
    let _serial = serialise(key);
    if key.is_ring() {
        // As in `link`: everything but the circle first, for its error.
        drop(try_shift(key, from, to, exclusive_name, false)?);
        find_circle(to, key)?;
    }
    let displaced = try_shift(key, from, to, exclusive_name, true)?;
    drop(displaced);
    Ok(())
}

fn try_shift(
    key: &Arc<Key>,
    from: &Arc<Key>,
    to: &Arc<Key>,
    exclusive_name: bool,
    commit: bool,
) -> Result<Option<Arc<Key>>, i64> {
    // Two moves in opposite directions must not wait for each other. The locks
    // are released in the reverse order, or the first one's interrupts would
    // be back before the other is free.
    let is_first = from.serial < to.serial;
    let (first, second) = if is_first { (from, to) } else { (to, from) };
    let mut first = first.body.lock();
    let mut second = second.body.lock_nested(1);
    let (source, target): (&mut Body, &mut Body) = if is_first {
        (&mut first, &mut second)
    } else {
        (&mut second, &mut first)
    };
    if !has_link(source, key) {
        return Err(ENOENT);
    }
    let displaces = pay(to, target, &key.index)?;
    let refused = if exclusive_name && displaces {
        Some(EEXIST)
    } else if target.sealed {
        Some(EPERM)
    } else {
        None
    };
    if refused.is_some() || !commit {
        if !displaces {
            refund(to, target, 1);
        }
        return refused.map_or(Ok(None), Err);
    }
    // The link moves over, so nothing is dropped with the keyrings locked.
    let link = take(from, source, key)?;
    Ok(target.links.insert(key.index.clone(), link))
}

/// `keyring_clear`.
pub(super) fn clear(ring: &Arc<Key>) -> Result<(), i64> {
    if !ring.is_ring() {
        return Err(ENOTDIR);
    }
    let links = {
        let mut body = ring.body.lock();
        let links = core::mem::take(&mut body.links);
        // Less than before is always granted.
        let _ = ring.reserve(&mut body, 0);
        links
    };
    drop(links);
    Ok(())
}

/// `keyring_restrict` with `restrict_link_reject`.
pub(super) fn seal(ring: &Arc<Key>) -> Result<(), i64> {
    let mut body = ring.body.lock();
    if body.sealed {
        return Err(EEXIST);
    }
    body.sealed = true;
    Ok(())
}

/// `keyring_gc`: the links to keys that are dead at `now` go.
pub(super) fn collect(ring: &Arc<Key>, now: i64) {
    if ring.has(INVALIDATED | REVOKED) {
        return;
    }
    let dying = narf_lib::sync::snapshot_pre_reserved(
        || ring.body.lock(),
        |body| body.links.values().filter(|key| key.is_dead(now)).count(),
        |body, dying| {
            let links = body.links.iter().filter(|(_, key)| key.is_dead(now));
            dying.extend(links.map(|(index, _)| index.clone()));
        },
    );
    let mut dead = Vec::with_capacity(dying.len());
    let mut body = ring.body.lock();
    for index in &dying {
        // One that lives on may have been linked in its place.
        if body.links.get(index).is_some_and(|key| key.is_dead(now)) {
            dead.extend(body.links.remove(index));
        }
    }
    refund(ring, &mut body, dead.len());
    drop(body);
    drop(dead);
}

/// `keyring_alloc`: a keyring for `ns`, linked into `into` if that is given.
pub(super) fn alloc(
    description: &[u8],
    spec: &Spec,
    ns: u64,
    into: Option<&Arc<Key>>,
) -> Result<Arc<Key>, i64> {
    let ring = Key::alloc(Index::new(Kind::Keyring, description), spec)?;
    ring.instantiate(&mut ring.body.lock(), Payload::None)?;
    publish_name(&ring, ns);
    if let Some(into) = into {
        // Nothing links to it or from it yet, so there can be no circle.
        let displaced = begin(into, &ring.index)?.finish(ring.clone());
        drop(displaced);
    }
    Ok(ring)
}

/// What the kernel's own keyrings have for a [`Spec`].
pub(super) fn spec(uid: u32, gid: u32, perm: u32, quota: super::key::Quota) -> Spec {
    Spec {
        uid,
        gid,
        perm,
        quota,
        of_user: false,
        constructing: false,
    }
}

/// [`spec`] of a keyring that belongs to a user and to no group.
pub(super) fn spec_of_user(uid: u32, perm: u32, quota: super::key::Quota) -> Spec {
    spec(uid, NO_GROUP, perm, quota)
}

// ── searches ─────────────────────────────────────────────────────

/// What a search looks for.
#[derive(Clone, Copy)]
pub(super) enum Wanted<'a> {
    /// The key of this type and name (`key_default_cmp`).
    Named(&'a Index),
    /// This one key (`lookup_user_key_possessed`).
    This(&'a Arc<Key>),
}

impl Wanted<'_> {
    fn index(&self) -> &Index {
        match self {
            Wanted::Named(index) => index,
            Wanted::This(key) => &key.index,
        }
    }

    fn is(&self, key: &Arc<Key>) -> bool {
        match self {
            Wanted::Named(index) => key.index == **index,
            Wanted::This(wanted) => Arc::ptr_eq(wanted, key),
        }
    }
}

/// `struct keyring_search_context`.
#[derive(Clone, Copy)]
pub(super) struct Search<'a> {
    pub(super) wanted: Wanted<'a>,
    pub(super) cred: &'a Cred,
    /// `KEYRING_SEARCH_DO_STATE_CHECK`: only a key that is good for something.
    pub(super) usable: bool,
    /// `KEYRING_SEARCH_SKIP_EXPIRED`: an expired key is none at all.
    pub(super) skip_expired: bool,
    /// `KEYRING_SEARCH_RECURSE`.
    pub(super) recurse: bool,
}

impl Search<'_> {
    pub(super) fn kind(&self) -> Kind {
        self.wanted.index().kind
    }
}

struct Walk<'a> {
    search: &'a Search<'a>,
    possessed: bool,
    now: i64,
    /// Why there is no key: the last one that was not good enough.
    error: i64,
    seen: BTreeMap<i32, usize>,
}

/// `keyring_search_iterator`.
enum Look {
    Other,
    Skipped,
    Found,
}

impl Walk<'_> {
    fn look(&mut self, key: &Arc<Key>) -> Look {
        let search = self.search;
        if !search.wanted.is(key) {
            return Look::Other;
        }
        if search.usable {
            if key.has(INVALIDATED | REVOKED) {
                self.error = EKEYREVOKED;
                return Look::Skipped;
            }
            if key.has_expired(self.now) {
                if !search.skip_expired {
                    self.error = EKEYEXPIRED;
                }
                return Look::Skipped;
            }
        }
        if let Err(error) = key.permits(self.possessed, search.cred, Need::Rights(SEARCH)) {
            self.error = error;
            return Look::Skipped;
        }
        if search.usable {
            if let State::Negative(error) = key.state() {
                self.error = error;
                return Look::Skipped;
            }
        }
        Look::Found
    }

    /// `search_nested_keyrings` from `ring`, which is `depth` below the start.
    fn descend(&mut self, ring: &Arc<Key>, depth: usize) -> Option<Arc<Key>> {
        if ring.has(INVALIDATED | REVOKED) {
            return None;
        }
        let (found, nested) = links_of(ring, self.search.wanted.index(), self.search.recurse);
        if let Some(key) = found {
            if matches!(self.look(&key), Look::Found) {
                return Some(key);
            }
        }
        if depth >= MAX_DEPTH {
            return None;
        }
        nested.into_iter().find_map(|ring| {
            ring.permits(self.possessed, self.search.cred, Need::Rights(SEARCH))
                .ok()?;
            if !enter(&mut self.seen, &ring, depth + 1) {
                return None;
            }
            self.descend(&ring, depth + 1)
        })
    }
}

/// The key in `ring` with that name, and the keyrings in it if `nested`.
fn links_of(ring: &Key, index: &Index, nested: bool) -> (Option<Arc<Key>>, Vec<Arc<Key>>) {
    let found = ring.body.lock().links.get(index).cloned();
    if !nested {
        return (found, Vec::new());
    }
    let is_ring = |link: &(&Index, &Arc<Key>)| link.0.kind == Kind::Keyring;
    let nested = narf_lib::sync::snapshot_pre_reserved(
        || ring.body.lock(),
        |body| body.links.iter().take_while(is_ring).count(),
        |body, rings| {
            let links = body.links.iter().take_while(is_ring);
            rings.extend(links.map(|(_, ring)| ring.clone()));
        },
    );
    (found, nested)
}

/// Whether to go into a keyring that is `depth` below the start. A second way
/// to it shows nothing new, unless it leaves more depth to go on. Linux goes
/// in every time, which takes forever in a lattice of keyrings.
fn enter(seen: &mut BTreeMap<i32, usize>, ring: &Key, depth: usize) -> bool {
    match seen.insert(ring.serial, depth) {
        Some(before) if before <= depth => {
            seen.insert(ring.serial, before);
            false
        }
        _ => true,
    }
}

/// `keyring_search_rcu`. No key at all is `EAGAIN`.
pub(super) fn search(ring: &KeyRef, search: &Search<'_>) -> Result<KeyRef, i64> {
    if !ring.key.is_ring() {
        return Err(ENOTDIR);
    }
    ring.permits(search.cred, Need::Rights(SEARCH))?;
    let mut walk = Walk {
        search,
        possessed: ring.possessed,
        now: super::key::now(),
        error: EAGAIN,
        seen: BTreeMap::new(),
    };
    match walk.look(&ring.key) {
        Look::Found => return Ok(ring.clone()),
        Look::Skipped => return Err(walk.error),
        Look::Other => {}
    }
    match walk.descend(&ring.key, 0) {
        Some(key) => Ok(KeyRef {
            key,
            possessed: ring.possessed,
        }),
        None => Err(walk.error),
    }
}

/// `keyring_detect_cycle`: linking `below` into `ring` must not make `ring`
/// reachable from itself, or nest keyrings deeper than a search goes.
fn find_circle(ring: &Arc<Key>, below: &Arc<Key>) -> Result<(), i64> {
    fn descend(
        ring: &Arc<Key>,
        at: &Arc<Key>,
        depth: usize,
        seen: &mut BTreeMap<i32, usize>,
    ) -> Result<(), i64> {
        if at.has(INVALIDATED | REVOKED) {
            return Ok(());
        }
        let (found, nested) = links_of(at, &ring.index, true);
        if found.is_some_and(|key| Arc::ptr_eq(&key, ring)) {
            return Err(EDEADLK);
        }
        if depth >= MAX_DEPTH && !nested.is_empty() {
            return Err(ELOOP);
        }
        for next in &nested {
            if enter(seen, next, depth + 1) {
                descend(ring, next, depth + 1, seen)?;
            }
        }
        Ok(())
    }
    if Arc::ptr_eq(ring, below) {
        return Err(EDEADLK);
    }
    descend(ring, below, 0, &mut BTreeMap::new())
}

// ── names ────────────────────────────────────────────────────────

/// `keyring_name_list` of every user namespace, for joining a session keyring
/// by its name. Never drop a key with this held.
static NAMES: IrqSafeSpinLock<BTreeMap<Name, Weak<Key>>> = IrqSafeSpinLock::new(BTreeMap::new());

/// The name, the namespace ([`super::process::ns_id`]) of who made the keyring
/// and its number in [`NAMED`]: of several, the oldest is found first, and
/// nobody gets in front of a keyring that others join.
type Name = (Arc<[u8]>, u64, u64);

/// How many keyrings have been put on the list.
static NAMED: AtomicU64 = AtomicU64::new(0);

/// `keyring_publish_name`. The names that start with a dot are the kernel's.
pub(super) fn publish_name(ring: &Arc<Key>, ns: u64) {
    let name = &ring.index.description;
    if name.first() == Some(&b'.') {
        return;
    }
    let at = NAMED.fetch_add(1, Ordering::Relaxed);
    ring.named_in.store(ns, Ordering::Relaxed);
    ring.named_at.store(at, Ordering::Relaxed);
    NAMES
        .lock()
        .insert((name.clone(), ns, at), Arc::downgrade(ring));
}

/// The keyring is gone.
pub(super) fn forget_name(ring: &Key) {
    let ns = ring.named_in.load(Ordering::Relaxed);
    if ns != NO_NAMESPACE {
        let name = ring.index.description.clone();
        let at = ring.named_at.load(Ordering::Relaxed);
        NAMES.lock().remove(&(name, ns, at));
    }
}

/// `find_keyring_by_name` for a session keyring.
pub(super) fn find_named(name: &[u8], cred: &Cred) -> Result<Arc<Key>, i64> {
    let ns = super::process::ns_id(cred);
    let name: Arc<[u8]> = Arc::from(name);
    let these = (name.clone(), ns, 0)..=(name, ns, u64::MAX);
    let named = narf_lib::sync::snapshot_pre_reserved(
        || NAMES.lock(),
        |names| names.range(these.clone()).count(),
        |names, out| {
            let named = names.range(these.clone());
            out.extend(named.filter_map(|(_, ring)| ring.upgrade()));
        },
    );
    named
        .into_iter()
        .find(|ring| {
            super::process::has_uid(cred, ring.uid())
                && !ring.has(REVOKED)
                && ring.permits(false, cred, Need::Rights(SEARCH)).is_ok()
        })
        .ok_or(ENOKEY)
}
