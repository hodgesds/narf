// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): security/keys/keyctl.c,
// security/keys/key.c (`key_create_or_update`, `key_update`),
// security/keys/compat.c.

//! The key retention service: `add_key(2)`, `request_key(2)` and `keyctl(2)`.
//!
//! A key has a type, a name, an owner and a permission mask, and it lives as
//! long as something refers to it: a keyring with a link to it, a credential,
//! or a system call at work on it. Whoever holds a key through one of their
//! keyrings possesses it, and that is a permission class of its own beside
//! owner, group and others.
//!
//! - `key`: the key object, its permissions, its owner's quota.
//! - `ring`: keyrings, which are keys that hold links to other keys.
//! - `process`: the thread, process and session keyrings of a credential,
//!   those of a user, and the search through all of them.
//! - `request`: a key that is not there is made by `/sbin/request-key`.
//! - `gc`: links to dead keys go after a while.
//! - `proc`: `/proc/keys` and `/proc/key-users`. The limits in
//!   `/proc/sys/kernel/keys` are in `narf_filesystem::procfs::keys`.
//!
//! The types are `keyring`, `user` and `logon`. What Linux has behind a
//! configuration option of its own answers as in a kernel without it: the
//! `big_key`, `trusted`, `encrypted` and `asymmetric` types (`ENODEV`), and
//! `KEYCTL_DH_COMPUTE`, `KEYCTL_PKEY_*` and `KEYCTL_WATCH_KEY` (`EOPNOTSUPP`).

mod gc;
mod key;
mod proc;
mod process;
mod request;
mod ring;
#[cfg(feature = "kernel-test")]
mod tests;

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::cred::Cred;
use crate::errno::{to_ret, *};
use crate::handlers::{
    copy_from_user, copy_from_user_vec, copy_to_user, current_task_id, CAP_SETUID, CAP_SYS_ADMIN,
};
use crate::syscall::{SyscallReturn, TrapContext};

#[cfg(feature = "container")]
pub(crate) use process::NsKeyrings;
pub(crate) use process::{forget, fork, settle, CredKeys};

use key::{
    Index, Key, Kind, Need, Payload, Spec, ALL, CONSTRUCTING, LINK, MAX_DESCRIPTION, READ, SEARCH,
    SETATTR, VIEW, WRITE,
};
use process::{lookup, wait_constructed, DefaultRing};
use request::Auth;
use ring::KeyRef;

const PAGE_SIZE: usize = 4096;
/// The longest contents of a key, `1024 * 1024 - 1`.
const MAX_PAYLOAD: usize = 1024 * 1024 - 1;

// ── keyctl(2) operations ─────────────────────────────────────────

const KEYCTL_GET_KEYRING_ID: u32 = 0;
const KEYCTL_JOIN_SESSION_KEYRING: u32 = 1;
const KEYCTL_UPDATE: u32 = 2;
const KEYCTL_REVOKE: u32 = 3;
const KEYCTL_CHOWN: u32 = 4;
const KEYCTL_SETPERM: u32 = 5;
const KEYCTL_DESCRIBE: u32 = 6;
const KEYCTL_CLEAR: u32 = 7;
const KEYCTL_LINK: u32 = 8;
const KEYCTL_UNLINK: u32 = 9;
const KEYCTL_SEARCH: u32 = 10;
const KEYCTL_READ: u32 = 11;
const KEYCTL_INSTANTIATE: u32 = 12;
const KEYCTL_NEGATE: u32 = 13;
const KEYCTL_SET_REQKEY_KEYRING: u32 = 14;
const KEYCTL_SET_TIMEOUT: u32 = 15;
const KEYCTL_ASSUME_AUTHORITY: u32 = 16;
const KEYCTL_GET_SECURITY: u32 = 17;
const KEYCTL_SESSION_TO_PARENT: u32 = 18;
const KEYCTL_REJECT: u32 = 19;
const KEYCTL_INSTANTIATE_IOV: u32 = 20;
const KEYCTL_INVALIDATE: u32 = 21;
const KEYCTL_GET_PERSISTENT: u32 = 22;
const KEYCTL_PKEY_QUERY: u32 = 24;
const KEYCTL_RESTRICT_KEYRING: u32 = 29;
const KEYCTL_MOVE: u32 = 30;
const KEYCTL_CAPABILITIES: u32 = 31;

/// `KEYCTL_MOVE_EXCL`.
const MOVE_EXCL: u32 = 1;
/// `KEY_REQKEY_DEFL_NO_CHANGE`.
const REQKEY_NO_CHANGE: i32 = -1;

/// `keyrings_capabilities`: `KEYCTL_CAPS0_{CAPABILITIES, PERSISTENT_KEYRINGS,
/// INVALIDATE, RESTRICT_KEYRING, MOVE}` and
/// `KEYCTL_CAPS1_{NS_KEYRING_NAME, NS_KEY_TAG}`.
const CAPABILITIES: [u8; 2] = [0x01 | 0x02 | 0x20 | 0x40 | 0x80, 0x01 | 0x02];

// ── user memory ──────────────────────────────────────────────────

/// The string at `ptr`, if it ends within `max` bytes, the terminator
/// included. `None` if it is longer.
fn read_string(ptr: u64, max: usize) -> Result<Option<Vec<u8>>, i64> {
    if ptr == 0 {
        return Err(EFAULT);
    }
    let mut out = Vec::new();
    let mut chunk = [0u8; 64];
    while out.len() < max {
        let at = ptr.checked_add(out.len() as u64).ok_or(EFAULT)?;
        // What is behind the terminator may not be mapped, and is on another
        // page if so.
        let in_page = PAGE_SIZE - at as usize % PAGE_SIZE;
        let len = chunk.len().min(in_page).min(max - out.len());
        let chunk = &mut chunk[..len];
        // SAFETY: `copy_from_user` checks the range and survives a fault.
        unsafe { copy_from_user(chunk, at) }.map_err(|_| EFAULT)?;
        match chunk.iter().position(|&b| b == 0) {
            Some(end) => {
                out.extend_from_slice(&chunk[..end]);
                return Ok(Some(out));
            }
            None => out.extend_from_slice(chunk),
        }
    }
    Ok(None)
}

/// `strndup_user`.
fn dup_string(ptr: u64, max: usize) -> Result<Vec<u8>, i64> {
    read_string(ptr, max)?.ok_or(EINVAL)
}

/// `key_get_type_from_user`.
fn read_type(ptr: u64) -> Result<Vec<u8>, i64> {
    let name = dup_string(ptr, 32)?;
    match name.first() {
        None => Err(EINVAL),
        Some(b'.') => Err(EPERM),
        Some(_) => Ok(name),
    }
}

fn read_bytes(ptr: u64, len: usize) -> Result<Zeroizing<Vec<u8>>, i64> {
    if len == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    // SAFETY: `copy_from_user_vec` checks the range and survives a fault.
    match unsafe { copy_from_user_vec(ptr, len) } {
        Ok(bytes) => Ok(Zeroizing::new(bytes)),
        Err(errno) if errno == ENOMEM as u64 => Err(ENOMEM),
        Err(_) => Err(EFAULT),
    }
}

fn write_bytes(ptr: u64, bytes: &[u8]) -> Result<(), i64> {
    if bytes.is_empty() {
        return Ok(());
    }
    // SAFETY: `copy_to_user` checks the range and survives a fault.
    unsafe { copy_to_user(ptr, bytes) }.map_err(|_| EFAULT)
}

// ── the system calls ─────────────────────────────────────────────

/// The calling task, with its credential as it is on the way in.
struct Caller {
    task: u64,
    cred: Arc<Cred>,
}

impl Caller {
    fn new() -> Self {
        let task = current_task_id();
        settle(task);
        Self {
            task,
            cred: crate::cred::snapshot(task),
        }
    }
}

fn finish(ctx: &mut dyn TrapContext, result: Result<i64, i64>) {
    match result {
        Ok(value) => ctx.set_return(SyscallReturn::ok(value as u64)),
        Err(ERESTARTSYS) => {
            crate::handlers::restart_interrupted_syscall(ctx, crate::user_task::SYSCALL_RESTART_SYS)
        }
        Err(errno) => ctx.set_return(to_ret(errno)),
    }
}

fn serial_of(key: &Key) -> i64 {
    i64::from(key.serial)
}

/// `add_key(type, description, payload, plen, keyring)`: the serial number of
/// the new key, or of the one of that name that got the new contents.
pub fn sys_add_key(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let result = add_key(a.arg0, a.arg1, a.arg2, a.arg3, a.arg4 as i32);
    finish(ctx, result);
}

fn add_key(type_: u64, name: u64, payload: u64, len: u64, ring: i32) -> Result<i64, i64> {
    let caller = Caller::new();
    if len > MAX_PAYLOAD as u64 {
        return Err(EINVAL);
    }
    let type_ = read_type(type_)?;
    let name = match name {
        0 => Vec::new(),
        name => dup_string(name, MAX_DESCRIPTION)?,
    };
    if name.first() == Some(&b'.') && type_.starts_with(b"keyring") {
        return Err(EPERM);
    }
    let payload = read_bytes(payload, len as usize)?;
    let ring = lookup(ring, true, false, Need::Rights(WRITE))?;
    let key = create_or_update(&caller, &ring, &type_, &name, payload)?;
    Ok(serial_of(&key))
}

/// `key_create_or_update`.
fn create_or_update(
    caller: &Caller,
    ring: &KeyRef,
    type_: &[u8],
    name: &[u8],
    payload: Zeroizing<Vec<u8>>,
) -> Result<Arc<Key>, i64> {
    let kind = Kind::from_name(type_).ok_or(ENODEV)?;
    if !ring.key.is_ring() {
        return Err(ENOTDIR);
    }
    let payload = kind.parse(payload)?;
    if name.is_empty() {
        return Err(EINVAL);
    }
    let index = Index::new(kind, name);
    // The key that a type with an update keeps for the name.
    let current = |edit: &ring::Edit<'_>| match kind.updates() {
        true => edit.current(),
        false => None,
    };
    let mut existing = {
        let edit = ring::begin(&ring.key, &index)?;
        edit.check_seal()?;
        ring.permits(&caller.cred, Need::Rights(WRITE))?;
        current(&edit)
    };
    if existing.is_none() {
        let key = Key::alloc(index.clone(), &Spec::by(&caller.cred, kind))?;
        let edit = ring::begin(&ring.key, &index)?;
        edit.check_seal()?;
        // Another thread may have been faster since.
        existing = current(&edit);
        if existing.is_none() {
            // Nobody else knows the key yet, so its lock may come second even
            // if it is a keyring.
            key.instantiate(&mut key.body.lock_nested(1), payload)?;
            if key.is_ring() {
                ring::publish_name(&key, process::ns_id(&caller.cred));
            }
            let displaced = edit.finish(key.clone());
            drop(displaced);
            return Ok(key);
        }
    }
    let key = existing.ok_or(ENOKEY)?;
    if key.has(CONSTRUCTING) {
        wait_constructed(&key, true)?;
    }
    key.permits(ring.possessed, &caller.cred, Need::Rights(WRITE))?;
    key.update(payload)?;
    Ok(key)
}

/// `request_key(type, description, callout_info, dest_keyring)`: the serial
/// number of the key of that name, which user space is asked to make if there
/// is none and `callout_info` is given.
pub fn sys_request_key(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let result = request_key(a.arg0, a.arg1, a.arg2, a.arg3 as i32);
    finish(ctx, result);
}

fn request_key(type_: u64, name: u64, callout: u64, into: i32) -> Result<i64, i64> {
    let caller = Caller::new();
    let type_ = read_type(type_)?;
    let name = dup_string(name, MAX_DESCRIPTION)?;
    let callout = match callout {
        0 => None,
        callout => Some(dup_string(callout, PAGE_SIZE)?),
    };
    let into = optional_ring(into)?;
    let kind = Kind::from_name(&type_).ok_or(ENOKEY)?;
    // The keyring looked up may be a new one of the caller's.
    let cred = crate::cred::snapshot(caller.task);
    let key = request::request(
        caller.task,
        &cred,
        &Index::new(kind, &name),
        callout,
        into.as_ref().map(|ring| &ring.key),
    )?;
    wait_constructed(&key, true)?;
    Ok(serial_of(&key))
}

/// A keyring to put a found key in, if the caller names one.
fn optional_ring(id: i32) -> Result<Option<KeyRef>, i64> {
    match id {
        0 => Ok(None),
        id => lookup(id, true, false, Need::Rights(WRITE)).map(Some),
    }
}

/// `keyctl(operation, arg2, arg3, arg4, arg5)`.
pub fn sys_keyctl(ctx: &mut dyn TrapContext) {
    let compat = ctx.in_ia32_syscall();
    let a = *ctx.args();
    let result = keyctl(a.arg0 as u32, [a.arg1, a.arg2, a.arg3, a.arg4], compat);
    finish(ctx, result);
}

fn keyctl(operation: u32, [a, b, c, d]: [u64; 4], compat: bool) -> Result<i64, i64> {
    let caller = Caller::new();
    let done = |()| 0;
    match operation {
        KEYCTL_GET_KEYRING_ID => {
            lookup(a as i32, b as i32 != 0, false, Need::Rights(SEARCH)).map(|r| serial_of(&r.key))
        }
        KEYCTL_JOIN_SESSION_KEYRING => join_session(&caller, a),
        KEYCTL_UPDATE => update(a as i32, b, c).map(done),
        KEYCTL_REVOKE => revoke(a as i32).map(done),
        KEYCTL_CHOWN => chown(&caller, a as i32, b as u32, c as u32).map(done),
        KEYCTL_SETPERM => set_perm(&caller, a as i32, b as u32).map(done),
        KEYCTL_DESCRIBE => describe(&caller, a as i32, b, c as u32 as usize),
        KEYCTL_CLEAR => {
            let ring = lookup(a as i32, true, false, Need::Rights(WRITE))?;
            ring::clear(&ring.key).map(done)
        }
        KEYCTL_LINK => {
            let ring = lookup(b as i32, true, false, Need::Rights(WRITE))?;
            let key = lookup(a as i32, true, false, Need::Rights(LINK))?;
            ring::link(&ring.key, &key.key).map(done)
        }
        KEYCTL_UNLINK => {
            let ring = lookup(b as i32, false, false, Need::Rights(WRITE))?;
            let key = lookup(a as i32, false, true, Need::Unlink)?;
            ring::unlink(&ring.key, &key.key).map(done)
        }
        KEYCTL_SEARCH => search(&caller, a as i32, b, c, d as i32),
        KEYCTL_READ => read(&caller, a as i32, b, c as usize),
        KEYCTL_INSTANTIATE => {
            let data = match b {
                b if b != 0 && c != 0 => {
                    // `import_ubuf`, which takes no more than `MAX_RW_COUNT`.
                    let len = (c as usize).min(i32::MAX as usize & !(PAGE_SIZE - 1));
                    crate::handlers::validate_rw_user_range(b, len)
                        .map_err(|errno| errno as i64)?;
                    alloc::vec![(b, len)]
                }
                _ => Vec::new(),
            };
            instantiate(&caller, a as i32, &data, d as i32).map(done)
        }
        KEYCTL_NEGATE => reject(&caller, a as i32, b as u32, ENOKEY as u32, c as i32).map(done),
        KEYCTL_SET_REQKEY_KEYRING => set_default_ring(&caller, a as i32),
        KEYCTL_SET_TIMEOUT => {
            let need = Need::Rights(SETATTR);
            let key = lookup_or_authority(&caller, a as i32, true, need)?;
            key.key.set_timeout(b as u32);
            Ok(0)
        }
        KEYCTL_ASSUME_AUTHORITY => assume_authority(&caller, a as i32),
        KEYCTL_GET_SECURITY => {
            if let Err(errno) = lookup(a as i32, false, true, Need::Rights(VIEW)) {
                if errno != EACCES {
                    return Err(errno);
                }
                request::find_authority(&caller.cred, a as i32)?;
                lookup(a as i32, false, true, Need::Authority)?;
            }
            // The label that no security module gave it, terminated.
            if b != 0 && c != 0 {
                write_bytes(b, &[0])?;
            }
            Ok(1)
        }
        KEYCTL_SESSION_TO_PARENT => process::session_to_parent(caller.task, &caller.cred).map(done),
        KEYCTL_REJECT => reject(&caller, a as i32, b as u32, c as u32, d as i32).map(done),
        KEYCTL_INSTANTIATE_IOV => {
            let count = if b == 0 { 0 } else { c as u32 as usize };
            let data = crate::handlers::import_iovec_ranges(b, count, compat)?;
            instantiate(&caller, a as i32, &data, d as i32).map(done)
        }
        KEYCTL_INVALIDATE => {
            // Linux has another way in for the administrator, to keys that
            // some file systems mark for it.
            let key = lookup(a as i32, false, false, Need::Rights(SEARCH))?;
            key.key.invalidate();
            Ok(0)
        }
        KEYCTL_GET_PERSISTENT => get_persistent(&caller, a as u32, b as i32),
        KEYCTL_PKEY_QUERY if b != 0 => Err(EINVAL),
        KEYCTL_RESTRICT_KEYRING => restrict(a as i32, b, c).map(done),
        KEYCTL_MOVE => shift(a as i32, b as i32, c as i32, d as u32).map(done),
        KEYCTL_CAPABILITIES => capabilities(a, b as usize),
        _ => Err(EOPNOTSUPP),
    }
}

/// `keyctl_join_session_keyring`.
fn join_session(caller: &Caller, name: u64) -> Result<i64, i64> {
    let name = match name {
        0 => None,
        name => Some(dup_string(name, MAX_DESCRIPTION)?),
    };
    if name
        .as_ref()
        .is_some_and(|name| name.first() == Some(&b'.'))
    {
        return Err(EPERM);
    }
    let ring = process::join_session(caller.task, &caller.cred, name.as_deref())?;
    // Linux has no number for a caller who is in that session already.
    let is_own = |own: &Arc<Key>| Arc::ptr_eq(own, &ring);
    if name.is_some() && caller.cred.keys.session().is_some_and(is_own) {
        return Ok(0);
    }
    Ok(serial_of(&ring))
}

/// `keyctl_update_key`.
fn update(id: i32, payload: u64, len: u64) -> Result<(), i64> {
    if len > PAGE_SIZE as u64 {
        return Err(EINVAL);
    }
    let payload = read_bytes(payload, len as usize)?;
    let key = lookup(id, false, false, Need::Rights(WRITE))?.key;
    if !key.index.kind.updates() {
        return Err(EOPNOTSUPP);
    }
    key.update(key.index.kind.parse(payload)?)
}

/// `keyctl_revoke_key`.
fn revoke(id: i32) -> Result<(), i64> {
    let key = match lookup(id, false, false, Need::Rights(WRITE)) {
        Err(EACCES) => lookup(id, false, false, Need::Rights(SETATTR))?,
        found => found?,
    };
    key.key.revoke();
    Ok(())
}

/// `keyctl_chown_key`. `(uid_t)-1` and `(gid_t)-1` leave the one as it is.
fn chown(caller: &Caller, id: i32, uid: u32, gid: u32) -> Result<(), i64> {
    let uid = match uid {
        u32::MAX => None,
        uid => Some(crate::handlers::uid_from_user(caller.task, uid).ok_or(EINVAL)?),
    };
    let gid = match gid {
        u32::MAX => None,
        gid => Some(crate::handlers::gid_from_user(caller.task, gid).ok_or(EINVAL)?),
    };
    if uid.is_none() && gid.is_none() {
        return Ok(());
    }
    let key = lookup(id, true, true, Need::Rights(SETATTR))?.key;
    let cred = &caller.cred;
    let in_group =
        |gid: u32| gid == cred.ids.fsgid || cred.groups.as_ref().is_some_and(|g| g.contains(&gid));
    let is_admin = crate::handlers::capable(CAP_SYS_ADMIN);
    key.chown(uid, gid, |key| {
        let gives_away = uid.is_some_and(|uid| uid != key.uid())
            || gid.is_some_and(|gid| gid != key.gid() && !in_group(gid));
        is_admin || !gives_away
    })
}

/// `keyctl_setperm_key`.
fn set_perm(caller: &Caller, id: i32, perm: u32) -> Result<(), i64> {
    const EVERYTHING: u32 = ALL << 24 | ALL << 16 | ALL << 8 | ALL;
    if perm & !EVERYTHING != 0 {
        return Err(EINVAL);
    }
    let key = lookup(id, true, true, Need::Rights(SETATTR))?.key;
    let is_admin = crate::handlers::capable(CAP_SYS_ADMIN);
    key.set_perm(perm, caller.cred.ids.fsuid, is_admin)
}

/// The key `id`, with `need` or with the authority to make it.
fn lookup_or_authority(caller: &Caller, id: i32, create: bool, need: Need) -> Result<KeyRef, i64> {
    match lookup(id, create, true, need) {
        Err(EACCES) if request::find_authority(&caller.cred, id).is_ok() => {
            lookup(id, false, true, Need::Authority)
        }
        found => found,
    }
}

/// `keyctl_describe_key`: `type;uid;gid;perm;description`, terminated. Returns
/// its length, and writes it only if there is room for all of it.
fn describe(caller: &Caller, id: i32, buffer: u64, len: usize) -> Result<i64, i64> {
    let key = lookup_or_authority(caller, id, false, Need::Rights(VIEW))?.key;
    let mut text = format!(
        "{};{};{};{:08x};",
        key.index.kind.name(),
        process::show_uid(&caller.cred, key.uid()) as i32,
        process::show_gid(&caller.cred, key.gid()) as i32,
        key.perm(),
    )
    .into_bytes();
    text.extend_from_slice(&key.index.description);
    text.push(0);
    if buffer != 0 && len >= text.len() {
        write_bytes(buffer, &text)?;
    }
    Ok(text.len() as i64)
}

/// `keyctl_keyring_search`.
fn search(caller: &Caller, id: i32, type_: u64, name: u64, into: i32) -> Result<i64, i64> {
    let type_ = read_type(type_)?;
    let name = dup_string(name, MAX_DESCRIPTION)?;
    let ring = lookup(id, false, false, Need::Rights(SEARCH))?;
    let into = optional_ring(into)?;
    let kind = Kind::from_name(&type_).ok_or(ENOKEY)?;
    let index = Index::new(kind, &name);
    let found = ring::search(
        &ring,
        &ring::Search {
            wanted: ring::Wanted::Named(&index),
            cred: &caller.cred,
            usable: true,
            skip_expired: false,
            recurse: true,
        },
    )
    .map_err(|errno| if errno == EAGAIN { ENOKEY } else { errno })?;
    if let Some(into) = into {
        found.permits(&caller.cred, Need::Rights(LINK))?;
        ring::link(&into.key, &found.key)?;
    }
    Ok(serial_of(&found.key))
}

/// `keyctl_read_key`: the length of the contents, which are copied only if
/// there is room for all of them.
fn read(caller: &Caller, id: i32, buffer: u64, len: usize) -> Result<i64, i64> {
    let found = lookup(id, false, false, Need::Later).map_err(|_| ENOKEY)?;
    let key = &found.key;
    request::readable(key)?;
    // Linux lets whoever possesses a key read it, whatever its permissions.
    if !found.possessed {
        found.permits(&caller.cred, Need::Rights(READ))?;
    }
    key.validate()?;
    let copy = |bytes: &[u8]| -> Result<i64, i64> {
        if buffer != 0 && len >= bytes.len() {
            write_bytes(buffer, bytes)?;
        }
        Ok(bytes.len() as i64)
    };
    match key.index.kind {
        Kind::User => copy(&key.data().ok_or(EKEYREVOKED)?),
        Kind::Logon => Err(EOPNOTSUPP),
        Kind::Keyring => {
            // `keyctl_read_key` first reads with a buffer of its own, which is
            // no longer than a page.
            if buffer != 0 && len <= PAGE_SIZE && len % 4 != 0 {
                return Err(EINVAL);
            }
            let serials = narf_lib::sync::snapshot_pre_reserved(
                || key.body.lock(),
                |body| 4 * body.links.len(),
                |body, serials: &mut Vec<u8>| {
                    let links = body.links.values();
                    serials.extend(links.flat_map(|key| key.serial.to_ne_bytes()));
                },
            );
            copy(&serials)
        }
        Kind::Authority => copy(&key.authority().ok_or(EKEYREVOKED)?.callout),
    }
}

// ── making a key for somebody else ───────────────────────────────

/// The authority that the caller has assumed, which must be the one for the
/// key `id`.
fn assumed(caller: &Caller, id: i32) -> Result<(Arc<Key>, Arc<Auth>), i64> {
    let key = caller.cred.keys.authority.as_ref().ok_or(EPERM)?;
    let auth = key.authority().ok_or(EKEYREVOKED)?;
    if auth.target.serial != id {
        return Err(EPERM);
    }
    Ok((key.clone(), auth))
}

/// `get_instantiation_keyring`.
fn ring_for_new(id: i32, auth: &Auth) -> Result<Option<Arc<Key>>, i64> {
    match id {
        0 => Ok(None),
        1.. => lookup(id, true, false, Need::Rights(WRITE)).map(|ring| Some(ring.key)),
        process::AUTHORITY => Err(EINVAL),
        // Whatever keyring is named, it is the requestor's choice.
        process::REQUESTOR..=-1 => Ok(auth.into_ring.clone()),
        _ => Err(ENOKEY),
    }
}

/// `keyctl_change_reqkey_auth`.
fn set_authority(caller: &Caller, authority: Option<Arc<Key>>) {
    crate::cred::update(caller.task, |cred| cred.keys.authority = authority);
}

/// `keyctl_instantiate_key_common`, with the contents at `data`.
fn instantiate(caller: &Caller, id: i32, data: &[(u64, usize)], into: i32) -> Result<(), i64> {
    let len = data
        .iter()
        .try_fold(0usize, |sum, (_, len)| sum.checked_add(*len))
        .ok_or(EINVAL)?;
    if len > MAX_PAYLOAD {
        return Err(EINVAL);
    }
    let (authority, auth) = assumed(caller, id)?;
    let mut payload = Zeroizing::new(Vec::with_capacity(len));
    for &(ptr, len) in data {
        payload.extend_from_slice(&read_bytes(ptr, len)?);
    }
    let into = ring_for_new(into, &auth)?;
    let payload: Payload = auth.target.index.kind.parse(payload)?;
    request::instantiate(&auth.target, payload, into.as_ref(), &authority)?;
    set_authority(caller, None);
    Ok(())
}

/// `keyctl_reject_key`.
fn reject(caller: &Caller, id: i32, timeout: u32, error: u32, into: i32) -> Result<(), i64> {
    let error = i64::from(error);
    let internal = [
        ERESTARTSYS,
        ERESTARTNOINTR,
        ERESTARTNOHAND,
        ERESTART_RESTARTBLOCK,
    ];
    // `MAX_ERRNO`.
    if !(1..4095).contains(&error) || internal.contains(&error) {
        return Err(EINVAL);
    }
    let (authority, auth) = assumed(caller, id)?;
    let into = ring_for_new(into, &auth)?;
    request::reject(
        &auth.target,
        timeout,
        error,
        into.as_ref(),
        Some(&authority),
    )?;
    set_authority(caller, None);
    Ok(())
}

/// `keyctl_assume_authority`: 0 gives up the authority that the caller has.
fn assume_authority(caller: &Caller, id: i32) -> Result<i64, i64> {
    if id < 0 {
        return Err(EINVAL);
    }
    if id == 0 {
        set_authority(caller, None);
        return Ok(0);
    }
    let authority = request::find_authority(&caller.cred, id)?;
    let serial = serial_of(&authority);
    set_authority(caller, Some(authority));
    Ok(serial)
}

/// `keyctl_set_reqkey_keyring`: returns the setting before.
fn set_default_ring(caller: &Caller, value: i32) -> Result<i64, i64> {
    let old = caller.cred.keys.default_ring as i64;
    if value == REQKEY_NO_CHANGE {
        return Ok(old);
    }
    let ring = DefaultRing::from_user(value)?;
    match ring {
        DefaultRing::Thread => drop(process::thread_ring(caller.task, &caller.cred)?),
        DefaultRing::Process => drop(process::process_ring(caller.task, &caller.cred)?),
        _ => {}
    }
    crate::cred::update(caller.task, |cred| cred.keys.default_ring = ring);
    Ok(old)
}

// ── keyrings ─────────────────────────────────────────────────────

/// `keyctl_get_persistent`.
fn get_persistent(caller: &Caller, uid: u32, into: i32) -> Result<i64, i64> {
    let own = &caller.cred.ids;
    let uid = match uid {
        u32::MAX => own.uid,
        uid => {
            let uid = crate::handlers::uid_from_user(caller.task, uid).ok_or(EINVAL)?;
            if uid != own.uid && uid != own.euid && !crate::handlers::capable_in_own_ns(CAP_SETUID)
            {
                return Err(EPERM);
            }
            uid
        }
    };
    let into = lookup(into, true, false, Need::Rights(WRITE))?.key;
    if !into.is_ring() {
        return Err(ENOTDIR);
    }
    process::persistent(&caller.cred, uid, &into).map(|ring| serial_of(&ring))
}

/// `keyctl_restrict_keyring`: without a type, nothing more is linked to the
/// keyring. None of the types here has a restriction to offer.
fn restrict(id: i32, type_: u64, restriction: u64) -> Result<(), i64> {
    let ring = lookup(id, false, false, Need::Rights(SETATTR))?.key;
    if (type_ == 0) != (restriction == 0) {
        return Err(EINVAL);
    }
    let type_ = match type_ {
        0 => None,
        type_ => {
            let type_ = read_type(type_)?;
            dup_string(restriction, PAGE_SIZE)?;
            Some(type_)
        }
    };
    if !ring.is_ring() {
        return Err(ENOTDIR);
    }
    match type_ {
        None => ring::seal(&ring),
        Some(type_) if Kind::from_name(&type_).is_none() => Err(ENOKEY),
        Some(_) => Err(ENOENT),
    }
}

/// `keyctl_keyring_move`.
fn shift(id: i32, from: i32, to: i32, flags: u32) -> Result<(), i64> {
    if flags & !MOVE_EXCL != 0 {
        return Err(EINVAL);
    }
    let key = lookup(id, true, false, Need::Rights(LINK))?.key;
    let from = lookup(from, false, false, Need::Rights(WRITE))?.key;
    let to = lookup(to, true, false, Need::Rights(WRITE))?.key;
    ring::shift(&key, &from, &to, flags & MOVE_EXCL != 0)
}

/// `keyctl_capabilities`: what this kernel has, and zeros behind that.
fn capabilities(buffer: u64, len: usize) -> Result<i64, i64> {
    let known = len.min(CAPABILITIES.len());
    write_bytes(buffer, &CAPABILITIES[..known])?;
    let mut at = known;
    let zeros = [0u8; 256];
    while at < len {
        let next = zeros.len().min(len - at);
        let ptr = buffer.checked_add(at as u64).ok_or(EFAULT)?;
        write_bytes(ptr, &zeros[..next])?;
        at += next;
    }
    Ok(CAPABILITIES.len() as i64)
}

// ── the kernel's own use of keys ─────────────────────────────────

/// The contents of the `user` or `logon` key `serial`, for
/// `ALG_SET_KEY_BY_KEY_SERIAL` on an `AF_ALG` socket (`alg_setkey_by_key_serial`):
/// the caller needs the right to search the key. A key of another type is
/// `ENOPROTOOPT`.
pub(crate) fn user_key_payload(serial: i32) -> Result<Zeroizing<Vec<u8>>, i64> {
    settle(current_task_id());
    let key = lookup(serial, false, false, Need::Rights(SEARCH))
        // An option on a socket does not restart.
        .map_err(|errno| if errno == ERESTARTSYS { EINTR } else { errno })?
        .key;
    match key.index.kind {
        Kind::User | Kind::Logon => Ok(Zeroizing::new(key.data().ok_or(EKEYREVOKED)?.to_vec())),
        Kind::Keyring | Kind::Authority => Err(ENOPROTOOPT),
    }
}

/// The contents of the key `desc`, which the calling task must be able to find
/// in its keyrings: Linux `request_key` from inside the kernel, for the
/// `:<size>:logon:<desc>` keys in the tables of dm-crypt. Errors are positive.
pub fn kernel_key_payload(
    ktype: &str,
    desc: &str,
) -> Result<narf_block::dm_crypt::KeyPayload, i32> {
    let find = || -> Result<_, i64> {
        let caller = Caller::new();
        let kind = Kind::from_name(ktype.as_bytes()).ok_or(ENOKEY)?;
        let index = Index::new(kind, desc.as_bytes());
        let key = request::request(caller.task, &caller.cred, &index, None, None)?;
        wait_constructed(&key, false)?;
        let data = key.data().ok_or(EKEYREVOKED)?;
        Ok(Zeroizing::new(data.to_vec()))
    };
    find().map_err(|errno| errno as i32)
}

/// Every task and the initial user namespace without keyrings, as at boot.
#[doc(hidden)]
pub fn __test_keyring_reset() {
    crate::cred::update_all(|cred| cred.keys = CredKeys::NONE);
    process::reset();
}

/// Install the key service's side of procfs.
pub(crate) fn init() {
    narf_filesystem::procfs::keys::install_key_tables(&proc::Tables);
}
