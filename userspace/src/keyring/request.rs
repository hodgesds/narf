// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): security/keys/request_key.c,
// security/keys/request_key_auth.c, security/keys/key.c
// (`key_instantiate_and_link`, `key_reject_and_link`).

//! Asking for a key: a search, and if that finds nothing, `/sbin/request-key`
//! in user space, which gets the authority to make the one key it was started
//! for.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::mutex::Mutex;

use super::key::{
    owner, possessor, Index, Key, Kind, Need, Payload, Quota, Spec, State, ALL, CONSTRUCTING, LINK,
    READ, SEARCH, VIEW, WRITE,
};
use super::process::{self, CredKeys, DefaultRing};
use super::ring::{self, exclusive, KeyRef, Search, Wanted};
use crate::cred::Cred;
use crate::errno::*;

/// `key_negative_timeout`: seconds that a key which could not be made is known
/// not to exist.
const NEGATIVE_TIMEOUT: u32 = 60;

/// `struct request_key_auth`: the payload of a `.request_key_auth` key.
pub(super) struct Auth {
    /// What the requestor said about the key. The holder of the authority
    /// reads it.
    pub(super) callout: Vec<u8>,
    /// Who the key is for. The holder of the authority finds the keys that the
    /// requestor would.
    pub(super) cred: Arc<Cred>,
    /// The requestor's thread.
    pub(super) task: u64,
    pub(super) target: Arc<Key>,
    /// Where the requestor wants the key.
    pub(super) into_ring: Option<Arc<Key>>,
}

/// `key_construction_mutex` and `key_user::cons_lock`: of two tasks that miss
/// the same key, one has it made and the other waits for it.
static CONSTRUCTION: Mutex<()> = Mutex::new(());

/// The search of `request_key`: any good key of that name.
fn usable<'a>(cred: &'a Cred, index: &'a Index) -> Search<'a> {
    Search {
        wanted: Wanted::Named(index),
        cred,
        usable: true,
        skip_expired: true,
        recurse: true,
    }
}

/// `request_key_and_link`: the key `index`, and a link to it in `into`. With a
/// `callout`, user space is asked for a key that is not there; it can still be
/// under construction when this returns.
pub(super) fn request(
    task: u64,
    cred: &Arc<Cred>,
    index: &Index,
    callout: Option<Vec<u8>>,
    into: Option<&Arc<Key>>,
) -> Result<Arc<Key>, i64> {
    match process::search_process(&usable(cred, index)) {
        Ok(found) => {
            if let Some(ring) = into {
                found.permits(cred, Need::Rights(LINK))?;
                ring::link(ring, &found.key)?;
            }
            Ok(found.key)
        }
        Err(EAGAIN) => {
            let callout = callout.ok_or(ENOKEY)?;
            construct(task, cred, index, callout, into)
        }
        Err(errno) => Err(errno),
    }
}

/// `construct_key_and_link`.
fn construct(
    task: u64,
    cred: &Arc<Cred>,
    index: &Index,
    callout: Vec<u8>,
    into: Option<&Arc<Key>>,
) -> Result<Arc<Key>, i64> {
    if index.kind == Kind::Keyring {
        return Err(EPERM);
    }
    let into = match into {
        Some(ring) => ring.clone(),
        None => default_ring(cred)?,
    };
    let (key, is_new) = alloc_or_find(cred, index, &into)?;
    if !is_new {
        return Ok(key);
    }
    let made = new_authority(task, cred, &key, callout, &into).and_then(|authority| {
        let made = upcall(cred, &key, &authority);
        // `complete_request_key`. A key that its maker has rejected already
        // stays as it is.
        match made {
            Ok(()) => authority.revoke(),
            Err(_) => {
                let _ = reject(&key, NEGATIVE_TIMEOUT, ENOKEY, None, Some(&authority));
            }
        }
        made
    });
    if let Err(errno) = made {
        let _ = reject(&key, NEGATIVE_TIMEOUT, ENOKEY, None, None);
        return Err(errno);
    }
    Ok(key)
}

/// `construct_get_dest_keyring`: where a key goes that was made for a caller
/// who did not say.
fn default_ring(cred: &Cred) -> Result<Arc<Key>, i64> {
    let keys = &cred.keys;
    let which = keys.default_ring;
    if matches!(which, DefaultRing::Default | DefaultRing::Requestor) {
        let auth = keys.authority.as_ref().and_then(|key| key.authority());
        if let Some(ring) = auth.and_then(|auth| auth.into_ring.clone()) {
            return Ok(ring);
        }
    }
    let thread = || keys.thread().cloned();
    let process = || keys.process().cloned();
    let session = || keys.session().cloned();
    let own = match which {
        DefaultRing::Default | DefaultRing::Requestor | DefaultRing::Thread => {
            thread().or_else(process).or_else(session)
        }
        DefaultRing::Process => process().or_else(session),
        DefaultRing::Session => session(),
        DefaultRing::User | DefaultRing::UserSession => None,
    };
    let key = match own {
        Some(ring) => ring,
        None => {
            let rings = process::user_rings(cred)?;
            match which {
                DefaultRing::User => rings.user,
                _ => rings.session,
            }
        }
    };
    let ring = KeyRef {
        key,
        possessed: true,
    };
    ring.permits(cred, Need::Rights(WRITE))?;
    Ok(ring.key)
}

/// `construct_alloc_key`: a new key to be made, linked into `into`, or the one
/// that somebody else has just made or asked for (`false`).
pub(super) fn alloc_or_find(
    cred: &Cred,
    index: &Index,
    into: &Arc<Key>,
) -> Result<(Arc<Key>, bool), i64> {
    let _serial = exclusive(&CONSTRUCTION);
    let spec = Spec {
        constructing: true,
        ..Spec::by(cred, index.kind)
    };
    let key = Key::alloc(index.clone(), &spec)?;
    if !into.is_ring() {
        return Err(ENOTDIR);
    }
    let (key, is_new) = match process::search_process(&usable(cred, index)) {
        Ok(found) => (found.key, false),
        Err(_) => (key, true),
    };
    let displaced = ring::begin(into, index)?.finish(key.clone());
    drop(displaced);
    Ok((key, is_new))
}

/// `request_key_auth_new`.
pub(super) fn new_authority(
    task: u64,
    cred: &Arc<Cred>,
    target: &Arc<Key>,
    callout: Vec<u8>,
    into: &Arc<Key>,
) -> Result<Arc<Key>, i64> {
    // A key that is needed to make another one is for whom that one is for.
    let (for_cred, for_task) = match &cred.keys.authority {
        Some(key) => {
            let outer = key.authority().ok_or(EKEYREVOKED)?;
            (outer.cred.clone(), outer.task)
        }
        None => (cred.clone(), task),
    };
    let auth = Arc::new(Auth {
        callout,
        cred: for_cred,
        task: for_task,
        target: target.clone(),
        into_ring: Some(into.clone()),
    });
    let spec = Spec {
        perm: possessor(VIEW | READ | SEARCH | LINK) | owner(VIEW),
        quota: Quota::Outside,
        ..Spec::by(cred, Kind::Authority)
    };
    let name = authority_name(target.serial);
    let key = Key::alloc(Index::new(Kind::Authority, name.as_bytes()), &spec)?;
    key.instantiate(&mut key.body.lock(), Payload::Authority(auth))?;
    Ok(key)
}

fn authority_name(target: i32) -> String {
    format!("{target:x}")
}

/// `call_sbin_request_key`: start `/sbin/request-key` as root, with the
/// authority in its session keyring, and wait until it is done.
fn upcall(cred: &Cred, key: &Arc<Key>, authority: &Arc<Key>) -> Result<(), i64> {
    let default_session = process::user_rings(cred)?.session;
    let session = ring::alloc(
        format!("_req.{}", key.serial).as_bytes(),
        &ring::spec(
            cred.ids.fsuid,
            cred.ids.fsgid,
            possessor(ALL) | owner(VIEW | READ),
            Quota::Overrun,
        ),
        process::ns_id(cred),
        None,
    )?;
    ring::link(&session, authority)?;
    let serial_of = |ring: Option<&Arc<Key>>| format!("{}", ring.map_or(0, |ring| ring.serial));
    let argv = [
        String::from("/sbin/request-key"),
        String::from("create"),
        format!("{}", key.serial),
        format!("{}", cred.ids.fsuid as i32),
        format!("{}", cred.ids.fsgid as i32),
        serial_of(cred.keys.thread()),
        serial_of(cred.keys.process()),
        serial_of(cred.keys.session().or(Some(&default_session))),
    ];
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let envp = ["HOME=/", "PATH=/sbin:/bin:/usr/sbin:/usr/bin"];
    crate::umh::run_helper(&argv, &envp, |task| {
        crate::cred::update(task, |cred| cred.keys = CredKeys::of_helper(session));
    })
    .map_err(i64::from)?;
    if key.has(CONSTRUCTING) || key.validate().is_err() {
        return Err(ENOKEY);
    }
    Ok(())
}

/// `key_get_instantiation_authkey`: the caller's authority to make the key
/// `target`.
pub(super) fn find_authority(cred: &Cred, target: i32) -> Result<Arc<Key>, i64> {
    let index = Index::new(Kind::Authority, authority_name(target).as_bytes());
    let search = Search {
        skip_expired: false,
        ..usable(cred, &index)
    };
    match process::search_process(&search) {
        Ok(found) => Ok(found.key),
        Err(EAGAIN) => Err(ENOKEY),
        Err(errno) => Err(errno),
    }
}

/// `key_instantiate_and_link`: `key` gets its contents and a link in `into`.
/// `authority` is used up.
pub(super) fn instantiate(
    key: &Arc<Key>,
    payload: Payload,
    into: Option<&Arc<Key>>,
    authority: &Arc<Key>,
) -> Result<(), i64> {
    let edit = match into {
        Some(ring) => {
            let edit = ring::begin(ring, &key.index)?;
            edit.check_seal()?;
            Some(edit)
        }
        None => None,
    };
    // `key` is no keyring (`construct`), so its lock comes after that one's.
    key.instantiate(&mut key.body.lock_nested(1), payload)?;
    let displaced = edit.map(|edit| edit.finish(key.clone()));
    drop(displaced);
    authority.invalidate();
    key.wake();
    Ok(())
}

/// `key_reject_and_link`: there is no such key, for `timeout` seconds. The key
/// is rejected even if there can be no link to it in `into`.
pub(super) fn reject(
    key: &Arc<Key>,
    timeout: u32,
    error: i64,
    into: Option<&Arc<Key>>,
    authority: Option<&Arc<Key>>,
) -> Result<(), i64> {
    // Ahead of the errors of a link, and again once nobody else can seal it.
    if into.is_some_and(|ring| ring.body.lock().sealed) {
        return Err(EPERM);
    }
    let edit = into.map(|ring| ring::begin(ring, &key.index)).transpose();
    if let Ok(Some(edit)) = &edit {
        edit.check_seal()?;
    }
    // As in `instantiate`.
    key.reject(&mut key.body.lock_nested(1), timeout, error)?;
    let linked = edit.map(|edit| edit.map(|edit| edit.finish(key.clone())));
    let linked = linked.map(drop);
    if let Some(authority) = authority {
        authority.invalidate();
    }
    key.wake();
    linked
}

/// The state that `keyctl_read_key` and the kernel's own readers refuse.
pub(super) fn readable(key: &Key) -> Result<(), i64> {
    match key.state() {
        State::Negative(errno) => Err(errno),
        _ => Ok(()),
    }
}
