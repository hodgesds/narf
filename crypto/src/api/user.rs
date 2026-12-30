// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/crypto_user.c, crypto/algapi.c,
// crypto/api.c, crypto/af_alg.c, include/linux/crypto.h.
// Linux kernel credits: see LICENSES.md.

//! Registry hooks for the user-facing interfaces.
//!
//! `AF_ALG` binds a socket to an algorithm by name or driver name and
//! needs to know whether a handle still wants a key (Linux's
//! `CRYPTO_TFM_NEED_KEY`, which decides between a keyed and a "nokey"
//! operation socket). `NETLINK_CRYPTO` reports each registration with its
//! use count, changes a priority (`CRYPTO_MSG_UPDATEALG`) and deletes a
//! template instance nothing uses (`CRYPTO_MSG_DELALG`). Neither needs
//! more of the registry than this module exposes.
//!
//! Use counts are the registry's own references: a handle allocated from
//! an entry holds it, so an entry's users are its live handles plus the
//! template instances built on it (Linux counts a spawn as a reference
//! too). A priority change replaces the entry; handles still holding the
//! old one keep counting toward the driver until they are freed.

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbString, TcbVec, TcbWeak};

use super::{
    by_driver_but_hmac, ensure_generic, generic, hash_keyed, AeadTfm, AlgInfo, CryptoError, Entry,
    HashTfm, Imp, Kind, RngTfm, SkcipherTfm, TestState, ALGS, SPAWNS,
};

/// Entries a priority change replaced while handles still held them,
/// with their driver names: those handles still use the driver.
static RETIRED: IrqSafeSpinLock<TcbVec<(TcbString, TcbWeak<Entry>)>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// Every kind, in the order a kind-less lookup tries them.
const KINDS: [Kind; 9] = [
    Kind::Hash,
    Kind::Skcipher,
    Kind::Aead,
    Kind::Sig,
    Kind::Kpp,
    Kind::Akcipher,
    Kind::Rng,
    Kind::Kem,
    Kind::Cipher,
];

/// Whether the driver name `instance` names `driver` as a template
/// argument at any depth (`"hmac(sha256-generic)"` is built on
/// `"sha256-generic"`): the instances Linux's `crypto_remove_spawns`
/// takes down with the algorithm they were built on.
pub fn spawned_on(instance: &str, driver: &str) -> bool {
    if driver.is_empty() || instance.len() <= driver.len() {
        return false;
    }
    let bytes = instance.as_bytes();
    let mut from = 0;
    while let Some(at) = instance[from..].find(driver) {
        let start = from + at;
        let end = start + driver.len();
        let before = start.checked_sub(1).map(|i| bytes[i]);
        let after = bytes.get(end).copied();
        if matches!(before, Some(b'(' | b',')) && matches!(after, Some(b')' | b',')) {
            return true;
        }
        from = start + 1;
    }
    false
}

/// Whether `driver` names a template instance (`CRYPTO_ALG_INSTANCE`):
/// NARF's instances are the registrations a template made, whose driver
/// names carry their arguments in parentheses.
pub fn is_instance(driver: &str) -> bool {
    driver.contains('(')
}

fn users_locked(
    algs: &[TcbArc<Entry>],
    retired: &[(TcbString, TcbWeak<Entry>)],
    e: &TcbArc<Entry>,
) -> u32 {
    let held = TcbArc::strong_count(e).saturating_sub(1);
    let old = retired
        .iter()
        .filter(|(d, _)| d.as_str() == e.info.driver.as_str())
        .map(|(_, w)| w.strong_count())
        .sum::<usize>();
    let tracked = SPAWNS.lock();
    let spawns = algs
        .iter()
        .filter(|o| {
            o.instance
                && (spawned_on(&o.info.driver, &e.info.driver)
                    || tracked.iter().any(|(d, inners)| {
                        d.as_str() == o.info.driver.as_str()
                            && inners.iter().any(|i| TcbArc::ptr_eq(i, e))
                    }))
        })
        .count();
    (held + old + spawns).min(u32::MAX as usize) as u32
}

/// One registration with its use count, for `CRYPTO_MSG_GETALG`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserAlgRecord {
    /// The implementation's description.
    pub info: AlgInfo,
    /// Self-test outcome.
    pub state: TestState,
    /// Live handles and template instances using it (Linux's
    /// `cra_refcnt` less the registration's own reference).
    pub users: u32,
}

/// Every registration with its use count, in registration order (the
/// order Linux's `crypto_alg_list` walk reports them).
pub fn registered() -> Vec<UserAlgRecord> {
    ensure_generic();
    let algs = ALGS.lock();
    let mut retired = RETIRED.lock();
    retired.retain(|(_, w)| w.strong_count() > 0);
    algs.iter()
        .map(|e| UserAlgRecord {
            info: e.info.clone(),
            state: e.state,
            users: users_locked(&algs, &retired, e),
        })
        .collect()
}

/// A place among the registrations, for a listing that is made in pieces: behind
/// the one of `driver`, which was number `index`. The default is before the first.
#[derive(Clone, Debug, Default)]
pub struct RegisteredPlace {
    index: usize,
    driver: Option<String>,
}

/// The next few of [`registered`] behind `place`, each with the place behind it.
/// None when there are no more.
pub fn registered_behind(place: &RegisteredPlace) -> Vec<(RegisteredPlace, UserAlgRecord)> {
    const TAKEN: usize = 16;
    ensure_generic();
    let algs = ALGS.lock();
    let retired = RETIRED.lock();
    let is_last = |e: &Entry| Some(e.info.driver.as_str()) == place.driver.as_deref();
    let first = match place.driver {
        None => 0,
        Some(_) if algs.get(place.index).is_some_and(|e| is_last(e)) => place.index + 1,
        // Those behind one that is gone moved up to its place.
        Some(_) => algs
            .iter()
            .position(|e| is_last(e))
            .map_or(place.index, |at| at + 1),
    };
    algs.iter()
        .enumerate()
        .skip(first)
        .take(TAKEN)
        .map(|(index, e)| {
            let at = RegisteredPlace {
                index,
                driver: Some(e.info.driver.as_str().into()),
            };
            let record = UserAlgRecord {
                info: e.info.clone(),
                state: e.state,
                users: users_locked(&algs, &retired, e),
            };
            (at, record)
        })
        .collect()
}

/// Use count of the registration `driver` (see [`UserAlgRecord::users`]).
pub fn users(driver: &str) -> Option<u32> {
    let algs = ALGS.lock();
    let retired = RETIRED.lock();
    algs.iter()
        .find(|e| e.info.driver == driver)
        .map(|e| users_locked(&algs, &retired, e))
}

/// Change the priority of the registration `driver`
/// (`CRYPTO_MSG_UPDATEALG`). Template instances built on it are removed
/// first, as `crypto_remove_spawns` does, so the next lookup of such a
/// template instantiates it over whatever is best under the new
/// priorities. A driver's own registration whose name merely looks like
/// an instance (`adiantum(xchacha12-generic,aes-generic)`) stays.
/// Handles already allocated keep working.
pub fn set_priority(driver: &str, priority: u32) -> Result<(), CryptoError> {
    ensure_generic();
    let mut algs = ALGS.lock();
    if !algs.iter().any(|e| e.info.driver == driver) {
        return Err(CryptoError::NotFound);
    }
    let mut removed = Vec::new();
    algs.retain(|e| {
        let spawn = e.instance && spawned_on(&e.info.driver, driver);
        if spawn {
            removed.push(e.clone());
        }
        !spawn
    });
    let Some(pos) = algs.iter().position(|e| e.info.driver == driver) else {
        return Err(CryptoError::NotFound);
    };
    let old = algs[pos].clone();
    let mut info = narf_lib::shared_alloc::shared_clone(&old.info);
    info.priority = priority;
    algs[pos] = TcbArc::new(Entry {
        info,
        imp: old.imp.clone(),
        state: old.state,
        instance: old.instance,
    });
    {
        let mut retired = RETIRED.lock();
        retired.retain(|(_, w)| w.strong_count() > 0);
        // `old` itself is one reference; anything beyond it is a handle.
        if TcbArc::strong_count(&old) > 1 {
            retired.push((TcbString::copy_from_str(driver), TcbArc::downgrade(&old)));
        }
    }
    drop(algs);
    // The instances the registry tracked as built on the old entry, and
    // those built on them.
    super::remove_spawns(alloc::vec![old.clone()]);
    super::remove_spawns(removed.clone());
    drop(old);
    drop(removed);
    Ok(())
}

/// Remove the registration `driver` if nothing uses it
/// (`CRYPTO_MSG_DELALG`'s `cra_refcnt > 2` test and the unregister, done
/// under one hold of the registry lock). `None` when nothing is
/// registered under that name, `Some(false)` when it is in use.
pub fn unregister_unused(driver: &str) -> Option<bool> {
    let mut algs = ALGS.lock();
    let retired = RETIRED.lock();
    let pos = algs.iter().position(|e| e.info.driver == driver)?;
    if users_locked(&algs, &retired, &algs[pos]) != 0 {
        return Some(false);
    }
    drop(retired);
    let entry = algs.remove(pos);
    drop(algs);
    SPAWNS.lock().retain(|(d, _)| d.as_str() != driver);
    drop(entry);
    Some(true)
}

/// Build `hmac(<driver>)` over the hash registered as `driver`, the
/// template instantiation `crypto_lookup_template` performs when the
/// argument is a driver name rather than an algorithm name.
pub(super) fn hmac_over_driver(name: &str) {
    let Some(inner) = name.strip_prefix("hmac(").and_then(|s| s.strip_suffix(')')) else {
        return;
    };
    let Some(base) = by_driver_but_hmac(inner, Kind::Hash) else {
        return;
    };
    if !base.info.key_sizes.is_empty() {
        return;
    }
    let Imp::Hash(h) = &base.imp else {
        return;
    };
    let info = AlgInfo {
        name: alloc::format!("hmac({})", base.info.name),
        driver: String::from(name),
        priority: base.info.priority,
        kind: Kind::Hash,
        block_size: base.info.block_size,
        out_size: base.info.out_size,
        iv_size: 0,
        key_sizes: Vec::new(),
        offload: base.info.offload,
    };
    let imp = Imp::Hash(narf_lib::sync::shared_arc(generic::Hmac {
        inner: h.clone(),
        block: base.info.block_size,
    }));
    // A racing instantiation may have registered it first; the caller's
    // driver lookup finds whichever won.
    let _ = super::register_instance(info, imp, alloc::vec![base.clone()]);
}

/// Resolve `name` the way `crypto_alg_mod_lookup` does for a user
/// request: a registration whose driver name is exactly `name` wins,
/// then the best tested implementation of the algorithm `name`
/// (instantiating a template on a miss). `by_driver` and `by_name` are
/// the kind's `alloc_*_driver` / `alloc_*`.
fn resolve<T>(
    name: &str,
    by_driver: fn(&str) -> Result<T, CryptoError>,
    by_name: fn(&str) -> Result<T, CryptoError>,
) -> Result<T, CryptoError> {
    ensure_generic();
    match by_driver(name) {
        Err(CryptoError::NotFound) => by_name(name),
        found => found,
    }
}

fn resolve_info(name: &str, kind: Kind) -> Result<AlgInfo, CryptoError> {
    use super::*;
    match kind {
        Kind::Hash => resolve(name, alloc_hash_driver, alloc_hash).map(|t| t.info().clone()),
        Kind::Skcipher => {
            resolve(name, alloc_skcipher_driver, alloc_skcipher).map(|t| t.info().clone())
        }
        Kind::Aead => resolve(name, alloc_aead_driver, alloc_aead).map(|t| t.info().clone()),
        Kind::Sig => resolve(name, alloc_sig_driver, alloc_sig).map(|t| t.info().clone()),
        Kind::Kpp => resolve(name, alloc_kpp_driver, alloc_kpp).map(|t| t.info().clone()),
        Kind::Akcipher => {
            resolve(name, alloc_akcipher_driver, alloc_akcipher).map(|t| t.info().clone())
        }
        Kind::Rng => resolve(name, alloc_rng_driver, alloc_rng).map(|t| t.info().clone()),
        Kind::Kem => resolve(name, alloc_kem_driver, alloc_kem).map(|t| t.info().clone()),
        Kind::Cipher => resolve(name, alloc_cipher_driver, alloc_cipher).map(|t| t.info().clone()),
    }
}

/// Instantiate `name` (an algorithm or a driver name) as `CRYPTO_MSG_NEWALG`
/// does, trying every kind (or only `kind`), and describe the
/// registration found.
pub fn instantiate(name: &str, kind: Option<Kind>) -> Result<AlgInfo, CryptoError> {
    let mut err = CryptoError::NotFound;
    for k in KINDS
        .iter()
        .copied()
        .filter(|k| kind.is_none_or(|want| want == *k))
    {
        match resolve_info(name, k) {
            Ok(info) => return Ok(info),
            Err(CryptoError::NotFound) => {}
            Err(e) => err = e,
        }
    }
    Err(err)
}

/// A hash / MAC handle on `name`, by driver or algorithm name.
pub fn alloc_hash_user(name: &str) -> Result<HashTfm, CryptoError> {
    resolve(name, super::alloc_hash_driver, super::alloc_hash)
}

/// A symmetric cipher handle on `name`, by driver or algorithm name.
pub fn alloc_skcipher_user(name: &str) -> Result<SkcipherTfm, CryptoError> {
    resolve(name, super::alloc_skcipher_driver, super::alloc_skcipher)
}

/// An AEAD handle on `name`, by driver or algorithm name; the tag length
/// starts at the algorithm's maximum.
pub fn alloc_aead_user(name: &str) -> Result<AeadTfm, CryptoError> {
    resolve(name, super::alloc_aead_driver, super::alloc_aead)
}

/// A DRBG handle on `name`, by driver or algorithm name.
pub fn alloc_rng_user(name: &str) -> Result<RngTfm, CryptoError> {
    resolve(name, super::alloc_rng_driver, super::alloc_rng)
}

/// Key state and duplication of a keyed handle, for interfaces that share
/// one handle between several users (`AF_ALG`'s bound socket and the
/// operation sockets accepted from it).
pub trait UserTfm: Sized {
    /// Whether the algorithm takes a key at all.
    fn takes_key(&self) -> bool;
    /// Whether it cannot run without one and has none yet
    /// (`CRYPTO_TFM_NEED_KEY`).
    fn needs_key(&self) -> bool;
    /// A second handle on the same implementation with the same key
    /// (and, for an AEAD, the same tag length).
    fn duplicate(&self) -> Self;
    /// A second handle on the same implementation with no key (an AEAD
    /// keeps its tag length): what a failed `setkey` leaves behind, since
    /// Linux sets `CRYPTO_TFM_NEED_KEY` again when one fails.
    fn unkeyed(&self) -> Self;
}

impl UserTfm for HashTfm {
    fn takes_key(&self) -> bool {
        hash_keyed(&self.entry.info)
    }

    /// `crypto_shash_alg_needs_key`: not for a hash whose key is optional
    /// (`CRYPTO_ALG_OPTIONAL_KEY`).
    fn needs_key(&self) -> bool {
        self.digest_key().is_err()
    }

    fn duplicate(&self) -> Self {
        HashTfm {
            entry: self.entry.clone(),
            key: self.key.clone(),
        }
    }

    fn unkeyed(&self) -> Self {
        HashTfm {
            entry: self.entry.clone(),
            key: None,
        }
    }
}

impl UserTfm for SkcipherTfm {
    fn takes_key(&self) -> bool {
        !super::keyless(&self.entry.info)
    }

    fn needs_key(&self) -> bool {
        self.takes_key() && self.key.is_none()
    }

    fn duplicate(&self) -> Self {
        SkcipherTfm {
            entry: self.entry.clone(),
            key: self.key.clone(),
        }
    }

    fn unkeyed(&self) -> Self {
        SkcipherTfm {
            entry: self.entry.clone(),
            key: None,
        }
    }
}

impl UserTfm for AeadTfm {
    fn takes_key(&self) -> bool {
        true
    }

    fn needs_key(&self) -> bool {
        self.key.is_none()
    }

    fn duplicate(&self) -> Self {
        AeadTfm {
            entry: self.entry.clone(),
            key: self.key.clone(),
            tag_len: self.tag_len,
        }
    }

    fn unkeyed(&self) -> Self {
        AeadTfm {
            entry: self.entry.clone(),
            key: None,
            tag_len: self.tag_len,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{is_instance, spawned_on};

    #[test]
    fn spawn_matches_whole_arguments_at_any_depth() {
        assert!(spawned_on("hmac(sha256-generic)", "sha256-generic"));
        assert!(spawned_on(
            "authenc(hmac(sha256-generic),cbc-aes-generic)",
            "cbc-aes-generic"
        ));
        assert!(spawned_on(
            "authenc(hmac(sha256-generic),cbc-aes-generic)",
            "hmac(sha256-generic)"
        ));
        assert!(spawned_on(
            "authenc(hmac(sha256-generic),cbc-aes-generic)",
            "sha256-generic"
        ));
        // A prefix or suffix of an argument is a different driver.
        assert!(!spawned_on("hmac(sha256-generic)", "sha256"));
        assert!(!spawned_on("hmac(xsha256-generic)", "sha256-generic"));
        assert!(!spawned_on("sha256-generic", "sha256-generic"));
        assert!(!spawned_on("hmac(sha256-generic)", ""));
    }

    #[test]
    fn instances_are_parenthesised_drivers() {
        assert!(is_instance("hmac(sha256-generic)"));
        assert!(!is_instance("cbc-aes-generic"));
    }
}
