// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Who LE devices are: the identity resolving keys (IRKs) a controller's
//! peers have handed out, the identity a resolvable private address stands
//! for, the keys userspace has blocked, and the resolvable private address
//! this side goes out under itself. Linux keeps the same in
//! `hdev->identity_resolving_keys`, `hdev->blocked_keys` and `hdev->rpa`
//! (`net/bluetooth/hci_core.c`, `net/bluetooth/smp.c`).
//!
//! An address here is `[type, bd_addr]` with type 0 for public and 1 for
//! random, as everywhere in the pump, and keys and addresses are least
//! significant octet first, as they are sent. mgmt and the pump both read
//! and change this state, so it lives in shared memory under one lock,
//! which is never held over a call into either. The lists are in blocks: they
//! grow under that lock, to as much as one mgmt command carries.
//!
//! Spec: Bluetooth Core Specification 5.3, Vol 3 Part H §2.2.2 (`ah`), Vol 6
//! Part B §1.3 (device addresses).

use alloc::alloc::Allocator;
use alloc::boxed::Box;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;
use narf_memory::{shared_vec, SharedAlloc, SharedVec};
use narf_time::Deadline;
use zeroize::Zeroize;

use crate::smp::{SmpCrypto, MAX_ENC_KEY_SIZE, MIN_ENC_KEY_SIZE};

/// For how many seconds a resolvable private address of this side is used
/// (Linux `DEFAULT_RPA_TIMEOUT`), and the bounds of another setting (Linux
/// `rpa_timeout_set`).
const DEFAULT_RPA_TIMEOUT: u32 = 15 * 60;
const RPA_TIMEOUTS: core::ops::RangeInclusive<u32> = 30..=24 * 60 * 60;

/// One peer's IRK (Linux `struct smp_irk`), overwritten when it goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Irk {
    /// The peer's identity address.
    pub identity: [u8; 7],
    pub key: [u8; 16],
    /// The resolvable private address the peer was last seen under, or
    /// zero.
    pub rpa: [u8; 6],
}

impl Drop for Irk {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Replace `list` with one of the entries that `keep` names and of room for
/// more. Every copy of a key is overwritten so: a list that closes a gap or
/// grows in place leaves some behind.
pub(crate) fn rebuild<T: Clone, A: Allocator + Clone>(
    list: &mut Vec<T, A>,
    keep: impl Fn(&T) -> bool,
) {
    let mut kept = Vec::with_capacity_in(2 * list.len().max(4), list.allocator().clone());
    kept.extend(list.iter().filter(|entry| keep(entry)).cloned());
    *list = kept;
}

/// What a blocked key is not to be used as (Linux
/// `HCI_BLOCKED_KEY_TYPE_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum KeyKind {
    Link = 0x00,
    LongTerm = 0x01,
    Identity = 0x02,
}

/// A key SET_BLOCKED_KEYS named, with the type it gave.
pub(crate) type BlockedKey = (u8, [u8; 16]);

struct Controller {
    index: u16,
    /// Each stays where it is until it goes, and is overwritten then.
    irks: TcbChunks<Box<Irk, SharedAlloc>>,
    blocked: TcbChunks<BlockedKey>,
    /// Peers are asked for their identity: userspace knows of IRKs (Linux
    /// `HCI_RPA_RESOLVING`).
    resolving: bool,
    /// This side's resolvable private address, and when it has run out.
    own_rpa: Option<([u8; 6], Deadline)>,
    /// When what SET_ADVERTISING advertises is to begin anew for another one,
    /// once for each address (Linux `rpa_expired`).
    rpa_timer: Option<Deadline>,
    rpa_timeout: u32,
    /// The shortest and the longest LE key a pairing agrees to.
    key_sizes: (u8, u8),
    /// The random address the controller was told of last.
    programmed: Option<[u8; 6]>,
    /// The address, with its type, that the advertisement on the air goes
    /// out under.
    advertised: Option<[u8; 7]>,
}

impl Controller {
    /// When an address taken up now runs out.
    fn rpa_until(&self) -> Deadline {
        Deadline::after_ms(u64::from(self.rpa_timeout) * 1000)
    }
}

static CONTROLLERS: IrqSafeSpinLock<SharedVec<Controller>> =
    IrqSafeSpinLock::new(SharedVec::new_in(SharedAlloc));

/// Run `f` on controller `index`'s record, making one if there is none.
fn with<R>(index: u16, f: impl FnOnce(&mut Controller) -> R) -> R {
    let mut all = CONTROLLERS.lock();
    let pos = match all.iter().position(|c| c.index == index) {
        Some(pos) => pos,
        None => {
            all.push(Controller {
                index,
                irks: TcbChunks::new(),
                blocked: TcbChunks::new(),
                resolving: false,
                own_rpa: None,
                rpa_timer: None,
                rpa_timeout: DEFAULT_RPA_TIMEOUT,
                key_sizes: (MIN_ENC_KEY_SIZE, MAX_ENC_KEY_SIZE),
                programmed: None,
                advertised: None,
            });
            all.len() - 1
        }
    };
    f(&mut all[pos])
}

/// Whether `addr` is a resolvable private address (Linux
/// `hci_bdaddr_is_rpa`).
pub(crate) fn is_rpa(addr: &[u8; 7]) -> bool {
    addr[0] == 1 && addr[6] & 0xC0 == 0x40
}

/// Whether `addr` can be an identity: public, or static random (Linux
/// `hci_is_identity_address`).
pub(crate) fn is_identity(addr: &[u8; 7]) -> bool {
    match addr[0] {
        0 => true,
        1 => addr[6] & 0xC0 == 0xC0,
        _ => false,
    }
}

/// The random address hash function `ah` (§2.2.2): the 24 low bits of
/// AES-128 under `irk` of `prand` padded with zeros.
fn ah(irk: &[u8; 16], prand: [u8; 3]) -> [u8; 3] {
    let mut key = *irk;
    key.reverse();
    let mut block = [0u8; 16];
    block[13..].copy_from_slice(&[prand[2], prand[1], prand[0]]);
    // The first block of CTR key stream is the counter encrypted.
    let mut out = [0u8; 16];
    let _ = narf_crypto::aes_ctr::ctr_apply(&key, block, &mut out);
    [out[15], out[14], out[13]]
}

/// Whether `irk` made the resolvable private address `rpa` (Linux
/// `smp_irk_matches`).
pub(crate) fn irk_matches(irk: &[u8; 16], rpa: &[u8; 6]) -> bool {
    ah(irk, [rpa[3], rpa[4], rpa[5]]) == rpa[..3]
}

/// A resolvable private address made with `irk` (Linux
/// `smp_generate_rpa`), or `None` without entropy.
pub(crate) fn generate_rpa(irk: &[u8; 16]) -> Option<[u8; 6]> {
    let random = crate::pump::NarfSmpCrypto.rand128()?;
    // The random part is neither all zeros nor all ones (Vol 6 Part B
    // §1.3.2.2).
    let part = random.chunks_exact(3).find(|r| {
        let top = r[2] & 0x3F;
        (r[0], r[1], top) != (0, 0, 0) && (r[0], r[1], top) != (0xFF, 0xFF, 0x3F)
    })?;
    let prand = [part[0], part[1], (part[2] & 0x3F) | 0x40];
    let hash = ah(irk, prand);
    Some([hash[0], hash[1], hash[2], prand[0], prand[1], prand[2]])
}

/// The resolvable private address controller `index` goes out under with
/// `irk`, a new one when the last has run out (Linux
/// `hci_update_random_address_sync`). `None` without entropy.
pub(crate) fn own_rpa(index: u16, irk: &[u8; 16]) -> Option<[u8; 6]> {
    if let Some((rpa, _)) = with(index, |c| c.own_rpa).filter(|(_, until)| !until.expired()) {
        return Some(rpa);
    }
    let rpa = generate_rpa(irk)?;
    with(index, |c| {
        c.own_rpa = Some((rpa, c.rpa_until()));
        c.rpa_timer = Some(c.rpa_until());
    });
    Some(rpa)
}

/// When the time that began with the last new address of [`own_rpa`] is over,
/// until that has been seen to. [`expire_own_rpa`] does not change it.
pub(crate) fn rpa_timer(index: u16) -> Option<Deadline> {
    with(index, |c| c.rpa_timer)
}

/// [`rpa_timer`] has been seen to.
pub(crate) fn clear_rpa_timer(index: u16) {
    with(index, |c| c.rpa_timer = None);
}

/// Test-only: that time is over.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __test_end_rpa_timer(index: u16) {
    with(index, |c| {
        c.rpa_timer = c.rpa_timer.map(|_| Deadline::after_ns(0))
    });
}

/// When a resolvable private address that is used from now on has run out.
pub(crate) fn rpa_until(index: u16) -> Deadline {
    with(index, |c| c.rpa_until())
}

/// The address [`own_rpa`] gave last, and when it runs out.
pub(crate) fn last_own_rpa(index: u16) -> Option<([u8; 6], Deadline)> {
    with(index, |c| c.own_rpa)
}

/// Have the next [`own_rpa`] give a new address.
pub(crate) fn drop_own_rpa(index: u16) {
    with(index, |c| {
        c.own_rpa = None;
        c.rpa_timer = None;
    });
}

/// The time of [`own_rpa`]'s address has run out (Linux `HCI_RPA_EXPIRED`).
pub(crate) fn expire_own_rpa(index: u16) {
    with(index, |c| {
        if let Some((_, until)) = c.own_rpa.as_mut() {
            *until = Deadline::after_ns(0);
        }
    });
}

/// Use [`own_rpa`]'s address for once more its time: there is no other.
pub(crate) fn keep_own_rpa(index: u16) {
    with(index, |c| {
        c.own_rpa = c.own_rpa.map(|(rpa, _)| (rpa, c.rpa_until()));
        c.rpa_timer = c.own_rpa.map(|_| c.rpa_until());
    });
}

/// The random address the controller was told of last, if it was.
pub(crate) fn programmed(index: u16) -> Option<[u8; 6]> {
    with(index, |c| c.programmed)
}

/// Record [`programmed`].
pub(crate) fn set_programmed(index: u16, address: Option<[u8; 6]>) {
    with(index, |c| c.programmed = address);
}

/// The address, with its type, that the advertisement on the air goes out
/// under, if there is one.
pub(crate) fn advertised(index: u16) -> Option<[u8; 7]> {
    with(index, |c| c.advertised)
}

/// Record [`advertised`]. Returns what it was.
pub(crate) fn set_advertised(index: u16, address: Option<[u8; 7]>) -> Option<[u8; 7]> {
    with(index, |c| core::mem::replace(&mut c.advertised, address))
}

/// Whether the advertisement on the air goes out under [`own_rpa`]'s
/// address. `None` when there is none on the air.
pub(crate) fn advertises_privately(index: u16) -> Option<bool> {
    with(index, |c| {
        let address = c.advertised?;
        let own = c.own_rpa.is_some_and(|(rpa, _)| address[1..] == rpa);
        Some(address[0] == 1 && own)
    })
}

/// The shortest and the longest LE key, in octets, that a pairing agrees
/// to (Linux `le_min_key_size`, `le_max_key_size`).
pub(crate) fn key_sizes(index: u16) -> (u8, u8) {
    with(index, |c| c.key_sizes)
}

/// Set one of [`key_sizes`], the longest or the shortest. False when it is
/// beyond what the specification or the other one allows (Linux
/// `min_key_size_set`, `max_key_size_set`).
pub(crate) fn set_key_size(index: u16, longest: bool, size: u8) -> bool {
    with(index, |c| {
        let (min, max) = c.key_sizes;
        let new = if longest { (min, size) } else { (size, max) };
        let valid = new.0 >= MIN_ENC_KEY_SIZE && new.1 <= MAX_ENC_KEY_SIZE && new.0 <= new.1;
        if valid {
            c.key_sizes = new;
        }
        valid
    })
}

/// For how many seconds [`own_rpa`] gives the same address.
pub(crate) fn rpa_timeout(index: u16) -> u32 {
    with(index, |c| c.rpa_timeout)
}

/// Set [`rpa_timeout`], for the next address. False when it is not one
/// that Linux takes.
pub(crate) fn set_rpa_timeout(index: u16, seconds: u32) -> bool {
    let valid = RPA_TIMEOUTS.contains(&seconds);
    if valid {
        with(index, |c| c.rpa_timeout = seconds);
    }
    valid
}

/// Whether peers are asked for their identity.
pub(crate) fn resolving(index: u16) -> bool {
    with(index, |c| c.resolving)
}

/// Ask peers for their identity from here on.
pub(crate) fn start_resolving(index: u16) {
    with(index, |c| c.resolving = true);
}

/// A copy of the rows of a list of controller `index`. The memory for it comes
/// with the lock free, and a copy of a key is never moved.
fn copy_of<T, R>(
    index: u16,
    list: fn(&Controller) -> &TcbChunks<T>,
    row: fn(&T) -> R,
) -> SharedVec<R> {
    let mut copy = shared_vec();
    loop {
        copy.reserve_exact(with(index, |c| list(c).len()));
        let fits = with(index, |c| {
            let fits = list(c).len() <= copy.capacity();
            if fits {
                copy.extend(list(c).iter().map(row));
            }
            fits
        });
        if fits {
            return copy;
        }
    }
}

/// Controller `index`'s IRKs, the one held longest first.
pub(crate) fn irks(index: u16) -> SharedVec<Irk> {
    copy_of(index, |c| &c.irks, |irk| Irk::clone(irk))
}

/// The identity behind `addr`: that of the peer whose IRK made it, or
/// `addr` itself when it is no resolvable private address or nobody's
/// here (Linux `hci_get_irk`).
pub(crate) fn resolve(index: u16, addr: &[u8; 7]) -> [u8; 7] {
    if !is_rpa(addr) {
        return *addr;
    }
    find_by_rpa(index, addr).map_or(*addr, |irk| irk.identity)
}

/// [`resolve`] for an address that has just been heard. One that is a
/// peer's identity shows that whatever private address it was known under
/// is no longer in use: it is called at its identity address from here on
/// (Linux `process_adv_report`).
pub(crate) fn heard(index: u16, addr: &[u8; 7]) -> [u8; 7] {
    let peer = resolve(index, addr);
    if peer == *addr {
        with(index, |c| {
            if let Some(held) = c.irks.iter_mut().find(|i| i.identity == *addr) {
                held.rpa = [0; 6];
            }
        });
    }
    peer
}

/// A new non-resolvable private address (Vol 6 Part B §1.3.2.2), other than
/// the public address `own`. `None` without entropy.
pub(crate) fn non_resolvable(own: &[u8; 6]) -> Option<[u8; 6]> {
    let random = crate::pump::NarfSmpCrypto.rand128()?;
    let mut address = [0u8; 6];
    address.copy_from_slice(&random[..6]);
    address[5] &= 0x3F;
    let usable = address != *own && address != [0; 6] && address != [255, 255, 255, 255, 255, 63];
    usable.then_some(address)
}

/// The IRK that made `addr`, which the peer is then known to be using.
/// The address seen last needs no computation (Linux
/// `hci_find_irk_by_rpa`).
fn find_by_rpa(index: u16, addr: &[u8; 7]) -> Option<Irk> {
    let mut rpa = [0u8; 6];
    rpa.copy_from_slice(&addr[1..]);
    let known = with(index, |c| {
        let known = c.irks.iter().rfind(|i| i.rpa == rpa);
        known.map(|irk| Irk::clone(irk))
    });
    let found = known.or_else(|| search(index, &rpa))?;
    (!is_blocked(index, KeyKind::Identity, &found.key)).then_some(found)
}

/// The IRK that made `rpa`, which is remembered with it. Of two peers with
/// one key it is the one whose key came last (Linux `hci_add_irk` puts a new
/// one first).
fn search(index: u16, rpa: &[u8; 6]) -> Option<Irk> {
    // One key at a time, so that the lock is free during the computations.
    let mut left = with(index, |c| c.irks.len());
    while let Some(irk) = left
        .checked_sub(1)
        .and_then(|pos| with(index, |c| c.irks.get(pos).map(|irk| Irk::clone(irk))))
    {
        if irk_matches(&irk.key, rpa) {
            with(index, |c| {
                let held = c.irks.iter_mut().find(|i| i.identity == irk.identity);
                if let Some(held) = held {
                    held.rpa = *rpa;
                }
            });
            return Some(irk);
        }
        left -= 1;
    }
    None
}

/// The IRK of the peer with this identity address (Linux
/// `hci_find_irk_by_addr`).
pub(crate) fn by_address(index: u16, identity: &[u8; 7]) -> Option<Irk> {
    let found = with(index, |c| {
        let found = c.irks.iter().find(|i| i.identity == *identity);
        found.map(|irk| Irk::clone(irk))
    })?;
    (!is_blocked(index, KeyKind::Identity, &found.key)).then_some(found)
}

/// Where to reach `peer`: the resolvable private address it was last seen
/// under, or else the address itself (Linux `hci_connect_le`).
pub(crate) fn address_to_call(index: u16, peer: &[u8; 7]) -> [u8; 7] {
    match by_address(index, peer) {
        Some(irk) if irk.rpa != [0; 6] => {
            let mut addr = [1u8; 7];
            addr[1..].copy_from_slice(&irk.rpa);
            addr
        }
        _ => *peer,
    }
}

/// Keep `irk`, in place of the one its identity had (Linux `hci_add_irk`,
/// which has no limit; one LOAD_IRKS has).
pub(crate) fn add(index: u16, irk: Irk) {
    with(index, |c| {
        if let Some(held) = c.irks.iter_mut().find(|i| i.identity == irk.identity) {
            **held = irk;
            return;
        }
        c.irks.push(Box::new_in(irk, SharedAlloc));
    });
}

/// Replace all of controller `index`'s IRKs (Linux `load_irks`). Blocked
/// ones are left out. The list is in priority order: where two entries
/// share a key, the first of them resolves it, so they are added last
/// first (`search` takes the newest match, as `add` leaves it).
pub(crate) fn load(index: u16, irks: &[Irk]) {
    with(index, |c| {
        c.irks.clear();
        c.resolving = true;
    });
    for irk in irks.iter().rev() {
        if !is_blocked(index, KeyKind::Identity, &irk.key) {
            add(index, irk.clone());
        }
    }
}

/// Forget the IRK of `identity` (Linux `hci_remove_irk`).
pub(crate) fn remove(index: u16, identity: &[u8; 7]) {
    with(index, |c| c.irks.retain(|i| i.identity != *identity));
}

/// Replace the keys that are not to be used on controller `index` (Linux
/// `set_blocked_keys`).
pub(crate) fn set_blocked(index: u16, keys: impl Iterator<Item = BlockedKey>) {
    let list = TcbChunks::from_iter(keys);
    let old = with(index, |c| core::mem::replace(&mut c.blocked, list));
    drop(old);
}

/// The keys that are not to be used on controller `index`.
pub(crate) fn blocked(index: u16) -> SharedVec<BlockedKey> {
    copy_of(index, |c| &c.blocked, |key| *key)
}

/// Whether `key` is not to be used as a `kind` of key (Linux
/// `hci_is_blocked_key`).
pub(crate) fn is_blocked(index: u16, kind: KeyKind, key: &[u8; 16]) -> bool {
    with(index, |c| {
        c.blocked
            .iter()
            .any(|(k, value)| *k == kind as u8 && value == key)
    })
}

/// Forget all about controller `index`, which is gone.
pub(crate) fn forget(index: u16) {
    CONTROLLERS.lock().retain(|c| c.index != index);
}

/// Test-only: forget all controllers.
#[doc(hidden)]
pub(crate) fn __test_reset() {
    CONTROLLERS.lock().clear();
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A controller index no other test uses.
    const INDEX: u16 = 0x7E01;
    /// The IRK, `prand` and hash of Vol 3 Part H Appendix D.7.
    const KEY: [u8; 16] = [
        0x9B, 0x7D, 0x39, 0x0A, 0xA6, 0x10, 0x10, 0x34, 0x05, 0xAD, 0xC8, 0x57, 0xA3, 0x34, 0x02,
        0xEC,
    ];
    const RPA: [u8; 6] = [0xAA, 0xFB, 0x0D, 0x94, 0x81, 0x70];
    const ALICE: [u8; 7] = [0, 1, 2, 3, 4, 5, 6];
    const BOB: [u8; 7] = [1, 1, 2, 3, 4, 5, 0xC6];

    fn random(addr: [u8; 6]) -> [u8; 7] {
        let mut out = [1u8; 7];
        out[1..].copy_from_slice(&addr);
        out
    }

    /// What an identity resolves to, who is reached where, and that a peer
    /// changes nothing about another's key.
    fn run() -> Result<(), &'static str> {
        if !irk_matches(&KEY, &RPA) || irk_matches(&[0x9B; 16], &RPA) {
            return Err("ah does not give the hash of the specification's sample");
        }
        let on_air = random(RPA);
        if !is_rpa(&on_air) || is_identity(&on_air) || !is_identity(&ALICE) || !is_identity(&BOB) {
            return Err("an address was taken for another kind");
        }
        let irk = |identity, key| Irk {
            identity,
            key,
            rpa: [0; 6],
        };
        if resolve(INDEX, &on_air) != on_air {
            return Err("an address resolved without a key");
        }
        add(INDEX, irk(BOB, [7; 16]));
        add(INDEX, irk(ALICE, KEY));
        if address_to_call(INDEX, &ALICE) != ALICE {
            return Err("a peer not seen yet is reached at its identity address");
        }
        if resolve(INDEX, &on_air) != ALICE
            || resolve(INDEX, &BOB) != BOB
            || address_to_call(INDEX, &ALICE) != on_air
            || address_to_call(INDEX, &BOB) != BOB
        {
            return Err("a resolvable private address did not give its peer's identity");
        }
        // Heard under its identity address, a peer is called there again.
        let at_rest = heard(INDEX, &BOB) == BOB && address_to_call(INDEX, &ALICE) == on_air;
        if !at_rest || heard(INDEX, &ALICE) != ALICE || address_to_call(INDEX, &ALICE) != ALICE {
            return Err("an address that a peer has left was kept");
        }
        // The same key under another identity does not take the address over.
        add(INDEX, irk(BOB, KEY));
        if irks(INDEX).len() != 2 || irks(INDEX).iter().any(|i| i.key != KEY) {
            return Err("a peer's new key did not replace its old one");
        }
        load(INDEX, &[irk(ALICE, KEY), irk(BOB, KEY)]);
        if resolve(INDEX, &on_air) != ALICE {
            return Err("the peer known longest lost its address to another");
        }
        remove(INDEX, &BOB);
        if by_address(INDEX, &BOB).is_some() || by_address(INDEX, &ALICE).is_none() {
            return Err("removing one peer's key did not remove exactly that");
        }

        // A key blocked as another kind may still resolve.
        set_blocked(INDEX, [(KeyKind::LongTerm as u8, KEY)].into_iter());
        if resolve(INDEX, &on_air) != ALICE {
            return Err("a key was blocked as something else than it is");
        }
        set_blocked(INDEX, [(KeyKind::Identity as u8, KEY)].into_iter());
        if resolve(INDEX, &on_air) != on_air || address_to_call(INDEX, &ALICE) != ALICE {
            return Err("a blocked key was used");
        }
        load(INDEX, &[irk(ALICE, KEY), irk(BOB, [7; 16])]);
        if irks(INDEX).iter().any(|i| i.identity == ALICE) {
            return Err("a blocked key was loaded");
        }
        Ok(())
    }

    /// This side's address resolves with its key, stays while its time
    /// runs, and gives way to another after that.
    fn smoke_identity_own_address_changes() -> TestResult {
        forget(INDEX);
        crate::pump::test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        let first = own_rpa(INDEX, &KEY);
        let same = own_rpa(INDEX, &KEY);
        let bounds = set_rpa_timeout(INDEX, 30)
            && !set_rpa_timeout(INDEX, 29)
            && !set_rpa_timeout(INDEX, 86_401)
            && rpa_timeout(INDEX) == 30;
        expire_own_rpa(INDEX);
        let next = own_rpa(INDEX, &KEY);
        let left = last_own_rpa(INDEX).map(|(rpa, until)| (Some(rpa), until.expired()));
        crate::pump::test_entropy::clear();
        forget(INDEX);
        let made =
            |rpa: Option<[u8; 6]>| rpa.is_some_and(|a| is_rpa(&random(a)) && irk_matches(&KEY, &a));
        if !made(first) || !made(next) {
            return TestResult::Fail("the address does not resolve with the key");
        }
        if same != first || next == first || left != Some((next, false)) {
            return TestResult::Fail("the address did not change with its time");
        }
        if !bounds {
            return TestResult::Fail("the time is not bounded as in Linux");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/identity", smoke_identity_own_address_changes);

    fn smoke_identity_resolves_known_peers() -> TestResult {
        forget(INDEX);
        let result = run();
        forget(INDEX);
        match result {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    }
    kernel_test_in!("bluetooth/identity", smoke_identity_resolves_known_peers);

    /// A peer has one key, which a new one takes the place of, however many
    /// peers there are, and of two peers with the same key an address stands
    /// for the one that came last.
    fn smoke_identity_newest_key_counts() -> TestResult {
        forget(INDEX);
        let on_air = random(RPA);
        let irk = |identity, key| Irk {
            identity,
            key,
            rpa: [0; 6],
        };
        add(INDEX, irk(BOB, KEY));
        add(INDEX, irk(ALICE, KEY));
        let both = resolve(INDEX, &on_air);
        // The address seen last is looked up without the key.
        let again = resolve(INDEX, &on_air);
        add(INDEX, irk(ALICE, [0xEE; 16]));
        let renewed = by_address(INDEX, &ALICE).map(|i| i.key);
        let left = resolve(INDEX, &on_air);
        let len = irks(INDEX).len();
        forget(INDEX);
        if [both, again] != [ALICE, ALICE] || left != BOB {
            return TestResult::Fail("an address does not stand for the peer whose key came last");
        }
        if renewed != Some([0xEE; 16]) || len != 2 {
            return TestResult::Fail("a new key did not take the place of the old one");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/identity", smoke_identity_newest_key_counts);
}
