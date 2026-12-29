// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What an SMP pairing leaves: the peer's identity, the signing keys and
//! the long term keys, on their way from the finished session to the bond
//! store and to userspace (Linux `smp_notify_keys`).

use alloc::vec::Vec;

use super::{NarfSmpCrypto, PumpCore};
use crate::bond_store::{Bond, KeyRole};
use crate::classic_security::{
    LinkKey, LK_AUTH_COMBINATION_P256, LK_DEBUG_COMBINATION, LK_UNAUTH_COMBINATION_P256,
};
use crate::identity::{self, Irk};
use crate::smp::{
    cut_to_size, ltk_from_link_key, CrossPairing, EncKey, Initiator, PairingMethod, Responder,
};

/// What a completed session leaves: the keys to store, and the
/// CSRK this side handed out, which only userspace keeps.
pub(super) struct Paired {
    /// The peer, its identity and its CSRK, with the long term key of a
    /// pairing with Secure Connections.
    bond: Bond,
    /// The long term keys that a legacy pairing handed out, in place of the
    /// one in `bond`: the peer's, then this side's.
    legacy: Option<[Option<(KeyRole, EncKey)>; 2]>,
    own_csrk: Option<[u8; 16]>,
    /// The BR/EDR link key that a pairing with Secure Connections has given
    /// as well.
    link_key: Option<[u8; 16]>,
}

/// The keys of [`Initiator::legacy_keys`] with the role that each is for.
fn by_role(keys: (Option<&EncKey>, Option<&EncKey>)) -> [Option<(KeyRole, EncKey)>; 2] {
    let (peers, own) = keys;
    [
        peers.map(|key| (KeyRole::Central, key.clone())),
        own.map(|key| (KeyRole::Peripheral, key.clone())),
    ]
}

impl Paired {
    /// What the completed session `r` leaves, in which `peer_addr` was the
    /// initiator.
    pub(super) fn with_initiator(r: &Responder<NarfSmpCrypto>, peer_addr: [u8; 7]) -> Self {
        Self {
            bond: Bond {
                peer_addr,
                role: KeyRole::Both,
                ltk: r.ltk,
                ediv: 0,
                rand: [0; 8],
                key_size: r.key_size,
                authenticated: r.method != PairingMethod::JustWorks,
                debug: r.debug_key && r.is_secure(),
                bonding: r.bonded,
                peer_irk: r.peer_irk,
                peer_identity_addr: r.peer_identity_addr,
                peer_csrk: r.peer_csrk,
            },
            legacy: (!r.is_secure()).then(|| by_role(r.legacy_keys())),
            own_csrk: r.own_csrk(),
            link_key: r.link_key,
        }
    }

    /// What the completed session `i` leaves, in which `peer_addr` was the
    /// responder.
    pub(super) fn with_responder(i: &Initiator<NarfSmpCrypto>, peer_addr: [u8; 7]) -> Self {
        Self {
            bond: Bond {
                peer_addr,
                role: KeyRole::Both,
                ltk: i.ltk,
                ediv: 0,
                rand: [0; 8],
                key_size: i.key_size,
                authenticated: i.method != PairingMethod::JustWorks,
                debug: i.debug_key && i.is_secure(),
                bonding: i.bonded,
                peer_irk: i.peer_irk,
                peer_identity_addr: i.peer_identity_addr,
                peer_csrk: i.peer_csrk,
            },
            legacy: (!i.is_secure()).then(|| by_role(i.legacy_keys())),
            own_csrk: i.own_csrk(),
            link_key: i.link_key,
        }
    }
}

impl Paired {
    /// What the pairing `s` over a BR/EDR link with the key `link_key` leaves
    /// for LE with the same peer (Linux `sc_generate_ltk`).
    pub(super) fn over_bredr(
        s: &CrossPairing,
        peer_addr: [u8; 7],
        link_key: Option<&LinkKey>,
        bonding: bool,
    ) -> Self {
        let derived = link_key.filter(|_| s.derives_ltk);
        let ltk = derived.map(|key| {
            let full = ltk_from_link_key(&NarfSmpCrypto, &key.value, s.ct2);
            cut_to_size(full, s.key_size)
        });
        let made_by = |kind| link_key.is_some_and(|key| key.key_type == kind);
        let debug = made_by(LK_DEBUG_COMBINATION);
        Self {
            // The address is a public one of LE as well.
            bond: Bond {
                peer_addr,
                role: KeyRole::Both,
                ltk: ltk.unwrap_or_default(),
                ediv: 0,
                rand: [0; 8],
                key_size: s.key_size,
                authenticated: made_by(LK_AUTH_COMBINATION_P256),
                debug,
                bonding: bonding && !debug,
                peer_irk: s.peer_irk,
                peer_identity_addr: s.peer_identity_addr,
                peer_csrk: s.peer_csrk,
            },
            // Without a key derived there is none to hold.
            legacy: ltk.is_none().then_some([None, None]),
            own_csrk: s.own_csrk(),
            link_key: None,
        }
    }
}

/// The bonds to keep: `bond` itself, or one for each long term key that a
/// legacy pairing has handed out.
fn bonds(bond: Bond, legacy: Option<[Option<(KeyRole, EncKey)>; 2]>) -> Vec<Bond> {
    let Some(keys) = legacy else {
        return alloc::vec![bond];
    };
    keys.into_iter()
        .flatten()
        .map(|(role, key)| Bond {
            role,
            ltk: key.ltk,
            ediv: key.ediv,
            rand: key.rand,
            peer_addr: bond.peer_addr,
            key_size: bond.key_size,
            authenticated: bond.authenticated,
            debug: false,
            bonding: bond.bonding,
            peer_irk: bond.peer_irk,
            peer_identity_addr: bond.peer_identity_addr,
            peer_csrk: bond.peer_csrk,
        })
        .collect()
}

impl PumpCore {
    /// Hold the keys that a pairing on the link has given, in place of what
    /// was held for the same peer (`hci_add_ltk`, `hci_add_irk`), and hand the
    /// peer's identity and the keys to userspace (NEW_IRK, NEW_CSRK,
    /// NEW_LONG_TERM_KEY), which keeps them if the two sides have bonded. A
    /// peer that has said who it is goes by its
    /// identity address from here on (Linux `smp_notify_keys`); an identity
    /// that cannot be one is forgotten with its key. A debug key ends with
    /// the pairing unless userspace has debug keys kept, and so does the key
    /// that it has taken the place of (`smp_chan_destroy`).
    pub(super) fn store_paired_bond(&mut self, conn_idx: usize, paired: Paired) {
        let Paired {
            mut bond,
            legacy,
            own_csrk,
            link_key,
        } = paired;
        let on_air = self.connections[conn_idx].on_air;
        let mut rpa = [0u8; 6];
        if identity::is_rpa(&on_air) {
            rpa.copy_from_slice(&on_air[1..]);
        }
        let named = bond.peer_identity_addr.filter(|_| bond.identity_valid());
        match named.zip(bond.peer_irk) {
            Some((identity, key)) => {
                identity::add(self.index as u16, Irk { identity, key, rpa });
                crate::mgmt::new_irk(self.index, &bond);
                bond.peer_addr = identity;
                if self.connections[conn_idx].le {
                    self.identify_peer(conn_idx, identity);
                }
            }
            None => {
                bond.peer_irk = None;
                bond.peer_identity_addr = None;
            }
        }
        let link_key = link_key.map(|value| LinkKey {
            bd_addr: address_of(&bond.peer_addr),
            key_type: match (bond.debug, bond.authenticated) {
                (true, _) => LK_DEBUG_COMBINATION,
                (false, true) => LK_AUTH_COMBINATION_P256,
                (false, false) => LK_UNAUTH_COMBINATION_P256,
            },
            value,
            pin_len: 0,
        });
        crate::mgmt::new_csrks(self.index, &bond, own_csrk);
        for bond in bonds(bond, legacy) {
            crate::mgmt::new_long_term_key(self.index, &bond);
            if bond.debug && !crate::mgmt::keeps_debug_keys(self.index as u16) {
                let _ = self.bonds.forget(&bond.peer_addr);
            } else {
                let _ = self.bonds.store(bond);
            }
        }
        self.refresh_sealed_bonds();
        if let Some(key) = link_key {
            self.keep_derived_link_key(key);
        }
    }

    /// Hold a link key that came from an LE pairing, and hand it to userspace
    /// (NEW_LINK_KEY), which keeps every one but a debug key (Linux
    /// `hci_persistent_key`).
    fn keep_derived_link_key(&mut self, key: LinkKey) {
        let index = self.index as u16;
        let debug = key.key_type == LK_DEBUG_COMBINATION;
        crate::mgmt::new_link_key(self.index, &key, !debug);
        if debug && !crate::mgmt::keeps_debug_keys(index) {
            crate::mgmt::forget_link_key(index, &key.bd_addr);
        } else {
            crate::mgmt::store_link_key(index, key);
        }
    }
}

/// The BD_ADDR of an address with its type.
fn address_of(peer: &[u8; 7]) -> [u8; 6] {
    let mut out = [0u8; 6];
    out.copy_from_slice(&peer[1..]);
    out
}
