// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What an SMP pairing leaves: the peer's identity, the signing keys and
//! the long term keys, on their way from the finished session to the bond
//! store and to userspace (Linux `smp_notify_keys`).

use alloc::vec::Vec;

use super::{NarfSmpCrypto, PumpCore};
use crate::bond_store::{Bond, KeyRole};
use crate::identity::{self, Irk};
use crate::smp::{EncKey, Initiator, PairingMethod, Responder};

/// What a completed session that bonds leaves: the keys to store, and the
/// CSRK this side handed out, which only userspace keeps.
pub(super) struct Paired {
    /// The peer, its identity and its CSRK, with the long term key of a
    /// pairing with Secure Connections.
    bond: Bond,
    /// The long term keys that a legacy pairing handed out, in place of the
    /// one in `bond`: the peer's, then this side's.
    legacy: Option<[Option<(KeyRole, EncKey)>; 2]>,
    own_csrk: Option<[u8; 16]>,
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
                peer_irk: r.peer_irk,
                peer_identity_addr: r.peer_identity_addr,
                peer_csrk: r.peer_csrk,
            },
            legacy: (!r.is_secure()).then(|| by_role(r.legacy_keys())),
            own_csrk: r.own_csrk(),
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
                peer_irk: i.peer_irk,
                peer_identity_addr: i.peer_identity_addr,
                peer_csrk: i.peer_csrk,
            },
            legacy: (!i.is_secure()).then(|| by_role(i.legacy_keys())),
            own_csrk: i.own_csrk(),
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
            peer_irk: bond.peer_irk,
            peer_identity_addr: bond.peer_identity_addr,
            peer_csrk: bond.peer_csrk,
        })
        .collect()
}

impl PumpCore {
    /// Keep the bond a pairing on the link has completed, and hand the
    /// peer's identity and the keys to userspace (NEW_IRK, NEW_CSRK,
    /// NEW_LONG_TERM_KEY). A peer that has said who it is goes by its
    /// identity address from here on (Linux `smp_notify_keys`); an identity
    /// that cannot be one is forgotten with its key. A debug key ends with
    /// the pairing unless userspace has debug keys kept, and so does the key
    /// that it has taken the place of (`smp_chan_destroy`).
    pub(super) fn store_paired_bond(&mut self, conn_idx: usize, paired: Paired) {
        let Paired {
            mut bond,
            legacy,
            own_csrk,
        } = paired;
        let on_air = self.connections[conn_idx].on_air;
        let mut rpa = [0u8; 6];
        if identity::is_rpa(&on_air) {
            rpa.copy_from_slice(&on_air[1..]);
        }
        let named = bond.peer_identity_addr.filter(|_| bond.identity_valid());
        let known = match (named, bond.peer_irk) {
            (Some(identity), Some(key)) => {
                identity::add(self.index as u16, Irk { identity, key, rpa })
            }
            _ => false,
        };
        match named {
            Some(identity) if known => {
                crate::mgmt::new_irk(self.index, &bond);
                bond.peer_addr = identity;
                self.identify_peer(conn_idx, identity);
            }
            _ => {
                bond.peer_irk = None;
                bond.peer_identity_addr = None;
            }
        }
        if !self.bonds.has_room_for(&bond.peer_addr) {
            return;
        }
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
    }
}
