// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bond store — persistent (across disconnects) SMP bonding state.
//!
//! Spec: Bluetooth Core Specification 5.3 Vol 3 Part H. Public
//! Bluetooth SIG document. Which key serves which side, and how many are
//! held, follows Linux `net/bluetooth/hci_core.c` and `mgmt.c`.
//!
//! A bond is what survives a disconnect: the LTK derived by LE
//! Secure Connections pairing plus whatever the peer distributed
//! in the Phase 3 key-distribution exchange (IRK, identity address,
//! CSRK). The store is owned by [`crate::pump::PumpCore`] — driver
//! domain state, reachable only through pump APIs, never a global
//! and never exposed to userspace.
//!
//! On-disk form: the store encodes to a versioned image
//! ([`BondStore::encode`] / [`BondStore::decode`]) and seals it
//! with ChaCha20-Poly1305 ([`BondStore::seal`] /
//! [`BondStore::unseal`]) under a provisioned sealing key, so a
//! bond image at rest is authenticated ciphertext, not bare key
//! material. Two hookups are still missing and are NOT built
//! here: the sealing key has no provisioning service yet (the
//! suspend programme's key custody owns that decision — the pump
//! holds an explicitly-provisioned key slot that starts empty
//! and seals nothing until filled), and no driver-domain file
//! write path exists to carry the sealed image to disk (the pump
//! exposes the image via `sealed_bonds_image` /
//! `restore_sealed_bonds` for the future disk layer). Until both
//! land, bonds still live for the controller lifetime.
//!
//! Lookup rules (fail-closed):
//! - Bonds are keyed by the peer's identity address
//!   (`[address-type, bd_addr]`, the same 7-byte shape the pump
//!   tracks per connection), and by the side of the link the key is
//!   for: a legacy key belongs to one side ([`KeyRole`]).
//! - An LE LTK Request is answered only when the stored EDIV and
//!   Rand match the event's values exactly. For LE Secure
//!   Connections both are zero by spec (Part H §2.4.3.1: "When both
//!   devices support LE Secure Connections, the EDIV and Rand are
//!   set to zero"), so SC bonds are stored with EDIV 0 / Rand 0 and
//!   match SC reconnects. A mismatch negative-replies — the store
//!   never hands out an LTK for a diversifier it did not record.
//! - Storing a bond for an already-bonded peer replaces the old
//!   one (re-pairing overwrites) and costs no other peer its bond.
//!   Linux limits the keys of one load command alone, and so does this.
//! - The key of a pairing without bonding is held like any other, until
//!   it is replaced or removed or the controller goes, but it is in no
//!   image and userspace is told not to keep it.

use alloc::vec::Vec;

use narf_filesystem::bluetooth::{BT_SECURITY_FIPS, BT_SECURITY_HIGH, BT_SECURITY_MEDIUM};

use zeroize::Zeroize;

use crate::identity::{is_identity, rebuild};
use crate::smp::cut_to_size;

/// Length in bytes of a full encryption key (Linux
/// `HCI_LINK_KEY_SIZE`): every key a pairing here derives has it.
pub const FULL_KEY_SIZE: u8 = 16;

/// Which side of a link may use an LTK. LE Secure Connections derives one
/// key for both; in a legacy pairing each side hands out the key for
/// itself as the Peripheral (Linux `smp_ltk_is_sc`, `ltk_role`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRole {
    /// Whatever this side is.
    Both,
    /// While this side is the Central (Linux `SMP_LTK`).
    Central,
    /// While this side is the Peripheral (Linux `SMP_LTK_RESPONDER`).
    Peripheral,
}

impl KeyRole {
    /// Whether a key for `self` is of use to `other`.
    fn overlaps(self, other: Self) -> bool {
        self == other || self == Self::Both || other == Self::Both
    }
}

/// One bonded peer: the LTK plus the peer's Phase 3 keys.
///
/// `ediv` / `rand` identify the LTK to the peer's controller on
/// reconnect (LE LTK Request event fields). For LE Secure
/// Connections both are zero — the LTK is derived via f5 on both
/// sides, not distributed (Part H §3.6.1: "In LE Secure
/// Connections pairing, when SMP is running on the LE transport,
/// then the EncKey field shall be ignored. EDIV and Rand shall be
/// set to zero and shall not be distributed").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bond {
    /// The peer's identity address (`[address-type, bd_addr(wire
    /// order, 6)]`), or the address it paired from when it named none.
    pub peer_addr: [u8; 7],
    /// The side of a link the LTK is for.
    pub role: KeyRole,
    /// LTK from f5 (LE Secure Connections), or one mgmt loaded.
    pub ltk: [u8; 16],
    /// How many bytes of `ltk` the pairing agreed to use: a loaded
    /// legacy key can have fewer than [`FULL_KEY_SIZE`].
    pub key_size: u8,
    /// Encrypted diversifier recorded with the LTK (0 for SC).
    pub ediv: u16,
    /// Random number recorded with the LTK (all zero for SC).
    pub rand: [u8; 8],
    /// True when MITM protection was negotiated (method other than
    /// Just Works). Records the pairing's authentication level; it
    /// does not gate LTK replies (the LTK Request match is
    /// address + EDIV/Rand, above).
    pub authenticated: bool,
    /// The pairing used the debug key pair of the specification (Linux
    /// `SMP_LTK_P256_DEBUG`). Such a bond lasts as long as the store: no
    /// image holds one.
    pub debug: bool,
    /// The two sides agreed to bond, so that the keys are to be kept for
    /// good. Others last as long as the store does.
    pub bonding: bool,
    /// Peer's IRK from Identity Information, if distributed.
    pub peer_irk: Option<[u8; 16]>,
    /// Peer's identity address from Identity Address Information,
    /// if distributed (same 7-byte address shape).
    pub peer_identity_addr: Option<[u8; 7]>,
    /// Peer's CSRK from Signing Information, if distributed.
    pub peer_csrk: Option<[u8; 16]>,
}

/// A bond that goes leaves none of its keys behind.
impl Drop for Bond {
    fn drop(&mut self) {
        self.ltk.zeroize();
        self.peer_irk.zeroize();
        self.peer_csrk.zeroize();
    }
}

/// Small bond database, insertion-ordered (index 0 is oldest).
#[derive(Debug, Default)]
pub struct BondStore {
    bonds: Vec<Bond>,
}

impl Bond {
    /// The `BT_SECURITY_*` level a link encrypted with this bond's key has
    /// (Linux `smp_ltk_sec_level`). A key for one side only is a legacy one,
    /// which is not from P-256.
    pub fn sec_level(&self) -> u8 {
        if !self.authenticated {
            BT_SECURITY_MEDIUM
        } else if self.role == KeyRole::Both {
            BT_SECURITY_FIPS
        } else {
            BT_SECURITY_HIGH
        }
    }

    /// Whether what the peer handed out as its identity can be one: a
    /// public or static random address, and the peer's own when it paired
    /// from such an address (Linux `smp_cmd_ident_addr_info`).
    pub fn identity_valid(&self) -> bool {
        self.peer_identity_addr.is_some_and(|id| {
            id[1..7] != [0; 6]
                && is_identity(&id)
                && (!is_identity(&self.peer_addr) || id == self.peer_addr)
        })
    }

    /// The LTK as the controller takes it: of the size agreed on, with
    /// zeroes in place of the rest (Linux `hci_le_start_enc`,
    /// `hci_le_ltk_request_evt`).
    pub fn sized_ltk(&self) -> [u8; 16] {
        cut_to_size(self.ltk, self.key_size)
    }

    /// Encode one bond as a record: peer address (7), LTK (16),
    /// EDIV (2 LE), Rand (8), authenticated (1), presence flags
    /// (1: bit 0 IRK, bit 1 identity address, bit 2 CSRK, bit 3
    /// key size, bit 4 a key for the Central only, bit 5 one for the
    /// Peripheral only), then the present optional fields in IRK /
    /// identity-address / CSRK / key-size order. A bond without
    /// the key size has a full key. This is our own on-disk
    /// record layout, not a wire format — the version byte on the
    /// store image is the evolution point.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(75);
        out.extend_from_slice(&self.peer_addr);
        out.extend_from_slice(&self.ltk);
        out.extend_from_slice(&self.ediv.to_le_bytes());
        out.extend_from_slice(&self.rand);
        out.push(u8::from(self.authenticated));
        let mut flags = 0u8;
        if self.peer_irk.is_some() {
            flags |= 0x01;
        }
        if self.peer_identity_addr.is_some() {
            flags |= 0x02;
        }
        if self.peer_csrk.is_some() {
            flags |= 0x04;
        }
        if self.key_size != FULL_KEY_SIZE {
            flags |= 0x08;
        }
        flags |= match self.role {
            KeyRole::Both => 0,
            KeyRole::Central => 0x10,
            KeyRole::Peripheral => 0x20,
        };
        out.push(flags);
        if let Some(irk) = self.peer_irk {
            out.extend_from_slice(&irk);
        }
        if let Some(addr) = self.peer_identity_addr {
            out.extend_from_slice(&addr);
        }
        if let Some(csrk) = self.peer_csrk {
            out.extend_from_slice(&csrk);
        }
        if self.key_size != FULL_KEY_SIZE {
            out.push(self.key_size);
        }
        out
    }

    /// Decode one record produced by [`Bond::encode`]. Returns
    /// the bond and the bytes consumed, or `None` on truncation
    /// or an unknown presence flag. Strict: unknown flag bits
    /// fail the record rather than being skipped.
    pub fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        // Fixed part: peer address (7) + LTK (16) + EDIV (2) +
        // Rand (8) + authenticated (1) + flags (1) = 35 bytes;
        // a bond with no optional keys is exactly 35 bytes.
        if bytes.len() < 35 {
            return None;
        }
        let mut peer_addr = [0u8; 7];
        peer_addr.copy_from_slice(&bytes[..7]);
        let mut ltk = [0u8; 16];
        ltk.copy_from_slice(&bytes[7..23]);
        let ediv = u16::from_le_bytes([bytes[23], bytes[24]]);
        let mut rand = [0u8; 8];
        rand.copy_from_slice(&bytes[25..33]);
        let authenticated = match bytes[33] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let flags = bytes[34];
        let role = match flags & !0x0F {
            0 => KeyRole::Both,
            0x10 => KeyRole::Central,
            0x20 => KeyRole::Peripheral,
            _ => return None,
        };
        let mut pos = 35;
        let take = |bytes: &[u8], pos: &mut usize, n: usize| -> Option<Vec<u8>> {
            if bytes.len() < *pos + n {
                return None;
            }
            let out = bytes[*pos..*pos + n].to_vec();
            *pos += n;
            Some(out)
        };
        let peer_irk = if flags & 0x01 != 0 {
            let mut v = [0u8; 16];
            v.copy_from_slice(&take(bytes, &mut pos, 16)?);
            Some(v)
        } else {
            None
        };
        let peer_identity_addr = if flags & 0x02 != 0 {
            let mut v = [0u8; 7];
            v.copy_from_slice(&take(bytes, &mut pos, 7)?);
            Some(v)
        } else {
            None
        };
        let peer_csrk = if flags & 0x04 != 0 {
            let mut v = [0u8; 16];
            v.copy_from_slice(&take(bytes, &mut pos, 16)?);
            Some(v)
        } else {
            None
        };
        let key_size = if flags & 0x08 != 0 {
            take(bytes, &mut pos, 1)?[0]
        } else {
            FULL_KEY_SIZE
        };
        Some((
            Self {
                peer_addr,
                role,
                ltk,
                key_size,
                ediv,
                rand,
                authenticated,
                debug: false,
                bonding: true,
                peer_irk,
                peer_identity_addr,
                peer_csrk,
            },
            pos,
        ))
    }
}

impl BondStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of bonds held.
    pub fn len(&self) -> usize {
        self.bonds.len()
    }

    /// True when no bonds are held.
    pub fn is_empty(&self) -> bool {
        self.bonds.is_empty()
    }

    /// Store a bond, replacing what is held for the same peer and the
    /// same side of a link (Linux `hci_add_ltk`). True when there was one.
    pub fn store(&mut self, bond: Bond) -> bool {
        let same = |b: &Bond| b.peer_addr == bond.peer_addr && b.role.overlaps(bond.role);
        let held = self.bonds.iter().any(same);
        if held || self.bonds.len() == self.bonds.capacity() {
            rebuild(&mut self.bonds, |b| !same(b));
        }
        self.bonds.push(bond);
        held
    }

    /// Look up the bond with `peer_addr` whose key is for `role`; any with
    /// that peer for [`KeyRole::Both`].
    pub fn lookup(&self, peer_addr: &[u8; 7], role: KeyRole) -> Option<&Bond> {
        self.bonds
            .iter()
            .find(|b| &b.peer_addr == peer_addr && b.role.overlaps(role))
    }

    /// The bonds held.
    pub fn iter(&self) -> impl Iterator<Item = &Bond> {
        self.bonds.iter()
    }

    /// Forget all bonds.
    pub fn clear(&mut self) {
        self.bonds.clear();
    }

    /// Record the peer IRK for an already-bonded peer (mgmt
    /// LOAD_IRKS, issue #815): the IRK arrives independently of
    /// the LTK, so a bond created by pairing gains its peer IRK
    /// when userspace later loads it. Returns false when no bond
    /// exists for the peer — the IRK is then held only in the
    /// mgmt-level IRK list, never fabricated into a bond.
    pub fn set_peer_irk(&mut self, peer_addr: &[u8; 7], irk: [u8; 16]) -> bool {
        let mut found = false;
        for bond in self.bonds.iter_mut().filter(|b| &b.peer_addr == peer_addr) {
            bond.peer_irk = Some(irk);
            found = true;
        }
        found
    }

    /// Look up the bond answering an LE LTK Request, which comes to the
    /// Peripheral: peer address must match and the event's EDIV/Rand
    /// must match the stored values exactly. Anything else returns
    /// `None` (the caller negative-replies).
    pub fn lookup_for_ltk_request(
        &self,
        peer_addr: &[u8; 7],
        ediv: u16,
        rand: u64,
    ) -> Option<&Bond> {
        self.lookup(peer_addr, KeyRole::Peripheral)
            .filter(|b| b.ediv == ediv && u64::from_le_bytes(b.rand) == rand)
    }

    /// Forget all a peer's bonds. Returns true when one was removed.
    pub fn forget(&mut self, peer_addr: &[u8; 7]) -> bool {
        let held = self.lookup(peer_addr, KeyRole::Both).is_some();
        if held {
            rebuild(&mut self.bonds, |b| &b.peer_addr != peer_addr);
        }
        held
    }

    /// Encode every bond but those of debug keys, which need a new
    /// pairing (Linux `load_long_term_keys`), and those that were not to be
    /// kept, as one versioned image (the
    /// on-disk format): magic + version + count + one record per bond.
    /// Decoding is strict — see [`BondStore::decode`].
    pub fn encode(&self) -> Vec<u8> {
        // As many as the count can say.
        let lasting = || {
            let kept = self.bonds.iter().filter(|b| b.bonding && !b.debug);
            kept.take(usize::from(u16::MAX))
        };
        let mut out = Vec::with_capacity(11 + self.bonds.len() * 61);
        out.extend_from_slice(BOND_IMAGE_MAGIC);
        out.push(BOND_IMAGE_VERSION);
        out.extend_from_slice(&(lasting().count() as u16).to_le_bytes());
        for bond in lasting() {
            out.extend_from_slice(&bond.encode());
        }
        out
    }

    /// Decode an image produced by [`BondStore::encode`]. Fails
    /// closed (`None`) on a bad magic, an unknown version, a
    /// count that does not match the bytes, a malformed record,
    /// or trailing bytes — a
    /// truncated or tampered image never yields a partial store.
    pub fn decode(image: &[u8]) -> Option<Self> {
        if image.len() < 11 || &image[..8] != BOND_IMAGE_MAGIC || image[8] != BOND_IMAGE_VERSION {
            return None;
        }
        let count = u16::from_le_bytes([image[9], image[10]]) as usize;
        let mut rest = &image[11..];
        // A record takes 35 bytes at least.
        if count > rest.len() / 35 {
            return None;
        }
        let mut store = Self {
            bonds: Vec::with_capacity(count),
        };
        for _ in 0..count {
            let (bond, used) = Bond::decode(rest)?;
            store.bonds.push(bond);
            rest = &rest[used..];
        }
        if !rest.is_empty() {
            return None;
        }
        Some(store)
    }
}

/// On-disk bond-image framing: 8-byte magic + 1-byte version +
/// u16-LE bond count + [`Bond::encode`] records. The version
/// byte is the only evolution point — a future format bumps it
/// and `decode` rejects what it does not know.
pub const BOND_IMAGE_MAGIC: &[u8; 8] = b"NARFBOND";
pub const BOND_IMAGE_VERSION: u8 = 1;

/// Seal a bond image for disk: ChaCha20-Poly1305 (RFC 8439,
/// [`narf_crypto::aead`]) over the encoded store. The returned
/// blob is `nonce (12) ‖ ciphertext ‖ tag (16)`; `aad` binds the
/// image to its controller (callers pass the controller index +
/// format tag). The sealing key is provisioned by the caller —
/// there is no key service for bonding yet, so an unprovisioned
/// store seals nothing (see [`BondStore::seal`]).
pub fn seal_bonds(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], image: &[u8]) -> Vec<u8> {
    let mut ct = image.to_vec();
    let tag = narf_crypto::aead::chacha20_poly1305_seal(key, nonce, aad, &mut ct);
    let mut out = Vec::with_capacity(12 + ct.len() + 16);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    out
}

/// Open a blob produced by [`seal_bonds`]. Returns `None` on a
/// short blob or a tag mismatch — tampered ciphertext never
/// yields bonds.
pub fn unseal_bonds(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 12 + 16 {
        return None;
    }
    let (nonce, rest) = blob.split_at(12);
    let (ct, tag) = rest.split_at(rest.len() - 16);
    let mut buf = ct.to_vec();
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(nonce);
    let mut tag_arr = [0u8; 16];
    tag_arr.copy_from_slice(tag);
    if narf_crypto::aead::chacha20_poly1305_open(key, &nonce_arr, aad, &mut buf, &tag_arr) {
        Some(buf)
    } else {
        None
    }
}

impl BondStore {
    /// Seal this store for disk with a provisioned sealing key.
    /// The nonce must be fresh per seal (callers draw it from
    /// the production RNG); `aad` binds the image to its
    /// controller.
    pub fn seal(&self, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8]) -> Vec<u8> {
        seal_bonds(key, nonce, aad, &self.encode())
    }

    /// Open a sealed image produced by [`BondStore::seal`] and
    /// decode the store it carries. `None` on a bad tag or a
    /// malformed image.
    pub fn unseal(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Option<Self> {
        let image = unseal_bonds(key, aad, blob)?;
        Self::decode(&image)
    }
}
