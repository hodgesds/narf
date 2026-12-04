// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The MACsec offload's op-channel records (`kabi_ctl_abi.rs` has the
//! channel and its plumbing). Shared source, like `kabi_ctl_abi.rs`: the
//! kernel (`kabi_macsec.rs`) and a module's OS layer compile it, its mount
//! point providing `super::abi` (the plumbing) and `super::macsec`
//! (`narf_net::macsec` or the module's mirror).

#![allow(dead_code)]

use core::mem::size_of;

use super::abi::Pod;

macro_rules! pod {
    ($($t:ty = $n:expr),* $(,)?) => {
        $(
            // SAFETY: integer / byte-array fields only, and the size assert
            // below proves there is no padding between or after them.
            unsafe impl Pod for $t {}
            const _: () = assert!(size_of::<$t>() == $n);
        )*
    };
}

// ── MACsec offload (records only) ───────────────────────────────────
//
// The kernel encodes a `MacsecContext` and the module decodes it into its
// mirror of `narf_net::macsec` (`kabi_macsec.rs` / the module's
// `ctl_macsec.rs`): the two sides' SecY types differ (the kernel's holds
// the live SA state, the module's names it by `(SecY handle, direction,
// SCI, AN)`), so only the records are shared. A `MACSEC_OP_*` request is
// [`CMacsecCtx`], the interface name (`iface_len`), the SA key
// (`key_len`), a [`CRxScRec`] + 4 × [`CSa`] when `has_rx_sc`, one [`CSa`]
// each when `has_rx_sa` / `has_tx_sa`, then the SecY ([`CSecYRec`], its
// name, 4 × [`CSa`] for the TX SC, `n_rx` × ([`CRxScRec`] + 4 × [`CSa`])).
// The stats ops reply [`CStatsRc`] then the stats record (filled even when
// the op fails, as Linux shows `ctx->stats` either way).

pub const MACSEC_OP_DEV_OPEN: u32 = 1;
pub const MACSEC_OP_DEV_STOP: u32 = 2;
pub const MACSEC_OP_ADD_SECY: u32 = 3;
pub const MACSEC_OP_UPD_SECY: u32 = 4;
pub const MACSEC_OP_DEL_SECY: u32 = 5;
pub const MACSEC_OP_ADD_RXSC: u32 = 6;
pub const MACSEC_OP_UPD_RXSC: u32 = 7;
pub const MACSEC_OP_DEL_RXSC: u32 = 8;
pub const MACSEC_OP_ADD_RXSA: u32 = 9;
pub const MACSEC_OP_UPD_RXSA: u32 = 10;
pub const MACSEC_OP_DEL_RXSA: u32 = 11;
pub const MACSEC_OP_ADD_TXSA: u32 = 12;
pub const MACSEC_OP_UPD_TXSA: u32 = 13;
pub const MACSEC_OP_DEL_TXSA: u32 = 14;
/// → [`CStatsRc`] + [`CMacsecDevStats`].
pub const MACSEC_OP_GET_DEV_STATS: u32 = 15;
/// → [`CStatsRc`] + [`CMacsecTxScStats`].
pub const MACSEC_OP_GET_TX_SC_STATS: u32 = 16;
/// → [`CStatsRc`] + [`CMacsecTxSaStats`].
pub const MACSEC_OP_GET_TX_SA_STATS: u32 = 17;
/// → [`CStatsRc`] + [`CMacsecRxScStats`].
pub const MACSEC_OP_GET_RX_SC_STATS: u32 = 18;
/// → [`CStatsRc`] + [`CMacsecRxSaStats`].
pub const MACSEC_OP_GET_RX_SA_STATS: u32 = 19;
/// `rx_uses_md_dst` (no context) → [`CU32`].
pub const MACSEC_OP_RX_USES_MD_DST: u32 = 20;

/// `narf_macsec_secy_state`'s flags.
pub const SECY_RUNNING: u32 = 1 << 0;
pub const SECY_DEAD: u32 = 1 << 1;

/// The largest SA key (`MACSEC_MAX_KEY_LEN`).
pub const MACSEC_KEY_MAX: usize = 128;

/// `MacsecContext` (its variable parts follow, see above).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CMacsecCtx {
    /// The live SecY's handle (`narf_macsec_secy_*`), 0 for none.
    pub live: u64,
    pub key_len: u32,
    pub iface_len: u32,
    /// `OffloadKind`.
    pub offload: u8,
    pub has_rx_sc: u8,
    pub update_pn: u8,
    pub assoc_num: u8,
    pub has_key: u8,
    pub has_rx_sa: u8,
    pub has_tx_sa: u8,
    pub _pad: u8,
}

/// One SA slot (`Option<RxSa>` / `Option<TxSa>`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CSa {
    pub next_pn: u64,
    pub ssci: u32,
    pub present: u8,
    pub active: u8,
    pub _pad: [u8; 2],
    pub key_id: [u8; 16],
    pub salt: [u8; 12],
    pub _pad2: [u8; 4],
    /// The kernel SA object's identity (`RxSa::object_id` /
    /// `TxSa::object_id`): Linux compares SA pointers.
    pub sa_id: u64,
}

/// `RxSc` (its four SA slots follow).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CRxScRec {
    pub sci: u64,
    pub active: u8,
    pub _pad: [u8; 7],
}

/// `SecY` with its `TxSc` flags (`validate` is `ValidationType`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CSecYRec {
    pub sci: u64,
    pub ifindex: u32,
    pub n_rx_sc: u32,
    pub replay_window: u32,
    pub netdev_len: u32,
    /// `rx_sc.len()`.
    pub n_rx: u32,
    pub key_len: u16,
    pub icv_len: u16,
    pub mac: [u8; 6],
    pub validate: u8,
    pub xpn: u8,
    pub operational: u8,
    pub protect_frames: u8,
    pub replay_protect: u8,
    pub tx_active: u8,
    pub tx_encoding_sa: u8,
    pub tx_encrypt: u8,
    pub tx_send_sci: u8,
    pub tx_end_station: u8,
    pub tx_scb: u8,
    pub _pad: [u8; 7],
}

/// A stats op's own result (the stats follow it).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CStatsRc {
    pub rc: i32,
    pub _pad: u32,
}

/// `DevStats`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CMacsecDevStats {
    pub out_pkts_untagged: u64,
    pub in_pkts_untagged: u64,
    pub out_pkts_too_long: u64,
    pub in_pkts_no_tag: u64,
    pub in_pkts_bad_tag: u64,
    pub in_pkts_unknown_sci: u64,
    pub in_pkts_no_sci: u64,
    pub in_pkts_overrun: u64,
}

/// `TxScStats`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CMacsecTxScStats {
    pub out_pkts_protected: u64,
    pub out_pkts_encrypted: u64,
    pub out_octets_protected: u64,
    pub out_octets_encrypted: u64,
}

/// `TxSaStats`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CMacsecTxSaStats {
    pub out_pkts_protected: u32,
    pub out_pkts_encrypted: u32,
}

/// `RxScStats`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CMacsecRxScStats {
    pub in_octets_validated: u64,
    pub in_octets_decrypted: u64,
    pub in_pkts_unchecked: u64,
    pub in_pkts_delayed: u64,
    pub in_pkts_ok: u64,
    pub in_pkts_invalid: u64,
    pub in_pkts_late: u64,
    pub in_pkts_not_valid: u64,
    pub in_pkts_not_using_sa: u64,
    pub in_pkts_unused_sa: u64,
}

/// `RxSaStats`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CMacsecRxSaStats {
    pub in_pkts_ok: u32,
    pub in_pkts_invalid: u32,
    pub in_pkts_not_valid: u32,
    pub in_pkts_not_using_sa: u32,
    pub in_pkts_unused_sa: u32,
}

pod!(
    CMacsecCtx = 24,
    CSa = 56,
    CRxScRec = 16,
    CSecYRec = 56,
    CStatsRc = 8,
    CMacsecDevStats = 64,
    CMacsecTxScStats = 32,
    CMacsecTxSaStats = 8,
    CMacsecRxScStats = 80,
    CMacsecRxSaStats = 20,
);

use super::macsec as m;

macro_rules! stats_conv {
    ($c:ident, $n:ident, $($f:ident),* $(,)?) => {
        impl $c {
            pub fn from_nic(s: &m::$n) -> Self {
                Self { $($f: s.$f),* }
            }
            pub fn to_nic(&self) -> m::$n {
                m::$n { $($f: self.$f),* }
            }
        }
    };
}

stats_conv!(
    CMacsecDevStats,
    DevStats,
    out_pkts_untagged,
    in_pkts_untagged,
    out_pkts_too_long,
    in_pkts_no_tag,
    in_pkts_bad_tag,
    in_pkts_unknown_sci,
    in_pkts_no_sci,
    in_pkts_overrun,
);
stats_conv!(
    CMacsecTxScStats,
    TxScStats,
    out_pkts_protected,
    out_pkts_encrypted,
    out_octets_protected,
    out_octets_encrypted,
);
stats_conv!(
    CMacsecTxSaStats,
    TxSaStats,
    out_pkts_protected,
    out_pkts_encrypted
);
stats_conv!(
    CMacsecRxScStats,
    RxScStats,
    in_octets_validated,
    in_octets_decrypted,
    in_pkts_unchecked,
    in_pkts_delayed,
    in_pkts_ok,
    in_pkts_invalid,
    in_pkts_late,
    in_pkts_not_valid,
    in_pkts_not_using_sa,
    in_pkts_unused_sa,
);
stats_conv!(
    CMacsecRxSaStats,
    RxSaStats,
    in_pkts_ok,
    in_pkts_invalid,
    in_pkts_not_valid,
    in_pkts_not_using_sa,
    in_pkts_unused_sa,
);
