// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The versioned C encoding of the control-plane op channels: the channel
//! plumbing, ethtool (`NicControl`) and hwmon (`HwmonDevice`). The PTP
//! hardware clock and MACsec records build on it (`kabi_ptp_abi.rs`,
//! `kabi_macsec_abi.rs`).
//!
//! **Shared source.** The kernel (`kabi_ctl.rs`, `kabi_ptp.rs`) and a
//! module's own OS layer both compile this file (`#[path]`), so the two sides
//! of every channel encode with the same code. It is kernel-free: it names
//! only `core`, `alloc` and the type universe its mount point provides as
//! `super::nic` (`narf_net::nic` or the module's mirror of it) and
//! `super::rss` (`narf_net::rss`).
//! A field a mirror lacks is a compile error in that build.
//!
//! ## The op channel
//!
//! The module registers one [`CtlFn`] per object (an interface's ethtool
//! ops, a hwmon device, a PHC) together with [`CTL_ABI_VERSION`]; the kernel
//! refuses any other version (`-EPROTO`). Each kernel call is
//! `callback(cookie, op, req, req_len, reply, reply_cap, out_len)`:
//!
//! * `op` is one of the `ETH_OP_*` / `HWMON_OP_*` / `PHC_OP_*` codes below;
//! * `req[..req_len]` is the op's request: a `#[repr(C)]` record below,
//!   sometimes followed by a variable tail, lent for the call;
//! * the module writes its reply to `reply[..reply_cap]`, stores the reply's
//!   length in `*out_len` and returns 0, or returns a negative errno. A reply
//!   longer than `reply_cap` returns `-ENOBUFS` with the needed length in
//!   `*out_len`; the kernel calls again with that much room (up to
//!   [`CTL_REPLY_MAX`]).
//!
//! The records are plain little-endian C structs with explicit padding
//! (`_pad`), no implicit padding (every size is asserted below), `u8` for
//! `bool`, a `has_*` byte or flag bit for `Option`, and a `u128` link-mode
//! mask as four `u32` words, least significant first ([`mask_words`]).
//! Lengths are checked on decode: a short record is `-EINVAL`.

#![allow(dead_code, clippy::too_many_lines)]

use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;

/// The encoding's version; bump on any record or op change.
pub const CTL_ABI_VERSION: u32 = 2;

/// The largest reply the kernel makes room for (a register dump, the
/// statistics strings or a module EEPROM fit far below it).
pub const CTL_REPLY_MAX: usize = 1 << 20;

/// `-EINVAL`, `-ENOBUFS`, `-EPROTO`, `-EOPNOTSUPP`.
pub const EINVAL: i32 = -22;
pub const ENOBUFS: i32 = -105;
pub const EPROTO: i32 = -71;
pub const EOPNOTSUPP: i32 = -95;

/// The module's per-object op callback (see the module docs).
pub type CtlFn = extern "C" fn(
    cookie: u64,
    op: u32,
    req: *const u8,
    req_len: usize,
    reply: *mut u8,
    reply_cap: usize,
    out_len: *mut usize,
) -> i32;

// ── record plumbing ─────────────────────────────────────────────────

/// A `#[repr(C)]` record that crosses as bytes.
///
/// # Safety
/// The type has no padding (every byte is initialised) and every byte
/// pattern is a valid value.
pub unsafe trait Pod: Copy + Default + 'static {}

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

/// The bytes of a record.
pub fn bytes_of<T: Pod>(v: &T) -> &[u8] {
    // SAFETY: `Pod` has no padding, so all `size_of::<T>()` bytes are
    // initialised; the slice borrows `v`.
    unsafe { core::slice::from_raw_parts(v as *const T as *const u8, size_of::<T>()) }
}

/// A record from the front of `b`; `None` when `b` is too short.
pub fn read_pod<T: Pod>(b: &[u8]) -> Option<T> {
    if b.len() < size_of::<T>() {
        return None;
    }
    // SAFETY: in bounds, and any bit pattern is a valid `T` (`Pod`).
    Some(unsafe { core::ptr::read_unaligned(b.as_ptr() as *const T) })
}

/// A request or reply being built.
#[derive(Debug, Default)]
pub struct Writer {
    pub buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }
    pub fn pod<T: Pod>(&mut self, v: &T) -> &mut Self {
        self.buf.extend_from_slice(bytes_of(v));
        self
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(b);
        self
    }
    pub fn u32s(&mut self, words: &[u32]) -> &mut Self {
        for w in words {
            self.buf.extend_from_slice(&w.to_le_bytes());
        }
        self
    }
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// A request or reply being decoded.
#[derive(Debug)]
pub struct Reader<'a> {
    b: &'a [u8],
    off: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, off: 0 }
    }
    pub fn pod<T: Pod>(&mut self) -> Option<T> {
        let v = read_pod::<T>(self.b.get(self.off..)?)?;
        self.off += size_of::<T>();
        Some(v)
    }
    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.off.checked_add(n)?;
        let s = self.b.get(self.off..end)?;
        self.off = end;
        Some(s)
    }
    pub fn u32s(&mut self, n: usize) -> Option<Vec<u32>> {
        let b = self.bytes(n.checked_mul(4)?)?;
        Some(
            b.chunks_exact(4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect(),
        )
    }
    pub fn rest(&mut self) -> &'a [u8] {
        let s = self.b.get(self.off..).unwrap_or(&[]);
        self.off = self.b.len();
        s
    }
}

/// One `u32` (`CU32`), two, three; one / two `u64`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CU32 {
    pub v: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CU32x2 {
    pub a: u32,
    pub b: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CU32x3 {
    pub a: u32,
    pub b: u32,
    pub c: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CU64 {
    pub v: u64,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CU64x2 {
    pub a: u64,
    pub b: u64,
}
pod!(CU32 = 4, CU32x2 = 8, CU32x3 = 12, CU64 = 8, CU64x2 = 16);

/// A `u128` link-mode mask as four words, least significant first.
pub type CMask = [u32; 4];

pub const fn mask_words(m: u128) -> CMask {
    [
        m as u32,
        (m >> 32) as u32,
        (m >> 64) as u32,
        (m >> 96) as u32,
    ]
}

pub const fn mask_from_words(w: CMask) -> u128 {
    (w[0] as u128) | ((w[1] as u128) << 32) | ((w[2] as u128) << 64) | ((w[3] as u128) << 96)
}

/// NUL-terminated names, back to back (priv-flag names, hwmon labels).
pub fn encode_names<'a>(names: impl Iterator<Item = &'a str>) -> Vec<u8> {
    let mut out = Vec::new();
    for n in names {
        out.extend_from_slice(n.as_bytes());
        out.push(0);
    }
    out
}

/// The names of [`encode_names`]; a non-UTF-8 name is dropped.
pub fn decode_names(b: &[u8]) -> Vec<String> {
    b.split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| core::str::from_utf8(s).ok().map(String::from))
        .collect()
}

// ── ethtool: ops ────────────────────────────────────────────────────
//
// One op per `NicControl` method a driver overrides (Atlantic's
// `aq_ethtool_ops` and the ndo hooks routed through the trait). The kernel
// adapter runs the trait's own default for every other method, on top of
// these, exactly as it does for a built-in driver.

/// `settings` → [`CSettings`] + key bytes + indirection bytes.
pub const ETH_OP_SETTINGS: u32 = 1;
/// `set_settings` ← the same.
pub const ETH_OP_SET_SETTINGS: u32 = 2;
/// `eee_status` → [`CEeeStatus`].
pub const ETH_OP_EEE_STATUS: u32 = 3;
/// `statistics` → [`CU32`] count + count × [`CStat`] + the names.
pub const ETH_OP_STATISTICS: u32 = 4;
/// `registers` → the `u32` words.
pub const ETH_OP_REGISTERS: u32 = 5;
/// `registers_len` → [`CU32`].
pub const ETH_OP_REGISTERS_LEN: u32 = 6;
/// `registers_version` → [`CU32`].
pub const ETH_OP_REGISTERS_VERSION: u32 = 7;
/// `msglevel` → [`CU32`]; `set_msglevel` ← [`CU32`].
pub const ETH_OP_MSGLEVEL: u32 = 8;
pub const ETH_OP_SET_MSGLEVEL: u32 = 9;
/// `priv_flags` → [`CU32`]; `set_priv_flags` ← [`CU32`].
pub const ETH_OP_PRIV_FLAGS: u32 = 10;
pub const ETH_OP_SET_PRIV_FLAGS: u32 = 11;
/// `priv_flag_names` → [`encode_names`].
pub const ETH_OP_PRIV_FLAG_NAMES: u32 = 12;
/// `coalesce_supported` → [`CU32x2`] (present, mask).
pub const ETH_OP_COALESCE_SUPPORTED: u32 = 13;
/// `coalesce` → [`CCoalesce`]; `set_coalesce` ← [`CCoalesce`].
pub const ETH_OP_COALESCE: u32 = 14;
pub const ETH_OP_SET_COALESCE: u32 = 15;
/// `permanent_mac` → [`CMac`].
pub const ETH_OP_PERMANENT_MAC: u32 = 16;
/// `phy_tunable` ← [`CU32`] id → [`CU32`]; `set_phy_tunable` ←
/// [`CU32x2`] (id, value).
pub const ETH_OP_PHY_TUNABLE: u32 = 17;
pub const ETH_OP_SET_PHY_TUNABLE: u32 = 18;
/// `module_info` → [`CModuleInfo`].
pub const ETH_OP_MODULE_INFO: u32 = 19;
/// `module_eeprom` ← [`CU32x2`] (offset, len) → the bytes.
pub const ETH_OP_MODULE_EEPROM: u32 = 20;
/// `set_phys_id` ← [`CU32`] ([`phys_id_code`]) → [`CU32`].
pub const ETH_OP_SET_PHYS_ID: u32 = 21;
/// `supported_link_modes` → [`CU32`].
pub const ETH_OP_SUPPORTED_LINK_MODES: u32 = 22;
/// `bounds` → [`CSettingsBounds`].
pub const ETH_OP_BOUNDS: u32 = 23;
/// `link_ksettings` → [`CLinkKsettings`].
pub const ETH_OP_LINK_KSETTINGS: u32 = 24;
/// `set_link_ksettings` ← [`CLinkKsettingsSet`].
pub const ETH_OP_SET_LINK_KSETTINGS: u32 = 25;
/// `wol` → [`CWolInfo`]; `set_wol` ← [`CWolInfo`].
pub const ETH_OP_WOL: u32 = 26;
pub const ETH_OP_SET_WOL: u32 = 27;
/// `ringparam` → [`CRingParamInfo`]; `set_ringparam` ← [`CRingParam`].
pub const ETH_OP_RINGPARAM: u32 = 28;
pub const ETH_OP_SET_RINGPARAM: u32 = 29;
/// `pauseparam` → [`CPause`]; `set_pauseparam` ← [`CPause`].
pub const ETH_OP_PAUSEPARAM: u32 = 30;
pub const ETH_OP_SET_PAUSEPARAM: u32 = 31;
/// `set_eee` ← [`CKeeeSet`].
pub const ETH_OP_SET_EEE: u32 = 32;
/// `set_rxfh` ← [`CRxfhSet`] + indirection `u32`s + key bytes.
pub const ETH_OP_SET_RXFH: u32 = 33;
/// `eee_supported` → [`CU32`].
pub const ETH_OP_EEE_SUPPORTED: u32 = 34;
/// `check_eee` ← [`CCheckEee`].
pub const ETH_OP_CHECK_EEE: u32 = 35;
/// `restart_link`.
pub const ETH_OP_RESTART_LINK: u32 = 36;
/// `clock_index` → [`CU32`] (an `i32`).
pub const ETH_OP_CLOCK_INDEX: u32 = 37;
/// `timestamp_info` → [`CU32x3`].
pub const ETH_OP_TIMESTAMP_INFO: u32 = 38;
/// `hwtstamp_get` → [`CHwTstampConfig`]; `hwtstamp_set` ← / →
/// [`CHwTstampConfig`].
pub const ETH_OP_HWTSTAMP_GET: u32 = 39;
pub const ETH_OP_HWTSTAMP_SET: u32 = 40;
/// `setup_tc_mqprio` ← / → [`CMqprio`] (the driver's rewrite).
pub const ETH_OP_SETUP_TC_MQPRIO: u32 = 41;
/// `flow_rules` → [`CU32`] count + count × [`CFlowRule`].
pub const ETH_OP_FLOW_RULES: u32 = 42;
/// `rxnfc_caps` → [`CRxnfcCaps`].
pub const ETH_OP_RXNFC_CAPS: u32 = 43;
/// `flow_rule` ← [`CU32`] location → [`CFlowRule`].
pub const ETH_OP_FLOW_RULE: u32 = 44;
/// `insert_flow_rule` ← [`CFlowRule`].
pub const ETH_OP_INSERT_FLOW_RULE: u32 = 45;
/// `delete_flow_rule` ← [`CU32`] location.
pub const ETH_OP_DELETE_FLOW_RULE: u32 = 46;
/// `fix_features` ← [`CU64`] → [`CU64`].
pub const ETH_OP_FIX_FEATURES: u32 = 47;
/// `set_features` ← [`CU64x2`] (features, changed).
pub const ETH_OP_SET_FEATURES: u32 = 48;
/// `vlan_rx_add_vid` / `vlan_rx_kill_vid` ← [`CU32x2`] (proto, vid).
pub const ETH_OP_VLAN_RX_ADD_VID: u32 = 49;
pub const ETH_OP_VLAN_RX_KILL_VID: u32 = 50;
/// `device_present` → [`CU32`].
pub const ETH_OP_DEVICE_PRESENT: u32 = 51;
/// One past the last op.
pub const ETH_OP_COUNT: u32 = 52;

// ── ethtool: records ────────────────────────────────────────────────

/// `Settings` (+ `rss.key`, `key_len` bytes, then `rss.indirection`,
/// `indir_len` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CSettings {
    pub rx_entries: u32,
    pub tx_entries: u32,
    pub coalesce_us: u32,
    pub wake: u32,
    pub link_advertised: u32,
    pub link_speed_mbps: u32,
    pub channels: u16,
    pub key_len: u16,
    pub indir_len: u16,
    pub link_autoneg: u8,
    pub link_full_duplex: u8,
    pub pause_autoneg: u8,
    pub pause_rx: u8,
    pub pause_tx: u8,
    pub eee: u8,
}

/// `EeeStatus`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CEeeStatus {
    pub advertised: u32,
    pub partner: u32,
    pub active: u8,
    pub tx_lpi: u8,
    pub _pad: [u8; 2],
}

/// One `Statistic` (its name follows all the records, `name_len` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CStat {
    pub value: u64,
    pub name_len: u32,
    pub _pad: u32,
}

/// `Coalesce`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CCoalesce {
    pub rx_usecs: u32,
    pub rx_max_frames: u32,
    pub tx_usecs: u32,
    pub tx_max_frames: u32,
}

/// A MAC address.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CMac {
    pub mac: [u8; 6],
    pub _pad: [u8; 2],
}

/// `ModuleInfo`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CModuleInfo {
    pub kind: u32,
    pub eeprom_len: u32,
}

/// `RingBounds`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CRingBounds {
    pub min: u32,
    pub max: u32,
    pub multiple: u32,
}

/// `SettingsBounds` (`other_channels` is `None` unless
/// `has_other_channels`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CSettingsBounds {
    pub rx_ring: CRingBounds,
    pub tx_ring: CRingBounds,
    pub coalesce_max: u32,
    pub link_modes: u32,
    pub forced_link_modes: u32,
    pub wake_modes: u32,
    pub other_channels: u32,
    pub max_queues: u16,
    pub rss_key_len: u16,
    pub rss_indirection_len: u16,
    pub forced_rejects_eee: u8,
    pub has_other_channels: u8,
}

/// `LinkKsettings`: `duplex` 0 half / 1 full / `0xff` unknown,
/// `speed_mbps` valid with `has_speed`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CLinkKsettings {
    pub supported: CMask,
    pub advertising: CMask,
    pub lp_advertising: CMask,
    pub speed_mbps: u32,
    pub port: u8,
    pub autoneg: u8,
    pub has_speed: u8,
    pub duplex: u8,
    /// `ksettings->lanes`.
    pub lanes: u32,
}

/// `LinkKsettingsSet`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CLinkKsettingsSet {
    pub supported: CMask,
    pub advertising: CMask,
    pub lp_advertising: CMask,
    pub speed: u32,
    pub duplex: u8,
    pub port: u8,
    pub phy_address: u8,
    pub autoneg: u8,
    pub mdio_support: u8,
    pub eth_tp_mdix: u8,
    pub eth_tp_mdix_ctrl: u8,
    pub legacy: u8,
    /// `ksettings->lanes`.
    pub lanes: u32,
}

/// `WolInfo`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CWolInfo {
    pub supported: u32,
    pub wolopts: u32,
    pub sopass: [u8; 6],
    pub _pad: [u8; 2],
}

/// `RingParamInfo`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CRingParamInfo {
    pub rx_max_pending: u32,
    pub rx_mini_max_pending: u32,
    pub rx_jumbo_max_pending: u32,
    pub tx_max_pending: u32,
    pub rx_pending: u32,
    pub rx_mini_pending: u32,
    pub rx_jumbo_pending: u32,
    pub tx_pending: u32,
}

/// `RingParam`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CRingParam {
    pub rx_pending: u32,
    pub rx_mini_pending: u32,
    pub rx_jumbo_pending: u32,
    pub tx_pending: u32,
}

/// `Pause`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CPause {
    pub autoneg: u8,
    pub rx: u8,
    pub tx: u8,
    pub _pad: u8,
}

/// `KeeeSet`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CKeeeSet {
    pub advertised: CMask,
    pub tx_lpi_timer: u32,
    pub eee_enabled: u8,
    pub tx_lpi_enabled: u8,
    pub _pad: [u8; 2],
}

/// `RxfhSet` (+ `indir_len` `u32`s when `has_indir`, then `key_len` bytes
/// when `has_key`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CRxfhSet {
    pub indir_len: u32,
    pub key_len: u32,
    pub has_indir: u8,
    pub has_key: u8,
    pub hfunc: u8,
    pub input_xfrm: u8,
}

/// `check_eee(current, enabled, tx_lpi, timer)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CCheckEee {
    pub timer: u32,
    pub current: u8,
    pub enabled: u8,
    pub tx_lpi: u8,
    pub _pad: u8,
}

/// `HwTstampConfig`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CHwTstampConfig {
    pub flags: u32,
    pub tx_type: u32,
    pub rx_filter: u32,
}

/// `Mqprio`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CMqprio {
    pub min_rate: [u64; 16],
    pub max_rate: [u64; 16],
    pub flags: u32,
    pub count: [u16; 16],
    pub offset: [u16; 16],
    pub mode: u16,
    pub shaper: u16,
    pub preemptible_tcs: u16,
    pub prio_tc_map: [u8; 16],
    pub num_tc: u8,
    pub hw: u8,
    pub _pad: [u8; 4],
}

/// `RxnfcCaps`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CRxnfcCaps {
    pub max_rules: u16,
    pub extended: u8,
    pub table_size_in_data: u8,
}

/// `FlowHeader` by `kind`: [`FLOW_HDR_ETHER`] (`dst` / `src` in the first
/// six bytes, `eth_proto`), [`FLOW_HDR_IP4`] (addresses in the first four
/// bytes, ports, `l4_4_bytes`, `tos`, `ip_ver`, `proto`) or
/// [`FLOW_HDR_IP6`] (`tos` = `tclass`, `proto` = `l4_proto`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CFlowHeader {
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub l4_4_bytes: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub eth_proto: u16,
    pub kind: u8,
    pub tos: u8,
    pub ip_ver: u8,
    pub proto: u8,
    pub _pad: [u8; 2],
}
pub const FLOW_HDR_ETHER: u8 = 0;
pub const FLOW_HDR_IP4: u8 = 1;
pub const FLOW_HDR_IP6: u8 = 2;

/// `FlowExtFields`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CFlowExt {
    pub h_dest: [u8; 6],
    pub vlan_etype: u16,
    pub vlan_tci: u16,
    pub data: [u8; 8],
    pub _pad: [u8; 2],
}

/// `FlowSpec`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CFlowSpec {
    pub flow_type: u32,
    pub value: CFlowHeader,
    pub mask: CFlowHeader,
    pub ext: CFlowExt,
    pub ext_mask: CFlowExt,
}

/// `FlowRule`: each `Option` field is present with its `RULE_HAS_*` bit
/// in `flags`; `RULE_DEFAULT_QUEUE` / `RULE_DROP` are the two `bool`s.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CFlowRule {
    pub flags: u32,
    pub spec: CFlowSpec,
    pub location: u16,
    pub queue: u16,
    pub ethertype: u16,
    pub vlan_etype: u16,
    pub vlan_tci: u16,
    pub destination_mac: [u8; 6],
    pub source_mac: [u8; 6],
    pub user_data: [u8; 8],
    pub user_mask: [u8; 8],
    pub vlan_priority: u8,
    pub _pad: [u8; 5],
}
pub const RULE_HAS_ETHERTYPE: u32 = 1 << 0;
pub const RULE_HAS_DMAC: u32 = 1 << 1;
pub const RULE_HAS_SMAC: u32 = 1 << 2;
pub const RULE_HAS_VLAN_PRIO: u32 = 1 << 3;
pub const RULE_HAS_VLAN_ETYPE: u32 = 1 << 4;
pub const RULE_HAS_VLAN_TCI: u32 = 1 << 5;
pub const RULE_HAS_USER_DATA: u32 = 1 << 6;
pub const RULE_HAS_USER_MASK: u32 = 1 << 7;
pub const RULE_DEFAULT_QUEUE: u32 = 1 << 8;
pub const RULE_HAS_SPEC: u32 = 1 << 9;
pub const RULE_DROP: u32 = 1 << 10;

pod!(
    CSettings = 36,
    CEeeStatus = 12,
    CStat = 16,
    CCoalesce = 16,
    CMac = 8,
    CModuleInfo = 8,
    CRingBounds = 12,
    CSettingsBounds = 52,
    CLinkKsettings = 60,
    CLinkKsettingsSet = 64,
    CWolInfo = 16,
    CRingParamInfo = 32,
    CRingParam = 16,
    CPause = 4,
    CKeeeSet = 24,
    CRxfhSet = 12,
    CCheckEee = 8,
    CHwTstampConfig = 12,
    CMqprio = 352,
    CRxnfcCaps = 4,
    CFlowHeader = 48,
    CFlowExt = 20,
    CFlowSpec = 140,
    CFlowRule = 188,
);

// ── ethtool: conversions ────────────────────────────────────────────

use super::nic as n;

fn b(v: bool) -> u8 {
    u8::from(v)
}

/// `Settings` → its request / reply bytes.
pub fn encode_settings(s: &n::Settings) -> Vec<u8> {
    let c = CSettings {
        rx_entries: s.rx_entries,
        tx_entries: s.tx_entries,
        coalesce_us: s.coalesce_us,
        wake: s.wake,
        link_advertised: s.link.advertised,
        link_speed_mbps: s.link.speed_mbps,
        channels: s.channels,
        key_len: s.rss.key.len() as u16,
        indir_len: s.rss.indirection.len() as u16,
        link_autoneg: b(s.link.autoneg),
        link_full_duplex: b(s.link.full_duplex),
        pause_autoneg: b(s.pause.autoneg),
        pause_rx: b(s.pause.rx),
        pause_tx: b(s.pause.tx),
        eee: b(s.eee),
    };
    let mut w = Writer::new();
    w.pod(&c).bytes(&s.rss.key).bytes(&s.rss.indirection);
    w.finish()
}

pub fn decode_settings(bytes: &[u8]) -> Option<n::Settings> {
    let mut r = Reader::new(bytes);
    let c: CSettings = r.pod()?;
    let key = r.bytes(usize::from(c.key_len))?.to_vec();
    let indirection = r.bytes(usize::from(c.indir_len))?.to_vec();
    Some(n::Settings {
        rx_entries: c.rx_entries,
        tx_entries: c.tx_entries,
        channels: c.channels,
        coalesce_us: c.coalesce_us,
        rss: super::rss::RssConfig { key, indirection },
        link: n::LinkSettings {
            advertised: c.link_advertised,
            autoneg: c.link_autoneg != 0,
            speed_mbps: c.link_speed_mbps,
            full_duplex: c.link_full_duplex != 0,
        },
        pause: n::Pause {
            autoneg: c.pause_autoneg != 0,
            rx: c.pause_rx != 0,
            tx: c.pause_tx != 0,
        },
        eee: c.eee != 0,
        wake: c.wake,
    })
}

impl CEeeStatus {
    pub fn from_nic(s: &n::EeeStatus) -> Self {
        Self {
            advertised: s.advertised,
            partner: s.partner,
            active: b(s.active),
            tx_lpi: b(s.tx_lpi),
            _pad: [0; 2],
        }
    }
    pub fn to_nic(&self) -> n::EeeStatus {
        n::EeeStatus {
            advertised: self.advertised,
            partner: self.partner,
            active: self.active != 0,
            tx_lpi: self.tx_lpi != 0,
        }
    }
}

pub fn encode_statistics(stats: &[n::Statistic]) -> Vec<u8> {
    let mut w = Writer::new();
    w.pod(&CU32 {
        v: stats.len() as u32,
    });
    for s in stats {
        w.pod(&CStat {
            value: s.value,
            name_len: s.name.len() as u32,
            _pad: 0,
        });
    }
    for s in stats {
        w.bytes(s.name.as_bytes());
    }
    w.finish()
}

pub fn decode_statistics(bytes: &[u8]) -> Option<Vec<n::Statistic>> {
    let mut r = Reader::new(bytes);
    let count = r.pod::<CU32>()?.v as usize;
    if count > bytes.len() / size_of::<CStat>() {
        return None;
    }
    let mut recs = Vec::with_capacity(count);
    for _ in 0..count {
        recs.push(r.pod::<CStat>()?);
    }
    let mut out = Vec::with_capacity(count);
    for c in recs {
        let name = core::str::from_utf8(r.bytes(c.name_len as usize)?).ok()?;
        out.push(n::Statistic {
            name: String::from(name),
            value: c.value,
        });
    }
    Some(out)
}

impl CCoalesce {
    pub fn from_nic(c: &n::Coalesce) -> Self {
        Self {
            rx_usecs: c.rx_usecs,
            rx_max_frames: c.rx_max_frames,
            tx_usecs: c.tx_usecs,
            tx_max_frames: c.tx_max_frames,
        }
    }
    pub fn to_nic(&self) -> n::Coalesce {
        n::Coalesce {
            rx_usecs: self.rx_usecs,
            rx_max_frames: self.rx_max_frames,
            tx_usecs: self.tx_usecs,
            tx_max_frames: self.tx_max_frames,
        }
    }
}

/// `PhysIdState` as a wire code (`ETHTOOL_ID_*` order).
pub fn phys_id_code(s: n::PhysIdState) -> u32 {
    match s {
        n::PhysIdState::Inactive => 0,
        n::PhysIdState::Active => 1,
        n::PhysIdState::On => 2,
        n::PhysIdState::Off => 3,
    }
}

pub fn phys_id_from_code(c: u32) -> Option<n::PhysIdState> {
    Some(match c {
        0 => n::PhysIdState::Inactive,
        1 => n::PhysIdState::Active,
        2 => n::PhysIdState::On,
        3 => n::PhysIdState::Off,
        _ => return None,
    })
}

impl CRingBounds {
    pub fn from_nic(r: &n::RingBounds) -> Self {
        Self {
            min: r.min,
            max: r.max,
            multiple: r.multiple,
        }
    }
    pub fn to_nic(&self) -> n::RingBounds {
        n::RingBounds {
            min: self.min,
            max: self.max,
            multiple: self.multiple,
        }
    }
}

impl CSettingsBounds {
    pub fn from_nic(s: &n::SettingsBounds) -> Self {
        Self {
            rx_ring: CRingBounds::from_nic(&s.rx_ring),
            tx_ring: CRingBounds::from_nic(&s.tx_ring),
            coalesce_max: s.coalesce_max,
            link_modes: s.link_modes,
            forced_link_modes: s.forced_link_modes,
            wake_modes: s.wake_modes,
            other_channels: s.other_channels.unwrap_or(0),
            max_queues: s.max_queues,
            rss_key_len: s.rss_key_len,
            rss_indirection_len: s.rss_indirection_len,
            forced_rejects_eee: b(s.forced_rejects_eee),
            has_other_channels: b(s.other_channels.is_some()),
        }
    }
    pub fn to_nic(&self) -> n::SettingsBounds {
        n::SettingsBounds {
            max_queues: self.max_queues,
            rx_ring: self.rx_ring.to_nic(),
            tx_ring: self.tx_ring.to_nic(),
            coalesce_max: self.coalesce_max,
            rss_key_len: self.rss_key_len,
            rss_indirection_len: self.rss_indirection_len,
            link_modes: self.link_modes,
            forced_link_modes: self.forced_link_modes,
            forced_rejects_eee: self.forced_rejects_eee != 0,
            wake_modes: self.wake_modes,
            other_channels: (self.has_other_channels != 0).then_some(self.other_channels),
        }
    }
}

impl CLinkKsettings {
    pub fn from_nic(k: &n::LinkKsettings) -> Self {
        Self {
            supported: mask_words(k.supported),
            advertising: mask_words(k.advertising),
            lp_advertising: mask_words(k.lp_advertising),
            speed_mbps: k.speed_mbps.unwrap_or(0),
            port: k.port,
            autoneg: b(k.autoneg),
            has_speed: b(k.speed_mbps.is_some()),
            duplex: match k.full_duplex {
                Some(true) => 1,
                Some(false) => 0,
                None => 0xff,
            },
            lanes: k.lanes,
        }
    }
    pub fn to_nic(&self) -> n::LinkKsettings {
        n::LinkKsettings {
            supported: mask_from_words(self.supported),
            advertising: mask_from_words(self.advertising),
            lp_advertising: mask_from_words(self.lp_advertising),
            port: self.port,
            autoneg: self.autoneg != 0,
            speed_mbps: (self.has_speed != 0).then_some(self.speed_mbps),
            full_duplex: match self.duplex {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            },
            lanes: self.lanes,
        }
    }
}

impl CLinkKsettingsSet {
    pub fn from_nic(k: &n::LinkKsettingsSet) -> Self {
        Self {
            supported: mask_words(k.supported),
            advertising: mask_words(k.advertising),
            lp_advertising: mask_words(k.lp_advertising),
            speed: k.speed,
            duplex: k.duplex,
            port: k.port,
            phy_address: k.phy_address,
            autoneg: k.autoneg,
            mdio_support: k.mdio_support,
            eth_tp_mdix: k.eth_tp_mdix,
            eth_tp_mdix_ctrl: k.eth_tp_mdix_ctrl,
            legacy: b(k.legacy),
            lanes: k.lanes,
        }
    }
    pub fn to_nic(&self) -> n::LinkKsettingsSet {
        n::LinkKsettingsSet {
            speed: self.speed,
            duplex: self.duplex,
            port: self.port,
            phy_address: self.phy_address,
            autoneg: self.autoneg,
            mdio_support: self.mdio_support,
            eth_tp_mdix: self.eth_tp_mdix,
            eth_tp_mdix_ctrl: self.eth_tp_mdix_ctrl,
            supported: mask_from_words(self.supported),
            advertising: mask_from_words(self.advertising),
            lp_advertising: mask_from_words(self.lp_advertising),
            legacy: self.legacy != 0,
            lanes: self.lanes,
        }
    }
}

impl CWolInfo {
    pub fn from_nic(w: &n::WolInfo) -> Self {
        Self {
            supported: w.supported,
            wolopts: w.wolopts,
            sopass: w.sopass,
            _pad: [0; 2],
        }
    }
    pub fn to_nic(&self) -> n::WolInfo {
        n::WolInfo {
            supported: self.supported,
            wolopts: self.wolopts,
            sopass: self.sopass,
        }
    }
}

impl CRingParamInfo {
    pub fn from_nic(r: &n::RingParamInfo) -> Self {
        Self {
            rx_max_pending: r.rx_max_pending,
            rx_mini_max_pending: r.rx_mini_max_pending,
            rx_jumbo_max_pending: r.rx_jumbo_max_pending,
            tx_max_pending: r.tx_max_pending,
            rx_pending: r.rx_pending,
            rx_mini_pending: r.rx_mini_pending,
            rx_jumbo_pending: r.rx_jumbo_pending,
            tx_pending: r.tx_pending,
        }
    }
    pub fn to_nic(&self) -> n::RingParamInfo {
        n::RingParamInfo {
            rx_max_pending: self.rx_max_pending,
            rx_mini_max_pending: self.rx_mini_max_pending,
            rx_jumbo_max_pending: self.rx_jumbo_max_pending,
            tx_max_pending: self.tx_max_pending,
            rx_pending: self.rx_pending,
            rx_mini_pending: self.rx_mini_pending,
            rx_jumbo_pending: self.rx_jumbo_pending,
            tx_pending: self.tx_pending,
        }
    }
}

impl CRingParam {
    pub fn from_nic(r: &n::RingParam) -> Self {
        Self {
            rx_pending: r.rx_pending,
            rx_mini_pending: r.rx_mini_pending,
            rx_jumbo_pending: r.rx_jumbo_pending,
            tx_pending: r.tx_pending,
        }
    }
    pub fn to_nic(&self) -> n::RingParam {
        n::RingParam {
            rx_pending: self.rx_pending,
            rx_mini_pending: self.rx_mini_pending,
            rx_jumbo_pending: self.rx_jumbo_pending,
            tx_pending: self.tx_pending,
        }
    }
}

impl CPause {
    pub fn from_nic(p: &n::Pause) -> Self {
        Self {
            autoneg: b(p.autoneg),
            rx: b(p.rx),
            tx: b(p.tx),
            _pad: 0,
        }
    }
    pub fn to_nic(&self) -> n::Pause {
        n::Pause {
            autoneg: self.autoneg != 0,
            rx: self.rx != 0,
            tx: self.tx != 0,
        }
    }
}

impl CKeeeSet {
    pub fn from_nic(k: &n::KeeeSet) -> Self {
        Self {
            advertised: mask_words(k.advertised),
            tx_lpi_timer: k.tx_lpi_timer,
            eee_enabled: b(k.eee_enabled),
            tx_lpi_enabled: b(k.tx_lpi_enabled),
            _pad: [0; 2],
        }
    }
    pub fn to_nic(&self) -> n::KeeeSet {
        n::KeeeSet {
            advertised: mask_from_words(self.advertised),
            eee_enabled: self.eee_enabled != 0,
            tx_lpi_enabled: self.tx_lpi_enabled != 0,
            tx_lpi_timer: self.tx_lpi_timer,
        }
    }
}

pub fn encode_rxfh(r: &n::RxfhSet<'_>) -> Vec<u8> {
    let c = CRxfhSet {
        indir_len: r.indir.map_or(0, |i| i.len() as u32),
        key_len: r.key.map_or(0, |k| k.len() as u32),
        has_indir: b(r.indir.is_some()),
        has_key: b(r.key.is_some()),
        hfunc: r.hfunc,
        input_xfrm: r.input_xfrm,
    };
    let mut w = Writer::new();
    w.pod(&c)
        .u32s(r.indir.unwrap_or(&[]))
        .bytes(r.key.unwrap_or(&[]));
    w.finish()
}

/// The decoded `set_rxfh` request: `(indirection, key, hfunc, input_xfrm)`
/// owned, for [`rxfh_view`].
pub type RxfhOwned = (Option<Vec<u32>>, Option<Vec<u8>>, u8, u8);

pub fn decode_rxfh(bytes: &[u8]) -> Option<RxfhOwned> {
    let mut r = Reader::new(bytes);
    let c: CRxfhSet = r.pod()?;
    let indir = r.u32s(c.indir_len as usize)?;
    let key = r.bytes(c.key_len as usize)?.to_vec();
    Some((
        (c.has_indir != 0).then_some(indir),
        (c.has_key != 0).then_some(key),
        c.hfunc,
        c.input_xfrm,
    ))
}

pub fn rxfh_view(o: &RxfhOwned) -> n::RxfhSet<'_> {
    n::RxfhSet {
        indir: o.0.as_deref(),
        key: o.1.as_deref(),
        hfunc: o.2,
        input_xfrm: o.3,
    }
}

impl CHwTstampConfig {
    pub fn from_nic(c: &n::HwTstampConfig) -> Self {
        Self {
            flags: c.flags,
            tx_type: c.tx_type,
            rx_filter: c.rx_filter,
        }
    }
    pub fn to_nic(&self) -> n::HwTstampConfig {
        n::HwTstampConfig {
            flags: self.flags,
            tx_type: self.tx_type,
            rx_filter: self.rx_filter,
        }
    }
}

impl CMqprio {
    pub fn from_nic(m: &n::Mqprio) -> Self {
        Self {
            min_rate: m.min_rate,
            max_rate: m.max_rate,
            flags: m.flags,
            count: m.count,
            offset: m.offset,
            mode: m.mode,
            shaper: m.shaper,
            preemptible_tcs: m.preemptible_tcs,
            prio_tc_map: m.prio_tc_map,
            num_tc: m.num_tc,
            hw: m.hw,
            _pad: [0; 4],
        }
    }
    pub fn to_nic(&self) -> n::Mqprio {
        n::Mqprio {
            num_tc: self.num_tc,
            prio_tc_map: self.prio_tc_map,
            hw: self.hw,
            count: self.count,
            offset: self.offset,
            mode: self.mode,
            shaper: self.shaper,
            flags: self.flags,
            min_rate: self.min_rate,
            max_rate: self.max_rate,
            preemptible_tcs: self.preemptible_tcs,
        }
    }
}

impl CRxnfcCaps {
    pub fn from_nic(c: &n::RxnfcCaps) -> Self {
        Self {
            max_rules: c.max_rules,
            extended: b(c.extended),
            table_size_in_data: b(c.table_size_in_data),
        }
    }
    pub fn to_nic(&self) -> n::RxnfcCaps {
        n::RxnfcCaps {
            max_rules: self.max_rules,
            extended: self.extended != 0,
            table_size_in_data: self.table_size_in_data != 0,
        }
    }
}

impl CFlowHeader {
    pub fn from_nic(h: &n::FlowHeader) -> Self {
        let mut c = Self::default();
        match h {
            n::FlowHeader::Ether { dst, src, proto } => {
                c.kind = FLOW_HDR_ETHER;
                c.dst[..6].copy_from_slice(dst);
                c.src[..6].copy_from_slice(src);
                c.eth_proto = *proto;
            }
            n::FlowHeader::Ip4(i) => {
                c.kind = FLOW_HDR_IP4;
                c.src[..4].copy_from_slice(&i.src);
                c.dst[..4].copy_from_slice(&i.dst);
                c.src_port = i.src_port;
                c.dst_port = i.dst_port;
                c.l4_4_bytes = i.l4_4_bytes;
                c.tos = i.tos;
                c.ip_ver = i.ip_ver;
                c.proto = i.proto;
            }
            n::FlowHeader::Ip6(i) => {
                c.kind = FLOW_HDR_IP6;
                c.src = i.src;
                c.dst = i.dst;
                c.src_port = i.src_port;
                c.dst_port = i.dst_port;
                c.l4_4_bytes = i.l4_4_bytes;
                c.tos = i.tclass;
                c.proto = i.l4_proto;
            }
        }
        c
    }
    pub fn to_nic(&self) -> Option<n::FlowHeader> {
        let six = |a: &[u8; 16]| [a[0], a[1], a[2], a[3], a[4], a[5]];
        let four = |a: &[u8; 16]| [a[0], a[1], a[2], a[3]];
        Some(match self.kind {
            FLOW_HDR_ETHER => n::FlowHeader::Ether {
                dst: six(&self.dst),
                src: six(&self.src),
                proto: self.eth_proto,
            },
            FLOW_HDR_IP4 => n::FlowHeader::Ip4(n::Ip4Header {
                src: four(&self.src),
                dst: four(&self.dst),
                src_port: self.src_port,
                dst_port: self.dst_port,
                l4_4_bytes: self.l4_4_bytes,
                tos: self.tos,
                ip_ver: self.ip_ver,
                proto: self.proto,
            }),
            FLOW_HDR_IP6 => n::FlowHeader::Ip6(n::Ip6Header {
                src: self.src,
                dst: self.dst,
                src_port: self.src_port,
                dst_port: self.dst_port,
                l4_4_bytes: self.l4_4_bytes,
                tclass: self.tos,
                l4_proto: self.proto,
            }),
            _ => return None,
        })
    }
}

impl CFlowExt {
    pub fn from_nic(e: &n::FlowExtFields) -> Self {
        Self {
            h_dest: e.h_dest,
            vlan_etype: e.vlan_etype,
            vlan_tci: e.vlan_tci,
            data: e.data,
            _pad: [0; 2],
        }
    }
    pub fn to_nic(&self) -> n::FlowExtFields {
        n::FlowExtFields {
            h_dest: self.h_dest,
            vlan_etype: self.vlan_etype,
            vlan_tci: self.vlan_tci,
            data: self.data,
        }
    }
}

impl CFlowSpec {
    pub fn from_nic(s: &n::FlowSpec) -> Self {
        Self {
            flow_type: s.flow_type,
            value: CFlowHeader::from_nic(&s.value),
            mask: CFlowHeader::from_nic(&s.mask),
            ext: CFlowExt::from_nic(&s.ext),
            ext_mask: CFlowExt::from_nic(&s.ext_mask),
        }
    }
    pub fn to_nic(&self) -> Option<n::FlowSpec> {
        Some(n::FlowSpec {
            flow_type: self.flow_type,
            value: self.value.to_nic()?,
            mask: self.mask.to_nic()?,
            ext: self.ext.to_nic(),
            ext_mask: self.ext_mask.to_nic(),
        })
    }
}

impl CFlowRule {
    pub fn from_nic(r: &n::FlowRule) -> Self {
        let mut c = Self {
            location: r.location,
            queue: r.queue,
            ..Self::default()
        };
        let mut f = 0;
        if let Some(v) = r.ethertype {
            f |= RULE_HAS_ETHERTYPE;
            c.ethertype = v;
        }
        if let Some(v) = r.destination_mac {
            f |= RULE_HAS_DMAC;
            c.destination_mac = v;
        }
        if let Some(v) = r.source_mac {
            f |= RULE_HAS_SMAC;
            c.source_mac = v;
        }
        if let Some(v) = r.vlan_priority {
            f |= RULE_HAS_VLAN_PRIO;
            c.vlan_priority = v;
        }
        if let Some(v) = r.vlan_etype {
            f |= RULE_HAS_VLAN_ETYPE;
            c.vlan_etype = v;
        }
        if let Some(v) = r.vlan_tci {
            f |= RULE_HAS_VLAN_TCI;
            c.vlan_tci = v;
        }
        if let Some(v) = r.user_data {
            f |= RULE_HAS_USER_DATA;
            c.user_data = v;
        }
        if let Some(v) = r.user_mask {
            f |= RULE_HAS_USER_MASK;
            c.user_mask = v;
        }
        if r.default_queue {
            f |= RULE_DEFAULT_QUEUE;
        }
        if let Some(s) = &r.spec {
            f |= RULE_HAS_SPEC;
            c.spec = CFlowSpec::from_nic(s);
        }
        if r.drop {
            f |= RULE_DROP;
        }
        c.flags = f;
        c
    }
    pub fn to_nic(&self) -> Option<n::FlowRule> {
        let f = self.flags;
        let has = |bit: u32| f & bit != 0;
        Some(n::FlowRule {
            location: self.location,
            queue: self.queue,
            ethertype: has(RULE_HAS_ETHERTYPE).then_some(self.ethertype),
            destination_mac: has(RULE_HAS_DMAC).then_some(self.destination_mac),
            source_mac: has(RULE_HAS_SMAC).then_some(self.source_mac),
            vlan_priority: has(RULE_HAS_VLAN_PRIO).then_some(self.vlan_priority),
            vlan_etype: has(RULE_HAS_VLAN_ETYPE).then_some(self.vlan_etype),
            vlan_tci: has(RULE_HAS_VLAN_TCI).then_some(self.vlan_tci),
            user_data: has(RULE_HAS_USER_DATA).then_some(self.user_data),
            user_mask: has(RULE_HAS_USER_MASK).then_some(self.user_mask),
            default_queue: has(RULE_DEFAULT_QUEUE),
            spec: if has(RULE_HAS_SPEC) {
                Some(self.spec.to_nic()?)
            } else {
                None
            },
            drop: has(RULE_DROP),
        })
    }
}

pub fn encode_flow_rules(rules: &[n::FlowRule]) -> Vec<u8> {
    let mut w = Writer::new();
    w.pod(&CU32 {
        v: rules.len() as u32,
    });
    for r in rules {
        w.pod(&CFlowRule::from_nic(r));
    }
    w.finish()
}

pub fn decode_flow_rules(bytes: &[u8]) -> Option<Vec<n::FlowRule>> {
    let mut r = Reader::new(bytes);
    let count = r.pod::<CU32>()?.v as usize;
    if count > bytes.len() / size_of::<CFlowRule>() {
        return None;
    }
    (0..count).map(|_| r.pod::<CFlowRule>()?.to_nic()).collect()
}

// ── hwmon ───────────────────────────────────────────────────────────

/// `read_temp(label)` ← the label bytes → [`CI32Opt`].
pub const HWMON_OP_READ_TEMP: u32 = 1;
/// `read_fan(label)` ← label → [`CI32Opt`] (the RPM as `u32`).
pub const HWMON_OP_READ_FAN: u32 = 2;
/// `read_voltage(label)` ← label → [`CI32Opt`].
pub const HWMON_OP_READ_VOLTAGE: u32 = 3;
/// `set_fan(label, level)` ← [`CU32`] level + label → [`CU32`] (bool).
pub const HWMON_OP_SET_FAN: u32 = 4;
/// `temp_label_visible(label)` ← label → [`CU32`] (bool).
pub const HWMON_OP_TEMP_LABEL_VISIBLE: u32 = 5;
/// `list_labels` → [`encode_names`] (unused by the kernel: the labels and
/// their visibility are the registration's, [`encode_hwmon_info`], as
/// Linux fixes a hwmon device's attributes at registration).
pub const HWMON_OP_LIST_LABELS: u32 = 6;

/// What `narf_hwmon_register` carries: the device's name and description
/// and its channels (`list_labels`, each with `temp_label_visible`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HwmonInfo {
    pub name: String,
    pub description: String,
    pub labels: Vec<(String, bool)>,
}

/// [`CU32x2`] (name length, description length), the two strings,
/// [`CU32`] label count, then per label [`CU32x2`] (length, visible) and
/// its bytes.
pub fn encode_hwmon_info(name: &str, description: &str, labels: &[(&str, bool)]) -> Vec<u8> {
    let mut w = Writer::new();
    w.pod(&CU32x2 {
        a: name.len() as u32,
        b: description.len() as u32,
    })
    .bytes(name.as_bytes())
    .bytes(description.as_bytes())
    .pod(&CU32 {
        v: labels.len() as u32,
    });
    for (l, visible) in labels {
        w.pod(&CU32x2 {
            a: l.len() as u32,
            b: u32::from(*visible),
        })
        .bytes(l.as_bytes());
    }
    w.finish()
}

pub fn decode_hwmon_info(bytes: &[u8]) -> Option<HwmonInfo> {
    let mut r = Reader::new(bytes);
    let lens: CU32x2 = r.pod()?;
    let name = core::str::from_utf8(r.bytes(lens.a as usize)?).ok()?;
    let description = core::str::from_utf8(r.bytes(lens.b as usize)?).ok()?;
    let n = r.pod::<CU32>()?.v as usize;
    if n > bytes.len() {
        return None;
    }
    let mut labels = Vec::with_capacity(n);
    for _ in 0..n {
        let c: CU32x2 = r.pod()?;
        let l = core::str::from_utf8(r.bytes(c.a as usize)?).ok()?;
        labels.push((String::from(l), c.b != 0));
    }
    Some(HwmonInfo {
        name: String::from(name),
        description: String::from(description),
        labels,
    })
}

/// An `Option<i32>` reading.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CI32Opt {
    pub present: u32,
    pub value: i32,
}
pod!(CI32Opt = 8);

impl CI32Opt {
    pub fn from_opt(v: Option<i32>) -> Self {
        Self {
            present: u32::from(v.is_some()),
            value: v.unwrap_or(0),
        }
    }
    pub fn to_opt(&self) -> Option<i32> {
        (self.present != 0).then_some(self.value)
    }
}
