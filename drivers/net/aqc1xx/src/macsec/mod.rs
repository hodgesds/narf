//! MACsec offload (AQC107 family, FW 2.x/3.x with `CAPS_LO_MACSEC`) —
//! Linux 7.4-rc5 `atlantic/aq_macsec.c` + `aq_macsec.h`, over
//! [`macsec_api`] (`macsec/macsec_api.c`), [`macsec_struct`]
//! (`macsec/macsec_struct.h`) and the MSS register headers.
//!
//! Every function of `aq_macsec.c` is here under its Linux name with
//! Linux's control flow, table indices and error codes. The `mdo_*`
//! ops are offered to `narf_net::macsec` as [`AqMacsecOps`]
//! ([`narf_net::macsec::MacsecOffload`]); each trait method is Linux's
//! `aq_locked_mdo_*` wrapper around the `aq_mdo_*` body.
//!
//! ## What NARF does differently, and why
//!
//! * **Locking.** `macsec_cfg` lives inside the NIC's locked state, so
//!   the `aq_locked_mdo_*` wrappers take [`AqNic::lock`]. That lock does
//!   the job of `macsec_mutex`, and every hardware access needs it
//!   anyway. `aq_macsec_enable` / `aq_macsec_work` / the ethtool helpers
//!   are called with it already held, the way Linux's callers take
//!   `macsec_mutex`.
//! * **SecY identity.** Linux keeps `sw_secy` / `sw_rxsc` pointers into
//!   the live MACsec device and reads the SecY tree through them on
//!   link-up (`aq_apply_macsec_cfg`), in `dev_stop` and in the
//!   SA-expiry worker. NARF hands the driver a SecY only for the length
//!   of one op. So the driver keeps its own copy of the tree
//!   ([`AqSwSecy`]: configuration, SA presence / `next_pn` / `active`,
//!   RX SCs in Linux list order (newest first), and
//!   `netif_running(secy->netdev)`), updated in each op the same way
//!   the macsec core updates its tree around that op. `sw_secy` is the
//!   MACsec device name and `sw_rxsc` the SCI. Keys are never copied
//!   into it: they are held only in `tx_sa_key` / `rx_sa_key`, as in
//!   Linux.
//! * **Carrier.** `netif_carrier_ok(nic->ndev)` is the NARF carrier in
//!   the ops. In `aq_macsec_enable` / `aq_macsec_work`, which run inside
//!   `aq_nic_update_link_status` / the service task after the carrier
//!   was decided but before NARF applies it, it is
//!   `link_status.mbps != 0`: the value Linux's carrier has there.
//! * **Write-backs into the SecY.** Linux's `get_tx_sa_stats` /
//!   `get_rx_sa_stats` store the hardware next PN into the SA, and the
//!   expiry worker calls `macsec_pn_wrapped`. Both update the driver's
//!   copy (which later re-applies use, as Linux's re-apply reads the
//!   SA) and the live SecY, through
//!   `narf_net::macsec::macsec_{tx,rx}_sa_set_next_pn` /
//!   `macsec_pn_wrapped` (SecY named by the offloading interface and
//!   `sw_secy`).
//! * **Stats.** Each `aq_mdo_get_*_stats` fills the zeroed
//!   `ctx->stats.*` it is handed and may leave it partly filled when it
//!   fails, as in Linux; the core shows it either way.

#![allow(dead_code, non_upper_case_globals)]

pub(crate) mod macsec_api;
pub(crate) mod macsec_struct;
pub(crate) mod mss_egress_registers;
pub(crate) mod mss_ingress_registers;

mod tests;

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_net::macsec::{
    DevStats, MacsecContext, MacsecOffload, RxSa, RxSaStats, RxScStats, SaKey, Sci, SecY, TxSa,
    TxSaStats, TxScStats, ValidationType, MACSEC_NUM_AN,
};

use crate::hw::{
    AqHw, AqResult, FwOp, NicError, EINVAL, ENODEV, ENOENT, ENOSPC, EOPNOTSUPP, EPERM, ETIME,
};
use crate::hw_atl::utils_defs::{
    macsec_cfg_msg, macsec_cfg_request, macsec_msg_fw_request, macsec_msg_fw_response,
    CAPS_LO_MACSEC,
};
use crate::nic::{AqNic, AqNicInner};
use macsec_api::*;
use macsec_struct::*;

/// `ETH_P_PAE`.
const ETH_P_PAE: u32 = 0x888E;
/// `ETH_P_MACSEC`.
const ETH_P_MACSEC: u32 = 0x88E5;

/// `AQ_MACSEC_MAX_SC`.
pub const AQ_MACSEC_MAX_SC: usize = 32;
/// `AQ_MACSEC_MAX_SA`.
pub const AQ_MACSEC_MAX_SA: usize = 32;

/// `AQ_MACSEC_KEY_LEN_128_BIT`.
const AQ_MACSEC_KEY_LEN_128_BIT: u16 = 16;
/// `AQ_MACSEC_KEY_LEN_192_BIT`.
const AQ_MACSEC_KEY_LEN_192_BIT: u16 = 24;
/// `AQ_MACSEC_KEY_LEN_256_BIT`.
const AQ_MACSEC_KEY_LEN_256_BIT: u16 = 32;

/// `enum aq_macsec_sc_sa` (values from `defs.rs`).
pub(crate) use crate::defs::{
    aq_macsec_sa_sc_1sa_32sc, aq_macsec_sa_sc_2sa_16sc, aq_macsec_sa_sc_4sa_8sc,
    aq_macsec_sa_sc_not_used,
};

/// `enum aq_clear_type`: update the hardware configuration.
const AQ_CLEAR_HW: u32 = 1 << 0;
/// Update the software configuration (busy bits, pointers).
const AQ_CLEAR_SW: u32 = 1 << 1;
/// Both.
const AQ_CLEAR_ALL: u32 = AQ_CLEAR_HW | AQ_CLEAR_SW;

// ── aq_macsec.h ─────────────────────────────────────────────────────

/// `struct aq_macsec_common_stats` ingress half (`in`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AqMacsecCommonInStats {
    pub ctl_pkts: u64,
    pub tagged_miss_pkts: u64,
    pub untagged_miss_pkts: u64,
    pub notag_pkts: u64,
    pub untagged_pkts: u64,
    pub bad_tag_pkts: u64,
    pub no_sci_pkts: u64,
    pub unknown_sci_pkts: u64,
    pub ctrl_prt_pass_pkts: u64,
    pub unctrl_prt_pass_pkts: u64,
    pub ctrl_prt_fail_pkts: u64,
    pub unctrl_prt_fail_pkts: u64,
    pub too_long_pkts: u64,
    pub igpoc_ctl_pkts: u64,
    pub ecc_error_pkts: u64,
    pub unctrl_hit_drop_redir: u64,
}

/// `struct aq_macsec_common_stats` egress half (`out`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AqMacsecCommonOutStats {
    pub ctl_pkts: u64,
    pub unknown_sa_pkts: u64,
    pub untagged_pkts: u64,
    pub too_long: u64,
    pub ecc_error_pkts: u64,
    pub unctrl_hit_drop_redir: u64,
}

/// `struct aq_macsec_common_stats`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AqMacsecCommonStats {
    /// Ingress common counters.
    pub r#in: AqMacsecCommonInStats,
    /// Egress common counters.
    pub out: AqMacsecCommonOutStats,
}

/// `struct aq_macsec_rx_sa_stats`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AqMacsecRxSaStats {
    pub untagged_hit_pkts: u64,
    pub ctrl_hit_drop_redir_pkts: u64,
    pub not_using_sa: u64,
    pub unused_sa: u64,
    pub not_valid_pkts: u64,
    pub invalid_pkts: u64,
    pub ok_pkts: u64,
    pub late_pkts: u64,
    pub delayed_pkts: u64,
    pub unchecked_pkts: u64,
    pub validated_octets: u64,
    pub decrypted_octets: u64,
}

/// `struct aq_macsec_tx_sa_stats`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AqMacsecTxSaStats {
    pub sa_hit_drop_redirect: u64,
    pub sa_protected2_pkts: u64,
    pub sa_protected_pkts: u64,
    pub sa_encrypted_pkts: u64,
}

/// `struct aq_macsec_tx_sc_stats`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AqMacsecTxScStats {
    pub sc_protected_pkts: u64,
    pub sc_encrypted_pkts: u64,
    pub sc_protected_octets: u64,
    pub sc_encrypted_octets: u64,
}

/// `struct aq_macsec_txsc`.
#[derive(Debug, Default)]
pub struct AqMacsecTxsc {
    pub hw_sc_idx: u32,
    pub tx_sa_idx_busy: u64,
    /// `sw_secy`: the SecY's MACsec device name (see the module header).
    pub sw_secy: Option<String>,
    /// `tx_sa_key[MACSEC_NUM_AN][MACSEC_MAX_KEY_LEN]` (wiped on drop and
    /// when the SA's busy bit is cleared).
    tx_sa_key: [Option<SaKey>; MACSEC_NUM_AN],
    pub stats: AqMacsecTxScStats,
    pub tx_sa_stats: [AqMacsecTxSaStats; MACSEC_NUM_AN],
}

/// `struct aq_macsec_rxsc`.
#[derive(Debug, Default)]
pub struct AqMacsecRxsc {
    pub hw_sc_idx: u32,
    pub rx_sa_idx_busy: u64,
    /// `sw_secy`: the SecY's MACsec device name.
    pub sw_secy: Option<String>,
    /// `sw_rxsc`: the RX SC's SCI.
    pub sw_rxsc: Option<Sci>,
    /// `rx_sa_key[MACSEC_NUM_AN][MACSEC_MAX_KEY_LEN]`.
    rx_sa_key: [Option<SaKey>; MACSEC_NUM_AN],
    pub rx_sa_stats: [AqMacsecRxSaStats; MACSEC_NUM_AN],
}

/// The driver's copy of one SA (`next_pn`, `active`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AqSwSa {
    pub next_pn: u64,
    pub active: bool,
}

impl AqSwSa {
    fn from_tx(sa: &TxSa) -> Self {
        Self {
            next_pn: sa.next_pn,
            active: sa.active,
        }
    }
    fn from_rx(sa: &RxSa) -> Self {
        Self {
            next_pn: sa.next_pn,
            active: sa.active,
        }
    }
}

/// The driver's copy of one RX SC.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AqSwRxsc {
    pub sci: Sci,
    pub active: bool,
    pub sa: [Option<AqSwSa>; MACSEC_NUM_AN],
}

/// What `aq_macsec.c` reads through `sw_secy` (the live
/// `struct macsec_secy` in Linux), kept by the driver: see the module
/// header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AqSwSecy {
    /// `secy->netdev` (identity).
    pub netdev: String,
    /// `netif_running(secy->netdev)`: from `mdo_dev_open` to
    /// `mdo_dev_stop`.
    pub running: bool,
    /// `secy->netdev->dev_addr`.
    pub mac: [u8; 6],
    pub sci: Sci,
    pub key_len: u16,
    pub icv_len: u16,
    pub validate_frames: ValidationType,
    pub protect_frames: bool,
    pub replay_protect: bool,
    pub replay_window: u32,
    pub encoding_sa: u8,
    pub encrypt: bool,
    pub send_sci: bool,
    pub end_station: bool,
    pub scb: bool,
    /// `secy->tx_sc.sa[]`.
    pub tx_sa: [Option<AqSwSa>; MACSEC_NUM_AN],
    /// `secy->rx_sc` list, newest first as Linux links it.
    pub rx_sc: Vec<AqSwRxsc>,
}

impl AqSwSecy {
    /// A copy of `secy` (its SAs without keys).
    fn new(secy: &SecY) -> Self {
        let mut s = Self {
            netdev: secy.netdev.clone(),
            running: false,
            mac: [0; 6],
            sci: 0,
            key_len: 0,
            icv_len: 0,
            validate_frames: ValidationType::Strict,
            protect_frames: false,
            replay_protect: false,
            replay_window: 0,
            encoding_sa: 0,
            encrypt: false,
            send_sci: false,
            end_station: false,
            scb: false,
            tx_sa: [None; MACSEC_NUM_AN],
            rx_sc: Vec::new(),
        };
        s.sync_cfg(secy);
        for (an, sa) in secy.tx_sc.sa.iter().enumerate() {
            s.tx_sa[an] = sa.as_ref().map(AqSwSa::from_tx);
        }
        for sc in secy.rx_sc.iter() {
            let mut rx = AqSwRxsc {
                sci: sc.sci,
                active: sc.active,
                sa: [None; MACSEC_NUM_AN],
            };
            for (an, sa) in sc.sa.iter().enumerate() {
                rx.sa[an] = sa.as_ref().map(AqSwSa::from_rx);
            }
            s.rx_sc.insert(0, rx);
        }
        s
    }

    /// The SecY configuration Linux reads live (not the SC/SA tree).
    fn sync_cfg(&mut self, secy: &SecY) {
        self.mac = secy.mac;
        self.sci = secy.sci;
        self.key_len = secy.key_len;
        self.icv_len = secy.icv_len;
        self.validate_frames = secy.validate_frames;
        self.protect_frames = secy.protect_frames;
        self.replay_protect = secy.replay_protect;
        self.replay_window = secy.replay_window;
        self.encoding_sa = secy.tx_sc.encoding_sa;
        self.encrypt = secy.tx_sc.encrypt;
        self.send_sci = secy.tx_sc.send_sci;
        self.end_station = secy.tx_sc.end_station;
        self.scb = secy.tx_sc.scb;
    }

    fn rx_sc(&self, sci: Sci) -> Option<&AqSwRxsc> {
        self.rx_sc.iter().find(|sc| sc.sci == sci)
    }

    fn rx_sc_mut(&mut self, sci: Sci) -> Option<&mut AqSwRxsc> {
        self.rx_sc.iter_mut().find(|sc| sc.sci == sci)
    }
}

/// `struct aq_macsec_cfg`.
#[derive(Debug)]
pub struct AqMacsecCfg {
    /// `enum aq_macsec_sc_sa sc_sa`.
    pub sc_sa: u32,
    /// Egress channel configuration.
    pub txsc_idx_busy: u64,
    pub aq_txsc: Vec<AqMacsecTxsc>,
    /// Ingress channel configuration.
    pub rxsc_idx_busy: u64,
    pub aq_rxsc: Vec<AqMacsecRxsc>,
    /// Statistics / counters.
    pub stats: AqMacsecCommonStats,
    /// The driver's copies of the SecYs `sw_secy` names.
    pub sw_secys: Vec<AqSwSecy>,
    /// The interface [`AqMacsecOps`] is registered on.
    pub iface: Option<&'static str>,
}

impl AqMacsecCfg {
    /// `kzalloc_obj(*cfg)`; the SC tables are built on the heap one
    /// entry at a time (kernel stacks are small).
    pub fn new() -> Self {
        Self {
            sc_sa: aq_macsec_sa_sc_4sa_8sc,
            txsc_idx_busy: 0,
            aq_txsc: (0..AQ_MACSEC_MAX_SC)
                .map(|_| AqMacsecTxsc::default())
                .collect(),
            rxsc_idx_busy: 0,
            aq_rxsc: (0..AQ_MACSEC_MAX_SC)
                .map(|_| AqMacsecRxsc::default())
                .collect(),
            stats: AqMacsecCommonStats::default(),
            sw_secys: Vec::new(),
            iface: None,
        }
    }

    fn sw_secy(&self, name: Option<&str>) -> Option<&AqSwSecy> {
        let name = name?;
        self.sw_secys.iter().find(|s| s.netdev == name)
    }

    fn sw_secy_mut(&mut self, name: &str) -> Option<&mut AqSwSecy> {
        self.sw_secys.iter_mut().find(|s| s.netdev == name)
    }

    /// `netif_running(secy->netdev)`.
    fn secy_running(&self, name: &str) -> bool {
        self.sw_secy(Some(name)).is_some_and(|s| s.running)
    }

    /// `secy->tx_sc.sa[an]` in the driver's copy.
    fn tx_sa_slot(&mut self, secy: &str, an: usize) -> Option<&mut Option<AqSwSa>> {
        self.sw_secy_mut(secy)?.tx_sa.get_mut(an)
    }

    /// `rx_sc->sa[an]` in the driver's copy.
    fn rx_sa_slot(&mut self, secy: &str, sci: Sci, an: usize) -> Option<&mut Option<AqSwSa>> {
        self.sw_secy_mut(secy)?.rx_sc_mut(sci)?.sa.get_mut(an)
    }
}

impl Default for AqMacsecCfg {
    fn default() -> Self {
        Self::new()
    }
}

/// The parts of `struct aq_nic_s` `aq_macsec.c` touches.
struct AqMacsecNic<'a> {
    cfg: &'a mut AqMacsecCfg,
    hw: &'a mut AqHw,
    /// `netif_carrier_ok(nic->ndev)`.
    carrier_ok: &'a dyn Fn() -> bool,
}

/// `set_bit` / `clear_bit` / `test_bit` on an `unsigned long`.
fn set_bit(nr: u32, w: &mut u64) {
    *w |= 1 << nr;
}
fn clear_bit(nr: u32, w: &mut u64) {
    *w &= !(1 << nr);
}
fn test_bit(nr: u32, w: u64) -> bool {
    (w >> nr) & 1 != 0
}
/// `ffz`: the first zero bit.
fn ffz(w: u64) -> u32 {
    (!w).trailing_zeros()
}
/// `hweight32` (the low 32 bits) / `hweight_long`.
fn hweight32(w: u64) -> u32 {
    (w as u32).count_ones()
}
fn hweight_long(w: u64) -> u32 {
    w.count_ones()
}

/// `WARN_ONCE(true, msg)`.
fn warn_once(flag: &AtomicBool, msg: &str) {
    if !flag.swap(true, Ordering::Relaxed) {
        narf_console::klog!("atlantic: {}", msg);
    }
}

/// `aq_ether_addr_to_mac`: copy the MAC to `(u8 *)tmp + 2`, then swab
/// the two words crosswise — `mac[0]` is bytes 2..6 big-endian,
/// `mac[1]` bytes 0..2.
fn aq_ether_addr_to_mac(mac: &mut [u32; 2], emac: &[u8; 6]) {
    let mut tmp = [0u8; 8];
    tmp[2..8].copy_from_slice(emac);
    let t0 = u32::from_le_bytes([tmp[0], tmp[1], tmp[2], tmp[3]]);
    let t1 = u32::from_le_bytes([tmp[4], tmp[5], tmp[6], tmp[7]]);
    mac[0] = t1.swap_bytes();
    mac[1] = t0.swap_bytes();
}

/// `put_unaligned_be64((__force u64)sci, rec.sci)`: Linux's `sci_t`
/// holds the SCI bytes, so the record gets them reversed; with NARF's
/// big-endian [`Sci`] integer that is its low word then its high word.
fn sci_to_rec(sci: Sci) -> [u32; 2] {
    [sci as u32, (sci >> 32) as u32]
}

/// `(char *)&rx_sc->sci`: the SCI's first six bytes (the SC's MAC).
fn sci_mac(sci: Sci) -> [u8; 6] {
    let b = sci.to_be_bytes();
    [b[0], b[1], b[2], b[3], b[4], b[5]]
}

/// There's a 1:1 mapping between SecY and TX SC:
/// `aq_get_txsc_idx_from_secy`.
fn aq_get_txsc_idx_from_secy(macsec_cfg: &AqMacsecCfg, secy: Option<&str>) -> i32 {
    let Some(secy) = secy else {
        return -1;
    };
    for i in 0..AQ_MACSEC_MAX_SC {
        if macsec_cfg.aq_txsc[i].sw_secy.as_deref() == Some(secy) {
            return i as i32;
        }
    }
    -1
}

/// `aq_get_rxsc_idx_from_rxsc` (an RX SC is its SecY plus its SCI).
fn aq_get_rxsc_idx_from_rxsc(macsec_cfg: &AqMacsecCfg, rxsc: Option<(&str, Sci)>) -> i32 {
    let Some((secy, sci)) = rxsc else {
        return -1;
    };
    for i in 0..AQ_MACSEC_MAX_SC {
        let sc = &macsec_cfg.aq_rxsc[i];
        if sc.sw_secy.as_deref() == Some(secy) && sc.sw_rxsc == Some(sci) {
            return i as i32;
        }
    }
    -1
}

/// `ctx->rx_sc` (for RX SA ops `ctx->sa.rx_sa->sc`) as `(secy, sci)`.
fn ctx_rx<'a>(ctx: &'a MacsecContext<'_>) -> Option<(&'a str, Sci)> {
    ctx.rx_sc.map(|sc| (ctx.secy.netdev.as_str(), sc.sci))
}

/// `aq_get_txsc_idx_from_sc_idx`.
fn aq_get_txsc_idx_from_sc_idx(sc_sa: u32, sc_idx: i32) -> i32 {
    match sc_sa {
        aq_macsec_sa_sc_4sa_8sc => sc_idx >> 2,
        aq_macsec_sa_sc_2sa_16sc => sc_idx >> 1,
        aq_macsec_sa_sc_1sa_32sc => sc_idx,
        _ => {
            static W: AtomicBool = AtomicBool::new(false);
            warn_once(&W, "Invalid sc_sa");
            -1
        }
    }
}

/// Rotate keys `u32[8]`: `aq_rotate_keys`. The words come out in
/// reverse order, each byte-swapped.
fn aq_rotate_keys(key: &mut [u32; 8], key_len: u16) {
    let mut tmp = *key;
    *key = [0; 8];
    let n = match key_len {
        AQ_MACSEC_KEY_LEN_128_BIT => 4,
        AQ_MACSEC_KEY_LEN_192_BIT => 6,
        AQ_MACSEC_KEY_LEN_256_BIT => 8,
        _ => {
            narf_console::klog!("atlantic: Rotate_keys: invalid key_len");
            0
        }
    };
    for i in 0..n {
        key[i] = tmp[n - 1 - i].swap_bytes();
    }
    // Linux leaves `tmp` on the stack; NARF wipes it.
    memzero_explicit_u32(&mut tmp);
}

/// `memcpy(&rec.key, key, secy->key_len)`: the key bytes into the
/// record's little-endian words (Linux's key arrays are zero past the
/// key; at most the record's 32 bytes).
fn copy_key(dst: &mut [u32; 8], key: &[u8], key_len: u16) {
    let n = usize::from(key_len).min(32);
    for i in 0..n {
        let b = key.get(i).copied().unwrap_or(0);
        dst[i / 4] |= u32::from(b) << ((i % 4) * 8);
    }
}

/// `memcpy(aq_*sc->*_sa_key[an], ctx->sa.key, secy->key_len)`.
fn save_key(slot: &mut Option<SaKey>, key: &[u8], key_len: u16) {
    let n = usize::from(key_len).min(key.len());
    *slot = SaKey::new(&key[..n]).ok();
}

/// `ctx->sa.key` (empty, i.e. zeros, when the core passed none).
fn ctx_key<'a>(ctx: &'a MacsecContext<'_>) -> &'a [u8] {
    ctx.sa.key.map_or(&[][..], |k| k.as_bytes())
}

/// A saved key slot's bytes.
fn slot_key(slot: &Option<SaKey>) -> &[u8] {
    slot.as_ref().map_or(&[][..], |k| k.as_bytes())
}

/// `STATS_2x32_TO_64`.
fn stats_2x32_to_64(f: [u32; 2]) -> u64 {
    (u64::from(f[1]) << 32) | u64::from(f[0])
}

/// `aq_get_macsec_common_stats`.
fn aq_get_macsec_common_stats(hw: &mut AqHw, stats: &mut AqMacsecCommonStats) -> MssResult {
    let mut ingress_counters = aq_mss_ingress_common_counters::default();
    let mut egress_counters = aq_mss_egress_common_counters::default();

    // MACSEC counters
    aq_mss_get_ingress_common_counters(hw, &mut ingress_counters)?;

    let i = &ingress_counters;
    let s = &mut stats.r#in;
    s.ctl_pkts = stats_2x32_to_64(i.ctl_pkts);
    s.tagged_miss_pkts = stats_2x32_to_64(i.tagged_miss_pkts);
    s.untagged_miss_pkts = stats_2x32_to_64(i.untagged_miss_pkts);
    s.notag_pkts = stats_2x32_to_64(i.notag_pkts);
    s.untagged_pkts = stats_2x32_to_64(i.untagged_pkts);
    s.bad_tag_pkts = stats_2x32_to_64(i.bad_tag_pkts);
    s.no_sci_pkts = stats_2x32_to_64(i.no_sci_pkts);
    s.unknown_sci_pkts = stats_2x32_to_64(i.unknown_sci_pkts);
    s.ctrl_prt_pass_pkts = stats_2x32_to_64(i.ctrl_prt_pass_pkts);
    s.unctrl_prt_pass_pkts = stats_2x32_to_64(i.unctrl_prt_pass_pkts);
    s.ctrl_prt_fail_pkts = stats_2x32_to_64(i.ctrl_prt_fail_pkts);
    s.unctrl_prt_fail_pkts = stats_2x32_to_64(i.unctrl_prt_fail_pkts);
    s.too_long_pkts = stats_2x32_to_64(i.too_long_pkts);
    s.igpoc_ctl_pkts = stats_2x32_to_64(i.igpoc_ctl_pkts);
    s.ecc_error_pkts = stats_2x32_to_64(i.ecc_error_pkts);
    s.unctrl_hit_drop_redir = stats_2x32_to_64(i.unctrl_hit_drop_redir);

    aq_mss_get_egress_common_counters(hw, &mut egress_counters)?;
    let e = &egress_counters;
    let s = &mut stats.out;
    s.ctl_pkts = stats_2x32_to_64(e.ctl_pkt);
    s.unknown_sa_pkts = stats_2x32_to_64(e.unknown_sa_pkts);
    s.untagged_pkts = stats_2x32_to_64(e.untagged_pkts);
    s.too_long = stats_2x32_to_64(e.too_long);
    s.ecc_error_pkts = stats_2x32_to_64(e.ecc_error_pkts);
    s.unctrl_hit_drop_redir = stats_2x32_to_64(e.unctrl_hit_drop_redir);

    Ok(())
}

/// `aq_get_rxsa_stats`.
fn aq_get_rxsa_stats(hw: &mut AqHw, sa_idx: u32, stats: &mut AqMacsecRxSaStats) -> MssResult {
    let mut c = aq_mss_ingress_sa_counters::default();
    aq_mss_get_ingress_sa_counters(hw, &mut c, sa_idx as u16)?;

    stats.untagged_hit_pkts = stats_2x32_to_64(c.untagged_hit_pkts);
    stats.ctrl_hit_drop_redir_pkts = stats_2x32_to_64(c.ctrl_hit_drop_redir_pkts);
    stats.not_using_sa = stats_2x32_to_64(c.not_using_sa);
    stats.unused_sa = stats_2x32_to_64(c.unused_sa);
    stats.not_valid_pkts = stats_2x32_to_64(c.not_valid_pkts);
    stats.invalid_pkts = stats_2x32_to_64(c.invalid_pkts);
    stats.ok_pkts = stats_2x32_to_64(c.ok_pkts);
    stats.late_pkts = stats_2x32_to_64(c.late_pkts);
    stats.delayed_pkts = stats_2x32_to_64(c.delayed_pkts);
    stats.unchecked_pkts = stats_2x32_to_64(c.unchecked_pkts);
    stats.validated_octets = stats_2x32_to_64(c.validated_octets);
    stats.decrypted_octets = stats_2x32_to_64(c.decrypted_octets);

    Ok(())
}

/// `aq_get_txsa_stats`.
fn aq_get_txsa_stats(hw: &mut AqHw, sa_idx: u32, stats: &mut AqMacsecTxSaStats) -> MssResult {
    let mut c = aq_mss_egress_sa_counters::default();
    aq_mss_get_egress_sa_counters(hw, &mut c, sa_idx as u16)?;

    stats.sa_hit_drop_redirect = stats_2x32_to_64(c.sa_hit_drop_redirect);
    stats.sa_protected2_pkts = stats_2x32_to_64(c.sa_protected2_pkts);
    stats.sa_protected_pkts = stats_2x32_to_64(c.sa_protected_pkts);
    stats.sa_encrypted_pkts = stats_2x32_to_64(c.sa_encrypted_pkts);

    Ok(())
}

/// `aq_get_txsa_next_pn`.
fn aq_get_txsa_next_pn(hw: &mut AqHw, sa_idx: u32, pn: &mut u32) -> MssResult {
    let mut sa_rec = aq_mss_egress_sa_record::default();
    let ret = aq_mss_get_egress_sa_record(hw, &mut sa_rec, sa_idx as u16);
    if ret.is_ok() {
        *pn = sa_rec.next_pn;
    }
    ret
}

/// `aq_get_rxsa_next_pn`: 0 once the PN saturated (`sat_nextpn`).
fn aq_get_rxsa_next_pn(hw: &mut AqHw, sa_idx: u32, pn: &mut u32) -> MssResult {
    let mut sa_rec = aq_mss_ingress_sa_record::default();
    let ret = aq_mss_get_ingress_sa_record(hw, &mut sa_rec, sa_idx as u16);
    if ret.is_ok() {
        *pn = if sa_rec.sat_nextpn == 0 {
            sa_rec.next_pn
        } else {
            0
        };
    }
    ret
}

/// `aq_get_txsc_stats`.
fn aq_get_txsc_stats(hw: &mut AqHw, sc_idx: u32, stats: &mut AqMacsecTxScStats) -> MssResult {
    let mut c = aq_mss_egress_sc_counters::default();
    aq_mss_get_egress_sc_counters(hw, &mut c, sc_idx as u16)?;

    stats.sc_protected_pkts = stats_2x32_to_64(c.sc_protected_pkts);
    stats.sc_encrypted_pkts = stats_2x32_to_64(c.sc_encrypted_pkts);
    stats.sc_protected_octets = stats_2x32_to_64(c.sc_protected_octets);
    stats.sc_encrypted_octets = stats_2x32_to_64(c.sc_encrypted_octets);

    Ok(())
}

// ── mdo bodies ──────────────────────────────────────────────────────

/// `aq_mdo_dev_open`.
fn aq_mdo_dev_open(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let mut ret = Ok(());

    if (nic.carrier_ok)() {
        ret = aq_apply_secy_cfg(nic, &ctx.secy.netdev);
    }

    ret
}

/// `aq_mdo_dev_stop`: clears the hardware of every SecY (not only
/// `ctx->secy`), as Linux does.
fn aq_mdo_dev_stop(nic: &mut AqMacsecNic<'_>, _ctx: &MacsecContext<'_>) -> MssResult {
    for i in 0..AQ_MACSEC_MAX_SC {
        if nic.cfg.txsc_idx_busy & (1 << i) != 0 {
            let secy = nic.cfg.aq_txsc[i].sw_secy.clone();
            let _ = aq_clear_secy(nic, secy.as_deref(), AQ_CLEAR_HW);
        }
    }

    Ok(())
}

/// `aq_set_txsc`: the egress class record (row `txsc_idx`), then the SC
/// record (row `hw_sc_idx`).
fn aq_set_txsc(nic: &mut AqMacsecNic<'_>, txsc_idx: usize) -> MssResult {
    let aq_txsc = &nic.cfg.aq_txsc[txsc_idx];
    let Some(secy) = nic.cfg.sw_secy(aq_txsc.sw_secy.as_deref()) else {
        return Err(EINVAL);
    };
    let mut tx_class_rec = aq_mss_egress_class_record::default();
    let mut sc_rec = aq_mss_egress_sc_record::default();
    let sc_idx = aq_txsc.hw_sc_idx;

    aq_ether_addr_to_mac(&mut tx_class_rec.mac_sa, &secy.mac);

    tx_class_rec.sci = sci_to_rec(secy.sci);
    tx_class_rec.sci_mask = 0;

    tx_class_rec.sa_mask = 0x3f;

    tx_class_rec.action = 0; // forward to SA/SC table
    tx_class_rec.valid = 1;

    tx_class_rec.sc_idx = sc_idx;

    tx_class_rec.sc_sa = nic.cfg.sc_sa;

    sc_rec.protect = u32::from(secy.protect_frames);
    if secy.encrypt {
        sc_rec.tci |= 1 << 1;
    }
    if secy.scb {
        sc_rec.tci |= 1 << 2;
    }
    if secy.send_sci {
        sc_rec.tci |= 1 << 3;
    }
    if secy.end_station {
        sc_rec.tci |= 1 << 4;
    }
    // The C bit is clear if and only if the Secure Data is exactly the
    // same as the User Data and the ICV is 16 octets long.
    if secy.icv_len != 16 || secy.encrypt {
        sc_rec.tci |= 1 << 0;
    }

    sc_rec.an_roll = 0;

    let key_len = secy.key_len;
    let curr_an = u32::from(secy.encoding_sa);

    aq_mss_set_egress_class_record(nic.hw, &tx_class_rec, txsc_idx as u16)?;

    sc_rec.sak_len = match key_len {
        AQ_MACSEC_KEY_LEN_128_BIT => 0,
        AQ_MACSEC_KEY_LEN_192_BIT => 1,
        AQ_MACSEC_KEY_LEN_256_BIT => 2,
        _ => {
            static W: AtomicBool = AtomicBool::new(false);
            warn_once(&W, "Invalid sc_sa");
            return Err(EINVAL);
        }
    };

    sc_rec.curr_an = curr_an;
    sc_rec.valid = 1;
    sc_rec.fresh = 1;

    aq_mss_set_egress_sc_record(nic.hw, &sc_rec, sc_idx as u16)
}

/// `aq_sc_idx_max`.
fn aq_sc_idx_max(sc_sa: u32) -> u32 {
    match sc_sa {
        aq_macsec_sa_sc_4sa_8sc => 8,
        aq_macsec_sa_sc_2sa_16sc => 16,
        aq_macsec_sa_sc_1sa_32sc => 32,
        _ => 0,
    }
}

/// `aq_to_hw_sc_idx`.
fn aq_to_hw_sc_idx(sc_idx: u32, sc_sa: u32) -> u32 {
    match sc_sa {
        aq_macsec_sa_sc_4sa_8sc => sc_idx << 2,
        aq_macsec_sa_sc_2sa_16sc => sc_idx << 1,
        aq_macsec_sa_sc_1sa_32sc => sc_idx,
        _ => {
            static W: AtomicBool = AtomicBool::new(false);
            warn_once(&W, "Invalid sc_sa");
            sc_idx
        }
    }
}

/// `sc_sa_from_num_an`.
fn sc_sa_from_num_an(num_an: usize) -> u32 {
    match num_an {
        4 => aq_macsec_sa_sc_4sa_8sc,
        2 => aq_macsec_sa_sc_2sa_16sc,
        1 => aq_macsec_sa_sc_1sa_32sc,
        _ => aq_macsec_sa_sc_not_used,
    }
}

/// `aq_mdo_add_secy`: XPN SecYs are refused; the first free TX SC slot
/// takes the SecY (its busy bit is set even when programming fails, as
/// in Linux).
fn aq_mdo_add_secy(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let secy = ctx.secy;

    if secy.xpn {
        return Err(EOPNOTSUPP);
    }

    let sc_sa = sc_sa_from_num_an(MACSEC_NUM_AN);
    if sc_sa == aq_macsec_sa_sc_not_used {
        return Err(EINVAL);
    }

    if hweight32(nic.cfg.txsc_idx_busy) >= aq_sc_idx_max(sc_sa) {
        return Err(ENOSPC);
    }

    let txsc_idx = ffz(nic.cfg.txsc_idx_busy);
    if txsc_idx as usize == AQ_MACSEC_MAX_SC {
        return Err(ENOSPC);
    }

    nic.cfg.sc_sa = sc_sa;
    nic.cfg.aq_txsc[txsc_idx as usize].hw_sc_idx = aq_to_hw_sc_idx(txsc_idx, sc_sa);
    nic.cfg.aq_txsc[txsc_idx as usize].sw_secy = Some(secy.netdev.clone());
    // NARF: the copy `sw_secy` now names.
    if nic.cfg.sw_secy(Some(&secy.netdev)).is_none() {
        nic.cfg.sw_secys.push(AqSwSecy::new(secy));
    }

    let mut ret = Ok(());
    if (nic.carrier_ok)() && nic.cfg.secy_running(&secy.netdev) {
        ret = aq_set_txsc(nic, txsc_idx as usize);
    }

    set_bit(txsc_idx, &mut nic.cfg.txsc_idx_busy);

    ret
}

/// `aq_mdo_upd_secy`.
fn aq_mdo_upd_secy(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let secy = ctx.secy;

    let txsc_idx = aq_get_txsc_idx_from_secy(nic.cfg, Some(&secy.netdev));
    if txsc_idx < 0 {
        return Err(ENOENT);
    }

    let mut ret = Ok(());
    if (nic.carrier_ok)() && nic.cfg.secy_running(&secy.netdev) {
        ret = aq_set_txsc(nic, txsc_idx as usize);
    }

    ret
}

/// `aq_clear_txsc`.
fn aq_clear_txsc(nic: &mut AqMacsecNic<'_>, txsc_idx: usize, clear_type: u32) -> MssResult {
    let mut ret = Ok(());

    for sa_num in 0..AQ_MACSEC_MAX_SA as u32 {
        if !test_bit(sa_num, nic.cfg.aq_txsc[txsc_idx].tx_sa_idx_busy) {
            continue;
        }
        ret = aq_clear_txsa(nic, txsc_idx, sa_num, clear_type);
        ret?;
    }

    if clear_type & AQ_CLEAR_HW != 0 {
        let tx_class_rec = aq_mss_egress_class_record::default();
        let mut sc_rec = aq_mss_egress_sc_record::default();

        aq_mss_set_egress_class_record(nic.hw, &tx_class_rec, txsc_idx as u16)?;

        sc_rec.fresh = 1;
        let hw_sc_idx = nic.cfg.aq_txsc[txsc_idx].hw_sc_idx;
        aq_mss_set_egress_sc_record(nic.hw, &sc_rec, hw_sc_idx as u16)?;
    }

    if clear_type & AQ_CLEAR_SW != 0 {
        clear_bit(txsc_idx as u32, &mut nic.cfg.txsc_idx_busy);
        nic.cfg.aq_txsc[txsc_idx].sw_secy = None;
    }

    ret
}

/// `aq_mdo_del_secy` (`0` without `macsec_cfg`). NARF then drops its
/// copy of the SecY once nothing names it.
fn aq_mdo_del_secy(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let ret = aq_clear_secy(nic, Some(&ctx.secy.netdev), AQ_CLEAR_ALL);

    let name = ctx.secy.netdev.as_str();
    let named = nic
        .cfg
        .aq_txsc
        .iter()
        .any(|t| t.sw_secy.as_deref() == Some(name))
        || nic
            .cfg
            .aq_rxsc
            .iter()
            .any(|r| r.sw_secy.as_deref() == Some(name));
    if !named {
        nic.cfg.sw_secys.retain(|s| s.netdev != name);
    }

    ret
}

/// `aq_update_txsa`: the SA record (`valid` = active, the low 32 PN
/// bits), then — with a key — the rotated key record, which is wiped
/// after the write.
fn aq_update_txsa(
    hw: &mut AqHw,
    sc_idx: u32,
    key_len: u16,
    tx_sa: &AqSwSa,
    key: Option<&[u8]>,
    an: u32,
) -> MssResult {
    let next_pn = tx_sa.next_pn as u32; // next_pn_halves.lower
    let sa_idx = sc_idx | an;

    let sa_rec = aq_mss_egress_sa_record {
        valid: u32::from(tx_sa.active),
        fresh: 1,
        next_pn,
        ..Default::default()
    };

    aq_mss_set_egress_sa_record(hw, &sa_rec, sa_idx as u16)?;

    let Some(key) = key else {
        return Ok(());
    };

    let mut key_rec = aq_mss_egress_sakey_record::default();
    copy_key(&mut key_rec.key, key, key_len);

    aq_rotate_keys(&mut key_rec.key, key_len);

    // memzero_explicit(&key_rec): `key_rec`'s drop.
    aq_mss_set_egress_sakey_record(hw, &key_rec, sa_idx as u16)
}

/// `aq_mdo_add_txsa`: busy bit and saved key, then (carrier and the
/// SecY's device up) the SA and key records.
fn aq_mdo_add_txsa(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let secy = ctx.secy;

    let txsc_idx = aq_get_txsc_idx_from_secy(nic.cfg, Some(&secy.netdev));
    if txsc_idx < 0 {
        return Err(EINVAL);
    }
    let txsc_idx = txsc_idx as usize;
    let an = u32::from(ctx.sa.assoc_num);

    let aq_txsc = &mut nic.cfg.aq_txsc[txsc_idx];
    set_bit(an, &mut aq_txsc.tx_sa_idx_busy);

    if let Some(slot) = aq_txsc.tx_sa_key.get_mut(an as usize) {
        save_key(slot, ctx_key(ctx), secy.key_len);
    }

    let mut ret = Ok(());
    if (nic.carrier_ok)() && nic.cfg.secy_running(&secy.netdev) {
        let tx_sa = ctx.sa.tx_sa.map(AqSwSa::from_tx).ok_or(EINVAL)?;
        let hw_sc_idx = nic.cfg.aq_txsc[txsc_idx].hw_sc_idx;
        ret = aq_update_txsa(
            nic.hw,
            hw_sc_idx,
            secy.key_len,
            &tx_sa,
            Some(ctx_key(ctx)),
            an,
        );
    }

    ret
}

/// `aq_mdo_upd_txsa`: the SA record only (no key).
fn aq_mdo_upd_txsa(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let secy = ctx.secy;

    let txsc_idx = aq_get_txsc_idx_from_secy(nic.cfg, Some(&secy.netdev));
    if txsc_idx < 0 {
        return Err(EINVAL);
    }

    let mut ret = Ok(());
    if (nic.carrier_ok)() && nic.cfg.secy_running(&secy.netdev) {
        let tx_sa = ctx.sa.tx_sa.map(AqSwSa::from_tx).ok_or(EINVAL)?;
        let hw_sc_idx = nic.cfg.aq_txsc[txsc_idx as usize].hw_sc_idx;
        ret = aq_update_txsa(
            nic.hw,
            hw_sc_idx,
            secy.key_len,
            &tx_sa,
            None,
            u32::from(ctx.sa.assoc_num),
        );
    }

    ret
}

/// `aq_clear_txsa`: with carrier, an empty (`fresh`) SA record and an
/// all-zero key record. NARF also wipes the saved key when the SA's
/// busy bit goes.
fn aq_clear_txsa(
    nic: &mut AqMacsecNic<'_>,
    txsc_idx: usize,
    sa_num: u32,
    clear_type: u32,
) -> MssResult {
    let aq_txsc = &mut nic.cfg.aq_txsc[txsc_idx];
    let sa_idx = aq_txsc.hw_sc_idx | sa_num;

    if clear_type & AQ_CLEAR_SW != 0 {
        clear_bit(sa_num, &mut aq_txsc.tx_sa_idx_busy);
        if let Some(k) = aq_txsc.tx_sa_key.get_mut(sa_num as usize) {
            *k = None;
        }
    }

    if clear_type & AQ_CLEAR_HW != 0 && (nic.carrier_ok)() {
        let sa_rec = aq_mss_egress_sa_record {
            fresh: 1,
            ..Default::default()
        };

        aq_mss_set_egress_sa_record(nic.hw, &sa_rec, sa_idx as u16)?;

        let key_rec = aq_mss_egress_sakey_record::default();
        return aq_mss_set_egress_sakey_record(nic.hw, &key_rec, sa_idx as u16);
    }

    Ok(())
}

/// `aq_mdo_del_txsa`.
fn aq_mdo_del_txsa(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let txsc_idx = aq_get_txsc_idx_from_secy(nic.cfg, Some(&ctx.secy.netdev));
    if txsc_idx < 0 {
        return Err(EINVAL);
    }

    aq_clear_txsa(
        nic,
        txsc_idx as usize,
        u32::from(ctx.sa.assoc_num),
        AQ_CLEAR_ALL,
    )
}

/// `aq_rxsc_validate_frames`.
fn aq_rxsc_validate_frames(validate: ValidationType) -> u32 {
    match validate {
        ValidationType::Disabled => 2,
        ValidationType::Check => 1,
        ValidationType::Strict => 0,
    }
}

/// `aq_set_rxsc`: two pre-class records (row `2i + 1` matches the SCI,
/// row `2i` matches by SA alone with the SCI from the table), then the
/// SC record.
fn aq_set_rxsc(nic: &mut AqMacsecNic<'_>, rxsc_idx: u32) -> MssResult {
    let aq_rxsc = &nic.cfg.aq_rxsc[rxsc_idx as usize];
    let Some(secy) = nic.cfg.sw_secy(aq_rxsc.sw_secy.as_deref()) else {
        return Err(EINVAL);
    };
    let Some(rx_sci) = aq_rxsc.sw_rxsc else {
        return Err(EINVAL);
    };
    let hw_sc_idx = aq_rxsc.hw_sc_idx;
    let (validate_frames, replay_protect, replay_window) = (
        secy.validate_frames,
        secy.replay_protect,
        secy.replay_window,
    );

    let mut pre_class_record = aq_mss_ingress_preclass_record {
        sci: sci_to_rec(rx_sci),
        sci_mask: 0xff,
        ..Default::default()
    };
    // match all MACSEC ethertype packets
    pre_class_record.eth_type = ETH_P_MACSEC;
    pre_class_record.eth_type_mask = 0x3;

    aq_ether_addr_to_mac(&mut pre_class_record.mac_sa, &sci_mac(rx_sci));
    pre_class_record.sa_mask = 0x3f;

    pre_class_record.an_mask = nic.cfg.sc_sa;
    pre_class_record.sc_idx = hw_sc_idx;
    // strip SecTAG & forward for decryption
    pre_class_record.action = 0x0;
    pre_class_record.valid = 1;

    aq_mss_set_ingress_preclass_record(nic.hw, &pre_class_record, (2 * rxsc_idx + 1) as u16)?;

    // If SCI is absent, then match by SA alone
    pre_class_record.sci_mask = 0;
    pre_class_record.sci_from_table = 1;

    aq_mss_set_ingress_preclass_record(nic.hw, &pre_class_record, (2 * rxsc_idx) as u16)?;

    let mut sc_record = aq_mss_ingress_sc_record {
        validate_frames: aq_rxsc_validate_frames(validate_frames),
        ..Default::default()
    };
    if replay_protect {
        sc_record.replay_protect = 1;
        sc_record.anti_replay_window = replay_window;
    }
    sc_record.valid = 1;
    sc_record.fresh = 1;

    aq_mss_set_ingress_sc_record(nic.hw, &sc_record, hw_sc_idx as u16)
}

/// `aq_mdo_add_rxsc`: the first free RX SC slot (`sw_secy` / `sw_rxsc`
/// are set even when programming fails; only the busy bit waits, as in
/// Linux).
fn aq_mdo_add_rxsc(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let rxsc_idx_max = aq_sc_idx_max(nic.cfg.sc_sa);
    let Some(rx_sc) = ctx.rx_sc else {
        return Err(EINVAL);
    };

    if hweight32(nic.cfg.rxsc_idx_busy) >= rxsc_idx_max {
        return Err(ENOSPC);
    }

    let rxsc_idx = ffz(nic.cfg.rxsc_idx_busy);
    if rxsc_idx >= rxsc_idx_max {
        return Err(ENOSPC);
    }

    let sc_sa = nic.cfg.sc_sa;
    let e = &mut nic.cfg.aq_rxsc[rxsc_idx as usize];
    e.hw_sc_idx = aq_to_hw_sc_idx(rxsc_idx, sc_sa);
    e.sw_secy = Some(ctx.secy.netdev.clone());
    e.sw_rxsc = Some(rx_sc.sci);

    let mut ret = Ok(());
    if (nic.carrier_ok)() && nic.cfg.secy_running(&ctx.secy.netdev) {
        ret = aq_set_rxsc(nic, rxsc_idx);
    }

    ret?;

    set_bit(rxsc_idx, &mut nic.cfg.rxsc_idx_busy);

    Ok(())
}

/// `aq_mdo_upd_rxsc`.
fn aq_mdo_upd_rxsc(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let rxsc_idx = aq_get_rxsc_idx_from_rxsc(nic.cfg, ctx_rx(ctx));
    if rxsc_idx < 0 {
        return Err(ENOENT);
    }

    let mut ret = Ok(());
    if (nic.carrier_ok)() && nic.cfg.secy_running(&ctx.secy.netdev) {
        ret = aq_set_rxsc(nic, rxsc_idx as u32);
    }

    ret
}

/// `aq_clear_rxsc`.
fn aq_clear_rxsc(nic: &mut AqMacsecNic<'_>, rxsc_idx: usize, clear_type: u32) -> MssResult {
    let mut ret = Ok(());

    for sa_num in 0..AQ_MACSEC_MAX_SA as u32 {
        if !test_bit(sa_num, nic.cfg.aq_rxsc[rxsc_idx].rx_sa_idx_busy) {
            continue;
        }
        ret = aq_clear_rxsa(nic, rxsc_idx, sa_num, clear_type);
        ret?;
    }

    if clear_type & AQ_CLEAR_HW != 0 {
        let pre_class_record = aq_mss_ingress_preclass_record::default();
        let mut sc_record = aq_mss_ingress_sc_record::default();

        aq_mss_set_ingress_preclass_record(nic.hw, &pre_class_record, (2 * rxsc_idx) as u16)?;

        aq_mss_set_ingress_preclass_record(nic.hw, &pre_class_record, (2 * rxsc_idx + 1) as u16)?;

        sc_record.fresh = 1;
        let hw_sc_idx = nic.cfg.aq_rxsc[rxsc_idx].hw_sc_idx;
        aq_mss_set_ingress_sc_record(nic.hw, &sc_record, hw_sc_idx as u16)?;
    }

    if clear_type & AQ_CLEAR_SW != 0 {
        clear_bit(rxsc_idx as u32, &mut nic.cfg.rxsc_idx_busy);
        nic.cfg.aq_rxsc[rxsc_idx].sw_secy = None;
        nic.cfg.aq_rxsc[rxsc_idx].sw_rxsc = None;
    }

    ret
}

/// `aq_mdo_del_rxsc`: the hardware too only with carrier.
fn aq_mdo_del_rxsc(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let rxsc_idx = aq_get_rxsc_idx_from_rxsc(nic.cfg, ctx_rx(ctx));
    if rxsc_idx < 0 {
        return Err(ENOENT);
    }

    let mut clear_type = AQ_CLEAR_SW;
    if (nic.carrier_ok)() {
        clear_type = AQ_CLEAR_ALL;
    }

    aq_clear_rxsc(nic, rxsc_idx as usize, clear_type)
}

/// `aq_update_rxsa`: the SA record, then — with a key — the key record
/// (`key_len` code 0/1/2; any other length is `return -1`, `-EPERM`).
fn aq_update_rxsa(
    hw: &mut AqHw,
    sc_idx: u32,
    key_len: u16,
    rx_sa: &AqSwSa,
    key: Option<&[u8]>,
    an: u32,
) -> MssResult {
    let next_pn = rx_sa.next_pn as u32; // next_pn_halves.lower
    let sa_idx = sc_idx | an;

    let sa_record = aq_mss_ingress_sa_record {
        valid: u32::from(rx_sa.active),
        fresh: 1,
        next_pn,
        ..Default::default()
    };

    aq_mss_set_ingress_sa_record(hw, &sa_record, sa_idx as u16)?;

    let Some(key) = key else {
        return Ok(());
    };

    let mut sa_key_record = aq_mss_ingress_sakey_record::default();
    copy_key(&mut sa_key_record.key, key, key_len);

    sa_key_record.key_len = match key_len {
        AQ_MACSEC_KEY_LEN_128_BIT => 0,
        AQ_MACSEC_KEY_LEN_192_BIT => 1,
        AQ_MACSEC_KEY_LEN_256_BIT => 2,
        _ => return Err(EPERM),
    };

    aq_rotate_keys(&mut sa_key_record.key, key_len);

    aq_mss_set_ingress_sakey_record(hw, &sa_key_record, sa_idx as u16)
}

/// `aq_mdo_add_rxsa`: busy bit and saved key, then (carrier and the
/// SecY's device up) the SA and key records.
fn aq_mdo_add_rxsa(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let secy = ctx.secy;

    let rxsc_idx = aq_get_rxsc_idx_from_rxsc(nic.cfg, ctx_rx(ctx));
    if rxsc_idx < 0 {
        return Err(EINVAL);
    }
    let rxsc_idx = rxsc_idx as usize;
    let an = u32::from(ctx.sa.assoc_num);

    let aq_rxsc = &mut nic.cfg.aq_rxsc[rxsc_idx];
    set_bit(an, &mut aq_rxsc.rx_sa_idx_busy);

    if let Some(slot) = aq_rxsc.rx_sa_key.get_mut(an as usize) {
        save_key(slot, ctx_key(ctx), secy.key_len);
    }

    let mut ret = Ok(());
    if (nic.carrier_ok)() && nic.cfg.secy_running(&secy.netdev) {
        let rx_sa = ctx.sa.rx_sa.map(AqSwSa::from_rx).ok_or(EINVAL)?;
        let hw_sc_idx = nic.cfg.aq_rxsc[rxsc_idx].hw_sc_idx;
        ret = aq_update_rxsa(
            nic.hw,
            hw_sc_idx,
            secy.key_len,
            &rx_sa,
            Some(ctx_key(ctx)),
            an,
        );
    }

    ret
}

/// `aq_mdo_upd_rxsa`.
fn aq_mdo_upd_rxsa(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let secy = ctx.secy;

    let rxsc_idx = aq_get_rxsc_idx_from_rxsc(nic.cfg, ctx_rx(ctx));
    if rxsc_idx < 0 {
        return Err(EINVAL);
    }

    let mut ret = Ok(());
    if (nic.carrier_ok)() && nic.cfg.secy_running(&secy.netdev) {
        let rx_sa = ctx.sa.rx_sa.map(AqSwSa::from_rx).ok_or(EINVAL)?;
        let hw_sc_idx = nic.cfg.aq_rxsc[rxsc_idx as usize].hw_sc_idx;
        ret = aq_update_rxsa(
            nic.hw,
            hw_sc_idx,
            secy.key_len,
            &rx_sa,
            None,
            u32::from(ctx.sa.assoc_num),
        );
    }

    ret
}

/// `aq_clear_rxsa`: with carrier, an empty (`fresh`) SA record and an
/// all-zero key record (NARF also wipes the saved key).
fn aq_clear_rxsa(
    nic: &mut AqMacsecNic<'_>,
    rxsc_idx: usize,
    sa_num: u32,
    clear_type: u32,
) -> MssResult {
    let aq_rxsc = &mut nic.cfg.aq_rxsc[rxsc_idx];
    let sa_idx = aq_rxsc.hw_sc_idx | sa_num;

    if clear_type & AQ_CLEAR_SW != 0 {
        clear_bit(sa_num, &mut aq_rxsc.rx_sa_idx_busy);
        if let Some(k) = aq_rxsc.rx_sa_key.get_mut(sa_num as usize) {
            *k = None;
        }
    }

    if clear_type & AQ_CLEAR_HW != 0 && (nic.carrier_ok)() {
        let sa_key_record = aq_mss_ingress_sakey_record::default();
        let sa_record = aq_mss_ingress_sa_record {
            fresh: 1,
            ..Default::default()
        };
        aq_mss_set_ingress_sa_record(nic.hw, &sa_record, sa_idx as u16)?;

        return aq_mss_set_ingress_sakey_record(nic.hw, &sa_key_record, sa_idx as u16);
    }

    Ok(())
}

/// `aq_mdo_del_rxsa`.
fn aq_mdo_del_rxsa(nic: &mut AqMacsecNic<'_>, ctx: &MacsecContext<'_>) -> MssResult {
    let rxsc_idx = aq_get_rxsc_idx_from_rxsc(nic.cfg, ctx_rx(ctx));
    if rxsc_idx < 0 {
        return Err(EINVAL);
    }

    aq_clear_rxsa(
        nic,
        rxsc_idx as usize,
        u32::from(ctx.sa.assoc_num),
        AQ_CLEAR_ALL,
    )
}

/// `aq_mdo_get_dev_stats` (a counter read failure is ignored, as in
/// Linux).
fn aq_mdo_get_dev_stats(
    nic: &mut AqMacsecNic<'_>,
    _ctx: &MacsecContext<'_>,
    out: &mut DevStats,
) -> MssResult {
    let _ = aq_get_macsec_common_stats(nic.hw, &mut nic.cfg.stats);
    let stats = &nic.cfg.stats;

    out.out_pkts_untagged = stats.out.untagged_pkts;
    out.in_pkts_untagged = stats.r#in.untagged_pkts;
    out.out_pkts_too_long = stats.out.too_long;
    out.in_pkts_no_tag = stats.r#in.notag_pkts;
    out.in_pkts_bad_tag = stats.r#in.bad_tag_pkts;
    out.in_pkts_unknown_sci = stats.r#in.unknown_sci_pkts;
    out.in_pkts_no_sci = stats.r#in.no_sci_pkts;
    out.in_pkts_overrun = 0;

    Ok(())
}

/// `aq_mdo_get_tx_sc_stats` (a counter read failure is ignored).
fn aq_mdo_get_tx_sc_stats(
    nic: &mut AqMacsecNic<'_>,
    ctx: &MacsecContext<'_>,
    out: &mut TxScStats,
) -> MssResult {
    let txsc_idx = aq_get_txsc_idx_from_secy(nic.cfg, Some(&ctx.secy.netdev));
    if txsc_idx < 0 {
        return Err(ENOENT);
    }

    let aq_txsc = &mut nic.cfg.aq_txsc[txsc_idx as usize];
    let _ = aq_get_txsc_stats(nic.hw, aq_txsc.hw_sc_idx, &mut aq_txsc.stats);
    let stats = &aq_txsc.stats;

    out.out_pkts_protected = stats.sc_protected_pkts;
    out.out_pkts_encrypted = stats.sc_encrypted_pkts;
    out.out_octets_protected = stats.sc_protected_octets;
    out.out_octets_encrypted = stats.sc_encrypted_octets;

    Ok(())
}

/// `aq_mdo_get_tx_sa_stats`: the SA counters (truncated to the `__u32`
/// fields), then — when it reads — the hardware next PN into the SA
/// (`tx_sa->next_pn = next_pn`: the driver's copy and the live SecY);
/// a next-PN read failure is returned with the counters filled.
fn aq_mdo_get_tx_sa_stats(
    nic: &mut AqMacsecNic<'_>,
    ctx: &MacsecContext<'_>,
    out: &mut TxSaStats,
) -> MssResult {
    let txsc_idx = aq_get_txsc_idx_from_secy(nic.cfg, Some(&ctx.secy.netdev));
    if txsc_idx < 0 {
        return Err(EINVAL);
    }
    let an = usize::from(ctx.sa.assoc_num);
    if an >= MACSEC_NUM_AN {
        return Err(EINVAL);
    }

    let aq_txsc = &mut nic.cfg.aq_txsc[txsc_idx as usize];
    let sa_idx = aq_txsc.hw_sc_idx | an as u32;
    let stats = &mut aq_txsc.tx_sa_stats[an];
    aq_get_txsa_stats(nic.hw, sa_idx, stats)?;

    out.out_pkts_protected = stats.sa_protected_pkts as u32;
    out.out_pkts_encrypted = stats.sa_encrypted_pkts as u32;

    let secy = aq_txsc.sw_secy.clone();
    let mut next_pn = 0u32;
    let ret = aq_get_txsa_next_pn(nic.hw, sa_idx, &mut next_pn);
    if let (Ok(()), Some(name)) = (ret, secy) {
        if let Some(Some(sa)) = nic.cfg.tx_sa_slot(&name, an) {
            sa.next_pn = u64::from(next_pn);
        }
        narf_net::macsec::macsec_tx_sa_set_next_pn(ctx.iface, &name, an as u8, u64::from(next_pn));
    }

    ret
}

/// `aq_mdo_get_rx_sc_stats`: sums over the SC's busy SAs; a read
/// failure stops the sum and is returned with what was summed so far.
fn aq_mdo_get_rx_sc_stats(
    nic: &mut AqMacsecNic<'_>,
    ctx: &MacsecContext<'_>,
    out: &mut RxScStats,
) -> MssResult {
    let rxsc_idx = aq_get_rxsc_idx_from_rxsc(nic.cfg, ctx_rx(ctx));
    if rxsc_idx < 0 {
        return Err(ENOENT);
    }

    let mut ret = Ok(());
    let aq_rxsc = &mut nic.cfg.aq_rxsc[rxsc_idx as usize];
    for i in 0..MACSEC_NUM_AN {
        if !test_bit(i as u32, aq_rxsc.rx_sa_idx_busy) {
            continue;
        }

        let stats = &mut aq_rxsc.rx_sa_stats[i];
        let sa_idx = aq_rxsc.hw_sc_idx | i as u32;
        ret = aq_get_rxsa_stats(nic.hw, sa_idx, stats);
        if ret.is_err() {
            break;
        }

        out.in_octets_validated += stats.validated_octets;
        out.in_octets_decrypted += stats.decrypted_octets;
        out.in_pkts_unchecked += stats.unchecked_pkts;
        out.in_pkts_delayed += stats.delayed_pkts;
        out.in_pkts_ok += stats.ok_pkts;
        out.in_pkts_invalid += stats.invalid_pkts;
        out.in_pkts_late += stats.late_pkts;
        out.in_pkts_not_valid += stats.not_valid_pkts;
        out.in_pkts_not_using_sa += stats.not_using_sa;
        out.in_pkts_unused_sa += stats.unused_sa;
    }

    ret
}

/// `aq_mdo_get_rx_sa_stats`: as [`aq_mdo_get_tx_sa_stats`] for an RX SA
/// (`rx_sa->next_pn = next_pn`).
fn aq_mdo_get_rx_sa_stats(
    nic: &mut AqMacsecNic<'_>,
    ctx: &MacsecContext<'_>,
    out: &mut RxSaStats,
) -> MssResult {
    let rxsc_idx = aq_get_rxsc_idx_from_rxsc(nic.cfg, ctx_rx(ctx));
    if rxsc_idx < 0 {
        return Err(EINVAL);
    }
    let an = usize::from(ctx.sa.assoc_num);
    if an >= MACSEC_NUM_AN {
        return Err(EINVAL);
    }

    let aq_rxsc = &mut nic.cfg.aq_rxsc[rxsc_idx as usize];
    let stats = &mut aq_rxsc.rx_sa_stats[an];
    let sa_idx = aq_rxsc.hw_sc_idx | an as u32;
    aq_get_rxsa_stats(nic.hw, sa_idx, stats)?;

    out.in_pkts_ok = stats.ok_pkts as u32;
    out.in_pkts_invalid = stats.invalid_pkts as u32;
    out.in_pkts_not_valid = stats.not_valid_pkts as u32;
    out.in_pkts_not_using_sa = stats.not_using_sa as u32;
    out.in_pkts_unused_sa = stats.unused_sa as u32;

    let (secy, sci) = (aq_rxsc.sw_secy.clone(), aq_rxsc.sw_rxsc);
    let mut next_pn = 0u32;
    let ret = aq_get_rxsa_next_pn(nic.hw, sa_idx, &mut next_pn);
    if let (Ok(()), Some(n), Some(sci)) = (ret, secy, sci) {
        if let Some(Some(sa)) = nic.cfg.rx_sa_slot(&n, sci, an) {
            sa.next_pn = u64::from(next_pn);
        }
        narf_net::macsec::macsec_rx_sa_set_next_pn(
            ctx.iface,
            &n,
            sci,
            an as u8,
            u64::from(next_pn),
        );
    }

    ret
}

/// `apply_txsc_cfg`: nothing while the SecY's device is down; else the
/// TX SC and every present SA with its saved key.
fn apply_txsc_cfg(nic: &mut AqMacsecNic<'_>, txsc_idx: usize) -> MssResult {
    let aq_txsc = &nic.cfg.aq_txsc[txsc_idx];
    let Some(secy) = nic.cfg.sw_secy(aq_txsc.sw_secy.as_deref()) else {
        return Ok(());
    };

    if !secy.running {
        return Ok(());
    }
    let (key_len, tx_sa) = (secy.key_len, secy.tx_sa);

    aq_set_txsc(nic, txsc_idx)?;

    for (i, tx_sa) in tx_sa.iter().enumerate() {
        if let Some(tx_sa) = tx_sa {
            let aq_txsc = &nic.cfg.aq_txsc[txsc_idx];
            aq_update_txsa(
                nic.hw,
                aq_txsc.hw_sc_idx,
                key_len,
                tx_sa,
                Some(slot_key(&aq_txsc.tx_sa_key[i])),
                i as u32,
            )?;
        }
    }

    Ok(())
}

/// `apply_rxsc_cfg`.
fn apply_rxsc_cfg(nic: &mut AqMacsecNic<'_>, rxsc_idx: usize) -> MssResult {
    let aq_rxsc = &nic.cfg.aq_rxsc[rxsc_idx];
    let Some(secy) = nic.cfg.sw_secy(aq_rxsc.sw_secy.as_deref()) else {
        return Ok(());
    };

    if !secy.running {
        return Ok(());
    }
    let key_len = secy.key_len;
    let rx_sa = aq_rxsc
        .sw_rxsc
        .and_then(|sci| secy.rx_sc(sci))
        .map_or([None; MACSEC_NUM_AN], |sc| sc.sa);

    aq_set_rxsc(nic, rxsc_idx as u32)?;

    for (i, rx_sa) in rx_sa.iter().enumerate() {
        if let Some(rx_sa) = rx_sa {
            let aq_rxsc = &nic.cfg.aq_rxsc[rxsc_idx];
            aq_update_rxsa(
                nic.hw,
                aq_rxsc.hw_sc_idx,
                key_len,
                rx_sa,
                Some(slot_key(&aq_rxsc.rx_sa_key[i])),
                i as u32,
            )?;
        }
    }

    Ok(())
}

/// The RX SCs of SecY `secy` as `(sci, active)`, in Linux list order.
fn secy_rx_scs(cfg: &AqMacsecCfg, secy: &str) -> Vec<(Sci, bool)> {
    cfg.sw_secy(Some(secy))
        .map(|s| s.rx_sc.iter().map(|sc| (sc.sci, sc.active)).collect())
        .unwrap_or_default()
}

/// `aq_clear_secy`.
fn aq_clear_secy(nic: &mut AqMacsecNic<'_>, secy: Option<&str>, clear_type: u32) -> MssResult {
    let mut ret = Ok(());

    let txsc_idx = aq_get_txsc_idx_from_secy(nic.cfg, secy);
    if txsc_idx >= 0 {
        aq_clear_txsc(nic, txsc_idx as usize, clear_type)?;
    }

    let Some(secy) = secy else {
        return ret;
    };
    for (sci, _) in secy_rx_scs(nic.cfg, secy) {
        let rxsc_idx = aq_get_rxsc_idx_from_rxsc(nic.cfg, Some((secy, sci)));
        if rxsc_idx < 0 {
            continue;
        }

        ret = aq_clear_rxsc(nic, rxsc_idx as usize, clear_type);
        ret?;
    }

    ret
}

/// `aq_apply_secy_cfg`: the TX SC (its result ignored, as in Linux),
/// then the RX SCs up to the first inactive one.
fn aq_apply_secy_cfg(nic: &mut AqMacsecNic<'_>, secy: &str) -> MssResult {
    let mut ret = Ok(());

    let txsc_idx = aq_get_txsc_idx_from_secy(nic.cfg, Some(secy));
    if txsc_idx >= 0 {
        let _ = apply_txsc_cfg(nic, txsc_idx as usize);
    }

    for (sci, active) in secy_rx_scs(nic.cfg, secy) {
        if !active {
            break;
        }
        let rxsc_idx = aq_get_rxsc_idx_from_rxsc(nic.cfg, Some((secy, sci)));
        if rxsc_idx < 0 {
            continue;
        }

        ret = apply_rxsc_cfg(nic, rxsc_idx as usize);
        ret?;
    }

    ret
}

/// `aq_apply_macsec_cfg`: every busy TX SC, then every busy RX SC.
fn aq_apply_macsec_cfg(nic: &mut AqMacsecNic<'_>) -> MssResult {
    for i in 0..AQ_MACSEC_MAX_SC {
        if nic.cfg.txsc_idx_busy & (1 << i) != 0 {
            apply_txsc_cfg(nic, i)?;
        }
    }

    for i in 0..AQ_MACSEC_MAX_SC {
        if nic.cfg.rxsc_idx_busy & (1 << i) != 0 {
            apply_rxsc_cfg(nic, i)?;
        }
    }

    Ok(())
}

/// `aq_sa_from_sa_idx`.
fn aq_sa_from_sa_idx(sc_sa: u32, sa_idx: i32) -> i32 {
    match sc_sa {
        aq_macsec_sa_sc_4sa_8sc => sa_idx & 3,
        aq_macsec_sa_sc_2sa_16sc => sa_idx & 1,
        aq_macsec_sa_sc_1sa_32sc => 0,
        _ => {
            static W: AtomicBool = AtomicBool::new(false);
            warn_once(&W, "Invalid sc_sa");
            -EINVAL
        }
    }
}

/// `aq_sc_idx_from_sa_idx`.
fn aq_sc_idx_from_sa_idx(sc_sa: u32, sa_idx: i32) -> i32 {
    match sc_sa {
        aq_macsec_sa_sc_4sa_8sc => sa_idx & !3,
        aq_macsec_sa_sc_2sa_16sc => sa_idx & !1,
        aq_macsec_sa_sc_1sa_32sc => sa_idx,
        _ => {
            static W: AtomicBool = AtomicBool::new(false);
            warn_once(&W, "Invalid sc_sa");
            -EINVAL
        }
    }
}

/// `aq_check_txsa_expiration`: for each expired egress SA of a busy,
/// running TX SC, `macsec_pn_wrapped` (the SA goes inactive in the
/// driver's copy and, through `narf_net::macsec::macsec_pn_wrapped`, in
/// the live SecY, which also stops being operational while it protects
/// frames), then write the expired bits back to clear them.
fn aq_check_txsa_expiration(nic: &mut AqMacsecNic<'_>) {
    let mut egress_sa_expired = 0u32;
    let mut egress_sa_threshold_expired = 0u32;
    let sc_sa = nic.cfg.sc_sa;

    if aq_mss_get_egress_sa_expired(nic.hw, &mut egress_sa_expired).is_err() {
        return;
    }

    let ret = aq_mss_get_egress_sa_threshold_expired(nic.hw, &mut egress_sa_threshold_expired);

    for i in 0..AQ_MACSEC_MAX_SA as i32 {
        if egress_sa_expired & (1 << i) == 0 {
            continue;
        }
        // `unsigned char an`.
        let an = aq_sa_from_sa_idx(sc_sa, i) as u8;
        let sc_idx = aq_sc_idx_from_sa_idx(sc_sa, i);
        let txsc_idx = aq_get_txsc_idx_from_sc_idx(sc_sa, sc_idx);
        if txsc_idx < 0 {
            continue;
        }

        if nic.cfg.txsc_idx_busy & (1 << txsc_idx) == 0 {
            narf_console::klog!("atlantic: PN threshold expired on invalid TX SC");
            continue;
        }

        let aq_txsc = &nic.cfg.aq_txsc[txsc_idx as usize];
        let secy = aq_txsc.sw_secy.clone().unwrap_or_default();
        if !nic.cfg.secy_running(&secy) {
            narf_console::klog!("atlantic: PN threshold expired on down TX SC");
            continue;
        }

        if an >= 64 || aq_txsc.tx_sa_idx_busy & (1 << an) == 0 {
            narf_console::klog!("atlantic: PN threshold expired on invalid TX SA");
            continue;
        }

        // macsec_pn_wrapped(secy, tx_sa): the SA stops being active.
        if let Some(Some(tx_sa)) = nic.cfg.tx_sa_slot(&secy, usize::from(an)) {
            tx_sa.active = false;
        }
        if let Some(iface) = nic.cfg.iface {
            narf_net::macsec::macsec_pn_wrapped(iface, &secy, an);
        }
    }

    let _ = aq_mss_set_egress_sa_expired(nic.hw, egress_sa_expired);
    if ret.is_ok() {
        let _ = aq_mss_set_egress_sa_threshold_expired(nic.hw, egress_sa_threshold_expired);
    }
}

// ── aq_locked_mdo_* / aq_macsec_ops ─────────────────────────────────

/// `aq_macsec_ops`: the `narf_net::macsec` offload of one Atlantic NIC
/// (Linux reaches the NIC through `macsec_netdev_priv(ctx->netdev)`).
#[derive(Debug)]
pub struct AqMacsecOps {
    nic: Weak<AqNic>,
}

impl AqMacsecOps {
    /// The ops of `nic` (`aq_macsec_ops`).
    pub fn new(nic: &Arc<AqNic>) -> Self {
        Self {
            nic: Arc::downgrade(nic),
        }
    }

    /// `AQ_LOCKED_MDO_DEF(mdo)`: `f` (the `aq_mdo_*` body plus the
    /// driver's SecY bookkeeping) under `macsec_mutex` — the NIC lock,
    /// see the module header. `-ENODEV` once the NIC or its
    /// `macsec_cfg` is gone (Linux cannot reach that state).
    fn aq_locked_mdo<T>(
        &self,
        ctx: &MacsecContext<'_>,
        f: impl FnOnce(&mut AqMacsecNic<'_>) -> MssResult<T>,
    ) -> narf_net::macsec::Result<T> {
        let nic = self.nic.upgrade().ok_or(ENODEV)?;
        let carrier = || crate::netdev::netif_carrier_ok(&nic);
        let mut g = nic.lock();
        let inner: &mut AqNicInner = &mut g;
        let cfg = inner.macsec_cfg.as_deref_mut().ok_or(ENODEV)?;
        // The SecY configuration Linux reads live through `sw_secy`.
        if let Some(s) = cfg.sw_secy_mut(&ctx.secy.netdev) {
            s.sync_cfg(ctx.secy);
        }
        let mut m = AqMacsecNic {
            cfg,
            hw: &mut inner.hw,
            carrier_ok: &carrier,
        };
        f(&mut m)
    }
}

impl MacsecOffload for AqMacsecOps {
    /// `aq_locked_mdo_dev_open`. The SecY's device is running during the
    /// op (`__dev_open` sets `__LINK_STATE_START` before `ndo_open`) and
    /// after it unless it fails.
    fn dev_open(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| {
            let name = ctx.secy.netdev.as_str();
            if let Some(s) = m.cfg.sw_secy_mut(name) {
                s.running = true;
            }
            let r = aq_mdo_dev_open(m, ctx);
            if r.is_err() {
                if let Some(s) = m.cfg.sw_secy_mut(name) {
                    s.running = false;
                }
            }
            r
        })
    }

    /// `aq_locked_mdo_dev_stop` (the device stopped running before
    /// `ndo_stop`).
    fn dev_stop(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| {
            if let Some(s) = m.cfg.sw_secy_mut(&ctx.secy.netdev) {
                s.running = false;
            }
            aq_mdo_dev_stop(m, ctx)
        })
    }

    /// `aq_locked_mdo_add_secy`.
    fn add_secy(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| aq_mdo_add_secy(m, ctx))
    }

    /// `aq_locked_mdo_upd_secy`.
    fn upd_secy(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| aq_mdo_upd_secy(m, ctx))
    }

    /// `aq_locked_mdo_del_secy` (`0` without `macsec_cfg`, as Linux).
    fn del_secy(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        match self.aq_locked_mdo(ctx, |m| aq_mdo_del_secy(m, ctx)) {
            Err(ENODEV) => Ok(()),
            r => r,
        }
    }

    /// `aq_locked_mdo_add_rxsc`. The core links the SC into the SecY (at
    /// the head of Linux's list) before the op and unlinks it if the op
    /// fails.
    fn add_rxsc(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| {
            let Some(rx_sc) = ctx.rx_sc else {
                return aq_mdo_add_rxsc(m, ctx);
            };
            let name = ctx.secy.netdev.as_str();
            let mut linked = false;
            match m.cfg.sw_secy_mut(name) {
                Some(s) if s.rx_sc(rx_sc.sci).is_none() => {
                    s.rx_sc.insert(
                        0,
                        AqSwRxsc {
                            sci: rx_sc.sci,
                            active: rx_sc.active,
                            sa: [None; MACSEC_NUM_AN],
                        },
                    );
                    linked = true;
                }
                Some(_) => {}
                None => m.cfg.sw_secys.push(AqSwSecy::new(ctx.secy)),
            }
            let r = aq_mdo_add_rxsc(m, ctx);
            if r.is_err() && linked {
                if let Some(s) = m.cfg.sw_secy_mut(name) {
                    s.rx_sc.retain(|sc| sc.sci != rx_sc.sci);
                }
            }
            r
        })
    }

    /// `aq_locked_mdo_upd_rxsc` (`active` changes before the op and is
    /// restored if it fails).
    fn upd_rxsc(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| {
            let rx = ctx_rx(ctx);
            let new = ctx.rx_sc.map(|sc| sc.active);
            let mut was = None;
            if let (Some((n, sci)), Some(a)) = (rx, new) {
                if let Some(sc) = m.cfg.sw_secy_mut(n).and_then(|s| s.rx_sc_mut(sci)) {
                    was = Some(core::mem::replace(&mut sc.active, a));
                }
            }
            let r = aq_mdo_upd_rxsc(m, ctx);
            if let (true, Some((n, sci)), Some(w)) = (r.is_err(), rx, was) {
                if let Some(sc) = m.cfg.sw_secy_mut(n).and_then(|s| s.rx_sc_mut(sci)) {
                    sc.active = w;
                }
            }
            r
        })
    }

    /// `aq_locked_mdo_del_rxsc` (the core unlinks the SC after the op).
    fn del_rxsc(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| {
            let r = aq_mdo_del_rxsc(m, ctx);
            if let (true, Some((n, sci))) = (r.is_ok(), ctx_rx(ctx)) {
                if let Some(s) = m.cfg.sw_secy_mut(n) {
                    s.rx_sc.retain(|sc| sc.sci != sci);
                }
            }
            r
        })
    }

    /// `aq_locked_mdo_add_rxsa` (the SA joins the channel after the op).
    fn add_rxsa(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| {
            let r = aq_mdo_add_rxsa(m, ctx);
            if let (true, Some((n, sci))) = (r.is_ok(), ctx_rx(ctx)) {
                let an = usize::from(ctx.sa.assoc_num);
                if let Some(slot) = m.cfg.rx_sa_slot(n, sci, an) {
                    *slot = ctx.sa.rx_sa.map(AqSwSa::from_rx);
                }
            }
            r
        })
    }

    /// `aq_locked_mdo_upd_rxsa` (the SA changes before the op and is
    /// restored if it fails).
    fn upd_rxsa(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| {
            let an = usize::from(ctx.sa.assoc_num);
            let mut old = None;
            if let Some((n, sci)) = ctx_rx(ctx) {
                if let Some(slot) = m.cfg.rx_sa_slot(n, sci, an) {
                    old = Some(*slot);
                    if slot.is_some() {
                        *slot = ctx.sa.rx_sa.map(AqSwSa::from_rx);
                    }
                }
            }
            let r = aq_mdo_upd_rxsa(m, ctx);
            if let (true, Some((n, sci)), Some(o)) = (r.is_err(), ctx_rx(ctx), old) {
                if let Some(slot) = m.cfg.rx_sa_slot(n, sci, an) {
                    *slot = o;
                }
            }
            r
        })
    }

    /// `aq_locked_mdo_del_rxsa` (the core drops the SA after the op).
    fn del_rxsa(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| {
            let r = aq_mdo_del_rxsa(m, ctx);
            if let (true, Some((n, sci))) = (r.is_ok(), ctx_rx(ctx)) {
                if let Some(slot) = m.cfg.rx_sa_slot(n, sci, usize::from(ctx.sa.assoc_num)) {
                    *slot = None;
                }
            }
            r
        })
    }

    /// `aq_locked_mdo_add_txsa` (the SA joins the TX SC after the op).
    fn add_txsa(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| {
            let r = aq_mdo_add_txsa(m, ctx);
            if r.is_ok() {
                let an = usize::from(ctx.sa.assoc_num);
                if let Some(slot) = m.cfg.tx_sa_slot(&ctx.secy.netdev, an) {
                    *slot = ctx.sa.tx_sa.map(AqSwSa::from_tx);
                }
            }
            r
        })
    }

    /// `aq_locked_mdo_upd_txsa` (the SA changes before the op and is
    /// restored if it fails).
    fn upd_txsa(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| {
            let (n, an) = (ctx.secy.netdev.as_str(), usize::from(ctx.sa.assoc_num));
            let mut old = None;
            if let Some(slot) = m.cfg.tx_sa_slot(n, an) {
                old = Some(*slot);
                if slot.is_some() {
                    *slot = ctx.sa.tx_sa.map(AqSwSa::from_tx);
                }
            }
            let r = aq_mdo_upd_txsa(m, ctx);
            if let (true, Some(o)) = (r.is_err(), old) {
                if let Some(slot) = m.cfg.tx_sa_slot(n, an) {
                    *slot = o;
                }
            }
            r
        })
    }

    /// `aq_locked_mdo_del_txsa` (the core drops the SA after the op).
    fn del_txsa(&self, ctx: &MacsecContext<'_>) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| {
            let r = aq_mdo_del_txsa(m, ctx);
            if r.is_ok() {
                let an = usize::from(ctx.sa.assoc_num);
                if let Some(slot) = m.cfg.tx_sa_slot(&ctx.secy.netdev, an) {
                    *slot = None;
                }
            }
            r
        })
    }

    /// `aq_locked_mdo_get_dev_stats`.
    fn get_dev_stats(
        &self,
        ctx: &MacsecContext<'_>,
        out: &mut DevStats,
    ) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| aq_mdo_get_dev_stats(m, ctx, out))
    }

    /// `aq_locked_mdo_get_tx_sc_stats`.
    fn get_tx_sc_stats(
        &self,
        ctx: &MacsecContext<'_>,
        out: &mut TxScStats,
    ) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| aq_mdo_get_tx_sc_stats(m, ctx, out))
    }

    /// `aq_locked_mdo_get_tx_sa_stats`.
    fn get_tx_sa_stats(
        &self,
        ctx: &MacsecContext<'_>,
        out: &mut TxSaStats,
    ) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| aq_mdo_get_tx_sa_stats(m, ctx, out))
    }

    /// `aq_locked_mdo_get_rx_sc_stats`.
    fn get_rx_sc_stats(
        &self,
        ctx: &MacsecContext<'_>,
        out: &mut RxScStats,
    ) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| aq_mdo_get_rx_sc_stats(m, ctx, out))
    }

    /// `aq_locked_mdo_get_rx_sa_stats`.
    fn get_rx_sa_stats(
        &self,
        ctx: &MacsecContext<'_>,
        out: &mut RxSaStats,
    ) -> narf_net::macsec::Result<()> {
        self.aq_locked_mdo(ctx, |m| aq_mdo_get_rx_sa_stats(m, ctx, out))
    }
}

// ── aq_nic.c / aq_pci_func.c / aq_ethtool.c entry points ────────────

/// `aq_macsec_init`: with `CAPS_LO_MACSEC` in the firmware link
/// capabilities, allocate `macsec_cfg` and set `NETIF_F_HW_MACSEC`.
/// `ndev->macsec_ops` is [`aq_macsec_register_ops`], after
/// `register_netdev` (NARF's offload registry is keyed by interface).
pub fn aq_macsec_init(nic: &mut AqNicInner) -> AqResult {
    let Ok(fw) = nic.hw.fw() else {
        return Ok(());
    };
    if !fw.supports(FwOp::GetLinkCapabilities) {
        return Ok(());
    }

    let caps_lo = fw.get_link_capabilities(&mut nic.hw);

    if caps_lo & (1 << CAPS_LO_MACSEC) == 0 {
        return Ok(());
    }

    nic.macsec_cfg = Some(alloc::boxed::Box::new(AqMacsecCfg::new()));

    // nic->ndev->features |= NETIF_F_HW_MACSEC: `aq_ethtool` publishes
    // the feature whenever `macsec_cfg` exists.
    // mutex_init(&nic->macsec_mutex): the NIC lock.

    Ok(())
}

/// `nic->ndev->macsec_ops = &aq_macsec_ops`: offer [`AqMacsecOps`] on
/// the registered interface when `aq_macsec_init` enabled MACsec.
pub fn aq_macsec_register_ops(nic: &Arc<AqNic>) {
    let name = nic.ndev.ifname.get();
    if name.is_empty() || nic.lock().macsec_cfg.is_none() {
        return;
    }
    if narf_net::macsec::set_macsec_offload(name, Arc::new(AqMacsecOps::new(nic))) {
        if let Some(cfg) = nic.lock().macsec_cfg.as_deref_mut() {
            cfg.iface = Some(name);
        }
    }
}

/// `aq_macsec_free`: drop `macsec_cfg` (its saved keys are wiped) and
/// withdraw the offload.
pub fn aq_macsec_free(nic: &mut AqNicInner) {
    if let Some(name) = nic.macsec_cfg.as_ref().and_then(|c| c.iface) {
        narf_net::macsec::clear_macsec_offload(name);
    }
    nic.macsec_cfg = None;
}

/// `netif_carrier_ok` for the entry points `aq_nic.c` calls under the
/// NIC lock: the carrier `aq_nic_update_link_status` just decided (see
/// the module header).
fn link_carrier(nic: &AqNicInner) -> bool {
    nic.link_status.mbps != 0
}

/// An `aq_macsec.c` errno as the crate's [`NicError`].
fn errno_to_nic(e: i32) -> NicError {
    match e {
        EINVAL => NicError::Invalid,
        ENOSPC => NicError::NoSpace,
        EOPNOTSUPP => NicError::NotSupported,
        ENOENT => NicError::NoEntry,
        EPERM => NicError::Perm,
        ETIME => NicError::Time,
        crate::hw::EIO => NicError::Io,
        crate::hw::ETIMEDOUT => NicError::FwTimeout,
        crate::hw::ENXIO => NicError::Unplugged,
        _ => NicError::Other("macsec"),
    }
}

/// `aq_macsec_enable` (carrier up, NIC lock held): the firmware MACsec
/// config request (when the firmware has `send_macsec_req`), the EAPOL
/// (`ETH_P_PAE`) bypass filters in the last egress CTLF / ingress
/// pre-CTLF rows, then every configured SC and SA.
pub fn aq_macsec_enable(nic: &mut AqNicInner) -> AqResult {
    let ctl_ether_types: [u32; 1] = [ETH_P_PAE];
    let mut num_ctl_ether_types: u16 = 0;

    if nic.macsec_cfg.is_none() {
        return Ok(());
    }

    let fw = nic.hw.fw()?;
    if fw.supports(FwOp::SendMacsecReq) {
        let cfg = macsec_cfg_request {
            enabled: 1,
            egress_threshold: 0xffffffff,
            ingress_threshold: 0xffffffff,
            interrupts_enabled: 1,
        };
        let msg = macsec_msg_fw_request {
            msg_id: 0,
            msg_type: macsec_cfg_msg,
            cfg,
        };
        let mut req = [0u8; macsec_msg_fw_request::SIZE];
        for (i, w) in msg.words().iter().enumerate() {
            req[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        let mut resp = [0u8; macsec_msg_fw_response::SIZE];

        fw.send_macsec_req(&mut nic.hw, &req, &mut resp)?;
    }

    // Init Ethertype bypass filters
    for &eth_type in ctl_ether_types.iter() {
        if eth_type == 0 {
            continue;
        }

        let tx_ctlf_rec = aq_mss_egress_ctlf_record {
            eth_type,
            match_type: 4,   // Match eth_type only
            match_mask: 0xf, // match for eth_type
            action: 0,       // Bypass MACSEC modules
            ..Default::default()
        };
        let tbl_idx = NUMROWS_EGRESSCTLFRECORD - num_ctl_ether_types - 1;
        let _ = aq_mss_set_egress_ctlf_record(&mut nic.hw, &tx_ctlf_rec, tbl_idx);

        let rx_prectlf_rec = aq_mss_ingress_prectlf_record {
            eth_type,
            match_type: 4,   // Match eth_type only
            match_mask: 0xf, // match for eth_type
            action: 0,       // Bypass MACSEC modules
            ..Default::default()
        };
        let tbl_idx = NUMROWS_INGRESSPRECTLFRECORD - num_ctl_ether_types - 1;
        let _ = aq_mss_set_ingress_prectlf_record(&mut nic.hw, &rx_prectlf_rec, tbl_idx);

        num_ctl_ether_types += 1;
    }

    let carrier = link_carrier(nic);
    let carrier_ok = move || carrier;
    let inner: &mut AqNicInner = nic;
    let Some(cfg) = inner.macsec_cfg.as_deref_mut() else {
        return Ok(());
    };
    let mut m = AqMacsecNic {
        cfg,
        hw: &mut inner.hw,
        carrier_ok: &carrier_ok,
    };
    aq_apply_macsec_cfg(&mut m).map_err(errno_to_nic)
}

/// `aq_macsec_work` (service task, NIC lock held): SA expiry while the
/// carrier is up.
pub fn aq_macsec_work(nic: &mut AqNicInner) {
    if nic.macsec_cfg.is_none() {
        return;
    }

    if !link_carrier(nic) {
        return;
    }

    let carrier_ok = || true;
    let inner: &mut AqNicInner = nic;
    let Some(cfg) = inner.macsec_cfg.as_deref_mut() else {
        return;
    };
    let mut m = AqMacsecNic {
        cfg,
        hw: &mut inner.hw,
        carrier_ok: &carrier_ok,
    };
    aq_check_txsa_expiration(&mut m);
}

/// `aq_macsec_rx_sa_cnt`.
pub fn aq_macsec_rx_sa_cnt(nic: &AqNicInner) -> u32 {
    let Some(cfg) = nic.macsec_cfg.as_deref() else {
        return 0;
    };
    let mut cnt = 0;

    for i in 0..AQ_MACSEC_MAX_SC as u32 {
        if !test_bit(i, cfg.rxsc_idx_busy) {
            continue;
        }
        cnt += hweight_long(cfg.aq_rxsc[i as usize].rx_sa_idx_busy);
    }

    cnt
}

/// `aq_macsec_tx_sc_cnt`.
pub fn aq_macsec_tx_sc_cnt(nic: &AqNicInner) -> u32 {
    let Some(cfg) = nic.macsec_cfg.as_deref() else {
        return 0;
    };
    hweight_long(cfg.txsc_idx_busy)
}

/// `aq_macsec_tx_sa_cnt`.
pub fn aq_macsec_tx_sa_cnt(nic: &AqNicInner) -> u32 {
    let Some(cfg) = nic.macsec_cfg.as_deref() else {
        return 0;
    };
    let mut cnt = 0;

    for i in 0..AQ_MACSEC_MAX_SC as u32 {
        if !test_bit(i, cfg.txsc_idx_busy) {
            continue;
        }
        cnt += hweight_long(cfg.aq_txsc[i as usize].tx_sa_idx_busy);
    }

    cnt
}

/// `aq_macsec_update_stats`.
fn aq_macsec_update_stats(nic: &mut AqMacsecNic<'_>) -> MssResult {
    let _ = aq_get_macsec_common_stats(nic.hw, &mut nic.cfg.stats);

    for i in 0..AQ_MACSEC_MAX_SC {
        if nic.cfg.txsc_idx_busy & (1 << i) == 0 {
            continue;
        }
        let aq_txsc = &mut nic.cfg.aq_txsc[i];

        aq_get_txsc_stats(nic.hw, aq_txsc.hw_sc_idx, &mut aq_txsc.stats)?;

        for assoc_num in 0..MACSEC_NUM_AN {
            if !test_bit(assoc_num as u32, aq_txsc.tx_sa_idx_busy) {
                continue;
            }
            let sa_idx = aq_txsc.hw_sc_idx | assoc_num as u32;
            aq_get_txsa_stats(nic.hw, sa_idx, &mut aq_txsc.tx_sa_stats[assoc_num])?;
        }
    }

    for i in 0..AQ_MACSEC_MAX_SC {
        if !test_bit(i as u32, nic.cfg.rxsc_idx_busy) {
            continue;
        }
        let aq_rxsc = &mut nic.cfg.aq_rxsc[i];

        for assoc_num in 0..MACSEC_NUM_AN {
            if !test_bit(assoc_num as u32, aq_rxsc.rx_sa_idx_busy) {
                continue;
            }
            let sa_idx = aq_rxsc.hw_sc_idx | assoc_num as u32;

            aq_get_rxsa_stats(nic.hw, sa_idx, &mut aq_rxsc.rx_sa_stats[assoc_num])?;
        }
    }

    Ok(())
}

/// `aq_macsec_get_stats` (NIC lock held): refresh the counters, then
/// append them in the order of `aq_ethtool_get_strings`' MACsec names —
/// the 22 common counters, then per busy TX SC its 4 counters followed
/// by its busy SAs' 4, then per busy RX SC its busy SAs' 12.
pub fn aq_macsec_get_stats(nic: &mut AqNicInner, data: &mut Vec<u64>) {
    let inner: &mut AqNicInner = nic;
    let Some(cfg) = inner.macsec_cfg.as_deref_mut() else {
        return;
    };
    let carrier_ok = || true;
    let mut m = AqMacsecNic {
        cfg,
        hw: &mut inner.hw,
        carrier_ok: &carrier_ok,
    };

    let _ = aq_macsec_update_stats(&mut m);
    let cfg: &AqMacsecCfg = m.cfg;

    let c = &cfg.stats;
    data.extend_from_slice(&[
        c.r#in.ctl_pkts,
        c.r#in.tagged_miss_pkts,
        c.r#in.untagged_miss_pkts,
        c.r#in.notag_pkts,
        c.r#in.untagged_pkts,
        c.r#in.bad_tag_pkts,
        c.r#in.no_sci_pkts,
        c.r#in.unknown_sci_pkts,
        c.r#in.ctrl_prt_pass_pkts,
        c.r#in.unctrl_prt_pass_pkts,
        c.r#in.ctrl_prt_fail_pkts,
        c.r#in.unctrl_prt_fail_pkts,
        c.r#in.too_long_pkts,
        c.r#in.igpoc_ctl_pkts,
        c.r#in.ecc_error_pkts,
        c.r#in.unctrl_hit_drop_redir,
        c.out.ctl_pkts,
        c.out.unknown_sa_pkts,
        c.out.untagged_pkts,
        c.out.too_long,
        c.out.ecc_error_pkts,
        c.out.unctrl_hit_drop_redir,
    ]);

    for sc_num in 0..AQ_MACSEC_MAX_SC {
        if !test_bit(sc_num as u32, cfg.txsc_idx_busy) {
            continue;
        }

        let aq_txsc = &cfg.aq_txsc[sc_num];
        let s = &aq_txsc.stats;
        data.extend_from_slice(&[
            s.sc_protected_pkts,
            s.sc_encrypted_pkts,
            s.sc_protected_octets,
            s.sc_encrypted_octets,
        ]);

        for assoc_num in 0..MACSEC_NUM_AN {
            if !test_bit(assoc_num as u32, aq_txsc.tx_sa_idx_busy) {
                continue;
            }

            let s = &aq_txsc.tx_sa_stats[assoc_num];
            data.extend_from_slice(&[
                s.sa_hit_drop_redirect,
                s.sa_protected2_pkts,
                s.sa_protected_pkts,
                s.sa_encrypted_pkts,
            ]);
        }
    }

    for sc_num in 0..AQ_MACSEC_MAX_SC {
        if !test_bit(sc_num as u32, cfg.rxsc_idx_busy) {
            continue;
        }

        let aq_rxsc = &cfg.aq_rxsc[sc_num];

        for assoc_num in 0..MACSEC_NUM_AN {
            if !test_bit(assoc_num as u32, aq_rxsc.rx_sa_idx_busy) {
                continue;
            }

            let s = &aq_rxsc.rx_sa_stats[assoc_num];
            data.extend_from_slice(&[
                s.untagged_hit_pkts,
                s.ctrl_hit_drop_redir_pkts,
                s.not_using_sa,
                s.unused_sa,
                s.not_valid_pkts,
                s.invalid_pkts,
                s.ok_pkts,
                s.late_pkts,
                s.delayed_pkts,
                s.unchecked_pkts,
                s.validated_octets,
                s.decrypted_octets,
            ]);
        }
    }
}
