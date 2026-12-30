// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.
// Modified 2026-12-05: per-frame TX ownership follows Linux ath11k
// dp_tx.c::ath11k_dp_tx_completion_handler and mac80211/status.c skb free,
// Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad. Reuses NARF's owned-frame
// ABI (modules/src/kabi_data.rs), https://github.com/hodgesds/narf,
// revision 8e16087caf54b97590fd0bb1ed7710d6ce8f2b80.

//! The running device: the data path wired into bring-up, and the
//! runtime that owns the core + DP after it — Linux's `ath11k_dp_*`
//! calls from `core.c`, the DP ext interrupts of `pcic.c`, the NAPI poll
//! (`ath11k_pcic_ext_grp_napi_poll` → `ath11k_dp_service_srng`), the DP /
//! monitor timers, and the WMI / data-path services `mac.c` uses
//! ([`super::mac::WmiPort`], [`super::mac::DataPort`]).
//!
//! | NARF | Linux |
//! |---|---|
//! | [`DpHooks`] `dp_alloc` | `ath11k_dp_alloc` (after `ath11k_ce_init_pipes`) |
//! | `pdev_reo_setup` | `ath11k_dp_pdev_reo_setup` (after service ready) |
//! | `htt_ver_req` | `ath11k_dp_tx_htt_h2t_ver_req_msg` (3 s, major 3) |
//! | `pdev_create` | `ath11k_core_pdev_create` → `ath11k_dp_pdev_alloc` (HTT SRING_SETUP ×7) |
//! | `irq_enable` | `ath11k_hif_irq_enable` → `ath11k_pcic_ext_irq_enable` |
//! | [`install_dp_irq_handlers`] | `ath11k_pcic_ext_irq_config` (one vector per group with rings: `(grp % num_vectors) + base_vector` of the "DP" user) |
//! | [`Rt::service`] | `ath11k_pcic_ce_tasklet` + `ath11k_pcic_ext_grp_napi_poll` + `ath11k_dp_shadow_timer_handler` + `ath11k_dp_service_mon_ring` |
//! | [`Port`] as `WmiPort` | `ath11k_wmi_cmd_send`, the WMI RX dispatcher, `ath11k_mac_mgmt_tx_wmi`, `wmi_process_mgmt_tx_comp` |
//! | [`Port`] as `DataPort` | `ath11k_dp_tx_htt_h2t_ppdu_stats_req`, `ath11k_mac_config_mon_status_default`, `ath11k_dp_vdev_tx_attach`, `ath11k_wait_for_peer_common`, `ath11k_dp_peer_setup` / `_cleanup`, `ath11k_dp_peer_rx_pn_replay_config`, host TKIP fragment-MIC state, `ieee80211_tx_control_port`, the control-port RX |
//!
//! Ownership (AGENTS.md: no lock across `.await`): [`Shared`] holds the
//! [`Rt`] (core + DP + station data state) in an async [`Mutex`] that
//! every user holds only for a synchronous step; waiting happens on the
//! interrupt source ([`DpIrq::wait`]) with the lock released. Each locked
//! step first services the hardware ([`Rt::service`]: CE → HTC/WMI/HTT
//! routing → DP groups → timers), so whichever task waits drives the
//! device, and nothing depends on another task being scheduled. The few
//! `DataPort` / `WmiPort` calls that are synchronous in Linux
//! (`vdev_tx_attach`, `peer_cleanup`, `set_authorized`, `mgmt_tx_done`,
//! `set_sta_wme`) are queued ([`SyncOp`]) and applied, in order, at the
//! start of the next locked step.
//!
//! Control/owner waits additionally preserve Linux's scheduling boundary:
//! reference b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! `drivers/net/wireless/ath/ath11k/wmi.c::ath11k_wmi_cmd_send` waits on
//! `wait_event_timeout`, and `kernel/sched/completion.c::do_wait_for_common`
//! schedules a waiter while the separate NAPI owner services data. Our shared
//! IRQ source can already be ready for a different operation, so each retry
//! relinquishes the executor through `ce::wait_for_service_turn` after
//! releasing runtime ownership. No hardware sleep or timeout adjustment is
//! introduced; this scheduling adaptation copies no Linux C implementation.
//! The same reference's `pcic.c::ath11k_pcic_ext_grp_napi_poll` and
//! `dp_rx.c::ath11k_dp_rx_process_received_packets` bound RX before delivery.
//! NARF adapts that work-owner budget to its one shared runtime lock: each
//! ext group keeps its own NAPI_BUDGET poll (the four WCN6855 RX groups
//! 7-10 are four Linux NAPI owners), bounded in total by DP_SERVICE_BUDGET
//! so one locked step stays finite, with deferred groups retained and
//! fairly rotated.
//! A prior staged Ethernet batch owns that RX turn until delivery drains it;
//! unrelated control/TX callers may still service CE and reclaim TX, but must
//! not manufacture additional RX batches behind the delivery owner.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::ath11k::platform::diag::{self, WifiStage};
use crate::ath11k::platform::IrqSafeSpinLock;
use crate::ath11k::platform::{Mutex, MutexGuard};

use super::ce::{self, CeIrq, CeMsi, MsiCeIrq};
use super::core::{Ath11kCore, CeHif, CoreHooks, FirmwareCrashDump, FwNotice, Hif, QmiFw};
use super::dp_ring::{
    enc, DpHwParams, DpRingSizes, DpServiceOutput, Idr, MichaelMicFailure, RxMsdu, RxPpduStats,
    TxEncap, TxMeta, VifTx, RX_PPDU_MAX_CHAINS,
};
use super::dp_ring::{
    Dp, DpPeer, RxHdr, ETH_HLEN, ETH_P_PAE, IEEE80211_FCTL_FROMDS, IEEE80211_FCTL_TODS,
};
use super::hal::{DmaMem, TransportError};
use super::htt::{self, HttPpduRate, HttPpduStats, HttTarget, HTT_TARGET_VERSION_TIMEOUT_MS};
use super::hw::{MsiConfig, RingMask, ATH11K_EXT_IRQ_GRP_NUM_MAX};
use super::mac::{BssSurvey, DataPort, DeviceCaps, MbssidBeaconSet, WmiPort, RTS_THRESHOLD_OFF};
use super::mac_peer::{ChanDef, Width, LEGACY_RATES};
use super::mhi_host::MhiNotify;
use super::power::ChipIo;
use super::tx_hdr::{self, ApTx, SeqState, StaTx};
use super::txq::{self, Queued, TxQueues, TxStatus};
use super::wmi::{self, ServiceReady, WmiCmd};

/// Failing-step codes for the integration (250–269).
pub mod step {
    /// No DP parameters for this chip (`DpHwParams::for_rev`; detail =
    /// hw_rev index).
    pub const DP_UNSUPPORTED: u32 = 250;
    /// A DP hook ran without the DP allocated (detail = hook: 1 REO
    /// setup, 2 HTT version, 3 pdev create).
    pub const DP_MISSING: u32 = 251;
    /// HTT VERSION_REQ could not be sent (detail = the core step).
    pub const HTT_VER_SEND: u32 = 252;
    /// An HTT SRING_SETUP could not be sent (detail = message index << 16
    /// | the core step).
    pub const SRING_SETUP_SEND: u32 = 253;
    /// No "DP" MSI user (`ath11k_pcic_get_user_msi_assignment` fails;
    /// detail = vectors granted).
    pub const DP_IRQ_CONFIG: u32 = 254;
    /// The bring-up events the mac layer needs are missing (detail bits:
    /// 1 SERVICE_READY_EXT, 2 READY, 4 no pdev).
    pub const MAC_CAPS: u32 = 255;
    /// The netdev could not join the capability-gated interface registry
    /// (detail: 1 no authority, 2 revoked, 3 duplicate name). Not fatal:
    /// the kernel stack path (`narf_net::iface`) is registered.
    pub const NET_REGISTER: u32 = 256;
    /// Interface down (`ieee80211_do_stop`) could not delete the vdev
    /// (console only, Linux warns; detail = the errno).
    pub const IF_DOWN_VDEV_DELETE: u32 = 257;
    /// `ath11k_core_reset` declined a reset after repeated failed
    /// recoveries (`ATH11K_RESET_MAX_FAIL_COUNT_*`; detail = failures in a
    /// row).
    pub const RECOVERY_LIMIT: u32 = 258;
    /// Recovery: the power cycle or the QMI handshake to FW_INIT_DONE
    /// failed (detail = inner step << 16 | inner detail & 0xffff).
    pub const RECOVERY_FW: u32 = 259;
    /// Recovery: `ath11k_core_qmi_firmware_ready` failed on the restarted
    /// firmware (detail = core step << 16 | detail & 0xffff).
    pub const RECOVERY_CORE: u32 = 260;
    /// Recovery: the mac layer did not come back (detail 1 the open path
    /// — `ath11k_mac_op_start` + `add_interface` — failed, 3 device caps).
    pub const RECOVERY_MAC: u32 = 261;
}

/// `ATH11K_RESET_MAX_FAIL_COUNT_FIRST`.
pub const ATH11K_RESET_MAX_FAIL_COUNT_FIRST: u32 = 3;
/// `ATH11K_RESET_MAX_FAIL_COUNT_FINAL`.
pub const ATH11K_RESET_MAX_FAIL_COUNT_FINAL: u32 = 5;
/// `ATH11K_RESET_FAIL_TIMEOUT_HZ` (20 s).
pub const ATH11K_RESET_FAIL_TIMEOUT_MS: u64 = 20_000;

/// Linux `ath11k_core_reset`'s failure gate, shared by the runtime loop's
/// `fw_notify` and the AHB SMP2P crash monitor: no further reset once
/// `fail_cont_count` reached FINAL, or FIRST within the fail window.
pub fn recovery_gated(fail_cont_count: u32, reset_fail_timeout: u64, now_ms: u64) -> bool {
    fail_cont_count >= ATH11K_RESET_MAX_FAIL_COUNT_FINAL
        || (fail_cont_count >= ATH11K_RESET_MAX_FAIL_COUNT_FIRST && now_ms < reset_fail_timeout)
}
pub const ESHUTDOWN: i32 = 108;

pub const ETIMEDOUT: i32 = 110;
pub const ENOSPC: i32 = 28;
pub const ENOMEM: i32 = 12;
pub const EIO: i32 = 5;
pub const ENOTCONN: i32 = 107;
pub const ENOENT: i32 = 2;
pub const ENODEV: i32 = 19;
pub const ENETDOWN: i32 = 100;
pub const EINVAL: i32 = 22;
/// `ATH11K_THERMAL_SYNC_TIMEOUT_HZ` (5 s).
pub const ATH11K_THERMAL_SYNC_TIMEOUT_MS: u32 = 5_000;
/// `ATH11K_THERMAL_THROTTLE_MAX` (`get_max_state` of the cooling device).
pub const ATH11K_THERMAL_THROTTLE_MAX: u32 = 100;

/// `struct ath11k_thermal` (thermal.h): the last firmware temperature
/// (°C), the `wmi_sync` completion and the cooling-device state. It lives
/// in `struct ath11k`, so it survives a firmware restart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Thermal {
    pub temperature: i32,
    /// `complete(&ar->thermal.wmi_sync)` since the last request.
    pub completed: bool,
    /// `ar->thermal.throttle_state`: percent of time data TX is off.
    pub throttle_state: u32,
}
/// Stable identity source for physical WCN6855 radios.  nl80211's `phyN`
/// grouping must survive virtual-interface creation and deletion.
static NEXT_RADIO_ID: AtomicU64 = AtomicU64::new(1);

/// The `i`th contiguous 20-MHz channel range of `def`.  80+80 has two
/// independently regulated ranges; every other valid chandef has one.
fn chandef_segment(def: &ChanDef, i: usize) -> Option<(u32, u32)> {
    let first = match def.width {
        Width::W20NoHt | Width::W20 => (def.freq, 0),
        Width::W40 => (def.center_freq1, 10),
        Width::W80 => (def.center_freq1, 30),
        Width::W160 => (def.center_freq1, 70),
        Width::W80P80 => (def.center_freq1, 30),
    };
    match (def.width, i) {
        (_, 0) => Some(first),
        (Width::W80P80, 1) => Some((def.center_freq2, 30)),
        _ => None,
    }
}

/// Whether two channel definitions share at least one physical 20-MHz
/// subchannel.  The ranges have the exact 10/30/70-MHz centres prescribed by
/// cfg80211, so interval overlap is equivalent to subchannel overlap here.
fn chandef_overlaps(a: &ChanDef, b: &ChanDef) -> bool {
    for i in 0..2 {
        let Some((a_center, a_span)) = chandef_segment(a, i) else {
            continue;
        };
        let (a_lo, a_hi) = (
            a_center.saturating_sub(a_span),
            a_center.saturating_add(a_span),
        );
        for j in 0..2 {
            let Some((b_center, b_span)) = chandef_segment(b, j) else {
                continue;
            };
            let (b_lo, b_hi) = (
                b_center.saturating_sub(b_span),
                b_center.saturating_add(b_span),
            );
            if a_lo <= b_hi && b_lo <= a_hi {
                return true;
            }
        }
    }
    false
}

/// `ATH11K_WOW_RETRY_NUM` (`wow.h`).
pub const ATH11K_WOW_RETRY_NUM: u32 = 3;
/// `ATH11K_WOW_RETRY_WAIT_MS` (`wow.h`).
pub const ATH11K_WOW_RETRY_WAIT_MS: u32 = 200;
/// `ath11k_wow_enable` / `ath11k_wow_wakeup` wait up to 3 HZ, i.e. three
/// seconds on the normal 1 kHz kernel tick.
pub const ATH11K_WOW_COMPLETION_TIMEOUT_MS: u32 = 3_000;
/// Linux QCA6390/WCN6855 `hw_params.num_vdevs` (`2 + 1`, core.c), which is
/// both the firmware resource request (`ath11k_init_wmi_config_qca6390`)
/// and the host slot space (`ab->free_vdev_map`, mac.c:10718 in
/// `ath11k_mac_allocate`; `ath11k_mac_op_add_interface` refuses a fourth
/// vdev with `-EBUSY`, mac.c:7103-7108). Keep it equal to `CoreConfig::num_vdevs` for these parts:
/// firmware never knows a vdev id outside the requested range. A vdev
/// remains owned by one netdev from WMI_VDEV_CREATE until its delete
/// completion; the radio never aliases station/AP state between slots.
pub const WCN6855_MAX_VDEVS: usize = 2 + 1;

// `struct hal_tx_rate_stats.info0` in Linux's `ath11k/hal_desc.h`. The WBM
// release records a PHY rate for the first MSDU of a PPDU; firmware-native
// HTT completions do not carry this field.
const TX_RATE_BW: u32 = 0x0000_0006;
const TX_RATE_PKT_TYPE: u32 = 0x0000_0078;
const TX_RATE_SGI: u32 = 0x0000_0600;
const TX_RATE_MCS: u32 = 0x0000_7800;
const TX_RATE_OFDMA: u32 = 0x0000_8000;
const TX_RATE_TONES_IN_RU: u32 = 0x0fff_0000;

const TX_RATE_PKT_11A: u32 = 0;
const TX_RATE_PKT_11B: u32 = 1;
const TX_RATE_PKT_11N: u32 = 2;
const TX_RATE_PKT_11AC: u32 = 3;
const TX_RATE_PKT_11AX: u32 = 4;

// `struct rx_msdu_start.info3` in `ath11k/rx_desc.h`. Unlike a TX WBM
// release, an RX descriptor carries its receive stream bitmap directly.
const RX_RATE_PKT_TYPE: u32 = 0x0000_0f00;
const RX_RATE_SGI: u32 = 0x0000_6000;
const RX_RATE_MCS: u32 = 0x0007_8000;
const RX_RATE_BW: u32 = 0x0018_0000;
const RX_RATE_MIMO_SS_BITMAP: u32 = 0xff00_0000;

/// Convert a valid WBM `hal_tx_rate_stats.info0` into the cfg80211-style
/// rate report that `NL80211_CMD_GET_STATION` carries. `nss` is the AP's
/// negotiated receive stream count (`ath11k_sta::peer_nss` in Linux); this
/// completion format supplies no separate NSS field.
///
/// The bitrate arithmetic matches `cfg80211_calculate_bitrate_*`, so the
/// numeric `BITRATE32` value and the MCS/GI/RU attributes agree exactly.
pub(super) fn tx_rate_info(rate_stats: u32, nss: u8) -> Option<narf_wireless::RateInfo> {
    use super::hal::field_get;

    let width_mhz = match field_get(TX_RATE_BW, rate_stats) {
        0 => 20,
        1 => 40,
        2 => 80,
        3 => 160,
        _ => return None,
    };
    let he_ru_alloc = (rate_stats & TX_RATE_OFDMA != 0)
        .then(|| he_ru_alloc(field_get(TX_RATE_TONES_IN_RU, rate_stats) as u16));
    phy_rate_info(
        field_get(TX_RATE_PKT_TYPE, rate_stats),
        field_get(TX_RATE_MCS, rate_stats) as u8,
        field_get(TX_RATE_SGI, rate_stats) as u8,
        width_mhz,
        nss,
        he_ru_alloc,
    )
}

/// Linux `ath11k_update_per_peer_tx_stats`'s PPDU-rate conversion.  Unlike a
/// WBM release record, HTT supplies its own NSS, HE DCM and RU span, so this
/// is the authoritative current unicast TX rate when PPDU accounting is
/// enabled.
pub(super) fn ppdu_rate_info(rate: HttPpduRate) -> Option<narf_wireless::RateInfo> {
    let width_mhz = match rate.bandwidth {
        2 => 20,
        3 => 40,
        4 => 80,
        5 => 160,
        _ => return None,
    };
    let he_ru_alloc = (rate.preamble == TX_RATE_PKT_11AX as u8 && rate.ru_end >= rate.ru_start)
        .then(|| he_ru_alloc(rate.ru_end - rate.ru_start + 1));
    let mut decoded = phy_rate_info(
        rate.preamble as u32,
        rate.mcs,
        rate.gi,
        width_mhz,
        rate.nss,
        he_ru_alloc,
    )?;
    decoded.he_dcm = rate.dcm;
    Some(decoded)
}

/// Linux `DECLARE_EWMA(avg_rssi, 10, 8)` for the raw RSSI value stored in
/// `hal_rx_mon_ppdu_info`. Keep its 10 fractional bits until reporting: a
/// firmware that advertises db2dbm encodes negative dBm in the same u8 bit
/// pattern, so converting only after averaging is significant.
fn ppdu_rssi_ewma_add(average: &mut Option<u32>, sample: u8) {
    let scaled = (sample as u32) << 10;
    *average = Some(match *average {
        Some(previous) => previous.saturating_mul(255).saturating_add(scaled) / 256,
        None => scaled,
    });
}

/// `ath11k_mac_op_sta_statistics`'s db2dbm conversion for combined RSSI.
fn ppdu_rssi_dbm(raw: u8, db2dbm: bool) -> i8 {
    let signal = if db2dbm {
        raw as i8 as i32
    } else {
        raw as i32 + wmi::ATH11K_DEFAULT_NOISE_FLOOR
    };
    signal.clamp(i8::MIN as i32, i8::MAX as i32) as i8
}

fn ppdu_rssi_ewma_dbm(average: Option<u32>, db2dbm: bool) -> Option<i8> {
    average.map(|raw| ppdu_rssi_dbm((raw >> 10) as u8, db2dbm))
}

/// `ath11k_mac_put_chain_rssi`: firmware marks an unavailable receive chain
/// with one of these sentinel values.  Do not expose a nested nl80211 chain
/// member for it; `NL80211_STA_INFO_CHAIN_SIGNAL` is sparse by design.
fn ppdu_chain_rssi_dbm(raw: u8) -> Option<i8> {
    const ATH11K_DEFAULT_NOISE_FLOOR_DBM: i8 = wmi::ATH11K_DEFAULT_NOISE_FLOOR as i8;
    let signal = raw as i8;
    (!matches!(signal, 0 | -1 | ATH11K_DEFAULT_NOISE_FLOOR_DBM | i8::MIN)).then_some(signal)
}

/// `ieee80211_rx_h_decrypt` (net/mac80211/rx.c:2005-2240) for a received
/// data MSDU: a Protected frame without `RX_FLAG_DECRYPTED` is decrypted in
/// software with `rx->key` or dropped (`RX_DROP_U_UNPROTECTED` /
/// `_NO_KEY_ID` without one; "either the frame has been decrypted or will
/// be dropped"). `ath11k_dp_rx_h_mpdu` (drivers/net/wireless/ath/ath11k/
/// dp_rx.c:2265-2280) sets `RX_FLAG_DECRYPTED` only for a cipher-bearing
/// peer with no MPDU error and decrypt status OK. NARF has no software
/// data decryption, so every such frame is dropped. EAPOL is not exempt:
/// this handler runs before `ieee80211_frame_allowed`.
pub(super) fn rx_undecrypted(hdr: &RxHdr, decrypted: bool) -> bool {
    hdr.protected() && !decrypted
}

/// `ieee80211_drop_unencrypted` (rx.c:2514-2533) from
/// `ieee80211_frame_allowed` (rx.c:2695-2715), after the control-port
/// (EAPOL) exemption the caller applies: a data frame neither decrypted by
/// the hardware nor Protected is dropped when `rx->key` is set. For an
/// unprotected frame `ieee80211_rx_h_decrypt` sets it to the sender's PTK
/// when addr1 is unicast (rx.c:2068-2075), else to any installed GTK
/// (rx.c:2112-2142) — so unicast plaintext without a PTK is still refused
/// once a GTK exists, and group plaintext only once a GTK exists.
pub(super) fn rx_unencrypted_with_key(hdr: &RxHdr, decrypted: bool, ptk: bool, gtk: bool) -> bool {
    let key = (!hdr.group_addressed() && ptk) || gtk;
    !decrypted && !hdr.protected() && key
}

/// Decode an RX MSDU descriptor's PHY fields as `ath11k_dp_rx_h_rate` does.
/// The WCN6855 fast RX descriptor has no HE OFDMA RU allocation, so HE
/// receive rates are reported at their full received bandwidth.
pub(super) fn rx_rate_info(msdu_info3: u32) -> Option<narf_wireless::RateInfo> {
    use super::hal::field_get;

    let width_mhz = match field_get(RX_RATE_BW, msdu_info3) {
        0 => 20,
        1 => 40,
        2 => 80,
        3 => 160,
        _ => return None,
    };
    // ath11k_dp_rx_h_msdu_start_nss (dp_rx.c:205-209): hweight8 of the
    // MIMO stream bitmap every chip's accessor returns (WCN6855's
    // `ath11k_hw_wcn6855_rx_desc_get_msdu_nss`, hw.c:688-692, included).
    let nss = (field_get(RX_RATE_MIMO_SS_BITMAP, msdu_info3) as u8).count_ones() as u8;
    phy_rate_info(
        field_get(RX_RATE_PKT_TYPE, msdu_info3),
        field_get(RX_RATE_MCS, msdu_info3) as u8,
        field_get(RX_RATE_SGI, msdu_info3) as u8,
        width_mhz,
        nss,
        None,
    )
}

/// Shared cfg80211 rate conversion for the WBM TX and fast-RX descriptor
/// layouts. `he_ru_alloc` is present only for a TX completion.
fn phy_rate_info(
    pkt_type: u32,
    mcs: u8,
    sgi: u8,
    width_mhz: u16,
    nss: u8,
    he_ru_alloc: Option<u8>,
) -> Option<narf_wireless::RateInfo> {
    let mut rate = narf_wireless::RateInfo {
        width_mhz,
        ..Default::default()
    };

    match pkt_type {
        TX_RATE_PKT_11A | TX_RATE_PKT_11B => {
            // `ATH11K_HW_RATECODE_CCK_SHORT_PREAM_MASK` is bit 2. It is
            // encoded in a CCK hardware rate code, not a short GI.
            let hw_rate = (if pkt_type == TX_RATE_PKT_11B {
                mcs & !0x04
            } else {
                mcs
            }) as u32;
            let rates = if pkt_type == TX_RATE_PKT_11B {
                &LEGACY_RATES[..4]
            } else {
                &LEGACY_RATES[4..]
            };
            let &(bitrate_100kbps, _) = rates.iter().find(|&&(_, code)| code == hw_rate)?;
            rate.bitrate_100kbps = bitrate_100kbps as u32;
        }
        TX_RATE_PKT_11N => {
            if mcs > 7 || !(1..=8).contains(&nss) {
                return None;
            }
            let ht_mcs = mcs.saturating_add(8 * (nss - 1));
            rate.ht_mcs = Some(ht_mcs);
            rate.short_gi = sgi != 0;
            rate.bitrate_100kbps =
                narf_wireless::rate::ht_bitrate_100kbps(mcs, nss, width_mhz, rate.short_gi)?;
        }
        TX_RATE_PKT_11AC => {
            if mcs > 9 || !(1..=8).contains(&nss) {
                return None;
            }
            rate.vht_mcs = Some((mcs, nss));
            rate.short_gi = sgi != 0;
            rate.bitrate_100kbps =
                narf_wireless::rate::vht_bitrate_100kbps(mcs, nss, width_mhz, rate.short_gi)?;
        }
        TX_RATE_PKT_11AX => {
            if mcs > 11 || !(1..=8).contains(&nss) {
                return None;
            }
            // `HAL_TX_RATE_STATS_SGI_04US` is not an HE GI. Linux's
            // ath11k converter defaults that unsupported encoding to 0.8 µs.
            let gi = match sgi {
                2 => 1, // 1.6 µs
                3 => 2, // 3.2 µs
                _ => 0, // 0.8 µs
            };
            rate.he_mcs = Some((mcs, nss, gi));
            rate.he_ru_alloc = he_ru_alloc;
            rate.bitrate_100kbps =
                narf_wireless::rate::he_bitrate_100kbps(mcs, nss, gi, width_mhz, he_ru_alloc)?;
        }
        _ => return None,
    }
    Some(rate)
}

/// Linux's `ath11k_mac_he_ru_tones_to_nl80211_he_ru_alloc`: values are the
/// UAPI enum ordinals, not literal tone counts.
fn he_ru_alloc(tones: u16) -> u8 {
    match tones {
        26 => 0,
        52 => 1,
        106 => 2,
        242 => 3,
        484 => 4,
        996 => 5,
        1_992 => 6,
        _ => 0,
    }
}

/// `NAPI_POLL_WEIGHT`: one ext group's poll budget, as in Linux
/// `ath11k_pcic_ext_grp_napi_poll` (one NAPI owner per group).
pub const NAPI_BUDGET: u32 = 64;
/// Bound on one locked service step across all ext groups: the four RX
/// groups' budgets. Linux runs those owners independently; NARF
/// serializes them under the runtime lock, so the step total -- not each
/// group's allowance -- is what the lock bound caps. Sharing a single
/// 64-frame allowance across every group instead made one service turn
/// reap a quarter of a Linux round and left the other RX rings for a
/// later executor turn.
pub const DP_SERVICE_BUDGET: u32 = NAPI_BUDGET * 4;
/// Frames delivered to the stack per executor turn segment
/// (`NAPI_POLL_WEIGHT`, one ext group's poll budget): a full
/// `DP_SERVICE_BUDGET` batch is four groups' worth, and delivering
/// it -- plus the mac housekeeping after it -- in one poll monopolizes
/// the executor turn the stack/TX tasks need to answer. Delivery
/// yields between chunks; housekeeping itself is never deferred.
/// Lives here, not in `iface`, so the module netdev (`iface_module`,
/// built without the `builtin`-gated `iface`) shares the same bound.
pub const RX_DELIVER_CHUNK: usize = NAPI_BUDGET as usize;

/// Length of the next delivery chunk from `remaining` frames.
pub(crate) fn rx_chunk_len(remaining: usize) -> usize {
    remaining.min(RX_DELIVER_CHUNK)
}
/// `ATH11K_MON_TIMER_INTERVAL` (ms).
pub const ATH11K_MON_TIMER_INTERVAL: u64 = 10;
/// `DP_MON_SERVICE_BUDGET`.
pub const DP_MON_SERVICE_BUDGET: u32 = 128;
/// `ATH11K_TX_MGMT_NUM_PENDING_MAX`.
pub const ATH11K_TX_MGMT_NUM_PENDING_MAX: u32 = 512;
/// Interval of the runtime loop and the longest a waiter sleeps between
/// services (the DP shadow timers need ≤ 10 ms; Linux's monitor reap
/// timer is 10 ms).
pub const SERVICE_SLICE_MS: u32 = 10;
/// QMI transport service interval after bring-up.
pub const QMI_SERVICE_MS: u64 = 100;
/// Bound on queued EAPOL frames (iwlwifi / mac80211's control port keep
/// a short queue; the supplicant handles one exchange at a time).
pub const EAPOL_QUEUE_MAX: usize = 16;
/// Bound on received data frames waiting for the interface pump.
pub const RX_QUEUE_MAX: usize = 1024;
/// `ATH11K_FLUSH_TIMEOUT` (5 s).
pub const ATH11K_FLUSH_TIMEOUT_MS: u32 = 5000;
/// TX in-flight bound: frames the hardware/firmware may own before
/// [`Rt::tx_push_for`] stops dequeuing from the software TXQs. Stock
/// Linux ath11k advertises no AQL, so mac80211 hands it every queued
/// frame and the backlog sits in the TCL ring (512 entries on
/// WCN6855), past fq_codel. NARF's TXQs are the AQM, so the backlog
/// must stay there: 128 frames is a quarter of that ring and still
/// several A-MPDUs of aggregation headroom. Completions refill the
/// bound from [`Rt::service`].
pub const TX_INFLIGHT_MAX_FRAMES: usize = 128;
/// Byte half of the TX in-flight bound (see
/// [`TX_INFLIGHT_MAX_FRAMES`]): a frame-count bound alone lets 128
/// full-size MSDUs queue ~192 KiB in firmware, and a byte bound
/// alone lets small frames fill the ring. Whichever binds first
/// stops the dequeue; the check runs before a frame leaves the TXQ,
/// so one frame may overshoot the byte bound, never a queue-full.
pub const TX_INFLIGHT_MAX_BYTES: usize = 256 * 1024;

fn log(args: core::fmt::Arguments<'_>) {
    let _ = writeln!(crate::ath11k::platform::Console, "  ath11k: {}", args);
}

// ── DP ext interrupts (pcic.c `ath11k_pcic_ext_irq_config`) ────────

/// `ab->hw_params.ring_mask->*[grp]` has a ring: Linux gives the group
/// `num_irq = 1`, else no interrupt.
pub fn group_has_rings(mask: &RingMask, grp: usize) -> bool {
    grp < ATH11K_EXT_IRQ_GRP_NUM_MAX
        && (mask.tx[grp]
            | mask.rx[grp]
            | mask.rx_err[grp]
            | mask.rx_wbm_rel[grp]
            | mask.reo_status[grp]
            | mask.rxdma2host[grp]
            | mask.host2rxdma[grp]
            | mask.rx_mon_status[grp])
            != 0
}

/// `ath11k_pcic_ext_irq_config`: the MSI vector (relative to the
/// device's first vector) ext group `grp` interrupts on —
/// `(i % num_vectors) + base_vector` of the "DP" user — or `None` for a
/// group without rings or without a DP user.
///
/// WCN6855 (`ath11k_msi_config` QCA6390 table: DP = 18 vectors from 14;
/// `ath11k_hw_ring_mask_qca6390`): groups 0–2 and 4–10 → vectors 14–16
/// and 18–24; group 3 has no ring. The ring side programs the matching
/// MSI data (`ath11k_dp_srng_msi_setup`: `group % 18 + 14 + ep_base`).
pub fn dp_irq_vector(mask: &RingMask, config: &MsiConfig, grp: usize) -> Option<u32> {
    if !group_has_rings(mask, grp) {
        return None;
    }
    let (num_vectors, _user_base_data, base_vector) = config.user_assignment("DP", 0)?;
    if num_vectors == 0 {
        return None;
    }
    Some((grp as u32 % num_vectors) + base_vector)
}

/// Handler cookie for device vector `i`: the bitmask of ext groups on it.
pub fn dp_vector_cookie(mask: &RingMask, config: &MsiConfig, i: u32) -> Option<u64> {
    let mut m = 0u64;
    for grp in 0..ATH11K_EXT_IRQ_GRP_NUM_MAX {
        if dp_irq_vector(mask, config, grp) == Some(i) {
            m |= 1 << grp;
        }
    }
    (m != 0).then_some(m)
}

/// Ext groups whose MSI fired and the runtime has not serviced.
static DP_IRQ_PENDING: AtomicU32 = AtomicU32::new(0);
/// `ATH11K_FLAG_EXT_IRQ_ENABLED`.
static DP_IRQ_ENABLED: AtomicBool = AtomicBool::new(false);
static DP_IRQS_INSTALLED: AtomicBool = AtomicBool::new(false);
/// DP interrupts delivered (any DP vector).
pub static DP_MSI_FIRES: AtomicU64 = AtomicU64::new(0);

/// `ath11k_pcic_ext_interrupt_handler`: note the groups (cookie) and
/// wake the device owner, whose service pass is the NAPI poll. Ignored
/// while ext interrupts are disabled, as Linux. MSI is edge-triggered,
/// so there is no per-group mask to set (Linux `disable_irq_nosync` →
/// NAPI → `enable_irq`).
fn dp_msi_irq(cookie: u64) -> crate::ath11k::platform::irq::IrqStatus {
    raise_dp(cookie as u32);
    crate::ath11k::platform::irq::IrqStatus::Handled
}

/// Record that the ext groups in `mask` interrupted and wake the device
/// owner (the MSI handler above and the AHB per-ring GIC lines,
/// [`super::ahb_hif`]). `false` while ext interrupts are disabled.
pub(crate) fn raise_dp(mask: u32) -> bool {
    if !DP_IRQ_ENABLED.load(Ordering::Acquire) {
        return false;
    }
    DP_MSI_FIRES.fetch_add(1, Ordering::Relaxed);
    DP_IRQ_PENDING.fetch_or(mask, Ordering::AcqRel);
    ce::wake_waiters();
    true
}

/// `true` while DP groups are pending (the CE wait future resolves on it).
pub(crate) fn dp_irq_pending() -> bool {
    DP_IRQ_PENDING.load(Ordering::Acquire) != 0
}

/// Hook the DP vectors (`ath11k_pcic_ext_irq_config`). Idempotent; the
/// handlers stay inert until [`set_dp_irqs_enabled`].
pub fn install_dp_irq_handlers(
    mask: &RingMask,
    config: &'static MsiConfig,
    base_irq: u8,
    n_vectors: u8,
) -> Result<(), TransportError> {
    if config.user_assignment("DP", 0).is_none() {
        return Err(TransportError::new(
            step::DP_IRQ_CONFIG,
            n_vectors as u32,
            ENOENT,
        ));
    }
    if DP_IRQS_INSTALLED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    for i in 0..n_vectors {
        if let Some(cookie) = dp_vector_cookie(mask, config, i as u32) {
            crate::ath11k::platform::irq::install_handler_named_domain(
                base_irq + i,
                "ath11k-dp",
                cookie,
                dp_msi_irq,
                9,
            );
        }
    }
    Ok(())
}

/// `ath11k_pcic_ext_irq_enable` / `_disable`.
pub fn set_dp_irqs_enabled(on: bool) {
    DP_IRQ_ENABLED.store(on, Ordering::Release);
}

/// Register access the runtime can move between tasks.
pub trait RtIo: ChipIo + Send + Sync + 'static {}
impl<T: ChipIo + Send + Sync + 'static> RtIo for T {}

/// A QMI session the runtime can move between tasks.
pub trait RtQmi: QmiFw + Send + 'static {}
impl<T: QmiFw + Send + 'static> RtQmi for T {}

/// The device's interrupt + time source after bring-up: the CE side
/// ([`CeIrq`]) plus the DP ext groups. `wait` must resolve on either.
/// Cloned into [`Shared`] so tasks wait without holding the core.
pub trait DpIrq: CeIrq + Clone + Send + Sync + 'static {
    /// Take the bitmask of ext groups that interrupted.
    fn take_dp_pending(&self) -> u32;
    /// Keep the ext groups in `mask` scheduled: their NAPI poll used its
    /// whole budget, so `ath11k_pcic_ext_grp_napi_poll` (pcic.c:523-543)
    /// neither completes NAPI nor re-enables the interrupt, and the core
    /// polls them again without waiting for one. Report them pending again
    /// so the owner's next `wait` returns at once and the next service
    /// pass polls them as scheduled.
    fn reschedule_dp(&self, mask: u32) {
        dp_napi_reschedule(mask);
    }
}

/// The MSI side of [`DpIrq::reschedule_dp`]: the groups become pending
/// and the device owner wakes, as [`raise_dp`] does for an interrupt, but
/// without counting a delivered interrupt. Ignored while ext interrupts
/// are disabled (no NAPI runs then in Linux either).
pub(crate) fn dp_napi_reschedule(mask: u32) -> bool {
    if mask == 0 || !DP_IRQ_ENABLED.load(Ordering::Acquire) {
        return false;
    }
    DP_IRQ_PENDING.fetch_or(mask, Ordering::AcqRel);
    ce::wake_waiters();
    true
}

impl DpIrq for MsiCeIrq {
    fn take_dp_pending(&self) -> u32 {
        DP_IRQ_PENDING.swap(0, Ordering::AcqRel)
    }
}

// ── the DP hooks of `ath11k_core_qmi_firmware_ready` ──────────────

/// [`CoreHooks`] with the real data path.
#[allow(missing_debug_implementations)]
pub struct DpHooks {
    /// `None` = the chip's DP is not ported (fails `dp_alloc`).
    pub cfg: Option<DpHwParams>,
    /// Detail for [`step::DP_UNSUPPORTED`].
    pub hw_rev: u32,
    pub sizes: DpRingSizes,
    pub msi: Option<CeMsi>,
    pub dp: Option<Dp>,
    /// `HTT_TARGET_VERSION_TIMEOUT_HZ`.
    pub htt_version_timeout_ms: u64,
    /// Ext interrupts enabled (`irq_enable` ran).
    pub irqs_enabled: bool,
}

impl DpHooks {
    pub fn new(
        cfg: Option<DpHwParams>,
        hw_rev: u32,
        sizes: DpRingSizes,
        msi: Option<CeMsi>,
    ) -> Self {
        DpHooks {
            cfg,
            hw_rev,
            sizes,
            msi,
            dp: None,
            htt_version_timeout_ms: HTT_TARGET_VERSION_TIMEOUT_MS,
            irqs_enabled: false,
        }
    }
}

fn missing(hook: u32) -> TransportError {
    TransportError::new(step::DP_MISSING, hook, ENODEV)
}

impl<Io: ChipIo, Irq: CeIrq, Q: QmiFw> CoreHooks<CeHif<Io, Irq>, Q> for DpHooks {
    fn dp_alloc(&mut self, core: &mut Ath11kCore<CeHif<Io, Irq>, Q>) -> Result<(), TransportError> {
        let Some(cfg) = self.cfg else {
            return Err(TransportError::new(
                step::DP_UNSUPPORTED,
                self.hw_rev,
                95, // -EOPNOTSUPP
            ));
        };
        let hif = &mut core.hif;
        // Dp::alloc latches + prints its own failures.
        self.dp = Some(Dp::alloc(
            &mut hif.ce.hal,
            &hif.io,
            &cfg,
            self.sizes,
            self.msi,
        )?);
        Ok(())
    }

    fn pdev_reo_setup(
        &mut self,
        core: &mut Ath11kCore<CeHif<Io, Irq>, Q>,
    ) -> Result<(), TransportError> {
        let dp = self.dp.as_mut().ok_or(missing(1))?;
        let hif = &mut core.hif;
        dp.pdev_reo_setup(&mut hif.ce.hal, &hif.io)
    }

    async fn htt_ver_req(
        &mut self,
        core: &mut Ath11kCore<CeHif<Io, Irq>, Q>,
    ) -> Result<(), TransportError> {
        let dp = self.dp.as_mut().ok_or(missing(2))?;
        // ath11k_dp_htt_connect set dp->eid.
        dp.htt.eid = core.htt_ep.map(|e| e.eid);
        // init_completion(&dp->htt_tgt_version_received)
        dp.htt = HttTarget {
            eid: dp.htt.eid,
            ..HttTarget::default()
        };
        core.htt_send(&htt::ver_req_msg())
            .map_err(|e| TransportError::new(step::HTT_VER_SEND, e.step, e.errno))?;
        let deadline = core
            .hif
            .now_ms()
            .saturating_add(self.htt_version_timeout_ms);
        loop {
            // ath11k_dp_htt_htc_t2h_msg_handler for everything queued.
            while let Some(m) = core.take_htt() {
                if dp.htt_t2h_msg_handler(&m).is_err() {
                    dp.stats.htt_unhandled += 1;
                }
            }
            if dp.htt.version_ok()? {
                log(format_args!(
                    "htt: target version {}.{}",
                    dp.htt.ver_major, dp.htt.ver_minor
                ));
                return Ok(());
            }
            let now = core.hif.now_ms();
            if now >= deadline {
                log(format_args!("htt target version request timed out"));
                return Err(HttTarget::timeout_error());
            }
            core.pump((deadline - now).min(super::core::CORE_SLICE_MS) as u32)
                .await;
        }
    }

    async fn pdev_create(
        &mut self,
        core: &mut Ath11kCore<CeHif<Io, Irq>, Q>,
    ) -> Result<(), TransportError> {
        // ath11k_dp_pdev_alloc: one pdev per radio (`ab->num_radios`).
        let radios = core.num_radios();
        for mac_id in 0..radios {
            let dp = self.dp.as_mut().ok_or(missing(3))?;
            let hif = &mut core.hif;
            // ath11k_dp_rx_pdev_alloc + _mon_attach (latches + prints its
            // failures).
            let msgs = dp.pdev_alloc(&mut hif.ce.hal, &hif.io, mac_id)?;
            // ath11k_dp_tx_htt_srng_setup per ring, in Linux's order; the
            // first failure ends the pdev alloc.
            for (i, m) in msgs.iter().enumerate() {
                core.htt_send(m).map_err(|e| {
                    TransportError::new(
                        step::SRING_SETUP_SEND,
                        mac_id << 24 | (i as u32) << 16 | (e.step & 0xffff),
                        e.errno,
                    )
                })?;
            }
        }
        // ath11k_mac_register is the caller's (the mac layer is built on
        // the runtime once the core is ready).
        Ok(())
    }

    fn irq_enable(&mut self, _core: &mut Ath11kCore<CeHif<Io, Irq>, Q>) {
        set_dp_irqs_enabled(true);
        self.irqs_enabled = true;
        diag::set_wifi_stage(WifiStage::DataPath);
    }
}

// ── the runtime ───────────────────────────────────────────────────

/// Station data-path state (the `ath11k_vif` / `ath11k_sta` / mac80211
/// `sta_info` fields the TX and RX paths read).
#[derive(Debug, Default)]
pub struct LinkState {
    /// `vif->addr`.
    pub own: [u8; 6],
    /// `ath11k_dp_vdev_tx_attach` result (+ the BSS peer's AST).
    pub vif: Option<VifTx>,
    /// The AP (BSS peer) once HTT-mapped.
    pub bss: Option<[u8; 6]>,
    /// `WLAN_STA_AUTHORIZED` / `peer->is_authorized`.
    pub authorized: bool,
    /// `sta->sta.wme`.
    pub wme: bool,
    /// `sdata->u.mgd.use_4addr`: use ToDS+FromDS headers for bridged
    /// station traffic and announce a newly enabled state with a four-address
    /// Null frame.
    pub four_addr: bool,
    /// A pairwise key is installed.
    pub ptk: bool,
    pub seq: SeqState,
    /// Received EAPOL frames (802.3) for the supplicant.
    /// EAPOL frames as 802.3 with whether the MPDU was decrypted
    /// (`enum frame_encryption` for wpa_supplicant).
    pub eapol_rx: VecDeque<(Vec<u8>, bool)>,
    /// `sta->deflink.status_stats.last_ack_signal` / `last_ack` (ms).
    pub last_ack_signal: Option<i32>,
    pub last_ack_ms: Option<u64>,
    /// Last valid `hal_tx_rate_stats.info0` for the associated AP. It is
    /// decoded with the negotiated NSS when GET_STATION snapshots it.
    pub last_tx_rate: Option<u32>,
    /// PPDU's complete rate report.  This takes precedence over the WBM
    /// fallback because it contains the actual NSS and HE RU/DCM fields.
    pub last_ppdu_tx_rate: Option<narf_wireless::RateInfo>,
    /// `ath11k_sta::tx_duration`: cumulative FES airtime from completed
    /// firmware PPDU statistics indications (microseconds).
    pub tx_duration_us: u64,
    /// Last non-zero combined RSSI from a completed monitor-status PPDU.
    pub last_ppdu_signal_dbm: Option<i8>,
    /// Linux `ewma_avg_rssi`'s raw, Q10 accumulator.
    pub ppdu_rssi_ewma: Option<u32>,
    /// `ewma_avg_rssi_read`, converted according to the firmware service
    /// bitmap and ready for `NL80211_STA_INFO_SIGNAL_AVG`.
    pub ppdu_signal_avg_dbm: Option<i8>,
    /// `HAL_PHYRX_RSSI_LEGACY` primary-20 RSSI by receive chain. Hardware
    /// only publishes them when `HW_DB2DBM_CONVERSION_SUPPORT` is present.
    pub chain_signal_dbm: [Option<i8>; RX_PPDU_MAX_CHAINS],
    /// `ath11k_sta::rx_duration`: cumulative monitor-status PPDU airtime.
    pub rx_duration_us: u64,
    /// `rx_msdu_start.info3` from the last accepted MSDU from the AP.
    pub last_rx_rate: Option<u32>,
    /// Received data frames (Ethernet II) for the interface, with
    /// `ath11k_dp_rx_h_csum_offload`'s verdict (`CHECKSUM_UNNECESSARY`).
    pub data_rx: VecDeque<(Vec<u8>, bool)>,
}

/// One associated receiver on a running AP or P2P GO vdev. This is runtime
/// packet-routing state only: MAC/WMI owns association capabilities and key
/// material, while this state records what header construction and controlled
/// port admission need.
#[derive(Debug, PartialEq, Eq)]
pub struct ApTxPeer {
    pub addr: [u8; 6],
    pub wme: bool,
    pub authorized: bool,
    pub ptk: bool,
    pub seq: SeqState,
    /// Completed unicast MSDUs addressed to this client.
    pub tx_packets: u32,
    /// Firmware-reported retry attempts beyond the first.
    pub tx_retries: u32,
    /// Completed unicast MSDUs without an ACK.
    pub tx_failed: u32,
    /// Decapsulated MSDUs accepted from this client, including EAPOL.
    pub rx_packets: u32,
    /// Last PPDU rate programmed by firmware for this client.
    pub last_tx_rate: Option<narf_wireless::RateInfo>,
    /// Cumulative PPDU FES airtime for this client (microseconds).
    pub tx_duration_us: u64,
    /// RX monitor-status statistics have the same peer granularity as the
    /// transmitted PPDU fields above.
    pub last_ppdu_signal_dbm: Option<i8>,
    pub ppdu_rssi_ewma: Option<u32>,
    pub ppdu_signal_avg_dbm: Option<i8>,
    pub chain_signal_dbm: [Option<i8>; RX_PPDU_MAX_CHAINS],
    pub rx_duration_us: u64,
}

/// Native-Wi-Fi data state for a beaconing AP / GO. It deliberately does not
/// reuse [`LinkState`]: a station has one BSS peer, whereas an AP selects a
/// receiver from each Ethernet destination and sends group traffic with its
/// GTK and interface sequence counter.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ApTxState {
    pub vdev_id: u32,
    pub bssid: [u8; 6],
    pub privacy: bool,
    pub gtk_installed: bool,
    pub group_seq: SeqState,
    pub peers: Vec<ApTxPeer>,
}

/// Runtime-owned state for one firmware vdev.  Linux keeps the equivalent
/// state below its `ath11k_vif` / mac80211 vif; NARF keeps a compact entry
/// per WCN6855 vdev because all three slots share one core/DP runtime.
#[derive(Debug, Default)]
pub struct VdevRuntime {
    /// Station data path, including its native-Wi-Fi VIF attachment.
    pub link: LinkState,
    /// The vdev was created with an AP/GO role and therefore owns a self
    /// peer before `WMI_VDEV_UP` makes it beaconing.
    pub ap_configured: bool,
    /// Active AP/GO data-path state, present only after VDEV_UP.
    pub ap: Option<ApTxState>,
    /// Per-vif mac80211 TXQs and their queue-stop reasons.  CSA/CAC on one
    /// AP must never stop another concurrent vdev's traffic.
    pub txq: TxQueues,
    /// `local->ack_status_frames` for this vif: ACK id → actual TX buffer.
    /// Ring/MSDU/MAC are all required: POOL_ID in the cookie is an AC,
    /// not the selected ring. None reserves queued/uncollected status IDs.
    pub ack_frames: Idr<Option<super::dp_ring::TxIdentity>>,
    /// Completed requested TX statuses for this vif only.
    pub ack_status: VecDeque<(u32, TxStatus)>,
    /// Timed-out owners: retain IDs while queued/HW references still exist,
    /// then silently release at terminal status instead of reusing too soon.
    ack_abandoned: Vec<u32>,
    /// Only await-based status owners register a cancellation flag. Raw-ID
    /// owners remain allocation-free; dropping a Future never locks Rt.
    ack_waiters: Vec<(u32, Arc<AtomicBool>)>,
    /// Locally detected TKIP Michael failures awaiting the netdev's
    /// cfg80211 `MICHAEL_MIC_FAILURE` notification.
    pub mic_failures: VecDeque<MichaelMicFailure>,
    /// Monitor frames of this vdev's pdev while it is the monitor vdev
    /// (`ath11k_dp_rx_mon_deliver` → the monitor netdev).
    pub monitor_rx: VecDeque<super::dp_mon::MonRxFrame>,
}

/// A pending control/probe Future owns only this flag, never a runtime
/// guard. Linux retains the skb until terminal status after its waiter goes
/// away; dropping this response owner must not recycle the live skb's ID.
struct AckWaitOwner(Arc<AtomicBool>);
impl AckWaitOwner {
    fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }
}
impl Drop for AckWaitOwner {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl VdevRuntime {
    fn register_ack_waiter(&mut self, id: u32, owner: &AckWaitOwner) {
        self.ack_waiters.push((id, owner.0.clone()));
    }
    fn take_waiter_status(
        &mut self,
        id: u32,
        owner: &AckWaitOwner,
    ) -> Option<Result<TxStatus, i32>> {
        // A vdev slot can be reset/reused while the old Future is suspended.
        // Numeric ID equality alone does not authorize consuming its new owner.
        if !self
            .ack_waiters
            .iter()
            .any(|(known, flag)| *known == id && Arc::ptr_eq(flag, &owner.0))
        {
            return Some(Err(ENODEV));
        }
        self.take_ack_status(id).map(Ok)
    }
    fn reap_ack_waiters(&mut self) {
        // Bounded by this vdev's requested-status ID space; ordinary data
        // never populates this list. Remove before abandon can consume status.
        let mut abandoned = Vec::new();
        self.ack_waiters.retain(|(id, flag)| {
            if flag.load(Ordering::Acquire) {
                abandoned.push(*id);
                false
            } else {
                true
            }
        });
        for id in abandoned {
            self.abandon_ack_status(id);
        }
    }
    pub(crate) fn finish_ack_tx(
        &mut self,
        identity: super::dp_ring::TxIdentity,
        status: TxStatus,
    ) -> bool {
        let id = self
            .ack_frames
            .ids()
            .find(|&id| self.ack_frames.find(id) == Some(&Some(identity)));
        let Some(id) = id else {
            return false;
        };
        self.finish_ack_status(id, status);
        true
    }
    /// Terminal status retains its ID reservation until the original owner
    /// collects it. Otherwise a new frame can reuse an ID whose old status
    /// is still queued, and collection/cancellation can steal that new owner.
    pub(crate) fn finish_ack_status(&mut self, id: u32, status: TxStatus) {
        let Some(slot) = self.ack_frames.find_mut(id) else {
            return;
        };
        *slot = None;
        if self.ack_abandoned.contains(&id)
            || self
                .ack_waiters
                .iter()
                .any(|(known, flag)| *known == id && flag.load(Ordering::Acquire))
        {
            self.ack_abandoned.retain(|known| *known != id);
            self.ack_waiters.retain(|(known, _)| *known != id);
            self.ack_frames.remove(id);
            return;
        }
        if !self.ack_status.iter().any(|(known, _)| *known == id) {
            self.ack_status.push_back((id, status));
        }
    }
    pub(crate) fn fail_ack_statuses(&mut self) {
        let ids: Vec<_> = self.ack_frames.ids().collect();
        for id in ids {
            self.finish_ack_status(id, TxStatus::DROPPED);
        }
    }
    pub(crate) fn abandon_ack_status(&mut self, id: u32) {
        if self.take_ack_status(id).is_none()
            && self.ack_frames.find(id).is_some()
            && !self.ack_abandoned.contains(&id)
        {
            self.ack_abandoned.push(id);
        }
    }
    pub(crate) fn take_ack_status(&mut self, id: u32) -> Option<TxStatus> {
        let i = self.ack_status.iter().position(|(known, _)| *known == id)?;
        let (_, status) = self.ack_status.remove(i)?;
        self.ack_frames.remove(id);
        self.ack_waiters.retain(|(known, _)| *known != id);
        self.ack_abandoned.retain(|known| *known != id);
        Some(status)
    }
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RtStats {
    pub passes: u32,
    pub dp_irqs: [u32; ATH11K_EXT_IRQ_GRP_NUM_MAX],
    /// DP work found on a group whose MSI had not fired.
    pub dp_polled_without_irq: u32,
    /// Groups left scheduled because their poll filled its allowance or the
    /// shared RX budget deferred them, re-polled without another interrupt.
    pub dp_napi_resched: u32,
    pub htt_rx: u32,
    pub htt_bad: u32,
    pub rx_data: u32,
    pub rx_eapol: u32,
    pub rx_dropped_unauth: u32,
    pub rx_dropped_not_ours: u32,
    pub rx_dropped_echo: u32,
    /// EAPOL to neither our address nor the PAE group address
    /// (`ieee80211_frame_allowed`).
    pub rx_dropped_eapol_da: u32,
    /// A Protected MPDU the hardware did not decrypt
    /// (`ieee80211_rx_h_decrypt`; NARF has no software data decryption).
    pub rx_dropped_undecrypted: u32,
    /// Unprotected data while a key for it is installed
    /// (`ieee80211_drop_unencrypted` → `RX_DROP_U_PORT_CONTROL`).
    pub rx_dropped_unencrypted: u32,
    /// A four-address frame without `use_4addr`, or on an AP
    /// (`RX_DROP_U_UNEXPECTED_STA_4ADDR` / `_UNEXPECTED_4ADDR`).
    pub rx_dropped_4addr: u32,
    /// ToDS / FromDS not valid for the interface type
    /// (`ieee80211_data_to_8023_exthdr` → `RX_DROP_U_INVALID_8023`).
    pub rx_dropped_invalid_8023: u32,
    /// A `use_4addr` station's three-address frame not to its address that
    /// is not EAPOL (`RX_DROP_U_NOT_PORT_CONTROL`).
    pub rx_dropped_not_port_control: u32,
    pub rx_dropped_short: u32,
    pub rx_queue_full: u32,
    pub tx_data: u32,
    pub tx_eapol: u32,
    /// Directed Null / QoS Null AP-liveness probes.
    pub tx_nullfunc: u32,
    pub tx_failed: u32,
    /// Frames dropped from the TX queues (`fq` overlimit, purge).
    pub tx_queue_dropped: u32,
    pub tx_completed: u32,
    /// `ieee80211_tx_status_ext` outcomes of completed MSDUs.
    pub tx_status_acked: u32,
    pub tx_status_noack: u32,
    pub tx_status_dropped: u32,
    /// Aggregate retries reported in TQM TX completions
    /// (`HAL_WBM_RELEASE_INFO1_TRANSMIT_COUNT - 1`).
    pub tx_retries: u32,
    pub mgmt_tx: u32,
    pub mgmt_tx_done: u32,
    pub mgmt_tx_unknown: u32,
    pub reo_status: u32,
    /// `ab->stats.fw_crash_counter`.
    pub fw_crash_counter: u32,
    /// Recoveries that brought the device back.
    pub recoveries: u32,
    /// Monitor frames of a pdev with no started monitor vdev, or beyond
    /// the vdev's monitor queue.
    pub mon_rx_unrouted: u32,
    pub mon_rx_queue_full: u32,
    /// `WMI_PDEV_CTL_FAILSAFE_CHECK_EVENTID` reports, and the last
    /// `ctl_failsafe_status` (non-zero = TX power capped at 10 dBm).
    pub ctl_failsafe_events: u32,
    pub ctl_failsafe_status: u32,
}

/// `ath11k_core_reset`'s bookkeeping (`fail_cont_count`,
/// `reset_fail_timeout`), kept across recoveries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResetState {
    /// Recoveries that failed in a row.
    pub fail_cont_count: u32,
    /// No further reset before this (ms) once `fail_cont_count` reached
    /// `ATH11K_RESET_MAX_FAIL_COUNT_FIRST`.
    pub reset_fail_timeout: u64,
}

/// `ar->txmgmt_idr` + `num_pending_mgmt_tx`.
#[derive(Debug, Default)]
pub struct MgmtTx {
    /// The DMA extent and owning vdev.  WMI completion carries only a
    /// descriptor id, so retaining the owner is necessary to wake the right
    /// concurrent MAC instance.
    pub bufs: Idr<MgmtTxBuf>,
    pub pending: u32,
}

#[derive(Debug)]
pub struct MgmtTxBuf {
    _mem: DmaMem,
    vdev_id: u32,
}

/// The core + DP + station state after bring-up (`struct ath11k_base` /
/// `struct ath11k` as the running driver sees them).
#[allow(missing_debug_implementations)]
pub struct Rt<Io: RtIo, Irq: DpIrq, Q: RtQmi> {
    pub core: alloc::boxed::Box<Ath11kCore<CeHif<Io, Irq>, Q>>,
    pub dp: Dp,
    /// The three independently addressable vdev slots NARF currently admits.
    /// Entry index always equals its WMI `vdev_id`.
    pub vdevs: Vec<VdevRuntime>,
    pub mgmt: MgmtTx,
    /// Original host skb/charge owners released by actual TX terminal paths.
    host_tx_done: VecDeque<super::txq::HostTxTag>,
    pub stats: RtStats,
    /// `mon_reap_timer` armed (next expiry).
    pub mon_reap_at: Option<u64>,
    /// `(mac_id, vdev_id)` of each pdev whose monitor vdev is started
    /// (`ar->monitor_vdev_id` with `ATH11K_FLAG_MONITOR_STARTED`).
    pub monitor_vdevs: Vec<(u32, u32)>,
    /// `ath11k_wow_op_suspend` completed the MHI-M3 handoff.  While set,
    /// the runtime must not poll CE/DP rings or run their shadow timers:
    /// their MMIO writes are invalid until `ath11k_hif_resume` restores M0.
    wowlan_suspended: bool,
    /// Whether the monitor-status reap timer was active immediately before
    /// the WoW handoff.  Its deadline is restarted, rather than replayed,
    /// after MHI resumes.
    wowlan_mon_reap_active: bool,
    /// Ext groups left scheduled after filling or deferring their RX poll.
    /// Their next poll is not a fresh interrupt.
    napi_scheduled: u32,
    /// First group deferred by the last step bound. Earlier busy rings
    /// cannot consume every later pass before higher groups run.
    napi_next_group: usize,
    qmi_service_at: u64,
    /// A firmware crash / restart the transport reported, not yet acted
    /// on.
    pub fw_notice: Option<FwNotice>,
    /// `ATH11K_FLAG_CRASH_FLUSH`: waits end, WMI / DP sends fail with
    /// `-ESHUTDOWN` until the restart.
    pub crash_flush: bool,
    pub reset: ResetState,
    /// WMI events are routed here before an individual `Port` consumes one.
    /// A WMI event for vdev 1 must not be consumed and discarded by a task
    /// currently waiting on vdev 0.
    events: Vec<VecDeque<Vec<u8>>>,
    tx_power_stats: Arc<IrqSafeSpinLock<super::fw_stats::State>>,
    /// Radio-wide radar-detector record (shared with [`Shared`] so it and
    /// its `dfs_block_radar_events` switch survive recovery).
    radar: Arc<IrqSafeSpinLock<super::mac::diag::RadarDiagnostics>>,
    /// Published Rt/Dp counter snapshot for the debugfs stats files
    /// (`stats_debugfs`), retained by [`Shared`] across recovery.
    stats_cell: super::stats_debugfs::StatsCell,
    /// `ar->thermal` (`ath11k_thermal_event_temperature` fills it).
    pub thermal: Thermal,
}

/// A synchronous port call, applied at the next locked step.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SyncOp {
    MgmtTxDone(u32),
    VdevTxAttach {
        vdev_id: u32,
        addr: [u8; 6],
        ap: bool,
    },
    ApStarted {
        vdev_id: u32,
        bssid: [u8; 6],
        privacy: bool,
    },
    ApStopped {
        vdev_id: u32,
    },
    ApChannelSwitching {
        vdev_id: u32,
        blocked: bool,
    },
    ApDfsCac {
        vdev_id: u32,
        running: bool,
    },
    ApStationAdded {
        vdev_id: u32,
        addr: [u8; 6],
        wme: bool,
    },
    ApStationRemoved {
        vdev_id: u32,
        addr: [u8; 6],
    },
    ApGroupKey {
        vdev_id: u32,
        installed: bool,
    },
    PeerCleanup {
        vdev_id: u32,
        addr: [u8; 6],
    },
    SetAuthorized {
        vdev_id: u32,
        addr: [u8; 6],
        on: bool,
    },
    StaWme {
        vdev_id: u32,
        addr: [u8; 6],
        wme: bool,
    },
    StaFourAddr {
        vdev_id: u32,
        enabled: bool,
    },
    FragsFlush {
        vdev_id: u32,
        addr: [u8; 6],
    },
}

fn is_multicast(a: &[u8]) -> bool {
    a[0] & 1 != 0
}

/// `pae_group_addr` of `ieee80211_frame_allowed` (IEEE 802.1X PAE group
/// address 01-80-C2-00-00-03).
pub const PAE_GROUP_ADDR: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x03];

type RetainedCore<Io, Irq, Q> = alloc::boxed::Box<Ath11kCore<CeHif<Io, Irq>, Q>>;
type RecoverySetup<Io, Irq, Q> = (RetainedCore<Io, Irq, Q>, alloc::boxed::Box<DpHooks>);

impl<Io: RtIo, Irq: DpIrq, Q: RtQmi> Rt<Io, Irq, Q> {
    /// A runtime over a ready core and its DP.
    #[inline(never)]
    pub fn new(core: Ath11kCore<CeHif<Io, Irq>, Q>, dp: Dp) -> Self {
        Self::from_retained_core(alloc::boxed::Box::new(core), dp)
    }

    // Recovery already owns this same core allocation. Retain it while
    // rebuilding the smaller runtime rather than copying the core twice.
    #[inline(never)]
    fn from_retained_core(core: RetainedCore<Io, Irq, Q>, dp: Dp) -> Self {
        let own = core.mac_addr.unwrap_or_default();
        let mut vdevs = Vec::with_capacity(WCN6855_MAX_VDEVS);
        for _ in 0..WCN6855_MAX_VDEVS {
            vdevs.push(VdevRuntime {
                link: LinkState {
                    own,
                    ..LinkState::default()
                },
                ..VdevRuntime::default()
            });
        }
        let mut events = Vec::with_capacity(WCN6855_MAX_VDEVS);
        for _ in 0..WCN6855_MAX_VDEVS {
            events.push(VecDeque::new());
        }
        Rt {
            core,
            dp,
            vdevs,
            mgmt: MgmtTx::default(),
            host_tx_done: VecDeque::new(),
            stats: RtStats::default(),
            mon_reap_at: None,
            monitor_vdevs: Vec::new(),
            wowlan_suspended: false,
            wowlan_mon_reap_active: false,
            napi_scheduled: 0,
            napi_next_group: 0,
            qmi_service_at: 0,
            fw_notice: None,
            crash_flush: false,
            reset: ResetState::default(),
            events,
            tx_power_stats: Arc::new(IrqSafeSpinLock::new(super::fw_stats::State::default())),
            radar: Arc::new(IrqSafeSpinLock::new(
                super::mac::diag::RadarDiagnostics::default(),
            )),
            stats_cell: super::stats_debugfs::new_cell(),
            thermal: Thermal::default(),
        }
    }

    pub(crate) fn vdev(&self, vdev_id: u32) -> Option<&VdevRuntime> {
        self.vdevs.get(vdev_id as usize)
    }

    pub(crate) fn vdev_mut(&mut self, vdev_id: u32) -> Option<&mut VdevRuntime> {
        self.vdevs.get_mut(vdev_id as usize)
    }

    pub fn now_ms(&self) -> u64 {
        (self.core.hif.clock)()
    }

    /// The mac layer's view of the device (`ath11k_mac_register` inputs).
    pub fn device_caps(&self) -> Result<DeviceCaps, TransportError> {
        device_caps(&self.core)
    }

    /// The mac layer's view of one radio of a multi-pdev part
    /// ([`device_caps_for`]).
    pub fn device_caps_for(&self, pdev_id: u32) -> Result<DeviceCaps, TransportError> {
        device_caps_for(&self.core, pdev_id)
    }

    /// `ath11k_mac_allocate`'s radio list, shared by [`start_pci`] and
    /// [`start_ahb`]: one `(mac_id, caps)` per allocated pdev, in
    /// allocation order. A single-pdev core takes the legacy device-MAC
    /// caps ([`Self::device_caps`]) and its failure is returned (the
    /// caller strands the runtime). On a multi-pdev core a radio whose
    /// caps fail is logged and skipped: its MAC address is unknowable
    /// without the READY extra addresses, and the other radios still
    /// come up. Returns `(single, radios)`.
    ///
    /// The DP `mac_id` is the pdev *index* (`ath11k_dp_pdev_alloc` /
    /// `ath11k_mac_allocate` walk `ab->pdevs[i]` with `mac_id = i`), while
    /// [`Self::device_caps_for`] selects by the firmware's `pdev_id`
    /// (`ath11k_pull_mac_phy_cap_svc_ready_ext`: `pdev->pdev_id =
    /// mac_phy_caps->pdev_id`, 1-based on multi-pdev firmware), so the
    /// index is resolved through SERVICE_READY_EXT's pdev list first.
    pub fn pdev_radios(&self) -> Result<(bool, Vec<(u32, DeviceCaps)>), TransportError> {
        let pdevs = self.dp.pdev_mac_ids();
        let single = pdevs.len() <= 1;
        let mut radios = Vec::new();
        for mac_id in pdevs {
            if single {
                radios.push((mac_id, self.device_caps()?));
                continue;
            }
            let fw_pdev = self
                .core
                .svc_ext
                .as_ref()
                .and_then(|e| e.pdevs.get(mac_id as usize))
                .map(|p| p.pdev_id);
            let Some(fw_pdev) = fw_pdev else {
                log(format_args!(
                    "ath11k mac register: radio pdev {} skipped: no SERVICE_READY_EXT pdev",
                    mac_id
                ));
                continue;
            };
            match self.device_caps_for(fw_pdev) {
                Ok(c) => radios.push((mac_id, c)),
                Err(e) => log(format_args!(
                    "ath11k mac register: radio pdev {} skipped: step {} detail {:#x} (-{})",
                    mac_id, e.step, e.detail, e.errno
                )),
            }
        }
        Ok((single, radios))
    }

    fn apply(&mut self, op: SyncOp) {
        let now = self.now_ms();
        match op {
            SyncOp::MgmtTxDone(id) => {
                // wmi_process_mgmt_tx_comp: idr_find + idr_remove +
                // dma_unmap; num_pending_mgmt_tx--.
                if self.mgmt.bufs.remove(id).is_some() {
                    self.mgmt.pending = self.mgmt.pending.saturating_sub(1);
                    self.stats.mgmt_tx_done += 1;
                } else {
                    self.stats.mgmt_tx_unknown += 1;
                }
            }
            SyncOp::VdevTxAttach { vdev_id, addr, ap } => {
                // ath11k_dp_vdev_tx_attach + ath11k_dp_update_vdev_search
                // (pdev 0; WCN6855 has no HTT peer map v2).
                let htt_peer_map_v2 = self.dp.cfg.htt_peer_map_v2;
                let Some(vdev) = self.vdev_mut(vdev_id) else {
                    return;
                };
                vdev.link.vif = Some(if ap {
                    VifTx::attach_ap(vdev_id as u8, 0)
                } else {
                    VifTx::attach(vdev_id as u8, 0, htt_peer_map_v2)
                });
                vdev.link.own = addr;
                vdev.ap_configured = ap;
                vdev.ap = None;
            }
            SyncOp::ApStarted {
                vdev_id,
                bssid,
                privacy,
            } => {
                if let Some(vdev) = self.vdev_mut(vdev_id).filter(|vdev| vdev.ap_configured) {
                    vdev.ap = Some(ApTxState {
                        vdev_id,
                        bssid,
                        privacy,
                        ..ApTxState::default()
                    });
                }
            }
            SyncOp::ApStopped { vdev_id } => {
                if let Some(vdev) = self
                    .vdev_mut(vdev_id)
                    .filter(|vdev| vdev.ap.as_ref().is_some_and(|ap| ap.vdev_id == vdev_id))
                {
                    vdev.ap = None;
                    // A failed CSA tears the AP down; do not leave the
                    // per-vif queue-stop bit behind for its next start.
                    vdev.txq.wake(TxQueues::vif_queues(), txq::reason::CSA);
                    vdev.txq.wake(TxQueues::vif_queues(), txq::reason::DFS_CAC);
                }
            }
            SyncOp::ApChannelSwitching { vdev_id, blocked } => {
                if let Some(vdev) = self
                    .vdev_mut(vdev_id)
                    .filter(|vdev| vdev.ap.as_ref().is_some_and(|ap| ap.vdev_id == vdev_id))
                {
                    if blocked {
                        vdev.txq.stop(TxQueues::vif_queues(), txq::reason::CSA);
                    } else {
                        vdev.txq.wake(TxQueues::vif_queues(), txq::reason::CSA);
                    }
                }
            }
            SyncOp::ApDfsCac { vdev_id, running } => {
                if let Some(vdev) = self
                    .vdev_mut(vdev_id)
                    .filter(|vdev| vdev.ap.as_ref().is_some_and(|ap| ap.vdev_id == vdev_id))
                {
                    if running {
                        vdev.txq.stop(TxQueues::vif_queues(), txq::reason::DFS_CAC);
                    } else {
                        vdev.txq.wake(TxQueues::vif_queues(), txq::reason::DFS_CAC);
                    }
                }
            }
            SyncOp::ApStationAdded { vdev_id, addr, wme } => {
                if let Some(ap) = self
                    .vdev_mut(vdev_id)
                    .and_then(|vdev| vdev.ap.as_mut())
                    .filter(|ap| ap.vdev_id == vdev_id)
                {
                    if let Some(peer) = ap.peers.iter_mut().find(|peer| peer.addr == addr) {
                        peer.wme = wme;
                    } else {
                        ap.peers.push(ApTxPeer {
                            addr,
                            wme,
                            authorized: false,
                            ptk: false,
                            seq: SeqState::default(),
                            tx_packets: 0,
                            tx_retries: 0,
                            tx_failed: 0,
                            rx_packets: 0,
                            last_tx_rate: None,
                            tx_duration_us: 0,
                            last_ppdu_signal_dbm: None,
                            ppdu_rssi_ewma: None,
                            ppdu_signal_avg_dbm: None,
                            chain_signal_dbm: [None; RX_PPDU_MAX_CHAINS],
                            rx_duration_us: 0,
                        });
                    }
                }
            }
            SyncOp::ApStationRemoved { vdev_id, addr } => {
                if let Some(ap) = self
                    .vdev_mut(vdev_id)
                    .and_then(|vdev| vdev.ap.as_mut())
                    .filter(|ap| ap.vdev_id == vdev_id)
                {
                    ap.peers.retain(|peer| peer.addr != addr);
                }
            }
            SyncOp::ApGroupKey { vdev_id, installed } => {
                if let Some(ap) = self
                    .vdev_mut(vdev_id)
                    .and_then(|vdev| vdev.ap.as_mut())
                    .filter(|ap| ap.vdev_id == vdev_id)
                {
                    ap.gtk_installed = installed;
                }
            }
            SyncOp::PeerCleanup { vdev_id, addr } => {
                let hif = &mut self.core.hif;
                if let Err(e) =
                    self.dp
                        .peer_cleanup(&mut hif.ce.hal, &hif.io, vdev_id as u8, &addr, now)
                {
                    // ath11k_dp_peer_cleanup: "failed to lookup peer".
                    log(format_args!(
                        "dp peer cleanup: step {} (-{})",
                        e.step, e.errno
                    ));
                }
            }
            SyncOp::SetAuthorized { vdev_id, addr, on } => {
                if let Some(vdev) = self.vdev_mut(vdev_id) {
                    if vdev.link.bss == Some(addr) {
                        vdev.link.authorized = on;
                    }
                    if let Some(peer) = vdev
                        .ap
                        .as_mut()
                        .and_then(|ap| ap.peers.iter_mut().find(|peer| peer.addr == addr))
                    {
                        peer.authorized = on;
                    }
                }
            }
            SyncOp::StaWme { vdev_id, addr, wme } => {
                if let Some(vdev) = self.vdev_mut(vdev_id) {
                    if vdev.link.bss == Some(addr) {
                        vdev.link.wme = wme;
                    }
                }
            }
            SyncOp::StaFourAddr { vdev_id, enabled } => {
                if let Some(vdev) = self.vdev_mut(vdev_id) {
                    vdev.link.four_addr = enabled;
                }
                if enabled {
                    // `ieee80211_send_4addr_nullfunc`: best effort, no
                    // control-path waiter. The builder selects the exact
                    // 30-byte FromDS|ToDS Null frame from the state above.
                    if let Ok(id) = self.tx_nullfunc_status_for(vdev_id) {
                        if let Some(vdev) = self.vdev_mut(vdev_id) {
                            // Fire-and-forget owner: release on terminal TX,
                            // never leave an uncollectable reserved status ID.
                            vdev.abandon_ack_status(id);
                        }
                    }
                }
            }
            SyncOp::FragsFlush { vdev_id, addr } => {
                let hif = &mut self.core.hif;
                self.dp
                    .peer_frags_flush(&mut hif.ce.hal, &hif.io, vdev_id as u8, &addr);
            }
        }
    }

    /// HTT T2H for the DP (`ath11k_dp_htt_htc_t2h_msg_handler`).
    fn route_htt(&mut self) {
        while let Some(m) = self.core.take_htt() {
            self.stats.htt_rx += 1;
            if self.dp.htt_t2h_msg_handler(&m).is_err() {
                self.stats.htt_bad += 1;
            }
            while let Some(ppdu) = self.dp.take_ppdu_stats() {
                self.ppdu_stats_one(ppdu);
            }
        }
    }

    /// Apply one PPDU after the DP's bounded fragment window has closed it.
    /// This is `ath11k_htt_update_ppdu_stats` / its per-peer updater: only a
    /// valid user-rate TLV refreshes the station's rate and FES airtime, and
    /// MU users each receive the same physical PPDU duration.
    fn ppdu_stats_one(&mut self, ppdu: HttPpduStats) {
        for user in ppdu.users {
            let Some(rate) = user.rate.and_then(ppdu_rate_info) else {
                continue;
            };
            let Some(peer) = self.dp.peer_by_id(user.peer_id).copied() else {
                continue;
            };
            let vdev_id = peer.vdev_id as u32;
            let duration = ppdu.tx_duration_us.unwrap_or_default() as u64;
            let bss_peer = self
                .vdev(vdev_id)
                .is_some_and(|vdev| vdev.link.bss == Some(peer.addr));
            if bss_peer {
                if let Some(vdev) = self.vdev_mut(vdev_id) {
                    vdev.link.last_ppdu_tx_rate = Some(rate);
                    vdev.link.tx_duration_us = vdev.link.tx_duration_us.saturating_add(duration);
                }
                continue;
            }
            if let Some(ap_peer) = self
                .vdev_mut(vdev_id)
                .and_then(|vdev| vdev.ap.as_mut())
                .filter(|ap| ap.vdev_id == vdev_id)
                .and_then(|ap| ap.peers.iter_mut().find(|known| known.addr == peer.addr))
            {
                ap_peer.last_tx_rate = Some(rate);
                ap_peer.tx_duration_us = ap_peer.tx_duration_us.saturating_add(duration);
            }
        }
    }

    /// Apply the peer-facing subset of a completed monitor-status PPDU.
    /// This is `ath11k_dp_rx_update_peer_stats` after
    /// `ath11k_hal_rx_parse_mon_status`: PPDU duration is charged even when
    /// RSSI is zero, combined RSSI updates the raw EWMA, and chain values are
    /// reported only by firmware that explicitly supplies dBm values.
    fn drain_rx_ppdu_stats(&mut self) {
        while let Some(ppdu) = self.dp.take_rx_ppdu_stats() {
            self.rx_ppdu_stats_one(ppdu);
        }
    }

    fn rx_ppdu_stats_one(&mut self, ppdu: RxPpduStats) {
        let Some(peer) = self.dp.peer_by_id(ppdu.peer_id).copied() else {
            return;
        };
        let db2dbm = self
            .core
            .svc_map
            .test(super::wmi_ids::WMI_TLV_SERVICE_HW_DB2DBM_CONVERSION_SUPPORT);
        let duration = ppdu.rx_duration_us.unwrap_or_default() as u64;
        let chain_signal_dbm = if db2dbm {
            ppdu.rssi_chain_pri20
                .map(|rssi| rssi.and_then(ppdu_chain_rssi_dbm))
        } else {
            [None; RX_PPDU_MAX_CHAINS]
        };
        let vdev_id = peer.vdev_id as u32;
        let bss_peer = self
            .vdev(vdev_id)
            .is_some_and(|vdev| vdev.link.bss == Some(peer.addr));
        if bss_peer {
            if let Some(vdev) = self.vdev_mut(vdev_id) {
                vdev.link.rx_duration_us = vdev.link.rx_duration_us.saturating_add(duration);
                let raw = ppdu.rssi_comb.unwrap_or_default();
                vdev.link.last_ppdu_signal_dbm = (raw != 0).then(|| ppdu_rssi_dbm(raw, db2dbm));
                ppdu_rssi_ewma_add(&mut vdev.link.ppdu_rssi_ewma, raw);
                vdev.link.ppdu_signal_avg_dbm =
                    ppdu_rssi_ewma_dbm(vdev.link.ppdu_rssi_ewma, db2dbm);
                vdev.link.chain_signal_dbm = chain_signal_dbm;
            }
            return;
        }
        if let Some(ap_peer) = self
            .vdev_mut(vdev_id)
            .and_then(|vdev| vdev.ap.as_mut())
            .filter(|ap| ap.vdev_id == vdev_id)
            .and_then(|ap| ap.peers.iter_mut().find(|known| known.addr == peer.addr))
        {
            ap_peer.rx_duration_us = ap_peer.rx_duration_us.saturating_add(duration);
            let raw = ppdu.rssi_comb.unwrap_or_default();
            ap_peer.last_ppdu_signal_dbm = (raw != 0).then(|| ppdu_rssi_dbm(raw, db2dbm));
            ppdu_rssi_ewma_add(&mut ap_peer.ppdu_rssi_ewma, raw);
            ap_peer.ppdu_signal_avg_dbm = ppdu_rssi_ewma_dbm(ap_peer.ppdu_rssi_ewma, db2dbm);
            ap_peer.chain_signal_dbm = chain_signal_dbm;
        }
    }

    /// Deliver one decapsulated AP/GO MSDU (mac80211's AP RX:
    /// `ieee80211_rx_h_decrypt`, then `ieee80211_frame_allowed`). Any known
    /// associated client may send EAPOL to our address or the PAE group
    /// address while its controlled port is closed and whatever its
    /// protection; other traffic requires that client's authorization and,
    /// once a key exists for it, hardware decryption. Unlike station RX,
    /// an AP accepts an arbitrary Ethernet destination for data so
    /// bridging/routing can decide whether the frame stays local or leaves
    /// another interface.
    fn rx_ap_msdu(&mut self, vdev_id: u32, peer: DpPeer, m: RxMsdu) {
        let RxMsdu {
            frame: f,
            hdr,
            decrypted,
            csum_ok,
            ..
        } = m;
        if f.len() < ETH_HLEN {
            self.stats.rx_dropped_short += 1;
            return;
        }
        let Some((bssid, authorized, ptk, gtk)) = self.vdev(vdev_id).and_then(|vdev| {
            let ap = vdev.ap.as_ref().filter(|ap| ap.vdev_id == vdev_id)?;
            let station = ap.peers.iter().find(|station| station.addr == peer.addr)?;
            Some((ap.bssid, station.authorized, station.ptk, ap.gtk_installed))
        }) else {
            self.stats.rx_dropped_not_ours += 1;
            return;
        };
        // ieee80211_rx_h_data: a four-address frame on an AP is
        // RX_DROP_U_UNEXPECTED_4ADDR (hostapd's unexpected-4addr event is
        // not modelled: NARF has no WDS AP).
        if hdr.has_a4() {
            self.stats.rx_dropped_4addr += 1;
            return;
        }
        // ieee80211_accept_frame / ieee80211_data_to_8023_exthdr (AP):
        // client data is ToDS, to our BSSID (or broadcast).
        if hdr.fc & (IEEE80211_FCTL_TODS | IEEE80211_FCTL_FROMDS) != IEEE80211_FCTL_TODS {
            self.stats.rx_dropped_invalid_8023 += 1;
            return;
        }
        if hdr.addr1 != bssid && hdr.addr1 != [0xff; 6] {
            self.stats.rx_dropped_not_ours += 1;
            return;
        }
        // A locally transmitted group frame can return through the receive
        // path. Never hand that echo to the bridge again.
        if f[6..12] == bssid {
            self.stats.rx_dropped_echo += 1;
            return;
        }
        if rx_undecrypted(&hdr, decrypted) {
            self.stats.rx_dropped_undecrypted += 1;
            return;
        }
        let eapol = u16::from_be_bytes([f[12], f[13]]) == ETH_P_PAE;
        if eapol {
            // ieee80211_frame_allowed: `ieee80211_is_our_addr` (the AP's
            // vif address is its BSSID) or the PAE group address.
            if f[0..6] != bssid && f[0..6] != PAE_GROUP_ADDR {
                self.stats.rx_dropped_eapol_da += 1;
                return;
            }
        } else if !authorized {
            self.stats.rx_dropped_unauth += 1;
            return;
        } else if rx_unencrypted_with_key(&hdr, decrypted, ptk, gtk) {
            // rx->key: the client's PTK for unicast addr1, else the AP's
            // GTK (`rx->link->gtk[]`).
            self.stats.rx_dropped_unencrypted += 1;
            return;
        }
        let index = vdev_id as usize;
        if index >= self.vdevs.len() {
            self.stats.rx_dropped_not_ours += 1;
            return;
        }
        let vdev = &mut self.vdevs[index];
        if vdev.link.data_rx.len() >= RX_QUEUE_MAX {
            self.stats.rx_queue_full += 1;
            return;
        }
        if eapol {
            self.stats.rx_eapol += 1;
        } else {
            self.stats.rx_data += 1;
        }
        if let Some(station) = vdev.ap.as_mut().and_then(|ap| {
            ap.peers
                .iter_mut()
                .find(|station| station.addr == peer.addr)
        }) {
            station.rx_packets = station.rx_packets.saturating_add(1);
        }
        vdev.link.data_rx.push_back((f, csum_ok));
    }

    /// Classify one delivered MSDU (mac80211 RX for a station:
    /// `ieee80211_accept_frame`, `ieee80211_rx_h_decrypt` (a Protected
    /// frame the hardware did not decrypt is dropped),
    /// `ieee80211_data_to_8023`'s echo check, `ieee80211_frame_allowed` —
    /// EAPOL only to our address or the PAE group address, whatever its
    /// protection; everything else through `ieee80211_802_1x_port_control`
    /// and `ieee80211_drop_unencrypted` — then
    /// `ieee80211_deliver_skb_to_local_stack`: the control port protocol
    /// goes to the supplicant (`control_port_over_nl80211`), the rest to
    /// the stack). Which EAPOL source the supplicant accepts is its own
    /// rule (wpa_supplicant's `last_eapol_matches_bssid`; `mac.rs`).
    pub(super) fn rx_msdu(&mut self, m: RxMsdu) {
        // ath11k_dp_rx_deliver_msdu: `ath11k_dp_rx_h_find_peer` again
        // (peer id, else addr2) for the station mac80211 receives on. A
        // WBM `DESC_ADDR_ZERO` MSDU has no peer id and is found by addr2;
        // without a station mac80211 drops the data frame.
        let Some(peer) = self.dp.rx_find_peer(m.peer_id, m.addr2).copied() else {
            self.stats.rx_dropped_not_ours += 1;
            return;
        };
        let vdev_id = peer.vdev_id as u32;
        // Linux rx.c skips interfaces that are no longer running. A stale
        // firmware peer must not refill a detached vif's handoff queue.
        if self
            .vdev(vdev_id)
            .is_none_or(|vdev| vdev.link.vif.is_none())
        {
            self.stats.rx_dropped_not_ours += 1;
            return;
        }
        if self.vdev(vdev_id).is_some_and(|vdev| vdev.ap.is_some()) {
            self.rx_ap_msdu(vdev_id, peer, m);
            return;
        }
        let RxMsdu {
            frame: f,
            hdr,
            decrypted,
            csum_ok,
            rate_info,
            ..
        } = m;
        if f.len() < ETH_HLEN {
            self.stats.rx_dropped_short += 1;
            return;
        }
        let index = vdev_id as usize;
        if index >= self.vdevs.len() {
            self.stats.rx_dropped_not_ours += 1;
            return;
        }
        // mac80211's `rx->key` candidates: the AP's PTK (`sta->ptk[]`) and
        // the vif's GTK (`link->gtk[]`), which ath11k installs on the BSS
        // peer.
        let bss = self.vdevs[index].link.bss;
        let ptk = self.vdevs[index].link.ptk && bss == Some(peer.addr);
        let gtk = bss
            .and_then(|bss| {
                self.dp
                    .peers
                    .iter()
                    .find(|p| p.vdev_id == peer.vdev_id && p.addr == bss)
            })
            .is_some_and(|p| self.dp.group_rx_key_installed(p.peer_id));
        let vdev = &mut self.vdevs[index];
        let own = vdev.link.own;
        let (da, sa) = (&f[0..6], &f[6..12]);
        // ieee80211_accept_frame (STATION): a group addr1, else our address.
        if !hdr.group_addressed() && hdr.addr1 != own {
            self.stats.rx_dropped_not_ours += 1;
            return;
        }
        // __ieee80211_data_to_8023: four-address frames only with
        // `use_4addr` (else RX_DROP_U_UNEXPECTED_STA_4ADDR); a
        // `use_4addr` station takes a three-address frame not addressed
        // to it only as the control port protocol.
        let mut port_control_only = false;
        if vdev.link.four_addr != hdr.has_a4() {
            if !vdev.link.four_addr {
                self.stats.rx_dropped_4addr += 1;
                return;
            }
            port_control_only = hdr.addr1 != own;
        }
        // ieee80211_data_to_8023_exthdr (STATION): ToDS alone is an AP's
        // frame; FromDS group frames from our own SA are our transmissions
        // relayed back by the AP.
        match hdr.fc & (IEEE80211_FCTL_TODS | IEEE80211_FCTL_FROMDS) {
            IEEE80211_FCTL_TODS => {
                self.stats.rx_dropped_invalid_8023 += 1;
                return;
            }
            IEEE80211_FCTL_FROMDS if is_multicast(da) && sa == own => {
                self.stats.rx_dropped_echo += 1;
                return;
            }
            _ => {}
        }
        // `ath11k_dp_rx_h_rate` receives PHY data with every fast-RX
        // descriptor. Keep it only for the BSS peer after the local-address
        // checks, so another peer or a relayed echo cannot alter STA_INFO.
        if vdev.link.bss == Some(peer.addr) {
            vdev.link.last_rx_rate = Some(rate_info);
        }
        if rx_undecrypted(&hdr, decrypted) {
            self.stats.rx_dropped_undecrypted += 1;
            return;
        }
        let eapol = u16::from_be_bytes([f[12], f[13]]) == ETH_P_PAE;
        if port_control_only && !eapol {
            // RX_DROP_U_NOT_PORT_CONTROL
            self.stats.rx_dropped_not_port_control += 1;
            return;
        }
        if eapol {
            if da != own && da != PAE_GROUP_ADDR {
                self.stats.rx_dropped_eapol_da += 1;
                return;
            }
            self.stats.rx_eapol += 1;
            if vdev.link.eapol_rx.len() >= EAPOL_QUEUE_MAX {
                vdev.link.eapol_rx.pop_front();
            }
            vdev.link.eapol_rx.push_back((f, decrypted));
        } else if !vdev.link.authorized {
            self.stats.rx_dropped_unauth += 1;
        } else if rx_unencrypted_with_key(&hdr, decrypted, ptk, gtk) {
            self.stats.rx_dropped_unencrypted += 1;
        } else {
            if vdev.link.data_rx.len() >= RX_QUEUE_MAX {
                self.stats.rx_queue_full += 1;
                return;
            }
            self.stats.rx_data += 1;
            vdev.link.data_rx.push_back((f, csum_ok));
        }
    }

    /// Hand each monitor frame to its pdev's started monitor vdev
    /// (`ath11k_dp_rx_deliver_msdu` of an `RX_FLAG_ONLY_MONITOR` skb).
    fn route_monitor_rx(&mut self) {
        for f in self.dp.take_mon_rx() {
            let Some(vdev_id) = self
                .monitor_vdevs
                .iter()
                .find(|(mac_id, _)| *mac_id == f.mac_id)
                .map(|(_, v)| *v)
            else {
                self.stats.mon_rx_unrouted += 1;
                continue;
            };
            match self.vdev_mut(vdev_id) {
                Some(vdev) if vdev.monitor_rx.len() < super::dp_mon::MON_RX_QUEUE_MAX => {
                    vdev.monitor_rx.push_back(f);
                }
                Some(_) => self.stats.mon_rx_queue_full += 1,
                None => self.stats.mon_rx_unrouted += 1,
            }
        }
    }

    fn handle_dp_output(&mut self, out: DpServiceOutput, now: u64) {
        for m in out.rx {
            self.rx_msdu(m);
        }
        // Buffers are released inside the completion handler; each MSDU's
        // status goes to ieee80211_tx_status_ext.
        self.stats.tx_completed += out.tx_done.len() as u32;
        for c in &out.tx_done {
            self.host_tx_complete(c.host);
            self.tx_status_one(c, now);
        }
        if !out.reo_status.is_empty() {
            self.stats.reo_status += out.reo_status.len() as u32;
            let hif = &mut self.core.hif;
            self.dp
                .reo_status_handler(&mut hif.ce.hal, &hif.io, &out.reo_status, now);
        }
    }

    /// Publish the counter pair the debugfs stats files render
    /// (`stats_debugfs`): the read side cannot take this runtime's
    /// async mutex, so each pass leaves a snapshot behind.
    fn publish_stats(&self) {
        *self.stats_cell.lock() = super::stats_debugfs::StatsSnapshot {
            rt: self.stats,
            dp: self.dp.stats.clone(),
        };
    }

    /// One service pass: the CE tasklet work (+ HTC / WMI / HTT
    /// routing), every DP ext group's NAPI poll (the interrupting ones
    /// first counted, all of them polled — the poll fallback), the DP
    /// shadow timers, the monitor-status reap timer, and the QMI
    /// transport. Synchronous.
    pub fn service(&mut self) {
        self.stats.passes += 1;
        for vdev in &mut self.vdevs {
            vdev.reap_ack_waiters();
        }
        if self.wowlan_suspended {
            // Linux stopped CE/DP shadow timers and disabled their IRQs
            // before entering M3.  Do not let NARF's poll fallback turn a
            // quiet WoW transport back into regular MMIO traffic.
            self.publish_stats();
            return;
        }
        let now = self.now_ms();
        let ce_pending = self.core.hif.irq.take_pending();
        {
            let hif = &mut self.core.hif;
            hif.ce.service(&hif.io, ce_pending);
        }
        self.core.drain_rx();
        self.route_htt();

        self.dp.now_ms = now;
        let mask = *self.dp.cfg.hw.ring_mask;
        let pending = self.core.hif.irq.take_dp_pending();
        let was_scheduled = core::mem::take(&mut self.napi_scheduled);
        let mut still_scheduled = 0u32;
        // Linux gives each ext group's NAPI owner its own bounded RX
        // allowance before handing packets upward. NARF multiplexes all
        // groups under one runtime lock, so each group keeps that
        // allowance and DP_SERVICE_BUDGET bounds the whole locked step.
        // Resume at a group the step bound deferred; a hot low group
        // cannot starve RX. A completed Linux NAPI batch is delivered
        // before that owner polls again. Our other TX/control callers
        // share this service entrypoint: any prior Ethernet delivery
        // batch must drain before another RX allowance is admitted.
        // TX/CE/WMI retain progress at zero allowance.
        let mut remaining = if self.vdevs.iter().any(|vdev| !vdev.link.data_rx.is_empty()) {
            0
        } else {
            DP_SERVICE_BUDGET
        };
        let start = self.napi_next_group;
        let mut deferred = false;
        let mut tx_done_total = 0usize;
        // One TX-completion budget for the whole locked step,
        // shared across groups (#3663): without it the
        // per-group TX floor lets one executor turn reclaim
        // groups * NAPI_BUDGET completions while RX is bounded
        // by DP_SERVICE_BUDGET. Deferred groups reschedule via
        // tx_capped and rotation resumes at the first of them.
        let mut tx_remaining = DP_SERVICE_BUDGET;
        for offset in 0..ATH11K_EXT_IRQ_GRP_NUM_MAX {
            let grp = (start + offset) % ATH11K_EXT_IRQ_GRP_NUM_MAX;
            if !group_has_rings(&mask, grp) {
                continue;
            }
            let fired = pending & (1 << grp) != 0;
            if fired && was_scheduled & (1 << grp) == 0 {
                self.stats.dp_irqs[grp] += 1;
            }
            let allowance = remaining.min(NAPI_BUDGET);
            let tx_cap = tx_remaining.min(NAPI_BUDGET);
            let out = {
                let hif = &mut self.core.hif;
                // Zero RX allowance still reclaims this group's TX
                // ownership, within the shared TX budget.
                self.dp
                    .service_srng_bounded(&mut hif.ce.hal, &hif.io, grp, allowance, tx_cap)
            };
            tx_remaining = tx_remaining.saturating_sub(out.tx_work_done);
            tx_done_total += out.tx_done.len();
            let work = out.work_done as usize + out.tx_done.len() + out.reo_status.len();
            if work != 0 && !fired {
                self.stats.dp_polled_without_irq += 1;
            }
            remaining = remaining.saturating_sub(out.work_done);
            if allowance == 0 || out.work_done >= allowance || out.tx_capped {
                still_scheduled |= 1 << grp;
            }
            if !deferred
                && ((allowance == 0 && remaining == 0) || (out.tx_capped && tx_remaining == 0))
            {
                // First group deferred by the step bound (or a staged
                // batch): resume rotation here so it polls first next pass.
                deferred = true;
                self.napi_next_group = grp;
            }
            self.handle_dp_output(out, now);
        }
        if still_scheduled != 0 {
            self.napi_scheduled = still_scheduled;
            self.stats.dp_napi_resched += still_scheduled.count_ones();
            self.core.hif.irq.reschedule_dp(still_scheduled);
        }
        // TX completions reaped above freed in-flight room: refill it
        // from the software TXQs in the same pass, so a backlog held
        // by the in-flight bound drains on completions alone and
        // never waits for the next enqueue or wake. Gated on a
        // completion actually reaping: a pass with none has no new
        // room to spend.
        for vdev_id in 0..self.vdevs.len() as u32 {
            if tx_done_total == 0 {
                break;
            }
            if self
                .vdevs
                .get(vdev_id as usize)
                .is_some_and(|vdev| vdev.txq.backlog() != 0)
            {
                self.tx_push_for(vdev_id);
            }
        }
        self.route_monitor_rx();
        for failure in self.dp.take_mic_failures() {
            const MAX_PENDING_MIC_FAILURES: usize = 32;
            if let Some(vdev) = self.vdev_mut(failure.vdev_id as u32) {
                if vdev.mic_failures.len() == MAX_PENDING_MIC_FAILURES {
                    vdev.mic_failures.pop_front();
                }
                vdev.mic_failures.push_back(failure);
            }
        }
        {
            let hif = &mut self.core.hif;
            self.dp.service_shadow_timers(&mut hif.ce.hal, &hif.io, now);
            self.dp.service_frag_timers(&mut hif.ce.hal, &hif.io, now);
            self.dp.service_refill_retry(&mut hif.ce.hal, &hif.io, now);
        }
        // ath11k_dp_service_mon_ring (non-full-monitor: status rings).
        if let Some(at) = self.mon_reap_at {
            if now >= at {
                for mac_id in self.dp.pdev_mac_ids() {
                    for j in 0..self.dp.cfg.num_rxdma_per_pdev {
                        let mut budget = DP_MON_SERVICE_BUDGET;
                        let hif = &mut self.core.hif;
                        self.dp.reap_mon_status_for(
                            &mut hif.ce.hal,
                            &hif.io,
                            mac_id,
                            j,
                            &mut budget,
                        );
                    }
                }
                self.mon_reap_at = Some(now + ATH11K_MON_TIMER_INTERVAL);
            }
        }
        self.drain_rx_ppdu_stats();
        // The MHI controller + QMI handle: on their interrupt, else every
        // QMI_SERVICE_MS (the poll fallback). The fallback looks at the
        // rings in host memory only: the device may be asleep.
        if self.core.qmi.irq_pending() || now >= self.qmi_service_at {
            if let Some(n) = self.core.qmi.service() {
                self.fw_notify(n);
            }
            self.qmi_service_at = now + QMI_SERVICE_MS;
        }
        self.publish_stats();
    }

    /// The software half of Linux's `ath11k_ce_stop_shadow_timers` +
    /// `ath11k_dp_stop_shadow_timers`, immediately before MHI M3.
    fn suspend_for_wowlan(&mut self) {
        self.core.hif.ce.stop_shadow_timers();
        self.dp.stop_shadow_timers();
        self.wowlan_mon_reap_active = self.mon_reap_at.take().is_some();
        self.wowlan_suspended = true;
    }

    /// Re-enable normal runtime servicing after MHI returns to M0/M2.  The
    /// hardware owns current ring pointers, so shadow timers restart only on
    /// a later TX; monitor reaping resumes with a fresh interval.
    fn resume_from_wowlan(&mut self) {
        self.wowlan_suspended = false;
        if self.wowlan_mon_reap_active {
            self.mon_reap_at = Some(self.now_ms() + ATH11K_MON_TIMER_INTERVAL);
            self.wowlan_mon_reap_active = false;
        }
    }

    /// What the transport reported, as Linux handles it at once: a reset
    /// request goes through `ath11k_core_reset`'s failure gate; then
    /// CRASH_FLUSH + RECOVERY and `ath11k_core_pre_reconfigure_recovery`
    /// (for SERVER_EXIT that is the QMI event work's; for a reset the
    /// reset work's first step). The recovery itself runs from the
    /// runtime loop ([`Shared::take_fw_notice`]). While one is pending,
    /// further notices are dropped.
    fn fw_notify(&mut self, n: FwNotice) {
        if self.fw_notice.is_some() {
            return;
        }
        if let FwNotice::Reset(_) = n {
            let fails = self.reset.fail_cont_count;
            if recovery_gated(fails, self.reset.reset_fail_timeout, self.now_ms()) {
                TransportError::new(step::RECOVERY_LIMIT, fails, ETIMEDOUT)
                    .report("ath11k reset (too many failed recoveries)");
                return;
            }
        }
        log(format_args!("firmware crashed: {:?}, recovering", n));
        self.fw_notice = Some(n);
        self.pre_reconfigure_recovery();
    }

    /// Linux `ath11k_core_pre_reconfigure_recovery` (+ setting
    /// `ATH11K_FLAG_CRASH_FLUSH`): `fw_crash_counter`++, queues stopped
    /// (TX fails with `-ESHUTDOWN`), every waiter released (the mac
    /// layer's event / peer / EAPOL waits end, WMI sends stop retrying),
    /// pending management frames freed
    /// (`ath11k_mac_tx_mgmt_pending_free`), the station data state dropped
    /// with the firmware's peer. Nothing is freed that the hardware may
    /// still use: rings and buffers wait for the restart.
    pub fn pre_reconfigure_recovery(&mut self) {
        self.tx_power_stats.lock().invalidate();
        self.crash_flush = true;
        self.core.hif.ce.crash_flush = true;
        self.dp.crash_flush = true;
        self.stats.fw_crash_counter += 1;
        // `ieee80211_stop_queues` / `ath11k_mac_drain_tx` apply to every
        // vif attached to this radio, not merely the first station vdev.
        for vdev in &mut self.vdevs {
            vdev.txq.stop(TxQueues::vif_queues(), txq::reason::DRIVER);
            vdev.fail_ack_statuses();
        }
        self.mgmt = MgmtTx::default();
        for vdev in &mut self.vdevs {
            let own = vdev.link.own;
            vdev.link = LinkState {
                own,
                ..LinkState::default()
            };
            vdev.ap_configured = false;
            vdev.ap = None;
        }
        for events in &mut self.events {
            events.clear();
        }
        diag::note_wifi_crash();
    }

    /// Transmit an Ethernet frame on the active station or AP/GO vif. The
    /// station arm uses ToDS; the AP arm selects an associated receiver (or
    /// its GTK for a group receiver) and uses FromDS. Both reach
    /// `ath11k_dp_tx` with NATIVE_WIFI encapsulation. `csum_partial` is
    /// `skb->ip_summed == CHECKSUM_PARTIAL` (the seed is already in the
    /// frame, [`super::tx_offload::csum_partial_prepare`]).
    pub fn tx_eth(&mut self, eth: &[u8], csum_partial: bool) -> Result<u32, i32> {
        self.tx_eth_for(0, eth, csum_partial)
    }

    /// The vdev-qualified transmit half.  The shared TCL ring sees the
    /// selected `VifTx` in every descriptor, while header construction and
    /// controlled-port admission remain isolated to that vdev.
    pub fn tx_eth_for(&mut self, vdev_id: u32, eth: &[u8], csum_partial: bool) -> Result<u32, i32> {
        self.tx_eth_for_flags(vdev_id, eth, csum_partial, false)
    }

    /// As [`Self::tx_eth_for`], with the per-frame
    /// `IEEE80211_TX_INTFL_DONT_ENCRYPT` control-port flag. Ordinary stack
    /// TX always uses the public wrapper above and therefore cannot bypass
    /// installed data keys.
    fn tx_eth_for_flags(
        &mut self,
        vdev_id: u32,
        eth: &[u8],
        csum_partial: bool,
        no_encrypt: bool,
    ) -> Result<u32, i32> {
        self.tx_eth_for_owner(vdev_id, eth, csum_partial, no_encrypt, None)
            .map(|submitted| submitted.desc_id)
    }

    fn tx_eth_for_owner(
        &mut self,
        vdev_id: u32,
        eth: &[u8],
        csum_partial: bool,
        no_encrypt: bool,
        host: Option<super::txq::HostTxTag>,
    ) -> Result<super::dp_ring::TxSubmission, i32> {
        if self.crash_flush {
            // ath11k_dp_tx: "if (unlikely(CRASH_FLUSH)) return -ESHUTDOWN".
            return Err(ESHUTDOWN);
        }
        let (vif, built) = {
            let Some(vdev) = self.vdev_mut(vdev_id) else {
                return Err(ENODEV);
            };
            if let Some(ap) = vdev.ap.as_mut() {
                if eth.len() < ETH_HLEN {
                    return Err(EIO);
                }
                let vif = vdev.link.vif.ok_or(ENOTCONN)?;
                if is_multicast(&eth[..6]) {
                    if ap.privacy && !ap.gtk_installed && !no_encrypt {
                        return Err(ENOTCONN);
                    }
                    let sta = ApTx {
                        own: ap.bssid,
                        wme: true,
                        authorized: true,
                        protected: ap.gtk_installed && !no_encrypt,
                    };
                    (vif, tx_hdr::build_ap_data(eth, &sta, &mut ap.group_seq)?)
                } else {
                    let Some(peer) = ap.peers.iter_mut().find(|peer| peer.addr == eth[..6]) else {
                        return Err(ENOENT);
                    };
                    let sta = ApTx {
                        own: ap.bssid,
                        wme: peer.wme,
                        authorized: peer.authorized,
                        protected: peer.ptk && !no_encrypt,
                    };
                    (vif, tx_hdr::build_ap_data(eth, &sta, &mut peer.seq)?)
                }
            } else {
                let (Some(vif), Some(bssid)) = (vdev.link.vif, vdev.link.bss) else {
                    // ieee80211_build_hdr: no chanctx / not associated.
                    return Err(ENOTCONN);
                };
                let sta = StaTx {
                    own: vdev.link.own,
                    bssid,
                    wme: vdev.link.wme,
                    four_addr: vdev.link.four_addr,
                    authorized: vdev.link.authorized,
                    protected: vdev.link.ptk && !no_encrypt,
                };
                (vif, tx_hdr::build_sta_data(eth, &sta, &mut vdev.link.seq)?)
            }
        };
        let meta = TxMeta {
            encap: TxEncap::NativeWifi,
            priority: built.tid as u32,
            queue: built.ac,
            // hw_ops->get_ring_selector: smp_processor_id() (ipq8074 ops)
            // or skb_get_hash() (WCN6750); WCN6855 has one TCL data ring
            // (tcl2wbm_rbm_map_ipq5018), so `% num_tx_rings` picks ring 0.
            ring_selector: tx_ring_selector(self.dp.cfg.hw.hw_rev, || super::txq::flow_hash(eth)),
            // NETIF_F_HW_CSUM (`tx_offload::OFFLOADS`).
            csum_partial,
            pdev_idx: 0,
            lmac_id: 0,
        };
        let now = self.now_ms();
        let hif = &mut self.core.hif;
        match self.dp.tx_with_owner(
            &mut hif.ce.hal,
            &hif.io,
            &vif,
            &meta,
            &built.frame,
            now,
            host,
        ) {
            Ok(id) => {
                if eth.len() >= ETH_HLEN && u16::from_be_bytes([eth[12], eth[13]]) == ETH_P_PAE {
                    self.stats.tx_eapol += 1;
                } else {
                    self.stats.tx_data += 1;
                }
                Ok(id)
            }
            Err(e) => {
                self.stats.tx_failed += 1;
                Err(e.errno)
            }
        }
    }

    /// `ieee80211_nullfunc_get` → `ath11k_dp_tx` with
    /// `IEEE80211_TX_CTL_REQ_TX_STATUS`: a directed AP-liveness probe.
    /// The returned ACK id is completed by [`Self::tx_status_one`].
    pub fn tx_nullfunc_status(&mut self) -> Result<u32, i32> {
        self.tx_nullfunc_status_for(0)
    }

    pub fn tx_nullfunc_status_for(&mut self, vdev_id: u32) -> Result<u32, i32> {
        let (id, vif, built) = {
            let Some(vdev) = self.vdev_mut(vdev_id) else {
                return Err(ENODEV);
            };
            let id = vdev
                .ack_frames
                .alloc(None, txq::ACK_ID_START, txq::ACK_ID_END)
                .map_err(|_| ENOSPC)?;
            let (Some(vif), Some(bssid)) = (vdev.link.vif, vdev.link.bss) else {
                vdev.ack_frames.remove(id);
                return Err(ENOTCONN);
            };
            let sta = StaTx {
                own: vdev.link.own,
                bssid,
                wme: vdev.link.wme,
                four_addr: vdev.link.four_addr,
                authorized: vdev.link.authorized,
                protected: vdev.link.ptk,
            };
            (id, vif, tx_hdr::build_sta_nullfunc(&sta))
        };
        let meta = TxMeta {
            encap: TxEncap::NativeWifi,
            priority: built.tid as u32,
            queue: built.ac,
            // A Null frame has no flow: skb_get_hash() is 0.
            ring_selector: tx_ring_selector(self.dp.cfg.hw.hw_rev, || 0),
            csum_partial: false,
            pdev_idx: 0,
            lmac_id: 0,
        };
        let now = self.now_ms();
        let hif = &mut self.core.hif;
        match self.dp.tx_with_owner(
            &mut hif.ce.hal,
            &hif.io,
            &vif,
            &meta,
            &built.frame,
            now,
            None,
        ) {
            Ok(submitted) => {
                if let Some(slot) = self
                    .vdev_mut(vdev_id)
                    .and_then(|vdev| vdev.ack_frames.find_mut(id))
                {
                    *slot = Some(submitted.identity);
                }
                self.stats.tx_nullfunc += 1;
                Ok(id)
            }
            Err(e) => {
                self.stats.tx_failed += 1;
                // This is an immediate submission failure, not a completed
                // requested frame. Do not leave a DROPPED status queued for
                // a caller that receives the error synchronously.
                if let Some(vdev) = self.vdev_mut(vdev_id) {
                    vdev.ack_frames.remove(id);
                }
                Err(e.errno)
            }
        }
    }

    /// One completion's status (`ath11k_dp_tx_htt_tx_complete_buf` /
    /// `ath11k_dp_tx_complete_msdu`, [`txq::tx_status`]) into mac80211's
    /// `__ieee80211_tx_status`: the station's ack statistics and, for a
    /// frame whose sender asked, `ieee80211_report_ack_skb`.
    fn tx_status_one(&mut self, c: &super::dp_ring::TxCompletion, now: u64) {
        let completed_peer = self.dp.peer_by_id(c.peer_id).copied();
        let vdev_id = completed_peer.map(|peer| peer.vdev_id as u32);
        let sta = completed_peer.is_some_and(|peer| {
            self.vdev(peer.vdev_id as u32)
                .is_some_and(|vdev| vdev.link.bss == Some(peer.addr))
        });
        let db2dbm = self
            .core
            .svc_map
            .test(super::wmi_ids::WMI_TLV_SERVICE_HW_DB2DBM_CONVERSION_SUPPORT);
        let has_vif = vdev_id
            .and_then(|vdev_id| self.vdev(vdev_id))
            .is_some_and(|vdev| vdev.link.vif.is_some());
        let st = txq::tx_status(c.acked, c.ack_rssi, db2dbm, has_vif, sta);
        if st.dropped {
            self.stats.tx_status_dropped += 1;
        } else if st.acked {
            self.stats.tx_status_acked += 1;
        } else {
            self.stats.tx_status_noack += 1;
        }
        // Firmware HTT completions do not contain a transmit count (zero
        // here); TQM completions report their total attempts. Match
        // ath11k_dp_tx_cache_peer_stats: attempts after the first are
        // retries, and completions without a valid station are not charged.
        if !st.dropped {
            self.stats.tx_retries += c.try_cnt.saturating_sub(1) as u32;
        }
        if let (Some(peer), Some(vdev)) = (completed_peer, vdev_id.and_then(|id| self.vdev_mut(id)))
        {
            if st.acked {
                vdev.link.last_ack_ms = Some(now);
                vdev.link.last_ack_signal = st.ack_signal;
            }
            if let Some(ap) = vdev
                .ap
                .as_mut()
                .filter(|ap| ap.vdev_id == peer.vdev_id as u32)
            {
                if let Some(ap_peer) = ap.peers.iter_mut().find(|known| known.addr == peer.addr) {
                    if !st.dropped {
                        ap_peer.tx_packets = ap_peer.tx_packets.saturating_add(1);
                        ap_peer.tx_retries = ap_peer
                            .tx_retries
                            .saturating_add(c.try_cnt.saturating_sub(1) as u32);
                        if !st.acked {
                            ap_peer.tx_failed = ap_peer.tx_failed.saturating_add(1);
                        }
                    }
                }
            }
        }
        // Linux's `ath11k_dp_tx_update_txcompl` consumes the first MSDU's
        // WBM rate record for each PPDU. HTT completions do not provide a
        // rate record, and an invalid peer must not overwrite the AP's last
        // known bitrate.
        if !st.dropped
            && c.flags & super::dp_ring::HAL_TX_STATUS_FLAGS_FIRST_MSDU != 0
            && c.rate_stats != 0
        {
            if let Some(vdev) = vdev_id.and_then(|id| self.vdev_mut(id)) {
                vdev.link.last_tx_rate = Some(c.rate_stats);
            }
        }
        for vdev in &mut self.vdevs {
            if vdev.finish_ack_tx(c.identity(), st) {
                break;
            }
        }
    }

    /// Return only the copied correlation tag; the module owns/free-checks
    /// the original host handle independently of DP's coherent buffer.
    fn host_tx_complete(&mut self, host: Option<super::txq::HostTxTag>) {
        if let Some(host) = host {
            self.host_tx_done.push_back(host);
        }
    }

    /// `ieee80211_report_used_skb(.., dropped = true)` before TCL submission.
    fn ack_dropped(&mut self, vdev_id: u32, ack_id: Option<u32>) {
        if let Some(id) = ack_id {
            if let Some(vdev) = self.vdev_mut(vdev_id) {
                vdev.finish_ack_status(id, TxStatus::DROPPED);
            }
        }
    }

    /// `ieee80211_subif_start_xmit` up to the TXQ: drop when neither an
    /// associated station nor a beaconing AP data state exists, otherwise
    /// queue by 802.1D/WMM AC. Destination selection and the final controlled
    /// port check happen in [`Self::tx_eth`] immediately before DP TX.
    pub fn tx_enqueue(&mut self, eth: Vec<u8>, csum_partial: bool) -> Result<(), i32> {
        self.tx_enqueue_for(0, eth, csum_partial)
    }

    pub fn tx_enqueue_for(
        &mut self,
        vdev_id: u32,
        eth: Vec<u8>,
        csum_partial: bool,
    ) -> Result<(), i32> {
        self.tx_enqueue_ack(vdev_id, eth, csum_partial, false, None)
    }

    fn tx_enqueue_ack(
        &mut self,
        vdev_id: u32,
        eth: Vec<u8>,
        csum_partial: bool,
        no_encrypt: bool,
        ack_id: Option<u32>,
    ) -> Result<(), i32> {
        self.tx_enqueue_full(vdev_id, eth, csum_partial, no_encrypt, ack_id, None)
    }

    fn tx_enqueue_full(
        &mut self,
        vdev_id: u32,
        eth: Vec<u8>,
        csum_partial: bool,
        no_encrypt: bool,
        ack_id: Option<u32>,
        host: Option<super::txq::HostTxTag>,
    ) -> Result<(), i32> {
        let now = self.now_ms();
        let Some(vdev) = self.vdev_mut(vdev_id) else {
            return Err(ENODEV);
        };
        if vdev.link.vif.is_none() || (vdev.link.bss.is_none() && vdev.ap.is_none()) {
            self.stats.tx_failed += 1;
            self.ack_dropped(vdev_id, ack_id);
            return Err(ENOTCONN);
        }
        let wme = vdev.ap.is_some() || vdev.link.wme;
        let (tid, _) = tx_hdr::select_queue(&eth, wme);
        let dropped = vdev.txq.enqueue(
            tid,
            now,
            Queued {
                eth,
                csum_partial,
                no_encrypt,
                ack_id,
                host,
            },
        );
        self.stats.tx_queue_dropped += dropped.len() as u32;
        for d in dropped {
            self.host_tx_complete(d.host);
            self.ack_dropped(vdev_id, d.ack_id);
        }
        Ok(())
    }

    /// As [`Self::tx_enqueue`] with `IEEE80211_TX_CTL_REQ_TX_STATUS`
    /// (`ieee80211_store_ack_skb`): returns the ack id the status is
    /// reported under ([`Self::ack_status`]).
    pub fn tx_enqueue_status(&mut self, eth: Vec<u8>) -> Result<u32, i32> {
        self.tx_enqueue_status_for(0, eth)
    }

    pub fn tx_enqueue_status_for(&mut self, vdev_id: u32, eth: Vec<u8>) -> Result<u32, i32> {
        self.tx_enqueue_status_no_encrypt_for(vdev_id, eth, false)
    }

    /// As [`Self::tx_enqueue_status_for`], preserving the explicit
    /// `NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT` request until header build.
    pub fn tx_enqueue_status_no_encrypt_for(
        &mut self,
        vdev_id: u32,
        eth: Vec<u8>,
        no_encrypt: bool,
    ) -> Result<u32, i32> {
        let Some(vdev) = self.vdev_mut(vdev_id) else {
            return Err(ENODEV);
        };
        let id = vdev
            .ack_frames
            .alloc(None, txq::ACK_ID_START, txq::ACK_ID_END)
            .map_err(|_| ENOSPC)?;
        if let Err(errno) = self.tx_enqueue_ack(vdev_id, eth, false, no_encrypt, Some(id)) {
            // An immediate rejection is returned synchronously: no caller
            // owns this ID or will collect an async dropped status for it.
            if let Some(vdev) = self.vdev_mut(vdev_id) {
                vdev.ack_frames.remove(id);
                vdev.ack_status.retain(|(ack_id, _)| *ack_id != id);
            }
            return Err(errno);
        }
        Ok(id)
    }

    /// `ieee80211_handle_wake_tx_queue`: hand frames whose hardware
    /// queue is not stopped to `ath11k_mac_op_tx` → `ath11k_dp_tx`, VO
    /// first, until the TX in-flight bound
    /// ([`TX_INFLIGHT_MAX_FRAMES`] / [`TX_INFLIGHT_MAX_BYTES`]) is
    /// reached. Within an AC the active TID TXQs and their fq_codel
    /// flows are scheduled fairly, and the backlog past the bound
    /// stays in those TXQs where fq_codel can see it instead of
    /// queueing in firmware. A frame the DP refuses for a full TX IDR
    /// (`-ENOSPC`) or TCL ring (`-ENOMEM`) is freed, as
    /// `ath11k_mac_op_tx` does with `ieee80211_free_txskb`, and the
    /// round ends there: the frames behind it stay queued for the
    /// completion-driven refill in [`Rt::service`] rather than being
    /// dequeued and freed one by one. Returns the frames the DP
    /// accepted.
    pub fn tx_push(&mut self) -> u32 {
        self.tx_push_for(0)
    }

    pub fn tx_push_for(&mut self, vdev_id: u32) -> u32 {
        let mut sent = 0;
        let now = self.now_ms();
        // Hardware room for this round, read once: only this round's
        // submissions consume it, so it is spent locally.
        let mut room = self.dp.tx_room(&mut self.core.hif.ce.hal);
        // In-flight occupancy likewise, read once: `tx_inflight`
        // scans every TX ring's IDR, so re-reading it per frame made
        // a round quadratic in the bound. Local accounting mirrors
        // `tx_room`'s read-once pattern and cannot drift within a
        // round because only this round submits; completions only
        // run in `service()`, never inside this loop. The byte count
        // is charged the Ethernet length (the IDR stores the
        // encapsulated MSDU length); the bound check runs before
        // dequeue and already tolerates one frame of overshoot, and
        // the exact IDR-derived total is re-read next round.
        let (mut inflight_frames, mut inflight_bytes) = self.dp.tx_inflight();
        loop {
            if room == 0 {
                break;
            }
            if inflight_frames >= TX_INFLIGHT_MAX_FRAMES || inflight_bytes >= TX_INFLIGHT_MAX_BYTES
            {
                break;
            }
            let (f, dropped) = match self.vdev_mut(vdev_id) {
                Some(vdev) => {
                    let f = vdev.txq.dequeue(now).map(|(_, frame)| frame);
                    (f, vdev.txq.take_dropped())
                }
                None => (None, Vec::new()),
            };
            self.stats.tx_queue_dropped = self
                .stats
                .tx_queue_dropped
                .saturating_add(dropped.len() as u32);
            for dropped in dropped {
                self.host_tx_complete(dropped.host);
                self.ack_dropped(vdev_id, dropped.ack_id);
            }
            let Some(f) = f else { break };
            let frame_len = f.eth.len();
            match self.tx_eth_for_owner(vdev_id, &f.eth, f.csum_partial, f.no_encrypt, f.host) {
                Ok(submitted) => {
                    sent += 1;
                    room -= 1;
                    inflight_frames += 1;
                    inflight_bytes += frame_len;
                    if let Some(id) = f.ack_id {
                        if let Some(slot) = self
                            .vdev_mut(vdev_id)
                            .and_then(|vdev| vdev.ack_frames.find_mut(id))
                        {
                            *slot = Some(submitted.identity);
                        }
                    }
                }
                Err(e) => {
                    self.host_tx_complete(f.host);
                    self.ack_dropped(vdev_id, f.ack_id);
                    if e == ENOSPC || e == ENOMEM {
                        // Hardware full: end the round with the rest
                        // still queued (see the doc comment).
                        break;
                    }
                }
            }
        }
        sent
    }

    /// `ieee80211_stop_queues_by_reason(hw, queues, reason, false)`.
    pub fn stop_queues(&mut self, queues: u32, reason: u32) {
        self.stop_queues_for(0, queues, reason);
    }

    pub fn stop_queues_for(&mut self, vdev_id: u32, queues: u32, reason: u32) {
        if let Some(vdev) = self.vdev_mut(vdev_id) {
            vdev.txq.stop(queues, reason);
        }
    }

    /// `ieee80211_wake_queues_by_reason`: clear the reason and drain what
    /// the queues now allow (`_ieee80211_wake_txqs`, AC order).
    pub fn wake_queues(&mut self, queues: u32, reason: u32) -> u32 {
        self.wake_queues_for(0, queues, reason)
    }

    pub fn wake_queues_for(&mut self, vdev_id: u32, queues: u32, reason: u32) -> u32 {
        if let Some(vdev) = self.vdev_mut(vdev_id) {
            vdev.txq.wake(queues, reason);
        }
        self.tx_push_for(vdev_id)
    }

    /// Linux net/mac80211/iface.c::ieee80211_do_stop and rx.c's running-vif
    /// check, reference b90c984d615e8ce2af96f5b1411a962d83fed2ad, adapted
    /// to NARF's per-vdev runtime handoff (runtime.rs at 8e16087caf54b97590fd0bb1ed7710d6ce8f2b80).
    /// `ieee80211_do_stop` discards this vif's queued RX/status ownership
    /// before its consumer exits. Preserve only the interface MAC; neither
    /// sibling vdev state nor hardware-owned DP DMA is freed here.
    pub fn detach_vdev(&mut self, vdev_id: u32) {
        self.purge_txqs_for(vdev_id);
        self.drop_vdev_mgmt(vdev_id);
        if let Some(vdev) = self.vdev_mut(vdev_id) {
            let own = vdev.link.own;
            vdev.link = LinkState {
                own,
                ..LinkState::default()
            };
            vdev.ap_configured = false;
            vdev.ap = None;
            vdev.monitor_rx.clear();
            vdev.mic_failures.clear();
            vdev.fail_ack_statuses();
        }
    }

    /// `ieee80211_purge_sta_txqs` (each purged frame freed:
    /// `ieee80211_free_txskb`).
    pub fn purge_txqs(&mut self) -> u32 {
        self.purge_txqs_for(0)
    }

    pub fn purge_txqs_for(&mut self, vdev_id: u32) -> u32 {
        let mut n = 0;
        while let Some(f) = self.vdev_mut(vdev_id).and_then(|vdev| vdev.txq.take_any()) {
            self.host_tx_complete(f.host);
            self.ack_dropped(vdev_id, f.ack_id);
            n += 1;
        }
        self.stats.tx_queue_dropped += n;
        n
    }

    /// `ath11k_mac_mgmt_tx` + the first half of `ath11k_mac_mgmt_tx_wmi`:
    /// a TX buffer id and DMA copy of `frame`, and the
    /// `WMI_MGMT_TX_SEND_CMDID` to send. The frame first gets the
    /// sequence number mac80211's TX path gives it
    /// ([`tx_hdr::tx_h_sequence`]: the vif counter non-QoS data uses).
    pub fn mgmt_tx_prepare(
        &mut self,
        vdev_id: u32,
        frame: &[u8],
        chanfreq: Option<u32>,
    ) -> Result<(u32, WmiCmd), i32> {
        if self.mgmt.pending >= ATH11K_TX_MGMT_NUM_PENDING_MAX {
            // "mgmt tx queue is full"
            return Err(ENOSPC);
        }
        let mut frame = frame.to_vec();
        let Some(vdev) = self.vdev_mut(vdev_id) else {
            return Err(ENODEV);
        };
        tx_hdr::tx_h_sequence(&mut frame, &mut vdev.link.seq);
        let frame = &frame[..];
        let mut mem = DmaMem::alloc_unzeroed(frame.len().max(4), 4).map_err(|_| EIO)?;
        mem.write_bytes(0, frame);
        let paddr = mem.paddr();
        let id = self
            .mgmt
            .bufs
            .alloc(
                MgmtTxBuf { _mem: mem, vdev_id },
                0,
                ATH11K_TX_MGMT_NUM_PENDING_MAX,
            )
            .map_err(|_| ENOSPC)?;
        // `ath11k_wmi_mgmt_send`: channel frequency is set only for a
        // management frame issued during ROC. `tx_params_valid` controls
        // the unrelated CFR-capture TLV, so it remains false here.
        Ok((
            id,
            wmi::mgmt_send_cmd(vdev_id, id, frame, paddr, chanfreq.unwrap_or(0), false),
        ))
    }

    /// Free outstanding management buffers belonging to one vdev during
    /// `remove_interface`.  Management completions identify only a shared
    /// descriptor id, so resetting the whole IDR here would incorrectly
    /// cancel sibling AP/STA vdevs.
    pub fn drop_vdev_mgmt(&mut self, vdev_id: u32) {
        let ids: Vec<u32> = self
            .mgmt
            .bufs
            .ids()
            .filter(|id| {
                self.mgmt
                    .bufs
                    .find(*id)
                    .is_some_and(|buffer| buffer.vdev_id == vdev_id)
            })
            .collect();
        for id in ids {
            if self.mgmt.bufs.remove(id).is_some() {
                self.mgmt.pending = self.mgmt.pending.saturating_sub(1);
            }
        }
    }

    fn queue_event(&mut self, vdev_id: u32, frame: Vec<u8>) {
        let Some(queue) = self.events.get_mut(vdev_id as usize) else {
            return;
        };
        const MAX_PENDING_WMI_EVENTS: usize = 128;
        if queue.len() == MAX_PENDING_WMI_EVENTS {
            queue.pop_front();
        }
        queue.push_back(frame);
    }

    fn broadcast_event(&mut self, frame: Vec<u8>) {
        for vdev_id in 0..self.events.len() as u32 {
            self.queue_event(vdev_id, frame.clone());
        }
    }

    /// Drain the firmware event FIFO once and route every vdev-addressed
    /// event before any individual [`Port`] waiter consumes it.  WMI
    /// management RX has only a pdev identity in this firmware ABI, exactly
    /// as Linux passes it once into mac80211's shared hardware instance, so
    /// it is broadcast to the active vdev MAC instances; their normal
    /// address/BSS filters select the relevant frame.
    fn route_wmi_events(&mut self) {
        while let Some(event) = self.core.take_event() {
            let frame = event.frame;
            if let Ok((super::wmi_ids::WMI_UPDATE_STATS_EVENTID, payload)) =
                wmi::split_event(&frame)
            {
                if let Ok(receipt) = super::fw_stats::decode(payload) {
                    self.tx_power_stats.lock().receive(receipt, self.now_ms());
                }
                continue;
            }
            let decoded = wmi::decode_event(&frame);
            if let Ok(wmi::WmiEvent::CtlFailsafeCheck(ev)) = &decoded {
                // `ath11k_pdev_ctl_failsafe_check_event`: a pdev-wide
                // diagnostic only. Firmware maxes TX power out at 10 dBm
                // when the scanned frequency has no CTL entry in the BDF.
                self.stats.ctl_failsafe_events += 1;
                self.stats.ctl_failsafe_status = ev.ctl_failsafe_status;
                if ev.ctl_failsafe_status != 0 {
                    log(format_args!(
                        "pdev ctl failsafe failure status {}",
                        ev.ctl_failsafe_status
                    ));
                }
                continue;
            }
            if let Ok(wmi::WmiEvent::PdevTemperature(ev)) = &decoded {
                // `ath11k_wmi_pdev_temperature_event` →
                // `ath11k_thermal_event_temperature`, for the radio
                // `ath11k_mac_get_ar_by_pdev_id` picks: the only one on a
                // single-pdev part, else the matching pdev.
                let ours = self.core.cfg.single_pdev_only
                    || self
                        .core
                        .svc_ext
                        .as_ref()
                        .is_some_and(|ext| ext.pdevs.iter().any(|p| p.pdev_id == ev.pdev_id));
                if ours {
                    self.thermal.temperature = ev.temp;
                    self.thermal.completed = true;
                } else {
                    log(format_args!(
                        "invalid pdev id in pdev temperature ev {}",
                        ev.pdev_id
                    ));
                }
                continue;
            }
            if let Ok(wmi::WmiEvent::DfsRadarDetected(ev)) = &decoded {
                // `ath11k_wmi_pdev_dfs_radar_detected_event` runs once per
                // report, before mac80211 sees it on any vdev.
                let pdev_id = device_caps(&self.core).ok().map(|caps| caps.pdev_id);
                self.radar.lock().record(ev, pdev_id);
            }
            let target = match decoded {
                Ok(wmi::WmiEvent::VdevStartResp(event)) => Some(event.vdev_id),
                Ok(wmi::WmiEvent::VdevStopped(vdev_id)) => Some(vdev_id),
                Ok(wmi::WmiEvent::VdevDeleteResp(vdev_id)) => Some(vdev_id),
                Ok(wmi::WmiEvent::PeerDeleteResp(event)) => Some(event.vdev_id),
                Ok(wmi::WmiEvent::PeerAssocConf(event)) => Some(event.vdev_id),
                Ok(wmi::WmiEvent::InstallKeyCompl(event)) => Some(event.vdev_id),
                Ok(wmi::WmiEvent::GtkOffloadStatus(event)) => Some(event.vdev_id),
                Ok(wmi::WmiEvent::WowWakeup(event)) => Some(event.vdev_id),
                Ok(wmi::WmiEvent::Scan(event)) => Some(event.vdev_id),
                // `ath11k_mac_get_ar_by_vdev_id`: the scanning vdev's MAC.
                Ok(wmi::WmiEvent::ChanInfo(event)) => Some(event.vdev_id),
                Ok(wmi::WmiEvent::Roam(event)) => Some(event.vdev_id),
                Ok(wmi::WmiEvent::TwtAddDialog(event)) => Some(event.vdev_id),
                Ok(wmi::WmiEvent::MgmtTxCompl(event)) => self
                    .mgmt
                    .bufs
                    .find(event.desc_id)
                    .map(|buffer| buffer.vdev_id),
                Ok(wmi::WmiEvent::PeerStaKickout(addr)) => self
                    .dp
                    .peers
                    .iter()
                    .find(|peer| peer.addr == addr)
                    .map(|peer| peer.vdev_id as u32),
                // Pdev-wide notifications (including the untagged MGMT_RX,
                // DFS radar and regulatory events) are shared by every
                // active vdev on this radio.
                _ => None,
            };
            if let Some(vdev_id) = target {
                self.queue_event(vdev_id, frame);
            } else {
                self.broadcast_event(frame);
            }
        }
    }

    fn take_vdev_event(&mut self, vdev_id: u32) -> Option<Vec<u8>> {
        self.route_wmi_events();
        self.events.get_mut(vdev_id as usize)?.pop_front()
    }
}

/// [`DeviceCaps`] from the core's bring-up events.
pub fn device_caps<H: Hif, Q: QmiFw>(
    core: &Ath11kCore<H, Q>,
) -> Result<DeviceCaps, TransportError> {
    let mut missing = 0;
    if core.svc_ext.is_none() {
        missing |= 1;
    }
    if core.ready.is_none() {
        missing |= 2;
    }
    if missing != 0 {
        return Err(TransportError::new(step::MAC_CAPS, missing, ENODEV));
    }
    let sr = ServiceReady {
        caps: Some(core.target_caps),
        fw_build_vers: core.fw_build_vers,
        svc_map: core.svc_map,
        bitmap_seen: true,
    };
    DeviceCaps::from_events(
        &sr,
        core.svc_ext.as_ref().unwrap(),
        core.ready.as_ref().unwrap(),
        &core.svc_map,
    )
    .ok_or(TransportError::new(step::MAC_CAPS, 4, ENODEV))
}

/// [`DeviceCaps`] for one radio of a multi-pdev part (see
/// [`DeviceCaps::from_events_for`]): `None` caps (unknown pdev, or the
/// firmware did not report enough extra MAC addresses) surface as the
/// same `MAC_CAPS` failure, so the caller skips that radio.
pub fn device_caps_for<H: Hif, Q: QmiFw>(
    core: &Ath11kCore<H, Q>,
    pdev_id: u32,
) -> Result<DeviceCaps, TransportError> {
    let mut missing = 0;
    if core.svc_ext.is_none() {
        missing |= 1;
    }
    if core.ready.is_none() {
        missing |= 2;
    }
    if missing != 0 {
        return Err(TransportError::new(step::MAC_CAPS, missing, ENODEV));
    }
    let sr = ServiceReady {
        caps: Some(core.target_caps),
        fw_build_vers: core.fw_build_vers,
        svc_map: core.svc_map,
        bitmap_seen: true,
    };
    DeviceCaps::from_events_for(
        &sr,
        core.svc_ext.as_ref().unwrap(),
        core.ready.as_ref().unwrap(),
        &core.svc_map,
        pdev_id,
    )
    .ok_or(TransportError::new(step::MAC_CAPS, 4, ENODEV))
}

/// [`Shared::lock`]'s guard: the runtime, present (a recovery that owns it
/// makes `lock` wait instead).
#[allow(missing_debug_implementations)]
pub struct RtGuard<'a, Io: RtIo, Irq: DpIrq, Q: RtQmi>(MutexGuard<'a, Option<Rt<Io, Irq, Q>>>);

impl<Io: RtIo, Irq: DpIrq, Q: RtQmi> core::ops::Deref for RtGuard<'_, Io, Irq, Q> {
    type Target = Rt<Io, Irq, Q>;
    fn deref(&self) -> &Rt<Io, Irq, Q> {
        match self.0.as_ref() {
            Some(rt) => rt,
            // RtGuard is only built over a present runtime and the slot
            // only changes through the mutex it holds.
            None => unreachable!("RtGuard over an empty runtime slot"),
        }
    }
}

impl<Io: RtIo, Irq: DpIrq, Q: RtQmi> core::ops::DerefMut for RtGuard<'_, Io, Irq, Q> {
    fn deref_mut(&mut self) -> &mut Rt<Io, Irq, Q> {
        match self.0.as_mut() {
            Some(rt) => rt,
            None => unreachable!("RtGuard over an empty runtime slot"),
        }
    }
}

/// A recovered device: what `ath11k_mac_register` / `ieee80211_restart_hw`
/// rebuild the mac layer from.
#[allow(missing_debug_implementations)]
pub struct Recovered {
    pub caps: DeviceCaps,
    pub reg_info: Option<alloc::boxed::Box<wmi::RegInfo>>,
}

/// One pdev-wide DFS non-occupancy period.  Linux carries this through the
/// shared wiphy; NARF MAC instances have per-vdev wiphy snapshots, so the
/// physical-radio owner retains the authoritative restriction here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RadioDfsNop {
    def: ChanDef,
    deadline: u64,
}

/// An acquired hardware scan-engine claim. Synchronous nl80211 scan futures
/// can be cancelled at any await point, so drop queues ordered WMI
/// cancellation on the vdev worker rather than releasing a still-live
/// firmware scan to a sibling.
#[allow(missing_debug_implementations)]
pub struct ScanLease<Io: RtIo, Irq: DpIrq, Q: RtQmi> {
    shared: Arc<Shared<Io, Irq, Q>>,
    vdev_id: u32,
    active: bool,
}

impl<Io: RtIo, Irq: DpIrq, Q: RtQmi> ScanLease<Io, Irq, Q> {
    /// Claim the physical scan engine for `vdev_id`, returning `None` when a
    /// sibling vdev owns an in-flight scan or remain-on-channel request.
    pub fn acquire(shared: Arc<Shared<Io, Irq, Q>>, vdev_id: u32) -> Option<Self> {
        shared.claim_scan(vdev_id).then_some(ScanLease {
            shared,
            vdev_id,
            active: true,
        })
    }

    /// Complete a scan request that returned normally. This is the only
    /// immediate-release path: dropped futures must let the runtime abort
    /// firmware's still-live scan before another vdev may acquire it.
    pub fn complete(&mut self) {
        if self.active {
            self.shared.release_scan(self.vdev_id);
            self.active = false;
        }
    }
}

impl<Io: RtIo, Irq: DpIrq, Q: RtQmi> Drop for ScanLease<Io, Irq, Q> {
    fn drop(&mut self) {
        if self.active {
            self.shared.request_scan_cancel(self.vdev_id);
        }
    }
}

/// The runtime as tasks share it.
#[allow(missing_debug_implementations)]
pub struct Shared<Io: RtIo, Irq: DpIrq, Q: RtQmi> {
    /// `None` while a recovery owns the runtime ([`Self::recover_device`]).
    pub rt: Mutex<Option<Rt<Io, Irq, Q>>>,
    /// The interrupt source, outside the lock (waits never hold it).
    pub irq: Irq,
    pub clock: fn() -> u64,
    /// `get_random_bytes`.
    pub rng: fn(&mut [u8]) -> Result<(), i32>,
    /// WMI endpoint `max_msg_len`.
    pub max_msg_len: u32,
    /// `WMI_SEND_TIMEOUT_HZ`.
    pub wmi_send_ms: u64,
    pub slice_ms: u32,
    /// One stable `struct wiphy` identity for all this radio's vdevs.
    pub radio_id: u64,
    /// Firmware vdev slots currently owned by NARF netdevs.  Slot zero is
    /// reserved for the initial `wlan%d`; NARF currently admits three.
    vdev_slots: AtomicU32,
    /// The `NL80211_IFTYPE_*` role assigned to each reserved vdev slot.
    /// This is kept beside the allocator rather than on each netdev so a
    /// concurrent `NEW_INTERFACE` or down-only `SET_INTERFACE` cannot
    /// advertise a combination cfg80211 would have rejected.  Zero is an
    /// unassigned slot (including the small create-before-register window).
    vdev_iftypes: IrqSafeSpinLock<[u32; WCN6855_MAX_VDEVS]>,
    /// Netdev identity assigned to each vdev. MBSSID's TX_IFINDEX has to
    /// resolve to another AP vdev of this *same* radio; keeping this beside
    /// the physical allocator makes that check independent of the global
    /// interface registry and resilient to a simultaneous delete.
    vdev_bindings: IrqSafeSpinLock<[VdevBinding; WCN6855_MAX_VDEVS]>,
    /// Primary operating frequency of each live station or beaconing AP/GO
    /// vdev. `0` means that the slot has no channel context. This serializes
    /// channel-context reservations so sibling netdevs cannot overcommit
    /// WCN6855's dual-channel profile.
    operating_channels: IrqSafeSpinLock<[u32; WCN6855_MAX_VDEVS]>,
    /// The transmitter's generated regular/EMA template set, indexed by its
    /// vdev. A non-transmitting AP consumes this before its first VDEV_UP;
    /// it is deliberately not sent again after that vdev is up because that
    /// target sequence is known to crash firmware.
    mbssid_beacons: IrqSafeSpinLock<[Option<MbssidBeaconSet>; WCN6855_MAX_VDEVS]>,
    /// For a non-transmitting AP vdev, the selected transmitting vdev. This
    /// makes DEL_INTERFACE of a transmitting virtual interface tear down its
    /// dependent profiles as cfg80211 requires.
    mbssid_transmitters: IrqSafeSpinLock<[Option<u32>; WCN6855_MAX_VDEVS]>,
    /// Last accepted WCN6855 BIOS SAR table. SAR is pdev-wide rather than
    /// vdev-wide, so the physical runtime owns the authoritative desired
    /// state and the first MAC opener replays it after a firmware reset.
    bios_sar_table: IrqSafeSpinLock<Option<[u8; wmi::BIOS_SAR_TABLE_LEN]>>,
    /// Latest pdev BSS-channel counter snapshot per frequency. Linux's
    /// `get_survey` has a synchronous completion wait; NARF queues that WMI
    /// request onto the radio worker and returns this safe cached snapshot.
    bss_surveys: IrqSafeSpinLock<Vec<BssSurvey>>,
    /// Coalesced `GET_SURVEY` refresh demand from synchronous netlink dumps.
    bss_survey_requested: AtomicBool,
    tx_power_requested: AtomicBool,
    tx_power_stats: Arc<IrqSafeSpinLock<super::fw_stats::State>>,
    radar: Arc<IrqSafeSpinLock<super::mac::diag::RadarDiagnostics>>,
    /// Debugfs stats snapshot cell (see [`Rt::publish_stats`]).
    stats_cell: super::stats_debugfs::StatsCell,
    /// Desired pdev chain masks selected through `NL80211_CMD_SET_WIPHY`.
    /// They outlive WMI restart so every freshly-created MAC derives the
    /// same HT/VHT/HE NSS policy before it adds a vdev.
    antenna_config: IrqSafeSpinLock<Option<((u32, u32), u32)>>,
    /// Monotonic desired-state generation. Each MAC tracks this to rebuild
    /// its host capability maps; the first live pdev worker programs WMI.
    /// Generation already claimed for pdev WMI programming. Keeping this
    /// radio-wide avoids sending the identical physical mask once per vdev.
    antenna_programmed_generation: AtomicU32,
    /// `WIPHY_RTS_THRESHOLD` retained across vdev churn and recovery.
    rts_config: IrqSafeSpinLock<(u32, u32)>,
    /// Generation for each MAC to apply `WMI_VDEV_PARAM_RTS_THRESHOLD` to
    /// its live vdev exactly once.
    /// Number of open MAC vdevs sharing the physical pdev start sequence.
    /// `ath11k_mac_op_start` programs pdev-wide state once, whereas every
    /// open netdev separately creates a WMI vdev.
    radio_mac_users: AtomicU32,
    /// A physical WCN6855 has one firmware hardware-scan engine.  Zero
    /// means free; otherwise the stored value is `vdev_id + 1` so scan and
    /// remain-on-channel cannot be started concurrently by sibling netdevs.
    scan_owner: AtomicU32,
    /// Scan futures cancelled by their caller. The runtime worker consumes a
    /// bit, sends the matching WMI scan-stop, and only then releases the
    /// physical engine.
    scan_cancel: AtomicU32,
    /// DFS non-occupancy periods on the one physical WCN6855 pdev.  This is
    /// deliberately independent of each [`Mac`](super::mac::Mac)'s wiphy
    /// snapshot, which is replaced during recovery and virtual-vdev churn.
    dfs_nops: IrqSafeSpinLock<Vec<RadioDfsNop>>,
    /// The most recent RDDM-backed device coredump.  Like Linux
    /// `devcoredump`, this moves the crash payload out of the transport
    /// before reset and retains it independently of the restarted radio.
    firmware_crash_dump: IrqSafeSpinLock<Option<FirmwareCrashDump>>,
    ops: IrqSafeSpinLock<VecDeque<SyncOp>>,
    /// A recovery failed: the device is gone until the next probe.
    dead: AtomicBool,
    /// What a failed recovery left (the firmware was given its memory and
    /// rings; never freed).
    parked: IrqSafeSpinLock<Vec<alloc::boxed::Box<dyn core::any::Any + Send>>>,
}

#[derive(Clone, Copy, Default)]
struct VdevBinding {
    name: Option<&'static str>,
    mac: [u8; 6],
}

/// Boxed transport-restart future: the restart closure's future borrows
/// the `&mut Q` it is passed, so it cannot name a single concrete future
/// type — it is boxed with the borrow's lifetime (same idiom as the
/// `VirtualRecover` fn type in `iface.rs`).
type RestartFut<'a, Q> = core::pin::Pin<
    alloc::boxed::Box<
        dyn core::future::Future<Output = Result<Option<Q>, TransportError>> + Send + 'a,
    >,
>;

impl<Io: RtIo, Irq: DpIrq, Q: RtQmi> Shared<Io, Irq, Q> {
    /// [`Self::new`] from a boxed runtime, so callers on the
    /// frame gate's worst path carry a pointer, not an `Rt`.
    #[inline(never)]
    pub fn new_boxed(
        rt: alloc::boxed::Box<Rt<Io, Irq, Q>>,
        rng: fn(&mut [u8]) -> Result<(), i32>,
    ) -> Arc<Self> {
        Self::new(*rt, rng)
    }

    #[inline(never)]
    pub fn new(rt: Rt<Io, Irq, Q>, rng: fn(&mut [u8]) -> Result<(), i32>) -> Arc<Self> {
        let irq = rt.core.hif.irq.clone();
        let clock = rt.core.hif.clock;
        let max_msg_len = rt.core.wmi_ep.map_or(0, |e| e.max_msg_len);
        let wmi_send_ms = rt.core.cfg.wmi_send_ms;
        let tx_power_stats = rt.tx_power_stats.clone();
        let radar = rt.radar.clone();
        let stats_cell = rt.stats_cell.clone();
        #[cfg(feature = "builtin")]
        if let Some(name) = rt.core.qmi.debugfs_name() {
            super::stats_debugfs::register(&name, stats_cell.clone());
        }
        // Reserve the final allocation before constructing the large
        // runtime and vdev bookkeeping; avoid Arc::new's value temporary.
        let mut shared = Arc::<Self>::new_uninit();
        Arc::get_mut(&mut shared).unwrap().write(Shared {
            rt: Mutex::new(Some(rt)),
            irq,
            clock,
            rng,
            max_msg_len,
            wmi_send_ms,
            slice_ms: SERVICE_SLICE_MS,
            radio_id: NEXT_RADIO_ID.fetch_add(1, Ordering::Relaxed),
            vdev_slots: AtomicU32::new(1),
            // The physical/root netdev begins as a station.  It may change
            // role only while down through `assign_vdev_iftype` below.
            vdev_iftypes: IrqSafeSpinLock::new(core::array::from_fn(
                |i| if i == 0 { 2 } else { 0 },
            )),
            vdev_bindings: IrqSafeSpinLock::new([VdevBinding::default(); WCN6855_MAX_VDEVS]),
            operating_channels: IrqSafeSpinLock::new([0; WCN6855_MAX_VDEVS]),
            mbssid_beacons: IrqSafeSpinLock::new(core::array::from_fn(|_| None)),
            mbssid_transmitters: IrqSafeSpinLock::new([None; WCN6855_MAX_VDEVS]),
            bios_sar_table: IrqSafeSpinLock::new(None),
            bss_surveys: IrqSafeSpinLock::new(Vec::new()),
            bss_survey_requested: AtomicBool::new(false),
            tx_power_requested: AtomicBool::new(false),
            tx_power_stats,
            radar,
            stats_cell,
            antenna_config: IrqSafeSpinLock::new(None),
            antenna_programmed_generation: AtomicU32::new(0),
            rts_config: IrqSafeSpinLock::new((RTS_THRESHOLD_OFF, 0)),
            radio_mac_users: AtomicU32::new(0),
            scan_owner: AtomicU32::new(0),
            scan_cancel: AtomicU32::new(0),
            dfs_nops: IrqSafeSpinLock::new(Vec::new()),
            firmware_crash_dump: IrqSafeSpinLock::new(None),
            ops: IrqSafeSpinLock::new(VecDeque::new()),
            dead: AtomicBool::new(false),
            parked: IrqSafeSpinLock::new(Vec::new()),
        });
        // SAFETY: the unique Arc was fully initialized above and no
        // reference or clone has been published yet.
        unsafe { shared.assume_init() }
    }

    /// A recovery failed; nothing will bring the device back.
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    /// The latest published Rt/Dp counter snapshot (what the debugfs
    /// `soc_dp_stats` / `rt_stats` files render).
    pub fn stats_snapshot(&self) -> super::stats_debugfs::StatsSnapshot {
        self.stats_cell.lock().clone()
    }

    /// Reserve one free WCN6855 WMI vdev id for a newly-created netdev.
    /// The compare-exchange makes concurrent NEW_INTERFACE requests choose
    /// different slots without taking the async runtime mutex.
    pub fn reserve_vdev(&self) -> Option<u32> {
        let allowed = (1u32 << WCN6855_MAX_VDEVS) - 1;
        let mut current = self.vdev_slots.load(Ordering::Acquire);
        loop {
            let free = (!current) & allowed;
            if free == 0 {
                return None;
            }
            let vdev_id = free.trailing_zeros();
            let next = current | (1 << vdev_id);
            match self.vdev_slots.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(vdev_id),
                Err(observed) => current = observed,
            }
        }
    }

    /// Assign a role to a reserved slot if it still fits the WCN6855
    /// interface combination published through nl80211.  The role groups
    /// mirror WCN6855's `ath11k_mac_setup_iface_combinations`: at most two
    /// stations (the target advertises dual-station support), four
    /// AP/client/GO vdevs collectively, and one P2P-device vdev.
    ///
    /// A vdev is assigned before registration and changed only while down,
    /// so this lock is never held across WMI work or an await.
    pub fn assign_vdev_iftype(&self, vdev_id: u32, iftype: u32) -> bool {
        if (vdev_id as usize) >= WCN6855_MAX_VDEVS || !matches!(iftype, 2 | 3 | 6 | 8 | 9 | 10) {
            return false;
        }
        let mut roles = self.vdev_iftypes.lock();
        let old = roles[vdev_id as usize];
        roles[vdev_id as usize] = iftype;
        let mut station = 0usize;
        let mut ap_client_go = 0usize;
        let mut p2p_device = 0usize;
        for role in roles.iter().copied() {
            match role {
                2 => station += 1,
                3 | 8 | 9 => ap_client_go += 1,
                10 => p2p_device += 1,
                // A monitor is outside cfg80211's interface combinations.
                0 | 6 => {}
                _ => unreachable!("role was validated before publication"),
            }
        }
        if station <= 2 && ap_client_go <= WCN6855_MAX_VDEVS && p2p_device <= 1 {
            true
        } else {
            roles[vdev_id as usize] = old;
            false
        }
    }

    /// Release an unconfigured or fully removed virtual vdev.  The initial
    /// netdev owns vdev zero for the physical radio lifetime.
    pub fn release_vdev(&self, vdev_id: u32) {
        if vdev_id != 0 && (vdev_id as usize) < WCN6855_MAX_VDEVS {
            self.vdev_iftypes.lock()[vdev_id as usize] = 0;
            self.vdev_bindings.lock()[vdev_id as usize] = VdevBinding::default();
            self.mbssid_beacons.lock()[vdev_id as usize] = None;
            let mut transmitters = self.mbssid_transmitters.lock();
            transmitters[vdev_id as usize] = None;
            for transmitter in transmitters.iter_mut() {
                if *transmitter == Some(vdev_id) {
                    *transmitter = None;
                }
            }
            self.clear_operating_channel(vdev_id);
            self.vdev_slots.fetch_and(!(1 << vdev_id), Ordering::AcqRel);
        }
    }

    /// Publish the netdev identity immediately after construction. The slot
    /// has already been reserved, so this never races a new allocation.
    pub fn bind_vdev(&self, vdev_id: u32, name: &'static str, mac: [u8; 6]) {
        if (vdev_id as usize) < WCN6855_MAX_VDEVS {
            self.vdev_bindings.lock()[vdev_id as usize] = VdevBinding {
                name: Some(name),
                mac,
            };
        }
    }

    /// Resolve a TX_IFINDEX's netdev name to this radio's firmware vdev and
    /// BSSID. A name belonging to a different wiphy cannot be found here.
    pub fn vdev_for_name(&self, name: &str) -> Option<(u32, [u8; 6])> {
        self.vdev_bindings
            .lock()
            .iter()
            .enumerate()
            .find_map(|(vdev_id, binding)| {
                (binding.name == Some(name)).then_some((vdev_id as u32, binding.mac))
            })
    }

    /// Store the transmitting AP's generated template set after its first
    /// successful start or beacon update.
    pub fn set_mbssid_beacons(&self, vdev_id: u32, beacons: Option<MbssidBeaconSet>) {
        if (vdev_id as usize) < WCN6855_MAX_VDEVS {
            self.mbssid_beacons.lock()[vdev_id as usize] = beacons;
        }
    }

    /// Snapshot a transmitter's templates without holding a spin lock over
    /// any WMI wait in the non-transmitting vdev's start path.
    pub fn mbssid_beacons(&self, vdev_id: u32) -> Option<MbssidBeaconSet> {
        self.mbssid_beacons
            .lock()
            .get(vdev_id as usize)
            .cloned()
            .flatten()
    }

    /// Record or clear a non-transmitting vdev's selected transmitter. This
    /// is publication-only state; template lifetime remains tracked by
    /// [`Self::mbssid_beacons`].
    pub fn set_mbssid_transmitter(&self, vdev_id: u32, transmitter: Option<u32>) {
        if (vdev_id as usize) < WCN6855_MAX_VDEVS
            && transmitter.is_none_or(|tx| (tx as usize) < WCN6855_MAX_VDEVS)
        {
            self.mbssid_transmitters.lock()[vdev_id as usize] = transmitter;
        }
    }

    /// Names of virtual profiles that cfg80211 must remove with the named
    /// transmitting interface. The binding snapshot avoids holding either
    /// spin lock while a caller unregisters interfaces or queues WMI work.
    pub fn mbssid_dependents(&self, transmitter: u32) -> Vec<&'static str> {
        let transmitters = *self.mbssid_transmitters.lock();
        let bindings = *self.vdev_bindings.lock();
        transmitters
            .iter()
            .enumerate()
            .filter_map(|(vdev_id, selected)| {
                (*selected == Some(transmitter))
                    .then(|| bindings[vdev_id].name)
                    .flatten()
            })
            .collect()
    }

    /// Reserve `frequency_mhz` as one vdev's operating channel and return
    /// the frequency it replaces. The caller restores that value if its WMI
    /// transaction fails. Equal frequencies share a context; a third
    /// distinct context is refused before firmware sees the request.
    ///
    /// Pending association and CSA requests count as their requested
    /// context. This conservatively closes a sibling-vdev race; failure
    /// paths restore the old context, and terminal stop clears it. Physical
    /// reconstruction retains these logical reservations until each vdev is
    /// replayed or closed; firmware losing its context does not free a live
    /// netdev's claim for another virtual interface to steal.
    pub fn reserve_operating_channel(&self, vdev_id: u32, frequency_mhz: u32) -> Option<u32> {
        if (vdev_id as usize) >= WCN6855_MAX_VDEVS || frequency_mhz == 0 {
            return None;
        }
        let mut channels = self.operating_channels.lock();
        let old = channels[vdev_id as usize];
        channels[vdev_id as usize] = frequency_mhz;
        let mut distinct = [0u32; WCN6855_MAX_VDEVS];
        let mut count = 0usize;
        for frequency in channels.iter().copied().filter(|frequency| *frequency != 0) {
            if !distinct[..count].contains(&frequency) {
                distinct[count] = frequency;
                count += 1;
            }
        }
        if count <= 2 {
            if old != frequency_mhz {
                self.tx_power_stats.lock().invalidate();
            }
            Some(old)
        } else {
            channels[vdev_id as usize] = old;
            None
        }
    }

    /// Undo a failed operating-channel transition. The calling netdev's MAC
    /// mutex serializes transitions from that vdev.
    pub fn restore_operating_channel(&self, vdev_id: u32, frequency_mhz: u32) {
        if (vdev_id as usize) < WCN6855_MAX_VDEVS {
            let mut channels = self.operating_channels.lock();
            if channels[vdev_id as usize] != frequency_mhz {
                channels[vdev_id as usize] = frequency_mhz;
                self.tx_power_stats.lock().invalidate();
            }
        }
    }

    /// Forget a vdev's channel context once its station link or AP carrier
    /// is gone. This is deliberately idempotent for disconnect/recovery.
    pub fn clear_operating_channel(&self, vdev_id: u32) {
        self.restore_operating_channel(vdev_id, 0);
    }

    /// Request one coalesced active-channel survey refresh. This is called
    /// from the synchronous generic-netlink dump path; the next vdev worker
    /// owns the WMI send and event dispatch.
    pub fn request_bss_survey(&self) {
        self.bss_survey_requested.store(true, Ordering::Release);
    }

    /// Coalesce synchronous GET_INTERFACE demand across all sibling vdevs.
    pub fn request_tx_power(&self) {
        self.tx_power_requested.store(true, Ordering::Release);
    }

    pub fn take_tx_power_request(&self) -> bool {
        self.tx_power_requested.swap(false, Ordering::AcqRel)
    }

    /// Latest complete physical-pdev measurement, valid for one second.
    /// The caller retains its normal vdev fallback when no sample is current.
    pub fn firmware_tx_power_dbm(&self) -> Option<i32> {
        if self.is_dead() {
            return None;
        }
        self.tx_power_stats.lock().cached(self.now_ms())
    }

    /// `ar->state == ATH11K_STATE_ON`: some interface opened the radio
    /// (`ath11k_mac_op_start`) and no recovery is rebuilding it.
    fn radio_on(&self) -> bool {
        !self.is_dead() && self.radio_mac_users.load(Ordering::Acquire) != 0
    }

    /// `ath11k_thermal_show_temp` (thermal.c), the hwmon `temp1_input`
    /// read: the chip temperature in millidegrees Celsius. `-ENETDOWN`
    /// while the radio is off, the WMI send error, `-ESHUTDOWN` when the
    /// firmware crashed after the send, `-ETIMEDOUT` when no
    /// `WMI_PDEV_TEMPERATURE_EVENTID` came within
    /// `ATH11K_THERMAL_SYNC_TIMEOUT_HZ`. A crash during the wait completes
    /// `wmi_sync` (`ath11k_core_pre_reconfigure_recovery`), so, as in
    /// Linux, the last known temperature is returned then.
    pub async fn read_temperature_millic(&self, pdev_id: u32) -> Result<i32, i32> {
        if !self.radio_on() {
            return Err(ENETDOWN);
        }
        // reinit_completion(&ar->thermal.wmi_sync).
        self.lock().await.thermal.completed = false;
        self.wmi_send(&wmi::pdev_get_temperature_cmd(pdev_id))
            .await?;
        if self.lock().await.crash_flush {
            return Err(ESHUTDOWN);
        }
        let completed = self
            .wait_until(ATH11K_THERMAL_SYNC_TIMEOUT_MS, |rt| {
                rt.route_wmi_events();
                rt.thermal.completed.then_some(rt.thermal.temperature)
            })
            .await;
        match completed {
            Some(temperature) => Ok(temperature * 1000),
            None => {
                let rt = self.lock().await;
                if rt.crash_flush {
                    Ok(rt.thermal.temperature * 1000)
                } else {
                    log(format_args!("failed to synchronize thermal read"));
                    Err(ETIMEDOUT)
                }
            }
        }
    }

    /// The cooling device's `get_cur_state` (`ar->thermal.throttle_state`);
    /// `get_max_state` is [`ATH11K_THERMAL_THROTTLE_MAX`].
    pub async fn thermal_throttle_state(&self) -> u32 {
        self.lock().await.thermal.throttle_state
    }

    /// The cooling device's `set_cur_state`
    /// (`ath11k_thermal_set_cur_throttle_state` →
    /// `ath11k_thermal_set_throttling`, thermal.c): `state` is the percent
    /// of time firmware keeps data TX off. Above
    /// [`ATH11K_THERMAL_THROTTLE_MAX`] is `-EINVAL`; with the radio off
    /// nothing is sent and the state is recorded; otherwise the state is
    /// recorded only when `WMI_THERM_THROT_SET_CONF_CMDID` was sent.
    pub async fn set_thermal_throttling(&self, pdev_id: u32, state: u32) -> Result<(), i32> {
        if state > ATH11K_THERMAL_THROTTLE_MAX {
            log(format_args!(
                "throttle state {} is exceeding the limit {}",
                state, ATH11K_THERMAL_THROTTLE_MAX
            ));
            return Err(EINVAL);
        }
        if self.radio_on() {
            if let Err(error) = self
                .wmi_send(&wmi::therm_throt_set_conf_cmd(pdev_id, state))
                .await
            {
                log(format_args!(
                    "failed to send thermal mitigation duty cycle {} ret {}",
                    state, -error
                ));
                return Err(error);
            }
        }
        self.lock().await.thermal.throttle_state = state;
        Ok(())
    }

    /// Serialize the untagged PDEV statistics transaction in the physical
    /// runtime. Send/credit waits service CE/HTC/DP with the lock released.
    /// A dropped future leaves its reservation, even before publication;
    /// only a genuine response or a completed reset can permit replacement.
    pub async fn refresh_tx_power(&self, pdev_id: u32) -> Result<(), i32> {
        // The ordered MAC worker supplies the live on-channel predicate.
        // The interface-combination reservation cache is not firmware's
        // channel state and may be empty while an associated MAC is replayed.
        if self.is_dead() {
            return Ok(());
        }
        let Some(token) = self.tx_power_stats.lock().begin(pdev_id, self.now_ms()) else {
            return Ok(());
        };
        let command = super::fw_stats::request(pdev_id);
        let deadline = self.now_ms().saturating_add(self.wmi_send_ms);
        loop {
            let error = {
                let mut rt = self.lock().await;
                // Physical reset may have replaced the untagged transaction
                // while this old worker awaited the lock/credits. It must
                // never post into, mark or roll back the successor's owner.
                if !self.tx_power_stats.lock().owns(token) {
                    return Err(ESHUTDOWN);
                }
                rt.service();
                rt.route_wmi_events();
                if rt.crash_flush || rt.wowlan_suspended {
                    ESHUTDOWN
                } else if rt
                    .vdevs
                    .iter()
                    .any(|v| v.txq.stop_reasons(0) & (1 << txq::reason::DFS_CAC) != 0)
                {
                    super::mac::errno::EBUSY
                } else {
                    match rt.core.wmi_cmd_try_send(&command) {
                        Ok(()) => {
                            self.tx_power_stats.lock().published(token, self.now_ms());
                            return Ok(());
                        }
                        Err(error) => error,
                    }
                }
            };
            let retry = {
                let rt = self.lock().await;
                !rt.crash_flush && rt.core.wmi_send_retryable(error)
            };
            let now = self.now_ms();
            if !retry || now >= deadline {
                self.tx_power_stats.lock().send_failed(token);
                return Err(error);
            }
            ce::wait_for_service_turn(&self.irq, ((deadline - now) as u32).min(self.slice_ms))
                .await;
        }
    }

    /// Claim a pending survey request for one runtime worker.
    pub fn take_bss_survey_request(&self) -> bool {
        self.bss_survey_requested.swap(false, Ordering::AcqRel)
    }

    /// Replace this frequency's cached pdev counters after WMI validation.
    pub fn update_bss_survey(&self, survey: BssSurvey) {
        let mut surveys = self.bss_surveys.lock();
        if let Some(existing) = surveys
            .iter_mut()
            .find(|existing| existing.frequency_mhz == survey.frequency_mhz)
        {
            *existing = survey;
        } else {
            surveys.push(survey);
        }
    }

    /// Snapshot cached counters for a synchronous `GET_SURVEY` dump.
    pub fn bss_surveys(&self) -> Vec<BssSurvey> {
        self.bss_surveys.lock().clone()
    }

    /// Store a physical chain-mask policy. The generation makes every live
    /// MAC rebuild its host-side rates/capabilities before its next use.
    pub fn set_antenna_masks(&self, tx: u32, rx: u32) {
        let mut config = self.antenna_config.lock();
        let generation = config
            .as_ref()
            .map(|(_, generation)| generation.wrapping_add(1))
            .unwrap_or(1);
        *config = Some(((tx, rx), generation));
    }

    /// Snapshot the selected masks together with their generation.
    pub fn antenna_config(&self) -> Option<((u32, u32), u32)> {
        *self.antenna_config.lock()
    }

    /// Claim the one pdev WMI update for a desired mask generation. Only a
    /// MAC that is already part of a live started radio may claim it; a
    /// closed-radio policy is sent by its eventual `start_inner` instead.
    pub fn claim_antenna_programming(&self, generation: u32) -> bool {
        let mut seen = self.antenna_programmed_generation.load(Ordering::Acquire);
        loop {
            if seen == generation {
                return false;
            }
            match self.antenna_programmed_generation.compare_exchange_weak(
                seen,
                generation,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => seen = observed,
            }
        }
    }

    /// Store the all-vdev RTS policy and publish a generation for each live
    /// MAC worker to apply to its own WMI vdev.
    pub fn set_rts_threshold(&self, threshold: u32) {
        let mut config = self.rts_config.lock();
        config.0 = threshold;
        config.1 = config.1.wrapping_add(1);
    }

    /// Snapshot the retained RTS threshold and its update generation.
    pub fn rts_config(&self) -> (u32, u32) {
        *self.rts_config.lock()
    }

    /// All active physical channel contexts, used to mark survey records as
    /// `SURVEY_INFO_IN_USE`. Equal contexts naturally collapse at encoding.
    pub fn operating_channels(&self) -> [u32; WCN6855_MAX_VDEVS] {
        *self.operating_channels.lock()
    }

    /// Store the complete desired pdev SAR table after nl80211 validated a
    /// replacement request. The caller applies the same bytes to firmware on
    /// its ordered vdev worker; this copy is intentionally retained across a
    /// reset because firmware loses all pdev policy state there.
    pub fn set_bios_sar_table(&self, table: [u8; wmi::BIOS_SAR_TABLE_LEN]) {
        self.tx_power_stats.lock().invalidate();
        *self.bios_sar_table.lock() = Some(table);
    }

    /// Snapshot the pdev-wide SAR policy for initial start / recovery replay.
    pub fn bios_sar_table(&self) -> Option<[u8; wmi::BIOS_SAR_TABLE_LEN]> {
        *self.bios_sar_table.lock()
    }

    /// Clear a slot's old event and DP-local state before a newly allocated
    /// virtual netdev may bind it. `reserve_vdev` has already made this slot
    /// exclusive; a busy/recovering runtime asks NEW_INTERFACE to retry
    /// rather than letting an old VDEV_DELETE or scan event reach its new
    /// owner.
    pub fn prepare_vdev_slot(&self, vdev_id: u32) -> bool {
        let Some(mut g) = self.try_lock() else {
            return false;
        };
        let own = g.core.mac_addr.unwrap_or_default();
        {
            let Some(slot) = g.vdev_mut(vdev_id) else {
                return false;
            };
            *slot = VdevRuntime {
                link: LinkState {
                    own,
                    ..LinkState::default()
                },
                ..VdevRuntime::default()
            };
        }
        if let Some(events) = g.events.get_mut(vdev_id as usize) {
            events.clear();
        }
        true
    }

    /// Claim the pdev-wide MAC start sequence. `true` means the caller is
    /// the first open vif and must send `ath11k_mac_op_start`'s WMI setup.
    pub fn acquire_radio_mac(&self) -> bool {
        self.radio_mac_users.fetch_add(1, Ordering::AcqRel) == 0
    }

    /// Drop one open vif. `true` means the caller was last and must perform
    /// the pdev-wide `ath11k_mac_op_stop` cleanup.
    pub fn release_radio_mac(&self) -> bool {
        self.radio_mac_users.fetch_sub(1, Ordering::AcqRel) == 1
    }

    /// Claim the pdev-wide hardware scan engine for one vdev.  Firmware uses
    /// a fixed scan id on WCN6855, so accepting overlapping scan or ROC
    /// commands would make event completion ownership ambiguous.
    pub fn claim_scan(&self, vdev_id: u32) -> bool {
        self.scan_owner
            .compare_exchange(
                0,
                vdev_id.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Release a scan claim after terminal scan/ROC completion.  A stale
    /// release from another vdev is deliberately ignored.
    pub fn release_scan(&self, vdev_id: u32) {
        let owner = vdev_id.saturating_add(1);
        let _ = self
            .scan_owner
            .compare_exchange(owner, 0, Ordering::AcqRel, Ordering::Acquire);
    }

    /// Whether this vdev owns the radio scan engine.
    pub fn owns_scan(&self, vdev_id: u32) -> bool {
        self.scan_owner.load(Ordering::Acquire) == vdev_id.saturating_add(1)
    }

    /// Request ordered cancellation for a dropped normal-scan future. The
    /// physical ownership deliberately remains live until the vdev worker
    /// stops firmware's fixed-id scan.
    pub fn request_scan_cancel(&self, vdev_id: u32) {
        if (vdev_id as usize) < WCN6855_MAX_VDEVS {
            self.scan_cancel.fetch_or(1 << vdev_id, Ordering::Release);
        }
    }

    /// Take one vdev's queued cancellation request.
    pub fn take_scan_cancel(&self, vdev_id: u32) -> bool {
        if (vdev_id as usize) >= WCN6855_MAX_VDEVS {
            return false;
        }
        let bit = 1 << vdev_id;
        self.scan_cancel.fetch_and(!bit, Ordering::AcqRel) & bit != 0
    }

    /// `cfg80211` wiphy-wide DFS NOP check.  Expiry is evaluated at use time
    /// so removal of the vdev that observed radar cannot leave a stale radio
    /// restriction, nor can it make another vdev legal before 30 minutes.
    pub fn dfs_nop_active(&self, def: &ChanDef) -> bool {
        let now = self.now_ms();
        let mut nops = self.dfs_nops.lock();
        nops.retain(|nop| now < nop.deadline);
        nops.iter().any(|nop| chandef_overlaps(&nop.def, def))
    }

    /// Publish a radar-triggered NOP for every present and future vdev of
    /// this radio. Repeated radar reports for one chandef extend the same
    /// restriction rather than accumulating indistinguishable records.
    pub fn record_dfs_nop(&self, def: ChanDef, deadline: u64) {
        let now = self.now_ms();
        let mut nops = self.dfs_nops.lock();
        nops.retain(|nop| now < nop.deadline);
        if let Some(nop) = nops.iter_mut().find(|nop| nop.def == def) {
            nop.deadline = nop.deadline.max(deadline);
        } else {
            nops.push(RadioDfsNop { def, deadline });
        }
    }

    /// The radio's radar-detector diagnostics (latest report, counts, and
    /// the `dfs_block_radar_events` switch).
    pub fn radar_diagnostics(&self) -> super::mac::diag::RadarDiagnostics {
        *self.radar.lock()
    }

    /// ath11k debugfs `dfs_block_radar_events`: keep recording radar
    /// reports but stop handing them to the DFS state machine.
    pub fn set_dfs_block_radar_events(&self, block: bool) {
        self.radar.lock().block_radar_events = block;
    }

    /// Take the latest RDDM-backed device coredump. The dump is independent
    /// of firmware lifetime and is therefore still valid after recovery;
    /// taking it transfers ownership to the diagnostic/export consumer.
    pub fn take_firmware_crash_dump(&self) -> Option<FirmwareCrashDump> {
        self.firmware_crash_dump.lock().take()
    }

    fn publish_firmware_crash_dump(&self, dump: FirmwareCrashDump) {
        *self.firmware_crash_dump.lock() = Some(dump);
    }

    /// Give up on the device, keeping what the firmware was given.
    pub fn park(&self, what: alloc::boxed::Box<dyn core::any::Any + Send>) {
        self.parked.lock().push(what);
        self.dead.store(true, Ordering::Release);
    }

    /// The firmware notice to recover from, once (the runtime loop's
    /// `ath11k_core_reset` / `restart_work` trigger).
    pub async fn take_fw_notice(&self) -> Option<FwNotice> {
        let mut g = self.lock().await;
        g.fw_notice.take()
    }

    /// Linux `ath11k_mac_op_reconfig_complete` on a reset: the recovery
    /// succeeded, `fail_cont_count` = 0, the radio's queues are woken. This
    /// is the radio-wide half; the per-vif half (mac.c:9284-9289, the
    /// `support_fw_mac_sequence` station disconnect) is
    /// [`super::mac::Mac::hw_restart_disconnect`], which each rebuilt MAC
    /// instance calls after this returns.
    pub async fn reconfig_complete(&self) {
        let mut g = self.lock().await;
        g.reset.fail_cont_count = 0;
        g.stats.recoveries += 1;
        // ieee80211_reconfig → ieee80211_wake_queues_by_reason(DRIVER) for
        // every attached virtual interface on this physical radio.
        for vdev_id in 0..g.vdevs.len() as u32 {
            g.wake_queues_for(vdev_id, TxQueues::vif_queues(), txq::reason::DRIVER);
        }
    }

    /// A recovery attempt failed (`ath11k_core_reset`'s
    /// `fail_cont_count` / `reset_fail_timeout`); the runtime, if present,
    /// remembers it.
    fn recovery_failed(rt: &mut Rt<Io, Irq, Q>) {
        rt.reset.fail_cont_count += 1;
        rt.reset.reset_fail_timeout = rt.now_ms() + ATH11K_RESET_FAIL_TIMEOUT_MS;
    }

    /// The device half of a crash recovery: `ath11k_core_reset` (interrupts off,
    /// `ath11k_hif_power_down` + `ath11k_hif_power_up` for a reset), the
    /// QMI event work to FW_INIT_DONE, then `ath11k_core_restart` →
    /// `ath11k_core_reconfigure_on_crash` — after the device was reset or
    /// restarted its firmware, so nothing freed here is still used by the
    /// hardware: `ath11k_dp_pdev_free`, `ath11k_ce_cleanup_pipes`,
    /// `ath11k_wmi_detach`, `ath11k_dp_pdev_reo_cleanup`, `ath11k_dp_free`,
    /// `ath11k_hal_srng_clear`, CRASH_FLUSH cleared and
    /// `ath11k_core_qmi_firmware_ready` over the same transport and QMI
    /// session (new DP, HTC, WMI). The runtime is taken out of the slot
    /// for the whole of it (no lock is held across the awaits; `lock`
    /// callers wait). On failure the step is latched, what the firmware
    /// was given is parked and the device is marked dead.
    ///
    /// Contract for both builds (built-in `iface.rs`, `ath11k.ko`
    /// `iface_module.rs`), mirroring `ath11k_core_restart` →
    /// `ieee80211_restart_hw` → `ieee80211_reconfig`:
    /// 1. call with the transport's [`FwNotice`] (taken once with
    ///    [`Self::take_fw_notice`]) and the recovering radio's `pdev_id`;
    ///    nothing else may hold the runtime across it;
    /// 2. on `Ok`, build a new [`super::mac::Mac`] from the returned caps and
    ///    regulatory snapshot with the old instance's `config()`, open it
    ///    (`ath11k_mac_op_start` + `add_interface`) and replay what mac80211
    ///    retains (`restore_station_recovery` / `restore_ap_recovery`);
    /// 3. once every vif of the radio is rebuilt, call
    ///    [`Self::reconfig_complete`] once for the radio;
    /// 4. then call [`super::mac::Mac::hw_restart_disconnect`] on every
    ///    rebuilt MAC and report a returned disconnect to the SME (carrier
    ///    off + DISCONNECT, then reconnect). On WCN6855
    ///    (`support_fw_mac_sequence`) an associated station never survives
    ///    a firmware restart. It acts only on an association step 2
    ///    replayed with `restore_station_recovery`; a build that skips the
    ///    replay reports the station's loss (reason 1, locally generated)
    ///    itself.
    ///
    /// On `Err` the device is dead (parked): report the link loss and stop.
    pub async fn recover_device(
        &self,
        notice: FwNotice,
        pdev_id: u32,
    ) -> Result<Recovered, TransportError> {
        let power_cycle = matches!(notice, FwNotice::Reset(_));
        super::future_heap::build(|| {
            self.rebuild_after_transport_reset(
                move |qmi: &mut Q| {
                    alloc::boxed::Box::pin(async move {
                        qmi.recover(power_cycle).await.map(|()| None).map_err(|e| {
                            TransportError::new(
                                step::RECOVERY_FW,
                                (e.step & 0xffff) << 16 | (e.detail & 0xffff),
                                e.errno,
                            )
                        })
                    })
                },
                true,
                matches!(notice, FwNotice::Reset(MhiNotify::EeRddm)),
                pdev_id,
            )
        })
        .await
    }

    /// Recreate firmware, CE/DP and WMI after the non-WoW system-suspend
    /// HIF power cycle. This is structurally the same reconstruction as
    /// `restart_work`, but it must not count toward the crash-reset failure
    /// throttling or be reported as a firmware failure.
    pub async fn resume_after_system_suspend(&self) -> Result<Recovered, TransportError> {
        // The cold-resume caller must not embed the entire transport
        // reconstruction future or inline its large poll into PM resume.
        super::future_heap::build(|| {
            self.rebuild_after_transport_reset(
                move |qmi: &mut Q| {
                    alloc::boxed::Box::pin(async move {
                        // ath11k_core_resume_early: hif power-up only; the
                        // power-down ran in system_hif_power_down.
                        qmi.resume_power_up().await.map(|()| None).map_err(|e| {
                            TransportError::new(
                                step::RECOVERY_FW,
                                (e.step & 0xffff) << 16 | (e.detail & 0xffff),
                                e.errno,
                            )
                        })
                    })
                },
                false,
                false,
                0,
            )
        })
        .await
    }

    /// AHB remote-restart recovery for the SMP2P crash monitor: the
    /// caller-provided transport restart (remote shutdown + boot + a
    /// fresh WLFW session) replaces the PCI MHI power cycle; the
    /// reconstruction tail, failure throttling and park-on-failure are
    /// shared. A crash counts toward the reset throttle; no coredump is
    /// collected on this path (AHB coredump capture is not implemented).
    pub async fn recover_after_remote_restart<F>(
        &self,
        restart: F,
    ) -> Result<Recovered, TransportError>
    where
        F: for<'a> FnOnce(&'a mut Q) -> RestartFut<'a, Q>,
    {
        super::future_heap::build(|| self.rebuild_after_transport_reset(restart, true, false, 0))
            .await
    }

    // Taking and boxing the large inline runtime needs one transient move.
    // Keep that move out of the reconstruction poll's other core/DP locals.
    #[inline(never)]
    fn take_recovery_runtime(
        current: &mut Option<Rt<Io, Irq, Q>>,
    ) -> Option<alloc::boxed::Box<Rt<Io, Irq, Q>>> {
        current.take().map(alloc::boxed::Box::new)
    }

    // Release the transport teardown temporaries before polling firmware
    // and assembling the replacement runtime.
    #[inline(never)]
    fn rebuild_core(
        &self,
        core: RetainedCore<Io, Irq, Q>,
        mut dp: Dp,
    ) -> Result<RecoverySetup<Io, Irq, Q>, TransportError> {
        let (dp_cfg, sizes, msi) = (dp.cfg, dp.sizes, dp.msi());
        let (mut hif, qmi, cfg) = core.into_retained_parts();
        dp.pdev_free(&mut hif.ce.hal);
        hif.ce.cleanup_pipes();
        dp.pdev_reo_cleanup(&mut hif.ce.hal);
        dp.free(&mut hif.ce.hal);
        hif.ce.hal.srng_clear();
        hif.ce.crash_flush = false;
        let core = self.replace_core(hif, qmi, cfg)?;
        let hooks = alloc::boxed::Box::new(DpHooks::new(Some(dp_cfg), 0, sizes, msi));
        Ok((core, hooks))
    }

    // On failure the HIF and QMI session must be parked together.
    // Keep that transfer out of the old core's teardown frame.
    #[inline(never)]
    fn replace_core(
        &self,
        hif: CeHif<Io, Irq>,
        qmi: Q,
        cfg: super::core::CoreConfig,
    ) -> Result<RetainedCore<Io, Irq, Q>, TransportError> {
        match Ath11kCore::new_boxed(hif, qmi, cfg) {
            Ok(c) => Ok(c),
            Err((e, hif, qmi)) => {
                let te = TransportError::new(
                    step::RECOVERY_CORE,
                    (e.step & 0xffff) << 16 | (e.detail & 0xffff),
                    e.errno,
                );
                te.report("ath11k recovery: core");
                self.park(alloc::boxed::Box::new((hif, qmi)));
                Err(te)
            }
        }
    }

    // The by-value DP and runtime are needed only once firmware is ready.
    #[inline(never)]
    fn recovered_runtime(
        &self,
        core: RetainedCore<Io, Irq, Q>,
        hooks: &mut DpHooks,
        r: Result<(), TransportError>,
    ) -> Result<alloc::boxed::Box<Rt<Io, Irq, Q>>, TransportError> {
        let dp = hooks.dp.take();
        let (core, dp) = match (r, dp) {
            (Ok(()), Some(dp)) => (core, dp),
            (r, dp) => {
                let e = r
                    .err()
                    .unwrap_or(TransportError::new(step::DP_MISSING, 0, ENODEV));
                let te = TransportError::new(
                    step::RECOVERY_CORE,
                    (e.step & 0xffff) << 16 | (e.detail & 0xffff),
                    e.errno,
                );
                te.report("ath11k recovery: core");
                self.park(alloc::boxed::Box::new((core, dp)));
                return Err(te);
            }
        };
        Ok(alloc::boxed::Box::new(Rt::from_retained_core(core, dp)))
    }

    /// The common reconstruction tail for a firmware-reset recovery and an
    /// expected system-suspend cold cycle. `record_recovery_failure` is true
    /// only for a transport-reported crash: system resume failures still park
    /// the unsafe runtime, but never consume reset-throttle budget.
    /// `pdev_id` selects the radio whose caps the returned [`Recovered`]
    /// carries (0 = the legacy pdev-0 caps, as system resume uses).
    /// The transport restart is caller-provided: the PCI path power-cycles MHI
    /// and keeps the QMI session (`Ok(None)`); the AHB path restarts the
    /// remote and supplies a fresh WLFW session (`Ok(Some(qmi))`).
    async fn rebuild_after_transport_reset<F>(
        &self,
        restart: F,
        record_recovery_failure: bool,
        collect_crash_dump: bool,
        pdev_id: u32,
    ) -> Result<Recovered, TransportError>
    where
        F: for<'a> FnOnce(&'a mut Q) -> RestartFut<'a, Q>,
    {
        // Firmware lost all pdev state. Recreated MAC instances must elect a
        // fresh first opener rather than inheriting the old open-vif count.
        self.radio_mac_users.store(0, Ordering::Release);
        self.scan_owner.store(0, Ordering::Release);
        self.scan_cancel.store(0, Ordering::Release);
        self.bss_survey_requested.store(false, Ordering::Release);
        self.tx_power_requested.store(false, Ordering::Release);
        self.tx_power_stats.lock().invalidate();
        // Desired controls survive a firmware reset, but no newly rebuilt
        // pdev has received their current antenna generation yet.
        self.antenna_programmed_generation
            .store(0, Ordering::Release);
        // Associated STA/AP contexts are replayed while retaining carrier.
        // Keep their logical reservations throughout reset and cancellation;
        // the owning netdev clears its own slot if replay/teardown fails.
        self.bss_surveys.lock().clear();
        *self.mbssid_beacons.lock() = core::array::from_fn(|_| None);
        *self.mbssid_transmitters.lock() = [None; WCN6855_MAX_VDEVS];
        // Keep the original large runtime heap-owned while transport
        // restart awaits. Moving it into this future's inline state made
        // recovery polls reserve a second full runtime on the kernel stack.
        let taken = {
            let mut current = self.rt.lock().await;
            Self::take_recovery_runtime(&mut current)
        };
        let Some(mut rt) = taken else {
            return Err(TransportError::new(step::RECOVERY_CORE, 0, ENODEV));
        };
        // ath11k_hif_irq_disable + ath11k_hif_ce_irq_disable.
        set_dp_irqs_enabled(false);
        ce::set_ce_irqs_enabled(false);
        if collect_crash_dump {
            // `ath11k_pci_coredump_download` waits for BHIe RX before
            // `ath11k_core_reset` turns the radio over. A failed diagnostic
            // capture is reported by the transport but never prevents the
            // safety-critical reset/recovery sequence.
            super::future_heap::build(|| rt.core.qmi.collect_crash_dump()).await;
            if let Some(dump) = rt.core.qmi.take_crash_dump() {
                self.publish_firmware_crash_dump(dump);
            }
        }
        match restart(&mut rt.core.qmi).await {
            Ok(Some(q)) => rt.core.qmi = q,
            Ok(None) => {}
            Err(te) => {
                te.report("ath11k recovery: firmware");
                if record_recovery_failure {
                    Self::recovery_failed(&mut rt);
                }
                self.park(rt);
                return Err(te);
            }
        }
        // restart_work → ath11k_core_reconfigure_on_crash.
        let Rt {
            core,
            dp,
            vdevs,
            stats,
            reset,
            thermal,
            ..
        } = *rt;
        let (mut core, mut hooks) = self.rebuild_core(core, dp)?;
        // Heap-own the nested firmware/DP setup future too: boxed core and
        // hooks alone do not bound an inlined child poll's temporary frame.
        let r = super::future_heap::build(|| core.qmi_firmware_ready(&mut *hooks)).await;
        let mut rt = self.recovered_runtime(core, &mut hooks, r)?;
        // A completed physical transport reset terminates old untagged
        // statistics transactions; reuse the physical cache identity.
        self.tx_power_stats.lock().reset();
        rt.tx_power_stats = self.tx_power_stats.clone();
        rt.radar = self.radar.clone();
        rt.stats_cell = self.stats_cell.clone();
        // mac80211's queues (still stopped for the driver) and the
        // statuses not yet reported survive the restart.  Keep that state
        // per vdev so a restart cannot deliver vdev 1's requested-TX
        // completion to vdev 0.
        rt.vdevs = vdevs;
        rt.stats = stats;
        rt.reset = reset;
        // `ar->thermal` lives in `struct ath11k` across the restart; the
        // firmware's own throttling configuration does not (Linux does not
        // resend it either).
        rt.thermal = Thermal {
            completed: false,
            ..thermal
        };
        // The caps belong to the recovering netdev's radio, not pdev 0:
        // a radio-1 netdev rebuilt with radio-0 bands/chains/MAC would
        // come up as the wrong radio. Pdev 0 keeps the legacy path
        // exactly (system resume passes 0).
        let caps_r = if pdev_id == 0 {
            rt.device_caps()
        } else {
            rt.device_caps_for(pdev_id)
        };
        let r = match caps_r {
            Ok(caps) => Ok(Recovered {
                caps,
                reg_info: rt.core.reg_info.clone(),
            }),
            Err(e) => {
                TransportError::new(step::RECOVERY_MAC, 3, e.errno).report("ath11k recovery: caps");
                Err(e)
            }
        };
        if r.is_err() && record_recovery_failure {
            Self::recovery_failed(&mut rt);
        }
        *self.rt.lock().await = Some(*rt);
        r
    }

    pub fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    /// Queue a synchronous port call.
    pub fn push_op(&self, op: SyncOp) {
        self.ops.lock().push_back(op);
    }

    fn take_ops(&self) -> VecDeque<SyncOp> {
        core::mem::take(&mut *self.ops.lock())
    }

    /// Lock the runtime and apply the queued synchronous calls. While a
    /// recovery owns the runtime this waits for it (on a dead device,
    /// forever: nothing will come back).
    pub async fn lock(&self) -> RtGuard<'_, Io, Irq, Q> {
        loop {
            {
                let mut g = self.rt.lock().await;
                if let Some(rt) = g.as_mut() {
                    for op in self.take_ops() {
                        rt.apply(op);
                    }
                    return RtGuard(g);
                }
            }
            if self.is_dead() {
                core::future::pending::<()>().await;
            }
            ce::wait_for_service_turn(&self.irq, self.slice_ms).await;
        }
    }

    /// [`Self::lock`] without waiting (sync callers: the netdev drain
    /// hook); `None` while busy or recovering.
    pub fn try_lock(&self) -> Option<RtGuard<'_, Io, Irq, Q>> {
        let mut g = self.rt.try_lock()?;
        let rt = g.as_mut()?;
        for op in self.take_ops() {
            rt.apply(op);
        }
        Some(RtGuard(g))
    }

    /// Service the device until `f` yields or `timeout_ms` passes (0 =
    /// one pass), sleeping on the interrupt source between passes.
    pub async fn wait_until<T: Send>(
        &self,
        timeout_ms: u32,
        mut f: impl FnMut(&mut Rt<Io, Irq, Q>) -> Option<T> + Send,
    ) -> Option<T> {
        let deadline = self.now_ms().saturating_add(timeout_ms as u64);
        loop {
            let (r, flushed) = {
                let mut g = self.lock().await;
                g.service();
                (f(&mut g), g.crash_flush)
            };
            if r.is_some() {
                return r;
            }
            // ath11k_core_pre_reconfigure_recovery completes every
            // waiter: none outlives a crash.
            if flushed {
                return None;
            }
            let now = self.now_ms();
            if now >= deadline {
                return None;
            }
            ce::wait_for_service_turn(&self.irq, ((deadline - now) as u32).min(self.slice_ms))
                .await;
        }
    }

    /// `ath11k_wmi_cmd_send`: retry while HTC lacks credits (or the CE
    /// ring is full without credit flow) for `WMI_SEND_TIMEOUT_HZ`.
    pub async fn wmi_send(&self, cmd: &WmiCmd) -> Result<(), i32> {
        self.wmi_send_on(0, cmd).await
    }

    /// [`Self::wmi_send`] on `wmi_ab.wmi[pdev]` (pdev order; index 0 is
    /// the soc / pdev-0 handle, so this is [`Self::wmi_send`] for
    /// index 0). A port's pdev selects its endpoint; see
    /// [`super::core::Ath11kCore::wmi_cmd_try_send_on`].
    pub async fn wmi_send_on(&self, pdev: u32, cmd: &WmiCmd) -> Result<(), i32> {
        enum Try {
            Done,
            Retry(i32),
            Fail(i32),
        }
        let deadline = self.now_ms().saturating_add(self.wmi_send_ms);
        loop {
            let t = {
                let mut g = self.lock().await;
                g.service();
                match g.core.wmi_cmd_try_send_on(pdev, cmd) {
                    Ok(()) => Try::Done,
                    // "if (ret && CRASH_FLUSH) ret = -ESHUTDOWN"
                    Err(_) if g.crash_flush => Try::Fail(ESHUTDOWN),
                    Err(e) if g.core.wmi_send_retryable(e) => Try::Retry(e),
                    Err(e) => Try::Fail(e),
                }
            };
            match t {
                Try::Done => return Ok(()),
                Try::Fail(e) => return Err(e),
                Try::Retry(e) => {
                    let now = self.now_ms();
                    if now >= deadline {
                        log(format_args!(
                            "wmi command {:#x} timeout (-{})",
                            cmd.cmd_id, e
                        ));
                        return Err(e);
                    }
                    ce::wait_for_service_turn(
                        &self.irq,
                        ((deadline - now) as u32).min(self.slice_ms),
                    )
                    .await;
                }
            }
        }
    }

    /// Discard an earlier WoW completion before issuing a new enable or wake
    /// command.  Linux reinitialises the relevant completion object at this
    /// boundary so a stale firmware response cannot satisfy a later command.
    pub async fn clear_wow_control_completions(&self) {
        let mut g = self.lock().await;
        let _ = g.core.take_htc_suspend_complete();
        let _ = g.core.take_wow_wakeup();
    }

    /// Wait for `SEND_SUSPEND_COMPLETE` or `NACK_SUSPEND` from HTC endpoint
    /// zero while continuing to service CE/HTC/WMI/DP.  `None` means the
    /// three-second Linux timeout or a crash-flush; `Some(false)` is a NACK
    /// that the WoW owner retries after 200 ms.
    pub async fn wait_wow_suspend_complete(&self) -> Option<bool> {
        self.wait_until(ATH11K_WOW_COMPLETION_TIMEOUT_MS, |rt| {
            rt.core.take_htc_suspend_complete()
        })
        .await
    }

    /// Wait for `WMI_WOW_WAKEUP_HOST_EVENTID` while keeping the device
    /// runtime alive.  The event, rather than HTC endpoint-zero's
    /// diagnostic `WAKEUP_FROM_SUSPEND`, is what `ath11k_wow_wakeup` waits
    /// for in Linux.  Unlike a suspend NACK there is no retry response.
    pub async fn wait_wow_wakeup_complete(&self) -> Option<wmi::WowWakeup> {
        self.wait_until(ATH11K_WOW_COMPLETION_TIMEOUT_MS, |rt| {
            rt.core.take_wow_wakeup()
        })
        .await
    }

    /// Send HTT messages in order (no credit flow on HTT); the first
    /// failure is returned.
    async fn htt_send_all(&self, msgs: &[Vec<u8>]) -> Result<(), i32> {
        let mut g = self.lock().await;
        for m in msgs {
            g.core.htt_send(m).map_err(|e| e.errno)?;
        }
        Ok(())
    }

    /// Received data frames waiting for the interface (Ethernet II +
    /// the hardware checksum verdict).
    pub async fn take_rx(&self) -> Vec<(Vec<u8>, bool)> {
        self.take_rx_for(0).await
    }

    /// Monitor frames routed to `vdev_id` (its pdev's started monitor
    /// vdev) since the last call; services the device first.
    pub async fn take_monitor_rx_for(&self, vdev_id: u32) -> Vec<super::dp_mon::MonRxFrame> {
        let mut g = self.lock().await;
        g.service();
        g.vdev_mut(vdev_id)
            .map(|vdev| vdev.monitor_rx.drain(..).collect())
            .unwrap_or_default()
    }

    /// As [`Self::take_rx`], but only for a selected firmware vdev.
    pub async fn take_rx_for(&self, vdev_id: u32) -> Vec<(Vec<u8>, bool)> {
        let mut g = self.lock().await;
        g.service();
        g.vdev_mut(vdev_id)
            .map(|vdev| vdev.link.data_rx.drain(..).collect())
            .unwrap_or_default()
    }

    /// Frames from the interface (`(Ethernet, CHECKSUM_PARTIAL)`): queue
    /// each on its AC, push what the hardware queues allow, service.
    /// Returns each frame's enqueue result.
    pub async fn tx_frames(&self, frames: Vec<(Vec<u8>, bool)>) -> Vec<Result<(), i32>> {
        self.tx_frames_for(0, frames).await
    }

    /// As [`Self::tx_frames`], but enqueue solely on `vdev_id`'s TXQs.
    pub async fn tx_frames_for(
        &self,
        vdev_id: u32,
        frames: Vec<(Vec<u8>, bool)>,
    ) -> Vec<Result<(), i32>> {
        self.tx_frames_with_flags_for(
            vdev_id,
            frames
                .into_iter()
                .map(|(eth, csum_partial)| (eth, csum_partial, false))
                .collect(),
        )
        .await
    }

    /// As [`Self::tx_frames_for`], with the already-validated
    /// `IEEE80211_TX_INTFL_DONT_ENCRYPT` decision for each Ethernet frame.
    /// This private driver-side extension is necessary because association
    /// level `CONTROL_PORT_NO_ENCRYPT` is applied to ordinary netdev frames
    /// before the async TXQ crosses into the runtime.
    pub async fn tx_frames_with_flags_for(
        &self,
        vdev_id: u32,
        frames: Vec<(Vec<u8>, bool, bool)>,
    ) -> Vec<Result<(), i32>> {
        let mut g = self.lock().await;
        let r = frames
            .into_iter()
            .map(|(eth, csum, no_encrypt)| g.tx_enqueue_ack(vdev_id, eth, csum, no_encrypt, None))
            .collect();
        g.tx_push_for(vdev_id);
        g.service();
        r
    }

    /// Queue one control-port Ethernet frame with an explicit
    /// `IEEE80211_TX_INTFL_DONT_ENCRYPT` request. This mirrors the normal
    /// stack TXQ path but keeps the nl80211 per-frame flag out of the public
    /// netdev data path.
    pub async fn tx_control_port_for(
        &self,
        vdev_id: u32,
        eth: Vec<u8>,
        no_encrypt: bool,
    ) -> Result<(), i32> {
        let mut g = self.lock().await;
        let result = g.tx_enqueue_ack(vdev_id, eth, false, no_encrypt, None);
        g.tx_push_for(vdev_id);
        g.service();
        result
    }

    /// Queue an Ethernet frame with `IEEE80211_TX_CTL_REQ_TX_STATUS` and
    /// return the private ACK-status ID. The caller later consumes it with
    /// [`Self::take_eth_tx_status_for`]; unlike
    /// [`Self::send_eth_tx_status_for`], this never waits in the runtime
    /// worker that must itself continue servicing WBM completions.
    pub async fn enqueue_eth_tx_status_for(
        &self,
        vdev_id: u32,
        eth: Vec<u8>,
        no_encrypt: bool,
    ) -> Result<u32, i32> {
        let mut g = self.lock().await;
        let id = g.tx_enqueue_status_no_encrypt_for(vdev_id, eth, no_encrypt)?;
        g.tx_push_for(vdev_id);
        g.service();
        Ok(id)
    }

    /// Ordinary module skbs use their actual TX-buffer lifetime, like
    /// Linux ath11k, without allocating mac80211 requested-ACK IDs.
    pub async fn enqueue_host_tx_batch_for(&self, vdev_id: u32, frames: Vec<(u64, Vec<u8>)>) {
        let mut g = self.lock().await;
        for (ticket, eth) in frames {
            let host = super::txq::HostTxTag { vdev_id, ticket };
            if g.tx_enqueue_full(vdev_id, eth, false, false, None, Some(host))
                .is_err()
            {
                g.host_tx_complete(Some(host));
            }
        }
        g.tx_push_for(vdev_id);
        g.service();
    }

    /// Drain every terminal owner already observed. Callers service first;
    /// collection itself must not reap a second undelivered RX batch. There
    /// is no requested-ID scan or need for another interrupt to collect it.
    pub async fn take_host_tx_done_for(&self, vdev_id: u32) -> Vec<u64> {
        let mut g = self.lock().await;
        let mut tickets = Vec::new();
        g.host_tx_done.retain(|tag| {
            if tag.vdev_id == vdev_id {
                tickets.push(tag.ticket);
                false
            } else {
                true
            }
        });
        tickets
    }

    /// After module admission is quiesced, cancel logical host ownership.
    /// DP coherent buffers remain pinned until hardware completes or resets.
    pub async fn cancel_host_tx_for(&self, vdev_id: u32) {
        let mut g = self.lock().await;
        g.purge_txqs_for(vdev_id);
        g.dp.detach_host_tx(vdev_id);
        g.host_tx_done.retain(|tag| tag.vdev_id != vdev_id);
    }

    /// Copy-mode module data batch: reserve per-frame terminal status IDs,
    /// then push/service once for the whole bounded batch. Returning from
    /// this call transfers into TXQs; it does not complete host ownership.
    pub async fn enqueue_eth_tx_status_batch_for(
        &self,
        vdev_id: u32,
        frames: Vec<Vec<u8>>,
    ) -> Vec<Result<u32, i32>> {
        let mut g = self.lock().await;
        let ids = frames
            .into_iter()
            .map(|eth| g.tx_enqueue_status_no_encrypt_for(vdev_id, eth, false))
            .collect();
        g.tx_push_for(vdev_id);
        g.service();
        ids
    }

    /// Collect only these requested statuses after one runtime service pass.
    /// Control-port/probe statuses remain queued for their original owners.
    pub async fn take_eth_tx_status_batch_for(
        &self,
        vdev_id: u32,
        ids: &[u32],
    ) -> Vec<(u32, TxStatus)> {
        let mut g = self.lock().await;
        g.service();
        let mut completed = Vec::new();
        if let Some(vdev) = g.vdev_mut(vdev_id) {
            let owned: Vec<_> = vdev
                .ack_status
                .iter()
                .filter_map(|(id, _)| ids.contains(id).then_some(*id))
                .collect();
            for id in owned {
                if let Some(status) = vdev.take_ack_status(id) {
                    completed.push((id, status));
                }
            }
        }
        completed
    }

    /// Consume a completed requested-TX status without waiting. This is the
    /// asynchronous counterpart of [`Self::send_eth_tx_status_for`] for
    /// nl80211 control-port frames: an interface worker polls it between
    /// normal device-service slices and publishes the matching cookie.
    pub async fn take_eth_tx_status_for(&self, vdev_id: u32, id: u32) -> Option<TxStatus> {
        let mut g = self.lock().await;
        g.service();
        let vdev = g.vdev_mut(vdev_id)?;
        vdev.take_ack_status(id)
    }

    /// Abandon selected raw requested-status responses after quiescing their
    /// producer. Purged/terminal IDs are released; an in-flight ID remains
    /// reserved until DP terminal status so it cannot name a different skb.
    /// Coherent DMA remains owned by DP throughout.
    pub async fn cancel_eth_tx_status_for(&self, vdev_id: u32, ids: &[u32]) {
        let mut g = self.lock().await;
        // Purge and cancel under one runtime lock: a new control-port frame
        // cannot reuse an old purged ID between these operations.
        g.purge_txqs_for(vdev_id);
        if let Some(vdev) = g.vdev_mut(vdev_id) {
            for id in ids {
                vdev.abandon_ack_status(*id);
            }
        }
    }

    /// Drain this vdev's locally detected TKIP Michael failures. The
    /// netdev calls it after every runtime service slice and publishes the
    /// corresponding cfg80211 MLME event without taking the MAC mutex.
    pub async fn take_mic_failures_for(&self, vdev_id: u32) -> Vec<MichaelMicFailure> {
        let mut g = self.lock().await;
        g.service();
        g.vdev_mut(vdev_id)
            .map(|vdev| vdev.mic_failures.drain(..).collect())
            .unwrap_or_default()
    }

    /// Send an Ethernet frame asking for its TX status and wait ≤
    /// `timeout_ms` for it (`ieee80211_tx_control_port` with a cookie →
    /// `cfg80211_control_port_tx_status`, the mlme probe's
    /// `ieee80211_sta_tx_notify`). Timeout abandons the response; its ID
    /// remains reserved until queued/HW ownership reaches terminal status.
    pub async fn send_eth_tx_status(&self, eth: &[u8], timeout_ms: u32) -> Result<TxStatus, i32> {
        self.send_eth_tx_status_for(0, eth, timeout_ms).await
    }

    /// As [`Self::send_eth_tx_status`], with the completion namespace and
    /// TXQ selected by `vdev_id`.
    pub async fn send_eth_tx_status_for(
        &self,
        vdev_id: u32,
        eth: &[u8],
        timeout_ms: u32,
    ) -> Result<TxStatus, i32> {
        let owner = AckWaitOwner::new();
        let id = {
            let mut g = self.lock().await;
            let id = g.tx_enqueue_status_for(vdev_id, eth.to_vec())?;
            g.vdev_mut(vdev_id)
                .ok_or(ENODEV)?
                .register_ack_waiter(id, &owner);
            g.tx_push_for(vdev_id);
            g.service();
            id
        };
        let r = self
            .wait_until(timeout_ms, |rt| {
                let Some(vdev) = rt.vdev_mut(vdev_id) else {
                    return Some(Err(ENODEV));
                };
                vdev.take_waiter_status(id, &owner)
            })
            .await;
        // The same Drop path handles timeout, error unwind and cancellation.
        // A successful collection has already removed the flag registration.
        r.unwrap_or(Err(ETIMEDOUT))
    }

    /// Send the mac80211 connection-monitor Null / QoS Null probe and
    /// return its requested TX status. Timeout abandons its response, just
    /// as [`Self::send_eth_tx_status`] does for a control-port frame.
    pub async fn probe_ap(&self, timeout_ms: u32) -> Result<TxStatus, i32> {
        self.probe_ap_for(0, timeout_ms).await
    }

    /// As [`Self::probe_ap`], but issue the nullfunc on `vdev_id`.
    pub async fn probe_ap_for(&self, vdev_id: u32, timeout_ms: u32) -> Result<TxStatus, i32> {
        let owner = AckWaitOwner::new();
        let id = {
            let mut g = self.lock().await;
            let id = g.tx_nullfunc_status_for(vdev_id)?;
            g.vdev_mut(vdev_id)
                .ok_or(ENODEV)?
                .register_ack_waiter(id, &owner);
            g.service();
            id
        };
        let r = self
            .wait_until(timeout_ms, |rt| {
                let Some(vdev) = rt.vdev_mut(vdev_id) else {
                    return Some(Err(ENODEV));
                };
                vdev.take_waiter_status(id, &owner)
            })
            .await;
        // The same Drop path handles timeout, error unwind and cancellation.
        // A successful collection has already removed the flag registration.
        r.unwrap_or(Err(ETIMEDOUT))
    }

    /// `ieee80211_flush_queues(local, sdata, drop)` for the station vif:
    /// stop the vif's hardware queues (`QUEUE_STOP_REASON_FLUSH`), purge
    /// the TXQs when `drop`, `drv_flush` (`ath11k_mac_op_flush`: nothing
    /// when `drop`, else `ath11k_mac_flush_tx_complete` — wait ≤ 5 s each
    /// for no pending data and no pending management frame), wake.
    pub async fn flush_queues(&self, drop: bool) {
        self.flush_queues_for(0, drop).await;
    }

    /// As [`Self::flush_queues`], scoped to one vdev's mac80211 TXQs.
    /// The pdev completion rings and WMI management queue remain physical
    /// radio resources, so their drain waits intentionally stay shared.
    pub async fn flush_queues_for(&self, vdev_id: u32, drop: bool) {
        let q = TxQueues::vif_queues();
        {
            let mut g = self.lock().await;
            g.stop_queues_for(vdev_id, q, txq::reason::FLUSH);
            if drop {
                g.purge_txqs_for(vdev_id);
            }
        }
        if !drop {
            let data = self
                .wait_until(ATH11K_FLUSH_TIMEOUT_MS, |rt| {
                    (rt.dp.pdev.as_ref().map_or(0, |p| p.num_tx_pending) == 0).then_some(())
                })
                .await;
            if data.is_none() {
                log(format_args!("failed to flush transmit queue"));
            }
            let mgmt = self
                .wait_until(ATH11K_FLUSH_TIMEOUT_MS, |rt| {
                    (rt.mgmt.pending == 0).then_some(())
                })
                .await;
            if mgmt.is_none() {
                log(format_args!("failed to flush mgmt transmit queue"));
            }
        }
        let mut g = self.lock().await;
        g.wake_queues_for(vdev_id, q, txq::reason::FLUSH);
        g.service();
    }
}

/// The ports the mac layer drives (`Mac<Port, Port>`).
#[allow(missing_debug_implementations)]
pub struct Port<Io: RtIo, Irq: DpIrq, Q: RtQmi>(
    pub Arc<Shared<Io, Irq, Q>>,
    /// The only WMI vdev this port is allowed to consume or mutate.
    pub u32,
    /// The pdev (`wmi_ab.wmi[pdev]`, `ar->pdev->pdev_id`) whose WMI
    /// endpoint this port's commands go to and whose DP rings its
    /// peer setup configures. Vdev slots are global across radios,
    /// so the vdev alone cannot identify a radio once more than one
    /// exists; the pdev is what routes commands to the right radio.
    pub u32,
);

impl<Io: RtIo, Irq: DpIrq, Q: RtQmi> Clone for Port<Io, Irq, Q> {
    fn clone(&self) -> Self {
        Port(self.0.clone(), self.1, self.2)
    }
}

impl<Io: RtIo, Irq: DpIrq, Q: RtQmi> WmiPort for Port<Io, Irq, Q> {
    async fn send(&self, cmd: WmiCmd) -> Result<(), i32> {
        self.0.wmi_send_on(self.2, &cmd).await
    }

    async fn next_event(&self, timeout_ms: u32) -> Option<Vec<u8>> {
        self.0
            .wait_until(timeout_ms, |rt| rt.take_vdev_event(self.1))
            .await
    }

    async fn mgmt_tx(&self, vdev_id: u32, frame: &[u8], chanfreq: Option<u32>) -> Result<u32, i32> {
        if vdev_id != self.1 {
            // A MAC instance may never submit management traffic through a
            // sibling's port; this would otherwise make completion routing
            // non-deterministic on a concurrent radio.
            return Err(ENODEV);
        }
        let (id, cmd) = {
            let mut g = self.0.lock().await;
            g.mgmt_tx_prepare(vdev_id, frame, chanfreq)?
        };
        match self.0.wmi_send_on(self.2, &cmd).await {
            Ok(()) => {
                let mut g = self.0.lock().await;
                g.mgmt.pending += 1;
                g.stats.mgmt_tx += 1;
                Ok(id)
            }
            Err(e) => {
                // err_unmap_buf / err_free_idr.
                let mut g = self.0.lock().await;
                g.mgmt.bufs.remove(id);
                Err(e)
            }
        }
    }

    fn mgmt_tx_done(&self, desc_id: u32) {
        self.0.push_op(SyncOp::MgmtTxDone(desc_id));
    }

    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }

    fn max_msg_len(&self) -> u32 {
        self.0.max_msg_len
    }

    fn random_bytes(&self, out: &mut [u8]) -> Result<(), i32> {
        (self.0.rng)(out)
    }
}

impl<Io: RtIo, Irq: DpIrq, Q: RtQmi> DataPort for Port<Io, Irq, Q> {
    async fn ppdu_stats_req(&self) -> Result<(), i32> {
        // ath11k_dp_tx_htt_h2t_ppdu_stats_req(ar, HTT_PPDU_STATS_TAG_DEFAULT)
        let msgs: Vec<Vec<u8>> = {
            let g = self.0.lock().await;
            htt::ppdu_stats_cfg_msgs(
                self.2,
                g.dp.cfg.num_rxdma_per_pdev,
                htt::HTT_PPDU_STATS_TAG_DEFAULT,
            )
            .iter()
            .map(|m| m.to_vec())
            .collect()
        };
        self.0.htt_send_all(&msgs).await
    }

    async fn mon_status_default(&self, enable: bool) -> Result<(), i32> {
        let mut g = self.0.lock().await;
        let msgs = {
            let rt = &mut *g;
            rt.dp
                .mon_status_default_msgs_for(&rt.core.hif.ce.hal, self.2, enable)
                .map_err(|e| e.errno)?
        };
        // Linux keeps going and returns the last ring's result.
        let mut ret = Ok(());
        for m in &msgs {
            ret = g.core.htt_send(m).map_err(|e| e.errno);
        }
        if enable && !g.dp.cfg.rxdma1_enable {
            // mod_timer(&ab->mon_reap_timer, …) (deleted only by
            // ath11k_mac_op_stop / ath11k_dp_free).
            let now = g.now_ms();
            g.mon_reap_at = Some(now + ATH11K_MON_TIMER_INTERVAL);
        }
        ret
    }

    async fn monitor_mode(&self, start: bool) -> Result<(), i32> {
        // ath11k_mac_monitor_start / _stop: ATH11K_FLAG_MONITOR_STARTED,
        // then ath11k_dp_tx_htt_monitor_mode_ring_config(ar, !start).
        let mac_id = self.2;
        let mut g = self.0.lock().await;
        if !g.dp.monitor_capable() {
            return Err(super::dp_ring::EOPNOTSUPP);
        }
        g.dp.set_monitor_started(mac_id, start);
        g.monitor_vdevs.retain(|(m, _)| *m != mac_id);
        if start {
            g.monitor_vdevs.push((mac_id, self.1));
        } else if let Some(vdev) = g.vdev_mut(self.1) {
            vdev.monitor_rx.clear();
        }
        let msgs = {
            let rt = &mut *g;
            rt.dp
                .monitor_mode_ring_config_msgs(&rt.core.hif.ce.hal, mac_id, !start)
                .map_err(|e| e.errno)?
        };
        for m in &msgs {
            g.core.htt_send(m).map_err(|e| e.errno)?;
        }
        Ok(())
    }

    fn vdev_tx_attach(&self, vdev_id: u32, addr: [u8; 6], ap: bool) {
        self.0.push_op(SyncOp::VdevTxAttach { vdev_id, addr, ap });
    }

    fn ap_started(&self, vdev_id: u32, bssid: [u8; 6], privacy: bool) {
        self.0.push_op(SyncOp::ApStarted {
            vdev_id,
            bssid,
            privacy,
        });
    }

    fn ap_stopped(&self, vdev_id: u32) {
        self.0.push_op(SyncOp::ApStopped { vdev_id });
    }

    fn ap_channel_switching(&self, vdev_id: u32, blocked: bool) {
        self.0
            .push_op(SyncOp::ApChannelSwitching { vdev_id, blocked });
    }

    fn ap_dfs_cac(&self, vdev_id: u32, running: bool) {
        self.0.push_op(SyncOp::ApDfsCac { vdev_id, running });
    }

    fn dfs_nop_active(&self, def: &ChanDef) -> bool {
        self.0.dfs_nop_active(def)
    }

    fn record_dfs_nop(&self, def: ChanDef, deadline: u64) {
        self.0.record_dfs_nop(def, deadline);
    }

    fn radar_events_blocked(&self) -> bool {
        self.0.radar.lock().block_radar_events
    }

    fn ap_station_added(&self, vdev_id: u32, addr: [u8; 6], wme: bool) {
        self.0
            .push_op(SyncOp::ApStationAdded { vdev_id, addr, wme });
    }

    fn ap_station_removed(&self, vdev_id: u32, addr: [u8; 6]) {
        self.0.push_op(SyncOp::ApStationRemoved { vdev_id, addr });
    }

    fn ap_group_key(&self, vdev_id: u32, installed: bool) {
        self.0.push_op(SyncOp::ApGroupKey { vdev_id, installed });
    }

    async fn wait_peer_mapped(
        &self,
        vdev_id: u32,
        addr: [u8; 6],
        mapped: bool,
        timeout_ms: u32,
    ) -> Result<(), i32> {
        self.0
            .wait_until(timeout_ms, |rt| {
                let peer = rt
                    .dp
                    .peers
                    .iter()
                    .find(|p| p.vdev_id as u32 == vdev_id && p.addr == addr)
                    .copied();
                match (peer, mapped) {
                    (Some(p), true) => {
                        if rt.vdev(vdev_id).is_some_and(|vdev| vdev.ap_configured) {
                            // AP peers are selected from the AP table after
                            // their WMI association completes; do not make a
                            // client look like the one station BSS peer.
                            return Some(());
                        }
                        // ath11k_peer_create (STA vif): arvif->ast_hash /
                        // ast_idx from the BSS peer.
                        if let Some(v) =
                            rt.vdev_mut(vdev_id).and_then(|vdev| vdev.link.vif.as_mut())
                        {
                            v.ast_hash = p.ast_hash;
                            v.ast_idx = p.hw_peer_id;
                        }
                        if let Some(vdev) = rt.vdev_mut(vdev_id) {
                            vdev.link.bss = Some(addr);
                        }
                        Some(())
                    }
                    (None, false) => {
                        if rt.vdev(vdev_id).is_some_and(|vdev| vdev.ap_configured) {
                            return Some(());
                        }
                        if let Some(vdev) = rt
                            .vdev_mut(vdev_id)
                            .filter(|vdev| vdev.link.bss == Some(addr))
                        {
                            vdev.link.bss = None;
                            vdev.link.authorized = false;
                            vdev.link.ptk = false;
                            vdev.link.wme = false;
                            vdev.link.last_tx_rate = None;
                            vdev.link.last_ppdu_tx_rate = None;
                            vdev.link.last_rx_rate = None;
                            vdev.link.tx_duration_us = 0;
                            vdev.link.last_ppdu_signal_dbm = None;
                            vdev.link.ppdu_rssi_ewma = None;
                            vdev.link.ppdu_signal_avg_dbm = None;
                            vdev.link.chain_signal_dbm = [None; RX_PPDU_MAX_CHAINS];
                            vdev.link.rx_duration_us = 0;
                            vdev.link.seq.sta_destroyed();
                        }
                        Some(())
                    }
                    _ => None,
                }
            })
            .await
            .ok_or(ETIMEDOUT)
    }

    async fn peer_setup(&self, vdev_id: u32, addr: [u8; 6]) -> Result<(), i32> {
        // ath11k_dp_peer_setup(ar, vdev_id, addr): reo_dest = mac_id + 1.
        let (mut op, cmd) = {
            let g = self.0.lock().await;
            g.dp.peer_setup_begin(vdev_id as u8, addr, self.2)
        };
        // WMI_PEER_SET_DEFAULT_ROUTING: "failed to set default routing".
        self.0.wmi_send_on(self.2, &cmd).await?;
        loop {
            let next = {
                let mut g = self.0.lock().await;
                let now = g.now_ms();
                let rt = &mut *g;
                let hif = &mut rt.core.hif;
                rt.dp
                    .peer_setup_next(&mut hif.ce.hal, &hif.io, &mut op, now)
            };
            match next {
                Ok(Some(cmd)) => {
                    if let Err(e) = self.0.wmi_send_on(self.2, &cmd).await {
                        let mut g = self.0.lock().await;
                        let now = g.now_ms();
                        let rt = &mut *g;
                        let hif = &mut rt.core.hif;
                        let te = rt
                            .dp
                            .peer_setup_wmi_failed(&mut hif.ce.hal, &hif.io, &op, e, now);
                        return Err(te.errno);
                    }
                }
                Ok(None) => return Ok(()),
                Err(te) => return Err(te.errno),
            }
        }
    }

    fn peer_cleanup(&self, vdev_id: u32, addr: [u8; 6]) {
        self.0.push_op(SyncOp::PeerCleanup { vdev_id, addr });
    }

    async fn rx_pn_replay_config(
        &self,
        vdev_id: u32,
        addr: [u8; 6],
        cipher: u32,
        key_len: usize,
        key_idx: u8,
        pairwise: bool,
        install: bool,
    ) -> Result<(), i32> {
        let mut g = self.0.lock().await;
        let now = g.now_ms();
        let rsn = matches!(
            cipher,
            wmi::cipher::AES_CCM | wmi::cipher::TKIP | wmi::cipher::AES_GCM
        );
        let r = {
            let rt = &mut *g;
            let hif = &mut rt.core.hif;
            rt.dp.pn_replay_config(
                &mut hif.ce.hal,
                &hif.io,
                vdev_id as u8,
                &addr,
                rsn,
                pairwise,
                install,
                now,
            )
        };
        r.map_err(|e| e.errno)?;
        // ath11k_mac_op_set_key: peer->sec_type / sec_type_grp
        // (ath11k_dp_tx_get_encrypt_type), and mac80211's PTK slot that
        // makes data Protected.
        let sec = match cipher {
            wmi::cipher::AES_CCM if key_len == 32 => enc::CCMP_256,
            wmi::cipher::AES_CCM => enc::CCMP_128,
            wmi::cipher::TKIP => enc::TKIP_MIC,
            wmi::cipher::AES_GCM if key_len == 32 => enc::AES_GCMP_256,
            wmi::cipher::AES_GCM => enc::GCMP_128,
            _ => enc::OPEN,
        };
        if let Some(p) =
            g.dp.peers
                .iter()
                .find(|p| p.vdev_id as u32 == vdev_id && p.addr == addr)
                .copied()
        {
            if install {
                let (u, m) = if pairwise {
                    (sec, p.sec_type_grp)
                } else {
                    (p.sec_type, sec)
                };
                g.dp.set_peer_sec_type(p.peer_id, u, m);
            }
            g.dp.set_peer_key_index(p.peer_id, pairwise, install.then_some(key_idx));
            if !pairwise {
                // mac80211 owns a GTK's replay counters (ath11k's REO PN
                // offload is unicast-only); the DP holds them here.
                g.dp.group_rx_key_config(p.peer_id, key_idx, cipher == wmi::cipher::TKIP, install);
            }
        }
        if pairwise {
            if let Some(vdev) = g.vdev_mut(vdev_id) {
                if vdev.link.bss == Some(addr) {
                    vdev.link.ptk = install;
                }
                if let Some(ap) = vdev.ap.as_mut().filter(|ap| ap.vdev_id == vdev_id) {
                    if let Some(peer) = ap.peers.iter_mut().find(|peer| peer.addr == addr) {
                        peer.ptk = install;
                    }
                }
            }
        }
        Ok(())
    }

    async fn group_rx_seq(&self, vdev_id: u32, addr: [u8; 6], key_idx: u8, seq: u64) {
        let mut g = self.0.lock().await;
        if let Some(peer_id) =
            g.dp.peers
                .iter()
                .find(|p| p.vdev_id as u32 == vdev_id && p.addr == addr)
                .map(|p| p.peer_id)
        {
            g.dp.group_rx_key_seq(peer_id, key_idx, seq);
        }
    }

    async fn take_mic_failures(&self) -> Vec<([u8; 6], bool)> {
        self.0
            .take_mic_failures_for(self.1)
            .await
            .into_iter()
            .map(|f| (f.source, f.group))
            .collect()
    }

    async fn tkip_rx_mic_config(
        &self,
        vdev_id: u32,
        addr: [u8; 6],
        key: Option<[u8; 8]>,
    ) -> Result<(), i32> {
        let mut g = self.0.lock().await;
        g.dp.tkip_rx_mic_config(vdev_id as u8, &addr, key)
    }

    async fn send_eth(&self, frame: &[u8]) -> Result<(), i32> {
        // ieee80211_tx_control_port → the TXQ like any data frame.
        self.0
            .tx_frames_for(self.1, alloc::vec![(frame.to_vec(), false)])
            .await
            .pop()
            .unwrap_or(Err(EIO))
    }

    async fn send_eapol(&self, frame: &[u8], no_encrypt: bool) -> Result<(), i32> {
        // ieee80211_tx_control_port(.., IEEE80211_TX_INTFL_DONT_ENCRYPT):
        // the Protected decision is taken now, not when the TXQ drains.
        self.0
            .tx_control_port_for(self.1, frame.to_vec(), no_encrypt)
            .await
    }

    async fn probe_ap(&self, timeout_ms: u32) -> Result<TxStatus, i32> {
        self.0.probe_ap_for(self.1, timeout_ms).await
    }

    async fn flush_tx(&self) {
        self.0.flush_queues_for(self.1, false).await;
    }

    async fn recv_eapol(&self, timeout_ms: u32) -> Option<(Vec<u8>, bool)> {
        self.0
            .wait_until(timeout_ms, |rt| {
                rt.vdev_mut(self.1)
                    .and_then(|vdev| vdev.link.eapol_rx.pop_front())
            })
            .await
    }

    fn set_authorized(&self, addr: [u8; 6], authorized: bool) {
        self.0.push_op(SyncOp::SetAuthorized {
            vdev_id: self.1,
            addr,
            on: authorized,
        });
    }

    fn set_sta_wme(&self, addr: [u8; 6], wme: bool) {
        self.0.push_op(SyncOp::StaWme {
            vdev_id: self.1,
            addr,
            wme,
        });
    }

    fn set_sta_four_addr(&self, enabled: bool) {
        self.0.push_op(SyncOp::StaFourAddr {
            vdev_id: self.1,
            enabled,
        });
    }

    fn peer_frags_flush(&self, vdev_id: u32, addr: [u8; 6]) {
        self.0.push_op(SyncOp::FragsFlush { vdev_id, addr });
    }

    async fn ampdu_rx_start(
        &self,
        vdev_id: u32,
        addr: [u8; 6],
        tid: u8,
        buf_size: u16,
        ssn: u16,
    ) -> Result<(), i32> {
        // ath11k_dp_rx_ampdu_start: ath11k_peer_rx_tid_setup(.., tid,
        // buf_size, ssn, arsta->pn_type); arsta->pn_type is WPA once a
        // CCMP / TKIP / GCMP pairwise key is installed.
        let setup = {
            let mut g = self.0.lock().await;
            let now = g.now_ms();
            let pn = if g.vdev(vdev_id).is_some_and(|vdev| {
                vdev.link.bss == Some(addr) && vdev.link.ptk
                    || vdev.ap.as_ref().is_some_and(|ap| {
                        ap.vdev_id == vdev_id
                            && ap.peers.iter().any(|peer| peer.addr == addr && peer.ptk)
                    })
            }) {
                super::dp_peer::HalPnType::Wpa
            } else {
                super::dp_peer::HalPnType::None
            };
            let rt = &mut *g;
            let hif = &mut rt.core.hif;
            rt.dp
                .ampdu_start(
                    &mut hif.ce.hal,
                    &hif.io,
                    vdev_id as u8,
                    &addr,
                    tid,
                    buf_size,
                    ssn,
                    pn,
                    now,
                )
                .map_err(|e| e.errno)?
        };
        if let Err(e) = self.0.wmi_send_on(self.2, &setup.cmd).await {
            // "failed to setup rx reorder queue": ath11k_dp_rx_tid_mem_free.
            let mut g = self.0.lock().await;
            g.dp.rx_tid_wmi_failed(vdev_id as u8, &addr, &setup);
            return Err(e);
        }
        Ok(())
    }

    async fn ampdu_rx_stop(&self, vdev_id: u32, addr: [u8; 6], tid: u8) -> Result<(), i32> {
        let cmd = {
            let mut g = self.0.lock().await;
            let now = g.now_ms();
            let rt = &mut *g;
            let hif = &mut rt.core.hif;
            rt.dp
                .ampdu_stop(&mut hif.ce.hal, &hif.io, vdev_id as u8, &addr, tid, now)
                .map_err(|e| e.errno)?
        };
        match cmd {
            // "failed to send wmi to delete rx tid".
            Some(c) => self.0.wmi_send_on(self.2, &c).await,
            None => Ok(()),
        }
    }
}

// ── PCI: from a ready core to `wlan%d` ────────────────────────────

/// The hardware runtime.
pub type PciShared = Shared<super::core::Bar0, MsiCeIrq, super::pci::Wlfw>;

impl Shared<super::core::Bar0, MsiCeIrq, super::pci::Wlfw> {
    /// Linux's WoW suspend transport tail: stop host CE/DP delivery, then
    /// enter MHI M3.  The runtime is temporarily removed from its slot so no
    /// async mutex is held while MHI waits for its own interrupt-driven state
    /// transition; callers trying to service the runtime wait as they do
    /// during recovery.
    pub async fn wowlan_hif_suspend(&self) -> Result<(), i32> {
        let mut rt = loop {
            let mut slot = self.rt.lock().await;
            if let Some(rt) = slot.take() {
                break rt;
            }
            drop(slot);
            if self.is_dead() {
                return Err(EIO);
            }
            ce::wait_for_service_turn(&self.irq, self.slice_ms).await;
        };

        // `ath11k_ce_stop_shadow_timers` + `ath11k_dp_stop_shadow_timers`,
        // then `ath11k_hif_irq_disable` + `ath11k_hif_ce_irq_disable`, all
        // precede `ath11k_hif_suspend`. MHI's vectors stay live for the M3
        // ACK, but normal CE/DP servicing is now inert.
        rt.suspend_for_wowlan();
        set_dp_irqs_enabled(false);
        ce::set_ce_irqs_enabled(false);
        let result = rt
            .core
            .qmi
            .client
            .pipe
            .system_suspend()
            .await
            .map_err(|e| e.errno);
        if result.is_err() {
            // `ath11k_wow_op_suspend`'s hif-failure edge immediately heads
            // to WoW wakeup; the transport must remain serviceable for that
            // cleanup attempt.
            ce::set_ce_irqs_enabled(true);
            set_dp_irqs_enabled(true);
            rt.resume_from_wowlan();
        }
        *self.rt.lock().await = Some(rt);
        result
    }

    /// Linux's WoW resume transport head: force MHI to M0 (WCN6855 can be
    /// functional without reporting M3), then restore CE and DP delivery
    /// before WMI receives `WMI_WOW_HOSTWAKEUP_FROM_SLEEP_CMDID`.
    pub async fn wowlan_hif_resume(&self) -> Result<(), i32> {
        let mut rt = loop {
            let mut slot = self.rt.lock().await;
            if let Some(rt) = slot.take() {
                break rt;
            }
            drop(slot);
            if self.is_dead() {
                return Err(EIO);
            }
            ce::wait_for_service_turn(&self.irq, self.slice_ms).await;
        };

        let result = rt
            .core
            .qmi
            .client
            .pipe
            .system_resume_force()
            .await
            .map_err(|e| e.errno);
        if result.is_ok() {
            // NARF has no separately owned RX pktlog task to restart; CE's
            // HTT packet-log pipe is serviced by the normal runtime loop.
            rt.resume_from_wowlan();
            ce::set_ce_irqs_enabled(true);
            set_dp_irqs_enabled(true);
        }
        *self.rt.lock().await = Some(rt);
        result
    }

    /// The late half of Linux's non-WoW system suspend
    /// (`ath11k_core_suspend_late`): after cfg80211/mac80211 stopped the
    /// station, stop all regular CE/DP activity and power down the PCI/MHI
    /// transport. The runtime remains in its slot but is inert until the
    /// paired resume reconstruction takes ownership of it.
    pub async fn system_hif_power_down(&self) -> Result<(), i32> {
        let mut rt = loop {
            let mut slot = self.rt.lock().await;
            if let Some(rt) = slot.take() {
                break rt;
            }
            drop(slot);
            if self.is_dead() {
                return Err(EIO);
            }
            ce::wait_for_service_turn(&self.irq, self.slice_ms).await;
        };

        // `ath11k_core_suspend_default` stopped CE/DP shadow timers before
        // this late callback. Reuse the same software gate as the WoW M3
        // path: no periodic service may touch a controller that has reset
        // and released its MHI contexts.
        rt.suspend_for_wowlan();
        set_dp_irqs_enabled(false);
        ce::set_ce_irqs_enabled(false);
        rt.core
            .qmi
            .client
            .pipe
            .power_down_for_system_suspend()
            .await;
        *self.rt.lock().await = Some(rt);
        Ok(())
    }
}

/// A runtime whose mac layer failed to come up (kept: the firmware owns
/// memory and rings it was given).
static STRANDED_RT: IrqSafeSpinLock<Option<Arc<PciShared>>> = IrqSafeSpinLock::new(None);

/// After `ath11k_core_qmi_firmware_ready`: `ath11k_mac_register` (the
/// mac layer from the bring-up events), then one netdev and its tasks
/// per allocated pdev. The hardware starts when the interface goes up
/// (`ieee80211_do_open` → `ath11k_mac_op_start` +
/// `ath11k_mac_op_add_interface`, in [`super::iface`]). Failures are
/// latched by the layer that failed; nothing here panics or blocks the
/// caller (it runs in the probe-spawned MHI task).
pub async fn start_pci(core: super::core::PciCore, dp: Dp) {
    attach_pci(pci_rt(core, dp));
}

/// The PCI runtime in its heap allocation: by value it is
/// several KiB in the `start_pci` future's poll frame, which
/// heads the frame gate's worst path.
#[inline(never)]
fn pci_rt(
    core: super::core::PciCore,
    dp: Dp,
) -> alloc::boxed::Box<Rt<super::core::Bar0, MsiCeIrq, super::pci::Wlfw>> {
    alloc::boxed::Box::new(Rt::new(core, dp))
}

// Drop the core/DP construction temporaries before publishing the runtime.
#[inline(never)]
fn attach_pci(rt: alloc::boxed::Box<Rt<super::core::Bar0, MsiCeIrq, super::pci::Wlfw>>) {
    // One MAC + netdev per allocated pdev (`ath11k_mac_register` per
    // `ar`), in allocation order, each on its own global vdev slot.
    // The single-pdev path is exactly the old one: pdev 0, vdev slot 0,
    // and a caps failure strands the runtime. Each MAC takes the chip's
    // own `ath11k_hw_params` policy ([`super::mac::MacConfig::for_hw`])
    // and the SMBIOS country `ath11k_mac_register` sets (`ab->new_alpha2`).
    let hw_cfg = super::mac::MacConfig::for_hw(
        rt.dp.cfg.hw.hw_rev,
        rt.dp.cfg.num_rxdma_per_pdev,
        rt.dp.cfg.single_pdev_only,
    )
    .with_country(rt.core.new_alpha2);
    let (single, radios) = match rt.pdev_radios() {
        Ok(r) => r,
        Err(e) => {
            e.report("ath11k mac register");
            *STRANDED_RT.lock() = Some(Shared::new_boxed(rt, secure_random));
            return;
        }
    };
    if radios.is_empty() {
        // No radio registered (unreachable after a successful
        // `pdev_create`, which allocates at least pdev 0): park the
        // runtime as the single-pdev failure does.
        *STRANDED_RT.lock() = Some(Shared::new_boxed(rt, secure_random));
        return;
    }
    let initial_reg = rt.core.reg_info.clone();
    let shared = Shared::new_boxed(rt, secure_random);
    register_pci_radios(shared, hw_cfg, single, radios, initial_reg);
}

// As for AHB, keep the MAC construction frame separate from PCI startup.
#[inline(never)]
fn register_pci_radios(
    shared: Arc<PciShared>,
    hw_cfg: super::mac::MacConfig,
    single: bool,
    radios: Vec<(u32, DeviceCaps)>,
    initial_reg: Option<alloc::boxed::Box<wmi::RegInfo>>,
) {
    for (slot, (mac_id, caps)) in radios.iter().enumerate() {
        let slot = slot as u32;
        let cfg = hw_cfg.with_vdev(if single { 0 } else { slot });
        let mac = super::mac::Mac::new_boxed(
            Port(shared.clone(), slot, *mac_id),
            Port(shared.clone(), slot, *mac_id),
            caps.clone(),
            cfg,
            initial_reg.as_deref(),
        );
        let m = caps.mac_addr;
        #[cfg(feature = "builtin")]
        let name = {
            let (dev, tx_cons) = super::iface::new_pci(shared.clone(), mac, m, slot);
            super::iface::register_pci(dev, tx_cons)
        };
        #[cfg(feature = "module")]
        let name = super::iface_module::register_pci_module(shared.clone(), mac, m, slot);
        log(format_args!(
            "{}: registered, MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (data path up; starts on IFF_UP)",
            name, m[0], m[1], m[2], m[3], m[4], m[5]
        ));
    }
}

/// `hw_ops->get_ring_selector` input for a TX frame: the current CPU
/// (`ath11k_hw_ipq8074_get_tcl_ring_selector`) or the frame's flow hash
/// (`ath11k_hw_wcn6750_get_tcl_ring_selector`, `skb_get_hash`), computed
/// only when the chip uses it.
pub fn tx_ring_selector(rev: super::hw::HwRev, flow_hash: impl FnOnce() -> u32) -> u32 {
    let cpu = crate::ath11k::platform::current_cpu();
    match rev.hw_ops().map(|o| o.ring_selector) {
        Some(super::hw_ops::RingSelector::FlowHash) => flow_hash(),
        _ => cpu,
    }
}

/// [`start_ahb`]'s result: the runtime and the MAC of every registered
/// radio, in pdev allocation order (or the single-pdev `device_caps`
/// failure).
pub type AhbStart<Io, Irq, Q> = (
    Arc<Shared<Io, Irq, Q>>,
    Result<Vec<[u8; 6]>, TransportError>,
);

#[cfg(feature = "builtin")]
/// The AHB counterpart of [`start_pci`], after
/// `ath11k_core_qmi_firmware_ready`: the runtime over the ready core and
/// its DP ([`Rt`] + [`Shared`]), then `ath11k_mac_register`'s output —
/// one MAC + netdev per allocated pdev ([`Rt::pdev_radios`]), each
/// registered by [`super::iface::register_ahb`] on its own vdev slot.
/// IPQ8074 (three radios) and IPQ6018 / IPQ5018 (two) therefore get one
/// `wlan%d` per radio; a single-pdev core (WCN6750) keeps one netdev on
/// slot 0. Every MAC takes its chip's `ath11k_hw_params` policy from
/// [`super::mac::MacConfig::for_hw`] (the IPQ parts run with idle PS,
/// station PS, the vdev-start delay and current-CC support off).
/// On a single-pdev `device_caps` failure, or when no radio registers,
/// the runtime is still returned unregistered — the caller keeps it
/// alive (see `AHB_RUNTIME`) because the firmware owns the core's
/// memory until the device is torn down — mirroring `start_pci`'s
/// `STRANDED_RT` handling.
#[inline(never)]
pub fn start_ahb<Io: RtIo + Sync, Irq: DpIrq, Q: RtQmi>(
    core: Ath11kCore<CeHif<Io, Irq>, Q>,
    dp: Dp,
) -> AhbStart<Io, Irq, Q> {
    // Keep construction separate from registration and the retained
    // Shared allocation; do not reserve another runtime-sized local.
    let rt = alloc::boxed::Box::new(Rt::new(core, dp));
    let hw_cfg = super::mac::MacConfig::for_hw(
        rt.dp.cfg.hw.hw_rev,
        rt.dp.cfg.num_rxdma_per_pdev,
        rt.dp.cfg.single_pdev_only,
    );
    let (single, radios) = match rt.pdev_radios() {
        Ok(r) => r,
        Err(e) => {
            e.report("ath11k mac register");
            return (Shared::new_boxed(rt, secure_random), Err(e));
        }
    };
    if radios.is_empty() {
        // No pdev allocated or every multi-pdev radio skipped
        // (unreachable after a successful `pdev_create` that reported
        // the READY extra addresses): keep the runtime unregistered.
        return (
            Shared::new_boxed(rt, secure_random),
            Err(TransportError::new(step::MAC_CAPS, 8, ENODEV)),
        );
    }
    let initial_reg = rt.core.reg_info.clone();
    let shared = Shared::new_boxed(rt, secure_random);
    register_ahb_radios(shared, hw_cfg, single, radios, initial_reg)
}

#[cfg(feature = "builtin")]
/// Registration starts after the core/DP construction temporaries have
/// left the stack. The same Shared retains every radio on all outcomes.
#[inline(never)]
fn register_ahb_radios<Io: RtIo + Sync, Irq: DpIrq, Q: RtQmi>(
    shared: Arc<Shared<Io, Irq, Q>>,
    hw_cfg: super::mac::MacConfig,
    single: bool,
    radios: Vec<(u32, DeviceCaps)>,
    initial_reg: Option<alloc::boxed::Box<wmi::RegInfo>>,
) -> AhbStart<Io, Irq, Q> {
    let mut macs = Vec::with_capacity(radios.len());
    for (slot, (mac_id, caps)) in radios.iter().enumerate() {
        let slot = slot as u32;
        let cfg = hw_cfg.with_vdev(if single { 0 } else { slot });
        let mac = super::mac::Mac::new_boxed(
            Port(shared.clone(), slot, *mac_id),
            Port(shared.clone(), slot, *mac_id),
            caps.clone(),
            cfg,
            initial_reg.as_deref(),
        );
        let m = caps.mac_addr;
        let name = super::iface::register_ahb(shared.clone(), mac, m, slot);
        log(format_args!(
            "{}: registered, MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (data path up; starts on IFF_UP)",
            name, m[0], m[1], m[2], m[3], m[4], m[5]
        ));
        macs.push(m);
    }
    (shared, Ok(macs))
}

fn secure_random(out: &mut [u8]) -> Result<(), i32> {
    narf_crypto::try_fill_random_bytes(out).map_err(|_| super::mac::errno::EIO)
}
