// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Station power save: device power (`POWER_TABLE_CMD`), per-MAC power
//! (`MAC_PM_POWER_TABLE`), beacon filtering / beacon abort
//! (`REPLY_BEACON_FILTERING_CMD`) and client U-APSD.
//!
//! Linux mvm/power.c (AX200/AX201/AX210 op-mode), mld/power.c (Bz/Sc
//! op-mode) and fw/api/power.h. Both op-modes set `SUPPORTS_PS` and
//! `SUPPORTS_DYNAMIC_PS`, so mac80211 never runs its own dynamic-PS timer:
//! it only computes `vif->cfg.ps` (mlme.c `ieee80211_powersave_allowed`) and
//! the firmware enforces the RX/TX data timeouts. [`Station`] owns that
//! mac80211 decision plus the driver's command construction, and reconciles
//! the firmware with one command at a time so each receipt is fenced by its
//! caller.
use alloc::vec::Vec;

/// `POWER_TABLE_CMD` (LONG_GROUP).
pub(in crate::iwlwifi) const POWER_TABLE_CMD: (u8, u8) = (1, 0x77);
/// `MAC_PM_POWER_TABLE` (LONG_GROUP).
pub(in crate::iwlwifi) const MAC_PM_POWER_TABLE: (u8, u8) = (1, 0xa9);
/// `REPLY_BEACON_FILTERING_CMD` (LONG_GROUP).
pub(in crate::iwlwifi) const BEACON_FILTERING_CMD: (u8, u8) = (1, 0xd2);
/// `PSM_UAPSD_AP_MISBEHAVING_NOTIFICATION` (LEGACY group).
pub(in crate::iwlwifi) const UAPSD_MISBEHAVING_NOTIF: u8 = 0x78;

/// `enum iwl_power_scheme` (mvm/mvm.h, mld/mld.h), the `power_scheme`
/// module parameter. mld only defines CAM and BPS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) enum PowerScheme {
    Cam = 1,
    Bps = 2,
    /// mvm only: skip over two DTIMs while awake (`IWL_POWER_SCHEME_LP`).
    Lp = 3,
}

/// `iwlmvm_mod_params.power_scheme` / `iwlmld_mod_params.power_scheme`
/// default (`IWL_POWER_SCHEME_BPS`).
pub(in crate::iwlwifi) const POWER_SCHEME: PowerScheme = PowerScheme::Bps;

/// `WIPHY_FLAG_PS_ON_BY_DEFAULT`: both op-modes set it whenever the power
/// scheme is not CAM (mvm/mac80211.c iwl_mvm_mac_setup_register,
/// mld/mac80211.c iwl_mac_hw_set_wiphy).
pub(in crate::iwlwifi) const fn ps_on_by_default(scheme: PowerScheme) -> bool {
    !matches!(scheme, PowerScheme::Cam)
}

/// `enum iwl_uapsd_disable` (iwl-modparams.h).
pub(in crate::iwlwifi) const UAPSD_DISABLE_BSS: u32 = 1 << 0;
pub(in crate::iwlwifi) const UAPSD_DISABLE_P2P_CLIENT: u32 = 1 << 1;
/// `iwlwifi_mod_params.uapsd_disable` default (iwl-drv.c): U-APSD is off for
/// both BSS and P2P client unless the module parameter enables it.
pub(in crate::iwlwifi) const UAPSD_DISABLE: u32 = UAPSD_DISABLE_BSS | UAPSD_DISABLE_P2P_CLIENT;

// enum iwl_device_power_flags
const DEVICE_POWER_SAVE_ENA: u16 = 1 << 0;
const DEVICE_NO_SLEEP_TILL_D3: u16 = 1 << 7;
const DEVICE_32K_CLK_VALID: u16 = 1 << 12;

// enum iwl_power_flags
pub(in crate::iwlwifi) const POWER_SAVE_ENA: u16 = 1 << 0;
pub(in crate::iwlwifi) const POWER_MANAGEMENT_ENA: u16 = 1 << 1;
pub(in crate::iwlwifi) const SKIP_OVER_DTIM: u16 = 1 << 2;
pub(in crate::iwlwifi) const SNOOZE_ENA: u16 = 1 << 5;
pub(in crate::iwlwifi) const ADVANCE_PM_ENA: u16 = 1 << 9;
pub(in crate::iwlwifi) const LPRX_ENA: u16 = 1 << 11;
pub(in crate::iwlwifi) const UAPSD_MISBEHAVING_ENA: u16 = 1 << 12;
pub(in crate::iwlwifi) const ENABLE_SMPS: u16 = 1 << 14;

/// `POWER_LPRX_RSSI_THRESHOLD` (dBm, absolute).
const LPRX_RSSI_THRESHOLD: u8 = 75;
/// `POWER_KEEP_ALIVE_PERIOD_SEC`.
const KEEP_ALIVE_PERIOD_SEC: u32 = 25;

// mvm/constants.h and mld/constants.h (identical values, microseconds or TU)
const DEFAULT_PS_TIMEOUT: u32 = 100_000;
const WOWLAN_PS_TIMEOUT: u32 = 10_000;
const SHORT_PS_TX_TIMEOUT: u32 = 2 * 1024;
const SHORT_PS_RX_TIMEOUT: u32 = 40 * 1024;
const UAPSD_TIMEOUT: u32 = 50_000;
const PS_SNOOZE_INTERVAL: u16 = 25;
const PS_SNOOZE_WINDOW: u16 = 50;
const WOWLAN_PS_SNOOZE_WINDOW: u16 = 25;
const PS_HEAVY_TX_THLD_PACKETS: u8 = 20;
const PS_HEAVY_RX_THLD_PACKETS: u8 = 8;
const PS_SNOOZE_HEAVY_TX_THLD_PACKETS: u8 = 30;
const PS_SNOOZE_HEAVY_RX_THLD_PACKETS: u8 = 20;
const PS_HEAVY_THLD_PERCENT: u8 = 50;
/// `IWL_MVM_P2P_LOWLATENCY_PS_ENABLE`.
const P2P_LOWLATENCY_PS_ENABLE: bool = true;
/// `IWL_UAPSD_MAX_SP` / mld `uapsd_max_sp_len`:
/// `IEEE80211_WMM_IE_STA_QOSINFO_SP_ALL`.
pub(in crate::iwlwifi) const UAPSD_MAX_SP: u8 = 0;

// iwl_beacon_filter_cmd defaults (IWL_BF_CMD_CONFIG_DEFAULTS)
const BF_ENERGY_DELTA_DEFAULT: u32 = 5;
const BF_ROAMING_ENERGY_DELTA_DEFAULT: u32 = 1;
const BF_ROAMING_STATE_DEFAULT: u32 = 72;
const BF_TEMP_THRESHOLD_DEFAULT: u32 = 112;
const BF_TEMP_FAST_FILTER_DEFAULT: u32 = 1;
const BF_TEMP_SLOW_FILTER_DEFAULT: u32 = 5;
const BA_ESCAPE_TIMER_DEFAULT: u32 = 6;
const BA_ESCAPE_TIMER_D3: u32 = 9;

/// `sizeof(struct iwl_mac_power_cmd_v2)` (CLIENT_PM_POWER_TABLE_S_VER_1/2).
pub(in crate::iwlwifi) const MAC_POWER_V2_LEN: usize = 40;
/// `sizeof(struct iwl_mac_power_cmd)` (CLIENT_PM_POWER_TABLE_S_VER_3).
pub(in crate::iwlwifi) const MAC_POWER_V3_LEN: usize = 20;
/// `sizeof(struct iwl_beacon_filter_cmd)` (BEACON_FILTER_CONFIG_API_S_VER_4)
/// and the pre-v4 length (`offsetof(.., bf_threshold_absolute_low)`).
pub(in crate::iwlwifi) const BEACON_FILTER_V4_LEN: usize = 60;
pub(in crate::iwlwifi) const BEACON_FILTER_V3_LEN: usize = 44;

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Which Linux op-mode's power policy drives this firmware.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) enum OpMode {
    /// mvm/power.c: AX200/AX201 (API77) and AX210 (API89).
    Mvm,
    /// mld/power.c: Bz/Sc.
    Mld,
}

/// Firmware facts the power path is gated on.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) struct Firmware {
    /// `iwl_fw_lookup_cmd_ver(MAC_PM_POWER_TABLE, 0)`.
    pub mac_pm_version: u8,
    /// `iwl_fw_lookup_cmd_ver(POWER_TABLE_CMD, 0)`.
    pub device_power_version: u8,
    /// `IWL_UCODE_TLV_API_BEACON_FILTER_V4`.
    pub beacon_filter_v4: bool,
    /// `IWL_UCODE_TLV_FLAGS_UAPSD_SUPPORT`.
    pub uapsd: bool,
    /// `IWL_UCODE_TLV_CAPA_P2P_SCM_UAPSD`.
    pub p2p_scm_uapsd: bool,
    /// `IWL_UCODE_TLV_CAPA_SHORT_PM_TIMEOUTS`.
    pub short_pm_timeouts: bool,
    /// `IWL_UCODE_TLV_CAPA_DYNAMIC_QUOTA` (mvm sends LOW_LATENCY_CMD).
    pub dynamic_quota: bool,
    /// mvm `mvm->ext_clock_valid`: BIOS ECKV reports a valid external 32K
    /// clock (`iwl_mvm_get_bios_tables`); sets
    /// `DEVICE_POWER_FLAGS_32K_CLK_VALID_MSK` in every POWER_TABLE.
    pub ext_clock_valid: bool,
}

impl Firmware {
    pub(in crate::iwlwifi) const UAPSD_FLAG: u32 = 1 << 24;
    pub(in crate::iwlwifi) const BEACON_FILTER_V4_API: usize = 47;
    pub(in crate::iwlwifi) const P2P_SCM_UAPSD_CAPA: usize = 26;
    pub(in crate::iwlwifi) const SHORT_PM_TIMEOUTS_CAPA: usize = 65;

    /// The TLV gates of a parsed image (command versions are filled in from
    /// the runtime's version table).
    pub(in crate::iwlwifi) fn from_api(api: &super::firmware_api::FirmwareApi<'_>) -> Self {
        let bit = Self::BEACON_FILTER_V4_API;
        Self {
            mac_pm_version: 0,
            device_power_version: 0,
            beacon_filter_v4: api.api_changes[bit / 32] & (1 << (bit % 32)) != 0,
            uapsd: api.flags & Self::UAPSD_FLAG != 0,
            p2p_scm_uapsd: api.has_capability(Self::P2P_SCM_UAPSD_CAPA),
            short_pm_timeouts: api.has_capability(Self::SHORT_PM_TIMEOUTS_CAPA),
            dynamic_quota: api.has_capability(super::low_latency::CAPA_DYNAMIC_QUOTA as usize),
            ext_clock_valid: false,
        }
    }

    /// The supported command layouts. An unknown layout is refused rather
    /// than guessed: mvm always sends the v2 layout (an absent TLV entry is
    /// Linux's lookup default 0) and mld chooses v3 at version3, the newest
    /// that exists. Device power v6/v7 are the 4-byte
    /// `iwl_device_power_cmd`. The TLV's UNKNOWN (99) is refused.
    pub(in crate::iwlwifi) fn check(&self, op: OpMode) -> Result<(), &'static str> {
        let mac = match op {
            OpMode::Mvm => matches!(self.mac_pm_version, 0..=2),
            OpMode::Mld => matches!(self.mac_pm_version, 0..=3),
        };
        if !mac || !matches!(self.device_power_version, 0 | 6 | 7) {
            return Err("unsupported station power-save command API");
        }
        Ok(())
    }
}

/// `iwl_mvm_power_update_device` / `iwl_mld_update_device_power`.
/// `ps_disabled` is mvm's runtime `mvm->ps_disabled` (CAM or a vif that
/// requires PS off); mld only consults the scheme. ECKV (32K clock valid)
/// comes from BIOS (`Firmware::ext_clock_valid`; mld does not use it).
pub(in crate::iwlwifi) fn device_power(
    op: OpMode,
    scheme: PowerScheme,
    ps_disabled: bool,
    d3: bool,
    version: u8,
    ext_clock_valid: bool,
) -> [u8; 4] {
    let mut flags = 0;
    match op {
        OpMode::Mvm => {
            if !(ps_disabled || scheme == PowerScheme::Cam) {
                flags |= DEVICE_POWER_SAVE_ENA;
            }
            if ext_clock_valid {
                flags |= DEVICE_32K_CLK_VALID;
            }
            if version >= 7 && d3 {
                flags |= DEVICE_NO_SLEEP_TILL_D3;
            }
        }
        OpMode::Mld => {
            if scheme != PowerScheme::Cam {
                flags |= DEVICE_POWER_SAVE_ENA;
            }
            if d3 {
                flags |= DEVICE_NO_SLEEP_TILL_D3;
            }
        }
    }
    let mut out = [0; 4];
    put16(&mut out, 0, flags);
    out
}

/// One WMM access category as mac80211 programs it
/// (`ieee80211_tx_queue_params::uapsd` / `acm`). Index order is mac80211's
/// `IEEE80211_AC_VO..BK`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) struct Queue {
    pub uapsd: bool,
    pub acm: bool,
}

/// The QNDP TID for `IEEE80211_AC_VO..BK`.
const QNDP_TID: [u8; 4] = [6, 5, 0, 1];

/// Inputs of one MAC power command (the `bss_conf`, `vif->cfg` and driver
/// state Linux reads).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) struct MacInputs {
    pub id_and_color: u32,
    pub dtim_period: u8,
    pub beacon_int: u16,
    /// `vif->cfg.ps`.
    pub ps: bool,
    /// mvm `mvmvif->pm_enabled` (always true for a standalone client).
    pub pm_enabled: bool,
    /// mvm `mvm->ps_disabled`.
    pub ps_disabled: bool,
    pub p2p: bool,
    pub low_latency: bool,
    /// `bss_conf.beacon_rate` is 1 Mbps or 6 Mbps.
    pub beacon_lprx: bool,
    pub radar: bool,
    pub d3: bool,
    /// mvm `iwl_mvm_power_allow_uapsd`.
    pub allow_uapsd: bool,
    pub queues: [Queue; 4],
    pub tdls: bool,
}

fn keep_alive(dtim_period: u8, beacon_int: u16) -> u16 {
    // DIV_ROUND_UP(ieee80211_tu_to_usec(3 * dtimper * bi), USEC_PER_SEC)
    let usec = 3 * u64::from(dtim_period) * u64::from(beacon_int) * 1024;
    let seconds = usec.div_ceil(1_000_000) as u32;
    seconds.max(KEEP_ALIVE_PERIOD_SEC).min(u32::from(u16::MAX)) as u16
}

/// mld/power.c `iwl_mld_power_config_skip_dtim` (also mvm's D3 branch).
fn skip_dtim(input: &MacInputs) -> Option<u8> {
    let dtimper = u32::from(input.dtim_period.max(1));
    let dtimper_tu = dtimper * u32::from(input.beacon_int);
    if dtimper >= 10 || input.radar || dtimper_tu == 0 {
        return None;
    }
    Some((900 / dtimper_tu).max(1) as u8)
}

/// mvm/power.c `iwl_mvm_power_build_cmd` + `iwl_mvm_power_configure_uapsd`
/// (always the `iwl_mac_power_cmd_v2` layout).
pub(in crate::iwlwifi) fn mvm_mac_power(
    input: &MacInputs,
    fw: &Firmware,
    scheme: PowerScheme,
) -> [u8; MAC_POWER_V2_LEN] {
    let mut b = [0; MAC_POWER_V2_LEN];
    put32(&mut b, 0, input.id_and_color);
    put16(&mut b, 6, keep_alive(input.dtim_period, input.beacon_int));
    if input.ps_disabled {
        return b;
    }
    let mut flags = POWER_SAVE_ENA;
    if !input.ps || !input.pm_enabled {
        put16(&mut b, 4, flags);
        return b;
    }
    if fw.mac_pm_version >= 2 {
        flags |= ENABLE_SMPS;
    }
    if input.low_latency && input.p2p && (!fw.short_pm_timeouts || !P2P_LOWLATENCY_PS_ENABLE) {
        put16(&mut b, 4, flags);
        return b;
    }
    flags |= POWER_MANAGEMENT_ENA;
    if input.beacon_lprx {
        flags |= LPRX_ENA;
        b[24] = LPRX_RSSI_THRESHOLD;
    }
    // iwl_mvm_power_config_skip_dtim
    if !input.d3 {
        if scheme == PowerScheme::Lp {
            b[25] = 2;
            flags |= SKIP_OVER_DTIM;
        }
    } else if let Some(skip) = skip_dtim(input) {
        b[25] = skip;
        flags |= SKIP_OVER_DTIM;
    }
    let (rx, tx) = if input.d3 {
        (WOWLAN_PS_TIMEOUT, WOWLAN_PS_TIMEOUT)
    } else if input.low_latency && input.p2p && fw.short_pm_timeouts {
        (SHORT_PS_RX_TIMEOUT, SHORT_PS_TX_TIMEOUT)
    } else {
        (DEFAULT_PS_TIMEOUT, DEFAULT_PS_TIMEOUT)
    };
    put32(&mut b, 8, rx);
    put32(&mut b, 12, tx);
    if input.allow_uapsd {
        // iwl_mvm_power_configure_uapsd
        let uapsd_timeout = if input.d3 || flags & SNOOZE_ENA != 0 {
            WOWLAN_PS_TIMEOUT
        } else {
            UAPSD_TIMEOUT
        };
        put32(&mut b, 16, uapsd_timeout);
        put32(&mut b, 20, uapsd_timeout);
        let mut qndp = None;
        for (ac, queue) in input.queues.iter().enumerate() {
            if !queue.uapsd {
                continue;
            }
            if !input.d3 {
                flags |= ADVANCE_PM_ENA;
            }
            b[32] |= 1 << ac;
            if qndp.is_none() && !queue.acm {
                qndp = Some(QNDP_TID[ac]);
            }
        }
        b[31] = qndp.unwrap_or(0);
        flags |= UAPSD_MISBEHAVING_ENA;
        if b[32] == 0xf {
            flags |= SNOOZE_ENA;
            put16(&mut b, 26, PS_SNOOZE_INTERVAL);
            put16(
                &mut b,
                28,
                if input.d3 {
                    WOWLAN_PS_SNOOZE_WINDOW
                } else {
                    PS_SNOOZE_WINDOW
                },
            );
        }
        b[33] = UAPSD_MAX_SP;
        if flags & SNOOZE_ENA != 0 {
            b[34] = PS_SNOOZE_HEAVY_TX_THLD_PACKETS;
            b[35] = PS_SNOOZE_HEAVY_RX_THLD_PACKETS;
        } else {
            b[34] = PS_HEAVY_TX_THLD_PACKETS;
            b[35] = PS_HEAVY_RX_THLD_PACKETS;
        }
        b[36] = PS_HEAVY_THLD_PERCENT;
        b[37] = PS_HEAVY_THLD_PERCENT;
    }
    put16(&mut b, 4, flags);
    b
}

/// mld/power.c `iwl_mld_update_mac_power`: v3 layout at command version3+,
/// otherwise `iwl_mld_power_build_cmd_v2`.
pub(in crate::iwlwifi) fn mld_mac_power(
    input: &MacInputs,
    fw: &Firmware,
    scheme: PowerScheme,
) -> Vec<u8> {
    let v3 = fw.mac_pm_version >= 3;
    let mut b = alloc::vec![0; if v3 { MAC_POWER_V3_LEN } else { MAC_POWER_V2_LEN }];
    put32(&mut b, 0, input.id_and_color);
    put16(&mut b, 6, keep_alive(input.dtim_period, input.beacon_int));
    let mut flags = 0;
    if scheme != PowerScheme::Cam {
        flags |= POWER_SAVE_ENA;
    }
    let ps = input.ps && !input.tdls;
    if !v3 && !ps {
        put16(&mut b, 4, flags);
        return b;
    }
    if ps {
        flags |= POWER_MANAGEMENT_ENA | ENABLE_SMPS;
        if input.beacon_lprx {
            flags |= LPRX_ENA;
            b[if v3 { 16 } else { 24 }] = LPRX_RSSI_THRESHOLD;
        }
    }
    if input.d3 {
        if let Some(skip) = skip_dtim(input) {
            b[if v3 { 17 } else { 25 }] = skip;
            flags |= SKIP_OVER_DTIM;
        }
    }
    let (rx, tx) = if input.d3 {
        (WOWLAN_PS_TIMEOUT, WOWLAN_PS_TIMEOUT)
    } else if input.low_latency && input.p2p {
        (SHORT_PS_RX_TIMEOUT, SHORT_PS_TX_TIMEOUT)
    } else {
        (DEFAULT_PS_TIMEOUT, DEFAULT_PS_TIMEOUT)
    };
    put32(&mut b, 8, rx);
    put32(&mut b, 12, tx);
    let (qndp_at, acs_at) = if v3 { (18, 19) } else { (31, 32) };
    if !v3 {
        // iwl_mld_power_configure_uapsd_v2
        put32(&mut b, 16, UAPSD_TIMEOUT);
        put32(&mut b, 20, UAPSD_TIMEOUT);
    }
    let mut qndp = None;
    for (ac, queue) in input.queues.iter().enumerate() {
        if !queue.uapsd {
            continue;
        }
        flags |= ADVANCE_PM_ENA;
        if !v3 {
            flags |= UAPSD_MISBEHAVING_ENA;
        }
        b[acs_at] |= 1 << ac;
        if qndp.is_none() && !queue.acm {
            qndp = Some(QNDP_TID[ac]);
        }
    }
    b[qndp_at] = qndp.unwrap_or(0);
    if !v3 {
        if b[acs_at] == 0xf {
            flags |= SNOOZE_ENA;
            put16(&mut b, 26, PS_SNOOZE_INTERVAL);
            put16(&mut b, 28, PS_SNOOZE_WINDOW);
        }
        b[33] = UAPSD_MAX_SP;
    }
    put16(&mut b, 4, flags);
    b
}

/// The `iwl_beacon_filter_cmd` with `IWL_BF_CMD_CONFIG_DEFAULTS`, enabled.
/// `cqm` is the single-threshold `(cqm_rssi_thold, cqm_rssi_hyst)`;
/// a zero threshold is mac80211's "none".
pub(in crate::iwlwifi) fn beacon_filter(
    v4: bool,
    beacon_abort: bool,
    cqm: Option<(i32, u32)>,
    d3: bool,
) -> Vec<u8> {
    let mut b = alloc::vec![0; if v4 { BEACON_FILTER_V4_LEN } else { BEACON_FILTER_V3_LEN }];
    put32(&mut b, 0, BF_ENERGY_DELTA_DEFAULT);
    put32(&mut b, 4, BF_ROAMING_ENERGY_DELTA_DEFAULT);
    put32(&mut b, 8, BF_ROAMING_STATE_DEFAULT);
    put32(&mut b, 12, BF_TEMP_THRESHOLD_DEFAULT);
    put32(&mut b, 16, BF_TEMP_FAST_FILTER_DEFAULT);
    put32(&mut b, 20, BF_TEMP_SLOW_FILTER_DEFAULT);
    put32(&mut b, 24, 1); // bf_enable_beacon_filter
    put32(
        &mut b,
        36,
        if d3 {
            BA_ESCAPE_TIMER_D3
        } else {
            BA_ESCAPE_TIMER_DEFAULT
        },
    );
    put32(&mut b, 40, u32::from(beacon_abort));
    if let Some((threshold, hysteresis)) = cqm.filter(|(threshold, _)| *threshold != 0) {
        put32(&mut b, 0, hysteresis);
        // "fw uses an absolute value for this"
        put32(&mut b, 8, threshold.unsigned_abs());
    }
    b
}

/// The all-zero (disabled) beacon filter command of the given layout.
pub(in crate::iwlwifi) fn beacon_filter_disabled(v4: bool) -> Vec<u8> {
    alloc::vec![0; if v4 { BEACON_FILTER_V4_LEN } else { BEACON_FILTER_V3_LEN }]
}

/// Whether a received beacon's `rate_n_flags` is the 1 Mbps CCK or 6 Mbps
/// OFDM rate the firmware's low-power RX supports (`bss_conf.beacon_rate`
/// bitrate 10 or 60). `rate_version` is the firmware rate format: 1 for the
/// legacy PLCP layout (`RATE_MCS_CCK_MSK_V1`/`HT`/`VHT`/`HE`), 2+ for the
/// `RATE_MCS_MOD_TYPE` layout.
pub(in crate::iwlwifi) fn beacon_rate_lprx(rate_n_flags: u32, rate_version: u8) -> bool {
    if rate_version >= 2 {
        let modulation = (rate_n_flags >> 8) & 7;
        let index = rate_n_flags & 7;
        // RATE_MCS_MOD_TYPE_CCK idx0 = 1M; LEGACY_OFDM idx0 = 6M.
        matches!(modulation, 0 | 1) && index == 0
    } else {
        // RATE_MCS_HT_MSK_V1 | RATE_MCS_VHT_MSK_V1 | RATE_MCS_HE_MSK_V1
        if rate_n_flags & ((1 << 8) | (1 << 26) | (1 << 27)) != 0 {
            return false;
        }
        // IWL_RATE_1M_PLCP = 10 (with RATE_MCS_CCK_MSK_V1), 6M = 13.
        let plcp = rate_n_flags & 0xff;
        let cck = rate_n_flags & (1 << 9) != 0;
        (cck && plcp == 10) || (!cck && plcp == 13)
    }
}

/// mvm/ops.c `fw_rates_ver`: the RX/TX rate format selected by the
/// firmware's TX/TLC/RX command and notification versions (1 when none of
/// the version-2 consumers is present). `None` is Linux's "inconsistent
/// rates" refusal or an unsupported native consumer.
pub(in crate::iwlwifi) fn rx_rate_version(hw: &super::runtime::Hardware) -> Option<u8> {
    super::sc_he::rates_version(hw).or_else(|| {
        let command = |group: u8, cmd: u8| hw.version(group, cmd).map_or(0, |v| v.0);
        let notification = |group: u8, cmd: u8| hw.version(group, cmd).map_or(0, |v| v.1);
        (command(1, 0x1c) < 8
            && notification(5, 0xf7) < 3
            && notification(0, 0xc1) < 4
            && notification(1, 0x1c) < 6)
            .then_some(1)
    })
}

/// `STATISTICS_NOTIFICATION` (LEGACY 0x9d) TLV version 15
/// (`iwl_statistics_operational_ntfy`): `per_mac[mac_id]
/// .beacon_filter_average_energy`, after mvm's `iwl_mvm_verify_stats_len`
/// header checks (operational type, version, exact size).
pub(in crate::iwlwifi) const STATISTICS_NOTIFICATION: u8 = 0x9d;
pub(in crate::iwlwifi) fn legacy_stats_filter_energy(
    payload: &[u8],
    notif_version: u8,
    mac_id: usize,
) -> Option<u32> {
    const V15_LEN: usize = 480;
    if notif_version != 15 || mac_id >= 4 || payload.len() < V15_LEN {
        return None;
    }
    if payload[0] & 0x7f != 0
        || payload[1] != notif_version
        || usize::from(u16::from_le_bytes([payload[2], payload[3]])) != V15_LEN
    {
        return None;
    }
    let at = 8 + mac_id * 28;
    Some(u32::from_le_bytes(payload[at..at + 4].try_into().ok()?))
}

/// `STATISTICS_OPER_NOTIF` (STATISTICS_GROUP 0x10): `per_link[fw_link]
/// .beacon_filter_average_energy`. mvm admits only notification v3 (444
/// bytes); mld also v4 (492 bytes), whose per-link prefix is identical.
pub(in crate::iwlwifi) fn oper_stats_filter_energy(
    op: OpMode,
    payload: &[u8],
    fw_link: usize,
) -> Option<u32> {
    let admitted = match op {
        OpMode::Mvm => payload.len() == 444,
        OpMode::Mld => matches!(payload.len(), 444 | 492),
    };
    if !admitted || fw_link >= 4 {
        return None;
    }
    let at = 4 + fw_link * 28;
    Some(u32::from_le_bytes(payload[at..at + 4].try_into().ok()?))
}

/// The associated BSS as mac80211's `bss_conf` describes it to the driver.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) struct Bss {
    pub ap: [u8; 6],
    pub dtim_period: u8,
    pub beacon_int: u16,
    /// The operating channel has `IEEE80211_CHAN_RADAR`.
    pub radar: bool,
    pub queues: [Queue; 4],
}

/// Which command a [`Command`] reconciles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) enum Slot {
    Device,
    Mac,
    Filter,
}

/// One host command the firmware must receive next.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) struct Command {
    pub group: u8,
    pub command: u8,
    pub body: Vec<u8>,
    pub slot: Slot,
}

/// One station interface's power-save owner. It is the mac80211
/// `ieee80211_recalc_ps_vif` decision plus mvm's `iwl_mvm_power_update_mac`
/// (set_pm → set_ps → MAC command → set_ba) or mld's
/// `iwl_mld_update_mac_power` / `iwl_mld_enable_beacon_filter`.
#[derive(Clone, Debug)]
pub(in crate::iwlwifi) struct Station {
    op: OpMode,
    fw: Firmware,
    scheme: PowerScheme,
    id_and_color: u32,
    p2p: bool,
    /// `WIPHY_FLAG_SUPPORTS_MLO`: mac80211 then skips its `have_beacon`
    /// requirement in `ieee80211_powersave_allowed`.
    mlo_wiphy: bool,
    bss: Option<Bss>,
    /// `ifmgd->powersave` (`wdev->ps`, user SET_POWER_SAVE).
    user_ps: bool,
    /// The AP station is `WLAN_STA_AUTHORIZED` (802.1X port open).
    authorized: bool,
    /// `link->u.mgd.have_beacon` / BSS_CHANGED_BEACON_INFO delivered.
    have_beacon: bool,
    beacon_lprx: bool,
    low_latency: bool,
    /// mvm `mvmvif->ps_disabled` (set across a channel switch).
    vif_ps_disabled: bool,
    /// Another AP/IBSS interface is active (blocks mvm U-APSD and PM).
    concurrent_ap: bool,
    /// P2P GO advertises opportunistic PS (blocks mvm U-APSD).
    oppps: bool,
    d3: bool,
    tdls: bool,
    /// Module parameter `uapsd_disable` bits.
    uapsd_disable: u32,
    /// `bss_conf.cqm_rssi_thold/hyst`.
    cqm: Option<(i32, u32)>,
    /// `bf_data.last_cqm_event` / `link->last_cqm_rssi_event` (0 = none).
    last_cqm_event: i32,
    /// mvm `uapsd_misbehaving_ap_addr`.
    misbehaving_ap: Option<[u8; 6]>,
    /// The bytes last accepted by firmware per slot.
    applied: [Option<Vec<u8>>; 3],
    inflight: Option<Command>,
}

fn slot_index(slot: Slot) -> usize {
    match slot {
        Slot::Device => 0,
        Slot::Mac => 1,
        Slot::Filter => 2,
    }
}

impl Station {
    /// A station vif whose device power was already programmed at init with
    /// `device` (the `iwl_*_update_device` bytes).
    pub(in crate::iwlwifi) fn new(
        op: OpMode,
        fw: Firmware,
        scheme: PowerScheme,
        id_and_color: u32,
        p2p: bool,
        mlo_wiphy: bool,
        device: [u8; 4],
    ) -> Result<Self, &'static str> {
        fw.check(op)?;
        Ok(Self {
            op,
            fw,
            scheme,
            id_and_color,
            p2p,
            mlo_wiphy,
            bss: None,
            user_ps: ps_on_by_default(scheme),
            authorized: false,
            have_beacon: false,
            beacon_lprx: false,
            low_latency: false,
            vif_ps_disabled: false,
            concurrent_ap: false,
            oppps: false,
            d3: false,
            tdls: false,
            uapsd_disable: UAPSD_DISABLE,
            cqm: None,
            last_cqm_event: 0,
            misbehaving_ap: None,
            applied: [Some(device.to_vec()), None, None],
            inflight: None,
        })
    }

    /// `IEEE80211_VIF_SUPPORTS_UAPSD` for this vif (mvm
    /// `iwl_mvm_check_uapsd`, mld `iwl_mld_set_uapsd`). mac80211 then
    /// requests U-APSD in the (re)association WMM element with
    /// `hw->uapsd_queues` and programs `queue_params[ac].uapsd`.
    pub(in crate::iwlwifi) fn supports_uapsd(&self) -> bool {
        let disabled = if self.p2p {
            self.uapsd_disable & UAPSD_DISABLE_P2P_CLIENT != 0
        } else {
            self.uapsd_disable & UAPSD_DISABLE_BSS != 0
        };
        match self.op {
            OpMode::Mvm => self.fw.uapsd && !disabled && (!self.p2p || self.fw.p2p_scm_uapsd),
            OpMode::Mld => !disabled,
        }
    }

    /// BSS_CHANGED_ASSOC (associated). `queues` are the AP's WMM parameters
    /// with `uapsd` already masked by the requested U-APSD queues.
    /// mvm `iwl_mvm_power_vif_assoc` forgets a misbehaving AP once the vif
    /// associates to a different one.
    pub(in crate::iwlwifi) fn associate(&mut self, mut bss: Bss, have_beacon: bool, lprx: bool) {
        if self.misbehaving_ap.is_some_and(|ap| ap != bss.ap) {
            self.misbehaving_ap = None;
        }
        if !self.supports_uapsd() {
            for queue in &mut bss.queues {
                queue.uapsd = false;
            }
        }
        self.bss = Some(bss);
        self.authorized = false;
        self.have_beacon = have_beacon;
        self.beacon_lprx = have_beacon && lprx;
    }

    /// The association ended; firmware state for the MAC is dropped with it.
    pub(in crate::iwlwifi) fn disassociate(&mut self) {
        self.bss = None;
        self.authorized = false;
        self.have_beacon = false;
        self.beacon_lprx = false;
        self.applied[1] = None;
        self.applied[2] = None;
        self.inflight = None;
    }

    /// `ieee80211_set_power_mgmt` (NL80211_CMD_SET_POWER_SAVE).
    pub(in crate::iwlwifi) fn set_user_ps(&mut self, enabled: bool) {
        self.user_ps = enabled;
    }

    /// A TDLS peer exists on this vif (mvm `iwl_mvm_tdls_sta_count`, mld
    /// `iwl_mld_tdls_sta_count`): no PM while it does.
    pub(in crate::iwlwifi) fn set_tdls(&mut self, tdls: bool) {
        self.tdls = tdls;
    }

    /// `iwl_mvm_vif_low_latency` / `iwl_mld_vif_low_latency` (traffic).
    pub(in crate::iwlwifi) fn set_low_latency(&mut self, low_latency: bool) {
        self.low_latency = low_latency;
    }

    /// mvm `mvmvif->ps_disabled`: set by `iwl_mvm_pre_channel_switch` and
    /// cleared by `iwl_mvm_post_channel_switch` (then
    /// `iwl_mvm_power_update_ps`).
    pub(in crate::iwlwifi) fn set_vif_ps_disabled(&mut self, disabled: bool) {
        self.vif_ps_disabled = disabled;
    }

    /// `iwl_mvm_power_update_mac` from a channel-context assignment: the
    /// MAC power command is sent again even when its bytes are unchanged.
    pub(in crate::iwlwifi) fn resend_mac(&mut self) {
        if self
            .inflight
            .as_ref()
            .is_none_or(|command| command.slot != Slot::Mac)
        {
            self.applied[1] = None;
        }
    }

    /// The AP station moved to/from `IEEE80211_STA_AUTHORIZED`.
    pub(in crate::iwlwifi) fn set_authorized(&mut self, authorized: bool) {
        self.authorized = authorized;
    }

    /// One beacon from the associated AP (`ieee80211_rx_mgmt_beacon`). The
    /// first one after association is BSS_CHANGED_BEACON_INFO with the DTIM
    /// period (`?: 1`) and, unless the scan beacon was known, the beacon
    /// rate. Returns true when this was BEACON_INFO.
    pub(in crate::iwlwifi) fn observe_beacon(
        &mut self,
        dtim_period: Option<u8>,
        lprx: bool,
    ) -> bool {
        let Some(bss) = self.bss.as_mut() else {
            return false;
        };
        if self.have_beacon {
            return false;
        }
        bss.dtim_period = dtim_period.filter(|d| *d != 0).unwrap_or(1);
        self.have_beacon = true;
        self.beacon_lprx = lprx;
        true
    }

    /// `bss_conf.cqm_rssi_thold/hyst` (BSS_CHANGED_CQM). `None` disables.
    /// A change re-sends the beacon filter thresholds; mvm also forgets the
    /// last CQM event (`bf_data.last_cqm_event = 0`), mld keeps it.
    pub(in crate::iwlwifi) fn set_cqm(&mut self, cqm: Option<(i32, u32)>) {
        let cqm = cqm.filter(|(threshold, _)| *threshold != 0);
        if cqm == self.cqm {
            return;
        }
        self.cqm = cqm;
        if self.op == OpMode::Mvm {
            self.last_cqm_event = 0;
        }
    }

    /// The firmware's beacon-filter average energy for this vif's link
    /// from a statistics notification (`sig = -beacon_filter_average_energy`):
    /// the CQM part of mvm `iwl_mvm_update_link_sig` / mld
    /// `iwl_mld_update_link_sig`. Returns the `ieee80211_cqm_rssi_notify`
    /// event `(high, level)` to deliver. Only a non-P2P station vif sets
    /// `IEEE80211_VIF_SUPPORTS_CQM_RSSI`.
    pub(in crate::iwlwifi) fn cqm_signal(&mut self, sig: i32) -> Option<(bool, i32)> {
        if sig == 0 || self.p2p || self.bss.is_none() {
            return None;
        }
        let (thold, hyst) = self.cqm.unwrap_or((0, 0));
        let hyst = hyst.min(i32::MAX as u32) as i32;
        let last = self.last_cqm_event;
        let high = if thold != 0 && sig < thold && (last == 0 || sig < last.saturating_sub(hyst)) {
            false
        } else if sig > thold && (last == 0 || sig > last.saturating_add(hyst)) {
            true
        } else {
            return None;
        };
        self.last_cqm_event = sig;
        Some((high, sig))
    }

    /// `PSM_UAPSD_AP_MISBEHAVING_NOTIFICATION` for firmware station
    /// `sta_id` (mvm `iwl_mvm_power_uapsd_misbehaving_ap_notif`). The vif
    /// whose AP station matches remembers the AP and stops using U-APSD
    /// with it until associating elsewhere.
    /// Only mvm registers a handler; mld ignores the notification.
    pub(in crate::iwlwifi) fn uapsd_misbehaving(&mut self, notif: &[u8], ap_sta_id: u32) -> bool {
        if self.op != OpMode::Mvm {
            return false;
        }
        let Some(sta_id) = notif
            .get(..4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        else {
            return false;
        };
        let Some(bss) = self.bss else {
            return false;
        };
        if sta_id != ap_sta_id {
            return false;
        }
        self.misbehaving_ap = Some(bss.ap);
        true
    }

    /// mac80211 `ieee80211_powersave_allowed` → `vif->cfg.ps`.
    pub(in crate::iwlwifi) fn vif_ps(&self) -> bool {
        self.user_ps
            && self.bss.is_some()
            && (self.mlo_wiphy || self.have_beacon)
            && self.authorized
    }

    /// mvm `mvm->ps_disabled`.
    fn ps_disabled(&self) -> bool {
        self.scheme == PowerScheme::Cam || (self.bss.is_some() && self.vif_ps_disabled)
    }

    /// mvm `iwl_mvm_power_set_pm`: a standalone client always gets PM; TDLS
    /// or an active AP sharing the radio removes it.
    fn pm_enabled(&self) -> bool {
        !self.tdls && !self.concurrent_ap
    }

    /// mvm `iwl_mvm_power_allow_uapsd`.
    fn allow_uapsd(&self, bss: &Bss) -> bool {
        self.misbehaving_ap != Some(bss.ap)
            && (!self.p2p || !self.oppps && self.fw.p2p_scm_uapsd)
            && !self.concurrent_ap
    }

    fn mac_inputs(&self, bss: &Bss) -> MacInputs {
        MacInputs {
            id_and_color: self.id_and_color,
            dtim_period: bss.dtim_period,
            beacon_int: bss.beacon_int,
            ps: self.vif_ps(),
            pm_enabled: self.pm_enabled(),
            ps_disabled: self.ps_disabled(),
            p2p: self.p2p,
            low_latency: self.low_latency,
            beacon_lprx: self.beacon_lprx,
            radar: bss.radar,
            d3: self.d3,
            allow_uapsd: self.allow_uapsd(bss),
            queues: bss.queues,
            tdls: self.tdls,
        }
    }

    fn desired(&self, slot: Slot) -> Option<Vec<u8>> {
        match slot {
            Slot::Device => Some(
                device_power(
                    self.op,
                    self.scheme,
                    self.ps_disabled(),
                    self.d3,
                    self.fw.device_power_version,
                    self.fw.ext_clock_valid,
                )
                .to_vec(),
            ),
            Slot::Mac => {
                let bss = self.bss.as_ref()?;
                let input = self.mac_inputs(bss);
                Some(match self.op {
                    OpMode::Mvm => mvm_mac_power(&input, &self.fw, self.scheme).to_vec(),
                    OpMode::Mld => mld_mac_power(&input, &self.fw, self.scheme),
                })
            }
            Slot::Filter => {
                // Beacon filtering is only for a non-P2P station vif.
                let bss = self.bss.as_ref()?;
                if self.p2p {
                    return None;
                }
                match self.op {
                    // _iwl_mvm_enable_beacon_filter needs a DTIM period and
                    // runs from BEACON_INFO and AUTHORIZED; set_ba then
                    // derives beacon abort from the PM state.
                    OpMode::Mvm => {
                        if bss.dtim_period == 0 || !(self.have_beacon || self.authorized) {
                            return None;
                        }
                        let abort = self.pm_enabled()
                            && !self.ps_disabled()
                            && self.vif_ps()
                            && !self.low_latency;
                        Some(beacon_filter(
                            self.fw.beacon_filter_v4,
                            abort,
                            self.cqm,
                            self.d3,
                        ))
                    }
                    // iwl_mld_enable_beacon_filter on BEACON_INFO | CQM,
                    // always with beacon abort.
                    OpMode::Mld => (self.have_beacon || self.cqm.is_some())
                        .then(|| beacon_filter(self.fw.beacon_filter_v4, true, self.cqm, self.d3)),
                }
            }
        }
    }

    /// The next command needed to make firmware match the current policy,
    /// in Linux's order (device power, MAC power, beacon filter). The caller
    /// sends it and reports the receipt through [`Self::complete`].
    pub(in crate::iwlwifi) fn next(&mut self) -> Option<Command> {
        if self.inflight.is_some() {
            return None;
        }
        for (slot, (group, command)) in [
            (Slot::Device, POWER_TABLE_CMD),
            (Slot::Mac, MAC_PM_POWER_TABLE),
            (Slot::Filter, BEACON_FILTERING_CMD),
        ] {
            let Some(body) = self.desired(slot) else {
                continue;
            };
            if self.applied[slot_index(slot)].as_deref() == Some(body.as_slice()) {
                continue;
            }
            let command = Command {
                group,
                command,
                body,
                slot,
            };
            self.inflight = Some(command.clone());
            return Some(command);
        }
        None
    }

    /// The firmware receipt of the command [`Self::next`] returned. A failed
    /// or uncertain receipt leaves the slot unknown so it is resent.
    pub(in crate::iwlwifi) fn complete(&mut self, accepted: bool) {
        if let Some(command) = self.inflight.take() {
            let index = slot_index(command.slot);
            self.applied[index] = accepted.then_some(command.body);
        }
    }

    /// Whether [`Self::next`] would return a command.
    pub(in crate::iwlwifi) fn pending(&self) -> bool {
        self.inflight.is_none()
            && [Slot::Device, Slot::Mac, Slot::Filter]
                .into_iter()
                .any(|slot| {
                    self.desired(slot).is_some_and(|body| {
                        self.applied[slot_index(slot)].as_deref() != Some(&body)
                    })
                })
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "ps_tests.rs"]
mod tests;
