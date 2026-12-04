// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! 6 GHz link-grade RSSI adjustment (B27): Linux mld/link.c
//! `iwl_mld_get_link_grade` adds `iwl_mld_get_dup_beacon_rssi_adjust`,
//! else `iwl_mld_get_psd_eirp_rssi_adjust`, else 4 dB to a nonzero 6 GHz
//! beacon RSSI, because 6 GHz beacons arrive weaker than the data. The PSD
//! and EIRP inputs are the default-category Transmit Power Envelope as
//! mac80211 keeps it in `link_conf->tpe`: parse.c `ieee80211_parse_tpe` over
//! a cleared set (`ieee80211_clear_tpe`), then mlme.c
//! `ieee80211_rearrange_tpe` for the AP and used chandefs.
use super::six_ghz_span::Span;
use narf_wireless::txpower::{TxPowerEnvelope, TxPowerInterpretation};

/// `IEEE80211_TPE_MAX_TX_PWR_NO_CONSTRAINT` / `IEEE80211_TPE_PSD_NO_LIMIT`.
const NO_LIMIT: i8 = 127;
/// `IEEE80211_TPE_PSD_ENTRIES_320MHZ`.
const PSD_ENTRIES: usize = 16;
/// `WLAN_EID_TX_POWER_ENVELOPE`.
const EID_TPE: u8 = 195;
/// `WLAN_EID_EXT_HE_OPERATION`.
const EXT_HE_OPERATION: u8 = 36;
/// `IEEE80211_HE_OPERATION_VHT_OPER_INFO`, `_CO_HOSTED_BSS`, `_6GHZ_OP_INFO`.
const HE_OP_VHT_INFO: u32 = 0x0000_4000;
const HE_OP_CO_HOSTED: u32 = 0x0000_8000;
const HE_OP_6GHZ_INFO: u32 = 0x0002_0000;
/// `IEEE80211_HE_6GHZ_OPER_CTRL_DUP_BEACON`.
const HE_6GHZ_CTRL_DUP_BEACON: u8 = 0x04;

/// `struct ieee80211_parsed_tpe_eirp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Eirp {
    pub valid: bool,
    pub count: usize,
    pub power: [i8; 5],
}

/// `struct ieee80211_parsed_tpe_psd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Psd {
    pub valid: bool,
    pub n: usize,
    pub count: usize,
    pub power: [i8; PSD_ENTRIES],
}

/// The default category (`[0]`) of `struct ieee80211_parsed_tpe`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Tpe {
    pub max_local: Eirp,
    pub max_reg_client: Eirp,
    pub psd_local: Psd,
    pub psd_reg_client: Psd,
}

impl Default for Tpe {
    /// `ieee80211_clear_tpe` on a zeroed `ieee802_11_elems`.
    fn default() -> Self {
        let eirp = Eirp {
            valid: false,
            count: 0,
            power: [NO_LIMIT; 5],
        };
        let psd = Psd {
            valid: false,
            n: 0,
            count: 0,
            power: [NO_LIMIT; PSD_ENTRIES],
        };
        Self {
            max_local: eirp,
            max_reg_client: eirp,
            psd_local: psd,
            psd_reg_client: psd,
        }
    }
}

impl Tpe {
    /// `ieee80211_parse_tpe` for every valid default-category TPE element
    /// in `ies`; like mac80211's copy, a later element of the same
    /// interpretation overwrites the entries it carries.
    pub fn parse(ies: &[u8]) -> Self {
        let mut tpe = Self::default();
        let mut rest = ies;
        while rest.len() >= 2 {
            let len = usize::from(rest[1]);
            let Some(body) = rest.get(2..2 + len) else {
                break;
            };
            if rest[0] == EID_TPE {
                if let Some(env) = TxPowerEnvelope::parse(body).filter(|env| env.category == 0) {
                    tpe.apply(&env);
                }
            }
            rest = &rest[2 + len..];
        }
        tpe
    }

    fn apply(&mut self, env: &TxPowerEnvelope) {
        match env.interpretation {
            TxPowerInterpretation::LocalEirp => eirp(&mut self.max_local, env),
            TxPowerInterpretation::RegulatoryClientEirp => eirp(&mut self.max_reg_client, env),
            TxPowerInterpretation::LocalPsd => psd(&mut self.psd_local, env),
            TxPowerInterpretation::RegulatoryClientPsd => psd(&mut self.psd_reg_client, env),
        }
    }

    /// mlme.c `ieee80211_rearrange_tpe`: PSD entries into the used
    /// channel's subchannel order, EIRP counts limited to the used widths.
    pub fn rearrange(&mut self, ap: Span, used: Span) {
        rearrange_psd(&mut self.psd_local, ap, used);
        rearrange_psd(&mut self.psd_reg_client, ap, used);
        // ieee80211_chandef_num_widths: 20 MHz -> 1 ... 320 MHz -> 5.
        let widths = usize::from(used.width) + 1;
        for eirp in [&mut self.max_local, &mut self.max_reg_client] {
            if widths < eirp.count {
                eirp.count = widths;
            }
        }
    }
}

fn eirp(out: &mut Eirp, env: &TxPowerEnvelope) {
    // count + 1 entries, plus the separate 320 MHz entry when present.
    let n = env.powers.len().min(5);
    out.power[..n].copy_from_slice(&env.powers[..n]);
    out.count = n;
    out.valid = true;
}

fn psd(out: &mut Psd, env: &TxPowerEnvelope) {
    out.valid = true;
    match env.psd_n {
        // Count zero: one value for every subchannel, N untouched.
        Some(0) | None => {
            out.power = [env.powers.first().copied().unwrap_or(NO_LIMIT); PSD_ENTRIES];
            out.count = PSD_ENTRIES;
        }
        Some(n) => {
            // N entries, then K = min(K, 16 - N) extension entries.
            let total = env.powers.len().min(PSD_ENTRIES);
            out.power[..total].copy_from_slice(&env.powers[..total]);
            out.count = total;
            out.n = n;
        }
    }
}

/// mlme.c `ieee80211_calc_chandef_subchan_offset`: the subchannel offset
/// of the `partial`-subchannel block containing the primary channel.
fn subchan_offset(ap: Span, partial: usize) -> usize {
    let have = 1usize << ap.width;
    if partial == 0 || have <= partial {
        return 0;
    }
    let primary = usize::from((u16::from(ap.primary.number) - ap.low()) / 4);
    primary / partial * partial
}

/// mlme.c `ieee80211_rearrange_tpe_psd`.
fn rearrange_psd(psd: &mut Psd, ap: Span, used: Span) {
    let needed = 1usize << used.width;
    let have = 1usize << ap.width;
    if !psd.valid {
        return;
    }
    if psd.n != 0 {
        let offset = subchan_offset(ap, psd.n);
        let mut tmp = [NO_LIMIT; PSD_ENTRIES];
        for (i, slot) in tmp.iter_mut().enumerate().take(have) {
            *slot = if i < offset {
                psd.power[i + psd.n]
            } else if i < offset + psd.n {
                psd.power[i - offset]
            } else {
                psd.power[i]
            };
        }
        psd.power = [NO_LIMIT; PSD_ENTRIES];
        let offset = subchan_offset(ap, needed);
        for i in 0..needed.min(PSD_ENTRIES) {
            psd.power[i] = tmp.get(offset + i).copied().unwrap_or(NO_LIMIT);
        }
    }
    if needed < psd.count {
        psd.count = needed;
    }
}

/// link.c `iwl_mld_get_primary_psd` (dB, the element's half-dB halved).
fn primary_psd(psd: &Psd, used: Span) -> i8 {
    if !psd.valid {
        return i8::MAX;
    }
    let index = usize::from((u16::from(used.primary.number) - used.low()) / 4);
    if index >= psd.count {
        return i8::MAX;
    }
    psd.power[index] / 2
}

/// link.c `iwl_mld_get_dup_beacon_rssi_adjust`: with the HE 6 GHz
/// operation's duplicated-beacon control bit, 3 dB per bandwidth doubling
/// of the used channel.
pub(super) fn dup_beacon_adjust(ies: &[u8], used: Span) -> i8 {
    let mut rest = ies;
    while rest.len() >= 2 {
        let len = usize::from(rest[1]);
        let Some(body) = rest.get(2..2 + len) else {
            return 0;
        };
        if rest[0] == 255 && body.first() == Some(&EXT_HE_OPERATION) {
            let op = &body[1..];
            // ieee80211_he_oper_size: params, MCS/NSS set, then the
            // optional VHT, co-hosted BSS and 6 GHz operation fields.
            let Some(params) = op.get(..4) else {
                return 0;
            };
            let params = u32::from_le_bytes([params[0], params[1], params[2], params[3]]);
            if params & HE_OP_6GHZ_INFO == 0 {
                return 0;
            }
            let mut at = 6;
            if params & HE_OP_VHT_INFO != 0 {
                at += 3;
            }
            if params & HE_OP_CO_HOSTED != 0 {
                at += 1;
            }
            let Some(info) = op.get(at..at + 5) else {
                return 0;
            };
            if info[1] & HE_6GHZ_CTRL_DUP_BEACON == 0 {
                return 0;
            }
            return 3 * used.width.min(4) as i8;
        }
        rest = &rest[2 + len..];
    }
    0
}

/// link.c `iwl_mld_get_psd_eirp_rssi_adjust` over a rearranged TPE: how
/// much more the used bandwidth may radiate than the primary 20 MHz, under
/// the AP class ceiling (VLP 14 dBm, else 23 dBm), never negative.
pub(super) fn psd_eirp_adjust(tpe: &Tpe, used: Span, vlp: bool) -> i8 {
    let bw_index = usize::from(used.width.min(4));
    let subchannels = 1usize << bw_index;
    let ap_power_limit: i8 = if vlp { 14 } else { 23 };
    let psd_20mhz = primary_psd(&tpe.psd_local, used).min(primary_psd(&tpe.psd_reg_client, used));
    let first = |eirp: &Eirp| {
        if eirp.valid && eirp.count > 0 {
            eirp.power[0] / 2
        } else {
            i8::MAX
        }
    };
    let eirp_20mhz = first(&tpe.max_local).min(first(&tpe.max_reg_client));
    let average = |psd: &Psd| {
        if !psd.valid {
            return i8::MAX;
        }
        let entries = &psd.power[..subchannels.min(psd.count)];
        let (sum, valid) = entries
            .iter()
            .filter(|&&power| power != i8::MIN)
            .fold((0i32, 0i32), |(sum, n), &power| {
                (sum + i32::from(power), n + 1)
            });
        if valid == 0 {
            i8::MAX
        } else {
            (sum / valid / 2) as i8
        }
    };
    let psd_oper = average(&tpe.psd_local).min(average(&tpe.psd_reg_client));
    let at_width = |eirp: &Eirp| {
        if eirp.valid && eirp.count > bw_index {
            eirp.power[bw_index] / 2
        } else {
            i8::MAX
        }
    };
    let eirp_oper = at_width(&tpe.max_local).min(at_width(&tpe.max_reg_client));
    let min_20mhz = ap_power_limit.min(eirp_20mhz.min(psd_20mhz));
    // 10 * log10(BW / 20) approximated as 3 * ilog2(BW / 20).
    let psd_boost = 3 * bw_index as i32;
    let boosted = (i32::from(psd_oper) + psd_boost).min(i32::from(i8::MAX)) as i8;
    let min_oper = ap_power_limit.min(eirp_oper.min(boosted));
    (i32::from(min_oper) - i32::from(min_20mhz)).max(0) as i8
}

/// The 6 GHz term `iwl_mld_get_link_grade` adds to a nonzero beacon RSSI:
/// the duplicated-beacon adjustment, else the PSD/EIRP one, else 4 dB.
/// `ap` is the AP's announced channel, `used` this link's channel and
/// `ies` its latest beacon elements.
pub(super) fn rssi_adjust(ies: &[u8], ap: Span, used: Span, vlp: bool) -> i32 {
    let dup = dup_beacon_adjust(ies, used);
    if dup != 0 {
        return i32::from(dup);
    }
    let mut tpe = Tpe::parse(ies);
    tpe.rearrange(ap, used);
    match psd_eirp_adjust(&tpe, used, vlp) {
        0 => 4,
        psd => i32::from(psd),
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "six_ghz_grade_tests.rs"]
mod tests;
