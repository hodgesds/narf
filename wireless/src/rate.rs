// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PHY bitrates as cfg80211 computes them for `struct rate_info`
//! (`cfg80211_calculate_bitrate_ht/_vht/_he`, net/wireless/util.c), in
//! units of 100 kb/s. Every index is bounds-checked: an out-of-table MCS,
//! NSS, width or GI is `None`, never a fabricated rate.

/// HT MCS 0..=7 (the per-stream index), `nss` 1..=4, 20/40 MHz.
pub fn ht_bitrate_100kbps(mcs: u8, nss: u8, width_mhz: u16, short_gi: bool) -> Option<u32> {
    const RATE: [[u32; 8]; 2] = [
        [
            6_500_000, 13_000_000, 19_500_000, 26_000_000, 39_000_000, 52_000_000, 58_500_000,
            65_000_000,
        ],
        [
            13_500_000,
            27_000_000,
            40_500_000,
            54_000_000,
            81_000_000,
            108_000_000,
            121_500_000,
            135_000_000,
        ],
    ];
    let width = match width_mhz {
        20 => 0,
        40 => 1,
        _ => return None,
    };
    if !(1..=4).contains(&nss) {
        return None;
    }
    let mut bitrate = RATE[width]
        .get(usize::from(mcs))?
        .saturating_mul(u32::from(nss));
    if short_gi {
        bitrate = bitrate / 9 * 10;
    }
    Some((bitrate + 50_000) / 100_000)
}

/// VHT MCS 0..=9, `nss` 1..=8, 20/40/80/160 MHz.
pub fn vht_bitrate_100kbps(mcs: u8, nss: u8, width_mhz: u16, short_gi: bool) -> Option<u32> {
    const RATE: [[u32; 10]; 4] = [
        [
            6_500_000, 13_000_000, 19_500_000, 26_000_000, 39_000_000, 52_000_000, 58_500_000,
            65_000_000, 78_000_000, 86_500_000,
        ],
        [
            13_500_000,
            27_000_000,
            40_500_000,
            54_000_000,
            81_000_000,
            108_000_000,
            121_500_000,
            135_000_000,
            162_000_000,
            180_000_000,
        ],
        [
            29_300_000,
            58_500_000,
            87_800_000,
            117_000_000,
            175_500_000,
            234_000_000,
            263_300_000,
            292_500_000,
            351_000_000,
            390_000_000,
        ],
        [
            58_500_000,
            117_000_000,
            175_500_000,
            234_000_000,
            351_000_000,
            468_000_000,
            526_500_000,
            585_000_000,
            702_000_000,
            780_000_000,
        ],
    ];
    let width = match width_mhz {
        20 => 0,
        40 => 1,
        80 => 2,
        160 => 3,
        _ => return None,
    };
    if !(1..=8).contains(&nss) {
        return None;
    }
    let mut bitrate = RATE[width]
        .get(usize::from(mcs))?
        .saturating_mul(u32::from(nss));
    if short_gi {
        bitrate = bitrate / 9 * 10;
    }
    Some((bitrate + 50_000) / 100_000)
}

/// HE MCS 0..=11, `nss` 1..=8, `gi` 0/1/2 = 0.8/1.6/3.2 µs, 20..160 MHz or
/// an OFDMA resource unit (`he_ru_alloc`, the nl80211 enum ordinal).
pub fn he_bitrate_100kbps(
    mcs: u8,
    nss: u8,
    gi: u8,
    width_mhz: u16,
    he_ru_alloc: Option<u8>,
) -> Option<u32> {
    // `cfg80211_calculate_bitrate_he`'s base 1SS rates in bps for
    // 0.8 / 1.6 / 3.2 µs GI, followed by its integer scaling formula.
    const MCS_DIVISOR: [u64; 12] = [
        102_399, 51_201, 34_134, 25_599, 17_067, 12_801, 11_377, 10_239, 8_532, 7_680, 6_828, 6_144,
    ];
    const RATE_160: [u64; 3] = [960_777_777, 907_400_000, 816_666_666];
    const RATE_996: [u64; 3] = [480_388_888, 453_700_000, 408_333_333];
    const RATE_484: [u64; 3] = [229_411_111, 216_666_666, 195_000_000];
    const RATE_242: [u64; 3] = [114_711_111, 108_333_333, 97_500_000];
    const RATE_106: [u64; 3] = [40_000_000, 37_777_777, 34_000_000];
    const RATE_52: [u64; 3] = [18_820_000, 17_777_777, 16_000_000];
    const RATE_26: [u64; 3] = [9_411_111, 8_888_888, 8_000_000];

    if !(1..=8).contains(&nss) {
        return None;
    }
    let gi = usize::from(gi);
    let table = match he_ru_alloc {
        Some(6) => RATE_160,
        Some(5) => RATE_996,
        Some(4) => RATE_484,
        Some(3) => RATE_242,
        Some(2) => RATE_106,
        Some(1) => RATE_52,
        Some(0) => RATE_26,
        Some(_) => return None,
        None => match width_mhz {
            20 => RATE_242,
            40 => RATE_484,
            80 => RATE_996,
            160 => RATE_160,
            _ => return None,
        },
    };
    let base = *table.get(gi)?;
    let bitrate = base
        .saturating_mul(6_144)
        .checked_div(*MCS_DIVISOR.get(usize::from(mcs))?)?
        .saturating_mul(u64::from(nss))
        / 8;
    Some((bitrate / 10_000) as u32)
}

/// mac80211 `sta_estimate_expected_throughput` (sta_info.c) for a driver
/// with hardware rate control and no `get_expected_throughput`: the airtime
/// of an average 1024-octet A-MPDU subframe at the reported TX rate
/// (airtime.c `ieee80211_rate_expected_tx_airtime(.., ampdu = true, 1024)`)
/// plus an assumed ~6% packet error rate, in kb/s. `two_ghz` selects the
/// 2.4 GHz band's CCK rates (`IEEE80211_RATE_MANDATORY_B`). An HE OFDMA RU
/// rate, an out-of-table index or more than four HT/VHT streams yields
/// `None`, as mac80211's zero estimate leaves the attribute out.
pub fn expected_throughput_kbps(rate: &crate::RateInfo, two_ghz: bool) -> Option<u32> {
    let mut duration = expected_tx_airtime(rate, two_ghz)?;
    duration += duration >> 4;
    if duration == 0 {
        return None;
    }
    Some((1024 * 1_000_000 / duration) * 8)
}

/// airtime.c AVG_PKT_SIZE and MCS_NBITS.
const AVG_PKT_SIZE: u32 = 1024;
const MCS_NBITS: u32 = AVG_PKT_SIZE << 3;

/// `MCS_N_KSYMS`: kilo-symbols for an average packet at `bps` bits/symbol.
fn n_ksyms(bps: u32) -> u32 {
    (MCS_NBITS << 10).div_ceil(bps)
}
/// `MCS_DURATION` (HT/VHT, 4.0 / 3.6 us symbols) in 1024ths of a us.
fn mcs_duration(streams: u32, sgi: bool, bps: u32) -> u32 {
    let ksyms = n_ksyms(streams * bps);
    if sgi {
        ksyms * 4 * 18 / 20
    } else {
        ksyms * 4
    }
}
/// `HE_DURATION` (13.6 / 14.4 / 16.0 us symbols).
fn he_duration(streams: u32, gi: u8, bps: u32) -> u32 {
    let ksyms = n_ksyms(streams * bps);
    match gi {
        0 => ksyms * 16 * 17 / 20,
        1 => ksyms * 16 * 18 / 20,
        _ => ksyms * 16,
    }
}
/// `GROUP_SHIFT`: keep the group's MCS0 duration within 16 bits.
fn group_shift(duration: u32) -> u32 {
    16u32.saturating_sub(duration.leading_zeros())
}

/// airtime.c `airtime_mcs_groups` bits per symbol, indexed by bandwidth
/// (20/40/80/160) then MCS. HT uses the VHT table's MCS 0-7 at 20/40 MHz.
const VHT_BPS: [[u32; 10]; 4] = [
    [26, 52, 78, 104, 156, 208, 234, 260, 312, 346],
    [54, 108, 162, 216, 324, 432, 486, 540, 648, 720],
    [117, 234, 351, 468, 702, 936, 1053, 1170, 1404, 1560],
    [234, 468, 702, 936, 1404, 1872, 2106, 2340, 2808, 3120],
];
/// `VHT_GROUP_SHIFT` uses 243 (not 234) bits/symbol for VHT160 MCS0.
const VHT_SHIFT_BPS: [u32; 4] = [26, 54, 117, 243];
const HE_BPS: [[u32; 12]; 4] = [
    [
        115, 230, 345, 475, 705, 936, 1051, 1166, 1411, 1555, 1756, 1944,
    ],
    [
        230, 475, 705, 936, 1411, 1872, 2102, 2347, 2808, 3124, 3513, 3902,
    ],
    [
        489, 979, 1468, 1958, 2937, 3916, 4406, 4896, 5875, 6523, 7344, 8164,
    ],
    [
        979, 1958, 2937, 3916, 5875, 7833, 8827, 9806, 11764, 13060, 14702, 16329,
    ],
];

/// `ieee80211_get_rate_duration` for a non-legacy rate: the table entry
/// (stored shifted into 16 bits, as the Linux table does) and the
/// per-PPDU overhead.
fn rate_duration(rate: &crate::RateInfo) -> Option<(u32, u32)> {
    let bw = match rate.width_mhz {
        _ if rate.he_ru_alloc.is_some() => return None,
        20 => 0,
        40 => 1,
        80 => 2,
        160 => 3,
        _ => return None,
    };
    let (streams, duration, shift) = if let Some(index) = rate.ht_mcs {
        let streams = u32::from((index >> 3) & 3) + 1;
        if bw > 1 {
            return None;
        }
        let bps = VHT_BPS[bw][usize::from(index & 7)];
        let shift = group_shift(mcs_duration(streams, rate.short_gi, VHT_BPS[bw][0]));
        (streams, mcs_duration(streams, rate.short_gi, bps), shift)
    } else if let Some((mcs, nss)) = rate.vht_mcs {
        let streams = u32::from(nss);
        if !(1..=4).contains(&streams) {
            return None;
        }
        let bps = *VHT_BPS[bw].get(usize::from(mcs))?;
        let shift = group_shift(mcs_duration(streams, rate.short_gi, VHT_SHIFT_BPS[bw]));
        (streams, mcs_duration(streams, rate.short_gi, bps), shift)
    } else if let Some((mcs, nss, gi)) = rate.he_mcs {
        let streams = u32::from(nss);
        if !(1..=8).contains(&streams) || gi > 2 {
            return None;
        }
        let bps = *HE_BPS[bw].get(usize::from(mcs))?;
        let shift = group_shift(he_duration(streams, gi, HE_BPS[bw][0]));
        (streams, he_duration(streams, gi, bps), shift)
    } else {
        return None;
    };
    let stored = (duration >> shift) & 0xffff;
    Some((stored << shift, 36 + (streams << 2)))
}

/// `ieee80211_rate_expected_tx_airtime(hw, NULL, ri, band, true, 1024)`,
/// in 1024ths of a microsecond.
fn expected_tx_airtime(rate: &crate::RateInfo, two_ghz: bool) -> Option<u32> {
    let len = AVG_PKT_SIZE;
    let legacy = rate.ht_mcs.is_none() && rate.vht_mcs.is_none() && rate.he_mcs.is_none();
    if legacy {
        // ieee80211_fill_rate_info: the rate must be one of the band's
        // bitrates (iwlwifi: CCK only on 2.4 GHz, OFDM on every band).
        let bitrate = rate.bitrate_100kbps;
        let cck = matches!(bitrate, 10 | 20 | 55 | 110);
        let ofdm = matches!(bitrate, 60 | 90 | 120 | 180 | 240 | 360 | 480 | 540);
        if !(ofdm || cck && two_ghz) {
            return None;
        }
        // ieee80211_calc_legacy_rate_duration without short preamble.
        let mut duration = if cck { 144 + 48 + 10 } else { 20 + 16 };
        duration += (len << 3) * 10 / bitrate;
        return Some(duration * 1024);
    }
    let (mut duration, overhead) = rate_duration(rate)?;
    if duration == 0 {
        return None;
    }
    let agg_shift = if duration > 400 * 1024 {
        1
    } else if duration > 250 * 1024 {
        2
    } else if duration > 150 * 1024 {
        3
    } else if duration > 70 * 1024 {
        4
    } else if rate.he_mcs.is_none() || duration > 20 * 1024 {
        5
    } else {
        6
    };
    duration = duration * len / AVG_PKT_SIZE;
    Some(duration + ((overhead * 1024) >> agg_shift))
}

#[cfg(feature = "kernel-test")]
#[path = "rate_tests.rs"]
mod tests;
