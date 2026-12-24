// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `SmuMetrics_t` layouts of the APU PMFWs beyond Renoir (SMU 12) and
//! Phoenix (SMU 13.0.4), whose decoders live in `amdgpu_smu`:
//!
//! * Rembrandt, MP1 13.0.1/13.0.3 — `smu13_driver_if_yellow_carp.h`,
//!   116 bytes, decoded by `yellow_carp_get_smu_metrics_data`. It is the
//!   first 116 bytes of Phoenix's 13.0.4 table (no `Average*` fields), so
//!   the brief's "13.0.1/3 share Phoenix's layout" holds only for that
//!   prefix: a 13.0.4 decode would read `AverageSocketPower` past its end.
//! * Raphael, MP1 13.0.5 — `smu13_driver_if_v13_0_5.h`, 36 bytes, decoded
//!   by `smu_v13_0_5_get_smu_metrics_data`.
//! * Strix Point, MP1 14.0.0 — `smu14_driver_if_v14_0_0.h`, 272 bytes,
//!   decoded by `smu_v14_0_0_get_smu_metrics_data`.
//!
//! Every offset below was taken with `offsetof` from those headers
//! (Linux 7.4-rc2) and is pinned by the tests. All three use
//! `TABLE_SMU_METRICS` = 7. Units follow Linux's sensor decode: clocks in
//! MHz, activities in centi-percent except where 14.0.0's PMFW version
//! says otherwise, temperatures in centi-Celsius, voltages in mV, power
//! in mW.

/// Which `SmuMetrics_t` a transferred table holds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MetricsLayout {
    /// Renoir, SMU 12.0 (`smu12_driver_if.h`).
    V12,
    /// Phoenix / HawkPoint, SMU 13.0.4 and 13.0.11 (`smu13_driver_if_v13_0_4.h`).
    V13_0_4,
    /// Rembrandt, SMU 13.0.1 / 13.0.3 (`smu13_driver_if_yellow_carp.h`).
    YellowCarp,
    /// Raphael, SMU 13.0.5 (`smu13_driver_if_v13_0_5.h`).
    V13_0_5,
    /// Strix Point, SMU 14.0.0 (`smu14_driver_if_v14_0_0.h`).
    V14_0_0,
}

impl MetricsLayout {
    /// `sizeof(SmuMetrics_t)` for this layout: a shorter table is refused.
    pub const fn bytes(self) -> usize {
        match self {
            MetricsLayout::V12 => crate::amdgpu_smu::SMU_METRICS_V12_BYTES,
            MetricsLayout::V13_0_4 => crate::amdgpu_smu::SMU_METRICS_V13_0_4_BYTES,
            MetricsLayout::YellowCarp => YELLOW_CARP_BYTES,
            MetricsLayout::V13_0_5 => V13_0_5_BYTES,
            MetricsLayout::V14_0_0 => V14_0_0_BYTES,
        }
    }
    /// The layout `*_set_ppt_funcs` selects for a discovered MP1 IP
    /// (`smu_v13_0_4_set_ppt_funcs` takes 13.0.4 and 13.0.11,
    /// `yellow_carp_set_ppt_funcs` 13.0.1 and 13.0.3,
    /// `smu_v13_0_5_set_ppt_funcs` 13.0.5, `smu_v14_0_0_set_ppt_funcs`
    /// 14.0.0). 14.0.1 (Strix Halo) and 14.0.4/14.0.5 are other parts.
    pub const fn for_mp1(ip: (u8, u8, u8)) -> Option<Self> {
        match ip {
            (12, 0, 0 | 1) => Some(MetricsLayout::V12),
            (13, 0, 4 | 11) => Some(MetricsLayout::V13_0_4),
            (13, 0, 1 | 3) => Some(MetricsLayout::YellowCarp),
            (13, 0, 5) => Some(MetricsLayout::V13_0_5),
            (14, 0, 0) => Some(MetricsLayout::V14_0_0),
            _ => None,
        }
    }
}

/// `sizeof(SmuMetrics_t)`, `smu13_driver_if_yellow_carp.h`.
pub const YELLOW_CARP_BYTES: usize = 0x74;
/// `sizeof(SmuMetrics_t)`, `smu13_driver_if_v13_0_5.h`.
pub const V13_0_5_BYTES: usize = 0x24;
/// `sizeof(SmuMetrics_t)`, `smu14_driver_if_v14_0_0.h`.
pub const V14_0_0_BYTES: usize = 0x110;

/// `SMU13_YELLOW_CARP_DRIVER_IF_VERSION` (`smu13_driver_if_yellow_carp.h`).
pub const YELLOW_CARP_DRIVER_IF_VERSION: u32 = 4;

/// `smu_v14_0_0_get_smu_metrics_data`: PMFW newer than this reports
/// `GfxActivity` as a whole percentage; older ones in centi-percent.
const V14_GFX_ACTIVITY_PERCENT_AFTER: u32 = 0x5d4600; // linux-lit: 0x5d4600=smc_fw_version

mod yellow_carp {
    pub const GFXCLK: usize = 0x00;
    pub const SOCCLK: usize = 0x02;
    pub const VCLK: usize = 0x04;
    pub const DCLK: usize = 0x06;
    pub const MEMCLK: usize = 0x08;
    pub const GFX_ACTIVITY: usize = 0x0c;
    pub const UVD_ACTIVITY: usize = 0x0e;
    pub const VOLTAGE: usize = 0x10;
    pub const GFX_TEMPERATURE: usize = 0x50;
    pub const SOC_TEMPERATURE: usize = 0x52;
    pub const THROTTLER_STATUS: usize = 0x54;
    pub const CURRENT_SOCKET_POWER: usize = 0x56;
}

mod v13_0_5 {
    pub const GFXCLK: usize = 0x00;
    pub const SOCCLK: usize = 0x02;
    pub const VCLK: usize = 0x04;
    pub const DCLK: usize = 0x06;
    pub const MEMCLK: usize = 0x08;
    pub const GFX_ACTIVITY: usize = 0x0c;
    pub const UVD_ACTIVITY: usize = 0x0e;
    pub const VOLTAGE: usize = 0x10;
    pub const GFX_TEMPERATURE: usize = 0x1c;
    pub const SOC_TEMPERATURE: usize = 0x1e;
    pub const THROTTLER_STATUS: usize = 0x20;
    pub const CURRENT_SOCKET_POWER: usize = 0x22;
}

mod v14_0_0 {
    pub const GFX_TEMPERATURE: usize = 0x60;
    pub const SOC_TEMPERATURE: usize = 0x62;
    pub const GFXCLK: usize = 0x6e;
    pub const FCLK: usize = 0x70;
    pub const GFX_ACTIVITY: usize = 0x72;
    pub const SOCCLK: usize = 0x74;
    pub const VCLK: usize = 0x76;
    pub const VCN_ACTIVITY: usize = 0x78;
    /// `uint32_t SocketPower`, mW.
    pub const SOCKET_POWER: usize = 0xc0;
    pub const MEMCLK: usize = 0xd0;
}

/// One decoded sample of a [`MetricsLayout::YellowCarp`],
/// [`MetricsLayout::V13_0_5`] or [`MetricsLayout::V14_0_0`] table: the
/// members `*_get_smu_metrics_data` serves, in Linux's units.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ApuTable {
    /// `METRICS_AVERAGE_GFXCLK`.
    pub gfxclk_mhz: u16,
    pub socclk_mhz: u16,
    pub vclk_mhz: u16,
    /// 0 on 14.0.0, as Linux reports it.
    pub dclk_mhz: u16,
    pub memclk_mhz: u16,
    /// `METRICS_AVERAGE_FCLK`, 14.0.0 only.
    pub fclk_mhz: Option<u16>,
    /// `METRICS_AVERAGE_GFXACTIVITY`, whole percent.
    pub gfx_activity_percent: u16,
    /// `METRICS_AVERAGE_VCNACTIVITY`, whole percent.
    pub vcn_activity_percent: u16,
    /// `METRICS_VOLTAGE_VDDGFX` / `VDDSOC` (`Voltage[0]` / `[1]`); Linux
    /// reports 0 on 14.0.0, which has no voltage field.
    pub vddgfx_mv: u16,
    pub vddsoc_mv: u16,
    /// `GfxTemperature` / `SocTemperature`, centi-Celsius.
    pub gfx_temperature_centi_c: u16,
    pub soc_temperature_centi_c: u16,
    /// `METRICS_THROTTLER_STATUS`; 14.0.0 reports residencies instead.
    pub throttler_status: Option<u16>,
    /// `CurrentSocketPower` (13.0.1/3/5) or `SocketPower` (14.0.0), mW.
    pub socket_power_mw: u32,
}

impl ApuTable {
    /// `METRICS_TEMPERATURE_EDGE`: `GfxTemperature / 100 *
    /// SMU_TEMPERATURE_UNITS_PER_CENTIGRADES`, in milli-Celsius.
    pub fn edge_temperature_milli_c(&self) -> i32 {
        i32::from(self.gfx_temperature_centi_c / 100) * 1000
    }
    /// `METRICS_TEMPERATURE_HOTSPOT` from `SocTemperature`.
    pub fn hotspot_temperature_milli_c(&self) -> i32 {
        i32::from(self.soc_temperature_centi_c / 100) * 1000
    }
}

fn u16_at(t: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([t[o], t[o + 1]])
}
fn u32_at(t: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([t[o], t[o + 1], t[o + 2], t[o + 3]])
}

/// `yellow_carp_get_smu_metrics_data`. `None` for a short table.
pub fn parse_yellow_carp(t: &[u8]) -> Option<ApuTable> {
    use yellow_carp as f;
    if t.len() < YELLOW_CARP_BYTES {
        return None;
    }
    Some(ApuTable {
        gfxclk_mhz: u16_at(t, f::GFXCLK),
        socclk_mhz: u16_at(t, f::SOCCLK),
        vclk_mhz: u16_at(t, f::VCLK),
        dclk_mhz: u16_at(t, f::DCLK),
        memclk_mhz: u16_at(t, f::MEMCLK),
        fclk_mhz: None,
        gfx_activity_percent: u16_at(t, f::GFX_ACTIVITY) / 100,
        vcn_activity_percent: u16_at(t, f::UVD_ACTIVITY) / 100,
        vddgfx_mv: u16_at(t, f::VOLTAGE),
        vddsoc_mv: u16_at(t, f::VOLTAGE + 2),
        gfx_temperature_centi_c: u16_at(t, f::GFX_TEMPERATURE),
        soc_temperature_centi_c: u16_at(t, f::SOC_TEMPERATURE),
        throttler_status: Some(u16_at(t, f::THROTTLER_STATUS)),
        socket_power_mw: u32::from(u16_at(t, f::CURRENT_SOCKET_POWER)),
    })
}

/// `smu_v13_0_5_get_smu_metrics_data`. `None` for a short table.
pub fn parse_v13_0_5(t: &[u8]) -> Option<ApuTable> {
    use v13_0_5 as f;
    if t.len() < V13_0_5_BYTES {
        return None;
    }
    Some(ApuTable {
        gfxclk_mhz: u16_at(t, f::GFXCLK),
        socclk_mhz: u16_at(t, f::SOCCLK),
        vclk_mhz: u16_at(t, f::VCLK),
        dclk_mhz: u16_at(t, f::DCLK),
        memclk_mhz: u16_at(t, f::MEMCLK),
        fclk_mhz: None,
        gfx_activity_percent: u16_at(t, f::GFX_ACTIVITY) / 100,
        vcn_activity_percent: u16_at(t, f::UVD_ACTIVITY) / 100,
        vddgfx_mv: u16_at(t, f::VOLTAGE),
        vddsoc_mv: u16_at(t, f::VOLTAGE + 2),
        gfx_temperature_centi_c: u16_at(t, f::GFX_TEMPERATURE),
        soc_temperature_centi_c: u16_at(t, f::SOC_TEMPERATURE),
        throttler_status: Some(u16_at(t, f::THROTTLER_STATUS)),
        socket_power_mw: u32::from(u16_at(t, f::CURRENT_SOCKET_POWER)),
    })
}

/// `smu_v14_0_0_get_smu_metrics_data` with the PMFW version it reads
/// (`smc_fw_version`): `GfxActivity` is centi-percent up to 0x5d4600 and a
/// whole percentage after. `None` for a short table.
pub fn parse_v14_0_0(t: &[u8], pmfw_version: u32) -> Option<ApuTable> {
    use v14_0_0 as f;
    if t.len() < V14_0_0_BYTES {
        return None;
    }
    let gfx = u16_at(t, f::GFX_ACTIVITY);
    Some(ApuTable {
        gfxclk_mhz: u16_at(t, f::GFXCLK),
        socclk_mhz: u16_at(t, f::SOCCLK),
        vclk_mhz: u16_at(t, f::VCLK),
        dclk_mhz: 0,
        memclk_mhz: u16_at(t, f::MEMCLK),
        fclk_mhz: Some(u16_at(t, f::FCLK)),
        gfx_activity_percent: if pmfw_version > V14_GFX_ACTIVITY_PERCENT_AFTER {
            gfx
        } else {
            gfx / 100
        },
        vcn_activity_percent: u16_at(t, f::VCN_ACTIVITY) / 100,
        vddgfx_mv: 0,
        vddsoc_mv: 0,
        gfx_temperature_centi_c: u16_at(t, f::GFX_TEMPERATURE),
        soc_temperature_centi_c: u16_at(t, f::SOC_TEMPERATURE),
        throttler_status: None,
        socket_power_mw: u32_at(t, f::SOCKET_POWER),
    })
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_smu_apu_telemetry_layouts_tests.rs"]
mod tests;
