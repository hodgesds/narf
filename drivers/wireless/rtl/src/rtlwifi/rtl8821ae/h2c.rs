// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtlwifi/. See LICENSES.md.

//! RTL8821AE host-to-firmware commands, LPS RPWM and the PCI interrupt
//! profile.
//!
//! Exact `rtl8821ae/fw.c`: `_rtl8821ae_fill_h2c_command` (byte-wise box
//! writes; 4–7-byte commands write the zero-padded four-byte extension box
//! first), `_rtl8821ae_check_fw_read_last_h2c`,
//! `rtl8821ae_set_fw_media_status_rpt_cmd`, `rtl8821ae_set_fw_pwrmode_cmd`,
//! `rtl8821ae_set_fw_rsvdpagepkt`'s location command; `rtl8821ae/hw.c`:
//! `rtl8821ae_update_hal_rate_mask` (2.4 GHz B/G/N 1T1R station, 20 MHz
//! channel), `HW_VAR_SET_RPWM`, `_rtl8821ae_fwlps_{enter,leave}`
//! (`low_power_enable` false), `rtl8821ae_{enable,disable}_interrupt` with
//! `int_clear`, `rtl8821ae_clear_interrupt` and
//! `rtl8821ae_interrupt_recognized`; `rtl8821ae/sw.c` masks.
//!
//! The native non-coexistence wrappers retain their original payloads.
//! [`pwrmode_bt`] and [`fwlps_enter_bt`] / [`fwlps_leave_bt`] carry the
//! separate RTL8821AE BT-controlled form; callers must hold the current
//! jointly measured station/coexistence program before using it.
//!
//! Differences from Linux: a full HMETFR wait or a `REG_CR == 0xEA`
//! (powered-off MAC) box is reported as an error instead of silently
//! dropping the command, and the mailbox is then poisoned.

use crate::rtlwifi::firmware_transport::{Error as AccessError, Io};
use crate::rtlwifi::prepare::Error;

pub const REG_CR: u16 = 0x0100;
pub const REG_SYS_CFG1: u16 = 0x00fc;
pub const REG_TXDMA_STATUS: u16 = 0x0210;
pub const REG_TXPKT_EMPTY: u16 = 0x041a;
pub const REG_HMETFR: u16 = 0x01cc;
pub const REG_HMEBOX_0: u16 = 0x01d0;
pub const REG_HMEBOX_EXT_0: u16 = 0x01f0;
pub const REG_PCIE_HRPWM: u16 = 0x0361;
pub const REG_BCN_CTRL: u16 = 0x0550;

/// `enum rtl8821a_h2c_cmd` ids used by the station owner.
pub const H2C_RSVDPAGE: u8 = 0x00;
pub const H2C_MSRRPT: u8 = 0x01;
/// `H2C_8821AE_KEEP_ALIVE_CTRL` (`HW_VAR_KEEP_ALIVE`: `[0xff, period]`).
pub const H2C_KEEP_ALIVE_CTRL: u8 = 0x03;
pub const H2C_SETPWRMODE: u8 = 0x20;
pub const H2C_RA_MASK: u8 = 0x40;

/// `FW_PS_ACK` / `FW_PS_TOGGLE`; `FW_PS_STATE_{ALL_ON,RF_OFF}_8821AE` are
/// both `FW_PS_CLOCK_ON` (0).
pub const FW_PS_TOGGLE: u8 = 1 << 7;
pub const FW_PS_STATE_ALL_ON: u8 = 0;
pub const FW_PS_STATE_RF_OFF: u8 = 0;
/// `FW_PWR_STATE_ACTIVE` = `FW_PS_RF_ON | FW_PS_REGISTER_ACTIVE`.
pub const FW_PWR_STATE_ACTIVE: u8 = (1 << 2) | (1 << 3);
pub const FW_PWR_STATE_RF_OFF: u8 = 0;

/// HMETFR wait: one check plus 99 × 10 us retries (`wait_h2c_limmit`).
const HMETFR_CHECKS: u32 = 100;

/// `rtlhal->last_hmeboxnum` plus a poison bit set by a failed command.
#[derive(Debug, Default)]
pub struct Mailbox {
    next: u8,
    pub failed: bool,
}

impl Mailbox {
    pub fn next_box(&self) -> u8 {
        self.next
    }

    /// `rtl8821ae_fill_h2c_cmd` → `_rtl8821ae_fill_h2c_command`.
    pub async fn fill(&mut self, io: &impl Io, id: u8, payload: &[u8]) -> Result<(), Error> {
        if self.failed || payload.is_empty() || payload.len() > 7 {
            return Err(Error::State);
        }
        self.failed = true;
        let boxnum = self.next;
        if io.read8(REG_CR)? == 0xea {
            if io.read8(REG_TXDMA_STATUS)? == 0xea || io.read8(REG_TXPKT_EMPTY)? == 0xea {
                io.write8(REG_SYS_CFG1 + 3, 0xff)?;
            }
            return Err(Error::RadioOff);
        }
        let mut read = false;
        for check in 0..HMETFR_CHECKS {
            if check != 0 {
                io.delay_us(10).await;
            }
            let hmetfr = io.read8(REG_HMETFR)?;
            if hmetfr == 0xff {
                return Err(Error::Access(AccessError::Gone));
            }
            if (hmetfr >> boxnum) & 1 == 0 {
                read = true;
                break;
            }
        }
        if !read {
            return Err(Error::CommandTimeout);
        }
        let mut content = [0u8; 4];
        content[0] = id;
        let base = REG_HMEBOX_0 + u16::from(boxnum) * 4;
        if payload.len() > 3 {
            let mut ext = [0u8; 4];
            ext[..payload.len() - 3].copy_from_slice(&payload[3..]);
            let ext_base = REG_HMEBOX_EXT_0 + u16::from(boxnum) * 4;
            for (i, b) in ext.iter().enumerate() {
                io.write8(ext_base + i as u16, *b)?;
            }
            content[1..4].copy_from_slice(&payload[..3]);
        } else {
            content[1..1 + payload.len()].copy_from_slice(payload);
        }
        for (i, b) in content.iter().enumerate() {
            io.write8(base + i as u16, *b)?;
        }
        self.next = (boxnum + 1) & 3;
        self.failed = false;
        Ok(())
    }
}

/// `rtl8821ae_set_fw_media_status_rpt_cmd` payload (INFRA station, MACID 0).
pub fn media_status(connected: bool) -> [u8; 3] {
    [u8::from(connected), 0, 0]
}

/// `fwctrl_psmode` values used by this owner (`wifi.h` `FW_PS_*_MODE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsMode {
    /// `FW_PS_ACTIVE_MODE` (0).
    Active,
    /// `FW_PS_MIN_MODE` (1), selected when coexistence forces LPS on.
    Min,
    /// `FW_PS_MAX_MODE` (2): `sw.c` sets `reg_fwctrl_lps = 2`.
    Max,
}

/// `rtl8821ae_set_fw_pwrmode_cmd` payload for a non-P2P station without BT
/// LPS control.
pub fn pwrmode(mode: PsMode) -> [u8; 7] {
    pwrmode_bt(mode, None)
}

/// The actual `btc_is_bt_ctrl_lps` / `btc_get_{lps,rpwm}_val` facts read by
/// `rtl8821ae_set_fw_pwrmode_cmd`. A value is not permission to issue H2C.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtLps {
    pub lps_on: bool,
    pub lps_val: u8,
    pub rpwm_val: u8,
}

/// `rtl8821ae_set_fw_pwrmode_cmd`, INFRA non-P2P, including BT control.
/// Unlike 8723BE, the unforced SMART_PS is always 1 on this chip.
pub fn pwrmode_bt(mut mode: PsMode, bt: Option<BtLps>) -> [u8; 7] {
    if let Some(bt) = bt {
        mode = if bt.lps_on {
            PsMode::Min
        } else {
            PsMode::Active
        };
    }
    let (mode_byte, rlbm, awake, mut state) = match mode {
        // FW_PS_ACTIVE_MODE falls to the switch default (rlbm 2, interval 4).
        PsMode::Active => (0, 2, 4, FW_PWR_STATE_ACTIVE),
        PsMode::Min => (1, 0, 2, FW_PWR_STATE_RF_OFF),
        PsMode::Max => (1, 1, 2, FW_PWR_STATE_RF_OFF),
    };
    let byte5 = if mode != PsMode::Active {
        if let Some(bt) = bt {
            state = bt.rpwm_val;
            bt.lps_val
        } else {
            0x40
        }
    } else {
        0x40
    };
    let smart_ps = if bt.is_some() { 0 } else { 1 << 4 };
    [mode_byte, rlbm | smart_ps, awake, 0, state, byte5, 0]
}

/// `rtl8821ae_set_fw_rsvdpagepkt` location command (`H2C_8821AE_RSVDPAGE`,
/// 5 bytes): PS-Poll, Null, QoS-Null and BT-QoS-Null page indices.
pub fn rsvdpage_location(pspoll: u8, null: u8, qos_null: u8, bt_qos_null: u8) -> [u8; 5] {
    [0, pspoll, null, qos_null, bt_qos_null]
}

/// `HW_VAR_SET_RPWM`: the requested state goes out with BIT(7) chosen
/// against the current HRPWM toggle exactly as Linux writes it.
pub async fn set_rpwm(io: &impl Io, value: u8) -> Result<(), Error> {
    let current = io.read8(REG_PCIE_HRPWM)?;
    io.delay_us(1).await;
    let out = if current & FW_PS_TOGGLE != 0 {
        value
    } else {
        value | FW_PS_TOGGLE
    };
    io.write8(REG_PCIE_HRPWM, out)?;
    Ok(())
}

/// `_rtl8821ae_fwlps_leave` (`low_power_enable` false): RPWM all-on, then
/// `SETPWRMODE(ACTIVE)`.
pub async fn fwlps_leave(io: &impl Io, mailbox: &mut Mailbox) -> Result<(), Error> {
    fwlps_leave_bt(io, mailbox, None).await.map(|_| ())
}

/// `_rtl8821ae_fwlps_enter` (`low_power_enable` false): `SETPWRMODE(MAX)`,
/// then RPWM RF-off.
pub async fn fwlps_enter(io: &impl Io, mailbox: &mut Mailbox) -> Result<(), Error> {
    fwlps_enter_bt(io, mailbox, None).await.map(|_| ())
}

/// `_rtl8821ae_fwlps_leave`, low_power_enable false, with the same mailbox
/// rotation used by every other sender. Return the actual command to record.
pub async fn fwlps_leave_bt(
    io: &impl Io,
    mailbox: &mut Mailbox,
    bt: Option<BtLps>,
) -> Result<[u8; 7], Error> {
    set_rpwm(io, FW_PS_STATE_ALL_ON).await?;
    let cmd = pwrmode_bt(PsMode::Active, bt);
    mailbox.fill(io, H2C_SETPWRMODE, &cmd).await?;
    Ok(cmd)
}

/// `_rtl8821ae_fwlps_enter`, low_power_enable false, with BT control.
pub async fn fwlps_enter_bt(
    io: &impl Io,
    mailbox: &mut Mailbox,
    bt: Option<BtLps>,
) -> Result<[u8; 7], Error> {
    let cmd = pwrmode_bt(PsMode::Max, bt);
    mailbox.fill(io, H2C_SETPWRMODE, &cmd).await?;
    set_rpwm(io, FW_PS_STATE_RF_OFF).await?;
    Ok(cmd)
}

/// `sta_entry->wireless_mode` for the station (`core.c::rtl_op_sta_add` /
/// `rtl_op_bss_info_changed`): B/G/N_24G on 2.4 GHz, A/N_5G/AC_5G on 5 GHz.
/// VHT is only advertised on the 5 GHz band (`_rtl_init_hw_vht_capab` is
/// only applied to the 5 GHz sband), so `AC_24G` never arises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WirelessMode {
    B,
    G,
    N24,
    A,
    N5,
    Ac5,
}

/// Peer facts `rtl8821ae_update_hal_rate_mask` reads from `ieee80211_sta`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// `supp_rates[NL80211_BAND_2GHZ]`: bits 0–3 CCK 1/2/5.5/11, 4–11 OFDM;
    /// on 5 GHz `supp_rates[NL80211_BAND_5GHZ] << 4` (bits 0–3 clear).
    pub legacy: u16,
    /// `ht_cap.ht_supported` with `mcs.rx_mask[0]`, `[1]`.
    pub ht: Option<[u8; 2]>,
    pub sgi20: bool,
    pub sgi40: bool,
    /// `vht_cap.vht_supported` with mac80211's intersected
    /// `vht_mcs.rx_mcs_map` (`ieee80211_vht_cap_ie_to_sta_vht_cap`: the
    /// peer's RX map within our TX map).
    pub vht: Option<u16>,
    /// `vht_cap.cap & IEEE80211_VHT_CAP_SHORT_GI_80` (intersected).
    pub sgi80: bool,
    /// `rtlhal->current_bandtype == BAND_ON_5G`.
    pub five_ghz: bool,
}

impl Peer {
    pub fn mode(&self) -> WirelessMode {
        if self.five_ghz {
            if self.vht.is_some() {
                WirelessMode::Ac5
            } else if self.ht.is_some() {
                WirelessMode::N5
            } else {
                WirelessMode::A
            }
        } else if self.ht.is_some() {
            WirelessMode::N24
        } else if self.legacy <= 0xf {
            WirelessMode::B
        } else {
            WirelessMode::G
        }
    }
}

/// `rtl8821ae_update_hal_rate_mask` H2C payload for the INFRA station (MACID
/// 0, `rf_type` 1T1R, 2.4 or 5 GHz without VHT). `bw40` is `mac->bw_40` (and the station's
/// `current_chan_bw`);
/// `rssi_level` is the DM level (0 at association). Returns the 7-byte
/// `H2C_8821AE_RA_MASK` body; the caller then sets `REG_BCN_CTRL` BIT(3).
pub fn rate_mask(peer: &Peer, bw40: bool, rssi_level: u8, update_bw: bool) -> [u8; 7] {
    rate_mask_at(peer, u8::from(bw40), rssi_level, update_bw)
}

/// `_rtl8821ae_rate_to_bitmap_2ssvht`: per NSS (1, 2) of a VHT MCS map,
/// MCS0-9 / 0-8 / 0-7 as 10-bit groups; "not supported" adds nothing.
pub fn vht_bitmap(map: u16) -> u32 {
    let mut bitmap = 0;
    for (i, j) in [(0, 0), (2, 10)] {
        bitmap |= match (map >> i) & 3 {
            2 => 0x3ff << j,
            1 => 0x1ff << j,
            0 => 0xff << j,
            _ => 0,
        };
    }
    bitmap
}

/// [`rate_mask`] at `rtlphy->current_chan_bw` (0 = 20, 1 = 20/40, 2 = 80
/// MHz), which is also `rate_mask[2]`'s low bits. A station's `mac->bw_40`
/// (`curtxbw_40mhz`) is set at 40 and at 80 MHz (`rtl_op_config`).
pub fn rate_mask_at(peer: &Peer, chan_bw: u8, rssi_level: u8, update_bw: bool) -> [u8; 7] {
    let bw40 = chan_bw != 0;
    let mode = peer.mode();
    let mut bitmap = u32::from(peer.legacy);
    if mode == WirelessMode::Ac5 {
        bitmap |= vht_bitmap(peer.vht.unwrap_or(0xffff)) << 12;
    } else if let Some(rx) = peer.ht {
        bitmap |= (u32::from(rx[1]) << 20) | (u32::from(rx[0]) << 12);
    }
    // rtl_mrate_idx_to_arfr_id(ratr_index) for a 1T1R PHY.
    let arfr_id: u8 = match mode {
        WirelessMode::B => {
            bitmap &= if bitmap & 0xc != 0 { 0xd } else { 0xf };
            8 // RATR_INX_WIRELESS_B → RATEID_IDX_B
        }
        WirelessMode::G => {
            bitmap &= match rssi_level {
                1 => 0x0000_0f00,
                2 => 0x0000_0ff0,
                _ => 0x0000_0ff5,
            };
            6 // RATR_INX_WIRELESS_GB → RATEID_IDX_BG
        }
        WirelessMode::A => {
            bitmap &= 0x0000_0ff0;
            7 // RATR_INX_WIRELESS_G → RATEID_IDX_G
        }
        WirelessMode::N24 | WirelessMode::N5 => {
            // mimo_ps is IEEE80211_SMPS_OFF; rf_type 1T1R. The N_5G rows
            // are the N_24G ones (their CCK bits find nothing on 5 GHz).
            bitmap &= match (rssi_level, bw40) {
                (1, _) => 0x000f_0000,
                (2, _) => 0x000f_f000,
                (_, true) => 0x000f_f015,
                (_, false) => 0x000f_f005,
            };
            if mode == WirelessMode::N24 {
                1 // RATR_INX_WIRELESS_NGB → RATEID_IDX_BGN_40M_1SS
            } else {
                5 // RATR_INX_WIRELESS_NG → RATEID_IDX_GN_N1SS
            }
        }
        WirelessMode::Ac5 => {
            // rf_type 1T1R rows, then `_rtl8821ae_set_ra_vht_ratr_bitmap`:
            // at 20 MHz VHT 1SS MCS9 (BIT21) is dropped.
            bitmap &= match rssi_level {
                1 => 0x003f_8000,
                2 => 0x003f_f000,
                _ => 0x003f_f010,
            };
            if chan_bw == 0 {
                bitmap &= !(1 << 21);
            }
            10 // RATR_INX_WIRELESS_AC_5N → RATEID_IDX_VHT_1SS
        }
    };
    // `_rtl8821ae_get_ra_shortgi`: any of the intersected SGI20/40/80.
    let sgi = (peer.ht.is_some() || peer.vht.is_some()) && (peer.sgi20 || peer.sgi40 || peer.sgi80);
    // current_chan_bw | !update_bw << 3 | `_rtl8821ae_get_vht_eni` (AC_5G:
    // 1 << 4) | ldpc 0 (`_rtl8821ae_get_ra_ldpc` never opens LDPC).
    let eni = if mode == WirelessMode::Ac5 { 1 << 4 } else { 0 };
    let byte2 = chan_bw | u8::from(!update_bw) << 3 | eni;
    let b = bitmap.to_le_bytes();
    [
        0,
        arfr_id | if sgi { 0x80 } else { 0 },
        byte2,
        b[0],
        b[1],
        b[2],
        b[3],
    ]
}

/// Full-order TXAGC rates (`DESC_RATE*` bit positions, see
/// [`super::txpower`]) a `H2C_8821AE_RA_MASK` payload lets the firmware RA
/// choose. The ratr bitmap's bits 0..=11 are the legacy rates; bits 12.. are
/// HT MCS (`RATEID_IDX_BGN_*`/`GN_*`, `ht_cap.mcs.rx_mask << 12`) or VHT
/// 1SS MCS0-9 (`RATEID_IDX_VHT_1SS`/`MIX1`, `_rtl8821ae_rate_to_bitmap_2ssvht
/// << 12`) by `arfr_id` (`rtl_mrate_idx_to_arfr_id`). `None` for an id this
/// 1T1R station never installs or a bitmap with 2SS bits.
pub fn mask_rates(payload: &[u8; 7]) -> Option<u64> {
    let bitmap = u32::from_le_bytes([payload[3], payload[4], payload[5], payload[6]]);
    let legacy = u64::from(bitmap & 0xfff);
    let high = bitmap >> 12;
    let upper = match payload[1] & 0x7f {
        6..=8 if high == 0 => 0,
        1 | 3 | 5 if high & !0xff == 0 => u64::from(high) << 12,
        10 | 11 if high & !0x3ff == 0 => u64::from(high) << 28,
        _ => return None,
    };
    Some(legacy | upper)
}

/// `_rtl8821ae_set_bcn_ctrl_reg` against the cached `reg_bcn_ctrl_val`.
pub fn set_bcn_ctrl(io: &impl Io, cached: &mut u8, set: u8, clear: u8) -> Result<(), Error> {
    *cached |= set;
    *cached &= !clear;
    io.write8(REG_BCN_CTRL, *cached)?;
    Ok(())
}

// ── PCI interrupt profile (`sw.c` masks, `hw.c` enable/disable/recognize) ──

pub const REG_HSIMR: u16 = 0x0058;
pub const REG_HSISR: u16 = 0x005c;
pub const REG_HIMR: u16 = 0x00b0;
pub const REG_HISR: u16 = 0x00b4;
pub const REG_HIMRE: u16 = 0x00b8;
pub const REG_HISRE: u16 = 0x00bc;

/// `rtlpci->irq_mask[0]`, `[1]` and `sys_irq_mask` (`sw.c`, kept in `mac`).
pub const IRQ_MASK0: u32 = super::mac::IRQ_MASK[0];
pub const IRQ_MASK1: u32 = super::mac::IRQ_MASK[1];
pub const SYS_IRQ_MASK: u32 = super::mac::SYS_IRQ_MASK;

/// `rtl8821ae_clear_interrupt`: write back HISR, HISRE, HSISR.
pub fn clear_interrupt(io: &impl Io) -> Result<(), Error> {
    for reg in [REG_HISR, REG_HISRE, REG_HSISR] {
        let pending = io.read32(reg)?;
        if pending == u32::MAX {
            return Err(Error::Access(AccessError::Gone));
        }
        io.write32(reg, pending)?;
    }
    Ok(())
}

/// `rtl8821ae_enable_interrupt` with `int_clear` (module default true).
/// Linux leaves `REG_C2HEVT_CLEAR` alone on this chip.
pub fn enable_interrupt(io: &impl Io) -> Result<(), Error> {
    clear_interrupt(io)?;
    io.write32(REG_HIMR, IRQ_MASK0)?;
    io.write32(REG_HIMRE, IRQ_MASK1)?;
    io.write32(REG_HSIMR, SYS_IRQ_MASK)?;
    Ok(())
}

/// `rtl8821ae_disable_interrupt` (`IMR_DISABLED`).
pub fn disable_interrupt(io: &impl Io) -> Result<(), Error> {
    io.write32(REG_HIMR, 0)?;
    io.write32(REG_HIMRE, 0)?;
    Ok(())
}

/// One `pci.c::_rtl_pci_interrupt` recognition pass for this chip: disable,
/// `rtl8821ae_interrupt_recognized` (W1C under the masks), then enable —
/// which, with `int_clear`, also clears anything that arrived meanwhile, as
/// in Linux. `_rtl_pci_hs_interrupt` is 88EE/8723BE-only and is not run.
/// Ring service follows in the caller where Linux runs the RX/TX handlers
/// (between recognition and enable; the clear on enable only drops status
/// bits, never descriptor ownership). Returns `(inta, intb)`.
pub fn service_interrupt(io: &impl Io) -> Result<(u32, u32), Error> {
    disable_interrupt(io)?;
    let raw = io.read32(REG_HISR)?;
    if raw == u32::MAX {
        return Err(Error::Access(AccessError::Gone));
    }
    let inta = raw & IRQ_MASK0;
    io.write32(REG_HISR, inta)?;
    let intb = io.read32(REG_HISRE)? & IRQ_MASK1;
    io.write32(REG_HISRE, intb)?;
    enable_interrupt(io)?;
    Ok((inta, intb))
}
