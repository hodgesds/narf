// SPDX-License-Identifier: ISC
// Linux driver family: drivers/net/wireless/ath/ath9k/. See LICENSES.md.

/*
 * Copyright (c) 2010-2011 Atheros Communications Inc.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
//! AR9300 initial and periodic calibration of one full-reset 20 MHz
//! channel: `ar9003_phy.c::ar9003_hw_init_bb`, the init calibration
//! (`ar9003_calib.c::ar9003_hw_init_cal_pcoem` on PCOEM parts,
//! `ar9003_hw_init_cal_soc` on AR9300/AR9580 — routed by
//! `AR_SREV_9003_PCOEM`, `reg.h:913-914`, i.e. 9462/9485/9565 only,
//! `ar9003_calib.c:1686-1690`), the `ath9k_hw_reset` tail's
//! `ath9k_hw_loadnf` + `ath9k_hw_start_nfcal(ah, true)`, and the periodic
//! `ar9003_hw_calibrate` driven by `link.c::ath_ani_calibrate` (ANI is not
//! part of this owner), with the per-chip `ar9003_hw_set_nf_limits` limits
//! (AR9300, AR9462/AR9565) and the `ar9300_cca_regs` control-chain NF
//! registers. On MCI parts
//! the MCI calibration handshake (`mci::init_cal_req` / `init_cal_done`,
//! `mci::start_reset` / `end_reset`) wraps this calibration when the
//! link is enabled; the handshake lives in `mci`, not here.
//!
//! The per-chip branches of `ar9003_hw_init_cal_settings`:
//! `TX_IQ_CAL` is `AR_SREV_9300_20_OR_LATER` (every modeled chip) and
//! `TX_IQ_ON_AGC_CAL` is `AR_SREV_9485_OR_LATER` non-9340 (AR9485,
//! AR9462, AR9565). On `TX_IQ_ON_AGC_CAL` chips `run` sets
//! `AR_PHY_TX_IQCAL_CONTROL_0` `ENABLE_TXIQ_CAL` and, after the AGC
//! calibration, runs `ar9003_hw_tx_iq_cal_post_proc` (chan-info reads,
//! `ar9003_hw_calc_iq_corr`, `ar9003_hw_tx_iq_cal_outlier_detection`
//! with its not-9485 `CORR_COEFF_B1/B2` table); the saved coefficients
//! are the `TXIQCAL_DONE` state `Calibration::fast_channel_change`
//! `ar9003_hw_tx_iq_cal_reload`s (not-9485 table likewise). On AR9300
//! and AR9580 (`init_cal_soc`) the TX IQ calibration instead runs as
//! its own step before the AGC calibration — `ar9003_hw_tx_iq_cal_run`
//! plus the ACTIVE toggle — with the post-processing after the AGC
//! poll, because `TX_IQ_ON_AGC_CAL` is clear there. The periodic RX IQ
//! calibration aborts on a saturated (±63) coefficient on AR9565
//! (`ar9003_calib.c:274`); the calibration is still marked done, only
//! the writes and the `IQCORR_ENABLE` are skipped.
//!
//! `ar9003_hw_override_ini` (`ar9003_phy.c:709`) gates `TX_IQ_CAL` once
//! more on AR9462/AR9565: after the INI tables ran it reads
//! `AR_PHY_TX_IQCAL_CONTROL_0` `ENABLE_TXIQ_CAL` and clears the flag
//! when the bit is clear, so `init_cal_pcoem` skips both the `DELPT`
//! program and the `TX_IQ_ON_AGC_CAL` block (`skip_tx_iqcal`). `run`
//! reads the bit live — nothing writes the register between
//! `phy::prepare` (whose `override_ini` section is the Linux read point)
//! and this calibration — and carries the decision in the `Report`,
//! which a fast channel change reuses instead of re-reading:
//! `init_cal_pcoem` itself sets/clears the bit, so a re-read would
//! disagree with the `enabled_cals` Linux keeps. No INI row writes the
//! register (checked across the 9462 2p0/2p1, 9565 1p0/1p1 and 2p2
//! headers @ `cbbddb6`), so the fixture states the bit per case and no
//! reset value is assumed.
//!
//! TX IQ calibration as Linux runs it on AR9300/AR9580:
//! `ar9003_hw_init_cal_settings` enables `TX_IQ_CAL`, so the SoC path
//! programs the `AR_PHY_TX_IQCAL_CONTROL_1` `DELPT` field, runs the
//! separate `ar9003_hw_tx_iq_cal_run` (the ACTIVE toggle follows it),
//! and runs `ar9003_hw_tx_iq_cal_post_proc` after the AGC calibration
//! — never the `TX_IQ_ON_AGC_CAL` enable-and-post-proc shape, and never
//! a reload: a SoC fast channel change re-runs the TX IQ calibration
//! fresh.
//!
//! The carrier-leak table copy into `caldata->tx_clcal` is kept in the
//! `Report` (`TxClCal`) on PCOEM parts only: `run` saves it through
//! `ar9003_hw_cl_cal_post_proc` when the AGC calibration reports
//! `CLC_SUCCESS`, and `Calibration::fast_channel_change` re-applies it.
//! `init_cal_soc` never calls `cl_cal_post_proc` (its only caller is
//! `init_cal_pcoem`, `ar9003_calib.c:1525`), so on AR9300/AR9580 the
//! report carries no table and a fast channel change re-applies none.
//! `ath9k_hw_reset` clears `TXCLCAL_DONE` before every full-reset
//! `init_cal` (`hw.c`), and zeroes the whole `caldata` when the channel
//! changes — so a full reset never consumes the saved table, and only a
//! fast channel change (which returns from `ath9k_hw_reset` before that
//! clear, `hw.c`) reloads it. The fast channel change is the
//! `init_cal`-with-`AH_FASTCC` half only
//! (`Calibration::fast_channel_change`, which wires
//! `tx_iq_cal_reload`); the owner's retunes are still full generation
//! resets, so it has no owner caller yet.
//!
//! The SoC init path (`ar9003_hw_init_cal_soc`,
//! `ar9003_calib.c:1576-1679`) is the live path for AR9300/AR9580: the
//! separate TX IQ run (`ar9003_hw_tx_iq_cal_run` + ACTIVE toggle) when
//! `TX_IQ_ON_AGC_CAL` is clear, the manual peak calibration per RX
//! chain BEFORE the AGC poll, no CL `RX_DELAY` save/restore dance, and
//! no `cl_cal_post_proc`. The peak calibration's band LNA gain-override
//! clear is PCOEM-only (`ar9003_calib.c:1213`); a SoC part keeps the
//! INI-programmed override. `ar9003_hw_dynamic_osdac_selection`
//! (AR9550 2 GHz only, from that path) still has no live caller: no
//! AR9550 is modeled.
//!
//! The AR9550 three-pass `ar955x_tx_iq_cal_median` coefficient
//! selection is ported (`tx_iq_cal_median_3pass`, fixture-pinned);
//! its live caller still needs AR9550 modeling in `Revision::Chip`
//! and the SoC three-pass `ar9003_hw_tx_iq_cal_post_proc`.
#![cfg_attr(not(any(test, feature = "kernel-test")), allow(dead_code))]

use super::{eeprom::Identity, field, phy::Prepared, rmw, Chip, Revision};
use crate::ath9k::{
    calibration::{ar9287::Limits, Io},
    identity::{BringUpError, RegisterIo},
};

/// `AR_PHY_CCA_{NOM,MIN_GOOD,MAX_GOOD}_VAL_9300_2GHZ`.
pub(in crate::ath9k) const LIMITS_2GHZ: Limits = Limits {
    nominal: -110,
    min: -125,
    max: -60,
};
/// `AR_PHY_CCA_{NOM,MIN_GOOD,MAX_GOOD}_VAL_9300_5GHZ`.
pub(in crate::ath9k) const LIMITS_5GHZ: Limits = Limits {
    nominal: -115,
    min: -125,
    max: -60,
};

const AR_CR: u64 = 0x0008;
const AR_CR_RXE: u32 = 0xc;
const AR_IER: u64 = 0x0024;
const AR_Q_TXE: u64 = 0x0840;
const AR_DIAG_SW: u64 = 0x8048;
const AR_DIAG_RX_PARK: u32 = 0x0200_0020;
const AR_SELFGEN_MASK: u64 = 0x832c;
const AR_PHY_TIMING4: u64 = 0x980c;
const AR_PHY_TIMING4_IQCAL_LOG_COUNT_MAX: u32 = 0xf000;
const AR_PHY_TIMING4_DO_CAL: u32 = 0x10000;
const AR_PHY_ACTIVE: u64 = 0xa20c;
/// `ar9003_phy.h::AR_PHY_ACTIVE_EN`.
const AR_PHY_ACTIVE_EN: u32 = 0x1;
const AR_PHY_RX_DELAY: u64 = 0xa254;
const AR_PHY_RX_DELAY_DELAY: u32 = 0x3fff;
const AR_PHY_RX_CHAINMASK: u64 = 0xa2a0;
const AR_PHY_CAL_CHAINMASK: u64 = 0xa2c0;
const AR_PHY_AGC_CONTROL: u64 = 0xa2c4;
const AGC_CAL: u32 = 0x1;
const AGC_NF: u32 = 0x2;
const AGC_ENABLE_NF: u32 = 0x8000;
const AGC_NO_UPDATE_NF: u32 = 0x20000;
const AGC_CLC_SUCCESS: u32 = 0x80000;
/// `reg.h::AR_PHY_AGC_CONTROL_OFFSET_CAL` / `_FLTR_CAL` / `_PKDET_CAL`.
const AGC_OFFSET_CAL: u32 = 0x800;
const AGC_FLTR_CAL: u32 = 0x10000;
const AGC_PKDET_CAL: u32 = 0x100000;
const AR_PHY_CALMODE: u64 = 0xa2c8;
const AR_PHY_CALMODE_IQ: u32 = 0;
const AR_PHY_CL_CAL_CTL: u64 = 0xa2d8;
const AR_PHY_CL_CAL_ENABLE: u32 = 0x2;
const AR_PHY_ANALOG_SWAP: u64 = 0xa34c;
const AR_PHY_SWAP_ALT_CHAIN: u32 = 0x40;
const AR_PHY_TX_IQCAL_CONTROL_1: u64 = 0xa648;
/// `ar9003_phy.h::AR_PHY_TX_IQCAL_CONTROL_1(ah)` on AR9485
/// (`AR_SM_BASE + 0x3c8`).
const AR_PHY_TX_IQCAL_CONTROL_1_9485: u64 = 0xa5c8;
const DELPT_MASK: u32 = 0x01fc_0000;
const DELPT_SHIFT: u32 = 18;
/// `ar9003_calib.c` `DELPT`.
const DELPT: u32 = 32;
/// `ar9003_phy.h::AR_PHY_TX_IQCAL_CONTROL_0(ah)` (`AR_SM_BASE + 0x444`,
/// `0x3c4` on AR9485) and its `ENABLE_TXIQ_CAL` bit.
const AR_PHY_TX_IQCAL_CONTROL_0: u64 = 0xa644;
const AR_PHY_TX_IQCAL_CONTROL_0_9485: u64 = 0xa5c4;
const TXIQCAL_CONTROL_0_ENABLE_TXIQ_CAL: u32 = 0x8000_0000;
/// `ar9003_phy.h::AR_PHY_TX_FORCED_GAIN(ah)` (`AR_SM_BASE + 0x258`) and
/// its `AR_PHY_TXGAIN_FORCE` field.
const AR_PHY_TX_FORCED_GAIN: u64 = 0xa458;
const TXGAIN_FORCE: u32 = 0x1;
/// `ar9003_phy.h::AR_PHY_TX_IQCAL_START(ah)` (`AR_SM_BASE + 0x440`,
/// `0x3c4` on AR9485) and its `DO_CAL` bit.
const AR_PHY_TX_IQCAL_START: u64 = 0xa640;
const AR_PHY_TX_IQCAL_START_9485: u64 = 0xa5c4;
const TX_IQCAL_START_DO_CAL: u32 = 0x1;
/// `ar9003_phy.h::AR_PHY_TX_IQCAL_STATUS_B{0,1,2}(ah)` (`AR_SM_BASE` +
/// `0x48c`, `0x3f0` on AR9485; `AR_SM1_BASE`/`AR_SM2_BASE` + `0x48c`),
/// its `FAILED` bit and the `CALIBRATED_GAINS_0` field.
const AR_PHY_TX_IQCAL_STATUS_B0: u64 = 0xa68c;
const AR_PHY_TX_IQCAL_STATUS_B0_9485: u64 = 0xa5f0;
const AR_PHY_TX_IQCAL_STATUS_B1: u64 = 0xb68c;
const AR_PHY_TX_IQCAL_STATUS_B2: u64 = 0xc68c;
const TX_IQCAL_STATUS_FAILED: u32 = 0x1;
const CALIBRATED_GAINS_0_MASK: u32 = 0x3e;
const CALIBRATED_GAINS_0_SHIFT: u32 = 1;
/// `ar9003_phy.h::AR_PHY_CHAN_INFO_MEMORY(ah)` (`AR_SM_BASE + 0x170`,
/// non-AR9561), its `TAB_S2_READ` field and the per-chain
/// `AR_PHY_CHAN_INFO_TAB_{0,1,2}` bases.
const AR_PHY_CHAN_INFO_MEMORY: u64 = 0xa370;
const CHAN_INFO_TAB_S2_READ_MASK: u32 = 0x8;
const CHAN_INFO_TAB_S2_READ_SHIFT: u32 = 3;
const CHAN_INFO_TAB: [u64; 3] = [0x9b00, 0xab00, 0xbb00];
/// `ar9003_phy.h::AR_PHY_TX_IQCAL_CORR_COEFF_B{0,1,2}(ah, i)`
/// (`AR_SM_BASE` + `0x450` + 4i, `0x3d0` + 4i on AR9485 for B0;
/// `AR_SM1_BASE`/`AR_SM2_BASE` + `0x450` + 4i) and the `00`/`01`
/// `COEFF_TABLE` fields.
const AR_PHY_TX_IQCAL_CORR_COEFF_B0: u64 = 0xa650;
const AR_PHY_TX_IQCAL_CORR_COEFF_B0_9485: u64 = 0xa5d0;
const AR_PHY_TX_IQCAL_CORR_COEFF_B1: u64 = 0xb650;
const AR_PHY_TX_IQCAL_CORR_COEFF_B2: u64 = 0xc650;
const COEFF_00_TABLE_MASK: u32 = 0x0000_3fff;
const COEFF_00_TABLE_SHIFT: u32 = 0;
const COEFF_01_TABLE_MASK: u32 = 0x0fff_c000;
const COEFF_01_TABLE_SHIFT: u32 = 14;
/// `ar9003_phy.h::AR_PHY_TX_IQCAL_CONTROL_3` (`AR_CHAN_BASE + 0xb0`)
/// and its `IQCORR_EN` bit; `AR_PHY_RX_IQCAL_CORR_B0`'s
/// `LOOPBACK_IQCORR_EN` bit.
const AR_PHY_TX_IQCAL_CONTROL_3: u64 = 0x98b0;
const TX_IQCAL_CONTROL_3_IQCORR_EN: u32 = 0x8000_0000;
const RX_IQCAL_CORR_B0_LOOPBACK_IQCORR_EN: u32 = 0x2000_0000;
/// `hw.h::MAX_IQCAL_MEASUREMENT` and `ar9003_calib.c::MAXIQCAL`.
const MAX_MEASUREMENT: usize = 8;
/// `ar9003_calib.c::MAX_MAG_DELTA` / `MAX_PHS_DELTA`.
const MAX_MAG_DELTA: i32 = 11;
const MAX_PHS_DELTA: i32 = 10;
/// `ar9003_calib.c::OFF_UPPER_LT` / `OFF_LOWER_LT`.
const OFF_UPPER_LT: u32 = 24;
const OFF_LOWER_LT: u32 = 7;
/// `AR_PHY_CAL_MEAS_{0,1,2}(chain)`.
const CAL_MEAS: [u64; 3] = [0x98c0, 0xa8c0, 0xb8c0];
/// `AR_PHY_RX_IQCAL_CORR_B{0,1,2}` and its fields.
const RX_IQCAL_CORR: [u64; 3] = [0x98dc, 0xa8dc, 0xb8dc];
const IQCORR_Q_I_COFF: u32 = 0x3f80;
const IQCORR_Q_Q_COFF: u32 = 0x7f;
const IQCORR_ENABLE: u32 = 0x4000;
/// `ar9300_cca_regs[0..3]`: `AR_PHY_CCA_0/1/2` (control chains; the
/// extension-channel registers are HT40-only).
const NF_REGS: [u64; 3] = [0x9e1c, 0xae1c, 0xbe1c];
/// `AR_PHY_65NM_RXRF_GAINSTAGES(chain)`, `_RXTX2(chain)`, `_RXRF_AGC(chain)`.
const GAINSTAGES: [u64; 3] = [0x16008, 0x16408, 0x16808];
const RXTX2: [u64; 3] = [0x16104, 0x16504, 0x16904];
const RXRF_AGC: [u64; 3] = [0x1600c, 0x1640c, 0x1680c];
/// `ar9003_phy.h::AR_PHY_65NM_CH{0,1,2}_BB1` / `_BB3`.
const BB1: [u64; 3] = [0x16140, 0x16540, 0x16940];
const BB3: [u64; 3] = [0x16148, 0x16548, 0x16948];
/// `ar9003_phy.h::AR_PHY_CL_TAB_{0,1,2}` (`AR_SM{,1,2}_BASE + 0x100`).
const CL_TAB: [u64; 3] = [0xa300, 0xb300, 0xc300];
/// `hw.h::MAX_CL_TAB_ENTRY` and `CL_TAB_ENTRY(reg_base)`
/// (`reg_base + 4j`).
const MAX_CL_TAB_ENTRY: usize = 16;
/// `hw.h` `AH_WAIT_TIMEOUT` (µs) and `BASE_ACTIVATE_DELAY`.
const AH_WAIT_TIMEOUT: u64 = 100_000;
const BASE_ACTIVATE_DELAY: u64 = 100;
/// `calib.h` `PER_MAX_LOG_COUNT`, `MIN_CAL_SAMPLES`.
const PER_MAX_LOG_COUNT: u32 = 10;
const MIN_CAL_SAMPLES: u8 = 1;
/// `ath9k.h` `ATH_STA_SHORT_CALINTERVAL`, `ATH_LONG_CALINTERVAL`,
/// `ATH_RESTART_CALINTERVAL` (ms).
const SHORT_MS: u64 = 1000;
const LONG_MS: u64 = 30_000;
const RESTART_MS: u64 = 1_200_000;
/// `calib.h` `ATH9K_NF_CAL_HIST_MAX` / `AR_PHY_CCA_FILTERWINDOW_LENGTH`.
const HIST: usize = 5;
const FILTER_WINDOW: u8 = 5;

fn read(io: &mut impl RegisterIo, register: u64) -> Result<u32, BringUpError> {
    let value = io.read32(register);
    if value == u32::MAX || !io.authorized() {
        return Err(BringUpError::DeviceGone);
    }
    Ok(value)
}

fn write(io: &mut impl RegisterIo, register: u64, value: u32) -> Result<(), BringUpError> {
    if !io.authorized() {
        return Err(BringUpError::DeviceGone);
    }
    io.write32(register, value);
    Ok(())
}

fn chains(mask: u8) -> impl Iterator<Item = usize> {
    (0..3usize).filter(move |c| mask & (1 << c) != 0)
}

/// `AR_PHY_CCA_{NOM,MIN_GOOD,MAX_GOOD}_VAL_9462_2GHZ`.
pub(in crate::ath9k) const LIMITS_9462_2GHZ: Limits = Limits {
    nominal: -127,
    min: -127,
    max: -60,
};
/// `AR_PHY_CCA_{NOM,MIN_GOOD,MAX_GOOD}_VAL_9462_5GHZ`.
pub(in crate::ath9k) const LIMITS_9462_5GHZ: Limits = Limits {
    nominal: -127,
    min: -127,
    max: -60,
};

/// `ar9003_hw_set_nf_limits` for the chip and band
/// (`ar9003_phy.c:1376`): AR9462/AR9565 override the 2 GHz and 5 GHz
/// minima and nominals to -127 (the maxima stay the AR9300 -60).
pub(in crate::ath9k) fn limits(revision: &Revision, five_ghz: bool) -> Limits {
    let (two, five) = if matches!(revision.chip, Chip::Ar9462 | Chip::Ar9565) {
        (LIMITS_9462_2GHZ, LIMITS_9462_5GHZ)
    } else {
        (LIMITS_2GHZ, LIMITS_5GHZ)
    };
    if five_ghz {
        five
    } else {
        two
    }
}

/// `ar9003_hw_set_chain_masks`: the alternate-chain swap follows the chip
/// (`caps`) masks; `selfgen` is the `ATH9K_HW_CAP_APM`-reduced TX mask the
/// prepared channel computed.
fn set_chain_masks(
    io: &mut impl RegisterIo,
    identity: &Identity,
    rx: u8,
    selfgen: u8,
) -> Result<(), BringUpError> {
    if identity.tx_chainmask == 5 || identity.rx_chainmask == 5 {
        rmw(io, AR_PHY_ANALOG_SWAP, 0, AR_PHY_SWAP_ALT_CHAIN)?;
    }
    write(io, AR_PHY_RX_CHAINMASK, u32::from(rx))?;
    write(io, AR_PHY_CAL_CHAINMASK, u32::from(rx))?;
    write(io, AR_SELFGEN_MASK, u32::from(selfgen))
}

/// `ath9k_hw_wait(register, mask, 0, AH_WAIT_TIMEOUT)`.
async fn wait_clear(
    io: &mut impl Io,
    register: u64,
    mask: u32,
    timeout: u64,
) -> Result<bool, BringUpError> {
    let start = io.now_us();
    loop {
        if read(io, register)? & mask == 0 {
            return Ok(true);
        }
        if io.now_us().saturating_sub(start) >= timeout {
            return Ok(false);
        }
        io.settle(10).await;
    }
}

/// `do_ar9003_agc_cal` (`ar9003_calib.c:1558`): trigger the AGC
/// calibration and poll for completion. Returns whether it completed;
/// both init paths treat a timeout as a failed calibration.
async fn do_agc_cal(io: &mut impl Io) -> Result<bool, BringUpError> {
    let agc = read(io, AR_PHY_AGC_CONTROL)?;
    write(io, AR_PHY_AGC_CONTROL, agc | AGC_CAL)?;
    wait_clear(io, AR_PHY_AGC_CONTROL, AGC_CAL, AH_WAIT_TIMEOUT).await
}

/// `ar9003_hw_manual_peak_cal` for one chain (peak-detect threshold 0
/// on every modeled chip — 8 on AR9550/AR9531, 11 on AR9561,
/// `ar9003_calib.c:1199-1203`, none of which is modeled). The band LNA
/// gain-override clear is PCOEM-only (`ar9003_calib.c:1213`:
/// `AR_SREV_9003_PCOEM || AR_SREV_9330_11`); `pcoem` gates it, so a SoC
/// part keeps the INI-programmed override. Returns the CALDAC the
/// binary search settled on.
fn manual_peak_cal(
    io: &mut impl RegisterIo,
    chain: usize,
    two_ghz: bool,
    pcoem: bool,
) -> Result<u8, BringUpError> {
    let (gain, rxtx2, agc) = (GAINSTAGES[chain], RXTX2[chain], RXRF_AGC[chain]);
    // Turn off LNA/SW (RX_OVERRIDE, LNAON_CALDC, the band LNA gain override).
    field(io, gain, 0x8000_0000, 31, 1)?;
    field(io, gain, 0x2, 1, 0)?;
    if pcoem {
        if two_ghz {
            field(io, gain, 0x7000_0000, 28, 0)?;
        } else {
            field(io, gain, 0x0380_0000, 23, 0)?;
        }
    }
    // Turn off RXON.
    field(io, rxtx2, 0x1000, 12, 1)?;
    field(io, rxtx2, 0x800, 11, 0)?;
    // Turn on AGC for cal.
    field(io, agc, 0x8000_0000, 31, 1)?;
    field(io, agc, 0x4000_0000, 30, 1)?;
    field(io, agc, 0x2000_0000, 29, 1)?;
    let (caldac_mask, caldac_shift) = if two_ghz {
        field(io, agc, 0x1e00_0000, 25, 0)?;
        (0x01f8_0000, 19)
    } else {
        field(io, agc, 0x0007_8000, 15, 0)?;
        (0x7e00, 9)
    };
    let mut total = 0u32;
    for i in (1..=6u32).rev() {
        let test = total + (1 << (i - 1));
        field(io, agc, caldac_mask, caldac_shift, test)?;
        io.delay_us(100);
        let agc_out = (read(io, agc)? & 0x4) >> 2;
        total += u32::from(agc_out == 0) << (i - 1);
    }
    field(io, agc, caldac_mask, caldac_shift, total)?;
    // Turn on LNA, release RXON, end the peak-detect calibration.
    field(io, gain, 0x8000_0000, 31, 0)?;
    field(io, rxtx2, 0x1000, 12, 0)?;
    field(io, agc, 0x2000_0000, 29, 0)?;
    Ok(total as u8)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    New,
    Running,
    Ready,
    Failed,
}

struct Attempt<'a> {
    state: &'a mut State,
}
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        // Cancellation or an error leaves a radio only a new complete reset
        // may reuse; no MMIO cleanup is attempted here.
        if *self.state == State::Running {
            *self.state = State::Failed;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub frequency_mhz: u16,
    pub five_ghz: bool,
    pub rx_chainmask: u8,
    pub tx_chainmask: u8,
    /// `ar9003_hw_manual_peak_cal` CALDAC per receiving chain.
    pub peak_caldac: [Option<u8>; 3],
    /// `TX_CL_CAL` (INI `AR_PHY_CL_CAL_ENABLE`): `None` when not enabled,
    /// else `AR_PHY_AGC_CONTROL_CLC_SUCCESS` after the AGC calibration.
    pub carrier_leak: Option<bool>,
    /// `ath9k_hw_get_default_nf` per control chain.
    pub default_nf: [i16; 3],
    /// `ar9003_hw_tx_iq_cal_post_proc`'s saved coefficients: `Some`
    /// when the post-processing succeeded — on `TX_IQ_ON_AGC_CAL` chips
    /// after the AGC calibration, on AR9300/AR9580 after the separate
    /// TX IQ run (`ar9003_hw_init_cal_soc`); `None` when the TX IQ
    /// calibration failed or did not run. Linux's SoC call passes
    /// `is_reusable=false`, so the `TXIQCAL_DONE` cal-flag stays clear
    /// there; the report records the coefficients the post-processing
    /// applied (tables written, `IQCORR_EN` set), which no SoC consumer
    /// reads back — a SoC fast channel change re-runs the TX IQ
    /// calibration fresh instead of reloading.
    pub tx_iq_cal: Option<TxIqCal>,
    /// `ar9003_hw_override_ini`'s `TX_IQ_CAL` decision for the generation
    /// this report calibrates (see the module docs): `init_cal_settings`'
    /// SREV gate AND, on AR9462/AR9565, the `AR_PHY_TX_IQCAL_CONTROL_0`
    /// readback. A fast channel change reuses it. A failed TX IQ
    /// calibration leaves it true while `tx_iq_cal` is `None`.
    pub tx_iq_cal_enabled: bool,
    /// `ar9003_hw_cl_cal_post_proc`'s saved carrier-leak table
    /// (`caldata->tx_clcal`, `TXCLCAL_DONE`): `Some` only when the
    /// carrier-leak calibration ran and the AGC calibration reported
    /// `CLC_SUCCESS`; `None` when it did not run or did not succeed.
    /// PCOEM only: `init_cal_soc` never calls `cl_cal_post_proc`, so it
    /// is always `None` on AR9300/AR9580. A full reset never consumes it
    /// (`ath9k_hw_reset` clears `TXCLCAL_DONE` before every full-reset
    /// `init_cal`); only `Calibration::fast_channel_change` re-applies it.
    pub tx_clcal: Option<TxClCal>,
}

#[derive(Debug)]
pub(in crate::ath9k) struct Calibration {
    state: State,
    report: Option<Report>,
}
impl Default for Calibration {
    fn default() -> Self {
        Self {
            state: State::New,
            report: None,
        }
    }
}
impl Calibration {
    pub fn state(&self) -> State {
        self.state
    }
    pub fn report(&self) -> Option<Report> {
        self.report
    }

    /// `ar9003_hw_init_bb` then the init calibration for the channel
    /// `prepared` describes, with runtime chain masks equal to the chip's:
    /// `ar9003_hw_init_cal_pcoem` on PCOEM parts (AR9462, AR9485, AR9565),
    /// `ar9003_hw_init_cal_soc` on AR9300/AR9580
    /// (`ar9003_calib.c:1686-1690`). The channel's calibration data is
    /// fresh (`TXCLCAL_DONE` and `TXIQCAL_DONE` clear, as `ath9k_hw_reset`
    /// leaves them). The IQ mismatch calibration is left running
    /// (`ar9003_hw_init_cal_common`); `Periodic::start` performs the
    /// reset tail's NF load. `revision` gates the per-chip branches:
    /// `TX_IQ_ON_AGC_CAL` (AR9485, AR9462, AR9565) runs the TX IQ
    /// post-processing after the AGC calibration, while AR9300/AR9580 run
    /// the separate TX IQ run before the AGC calibration and the peak
    /// calibration before the AGC poll, with no CL `RX_DELAY` dance and
    /// no `cl_cal_post_proc`. On AR9462/AR9565
    /// `ar9003_hw_override_ini`'s `TX_IQ_CAL` readback further gates both
    /// the `DELPT` program and that block (see the module docs); the
    /// decision is carried in the `Report`.
    ///
    /// # Safety
    /// Exclusive identified AR9003 part directly after `phy::prepare` for
    /// `prepared`. PCI BME off, no published packet DMA, MAC/TX/IRQ parked.
    /// A new attempt requires an independently proved complete reset.
    pub(in crate::ath9k) async unsafe fn run(
        &mut self,
        io: &mut impl Io,
        identity: &Identity,
        revision: &Revision,
        prepared: &Prepared,
    ) -> Result<Report, BringUpError> {
        if self.state != State::New {
            return Err(BringUpError::BadState);
        }
        let (rx, tx) = (identity.rx_chainmask, identity.tx_chainmask);
        if !(1..=7).contains(&rx)
            || !(1..=7).contains(&tx)
            || prepared.power.frequency != prepared.frequency
            || prepared.power.tx_chainmask != tx
        {
            return Err(BringUpError::BadIdentity);
        }
        if read(io, AR_PHY_ACTIVE)? & 1 != 0
            || read(io, AR_CR)? & AR_CR_RXE != 0
            || read(io, AR_Q_TXE)? & 0x3ff != 0
            || read(io, AR_IER)? & 1 != 0
            || read(io, AR_DIAG_SW)? & AR_DIAG_RX_PARK != AR_DIAG_RX_PARK
        {
            return Err(BringUpError::BadState);
        }
        self.state = State::Running;
        let attempt = Attempt {
            state: &mut self.state,
        };
        let five = prepared.frequency >= 4800;
        let limits = limits(revision, five);

        // ar9003_hw_init_bb: activate, then ath9k_hw_synth_delay (full rate).
        let synth = read(io, AR_PHY_RX_DELAY)? & AR_PHY_RX_DELAY_DELAY;
        write(io, AR_PHY_ACTIVE, 1)?;
        io.settle(u64::from(synth / 10) + BASE_ACTIVATE_DELAY).await;

        // Use chip chainmask only for calibration.
        set_chain_masks(io, identity, rx, prepared.selfgen_mask)?;
        if prepared.carrier_leak_cal {
            rmw(io, AR_PHY_CL_CAL_CTL, 0, AR_PHY_CL_CAL_ENABLE)?;
        }
        // `ar9003_hw_init_cal_settings` (`:321-323`): `TX_IQ_CAL` for
        // `AR_SREV_9300_20_OR_LATER`, and `TX_IQ_ON_AGC_CAL` for
        // `AR_SREV_9485_OR_LATER` non-9340. On AR9462/AR9565 the
        // `TX_IQ_CAL` half is further gated by
        // `ar9003_hw_override_ini`'s `AR_PHY_TX_IQCAL_CONTROL_0`
        // readback (see the module docs), and `init_cal_pcoem` skips
        // both the `DELPT` program and the `TX_IQ_ON_AGC_CAL` block when
        // it is clear; `init_cal_soc` programs `DELPT` unconditionally
        // for 20 MHz (NARF is 20 MHz only, so the half-/quarter-rate
        // `skip_tx_iqcal` never applies).
        let cals = enabled_cals(revision);
        let tx_iq_enabled = tx_iq_cal_enabled(io, revision, &cals)?;
        // The init calibration splits here: `init_cal_pcoem`
        // (`ar9003_calib.c:1389-1550`) on PCOEM parts,
        // `init_cal_soc` (`:1576-1679`) on AR9300/AR9580.
        let (peak_caldac, tx_iq_cal, tx_clcal) = if revision.pcoem() {
            if tx_iq_enabled {
                field(
                    io,
                    tx_iqcal_control_1(revision.ar9485()),
                    DELPT_MASK,
                    DELPT_SHIFT,
                    DELPT,
                )?;
            }
            let txiqcal_done = if tx_iq_enabled && cals.tx_iq_on_agc_cal {
                // Fresh channel calibration data: `TXIQCAL_DONE` is clear, as
                // `ath9k_hw_reset` leaves it.
                rmw(
                    io,
                    tx_iqcal_control_0(revision.ar9485()),
                    0,
                    TXIQCAL_CONTROL_0_ENABLE_TXIQ_CAL,
                )?;
                true
            } else {
                false
            };
            let clc = read(io, AR_PHY_CL_CAL_CTL)? & AR_PHY_CL_CAL_ENABLE != 0;
            let mut rx_delay = 0;
            if clc {
                rx_delay = read(io, AR_PHY_RX_DELAY)?;
                write(io, AR_PHY_ACTIVE, 0)?;
                io.delay_us(5);
                write(io, AR_PHY_RX_DELAY, AR_PHY_RX_DELAY_DELAY)?;
                write(io, AR_PHY_ACTIVE, 1)?;
            }
            // Full reset (no AH_FASTCC): calibrate the AGC, poll, and run the
            // manual peak calibration whatever the poll returned.
            let status = do_agc_cal(io).await?;
            let mut peak_caldac = [None; 3];
            for chain in chains(rx) {
                peak_caldac[chain] = Some(manual_peak_cal(io, chain, !five, true)?);
            }
            if read(io, AR_PHY_CL_CAL_CTL)? & AR_PHY_CL_CAL_ENABLE != 0 {
                write(io, AR_PHY_RX_DELAY, rx_delay)?;
                io.delay_us(5);
            }
            if !status {
                // "offset calibration failed to complete": ath9k_hw_reset -EIO.
                return Err(BringUpError::Timeout);
            }
            // `init_cal_pcoem`: the TX IQ post-processing runs before
            // `ar9003_hw_cl_cal_post_proc`; a failed TX IQ calibration leaves
            // no coefficients and the reset continues.
            let tx_iq_cal = if txiqcal_done {
                tx_iq_cal_post_proc(io, revision, tx)?
            } else {
                None
            };
            // `ar9003_hw_cl_cal_post_proc(ah, true)`: with `TXCLCAL_DONE`
            // clear (fresh channel calibration data, as `ath9k_hw_reset`
            // leaves it) a successful carrier-leak calibration saves the
            // table into the report; a fast channel change reloads it, a
            // full reset never does. Linux gates on
            // `enabled_cals & TX_CL_CAL`; here that is
            // `prepared.carrier_leak_cal`, the INI `AR_PHY_CL_CAL_ENABLE`
            // fact `run` already uses for the `CL_CAL_CTL` program.
            let tx_clcal = if prepared.carrier_leak_cal {
                cl_cal_post_proc(io, tx, None)?
            } else {
                None
            };
            (peak_caldac, tx_iq_cal, tx_clcal)
        } else {
            field(
                io,
                tx_iqcal_control_1(revision.ar9485()),
                DELPT_MASK,
                DELPT_SHIFT,
                DELPT,
            )?;
            // `init_cal_soc` (`:1614-1626`): on `TX_IQ_ON_AGC_CAL` chips
            // the `ENABLE_TXIQ_CAL` bit is read live (AR9550 in SoC form;
            // no modeled chip takes that arm); otherwise the separate TX
            // IQ run. A timeout is "not done" and the AGC calibration
            // runs alone — the ACTIVE toggle follows the run either way.
            let txiqcal_done = if cals.tx_iq_on_agc_cal {
                read(io, tx_iqcal_control_0(revision.ar9485()))? & TXIQCAL_CONTROL_0_ENABLE_TXIQ_CAL
                    != 0
            } else {
                let done = tx_iq_cal_run(io, revision.ar9485()).await?;
                write(io, AR_PHY_ACTIVE, 0)?;
                io.delay_us(5);
                write(io, AR_PHY_ACTIVE, 1)?;
                done
            };
            // Full reset (no AH_FASTCC): the manual peak calibration runs
            // per RX chain BEFORE the AGC poll (`:1630-1648`).
            let mut peak_caldac = [None; 3];
            for chain in chains(rx) {
                peak_caldac[chain] = Some(manual_peak_cal(io, chain, !five, false)?);
            }
            // `do_ar9003_agc_cal`; a timeout fails the init calibration
            // here — no post-processing, no chainmask revert (`:1651-1654`).
            if !do_agc_cal(io).await? {
                return Err(BringUpError::Timeout);
            }
            let tx_iq_cal = if txiqcal_done {
                tx_iq_cal_post_proc(io, revision, tx)?
            } else {
                None
            };
            // No `cl_cal_post_proc` in soc — its only caller is pcoem
            // (`:1525`) — so no carrier-leak table is saved.
            (peak_caldac, tx_iq_cal, None)
        };
        // `ar9003_hw_cl_cal_post_proc`'s CLC_SUCCESS sample, shared by
        // both paths: the AGC calibration ran with `CL_CAL_ENABLE` set
        // when `prepared.carrier_leak_cal`.
        let carrier_leak = if prepared.carrier_leak_cal {
            Some(read(io, AR_PHY_AGC_CONTROL)? & AGC_CLC_SUCCESS != 0)
        } else {
            None
        };
        // Revert chainmask to runtime parameters (the chip's here).
        set_chain_masks(io, identity, rx, prepared.selfgen_mask)?;
        // ar9003_hw_init_cal_common: the IQ list's
        // ath9k_hw_reset_calibration.
        setup_iq(io)?;
        let default_nf = core::array::from_fn(|chain| {
            match prepared.power.nf_cal[chain] {
                0 => limits.nominal,
                // Interpolated from the map's int8 calibration piers.
                cal => cal as i16,
            }
        });
        let report = Report {
            frequency_mhz: prepared.frequency,
            five_ghz: five,
            rx_chainmask: rx,
            tx_chainmask: tx,
            peak_caldac,
            carrier_leak,
            default_nf,
            tx_iq_cal,
            tx_iq_cal_enabled: tx_iq_enabled,
            tx_clcal,
        };
        self.report = Some(report);
        *attempt.state = State::Ready;
        Ok(report)
    }

    /// The init calibration with `AH_FASTCC` set, for a channel
    /// change onto `prepared` from the channel `saved` calibrates: the
    /// `ath9k_hw_channel_change` tail of Linux's
    /// `ath9k_hw_do_fastcc` (`hw.c`), without the synth retune and INI
    /// reload that belong to the owner's channel change (this owner has
    /// none yet). `saved` is the previous generation's `Report`, carried
    /// across the change — the `caldata` Linux keeps for the `ath_hw`
    /// lifetime. On a PCOEM part, on a `TX_IQ_ON_AGC_CAL` chip the AGC
    /// calibration and the TX IQ post-processing re-run fresh, exactly as
    /// Linux's `init_cal_pcoem` runs them
    /// (`txiqcal_done = run_agc_cal = true` there); on other chips the
    /// saved coefficients are reloaded (`tx_iq_cal_reload`) when `saved`
    /// carries them, and the saved carrier-leak table is re-applied when
    /// `saved` carries it. On a SoC part (AR9300/AR9580) the TX IQ
    /// calibration, the AGC calibration and the peak calibration all
    /// re-run fresh, exactly as Linux's `init_cal_soc` runs them — no
    /// reload, no carrier-leak table re-apply. When a saved state is
    /// absent the corresponding calibration re-runs (AGC calibration when
    /// no carrier-leak table was saved), so the change still completes —
    /// the `ath9k_hw_do_fastcc` AR9462 reuse guard
    /// (`TXIQCAL_DONE && TXCLCAL_DONE && RTT_DONE`) is a channel-change
    /// decision, not an `init_cal` property, and belongs to the future
    /// owner retune path; NARF has no RTT, so no modeled chip can satisfy
    /// it yet.
    ///
    /// # Safety
    /// The caller owns the channel change: TX stopped with nothing
    /// pending and baseband RX killed (Linux's
    /// `ath9k_hw_channel_change` gates), the PHY active on the old
    /// channel, PCI BME off, no published packet DMA, MAC/TX/IRQ
    /// parked. The synthesizer is already retuned for `prepared`
    /// (`phy::prepare`); this method is the `init_cal` half only.
    /// A new attempt requires an independently proved complete reset.
    pub(in crate::ath9k) async unsafe fn fast_channel_change(
        &mut self,
        io: &mut impl Io,
        identity: &Identity,
        revision: &Revision,
        prepared: &Prepared,
        saved: &Report,
    ) -> Result<Report, BringUpError> {
        if self.state != State::New {
            return Err(BringUpError::BadState);
        }
        let (rx, tx) = (identity.rx_chainmask, identity.tx_chainmask);
        if !(1..=7).contains(&rx)
            || !(1..=7).contains(&tx)
            || prepared.power.frequency != prepared.frequency
            || prepared.power.tx_chainmask != tx
        {
            return Err(BringUpError::BadIdentity);
        }
        if saved.frequency_mhz == prepared.frequency {
            // `ath9k_hw_do_fastcc` fails on a same-channel change.
            return Err(BringUpError::BadState);
        }
        if read(io, AR_PHY_ACTIVE)? & 1 == 0 {
            // A fast channel change needs a live radio; a cold one
            // takes the full reset (`run`).
            return Err(BringUpError::BadState);
        }
        self.state = State::Running;
        let attempt = Attempt {
            state: &mut self.state,
        };
        let five = prepared.frequency >= 4800;
        let limits = limits(revision, five);

        // Use chip chainmask only for calibration.
        set_chain_masks(io, identity, rx, prepared.selfgen_mask)?;
        // The init calibration splits here, as in `run`: `init_cal_pcoem`
        // (`ar9003_calib.c:1389-1550`) on PCOEM parts,
        // `init_cal_soc` (`:1576-1679`) on AR9300/AR9580.
        let cals = enabled_cals(revision);
        let (peak_caldac, tx_iq_cal, tx_clcal) = if revision.pcoem() {
            // `ar9003_hw_init_cal_pcoem`'s `TX_CL_CAL` branch: a saved table
            // (`TXCLCAL_DONE`) clears `CL_CAL_ENABLE`; without one the
            // carrier-leak calibration is enabled and forces the AGC
            // calibration.
            let mut run_agc_cal = false;
            if prepared.carrier_leak_cal {
                if saved.tx_clcal.is_some() {
                    rmw(io, AR_PHY_CL_CAL_CTL, AR_PHY_CL_CAL_ENABLE, 0)?;
                } else {
                    rmw(io, AR_PHY_CL_CAL_CTL, 0, AR_PHY_CL_CAL_ENABLE)?;
                    run_agc_cal = true;
                }
            }
            // `skip_tx_iqcal`: NARF is 20 MHz only, so there is no half- or
            // quarter-rate channel to skip for. `TX_IQ_CAL` programs
            // `DELPT`; on `TX_IQ_ON_AGC_CAL` chips the AGC calibration also
            // runs the TX IQ calibration — fresh whenever the saved
            // coefficients are absent, and (Linux's unconditional
            // `txiqcal_done = run_agc_cal = true`) whenever they are present.
            // The decision is the carried `override_ini` one from `saved`
            // (see the module docs), not a fresh readback: `init_cal_pcoem`
            // rewrites `AR_PHY_TX_IQCAL_CONTROL_0`, so a re-read would
            // disagree with the `enabled_cals` Linux keeps.
            let mut txiqcal_done = false;
            if saved.tx_iq_cal_enabled {
                field(
                    io,
                    tx_iqcal_control_1(revision.ar9485()),
                    DELPT_MASK,
                    DELPT_SHIFT,
                    DELPT,
                )?;
                if cals.tx_iq_on_agc_cal {
                    if saved.tx_iq_cal.is_none() {
                        rmw(
                            io,
                            tx_iqcal_control_0(revision.ar9485()),
                            0,
                            TXIQCAL_CONTROL_0_ENABLE_TXIQ_CAL,
                        )?;
                    } else {
                        rmw(
                            io,
                            tx_iqcal_control_0(revision.ar9485()),
                            TXIQCAL_CONTROL_0_ENABLE_TXIQ_CAL,
                            0,
                        )?;
                    }
                    txiqcal_done = true;
                    run_agc_cal = true;
                }
            }
            let clc = read(io, AR_PHY_CL_CAL_CTL)? & AR_PHY_CL_CAL_ENABLE != 0;
            let mut rx_delay = 0;
            if clc {
                rx_delay = read(io, AR_PHY_RX_DELAY)?;
                write(io, AR_PHY_ACTIVE, 0)?;
                io.delay_us(5);
                write(io, AR_PHY_RX_DELAY, AR_PHY_RX_DELAY_DELAY)?;
                write(io, AR_PHY_ACTIVE, 1)?;
            }
            // `AH_FASTCC` is set, so the AGC calibration runs only when
            // `run_agc_cal` forced it; the manual peak calibration runs
            // whatever the poll returned, as in `run`.
            let mut peak_caldac = [None; 3];
            let mut status = true;
            if run_agc_cal {
                status = do_agc_cal(io).await?;
                for chain in chains(rx) {
                    peak_caldac[chain] = Some(manual_peak_cal(io, chain, !five, true)?);
                }
            }
            if read(io, AR_PHY_CL_CAL_CTL)? & AR_PHY_CL_CAL_ENABLE != 0 {
                write(io, AR_PHY_RX_DELAY, rx_delay)?;
                io.delay_us(5);
            }
            if !status {
                // "offset calibration failed to complete": ath9k_hw_reset -EIO.
                return Err(BringUpError::Timeout);
            }
            // `init_cal_pcoem`: the TX IQ post-processing runs when the AGC
            // calibration ran it; otherwise the saved coefficients are
            // reloaded (`TXIQCAL_DONE` set) — the `tx_iq_cal_reload` call
            // this path exists for. A failed TX IQ calibration leaves no
            // coefficients and the change continues.
            let tx_iq_cal = if txiqcal_done {
                tx_iq_cal_post_proc(io, revision, tx)?
            } else if let Some(saved_iq) = saved.tx_iq_cal {
                tx_iq_cal_reload(io, revision, tx, &saved_iq)?;
                Some(saved_iq)
            } else {
                None
            };
            // `ar9003_hw_cl_cal_post_proc(ah, true)`: re-apply the saved
            // carrier-leak table, or save it when the AGC calibration just
            // reported success.
            let tx_clcal = if prepared.carrier_leak_cal {
                cl_cal_post_proc(io, tx, saved.tx_clcal)?
            } else {
                None
            };
            (peak_caldac, tx_iq_cal, tx_clcal)
        } else {
            // `init_cal_soc` with `AH_FASTCC` set: `TX_CL_CAL` sets the
            // enable unconditionally — no saved-table (`TXCLCAL_DONE`)
            // consult, soc never tracks one — and forces the AGC
            // calibration (`:1587-1590`).
            if prepared.carrier_leak_cal {
                rmw(io, AR_PHY_CL_CAL_CTL, 0, AR_PHY_CL_CAL_ENABLE)?;
            }
            // `DELPT` programs unconditionally for 20 MHz (NARF is 20 MHz
            // only, so the half-/quarter-rate `skip_tx_iqcal` never
            // applies); the carried `override_ini` decision is true for
            // every modeled SoC chip.
            field(
                io,
                tx_iqcal_control_1(revision.ar9485()),
                DELPT_MASK,
                DELPT_SHIFT,
                DELPT,
            )?;
            // `init_cal_soc` (`:1614-1626`): on `TX_IQ_ON_AGC_CAL` chips
            // the `ENABLE_TXIQ_CAL` bit is read live (AR9550 in SoC form;
            // no modeled chip takes that arm); otherwise the separate TX
            // IQ run — the ACTIVE toggle follows it — and the AGC
            // calibration is forced, so `run_agc_cal` is true on this
            // path and the `run_agc_cal || !AH_FASTCC` block always runs.
            let txiqcal_done = if cals.tx_iq_on_agc_cal {
                read(io, tx_iqcal_control_0(revision.ar9485()))? & TXIQCAL_CONTROL_0_ENABLE_TXIQ_CAL
                    != 0
            } else {
                let done = tx_iq_cal_run(io, revision.ar9485()).await?;
                write(io, AR_PHY_ACTIVE, 0)?;
                io.delay_us(5);
                write(io, AR_PHY_ACTIVE, 1)?;
                done
            };
            // No CL `RX_DELAY` dance in soc. The manual peak calibration
            // runs per RX chain BEFORE the AGC poll (`:1630-1648`).
            let mut peak_caldac = [None; 3];
            for chain in chains(rx) {
                peak_caldac[chain] = Some(manual_peak_cal(io, chain, !five, false)?);
            }
            // `do_ar9003_agc_cal`; a timeout fails the channel change
            // here — no post-processing (`:1651-1654`).
            if !do_agc_cal(io).await? {
                return Err(BringUpError::Timeout);
            }
            // Fresh post-processing; no reload and no `cl_cal_post_proc`
            // in soc, so the saved coefficients and table are not reused.
            let tx_iq_cal = if txiqcal_done {
                tx_iq_cal_post_proc(io, revision, tx)?
            } else {
                None
            };
            (peak_caldac, tx_iq_cal, None)
        };
        // `ar9003_hw_cl_cal_post_proc`'s CLC_SUCCESS sample, shared by
        // both paths: the AGC calibration ran with `CL_CAL_ENABLE` set
        // when `prepared.carrier_leak_cal`.
        let carrier_leak = if prepared.carrier_leak_cal {
            Some(read(io, AR_PHY_AGC_CONTROL)? & AGC_CLC_SUCCESS != 0)
        } else {
            None
        };
        // Revert chainmask to runtime parameters (the chip's here).
        set_chain_masks(io, identity, rx, prepared.selfgen_mask)?;
        // ar9003_hw_init_cal_common: the IQ list's
        // ath9k_hw_reset_calibration.
        setup_iq(io)?;
        let default_nf = core::array::from_fn(|chain| {
            match prepared.power.nf_cal[chain] {
                0 => limits.nominal,
                // Interpolated from the map's int8 calibration piers.
                cal => cal as i16,
            }
        });
        let report = Report {
            frequency_mhz: prepared.frequency,
            five_ghz: five,
            rx_chainmask: rx,
            tx_chainmask: tx,
            peak_caldac,
            carrier_leak,
            default_nf,
            tx_iq_cal,
            tx_iq_cal_enabled: saved.tx_iq_cal_enabled,
            tx_clcal,
        };
        self.report = Some(report);
        *attempt.state = State::Ready;
        Ok(report)
    }
}

/// `ar9003_hw_init_cal_settings`' `enabled_cals` for this chip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::ath9k) struct EnabledCals {
    pub tx_iq_cal: bool,
    pub tx_iq_on_agc_cal: bool,
}

/// `ar9003_hw_init_cal_settings` (`ar9003_calib.c:321-323`): `TX_IQ_CAL`
/// for `AR_SREV_9300_20_OR_LATER`, and `TX_IQ_ON_AGC_CAL` for
/// `AR_SREV_9485_OR_LATER` non-9340. Every modeled chip has `TX_IQ_CAL`;
/// AR9485, AR9462 and AR9565 additionally have `TX_IQ_ON_AGC_CAL`.
pub(in crate::ath9k) fn enabled_cals(revision: &Revision) -> EnabledCals {
    let tx_iq_cal = revision.ar9300_20_or_later();
    EnabledCals {
        tx_iq_cal,
        tx_iq_on_agc_cal: tx_iq_cal && revision.ar9485_or_later() && !revision.ar9340(),
    }
}

/// `ar9003_hw_override_ini`'s `TX_IQ_CAL` decision
/// (`ar9003_phy.c:709`): `init_cal_settings`' SREV gate, and on
/// AR9462/AR9565 the `AR_PHY_TX_IQCAL_CONTROL_0` `ENABLE_TXIQ_CAL`
/// readback after the INI tables ran. No INI row writes that register
/// (see the module docs), so the fixture states the bit per case and no
/// reset value is assumed here.
fn tx_iq_cal_enabled(
    io: &mut impl RegisterIo,
    revision: &Revision,
    cals: &EnabledCals,
) -> Result<bool, BringUpError> {
    if !cals.tx_iq_cal {
        return Ok(false);
    }
    if !matches!(revision.chip, Chip::Ar9462 | Chip::Ar9565) {
        return Ok(true);
    }
    Ok(read(io, tx_iqcal_control_0(revision.ar9485()))? & TXIQCAL_CONTROL_0_ENABLE_TXIQ_CAL != 0)
}

/// `struct ath9k_hw_cal_data`'s TX IQ calibration result
/// (`hw.h::MAX_IQCAL_MEASUREMENT` x `AR9300_MAX_CHAINS`): the per-chain
/// measurement counts and correction coefficients
/// `ar9003_hw_tx_iq_cal_outlier_detection` writes, and
/// `ar9003_hw_tx_iq_cal_reload` re-applies. `Some` in a `Report` is the
/// `TXIQCAL_DONE` state `ar9003_hw_tx_iq_cal_outlier_detection` sets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::ath9k) struct TxIqCal {
    pub num_measures: [usize; 3],
    pub tx_corr_coeff: [[i32; 3]; MAX_MEASUREMENT],
}

/// `struct ath9k_hw_cal_data`'s carrier-leak table
/// (`hw.h::MAX_CL_TAB_ENTRY` x `AR9300_MAX_CHAINS`): the `CL_TAB`
/// entries `ar9003_hw_cl_cal_post_proc` saves and re-applies. `Some`
/// in a `Report` is the `TXCLCAL_DONE` state that function sets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::ath9k) struct TxClCal {
    pub table: [[u32; MAX_CL_TAB_ENTRY]; 3],
}

/// `ar9003_phy.h::AR_PHY_TX_IQCAL_CONTROL_1(ah)`.
fn tx_iqcal_control_1(ar9485: bool) -> u64 {
    if ar9485 {
        AR_PHY_TX_IQCAL_CONTROL_1_9485
    } else {
        AR_PHY_TX_IQCAL_CONTROL_1
    }
}

/// `ar9003_phy.h::AR_PHY_TX_IQCAL_CONTROL_0(ah)`.
fn tx_iqcal_control_0(ar9485: bool) -> u64 {
    if ar9485 {
        AR_PHY_TX_IQCAL_CONTROL_0_9485
    } else {
        AR_PHY_TX_IQCAL_CONTROL_0
    }
}

/// `ar9003_phy.h::AR_PHY_TX_IQCAL_START(ah)`.
fn tx_iqcal_start(ar9485: bool) -> u64 {
    if ar9485 {
        AR_PHY_TX_IQCAL_START_9485
    } else {
        AR_PHY_TX_IQCAL_START
    }
}

/// `ar9003_phy.h::AR_PHY_TX_IQCAL_STATUS_B{0,1,2}(ah)` for `chain`.
fn tx_iqcal_status(chain: usize, ar9485: bool) -> u64 {
    match chain {
        0 => {
            if ar9485 {
                AR_PHY_TX_IQCAL_STATUS_B0_9485
            } else {
                AR_PHY_TX_IQCAL_STATUS_B0
            }
        }
        1 => AR_PHY_TX_IQCAL_STATUS_B1,
        _ => AR_PHY_TX_IQCAL_STATUS_B2,
    }
}

/// `ar9003_phy.h::AR_PHY_TX_IQCAL_CORR_COEFF_B{0,1,2}(ah, i)` for `chain`
/// and measurement pair `i`.
fn tx_iqcal_corr_coeff(chain: usize, ar9485: bool, i: usize) -> u64 {
    let base = match chain {
        0 => {
            if ar9485 {
                AR_PHY_TX_IQCAL_CORR_COEFF_B0_9485
            } else {
                AR_PHY_TX_IQCAL_CORR_COEFF_B0
            }
        }
        1 => AR_PHY_TX_IQCAL_CORR_COEFF_B1,
        _ => AR_PHY_TX_IQCAL_CORR_COEFF_B2,
    };
    base + (i as u64) * 4
}

/// `ar9003_hw_find_mag_approx`: `max - max/32 + min/8 + min/4`.
fn find_mag_approx(in_re: i64, in_im: i64) -> i64 {
    let (max_abs, min_abs) = if in_re.abs() > in_im.abs() {
        (in_re.abs(), in_im.abs())
    } else {
        (in_im.abs(), in_re.abs())
    };
    max_abs - max_abs / 32 + min_abs / 8 + min_abs / 4
}

/// The eight inputs to the 4x4 loopback IQ calibration solve, bundled so
/// `solve_iq_cal` stays under clippy's argument limit.
struct IqCalSolveParams {
    sin_2phi_1: i64,
    cos_2phi_1: i64,
    sin_2phi_2: i64,
    cos_2phi_2: i64,
    mag_a0_d0: i64,
    phs_a0_d0: i64,
    mag_a1_d0: i64,
    phs_a1_d0: i64,
}

/// `ar9003_hw_solve_iq_cal`: the 4x4 loopback IQ calibration solve.
/// Linux computes in `s32`; the products can exceed `s32` for
/// out-of-range inputs, so the port widens the intermediates to `i64` —
/// identical results for every in-range input, no wrap on any other.
fn solve_iq_cal(params: IqCalSolveParams) -> Option<[i64; 4]> {
    let IqCalSolveParams {
        sin_2phi_1,
        cos_2phi_1,
        sin_2phi_2,
        cos_2phi_2,
        mag_a0_d0,
        phs_a0_d0,
        mag_a1_d0,
        phs_a1_d0,
    } = params;
    const RESULT_SHIFT: i64 = 1 << 15;
    let f1 = cos_2phi_1 - cos_2phi_2;
    let f3 = sin_2phi_1 - sin_2phi_2;
    let f2 = ((f1 >> 3) * (f1 >> 3) + (f3 >> 3) * (f3 >> 3)) >> 9;
    if f2 == 0 {
        return None;
    }
    let mag_tx = (f1 * (mag_a0_d0 - mag_a1_d0) + f3 * (phs_a0_d0 - phs_a1_d0)) / f2;
    let phs_tx = (f3 * (-mag_a0_d0 + mag_a1_d0) + f1 * (phs_a0_d0 - phs_a1_d0)) / f2;
    let mag_rx = mag_a0_d0 - (cos_2phi_1 * mag_tx + sin_2phi_1 * phs_tx) / RESULT_SHIFT;
    let phs_rx = phs_a0_d0 + (sin_2phi_1 * mag_tx - cos_2phi_1 * phs_tx) / RESULT_SHIFT;
    Some([mag_tx, phs_tx, mag_rx, phs_rx])
}

/// Clamp a TX IQ correction factor to ±63 (`ar9003_hw_calc_iq_corr`).
fn clamp63(value: i64) -> i32 {
    value.clamp(-63, 63) as i32
}

/// `ar9003_hw_calc_iq_corr`: the TX/RX IQ correction factors for one
/// chain from six chan-info words. Returns `[tx, rx]`, or `None` on a
/// failed calculation. The unpacking is Linux's, including the
/// asymmetric detail that `i2_p_q2_a0_d1` is not sign-extended.
fn calc_iq_corr(iq_res: &[i32; 6]) -> Option<[i32; 2]> {
    const RES_SCALE: i64 = 1 << 15;
    const DELPT_SHIFT: i64 = 1 << 8;
    /// `calc_iq_corr`'s 12-bit sign extension (`> 0x800` wraps negative).
    fn extend(value: i64) -> i64 {
        if value > 0x800 {
            -((0xfff - value) + 1)
        } else {
            value
        }
    }
    let i2_m_q2_a0_d0 = extend(i64::from(iq_res[0] & 0xfff));
    let i2_p_q2_a0_d0 = extend(i64::from((iq_res[0] >> 12) & 0xfff));
    let iq_corr_a0_d0 = extend(i64::from(
        ((iq_res[0] >> 24) & 0xff) + ((iq_res[1] & 0xf) << 8),
    ));
    let i2_m_q2_a0_d1 = extend(i64::from((iq_res[1] >> 4) & 0xfff));
    let i2_p_q2_a0_d1 = i64::from(iq_res[2] & 0xfff);
    let iq_corr_a0_d1 = extend(i64::from((iq_res[2] >> 12) & 0xfff));
    let i2_m_q2_a1_d0 = extend(i64::from(
        ((iq_res[2] >> 24) & 0xff) + ((iq_res[3] & 0xf) << 8),
    ));
    let i2_p_q2_a1_d0 = extend(i64::from((iq_res[3] >> 4) & 0xfff));
    let iq_corr_a1_d0 = extend(i64::from(iq_res[4] & 0xfff));
    let i2_m_q2_a1_d1 = extend(i64::from((iq_res[4] >> 12) & 0xfff));
    let i2_p_q2_a1_d1 = extend(i64::from(
        ((iq_res[4] >> 24) & 0xff) + ((iq_res[5] & 0xf) << 8),
    ));
    let iq_corr_a1_d1 = extend(i64::from((iq_res[5] >> 4) & 0xfff));
    if i2_p_q2_a0_d0 == 0 || i2_p_q2_a0_d1 == 0 || i2_p_q2_a1_d0 == 0 || i2_p_q2_a1_d1 == 0 {
        return None;
    }
    if !(1024..=2047).contains(&i2_p_q2_a0_d0)
        || i2_p_q2_a1_d0 < 0
        || i2_p_q2_a1_d1 < 0
        || i2_p_q2_a0_d0 <= i2_m_q2_a0_d0
        || i2_p_q2_a0_d0 <= iq_corr_a0_d0
        || i2_p_q2_a0_d1 <= i2_m_q2_a0_d1
        || i2_p_q2_a0_d1 <= iq_corr_a0_d1
        || i2_p_q2_a1_d0 <= i2_m_q2_a1_d0
        || i2_p_q2_a1_d0 <= iq_corr_a1_d0
        || i2_p_q2_a1_d1 <= i2_m_q2_a1_d1
        || i2_p_q2_a1_d1 <= iq_corr_a1_d1
    {
        return None;
    }
    let mag_a0_d0 = i2_m_q2_a0_d0 * RES_SCALE / i2_p_q2_a0_d0;
    let phs_a0_d0 = iq_corr_a0_d0 * RES_SCALE / i2_p_q2_a0_d0;
    let mag_a0_d1 = i2_m_q2_a0_d1 * RES_SCALE / i2_p_q2_a0_d1;
    let phs_a0_d1 = iq_corr_a0_d1 * RES_SCALE / i2_p_q2_a0_d1;
    let mag_a1_d0 = i2_m_q2_a1_d0 * RES_SCALE / i2_p_q2_a1_d0;
    let phs_a1_d0 = iq_corr_a1_d0 * RES_SCALE / i2_p_q2_a1_d0;
    let mag_a1_d1 = i2_m_q2_a1_d1 * RES_SCALE / i2_p_q2_a1_d1;
    let phs_a1_d1 = iq_corr_a1_d1 * RES_SCALE / i2_p_q2_a1_d1;
    let mut sin_2phi_1 = (mag_a0_d0 - mag_a0_d1) * DELPT_SHIFT / i64::from(DELPT);
    let mut cos_2phi_1 = (phs_a0_d1 - phs_a0_d0) * DELPT_SHIFT / i64::from(DELPT);
    let mut sin_2phi_2 = (mag_a1_d0 - mag_a1_d1) * DELPT_SHIFT / i64::from(DELPT);
    let mut cos_2phi_2 = (phs_a1_d1 - phs_a1_d0) * DELPT_SHIFT / i64::from(DELPT);
    let mag1 = find_mag_approx(cos_2phi_1, sin_2phi_1);
    let mag2 = find_mag_approx(cos_2phi_2, sin_2phi_2);
    if mag1 == 0 || mag2 == 0 {
        return None;
    }
    sin_2phi_1 = sin_2phi_1 * RES_SCALE / mag1;
    cos_2phi_1 = cos_2phi_1 * RES_SCALE / mag1;
    sin_2phi_2 = sin_2phi_2 * RES_SCALE / mag2;
    cos_2phi_2 = cos_2phi_2 * RES_SCALE / mag2;
    let [mag_tx, phs_tx, mag_rx, phs_rx] = solve_iq_cal(IqCalSolveParams {
        sin_2phi_1,
        cos_2phi_1,
        sin_2phi_2,
        cos_2phi_2,
        mag_a0_d0,
        phs_a0_d0,
        mag_a1_d0,
        phs_a1_d0,
    })?;
    if RES_SCALE == mag_tx {
        return None;
    }
    let mag_corr_tx = mag_tx * RES_SCALE / (RES_SCALE - mag_tx);
    let phs_corr_tx = -phs_tx;
    let q_q_coff = clamp63(mag_corr_tx * 128 / RES_SCALE);
    let q_i_coff = clamp63(phs_corr_tx * 256 / RES_SCALE);
    let tx = q_q_coff * 128 + (0x7f & q_i_coff);
    if -mag_rx == RES_SCALE {
        return None;
    }
    let mag_corr_rx = -mag_rx * RES_SCALE / (RES_SCALE + mag_rx);
    let phs_corr_rx = -phs_rx;
    let q_q_coff = clamp63(mag_corr_rx * 128 / RES_SCALE);
    let q_i_coff = clamp63(phs_corr_rx * 256 / RES_SCALE);
    let rx = q_q_coff * 128 + (0x7f & q_i_coff);
    Some([tx, rx])
}

/// `ar9003_hw_detect_outlier` for one chain's single-pass (`[0]`)
/// column: the min/max mismatch, the mean excluding the largest absolute
/// value, and the outlier replaced by the mean when the spread exceeds
/// `max_delta`.
fn detect_outlier(coeff: &mut [i32; MAX_MEASUREMENT], nmeasurement: usize, max_delta: i32) {
    if nmeasurement == 0 {
        // Linux reads `mp_coeff[nmeasurement - 1]` here; with no
        // measurement there is nothing to detect.
        return;
    }
    let mut mp_max = -64;
    let mut max_idx = 0;
    let mut mp_min = 63;
    let mut min_idx = 0;
    for (i, &value) in coeff.iter().enumerate().take(nmeasurement) {
        if value > mp_max {
            mp_max = value;
            max_idx = i;
        } else if value < mp_min {
            mp_min = value;
            min_idx = i;
        }
    }
    let mut mp_avg = 0;
    let mut mp_count = 0;
    for &value in coeff.iter().take(nmeasurement) {
        if value.abs() < mp_max.abs() || value.abs() < mp_min.abs() {
            mp_avg += value;
            mp_count += 1;
        }
    }
    if mp_count != 0 {
        mp_avg /= mp_count;
    } else {
        mp_avg = coeff[nmeasurement - 1];
    }
    if (mp_max - mp_min).abs() > max_delta {
        let outlier_idx = if (mp_max - mp_avg).abs() > (mp_min - mp_avg).abs() {
            max_idx
        } else {
            min_idx
        };
        coeff[outlier_idx] = mp_avg;
    }
}

/// `ar9003_hw_tx_iq_cal_outlier_detection`'s and
/// `ar9003_hw_tx_iq_cal_reload`'s `tx_corr_coeff` table:
/// `CORR_COEFF_B0(ah, i)` for measurement pairs, plus `B1`/`B2` only
/// when not AR9485 (`ar9003_calib.c:901`, `:1162`). Unpopulated entries
/// are 0, as Linux's `memset` leaves them.
fn corr_coeff_table(ar9485: bool) -> [[u64; 3]; MAX_MEASUREMENT] {
    let mut table = [[0u64; 3]; MAX_MEASUREMENT];
    for i in 0..MAX_MEASUREMENT / 2 {
        table[i * 2][0] = tx_iqcal_corr_coeff(0, ar9485, i);
        table[i * 2 + 1][0] = tx_iqcal_corr_coeff(0, ar9485, i);
        if !ar9485 {
            table[i * 2][1] = tx_iqcal_corr_coeff(1, ar9485, i);
            table[i * 2 + 1][1] = tx_iqcal_corr_coeff(1, ar9485, i);
            table[i * 2][2] = tx_iqcal_corr_coeff(2, ar9485, i);
            table[i * 2 + 1][2] = tx_iqcal_corr_coeff(2, ar9485, i);
        }
    }
    table
}

/// `ar9003_hw_tx_iq_cal_outlier_detection` for the single `iqcal_idx == 0`
/// pass: per-chain outlier detection (skipped on AR9550, which is not
/// modeled), the `iqc_coeff` table writes and the `TXIQCAL_DONE` state.
/// Linux assigns that state from `is_reusable` (true on the PCOEM call,
/// false on the SoC call); the port takes no `is_reusable` — the
/// `Report` records the applied coefficients instead (see
/// `Report::tx_iq_cal`), and no SoC consumer reads the flag back. Also sets
/// `AR_PHY_TX_IQCAL_CONTROL_3` `IQCORR_EN` and
/// `AR_PHY_RX_IQCAL_CORR_B0` `LOOPBACK_IQCORR_EN`.
fn tx_iq_cal_outlier_detection(
    io: &mut impl RegisterIo,
    revision: &Revision,
    tx_chainmask: u8,
    mag: &mut [[i32; MAX_MEASUREMENT]; 3],
    phs: &mut [[i32; MAX_MEASUREMENT]; 3],
) -> Result<TxIqCal, BringUpError> {
    let table = corr_coeff_table(revision.ar9485());
    let mut data = TxIqCal::default();
    for chain in chains(tx_chainmask) {
        let mut nmeasurement = ((read(io, tx_iqcal_status(0, revision.ar9485()))?
            & CALIBRATED_GAINS_0_MASK)
            >> CALIBRATED_GAINS_0_SHIFT) as usize;
        if nmeasurement > MAX_MEASUREMENT {
            nmeasurement = MAX_MEASUREMENT;
        }
        if nmeasurement > 1 {
            detect_outlier(&mut mag[chain], nmeasurement, MAX_MAG_DELTA);
            detect_outlier(&mut phs[chain], nmeasurement, MAX_PHS_DELTA);
        }
        for im in 0..nmeasurement {
            let magnitude = mag[chain][im];
            let phase = phs[chain][im];
            let coeff = (phase & 0x7f) | ((magnitude & 0x7f) << 7);
            let register = table[im][chain];
            if im % 2 == 0 {
                field(
                    io,
                    register,
                    COEFF_00_TABLE_MASK,
                    COEFF_00_TABLE_SHIFT,
                    coeff as u32,
                )?;
            } else {
                field(
                    io,
                    register,
                    COEFF_01_TABLE_MASK,
                    COEFF_01_TABLE_SHIFT,
                    coeff as u32,
                )?;
            }
            data.tx_corr_coeff[im][chain] = coeff;
        }
        data.num_measures[chain] = nmeasurement;
    }
    rmw(
        io,
        AR_PHY_TX_IQCAL_CONTROL_3,
        0,
        TX_IQCAL_CONTROL_3_IQCORR_EN,
    )?;
    rmw(io, RX_IQCAL_CORR[0], 0, RX_IQCAL_CORR_B0_LOOPBACK_IQCORR_EN)?;
    Ok(data)
}

/// `ar9003_hw_tx_iq_cal_run`: clear a forced TX gain, trigger the TX
/// IQ calibration and wait for it (`AH_WAIT_TIMEOUT`). Returns whether
/// the calibration completed; Linux's `ar9003_hw_init_cal_soc` caller
/// treats a timeout as "not done" and falls back to the AGC calibration
/// alone. Only the SoC init path calls it (non-`TX_IQ_ON_AGC_CAL` SoC
/// chips: AR9300, AR9331, AR9340 in SoC form) — the live caller for
/// AR9300/AR9580.
pub(in crate::ath9k) async fn tx_iq_cal_run(
    io: &mut impl Io,
    ar9485: bool,
) -> Result<bool, BringUpError> {
    if read(io, AR_PHY_TX_FORCED_GAIN)? & TXGAIN_FORCE != 0 {
        rmw(io, AR_PHY_TX_FORCED_GAIN, TXGAIN_FORCE, 0)?;
    }
    let start = tx_iqcal_start(ar9485);
    rmw(io, start, 0, TX_IQCAL_START_DO_CAL)?;
    wait_clear(io, start, TX_IQCAL_START_DO_CAL, AH_WAIT_TIMEOUT).await
}

/// Median of three pass values: the middle value, ties keeping
/// that value (never an average — Linux selects one pass's
/// coefficient, it does not blend passes).
pub(in crate::ath9k) const fn median3(a: i32, b: i32, c: i32) -> i32 {
    if a <= b {
        if b <= c {
            b
        } else if a <= c {
            c
        } else {
            a
        }
    } else if a <= c {
        a
    } else if b <= c {
        c
    } else {
        b
    }
}

/// `ar955x_tx_iq_cal_median` (`ar9003_calib.c:1033`): the AR9550
/// SoC TX-IQ calibration runs three passes and, per chain and
/// measurement, keeps the median magnitude and median phase
/// coefficient across the passes instead of the single-pass
/// outlier detection the other chips use. Pure selection over
/// the three passes' `mag`/`phs` tables (the shape
/// `tx_iq_cal_post_proc` fills per pass); the register load is
/// the existing `tx_iq_cal_outlier_detection` table write with
/// outlier detection skipped, and the live three-pass caller
/// still needs AR9550 modeling (no AR9550 in `Revision::Chip`).
pub(in crate::ath9k) fn tx_iq_cal_median_3pass(
    mag_passes: &[[[i32; MAX_MEASUREMENT]; 3]; 3],
    phs_passes: &[[[i32; MAX_MEASUREMENT]; 3]; 3],
) -> ([[i32; MAX_MEASUREMENT]; 3], [[i32; MAX_MEASUREMENT]; 3]) {
    let mut mag = [[0i32; MAX_MEASUREMENT]; 3];
    let mut phs = [[0i32; MAX_MEASUREMENT]; 3];
    for chain in 0..3 {
        for im in 0..MAX_MEASUREMENT {
            mag[chain][im] = median3(
                mag_passes[0][chain][im],
                mag_passes[1][chain][im],
                mag_passes[2][chain][im],
            );
            phs[chain][im] = median3(
                phs_passes[0][chain][im],
                phs_passes[1][chain][im],
                phs_passes[2][chain][im],
            );
        }
    }
    (mag, phs)
}

/// One chain's OSDAC step decision (#1949), the pure half of
/// `dynamic_osdac_selection`'s inner loop: offsets inside
/// [`OFF_LOWER_LT`, `OFF_UPPER_LT`] finish the chain at its
/// current setting; any offset out of range bumps OSDAC by one
/// and re-measures, except at the 3 cap where the chain is done
/// regardless (Linux gives up stepping rather than wrapping).
/// Returns `(next_osdac, done)`; `next_osdac` equals the input
/// when done.
pub(in crate::ath9k) const fn osdac_step(osdac: u32, offsets_out_of_range: bool) -> (u32, bool) {
    if !offsets_out_of_range || osdac >= 3 {
        (osdac, true)
    } else {
        (osdac + 1, false)
    }
}

/// `ar9003_hw_dynamic_osdac_selection(ah, txiqcal_done)`: the AR9550
/// 2 GHz DC-offset DAC selection from `ar9003_hw_init_cal_soc`
/// (`ar9003_calib.c:333`): an AGC calibration without offset
/// calibration, then offset-only AGC calibrations, reading the DC
/// offsets at high gain, low gain and loopback from each chain's `BB3`
/// and stepping that chain's `BB1` OSDAC up (0..3) while any offset is
/// outside [`OFF_LOWER_LT`, `OFF_UPPER_LT`]. Returns whether the
/// selection completed; an AGC timeout fails it. `txiqcal_done` is
/// unused in Linux ("always set for AR9550") and is kept only to keep
/// the signature literal. Only the SoC init path calls it, for AR9550
/// on 2 GHz; no modeled chip does.
pub(in crate::ath9k) async fn dynamic_osdac_selection(
    io: &mut impl Io,
    revision: &Revision,
    _txiqcal_done: bool,
) -> Result<bool, BringUpError> {
    // Clear offset and IQ calibration, run AGC cal.
    rmw(io, AR_PHY_AGC_CONTROL, AGC_OFFSET_CAL, 0)?;
    rmw(
        io,
        tx_iqcal_control_0(revision.ar9485()),
        TXIQCAL_CONTROL_0_ENABLE_TXIQ_CAL,
        0,
    )?;
    rmw(io, AR_PHY_AGC_CONTROL, 0, AGC_CAL)?;
    if !wait_clear(io, AR_PHY_AGC_CONTROL, AGC_CAL, AH_WAIT_TIMEOUT).await? {
        return Ok(false);
    }
    // Allow only offset calibration and disable the others (carrier
    // leak, TX filter and peak detector offset calibration).
    rmw(io, AR_PHY_AGC_CONTROL, 0, AGC_OFFSET_CAL)?;
    rmw(io, AR_PHY_CL_CAL_CTL, AR_PHY_CL_CAL_ENABLE, 0)?;
    rmw(io, AR_PHY_AGC_CONTROL, AGC_FLTR_CAL, 0)?;
    rmw(io, AR_PHY_AGC_CONTROL, AGC_PKDET_CAL, 0)?;

    let mut done = [false; 3];
    while done.iter().any(|d| !*d) {
        let mut osdac = [0u32; 3];
        for chain in 0..3 {
            osdac[chain] = (read(io, BB1[chain])? >> 30) & 0x3;
        }
        rmw(io, AR_PHY_ACTIVE, 0, AR_PHY_ACTIVE_EN)?;
        rmw(io, AR_PHY_AGC_CONTROL, 0, AGC_CAL)?;
        if !wait_clear(io, AR_PHY_AGC_CONTROL, AGC_CAL, AH_WAIT_TIMEOUT).await? {
            return Ok(false);
        }
        rmw(io, AR_PHY_ACTIVE, AR_PHY_ACTIVE_EN, 0)?;

        // High gain, low gain, loopback: the DC offsets per chain.
        let mut dc_off = [[0u32; 6]; 3];
        for (gain, pair) in [(1u32, 0usize), (2, 2), (3, 4)] {
            for chain in 0..3 {
                let bb3 = BB3[chain];
                let value = (read(io, bb3)? & 0xffff_fcff) | (gain << 8);
                write(io, bb3, value)?;
                let temp = read(io, bb3)?;
                dc_off[chain][pair] = (temp >> 26) & 0x1f;
                dc_off[chain][pair + 1] = (temp >> 21) & 0x1f;
            }
        }
        for chain in 0..3 {
            let out_of_range = dc_off[chain]
                .iter()
                .any(|off| *off > OFF_UPPER_LT || *off < OFF_LOWER_LT);
            let (next, chain_done) = osdac_step(osdac[chain], out_of_range);
            if !chain_done {
                let bb1 = (read(io, BB1[chain])? & 0x3fff_ffff) | (next << 30);
                write(io, BB1[chain], bb1)?;
            }
            done[chain] = chain_done;
        }
    }

    rmw(io, AR_PHY_AGC_CONTROL, AGC_OFFSET_CAL, 0)?;
    rmw(io, AR_PHY_ACTIVE, 0, AR_PHY_ACTIVE_EN)?;
    // `txiqcal_done` is always set for AR9550: re-enable the TX IQ
    // calibration unconditionally.
    rmw(
        io,
        tx_iqcal_control_0(revision.ar9485()),
        0,
        TXIQCAL_CONTROL_0_ENABLE_TXIQ_CAL,
    )?;
    Ok(true)
}

/// `ar9003_hw_tx_iq_cal_post_proc(ah, 0, is_reusable)`: the single-pass
/// TX IQ calibration the init path runs after the AGC calibration —
/// `init_cal_pcoem` on a `TX_IQ_ON_AGC_CAL` chip, `init_cal_soc` after
/// the separate TX IQ run. Returns the saved coefficients
/// (`TXIQCAL_DONE`), or `None` when the calibration failed — Linux logs
/// and continues the reset without coefficients. The AR9550 three-pass
/// median selection is `tx_iq_cal_median_3pass`; no AR9550 caller
/// exists yet, so here outlier detection always runs. Linux's SoC call
/// passes `is_reusable=false`, which only leaves the `TXIQCAL_DONE`
/// cal-flag clear (see `Report::tx_iq_cal`); the port takes no
/// `is_reusable`.
fn tx_iq_cal_post_proc(
    io: &mut impl RegisterIo,
    revision: &Revision,
    tx_chainmask: u8,
) -> Result<Option<TxIqCal>, BringUpError> {
    let ar9485 = revision.ar9485();
    let mut mag = [[0i32; MAX_MEASUREMENT]; 3];
    let mut phs = [[0i32; MAX_MEASUREMENT]; 3];
    for chain in chains(tx_chainmask) {
        let mut nmeasurement = ((read(io, tx_iqcal_status(0, ar9485))? & CALIBRATED_GAINS_0_MASK)
            >> CALIBRATED_GAINS_0_SHIFT) as usize;
        if nmeasurement > MAX_MEASUREMENT {
            nmeasurement = MAX_MEASUREMENT;
        }
        for im in 0..nmeasurement {
            if read(io, tx_iqcal_status(chain, ar9485))? & TX_IQCAL_STATUS_FAILED != 0 {
                return Ok(None);
            }
            let mut iq_res = [0i32; 6];
            for j in 0..3 {
                let idx = 2 * j;
                let offset = (4 * (3 * im + j)) as u64;
                field(
                    io,
                    AR_PHY_CHAN_INFO_MEMORY,
                    CHAN_INFO_TAB_S2_READ_MASK,
                    CHAN_INFO_TAB_S2_READ_SHIFT,
                    0,
                )?;
                iq_res[idx] = read(io, CHAN_INFO_TAB[chain] + offset)? as i32;
                field(
                    io,
                    AR_PHY_CHAN_INFO_MEMORY,
                    CHAN_INFO_TAB_S2_READ_MASK,
                    CHAN_INFO_TAB_S2_READ_SHIFT,
                    1,
                )?;
                iq_res[idx + 1] = (read(io, CHAN_INFO_TAB[chain] + offset)? & 0xffff) as i32;
            }
            let Some(iqc) = calc_iq_corr(&iq_res) else {
                return Ok(None);
            };
            phs[chain][im] = iqc[0] & 0x7f;
            mag[chain][im] = (iqc[0] >> 7) & 0x7f;
            if mag[chain][im] > 63 {
                mag[chain][im] -= 128;
            }
            if phs[chain][im] > 63 {
                phs[chain][im] -= 128;
            }
        }
    }
    Ok(Some(tx_iq_cal_outlier_detection(
        io,
        revision,
        tx_chainmask,
        &mut mag,
        &mut phs,
    )?))
}

/// `ar9003_hw_tx_iq_cal_reload`: re-apply saved TX IQ coefficients on a
/// fast channel change (`TXIQCAL_DONE` set). Only
/// `Calibration::fast_channel_change` calls it; `run` never does. The
/// not-9485 `B1`/`B2` table is `ar9003_calib.c:1152`.
pub(in crate::ath9k) fn tx_iq_cal_reload(
    io: &mut impl RegisterIo,
    revision: &Revision,
    tx_chainmask: u8,
    data: &TxIqCal,
) -> Result<(), BringUpError> {
    let table = corr_coeff_table(revision.ar9485());
    for chain in chains(tx_chainmask) {
        for (im, row) in table
            .iter()
            .enumerate()
            .take(data.num_measures[chain].min(MAX_MEASUREMENT))
        {
            let register = row[chain];
            let coeff = data.tx_corr_coeff[im][chain];
            if im % 2 == 0 {
                field(
                    io,
                    register,
                    COEFF_00_TABLE_MASK,
                    COEFF_00_TABLE_SHIFT,
                    coeff as u32,
                )?;
            } else {
                field(
                    io,
                    register,
                    COEFF_01_TABLE_MASK,
                    COEFF_01_TABLE_SHIFT,
                    coeff as u32,
                )?;
            }
        }
    }
    rmw(
        io,
        AR_PHY_TX_IQCAL_CONTROL_3,
        0,
        TX_IQCAL_CONTROL_3_IQCORR_EN,
    )?;
    rmw(io, RX_IQCAL_CORR[0], 0, RX_IQCAL_CORR_B0_LOOPBACK_IQCORR_EN)?;
    Ok(())
}

/// `ar9003_hw_cl_cal_post_proc(ah, is_reusable)`: the carrier-leak
/// table half of a channel calibration (`ar9003_calib.c:1334`). With a
/// saved table (`TXCLCAL_DONE`), re-apply it to the `CL_TAB` entries of
/// `tx_chainmask`'s chains (`CL_TAB_ENTRY(reg_base) = reg_base + 4j`).
/// Without one, when the AGC calibration reported `CLC_SUCCESS`,
/// save the table and return it; otherwise return `None`. NARF has
/// no MCI, so `is_reusable` is always true here. The caller gates on
/// `TX_CL_CAL` (`prepared.carrier_leak_cal`); Linux's function
/// early-returns without it.
fn cl_cal_post_proc(
    io: &mut impl RegisterIo,
    tx_chainmask: u8,
    saved: Option<TxClCal>,
) -> Result<Option<TxClCal>, BringUpError> {
    if let Some(saved) = saved {
        for chain in chains(tx_chainmask) {
            for (j, value) in saved.table[chain].iter().enumerate() {
                write(io, CL_TAB[chain] + 4 * j as u64, *value)?;
            }
        }
        return Ok(Some(saved));
    }
    if read(io, AR_PHY_AGC_CONTROL)? & AGC_CLC_SUCCESS == 0 {
        return Ok(None);
    }
    let mut table = [[0u32; MAX_CL_TAB_ENTRY]; 3];
    for chain in chains(tx_chainmask) {
        for (j, slot) in table[chain].iter_mut().enumerate() {
            *slot = read(io, CL_TAB[chain] + 4 * j as u64)?;
        }
    }
    Ok(Some(TxClCal { table }))
}

/// `ar9003_hw_setup_calibration(IQ_MISMATCH_CAL)` with
/// `PER_MAX_LOG_COUNT`.
fn setup_iq(io: &mut impl RegisterIo) -> Result<(), BringUpError> {
    field(
        io,
        AR_PHY_TIMING4,
        AR_PHY_TIMING4_IQCAL_LOG_COUNT_MAX,
        12,
        PER_MAX_LOG_COUNT,
    )?;
    write(io, AR_PHY_CALMODE, AR_PHY_CALMODE_IQ)?;
    rmw(io, AR_PHY_TIMING4, 0, AR_PHY_TIMING4_DO_CAL)
}

fn nf_field(value: i16) -> u32 {
    ((value as u32) << 1) & 0x1ff
}

/// `ah->totalPowerMeasI/Q` and `totalIqCorrMeas`. Linux never clears them:
/// they accumulate for the `ath_hw` lifetime, so the owner carries them
/// from one generation into the next.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::ath9k) struct IqTotals {
    pub power_i: [u32; 3],
    pub power_q: [u32; 3],
    pub correlation: [i32; 3],
}

/// `ath9k_cal_list::calState` of the single AR9300 per-calibration
/// (`iq_cal_single_sample`; `supp_cals` is `IQ_MISMATCH_CAL` only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::ath9k) enum CalState {
    Waiting,
    Running,
    Done,
}

/// One `ath_ani_calibrate` outcome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::ath9k) struct Tick {
    pub longcal: bool,
    pub shortcal: bool,
    /// `chan->noisefloor` after a completed `ath9k_hw_getnf`.
    pub noise_floor: Option<i16>,
    /// `(iCoff, qCoff)` 7-bit fields `ar9003_hw_iqcalibrate` wrote per
    /// chain `0..numChains`; `None` where a denominator was zero.
    pub iq: Option<[Option<(u8, u8)>; 3]>,
}

/// Periodic calibration state of one AR9300 generation: the `ath_common`
/// ANI timers and `caldone`, the `ath9k_hw_cal_data` NF history and
/// `CalValid`, the IQ list entry and `ah->cal_samples`.
#[derive(Clone, Debug)]
pub(in crate::ath9k) struct Periodic {
    revision: Revision,
    rx_chainmask: u8,
    tx_chainmask: u8,
    limits: Limits,
    hist: [[i16; HIST]; 3],
    index: [usize; 3],
    priv_nf: [i16; 3],
    invalid: [u8; 3],
    nfcal_pending: bool,
    iq: CalState,
    iq_valid: bool,
    samples: u8,
    totals: IqTotals,
    caldone: bool,
    longcal_ms: u64,
    shortcal_ms: u64,
    resetcal_ms: u64,
}
impl Periodic {
    /// State after `Calibration::run` at `now_ms` (`ath_start_ani`):
    /// `ath9k_init_nfcal_hist_buffer` at `default_nf`, `CalValid` 0 and
    /// the IQ calibration running. Linux seeds the history from the band's
    /// `nf_2g`/`nf_5g.cal` the previous `ath9k_hw_apply_txpower` left;
    /// this owner uses the reset channel's own interpolated value, which
    /// is what Linux holds after any earlier reset onto that channel.
    pub(in crate::ath9k) fn new(
        revision: &Revision,
        report: &Report,
        totals: IqTotals,
        now_ms: u64,
    ) -> Self {
        Self {
            revision: *revision,
            rx_chainmask: report.rx_chainmask,
            tx_chainmask: report.tx_chainmask,
            limits: limits(revision, report.five_ghz),
            hist: core::array::from_fn(|c| [report.default_nf[c]; HIST]),
            index: [0; 3],
            priv_nf: report.default_nf,
            invalid: [FILTER_WINDOW; 3],
            nfcal_pending: false,
            iq: CalState::Running,
            iq_valid: false,
            samples: 0,
            totals,
            caldone: false,
            longcal_ms: now_ms,
            shortcal_ms: now_ms,
            resetcal_ms: 0,
        }
    }
    pub(in crate::ath9k) fn caldone(&self) -> bool {
        self.caldone
    }
    pub(in crate::ath9k) fn iq_state(&self) -> CalState {
        self.iq
    }
    pub(in crate::ath9k) fn private_nf(&self) -> [i16; 3] {
        self.priv_nf
    }
    pub(in crate::ath9k) fn nfcal_pending(&self) -> bool {
        self.nfcal_pending
    }
    pub(in crate::ath9k) fn totals(&self) -> IqTotals {
        self.totals
    }

    /// The `ath9k_hw_reset` tail for `AR_SREV_9300_20_OR_LATER`:
    /// `ath9k_hw_loadnf` (its result is ignored there) then
    /// `ath9k_hw_start_nfcal(ah, true)`.
    pub(in crate::ath9k) fn start(&mut self, io: &mut impl RegisterIo) -> Result<(), BringUpError> {
        match self.loadnf(io) {
            Ok(()) | Err(BringUpError::Timeout) => {}
            Err(error) => return Err(error),
        }
        self.start_nfcal(io, true)
    }

    /// `link.c::ath_ani_calibrate` without ANI: long calibration every
    /// 30 s, short calibrations every second while not `caldone`, and the
    /// 20 min `ath9k_hw_reset_calvalid` restart. An `Err` is Linux's
    /// `ath9k_queue_reset(RESET_TYPE_CALIBRATION)`: the caller must close
    /// this generation.
    pub(in crate::ath9k) fn tick(
        &mut self,
        io: &mut impl RegisterIo,
        now_ms: u64,
    ) -> Result<Tick, BringUpError> {
        let mut tick = Tick::default();
        if now_ms.wrapping_sub(self.longcal_ms) >= LONG_MS {
            tick.longcal = true;
            self.longcal_ms = now_ms;
        }
        if !self.caldone {
            if now_ms.wrapping_sub(self.shortcal_ms) >= SHORT_MS {
                tick.shortcal = true;
                self.shortcal_ms = now_ms;
                self.resetcal_ms = now_ms;
            }
        } else if now_ms.wrapping_sub(self.resetcal_ms) >= RESTART_MS {
            self.caldone = self.reset_calvalid();
            if self.caldone {
                self.resetcal_ms = now_ms;
            }
        }
        if tick.longcal || tick.shortcal {
            match self.calibrate(io, tick.longcal, &mut tick) {
                Ok(done) => self.caldone = done,
                Err(error) => {
                    self.caldone = false;
                    return Err(error);
                }
            }
        }
        Ok(tick)
    }

    /// `calib.c::ath9k_hw_reset_calvalid` for the one-entry list.
    fn reset_calvalid(&mut self) -> bool {
        if self.iq != CalState::Done {
            return true;
        }
        self.iq_valid = false;
        self.iq = CalState::Waiting;
        false
    }

    /// `ar9003_hw_calibrate`: the per-calibration list (one circular
    /// entry, so a finished calibration's `calNext` is itself, `CAL_DONE`),
    /// then on a long calibration `ath9k_hw_getnf`, `ath9k_hw_loadnf`
    /// (`-ETIMEDOUT` propagates) and `ath9k_hw_start_nfcal(ah, false)`.
    fn calibrate(
        &mut self,
        io: &mut impl RegisterIo,
        longcal: bool,
        tick: &mut Tick,
    ) -> Result<bool, BringUpError> {
        let mut iscaldone = true;
        if matches!(self.iq, CalState::Running | CalState::Waiting) {
            iscaldone = self.per_calibration(io, tick)?;
        }
        if longcal && self.getnf(io, tick)? {
            self.loadnf(io)?;
            self.start_nfcal(io, false)?;
        }
        Ok(iscaldone)
    }

    /// `ar9003_hw_per_calibration` for `iq_cal_single_sample` (no
    /// calibration timeout on AR9003).
    fn per_calibration(
        &mut self,
        io: &mut impl RegisterIo,
        tick: &mut Tick,
    ) -> Result<bool, BringUpError> {
        match self.iq {
            CalState::Running => {
                if read(io, AR_PHY_TIMING4)? & AR_PHY_TIMING4_DO_CAL != 0 {
                    return Ok(false);
                }
                self.collect(io)?;
                self.samples = self.samples.saturating_add(1);
                if self.samples >= MIN_CAL_SAMPLES {
                    let chains = self.rx_chainmask.count_ones() as usize;
                    tick.iq = Some(self.iqcalibrate(io, chains)?);
                    self.iq_valid = true;
                    self.iq = CalState::Done;
                    Ok(true)
                } else {
                    setup_iq(io)?;
                    Ok(false)
                }
            }
            _ if !self.iq_valid => {
                self.reset_calibration(io)?;
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    /// `calib.c::ath9k_hw_reset_calibration`.
    fn reset_calibration(&mut self, io: &mut impl RegisterIo) -> Result<(), BringUpError> {
        setup_iq(io)?;
        self.iq = CalState::Running;
        self.samples = 0;
        Ok(())
    }

    /// `ar9003_hw_iqcal_collect`: Linux accumulates the chains of
    /// `ah->txchainmask`.
    fn collect(&mut self, io: &mut impl RegisterIo) -> Result<(), BringUpError> {
        for chain in chains(self.tx_chainmask) {
            let at = CAL_MEAS[chain];
            let i = read(io, at)?;
            let q = read(io, at + 4)?;
            let correlation = read(io, at + 8)?;
            self.totals.power_i[chain] = self.totals.power_i[chain].wrapping_add(i);
            self.totals.power_q[chain] = self.totals.power_q[chain].wrapping_add(q);
            self.totals.correlation[chain] =
                self.totals.correlation[chain].wrapping_add(correlation as i32);
        }
        Ok(())
    }

    /// `ar9003_hw_iqcalibrate` over chains `0..num_chains`, then the
    /// chain-0 `IQCORR_ENABLE`. On AR9565 a saturated (±63) coefficient
    /// aborts the whole calibration (`ar9003_calib.c:273`): that chain
    /// and later chains are not written and the enable is skipped — the
    /// caller still marks the calibration done, as Linux does.
    fn iqcalibrate(
        &mut self,
        io: &mut impl RegisterIo,
        num_chains: usize,
    ) -> Result<[Option<(u8, u8)>; 3], BringUpError> {
        let mut out = [None; 3];
        for (chain, slot) in out.iter_mut().enumerate().take(num_chains) {
            let Some(coeff) = iq_coefficients(
                self.totals.power_i[chain],
                self.totals.power_q[chain],
                self.totals.correlation[chain] as u32,
            ) else {
                continue;
            };
            if self.revision.ar9565() && coeff.saturated {
                return Ok(out);
            }
            field(
                io,
                RX_IQCAL_CORR[chain],
                IQCORR_Q_I_COFF,
                7,
                u32::from(coeff.i),
            )?;
            field(
                io,
                RX_IQCAL_CORR[chain],
                IQCORR_Q_Q_COFF,
                0,
                u32::from(coeff.q),
            )?;
            *slot = Some((coeff.i, coeff.q));
        }
        rmw(io, RX_IQCAL_CORR[0], 0, IQCORR_ENABLE)?;
        Ok(out)
    }

    /// `calib.c::ath9k_hw_getnf`: `ar9003_hw_do_getnf` for the receiving
    /// control chains, `ath9k_hw_nf_sanitize` and
    /// `ath9k_hw_update_nfcal_hist_buffer` (`NFCAL_INTF` is never set: no
    /// stuck-beacon path on a station).
    fn getnf(&mut self, io: &mut impl RegisterIo, tick: &mut Tick) -> Result<bool, BringUpError> {
        if read(io, AR_PHY_AGC_CONTROL)? & AGC_NF != 0 {
            return Ok(false);
        }
        let mut nf = [0i16; 3];
        for chain in chains(self.rx_chainmask) {
            let raw = ((read(io, NF_REGS[chain])? >> 20) & 0x1ff) as i16;
            let raw = (raw << 7) >> 7;
            nf[chain] = if raw == 0 {
                0
            } else {
                self.limits.sanitize(raw)
            };
        }
        self.nfcal_pending = false;
        for chain in chains(self.rx_chainmask) {
            self.hist[chain][self.index[chain]] = nf[chain];
            self.index[chain] = (self.index[chain] + 1) % HIST;
            if self.invalid[chain] > 0 {
                self.invalid[chain] -= 1;
                self.priv_nf[chain] = nf[chain];
            } else {
                // ath9k_hw_get_nf_hist_mid: reverse sort, element 2.
                let mut sorted = self.hist[chain];
                sorted.sort_unstable_by(|a, b| b.cmp(a));
                self.priv_nf[chain] = sorted[(HIST - 1) >> 1];
            }
            if self.priv_nf[chain] != 0 && self.priv_nf[chain] > self.limits.max {
                self.priv_nf[chain] = self.limits.max;
            }
        }
        tick.noise_floor = Some(self.priv_nf[0]);
        Ok(true)
    }

    /// `calib.c::ath9k_hw_loadnf` with the history `privNF` per receiving
    /// control chain; a 22.2 ms load timeout is `-ETIMEDOUT`.
    fn loadnf(&mut self, io: &mut impl RegisterIo) -> Result<(), BringUpError> {
        let agc = read(io, AR_PHY_AGC_CONTROL)?;
        for chain in chains(self.rx_chainmask) {
            rmw(io, NF_REGS[chain], 0x1ff, nf_field(self.priv_nf[chain]))?;
        }
        if agc & AGC_NF != 0 {
            rmw(io, AR_PHY_AGC_CONTROL, AGC_NF, 0)?;
        }
        rmw(io, AR_PHY_AGC_CONTROL, AGC_ENABLE_NF, 0)?;
        rmw(io, AR_PHY_AGC_CONTROL, AGC_NO_UPDATE_NF, 0)?;
        rmw(io, AR_PHY_AGC_CONTROL, 0, AGC_NF)?;
        let mut loaded = false;
        for _ in 0..22_200 {
            if read(io, AR_PHY_AGC_CONTROL)? & AGC_NF == 0 {
                loaded = true;
                break;
            }
            io.delay_us(10);
        }
        if agc & AGC_NF != 0 {
            if agc & AGC_ENABLE_NF != 0 {
                rmw(io, AR_PHY_AGC_CONTROL, 0, AGC_ENABLE_NF)?;
            }
            if agc & AGC_NO_UPDATE_NF != 0 {
                rmw(io, AR_PHY_AGC_CONTROL, 0, AGC_NO_UPDATE_NF)?;
            }
            rmw(io, AR_PHY_AGC_CONTROL, 0, AGC_NF)?;
        }
        if !loaded {
            return Err(BringUpError::Timeout);
        }
        for chain in chains(self.rx_chainmask) {
            rmw(io, NF_REGS[chain], 0x1ff, nf_field(-50))?;
        }
        Ok(())
    }

    /// `calib.c::ath9k_hw_start_nfcal`.
    fn start_nfcal(&mut self, io: &mut impl RegisterIo, update: bool) -> Result<(), BringUpError> {
        self.nfcal_pending = true;
        rmw(io, AR_PHY_AGC_CONTROL, 0, AGC_ENABLE_NF)?;
        if update {
            rmw(io, AR_PHY_AGC_CONTROL, AGC_NO_UPDATE_NF, 0)?;
        } else {
            rmw(io, AR_PHY_AGC_CONTROL, 0, AGC_NO_UPDATE_NF)?;
        }
        rmw(io, AR_PHY_AGC_CONTROL, 0, AGC_NF)
    }
}

/// One chain's `ar9003_hw_iqcalibrate` coefficients: the 7-bit fields
/// and whether either hit the ±63 clamp (on AR9565 a saturated
/// coefficient aborts the whole calibration, `ar9003_calib.c:273`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::ath9k) struct IqCoefficients {
    pub i: u8,
    pub q: u8,
    pub saturated: bool,
}

/// `ar9003_hw_iqcalibrate` arithmetic for one chain, in Linux's u32/int32
/// types: the `> 0x80000000` sign test, both denominators non-zero,
/// `iCoff`/`qCoff` clamped to ±63, `iCoff` negated for a non-negative
/// correlation, and both masked to 7 bits.
pub(in crate::ath9k) fn iq_coefficients(
    power_i: u32,
    power_q: u32,
    correlation: u32,
) -> Option<IqCoefficients> {
    let (correlation, negative) = if correlation > 0x8000_0000 {
        ((0xffff_ffff - correlation) + 1, true)
    } else {
        (correlation, false)
    };
    let i_denominator = (power_i / 2 + power_q / 2) / 256;
    let q_denominator = power_q / 64;
    if i_denominator == 0 || q_denominator == 0 {
        return None;
    }
    let mut i_coff = (correlation / i_denominator) as i32;
    let q_coff = (power_i / q_denominator).wrapping_sub(64) as i32;
    i_coff = i_coff.clamp(-63, 63);
    if !negative {
        i_coff = -i_coff;
    }
    let q_coff = q_coff.clamp(-63, 63);
    let saturated = i_coff == 63 || i_coff == -63 || q_coff == 63 || q_coff == -63;
    Some(IqCoefficients {
        i: (i_coff & 0x7f) as u8,
        q: (q_coff & 0x7f) as u8,
        saturated,
    })
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests;
