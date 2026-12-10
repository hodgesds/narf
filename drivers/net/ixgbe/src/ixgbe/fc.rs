// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 1999 - 2024 Intel Corporation.
// Linux sources are the ixgbe files named below in drivers/net/ethernet/intel/ixgbe/
// - drivers/net/ethernet/intel/ixgbe/ixgbe_common.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_common.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_main.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_main.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_ethtool.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_ethtool.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_type.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_type.h
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/ixgbe/ixgbe_phy.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/ixgbe/ixgbe_phy.h
//   Original authors: Intel Corporation
// Modified for NARF. Adapted 2026-12-09.

//! IEEE 802.3x link flow control for 82599 (X520) and X540, in
//! Linux's three steps:
//!
//! 1. **Advertise** ([`setup_fc`], `ixgbe_setup_fc_generic`): the
//!    pause bits in PCS1GANA (1G fiber clause 37), AUTOC (KX/KX4/KR
//!    backplane) or the copper PHY's AN advertisement, before the link
//!    is set up.
//! 2. **Resolve** ([`fc_autoneg`], `ixgbe_fc_autoneg`): at link up,
//!    the negotiated mode from our and the partner's ability bits
//!    (IEEE 802.3 Annex 28B), or the requested mode when pause is not
//!    negotiated.
//! 3. **Enable** ([`fc_enable`], `ixgbe_fc_enable_generic`): MFLCN /
//!    FCCFG, the per-TC XON/XOFF thresholds, pause time and refresh.
//!
//! The thresholds come from [`watermarks`] (`ixgbe_pbthresh_setup`):
//! the XOFF mark leaves room in the RX packet buffer for what is
//! still on the wire when the partner reacts. With PFC enabled under
//! DCB, `dcb.rs` owns these registers and link pause stays off.

use super::dcb::{
    MAX_TRAFFIC_CLASS, REG_FCCFG, REG_FCRTH_BASE, REG_FCRTL_BASE, REG_FCRTV, REG_FCTTV_BASE,
    REG_MFLCN,
};
use super::link::{self, Delay, LinkError, LinkState, MacInfo, MacKind, MediaType};
use super::phy::{self, PhyInfo};
use super::queues::{rx_queue_regs, RegBank};
use super::{IXGBE_DEV_82599_T3_LOM, IXGBE_DEV_X540, IXGBE_DEV_X540_T1, REG_LINKS};

pub const REG_PCS1GLCTL: u64 = 0x04208;
pub const REG_PCS1GLSTA: u64 = 0x0420C;
pub const REG_PCS1GANA: u64 = 0x04218;
pub const REG_PCS1GANLP: u64 = 0x0421C;
pub const REG_LINKS2: u64 = 0x04324;

pub const PCS1GANA_SYM_PAUSE: u32 = 0x0080;
pub const PCS1GANA_ASM_PAUSE: u32 = 0x0100;
pub const PCS1GLSTA_AN_COMPLETE: u32 = 0x0001_0000;
pub const PCS1GLSTA_AN_TIMED_OUT: u32 = 0x0004_0000;
pub const PCS1GLCTL_AN_1G_TIMEOUT_EN: u32 = 0x0004_0000;
pub const AUTOC_SYM_PAUSE: u32 = 0x1000_0000;
pub const AUTOC_ASM_PAUSE: u32 = 0x2000_0000;
pub const ANLP1_SYM_PAUSE: u32 = 0x0400;
pub const ANLP1_ASM_PAUSE: u32 = 0x0800;
pub const LINKS2_AN_SUPPORTED: u32 = 0x0040;
/// Copper PHY AN advertisement / partner ability pause bits.
pub const TAF_SYM_PAUSE: u16 = 0x0400;
pub const TAF_ASM_PAUSE: u16 = 0x0800;

pub const MFLCN_DPF: u32 = 0x0002;
pub const MFLCN_RFCE: u32 = 0x0008;
pub const MFLCN_RPFCE_MASK: u32 = 0x0FF4;
pub const FCCFG_TFCE_802_3X: u32 = 0x0008;
pub const FCCFG_TFCE_PRIORITY: u32 = 0x0010;
pub const FCRTL_XONE: u32 = 0x8000_0000;
pub const FCRTH_FCEN: u32 = 0x8000_0000;
pub const SRRCTL_DROP_EN: u32 = 0x1000_0000;
/// RX packet buffer size, one register per TC.
pub const REG_RXPBSIZE_BASE: u64 = 0x03C00;

/// Pause quanta sent in an XOFF (`IXGBE_DEFAULT_FCPAUSE`).
pub const DEFAULT_FCPAUSE: u16 = 0xFFFF;

/// Flow-control mode (`enum ixgbe_fc_mode`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcMode {
    None,
    /// Honour received pause frames, send none.
    RxPause,
    /// Send pause frames, ignore received ones.
    TxPause,
    Full,
}

impl FcMode {
    pub fn rx_pause(self) -> bool {
        matches!(self, FcMode::RxPause | FcMode::Full)
    }

    pub fn tx_pause(self) -> bool {
        matches!(self, FcMode::TxPause | FcMode::Full)
    }
}

/// Link flow-control state (`struct ixgbe_fc_info`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FcConfig {
    pub requested_mode: FcMode,
    /// The mode in effect after the last resolution.
    pub current_mode: FcMode,
    /// Use the requested mode as is instead of negotiating it.
    pub disable_fc_autoneg: bool,
    pub fc_was_autonegged: bool,
    /// IEEE conformance: no RX-only pause, no 1G AN timeout.
    pub strict_ieee: bool,
    pub pause_time: u16,
    /// XOFF / XON thresholds per TC, in KiB of RX packet buffer.
    pub high_water: [u32; MAX_TRAFFIC_CLASS],
    pub low_water: [u32; MAX_TRAFFIC_CLASS],
}

impl FcConfig {
    /// `ixgbe_sw_init`'s defaults: full pause requested and assumed.
    /// `disable_fc_autoneg` takes Linux's literal initial value, the
    /// result of `ixgbe_device_supports_autoneg_fc`: parts that can
    /// negotiate pause start with negotiation off (the requested mode
    /// applies as is) until it is turned on through
    /// [`set_pause`].
    pub fn new(info: &MacInfo) -> Self {
        Self {
            requested_mode: FcMode::Full,
            current_mode: FcMode::Full,
            disable_fc_autoneg: supports_autoneg_fc(info, None),
            fc_was_autonegged: false,
            strict_ieee: false,
            pause_time: DEFAULT_FCPAUSE,
            high_water: [0; MAX_TRAFFIC_CLASS],
            low_water: [0; MAX_TRAFFIC_CLASS],
        }
    }
}

/// Linux `ixgbe_device_supports_autoneg_fc` for the parts here.
/// `link` is the current (up, speed), when known: SFP+ fiber only
/// negotiates pause at 1G (clause 37), and a down link is assumed
/// able to.
pub fn supports_autoneg_fc(info: &MacInfo, link: Option<(bool, u32)>) -> bool {
    match info.media {
        MediaType::Fiber => match link {
            Some((true, speed)) => speed == link::SPEED_1GB_FULL,
            _ => true,
        },
        MediaType::Backplane => true,
        MediaType::Copper => matches!(
            info.did,
            IXGBE_DEV_82599_T3_LOM | IXGBE_DEV_X540 | IXGBE_DEV_X540_T1
        ),
        _ => false,
    }
}

fn with_bit<T>(reg: T, bit: T, on: bool) -> T
where
    T: core::ops::BitOr<Output = T> + core::ops::BitAnd<Output = T> + core::ops::Not<Output = T>,
{
    if on {
        reg | bit
    } else {
        reg & !bit
    }
}

/// The (symmetric, asymmetric) pause bits to advertise for `mode`.
/// RX-only pause cannot be advertised, so it advertises both and
/// stops sending at resolution.
fn advertised_pause(mode: FcMode) -> (bool, bool) {
    match mode {
        FcMode::None => (false, false),
        FcMode::TxPause => (false, true),
        FcMode::RxPause | FcMode::Full => (true, true),
    }
}

/// Linux `ixgbe_setup_fc_generic`: advertise the requested pause mode.
/// `phy` is the copper PHY (ignored on other media).
pub async fn setup_fc<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    phy: Option<&PhyInfo>,
    fc: &mut FcConfig,
) -> Result<(), LinkError> {
    if fc.strict_ieee && fc.requested_mode == FcMode::RxPause {
        return Err(LinkError::FlowControl);
    }
    let (sym, asm) = advertised_pause(fc.requested_mode);
    let mut reg = match info.media {
        MediaType::Backplane | MediaType::Fiber => bank.read32(REG_PCS1GANA),
        _ => 0,
    };
    reg = with_bit(reg, PCS1GANA_SYM_PAUSE, sym);
    reg = with_bit(reg, PCS1GANA_ASM_PAUSE, asm);
    if info.kind != MacKind::X540 {
        // The MAC advertises clause-37 pause to a 1G partner.
        bank.write32(REG_PCS1GANA, reg);
        let mut lctl = bank.read32(REG_PCS1GLCTL);
        if fc.strict_ieee {
            lctl &= !PCS1GLCTL_AN_1G_TIMEOUT_EN;
        }
        bank.write32(REG_PCS1GLCTL, lctl);
    }
    match (info.media, phy) {
        (MediaType::Backplane, _) => {
            // KX/KX4/KR negotiate pause through AUTOC (clause 73).
            link::prot_autoc_rmw(bank, d, info, |autoc| {
                let autoc = with_bit(autoc, AUTOC_SYM_PAUSE, sym);
                with_bit(autoc, AUTOC_ASM_PAUSE, asm)
            })
            .await
        }
        (MediaType::Copper, Some(p)) if supports_autoneg_fc(info, None) => {
            let Ok(cu) = phy::read_reg(bank, d, info, p.addr, phy::MMD_AN, phy::MDIO_AN_ADVERTISE)
            else {
                return Ok(());
            };
            let cu = with_bit(cu, TAF_SYM_PAUSE, sym);
            let cu = with_bit(cu, TAF_ASM_PAUSE, asm);
            phy::write_reg(
                bank,
                d,
                info,
                p.addr,
                phy::MMD_AN,
                phy::MDIO_AN_ADVERTISE,
                cu,
            )
        }
        _ => Ok(()),
    }
}

/// Linux `ixgbe_negotiate_fc` (IEEE 802.3 Annex 28B resolution).
/// `None` when either side advertised nothing.
#[allow(clippy::too_many_arguments)]
pub fn negotiate_fc(
    requested: FcMode,
    adv: u32,
    lp: u32,
    adv_sym: u32,
    adv_asm: u32,
    lp_sym: u32,
    lp_asm: u32,
) -> Option<FcMode> {
    if adv == 0 || lp == 0 {
        return None;
    }
    let mode = if adv & adv_sym != 0 && lp & lp_sym != 0 {
        // RX-only was requested but could only be advertised as full:
        // stop sending here.
        if requested == FcMode::Full {
            FcMode::Full
        } else {
            FcMode::RxPause
        }
    } else if adv & adv_sym == 0 && adv & adv_asm != 0 && lp & lp_sym != 0 && lp & lp_asm != 0 {
        FcMode::TxPause
    } else if adv & adv_sym != 0 && adv & adv_asm != 0 && lp & lp_sym == 0 && lp & lp_asm != 0 {
        FcMode::RxPause
    } else {
        FcMode::None
    };
    Some(mode)
}

/// `ixgbe_fc_autoneg_fiber`: 1G clause-37 AN must have completed
/// without timing out.
fn autoneg_fiber<B: RegBank>(bank: &mut B, requested: FcMode) -> Option<FcMode> {
    let linkstat = bank.read32(REG_PCS1GLSTA);
    if linkstat & PCS1GLSTA_AN_COMPLETE == 0 || linkstat & PCS1GLSTA_AN_TIMED_OUT != 0 {
        return None;
    }
    negotiate_fc(
        requested,
        bank.read32(REG_PCS1GANA),
        bank.read32(REG_PCS1GANLP),
        PCS1GANA_SYM_PAUSE,
        PCS1GANA_ASM_PAUSE,
        PCS1GANA_SYM_PAUSE,
        PCS1GANA_ASM_PAUSE,
    )
}

/// `ixgbe_fc_autoneg_backplane`: KX AN complete and, on 82599, a
/// partner that negotiates at all.
fn autoneg_backplane<B: RegBank>(
    bank: &mut B,
    info: &MacInfo,
    requested: FcMode,
) -> Option<FcMode> {
    if bank.read32(REG_LINKS) & link::LINKS_KX_AN_COMP == 0 {
        return None;
    }
    if info.kind == MacKind::Mac82599 && bank.read32(REG_LINKS2) & LINKS2_AN_SUPPORTED == 0 {
        return None;
    }
    negotiate_fc(
        requested,
        bank.read32(link::REG_AUTOC),
        bank.read32(link::REG_ANLP1),
        AUTOC_SYM_PAUSE,
        AUTOC_ASM_PAUSE,
        ANLP1_SYM_PAUSE,
        ANLP1_ASM_PAUSE,
    )
}

/// `ixgbe_fc_autoneg_copper`: the PHY's advertisement against the
/// partner's (an unreadable register counts as nothing advertised).
fn autoneg_copper<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    p: &PhyInfo,
    requested: FcMode,
) -> Option<FcMode> {
    let adv =
        phy::read_reg(bank, d, info, p.addr, phy::MMD_AN, phy::MDIO_AN_ADVERTISE).unwrap_or(0);
    let lp = phy::read_reg(bank, d, info, p.addr, phy::MMD_AN, phy::MDIO_AN_LPA).unwrap_or(0);
    negotiate_fc(
        requested,
        u32::from(adv),
        u32::from(lp),
        u32::from(TAF_SYM_PAUSE),
        u32::from(TAF_ASM_PAUSE),
        u32::from(TAF_SYM_PAUSE),
        u32::from(TAF_ASM_PAUSE),
    )
}

/// Linux `ixgbe_fc_autoneg`: resolve `current_mode` for the link
/// (up, speed) just reported, falling back to the requested mode.
pub fn fc_autoneg<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    phy: Option<&PhyInfo>,
    fc: &mut FcConfig,
    link: (bool, u32),
) {
    let mut negotiated = None;
    if !fc.disable_fc_autoneg && link.0 {
        negotiated = match info.media {
            MediaType::Fiber if link.1 == link::SPEED_1GB_FULL => {
                autoneg_fiber(bank, fc.requested_mode)
            }
            MediaType::Backplane => autoneg_backplane(bank, info, fc.requested_mode),
            MediaType::Copper if supports_autoneg_fc(info, Some(link)) => {
                phy.and_then(|p| autoneg_copper(bank, d, info, p, fc.requested_mode))
            }
            _ => None,
        };
    }
    match negotiated {
        Some(mode) => {
            fc.current_mode = mode;
            fc.fc_was_autonegged = true;
        }
        None => {
            fc.current_mode = fc.requested_mode;
            fc.fc_was_autonegged = false;
        }
    }
}

/// Linux `ixgbe_fc_enable_generic`: resolve the mode, then program
/// the pause enables and per-TC thresholds.
pub fn fc_enable<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    phy: Option<&PhyInfo>,
    fc: &mut FcConfig,
    link: (bool, u32),
) -> Result<(), LinkError> {
    if fc.pause_time == 0 {
        return Err(LinkError::FlowControl);
    }
    // A zero low mark floods XOFF. (Checked against the mode in effect
    // before this resolution, as Linux does.)
    for i in 0..MAX_TRAFFIC_CLASS {
        if fc.current_mode.tx_pause()
            && fc.high_water[i] != 0
            && (fc.low_water[i] == 0 || fc.low_water[i] >= fc.high_water[i])
        {
            return Err(LinkError::FlowControl);
        }
    }
    fc_autoneg(bank, d, info, phy, fc, link);
    let mut mflcn = bank.read32(REG_MFLCN) & !(MFLCN_RPFCE_MASK | MFLCN_RFCE);
    let mut fccfg = bank.read32(REG_FCCFG) & !(FCCFG_TFCE_802_3X | FCCFG_TFCE_PRIORITY);
    if fc.current_mode.rx_pause() {
        mflcn |= MFLCN_RFCE;
    }
    if fc.current_mode.tx_pause() {
        fccfg |= FCCFG_TFCE_802_3X;
    }
    // Pause frames are consumed, never passed up.
    mflcn |= MFLCN_DPF;
    bank.write32(REG_MFLCN, mflcn);
    bank.write32(REG_FCCFG, fccfg);
    for i in 0..MAX_TRAFFIC_CLASS {
        let off = 4 * i as u64;
        let fcrth = if fc.current_mode.tx_pause() && fc.high_water[i] != 0 {
            bank.write32(REG_FCRTL_BASE + off, (fc.low_water[i] << 10) | FCRTL_XONE);
            (fc.high_water[i] << 10) | FCRTH_FCEN
        } else {
            bank.write32(REG_FCRTL_BASE + off, 0);
            // With the internal TX switch on, a high mark of the RX
            // buffer less 24 KiB keeps TX moving under heavy RX.
            bank.read32(REG_RXPBSIZE_BASE + off).wrapping_sub(24_576)
        };
        bank.write32(REG_FCRTH_BASE + off, fcrth);
    }
    // Pause time, two TCs per register; refresh at half of it.
    let pause = u32::from(fc.pause_time) * 0x0001_0001;
    for i in 0..MAX_TRAFFIC_CLASS / 2 {
        bank.write32(REG_FCTTV_BASE + 4 * i as u64, pause);
    }
    bank.write32(REG_FCRTV, u32::from(fc.pause_time) / 2);
    Ok(())
}

// ── Thresholds (`ixgbe_type.h` delay model) ────────────────────────

const PFC_D: u32 = 672;
const CABLE_DC: u32 = 5556;
const ID_X540: u32 = 8192 + 2 * 2048 + 25_600;
const ID_82599: u32 = 4096 + 2 * 1024 + 12_800;
const HD: u32 = 6144;
const PCI_DELAY: u32 = 10_000;
/// `IXGBE_ETH_FRAMING`: preamble, SFD and inter-frame gap.
const ETH_FRAMING: u32 = 20;
const ETH_HLEN: u32 = 14;
const ETH_FCS_LEN: u32 = 4;

fn b2bt(bytes: u32) -> u32 {
    bytes * 8
}

fn bt2kb(bits: u32) -> u32 {
    bits.div_ceil(8 * 1024)
}

/// `IXGBE_DV` / `IXGBE_DV_X540`: bit times the partner may still send
/// after we cross the XOFF mark.
fn delay_value(kind: MacKind, max_frame_link: u32, max_frame_tc: u32) -> u32 {
    let id = if kind == MacKind::X540 {
        ID_X540
    } else {
        ID_82599
    };
    (36 * (b2bt(max_frame_link) + PFC_D + 2 * CABLE_DC + 2 * id + HD) / 25 + 1)
        + 2 * b2bt(max_frame_tc)
}

/// `IXGBE_LOW_DV` / `IXGBE_LOW_DV_X540`.
fn low_delay_value(kind: MacKind, max_frame_tc: u32) -> u32 {
    let x540 = 2 * b2bt(max_frame_tc) + (36 * PCI_DELAY / 25) + 1;
    if kind == MacKind::X540 {
        x540
    } else {
        2 * x540
    }
}

/// Linux `ixgbe_pbthresh_setup` (`ixgbe_hpbthresh` /
/// `ixgbe_lpbthresh`): XOFF and XON marks for `num_tc` TCs at `mtu`,
/// given each TC's RX packet buffer (`rx_pb_kb`). SR-IOV's loopback
/// switch adds a frame of latency. The `bool` reports a buffer too
/// small for the headroom (Linux warns; the mark is then the frame
/// size plus one, as Linux sets it).
pub fn watermarks(
    kind: MacKind,
    mtu: u32,
    num_tc: usize,
    rx_pb_kb: &[u32; MAX_TRAFFIC_CLASS],
    sriov: bool,
) -> ([u32; MAX_TRAFFIC_CLASS], [u32; MAX_TRAFFIC_CLASS], bool) {
    let num_tc = num_tc.clamp(1, MAX_TRAFFIC_CLASS);
    let mut high = [0u32; MAX_TRAFFIC_CLASS];
    let mut low = [0u32; MAX_TRAFFIC_CLASS];
    let mut short = false;
    let frame_link = mtu + ETH_HLEN + ETH_FCS_LEN + ETH_FRAMING;
    let frame_tc = mtu + ETH_HLEN + ETH_FCS_LEN;
    for i in 0..num_tc {
        let mut dv = delay_value(kind, frame_link, frame_link);
        if sriov {
            dv += b2bt(frame_link);
        }
        let marker = i64::from(rx_pb_kb[i]) - i64::from(bt2kb(dv));
        high[i] = if marker < 0 {
            short = true;
            frame_link + 1
        } else {
            marker as u32
        };
        low[i] = bt2kb(low_delay_value(kind, frame_tc));
        if low[i] > high[i] {
            low[i] = 0;
        }
    }
    (high, low, short)
}

/// Logged when [`watermarks`] finds a packet buffer too small for the
/// XOFF headroom (`ixgbe_hpbthresh`).
pub const PB_HEADROOM_MSG: &str = "Packet Buffer can not provide enough headroom to support \
    flow control. Decrease MTU or number of traffic classes";

/// Linux `ixgbe_set_rx_drop_en`: drop on a full RX ring (instead of
/// backing up the packet buffer) under SR-IOV, or with several RX
/// queues and no TX pause or PFC to relieve them.
pub fn set_rx_drop_en<B: RegBank>(
    bank: &mut B,
    num_rx: usize,
    vfs: bool,
    tx_pause: bool,
    pfc: bool,
) {
    let drop = vfs || (num_rx > 1 && !tx_pause && !pfc);
    for q in 0..num_rx {
        if let Some(r) = rx_queue_regs(q) {
            let v = bank.read32(r.srrctl);
            bank.write32(r.srrctl, with_bit(v, SRRCTL_DROP_EN, drop));
        }
    }
}

/// What link flow control depends on outside the link state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FcEnv {
    pub mtu: u32,
    /// Traffic classes (DCB), 1 without DCB.
    pub num_tc: usize,
    pub num_rx: usize,
    pub sriov: bool,
    /// DCB priority flow control is on: link pause stays off.
    pub pfc: bool,
}

/// The flow-control half of `ixgbe_watchdog_update_link`: once per
/// link-up (unless PFC owns pause), compute the thresholds, resolve
/// and enable pause, and set the RX drop policy. The bool reports a
/// packet buffer too small for the XOFF headroom.
pub fn on_link_change<B: RegBank, D: Delay>(
    bank: &mut B,
    d: &mut D,
    info: &MacInfo,
    state: &mut LinkState,
    env: &FcEnv,
) -> bool {
    if !state.link_up {
        state.fc_applied = false;
        return false;
    }
    if state.fc_applied || info.kind == MacKind::Other {
        return false;
    }
    state.fc_applied = true;
    if env.pfc {
        return false;
    }
    let pb: [u32; MAX_TRAFFIC_CLASS] =
        core::array::from_fn(|i| bank.read32(REG_RXPBSIZE_BASE + 4 * i as u64) >> 10);
    let (high, low, short) = watermarks(info.kind, env.mtu, env.num_tc, &pb, env.sriov);
    state.fc.high_water = high;
    state.fc.low_water = low;
    let phy = state.phy;
    let link = (state.link_up, state.link_speed);
    // Linux ignores the result: invalid marks leave pause as it was.
    let _ = fc_enable(bank, d, info, phy.as_ref(), &mut state.fc, link);
    set_rx_drop_en(
        bank,
        env.num_rx,
        env.sriov,
        state.fc.current_mode.tx_pause(),
        env.pfc,
    );
    short
}

/// Pause settings as ethtool reports and takes them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PauseParams {
    pub autoneg: bool,
    pub rx_pause: bool,
    pub tx_pause: bool,
}

/// Linux `ixgbe_get_pauseparam`.
pub fn get_pause(info: &MacInfo, fc: &FcConfig, link: Option<(bool, u32)>) -> PauseParams {
    PauseParams {
        autoneg: supports_autoneg_fc(info, link) && !fc.disable_fc_autoneg,
        rx_pause: fc.current_mode.rx_pause(),
        tx_pause: fc.current_mode.tx_pause(),
    }
}

/// Linux `ixgbe_set_pauseparam`: the configuration `p` asks for, or
/// `FlowControl` when the part cannot negotiate pause. Negotiation
/// always requests full pause.
pub fn set_pause(
    info: &MacInfo,
    fc: &FcConfig,
    p: PauseParams,
    link: Option<(bool, u32)>,
) -> Result<FcConfig, LinkError> {
    if p.autoneg && !supports_autoneg_fc(info, link) {
        return Err(LinkError::FlowControl);
    }
    let mut n = *fc;
    n.disable_fc_autoneg = !p.autoneg;
    n.requested_mode = if (p.rx_pause && p.tx_pause) || p.autoneg {
        FcMode::Full
    } else if p.rx_pause {
        FcMode::RxPause
    } else if p.tx_pause {
        FcMode::TxPause
    } else {
        FcMode::None
    };
    Ok(n)
}
