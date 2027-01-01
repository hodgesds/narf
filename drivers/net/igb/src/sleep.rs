// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/igb/. See LICENSES.md.

//! How an igb port goes to sleep and what may wake it, for the built-in
//! driver and for `igb.ko`.
//!
//! Linux `igb_init_wol` / `__igb_shutdown` / the resume's WUS drain
//! (igb_main.c) and `igb_get_wol` / `igb_set_wol` (igb_ethtool.c). WUC arms
//! PME, WUFC selects the wake filters, WUS reports which filter fired
//! (write-1-to-clear; Linux clears it with ~0 on resume). Bring-up arms
//! nothing: [`suspend_plan`] programs WUC and WUFC from
//! [`wol_suspend_program`]. Probe asks `nvm::wol_board` whether the port can
//! wake at all, and ethtool changes the filters.

#[cfg(feature = "module")]
use crate::platform::wake;
#[cfg(feature = "builtin")]
use crate::wake;

/// 82576.
pub const IGB_82576: u16 = 0x10C9;
/// 82576 with NS clock.
pub const IGB_82576_NS: u16 = 0x150A;
/// I350 Copper.
pub const IGB_I350_COPPER: u16 = 0x1521;

// ── Registers that both builds program ──────────────────────────────

pub const REG_CTRL: u64 = 0x0000;
/// MDIC — MDI Control register (PHY register access via MDIO).
pub const REG_MDIC: u64 = 0x0020;
/// IMC — Interrupt Mask Clear (write-1-to-clear).
/// Linux: e1000_regs.h E1000_IMC = 0x000D8.
pub const REG_IMC: u64 = 0x00D8;
/// Extended MSI-X interrupt mask clear.
pub const REG_EIMC: u64 = 0x1528;
pub const REG_RCTL: u64 = 0x0100;
pub const REG_TCTL: u64 = 0x0400;
/// Per-queue RX DMA control — queue 0.
/// Linux: drivers/net/ethernet/intel/igb/e1000_regs.h E1000_RXDCTL.
pub const REG_RXDCTL0: u64 = 0x2828;
/// Per-queue TX DMA control — queue 0.
/// Linux: drivers/net/ethernet/intel/igb/e1000_regs.h E1000_TXDCTL.
pub const REG_TXDCTL0: u64 = 0x3828;

// MDIC (PHY access). opcode: 01=write. PHY addr 1 (internal).
pub const MDIC_PHY_ADDR: u32 = 1 << 21; // phyaddr = 1 at bits[25:21]
pub const MDIC_OP_WRITE: u32 = 0b01 << 26;
pub const MDIC_READY: u32 = 1 << 28;
// PHY BMCR (reg 0): autoneg enable + restart kicks QEMU igb's PHY to
// complete negotiation and raise BMSR link status → STATUS.LU.
pub const PHY_BMCR: u32 = 0;
pub const PHY_BMCR_ANENABLE: u16 = 0x1000;
pub const PHY_BMCR_ANRESTART: u16 = 0x0200;
/// PHY BMCR power-down bit (IEEE 802.3 clause 22, bit 11).
pub const PHY_BMCR_PWRDOWN: u16 = 0x0800;

pub const TCTL_PSP: u32 = 1 << 3;
pub const RCTL_EN: u32 = 1 << 1;
pub const RCTL_UPE: u32 = 1 << 3; // Unicast promiscuous.
pub const RCTL_MPE: u32 = 1 << 4; // Multicast promiscuous.
/// Long packet enable (Linux `E1000_RCTL_LPE` 0x20). Without it the
/// MAC drops every frame over 1522 bytes regardless of RLPML; Linux
/// `igb_setup_rctl` sets it unconditionally and lets RLPML bound the
/// accepted size, which is what every receive-enabled RCTL word here
/// does too.
pub const RCTL_LPE: u32 = 1 << 5;
pub const RCTL_BAM: u32 = 1 << 15; // Broadcast accept.
pub const RCTL_SECRC: u32 = 1 << 26; // Strip Ethernet CRC.

/// RCTL word for a WoL-armed suspend: the bring-up receive value,
/// kept so wake filtering still receives.
pub const RCTL_SUSPEND_ARMED: u32 =
    RCTL_EN | RCTL_BAM | RCTL_UPE | RCTL_MPE | RCTL_LPE | RCTL_SECRC;
/// RCTL word for an unarmed suspend: receive DMA stopped.
pub const RCTL_SUSPEND_OFF: u32 = RCTL_BAM | RCTL_UPE | RCTL_MPE | RCTL_SECRC;
/// TCTL word for suspend: transmit DMA stopped, PSP kept.
pub const TCTL_SUSPEND_OFF: u32 = TCTL_PSP;

// ── Wake-on-LAN ─────────────────────────────────────────────────────

/// WUC — Wakeup Control.
pub const REG_WUC: u64 = 0x5800;
/// WUFC — Wakeup Filter Control.
pub const REG_WUFC: u64 = 0x5808;
/// WUS — Wakeup Status (W1C).
pub const REG_WUS: u64 = 0x5810;
/// WUC PME enable (Linux E1000_WUC_PME_EN).
pub const WUC_PME_EN: u32 = 0x0000_0002;
/// CTRL bit: advertise D3 wake capability (Linux E1000_CTRL_ADVD3WUC).
pub const CTRL_ADVD3WUC: u32 = 0x0010_0000;
/// WUFC/WUS filter bits (Linux E1000_WUFC_* / E1000_WUS_*).
pub const WUFC_LNKC: u32 = 0x0000_0001;
pub const WUFC_MAG: u32 = 0x0000_0002;
pub const WUFC_EX: u32 = 0x0000_0004;
pub const WUFC_MC: u32 = 0x0000_0008;
pub const WUFC_BC: u32 = 0x0000_0010;
/// WUS directed-packet bits (Linux E1000_WUS_ARPD/IPV4/IPV6/NSD).
pub const WUS_ARPD: u32 = 0x0000_0020;
pub const WUS_IPV4: u32 = 0x0000_0040;
pub const WUS_IPV6: u32 = 0x0000_0080;
pub const WUS_NSD: u32 = 0x0000_0400;
/// WUS bits that mean a wake packet was delivered to the host
/// (Linux WAKE_PKT_WUS: EX | ARPD | IPV4 | IPV6 | NSD).
pub const WUS_WAKE_PKT: u32 = WUFC_EX | WUS_ARPD | WUS_IPV4 | WUS_IPV6 | WUS_NSD;
/// EEPROM APME bit (Linux IGB_EEPROM_APME = 0x0400): set in NVM init
/// control word 3 when the part may wake the system.
pub const EEPROM_APME: u16 = 0x0400;

/// Wake filters a caller may arm, mirroring Linux's `adapter->wol`
/// WUFC word without exposing raw bit positions to callers.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WolFilters {
    pub link_change: bool,
    pub magic: bool,
    pub directed_exact: bool,
    pub multicast: bool,
    pub broadcast: bool,
}

impl WolFilters {
    /// Every `WAKE_*` option that has a filter.
    pub const ALL_WOLOPTS: u32 =
        wake::WAKE_PHY | wake::WAKE_UCAST | wake::WAKE_MCAST | wake::WAKE_BCAST | wake::WAKE_MAGIC;

    /// The filters for `ethtool_wolinfo.wolopts`. `None` when an option has
    /// none.
    pub const fn from_wolopts(wolopts: u32) -> Option<Self> {
        if wolopts & !Self::ALL_WOLOPTS != 0 {
            return None;
        }
        Some(Self {
            link_change: wolopts & wake::WAKE_PHY != 0,
            magic: wolopts & wake::WAKE_MAGIC != 0,
            directed_exact: wolopts & wake::WAKE_UCAST != 0,
            multicast: wolopts & wake::WAKE_MCAST != 0,
            broadcast: wolopts & wake::WAKE_BCAST != 0,
        })
    }

    /// The filters as `ethtool_wolinfo.wolopts`.
    pub const fn wolopts(&self) -> u32 {
        (if self.link_change { wake::WAKE_PHY } else { 0 })
            | (if self.magic { wake::WAKE_MAGIC } else { 0 })
            | (if self.directed_exact {
                wake::WAKE_UCAST
            } else {
                0
            })
            | (if self.multicast { wake::WAKE_MCAST } else { 0 })
            | (if self.broadcast { wake::WAKE_BCAST } else { 0 })
    }

    /// Magic-packet-only, Linux's default when WoL is supported.
    pub const fn magic_only() -> Self {
        Self {
            link_change: false,
            magic: true,
            directed_exact: false,
            multicast: false,
            broadcast: false,
        }
    }

    /// Encode as a WUFC word.
    pub const fn to_wufc(&self) -> u32 {
        (if self.link_change { WUFC_LNKC } else { 0 })
            | (if self.magic { WUFC_MAG } else { 0 })
            | (if self.directed_exact { WUFC_EX } else { 0 })
            | (if self.multicast { WUFC_MC } else { 0 })
            | (if self.broadcast { WUFC_BC } else { 0 })
    }

    /// Decode a WUFC word (unknown bits are dropped).
    pub const fn from_wufc(word: u32) -> Self {
        Self {
            link_change: word & WUFC_LNKC != 0,
            magic: word & WUFC_MAG != 0,
            directed_exact: word & WUFC_EX != 0,
            multicast: word & WUFC_MC != 0,
            broadcast: word & WUFC_BC != 0,
        }
    }
}

/// Whether WoL is supported, from Linux `igb_init_wol`'s two main
/// gates: port A supports wake by default, other ports need the NVM
/// APME bit, and the platform must be able to wake at all
/// (`device_can_wakeup`). NOT encoded here: the fiber/quad-port
/// special cases (dual-fiber port B, quad-copper non-A ports), which
/// need multi-port topology the NARF probe does not track — a caller
/// with that topology must clear support explicitly. When this
/// returns true, Linux's default armed filter is magic-only.
pub fn wol_supported(port_is_a: bool, eeprom_apme: bool, device_can_wakeup: bool) -> bool {
    (port_is_a || eeprom_apme) && device_can_wakeup
}

/// Suspend-time WoL programming, from Linux `__igb_shutdown`: the
/// runtime-suspend path arms link-change only; the system-suspend
/// path arms the caller's filters, except link-change is dropped when
/// the link is already up (an up link cannot be a wake event). When
/// the resulting filter word is zero, WUC/WUFC are both cleared and
/// the link is powered down instead of armed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WolSuspendProgram {
    /// Set CTRL.ADVD3WUC when arming.
    pub advd3wuc: bool,
    /// Value for WUC (PME_EN when arming, 0 otherwise).
    pub wuc: u32,
    /// Value for WUFC (the armed filters, or 0).
    pub wufc: u32,
    /// Power the link down (true only when nothing is armed).
    pub power_down_link: bool,
}

/// Compute the suspend-time WoL program. `runtime` selects the
/// runtime-suspend filter (link-change only); otherwise the caller's
/// filters apply, minus link-change when `link_up`.
pub fn wol_suspend_program(filters: WolFilters, link_up: bool, runtime: bool) -> WolSuspendProgram {
    let mut wufc = if runtime {
        WUFC_LNKC
    } else {
        filters.to_wufc()
    };
    if link_up {
        wufc &= !WUFC_LNKC;
    }
    if wufc != 0 {
        WolSuspendProgram {
            advd3wuc: true,
            wuc: WUC_PME_EN,
            wufc,
            power_down_link: false,
        }
    } else {
        WolSuspendProgram {
            advd3wuc: false,
            wuc: 0,
            wufc: 0,
            power_down_link: true,
        }
    }
}

/// Whether a WUS word reports a delivered wake packet.
pub const fn wus_delivered_wake_packet(wus: u32) -> bool {
    wus & WUS_WAKE_PKT != 0
}

/// WUS clear word: WUS is write-1-to-clear, and Linux clears all
/// pending status with ~0 on resume.
pub const fn wus_clear_word() -> u32 {
    !0u32
}

// ── The suspend program ─────────────────────────────────────────────

/// Minimal register-bank abstraction so the register conversation
/// can be exercised against a fake bank in fixtures and against
/// real MMIO in each build of the driver. All access is
/// through `&self` (igc shape): the live bank's MMIO handle is
/// `Copy`-like and the fixture bank uses interior mutability, so
/// a wait predicate can read the bank it polls.
pub trait RegBank {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);
    /// Bounded wait for `ready` to become true. Live banks spin
    /// to the deadline; fixtures evaluate the predicate once
    /// (the fake models the device acking on the command write).
    fn wait(&self, us: u64, ready: impl FnMut() -> bool) -> bool;
}

/// MDIC PHY write over the bank: command word, then a bounded
/// wait for the transaction to retire (READY set). QEMU
/// completes synchronously; a short bounded spin covers real
/// silicon. The fixture bank models the synchronous completion,
/// so the wait returns at once there.
pub fn phy_write(bank: &impl RegBank, reg: u32, data: u16) {
    let cmd = (data as u32) | ((reg & 0x1F) << 16) | MDIC_PHY_ADDR | MDIC_OP_WRITE;
    bank.write32(REG_MDIC, cmd);
    let _ = bank.wait(10_000, || bank.read32(REG_MDIC) & MDIC_READY != 0);
}

/// Suspend register program (Linux `igb_suspend` order): mask
/// legacy + extended interrupts, disable the queue-0 DMA
/// engines, then arm WoL or stop DMA and power the PHY down.
/// Transmit DMA stops in both branches (`__igb_close` has
/// already stopped the TX unit before Linux arms wake
/// filtering); only the receive side differs. The RCTL word
/// keeps the programmed BSIZE (issue #802): the caller passes
/// `rctl_bsize` for its stored MTU so suspend preserves the
/// jumbo program for resume.
pub fn suspend_plan(bank: &impl RegBank, program: &WolSuspendProgram, rctl_bsize: u32) {
    bank.write32(REG_IMC, !0u32);
    bank.write32(REG_EIMC, !0u32);
    bank.write32(REG_TXDCTL0, 0);
    bank.write32(REG_RXDCTL0, 0);
    bank.write32(REG_TCTL, TCTL_SUSPEND_OFF);
    if program.wufc != 0 {
        bank.write32(REG_RCTL, RCTL_SUSPEND_ARMED | rctl_bsize);
        let ctrl = bank.read32(REG_CTRL);
        bank.write32(REG_CTRL, ctrl | CTRL_ADVD3WUC);
        bank.write32(REG_WUC, program.wuc);
        bank.write32(REG_WUFC, program.wufc);
    } else {
        bank.write32(REG_WUC, 0);
        bank.write32(REG_WUFC, 0);
        bank.write32(REG_RCTL, RCTL_SUSPEND_OFF | rctl_bsize);
        phy_write(bank, PHY_BMCR, PHY_BMCR_PWRDOWN);
    }
}
