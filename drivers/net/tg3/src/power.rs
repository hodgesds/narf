// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001, 2002, 2003, 2004 David S. Miller (davem@redhat.com)
// Copyright (C) 2001, 2002, 2003 Jeff Garzik (jgarzik@pobox.com)
// Copyright (C) 2004 Sun Microsystems Inc.
// Copyright (C) 2005-2016 Broadcom Corporation.
// Copyright (C) 2016-2017 Broadcom Limited.
// Linux sources for portions of this file:
// - drivers/net/ethernet/broadcom/tg3.c (GPL-2.0-only)
// - drivers/net/ethernet/broadcom/tg3.h (GPL-2.0-only)
//   Derived work from Linux v7.4. Modified for NARF. See LICENSES.md.

//! The system sleep of the tg3 and its Wake-on-LAN: `tg3_suspend`,
//! `tg3_power_down_prepare`, `tg3_resume`, `tg3_get_wol` and `tg3_set_wol`.
//!
//! The claimed chips have no CPMU, no APE and one port, so the steps for
//! those are not here. The bus puts the function into D3 afterwards and arms
//! its PME when the driver has set `device_set_wakeup_enable`.

use super::*;

const WAKE_MAGIC: u32 = 1 << 5;
const EINVAL: i32 = -22;

const CLOCK_CTRL_ALTCLK: u32 = 0x0000_1000;
const MAC_MODE_MAGIC_PKT_ENABLE: u32 = 0x0004_0000;
const MAC_MODE_KEEP_FRAME_IN_WOL: u32 = 0x0100_0000;
const NIC_SRAM_FW_ASF_STATUS_MBOX: u32 = 0x0c00;
const NIC_SRAM_WOL_MBOX: u32 = 0x0d30;
/// `WOL_SIGNATURE | WOL_DRV_STATE_SHUTDOWN | WOL_DRV_WOL | WOL_SET_MAGIC_PKT`.
const WOL_MBOX_SHUTDOWN: u32 = 0x474c_0000 | 0x1 | 0x2 | 0x4;
const MII_TG3_EXT_CTRL: u32 = 0x10;
const EXT_CTRL_FORCE_LED_OFF: u16 = 0x0008;
const AUXCTL_PCTL_WOL_EN: u16 = 0x0008;
const AUXCTL_PCTL_100TX_LPWR: u16 = 0x0010;
const AUXCTL_PCTL_SPR_ISOLATE: u16 = 0x0020;
const AUXCTL_PCTL_CL_AB_TXDAC: u16 = 0x0040;
const AUXCTL_PCTL_VREG_11V: u16 = 0x0180;
const BMCR_PDOWN: u16 = 0x0800;
/// `TG3_GRC_LCLCTL_PWRSW_DELAY`.
const PWRSW_DELAY_US: u64 = 100;
/// `tg3_chip_rev` of the 5750 Ax and Bx.
const CHIPREV_5750_AX: u32 = 0x40;
const CHIPREV_5750_BX: u32 = 0x41;
/// The PLL register that Linux names by its number alone.
const REG_5750_PLL: u64 = 0x7d00;
const RX_CPU_MODE: u64 = 0x5000;
const RX_CPU_STATE: u64 = 0x5004;
const CPU_MODE_HALT: u32 = 0x0000_0400;
const SWARB_REQ_CLR0: u32 = 0x0000_0010;

impl Tg3 {
    /// `tg3_suspend`.
    pub fn power_off(&self) {
        let mut hw = self.hw.lock();
        if !self.leave_rings() {
            return;
        }
        // The chip that does not stop is reset on the way back.
        let _ = self.halt(&mut hw, Kind::Shutdown);
        hw.init_complete = false;
        self.power_down_prepare(&mut hw);
    }

    /// `tg3_resume`: the whole bring-up with empty rings.
    pub fn power_on(&self) -> Result<(), i32> {
        let mut hw = self.hw.lock();
        self.needs_reset.store(false, Ordering::Release);
        self.irq_off.store(false, Ordering::Release);
        hw.init_complete = true;
        if let Err(error) = self.init_hw(&mut hw, !self.board.keep_link) {
            log!("tg3: no restart after a sleep; interface down");
            self.disable_ints(&mut hw);
            self.state.store(FAILED, Ordering::Release);
            return Err(error);
        }
        self.state.store(RUNNING, Ordering::Release);
        self.start_ints(&mut hw);
        Ok(())
    }

    /// `tg3_power_down_prepare`.
    fn power_down_prepare(&self, hw: &mut Hw) {
        let io = &self.io;
        let wake = self.wol.load(Ordering::Acquire);
        // tg3_enable_register_access.
        let _ = io.cfg_write(TG3PCI_MISC_HOST_CTRL, self.misc_host_ctrl);
        let misc = io.r32(REG_MISC_HOST_CTRL);
        io.w32(REG_MISC_HOST_CTRL, misc | MISC_HOST_CTRL_MASK_PCI_INT);
        self.setup_phy(hw, true);
        if !hw.asf {
            // The bootcode says that it is through.
            for _ in 0..200 {
                if io.mem_read(NIC_SRAM_FW_ASF_STATUS_MBOX) == !NIC_SRAM_FIRMWARE_MBOX_MAGIC1 {
                    break;
                }
                udelay(1000);
            }
        }
        io.mem_write(NIC_SRAM_WOL_MBOX, WOL_MBOX_SHUTDOWN);
        if wake {
            let _ = io.auxctl_write(
                AUXCTL_SHDWSEL_PWRCTL,
                AUXCTL_PCTL_WOL_EN | AUXCTL_PCTL_100TX_LPWR | AUXCTL_PCTL_CL_AB_TXDAC,
            );
            udelay(40);
            let mut mac_mode = if self.board.keep_link && hw.speed == 1000 {
                MAC_MODE_PORT_MODE_GMII
            } else {
                MAC_MODE_PORT_MODE_MII
            };
            mac_mode |= MAC_MODE_MAGIC_PKT_ENABLE;
            if hw.asf {
                mac_mode |= MAC_MODE_KEEP_FRAME_IN_WOL;
            }
            io.w32_f(MAC_MODE, mac_mode);
            udelay(100);
            io.w32_f(MAC_RX_MODE, RX_MODE_ENABLE);
            udelay(10);
        }
        if !hw.asf {
            let clock = hw.pci_clock_ctrl | CLOCK_CTRL_625_CORE;
            io.w32_wait_f(REG_CLOCK_CTRL, clock, 40);
            io.w32_wait_f(REG_CLOCK_CTRL, clock | CLOCK_CTRL_ALTCLK, 40);
            if !wake {
                self.power_down_phy();
            }
        }
        self.frob_aux_power(hw, wake || hw.asf);
        if matches!(self.chip.rev_id >> 8, CHIPREV_5750_AX | CHIPREV_5750_BX) {
            self.settle_pll(hw);
        }
        self.sig_post_reset(hw, Kind::Shutdown);
    }

    /// `tg3_power_down_phy` with `do_low_power`.
    fn power_down_phy(&self) {
        if self.board.keep_link {
            return;
        }
        let io = &self.io;
        let _ = io.writephy(MII_TG3_EXT_CTRL, EXT_CTRL_FORCE_LED_OFF);
        let _ = io.auxctl_write(
            AUXCTL_SHDWSEL_PWRCTL,
            AUXCTL_PCTL_100TX_LPWR | AUXCTL_PCTL_SPR_ISOLATE | AUXCTL_PCTL_VREG_11V,
        );
        let _ = io.writephy(MII_BMCR, BMCR_PDOWN);
    }

    /// `tg3_frob_aux_power`: an add-in card chooses its supply with the GPIOs.
    fn frob_aux_power(&self, hw: &Hw, need_vaux: bool) {
        if !self.board.is_nic {
            return;
        }
        let gpio = |bits: u32| {
            self.io
                .w32_wait_f(GRC_LOCAL_CTRL, hw.grc_local_ctrl | bits, PWRSW_DELAY_US);
        };
        if !need_vaux {
            // tg3_pwrsrc_die_with_vmain.
            gpio(GRC_LCLCTRL_GPIO_OE1 | GRC_LCLCTRL_GPIO_OUTPUT1);
            gpio(GRC_LCLCTRL_GPIO_OE1);
            gpio(GRC_LCLCTRL_GPIO_OE1 | GRC_LCLCTRL_GPIO_OUTPUT1);
            return;
        }
        // tg3_pwrsrc_switch_to_vaux. A 5753 and its kin cannot use GPIO 2.
        let oe2 = if self.board.no_gpio2 {
            0
        } else {
            GRC_LCLCTRL_GPIO_OE2
        };
        let output2 = if self.board.no_gpio2 {
            0
        } else {
            GRC_LCLCTRL_GPIO_OUTPUT2
        };
        let bits = GRC_LCLCTRL_GPIO_OE0 | GRC_LCLCTRL_GPIO_OE1 | oe2 | GRC_LCLCTRL_GPIO_OUTPUT1;
        gpio(bits | output2);
        gpio(bits | output2 | GRC_LCLCTRL_GPIO_OUTPUT0);
        if !self.board.no_gpio2 {
            gpio(bits | GRC_LCLCTRL_GPIO_OUTPUT0);
        }
    }

    /// The end of `tg3_power_down_prepare` for a 5750 Ax or Bx: "Workaround
    /// for unstable PLL clock".
    fn settle_pll(&self, hw: &Hw) {
        let io = &self.io;
        let value = io.r32(REG_5750_PLL);
        io.w32(
            REG_5750_PLL,
            value & !(1 << 16 | 1 << 4 | 1 << 2 | 1 << 1 | 1),
        );
        if hw.asf {
            return;
        }
        let locked = self.nvram_lock();
        // tg3_halt_cpu(tp, RX_CPU_BASE).
        let mut halted = false;
        for _ in 0..10_000 {
            io.w32(RX_CPU_STATE, u32::MAX);
            io.w32(RX_CPU_MODE, CPU_MODE_HALT);
            if io.r32(RX_CPU_MODE) & CPU_MODE_HALT != 0 {
                halted = true;
                break;
            }
        }
        io.w32(RX_CPU_STATE, u32::MAX);
        io.w32_f(RX_CPU_MODE, CPU_MODE_HALT);
        udelay(10);
        if halted {
            // The firmware's own claim on the NVRAM.
            io.w32(NVRAM_SWARB, SWARB_REQ_CLR0);
        }
        if locked {
            // tg3_nvram_unlock.
            io.w32_f(NVRAM_SWARB, SWARB_REQ_CLR1);
        }
    }

    /// `tg3_get_wol`: the supported and the armed options.
    pub fn wol_options(&self) -> (u32, u32) {
        let option = |on: &AtomicBool| {
            if on.load(Ordering::Acquire) {
                WAKE_MAGIC
            } else {
                0
            }
        };
        (option(&self.can_wake), option(&self.wol))
    }

    /// `tg3_set_wol`. Returns whether the function may wake the system.
    pub fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        let magic = wolopts & WAKE_MAGIC != 0;
        if wolopts & !WAKE_MAGIC != 0 || (magic && !self.can_wake.load(Ordering::Acquire)) {
            return Err(EINVAL);
        }
        let wake = self.io.host.set_wake(magic);
        self.wol.store(wake, Ordering::Release);
        Ok(wake)
    }
}
