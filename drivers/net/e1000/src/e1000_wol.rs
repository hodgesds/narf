// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 1999 - 2006 Intel Corporation.
// Linux sources for portions of this file:
// - drivers/net/ethernet/intel/e1000/e1000_main.c (GPL-2.0)
// - drivers/net/ethernet/intel/e1000/e1000_ethtool.c (GPL-2.0)
// - drivers/net/ethernet/intel/e1000/e1000_hw.c (GPL-2.0)
//   Derived work from Linux v7.4. Modified for NARF. See LICENSES.md.

//! Wake-on-LAN of a classic 8254x: what its serial EEPROM says at probe, and
//! the registers of `__e1000_shutdown`. The built-in driver and `e1000.ko` use
//! it.
//!
//! The parts with management firmware that Linux handles there (82541 and
//! 82547) are not bound here.

use super::{
    E1000_DEV_82544GC, E1000_DEV_82545EM, RCTL_EN, RCTL_MPE, REG_CTRL, REG_RCTL, REG_STATUS,
};
use crate::wake::{WAKE_BCAST, WAKE_MAGIC, WAKE_MCAST, WAKE_PHY, WAKE_UCAST};

pub(super) const REG_WUC: u64 = 0x05800;
pub(super) const REG_WUFC: u64 = 0x05808;
pub(super) const REG_WUS: u64 = 0x05810;
pub const WUC_PME_EN: u32 = 0x0002;
/// Bits of `WUFC` and `WUS`.
pub const WUFC_LNKC: u32 = 0x0001;
pub const WUFC_MAG: u32 = 0x0002;
pub const WUFC_EX: u32 = 0x0004;
pub const WUFC_MC: u32 = 0x0008;
pub const WUFC_BC: u32 = 0x0010;
/// The options of ethtool and the filters behind them.
const FILTERS: [(u32, u32); 5] = [
    (WAKE_UCAST, WUFC_EX),
    (WAKE_MCAST, WUFC_MC),
    (WAKE_BCAST, WUFC_BC),
    (WAKE_MAGIC, WUFC_MAG),
    (WAKE_PHY, WUFC_LNKC),
];
/// The options that every part with Wake-on-LAN has.
pub(super) const WAKE_FRAMES: u32 = WAKE_UCAST | WAKE_MCAST | WAKE_BCAST | WAKE_MAGIC;

const REG_EECD: u64 = 0x00010;
/// The pins of the EEPROM: clock, chip select, data in and data out.
const EECD_SK: u32 = 0x0001;
const EECD_CS: u32 = 0x0002;
const EECD_DI: u32 = 0x0004;
const EECD_DO: u32 = 0x0008;
const EECD_REQ: u32 = 0x0040;
const EECD_GNT: u32 = 0x0080;
/// The EEPROM has 256 words, not 64.
const EECD_SIZE: u32 = 0x0200;
const EEPROM_GRANT_ATTEMPTS: usize = 1000;
/// `eeprom->delay_usec` and `eeprom->opcode_bits` of a Microwire EEPROM.
const EEPROM_DELAY_US: u64 = 50;
const EEPROM_OPCODE_BITS: u32 = 3;
const EEPROM_READ_OPCODE: u16 = 0x6;
const EEPROM_INIT_CONTROL2: u16 = 0x0F;
const EEPROM_INIT_CONTROL3_PORT_A: u16 = 0x24;
const EEPROM_82544_APM: u16 = 0x0004;
const EEPROM_APME: u16 = 0x0400;

const STATUS_FUNC_1: u32 = 0x0000_0004;
const CTRL_ADVD3WUC: u32 = 0x0010_0000;
const CTRL_EN_PHY_PWR_MGMT: u32 = 0x0020_0000;

/// The filters of the options `wolopts`.
pub(super) fn filters(wolopts: u32) -> u32 {
    let chosen = FILTERS.iter().filter(|(option, _)| wolopts & option != 0);
    chosen.fold(0u32, |wufc, (_, filter)| wufc | filter)
}

/// The options of the filters `wufc`.
pub(super) fn options(wufc: u32) -> u32 {
    let armed = FILTERS.iter().filter(|(_, filter)| wufc & filter != 0);
    armed.fold(0u32, |wolopts, (option, _)| wolopts | option)
}

/// What this file needs of a device.
pub(super) trait Registers {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);
    fn delay_us(&self, us: u64);
}

#[cfg(feature = "builtin")]
impl Registers for super::sleep::Bars<'_> {
    fn read32(&self, offset: u64) -> u32 {
        super::sleep::Regs::read32(self, offset)
    }
    fn write32(&self, offset: u64, value: u32) {
        super::sleep::Regs::write32(self, offset, value);
    }
    fn delay_us(&self, us: u64) {
        super::sleep::Regs::delay_us(self, us);
    }
}

/// A classic 8254x, as far as it wakes the machine.
#[derive(Debug)]
pub(super) struct Classic<R: Registers> {
    pub(super) regs: R,
    pub(super) did: u16,
}

impl<R: Registers> Classic<R> {
    /// Write the pins and give the EEPROM its time.
    fn pins(&self, eecd: u32) {
        self.regs.write32(REG_EECD, eecd);
        let _ = self.regs.read32(REG_STATUS);
        self.regs.delay_us(EEPROM_DELAY_US);
    }

    /// `e1000_acquire_eeprom`.
    fn acquire(&self) -> bool {
        let mut eecd = self.regs.read32(REG_EECD);
        if self.did != E1000_DEV_82544GC {
            self.regs.write32(REG_EECD, eecd | EECD_REQ);
            let granted = (0..=EEPROM_GRANT_ATTEMPTS).any(|attempt| {
                if attempt != 0 {
                    self.regs.delay_us(5);
                }
                eecd = self.regs.read32(REG_EECD);
                eecd & EECD_GNT != 0
            });
            if !granted {
                self.regs.write32(REG_EECD, eecd & !EECD_REQ);
                return false;
            }
        }
        eecd &= !(EECD_DI | EECD_SK);
        self.regs.write32(REG_EECD, eecd);
        self.regs.write32(REG_EECD, eecd | EECD_CS);
        true
    }

    /// `e1000_shift_out_ee_bits`, the highest of `count` bits first.
    fn shift_out(&self, data: u16, count: u32) {
        let idle = self.regs.read32(REG_EECD) & !(EECD_DO | EECD_DI);
        for bit in (0..count).rev() {
            let eecd = if data & 1 << bit != 0 {
                idle | EECD_DI
            } else {
                idle
            };
            self.pins(eecd);
            self.pins(eecd | EECD_SK);
            self.pins(eecd & !EECD_SK);
        }
        self.regs.write32(REG_EECD, idle);
    }

    /// `e1000_shift_in_ee_bits` for one word.
    fn shift_in(&self) -> u16 {
        let mut eecd = self.regs.read32(REG_EECD) & !(EECD_DO | EECD_DI);
        let mut data = 0;
        for _ in 0..16 {
            self.pins(eecd | EECD_SK);
            eecd = self.regs.read32(REG_EECD) & !EECD_DI;
            data = data << 1 | u16::from(eecd & EECD_DO != 0);
            eecd &= !EECD_SK;
            self.pins(eecd);
        }
        data
    }

    /// `e1000_standby_eeprom` and `e1000_release_eeprom`.
    fn release(&self) {
        let mut eecd = self.regs.read32(REG_EECD) & !(EECD_CS | EECD_SK);
        self.pins(eecd);
        self.pins(eecd | EECD_SK);
        self.pins(eecd | EECD_SK | EECD_CS);
        self.pins(eecd | EECD_CS);
        eecd = self.regs.read32(REG_EECD) & !(EECD_CS | EECD_DI);
        self.regs.write32(REG_EECD, eecd);
        self.pins(eecd | EECD_SK);
        self.pins(eecd & !EECD_SK);
        if self.did != E1000_DEV_82544GC {
            self.regs.write32(REG_EECD, eecd & !(EECD_SK | EECD_REQ));
        }
    }

    /// `e1000_do_read_eeprom` for one word.
    fn eeprom_word(&self, word: u16) -> Option<u16> {
        let large = self.did != E1000_DEV_82544GC && self.regs.read32(REG_EECD) & EECD_SIZE != 0;
        if !self.acquire() {
            return None;
        }
        self.shift_out(EEPROM_READ_OPCODE, EEPROM_OPCODE_BITS);
        self.shift_out(word, if large { 8 } else { 6 });
        let data = self.shift_in();
        self.release();
        Some(data)
    }

    /// `adapter->eeprom_wol` of `e1000_probe`: the filters the board starts
    /// with.
    pub(super) fn eeprom_wol(&self) -> u32 {
        let (word, mask) = if self.did == E1000_DEV_82544GC {
            (EEPROM_INIT_CONTROL2, EEPROM_82544_APM)
        } else {
            (EEPROM_INIT_CONTROL3_PORT_A, EEPROM_APME)
        };
        match self.eeprom_word(word) {
            Some(data) if data & mask != 0 => WUFC_MAG,
            _ => 0,
        }
    }

    /// `e1000_wol_exclusion`: ethtool may not arm this port.
    pub(super) fn excluded(&self, eeprom_wol: u32) -> bool {
        self.did == E1000_DEV_82545EM
            || (self.regs.read32(REG_STATUS) & STATUS_FUNC_1 != 0 && eeprom_wol == 0)
    }

    /// `e1000_get_wol`: the supported and the armed options.
    pub(super) fn wol(&self, eeprom_wol: u32, can_wake: bool, wufc: u32) -> (u32, u32) {
        if self.excluded(eeprom_wol) {
            (0, 0)
        } else if can_wake {
            (WAKE_FRAMES, options(wufc))
        } else {
            (WAKE_FRAMES, 0)
        }
    }

    /// The wake-up half of `__e1000_shutdown`, with the units stopped. `rctl`
    /// is the receive word without its enable bit.
    pub(super) fn suspend(&self, wufc: u32, rctl: u32) {
        if wufc != 0 {
            // The receiver looks for the wake-up frames.
            let multicast = if wufc & WUFC_MC != 0 { RCTL_MPE } else { 0 };
            self.regs.write32(REG_RCTL, rctl | RCTL_EN | multicast);
            if self.did != E1000_DEV_82544GC {
                let ctrl = self.regs.read32(REG_CTRL);
                self.regs
                    .write32(REG_CTRL, ctrl | CTRL_ADVD3WUC | CTRL_EN_PHY_PWR_MGMT);
            }
        }
        self.regs
            .write32(REG_WUC, if wufc != 0 { WUC_PME_EN } else { 0 });
        self.regs.write32(REG_WUFC, wufc);
    }

    /// `e1000_reset` and `e1000_resume`: nothing is armed any more, and the
    /// cause of the wake-up is cleared.
    pub(super) fn resume(&self) {
        self.regs.write32(REG_WUC, 0);
        self.regs.write32(REG_WUS, !0);
    }
}

#[cfg(feature = "builtin")]
mod tests {
    use core::cell::RefCell;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::super::E1000_DEV_82540EM;
    use super::*;

    /// A Microwire EEPROM behind `EECD`.
    #[derive(Default)]
    struct State {
        eecd: u32,
        /// The bits clocked in since the chip was selected.
        input: u32,
        bits: u32,
        /// The word that is clocked out, and how much of it is gone.
        output: Option<(u16, u32)>,
        out_pin: bool,
        /// The word at `address` holds `data`; every other word is 0.
        address: u16,
        data: u16,
        grants: bool,
    }

    struct Model(RefCell<State>);

    impl Model {
        fn new(address: u16, data: u16, eecd: u32, grants: bool) -> Self {
            Self(RefCell::new(State {
                eecd,
                address,
                data,
                grants,
                ..State::default()
            }))
        }
    }

    impl State {
        fn write(&mut self, value: u32) {
            let rising = value & EECD_SK != 0 && self.eecd & EECD_SK == 0;
            let size = self.eecd & EECD_SIZE;
            self.eecd = value & !(EECD_DO | EECD_GNT) | size;
            if value & EECD_CS == 0 {
                self.input = 0;
                self.bits = 0;
                self.output = None;
                return;
            }
            if !rising {
                return;
            }
            if let Some((word, gone)) = self.output {
                self.out_pin = word & 0x8000_u16.checked_shr(gone).unwrap_or(0) != 0;
                self.output = Some((word, gone + 1));
                return;
            }
            self.input = self.input << 1 | u32::from(value & EECD_DI != 0);
            self.bits += 1;
            let address_bits = if size != 0 { 8 } else { 6 };
            if self.bits == EEPROM_OPCODE_BITS + address_bits
                && self.input >> address_bits == u32::from(EEPROM_READ_OPCODE)
            {
                let address = self.input & ((1 << address_bits) - 1);
                let word = if address == u32::from(self.address) {
                    self.data
                } else {
                    0
                };
                self.output = Some((word, 0));
            }
        }
    }

    impl Registers for &Model {
        fn read32(&self, offset: u64) -> u32 {
            let state = self.0.borrow();
            if offset != REG_EECD {
                return 0;
            }
            let granted = state.grants && state.eecd & EECD_REQ != 0;
            state.eecd
                | if granted { EECD_GNT } else { 0 }
                | if state.out_pin { EECD_DO } else { 0 }
        }
        fn write32(&self, offset: u64, value: u32) {
            if offset == REG_EECD {
                self.0.borrow_mut().write(value);
            }
        }
        fn delay_us(&self, _us: u64) {}
    }

    /// The probe asks the right word of the EEPROM whether the board wakes on
    /// a magic packet, and lets the EEPROM go.
    fn smoke_e1000_eeprom_wake_bit() -> TestResult {
        for (did, address, data, eecd, grants, wol) in [
            (E1000_DEV_82540EM, 0x24, 0x0400, 0, true, WUFC_MAG),
            (E1000_DEV_82540EM, 0x24, 0xFBFF, 0, true, 0),
            (E1000_DEV_82540EM, 0x24, 0x0400, EECD_SIZE, true, WUFC_MAG),
            (E1000_DEV_82540EM, 0x24, 0x0400, 0, false, 0),
            (E1000_DEV_82544GC, 0x0F, 0x0004, 0, false, WUFC_MAG),
            (E1000_DEV_82544GC, 0x24, 0x0400, 0, false, 0),
        ] {
            let model = Model::new(address, data, eecd, grants);
            let nic = Classic { regs: &model, did };
            if nic.eeprom_wol() != wol {
                return TestResult::Fail("the wake-up bit of the EEPROM was read wrong");
            }
            if model.0.borrow().eecd & (EECD_REQ | EECD_CS | EECD_SK) != 0 {
                return TestResult::Fail("the EEPROM stayed selected");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/e1000", smoke_e1000_eeprom_wake_bit);
}
