// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 2007 - 2018 Intel Corporation.
// Linux sources for portions of this file:
// - drivers/net/ethernet/intel/igb/e1000_nvm.c (GPL-2.0)
// - drivers/net/ethernet/intel/igb/e1000_82575.c (GPL-2.0)
// - drivers/net/ethernet/intel/igb/igb_main.c (GPL-2.0)
//   Derived work from Linux v7.4. Modified for NARF. See LICENSES.md.

//! What the NVM and the board say about Wake-on-LAN of a port.

use super::pm::RegBank;
use super::{EEPROM_APME, IGB_82576, IGB_82576_NS, IGB_I350_COPPER};

/// `E1000_EECD`, with its request and grant bits.
const REG_EECD: u64 = 0x0_0010;
const EECD_REQ: u32 = 0x40;
const EECD_GNT: u32 = 0x80;
/// `E1000_EERD`, with its start and done bits and its two fields.
const REG_EERD: u64 = 0x0_0014;
const EERD_START: u32 = 1;
const EERD_DONE: u32 = 2;
const EERD_ADDR_SHIFT: u32 = 2;
const EERD_DATA_SHIFT: u32 = 16;
/// `E1000_SWSM`: the semaphore among drivers, and the one with the firmware.
const REG_SWSM: u64 = 0x0_5B50;
const SWSM_SMBI: u32 = 1 << 0;
const SWSM_SWESMBI: u32 = 1 << 1;
/// `E1000_SW_FW_SYNC`, with the EEPROM's bit of the software. The firmware's
/// is 16 above it.
const REG_SW_FW_SYNC: u64 = 0x0_5B5C;
const SWFW_EEP_SM: u32 = 1 << 0;

/// `NVM_INIT_CONTROL3_PORT_A` and `_B`.
const INIT_CONTROL3_PORT_A: u16 = 0x24;
const INIT_CONTROL3_PORT_B: u16 = 0x14;
/// `PCI_VENDOR_ID_HP` and `PCI_VENDOR_ID_DELL`.
const VENDOR_HP: u16 = 0x103C;
const VENDOR_DELL: u16 = 0x1028;

/// `igb_put_hw_semaphore`.
fn put_hw_semaphore(bank: &impl RegBank) {
    let swsm = bank.read32(REG_SWSM);
    bank.write32(REG_SWSM, swsm & !(SWSM_SMBI | SWSM_SWESMBI));
}

/// `igb_get_hw_semaphore`.
fn get_hw_semaphore(bank: &impl RegBank) -> bool {
    // `nvm->word_size` tries of 50 us; no NVM is larger than 32768 words.
    const WAIT_US: u64 = 1_600_000;
    if !bank.wait(WAIT_US, || bank.read32(REG_SWSM) & SWSM_SMBI == 0) {
        return false;
    }
    let latched = bank.wait(WAIT_US, || {
        bank.write32(REG_SWSM, bank.read32(REG_SWSM) | SWSM_SWESMBI);
        bank.read32(REG_SWSM) & SWSM_SWESMBI != 0
    });
    if !latched {
        put_hw_semaphore(bank);
    }
    latched
}

/// `igb_acquire_swfw_sync_82575` for the EEPROM.
fn acquire_swfw_sync(bank: &impl RegBank) -> bool {
    // 200 tries, 5 ms apart.
    bank.wait(1_000_000, || {
        if !get_hw_semaphore(bank) {
            return false;
        }
        let sync = bank.read32(REG_SW_FW_SYNC);
        let free = sync & (SWFW_EEP_SM | SWFW_EEP_SM << 16) == 0;
        if free {
            bank.write32(REG_SW_FW_SYNC, sync | SWFW_EEP_SM);
        }
        put_hw_semaphore(bank);
        free
    })
}

/// `igb_release_swfw_sync_82575` for the EEPROM.
fn release_swfw_sync(bank: &impl RegBank) {
    let held = get_hw_semaphore(bank);
    let sync = bank.read32(REG_SW_FW_SYNC);
    bank.write32(REG_SW_FW_SYNC, sync & !SWFW_EEP_SM);
    if held {
        put_hw_semaphore(bank);
    }
}

/// One NVM word: `igb_acquire_nvm_82575`, `igb_read_nvm_eerd` and
/// `igb_release_nvm_82575`. `None` when a step does not answer.
pub(super) fn read_word(bank: &impl RegBank, offset: u16) -> Option<u16> {
    if !acquire_swfw_sync(bank) {
        return None;
    }
    bank.write32(REG_EECD, bank.read32(REG_EECD) | EECD_REQ);
    let granted = bank.wait(5_000, || bank.read32(REG_EECD) & EECD_GNT != 0);
    let word = if granted {
        bank.write32(
            REG_EERD,
            (u32::from(offset) << EERD_ADDR_SHIFT) | EERD_START,
        );
        bank.wait(500_000, || bank.read32(REG_EERD) & EERD_DONE != 0)
            .then(|| (bank.read32(REG_EERD) >> EERD_DATA_SHIFT) as u16)
    } else {
        None
    };
    bank.write32(REG_EECD, bank.read32(REG_EECD) & !EECD_REQ);
    release_swfw_sync(bank);
    word
}

/// The Wake-on-LAN of a port as `igb_probe` finds it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WolBoard {
    /// `IGB_FLAG_WOL_SUPPORTED`.
    pub supported: bool,
    /// The magic packet is armed before ethtool says anything.
    pub magic: bool,
}

/// `igb_probe`'s decision for PCI function `func` of a board with this
/// `subsystem` (vendor, device).
pub(super) fn wol_board(
    bank: &impl RegBank,
    device_id: u16,
    func: u8,
    subsystem: (u16, u16),
    can_wake: bool,
) -> WolBoard {
    // Port A wakes in any case. Another one does when the NVM says so.
    let init_control3 = match (device_id, func) {
        (_, 0) => None,
        (IGB_82576 | IGB_82576_NS, 1) => Some(INIT_CONTROL3_PORT_B),
        (IGB_82576 | IGB_82576_NS, _) => None,
        // `NVM_82580_LAN_FUNC_OFFSET`.
        _ => Some(INIT_CONTROL3_PORT_A + 0x40 + 0x40 * u16::from(func)),
    };
    let apme = init_control3
        .and_then(|offset| read_word(bank, offset))
        .is_some_and(|word| word & EEPROM_APME != 0);
    let supported = super::wol_supported(func == 0, apme, can_wake);
    let mut board = WolBoard {
        supported,
        magic: supported,
    };
    if device_id == IGB_I350_COPPER {
        // These vendors want Wake-on-LAN there, but off at first.
        if matches!(subsystem.0, VENDOR_HP | VENDOR_DELL)
            || (matches!(subsystem.1, 0x5001 | 0x5002) && func == 0)
        {
            board = WolBoard {
                supported: true,
                magic: false,
            };
        }
        if subsystem.1 == 0x1F52 {
            board.supported = true;
        }
    }
    board
}

#[cfg(any(test, feature = "builtin"))]
mod tests {
    use super::*;
    use core::cell::RefCell;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The NVM side of the registers.
    struct Nvm {
        swsm: u32,
        sync: u32,
        eecd: u32,
        eerd: u32,
        /// The word at `offset`; the others read 0.
        offset: u16,
        word: u16,
        unowned_reads: usize,
    }

    struct Bank(RefCell<Nvm>);

    impl RegBank for Bank {
        fn read32(&self, offset: u64) -> u32 {
            let nvm = self.0.borrow();
            match offset {
                REG_SWSM => nvm.swsm,
                REG_SW_FW_SYNC => nvm.sync,
                REG_EECD => nvm.eecd,
                REG_EERD => nvm.eerd,
                _ => 0,
            }
        }
        fn write32(&self, offset: u64, value: u32) {
            let mut nvm = self.0.borrow_mut();
            match offset {
                REG_SWSM => nvm.swsm = value,
                REG_SW_FW_SYNC => nvm.sync = value,
                // The grant follows the request.
                REG_EECD if value & EECD_REQ != 0 => nvm.eecd = value | EECD_GNT,
                REG_EECD => nvm.eecd = value & !EECD_GNT,
                REG_EERD => {
                    if nvm.sync & 1 == 0 || nvm.eecd & EECD_GNT == 0 {
                        nvm.unowned_reads += 1;
                    }
                    let hit = value >> 2 == u32::from(nvm.offset);
                    let word = if hit { nvm.word } else { 0 };
                    nvm.eerd = (u32::from(word) << 16) | EERD_DONE;
                }
                _ => {}
            }
        }
        fn wait(&self, _us: u64, mut ready: impl FnMut() -> bool) -> bool {
            ready()
        }
    }

    fn bank(offset: u16, word: u16) -> Bank {
        Bank(RefCell::new(Nvm {
            swsm: 0,
            sync: 0,
            eecd: 0,
            eerd: 0,
            offset,
            word,
            unowned_reads: 0,
        }))
    }

    /// `igb_probe`: which ports wake, and which of them do at first.
    fn smoke_igb_wol_board() -> TestResult {
        const OTHER: (u16, u16) = (0x8086, 0x0001);
        let both = |supported, magic| WolBoard { supported, magic };
        for (did, func, subsystem, offset, word, want) in [
            (IGB_I350_COPPER, 0, OTHER, 0, 0, both(true, true)),
            // Port 1 of an I350 has its word at 0x24 + 0x80.
            (IGB_I350_COPPER, 1, OTHER, 0xA4, 0x0400, both(true, true)),
            (IGB_I350_COPPER, 1, OTHER, 0xA4, 0, both(false, false)),
            (IGB_82576, 1, OTHER, 0x14, 0x0400, both(true, true)),
            (IGB_82576, 1, OTHER, 0xA4, 0x0400, both(false, false)),
            (IGB_I350_COPPER, 0, (0x1028, 1), 0, 0, both(true, false)),
            (IGB_I350_COPPER, 1, (0x103C, 1), 0, 0, both(true, false)),
        ] {
            let bank = bank(offset, word);
            if wol_board(&bank, did, func, subsystem, true) != want {
                return TestResult::Fail("igb gives Wake-on-LAN to the wrong ports");
            }
            let nvm = bank.0.borrow();
            if nvm.unowned_reads != 0 || (nvm.swsm, nvm.sync, nvm.eecd) != (0, 0, 0) {
                return TestResult::Fail("igb read the NVM without owning it, or kept it");
            }
        }
        if wol_board(&bank(0, 0), IGB_I350_COPPER, 0, OTHER, false).supported {
            return TestResult::Fail("a function without PME may wake");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/igb", smoke_igb_wol_board);
}
