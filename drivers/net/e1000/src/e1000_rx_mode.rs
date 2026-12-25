// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What an e1000 or e1000e receives: `e1000_set_rx_mode` (e1000_main.c) and
//! `e1000e_set_rx_mode` (e1000e/netdev.c). Promiscuity and all-multicast are
//! bits of RCTL, further unicast addresses take the exact-match slots after
//! the station address, and multicast addresses the hash table.
//!
//! The classic driver also puts multicast addresses into free slots. Here they
//! all go into the hash table, as e1000e does it; the stack drops what the
//! hash lets through too much.

use alloc::vec::Vec;

use super::pm::RegBank;
use super::{
    is_pch_part, rar_encode, MulticastFilter, RAH_AV, RCTL_MPE, RCTL_UPE, RCTL_VFE, REG_FWSM,
    REG_MTA_BASE, REG_RAL0, REG_RAL_STRIDE, REG_RCTL,
};

/// The receive mode the stack asks for (`dev->flags`, `dev->uc`, `dev->mc`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RxMode {
    /// `IFF_PROMISC`.
    pub promiscuous: bool,
    /// `IFF_ALLMULTI`.
    pub all_multicast: bool,
    /// The addresses beside the station address.
    pub unicast: Vec<[u8; 6]>,
    /// The groups.
    pub multicast: Vec<[u8; 6]>,
}

/// `E1000_RAR_ENTRIES`: the exact-match slots, the station address included.
const RAR_ENTRIES: usize = 15;
/// `E1000_PCH_LPT_RAR_ENTRIES`: "RAR[0], SHRA[0-10]".
const PCH_LPT_RAR_ENTRIES: usize = 12;
/// `E1000_FWSM_WLOCK_MAC_MASK` and `_SHIFT`.
const FWSM_WLOCK_MAC_MASK: u32 = 0x0380;
const FWSM_WLOCK_MAC_SHIFT: u32 = 7;

/// How many slots are free for addresses after the station address. The
/// management engine locks some of a PCH part (`e1000_rar_get_count_pch_lpt`).
pub(super) fn free_slots(bank: &impl RegBank, did: u16) -> usize {
    let entries = if is_pch_part(did) {
        match (bank.read32(REG_FWSM) & FWSM_WLOCK_MAC_MASK) >> FWSM_WLOCK_MAC_SHIFT {
            0 => PCH_LPT_RAR_ENTRIES,
            1 => 1,
            locked => locked as usize + 1,
        }
    } else {
        RAR_ENTRIES
    };
    entries - 1
}

/// Program `mode`. `slots` is [`free_slots`], or 0 when the slots of a PCH part
/// cannot be claimed; `vlan` tells whether a VLAN is filtered.
pub(super) fn program(bank: &mut impl RegBank, did: u16, mode: &RxMode, slots: usize, vlan: bool) {
    let mut table = if is_pch_part(did) {
        MulticastFilter::pch()
    } else {
        MulticastFilter::new()
    };
    for addr in &mode.multicast {
        table.add(addr);
    }
    // From the last word on: the 82544 overwrites the word before an odd one.
    for word in (0..table.table_words()).rev() {
        bank.write32(REG_MTA_BASE + word as u64 * 4, table.word(word));
    }
    // `e1000e_write_uc_addr_list`: with too many addresses for the slots, or a
    // slot that does not take its address, every unicast frame is taken.
    let mut exact = mode.unicast.len() <= slots;
    let addrs: &[[u8; 6]] = if exact { &mode.unicast } else { &[] };
    for slot in 1..=slots {
        let low = REG_RAL0 + slot as u64 * REG_RAL_STRIDE;
        bank.write32(low + 4, 0);
        let (ral, rah) = addrs.get(slot - 1).map_or((0, 0), rar_encode);
        bank.write32(low, ral);
        if rah != 0 {
            bank.write32(low + 4, rah);
            exact &= bank.read32(low) == ral && bank.read32(low + 4) & RAH_AV != 0;
        }
    }
    let mut rctl = bank.read32(REG_RCTL) & !(RCTL_UPE | RCTL_MPE | RCTL_VFE);
    if mode.promiscuous {
        // "Do not hardware filter VLANs in promisc mode".
        rctl |= RCTL_UPE | RCTL_MPE;
    } else {
        if mode.all_multicast {
            rctl |= RCTL_MPE;
        }
        if !exact {
            rctl |= RCTL_UPE;
        }
        if vlan {
            rctl |= RCTL_VFE;
        }
    }
    bank.write32(REG_RCTL, rctl);
}

mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::super::{
        mta_bit, mta_word, multicast_hash12, E1000E_DEV_82574L, E1000E_DEV_I219LM,
        E1000_DEV_82540EM, RCTL_BAM, RCTL_EN, REG_RAH0,
    };
    use super::*;

    /// The registers up to FWSM.
    struct Model(Vec<u32>);

    impl RegBank for Model {
        fn read32(&self, offset: u64) -> u32 {
            self.0.get(offset as usize / 4).copied().unwrap_or(0)
        }
        fn write32(&mut self, offset: u64, value: u32) {
            if let Some(register) = self.0.get_mut(offset as usize / 4) {
                *register = value;
            }
        }
    }

    impl Model {
        /// A device after bring-up, with a station address.
        fn new() -> Self {
            let mut model = Self(alloc::vec![0; 0x6000 / 4]);
            let (ral, rah) = rar_encode(&STATION);
            model.write32(REG_RAL0, ral);
            model.write32(REG_RAH0, rah);
            model.write32(REG_RCTL, RCTL_EN | RCTL_BAM);
            model
        }

        fn set(&mut self, did: u16, mode: &RxMode, vlan: bool) {
            let slots = free_slots(self, did);
            program(self, did, mode, slots, vlan);
        }

        /// The filter bits of RCTL, `None` when another bit changed.
        fn filters(&self) -> Option<u32> {
            let mask = RCTL_UPE | RCTL_MPE | RCTL_VFE;
            let rctl = self.read32(REG_RCTL);
            (rctl & !mask == RCTL_EN | RCTL_BAM).then_some(rctl & mask)
        }

        /// The valid addresses in the exact-match slots.
        fn slots(&self) -> Vec<(u32, u32)> {
            let slot = |i: u64| {
                let low = REG_RAL0 + i * REG_RAL_STRIDE;
                (self.read32(low), self.read32(low + 4))
            };
            (0..16)
                .map(slot)
                .filter(|(_, rah)| rah & RAH_AV != 0)
                .collect()
        }
    }

    const STATION: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
    /// Where BPDUs go.
    const BPDU: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0];

    fn unicast(count: u8) -> Vec<[u8; 6]> {
        (0..count).map(|i| [0x02, 0, 0, 0, 1, i]).collect()
    }

    /// Promiscuity and all-multicast on and off, each alone and both.
    fn smoke_e1000_rx_mode_flags() -> TestResult {
        for did in [E1000_DEV_82540EM, E1000E_DEV_82574L, E1000E_DEV_I219LM] {
            let mut model = Model::new();
            for (promiscuous, all_multicast, vlan, want) in [
                (false, false, false, 0),
                (true, false, false, RCTL_UPE | RCTL_MPE),
                (true, true, true, RCTL_UPE | RCTL_MPE),
                (false, true, true, RCTL_MPE | RCTL_VFE),
                (false, false, true, RCTL_VFE),
                (true, true, false, RCTL_UPE | RCTL_MPE),
                (false, false, false, 0),
            ] {
                let mode = RxMode {
                    promiscuous,
                    all_multicast,
                    ..RxMode::default()
                };
                model.set(did, &mode, vlan);
                if model.filters() != Some(want) {
                    return TestResult::Fail("e1000 RCTL does not follow the receive mode");
                }
                if model.slots() != [rar_encode(&STATION)] {
                    return TestResult::Fail("e1000 receive mode touched the station address");
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/e1000", smoke_e1000_rx_mode_flags);

    /// The multicast list goes into the hash table, whole each time: 4096 bits,
    /// or 1024 on a PCH part.
    fn smoke_e1000_rx_mode_multicast_list() -> TestResult {
        let other = [0x33, 0x33, 0xff, 0x12, 0x34, 0x56];
        let mode = RxMode {
            multicast: alloc::vec![BPDU, other],
            ..RxMode::default()
        };
        for (did, words, shift) in [
            (E1000_DEV_82540EM, 128, 0),
            (E1000E_DEV_82574L, 128, 0),
            (E1000E_DEV_I219LM, 32, 2),
        ] {
            let mut want = alloc::vec![0u32; words];
            for addr in [BPDU, other] {
                let hash = multicast_hash12(&addr, 0) >> shift;
                want[mta_word(hash)] |= mta_bit(hash);
            }
            let mut model = Model::new();
            let table = |model: &Model| -> Vec<u32> {
                (0..words as u64)
                    .map(|word| model.read32(REG_MTA_BASE + word * 4))
                    .collect()
            };
            model.set(did, &mode, false);
            if table(&model) != want || model.filters() != Some(0) {
                return TestResult::Fail("e1000 multicast list is not in the hash table");
            }
            model.set(did, &RxMode::default(), false);
            if table(&model).iter().any(|word| *word != 0) {
                return TestResult::Fail("e1000 hash table kept an address");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/e1000", smoke_e1000_rx_mode_multicast_list);

    /// Further unicast addresses take the free slots; one more than there are
    /// opens the filter, and it closes again. The management engine may leave
    /// fewer slots.
    fn smoke_e1000_rx_mode_unicast_list() -> TestResult {
        for (did, fwsm, free) in [
            (E1000_DEV_82540EM, 0, 14u8),
            (E1000E_DEV_82574L, 0, 14),
            (E1000E_DEV_I219LM, 0, 11),
            (E1000E_DEV_I219LM, 1 << FWSM_WLOCK_MAC_SHIFT, 0),
            (E1000E_DEV_I219LM, 3 << FWSM_WLOCK_MAC_SHIFT, 3),
        ] {
            let mut model = Model::new();
            model.write32(REG_FWSM, fwsm);
            for (count, open) in [(free, false), (free + 1, true), (free.min(2), false)] {
                let mode = RxMode {
                    unicast: unicast(count),
                    ..RxMode::default()
                };
                model.set(did, &mode, false);
                let mut want = alloc::vec![rar_encode(&STATION)];
                if !open {
                    want.extend(mode.unicast.iter().map(rar_encode));
                }
                if model.slots() != want {
                    return TestResult::Fail("e1000 unicast list is not in the slots");
                }
                if model.filters() != Some(if open { RCTL_UPE } else { 0 }) {
                    return TestResult::Fail("e1000 unicast filter wrong for the length");
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/e1000", smoke_e1000_rx_mode_unicast_list);
}
