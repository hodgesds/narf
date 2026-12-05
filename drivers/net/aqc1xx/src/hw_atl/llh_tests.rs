// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.
// Linux sources for portions of this file:
// - drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_llh.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_llh.c
//   Original authors: aQuantia Corporation, Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_llh.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_llh.h
//   Original authors: aQuantia Corporation, Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_llh_internal.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl/hw_atl_llh_internal.h
//   Original authors: aQuantia Corporation, Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_llh.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_llh.c
//   Original authors: Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_llh.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_llh.h
//   Original authors: Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_llh_internal.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/hw_atl2/hw_atl2_llh_internal.h
//   Original authors: Marvell International Ltd
// - drivers/net/ethernet/aquantia/atlantic/aq_hw_utils.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/ethernet/aquantia/atlantic/aq_hw_utils.c
//   Original authors: aQuantia Corporation, Marvell International Ltd
// Modified for NARF. Attribution updated 2026-12-04.

//! `hw_atl::llh` / `hw_atl2::llh` accessor smokes against a fake register
//! file.
//!
//! Fixture discipline: every address, mask and expected register value
//! below is transcribed from Linux 7.4-rc5 `atlantic/` (`hw_atl_llh*`,
//! `hw_atl2_llh*`, `aq_hw_utils.c`), never read back from the constants
//! under test, so a wrong constant fails here.

#![cfg(target_arch = "x86_64")]

use alloc::vec::Vec;
use core::cell::RefCell;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::llh;
use crate::hw::RegIo;
use crate::hw_atl2::llh as llh2;

/// One register access seen by [`FakeRegs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    R(u64),
    W(u64, u32),
}

/// Register file that remembers every write and logs every access;
/// unwritten registers read as 0.
struct FakeRegs {
    regs: RefCell<Vec<(u64, u32)>>,
    log: RefCell<Vec<Op>>,
}

impl FakeRegs {
    fn new() -> Self {
        Self {
            regs: RefCell::new(Vec::new()),
            log: RefCell::new(Vec::new()),
        }
    }

    /// Preset a register without logging it.
    fn preset(&self, off: u64, v: u32) {
        let mut regs = self.regs.borrow_mut();
        match regs.iter_mut().find(|(o, _)| *o == off) {
            Some(slot) => slot.1 = v,
            None => regs.push((off, v)),
        }
    }

    fn value(&self, off: u64) -> u32 {
        self.regs
            .borrow()
            .iter()
            .find(|(o, _)| *o == off)
            .map_or(0, |(_, v)| *v)
    }

    fn take_log(&self) -> Vec<Op> {
        core::mem::take(&mut *self.log.borrow_mut())
    }
}

impl RegIo for FakeRegs {
    fn read32(&self, off: u64) -> u32 {
        self.log.borrow_mut().push(Op::R(off));
        self.value(off)
    }

    fn write32(&self, off: u64, value: u32) {
        self.log.borrow_mut().push(Op::W(off, value));
        self.preset(off, value);
    }
}

// `HW_ATL_RPFL2PROMIS_MODE_ADR` 0x5100, `_MSK` 0x8, `_SHIFT` 3.
const FAKE_RPFL2PROMIS: u64 = 0x5100;

fn smoke_aqc_llh_write_reg_bit_rmw() -> TestResult {
    let f = FakeRegs::new();
    f.preset(FAKE_RPFL2PROMIS, 0x0000_00F0);
    llh::rpfl2promiscuous_mode_en_set(&f, 1);
    // aq_hw_write_reg_bit: read, (old & ~msk) | (val << shift), write.
    if f.take_log()
        != [
            Op::R(FAKE_RPFL2PROMIS),
            Op::W(FAKE_RPFL2PROMIS, 0x0000_00F8),
        ]
    {
        return TestResult::Fail("promisc set: not read-modify-write 0xF0 -> 0xF8");
    }
    if llh::rpfl2promiscuous_mode_en_get(&f) != 1 {
        return TestResult::Fail("promisc get != 1");
    }
    f.take_log();
    llh::rpfl2promiscuous_mode_en_set(&f, 0);
    if f.take_log()
        != [
            Op::R(FAKE_RPFL2PROMIS),
            Op::W(FAKE_RPFL2PROMIS, 0x0000_00F0),
        ]
    {
        return TestResult::Fail("promisc clear: 0xF8 -> 0xF0 expected");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_llh_write_reg_bit_rmw);

fn smoke_aqc_llh_write_reg_bit_skips_unchanged() -> TestResult {
    let f = FakeRegs::new();
    f.preset(FAKE_RPFL2PROMIS, 0x0000_0008);
    llh::rpfl2promiscuous_mode_en_set(&f, 1);
    // aq_hw_write_reg_bit writes only when reg_old != reg_new.
    if f.take_log() != [Op::R(FAKE_RPFL2PROMIS)] {
        return TestResult::Fail("unchanged field must not be written");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_llh_write_reg_bit_skips_unchanged
);

fn smoke_aqc_llh_full_mask_toggle() -> TestResult {
    // hw_atl_rdm_rx_dma_desc_cache_init_tgl: `HW_ATL_RDM_RX_DMA_DESC_CACHE_INIT`
    // is 0x5A00 with a full 0xffffffff mask, so the read_reg_bit is a plain
    // read and the write_reg_bit writes `val ^ 1` without a second read.
    let f = FakeRegs::new();
    f.preset(0x5A00, 0x0000_0001);
    llh::rdm_rx_dma_desc_cache_init_tgl(&f);
    if f.take_log() != [Op::R(0x5A00), Op::W(0x5A00, 0x0000_0000)] {
        return TestResult::Fail("desc cache toggle 1 -> 0 wrong");
    }
    llh::rdm_rx_dma_desc_cache_init_tgl(&f);
    if f.take_log() != [Op::R(0x5A00), Op::W(0x5A00, 0x0000_0001)] {
        return TestResult::Fail("desc cache toggle 0 -> 1 wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_llh_full_mask_toggle);

fn smoke_aqc_llh_read64_lo_then_hi() -> TestResult {
    // `HW_ATL_STATS_RX_DMA_GOOD_OCTET_COUNTERLSW` 0x6808 (MSW 0x680C);
    // aq_hw_read_reg64 is lo_hi_readq: LSW first (it latches the MSW).
    let f = FakeRegs::new();
    f.preset(0x6808, 0x89AB_CDEF);
    f.preset(0x680C, 0x0123_4567);
    let v = llh::stats_rx_dma_good_octet_counter_get(&f);
    if v != 0x0123_4567_89AB_CDEF {
        return TestResult::Fail("64-bit counter halves swapped");
    }
    if f.take_log() != [Op::R(0x6808), Op::R(0x680C)] {
        return TestResult::Fail("64-bit counter not read LSW then MSW");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_llh_read64_lo_then_hi);

fn smoke_aqc_llh_irq_map_tables() -> TestResult {
    // hw_atl_itr_irq_map_rx_set tables: rx 2 -> 0x2104 mask 0x1F00 shift 8,
    // rx 3 -> 0x2104 mask 0x001F shift 0.
    let f = FakeRegs::new();
    llh::itr_irq_map_rx_set(&f, 5, 2);
    llh::itr_irq_map_rx_set(&f, 9, 3);
    if f.value(0x2104) != 0x0000_0509 {
        return TestResult::Fail("rx irq map 2/3 not packed into 0x2104");
    }
    // hw_atl_itr_irq_map_en_tx_set: tx 1 -> 0x2100 mask 0x00800000 shift 23.
    llh::itr_irq_map_en_tx_set(&f, 1, 1);
    if f.value(0x2100) != 0x0080_0000 {
        return TestResult::Fail("tx 1 irq enable not bit 23 of 0x2100");
    }
    // hw_atl_rpo_lro_max_num_of_descriptors_set: lro 9 -> 0x55A4 mask 0x30 shift 4.
    llh::rpo_lro_max_num_of_descriptors_set(&f, 3, 9);
    if f.value(0x55A4) != 0x0000_0030 {
        return TestResult::Fail("lro 9 descriptor max not in 0x55A4[5:4]");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_llh_irq_map_tables);

fn smoke_aqc_llh_ipv6_filter_word_order() -> TestResult {
    // hw_atl_rpfl3l4_ipv6_src_addr_set writes ipv6_src[3 - i] to
    // HW_ATL_RPF_L3_SRCA_ADR(location + i) = 0x53B0 + (location + i) * 4.
    let f = FakeRegs::new();
    llh::rpfl3l4_ipv6_src_addr_set(&f, 4, &[0xA0, 0xA1, 0xA2, 0xA3]);
    let want = [
        Op::W(0x53C0, 0xA3),
        Op::W(0x53C4, 0xA2),
        Op::W(0x53C8, 0xA1),
        Op::W(0x53CC, 0xA0),
    ];
    if f.take_log() != want {
        return TestResult::Fail("ipv6 source words not reversed into 0x53C0..");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_llh_ipv6_filter_word_order);

fn smoke_aqc_llh2_tsg_clock_select() -> TestResult {
    // HW_ATL2_TSG_REG_ADR(clk, READ_CUR_NS_LSW): CLK0 0xCB8, CLK1 0xD68;
    // read through aq_hw_read_reg64 (LSW first).
    let f = FakeRegs::new();
    f.preset(0xD68, 0x0000_0002);
    f.preset(0xD6C, 0x0000_0001);
    if llh2::tsg_clock_read(&f, 1) != 0x0000_0001_0000_0002 {
        return TestResult::Fail("clock 1 time not read from 0xD68/0xD6C");
    }
    if f.take_log() != [Op::R(0xD68), Op::R(0xD6C)] {
        return TestResult::Fail("clock 1 read order wrong");
    }
    llh2::tsg_clock_read(&f, 0);
    if f.take_log() != [Op::R(0xCB8), Op::R(0xCBC)] {
        return TestResult::Fail("clock 0 time not read from 0xCB8/0xCBC");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_llh2_tsg_clock_select);

fn smoke_aqc_llh2_shared_buffer_and_ipv6() -> TestResult {
    // HW_ATL2_MIF_SHARED_BUFFER_OUT_ADR(dword) = 0x13000 + dword * 4.
    let f = FakeRegs::new();
    f.preset(0x13014, 0x1111_1111);
    f.preset(0x13018, 0x2222_2222);
    let mut buf = [0u32; 2];
    llh2::mif_shared_buf_read(&f, 5, &mut buf, 2);
    if buf != [0x1111_1111, 0x2222_2222] {
        return TestResult::Fail("shared OUT dwords 5..7 not read in order");
    }
    // hw_atl2_rpf_l3_v6_src_addr_set writes ipv6_src[i] to
    // HW_ATL2_RPF_L3_SA_DW_ADR(location, 3 - i) = 0x6400 + loc * 0x10 + dw * 4.
    f.take_log();
    llh2::rpf_l3_v6_src_addr_set(&f, 1, &[0xB0, 0xB1, 0xB2, 0xB3]);
    let want = [
        Op::W(0x641C, 0xB0),
        Op::W(0x6418, 0xB1),
        Op::W(0x6414, 0xB2),
        Op::W(0x6410, 0xB3),
    ];
    if f.take_log() != want {
        return TestResult::Fail("A2 ipv6 source dwords not written 3..0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_llh2_shared_buffer_and_ipv6);
