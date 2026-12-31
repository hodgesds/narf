// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{collections::BTreeMap, vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

/// The register BAR, with NBIO's index and data pair in front of the rest.
struct Bar {
    direct: BTreeMap<u32, u32>,
    indirect: BTreeMap<u32, u32>,
    index: u32,
    /// The writes that change something, in order.
    writes: Vec<(u32, u32)>,
}
impl Io for Bar {
    fn len(&self) -> u64 {
        0x80000
    }
    fn read(&mut self, at: u32) -> Result<u32, ()> {
        Ok(match at {
            0x38 => self.index,
            0x3c => *self.indirect.get(&self.index).unwrap_or(&0),
            _ => *self.direct.get(&at).unwrap_or(&0),
        })
    }
    fn write(&mut self, at: u32, value: u32) -> Result<(), ()> {
        match at {
            0x38 => self.index = value,
            0x3c => {
                self.writes.push((self.index, value));
                self.indirect.insert(self.index, value);
            }
            _ => {
                self.writes.push((at, value));
                self.direct.insert(at, value);
            }
        }
        Ok(())
    }
}
const LAYOUT: Layout = Layout {
    aperture: 0x3480,
    pcie: 0,
    port: 0x50,
    sdma: 0,
    common_base: 0x0404_0000,
};
const BANKS: Banks = Banks {
    hdp: 0x1000,
    mmhub: 0x20000,
    athub: 0x2000,
    ih: 0x4000,
};
const CPM: u32 = (0x0404_0000 + 0x42_0118) * 4;
const CNTL2: u32 = (0x0404_0000 + 0x42_001c) * 4;
const TX_POWER: u32 = (0x0404_0000 + 0x42_0187) * 4;
const HDP_CLK: u32 = 0x1000 + 0xd8 * 4;
const HDP_POWER: u32 = 0x1000 + 0xd4 * 4;
const MMHUB: u32 = 0x20000 + 0x6cd * 4;
const ATHUB: u32 = 0x2000 + 0xd7 * 4;
const IH: u32 = 0x4000 + 0xdb * 4;
/// Every clock forced on, with bits of other fields around.
fn bar() -> Bar {
    Bar {
        direct: BTreeMap::from([
            (HDP_CLK, 0xfc00_0005),
            (HDP_POWER, 0x0000_0100),
            (MMHUB, 0x0000_0200),
            (ATHUB, 0x0000_0006),
            (IH, 0xff80_0000),
        ]),
        indirect: BTreeMap::from([(CPM, 0x0100_0000), (CNTL2, 0x10), (TX_POWER, 0x100)]),
        index: 0,
        writes: Vec::new(),
    }
}

/// Phoenix gates NBIO, HDP, MMHUB, ATHUB and IH in this order. The memories of
/// HDP get their clocks while their power mode changes.
fn phoenix_system_clocks_gate_in_ip_order() -> TestResult {
    let mut io = bar();
    if set(&mut io, LAYOUT, BANKS, cg_flags(), true).is_err() {
        return TestResult::Fail("the gate");
    }
    let want = [
        (CPM, 0x0100_01e3),
        (CNTL2, 0x1_0010),
        (TX_POWER, 0x109),
        (HDP_POWER, 0x0003_0103),
        (HDP_CLK, 0xf000_0005),
        (HDP_CLK, 0x0000_0005),
        (MMHUB, 0x000c_0200),
        (ATHUB, 0x0000_00c6),
        (IH, 0x0780_0000),
    ];
    if io.writes != want {
        return TestResult::Fail("the gated registers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-gating",
    phoenix_system_clocks_gate_in_ip_order
);

/// A suspend forces the clocks on again, IH first and NBIO last, and leaves
/// every other field alone.
fn phoenix_system_clocks_ungate_in_reverse() -> TestResult {
    let mut io = bar();
    let before = (io.direct.clone(), io.indirect.clone());
    if set(&mut io, LAYOUT, BANKS, cg_flags(), true).is_err() {
        return TestResult::Fail("the gate");
    }
    io.writes.clear();
    if set(&mut io, LAYOUT, BANKS, cg_flags(), false).is_err() {
        return TestResult::Fail("the ungate");
    }
    let blocks: Vec<u32> = io.writes.iter().map(|(at, _)| *at).collect();
    if blocks
        != [
            IH, MMHUB, ATHUB, CPM, CNTL2, TX_POWER, HDP_CLK, HDP_POWER, HDP_CLK, HDP_CLK,
        ]
    {
        return TestResult::Fail("the order");
    }
    if (io.direct, io.indirect) != before {
        return TestResult::Fail("a field was lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-gating",
    phoenix_system_clocks_ungate_in_reverse
);

/// `amdgpu.cg_mask=0` leaves all of it off, apart from MMHUB, for which Linux
/// asks no flag.
fn phoenix_system_clocks_follow_the_cg_mask() -> TestResult {
    let mut io = bar();
    io.direct.insert(ATHUB, 0x46);
    if set(&mut io, LAYOUT, BANKS, 0, true).is_err()
        || io.writes != vec![(MMHUB, 0x000c_0200), (ATHUB, 0x06)]
    {
        return TestResult::Fail("the mask");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-gating",
    phoenix_system_clocks_follow_the_cg_mask
);
fn cg_flags() -> u64 {
    crate::amdgpu_gc11_gating::PHOENIX_CG
}
