// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{collections::BTreeMap, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

/// SMN and strap registers as a map; every write is recorded in order.
#[derive(Default)]
struct Model {
    regs: BTreeMap<(bool, u32), u32>,
    writes: Vec<(bool, u32, u32)>,
}
impl Model {
    fn get(&self, strap: bool, reg: u32) -> u32 {
        self.regs.get(&(strap, reg)).copied().unwrap_or(0)
    }
}
impl Io for Model {
    fn pcie(&mut self, address: u32) -> u32 {
        self.get(false, address)
    }
    fn set_pcie(&mut self, address: u32, value: u32) {
        self.writes.push((false, address, value));
        self.regs.insert((false, address), value);
    }
    fn strap(&mut self, register: u32) -> u32 {
        self.get(true, register)
    }
    fn set_strap(&mut self, register: u32, value: u32) {
        self.writes.push((true, register, value));
        self.regs.insert((true, register), value);
    }
}

/// `nbio_v2_3_program_aspm` on a link whose registers read zero: every
/// field lands where Linux leaves it, LTR is programmed only on an LTR
/// path, and a removable device keeps the Thunderbolt L1 inactivity.
fn nbio_v2_3_program_aspm_follows_linux() -> TestResult {
    if (PCIE_LC_CNTL, PCIE_LC_CNTL3, PCIE_LC_CNTL6, PCIE_LC_CNTL7)
        != (0x1114_0280, 0x1114_02d4, 0x1114_02ec, 0x1114_02f0)
        || (DEVICE_CNTL2, TX_LTR_CNTL, PCIE_LTR_CAP) != (0x1014_008c, 0x1012_3538, 0x1014_0324)
        || (PSWUSP0_PCIE_LC_CNTL2, NBIF_MGCG_CTRL_LCLK) != (0x1114_02c4, 0x1013_a21c)
        || (
            RCC_BIF_STRAP0,
            RCC_BIF_STRAP2,
            RCC_BIF_STRAP3,
            RCC_BIF_STRAP5,
        ) != (0, 2, 3, 5)
    {
        return TestResult::Fail("register addresses differ from nbio_v2_3.c");
    }
    for (ltr, removable) in [(false, false), (true, false), (true, true)] {
        let mut m = Model::default();
        program_aspm(&mut m, ltr, removable);
        let l1 = if removable { 0xe } else { 0xa };
        if m.get(false, PCIE_LC_CNTL) != l1 << 12
            || m.get(false, PCIE_LC_CNTL7) != 0x10
            || m.get(false, NBIF_MGCG_CTRL_LCLK) != 0x1000
            || m.get(false, PCIE_LC_CNTL3) != 0
            || m.get(true, RCC_BIF_STRAP3) != 0x0010_5de0
            || m.get(true, RCC_BIF_STRAP5) != 0x0010
            || m.get(false, PCIE_LTR_CAP) != 0x1001_1001
            || m.get(false, PSWUSP0_PCIE_LC_CNTL2) != 0x0006_0000
            || m.get(false, PCIE_LC_CNTL6) != 0x8020_0000
        {
            return TestResult::Fail("program_aspm final register values");
        }
        // nbio_v2_3_program_ltr stores 0x75EB, then clears
        // LTR_PRIV_MSG_DIS_IN_PM_NON_D0 (0x4000) from it.
        let ltr_en = m.get(false, DEVICE_CNTL2) & 0x400 != 0;
        let ltr_writes: Vec<u32> = m
            .writes
            .iter()
            .filter(|w| !w.0 && w.1 == TX_LTR_CNTL)
            .map(|w| w.2)
            .collect();
        let expected: &[u32] = if ltr { &[0x75eb, 0x35eb] } else { &[] };
        if ltr_en != ltr || ltr_writes != expected {
            return TestResult::Fail("program_ltr only on an LTR path");
        }
        // LC_CNTL: PMI_TO_L1_DIS set before the strap timers, then cleared
        // with the inactivity defaults; LC_CNTL3's L23 hold likewise.
        let order: Vec<_> = m
            .writes
            .iter()
            .filter(|w| !w.0 && matches!(w.1, PCIE_LC_CNTL | PCIE_LC_CNTL3))
            .map(|w| (w.1, w.2))
            .collect();
        if order
            != [
                (PCIE_LC_CNTL, 0x0001_0000),
                (PCIE_LC_CNTL3, 0x0080_0000),
                (PCIE_LC_CNTL, l1 << 12),
                (PCIE_LC_CNTL3, 0),
            ]
        {
            return TestResult::Fail("LC_CNTL/LC_CNTL3 sequence");
        }
    }
    // Unchanged registers are not written (`if (def != data)`), except the
    // unconditional LTR_CAP and TX_LTR_CNTL stores.
    let mut m = Model::default();
    program_aspm(&mut m, true, false);
    let settled = m.regs.clone();
    m.writes.clear();
    // A second run (resume) passes through the cleared intermediate
    // states again; the end state is the same.
    program_aspm(&mut m, true, false);
    if m.regs != settled || m.writes.iter().any(|w| w.0 && w.1 == RCC_BIF_STRAP2) {
        return TestResult::Fail("program_aspm is not idempotent");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-power",
    nbio_v2_3_program_aspm_follows_linux
);

/// `amdgpu.aspm` and `amdgpu_device_should_use_aspm`: -1 continues to the
/// APU, quirk and link checks; 1 forces ASPM on without reading the link;
/// 0 and every other value turn it off.
fn nbio_v2_3_aspm_parameter_follows_should_use_aspm() -> TestResult {
    use crate::amdgpu::{parse_aspm, use_aspm};
    if parse_aspm(None) != -1
        || parse_aspm(Some("0")) != 0
        || parse_aspm(Some("1")) != 1
        || parse_aspm(Some("-1")) != -1
        || parse_aspm(Some("2")) != 2
        || parse_aspm(Some("on")) != -1
    {
        return TestResult::Fail("amdgpu.aspm parse");
    }
    let unread = || -> bool { panic!("link read") };
    if !use_aspm(-1, false, false, || true)
        || use_aspm(-1, false, false, || false)
        || use_aspm(-1, true, false, unread)
        || use_aspm(-1, false, true, unread)
        || !use_aspm(1, true, true, unread)
        || use_aspm(0, false, false, unread)
        || use_aspm(2, false, false, unread)
    {
        return TestResult::Fail("amdgpu_device_should_use_aspm");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi22-power",
    nbio_v2_3_aspm_parameter_follows_should_use_aspm
);
