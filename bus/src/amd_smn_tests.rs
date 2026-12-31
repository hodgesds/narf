// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The SMN through a root complex in plain memory.

use super::FakeWindow;
use crate::amd_smn::{self, SMN_DATA, SMN_INDEX};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::PhysAddr;

const INDEX: usize = SMN_INDEX as usize;
const DATA: usize = SMN_DATA as usize;

/// `amd_smn_write` and `amd_smn_read`: the address goes to the index register
/// and the value through the data register. All ones is a failed read.
fn smoke_bus_amd_smn_reads_and_writes() -> TestResult {
    let cfg = FakeWindow::new(4096);
    let root = PhysAddr::new(cfg.phys);
    // SAFETY: the owned page stays live until this mapping guard drops.
    let _mapping = unsafe { crate::ecam::__test_windows(&[(root, cfg.ptr, 4096)]) };
    if !amd_smn::write(root, 0x03e3_0600, 0xc600_0001)
        || cfg.read32(INDEX) != 0x03e3_0600
        || cfg.read32(DATA) != 0xc600_0001
    {
        return TestResult::Fail("the write of a register");
    }
    if amd_smn::read(root, 0x1234) != Some(0xc600_0001) || cfg.read32(INDEX) != 0x1234 {
        return TestResult::Fail("the read of a register");
    }
    cfg.write32(DATA, u32::MAX);
    if amd_smn::read(root, 0x1234).is_some() || amd_smn::write(PhysAddr::new(0x10), 0, 0) {
        return TestResult::Fail("an access that failed");
    }
    TestResult::Pass
}
kernel_test_in!("bus/amd-smn", smoke_bus_amd_smn_reads_and_writes);
