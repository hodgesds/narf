// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The mailbox of a host bridge in plain memory.

use super::FakeWindow;
use crate::iosf_mbi::{Mailbox, MCR, MCRX, MDR, REG_READ, REG_WRITE, UNIT_PMC};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::PhysAddr;

/// `iosf_mbi_read`, `_write` and `_modify`: the registers and the encoding of the
/// command.
fn smoke_bus_iosf_mbi_transactions() -> TestResult {
    let cfg = FakeWindow::new(4096);
    let root = PhysAddr::new(cfg.phys);
    // SAFETY: the owned page stays live until this mapping guard drops.
    let _mapping = unsafe { crate::ecam::__test_windows(&[(root, cfg.ptr, 4096)]) };
    let mailbox = Mailbox::new(root, 0x10e);
    let seen = || {
        (
            cfg.read32(MCR as usize),
            cfg.read32(MDR as usize),
            cfg.read32(MCRX as usize),
        )
    };
    if mailbox.write(UNIT_PMC, REG_WRITE, 0x7, 2).is_none() || seen() != (0x1104_07f0, 2, 0) {
        return TestResult::Fail("a write to an address of one byte");
    }
    cfg.write32(MDR as usize, 0xa5);
    if mailbox.read(UNIT_PMC, REG_READ, 0x10e) != Some(0xa5) || seen() != (0x1004_0ef0, 0xa5, 0x100)
    {
        return TestResult::Fail("a read of a long address");
    }
    if mailbox
        .modify(UNIT_PMC, REG_READ, 0x10e, 0x2, 0x3)
        .is_none()
        || seen() != (0x1104_0ef0, 0xa6, 0x100)
    {
        return TestResult::Fail("a change of two bits");
    }
    if mailbox.read(0x06, REG_READ, 0).is_some() || seen().0 != 0x1104_0ef0 {
        return TestResult::Fail("the graphics unit is not for this driver");
    }
    if Mailbox::new(PhysAddr::new(0x10), 7)
        .read(UNIT_PMC, REG_READ, 7)
        .is_some()
    {
        return TestResult::Fail("a read without a configuration space");
    }
    TestResult::Pass
}
kernel_test_in!("bus/iosf-mbi", smoke_bus_iosf_mbi_transactions);
