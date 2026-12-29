// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `kernel/resource.c`: who gets a register window, and when it is free
//! again. Every test has a table of its own.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn busy_with(result: Result<Reservation, ReserveError>, holder: &str) -> bool {
    matches!(result, Err(ReserveError::Busy(name)) if name.as_str() == holder)
}

/// `__request_region`: whatever part of a held range a second driver asks
/// for, it is refused and told who holds it. A neighbour is not in the way.
fn a_window_has_one_holder() -> TestResult {
    static ROWS: Lock = IrqSafeSpinLock::new(Table::new());
    let Ok(_first) = reserve_in(&ROWS, 0x1000, 0x200, "first") else {
        return TestResult::Fail("a free range was refused");
    };
    for (phys, len) in [
        (0x1000, 0x200),
        (0x0, 0x10000),
        (0x11FF, 1),
        (0xF00, 0x101),
        (0x1080, 4),
    ] {
        if !busy_with(reserve_in(&ROWS, phys, len, "second"), "first") {
            return TestResult::Fail("two drivers got the same registers");
        }
    }
    let before = reserve_in(&ROWS, 0xF00, 0x100, "before");
    let after = reserve_in(&ROWS, 0x1200, 0x200, "after");
    if before.is_err() || after.is_err() {
        return TestResult::Fail("a neighbouring range was refused");
    }
    if !matches!(
        (
            reserve_in(&ROWS, 0x8000, 0, "empty"),
            reserve_in(&ROWS, u64::MAX, 2, "wraps")
        ),
        (Err(ReserveError::BadRange), Err(ReserveError::BadRange))
    ) {
        return TestResult::Fail("an empty or wrapping range was reserved");
    }
    TestResult::Pass
}
kernel_test_in!("memory/iomem", a_window_has_one_holder);

/// A probe that fails drops its reservation, as devres does, so the next
/// driver or the next attempt gets the range. One that was kept stays held.
fn a_dropped_reservation_frees_the_range() -> TestResult {
    static ROWS: Lock = IrqSafeSpinLock::new(Table::new());
    let failed_probe = reserve_in(&ROWS, 0x4000, 0x1000, "failed");
    if failed_probe.is_err() {
        return TestResult::Fail("a free range was refused");
    }
    drop(failed_probe);
    let Ok(bound) = reserve_in(&ROWS, 0x4000, 0x1000, "bound") else {
        return TestResult::Fail("the range of a failed probe stayed held");
    };
    bound.keep();
    if !busy_with(reserve_in(&ROWS, 0x4800, 4, "late"), "bound") {
        return TestResult::Fail("a kept range was given away");
    }
    TestResult::Pass
}
kernel_test_in!("memory/iomem", a_dropped_reservation_frees_the_range);

/// A PCI function maps its own BAR as often as it likes, but a driver of a
/// described window does not get registers inside it, nor the other way
/// round, until the function has left.
fn a_bar_is_held_by_its_function() -> TestResult {
    static ROWS: Lock = IrqSafeSpinLock::new(Table::new());
    for _ in 0..2 {
        if note_bar_in(&ROWS, 7, 0, 0x10_0000, 0x4000, "0000:00:01.0").is_err() {
            return TestResult::Fail("a function could not map its BAR again");
        }
    }
    if snapshot_of(&ROWS).len() != 1 {
        return TestResult::Fail("mapping a BAR twice made two rows");
    }
    if !busy_with(reserve_in(&ROWS, 0x10_1000, 4, "acpi"), "0000:00:01.0") {
        return TestResult::Fail("a described window inside a BAR was reserved");
    }
    let Ok(_window) = reserve_in(&ROWS, 0x20_0000, 0x100, "acpi") else {
        return TestResult::Fail("a free range was refused");
    };
    let over = note_bar_in(&ROWS, 7, 1, 0x20_0000, 0x1000, "0000:00:01.0");
    if !matches!(over, Err(ReserveError::Busy(name)) if name.as_str() == "acpi") {
        return TestResult::Fail("a BAR over a reserved window was accepted");
    }
    // The BAR moves: its old place is free, its new one is held.
    if note_bar_in(&ROWS, 7, 0, 0x30_0000, 0x4000, "0000:00:01.0").is_err() {
        return TestResult::Fail("a moved BAR was refused");
    }
    if reserve_in(&ROWS, 0x10_0000, 4, "acpi").is_err() {
        return TestResult::Fail("the old place of a moved BAR stayed held");
    }
    forget_bars_in(&ROWS, 7);
    if reserve_in(&ROWS, 0x30_0000, 4, "acpi").is_err() {
        return TestResult::Fail("the BAR of a removed function stayed held");
    }
    TestResult::Pass
}
kernel_test_in!("memory/iomem", a_bar_is_held_by_its_function);

/// A window of the kernel's own keeps drivers out, is recorded once, and may
/// lie in the BAR of the function that decodes it.
fn a_window_of_the_kernel_is_nobody_elses() -> TestResult {
    static ROWS: Lock = IrqSafeSpinLock::new(Table::new());
    note_fixed_in(&ROWS, 0x5000, 0x400, "GICD");
    note_fixed_in(&ROWS, 0x5000, 0x1000, "GICD");
    note_fixed_in(&ROWS, 0x5000, 0x400, "GICD");
    if snapshot_of(&ROWS).len() != 1 {
        return TestResult::Fail("one window was recorded twice");
    }
    if !busy_with(reserve_in(&ROWS, 0x5800, 4, "driver"), "GICD") {
        return TestResult::Fail("a driver got registers of the interrupt controller");
    }
    if note_bar_in(&ROWS, 3, 0, 0x4000, 0x4000, "0000:00:0e.0").is_err() {
        return TestResult::Fail("a BAR around a window of the kernel was refused");
    }
    TestResult::Pass
}
kernel_test_in!("memory/iomem", a_window_of_the_kernel_is_nobody_elses);

/// The table grows past its first buffer without losing a row, and lists the
/// rows by address with an inclusive end.
fn the_table_grows_and_lists_in_order() -> TestResult {
    static ROWS: Lock = IrqSafeSpinLock::new(Table::new());
    const COUNT: u64 = 200;
    let mut held = alloc::vec::Vec::new();
    for index in (0..COUNT).rev() {
        match reserve_in(&ROWS, index * 0x100, 0x100, "row") {
            Ok(reservation) => held.push(reservation),
            Err(_) => return TestResult::Fail("the table did not grow"),
        }
    }
    let regions = snapshot_of(&ROWS);
    if regions.len() != COUNT as usize
        || regions.iter().zip(0..).any(|(region, index)| {
            (region.start, region.last) != (index * 0x100, index * 0x100 + 0xFF)
        })
    {
        return TestResult::Fail("the list lost a row or its order");
    }
    drop(held);
    if !snapshot_of(&ROWS).is_empty() {
        return TestResult::Fail("dropped reservations stayed in the list");
    }
    TestResult::Pass
}
kernel_test_in!("memory/iomem", the_table_grows_and_lists_in_order);

/// A long device path keeps its end, cut between characters.
fn a_long_name_keeps_its_end() -> TestResult {
    let long =
        HolderName::new("/soc@0/a-very-long-bus-name@100000000/another-level@0/serial@7e201000");
    if !long.as_str().ends_with("/serial@7e201000") || long.as_str().len() != NAME_LEN {
        return TestResult::Fail("a long name lost its end");
    }
    // Two-byte characters: the cut may not split one.
    let wide = "\u{e9}".repeat(NAME_LEN) + "x";
    let cut = HolderName::new(&wide);
    if cut.as_str() == "<BAD>" || !cut.as_str().ends_with('x') {
        return TestResult::Fail("a name was cut inside a character");
    }
    if HolderName::new("uart").as_str() != "uart" {
        return TestResult::Fail("a short name changed");
    }
    TestResult::Pass
}
kernel_test_in!("memory/iomem", a_long_name_keeps_its_end);
