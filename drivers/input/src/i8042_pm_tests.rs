// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PS/2 ports as wakeup devices, on a port of the test's own. No register
//! of the controller is touched.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// A vector that no device uses in the kernel-test boot.
static VECTOR: AtomicU8 = AtomicU8::new(0);
static PORT: Port = Port::new("narf-serio.0", "test port", &VECTOR);

/// A port arms its line for a suspend only while it is routed and may wake the
/// system, once, and disarms what it armed, whatever `power/wakeup` says by
/// then. Its bytes are wakeup events of its device.
fn smoke_i8042_port_wakes_when_enabled() -> TestResult {
    const LINE: u8 = 200;
    if narf_interrupts::wake::wake_armed(LINE) {
        return TestResult::Skip("the test's vector is in use");
    }
    let hook = wakeup::__test_swap_class_hook(None);
    let device = wakeup::platform_device_set_wakeup_capable(PORT.name);
    let armed = || narf_interrupts::wake::wake_armed(LINE);
    let events = || wakeup::wakeup_stats(device).map_or(0, |stats| stats.event_count);
    VECTOR.store(LINE, Ordering::Release);
    let r = (|| {
        PORT.disarm_wake();
        PORT.arm_wake();
        PORT.wakeup_event();
        if armed() || events() != 0 {
            return Err("a port that may not wake the system armed its line");
        }
        let _ = wakeup::wakeup_store(device, b"enabled");
        VECTOR.store(0, Ordering::Release);
        PORT.arm_wake();
        if narf_interrupts::wake::wake_armed(0) || armed() {
            return Err("a port without an interrupt armed one");
        }
        VECTOR.store(LINE, Ordering::Release);
        PORT.arm_wake();
        PORT.arm_wake();
        if !armed() {
            return Err("a port that may wake the system did not arm its line");
        }
        PORT.wakeup_event();
        PORT.wakeup_event();
        if events() != 2 {
            return Err("a byte is not one wakeup event");
        }
        let _ = wakeup::wakeup_store(device, b"disabled");
        PORT.disarm_wake();
        PORT.disarm_wake();
        if armed() {
            return Err("the resume left the line armed");
        }
        Ok(())
    })();
    PORT.disarm_wake();
    let _ = wakeup::wakeup_store(device, b"disabled");
    VECTOR.store(0, Ordering::Release);
    wakeup::__test_swap_class_hook(hook);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/input", smoke_i8042_port_wakes_when_enabled);

/// While the resume talks to the devices, the interrupt handlers leave the port
/// alone; otherwise its bytes are theirs. And a byte belongs to the port that
/// the controller's status names.
fn smoke_i8042_interrupts_wait_for_the_resume() -> TestResult {
    if STATE.load(Ordering::Acquire) != ACTIVE {
        return TestResult::Skip("a suspend is in progress");
    }
    let active = interrupt_locked();
    set_resuming();
    let resuming = interrupt_locked();
    set_active();
    if active {
        return TestResult::Fail("an active port kept its bytes from the drivers");
    }
    if !resuming {
        return TestResult::Fail("a handler took a byte the resume waits for");
    }
    if port_of(0x01).name != "serio0" || port_of(0x21).name != "serio1" {
        return TestResult::Fail("a byte was given to the wrong port");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/input", smoke_i8042_interrupts_wait_for_the_resume);
