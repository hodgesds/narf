// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture tests for the pure pieces of the recovery machinery:
//! the endpoint-command TRB encodings and the dequeue-cursor
//! canonicalization `reset_endpoint` relies on. The MMIO sequences
//! themselves reuse the already-proven submit/await machinery (the
//! `bulk_stop` Bus adapter) and are exercised by the live QEMU
//! gates; these tests pin the decisions that can be proven without
//! a controller.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// Reset Endpoint / Set TR Dequeue Pointer TRB layout: dword 0..1
/// carry the dequeue pointer (bit 0 = DCS), dword 2 is zero, dword 3
/// packs type / slot / DCI — and crucially NOT the command-ring
/// cycle bit, which `submit_command_record` patches in.
fn smoke_xhci_endpoint_command_words() -> TestResult {
    let words = Xhci::endpoint_command_words(TRB_TYPE_RESET_ENDPOINT_CMD, 5, 3, 0);
    let expected: [u32; 4] = [0, 0, 0, (14 << 10) | (5 << 24) | (3 << 16)];
    if words != expected {
        return TestResult::Fail("Reset Endpoint TRB words mismatch");
    }
    let dequeue: u64 = 0x1234_5001;
    let words = Xhci::endpoint_command_words(TRB_TYPE_SET_TR_DEQUEUE_CMD, 5, 3, dequeue);
    let expected: [u32; 4] = [0x1234_5001, 0, 0, (16 << 10) | (5 << 24) | (3 << 16)];
    if words != expected {
        return TestResult::Fail("Set TR Dequeue Pointer TRB words mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/xhci", smoke_xhci_endpoint_command_words);

/// The canonical cursor: mid-ring cursors pass through untouched;
/// a cursor sitting on the Link TRB slot wraps to the ring start
/// with the cycle bit toggled (the same rule as `bulk_stop::Plan`).
fn smoke_xhci_canonical_cursor_wraps_at_link() -> TestResult {
    if Xhci::canonical_cursor(64, 17, 1) != (17, 1) {
        return TestResult::Fail("mid-ring cursor changed");
    }
    if Xhci::canonical_cursor(64, 63, 1) != (0, 0) {
        return TestResult::Fail("link-slot cursor did not wrap and toggle");
    }
    if Xhci::canonical_cursor(64, 63, 0) != (0, 1) {
        return TestResult::Fail("link-slot cursor toggle wrong from cycle 0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci",
    smoke_xhci_canonical_cursor_wraps_at_link
);

/// A controller starts its event ring over after a reset. Entries of an
/// earlier lap have the cycle bit that the first lap expects, so none may
/// stay.
fn smoke_xhci_reset_empties_the_event_ring() -> TestResult {
    let Ok(ring) = narf_io::alloc_staging(4096, DomainId::HOST) else {
        return TestResult::Skip("no DMA memory");
    };
    let base = ring.cpu_mut_ptr::<u32>();
    let words = ER_SEG_TRBS * 4;
    for word in 0..words {
        // SAFETY: inside the page this test allocated.
        unsafe { base.add(word).write_volatile(u32::MAX) };
    }
    clear_event_ring(&ring);
    let left = (0..words).any(|word| {
        // SAFETY: as above.
        unsafe { base.add(word).read_volatile() != 0 }
    });
    if left {
        return TestResult::Fail("an old event survived the reset");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/xhci", smoke_xhci_reset_empties_the_event_ring);

/// The slot table is refused while a controller reset has it closed, and only
/// then. It is not locked meanwhile: the reset runs the sleep pumps, and an
/// attempt at an address that one of them ends on the same CPU gives its slot
/// back under the lock.
fn smoke_xhci_slot_table_refused_only_during_reset() -> TestResult {
    let slots = IrqSafeSpinLock::new(7u32);
    let flag = core::sync::atomic::AtomicBool::new(false);
    if lock_unless_resetting(&slots, &flag).map(|g| *g) != Some(7) {
        return TestResult::Fail("free slot table refused");
    }
    {
        let _resetting = SlotsResetting::begin(slots.lock(), &flag);
        if slots.try_lock().is_none() {
            return TestResult::Fail("the slot table stays locked for a whole reset");
        }
        if lock_unless_resetting(&slots, &flag).is_some() {
            return TestResult::Fail("slot table given out during a reset");
        }
    }
    if flag.load(Ordering::Acquire) {
        return TestResult::Fail("reset still flagged after its end");
    }
    if lock_unless_resetting(&slots, &flag).is_none() {
        return TestResult::Fail("slot table refused after the reset");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci",
    smoke_xhci_slot_table_refused_only_during_reset
);
