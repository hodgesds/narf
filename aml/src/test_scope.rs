// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Scoped namespace/register-table ownership for serialized kernel smokes.
//!
//! What was derived from the namespace goes with it: the recorded scan and
//! the enumerated marks, so `acpi_bus_scan()` inside a scope scans the
//! fixture and not the machine.

use core::sync::atomic::{AtomicBool, Ordering};

use super::{acpi_scan, serial_bus, Namespace, NAMESPACE};

static ACTIVE: AtomicBool = AtomicBool::new(false);

#[derive(Debug)]
pub struct TestNamespace {
    namespace: Namespace,
    scanned: acpi_scan::Scanned,
    marks: serial_bus::Marks,
    _regions: super::oregion::TestRegions,
}

/// Isolate a test's namespace, its scan and enumerated marks, and OpRegion
/// tables; restore them at Drop.
///
/// # Safety
/// The caller must serialize all namespace/OpRegion parsing and evaluation
/// against this scope. No running production AML transaction may retain a
/// node, method-body offset or region reference into the replaced tables.
pub unsafe fn __test_namespace_scope() -> TestNamespace {
    assert!(
        !ACTIVE.swap(true, Ordering::AcqRel),
        "nested AML test namespace"
    );
    let namespace = {
        let mut namespace = NAMESPACE.lock();
        let saved = core::mem::take(&mut *namespace);
        // Explicit synthetic AML2+ profile confined to this unsafe test
        // scope; production derives the width only from the actual DSDT.
        namespace.integer_width = Some(64);
        saved
    };
    TestNamespace {
        namespace,
        scanned: acpi_scan::__swap_scanned_for_test(None),
        marks: serial_bus::__swap_marks_for_test(serial_bus::Marks::new()),
        _regions: super::oregion::TestRegions::capture(),
    }
}

impl Drop for TestNamespace {
    fn drop(&mut self) {
        core::mem::swap(&mut *NAMESPACE.lock(), &mut self.namespace);
        acpi_scan::__swap_scanned_for_test(self.scanned.take());
        serial_bus::__swap_marks_for_test(core::mem::take(&mut self.marks));
        ACTIVE.store(false, Ordering::Release);
    }
}
