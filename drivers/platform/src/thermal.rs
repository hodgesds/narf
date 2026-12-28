// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI Thermal Zone driver — composition shim.
//!
//! Spec: ACPI 6.5 §11 (Thermal Management).
//!   <https://uefi.org/specs/ACPI/>
//!
//! Zone modelling lives in exactly one place: `narf_power::acpi_thermal`
//! owns enumeration (ThermalZone nodes ∪ `PNP0C0F`, deduplicated), the
//! full trip-point table (`_CRT`/`_HOT`/`_PSV`/`_AC0..=_AC9`/`_TC1`/
//! `_TC2`) and trip classification. This module used to carry a second,
//! divergent zone walk (its own `_CRT`/`_PSV` reads, invented fallbacks,
//! one poll task per zone); that duplicate is retired (#910).
//!
//! What remains here is the platform-side composition:
//!   1. register every ACPI zone with the generic `narf_power::thermal`
//!      registry via the ACPI layer's bridge
//!      (`register_with_generic_registry`), and
//!   2. run the bridge's `monitor()` task, which reads `_TMP` when a zone
//!      is due: on a firmware notification, after a resume, and at the
//!      firmware's `_TZP` / `_TSP` rates where it gives any.
//!
//! The generic registry itself is created earlier — power's
//! `thermal-registry` initcall at Stage::PostCore (#907) — so by the
//! time this Stage::Subsys initcall runs, registration cannot hit
//! `NotInitialised` in a correctly ordered boot. Registration failures
//! are logged by the bridge, never swallowed.

extern crate alloc;

use core::fmt::Write;

use narf_power::acpi_thermal::{monitor, register_with_generic_registry};
use narf_power::bootstrap_thermal_authority;

pub fn init() {
    let cap = bootstrap_thermal_authority();

    // The bridge reads the trip points and skips zones without a
    // sensor; per-zone failures are logged inside it.
    let registered = register_with_generic_registry(&cap);
    let _ = writeln!(
        narf_console::Writer,
        "  acpi-thermal: {} zone(s) registered with the thermal registry",
        registered
    );
    if registered == 0 {
        // No usable zones (or a repeat call — the bridge is
        // idempotent). Don't spawn a task with nothing to read.
        return;
    }

    // One task for every bridged zone, declared in the ACPI domain
    // (#4011 S4). On its own stack: `_TMP` is AML, which sleeps for
    // the EC and for AML mutexes, and a long evaluation must not
    // keep the CPU from other tasks. Registration above ran
    // pre-spawn in the FRAME initcall; the monitor's crossings are
    // enumerated in `narf_power::acpi_thermal`: cooling callbacks
    // nest their device domain, passive cooling is ACPI family,
    // and critical shutdown nests a FRAME crossing. Evaluation
    // results and namespace objects are shared-seam.
    narf_scheduler::spawn_stackful_in_domain(monitor(), narf_lib::id::DomainId::ACPI);
}
