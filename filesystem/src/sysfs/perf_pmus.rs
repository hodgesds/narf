// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/events/core.c (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The attributes that every PMU has
// (pmu_dev_attrs) are adapted from that file.

//! `/sys/bus/event_source/devices/<pmu>` of the PMUs in the registry
//! ([`narf_lib::perf_pmu`]), and the attributes that every PMU has.

use alloc::format;
use alloc::sync::Arc;

use narf_lib::perf_pmu::{MuxInterval, Pmu};

use super::{
    cpu_list, get_or_create_child, get_root, kobject_add_attr, kobject_add_writable_attr, Kobject,
};
use crate::FsError;

/// `DEVICE_ATTR_RW(perf_event_mux_interval_ms)`.
fn add_mux_interval_attr(dir: &Kobject, interval: &'static MuxInterval) {
    kobject_add_writable_attr(
        dir,
        "perf_event_mux_interval_ms",
        move || format!("{}\n", interval.ms()),
        move |buf| store_mux_interval(interval, buf),
    );
}

/// `perf_event_mux_interval_ms_store`.
fn store_mux_interval(interval: &MuxInterval, buf: &[u8]) -> Result<(), FsError> {
    let ms = core::str::from_utf8(buf)
        .ok()
        .and_then(|text| crate::fsopts::kstrtoint(text, 0))
        .ok_or(FsError::InvalidData)?;
    if interval.set_ms(ms) {
        Ok(())
    } else {
        Err(FsError::InvalidData)
    }
}

/// `perf_event_mux_interval_ms` of a PMU that is not in the registry. The CPUs'
/// own PMUs have an interval that the perf core uses; nothing waits for a turn
/// on the others, where Linux keeps the value too.
pub(super) fn add_common_attrs(devices: &Arc<Kobject>) {
    use narf_lib::perf_pmu::{ATOM_MUX_INTERVAL, CORE_MUX_INTERVAL};
    static SOFTWARE: MuxInterval = MuxInterval::new();
    static NARF_TRACE: MuxInterval = MuxInterval::new();
    static KPROBE: MuxInterval = MuxInterval::new();
    static UPROBE: MuxInterval = MuxInterval::new();
    let intervals: [(&str, &'static MuxInterval); 7] = [
        ("cpu", &CORE_MUX_INTERVAL),
        ("cpu_core", &CORE_MUX_INTERVAL),
        ("cpu_atom", &ATOM_MUX_INTERVAL),
        ("software", &SOFTWARE),
        ("narf_trace", &NARF_TRACE),
        ("kprobe", &KPROBE),
        ("uprobe", &UPROBE),
    ];
    for (name, interval) in intervals {
        if let Some(dir) = devices.get_child(name) {
            add_mux_interval_attr(&dir, interval);
        }
    }
}

/// `pmu_dev_alloc` for one PMU under `devices`.
fn publish_under(devices: &Arc<Kobject>, pmu: &Arc<Pmu>) {
    let dir = get_or_create_child(devices, pmu.name());
    let type_id = pmu.type_id();
    kobject_add_attr(&dir, "type", move || format!("{type_id}\n"));
    let shown = Arc::clone(pmu);
    let stored = Arc::clone(pmu);
    kobject_add_writable_attr(
        &dir,
        "perf_event_mux_interval_ms",
        move || format!("{}\n", shown.mux_interval().ms()),
        move |buf| store_mux_interval(stored.mux_interval(), buf),
    );
    if pmu.cpumask().is_some() {
        let pmu = Arc::clone(pmu);
        // "%*pbl\n"
        kobject_add_attr(&dir, "cpumask", move || {
            cpu_list(
                &pmu.cpumask().unwrap_or_default(),
                narf_lib::smp::cpu_id_bound(),
            )
        });
    }
    for group in pmu.groups() {
        get_or_create_child(&dir, group);
    }
    for attr in pmu.attrs() {
        let group = get_or_create_child(&dir, attr.group);
        let text = attr.text;
        kobject_add_attr(&group, attr.name, move || format!("{text}\n"));
    }
}

/// The registered PMUs, below `devices`.
pub(super) fn publish_registered(devices: &Arc<Kobject>) {
    for pmu in narf_lib::perf_pmu::all() {
        publish_under(devices, &pmu);
    }
}

/// `/sys/bus/event_source/devices/<name>` of a PMU that was just registered.
pub fn publish_perf_pmu(pmu: &Arc<Pmu>) {
    let bus = get_or_create_child(&get_root(), "bus");
    let event_source = get_or_create_child(&bus, "event_source");
    publish_under(&get_or_create_child(&event_source, "devices"), pmu);
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::string::String;
    use alloc::vec;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::cpumask::CpuMask;
    use narf_lib::perf_pmu::{PmuAttr, PmuCaps, PmuContext, PmuDescription};

    /// A PMU's directory has its type, its interval and its attributes, each
    /// with a newline, and a `cpumask` only if CPUs share it.
    fn smoke_sysfs_registered_pmu() -> TestResult {
        let pmu = Pmu::unregistered_for_test(
            42,
            PmuDescription {
                name: String::from("narf_test_pmu"),
                context: PmuContext::Uncore,
                caps: PmuCaps::default(),
                attrs: vec![
                    PmuAttr::format("event", "config:0-7"),
                    PmuAttr::event("energy-pkg.unit", "Joules"),
                ],
                groups: &["format", "events", "caps"],
                cpumask: Some(Box::new(|| CpuMask::from_u64(1))),
            },
        );
        let root = Kobject::new_root("devices");
        publish_under(&root, &pmu);
        let Some(dir) = root.get_child("narf_test_pmu") else {
            return TestResult::Fail("the PMU has no directory");
        };
        let read = |group: &str, name: &str| dir.get_child(group)?.attr_show(name);
        if dir.attr_show("type") != Some(String::from("42\n"))
            || dir.attr_show("cpumask").as_deref() != Some("0\n")
            || read("format", "event").as_deref() != Some("config:0-7\n")
            || read("events", "energy-pkg.unit").as_deref() != Some("Joules\n")
            || dir.get_child("caps").is_none()
        {
            return TestResult::Fail("a registered PMU's attributes are wrong");
        }
        if dir.attr_store("perf_event_mux_interval_ms", b"0\n") != Some(Err(FsError::InvalidData))
            || dir.attr_store("perf_event_mux_interval_ms", b"x") != Some(Err(FsError::InvalidData))
            || dir.attr_store("perf_event_mux_interval_ms", b"0x10\n") != Some(Ok(()))
            || dir.attr_show("perf_event_mux_interval_ms").as_deref() != Some("16\n")
        {
            return TestResult::Fail("perf_event_mux_interval_ms");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/sysfs/perf", smoke_sysfs_registered_pmu);
}
