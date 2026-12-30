// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/irq/<n>/`: one directory per interrupt descriptor
//! (`kernel/irq/irqdesc.c` `irq_kobj_type`, `irq_sysfs_add`), with
//! `per_cpu_count`, `chip_name`, `hwirq`, `type`, `wakeup`, `name` and
//! `actions` (all 0444). `<n>` is the dispatch vector, the number
//! `/proc/irq/<n>` and `/proc/interrupts` use. A directory exists while
//! `/proc/irq/<n>` does: procfs's `register_irq_proc` / `unregister_irq_proc`
//! hooks add and remove it.

use alloc::format;
use alloc::string::String;

use narf_interrupts::irq_desc::{self, IrqDescInfo};

use super::{get_or_create_child, get_root, kobject_add_attr, Kobject};
use narf_lib::tcb_arena::TcbArc;

/// `/sys/kernel/irq` (`irq_kobj_base`), present even with no descriptor.
fn base() -> TcbArc<Kobject> {
    get_or_create_child(&get_or_create_child(&get_root(), "kernel"), "irq")
}

/// Create `/sys/kernel/irq` itself (`irq_sysfs_init`).
pub(super) fn populate(kernel: &TcbArc<Kobject>) {
    let _ = get_or_create_child(kernel, "irq");
}

/// `chip_name_show`: `"%s\n"`, or nothing without a chip.
fn chip_name(d: &IrqDescInfo) -> String {
    d.chip_name
        .as_deref()
        .map_or_else(String::new, |c| format!("{c}\n"))
}

/// `hwirq_show`: `"%lu\n"`, or nothing without a domain.
fn hwirq(d: &IrqDescInfo) -> String {
    d.hwirq.map_or_else(String::new, |h| format!("{h}\n"))
}

/// `type_show`.
fn trigger(d: &IrqDescInfo) -> String {
    String::from(if d.level { "level\n" } else { "edge\n" })
}

/// `wakeup_show`: `str_enabled_disabled`.
fn wakeup(d: &IrqDescInfo) -> String {
    String::from(if d.wakeup { "enabled\n" } else { "disabled\n" })
}

/// `name_show`: the flow handler's name, or nothing.
fn name(d: &IrqDescInfo) -> String {
    d.flow.map_or_else(String::new, |n| format!("{n}\n"))
}

/// `actions_show`: comma-joined, newline only when there is one.
fn actions(d: &IrqDescInfo) -> String {
    if d.actions.is_empty() {
        return String::new();
    }
    let mut out = d.actions.join(",");
    out.push('\n');
    out
}

/// `irq_sysfs_add(irq, desc)`.
pub(crate) fn register(vector: u8) {
    let dir = get_or_create_child(&base(), &format!("{vector}"));
    kobject_add_attr(&dir, "per_cpu_count", move || {
        irq_desc::per_cpu_count(vector)
    });
    kobject_add_attr(&dir, "chip_name", move || {
        chip_name(&irq_desc::describe(vector))
    });
    kobject_add_attr(&dir, "hwirq", move || hwirq(&irq_desc::describe(vector)));
    kobject_add_attr(&dir, "type", move || trigger(&irq_desc::describe(vector)));
    kobject_add_attr(&dir, "wakeup", move || wakeup(&irq_desc::describe(vector)));
    kobject_add_attr(&dir, "name", move || name(&irq_desc::describe(vector)));
    kobject_add_attr(&dir, "actions", move || {
        actions(&irq_desc::describe(vector))
    });
}

/// `irq_sysfs_del(desc)`.
pub(crate) fn unregister(vector: u8) {
    base().remove_child(&format!("{vector}"));
}

fn smoke_sysfs_kernel_irq_desc() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let d = IrqDescInfo {
        chip_name: Some(String::from("IO-APIC")),
        hwirq: Some(9),
        level: true,
        flow: Some("fasteoi"),
        actions: alloc::vec!["acpi", "i801_smbus"],
        wakeup: true,
    };
    if chip_name(&d) != "IO-APIC\n"
        || hwirq(&d) != "9\n"
        || trigger(&d) != "level\n"
        || name(&d) != "fasteoi\n"
        || actions(&d) != "acpi,i801_smbus\n"
        || wakeup(&d) != "enabled\n"
    {
        return TestResult::Fail("an irq_attrs show differs from Linux");
    }
    let none = IrqDescInfo::default();
    if !chip_name(&none).is_empty()
        || !hwirq(&none).is_empty()
        || !name(&none).is_empty()
        || !actions(&none).is_empty()
        || trigger(&none) != "edge\n"
        || wakeup(&none) != "disabled\n"
    {
        return TestResult::Fail("a chipless descriptor's attributes are not empty/edge/disabled");
    }
    // /proc/interrupts shows the same facts (`irq_seq_show`).
    let tail = crate::procfs::irq::interrupts_chip_tail(&d, 8);
    let want = if cfg!(target_arch = "aarch64") {
        "  IO-APIC     9 Level   -fasteoi   acpi, i801_smbus"
    } else {
        "  IO-APIC     9-fasteoi   acpi, i801_smbus"
    };
    if tail != want {
        return TestResult::Fail("the /proc/interrupts chip part differs from irq_seq_show");
    }
    let bare = crate::procfs::irq::interrupts_chip_tail(&none, 8);
    let want = if cfg!(target_arch = "aarch64") {
        "  None           Edge    "
    } else {
        "  None          "
    };
    if bare != want {
        return TestResult::Fail("a chipless /proc/interrupts line differs from irq_seq_show");
    }
    // A vector the allocator hands out gets a directory with every file,
    // and loses it when freed.
    let Ok(v) = narf_interrupts::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    register(v);
    let dir = base().get_child(&format!("{v}"));
    let complete = dir.as_ref().is_some_and(|d| {
        [
            "per_cpu_count",
            "chip_name",
            "hwirq",
            "type",
            "wakeup",
            "name",
            "actions",
        ]
        .iter()
        .all(|a| d.has_attr(a))
    });
    unregister(v);
    let gone = base().get_child(&format!("{v}")).is_none();
    let _ = narf_interrupts::vector::free(v);
    if !complete || !gone {
        return TestResult::Fail("/sys/kernel/irq/<n> was incomplete or outlived unregister");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/kernel", smoke_sysfs_kernel_irq_desc);
