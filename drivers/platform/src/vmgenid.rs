// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: Copyright (C) 2022 Jason A. Donenfeld <Jason@zx2c4.com>
// Derived work from Linux:
// https://github.com/torvalds/linux/blob/v6.8/drivers/virt/vmgenid.c
// Modified 2026-12-24: rewritten in Rust over NARF's AML namespace.
// Linux kernel credits: see LICENSES.md.

//! The Virtual Machine Generation ID device: 16 bytes of memory that the
//! hypervisor changes when it starts a copy of this machine, such as one
//! restored from a snapshot. A copy has the random pool of its original, so the
//! change goes into the pool, and the pool is seeded again at once.
//!
//! ACPI describes the device (`_HID` or `_CID` `VM_Gen_Counter`; QEMU's
//! `-device vmgenid`): its `ADDR` gives the address of the bytes, and a `Notify`
//! says that they changed. In a device tree it is a `microsoft,vmgenid` node
//! with the bytes as its `reg` and an interrupt for the change.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_aml::Value;
use narf_filesystem::csprng;
use narf_filesystem::sysfs::{kobject_emit_uevent_env, Kobject};
use narf_filesystem::uevent::UeventAction;
use narf_init::InitResult;
use narf_interrupts::dispatch::IrqStatus;
use narf_interrupts::shared_intx::{SharedLine, Trigger};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::sync::SharedRegistryLock;
use narf_memory::ioremap::{ioremap, MmioAttrs};
use narf_scheduler::workqueue::{schedule_work, WorkFn, WorkRef, WorkStruct};

/// `VMGENID_SIZE`.
const SIZE: usize = 16;

/// `vmgenid_acpi_ids`. Firmware does not agree on the case of the second.
const IDS: [&str; 2] = ["VMGENCTR", "VM_GEN_COUNTER"];

/// `struct vmgenid_state`.
struct Generation {
    path: String,
    /// Where the ID is mapped, for good.
    at: u64,
    id: [u8; SIZE],
    node: Option<TcbArc<Kobject>>,
}

static GENERATIONS: SharedRegistryLock<Vec<Generation>> = SharedRegistryLock::new(Vec::new());

impl Generation {
    /// # Safety
    /// `at` is mapped and readable for [`SIZE`] bytes from now on.
    unsafe fn new(path: String, at: u64) -> Self {
        let mut generation = Self {
            path,
            at,
            id: [0; SIZE],
            node: None,
        };
        generation.id = generation.read();
        generation
    }

    fn read(&self) -> [u8; SIZE] {
        core::array::from_fn(|i| {
            // SAFETY: `new` was promised a mapping of SIZE bytes. The host may
            // write them at any time, hence the volatile read.
            unsafe { (self.at as *const u8).add(i).read_volatile() }
        })
    }

    /// The ID, if it is another one than it was.
    fn renew(&mut self) -> Option<[u8; SIZE]> {
        let id = self.read();
        if id == self.id {
            return None;
        }
        self.id = id;
        Some(id)
    }
}

/// `vmgenid_notify`.
fn notify(path: &str, _value: u64) {
    let changed = {
        let mut all = GENERATIONS.lock();
        all.iter_mut()
            .find(|generation| generation.path == path)
            .and_then(|generation| Some((generation.renew()?, generation.node.clone())))
    };
    let Some((id, node)) = changed else {
        return;
    };
    csprng::add_vmfork_randomness(&id);
    if let Some(node) = node {
        kobject_emit_uevent_env(&node, UeventAction::Change, &[("NEW_VMGENID", "1")]);
    }
}

/// `vmgenid_of_ids`.
const COMPATIBLE: &str = "microsoft,vmgenid";

/// The interrupts of the device tree's nodes, held for good.
static LINES: SharedRegistryLock<Vec<SharedLine>> = SharedRegistryLock::new(Vec::new());

/// Looks at every ID. A new one makes it allocate, so not in the interrupt.
// Built-in domain scoping (#4011 S4): the changed-ID work declares
// KEYS. Audit: its product is entropy — a new generation ID goes
// into the random pool and the pool reseeds — plus a change uevent
// on its own sysfs node; it reads the firmware ID mapping and
// FRAME-heap state, runs no driver, module or BPF callback, and
// does not sleep. The ACPI notify path itself stays unscoped:
// AML evaluation sleeps on its own stack, which a
// preemption-pinned scope cannot span.
static CHANGED: WorkStruct =
    WorkStruct::new_in_domain(WorkFn::Sync(look_at_all), narf_lib::id::DomainId::KEYS);

fn look_at_all(_: WorkRef) {
    let paths: Vec<String> = GENERATIONS
        .lock()
        .iter()
        .map(|generation| generation.path.clone())
        .collect();
    for path in &paths {
        notify(path, 0);
    }
}

/// `vmgenid_of_irq_handler`.
fn of_interrupt(_cookie: u64) -> IrqStatus {
    // SAFETY: the work is a static.
    unsafe { schedule_work(&CHANGED) };
    IrqStatus::Handled
}

/// The node's interrupt: its GIC interrupt ID, and whether it is a level.
fn of_irq(blob: &[u8], path: &str) -> Option<(u32, bool)> {
    use narf_interrupts::of_irq::{gic_spi, is_gic, of_irq_parse_one, NodeId};
    let irq = of_irq_parse_one(blob, NodeId::by_path_str(blob, path)?, 0)?;
    if !is_gic(blob, irq.controller) {
        return None;
    }
    gic_spi(&irq)
}

/// The platform device of the node at `path` (`of_platform_device_create`).
fn of_device(path: &str, base: u64) -> TcbArc<Kobject> {
    use narf_filesystem::sysfs::{
        get_or_create_child, get_root, kobject_add_uevent_attr, kobject_emit_uevent,
    };
    let name = path.rsplit('/').next().unwrap_or(path);
    let name = name.split('@').next().unwrap_or(name);
    // `of_device_make_bus_id`.
    let bus_id = format!("{base:x}.{name}");
    let platform = get_or_create_child(&get_or_create_child(&get_root(), "devices"), "platform");
    let device = get_or_create_child(&platform, &bus_id);
    kobject_add_uevent_attr(
        &device,
        format!(
            "DRIVER=vmgenid\nOF_NAME={name}\nOF_FULLNAME={path}\n\
             OF_COMPATIBLE_0={COMPATIBLE}\nOF_COMPATIBLE_N=1\n"
        ),
    );
    device.add_symlink("subsystem", "../../../bus/platform");
    let bus = get_or_create_child(&get_or_create_child(&get_root(), "bus"), "platform");
    get_or_create_child(&bus, "devices").add_symlink(
        bus_id.as_str(),
        format!("../../../devices/platform/{bus_id}"),
    );
    kobject_emit_uevent(&device, UeventAction::Add);
    device
}

/// `vmgenid_add_of`.
fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    use narf_bus::ProbeError::BadDevice;
    let (base, len) = narf_firmware_fdt::translate::node_reg(blob, path, 0).ok_or(BadDevice)?;
    if len < SIZE as u64 {
        return Err(BadDevice);
    }
    let (intid, level) = of_irq(blob, path).ok_or(BadDevice)?;
    let trigger = Trigger {
        level,
        active_low: false,
    };
    // SAFETY: the GIC is up before the devices are probed, and the node's
    // interrupt resolves to this ID.
    let line = unsafe { SharedLine::get_spi(intid, trigger) }.map_err(|_| BadDevice)?;
    // SAFETY: the node says that these bytes are the device's; they are only
    // read. `devm_platform_get_and_ioremap_resource`.
    let claim = unsafe { narf_bus::claim_mmio(base, SIZE as u64, path) }.map_err(|_| BadDevice)?;
    // SAFETY: just mapped, and never unmapped.
    let mut generation = unsafe { Generation::new(String::from(path), claim.region().virt) };
    csprng::add_uncredited(&generation.id);
    generation.node = Some(of_device(path, base));
    GENERATIONS.lock().push(generation);
    let action = narf_interrupts::IrqAction {
        name: "vmgenid",
        cookie: 0,
        handler: of_interrupt,
        domain: narf_lib::id::DomainId::ACPI,
    };
    if line.request_irq(action).is_err() {
        GENERATIONS
            .lock()
            .retain(|generation| generation.path != path);
        return Err(BadDevice);
    }
    claim.keep();
    LINES.lock().push(line);
    Ok(())
}

fn is_vmgenid(path: &str) -> bool {
    narf_aml::device_hid(path)
        .into_iter()
        .chain(narf_aml::device_cids(path))
        .any(|id| IDS.iter().any(|known| id.eq_ignore_ascii_case(known)))
}

/// The address in what `ADDR` gives: a package of its low and its high half.
fn address(value: &Value) -> Option<u64> {
    match value {
        Value::Package(halves) => match halves[..] {
            [Value::Integer(low), Value::Integer(high)] => Some(low | (high << 32)),
            _ => None,
        },
        _ => None,
    }
}

/// `vmgenid_add_acpi` for every such device.
fn acpi_probe() -> InitResult {
    let mut found = InitResult::NotPresent;
    for path in narf_aml::list_all_device_paths() {
        if !is_vmgenid(&path) || !crate::intel_scu_ipc::acpi_device_present(&path) {
            continue;
        }
        let Ok(value) = narf_aml::eval::evaluate_object(&format!("{path}.ADDR"), &[]) else {
            continue;
        };
        // QEMU says 0 when its firmware gave the ID no memory.
        let Some(phys) = address(&value).filter(|&phys| phys != 0) else {
            continue;
        };
        // SAFETY: the firmware set these bytes aside for the device, and they
        // are only read. They are ordinary memory: `memremap(MEMREMAP_WB)`.
        let Ok(mapping) = (unsafe { ioremap(phys, SIZE as u64, MmioAttrs::WriteBack) }) else {
            continue;
        };
        // SAFETY: just mapped, and never unmapped.
        let mut generation = unsafe { Generation::new(path.clone(), mapping.va()) };
        csprng::add_uncredited(&generation.id);
        generation.node = narf_filesystem::sysfs::acpi_bus::acpi_platform_device(&path, "vmgenid");
        GENERATIONS.lock().push(generation);
        narf_aml::sync::register_notify_handler(&path, notify);
        found = InitResult::Ok;
    }
    found
}

/// Register the device-tree match, and look for the ACPI device once the
/// namespace is there.
pub fn register_initcalls() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "vmgenid",
        compatible: &[COMPATIBLE],
        probe: dt_probe,
    });
    narf_init::register(narf_init::Stage::Device, "vmgenid", acpi_probe);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU8, Ordering};
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    /// A new ID is seen once, and only a new one.
    fn smoke_vmgenid_sees_a_new_id() -> TestResult {
        static ID: [AtomicU8; SIZE] = [const { AtomicU8::new(7) }; SIZE];
        ID[SIZE - 1].store(7, Ordering::Release);
        // SAFETY: a static of SIZE bytes.
        let mut generation = unsafe { Generation::new(String::from("\\T"), ID.as_ptr() as u64) };
        kt_assert_eq!(generation.id, [7; SIZE]);
        kt_assert!(generation.renew().is_none());
        ID[SIZE - 1].store(8, Ordering::Release);
        let mut other = [7; SIZE];
        other[SIZE - 1] = 8;
        kt_assert_eq!(generation.renew(), Some(other));
        kt_assert!(generation.renew().is_none());
        TestResult::Pass
    }
    kernel_test_in!("drivers/platform/vmgenid", smoke_vmgenid_sees_a_new_id);

    /// `ADDR` is a package of two integers, and nothing else.
    fn smoke_vmgenid_address() -> TestResult {
        let half = Value::Integer;
        kt_assert_eq!(
            address(&Value::Package(narf_aml::shared_vec_of([
                half(0x1234_5028),
                half(0x2)
            ]))),
            Some(0x2_1234_5028)
        );
        kt_assert_eq!(address(&half(0x1000)), None);
        kt_assert_eq!(
            address(&Value::Package(narf_aml::shared_vec_of([half(1)]))),
            None
        );
        kt_assert_eq!(
            address(&Value::Package(narf_aml::shared_vec_of([
                half(1),
                Value::String(narf_aml::SharedString::from("2"))
            ]))),
            None
        );
        TestResult::Pass
    }
    kernel_test_in!("drivers/platform/vmgenid", smoke_vmgenid_address);

    /// The bytes and the interrupt of a `microsoft,vmgenid` node; one without
    /// an interrupt has none.
    fn smoke_vmgenid_device_tree() -> TestResult {
        let mut b = narf_bus::of_cpu::FdtBuilder::new();
        b.cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .cells("interrupt-parent", &[1]);
        b.begin("intc@8000000")
            .string("compatible", "arm,gic-v3")
            .prop("interrupt-controller", &[])
            .cells("#interrupt-cells", &[3])
            .cells("reg", &[0, 0x0800_0000, 0, 0x10000])
            .cells("phandle", &[1])
            .end();
        b.begin("rng@80000000")
            .string("compatible", COMPATIBLE)
            .cells("reg", &[0, 0x8000_0000, 0, 0x1000])
            .cells("interrupts", &[0, 35, 1])
            .end();
        b.begin("rng@90000000")
            .string("compatible", COMPATIBLE)
            .cells("reg", &[0, 0x9000_0000, 0, 0x1000])
            .end();
        let blob = b.finish();
        kt_assert_eq!(
            narf_firmware_fdt::translate::node_reg(&blob, "/rng@80000000", 0),
            Some((0x8000_0000, 0x1000))
        );
        kt_assert_eq!(of_irq(&blob, "/rng@80000000"), Some((67, false)));
        kt_assert_eq!(of_irq(&blob, "/rng@90000000"), None);
        TestResult::Pass
    }
    kernel_test_in!("drivers/platform/vmgenid", smoke_vmgenid_device_tree);
}
