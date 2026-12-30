// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: Linux kernel contributors
//
// Linux sources for portions of this file:
// - drivers/base/core.c (GPL-2.0-only), online_store, device_online,
//   device_offline
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/base/core.c
// - drivers/base/cpu.c (GPL-2.0-only), cpu_subsys_online, cpu_subsys_offline
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/base/cpu.c
// Linux kernel credits: see LICENSES.md.

//! `/sys/devices/system/cpu/cpu<N>/online`: 0 takes the CPU down, 1 starts it
//! again ([`narf_scheduler::cpu_hotplug`]).

use alloc::format;
use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;

use narf_capabilities::{Cap, Invoke};
use narf_filesystem::sysfs::{
    get_or_create_child, get_root, kobject_add_writable_attr, kobject_emit_uevent,
    kobject_remove_attr, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;
use narf_scheduler::affinity::CpuId;
use narf_scheduler::cpu_hotplug::{cpu_down, cpu_up, hotpluggable};
use narf_scheduler::cpu_lifecycle::{can_stop, CpuLifecycle, HotPlugError};

fn fs_error(error: HotPlugError) -> FsError {
    match error {
        HotPlugError::Busy => FsError::Busy,
        HotPlugError::Unsupported => FsError::OperationNotSupported,
        HotPlugError::Denied => FsError::OperationNotPermitted,
        // `cpuhp_bringup_ap`: `-EIO`.
        HotPlugError::DidNotStart => FsError::Io(narf_block::BlockError::IOError),
        _ => FsError::InvalidData,
    }
}

/// `online_store`, which succeeds as well if the CPU is as asked for already.
fn store(device: &Kobject, cpu: CpuId, data: &[u8]) -> Result<(), FsError> {
    let online = crate::reboot_sysfs::kstrtobool(data)?;
    let cap: Cap<CpuLifecycle, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let (result, action) = match online {
        true => (cpu_up(cpu, &cap), UeventAction::Online),
        false => (cpu_down(cpu, &cap), UeventAction::Offline),
    };
    match result {
        Ok(()) => kobject_emit_uevent(device, action),
        Err(HotPlugError::NoChange) => {}
        Err(error) => return Err(fs_error(error)),
    }
    Ok(())
}

fn add(cpu_dir: &TcbArc<Kobject>, cpu: u32) {
    let device = get_or_create_child(cpu_dir, &format!("cpu{cpu}"));
    // The attribute is the device's own, which must not keep itself alive.
    let weak = TcbArc::downgrade(&device);
    kobject_add_writable_attr(
        &device,
        "online",
        move || format!("{}\n", u8::from(narf_lib::smp::is_online(cpu))),
        move |data| match weak.upgrade() {
            Some(device) => store(&device, CpuId(cpu), data),
            None => Err(FsError::NoDevice),
        },
    );
}

/// A CPU that the architecture cannot stop has no `online` file
/// (`arch_cpu_is_hotpluggable`, `offline_disabled`).
fn remove(cpu_dir: &TcbArc<Kobject>, cpu: u32) {
    let device = get_or_create_child(cpu_dir, &format!("cpu{cpu}"));
    kobject_remove_attr(&device, "online");
}

/// Make the files of the CPUs that can go offline writable. Returns whether there
/// is one.
pub fn register() -> bool {
    let devices = get_or_create_child(&get_root(), "devices");
    let system = get_or_create_child(&devices, "system");
    let cpu_dir = get_or_create_child(&system, "cpu");
    let mut any = false;
    for cpu in 0..narf_lib::smp::cpu_count() {
        if hotpluggable(CpuId(cpu)) {
            add(&cpu_dir, cpu);
            any = true;
        } else if !can_stop(CpuId(cpu)) {
            remove(&cpu_dir, cpu);
        }
    }
    any
}

#[cfg(feature = "kernel-test")]
#[path = "cpu_online_tests.rs"]
mod tests;
