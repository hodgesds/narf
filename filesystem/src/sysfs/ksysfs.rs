// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/` attributes that belong to no other subsystem:
//! Linux `kernel/ksysfs.c::kernel_attrs`.
//!
//! - `address_bits`, `cpu_byteorder`: properties of the build.
//! - `fscaps`: whether an exec honours `security.capability`
//!   (`file_caps_enabled`). The exec path owns the switch, so the userspace
//!   crate publishes it through [`install_fscaps_hook`].
//!
//! Left out as Linux leaves them out in the equivalent configuration:
//! `profiling` (no `CONFIG_PROFILING`: NARF has no `/proc/profile` sampling
//! buffer), `kexec_loaded` / `kexec_crash_loaded` (no `CONFIG_KEXEC_CORE`),
//! `vmcoreinfo` (no `CONFIG_VMCORE_INFO`) and `uevent_helper` (no
//! `CONFIG_UEVENT_HELPER`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

use super::{get_or_create_child, get_root, kobject_add_attr, Kobject};

/// `address_bits_show`: `sizeof(void *) * 8`.
fn address_bits() -> String {
    format!("{}\n", core::mem::size_of::<*const u8>() * 8)
}

/// `cpu_byteorder_show`: `CPU_BYTEORDER_STRING`.
fn cpu_byteorder() -> String {
    String::from(if cfg!(target_endian = "little") {
        "little\n"
    } else {
        "big\n"
    })
}

/// The build-property half of `kernel_attrs`, added by `populate_kernel_dir`.
pub(super) fn populate(kernel: &Arc<Kobject>) {
    kobject_add_attr(kernel, "address_bits", address_bits);
    kobject_add_attr(kernel, "cpu_byteorder", cpu_byteorder);
}

/// Publish `/sys/kernel/fscaps` (`fscaps_show`: `"%d\n", file_caps_enabled`)
/// from the exec path's switch.
pub fn install_fscaps_hook(enabled: fn() -> bool) {
    let kernel = get_or_create_child(&get_root(), "kernel");
    kobject_add_attr(&kernel, "fscaps", move || {
        format!("{}\n", i32::from(enabled()))
    });
}

fn smoke_sysfs_ksysfs_attrs() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let kernel = get_or_create_child(&get_root(), "kernel");
    populate(&kernel);
    if kernel.attr_show("address_bits").as_deref() != Some("64\n") {
        return TestResult::Fail("address_bits is not \"64\\n\"");
    }
    if kernel.attr_show("cpu_byteorder").as_deref() != Some("little\n") {
        return TestResult::Fail("cpu_byteorder is not \"little\\n\"");
    }
    // The exec path installs fscaps at userspace init; a kernel without it
    // (this crate's own tests) still gets the file once a hook lands.
    if kernel.has_attr("fscaps") {
        let v = kernel.attr_show("fscaps");
        if !matches!(v.as_deref(), Some("1\n" | "0\n")) {
            return TestResult::Fail("fscaps is not \"0\\n\" or \"1\\n\"");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/kernel", smoke_sysfs_ksysfs_attrs);
