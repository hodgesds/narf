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
//! - `rcu_expedited`, `rcu_normal` (0644): the grace-period mode of
//!   `narf_rcu::gp_mode`, `kstrtoint(buf, 0, ..)` on store (`-EINVAL` for
//!   anything else), with the `rcupdate.` boot parameters mirrored read-only
//!   under `/sys/module/rcupdate/parameters/` (`module_param(.., int, 0444)`).
//! - `irq/<n>/`: see `kernel_irq`.
//! - `cgroup/{delegate,features}` (`kernel/cgroup/cgroup.c`
//!   `cgroup_sysfs_attr_group`): the namespace-delegatable files and the
//!   cgroup2 mount options this kernel accepts.
//!
//! - `kexec_loaded` / `kexec_crash_loaded` (0444): Linux
//!   `kernel/kexec.c::kexec_loaded_show` / `kexec_crash_loaded_show`.
//!   `kexec_loaded` reads the staged-image bit the syscall surface
//!   publishes (`narf_boot::kexec_state`); the crash slot is refused
//!   by name at load and truthfully reads `0`.
//!
//! Left out as Linux leaves them out in the equivalent configuration:
//! `profiling` (no `CONFIG_PROFILING`: NARF has no `/proc/profile` sampling
//! buffer), `vmcoreinfo` (no `CONFIG_VMCORE_INFO`) and `uevent_helper` (no
//! `CONFIG_UEVENT_HELPER`).

use alloc::format;
use alloc::string::String;

use narf_console::klog;

use super::{
    add_builtin_param, add_builtin_param_rw, add_core_param_rw, get_or_create_child, get_root,
    kobject_add_attr, kobject_add_writable_attr, param_bool_text, param_set_bool, param_set_int,
    param_set_ulong, Kobject,
};
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

/// The `core_param`s of `kernel/panic.c`, over the values the panic path reads,
/// and `printk.console_no_auto_verbose`.
fn add_panic_params() {
    add_core_param_rw(
        "panic",
        0o644,
        || int_text(narf_console::panic_timeout()),
        |buf| param_set_int(buf).map(narf_console::set_panic_timeout),
    );
    add_core_param_rw(
        "panic_print",
        0o644,
        || format!("{}\n", narf_console::panic_print()),
        |buf| {
            narf_console::note_panic_print_deprecated();
            param_set_ulong(buf).map(narf_console::set_panic_print)
        },
    );
    add_core_param_rw(
        "panic_console_replay",
        0o644,
        || param_bool_text(narf_console::panic_console_replay()),
        |buf| param_set_bool(buf).map(narf_console::set_panic_console_replay),
    );
    add_builtin_param_rw(
        "printk",
        "console_no_auto_verbose",
        0o644,
        || param_bool_text(klog::console_no_auto_verbose()),
        |buf| param_set_bool(buf).map(klog::set_console_no_auto_verbose),
    );
}

/// `core_param(consoleblank, blankinterval, int, 0444)`.
fn add_console_params() {
    add_core_param_rw(
        "consoleblank",
        0o444,
        || format!("{}\n", crate::vt_blank::interval()),
        |_| Err(FsError::PermissionDenied),
    );
}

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

/// `kstrtoint(buf, 0, &v)`; any failure is `-EINVAL`, as
/// `rcu_expedited_store` / `rcu_normal_store` answer.
fn store_int(buf: &[u8]) -> Result<i32, FsError> {
    core::str::from_utf8(buf)
        .ok()
        .and_then(|s| crate::fsopts::kstrtoint(s, 0))
        .ok_or(FsError::InvalidData)
}

fn int_text(v: i32) -> String {
    format!("{v}\n")
}

/// `kernel_attrs` apart from `fscaps`, added by `populate_kernel_dir`.
pub(super) fn populate(kernel: &TcbArc<Kobject>) {
    use narf_rcu::gp_mode;
    // The `rcupdate.` parameters, before anything can read the knobs back.
    // Applied once per boot; a later sysfs write is never undone.
    gp_mode::apply_boot_params(narf_boot::cmdline());
    super::rcutree::add_params();
    kobject_add_attr(kernel, "address_bits", address_bits);
    // Staged truth (#4274): 1 only while the syscall surface
    // holds an image in owned staging pages; the crash slot is
    // refused by name at load and honestly reads 0.
    kobject_add_attr(kernel, "kexec_loaded", || {
        format!("{}\n", u8::from(narf_boot::kexec_state::kexec_loaded()))
    });
    kobject_add_attr(kernel, "kexec_crash_loaded", || {
        format!(
            "{}\n",
            u8::from(narf_boot::kexec_state::kexec_crash_loaded())
        )
    });
    kobject_add_attr(kernel, "cpu_byteorder", cpu_byteorder);
    kobject_add_writable_attr(
        kernel,
        "rcu_expedited",
        || int_text(gp_mode::expedited()),
        |buf| store_int(buf).map(gp_mode::set_expedited),
    );
    kobject_add_writable_attr(
        kernel,
        "rcu_normal",
        || int_text(gp_mode::normal()),
        |buf| store_int(buf).map(gp_mode::set_normal),
    );
    add_builtin_param("rcupdate", "rcu_expedited", 0o444, || {
        int_text(gp_mode::expedited())
    });
    add_builtin_param("rcupdate", "rcu_normal", 0o444, || {
        int_text(gp_mode::normal())
    });
    add_builtin_param("rcupdate", "rcu_normal_after_boot", 0o444, || {
        int_text(gp_mode::normal_after_boot())
    });
    add_panic_params();
    add_console_params();
    super::kernel_irq::populate(kernel);
    #[cfg(feature = "cgroup")]
    {
        let cgroup = get_or_create_child(kernel, "cgroup");
        kobject_add_attr(&cgroup, "delegate", crate::cgroupfs::root_flags::delegate);
        kobject_add_attr(&cgroup, "features", crate::cgroupfs::root_flags::features);
    }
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
    if kernel.attr_show("kexec_loaded").as_deref() != Some("0\n")
        || kernel.attr_show("kexec_crash_loaded").as_deref() != Some("0\n")
    {
        return TestResult::Fail("kexec_loaded/kexec_crash_loaded are not \"0\\n\"");
    }
    if kernel.attr_show("cpu_byteorder").as_deref() != Some("little\n") {
        return TestResult::Fail("cpu_byteorder is not \"little\\n\"");
    }
    let (exp, normal) = (narf_rcu::gp_mode::expedited(), narf_rcu::gp_mode::normal());
    let r = (|| {
        if kernel.attr_store("rcu_expedited", b"0x10\n") != Some(Ok(()))
            || kernel.attr_show("rcu_expedited").as_deref() != Some("16\n")
            || !narf_rcu::gp_mode::gp_is_expedited()
        {
            return Err("rcu_expedited did not store kstrtoint(.., 0) into the RCU mode");
        }
        if kernel.attr_store("rcu_normal", b"1 ") != Some(Err(FsError::InvalidData))
            || kernel.attr_store("rcu_normal", b"-1") != Some(Ok(()))
            || !narf_rcu::gp_mode::gp_is_normal()
        {
            return Err("rcu_normal accepted junk or refused a negative int");
        }
        let param = super::find_module_kobject("rcupdate")
            .and_then(|m| m.get_child("parameters"))
            .and_then(|p| p.attr_show("rcu_normal"));
        if param.as_deref() != Some("-1\n") {
            return Err("/sys/module/rcupdate/parameters/rcu_normal does not mirror the knob");
        }
        Ok(())
    })();
    narf_rcu::gp_mode::set_expedited(exp);
    narf_rcu::gp_mode::set_normal(normal);
    if let Err(e) = r {
        return TestResult::Fail(e);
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

/// `/sys/module/kernel/parameters`: a write reaches the panic path.
fn smoke_sysfs_panic_core_params() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    add_panic_params();
    let Some(params) =
        super::find_module_kobject("kernel").and_then(|module| module.get_child("parameters"))
    else {
        return TestResult::Fail("no /sys/module/kernel/parameters");
    };
    let saved = (
        narf_console::panic_timeout(),
        narf_console::panic_print(),
        narf_console::panic_console_replay(),
    );
    let mut wrong = false;
    for (param, value, shown, bad) in [
        ("panic", "-5\n", "-5\n", "soon"),
        ("panic_print", "0x22", "34\n", "-1"),
        ("panic_console_replay", "1", "Y\n", "?"),
    ] {
        wrong |= params.attr_mode(param) != Some(0o644)
            || params.attr_store(param, value.as_bytes()) != Some(Ok(()))
            || params.attr_store(param, bad.as_bytes()) != Some(Err(FsError::InvalidData))
            || params.attr_show(param).as_deref() != Some(shown);
    }
    wrong |= narf_console::panic_timeout() != -5
        || narf_console::panic_print() != 0x22
        || !narf_console::panic_console_replay();
    narf_console::set_panic_timeout(saved.0);
    narf_console::set_panic_print(saved.1);
    narf_console::set_panic_console_replay(saved.2);
    if wrong {
        return TestResult::Fail("a panic parameter does not show or set the live value");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/kernel", smoke_sysfs_panic_core_params);
