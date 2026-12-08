// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/module/<name>/`: the module kset (kernel/params.c).
//!
//! Built-in code publishes its parameters here as `param_sysfs_builtin`
//! does: [`add_builtin_param`] creates the module kobject on first use
//! (`lookup_or_create_module_kobject`, with its write-only `uevent`) and
//! puts the parameter under `parameters/` with the parameter's mode. A
//! built-in module has no `initstate`, `refcnt` or `holders`, which is how
//! kmod tells it from a loaded one.
//!
//! Loadable modules (`narf-modules`) publish into the same kset through
//! [`module_kobject`] / [`remove_module_kobject`]; a name a built-in
//! already holds is refused there ([`is_builtin_module`]), as
//! `mod_sysfs_init` refuses a name already in the kset.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use super::{
    get_or_create_child, get_root, kobject_add_fallible_attr, kobject_emit_uevent_from_write,
    Kobject,
};
use crate::FsError;

/// Names of the built-in modules that published a parameter.
static BUILTIN: IrqSafeSpinLock<Vec<String>> = IrqSafeSpinLock::new(Vec::new());

fn kset() -> Arc<Kobject> {
    get_or_create_child(&get_root(), "module")
}

/// `/sys/module/<name>/` if it exists.
pub fn find_module_kobject(name: &str) -> Option<Arc<Kobject>> {
    get_root().get_child("module")?.get_child(name)
}

/// `/sys/module/<name>/`, created with its `uevent` file (mode 0200:
/// write-only, `module_uevent`) when it does not exist yet.
pub fn module_kobject(name: &str) -> Arc<Kobject> {
    let k = get_or_create_child(&kset(), name);
    if !k.has_attr("uevent") {
        let weak = Arc::downgrade(&k);
        // module_uevent has no show: reading is refused.
        kobject_add_fallible_attr(&k, "uevent", || Err(FsError::PermissionDenied));
        k.modes.lock().insert("uevent", 0o200);
        k.store_attrs.lock().insert(
            "uevent",
            Arc::new(move |data: &[u8]| {
                // store_uevent → kobject_synth_uevent.
                if let Some(k) = weak.upgrade() {
                    kobject_emit_uevent_from_write(&k, data);
                }
                Ok(())
            }),
        );
    }
    k
}

/// Remove `/sys/module/<name>/` (a loadable module's unload). A built-in
/// module's kobject stays.
pub fn remove_module_kobject(name: &str) -> bool {
    if is_builtin_module(name) {
        return false;
    }
    get_root()
        .get_child("module")
        .is_some_and(|m| m.remove_child(name))
}

/// Whether built-in code published `/sys/module/<name>/`.
pub fn is_builtin_module(name: &str) -> bool {
    BUILTIN.lock().iter().any(|n| n == name)
}

fn builtin_parameters(module: &str) -> Arc<Kobject> {
    {
        let mut g = BUILTIN.lock();
        if !g.iter().any(|n| n == module) {
            g.push(String::from(module));
        }
    }
    get_or_create_child(&module_kobject(module), "parameters")
}

/// A read-only built-in parameter `module.param` (`param_attr_show`).
pub fn add_builtin_param<F>(module: &str, param: &'static str, mode: u16, show: F)
where
    F: Fn() -> String + Send + Sync + 'static,
{
    let p = builtin_parameters(module);
    p.modes.lock().insert(param, mode);
    super::kobject_add_attr(&p, param, show);
}

/// A writable built-in parameter `module.param` (`param_attr_store`).
pub fn add_builtin_param_rw<F, G>(module: &str, param: &'static str, mode: u16, show: F, store: G)
where
    F: Fn() -> String + Send + Sync + 'static,
    G: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
{
    let p = builtin_parameters(module);
    p.modes.lock().insert(param, mode);
    super::kobject_add_writable_attr(&p, param, show, store);
}

/// `param_get_bool`: "Y" or "N".
pub fn param_bool_text(v: bool) -> String {
    String::from(if v { "Y\n" } else { "N\n" })
}

/// `param_set_bool`: `kstrtobool`, where no value means true.
pub fn param_set_bool(buf: &[u8]) -> Result<bool, FsError> {
    match (buf.first(), buf.get(1)) {
        (None, _) => Ok(true),
        (Some(b'e' | b'E' | b'y' | b'Y' | b't' | b'T' | b'1'), _) => Ok(true),
        (Some(b'd' | b'D' | b'n' | b'N' | b'f' | b'F' | b'0'), _) => Ok(false),
        (Some(b'o' | b'O'), Some(b'n' | b'N')) => Ok(true),
        (Some(b'o' | b'O'), Some(b'f' | b'F')) => Ok(false),
        _ => Err(FsError::InvalidData),
    }
}

/// `param_set_int`: `kstrtoint(val, 0, ...)` — decimal, `0x` hex or
/// leading-`0` octal, one trailing newline allowed.
pub fn param_set_int(buf: &[u8]) -> Result<i32, FsError> {
    let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    crate::fsopts::kstrtoint(s, 0).ok_or(FsError::InvalidData)
}

#[doc(hidden)]
pub fn __forget_builtin_module_for_test(name: &str) {
    BUILTIN.lock().retain(|n| n != name);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A built-in's kobject: write-only `uevent`, parameters with their
    /// modes, the parsers of kernel/params.c, and no removal.
    fn sysfs_builtin_module_params() -> TestResult {
        const M: &str = "fs_test_builtin";
        add_builtin_param(M, "ro", 0o444, || String::from("1\n"));
        let value = Arc::new(IrqSafeSpinLock::new(0i32));
        let (show, store) = (value.clone(), value.clone());
        add_builtin_param_rw(
            M,
            "rw",
            0o644,
            move || alloc::format!("{}\n", *show.lock()),
            move |buf| {
                *store.lock() = param_set_int(buf)?;
                Ok(())
            },
        );
        let r = (|| {
            let k = find_module_kobject(M).ok_or("no /sys/module/<name>")?;
            if !is_builtin_module(M)
                || k.attr_mode("uevent") != Some(0o200)
                || k.attr_show_result("uevent") != Err(FsError::PermissionDenied)
                || k.attr_store("uevent", b"change").is_none()
                || k.has_attr("initstate")
                || k.has_attr("refcnt")
            {
                return Err("module kobject differs from lookup_or_create_module_kobject's");
            }
            let p = k.get_child("parameters").ok_or("no parameters/")?;
            if p.attr_mode("ro") != Some(0o444)
                || p.attr_mode("rw") != Some(0o644)
                || p.attr_show("ro").as_deref() != Some("1\n")
                || p.attr_is_writable("ro")
            {
                return Err("parameter modes / values wrong");
            }
            for (write, want) in [("0x10\n", "16\n"), ("-012", "-10\n"), ("+5", "5\n")] {
                if p.attr_store("rw", write.as_bytes()) != Some(Ok(())) {
                    return Err("param_set_int refused a kstrtoint value");
                }
                if p.attr_show("rw").as_deref() != Some(want) {
                    return Err("param_set_int parsed differently from kstrtoint(.., 0)");
                }
            }
            for bad in [" 5", "5 ", "", "2147483648", "5\n\n"] {
                if p.attr_store("rw", bad.as_bytes()) != Some(Err(FsError::InvalidData)) {
                    return Err("param_set_int accepted junk");
                }
            }
            if param_set_bool(b"") != Ok(true)
                || param_set_bool(b"N\n") != Ok(false)
                || param_set_bool(b"on") != Ok(true)
                || param_set_bool(b"x").is_ok()
                || param_bool_text(true) != "Y\n"
            {
                return Err("param_set_bool / param_get_bool differ");
            }
            if remove_module_kobject(M) || find_module_kobject(M).is_none() {
                return Err("a built-in module's kobject must stay");
            }
            Ok(())
        })();
        __forget_builtin_module_for_test(M);
        remove_module_kobject(M);
        match r {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    kernel_test_in!("filesystem/sysfs/module", sysfs_builtin_module_params);
}
