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
//! A writable built-in parameter takes its `module.param=value` from the
//! kernel command line when it is registered ([`add_builtin_param_rw`]):
//! Linux parses built-in parameters in `start_kernel` (`parse_args`),
//! before any initcall reads them, and NARF registers a built-in's
//! parameters before the code that reads them runs.
//!
//! Loadable modules (`narf-modules`) publish into the same kset through
//! [`module_kobject`] / [`remove_module_kobject`]; a name a built-in
//! already holds is refused there ([`is_builtin_module`]), as
//! `mod_sysfs_init` refuses a name already in the kset.

use crate::tcb_map::ArenaString;
use alloc::string::String;
#[cfg(feature = "kernel-test")]
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::IrqSafeSpinLock;

use super::{
    get_or_create_child, get_root, kobject_add_fallible_attr, kobject_synth_uevent, Kobject,
};
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

/// Names of the built-in modules that published a parameter.
static BUILTIN: IrqSafeSpinLock<TcbVec<ArenaString>> = IrqSafeSpinLock::new(TcbVec::new());

fn kset() -> TcbArc<Kobject> {
    get_or_create_child(&get_root(), "module")
}

/// `/sys/module/<name>/` if it exists.
pub fn find_module_kobject(name: &str) -> Option<TcbArc<Kobject>> {
    get_root().get_child("module")?.get_child(name)
}

/// `/sys/module/<name>/`, created with its `uevent` file (mode 0200:
/// write-only, `module_uevent`) when it does not exist yet.
pub fn module_kobject(name: &str) -> TcbArc<Kobject> {
    let k = get_or_create_child(&kset(), name);
    if !k.has_attr("uevent") {
        // module_uevent has no show: reading is refused.
        kobject_add_fallible_attr(&k, "uevent", || Err(FsError::PermissionDenied));
        k.modes.lock().insert("uevent", 0o200);
        // store_uevent → kobject_synth_uevent. The file does not keep the object.
        let weak = TcbArc::downgrade(&k);
        k.store_attrs.lock().insert(
            "uevent",
            crate::published::store(move |data: &[u8]| {
                weak.upgrade()
                    .map_or(Ok(()), |k| kobject_synth_uevent(&k, data))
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
    BUILTIN.lock().iter().any(|n| n.as_str() == name)
}

fn builtin_parameters(module: &str) -> TcbArc<Kobject> {
    {
        let mut g = BUILTIN.lock();
        if !g.iter().any(|n| n.as_str() == module) {
            g.push(ArenaString::copy_from_str(module));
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

/// A writable built-in parameter `module.param` (`param_attr_store`). The
/// first registration applies the boot command line's values for it
/// ([`cmdline_param_values`]).
pub fn add_builtin_param_rw<F, G>(module: &str, param: &'static str, mode: u16, show: F, store: G)
where
    F: Fn() -> String + Send + Sync + 'static,
    G: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
{
    let p = builtin_parameters(module);
    let first = !p.has_attr(param);
    p.modes.lock().insert(param, mode);
    super::kobject_add_writable_attr(&p, param, show, store);
    if first {
        apply_cmdline(&p, narf_boot::cmdline(), module, param);
    }
}

/// A writable `core_param`: `/sys/module/kernel/parameters/<param>`. On the
/// command line it has no module in front (`panic=`), so whoever owns it reads
/// it there.
pub fn add_core_param_rw<F, G>(param: &'static str, mode: u16, show: F, store: G)
where
    F: Fn() -> String + Send + Sync + 'static,
    G: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
{
    let p = builtin_parameters("kernel");
    p.modes.lock().insert(param, mode);
    super::kobject_add_writable_attr(&p, param, show, store);
}

/// The values `module.param` takes on the command line `cmdline`, in
/// order, as kernel/params.c `parse_args` walks it at boot: arguments
/// split at unquoted whitespace (lib/cmdline.c `next_arg`, which also
/// drops the quotes around an argument or a value), only those before a
/// bare `--` (the rest is init's), names matched with `-` equal to `_`
/// (`parameq`). A bare `module.param` gives `None` (no value).
pub fn cmdline_param_values<'a>(
    cmdline: &'a str,
    module: &str,
    param: &str,
) -> Vec<Option<&'a str>> {
    let same = |a: &str, b: &str| {
        a.len() == b.len()
            && a.bytes().zip(b.bytes()).all(|(x, y)| {
                (if x == b'-' { b'_' } else { x }) == (if y == b'-' { b'_' } else { y })
            })
    };
    let mut out = Vec::new();
    let mut rest = cmdline.trim_start();
    while !rest.is_empty() {
        // next_arg: an argument ends at whitespace outside quotes.
        let mut in_quote = false;
        let mut end = rest.len();
        for (i, c) in rest.char_indices() {
            if c == '"' {
                in_quote = !in_quote;
            } else if c.is_whitespace() && !in_quote {
                end = i;
                break;
            }
        }
        let mut arg = &rest[..end];
        rest = rest[end..].trim_start();
        let quoted = arg.starts_with('"');
        if quoted {
            arg = &arg[1..];
        }
        let (name, value) = match arg.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (arg, None),
        };
        // The argument's closing quote goes when the argument or its
        // value opened one.
        let tail = |s: &'a str| s.strip_suffix('"').unwrap_or(s);
        let (name, value) = match value {
            Some(v) => match v.strip_prefix('"') {
                Some(v) => (name, Some(tail(v))),
                None if quoted => (name, Some(tail(v))),
                None => (name, Some(v)),
            },
            None if quoted => (tail(name), None),
            None => (name, None),
        };
        if value.is_none() && name == "--" {
            break;
        }
        if name
            .split_once('.')
            .is_some_and(|(m, p)| same(m, module) && same(p, param))
        {
            out.push(value);
        }
    }
    out
}

/// `parse_one` for one built-in parameter: each command-line value goes
/// through the parameter's store, in order, and a refused one is reported
/// as `parse_args` reports it.
fn apply_cmdline(p: &Kobject, cmdline: &str, module: &str, param: &'static str) {
    for value in cmdline_param_values(cmdline, module, param) {
        let Some(Err(e)) = p.attr_store(param, value.unwrap_or("").as_bytes()) else {
            continue;
        };
        let why = if e == FsError::NoSpace {
            "too large"
        } else {
            "invalid"
        };
        narf_console::write_str(&alloc::format!(
            "Booting kernel: `{}' {} for parameter `{}.{}'\n",
            value.unwrap_or(""),
            why,
            module,
            param
        ));
    }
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

/// `param_set_ulong`: `kstrtoul(val, 0, ...)`.
pub fn param_set_ulong(buf: &[u8]) -> Result<u64, FsError> {
    let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    crate::fsopts::kstrtou64(s, 0).ok_or(FsError::InvalidData)
}

#[doc(hidden)]
pub fn __forget_builtin_module_for_test(name: &str) {
    BUILTIN.lock().retain(|n| n.as_str() != name);
}

/// Put back what [`__forget_builtin_module_for_test`] took away, for a
/// test that loaded the loadable twin of a built-in driver: its name is
/// taken again from here on. The kobject itself is the caller's to
/// leave as it found it.
#[doc(hidden)]
pub fn __remember_builtin_module_for_test(name: &str) {
    let mut g = BUILTIN.lock();
    if !g.iter().any(|n| n.as_str() == name) {
        g.push(ArenaString::copy_from_str(name));
    }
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

    /// `module.param=value` on the command line, as `parse_args` takes it:
    /// every match in order, `-` = `_`, quotes dropped, nothing after
    /// `--`; and a store refusal leaves the parameter as it was.
    fn sysfs_builtin_param_cmdline() -> TestResult {
        let r = (|| {
            let line = "root=/dev/sda snd_hda_intel.power_save=5 snd-hda-intel.power-save=7 \
                        usbcore.quirks=\"0bda:8153:k\" \"usbcore.flag\" usbcore.x=1 \
                        snd_hdaintel.power_save=8 -- snd_hda_intel.power_save=9";
            if cmdline_param_values(line, "snd_hda_intel", "power_save") != [Some("5"), Some("7")] {
                return Err("values differ from parse_args' (order, parameq, --)");
            }
            if cmdline_param_values(line, "usbcore", "quirks") != [Some("0bda:8153:k")] {
                return Err("quotes around a value are not dropped");
            }
            if cmdline_param_values(line, "usbcore", "flag") != [None] {
                return Err("a bare quoted parameter gives no value");
            }
            if !cmdline_param_values("a=\"x y\" m.p=\"1 2\"", "m", "p").eq(&[Some("1 2")]) {
                return Err("a quoted value with a space is one argument");
            }
            if !cmdline_param_values("\"m.p=v w\" m.p=x\"", "m", "p")
                .eq(&[Some("v w"), Some("x\"")])
            {
                return Err("only an opening quote's closing one is dropped (next_arg)");
            }
            const M: &str = "fs_test_cmdline";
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
            let p = find_module_kobject(M)
                .and_then(|k| k.get_child("parameters"))
                .ok_or("no parameters/")?;
            apply_cmdline(&p, "fs_test_cmdline.rw=3 fs-test-cmdline.rw=junk", M, "rw");
            let shown = p.attr_show("rw");
            __forget_builtin_module_for_test(M);
            remove_module_kobject(M);
            if shown.as_deref() != Some("3\n") {
                return Err(
                    "a command-line value must reach the store, a refused one change nothing",
                );
            }
            Ok(())
        })();
        match r {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    kernel_test_in!("filesystem/sysfs/module", sysfs_builtin_param_cmdline);
}
