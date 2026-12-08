// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/reboot/` (`kernel/reboot.c` `reboot_attrs`, 0644 each):
//! `mode`, `force` and `type` (x86 only, as `#ifdef CONFIG_X86`) and `cpu`,
//! over [`crate::reboot`]. Every store needs `CAP_SYS_BOOT` (`-EPERM`).
//!
//! LINUX-GAP: `hw_protection` is not published; the hardware-protection
//! action is fixed to shutdown (`crate::orderly::hw_protection_shutdown`).

use alloc::format;
use alloc::string::String;

use narf_filesystem::sysfs::{get_or_create_child, get_root, kobject_add_writable_attr};
use narf_filesystem::FsError;

use crate::reboot::{self, StoreError};

/// `CAP_SYS_BOOT`.
const CAP_SYS_BOOT: u32 = 22;

fn errno(e: StoreError) -> FsError {
    match e {
        StoreError::Permission => FsError::OperationNotPermitted,
        StoreError::Invalid => FsError::InvalidData,
        StoreError::Range => FsError::OutOfRange,
    }
}

fn capable() -> Result<(), FsError> {
    if narf_filesystem::caller_capable(CAP_SYS_BOOT) {
        Ok(())
    } else {
        Err(errno(StoreError::Permission))
    }
}

/// `kstrtobool`: as a module parameter's `param_set_bool`, but an empty
/// write is `-EINVAL`.
#[cfg(target_arch = "x86_64")]
fn kstrtobool(buf: &[u8]) -> Result<bool, FsError> {
    if buf.is_empty() {
        return Err(FsError::InvalidData);
    }
    narf_filesystem::sysfs::param_set_bool(buf)
}

/// `kstrtouint(buf, 0, ..)` (`_kstrtoull`): `-ERANGE` when the digits
/// overflow (reported before any trailing garbage, as `_parse_integer`
/// does) or the value is past `u32`; `-EINVAL` for no digits or anything
/// after them but one newline.
fn kstrtouint(buf: &[u8]) -> Result<u32, FsError> {
    let s = buf.strip_prefix(b"+").unwrap_or(buf);
    // `_parse_integer_fixup_radix`.
    let (s, radix) = match s {
        [b'0', b'x' | b'X', h, ..] if h.is_ascii_hexdigit() => (&s[2..], 16),
        [b'0', ..] => (s, 8),
        _ => (s, 10),
    };
    let (mut v, mut n, mut overflow) = (0u64, 0usize, false);
    for &c in s {
        let Some(d) = char::from(c).to_digit(radix) else {
            break;
        };
        match v
            .checked_mul(u64::from(radix))
            .and_then(|x| x.checked_add(u64::from(d)))
        {
            Some(x) => v = x,
            None => overflow = true,
        }
        n += 1;
    }
    if overflow {
        return Err(FsError::OutOfRange);
    }
    if n == 0 || !matches!(&s[n..], b"" | b"\n") {
        return Err(FsError::InvalidData);
    }
    u32::try_from(v).map_err(|_| FsError::OutOfRange)
}

fn mode_show() -> String {
    format!("{}\n", reboot::mode().name())
}

fn mode_store(buf: &[u8]) -> Result<(), FsError> {
    capable()?;
    reboot::store_mode(buf).map_err(errno)
}

#[cfg(target_arch = "x86_64")]
fn force_show() -> String {
    format!("{}\n", i32::from(reboot::force()))
}

#[cfg(target_arch = "x86_64")]
fn force_store(buf: &[u8]) -> Result<(), FsError> {
    capable()?;
    reboot::set_force(kstrtobool(buf)?);
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn type_show() -> String {
    format!("{}\n", reboot::type_name(reboot::reboot_type()))
}

#[cfg(target_arch = "x86_64")]
fn type_store(buf: &[u8]) -> Result<(), FsError> {
    capable()?;
    reboot::store_type(buf).map_err(errno)
}

fn cpu_show() -> String {
    format!("{}\n", reboot::cpu())
}

fn cpu_store(buf: &[u8]) -> Result<(), FsError> {
    capable()?;
    reboot::set_cpu(kstrtouint(buf)?).map_err(errno)
}

/// Apply `reboot=` and publish the directory (`reboot_ksysfs_init`).
pub fn install() {
    reboot::apply_cmdline(narf_boot::cmdline());
    let dir = get_or_create_child(&get_or_create_child(&get_root(), "kernel"), "reboot");
    kobject_add_writable_attr(&dir, "mode", mode_show, mode_store);
    #[cfg(target_arch = "x86_64")]
    {
        kobject_add_writable_attr(&dir, "force", force_show, force_store);
        kobject_add_writable_attr(&dir, "type", type_show, type_store);
    }
    kobject_add_writable_attr(&dir, "cpu", cpu_show, cpu_store);
}

fn smoke_power_reboot_sysfs() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    install();
    let Some(dir) = get_root()
        .get_child("kernel")
        .and_then(|k| k.get_child("reboot"))
    else {
        return TestResult::Fail("/sys/kernel/reboot missing");
    };
    let (mode, cpu) = (reboot::mode(), reboot::cpu());
    #[cfg(target_arch = "x86_64")]
    let (force, ty) = (reboot::force(), reboot::reboot_type());
    // The harness task holds CAP_SYS_BOOT; answer for it explicitly.
    let hook = narf_filesystem::__test_swap_caller_capable_hook(Some(|_| true));
    let r = (|| {
        if dir.attr_show("mode") != Some(format!("{}\n", mode.name())) {
            return Err("mode does not show reboot_mode");
        }
        if dir.attr_store("mode", b"warm\n") != Some(Ok(()))
            || dir.attr_show("mode").as_deref() != Some("warm\n")
            || dir.attr_store("mode", b"lukewarm") != Some(Err(FsError::InvalidData))
        {
            return Err("mode_store differs from Linux");
        }
        if dir.attr_store("cpu", b"0x0\n") != Some(Ok(()))
            || dir.attr_store("cpu", b"4294967296") != Some(Err(FsError::OutOfRange))
            || dir.attr_store("cpu", b"18446744073709551616x") != Some(Err(FsError::OutOfRange))
            || dir.attr_store("cpu", b"-1") != Some(Err(FsError::InvalidData))
            || dir.attr_store("cpu", b"08") != Some(Err(FsError::InvalidData))
        {
            return Err("cpu_store differs from Linux");
        }
        #[cfg(target_arch = "x86_64")]
        {
            if dir.attr_store("force", b"y") != Some(Ok(()))
                || dir.attr_show("force").as_deref() != Some("1\n")
                || dir.attr_store("force", b"") != Some(Err(FsError::InvalidData))
                || dir.attr_store("type", b"pci\n") != Some(Ok(()))
                || dir.attr_show("type").as_deref() != Some("pci\n")
            {
                return Err("force / type differ from Linux");
            }
        }
        // Without CAP_SYS_BOOT every store is EPERM.
        let _ = narf_filesystem::__test_swap_caller_capable_hook(Some(|_| false));
        let denied = dir.attr_store("mode", b"cold");
        if denied != Some(Err(FsError::OperationNotPermitted)) {
            return Err("a store without CAP_SYS_BOOT was not EPERM");
        }
        Ok(())
    })();
    let _ = narf_filesystem::__test_swap_caller_capable_hook(hook);
    let _ = reboot::store_mode(mode.name().as_bytes());
    let _ = reboot::set_cpu(cpu);
    #[cfg(target_arch = "x86_64")]
    {
        reboot::set_force(force);
        let _ = reboot::store_type(reboot::type_name(ty).as_bytes());
    }
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("power/reboot", smoke_power_reboot_sysfs);
