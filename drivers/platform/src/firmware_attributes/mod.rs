// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/class/firmware-attributes/` drivers: BIOS settings and BIOS
//! passwords as the sysfs files fwupd, GNOME Firmware and the vendor
//! deployment tools use
//! (`Documentation/ABI/testing/sysfs-class-firmware-attributes`).
//!
//! - [`think_lmi`]: Lenovo ThinkPad / ThinkCenter / ThinkStation,
//!   `thinklmi` (`drivers/platform/x86/lenovo/think-lmi.c`).
//! - [`dell_sysman`]: Dell, `dell-wmi-sysman`
//!   (`drivers/platform/x86/dell/dell-wmi-sysman/`).
//!
//! Both talk to firmware through [`WmiBus`], Linux's `wmi_query_block` /
//! `wmi_evaluate_method` surface. Production binds them to the ACPI-WMI
//! registry ([`AmlWmiBus`]); the smokes bind them to method tables.
//!
//! Every store that reaches firmware or changes authentication state
//! requires CAP_SYS_ADMIN, the capability NARF checks on its other
//! privileged firmware writes, on top of the files' Linux modes.
//! Passwords and certificate signatures live in [`Secret`]s and every
//! argument buffer that carries one is wiped after the call; none is
//! ever logged.

extern crate alloc;

pub mod dell_sysman;
pub mod think_lmi;

mod tests;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_aml::Value;
use narf_filesystem::sysfs::firmware_attributes::{self as class, Show, Store};
use narf_filesystem::sysfs::Kobject;
use narf_filesystem::FsError;

/// A BIOS password, certificate signature or argument string carrying
/// one: zeroed when dropped.
pub type Secret = zeroize::Zeroizing<String>;

/// `CAP_SYS_ADMIN`.
const CAP_SYS_ADMIN: u32 = 21;

// ── WMI transport ─────────────────────────────────────────────────────

/// The ACPI-WMI calls the firmware-attributes drivers make, by GUID
/// string (either case).
pub trait WmiBus: Send + Sync {
    /// `wmi_has_guid`.
    fn has_guid(&self, guid: &str) -> bool;
    /// `wmi_query_block` / `wmidev_block_query`: the block's object, or
    /// `None` when the query failed (Linux's NULL object).
    fn query_block(&self, guid: &str, instance: u8) -> Option<Value>;
    /// `wmi_evaluate_method` / `wmidev_evaluate_method`: `Err` on an ACPI
    /// failure, `Ok(None)` when the method returned nothing.
    #[allow(clippy::result_unit_err)]
    fn evaluate_method(
        &self,
        guid: &str,
        instance: u8,
        method_id: u32,
        input: &[u8],
    ) -> Result<Option<Value>, ()>;
}

/// [`WmiBus`] over the ACPI-WMI GUID registry (`narf_aml::wmi`).
#[derive(Debug, Default)]
pub struct AmlWmiBus;

fn wmi_block(guid: &str) -> Option<narf_aml::wmi::WmiGuid> {
    narf_aml::wmi::find_guid(&crate::wmi_core::guid_to_bytes(guid)?)
}

impl WmiBus for AmlWmiBus {
    fn has_guid(&self, guid: &str) -> bool {
        wmi_block(guid).is_some()
    }

    fn query_block(&self, guid: &str, instance: u8) -> Option<Value> {
        narf_aml::wmi::query_block_object(&wmi_block(guid)?, instance).ok()
    }

    fn evaluate_method(
        &self,
        guid: &str,
        instance: u8,
        method_id: u32,
        input: &[u8],
    ) -> Result<Option<Value>, ()> {
        let block = wmi_block(guid).ok_or(())?;
        narf_aml::wmi::evaluate_method_input(&block, instance, method_id, input).map_err(|_| ())
    }
}

// ── Linux string helpers ──────────────────────────────────────────────

/// The C string a sysfs store sees: kernfs NUL-terminates the write, so
/// string functions stop at the first NUL.
pub(crate) fn c_str(buf: &[u8]) -> &[u8] {
    match buf.iter().position(|&b| b == 0) {
        Some(end) => &buf[..end],
        None => buf,
    }
}

/// `kstrdup_and_replace(buf, '\n', '\0')` / `strchrnul(buf, '\n')`:
/// the input up to its first newline.
pub(crate) fn to_newline(buf: &[u8]) -> &[u8] {
    let s = c_str(buf);
    match s.iter().position(|&b| b == b'\n') {
        Some(end) => &s[..end],
        None => s,
    }
}

/// Input as UTF-8 (the ABI's encoding), else `-EINVAL`.
pub(crate) fn utf8(buf: &[u8]) -> Result<&str, FsError> {
    core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)
}

/// `lib/string.c::sysfs_streq`: equal, allowing one trailing newline on
/// the written side.
pub(crate) fn sysfs_streq(want: &str, buf: &[u8]) -> bool {
    let s = c_str(buf);
    let want = want.as_bytes();
    s == want || (s.len() == want.len() + 1 && s.starts_with(want) && s[want.len()] == b'\n')
}

/// `__sysfs_match_string`: the index of the entry `buf` names.
pub(crate) fn sysfs_match_string(list: &[&str], buf: &[u8]) -> Option<usize> {
    list.iter().position(|item| sysfs_streq(item, buf))
}

/// `lib/kstrtox.c::kstrtoint(s, base, &res)`: an optional sign, the
/// `0x`/`0` radix prefixes when `base` is 0, one optional trailing
/// newline; `-EINVAL` for anything else and `-ERANGE` past `int`.
pub(crate) fn kstrtoint(buf: &[u8], base: u32) -> Result<i32, FsError> {
    let mut s = c_str(buf);
    let negative = s.first() == Some(&b'-');
    if negative || s.first() == Some(&b'+') {
        s = &s[1..];
    }
    let mut base = base;
    if base == 0 {
        base = if s.first() == Some(&b'0') {
            if s.get(1).is_some_and(|c| c.eq_ignore_ascii_case(&b'x'))
                && s.get(2).is_some_and(|c| c.is_ascii_hexdigit())
            {
                16
            } else {
                8
            }
        } else {
            10
        };
    }
    if base == 16 && s.len() >= 2 && s[0] == b'0' && s[1].eq_ignore_ascii_case(&b'x') {
        s = &s[2..];
    }
    let mut value: u64 = 0;
    let mut digits = 0usize;
    let mut overflow = false;
    while let Some(&c) = s.get(digits) {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u32,
            b'a'..=b'f' => (c - b'a') as u32 + 10,
            b'A'..=b'F' => (c - b'A') as u32 + 10,
            _ => break,
        };
        if d >= base {
            break;
        }
        match value
            .checked_mul(base as u64)
            .and_then(|v| v.checked_add(d as u64))
        {
            Some(v) => value = v,
            None => overflow = true,
        }
        digits += 1;
    }
    if digits == 0 {
        return Err(FsError::InvalidData);
    }
    let mut rest = &s[digits..];
    if rest.first() == Some(&b'\n') {
        rest = &rest[1..];
    }
    if !rest.is_empty() {
        return Err(FsError::InvalidData);
    }
    if overflow {
        return Err(FsError::OutOfRange);
    }
    let signed: i64 = if negative {
        if value > i32::MAX as u64 + 1 {
            return Err(FsError::OutOfRange);
        }
        -(value as i64)
    } else {
        value as i64
    };
    i32::try_from(signed).map_err(|_| FsError::OutOfRange)
}

/// `lib/kstrtox.c::kstrtobool`, as `param_set_bool` parses a boolean
/// module parameter.
pub(crate) fn kstrtobool(s: &str) -> Option<bool> {
    let b = s.as_bytes();
    match b.first()? {
        b'y' | b'Y' | b't' | b'T' | b'1' => Some(true),
        b'n' | b'N' | b'f' | b'F' | b'0' => Some(false),
        b'o' | b'O' => match b.get(1) {
            Some(b'n' | b'N') => Some(true),
            Some(b'f' | b'F') => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// `kernel/params.c::parameq`: names compare with `-` and `_` alike.
fn parameq(a: &str, b: &str) -> bool {
    let dash = |c: u8| if c == b'-' { b'_' } else { c };
    a.len() == b.len() && a.bytes().zip(b.bytes()).all(|(x, y)| dash(x) == dash(y))
}

/// A built-in module's boolean parameter from the kernel command line
/// (`<module>.<param>=<bool>`; a bare `<module>.<param>` is true, as
/// `param_set_bool` treats a missing value). The last occurrence wins;
/// arguments after `--` belong to init.
pub(crate) fn boot_param_bool(cmdline: &str, key: &str) -> bool {
    let args = narf_boot::args::KernelCmdline::new(cmdline);
    let mut value = false;
    for token in args.tokens().take_while(|t| *t != "--") {
        let (name, v) = match token.split_once('=') {
            Some((name, v)) => (name, Some(v)),
            None => (token, None),
        };
        if !parameq(name, key) {
            continue;
        }
        match v {
            None => value = true,
            Some(v) => {
                if let Some(b) = kstrtobool(v) {
                    value = b;
                }
            }
        }
    }
    value
}

// ── Locking, privilege, publication ──────────────────────────────────

/// The driver mutex (`tlmi_mutex`, `wmi_priv.mutex`) that keeps a
/// multi-call firmware conversation (opcode password, set, save) whole.
///
/// The holder makes WMI calls, which evaluate AML that may wait on an
/// interrupt, so it is an owner flag spun on without masking
/// interrupts (the storage `ReqGate` shape), and the holder blocks
/// nested executor steps for the hold (`sleep_pumps::block_nested`).
#[derive(Debug, Default)]
pub(crate) struct OpGate(AtomicBool);

pub(crate) struct OpGuard<'a> {
    gate: &'a AtomicBool,
    _nested: narf_scheduler::sleep_pumps::NestedBlock,
}

impl OpGate {
    pub(crate) const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    pub(crate) fn lock(&self) -> OpGuard<'_> {
        let mut spins: u32 = 0;
        while self
            .0
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
            spins = spins.wrapping_add(1);
            if spins & 0xFF == 0 {
                narf_lib::sync::service_masked_spin();
            }
        }
        OpGuard {
            gate: &self.0,
            _nested: narf_scheduler::sleep_pumps::block_nested(),
        }
    }
}

impl Drop for OpGuard<'_> {
    fn drop(&mut self) {
        self.gate.store(false, Ordering::Release);
    }
}

/// The privilege every firmware-changing store needs: CAP_SYS_ADMIN,
/// else `-EPERM` (`think-lmi.c` checks `capable(CAP_SYS_ADMIN)` on its
/// password and certificate stores; NARF applies it to all of them).
pub(crate) fn require_admin() -> Result<(), FsError> {
    if narf_filesystem::caller_capable(CAP_SYS_ADMIN) {
        Ok(())
    } else {
        Err(FsError::OperationNotPermitted)
    }
}

/// `__ATTR_RO`: mode 0444.
pub(crate) fn attr_ro<F>(kobj: &Kobject, name: &'static str, show: F)
where
    F: Fn() -> Result<String, FsError> + Send + Sync + 'static,
{
    class::add_attr(kobj, name, 0o444, Some(Arc::new(show) as Show), None);
}

/// `__ATTR_WO`: mode 0200, reads `-EIO`.
pub(crate) fn attr_wo<G>(kobj: &Kobject, name: &'static str, store: G)
where
    G: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
{
    class::add_attr(kobj, name, 0o200, None, Some(Arc::new(store) as Store));
}

/// `__ATTR_RW` (0644) / `__ATTR_RW_MODE(name, 0600)`.
pub(crate) fn attr_rw<F, G>(kobj: &Kobject, name: &'static str, mode: u16, show: F, store: G)
where
    F: Fn() -> Result<String, FsError> + Send + Sync + 'static,
    G: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
{
    class::add_attr(
        kobj,
        name,
        mode,
        Some(Arc::new(show) as Show),
        Some(Arc::new(store) as Store),
    );
}

/// `"%s\n"`.
pub(crate) fn line(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 1);
    out.push_str(s);
    out.push('\n');
    out
}

/// The element of a package, if the object is one.
pub(crate) fn package(obj: &Value) -> Option<&Vec<Value>> {
    match obj {
        Value::Package(p) => Some(p),
        _ => None,
    }
}

/// `dmi_get_system_info(DMI_PRODUCT_SERIAL)`.
pub(crate) fn dmi_product_serial() -> Option<String> {
    let table = narf_firmware_smbios::boot_table()?;
    let ident = narf_firmware_smbios::DmiIdent::decode(table);
    let serial = ident.get(narf_firmware_smbios::DmiField::ProductSerial)?;
    Some(String::from_utf8_lossy(serial).into_owned())
}

/// `dmi_find_device(DMI_DEV_TYPE_OEM_STRING, name, NULL)`: one of the
/// type 11 OEM strings is exactly `name` (`dmi_save_oem_strings_devices`
/// registers each non-empty string as a device).
pub(crate) fn dmi_has_oem_string(name: &str) -> bool {
    narf_firmware_smbios::raw_structures_of_type(11)
        .iter()
        .any(|s| {
            let count = s.formatted().get(4).copied().unwrap_or(0);
            (1..=count).any(|i| s.string(i) == Some(name.as_bytes()))
        })
}

// ── Boot binding ──────────────────────────────────────────────────────

/// Probe both drivers against the ACPI-WMI registry (Stage::Subsys,
/// after the WMI GUID enumeration). Absence is the normal case.
pub fn probe_all() {
    let bus: Arc<dyn WmiBus> = Arc::new(AmlWmiBus);
    let _ = think_lmi::probe(
        bus.clone(),
        think_lmi::Config {
            debug_support: boot_param_bool(narf_boot::cmdline(), "think_lmi.debug_support"),
            product_serial: dmi_product_serial,
        },
    );
    if dell_sysman::is_dell_system() {
        let _ = dell_sysman::probe(bus);
    }
}
