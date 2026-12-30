// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the firmware-attributes class and its Think-LMI and Dell
//! sysman drivers, each bound to a WMI method table that records every
//! call: the sysfs layout and formats `think-lmi.c` / `dell-wmi-sysman`
//! publish, the exact firmware argument strings and buffers, the
//! status → errno maps, `pending_reboot` and its `KOBJ_CHANGE`, and the
//! CAP_SYS_ADMIN gate.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_aml::Value;
use narf_filesystem::sysfs::firmware_attributes as class;
use narf_filesystem::sysfs::Kobject;
use narf_filesystem::{FsError, UeventAction, UeventReader};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::dell_sysman::{
    self, DELL_WMI_BIOS_ATTRIBUTES_INTERFACE_GUID, DELL_WMI_BIOS_ENUMERATION_ATTRIBUTE_GUID,
    DELL_WMI_BIOS_INTEGER_ATTRIBUTE_GUID, DELL_WMI_BIOS_PASSOBJ_ATTRIBUTE_GUID,
    DELL_WMI_BIOS_PASSWORD_INTERFACE_GUID, DELL_WMI_BIOS_STRING_ATTRIBUTE_GUID,
};
use super::think_lmi::{self, PwdCfg};
use super::WmiBus;
use crate::think_lmi::*;
use narf_lib::tcb_arena::TcbArc;

// ── Fake WMI ──────────────────────────────────────────────────────────

/// One recorded `wmi_evaluate_method`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Call {
    guid: String,
    method_id: u32,
    input: Vec<u8>,
}

/// A WMI GUID table: data blocks per (GUID, instance), one scripted
/// reply per method GUID (else `default_reply`), `GetBiosSelections`
/// answers per setting name, and the call log.
struct FakeWmi {
    guids: Vec<String>,
    blocks: IrqSafeSpinLock<Vec<(String, u8, Value)>>,
    replies: IrqSafeSpinLock<Vec<(String, Value)>>,
    default_reply: Value,
    selections: IrqSafeSpinLock<Vec<(String, String)>>,
    calls: IrqSafeSpinLock<Vec<Call>>,
}

fn norm(guid: &str) -> String {
    guid.to_ascii_uppercase()
}

fn text(s: &str) -> Value {
    Value::String(narf_aml::SharedString::from(s))
}

impl FakeWmi {
    fn new(guids: &[&str], default_reply: Value) -> Arc<Self> {
        Arc::new(Self {
            guids: guids.iter().map(|g| norm(g)).collect(),
            blocks: IrqSafeSpinLock::new(Vec::new()),
            replies: IrqSafeSpinLock::new(Vec::new()),
            default_reply,
            selections: IrqSafeSpinLock::new(Vec::new()),
            calls: IrqSafeSpinLock::new(Vec::new()),
        })
    }

    fn block(&self, guid: &str, instance: u8, value: Value) {
        self.blocks.lock().push((norm(guid), instance, value));
    }

    fn reply(&self, guid: &str, value: Value) {
        let g = norm(guid);
        let mut replies = self.replies.lock();
        replies.retain(|(r, _)| *r != g);
        replies.push((g, value));
    }

    fn select(&self, name: &str, values: &str) {
        self.selections
            .lock()
            .push((String::from(name), String::from(values)));
    }

    fn take_calls(&self) -> Vec<Call> {
        core::mem::take(&mut *self.calls.lock())
    }

    /// The calls as (GUID, argument text).
    fn take_strings(&self) -> Vec<(String, String)> {
        self.take_calls()
            .into_iter()
            .map(|c| (c.guid, String::from_utf8_lossy(&c.input).into_owned()))
            .collect()
    }
}

impl WmiBus for FakeWmi {
    fn has_guid(&self, guid: &str) -> bool {
        self.guids.contains(&norm(guid))
    }

    fn query_block(&self, guid: &str, instance: u8) -> Option<Value> {
        let g = norm(guid);
        self.blocks
            .lock()
            .iter()
            .find(|(b, i, _)| *b == g && *i == instance)
            .map(|(_, _, v)| v.clone())
    }

    fn evaluate_method(
        &self,
        guid: &str,
        _instance: u8,
        method_id: u32,
        input: &[u8],
    ) -> Result<Option<Value>, ()> {
        let g = norm(guid);
        if !self.guids.contains(&g) {
            return Err(());
        }
        self.calls.lock().push(Call {
            guid: g.clone(),
            method_id,
            input: input.to_vec(),
        });
        if g == norm(LENOVO_GET_BIOS_SELECTIONS_GUID) {
            let name = core::str::from_utf8(input).unwrap_or("");
            return Ok(self
                .selections
                .lock()
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| text(v)));
        }
        let reply = self
            .replies
            .lock()
            .iter()
            .find(|(r, _)| *r == g)
            .map(|(_, v)| v.clone());
        Ok(Some(reply.unwrap_or_else(|| self.default_reply.clone())))
    }
}

// ── Harness ───────────────────────────────────────────────────────────

fn admin_only(cap: u32) -> bool {
    cap == 21
}

fn nobody(_cap: u32) -> bool {
    false
}

/// Installs a caller-capability answer; restores the previous one on drop.
struct CapHook(Option<fn(u32) -> bool>);

impl CapHook {
    fn install(f: fn(u32) -> bool) -> Self {
        Self(narf_filesystem::__test_swap_caller_capable_hook(Some(f)))
    }
}

impl Drop for CapHook {
    fn drop(&mut self) {
        narf_filesystem::__test_swap_caller_capable_hook(self.0);
    }
}

/// Runs a driver's unbind on drop, so a failed check leaves no device.
struct Unbind(fn());

impl Drop for Unbind {
    fn drop(&mut self) {
        (self.0)()
    }
}

macro_rules! ensure {
    ($cond:expr, $msg:expr) => {
        if !$cond {
            return Err($msg);
        }
    };
}

fn outcome(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}

fn dir(device: &str, path: &[&str]) -> Result<TcbArc<Kobject>, &'static str> {
    let mut k = class::find_device(device).ok_or("class device missing")?;
    for p in path {
        k = k.get_child(p).ok_or("sysfs directory missing")?;
    }
    Ok(k)
}

fn show(k: &Kobject, name: &str) -> Result<String, FsError> {
    k.attr_show_result(name)
}

fn shows(k: &Kobject, name: &str, want: &str) -> bool {
    show(k, name).as_deref() == Ok(want)
}

/// A write as the VFS makes it: a file without a store is read-only.
fn store(k: &Kobject, name: &str, data: &str) -> Result<(), FsError> {
    k.attr_store(name, data.as_bytes())
        .unwrap_or(Err(FsError::ReadOnly))
}

fn calls(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(g, s)| (norm(g), String::from(*s)))
        .collect()
}

/// Every call made twice (`tlmi_simple_call`).
fn twice(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .flat_map(|(g, s)| [(norm(g), String::from(*s)), (norm(g), String::from(*s))])
        .collect()
}

fn change_events(reader: &mut UeventReader, device: &str) -> usize {
    let devpath = alloc::format!("/devices/virtual/firmware-attributes/{}", device);
    reader
        .drain(256)
        .iter()
        .filter(|e| e.action == UeventAction::Change && e.devpath == devpath)
        .count()
}

// ── Class ─────────────────────────────────────────────────────────────

fn class_device() -> Result<(), &'static str> {
    const NAME: &str = "fwattr-smoke";
    class::device_unregister(NAME);
    let _unbind = Unbind(|| class::device_unregister("fwattr-smoke"));
    let mut reader = UeventReader::new();
    let dev = class::device_create(NAME).map_err(|_| "device_create failed")?;
    ensure!(
        class::class().get_symlink(NAME).as_deref()
            == Some("../../devices/virtual/firmware-attributes/fwattr-smoke"),
        "class link does not point at the virtual device"
    );
    ensure!(
        dev.device.get_symlink("subsystem").as_deref()
            == Some("../../../../class/firmware-attributes"),
        "subsystem link wrong"
    );
    ensure!(
        dev.device.get_child("attributes").is_some()
            && dev.device.get_child("authentication").is_some(),
        "attributes / authentication ksets missing"
    );
    ensure!(dev.device.attr_is_writable("uevent"), "uevent not writable");
    let adds = reader
        .drain(256)
        .iter()
        .filter(|e| {
            e.action == UeventAction::Add
                && e.devpath == "/devices/virtual/firmware-attributes/fwattr-smoke"
                && e.subsystem == "firmware-attributes"
        })
        .count();
    ensure!(adds == 1, "device_create did not send one KOBJ_ADD");
    ensure!(
        class::device_create(NAME).err() == Some(FsError::AlreadyExists),
        "duplicate device not -EEXIST"
    );
    ensure!(
        class::device_create("a/b").err() == Some(FsError::InvalidData),
        "a name with '/' was accepted"
    );
    let wo: class::Store = Arc::new(|_: &[u8]| -> Result<(), FsError> { Ok(()) });
    class::add_attr(&dev.attributes, "probe_wo", 0o200, None, Some(wo));
    ensure!(
        dev.attributes.attr_show_result("probe_wo") == Err(class::eio()),
        "a write-only file did not read -EIO"
    );
    ensure!(
        dev.attributes.attr_mode("probe_wo") == Some(0o200),
        "mode not recorded"
    );
    class::device_unregister(NAME);
    ensure!(
        class::find_device(NAME).is_none() && class::class().get_symlink(NAME).is_none(),
        "device_unregister left the device or its class link"
    );
    Ok(())
}

fn smoke_firmware_attributes_class_device() -> TestResult {
    outcome(class_device())
}
kernel_test_in!(
    "drivers/platform/firmware-attributes",
    smoke_firmware_attributes_class_device
);

// ── Think-LMI fixtures ────────────────────────────────────────────────

const TLMI_LEGACY: [&str; 6] = [
    LENOVO_BIOS_SETTING_GUID,
    LENOVO_SET_BIOS_SETTINGS_GUID,
    LENOVO_SAVE_BIOS_SETTINGS_GUID,
    LENOVO_BIOS_PASSWORD_SETTINGS_GUID,
    LENOVO_SET_BIOS_PASSWORD_GUID,
    LENOVO_GET_BIOS_SELECTIONS_GUID,
];

/// A ThinkPad: an enumeration, a name with `/`, a `Reserved` slot, an
/// empty slot, a duplicate, and a workstation-style value with `;`
/// options. Instance 6 is absent, which ends the walk.
fn tlmi_fixture(extra: &[&str], cfg: PwdCfg) -> Arc<FakeWmi> {
    let mut guids: Vec<&str> = TLMI_LEGACY.to_vec();
    guids.extend_from_slice(extra);
    let fake = FakeWmi::new(&guids, text("Success"));
    let g = LENOVO_BIOS_SETTING_GUID;
    fake.block(g, 0, text("WakeOnLAN,ACOnly"));
    fake.block(g, 1, text(""));
    fake.block(g, 2, text("Reserved,Disable"));
    fake.block(g, 3, text("Boot/Order,USB:SATA"));
    fake.block(g, 4, text("WakeOnLAN,Enable"));
    fake.block(g, 5, text("PerformanceMode,Auto;[Status:ShowOnly]"));
    fake.select("WakeOnLAN", "Disable,ACOnly,ACandBattery,Enable");
    fake.select("PerformanceMode", "Auto");
    fake.block(
        LENOVO_BIOS_PASSWORD_SETTINGS_GUID,
        0,
        Value::Buffer(narf_aml::shared_bytes(&cfg.to_bytes())),
    );
    fake
}

fn test_serial() -> Option<String> {
    Some(String::from("PF0TEST1"))
}

fn tlmi_config(debug_support: bool) -> think_lmi::Config {
    think_lmi::Config {
        debug_support,
        product_serial: test_serial,
    }
}

const PAP: u32 = 1 << 1;

// ── Think-LMI: layout ─────────────────────────────────────────────────

fn tlmi_layout() -> Result<(), &'static str> {
    think_lmi::__test_reset();
    let _unbind = Unbind(think_lmi::__test_reset);
    let cfg = PwdCfg {
        password_state: PAP,
        min_length: 4,
        max_length: 200,
        supported_encodings: 1,
        supported_keyboard: 1,
        ..PwdCfg::default()
    };
    let fake = tlmi_fixture(&[], cfg);
    think_lmi::probe(fake.clone(), tlmi_config(false)).map_err(|_| "probe failed")?;
    ensure!(
        think_lmi::probe(fake.clone(), tlmi_config(false)).err() == Some(FsError::AlreadyExists),
        "a second probe was not -EEXIST"
    );
    ensure!(
        class::class().get_symlink("thinklmi").as_deref()
            == Some("../../devices/virtual/firmware-attributes/thinklmi"),
        "thinklmi class link missing"
    );

    let attrs = dir("thinklmi", &["attributes"])?;
    let mut names = attrs.child_names();
    names.sort();
    ensure!(
        names == ["Boot\\Order", "PerformanceMode", "WakeOnLAN"],
        "setting directories: '/' not sanitised, or Reserved / duplicate / empty published"
    );
    let wol = attrs.get_child("WakeOnLAN").ok_or("WakeOnLAN missing")?;
    ensure!(shows(&wol, "display_name", "WakeOnLAN\n"), "display_name");
    ensure!(shows(&wol, "current_value", "ACOnly\n"), "current_value");
    ensure!(
        shows(
            &wol,
            "possible_values",
            "Disable;ACOnly;ACandBattery;Enable\n"
        ),
        "possible_values not ';'-separated"
    );
    ensure!(shows(&wol, "type", "enumeration\n"), "type not enumeration");
    ensure!(
        wol.attr_mode("current_value") == Some(0o600)
            && wol.attr_mode("display_name") == Some(0o444)
            && wol.attr_mode("possible_values") == Some(0o444)
            && wol.attr_mode("type") == Some(0o444),
        "setting file modes"
    );
    let boot = attrs
        .get_child("Boot\\Order")
        .ok_or("Boot\\Order missing")?;
    ensure!(
        shows(&boot, "display_name", "Boot\\Order\n")
            && shows(&boot, "current_value", "USB:SATA\n"),
        "sanitised setting files"
    );
    ensure!(
        !boot.has_attr("possible_values") && shows(&boot, "type", "string\n"),
        "a setting without selections"
    );
    let perf = attrs
        .get_child("PerformanceMode")
        .ok_or("PerformanceMode missing")?;
    ensure!(
        shows(&perf, "current_value", "Auto\n")
            && shows(&perf, "possible_values", "Auto\n")
            && shows(&perf, "type", "string\n"),
        "current_value not cut at ';' / single selection not a string"
    );
    ensure!(
        shows(&attrs, "pending_reboot", "0\n")
            && shows(&attrs, "save_settings", "single\n")
            && attrs.attr_mode("save_settings") == Some(0o644)
            && attrs.attr_mode("pending_reboot") == Some(0o444),
        "pending_reboot / save_settings"
    );
    ensure!(
        !attrs.has_attr("debug_cmd"),
        "debug_cmd published without the class and the parameter"
    );

    let auth = dir("thinklmi", &["authentication"])?;
    let mut roles = auth.child_names();
    roles.sort();
    ensure!(
        roles == ["Admin", "Power-on"],
        "legacy model must have Admin and Power-on only"
    );
    let admin = auth.get_child("Admin").ok_or("Admin missing")?;
    ensure!(
        shows(&admin, "is_enabled", "1\n")
            && shows(&admin, "role", "bios-admin\n")
            && shows(&admin, "mechanism", "password\n")
            && shows(&admin, "min_password_length", "4\n")
            && shows(&admin, "max_password_length", "128\n")
            && shows(&admin, "encoding", "ascii\n")
            && shows(&admin, "kbdlang", "us\n"),
        "Admin files (max length must clamp to 128)"
    );
    ensure!(
        admin.attr_mode("current_password") == Some(0o200)
            && admin.attr_mode("new_password") == Some(0o200)
            && show(&admin, "current_password") == Err(class::eio()),
        "password files must be write-only"
    );
    ensure!(
        !admin.has_attr("index") && !admin.has_attr("level") && !admin.has_attr("certificate"),
        "index / level / certificate on a legacy Admin"
    );
    let pon = auth.get_child("Power-on").ok_or("Power-on missing")?;
    ensure!(
        shows(&pon, "is_enabled", "0\n") && shows(&pon, "role", "power-on\n"),
        "Power-on files"
    );

    let _cap = CapHook::install(admin_only);
    for (k, f) in [
        (&wol, "display_name"),
        (&wol, "type"),
        (&wol, "possible_values"),
        (&attrs, "pending_reboot"),
        (&admin, "is_enabled"),
        (&admin, "role"),
        (&admin, "mechanism"),
        (&admin, "min_password_length"),
    ] {
        ensure!(
            k.attr_store(f, b"x\n").is_none(),
            "a read-only file took a write"
        );
    }
    ensure!(
        fake.take_calls()
            .iter()
            .all(|c| c.guid == norm(LENOVO_GET_BIOS_SELECTIONS_GUID)),
        "probe called a method other than GetBiosSelections"
    );
    think_lmi::remove();
    ensure!(
        class::find_device("thinklmi").is_none(),
        "remove left the class device"
    );
    Ok(())
}

fn smoke_firmware_attributes_tlmi_layout() -> TestResult {
    outcome(tlmi_layout())
}
kernel_test_in!(
    "drivers/platform/firmware-attributes",
    smoke_firmware_attributes_tlmi_layout
);

// ── Think-LMI: set, save modes, pending_reboot ────────────────────────

fn tlmi_set() -> Result<(), &'static str> {
    think_lmi::__test_reset();
    let _unbind = Unbind(think_lmi::__test_reset);
    let _cap = CapHook::install(admin_only);
    let cfg = PwdCfg {
        min_length: 4,
        max_length: 64,
        ..PwdCfg::default()
    };
    let fake = tlmi_fixture(&[], cfg);
    think_lmi::probe(fake.clone(), tlmi_config(false)).map_err(|_| "probe failed")?;
    fake.take_calls();
    let attrs = dir("thinklmi", &["attributes"])?;
    let wol = dir("thinklmi", &["attributes", "WakeOnLAN"])?;
    let boot = dir("thinklmi", &["attributes", "Boot\\Order"])?;
    const SET: &str = LENOVO_SET_BIOS_SETTINGS_GUID;
    const SAVE: &str = LENOVO_SAVE_BIOS_SETTINGS_GUID;

    let mut reader = UeventReader::new();
    ensure!(
        store(&wol, "current_value", "Enable\n") == Ok(()),
        "set failed"
    );
    ensure!(
        fake.take_strings() == twice(&[(SET, "WakeOnLAN,Enable;"), (SAVE, "")]),
        "set / save argument strings"
    );
    ensure!(fake.take_calls().is_empty(), "call log not drained");
    ensure!(
        shows(&attrs, "pending_reboot", "1\n"),
        "pending_reboot not 1 after a set"
    );
    ensure!(
        change_events(&mut reader, "thinklmi") == 1,
        "no KOBJ_CHANGE when pending_reboot turned 1"
    );
    ensure!(
        store(&boot, "current_value", "SATA:USB") == Ok(()),
        "set of a sanitised setting failed"
    );
    ensure!(
        fake.take_strings().first() == Some(&(norm(SET), String::from("Boot/Order,SATA:USB;"))),
        "a set must use the firmware's name, not the directory's"
    );
    ensure!(
        change_events(&mut reader, "thinklmi") == 0,
        "KOBJ_CHANGE repeated while pending_reboot stayed 1"
    );

    for (status, err) in [
        ("Invalid Parameter", FsError::InvalidData),
        ("Access Denied", FsError::PermissionDenied),
        ("System Busy", FsError::Busy),
        ("Not Supported", FsError::OperationNotSupported),
        ("Success.", FsError::OperationNotPermitted),
    ] {
        fake.reply(SET, text(status));
        ensure!(
            store(&wol, "current_value", "Disable") == Err(err),
            "a status string mapped to the wrong errno"
        );
        ensure!(
            fake.take_calls().len() == 1,
            "a failed first call did not end the conversation"
        );
    }
    fake.reply(SET, Value::Integer(0));
    ensure!(
        store(&wol, "current_value", "Disable") == Err(class::eio()),
        "a non-string status was not -EIO"
    );
    fake.reply(SET, text("Success"));
    fake.take_calls();

    {
        let _unprivileged = CapHook::install(nobody);
        ensure!(
            store(&wol, "current_value", "Disable") == Err(FsError::OperationNotPermitted),
            "an unprivileged set was not -EPERM"
        );
        ensure!(
            store(&attrs, "save_settings", "bulk") == Err(FsError::OperationNotPermitted),
            "an unprivileged save_settings was not -EPERM"
        );
    }
    ensure!(
        fake.take_calls().is_empty(),
        "an unprivileged write reached firmware"
    );

    ensure!(
        store(&attrs, "save_settings", "save\n") == Err(FsError::OperationNotSupported),
        "save in single mode not -EOPNOTSUPP"
    );
    ensure!(
        store(&attrs, "save_settings", "later") == Err(FsError::InvalidData),
        "an unknown save mode was accepted"
    );
    ensure!(
        store(&attrs, "save_settings", "bulk\n") == Ok(())
            && shows(&attrs, "save_settings", "bulk\n"),
        "bulk mode"
    );
    ensure!(
        store(&attrs, "save_settings", "save") == Err(FsError::NotFound),
        "a save with nothing pending not -ENOENT"
    );
    ensure!(
        store(&wol, "current_value", "Disable") == Ok(()),
        "bulk set failed"
    );
    ensure!(
        fake.take_strings() == twice(&[(SET, "WakeOnLAN,Disable;")]),
        "bulk mode must defer the save"
    );
    ensure!(
        store(&attrs, "save_settings", "save") == Ok(()),
        "bulk save failed"
    );
    ensure!(
        fake.take_strings() == twice(&[(SAVE, "")]),
        "bulk save argument"
    );
    ensure!(
        store(&wol, "current_value", "Enable") == Err(FsError::OperationNotPermitted),
        "a set after a bulk save must wait for the reboot (-EPERM)"
    );
    ensure!(
        fake.take_calls().is_empty(),
        "the refused set reached firmware"
    );
    Ok(())
}

fn smoke_firmware_attributes_tlmi_set_pending_reboot() -> TestResult {
    outcome(tlmi_set())
}
kernel_test_in!(
    "drivers/platform/firmware-attributes",
    smoke_firmware_attributes_tlmi_set_pending_reboot
);

// ── Think-LMI: legacy password authentication ─────────────────────────

fn tlmi_password() -> Result<(), &'static str> {
    think_lmi::__test_reset();
    let _unbind = Unbind(think_lmi::__test_reset);
    let _cap = CapHook::install(admin_only);
    let cfg = PwdCfg {
        password_state: PAP,
        min_length: 4,
        max_length: 12,
        ..PwdCfg::default()
    };
    let fake = tlmi_fixture(&[], cfg);
    think_lmi::probe(fake.clone(), tlmi_config(false)).map_err(|_| "probe failed")?;
    fake.take_calls();
    let attrs = dir("thinklmi", &["attributes"])?;
    let wol = dir("thinklmi", &["attributes", "WakeOnLAN"])?;
    let admin = dir("thinklmi", &["authentication", "Admin"])?;
    let pon = dir("thinklmi", &["authentication", "Power-on"])?;
    const SET: &str = LENOVO_SET_BIOS_SETTINGS_GUID;
    const SAVE: &str = LENOVO_SAVE_BIOS_SETTINGS_GUID;
    const SETPW: &str = LENOVO_SET_BIOS_PASSWORD_GUID;

    ensure!(
        store(&admin, "current_password", "abc\n") == Err(FsError::InvalidData),
        "a password under min_password_length was accepted"
    );
    ensure!(
        store(&admin, "current_password", "thirteen-char") == Err(FsError::InvalidData),
        "a password over max_password_length was accepted"
    );
    ensure!(
        store(&admin, "current_password", "secret1\n") == Ok(()),
        "current_password refused"
    );
    ensure!(
        fake.take_calls().is_empty(),
        "current_password reached firmware"
    );

    fake.reply(SET, text("Access Denied"));
    ensure!(
        store(&wol, "current_value", "Enable\n") == Err(FsError::PermissionDenied),
        "a wrong password was not -EACCES"
    );
    ensure!(
        fake.take_strings() == calls(&[(SET, "WakeOnLAN,Enable,secret1,ascii,us;")]),
        "legacy in-string password form"
    );
    ensure!(
        shows(&attrs, "pending_reboot", "0\n"),
        "a refused set left a reboot pending"
    );
    fake.reply(SET, text("Success"));
    ensure!(
        store(&wol, "current_value", "Enable\n") == Ok(()),
        "an authenticated set failed"
    );
    ensure!(
        fake.take_strings()
            == twice(&[
                (SET, "WakeOnLAN,Enable,secret1,ascii,us;"),
                (SAVE, "secret1,ascii,us;"),
            ]),
        "authenticated set / save strings"
    );
    ensure!(
        shows(&attrs, "pending_reboot", "1\n"),
        "pending_reboot after an authenticated set"
    );

    ensure!(
        store(&admin, "encoding", "scancode\n") == Ok(())
            && shows(&admin, "encoding", "scancode\n"),
        "encoding"
    );
    ensure!(
        store(&admin, "encoding", "utf8") == Err(FsError::InvalidData),
        "an unknown encoding was accepted"
    );
    ensure!(
        store(&admin, "kbdlang", "fr\n") == Ok(()) && shows(&admin, "kbdlang", "fr\n"),
        "kbdlang"
    );
    ensure!(
        store(&admin, "kbdlang", "abcd") == Err(FsError::InvalidData)
            && store(&admin, "kbdlang", "\n") == Err(FsError::InvalidData),
        "kbdlang length bounds"
    );

    fake.reply(SETPW, text("Access Denied"));
    ensure!(
        store(&admin, "new_password", "newpass1\n") == Err(FsError::PermissionDenied),
        "a refused password change was not -EACCES"
    );
    ensure!(
        fake.take_strings() == calls(&[(SETPW, "pap,secret1,newpass1,scancode,fr;")]),
        "SetBiosPassword argument"
    );
    fake.reply(SETPW, text("Success"));
    ensure!(
        store(&admin, "new_password", "newpass1\n") == Ok(()),
        "password change failed"
    );
    ensure!(
        fake.take_strings() == twice(&[(SETPW, "pap,secret1,newpass1,scancode,fr;")]),
        "password change must be sent twice"
    );
    ensure!(
        store(&admin, "new_password", "abc") == Err(FsError::InvalidData)
            && fake.take_calls().is_empty(),
        "a short new password reached firmware"
    );
    ensure!(
        store(&pon, "new_password", "poweron1") == Ok(()),
        "power-on password change failed"
    );
    ensure!(
        fake.take_strings().first()
            == Some(&(norm(SETPW), String::from("pop,,poweron1,ascii,us;"))),
        "power-on password string"
    );

    {
        let _unprivileged = CapHook::install(nobody);
        ensure!(
            store(&admin, "current_password", "secret1") == Err(FsError::OperationNotPermitted)
                && store(&admin, "new_password", "another1") == Err(FsError::OperationNotPermitted)
                && store(&admin, "encoding", "ascii") == Err(FsError::OperationNotPermitted),
            "an unprivileged password write was not -EPERM"
        );
    }
    ensure!(
        fake.take_calls().is_empty(),
        "an unprivileged password write reached firmware"
    );
    Ok(())
}

fn smoke_firmware_attributes_tlmi_password_auth() -> TestResult {
    outcome(tlmi_password())
}
kernel_test_in!(
    "drivers/platform/firmware-attributes",
    smoke_firmware_attributes_tlmi_password_auth
);

// ── Think-LMI: opcode interface and certificates ─────────────────────

fn tlmi_opcode_cert() -> Result<(), &'static str> {
    think_lmi::__test_reset();
    let _unbind = Unbind(think_lmi::__test_reset);
    let _cap = CapHook::install(admin_only);
    let cfg = PwdCfg {
        password_mode: 3,
        // PAP | HDD | SMP | CERT_SVC
        password_state: PAP | (1 << 2) | (1 << 6) | (1 << 7),
        min_length: 4,
        max_length: 64,
        hdd_master_password: 0b100,
        nvme_user_password: 0b10,
        ..PwdCfg::default()
    };
    let fake = tlmi_fixture(
        &[
            LENOVO_OPCODE_IF_GUID,
            LENOVO_DEBUG_CMD_GUID,
            LENOVO_SET_BIOS_CERT_GUID,
            LENOVO_SET_BIOS_SETTING_CERT_GUID,
            LENOVO_SAVE_BIOS_SETTING_CERT_GUID,
            LENOVO_UPDATE_BIOS_CERT_GUID,
            LENOVO_CLEAR_BIOS_CERT_GUID,
            LENOVO_CERT_TO_PASSWORD_GUID,
            LENOVO_CERT_THUMBPRINT_GUID,
        ],
        cfg,
    );
    think_lmi::probe(fake.clone(), tlmi_config(true)).map_err(|_| "probe failed")?;
    fake.take_calls();
    let attrs = dir("thinklmi", &["attributes"])?;
    let wol = dir("thinklmi", &["attributes", "WakeOnLAN"])?;
    let auth = dir("thinklmi", &["authentication"])?;
    let mut roles = auth.child_names();
    roles.sort();
    ensure!(
        roles == ["Admin", "HDD", "NVMe", "Power-on", "System"],
        "opcode model authentication objects"
    );
    let admin = auth.get_child("Admin").ok_or("Admin missing")?;
    let system = auth.get_child("System").ok_or("System missing")?;
    let pon = auth.get_child("Power-on").ok_or("Power-on missing")?;
    let hdd = auth.get_child("HDD").ok_or("HDD missing")?;
    let nvme = auth.get_child("NVMe").ok_or("NVMe missing")?;
    ensure!(
        shows(&admin, "mechanism", "certificate\n")
            && shows(&admin, "is_enabled", "1\n")
            && !admin.has_attr("encoding")
            && !admin.has_attr("kbdlang"),
        "opcode Admin: certificate mechanism, no encoding / kbdlang"
    );
    ensure!(
        admin.has_attr("certificate")
            && admin.attr_mode("certificate_thumbprint") == Some(0o444)
            && admin.attr_mode("signature") == Some(0o200)
            && system.has_attr("certificate")
            && !pon.has_attr("certificate"),
        "certificate files: Admin, and System on a multi-certificate BIOS"
    );
    ensure!(
        shows(&system, "is_enabled", "1\n") && shows(&system, "mechanism", "password\n"),
        "System password state"
    );
    ensure!(
        shows(&hdd, "index", "2\n")
            && shows(&hdd, "level", "user\n")
            && shows(&hdd, "is_enabled", "1\n")
            && shows(&nvme, "index", "1\n")
            && shows(&nvme, "is_enabled", "1\n")
            && !system.has_attr("index"),
        "drive password index / level"
    );
    ensure!(
        attrs.attr_mode("debug_cmd") == Some(0o200),
        "debug_cmd not published with the parameter set"
    );

    const SETCERT: &str = LENOVO_SET_BIOS_SETTING_CERT_GUID;
    const SAVECERT: &str = LENOVO_SAVE_BIOS_SETTING_CERT_GUID;
    const OPC: &str = LENOVO_OPCODE_IF_GUID;
    ensure!(
        store(&wol, "current_value", "Enable") == Err(FsError::InvalidData),
        "a certificate set without signatures was not -EINVAL"
    );
    ensure!(
        store(&admin, "signature", "SIG\n") == Ok(())
            && store(&admin, "save_signature", "SAVESIG") == Ok(()),
        "signatures refused"
    );
    ensure!(
        fake.take_calls().is_empty(),
        "a signature write reached firmware"
    );
    ensure!(
        store(&wol, "current_value", "Enable") == Ok(()),
        "certificate-authenticated set failed"
    );
    ensure!(
        fake.take_strings() == twice(&[(SETCERT, "WakeOnLAN,Enable,SIG"), (SAVECERT, "SAVESIG")]),
        "certificate set / save strings"
    );
    fake.reply(
        SETCERT,
        text("Set Certificate operation failed with status:Certificate too large."),
    );
    ensure!(
        store(&wol, "current_value", "Enable") == Err(FsError::FileTooLarge),
        "certificate status not -EFBIG"
    );
    fake.reply(SETCERT, text("Set Certificate operation was successful."));
    fake.take_calls();

    fake.reply(LENOVO_CERT_THUMBPRINT_GUID, text("AB:CD"));
    ensure!(
        shows(
            &admin,
            "certificate_thumbprint",
            "SVC,Md5 : AB:CD\nSVC,Sha1 : AB:CD\nSVC,Sha256 : AB:CD\n"
        ),
        "certificate_thumbprint format"
    );
    ensure!(
        show(&system, "certificate_thumbprint") == Err(FsError::OperationNotSupported),
        "thumbprint of an uninstalled certificate not -EOPNOTSUPP"
    );
    fake.take_calls();

    ensure!(
        store(&admin, "certificate", "\n") == Ok(()),
        "certificate clear failed"
    );
    ensure!(
        fake.take_strings() == twice(&[(LENOVO_CLEAR_BIOS_CERT_GUID, "SVC,PF0TEST1,SIG")]),
        "clear uses serial and signature"
    );
    ensure!(
        store(&admin, "certificate", "CERTDATA\n") == Ok(()),
        "certificate update failed"
    );
    ensure!(
        fake.take_strings() == twice(&[(LENOVO_UPDATE_BIOS_CERT_GUID, "SVC,CERTDATA,SIG")]),
        "certificate update string"
    );
    ensure!(
        store(&system, "certificate", "SYSCERT") == Ok(()),
        "SMC install over SVC failed"
    );
    ensure!(
        fake.take_strings() == twice(&[(LENOVO_UPDATE_BIOS_CERT_GUID, "SMC,SYSCERT,SIG")]),
        "SMC install over SVC must be an update signed by Admin"
    );
    ensure!(
        store(&admin, "cert_to_password", "newpw123\n") == Ok(()),
        "cert_to_password failed"
    );
    ensure!(
        fake.take_strings() == twice(&[(LENOVO_CERT_TO_PASSWORD_GUID, "SVC,newpw123,SIG")]),
        "cert_to_password string"
    );
    ensure!(
        store(&system, "cert_to_password", "pw") == Err(FsError::InvalidData),
        "cert_to_password without a certificate not -EINVAL"
    );

    ensure!(
        store(&admin, "current_password", "adminpw1") == Ok(()),
        "admin current_password"
    );
    ensure!(
        store(&hdd, "level", "master\n") == Ok(()) && shows(&hdd, "level", "master\n"),
        "level"
    );
    ensure!(
        store(&hdd, "index", "33") == Err(FsError::InvalidData)
            && store(&hdd, "index", "x") == Err(FsError::InvalidData),
        "index bounds"
    );
    ensure!(
        store(&hdd, "new_password", "drivepw1\n") == Ok(()),
        "drive password change failed"
    );
    ensure!(
        fake.take_strings()
            == twice(&[
                (OPC, "WmiOpcodePasswordType:mhdp2;"),
                (OPC, "WmiOpcodePasswordAdmin:adminpw1;"),
                (OPC, "WmiOpcodePasswordCurrent01:;"),
                (OPC, "WmiOpcodePasswordNew01:drivepw1;"),
                (OPC, "WmiOpcodePasswordSetUpdate;"),
            ]),
        "opcode password sequence"
    );
    fake.reply(OPC, text("Access Denied"));
    ensure!(
        store(&nvme, "new_password", "drivepw2") == Err(FsError::PermissionDenied),
        "a refused opcode was not -EACCES"
    );
    ensure!(
        fake.take_strings() == calls(&[(OPC, "WmiOpcodePasswordType:udrp1;")]),
        "NVMe user password type"
    );
    fake.reply(OPC, text("Success"));

    ensure!(
        store(&attrs, "debug_cmd", "dbg\n") == Ok(()),
        "debug_cmd failed"
    );
    ensure!(
        fake.take_strings() == twice(&[(LENOVO_DEBUG_CMD_GUID, "dbg,adminpw1,ascii,us;")]),
        "debug_cmd string"
    );
    Ok(())
}

fn smoke_firmware_attributes_tlmi_opcode_certificate() -> TestResult {
    outcome(tlmi_opcode_cert())
}
kernel_test_in!(
    "drivers/platform/firmware-attributes",
    smoke_firmware_attributes_tlmi_opcode_certificate
);

// ── Think-LMI: helpers ────────────────────────────────────────────────

fn tlmi_helpers() -> Result<(), &'static str> {
    ensure!(
        tlmi_errstr_to_err("Success") == Ok(())
            && tlmi_errstr_to_err("Set Certificate operation was successful.") == Ok(())
            && tlmi_errstr_to_err("Success ") == Err(FsError::OperationNotPermitted)
            && tlmi_errstr_to_err(
                "Set Certificate operation failed with status:No free slots to write."
            ) == Err(FsError::NoSpace)
            && tlmi_errstr_to_err(
                "Set Certificate operation failed with status:Certificate not found."
            ) == Err(FsError::AlreadyExists),
        "tlmi_errs table"
    );
    ensure!(
        PwdCfg::parse(&[0u8; 23]).is_none(),
        "a short password configuration was accepted"
    );
    let core = PwdCfg {
        password_mode: 1,
        max_length: 300,
        ..PwdCfg::default()
    }
    .to_bytes();
    let parsed = PwdCfg::parse(&core[..24]).ok_or("24-byte configuration refused")?;
    ensure!(
        parsed.password_mode == 1 && parsed.max_length == 128 && parsed.hdd_user_password == 0,
        "core-only configuration"
    );
    ensure!(
        super::kstrtoint(b"0x10\n", 0) == Ok(16)
            && super::kstrtoint(b"010", 0) == Ok(8)
            && super::kstrtoint(b"+5", 0) == Ok(5)
            && super::kstrtoint(b"-2147483648", 10) == Ok(i32::MIN)
            && super::kstrtoint(b"2147483648", 10) == Err(FsError::OutOfRange)
            && super::kstrtoint(b"5 ", 10) == Err(FsError::InvalidData)
            && super::kstrtoint(b"", 10) == Err(FsError::InvalidData),
        "kstrtoint"
    );
    ensure!(
        super::boot_param_bool("quiet think_lmi.debug_support=1", "think_lmi.debug_support")
            && super::boot_param_bool("think_lmi.debug_support", "think_lmi.debug_support")
            && !super::boot_param_bool(
                "think_lmi.debug_support=1 think_lmi.debug_support=n",
                "think_lmi.debug_support"
            )
            && super::boot_param_bool("think-lmi.debug_support=y", "think_lmi.debug_support")
            && !super::boot_param_bool("-- think_lmi.debug_support=1", "think_lmi.debug_support"),
        "module parameter parsing"
    );
    Ok(())
}

fn smoke_firmware_attributes_tlmi_helpers() -> TestResult {
    outcome(tlmi_helpers())
}
kernel_test_in!(
    "drivers/platform/firmware-attributes",
    smoke_firmware_attributes_tlmi_helpers
);

// ── Dell sysman ───────────────────────────────────────────────────────

const DELL_ALL: [&str; 6] = [
    DELL_WMI_BIOS_ENUMERATION_ATTRIBUTE_GUID,
    DELL_WMI_BIOS_INTEGER_ATTRIBUTE_GUID,
    DELL_WMI_BIOS_STRING_ATTRIBUTE_GUID,
    DELL_WMI_BIOS_PASSOBJ_ATTRIBUTE_GUID,
    DELL_WMI_BIOS_ATTRIBUTES_INTERFACE_GUID,
    DELL_WMI_BIOS_PASSWORD_INTERFACE_GUID,
];

fn int(v: i64) -> Value {
    Value::Integer(v as u64)
}

/// A Dell: one enumeration (and a duplicate and a short package that
/// are skipped), one integer, one string, Admin and System passwords.
fn dell_fixture() -> Arc<FakeWmi> {
    let fake = FakeWmi::new(&DELL_ALL, int(0));
    let e = DELL_WMI_BIOS_ENUMERATION_ATTRIBUTE_GUID;
    let boot_mode = |name: &str| {
        Value::Package(narf_aml::shared_vec_of([
            text(name),
            text("en_US"),
            text("Boot Mode"),
            text("UEFI"),
            text("UEFI"),
            text(""),
            int(1),
            text("Legacy"),
            int(2),
            text("UEFI"),
            text("Legacy"),
        ]))
    };
    fake.block(e, 0, boot_mode("BootMode"));
    fake.block(e, 1, boot_mode("BootMode"));
    fake.block(
        e,
        2,
        Value::Package(narf_aml::shared_vec_of([text("Short")])),
    );
    fake.block(
        DELL_WMI_BIOS_INTEGER_ATTRIBUTE_GUID,
        0,
        Value::Package(narf_aml::shared_vec_of([
            text("AutoOnHr"),
            text("en_US"),
            text("Auto On Hour"),
            int(0),
            int(7),
            text(""),
            int(0),
            int(23),
            int(1),
        ])),
    );
    fake.block(
        DELL_WMI_BIOS_STRING_ATTRIBUTE_GUID,
        0,
        Value::Package(narf_aml::shared_vec_of([
            text("Asset"),
            text("en_US"),
            text("Asset Tag"),
            text(""),
            text("TAG-1"),
            text(""),
            int(1),
            int(64),
        ])),
    );
    let p = DELL_WMI_BIOS_PASSOBJ_ATTRIBUTE_GUID;
    fake.block(
        p,
        0,
        Value::Package(narf_aml::shared_vec_of([
            text("Admin"),
            int(0),
            int(4),
            int(32),
        ])),
    );
    fake.block(
        p,
        1,
        Value::Package(narf_aml::shared_vec_of([
            text("System"),
            int(0),
            int(4),
            int(32),
        ])),
    );
    fake
}

/// `populate_security_buffer` as the BIOS reads it.
fn dell_security(pw: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((!pw.is_empty()) as u32).to_le_bytes());
    out.extend_from_slice(&(pw.len() as u32).to_le_bytes());
    out.extend_from_slice(pw.as_bytes());
    if pw.len() % 2 == 1 {
        out.push(0);
    }
    out
}

/// `populate_string_buffer` for ASCII: byte length, then UTF-16LE.
fn dell_string(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((s.len() * 2) as u16).to_le_bytes());
    for b in s.bytes() {
        out.extend_from_slice(&[b, 0]);
    }
    out
}

fn dell_args(pw: &str, strings: &[&str], tail: &[u8]) -> Vec<u8> {
    let mut out = dell_security(pw);
    for s in strings {
        out.extend_from_slice(&dell_string(s));
    }
    out.extend_from_slice(tail);
    out
}

fn dell_call(guid: &str, method_id: u32, input: Vec<u8>) -> Call {
    Call {
        guid: norm(guid),
        method_id,
        input,
    }
}

fn dell_layout_set() -> Result<(), &'static str> {
    dell_sysman::__test_reset();
    let _unbind = Unbind(dell_sysman::__test_reset);
    let _cap = CapHook::install(admin_only);
    let fake = dell_fixture();
    dell_sysman::probe(fake.clone()).map_err(|_| "probe failed")?;
    ensure!(
        dell_sysman::probe(fake.clone()).err() == Some(FsError::AlreadyExists),
        "a second probe was not -EEXIST"
    );
    ensure!(fake.take_calls().is_empty(), "probe called a method");
    let attrs = dir("dell-wmi-sysman", &["attributes"])?;
    let mut names = attrs.child_names();
    names.sort();
    ensure!(
        names == ["Asset", "AutoOnHr", "BootMode"],
        "setting directories: duplicate or short package published"
    );
    let bm = attrs.get_child("BootMode").ok_or("BootMode missing")?;
    ensure!(
        shows(&bm, "type", "enumeration\n")
            && shows(&bm, "possible_values", "UEFI;Legacy;\n")
            && shows(&bm, "dell_value_modifier", "Legacy;\n")
            && shows(&bm, "default_value", "UEFI\n")
            && shows(&bm, "current_value", "UEFI\n")
            && shows(&bm, "display_name", "Boot Mode\n")
            && shows(&bm, "display_name_language_code", "en_US\n")
            && shows(&bm, "dell_modifier", "\n"),
        "enumeration files"
    );
    ensure!(
        bm.attr_mode("current_value") == Some(0o600) && bm.attr_mode("type") == Some(0o444),
        "enumeration file modes"
    );
    let hr = attrs.get_child("AutoOnHr").ok_or("AutoOnHr missing")?;
    ensure!(
        shows(&hr, "type", "integer\n")
            && shows(&hr, "min_value", "0\n")
            && shows(&hr, "max_value", "23\n")
            && shows(&hr, "scalar_increment", "1\n")
            && shows(&hr, "default_value", "0\n")
            && shows(&hr, "current_value", "7\n"),
        "integer files"
    );
    let tag = attrs.get_child("Asset").ok_or("Asset missing")?;
    ensure!(
        shows(&tag, "type", "string\n")
            && shows(&tag, "min_length", "1\n")
            && shows(&tag, "max_length", "64\n")
            && shows(&tag, "current_value", "TAG-1\n"),
        "string files"
    );
    ensure!(
        shows(
            &attrs,
            "reset_bios",
            "builtinsafe lastknowngood factory custom \n"
        ) && shows(&attrs, "pending_reboot", "0\n"),
        "reset_bios / pending_reboot"
    );
    for (k, f) in [
        (&bm, "possible_values"),
        (&hr, "max_value"),
        (&attrs, "pending_reboot"),
    ] {
        ensure!(
            k.attr_store(f, b"1").is_none(),
            "a read-only Dell file took a write"
        );
    }

    let mut reader = UeventReader::new();
    ensure!(
        store(&bm, "current_value", "legacy\n") == Ok(()),
        "a case-insensitive enumeration value was refused"
    );
    ensure!(
        fake.take_calls()
            == [dell_call(
                DELL_WMI_BIOS_ATTRIBUTES_INTERFACE_GUID,
                4,
                dell_args("", &["BootMode", "legacy"], &[]),
            )],
        "SetAttribute buffer"
    );
    ensure!(
        shows(&attrs, "pending_reboot", "1\n")
            && change_events(&mut reader, "dell-wmi-sysman") == 1,
        "pending_reboot / KOBJ_CHANGE after a set"
    );
    ensure!(
        store(&bm, "current_value", "Floppy") == Err(FsError::InvalidData),
        "a value outside possible_values was accepted"
    );
    ensure!(
        store(&hr, "current_value", "24") == Err(FsError::InvalidData)
            && store(&hr, "current_value", "x") == Err(FsError::InvalidData),
        "integer range / syntax"
    );
    ensure!(
        store(&tag, "current_value", "\n") == Err(FsError::InvalidData),
        "a string under min_length was accepted"
    );
    ensure!(
        fake.take_calls().is_empty(),
        "a refused value reached firmware"
    );
    ensure!(
        store(&hr, "current_value", "+5") == Ok(()),
        "a '+' integer was refused"
    );
    ensure!(
        fake.take_calls().first().map(|c| c.input.clone())
            == Some(dell_args("", &["AutoOnHr", "5"], &[])),
        "the '+' must be stripped before the BIOS sees it"
    );
    ensure!(
        store(&hr, "current_value", "0x10") == Ok(()),
        "a hex integer was refused"
    );
    ensure!(
        fake.take_calls().first().map(|c| c.input.clone())
            == Some(dell_args("", &["AutoOnHr", "0x10"], &[])),
        "the value is sent as written"
    );
    for (code, err) in [
        (1, class::eio()),
        (2, FsError::InvalidData),
        (3, FsError::PermissionDenied),
        (4, FsError::OperationNotSupported),
        (5, FsError::OutOfMemory),
        (6, FsError::Protocol),
        (9, class::eio()),
    ] {
        fake.reply(DELL_WMI_BIOS_ATTRIBUTES_INTERFACE_GUID, int(code));
        ensure!(
            store(&tag, "current_value", "TAG-2") == Err(err),
            "a firmware status mapped to the wrong errno"
        );
    }
    fake.reply(DELL_WMI_BIOS_ATTRIBUTES_INTERFACE_GUID, int(0));
    {
        let _unprivileged = CapHook::install(nobody);
        ensure!(
            store(&tag, "current_value", "TAG-2") == Err(FsError::OperationNotPermitted)
                && store(&attrs, "reset_bios", "factory") == Err(FsError::OperationNotPermitted),
            "an unprivileged Dell write was not -EPERM"
        );
    }
    fake.take_calls();
    ensure!(
        store(&tag, "current_value", "TAG-2") == Ok(()) && fake.take_calls().len() == 1,
        "string set"
    );
    Ok(())
}

fn smoke_firmware_attributes_dell_layout_set() -> TestResult {
    outcome(dell_layout_set())
}
kernel_test_in!(
    "drivers/platform/firmware-attributes",
    smoke_firmware_attributes_dell_layout_set
);

fn dell_password_reset() -> Result<(), &'static str> {
    dell_sysman::__test_reset();
    let _unbind = Unbind(dell_sysman::__test_reset);
    let _cap = CapHook::install(admin_only);
    let fake = dell_fixture();
    dell_sysman::probe(fake.clone()).map_err(|_| "probe failed")?;
    let attrs = dir("dell-wmi-sysman", &["attributes"])?;
    let auth = dir("dell-wmi-sysman", &["authentication"])?;
    let mut roles = auth.child_names();
    roles.sort();
    ensure!(roles == ["Admin", "System"], "password objects");
    let admin = auth.get_child("Admin").ok_or("Admin missing")?;
    let system = auth.get_child("System").ok_or("System missing")?;
    ensure!(
        shows(&admin, "role", "bios-admin\n")
            && shows(&system, "role", "power-on\n")
            && shows(&admin, "mechanism", "password\n")
            && shows(&admin, "is_enabled", "0\n")
            && shows(&admin, "min_password_length", "4\n")
            && shows(&admin, "max_password_length", "32\n")
            && admin.attr_mode("new_password") == Some(0o200)
            && show(&admin, "new_password") == Err(class::eio()),
        "password object files"
    );

    ensure!(
        store(&admin, "current_password", "oldpw\n") == Ok(()),
        "current_password"
    );
    let mut reader = UeventReader::new();
    fake.reply(DELL_WMI_BIOS_PASSWORD_INTERFACE_GUID, int(3));
    ensure!(
        store(&admin, "new_password", "newpw\n") == Err(FsError::PermissionDenied),
        "a refused password change was not -EACCES"
    );
    ensure!(
        fake.take_calls()
            == [dell_call(
                DELL_WMI_BIOS_PASSWORD_INTERFACE_GUID,
                1,
                dell_args("oldpw", &["Admin", "oldpw", "newpw"], &[]),
            )],
        "password interface buffer"
    );
    ensure!(
        change_events(&mut reader, "dell-wmi-sysman") == 1,
        "every password call must send KOBJ_CHANGE"
    );
    fake.reply(DELL_WMI_BIOS_PASSWORD_INTERFACE_GUID, int(0));
    ensure!(
        store(&admin, "new_password", "newpw") == Ok(()),
        "password change failed"
    );
    fake.take_calls();
    ensure!(
        store(&system, "new_password", "syspw1") == Ok(()),
        "system password change failed"
    );
    ensure!(
        fake.take_calls().first().map(|c| c.input.clone())
            == Some(dell_args("newpw", &["System", "", "syspw1"], &[])),
        "the new Admin password must authenticate later calls"
    );

    ensure!(
        store(&attrs, "reset_bios", "sideways") == Err(FsError::InvalidData),
        "an unknown reset type was accepted"
    );
    ensure!(
        store(&attrs, "reset_bios", "factory\n") == Ok(()),
        "reset_bios failed"
    );
    ensure!(
        fake.take_calls()
            == [dell_call(
                DELL_WMI_BIOS_ATTRIBUTES_INTERFACE_GUID,
                3,
                dell_args("newpw", &[], &[2]),
            )],
        "SetBiosDefaults buffer"
    );
    ensure!(
        shows(
            &attrs,
            "reset_bios",
            "builtinsafe lastknowngood [factory] custom \n"
        ) && shows(&attrs, "pending_reboot", "1\n"),
        "reset_bios selection / pending_reboot"
    );
    {
        let _unprivileged = CapHook::install(nobody);
        ensure!(
            store(&admin, "current_password", "x") == Err(FsError::OperationNotPermitted)
                && store(&admin, "new_password", "x") == Err(FsError::OperationNotPermitted),
            "an unprivileged password write was not -EPERM"
        );
    }
    ensure!(
        fake.take_calls().is_empty(),
        "an unprivileged password write reached firmware"
    );
    dell_sysman::remove();
    ensure!(
        class::find_device("dell-wmi-sysman").is_none(),
        "remove left the class device"
    );

    // A missing attribute block fails the probe and registers nothing.
    let partial = FakeWmi::new(&DELL_ALL, int(0));
    ensure!(
        dell_sysman::probe(partial).err() == Some(FsError::NoDevice),
        "a probe without attribute blocks was not -ENODEV"
    );
    ensure!(
        class::find_device("dell-wmi-sysman").is_none(),
        "a failed probe left a class device"
    );
    Ok(())
}

fn smoke_firmware_attributes_dell_password_reset() -> TestResult {
    outcome(dell_password_reset())
}
kernel_test_in!(
    "drivers/platform/firmware-attributes",
    smoke_firmware_attributes_dell_password_reset
);
