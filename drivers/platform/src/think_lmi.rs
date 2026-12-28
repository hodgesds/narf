// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Think-LMI — Lenovo BIOS settings over WMI (ThinkPad, ThinkCenter,
//! ThinkStation): the protocol strings and class GUIDs.
//!
//! `Lenovo_BiosSetting` instances read `"Item,Value"`; a change is staged
//! with `Lenovo_SetBiosSetting` and committed with
//! `Lenovo_SaveBiosSettings`, authenticated by the legacy in-string
//! password tail or, on opcode-interface models, by a preceding
//! `Lenovo_WmiOpcodeInterface` call. Every method answers with a status
//! string (`tlmi_errs`). The `/sys/class/firmware-attributes/thinklmi`
//! driver built on this lives in
//! [`crate::firmware_attributes::think_lmi`].
//!
//! The GUIDs are the `LENOVO_*_GUID` defines of
//! `drivers/platform/x86/lenovo/think-lmi.c` (Linux 7.4-rc6), checked
//! against that source; the ThinkCenter certificate variants are the
//! `LENOVO_TC_*_GUID` defines. Discard / load-defaults classes are not
//! used: Linux's driver has no GUID for them either.
//!
//! Linux reference: `drivers/platform/x86/lenovo/think-lmi.c`
//! (`tlmi_errs`, `tlmi_simple_call`, `tlmi_setting`,
//! `tlmi_opcode_setting`, `current_value_store`, `new_password_store`).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_aml::wmi::{invoke_method, list_guids, query_block, WmiGuid};
use narf_aml::Value;
use narf_filesystem::FsError;

// ── GUIDs ─────────────────────────────────────────────────────────────

/// `BiosSetting` query: `"Item,Value"` per instance (`LENOVO_BIOS_SETTING_GUID`).
pub const LENOVO_BIOS_SETTING_GUID: &str = "51F5230E-9677-46CD-A1CF-C0B23EE34DB7";
/// `SetBiosSetting` method: `"Item,Value[,Password,Encoding,KbdLang];"`.
pub const LENOVO_SET_BIOS_SETTINGS_GUID: &str = "98479A64-33F5-4E33-A707-8E251EBBC3A1";
/// `SaveBiosSettings` method: `"Password,Encoding,KbdLang;"`.
pub const LENOVO_SAVE_BIOS_SETTINGS_GUID: &str = "6A4B54EF-A5ED-4D33-9455-B0D9B48DF4B3";
/// `BiosPasswordSettings` query: the `tlmi_pwdcfg` buffer.
pub const LENOVO_BIOS_PASSWORD_SETTINGS_GUID: &str = "8ADB159E-1E32-455C-BC93-308A7ED98246";
/// `SetBiosPassword` method:
/// `"PasswordType,CurrentPassword,NewPassword,Encoding,KbdLang;"`.
pub const LENOVO_SET_BIOS_PASSWORD_GUID: &str = "2651D9FD-911C-4B69-B94E-D0DED5963BD7";
/// `GetBiosSelections` method: `"Item"` → `"Value1,Value2,…"`.
pub const LENOVO_GET_BIOS_SELECTIONS_GUID: &str = "7364651A-132F-4FE7-ADAA-40C6C7EE2E3B";
/// `DebugCmd` method.
pub const LENOVO_DEBUG_CMD_GUID: &str = "7FF47003-3B6C-4E5E-A227-E979824A85D1";
/// `OpcodeIF` method: `"Opcode:Value;"`.
pub const LENOVO_OPCODE_IF_GUID: &str = "DFDDEF2C-57D4-48ce-B196-0FB787D90836";
/// `SetBiosCert` method: `"Certificate,Password"`.
pub const LENOVO_SET_BIOS_CERT_GUID: &str = "26861C9F-47E9-44C4-BD8B-DFE7FA2610FE";
/// ThinkCenter `SetBiosCert`.
pub const LENOVO_TC_SET_BIOS_CERT_GUID: &str = "955aaf7d-8bc4-4f04-90aa-97469512f167";
/// `UpdateBiosCert` method: `"Certificate,Signature"`.
pub const LENOVO_UPDATE_BIOS_CERT_GUID: &str = "9AA3180A-9750-41F7-B9F7-D5D3B1BAC3CE";
/// ThinkCenter `UpdateBiosCert`.
pub const LENOVO_TC_UPDATE_BIOS_CERT_GUID: &str = "5f5bbbb2-c72f-4fb8-8129-228eef4fdbed";
/// `ClearBiosCert` method: `"Serial,Signature"`.
pub const LENOVO_CLEAR_BIOS_CERT_GUID: &str = "B2BC39A7-78DD-4D71-B059-A510DEC44890";
/// ThinkCenter `ClearBiosCert`.
pub const LENOVO_TC_CLEAR_BIOS_CERT_GUID: &str = "97849cb6-cb44-42d1-a750-26a596a9eec4";
/// `CertToPassword` method: `"Password,Signature"`.
pub const LENOVO_CERT_TO_PASSWORD_GUID: &str = "0DE8590D-5510-4044-9621-77C227F5A70D";
/// ThinkCenter `CertToPassword`.
pub const LENOVO_TC_CERT_TO_PASSWORD_GUID: &str = "ef65480d-38c9-420d-b700-ab3d6c8ebaca";
/// `SetBiosSettingCert` method: `"Item,Value,Signature"`.
pub const LENOVO_SET_BIOS_SETTING_CERT_GUID: &str = "34A008CC-D205-4B62-9E67-31DFA8B90003";
/// ThinkCenter `SetBiosSettingCert`.
pub const LENOVO_TC_SET_BIOS_SETTING_CERT_GUID: &str = "19ecba3b-b318-4192-a89b-43d94bc60cea";
/// `SaveBiosSettingCert` method: `"Signature"`.
pub const LENOVO_SAVE_BIOS_SETTING_CERT_GUID: &str = "C050FB9D-DF5F-4606-B066-9EFC401B2551";
/// ThinkCenter `SaveBiosSettingCert`.
pub const LENOVO_TC_SAVE_BIOS_SETTING_CERT_GUID: &str = "0afaf46f-7cca-450a-b455-a826a0bf1af5";
/// `CertThumbprint` method (ThinkPad and ThinkCenter): MD5 / SHA1 /
/// SHA256 thumbprints of the installed certificate.
pub const LENOVO_CERT_THUMBPRINT_GUID: &str = "C59119ED-1C0D-4806-A8E9-59AA318176C4";

/// Resolve the WMI block for a think-lmi class GUID string.
/// Returns `None` when the GUID is not in the registry (the class
/// is absent on this machine).
fn find_class(guid_str: &str) -> Option<WmiGuid> {
    let want = crate::wmi_vendors::guid_str_to_bytes(guid_str)?;
    list_guids().into_iter().find(|g| g.guid == want)
}

/// True when the BIOS-setting query class is present.
pub fn present() -> bool {
    find_class(LENOVO_BIOS_SETTING_GUID).is_some()
}

// ── Errors ────────────────────────────────────────────────────────────

/// Think-LMI errors. The firmware variants map the return strings
/// Lenovo documents for the method classes, matching the errno
/// mapping in `think-lmi.c::tlmi_errs`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TlmiError {
    /// The query class GUID is not present on this machine.
    NotPresent,
    /// The underlying WMI/AML call failed.
    Aml,
    /// The firmware returned a malformed setting string.
    Malformed,
    /// Firmware: "Not Supported".
    NotSupported,
    /// Firmware: "Invalid Parameter".
    InvalidParameter,
    /// Firmware: "Access Denied" (wrong / missing password).
    AccessDenied,
    /// Firmware: "System Busy".
    SystemBusy,
    /// Firmware returned an unrecognised status string.
    UnknownStatus,
}

/// `think-lmi.c::tlmi_errs`: every status string the method classes
/// return, with the errno Linux maps it to.
pub const TLMI_ERRS: [(&str, Result<(), FsError>); 16] = [
    ("Success", Ok(())),
    ("Set Certificate operation was successful.", Ok(())),
    ("Not Supported", Err(FsError::OperationNotSupported)),
    ("Invalid Parameter", Err(FsError::InvalidData)),
    ("Access Denied", Err(FsError::PermissionDenied)),
    ("System Busy", Err(FsError::Busy)),
    (
        "Set Certificate operation failed with status:Invalid Parameter.",
        Err(FsError::InvalidData),
    ),
    (
        "Set Certificate operation failed with status:Invalid certificate type.",
        Err(FsError::InvalidData),
    ),
    (
        "Set Certificate operation failed with status:Invalid password format.",
        Err(FsError::InvalidData),
    ),
    (
        "Set Certificate operation failed with status:Password retry count exceeded.",
        Err(FsError::PermissionDenied),
    ),
    (
        "Set Certificate operation failed with status:Password Invalid.",
        Err(FsError::PermissionDenied),
    ),
    (
        "Set Certificate operation failed with status:Operation aborted.",
        Err(FsError::Busy),
    ),
    (
        "Set Certificate operation failed with status:No free slots to write.",
        Err(FsError::NoSpace),
    ),
    (
        "Set Certificate operation failed with status:Certificate not found.",
        Err(FsError::AlreadyExists),
    ),
    (
        "Set Certificate operation failed with status:Internal error.",
        Err(FsError::BadAddress),
    ),
    (
        "Set Certificate operation failed with status:Certificate too large.",
        Err(FsError::FileTooLarge),
    ),
];

/// `think-lmi.c::tlmi_errstr_to_err`: the two success strings are 0, a
/// listed failure its errno, anything else `-EPERM`. The match is exact
/// (`strcmp`).
pub fn tlmi_errstr_to_err(status: &str) -> Result<(), FsError> {
    TLMI_ERRS
        .iter()
        .find(|(s, _)| *s == status)
        .map_or(Err(FsError::OperationNotPermitted), |(_, r)| *r)
}

/// Map a think-lmi method return string to a [`TlmiError`] (the
/// fixture-level conversation helpers; the firmware-attributes driver
/// uses [`tlmi_errstr_to_err`]).
pub fn map_return_status(s: &str) -> Result<(), TlmiError> {
    match s.trim() {
        "Success" => Ok(()),
        "Not Supported" => Err(TlmiError::NotSupported),
        "Invalid Parameter" => Err(TlmiError::InvalidParameter),
        "Access Denied" => Err(TlmiError::AccessDenied),
        "System Busy" => Err(TlmiError::SystemBusy),
        _ => Err(TlmiError::UnknownStatus),
    }
}

// ── Setting enumeration ───────────────────────────────────────────────

/// One enumerated BIOS setting: name, current value, and any further
/// comma-separated fields of the `Lenovo_BiosSetting` instance string
/// `"Item,Value[,…]"` (Lenovo deployment guide, `CurrentSetting`).
///
/// A fixture-level parse. The firmware-attributes driver reads the
/// possible values the way `think-lmi.c::tlmi_analyze` does: from
/// `GetBiosSelections`, or the `[Optional:…]` section on older
/// ThinkStations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BiosSetting {
    pub name: String,
    pub current_value: String,
    pub possible_values: Vec<String>,
}

/// Parse one `Lenovo_BiosSetting` instance string.
pub fn parse_setting(raw: &str) -> Option<BiosSetting> {
    let raw = raw.trim().trim_end_matches(';');
    let mut parts = raw.split(',');
    let name = parts.next()?.trim();
    if name.is_empty() {
        return None;
    }
    let current = parts.next().unwrap_or("").trim();
    Some(BiosSetting {
        name: String::from(name),
        current_value: String::from(current),
        possible_values: parts.map(|p| String::from(p.trim())).collect(),
    })
}

/// Enumerate all BIOS settings by querying every instance of the
/// `Lenovo_BiosSetting` block. Each instance's data block is a
/// string (WMI string flag) holding one `"Item,Value…"` record.
pub fn enumerate_settings() -> Result<Vec<BiosSetting>, TlmiError> {
    let class = find_class(LENOVO_BIOS_SETTING_GUID).ok_or(TlmiError::NotPresent)?;
    let mut out = Vec::new();
    for instance in 0..class.instance_count {
        let block = query_block(&class, instance).map_err(|_| TlmiError::Aml)?;
        // WMI string blocks are UTF-16LE in the MOF for this class
        // on some models and plain ASCII on others; decode lossily
        // as UTF-16LE when the buffer looks like it (zero high
        // bytes), else as ASCII.
        let text = decode_wmi_string(&block);
        if text.trim().is_empty() {
            continue;
        }
        match parse_setting(&text) {
            Some(s) => out.push(s),
            None => return Err(TlmiError::Malformed),
        }
    }
    Ok(out)
}

fn decode_wmi_string(block: &[u8]) -> String {
    let looks_utf16 = block.len() >= 2
        && block.len() % 2 == 0
        && block.iter().skip(1).step_by(2).all(|&b| b == 0);
    if looks_utf16 {
        let units: Vec<u16> = block
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        let end = block.iter().position(|&b| b == 0).unwrap_or(block.len());
        String::from_utf8_lossy(&block[..end]).into_owned()
    }
}

// ── Setting mutation ──────────────────────────────────────────────────

/// Authentication for a set/save operation. `None` means no BIOS
/// password is set (the documented no-password forms are used).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlmiAuth {
    /// Supervisor password.
    pub password: String,
    /// Password encoding: `"ascii"` or `"scancode"`.
    pub encoding: String,
    /// Keyboard language: `"us"`, `"fr"`, or `"gr"`.
    pub kbd_lang: String,
}

impl TlmiAuth {
    /// The documented default auth tail: ascii encoding, US keyboard.
    pub fn new(password: &str) -> Self {
        Self {
            password: String::from(password),
            encoding: String::from("ascii"),
            kbd_lang: String::from("us"),
        }
    }

    /// `",Password,Encoding,KbdLang"` — the legacy in-string tail.
    fn legacy_tail(&self) -> String {
        alloc::format!(",{},{},{}", self.password, self.encoding, self.kbd_lang)
    }
}

/// Compose the `Lenovo_SetBiosSetting` argument string.
///
/// Documented forms (Lenovo deployment guide):
/// - no password: `"Item,Value;"`
/// - legacy password: `"Item,Value,Password,Encoding,KbdLang;"`
pub fn compose_set_arg(item: &str, value: &str, auth: Option<&TlmiAuth>) -> String {
    match auth {
        Some(a) => alloc::format!("{},{}{};", item, value, a.legacy_tail()),
        None => alloc::format!("{},{};", item, value),
    }
}

/// Compose the `Lenovo_WmiOpcodeInterface` password argument:
/// `"WmiOpcodePasswordAdmin:<password>;"` (CDRT WMI guide). On
/// 2017+ models this replaces the legacy in-string password: the
/// order is set (no password in the string) → opcode → save.
pub fn compose_opcode_password_arg(password: &str) -> String {
    alloc::format!("WmiOpcodePasswordAdmin:{};", password)
}

/// The `Lenovo_SetBiosPassword` argument
/// `"PasswordType,CurrentPassword,NewPassword,Encoding,KbdLang;"`, types
/// `pap` (supervisor), `pop` (power-on), `smp` (system management).
pub fn compose_password_arg(
    password_type: &str,
    current: &str,
    new: &str,
    auth: &TlmiAuth,
) -> String {
    alloc::format!(
        "{},{},{},{},{};",
        password_type,
        current,
        new,
        auth.encoding,
        auth.kbd_lang
    )
}

/// Test-only: run a set operation against an explicitly supplied
/// class block, bypassing GUID resolution. Fixture tests use this
/// to pin the string conversation end-to-end through AML; the
/// firmware-attributes driver goes through its `WmiBus`.
#[doc(hidden)]
pub fn __test_set_with_class(
    class: &WmiGuid,
    item: &str,
    value: &str,
    auth: Option<&TlmiAuth>,
) -> Result<(), TlmiError> {
    let result = invoke_method(
        class,
        0,
        &[Value::String(narf_aml::SharedString::from(
            compose_set_arg(item, value, auth).as_str(),
        ))],
    )
    .map_err(|_| TlmiError::Aml)?;
    match result {
        Value::String(s) => map_return_status(&s),
        Value::Buffer(b) => map_return_status(&decode_wmi_string(&b)),
        Value::Integer(0) => Ok(()),
        _ => Err(TlmiError::Malformed),
    }
}

// ── Init ──────────────────────────────────────────────────────────────

/// Presence of the think-lmi query class. The driver itself probes from
/// [`crate::firmware_attributes::probe_all`].
pub fn init() -> bool {
    present()
}

// ── Test helpers ──────────────────────────────────────────────────────

/// Reset think-lmi state for tests (stateless beyond the WMI
/// registry, which the caller's reset already handles).
#[doc(hidden)]
pub fn __test_reset() {}
