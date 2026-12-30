// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/class/firmware-attributes/thinklmi/`: Lenovo BIOS settings and
//! passwords, as `drivers/platform/x86/lenovo/think-lmi.c` publishes them.
//!
//! - `attributes/<setting>/{display_name,current_value,possible_values,type}`
//!   for every `Lenovo_BiosSetting` instance. The directory is the
//!   setting name up to its first `,` with `/` turned into `\`
//!   (`tlmi_analyze`); `Reserved` and duplicates are skipped
//!   (`tlmi_validate_setting_name`). `possible_values` comes from
//!   `GetBiosSelections` (or the `[Optional:…]` section) with `,` turned
//!   into `;`; `type` is `enumeration` when it holds a `;`, else `string`.
//! - `attributes/{pending_reboot,save_settings}` and, with
//!   `think_lmi.debug_support=1` and the `DebugCmd` class, `debug_cmd`.
//! - `authentication/{Admin,Power-on}` and, on opcode-interface models,
//!   `{System,HDD,NVMe}`, with the password, encoding / keyboard
//!   language (legacy models), drive index / level (HDD, NVMe) and
//!   certificate files (`auth_attr_is_visible`).
//!
//! Writes go to firmware in `think-lmi.c`'s exact argument strings and
//! call order (every method is called twice, the BIOS workaround in
//! `tlmi_simple_call`), and answer with `tlmi_errs`'s errnos.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_aml::Value;
use narf_filesystem::sysfs::firmware_attributes::{self as class, eio};
use narf_filesystem::sysfs::Kobject;
use narf_filesystem::FsError;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use super::{
    attr_ro, attr_rw, attr_wo, kstrtoint, line, require_admin, sysfs_match_string, to_newline,
    utf8, OpGate, Secret, WmiBus,
};
use crate::think_lmi::*;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// The class device name (`device_create(…, "%s", "thinklmi")`).
pub const DEVICE_NAME: &str = "thinklmi";

const TLMI_SETTINGS_COUNT: usize = 256;
const TLMI_PWD_BUFSIZE: u32 = 129;
const TLMI_LANG_MAXLEN: usize = 4;
const TLMI_INDEX_MAX: i32 = 32;

const ENCODING_OPTIONS: [&str; 2] = ["ascii", "scancode"];
const LEVEL_OPTIONS: [&str; 2] = ["user", "master"];
const SAVE_MODE_STRINGS: [&str; 3] = ["single", "bulk", "save"];
const SAVE_SINGLE: usize = 0;
const SAVE_BULK: usize = 1;
const SAVE_SAVE: usize = 2;

const TLMI_PWDCFG_MODE_MULTICERT: u32 = 3;

const TLMI_POP_PWD: u32 = 1 << 0;
const TLMI_PAP_PWD: u32 = 1 << 1;
const TLMI_HDD_PWD: u32 = 1 << 2;
const TLMI_SMP_PWD: u32 = 1 << 6;
const TLMI_CERT_SVC: u32 = 1 << 7;
const TLMI_CERT_SMC: u32 = 1 << 8;

/// `thumbtypes[]`.
const THUMBTYPES: [&str; 3] = ["Md5", "Sha1", "Sha256"];

/// `struct tlmi_cert_guids`: the certificate classes, which differ
/// between ThinkPad and ThinkCenter.
#[derive(Debug)]
struct CertGuids {
    thumbprint: &'static str,
    set_bios_setting: &'static str,
    save_bios_setting: &'static str,
    cert_to_password: &'static str,
    clear_bios_cert: &'static str,
    update_bios_cert: &'static str,
    set_bios_cert: &'static str,
}

static THINKPAD_CERT_GUID: CertGuids = CertGuids {
    thumbprint: LENOVO_CERT_THUMBPRINT_GUID,
    set_bios_setting: LENOVO_SET_BIOS_SETTING_CERT_GUID,
    save_bios_setting: LENOVO_SAVE_BIOS_SETTING_CERT_GUID,
    cert_to_password: LENOVO_CERT_TO_PASSWORD_GUID,
    clear_bios_cert: LENOVO_CLEAR_BIOS_CERT_GUID,
    update_bios_cert: LENOVO_UPDATE_BIOS_CERT_GUID,
    set_bios_cert: LENOVO_SET_BIOS_CERT_GUID,
};

static THINKCENTER_CERT_GUID: CertGuids = CertGuids {
    thumbprint: LENOVO_CERT_THUMBPRINT_GUID,
    set_bios_setting: LENOVO_TC_SET_BIOS_SETTING_CERT_GUID,
    save_bios_setting: LENOVO_TC_SAVE_BIOS_SETTING_CERT_GUID,
    cert_to_password: LENOVO_TC_CERT_TO_PASSWORD_GUID,
    clear_bios_cert: LENOVO_TC_CLEAR_BIOS_CERT_GUID,
    update_bios_cert: LENOVO_TC_UPDATE_BIOS_CERT_GUID,
    set_bios_cert: LENOVO_TC_SET_BIOS_CERT_GUID,
};

// ── Password configuration ────────────────────────────────────────────

/// `struct tlmi_pwdcfg` (core + ext), little-endian `u32`s.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PwdCfg {
    pub password_mode: u32,
    pub password_state: u32,
    pub min_length: u32,
    pub max_length: u32,
    pub supported_encodings: u32,
    pub supported_keyboard: u32,
    pub hdd_user_password: u32,
    pub hdd_master_password: u32,
    pub nvme_user_password: u32,
    pub nvme_master_password: u32,
}

impl PwdCfg {
    /// `tlmi_get_pwd_settings`: at least the 24-byte core, at most the
    /// 40-byte core + ext (ThinkStations return more); a missing ext
    /// reads 0. `max_length` is clamped below `TLMI_PWD_BUFSIZE`.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 24 {
            return None;
        }
        let word = |i: usize| -> u32 {
            buf.get(i * 4..i * 4 + 4)
                .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        let mut cfg = Self {
            password_mode: word(0),
            password_state: word(1),
            min_length: word(2),
            max_length: word(3),
            supported_encodings: word(4),
            supported_keyboard: word(5),
            hdd_user_password: word(6),
            hdd_master_password: word(7),
            nvme_user_password: word(8),
            nvme_master_password: word(9),
        };
        if cfg.max_length >= TLMI_PWD_BUFSIZE {
            cfg.max_length = TLMI_PWD_BUFSIZE - 1;
        }
        Some(cfg)
    }

    /// The 40-byte wire form (fixtures).
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.password_mode,
            self.password_state,
            self.min_length,
            self.max_length,
            self.supported_encodings,
            self.supported_keyboard,
            self.hdd_user_password,
            self.hdd_master_password,
            self.nvme_user_password,
            self.nvme_master_password,
        ]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect()
    }
}

// ── Driver state ──────────────────────────────────────────────────────

/// `tlmi_priv.pwd_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    Admin,
    Power,
    System,
    Hdd,
    Nvme,
}

impl Auth {
    const ALL: [Auth; 5] = [
        Auth::Admin,
        Auth::Power,
        Auth::System,
        Auth::Hdd,
        Auth::Nvme,
    ];

    /// The `authentication/` directory (`tlmi_sysfs_init`).
    pub fn dir_name(self) -> &'static str {
        match self {
            Auth::Admin => "Admin",
            Auth::Power => "Power-on",
            Auth::System => "System",
            Auth::Hdd => "HDD",
            Auth::Nvme => "NVMe",
        }
    }
}

/// `struct tlmi_pwd_setting`.
#[derive(Debug)]
struct PwdSetting {
    pwd_enabled: bool,
    password: Secret,
    pwd_type: &'static str,
    role: &'static str,
    minlen: i32,
    maxlen: i32,
    encoding: usize,
    kbdlang: String,
    index: i32,
    level: usize,
    cert_installed: bool,
    signature: Option<Secret>,
    save_signature: Option<Secret>,
}

/// `struct tlmi_attr_setting`.
#[derive(Clone, Debug)]
struct AttrSetting {
    index: u8,
    name: String,
    display_name: String,
    possible_values: Option<String>,
}

/// What `tlmi_analyze` learns from the GUID list.
#[derive(Clone, Copy, Debug, Default)]
struct Caps {
    can_set_bios_settings: bool,
    can_get_bios_selections: bool,
    can_set_bios_password: bool,
    can_get_password_settings: bool,
    can_debug_cmd: bool,
    opcode_support: bool,
    certificate_support: bool,
    thinkcenter_mode: bool,
}

#[derive(Debug)]
struct Mutable {
    pending_changes: bool,
    save_mode: usize,
    save_required: bool,
    reboot_required: bool,
    pwd: [Option<PwdSetting>; 5],
}

/// What the boot binding supplies.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The `debug_support` module parameter (`think_lmi.debug_support`).
    pub debug_support: bool,
    /// `dmi_get_system_info(DMI_PRODUCT_SERIAL)`, for clearing a
    /// certificate.
    pub product_serial: fn() -> Option<String>,
}

/// One bound Think-LMI interface (`struct think_lmi`).
pub struct ThinkLmi {
    bus: Arc<dyn WmiBus>,
    caps: Caps,
    config: Config,
    settings: Vec<AttrSetting>,
    pwdcfg: PwdCfg,
    cert_guid: Option<&'static CertGuids>,
    gate: OpGate,
    state: IrqSafeSpinLock<Mutable>,
    device: IrqSafeSpinLock<TcbWeak<Kobject>>,
}

impl core::fmt::Debug for ThinkLmi {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ThinkLmi")
            .field("caps", &self.caps)
            .field("settings", &self.settings.len())
            .finish_non_exhaustive()
    }
}

static BOUND: SharedRegistryLock<Option<Arc<ThinkLmi>>> = SharedRegistryLock::new(None);

/// The admin credentials one firmware conversation needs, copied out of
/// the state lock.
struct AdminAuth {
    pwd_enabled: bool,
    password: Secret,
    encoding: usize,
    kbdlang: String,
    cert_installed: bool,
    signature: Option<Secret>,
    save_signature: Option<Secret>,
}

impl AdminAuth {
    fn has_password(&self) -> bool {
        self.pwd_enabled && !self.password.is_empty()
    }

    /// `"%s,%s,%s;"` password, encoding, keyboard language.
    fn auth_str(&self) -> Secret {
        Secret::new(format!(
            "{},{},{};",
            self.password.as_str(),
            ENCODING_OPTIONS[self.encoding],
            self.kbdlang
        ))
    }
}

impl ThinkLmi {
    // ── Firmware calls ────────────────────────────────────────────────

    /// `tlmi_simple_call`: the method is evaluated twice (the BIOS
    /// workaround), each status mapped by `tlmi_extract_error`.
    fn simple_call(&self, guid: &str, arg: &str) -> Result<(), FsError> {
        for _ in 0..2 {
            let out = self
                .bus
                .evaluate_method(guid, 0, 0, arg.as_bytes())
                .map_err(|_| eio())?;
            match out {
                None => return Err(FsError::OutOfMemory),
                Some(Value::String(status)) => tlmi_errstr_to_err(&status)?,
                Some(_) => return Err(eio()),
            }
        }
        Ok(())
    }

    /// `tlmi_opcode_setting`: `"%s:%s;"` to the opcode interface.
    fn opcode_setting(&self, setting: &str, value: &str) -> Result<(), FsError> {
        let arg = Secret::new(format!("{}:{};", setting, value));
        self.simple_call(LENOVO_OPCODE_IF_GUID, &arg)
    }

    /// `tlmi_save_bios_settings`.
    fn save_bios_settings(&self, password: &str) -> Result<(), FsError> {
        self.simple_call(LENOVO_SAVE_BIOS_SETTINGS_GUID, password)
    }

    /// `tlmi_setting`: the instance's string.
    fn setting_string(&self, index: u8) -> Result<String, FsError> {
        match self.bus.query_block(LENOVO_BIOS_SETTING_GUID, index) {
            Some(Value::String(s)) => Ok(s.to_string()),
            _ => Err(eio()),
        }
    }

    /// `tlmi_priv.pwd_admin`, which every bound interface has.
    fn admin_auth(&self) -> AdminAuth {
        let st = self.state.lock();
        match st.pwd[Auth::Admin as usize].as_ref() {
            Some(admin) => AdminAuth {
                pwd_enabled: admin.pwd_enabled,
                password: admin.password.clone(),
                encoding: admin.encoding,
                kbdlang: admin.kbdlang.clone(),
                cert_installed: admin.cert_installed,
                signature: admin.signature.clone(),
                save_signature: admin.save_signature.clone(),
            },
            None => AdminAuth {
                pwd_enabled: false,
                password: Secret::new(String::new()),
                encoding: 0,
                kbdlang: String::new(),
                cert_installed: false,
                signature: None,
                save_signature: None,
            },
        }
    }

    /// `kobject_uevent(&tlmi_priv.class_dev->kobj, KOBJ_CHANGE)` when
    /// `pending_changes` first turns true.
    fn mark_pending(&self) {
        let first = {
            let mut st = self.state.lock();
            !core::mem::replace(&mut st.pending_changes, true)
        };
        if first {
            let dev = self.device.lock().upgrade();
            if let Some(dev) = dev {
                class::notify_change(&dev);
            }
        }
    }

    fn cert_guid(&self) -> Result<&'static CertGuids, FsError> {
        self.cert_guid.ok_or(FsError::OperationNotSupported)
    }

    fn with_pwd<R>(&self, auth: Auth, f: impl FnOnce(&mut PwdSetting) -> R) -> Result<R, FsError> {
        let mut st = self.state.lock();
        st.pwd[auth as usize].as_mut().map(f).ok_or_else(eio)
    }

    // ── attributes/<setting>/ ─────────────────────────────────────────

    /// `current_value_show`: the instance string after its first `,`,
    /// cut at the first `;` (workstations append options).
    fn current_value_show(&self, idx: usize) -> Result<String, FsError> {
        let item = self.setting_string(self.settings[idx].index)?;
        let Some(comma) = item.find(',') else {
            return Err(FsError::InvalidData);
        };
        let value = &item[comma + 1..];
        if comma == 0 || value.is_empty() {
            return Err(FsError::InvalidData);
        }
        let value = value.split(';').next().unwrap_or("");
        Ok(line(value))
    }

    /// `type_show`.
    fn type_show(&self, idx: usize) -> String {
        match &self.settings[idx].possible_values {
            Some(p) if p.contains(';') => line("enumeration"),
            _ => line("string"),
        }
    }

    /// `current_value_store`.
    fn current_value_store(&self, idx: usize, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        if !self.caps.can_set_bios_settings {
            return Err(FsError::OperationNotSupported);
        }
        {
            let st = self.state.lock();
            if st.save_mode == SAVE_BULK && st.reboot_required {
                return Err(FsError::OperationNotPermitted);
            }
        }
        let new_setting = utf8(to_newline(buf))?;
        let name = self.settings[idx].name.as_str();

        let _op = self.gate.lock();
        let admin = self.admin_auth();
        let bulk = self.state.lock().save_mode == SAVE_BULK;
        let ret = if self.caps.certificate_support && admin.cert_installed {
            let (Some(signature), Some(save_signature)) = (&admin.signature, &admin.save_signature)
            else {
                return Err(FsError::InvalidData);
            };
            let cert = self.cert_guid()?;
            let set_str = Secret::new(format!("{},{},{}", name, new_setting, signature.as_str()));
            self.simple_call(cert.set_bios_setting, &set_str)?;
            if bulk {
                self.state.lock().save_required = true;
                Ok(())
            } else {
                self.simple_call(cert.save_bios_setting, save_signature)
            }
        } else if self.caps.opcode_support {
            // Workstations need the opcode password before the set.
            if admin.has_password() {
                self.opcode_setting("WmiOpcodePasswordAdmin", &admin.password)?;
            }
            let set_str = format!("{},{};", name, new_setting);
            self.simple_call(LENOVO_SET_BIOS_SETTINGS_GUID, &set_str)?;
            if bulk {
                self.state.lock().save_required = true;
                Ok(())
            } else {
                self.save_bios_settings("")
            }
        } else {
            // The deprecated in-string password.
            let auth_str = admin.has_password().then(|| admin.auth_str());
            let set_str = Secret::new(match &auth_str {
                Some(auth) => format!("{},{},{}", name, new_setting, auth.as_str()),
                None => format!("{},{};", name, new_setting),
            });
            self.simple_call(LENOVO_SET_BIOS_SETTINGS_GUID, &set_str)?;
            if bulk {
                self.state.lock().save_required = true;
                Ok(())
            } else {
                self.save_bios_settings(auth_str.as_ref().map_or("", |a| a.as_str()))
            }
        };
        if ret.is_ok() {
            self.mark_pending();
        }
        ret
    }

    // ── attributes/{pending_reboot,save_settings,debug_cmd} ───────────

    /// `save_settings_show`.
    fn save_settings_show(&self) -> Result<String, FsError> {
        let mode = self.state.lock().save_mode;
        match mode {
            m @ (SAVE_SINGLE | SAVE_BULK) => Ok(line(SAVE_MODE_STRINGS[m])),
            _ => Err(eio()),
        }
    }

    /// `save_settings_store`.
    fn save_settings_store(&self, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        let cmd = sysfs_match_string(&SAVE_MODE_STRINGS, buf).ok_or(FsError::InvalidData)?;
        let _op = self.gate.lock();
        if cmd != SAVE_SAVE {
            self.state.lock().save_mode = cmd;
            return Ok(());
        }
        {
            let st = self.state.lock();
            if !self.caps.can_set_bios_settings || st.save_mode == SAVE_SINGLE {
                return Err(FsError::OperationNotSupported);
            }
            if !st.save_required {
                return Err(FsError::NotFound);
            }
        }
        let admin = self.admin_auth();
        let ret = if self.caps.certificate_support && admin.cert_installed {
            let (Some(_), Some(save_signature)) = (&admin.signature, &admin.save_signature) else {
                return Err(FsError::InvalidData);
            };
            self.simple_call(self.cert_guid()?.save_bios_setting, save_signature)?;
            Ok(())
        } else if self.caps.opcode_support {
            if admin.has_password() {
                self.opcode_setting("WmiOpcodePasswordAdmin", &admin.password)?;
            }
            self.save_bios_settings("")
        } else {
            let auth_str = admin.has_password().then(|| admin.auth_str());
            self.save_bios_settings(auth_str.as_ref().map_or("", |a| a.as_str()))
        };
        {
            let mut st = self.state.lock();
            st.save_required = false;
            st.reboot_required = true;
        }
        if ret.is_ok() {
            self.mark_pending();
        }
        ret
    }

    /// `debug_cmd_store`.
    fn debug_cmd_store(&self, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        if !self.caps.can_debug_cmd {
            return Err(FsError::OperationNotSupported);
        }
        let new_setting = utf8(to_newline(buf))?;
        let _op = self.gate.lock();
        let admin = self.admin_auth();
        let set_str = Secret::new(if admin.has_password() {
            format!("{},{}", new_setting, admin.auth_str().as_str())
        } else {
            format!("{};", new_setting)
        });
        self.simple_call(LENOVO_DEBUG_CMD_GUID, &set_str)?;
        self.mark_pending();
        Ok(())
    }

    // ── authentication/<role>/ ────────────────────────────────────────

    /// `current_password_store`: an empty password clears it; any other
    /// length must sit within the firmware's bounds.
    fn current_password_store(&self, auth: Auth, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        let pwd = utf8(to_newline(buf))?;
        let len = pwd.len() as i32;
        self.with_pwd(auth, |s| {
            if len != 0 && (len < s.minlen || len > s.maxlen) {
                return Err(FsError::InvalidData);
            }
            s.password = Secret::new(String::from(pwd));
            Ok(())
        })?
    }

    /// `new_password_store`.
    fn new_password_store(&self, auth: Auth, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        if !self.caps.can_set_bios_password {
            return Err(FsError::OperationNotSupported);
        }
        let new_pwd = Secret::new(String::from(utf8(to_newline(buf))?));
        let _op = self.gate.lock();
        let (minlen, maxlen, current, pwd_type, encoding, kbdlang, index, level) =
            self.with_pwd(auth, |s| {
                (
                    s.minlen,
                    s.maxlen,
                    s.password.clone(),
                    s.pwd_type,
                    s.encoding,
                    s.kbdlang.clone(),
                    s.index,
                    s.level,
                )
            })?;
        let len = new_pwd.len() as i32;
        if len != 0 && (len < minlen || len > maxlen) {
            return Err(FsError::InvalidData);
        }
        if self.caps.opcode_support {
            let mut kind = match (auth, level) {
                (Auth::Hdd, 0) => format!("uhdp{}", index),
                (Auth::Hdd, _) => format!("mhdp{}", index),
                (Auth::Nvme, 0) => format!("udrp{}", index),
                (Auth::Nvme, _) => format!("adrp{}", index),
                _ => String::from(pwd_type),
            };
            // `char pwd_type[8]` through `scnprintf`.
            kind.truncate(7);
            self.opcode_setting("WmiOpcodePasswordType", &kind)?;
            // The admin password is only sent when configured (SMP
            // access control may not need it); the BIOS refuses if it
            // does.
            let admin = self.admin_auth();
            if admin.has_password() {
                self.opcode_setting("WmiOpcodePasswordAdmin", &admin.password)?;
            }
            self.opcode_setting("WmiOpcodePasswordCurrent01", &current)?;
            self.opcode_setting("WmiOpcodePasswordNew01", &new_pwd)?;
            self.simple_call(LENOVO_OPCODE_IF_GUID, "WmiOpcodePasswordSetUpdate;")
        } else {
            let auth_str = Secret::new(format!(
                "{},{},{},{},{};",
                pwd_type,
                current.as_str(),
                new_pwd.as_str(),
                ENCODING_OPTIONS[encoding],
                kbdlang
            ));
            self.simple_call(LENOVO_SET_BIOS_PASSWORD_GUID, &auth_str)
        }
    }

    /// `encoding_store`.
    fn encoding_store(&self, auth: Auth, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        let i = sysfs_match_string(&ENCODING_OPTIONS, buf).ok_or(FsError::InvalidData)?;
        self.with_pwd(auth, |s| s.encoding = i)
    }

    /// `kbdlang_store`: 1–3 characters.
    fn kbdlang_store(&self, auth: Auth, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        let lang = utf8(to_newline(buf))?;
        if lang.is_empty() || lang.len() >= TLMI_LANG_MAXLEN {
            return Err(FsError::InvalidData);
        }
        self.with_pwd(auth, |s| s.kbdlang = String::from(lang))
    }

    /// `index_store`: 0..=`TLMI_INDEX_MAX`.
    fn index_store(&self, auth: Auth, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        let val = kstrtoint(buf, 10)?;
        if !(0..=TLMI_INDEX_MAX).contains(&val) {
            return Err(FsError::InvalidData);
        }
        self.with_pwd(auth, |s| s.index = val)
    }

    /// `level_store`.
    fn level_store(&self, auth: Auth, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        let i = sysfs_match_string(&LEVEL_OPTIONS, buf).ok_or(FsError::InvalidData)?;
        self.with_pwd(auth, |s| s.level = i)
    }

    fn multicert(&self) -> bool {
        self.pwdcfg.password_mode >= TLMI_PWDCFG_MODE_MULTICERT
    }

    fn svc_smc(auth: Auth) -> &'static str {
        if auth == Auth::Admin {
            "SVC"
        } else {
            "SMC"
        }
    }

    /// `cert_command`: `SVC`/`SMC` first on multi-certificate BIOSes.
    fn cert_command(&self, auth: Auth, arg1: &str, arg2: &str) -> Secret {
        Secret::new(if self.multicert() {
            format!("{},{},{}", Self::svc_smc(auth), arg1, arg2)
        } else {
            format!("{},{}", arg1, arg2)
        })
    }

    /// `certificate_thumbprint_show` / `cert_thumbprint`.
    fn certificate_thumbprint_show(&self, auth: Auth) -> Result<String, FsError> {
        let installed = self.with_pwd(auth, |s| s.cert_installed)?;
        if !self.caps.certificate_support || !installed {
            return Err(FsError::OperationNotSupported);
        }
        let thumbprint = self.cert_guid()?.thumbprint;
        // Older ThinkCenter BIOSes lack it.
        if !self.bus.has_guid(thumbprint) {
            return Err(FsError::OperationNotSupported);
        }
        let mut out = String::new();
        for kind in THUMBTYPES {
            let arg = if self.multicert() {
                format!("{},{}", Self::svc_smc(auth), kind)
            } else {
                String::from(kind)
            };
            match self.bus.evaluate_method(thumbprint, 0, 0, arg.as_bytes()) {
                Err(()) => return Err(eio()),
                Ok(None) => return Err(FsError::OutOfMemory),
                Ok(Some(Value::String(s))) => {
                    out.push_str(&format!("{} : {}\n", arg, s));
                }
                Ok(Some(_)) => return Err(eio()),
            }
        }
        Ok(out)
    }

    /// `cert_to_password_store`.
    fn cert_to_password_store(&self, auth: Auth, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        if !self.caps.certificate_support {
            return Err(FsError::OperationNotSupported);
        }
        let (installed, signature) =
            self.with_pwd(auth, |s| (s.cert_installed, s.signature.clone()))?;
        if !installed {
            return Err(FsError::InvalidData);
        }
        let Some(signature) = signature.filter(|s| !s.is_empty()) else {
            return Err(FsError::PermissionDenied);
        };
        let passwd = Secret::new(String::from(utf8(to_newline(buf))?));
        let _op = self.gate.lock();
        let auth_str = self.cert_command(auth, &passwd, &signature);
        self.simple_call(self.cert_guid()?.cert_to_password, &auth_str)
    }

    /// `certificate_store`: install, update, or (empty write) clear.
    fn certificate_store(&self, auth: Auth, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        if !self.caps.certificate_support {
            return Err(FsError::OperationNotSupported);
        }
        let cert = self.cert_guid()?;
        let _op = self.gate.lock();
        let mine = self.with_pwd(auth, |s| {
            (
                s.cert_installed,
                s.signature.clone(),
                s.pwd_enabled,
                s.password.clone(),
                s.encoding,
                s.kbdlang.clone(),
            )
        })?;
        let (cert_installed, signature, pwd_enabled, password, encoding, kbdlang) = mine;
        let admin = self.admin_auth();

        if matches!(buf.first(), None | Some(&b'\0') | Some(&b'\n')) {
            let Some(signature) = signature.filter(|s| !s.is_empty()) else {
                return Err(FsError::PermissionDenied);
            };
            let serial = (self.config.product_serial)().ok_or(FsError::NoDevice)?;
            let auth_str = self.cert_command(auth, &serial, &signature);
            return self.simple_call(cert.clear_bios_cert, &auth_str);
        }

        let new_cert = utf8(to_newline(buf))?;
        let (update, signature) = if cert_installed {
            // The admin account's signature authorises it when enabled.
            let sig = if admin.pwd_enabled {
                admin.signature.clone()
            } else {
                signature
            };
            (true, sig)
        } else if auth == Auth::System && admin.cert_installed {
            // SVC installed: an SMC install is an update.
            (true, admin.signature.clone())
        } else {
            (false, signature)
        };
        let (guid, auth_str) = if update {
            let Some(signature) = signature.filter(|s| !s.is_empty()) else {
                return Err(FsError::PermissionDenied);
            };
            (
                cert.update_bios_cert,
                self.cert_command(auth, new_cert, &signature),
            )
        } else {
            // An admin certificate needs the admin password set.
            if auth == Auth::Admin && (!pwd_enabled || password.is_empty()) {
                return Err(FsError::PermissionDenied);
            }
            let auth_str = if self.caps.thinkcenter_mode {
                Secret::new(format!(
                    "{},{},{},{}",
                    new_cert,
                    password.as_str(),
                    ENCODING_OPTIONS[encoding],
                    kbdlang
                ))
            } else {
                self.cert_command(auth, new_cert, &password)
            };
            (cert.set_bios_cert, auth_str)
        };
        self.simple_call(guid, &auth_str)
    }

    /// `signature_store` / `save_signature_store`.
    fn signature_store(&self, auth: Auth, save: bool, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        if !self.caps.certificate_support {
            return Err(FsError::OperationNotSupported);
        }
        let sig = Secret::new(String::from(utf8(to_newline(buf))?));
        self.with_pwd(auth, |s| {
            if save {
                s.save_signature = Some(sig);
            } else {
                s.signature = Some(sig);
            }
        })
    }

    /// Wipe the stored passwords and signatures on unbind, rather than
    /// whenever the last sysfs reference goes (Linux only `kfree`s them).
    fn wipe_secrets(&self) {
        let mut st = self.state.lock();
        for s in st.pwd.iter_mut().flatten() {
            s.password = Secret::new(String::new());
            s.signature = None;
            s.save_signature = None;
        }
    }

    /// `auth_attr_is_visible`'s certificate rule.
    fn cert_visible(&self, auth: Auth) -> bool {
        self.caps.certificate_support
            && (auth == Auth::Admin || (self.multicert() && auth == Auth::System))
    }
}

// ── Probe ─────────────────────────────────────────────────────────────

/// `tlmi_create_auth`.
fn create_auth(cfg: &PwdCfg, pwd_type: &'static str, role: &'static str) -> PwdSetting {
    PwdSetting {
        pwd_enabled: false,
        password: Secret::new(String::new()),
        pwd_type,
        role,
        minlen: cfg.min_length as i32,
        maxlen: cfg.max_length as i32,
        encoding: 0,
        kbdlang: String::from("us"),
        index: 0,
        level: 0,
        cert_installed: false,
        signature: None,
        save_signature: None,
    }
}

/// `ffs(x) - 1`: the lowest set bit's index.
fn first_bit(x: u32) -> i32 {
    x.trailing_zeros() as i32
}

/// `tlmi_analyze`: capabilities from the GUID list, every setting, the
/// password configuration and the authentication objects.
fn analyze(bus: Arc<dyn WmiBus>, config: Config) -> Result<ThinkLmi, FsError> {
    let has = |g: &str| bus.has_guid(g);
    let mut caps = Caps {
        can_set_bios_settings: has(LENOVO_SET_BIOS_SETTINGS_GUID)
            && has(LENOVO_SAVE_BIOS_SETTINGS_GUID),
        can_get_bios_selections: has(LENOVO_GET_BIOS_SELECTIONS_GUID),
        can_set_bios_password: has(LENOVO_SET_BIOS_PASSWORD_GUID),
        can_get_password_settings: has(LENOVO_BIOS_PASSWORD_SETTINGS_GUID),
        can_debug_cmd: has(LENOVO_DEBUG_CMD_GUID),
        opcode_support: has(LENOVO_OPCODE_IF_GUID),
        certificate_support: has(LENOVO_SET_BIOS_CERT_GUID)
            && has(LENOVO_SET_BIOS_SETTING_CERT_GUID)
            && has(LENOVO_SAVE_BIOS_SETTING_CERT_GUID),
        thinkcenter_mode: false,
    };
    if has(LENOVO_TC_SET_BIOS_CERT_GUID)
        && has(LENOVO_TC_SET_BIOS_SETTING_CERT_GUID)
        && has(LENOVO_TC_SAVE_BIOS_SETTING_CERT_GUID)
    {
        caps.certificate_support = true;
        caps.thinkcenter_mode = true;
    }

    let mut settings = Vec::new();
    for i in 0..TLMI_SETTINGS_COUNT {
        let item = match bus.query_block(LENOVO_BIOS_SETTING_GUID, i as u8) {
            Some(Value::String(s)) => s,
            _ => break,
        };
        if item.is_empty() {
            continue;
        }
        let name = String::from(item.split(',').next().unwrap_or(""));
        // A file name may not contain '/'.
        let display_name = name.replace('/', "\\");
        let mut possible_values = if caps.can_get_bios_selections {
            match bus.evaluate_method(LENOVO_GET_BIOS_SELECTIONS_GUID, 0, 0, name.as_bytes()) {
                Ok(Some(Value::String(s))) => Some(s.to_string()),
                _ => None,
            }
        } else {
            // Older ThinkStations: "[Optional:Option1,Option2]" in the
            // setting string.
            item.find("[Optional:").and_then(|start| {
                let rest = &item[start + "[Optional:".len()..];
                rest.find(']').map(|end| String::from(&rest[..end]))
            })
        };
        // firmware-attributes separates possible values with ';'.
        if let Some(p) = possible_values.as_mut() {
            *p = p.replace(',', ";");
        }
        settings.push(AttrSetting {
            index: i as u8,
            name,
            display_name,
            possible_values,
        });
    }

    if !caps.can_get_password_settings {
        return Err(FsError::OperationNotSupported);
    }
    let pwdcfg = match bus.query_block(LENOVO_BIOS_PASSWORD_SETTINGS_GUID, 0) {
        Some(Value::Buffer(b)) => PwdCfg::parse(&b).ok_or_else(eio)?,
        None => return Err(eio()),
        Some(_) => return Err(eio()),
    };

    let mut admin = create_auth(&pwdcfg, "pap", "bios-admin");
    admin.pwd_enabled = pwdcfg.password_state & TLMI_PAP_PWD != 0;
    let mut power = create_auth(&pwdcfg, "pop", "power-on");
    power.pwd_enabled = pwdcfg.password_state & TLMI_POP_PWD != 0;
    let (mut system, mut hdd, mut nvme) = (None, None, None);
    if caps.opcode_support {
        let mut sys = create_auth(&pwdcfg, "smp", "system");
        sys.pwd_enabled = pwdcfg.password_state & TLMI_SMP_PWD != 0;
        let mut h = create_auth(&pwdcfg, "hdd", "hdd");
        let mut n = create_auth(&pwdcfg, "nvm", "nvme");
        // There is no device 0.
        h.index = 1;
        n.index = 1;
        if pwdcfg.password_state & TLMI_HDD_PWD != 0 {
            if pwdcfg.hdd_user_password != 0 || pwdcfg.hdd_master_password != 0 {
                h.pwd_enabled = true;
                h.index = if pwdcfg.hdd_master_password != 0 {
                    first_bit(pwdcfg.hdd_master_password)
                } else {
                    first_bit(pwdcfg.hdd_user_password)
                };
            }
            if pwdcfg.nvme_user_password != 0 || pwdcfg.nvme_master_password != 0 {
                n.pwd_enabled = true;
                n.index = if pwdcfg.nvme_master_password != 0 {
                    first_bit(pwdcfg.nvme_master_password)
                } else {
                    first_bit(pwdcfg.nvme_user_password)
                };
            }
        }
        system = Some(sys);
        hdd = Some(h);
        nvme = Some(n);
    }

    let mut cert_guid = None;
    if caps.certificate_support {
        if caps.thinkcenter_mode {
            cert_guid = Some(&THINKCENTER_CERT_GUID);
            admin.cert_installed = pwdcfg.password_mode != 0;
        } else {
            cert_guid = Some(&THINKPAD_CERT_GUID);
            admin.cert_installed = pwdcfg.password_state & TLMI_CERT_SVC != 0;
            // Linux writes pwd_system unconditionally here; without the
            // opcode interface there is no System object to mark.
            if let Some(sys) = system.as_mut() {
                sys.cert_installed = pwdcfg.password_state & TLMI_CERT_SMC != 0;
            }
        }
    }

    Ok(ThinkLmi {
        bus,
        caps,
        config,
        settings,
        pwdcfg,
        cert_guid,
        gate: OpGate::new(()),
        state: IrqSafeSpinLock::new(Mutable {
            pending_changes: false,
            save_mode: SAVE_SINGLE,
            save_required: false,
            reboot_required: false,
            pwd: [Some(admin), Some(power), system, hdd, nvme],
        }),
        device: IrqSafeSpinLock::new(TcbWeak::new()),
    })
}

/// `tlmi_sysfs_init`.
fn sysfs_init(drv: &Arc<ThinkLmi>) -> Result<(), FsError> {
    let dev = class::device_create(DEVICE_NAME)?;
    *drv.device.lock() = TcbArc::downgrade(&dev.device);

    let mut published: Vec<&str> = Vec::new();
    for (idx, setting) in drv.settings.iter().enumerate() {
        let name = setting.display_name.as_str();
        // tlmi_validate_setting_name: no "Reserved", no duplicates.
        if name == "Reserved" || published.contains(&name) {
            continue;
        }
        published.push(name);
        let kobj = narf_filesystem::sysfs::get_or_create_child(&dev.attributes, name);
        let display = line(name);
        attr_ro(&kobj, "display_name", move || Ok(display.clone()));
        let d = drv.clone();
        let s = drv.clone();
        attr_rw(
            &kobj,
            "current_value",
            0o600,
            move || d.current_value_show(idx),
            move |buf| s.current_value_store(idx, buf),
        );
        if let Some(p) = &setting.possible_values {
            let shown = line(p);
            attr_ro(&kobj, "possible_values", move || Ok(shown.clone()));
        }
        let t = drv.clone();
        attr_ro(&kobj, "type", move || Ok(t.type_show(idx)));
    }

    let d = drv.clone();
    attr_ro(&dev.attributes, "pending_reboot", move || {
        Ok(format!("{}\n", d.state.lock().pending_changes as i32))
    });
    let (d, s) = (drv.clone(), drv.clone());
    attr_rw(
        &dev.attributes,
        "save_settings",
        0o644,
        move || d.save_settings_show(),
        move |buf| s.save_settings_store(buf),
    );
    if drv.caps.can_debug_cmd && drv.config.debug_support {
        let s = drv.clone();
        attr_wo(&dev.attributes, "debug_cmd", move |buf| {
            s.debug_cmd_store(buf)
        });
    }

    for auth in Auth::ALL {
        if drv.state.lock().pwd[auth as usize].is_none() {
            continue;
        }
        let kobj =
            narf_filesystem::sysfs::get_or_create_child(&dev.authentication, auth.dir_name());
        populate_auth(drv, &kobj, auth);
    }
    Ok(())
}

/// One `authentication/<role>/` directory, filtered by
/// `auth_attr_is_visible`.
fn populate_auth(drv: &Arc<ThinkLmi>, kobj: &Kobject, auth: Auth) {
    let shown = |f: fn(&PwdSetting) -> String| {
        let d = drv.clone();
        move || d.with_pwd(auth, |s| f(s))
    };
    attr_ro(
        kobj,
        "is_enabled",
        shown(|s| format!("{}\n", (s.pwd_enabled || s.cert_installed) as i32)),
    );
    attr_ro(
        kobj,
        "min_password_length",
        shown(|s| format!("{}\n", s.minlen)),
    );
    attr_ro(
        kobj,
        "max_password_length",
        shown(|s| format!("{}\n", s.maxlen)),
    );
    let s = drv.clone();
    attr_wo(kobj, "current_password", move |b| {
        s.current_password_store(auth, b)
    });
    let s = drv.clone();
    attr_wo(kobj, "new_password", move |b| s.new_password_store(auth, b));
    attr_ro(kobj, "role", shown(|s| line(s.role)));
    attr_ro(
        kobj,
        "mechanism",
        shown(|s| {
            line(if s.cert_installed {
                "certificate"
            } else {
                "password"
            })
        }),
    );
    if !drv.caps.opcode_support {
        let s = drv.clone();
        attr_rw(
            kobj,
            "encoding",
            0o644,
            shown(|s| line(ENCODING_OPTIONS[s.encoding])),
            move |b| s.encoding_store(auth, b),
        );
        let s = drv.clone();
        attr_rw(
            kobj,
            "kbdlang",
            0o644,
            shown(|s| line(&s.kbdlang)),
            move |b| s.kbdlang_store(auth, b),
        );
    }
    if matches!(auth, Auth::Hdd | Auth::Nvme) {
        let s = drv.clone();
        attr_rw(
            kobj,
            "index",
            0o644,
            shown(|s| format!("{}\n", s.index)),
            move |b| s.index_store(auth, b),
        );
        let s = drv.clone();
        attr_rw(
            kobj,
            "level",
            0o644,
            shown(|s| line(LEVEL_OPTIONS[s.level])),
            move |b| s.level_store(auth, b),
        );
    }
    if drv.cert_visible(auth) {
        let s = drv.clone();
        attr_wo(kobj, "certificate", move |b| s.certificate_store(auth, b));
        let s = drv.clone();
        attr_wo(kobj, "signature", move |b| {
            s.signature_store(auth, false, b)
        });
        let s = drv.clone();
        attr_wo(kobj, "save_signature", move |b| {
            s.signature_store(auth, true, b)
        });
        let d = drv.clone();
        attr_ro(kobj, "certificate_thumbprint", move || {
            d.certificate_thumbprint_show(auth)
        });
        let s = drv.clone();
        attr_wo(kobj, "cert_to_password", move |b| {
            s.cert_to_password_store(auth, b)
        });
    }
}

/// `tlmi_probe`: bind when the `BiosSetting` class is present. One
/// interface per machine; a second probe is `-EEXIST`.
pub fn probe(bus: Arc<dyn WmiBus>, config: Config) -> Result<Arc<ThinkLmi>, FsError> {
    if !bus.has_guid(LENOVO_BIOS_SETTING_GUID) {
        return Err(FsError::NoDevice);
    }
    if BOUND.lock().is_some() {
        return Err(FsError::AlreadyExists);
    }
    let drv = Arc::new(analyze(bus, config)?);
    sysfs_init(&drv)?;
    *BOUND.lock() = Some(drv.clone());
    Ok(drv)
}

/// `tlmi_remove`: the class device and everything below it go; the
/// stored passwords and signatures are wiped when the last reference
/// drops.
pub fn remove() {
    let bound = BOUND.lock().take();
    if let Some(drv) = bound {
        class::device_unregister(DEVICE_NAME);
        drv.wipe_secrets();
    }
}

/// Unbind for a smoke, whatever state an earlier one left.
#[doc(hidden)]
pub fn __test_reset() {
    let bound = BOUND.lock().take();
    if let Some(drv) = bound {
        drv.wipe_secrets();
    }
    class::device_unregister(DEVICE_NAME);
}
