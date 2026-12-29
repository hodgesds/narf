// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Dell SMBIOS token layer: the 0xDA calling-interface table's tokens
//! and the token read / write calls the Dell platform drivers make.
//!
//! Port of Linux drivers/platform/x86/dell/dell-smbios-base.c:
//! `parse_da_table` / `find_tokens` (the tokens and `supportedCmds` of
//! every 0xDA structure), `zero_duplicates`, `dell_smbios_find_token`,
//! `dell_smbios_class_is_supported`, `dell_smbios_error`,
//! `dell_send_request` / `dell_smbios_call`, and `dell_smbios_init`'s
//! gate (a type-11 OEM string reading exactly `Dell System`, `Alienware`
//! or `www.dell.com`, and at least one backend). From
//! dell-laptop.c: `dell_send_request_for_tokenid` (with `USE_TVAL`) and
//! `dell_set_std_token_value`.
//!
//! The calls go through [`SmbiosBackend`]; the backend NARF has is the
//! SMBIOS-over-WMI transport ([`crate::dell_laptop::smbios_wmi_invoke`],
//! `dell-smbios-wmi.c`: method 1, the 36-byte calling buffer then a
//! zeroed extension up to the WMI descriptor's length).
//!
//! LINUX-GAP: the SMM backend (`dell-smbios-smm.c`, the dcdbas SMI) is not
//! provided, so a Dell without the WMI backend has no token calls (Linux
//! `dell_smbios_init` fails the same way when neither backend binds). The
//! per-token sysfs files (`build_tokens_sysfs`: `<id>_location`,
//! `<id>_value` under the dell-smbios platform device) and the
//! `/dev/wmi/dell-smbios` ioctl (`dell_smbios_call_filter`) are not
//! published.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_lib::sync::SharedRegistryLock;

use crate::dell_laptop::DellSmbiosCmd;

/// `CLASS_TOKEN_READ` (include/uapi/linux/wmi.h).
pub const CLASS_TOKEN_READ: u16 = 0;
/// `CLASS_TOKEN_WRITE`.
pub const CLASS_TOKEN_WRITE: u16 = 1;
/// `SELECT_TOKEN_STD`.
pub const SELECT_TOKEN_STD: u16 = 0;

/// Linux errno values the layer returns.
pub mod errno {
    pub const ENOENT: i32 = 2;
    pub const EIO: i32 = 5;
    pub const ENXIO: i32 = 6;
    pub const ENODEV: i32 = 19;
    pub const EINVAL: i32 = 22;
}
use errno::{EINVAL, EIO, ENODEV, ENXIO};

/// SMBIOS structure type of the calling-interface table.
pub const SMBIOS_TYPE_CALLING_INTERFACE: u8 = 0xda;
/// The OEM strings that mark a Dell (`dell_smbios_init`).
pub const DELL_OEM_STRINGS: [&[u8]; 3] = [b"Dell System", b"Alienware", b"www.dell.com"];

/// `struct calling_interface_token`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// `tokenID` (0 once zeroed as a duplicate).
    pub id: u16,
    /// `location`: input[0] of the token calls.
    pub location: u16,
    /// `value` (`USE_TVAL`'s input[1]).
    pub value: u16,
}

/// `da_tokens` and `da_supported_commands`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenTable {
    pub tokens: Vec<Token>,
    pub supported_cmds: u32,
}

/// Header (4) + `cmdIOAddress` (2) + `cmdIOCode` (1) + `supportedCmds` (4).
const DA_TOKENS_OFFSET: usize = 11;
/// `sizeof(struct calling_interface_token)`.
const TOKEN_LEN: usize = 6;

impl TokenTable {
    /// `parse_da_table` for one 0xDA structure's formatted area (its
    /// length is `dm->length`): a structure shorter than the header plus
    /// one token is ignored; the last token is the terminator and is not
    /// kept; `supportedCmds` is the last table's.
    pub fn parse_da(&mut self, formatted: &[u8]) {
        let length = formatted.len();
        if length < DA_TOKENS_OFFSET + TOKEN_LEN {
            return;
        }
        let tokens = (length - DA_TOKENS_OFFSET) / TOKEN_LEN - 1;
        self.supported_cmds =
            u32::from_le_bytes([formatted[7], formatted[8], formatted[9], formatted[10]]);
        let le16 = |o: usize| u16::from_le_bytes([formatted[o], formatted[o + 1]]);
        for i in 0..tokens {
            let o = DA_TOKENS_OFFSET + i * TOKEN_LEN;
            self.tokens.push(Token {
                id: le16(o),
                location: le16(o + 2),
                value: le16(o + 4),
            });
        }
    }

    /// `zero_duplicates`: every later copy of a token id is zeroed.
    pub fn zero_duplicates(&mut self) {
        for i in 0..self.tokens.len() {
            let id = self.tokens[i].id;
            if id == 0 {
                continue;
            }
            for t in &mut self.tokens[i + 1..] {
                if t.id == id {
                    t.id = 0;
                }
            }
        }
    }

    /// `dell_smbios_find_token`: the first entry with `id`.
    pub fn find(&self, id: u16) -> Option<Token> {
        self.tokens.iter().copied().find(|t| t.id == id)
    }

    /// `dell_smbios_class_is_supported`.
    pub fn class_is_supported(&self, class: u16) -> bool {
        class <= 30 && self.supported_cmds & (1 << class) != 0
    }
}

/// `dell_smbios_error`: a call's output[0] as an errno.
pub fn smbios_error(output0: u32) -> Result<(), i32> {
    match output0 as i32 {
        0 => Ok(()),
        -1 => Err(EIO),
        -2 => Err(ENXIO),
        _ => Err(EINVAL),
    }
}

/// A dell-smbios backend's `call_fn`: run the calling buffer through the
/// firmware and return output[0..4] (or the transport's errno).
pub trait SmbiosBackend: Send + Sync {
    fn call(&self, cmd: &DellSmbiosCmd) -> Result<[u32; 4], i32>;
}

/// The dell-smbios-wmi backend.
#[derive(Debug)]
pub struct WmiBackend;

impl SmbiosBackend for WmiBackend {
    fn call(&self, cmd: &DellSmbiosCmd) -> Result<[u32; 4], i32> {
        crate::dell_laptop::smbios_wmi_invoke(cmd)
    }
}

/// The bound dell-smbios layer: the token table and the selected backend.
pub struct DellSmbios {
    tokens: TokenTable,
    backend: Arc<dyn SmbiosBackend>,
}

impl core::fmt::Debug for DellSmbios {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DellSmbios")
            .field("tokens", &self.tokens.tokens.len())
            .finish_non_exhaustive()
    }
}

/// `USE_TVAL`: write the token's own `value`.
pub const USE_TVAL: u32 = u32::MAX;

impl DellSmbios {
    /// The layer over `tokens` (duplicates zeroed here, as
    /// `dell_smbios_init` does once a backend is up) and `backend`.
    pub fn new(mut tokens: TokenTable, backend: Arc<dyn SmbiosBackend>) -> Self {
        tokens.zero_duplicates();
        Self { tokens, backend }
    }

    /// `dell_smbios_find_token`.
    pub fn find_token(&self, id: u16) -> Option<Token> {
        self.tokens.find(id)
    }

    /// `dell_smbios_class_is_supported`.
    pub fn class_is_supported(&self, class: u16) -> bool {
        self.tokens.class_is_supported(class)
    }

    /// `dell_send_request`: the call with `class` / `select` and `input`,
    /// then `dell_smbios_error(output[0])`. `Ok` is output[0..4].
    pub fn send_request(&self, class: u16, select: u16, input: [u32; 4]) -> Result<[u32; 4], i32> {
        let mut cmd = DellSmbiosCmd::new(class, select);
        cmd.input = input;
        let output = self.backend.call(&cmd)?;
        smbios_error(output[0])?;
        Ok(output)
    }

    /// `dell_send_request_for_tokenid`: input[0] is the token's location,
    /// input[1] `val` (the token's value for [`USE_TVAL`]); ENODEV for a
    /// token the table does not carry.
    pub fn send_request_for_tokenid(
        &self,
        class: u16,
        select: u16,
        tokenid: u16,
        val: u32,
    ) -> Result<[u32; 4], i32> {
        let token = self.find_token(tokenid).ok_or(ENODEV)?;
        let val = if val == USE_TVAL {
            u32::from(token.value)
        } else {
            val
        };
        self.send_request(class, select, [u32::from(token.location), val, 0, 0])
    }

    /// `dell_set_std_token_value`.
    pub fn set_std_token_value(&self, tokenid: u16, value: u32) -> Result<(), i32> {
        self.send_request_for_tokenid(CLASS_TOKEN_WRITE, SELECT_TOKEN_STD, tokenid, value)
            .map(|_| ())
    }
}

/// The bound layer (set once by [`init`]).
static SMBIOS: SharedRegistryLock<Option<Arc<DellSmbios>>> = SharedRegistryLock::new(None);

/// The bound dell-smbios layer, if [`init`] bound one.
pub fn get() -> Option<Arc<DellSmbios>> {
    SMBIOS.lock().clone()
}

/// `dmi_find_device(DMI_DEV_TYPE_OEM_STRING, ...)` for the Dell names:
/// whether any OEM string equals one exactly.
pub fn is_dell_oem<'a>(mut oem_strings: impl Iterator<Item = &'a [u8]>) -> bool {
    oem_strings.any(|s| DELL_OEM_STRINGS.contains(&s))
}

/// The OEM strings of every SMBIOS type-11 structure
/// (`dmi_save_oem_strings_devices`: strings 1..=count, blank ones skipped).
fn oem_strings() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for s in narf_firmware_smbios::raw_structures_of_type(11) {
        let Some(&count) = s.formatted().get(4) else {
            continue;
        };
        for i in 1..=count {
            if let Some(v) = s.string(i).filter(|v| v.iter().any(|&b| b != b' ')) {
                out.push(v.to_vec());
            }
        }
    }
    out
}

/// The tokens of every SMBIOS 0xDA structure (`dmi_walk(find_tokens)`).
pub fn read_tokens() -> TokenTable {
    let mut table = TokenTable::default();
    for s in narf_firmware_smbios::raw_structures_of_type(SMBIOS_TYPE_CALLING_INTERFACE) {
        table.parse_da(s.formatted());
    }
    table
}

fn log(args: core::fmt::Arguments<'_>) {
    let _ = writeln!(narf_console::Writer, "dell_smbios: {args}");
}

/// `dell_smbios_init`, with `wmi` whether the WMI backend bound: refuse a
/// non-Dell, read the tokens, and bind the layer over the WMI backend
/// (ENODEV without one).
pub fn init(wmi: bool) -> Result<Arc<DellSmbios>, i32> {
    if let Some(bound) = get() {
        return Ok(bound);
    }
    let oem = oem_strings();
    if !is_dell_oem(oem.iter().map(Vec::as_slice)) {
        log(format_args!("Unable to run on non-Dell system"));
        return Err(ENODEV);
    }
    let tokens = read_tokens();
    if !wmi {
        // LINUX-GAP: no SMM backend to fall back on.
        log(format_args!(
            "No SMBIOS backends available (wmi: {}, smm: not provided)",
            -ENODEV
        ));
        return Err(ENODEV);
    }
    let bound = Arc::new(DellSmbios::new(tokens, Arc::new(WmiBackend)));
    *SMBIOS.lock() = Some(bound.clone());
    Ok(bound)
}

#[cfg(feature = "kernel-test")]
#[path = "dell_smbios_tests.rs"]
mod tests;
