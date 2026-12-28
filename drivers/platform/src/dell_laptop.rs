// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Dell laptop platform driver.
//!
//! Covers the ACPI/WMI/SMI surface for Dell XPS, Latitude, Inspiron, and
//! Precision families.
//!
//! ## Features
//!
//! - Dell SMBIOS calling-interface buffer (class / select / in0..in3,
//!   out0..out3) in the real `dell-smbios.h` layout, transported over
//!   the SMBIOS WMI GUID (`dell-smbios-wmi.c`) in a buffer sized by
//!   the WMI descriptor (`dell-wmi-descriptor.c`)
//! - WMI application registration (class 17 / select 3) at init on
//!   the machines `dell-wmi-base.c` lists, so WMI events are enabled
//! - WMI event decode (9DBB GUID) → KEY_* via input layer; the
//!   mic-mute key (0x0150) reports the distinct `KEY_MICMUTE`
//!
//! - The dell-smbios token layer (`crate::dell_smbios`) over this
//!   transport, and battery charge control on it (`crate::dell_battery`)
//!
//! LINUX-GAP: the SMM transport (`dell-smbios-smm.c`, dcdbas) and the
//! `/dev/wmi/dell-smbios` character device are not provided.
//!
//! Keyboard backlight is NOT owned here: the single Dell path is
//! the backlight crate's WMI device (`dell::kbd_backlight`, #956).
//! The SMBIOS token-0x02C6 path this file used to expose had no
//! callers and is removed rather than kept as a parallel driver;
//! a Dell generation that needs the token path should re-add it
//! as a backend behind that WMI device, not as a second API.
//!
//! ## Linux references (GPL-2.0-or-later)
//!
//! - `drivers/platform/x86/dell/dell-laptop.c`
//!   - `dell_send_request()` — SMI-based SMBIOS command.
//!   - `kbd_set_token_bit()` — keyboard backlight token write.
//!   - `dell_laptop_kbd_led_set()` — LED level dispatcher.
//! - `drivers/platform/x86/dell/dell-wmi-base.c`
//!   - `dell_wmi_notify()` — event GUID 9DBB5994 handler.
//!   - `dell_wmi_events_set_enabled()` — class 17 / select 3
//!     application registration ("According to Dell SMBIOS
//!     documentation: 17 3 Application Program Registration").
//! - `drivers/platform/x86/dell/dell-smbios.c` + `dell-smbios.h`
//!   - `struct calling_interface_buffer` — u16 class, u16 select,
//!     u32 input[4], u32 output[4].
//! - `drivers/platform/x86/dell/dell-smbios-wmi.c`
//!   - `run_smbios_call()` — WMI transport of the buffer.
//!   - `dell_smbios_wmi_probe()` — buffer size from the descriptor.
//! - `drivers/platform/x86/dell/dell-wmi-descriptor.c`
//!   - `dell_wmi_descriptor_probe()` — the "DELL"/" WMI" block.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_input::{push_key, KeyCode};

// ── Dell SMBIOS calling-interface buffer ──────────────────────────────

/// Dell SMBIOS WMI GUID — the WMI transport for SMBIOS calls.
/// Reference: `dell-smbios-wmi.c` — `DELL_WMI_SMBIOS_GUID`.
pub const DELL_WMI_SMBIOS_GUID: &str = "A80593CE-A997-11DA-B012-B622A1EF5492";

/// SMBIOS class for firmware information / application services.
/// Reference: `dell-smbios.h` — `CLASS_INFO = 17`.
pub const CLASS_INFO: u16 = 17;
/// Select for application-program registration under CLASS_INFO.
/// Reference: `dell-wmi-base.c` — `SELECT_APP_REGISTRATION = 3`
/// ("According to Dell SMBIOS documentation: 17 3 Application
/// Program Registration").
pub const SELECT_APP_REGISTRATION: u16 = 3;

/// A Dell SMBIOS command in the real `calling_interface_buffer`
/// layout: u16 class, u16 select, four u32 inputs, four u32
/// outputs (36 bytes packed).
///
/// Reference: `dell-smbios.h::struct calling_interface_buffer`.
///
/// Correction note: this struct previously modelled the buffer as
/// four u32 words with `(class << 8) | select` packed into the
/// first word — a shape no Dell firmware implements (class and
/// select are separate u16 fields, and the buffer carries four
/// inputs *and* four outputs). The layout below is the documented
/// one; the encode smoke in `tests.rs` pins it byte-for-byte.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DellSmbiosCmd {
    /// Command class (per-API category).
    pub class: u16,
    /// Command select within the class.
    pub select: u16,
    /// Input words in0..in3 (purpose depends on class/select).
    pub input: [u32; 4],
}

impl DellSmbiosCmd {
    /// Construct a new SMBIOS command from class and select, with
    /// zeroed inputs.
    ///
    /// Reference: `dell-smbios.c::dell_fill_request()`.
    pub fn new(class: u16, select: u16) -> Self {
        Self {
            class,
            select,
            input: [0; 4],
        }
    }

    /// Encode to the raw 36-byte calling-interface buffer sent to
    /// firmware (via the WMI method or the SMI handler): class,
    /// select, the four input words, and a zeroed output area the
    /// firmware fills in.
    pub fn encode(&self) -> [u8; 36] {
        let mut buf = [0u8; 36];
        buf[0..2].copy_from_slice(&self.class.to_le_bytes());
        buf[2..4].copy_from_slice(&self.select.to_le_bytes());
        for (i, w) in self.input.iter().enumerate() {
            buf[4 + i * 4..8 + i * 4].copy_from_slice(&w.to_le_bytes());
        }
        buf
    }

    /// Decode the output words (out0..out3 at byte offset 20) of a
    /// response buffer.
    pub fn decode_response(buf: &[u8; 36]) -> (u32, u32, u32, u32) {
        let word = |i: usize| -> u32 {
            u32::from_le_bytes(buf[20 + i * 4..24 + i * 4].try_into().unwrap())
        };
        (word(0), word(1), word(2), word(3))
    }
}

/// Dell WMI descriptor GUID.
/// Reference: `dell-wmi-descriptor.c` — `DELL_WMI_DESCRIPTOR_GUID`.
pub const DELL_WMI_DESCRIPTOR_GUID: &str = "8D9DDCBC-A997-11DA-B012-B622A1EF5492";

/// `sizeof(struct calling_interface_buffer)`.
pub const CALLING_BUFFER_LEN: usize = 36;

/// The largest buffer an AML method can hand back (the interpreter's
/// Buffer cap), so the largest descriptor size a call can complete
/// with: `run_smbios_call` needs a reply at least as long as the input.
const MAX_WMI_BUFFER_LEN: u32 = 64 * 1024;

/// What `dell_wmi_descriptor_probe` keeps from `struct descriptor`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WmiDescriptor {
    /// `interface_version` (Linux warns above 1 and carries on).
    pub interface_version: u32,
    /// `buffer_length`: the SMBIOS WMI buffer size (4 KiB or 32 KiB).
    pub size: u32,
    /// `hotfix_number`: 0 means the BIOS lacks the userspace hotfix.
    pub hotfix: u32,
}

/// `dell_wmi_descriptor_probe`'s checks on the descriptor block:
/// at least the 20-byte `struct descriptor`, vendor signature "DELL",
/// object signature " WMI", then three little-endian u32s.
pub fn parse_descriptor(buf: &[u8]) -> Option<WmiDescriptor> {
    if buf.len() < 20 || &buf[0..4] != b"DELL" || &buf[4..8] != b" WMI" {
        return None;
    }
    let word =
        |off: usize| u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
    Some(WmiDescriptor {
        interface_version: word(8),
        size: word(12),
        hotfix: word(16),
    })
}

fn find_guid(guid: &str) -> Option<narf_aml::wmi::WmiGuid> {
    let want = crate::wmi_vendors::guid_str_to_bytes(guid)?;
    narf_aml::wmi::list_guids()
        .into_iter()
        .find(|g| g.guid == want)
}

/// The descriptor block, read with `wmidev_query_block(wdev, 0, ...)`.
pub fn read_descriptor() -> Option<WmiDescriptor> {
    let guid = find_guid(DELL_WMI_DESCRIPTOR_GUID)?;
    parse_descriptor(&narf_aml::wmi::query_block(&guid, 0).ok()?)
}

/// `parse_b1_table`: an SMBIOS type 0xB1 structure with handle 0xB100,
/// at least 12 bytes long, whose `flags0` (u16 at offset 4) has
/// `FLAG_HAS_ACPI_WMI` (0x02).
pub fn b1_has_acpi_wmi(handle: u16, formatted: &[u8]) -> bool {
    const FLAG_HAS_ACPI_WMI: u16 = 0x02;
    formatted.len() >= 12
        && handle == 0xB100
        && u16::from_le_bytes([formatted[4], formatted[5]]) & FLAG_HAS_ACPI_WMI != 0
}

/// `init_dell_smbios_wmi`'s gate: the BIOS flags table says ACPI WMI.
pub fn smbios_wmi_supported() -> bool {
    narf_firmware_smbios::raw_structures_of_type(0xB1)
        .iter()
        .any(|s| b1_has_acpi_wmi(s.handle, s.formatted()))
}

/// The bound dell-smbios-wmi device's firmware buffer length
/// (`req_buf_size - sizeof(u64)`); 0 while unbound.
static SMBIOS_WMI_LEN: AtomicU32 = AtomicU32::new(0);

/// Why [`smbios_wmi_probe`] did not bind.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SmbiosWmiProbeError {
    /// No SMBIOS WMI GUID, or no descriptor GUID (`-ENODEV`).
    NoDevice,
    /// The descriptor block is unreadable or its signatures are wrong
    /// (`descriptor_valid` is the query error or `-ENOMSG`).
    BadDescriptor,
    /// The descriptor's size cannot hold the 36-byte calling buffer or
    /// exceeds any reply AML can give (Linux would underflow the
    /// `ext` memset below 36; NARF refuses).
    BadSize(u32),
}

/// `dell_smbios_wmi_probe`: bind to the SMBIOS WMI GUID once the
/// descriptor validates, with its `buffer_length` as the size of every
/// call's buffer. Returns that size.
pub fn smbios_wmi_probe() -> Result<u32, SmbiosWmiProbeError> {
    use core::fmt::Write;
    find_guid(DELL_WMI_SMBIOS_GUID).ok_or(SmbiosWmiProbeError::NoDevice)?;
    find_guid(DELL_WMI_DESCRIPTOR_GUID).ok_or(SmbiosWmiProbeError::NoDevice)?;
    let desc = read_descriptor().ok_or(SmbiosWmiProbeError::BadDescriptor)?;
    if desc.size < CALLING_BUFFER_LEN as u32 || desc.size > MAX_WMI_BUFFER_LEN {
        return Err(SmbiosWmiProbeError::BadSize(desc.size));
    }
    if desc.hotfix == 0 {
        let _ = writeln!(
            narf_console::Writer,
            "dell-smbios-wmi: WMI SMBIOS userspace interface not supported(0), try upgrading to a newer BIOS"
        );
    }
    SMBIOS_WMI_LEN.store(desc.size, Ordering::Release);
    Ok(desc.size)
}

/// Issue one SMBIOS call over the bound WMI transport and return the
/// output words. Returns `None` when the transport is not bound, the
/// method fails, or the reply is malformed.
///
/// Reference: `dell-smbios-wmi.c::dell_smbios_wmi_call` +
/// `run_smbios_call`. The driver's buffer is `struct
/// dell_wmi_smbios_buffer { u64 length; calling_interface_buffer std;
/// dell_wmi_extensions ext; }`, but the firmware is handed
/// `req_buf_size - sizeof(u64)` bytes starting at `std`: the `length`
/// word only frames the `/dev/wmi/dell-smbios` ioctl. So the method's
/// buffer is the 36-byte `std` followed by a zeroed `ext` (`argattrib`,
/// `blength`, data) up to the descriptor's size. The reply must be at
/// least that long (`wmidev_invoke_method`'s `min_size`, else
/// `-ENODATA`); its first 36 bytes are copied back as `std`.
pub fn smbios_wmi_call(cmd: &DellSmbiosCmd) -> Option<(u32, u32, u32, u32)> {
    smbios_wmi_invoke(cmd)
        .ok()
        .map(|o| (o[0], o[1], o[2], o[3]))
}

/// [`smbios_wmi_call`] with the errno `dell_smbios_wmi_call` returns:
/// ENODEV while unbound (`dell_smbios_call` with no backend), EIO when the
/// method fails (`ACPI_FAILURE`), ENODATA when the reply is not a buffer
/// at least the call's length (`wmidev_invoke_method`'s `min_size`; NARF
/// does not tell a missing reply's ENOMSG apart), ENOMEM when the buffer
/// cannot be allocated. `Ok` is out0..out3.
pub fn smbios_wmi_invoke(cmd: &DellSmbiosCmd) -> Result<[u32; 4], i32> {
    const EIO: i32 = 5;
    const ENOMEM: i32 = 12;
    const ENODEV: i32 = 19;
    const ENODATA: i32 = 61;
    let len = SMBIOS_WMI_LEN.load(Ordering::Acquire) as usize;
    if len == 0 {
        return Err(ENODEV);
    }
    let guid = find_guid(DELL_WMI_SMBIOS_GUID).ok_or(ENODEV)?;
    let mut input = Vec::new();
    input.try_reserve_exact(len).map_err(|_| ENOMEM)?;
    input.extend_from_slice(&cmd.encode());
    input.resize(len, 0);
    match narf_aml::wmi::invoke_method(
        &guid,
        1,
        &[narf_aml::Value::Buffer(narf_aml::shared_bytes(&input))],
    ) {
        Ok(narf_aml::Value::Buffer(b)) if b.len() >= len => {
            let std: &[u8; CALLING_BUFFER_LEN] =
                b[..CALLING_BUFFER_LEN].try_into().map_err(|_| ENODATA)?;
            let (a, b, c, d) = DellSmbiosCmd::decode_response(std);
            Ok([a, b, c, d])
        }
        Ok(_) => Err(ENODATA),
        Err(_) => Err(EIO),
    }
}

/// Enable or disable Dell WMI event delivery through the SMBIOS
/// application-registration call: class 17 (`CLASS_INFO`), select
/// 3 (`SELECT_APP_REGISTRATION`), with inputs
/// `[0x10000, 0x51534554, 0, enable]`.
///
/// Reference: `dell-wmi-base.c::dell_wmi_events_set_enabled()` —
/// input[1] `0x51534554` is the registration magic ("TESQ" in LE
/// byte order); the call result is `output[0]` run through
/// `dell_smbios_error`, where 0 is success. We return the raw
/// output[0] as the error when nonzero rather than reproducing
/// the errno table.
///
/// Returns `Err(None)` when the WMI transport is unavailable.
pub fn wmi_events_set_enabled(enable: bool) -> Result<(), Option<u32>> {
    let mut cmd = DellSmbiosCmd::new(CLASS_INFO, SELECT_APP_REGISTRATION);
    cmd.input[0] = 0x10000;
    cmd.input[1] = 0x51534554;
    cmd.input[3] = enable as u32;
    match smbios_wmi_call(&cmd) {
        Some((0, _, _, _)) => Ok(()),
        Some((err, _, _, _)) => Err(Some(err)),
        None => Err(None),
    }
}

// ── Dell WMI event decode ─────────────────────────────────────────────

/// Decoded Dell WMI hotkey event. The event GUID is `9DBB5994-…`.
///
/// Payload: little-endian u16 array.
///   word[0] = frame length (in additional words)
///   word[1] = event type (0x0000 / 0x0010 / 0x0011 / 0x0012)
///   word[2] = key code
///   word[3] = supplementary data (e.g. tablet_val)
///
/// Reference: `dell-wmi-base.c::dell_wmi_notify()`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DellWmiEvent {
    /// Fn-key or bezel key. `code` is the WMI key code.
    FnKey { code: u16 },
    /// Tablet-mode transition. `on` = true entering tablet mode.
    TabletMode { on: bool },
    /// Keyboard illumination up (code 0xE040).
    /// Reference: `dell-wmi-base.c` keymap `KE_KEY, 0xE040, { KEY_KBDILLUMUP }`.
    KbdIllumUp,
    /// Keyboard illumination down.
    KbdIllumDown,
    /// Mic-mute key (code 0x0150).
    MicMute,
    /// Unknown event.
    Unknown { event_type: u16, code: u16 },
}

/// Decode a raw Dell WMI event payload buffer.
///
/// Reference: `dell-wmi-base.c::dell_wmi_notify()` — u16 buffer walk.
pub fn decode_dell_wmi_event(data: &[u8]) -> Option<DellWmiEvent> {
    if data.len() < 6 {
        return None;
    }
    let word = |off: usize| -> u16 { u16::from_le_bytes([data[off * 2], data[off * 2 + 1]]) };
    let event_type = word(1);
    let code = word(2);

    // Tablet mode: type 0x0011, code 0xe070.
    if event_type == 0x0011 && code == 0xe070 {
        let on = if data.len() >= 8 { word(3) == 0 } else { true };
        return Some(DellWmiEvent::TabletMode { on });
    }

    // Mic mute: code 0x0150 regardless of type.
    if code == 0x0150 {
        return Some(DellWmiEvent::MicMute);
    }

    // Keyboard illumination up (Dell WMI keymap).
    // Reference: dell-wmi-base.c `KE_KEY, 0xE040, { KEY_KBDILLUMUP }`.
    if code == 0xE040 {
        return Some(DellWmiEvent::KbdIllumUp);
    }
    if code == 0xE041 {
        return Some(DellWmiEvent::KbdIllumDown);
    }

    match event_type {
        0x0000 | 0x0010 | 0x0011 | 0x0012 => Some(DellWmiEvent::FnKey { code }),
        _ => Some(DellWmiEvent::Unknown { event_type, code }),
    }
}

/// Map Dell WMI key codes to `KeyCode`.
///
/// Reference: `dell-wmi-base.c` keymap arrays `dell_wmi_keymap_type_0000`
/// and `dell_wmi_keymap_type_0010`.
pub fn dell_wmi_keycode(code: u16) -> Option<KeyCode> {
    match code {
        0x0109 => Some(KeyCode::Mute),
        0xe005 => Some(KeyCode::BrightnessDown),
        0xe006 => Some(KeyCode::BrightnessUp),
        0xe011 => Some(KeyCode::WLan),
        0xe02e => Some(KeyCode::VolumeDown),
        0xe030 => Some(KeyCode::VolumeUp),
        0xe033 => Some(KeyCode::KbdIlluminationUp),
        0xe034 => Some(KeyCode::KbdIlluminationDown),
        0x0057 => Some(KeyCode::BrightnessDown),
        0x0058 => Some(KeyCode::BrightnessUp),
        _ => None,
    }
}

// ── Statistics ────────────────────────────────────────────────────────

static WMI_EVENT_COUNT: AtomicU32 = AtomicU32::new(0);

/// Count of WMI events processed.
pub fn wmi_event_count() -> u32 {
    WMI_EVENT_COUNT.load(Ordering::Relaxed)
}

// ── WMI event handler ─────────────────────────────────────────────────

fn on_dell_event(ev: &narf_aml::wmi::WmiEvent) {
    WMI_EVENT_COUNT.fetch_add(1, Ordering::Relaxed);
    let data = match ev.data.as_ref() {
        Some(narf_aml::Value::Buffer(b)) => b.as_slice(),
        _ => return,
    };
    let event = match decode_dell_wmi_event(data) {
        Some(e) => e,
        None => return,
    };
    let kc: Option<KeyCode> = match event {
        DellWmiEvent::FnKey { code } => dell_wmi_keycode(code),
        DellWmiEvent::KbdIllumUp => Some(KeyCode::KbdIlluminationUp),
        DellWmiEvent::KbdIllumDown => Some(KeyCode::KbdIlluminationDown),
        DellWmiEvent::MicMute => Some(KeyCode::MicMute),
        DellWmiEvent::TabletMode { .. } => None,
        DellWmiEvent::Unknown { .. } => None,
    };
    if let Some(k) = kc {
        let _ = push_key(k, true);
        let _ = push_key(k, false);
    }
}

// ── Init ──────────────────────────────────────────────────────────────

/// Initialise the Dell laptop platform driver.
///
/// Registers the WMI event handler for the Dell event GUID
/// `9DBB5994-A997-11DA-B012-B622A1EF5492`. Must be called after
/// `narf_aml::wmi::enumerate_guids()`.
///
/// Reference: `dell-wmi-base.c::dell_wmi_init()`.
pub fn init() {
    let guids = narf_aml::wmi::list_guids();
    let event_guid = crate::wmi_vendors::guid_str_to_bytes("9DBB5994-A997-11DA-B012-B622A1EF5492");
    if let Some(eg) = event_guid {
        for g in &guids {
            if g.guid == eg {
                narf_aml::wmi::subscribe_event(g, on_dell_event);
            }
        }
    }
    // `init_dell_smbios_wmi`: the WMI backend registers only when the
    // BIOS flags table (SMBIOS 0xB1) says ACPI WMI.
    let wmi = if smbios_wmi_supported() {
        smbios_wmi_probe().is_ok()
    } else {
        false
    };
    // `dell_smbios_init` (tokens, then the backends), then dell-laptop's
    // battery hook on top of it.
    if crate::dell_smbios::init(wmi).is_ok() {
        crate::dell_battery::init();
    }
    // `dell_wmi_init`: firmware on the `dell_wmi_smbios_list` machines
    // only delivers WMI events after the class 17 / select 3
    // registration call; others are left alone.
    if requires_smbios_request(&crate::amd_pmc_quirks::read_dmi()) {
        let _ = wmi_events_set_enabled(true);
    }
}

/// `dell_wmi_smbios_list`: the machines that need application
/// registration before WMI events flow (`DMI_MATCH` is a substring
/// match).
pub fn requires_smbios_request(dmi: &crate::amd_pmc_quirks::Dmi) -> bool {
    dmi.sys_vendor.contains("Dell Inc.")
        && ["Inspiron M5110", "Vostro V131"]
            .iter()
            .any(|p| dmi.product_name.contains(p))
}

// ── Test helpers ──────────────────────────────────────────────────────

/// Reset Dell driver state for tests.
#[doc(hidden)]
pub fn __test_reset() {
    WMI_EVENT_COUNT.store(0, Ordering::Relaxed);
    SMBIOS_WMI_LEN.store(0, Ordering::Relaxed);
}
