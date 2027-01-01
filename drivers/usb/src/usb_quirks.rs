// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! usbcore's device quirks (drivers/usb/core/quirks.c,
//! include/linux/usb/quirks.h): the static tables
//! ([`crate::usb_quirks_table`]), the `usbcore.quirks` parameter's dynamic
//! list, and each device's `udev->quirks`. [`detect`] decides them once
//! the device descriptor is read (`usb_detect_quirks`), and
//! [`interface_quirks`] adds the interface-matched ones once the
//! configurations are read (`usb_detect_interface_quirks`). The full mask
//! is the device's `quirks` file; `avoid_reset_quirk` flips
//! [`flags::RESET`] in it.
//!
//! What NARF does with each flag:
//!
//! - Honoured as in Linux:
//!   - `STRING_FETCH_255`: string reads skip the 255-byte request
//!     (`usb_string_sub`; `hid::identity::fetch_product_string`).
//!   - `RESET_RESUME`: the device is reset after every resume, also from an
//!     autosuspend, which needs a `reset_resume` in each of its drivers
//!     (`usb_resume_device`, `autosuspend_check`; `reset_resume`,
//!     `usb_power`).
//!   - `NO_SET_INTF`: usbfs answers SET_INTERFACE as a STALL without
//!     sending it (`usb_set_interface`).
//!   - `RESET`: `power/persist` starts off (`usb_detect_quirks`), and the
//!     device is never reset after a system sleep (`finish_port_resume`);
//!     usbfs refuses every reset anyway.
//!   - `HONOR_BNUMINTERFACES`: interfaces past `bNumInterfaces` are left
//!     out of the device's interface list (`usb_parse_configuration`).
//!   - `DELAY_INIT`: 2 s before the configurations are read
//!     (`hub_port_connect`) and 200 ms before each one's full read
//!     (`usb_get_configuration`).
//!   - `LINEAR_UFRAME_INTR_BINTERVAL` / `LINEAR_FRAME_INTR_BINTERVAL`:
//!     the xHCI endpoint context's interval for high-speed and faster
//!     interrupt endpoints (`usb_parse_endpoint`; [`interrupt_interval`]).
//!   - `DELAY_CTRL_MSG`: 200 ms after every control transfer
//!     (`usb_control_msg`, usbfs `proc_control`).
//!   - `HUB_SLOW_RESET`: a hub's port reset recovery gets 100 ms more
//!     (`hub_port_reset`).
//!   - `NO_BOS`: the BOS descriptor is not read (`usb_get_bos_descriptor`).
//!   - `FORCE_ONE_CONFIG`: a device claiming no configurations gets one
//!     read (`usb_get_configuration`).
//!   - `WINDOWS_CONFIG_REQ_SIZE`: the first configuration request asks
//!     for 255 bytes (`usb_get_configuration`).
//!   - `IGNORE_REMOTE_WAKEUP`: the device is never asked to wake the host
//!     (`usb_power::wakeup_devices`).
//!   - `DISCONNECT_SUSPEND`: the device's port goes off in a sleep of the
//!     system, and the device is reset after it (`system_sleep::cut_off`).
//!   - `DEVICE_QUALIFIER` / `CONFIG_INTF_STRINGS`: they stop reads NARF
//!     never makes (the qualifier in `check_highspeed`, configuration
//!     and interface strings).
//!   - `ENDPOINT_IGNORE`: the endpoints of the table `usb_endpoint_ignore` are
//!     left out of the configurations that drivers, usbfs and sysfs work with
//!     (`usb_parse_endpoint`; [`without_ignored_endpoints`]). The raw
//!     descriptors still have them.
//!   - `SHORT_SET_ADDRESS_REQ_TIMEOUT`: a device behind such a hub has 500 ms
//!     to take its address (`hub_set_address`). On an xHCI every device has
//!     less than that already (`xhci::event_wait::Wait`).
//!   - `NO_LPM`: the device counts as one without link power management
//!     (`usb_device_supports_lpm`), so its link never goes into L1
//!     ([`crate::usb2_lpm`]), U1 or U2 ([`crate::usb3_lpm`]).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_filesystem::FsError;
#[cfg(feature = "kernel-test")]
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sync::SharedRegistryLock;

use crate::usb_quirks_table::{
    USB_AMD_RESUME_QUIRK_LIST, USB_ENDPOINT_IGNORE, USB_INTERFACE_QUIRK_LIST, USB_QUIRK_LIST,
};
use crate::usbdev::UsbDev;
use crate::xhci::{EndpointConfig, EndpointKind, PortSpeed, Xhci};

/// The `USB_QUIRK_*` bits (include/linux/usb/quirks.h).
pub mod flags {
    pub const STRING_FETCH_255: u32 = 1 << 0;
    pub const RESET_RESUME: u32 = 1 << 1;
    pub const NO_SET_INTF: u32 = 1 << 2;
    pub const CONFIG_INTF_STRINGS: u32 = 1 << 3;
    pub const RESET: u32 = 1 << 4;
    pub const HONOR_BNUMINTERFACES: u32 = 1 << 5;
    pub const DELAY_INIT: u32 = 1 << 6;
    pub const LINEAR_UFRAME_INTR_BINTERVAL: u32 = 1 << 7;
    pub const DEVICE_QUALIFIER: u32 = 1 << 8;
    pub const IGNORE_REMOTE_WAKEUP: u32 = 1 << 9;
    pub const NO_LPM: u32 = 1 << 10;
    pub const LINEAR_FRAME_INTR_BINTERVAL: u32 = 1 << 11;
    pub const DISCONNECT_SUSPEND: u32 = 1 << 12;
    pub const DELAY_CTRL_MSG: u32 = 1 << 13;
    pub const HUB_SLOW_RESET: u32 = 1 << 14;
    pub const ENDPOINT_IGNORE: u32 = 1 << 15;
    pub const SHORT_SET_ADDRESS_REQ_TIMEOUT: u32 = 1 << 16;
    pub const NO_BOS: u32 = 1 << 17;
    pub const FORCE_ONE_CONFIG: u32 = 1 << 18;
    pub const WINDOWS_CONFIG_REQ_SIZE: u32 = 1 << 19;
}
use flags::*;

// ── usbcore.quirks ──────────────────────────────────────────────────

/// `sizeof(quirks_param)`: the text holds at most 127 bytes.
const QUIRKS_PARAM_MAXLEN: usize = 128;

/// `quirks_param`, as last written.
static PARAM: SharedRegistryLock<Vec<u8>> = SharedRegistryLock::new(Vec::new());
/// `quirk_list`: `(idVendor, idProduct, flags)`.
static DYNAMIC: SharedRegistryLock<Vec<(u16, u16, u32)>> = SharedRegistryLock::new(Vec::new());

/// A `usbcore.quirks` flag letter (`quirks_param_set`); unknown letters
/// add nothing. `ENDPOINT_IGNORE` and `NO_BOS` have no letter.
pub fn flag_of_letter(c: u8) -> u32 {
    match c {
        b'a' => STRING_FETCH_255,
        b'b' => RESET_RESUME,
        b'c' => NO_SET_INTF,
        b'd' => CONFIG_INTF_STRINGS,
        b'e' => RESET,
        b'f' => HONOR_BNUMINTERFACES,
        b'g' => DELAY_INIT,
        b'h' => LINEAR_UFRAME_INTR_BINTERVAL,
        b'i' => DEVICE_QUALIFIER,
        b'j' => IGNORE_REMOTE_WAKEUP,
        b'k' => NO_LPM,
        b'l' => LINEAR_FRAME_INTR_BINTERVAL,
        b'm' => DISCONNECT_SUSPEND,
        b'n' => DELAY_CTRL_MSG,
        b'o' => HUB_SLOW_RESET,
        b'p' => SHORT_SET_ADDRESS_REQ_TIMEOUT,
        b'q' => FORCE_ONE_CONFIG,
        b'r' => WINDOWS_CONFIG_REQ_SIZE,
        _ => 0,
    }
}

/// `kstrtou16(s, 16, ..)` (lib/kstrtox.c): an optional `+` and `0x`,
/// hex digits, at most one trailing newline.
fn kstrtou16_hex(s: &[u8]) -> Option<u16> {
    let s = s.strip_prefix(b"+").unwrap_or(s);
    let s = match s {
        [b'0', x, rest @ ..] if x | 0x20 == b'x' => rest,
        _ => s,
    };
    let digits = s.iter().take_while(|c| c.is_ascii_hexdigit()).count();
    let rest = &s[digits..];
    if digits == 0 || !rest.strip_prefix(b"\n").unwrap_or(rest).is_empty() {
        return None;
    }
    let mut v = 0u64;
    for &c in &s[..digits] {
        let d = (c as char).to_digit(16)?;
        v = v.checked_mul(16)?.checked_add(u64::from(d))?;
    }
    u16::try_from(v).ok()
}

/// `strsep(&p, delim)` on a present string.
fn strsep(s: &[u8], delim: u8) -> (&[u8], Option<&[u8]>) {
    match s.iter().position(|&c| c == delim) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    }
}

/// `quirks_param_set`'s list: `VID:PID:flags` entries split at `,`,
/// both ids hex. The first malformed entry ends the list.
pub fn parse_quirks_param(val: &[u8]) -> Vec<(u16, u16, u32)> {
    let mut out = Vec::new();
    let mut p = Some(val);
    while let Some(rest) = p.filter(|r| !r.is_empty()) {
        let (field, next) = strsep(rest, b':');
        let Some(vid) = kstrtou16_hex(field) else {
            break;
        };
        let Some(rest) = next else {
            break;
        };
        let (field, next) = strsep(rest, b':');
        let Some(pid) = kstrtou16_hex(field) else {
            break;
        };
        let Some(rest) = next else {
            break;
        };
        let (field, next) = strsep(rest, b',');
        if field.is_empty() {
            break;
        }
        out.push((
            vid,
            pid,
            field.iter().fold(0, |f, &c| f | flag_of_letter(c)),
        ));
        p = next;
    }
    out
}

/// Store `usbcore.quirks` (`quirks_param_set`): the text is kept as
/// written (`param_set_copystring`, `-ENOSPC` from 128 bytes) and
/// replaces the dynamic list; an empty value clears it.
pub fn quirks_param_set(buf: &[u8]) -> Result<(), FsError> {
    let buf = &buf[..buf.iter().position(|&c| c == 0).unwrap_or(buf.len())];
    if buf.len() >= QUIRKS_PARAM_MAXLEN {
        return Err(FsError::NoSpace);
    }
    *PARAM.lock() = buf.to_vec();
    let list = parse_quirks_param(buf);
    *DYNAMIC.lock() = list;
    Ok(())
}

/// Show `usbcore.quirks` (`param_get_string`: the text and a newline).
pub fn quirks_param_get() -> String {
    format!("{}\n", String::from_utf8_lossy(&PARAM.lock()))
}

/// `/sys/module/usbcore/parameters/quirks` (0644). Registered before the
/// controllers probe, so `usbcore.quirks=` from the command line covers
/// the first devices.
pub fn register_module_param() {
    narf_filesystem::sysfs::add_builtin_param_rw(
        "usbcore",
        "quirks",
        0o644,
        quirks_param_get,
        quirks_param_set,
    );
}

// ── Detection ───────────────────────────────────────────────────────

fn static_quirks(vid: u16, pid: u16, table: &[(u16, u16, u32)]) -> u32 {
    table
        .iter()
        .filter(|e| e.0 == vid && e.1 == pid)
        .fold(0, |q, e| q | e.2)
}

/// `usb_detect_dynamic_quirks`: the first matching entry's flags.
pub fn dynamic_quirks(vid: u16, pid: u16) -> u32 {
    DYNAMIC
        .lock()
        .iter()
        .find(|e| e.0 == vid && e.1 == pid)
        .map_or(0, |e| e.2)
}

/// `usb_detect_quirks` for a device with `descriptor`: the static table,
/// the AMD resume list when `amd_resume` ([`amd_resume_quirk`]), then
/// toggled by the `usbcore.quirks` entry.
pub fn detect(descriptor: &[u8; 18], amd_resume: bool) -> u32 {
    let vid = u16::from_le_bytes([descriptor[8], descriptor[9]]);
    let pid = u16::from_le_bytes([descriptor[10], descriptor[11]]);
    let mut q = static_quirks(vid, pid, USB_QUIRK_LIST);
    if amd_resume {
        q |= static_quirks(vid, pid, USB_AMD_RESUME_QUIRK_LIST);
    }
    q ^ dynamic_quirks(vid, pid)
}

/// `usb_detect_interface_quirks` / `usb_match_any_interface`: the
/// interface table's rows for vendor `vid` whose class triple matches an
/// interface of any configuration in `configs`.
pub fn interface_quirks(vid: u16, configs: &[Vec<u8>], honor_bnuminterfaces: bool) -> u32 {
    let triples: Vec<(u8, u8, u8)> = configs
        .iter()
        .flat_map(|c| crate::usbdev::parse_interfaces(c, honor_bnuminterfaces))
        .map(|i| (i.class, i.subclass, i.protocol))
        .collect();
    USB_INTERFACE_QUIRK_LIST
        .iter()
        .filter(|e| e.0 == vid && triples.contains(&(e.1, e.2, e.3)))
        .fold(0, |q, e| q | e.4)
}

/// What `usb_parse_configuration` keeps of `config` if the device has
/// `ENDPOINT_IGNORE` and the table names an endpoint of it
/// (`usb_endpoint_is_ignored`). `None` if it keeps everything.
pub fn without_ignored_endpoints(
    vid: u16,
    pid: u16,
    quirks: u32,
    config: &[u8],
) -> Option<Vec<u8>> {
    if quirks & ENDPOINT_IGNORE == 0 {
        return None;
    }
    // The reserved bits of the address do not count.
    let ignored =
        |iface: u8, address: u8| USB_ENDPOINT_IGNORE.contains(&(vid, pid, iface, address & 0x8f));
    crate::usb_intf::strip_endpoints(config, |iface, address| !ignored(iface, address))
}

/// `usb_hcd_amd_remote_wakeup_quirk` (drivers/usb/host/pci-quirks.c
/// `amd_chipset_sb_type_init`): the chipset is Yangtze or Taishan.
fn amd_chipset_resume_bug() -> bool {
    let devices = narf_bus::registry::devices();
    let find = |vendor: u16, device: u16| {
        devices
            .iter()
            .find(|d| d.id.vendor == vendor && d.id.device == device)
    };
    // An ATI SBx00 SMBus makes it SB600/700/800; a Hudson-2 SMBus makes
    // it Hudson-2, Bolton or Yangtze by revision.
    if find(0x1002, 0x4385).is_some() {
        return false;
    }
    match find(0x1022, 0x780b) {
        Some(smbus) => revision(smbus.addr).is_some_and(is_yangtze),
        None => find(0x1022, 0x145c).is_some(),
    }
}

/// Whether a Hudson-2 SMBus of this PCI revision is Yangtze's.
pub(crate) fn is_yangtze(revision: u8) -> bool {
    matches!(revision, 0x39..=0x3a)
}

fn revision(addr: narf_bus::BusAddr) -> Option<u8> {
    const PCI_REVISION_ID: u16 = 0x08;
    let authority = narf_bus::registry::bootstrap_registry_authority();
    let (handle, cap) = narf_bus::registry::claim_device_cap(&authority, addr).ok()?;
    narf_bus::pci::read_config8(&cap, &handle.device, PCI_REVISION_ID).ok()
}

#[cfg(feature = "kernel-test")]
static AMD_OVERRIDE: IrqSafeSpinLock<Option<bool>> = IrqSafeSpinLock::new(None);

/// `usb_amd_resume_quirk`: a device directly on a root port
/// (`udev->level == 1`) of an HCD with `amd_resume_bug`. For an xHCI that
/// is the primary, USB 2 HCD (`usb_hcd_pci_probe`); its shared USB 3 HCD
/// never gets the flag, so SuperSpeed devices are excluded.
pub fn amd_resume_quirk(on_root_port: bool, speed: PortSpeed) -> bool {
    if !on_root_port || matches!(speed, PortSpeed::Super | PortSpeed::SuperPlus) {
        return false;
    }
    #[cfg(feature = "kernel-test")]
    if let Some(v) = *AMD_OVERRIDE.lock() {
        return v;
    }
    amd_chipset_resume_bug()
}

/// `usb_parse_endpoint`'s bInterval for a quirked high-speed or faster
/// interrupt endpoint: milliseconds (`LINEAR_FRAME`) or microframes
/// (`LINEAR_UFRAME`) turned into the 2^(n-1) exponent, 1..=16. Other
/// endpoints keep `b_interval`.
pub fn interrupt_interval(quirks: u32, speed: PortSpeed, b_interval: u8) -> u8 {
    if !matches!(
        speed,
        PortSpeed::High | PortSpeed::Super | PortSpeed::SuperPlus
    ) {
        return b_interval;
    }
    let fls = |x: u8| (8 - x.leading_zeros()) as u8;
    let mut n = b_interval;
    if quirks & LINEAR_FRAME_INTR_BINTERVAL != 0 {
        n = (fls(b_interval) + 3).clamp(1, 16);
    }
    if quirks & LINEAR_UFRAME_INTR_BINTERVAL != 0 {
        n = fls(b_interval).clamp(1, 16);
    }
    n
}

/// [`interrupt_interval`] applied to an endpoint the xHCI is about to
/// configure.
pub(crate) fn fix_endpoint(quirks: u32, speed: PortSpeed, ep: &mut EndpointConfig) {
    if matches!(
        ep.kind,
        EndpointKind::InterruptIn | EndpointKind::InterruptOut
    ) {
        ep.interval = interrupt_interval(quirks, speed, ep.interval);
    }
}

// ── Per-device quirks (`udev->quirks`) ──────────────────────────────

/// A device: `(controller, slot, generation)`; root hubs use slot 0 and
/// their bus number.
pub(crate) type DevKey = (u8, u8, u64);

static DEVICES: SharedRegistryLock<Vec<(DevKey, u32)>> = SharedRegistryLock::new(Vec::new());

/// The quirks of device `key` (0 when none were recorded).
pub fn of(key: DevKey) -> u32 {
    DEVICES
        .lock()
        .iter()
        .find(|(k, _)| *k == key)
        .map_or(0, |(_, q)| *q)
}

/// The quirks of a registered device.
pub fn of_dev(dev: &UsbDev) -> u32 {
    of((dev.controller, dev.slot, dev.generation))
}

/// The quirks of the device in `slot` now, including one still being
/// registered.
pub fn of_live(xhci: &Xhci, slot: u8) -> u32 {
    xhci.device_generation(slot)
        .map_or(0, |g| of((xhci.id(), slot, g)))
}

/// Record `udev->quirks` for `key`, replacing an older device in the slot.
pub(crate) fn set(key: DevKey, quirks: u32) {
    let mut g = DEVICES.lock();
    g.retain(|(k, _)| {
        // Root hubs share slot 0 and differ by bus number.
        let same_slot = (k.0, k.1) == (key.0, key.1);
        !(same_slot && (key.1 != 0 || k.2 == key.2))
    });
    g.push((key, quirks));
}

/// Set or clear `bit` (`avoid_reset_quirk_store`).
pub(crate) fn set_bit(key: DevKey, bit: u32, on: bool) {
    let mut g = DEVICES.lock();
    match g.iter_mut().find(|(k, _)| *k == key) {
        Some((_, q)) if on => *q |= bit,
        Some((_, q)) => *q &= !bit,
        None if on => g.push((key, bit)),
        None => {}
    }
}

/// The device's kobject went away.
pub(crate) fn forget(key: DevKey) {
    DEVICES.lock().retain(|(k, _)| *k != key);
}

#[doc(hidden)]
pub fn __reset_devices_for_test() {
    DEVICES.lock().clear();
}

#[doc(hidden)]
#[cfg(feature = "kernel-test")]
pub fn __reset_for_test() {
    DEVICES.lock().clear();
    DYNAMIC.lock().clear();
    PARAM.lock().clear();
    *AMD_OVERRIDE.lock() = None;
}

#[doc(hidden)]
#[cfg(feature = "kernel-test")]
pub fn __set_amd_resume_bug_for_test(v: Option<bool>) {
    *AMD_OVERRIDE.lock() = v;
}
