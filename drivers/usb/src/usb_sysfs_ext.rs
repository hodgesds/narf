// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The rest of drivers/usb/core/sysfs.c's `usb_device` attributes, on top
//! of what [`crate::usb_sysfs`] publishes:
//!
//! - `bmAttributes` of the active configuration (`usb_actconfig_attr`);
//! - `quirks` and the writable `avoid_reset_quirk` (`USB_QUIRK_RESET`);
//! - `urbnum`, the URBs submitted to the device;
//! - `ltm_capable`, `rx_lanes` / `tx_lanes`;
//! - `removable` (drivers/base/core.c `removable_show`, decided by
//!   drivers/usb/core/hub.c `set_usb_port_removable`);
//! - `power/` ([`crate::usb_power`]) and `authorized` /
//!   `authorized_default` ([`crate::usb_authorization`]).
//!
//! Gaps against Linux (each `// LINUX-GAP` below):
//! - `ltm_capable` is omitted on SuperSpeed devices, whose answer lives in
//!   the BOS descriptor enumeration does not read;
//! - `rx_lanes` / `tx_lanes` are omitted on SuperSpeedPlus devices, whose
//!   lane count (PORTLI, extended port status) is not kept;
//! - NARF applies none of usbcore's quirk table, so `quirks` carries only
//!   what `avoid_reset_quirk` set, and nothing consults that bit yet
//!   (usbfs's `USBDEVFS_RESET` already refuses every device).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_filesystem::sysfs::{kobject_add_attr, kobject_add_writable_attr, Kobject};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::usbdev::{RootHub, UsbDev};
use crate::xhci::{PortSpeed, MAX_CONTROLLERS};

/// `USB_QUIRK_RESET` (include/linux/usb/quirks.h): the device morphs on
/// reset, so it must not be reset.
pub const USB_QUIRK_RESET: u32 = 1 << 4;
/// `HUB_CHAR_COMPOUND` in `wHubCharacteristics`.
const HUB_CHAR_COMPOUND: u16 = 0x0004;

// ── urbnum ──────────────────────────────────────────────────────────

const SLOTS: usize = 256;
static URBNUM: [AtomicU32; MAX_CONTROLLERS * SLOTS] =
    [const { AtomicU32::new(0) }; MAX_CONTROLLERS * SLOTS];

fn urb_counter(controller: u8, slot: u8) -> Option<&'static AtomicU32> {
    URBNUM.get(usize::from(controller) * SLOTS + usize::from(slot))
}

/// One URB submitted to `slot` (`usb_hcd_submit_urb` →
/// `atomic_inc(&udev->urbnum)`). Called once per transfer request the
/// controller accepted — a control transfer, a bulk / interrupt / isoch TD
/// a class driver posts, a usbfs URB however many TDs it is split into —
/// never per doorbell or TRB; a submission the controller refused is not
/// counted (`usb_hcd_submit_urb`'s `atomic_dec` on failure).
pub(crate) fn count_urb(controller: u8, slot: u8) {
    if let Some(c) = urb_counter(controller, slot) {
        c.fetch_add(1, Ordering::Relaxed);
    }
}

/// A new device took `slot`: its count starts at zero.
pub(crate) fn reset_urbnum(controller: u8, slot: u8) {
    if let Some(c) = urb_counter(controller, slot) {
        c.store(0, Ordering::Relaxed);
    }
}

/// Transfers submitted to the device in `slot` since it was enabled.
pub fn urbnum(controller: u8, slot: u8) -> u32 {
    urb_counter(controller, slot).map_or(0, |c| c.load(Ordering::Relaxed))
}

// ── quirks ──────────────────────────────────────────────────────────

/// A device kobject: `(controller, slot, generation)`; root hubs use
/// slot 0 and their bus number.
type DevKey = (u8, u8, u64);

/// `udev->quirks` per device kobject.
static QUIRKS: IrqSafeSpinLock<alloc::vec::Vec<(DevKey, u32)>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

fn quirks_of(key: DevKey) -> u32 {
    QUIRKS
        .lock()
        .iter()
        .find(|(k, _)| *k == key)
        .map_or(0, |(_, q)| *q)
}

fn set_quirk(key: DevKey, bit: u32, on: bool) {
    let mut g = QUIRKS.lock();
    match g.iter_mut().find(|(k, _)| *k == key) {
        Some((_, q)) if on => *q |= bit,
        Some((_, q)) => *q &= !bit,
        None if on => g.push((key, bit)),
        None => {}
    }
}

/// `kstrtobool` (lib/kstrtox.c).
pub fn kstrtobool(buf: &[u8]) -> Result<bool, FsError> {
    match (buf.first(), buf.get(1)) {
        (Some(b'e' | b'E' | b'y' | b'Y' | b't' | b'T' | b'1'), _) => Ok(true),
        (Some(b'd' | b'D' | b'n' | b'N' | b'f' | b'F' | b'0'), _) => Ok(false),
        (Some(b'o' | b'O'), Some(b'n' | b'N')) => Ok(true),
        (Some(b'o' | b'O'), Some(b'f' | b'F')) => Ok(false),
        _ => Err(FsError::InvalidData),
    }
}

fn add_quirk_attrs(k: &Kobject, key: DevKey) {
    kobject_add_attr(k, "quirks", move || format!("0x{:x}\n", quirks_of(key)));
    kobject_add_writable_attr(
        k,
        "avoid_reset_quirk",
        move || format!("{}\n", u32::from(quirks_of(key) & USB_QUIRK_RESET != 0)),
        move |buf| {
            // avoid_reset_quirk_store.
            set_quirk(key, USB_QUIRK_RESET, kstrtobool(buf)?);
            Ok(())
        },
    );
}

// ── removable ───────────────────────────────────────────────────────

/// `removable` of a device (`set_usb_port_removable`): firmware connect
/// types first, then a compound hub's `DeviceRemovable` bit. NARF reads no
/// ACPI `_UPC` / `_PLD`, and the xHCI root hub is not compound
/// (`xhci_common_hub_descriptor`), so a device on a root port, like the
/// root hub itself, is "unknown".
pub fn removable_text(hub: Option<crate::hub::HubDescriptor>, port: u8) -> &'static str {
    match hub {
        Some(d) if d.characteristics & HUB_CHAR_COMPOUND != 0 => {
            if d.device_removable & (1u32 << (port & 31)) != 0 {
                "fixed"
            } else {
                "removable"
            }
        }
        _ => "unknown",
    }
}

/// The port of its parent hub a device hangs from: the last `devpath`
/// component (`udev->portnum`).
pub fn port_on_parent(dev: &UsbDev) -> u8 {
    dev.devpath
        .rsplit('.')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or(0)
}

fn parent_hub_descriptor(dev: &UsbDev) -> Option<crate::hub::HubDescriptor> {
    let parent = dev.parent_slot?;
    crate::attach::HUBS
        .of(dev.controller)
        .lock()
        .iter()
        .find(|h| h.hub.slot_id == parent)
        .map(|h| h.hub.descriptor)
}

// ── publish ─────────────────────────────────────────────────────────

/// The extra attributes of device `dev` on its kobject `k`.
pub(crate) fn publish_device(k: &Arc<Kobject>, dev: &Arc<UsbDev>) {
    {
        let dev = dev.clone();
        kobject_add_attr(k, "bmAttributes", move || {
            dev.active_config()
                .and_then(|c| c.get(7).copied())
                .map(|a| format!("{a:2x}\n"))
                .unwrap_or_default()
        });
    }
    add_quirk_attrs(k, (dev.controller, dev.slot, dev.generation));
    {
        let (controller, slot) = (dev.controller, dev.slot);
        // urbnum_show: an atomic_t printed with "%d".
        kobject_add_attr(k, "urbnum", move || {
            format!("{}\n", urbnum(controller, slot) as i32)
        });
    }
    // usb_device_supports_ltm: below SuperSpeed the answer is "no".
    // LINUX-GAP: at SuperSpeed it is the BOS SuperSpeed capability's LTM
    // bit, and enumeration does not read the BOS.
    if !matches!(dev.speed, PortSpeed::Super | PortSpeed::SuperPlus) {
        kobject_add_attr(k, "ltm_capable", || String::from("no\n"));
    }
    // usb_alloc_dev starts every device at one lane each way; only a
    // SuperSpeedPlus link reports more (hub_ext_port_status).
    // LINUX-GAP: that lane count is not kept, so SuperSpeedPlus devices
    // omit both files.
    if dev.speed != PortSpeed::SuperPlus {
        kobject_add_attr(k, "rx_lanes", || String::from("1\n"));
        kobject_add_attr(k, "tx_lanes", || String::from("1\n"));
    }
    let removable = removable_text(parent_hub_descriptor(dev), port_on_parent(dev));
    kobject_add_attr(k, "removable", move || format!("{removable}\n"));
    crate::usb_power::publish_device(k, dev);
    crate::usb_authorization::publish_device(k, dev);
}

/// The extra attributes of root hub `hub` on its kobject `k`.
pub(crate) fn publish_root_hub(k: &Arc<Kobject>, hub: &RootHub) {
    // The root hub's one configuration (`root_hub_descriptors`).
    kobject_add_attr(k, "bmAttributes", || String::from("e0\n"));
    add_quirk_attrs(k, (hub.controller, 0, u64::from(hub.busnum)));
    // A USB 2 root hub runs at high speed, so it cannot do LTM.
    // LINUX-GAP: a USB 3 root hub's answer is the controller's LTC
    // capability (`xhci_create_usb3x_bos_desc`), which is not read.
    if !hub.usb3 {
        kobject_add_attr(k, "ltm_capable", || String::from("no\n"));
    }
    kobject_add_attr(k, "rx_lanes", || String::from("1\n"));
    kobject_add_attr(k, "tx_lanes", || String::from("1\n"));
    kobject_add_attr(k, "removable", || String::from("unknown\n"));
    crate::usb_authorization::publish_root_hub(k, hub);
}

/// A device's kobject went away: forget its quirks.
pub(crate) fn unpublish_device(dev: &UsbDev) {
    let key = (dev.controller, dev.slot, dev.generation);
    QUIRKS.lock().retain(|(k, _)| *k != key);
    crate::usb_power::forget(dev);
}

#[doc(hidden)]
pub fn __reset_for_test() {
    QUIRKS.lock().clear();
}
