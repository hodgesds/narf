// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The rest of drivers/usb/core/sysfs.c's `usb_device` attributes, on top
//! of what [`crate::usb_sysfs`] publishes:
//!
//! - `bmAttributes` of the active configuration (`usb_actconfig_attr`);
//! - `quirks` ([`crate::usb_quirks`]) and the writable `avoid_reset_quirk`
//!   (`USB_QUIRK_RESET`);
//! - `urbnum`, the URBs submitted to the device;
//! - `ltm_capable`, `rx_lanes` / `tx_lanes`;
//! - `removable` (drivers/base/core.c `removable_show`, decided by
//!   drivers/usb/core/hub.c `set_usb_port_removable`);
//! - `power/` ([`crate::usb_power`]) and `authorized` /
//!   `authorized_default` ([`crate::usb_authorization`]).
//!
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_filesystem::sysfs::{kobject_add_attr, kobject_add_writable_attr, Kobject};
use narf_filesystem::FsError;

use crate::usbdev::{RootHub, UsbDev};
use crate::xhci::MAX_CONTROLLERS;

/// `USB_QUIRK_RESET` (include/linux/usb/quirks.h).
pub const USB_QUIRK_RESET: u32 = crate::usb_quirks::flags::RESET;
/// `HUB_CHAR_COMPOUND` in `wHubCharacteristics`.
const HUB_CHAR_COMPOUND: u16 = 0x0004;

// ── urbnum ──────────────────────────────────────────────────────────

const SLOTS: usize = 256;
/// Controller ids: xHCI's, then those of EHCI, OHCI and UHCI.
const CONTROLLER_IDS: usize = MAX_CONTROLLERS + crate::legacy::MAX_LEGACY_CONTROLLERS;
static URBNUM: [AtomicU32; CONTROLLER_IDS * SLOTS] =
    [const { AtomicU32::new(0) }; CONTROLLER_IDS * SLOTS];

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

use crate::usb_quirks::DevKey;
use narf_lib::tcb_arena::TcbArc;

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

/// `quirks` (`udev->quirks`, "0x%x") and `avoid_reset_quirk`.
fn add_quirk_attrs(k: &Kobject, key: DevKey) {
    use crate::usb_quirks;
    kobject_add_attr(k, "quirks", move || {
        format!("0x{:x}\n", usb_quirks::of(key))
    });
    kobject_add_writable_attr(
        k,
        "avoid_reset_quirk",
        move || {
            format!(
                "{}\n",
                u32::from(usb_quirks::of(key) & USB_QUIRK_RESET != 0)
            )
        },
        move |buf| {
            // avoid_reset_quirk_store.
            usb_quirks::set_bit(key, USB_QUIRK_RESET, kstrtobool(buf)?);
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
    if let Some(c) = crate::legacy::controller_by_id(dev.controller) {
        return c.hub_descriptor(parent);
    }
    crate::attach::HUBS
        .of(dev.controller)
        .lock()
        .iter()
        .find(|h| h.hub.slot_id == parent)
        .map(|h| h.hub.descriptor)
}

// ── publish ─────────────────────────────────────────────────────────

/// The extra attributes of device `dev` on its kobject `k`.
pub(crate) fn publish_device(k: &TcbArc<Kobject>, dev: &Arc<UsbDev>) {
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
    // ltm_capable_show: usb_device_supports_ltm, from the BOS read at
    // enumeration.
    let ltm = crate::bos::supports_ltm(dev.speed(), dev.bos.as_ref());
    kobject_add_attr(k, "ltm_capable", move || {
        String::from(if ltm { "yes\n" } else { "no\n" })
    });
    // rx_lanes_show / tx_lanes_show: "%d", one each unless a
    // SuperSpeedPlus port reported more (hub_port_wait_reset).
    let (rx, tx) = (dev.clone(), dev.clone());
    kobject_add_attr(k, "rx_lanes", move || format!("{}\n", rx.link().lanes.0));
    kobject_add_attr(k, "tx_lanes", move || format!("{}\n", tx.link().lanes.1));
    let removable = removable_text(parent_hub_descriptor(dev), port_on_parent(dev));
    kobject_add_attr(k, "removable", move || format!("{removable}\n"));
    crate::usb_power::publish_device(k, dev);
    crate::usb_authorization::publish_device(k, dev);
}

/// The extra attributes of root hub `hub` on its kobject `k`.
pub(crate) fn publish_root_hub(k: &TcbArc<Kobject>, hub: &RootHub) {
    // The root hub's one configuration (`root_hub_descriptors`), nothing
    // while it is unconfigured.
    let busnum = hub.busnum;
    kobject_add_attr(k, "bmAttributes", move || {
        crate::usb_intf::root_hub(busnum)
            .and_then(|(r, _)| r.active_config().map(|c| format!("{:2x}\n", c[7])))
            .unwrap_or_default()
    });
    add_quirk_attrs(k, (hub.controller, 0, u64::from(hub.busnum)));
    // A USB 2 root hub runs at high speed, so it cannot do LTM; a USB 3
    // one reports the controller's LTC capability in its BOS
    // (`xhci_create_usb3x_bos_desc`). A USB 3.2 host's root hub runs two
    // lanes each way (`xhci_gen_setup`), every other one lane.
    let xhci = crate::xhci::controller_by_id(hub.controller);
    let ltm = hub.usb3 && xhci.as_ref().is_some_and(|c| c.ltm_capable());
    let lanes = if hub.usb3 && xhci.as_ref().is_some_and(|c| c.usb3_minor_rev() == 2) {
        2
    } else {
        1
    };
    kobject_add_attr(k, "ltm_capable", move || {
        String::from(if ltm { "yes\n" } else { "no\n" })
    });
    kobject_add_attr(k, "rx_lanes", move || format!("{lanes}\n"));
    kobject_add_attr(k, "tx_lanes", move || format!("{lanes}\n"));
    kobject_add_attr(k, "removable", || String::from("unknown\n"));
    crate::usb_authorization::publish_root_hub(k, hub);
    crate::usb_power::publish_root_hub(k, hub);
}

/// A device's kobject went away: forget its quirks.
pub(crate) fn unpublish_device(dev: &UsbDev) {
    crate::usb_quirks::forget((dev.controller, dev.slot, dev.generation));
    crate::usb_power::forget(dev);
}

#[doc(hidden)]
pub fn __reset_for_test() {
    crate::usb_quirks::__reset_devices_for_test();
}
