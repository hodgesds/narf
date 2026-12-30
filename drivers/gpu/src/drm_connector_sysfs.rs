// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DRM connector devices and hotplug uevents (Linux
//! `drivers/gpu/drm/drm_sysfs.c`, v7.4).
//!
//! Every connector of a card with a sysfs minor is a `drm_connector`
//! device below that minor, named `card<N>-<connector name>`
//! (`drm_sysfs_connector_add`):
//!
//! ```text
//! /sys/devices/<parent>/drm/card<N>/card<N>-DP-1/
//!     status        rw  connected|disconnected|unknown; writes detect|on|on-digital|off
//!     enabled       ro  enabled|disabled
//!     dpms          ro  On|Standby|Suspend|Off
//!     modes         ro  one probed mode name per line
//!     connector_id  ro  the KMS object id
//!     edid          bin the EDID blob as last probed (size 0, as Linux)
//!     uevent        DEVTYPE=drm_connector
//!     subsystem -> /sys/class/drm, device -> ../../card<N>
//! /sys/class/drm/card<N>-DP-1 -> ../../devices/<parent>/drm/card<N>/card<N>-DP-1
//! ```
//!
//! The files read the card's KMS state at each access through the DRM core
//! (`crate::drm::connector_state`): GETCONNECTOR and these files report the
//! same status, modes and EDID. The set of connector devices follows the
//! card's connectors: [`hpd_irq_event`] adds the devices of connectors a
//! driver published since and removes those it withdrew (an MST branch),
//! each with its `add`/`remove` uevent.
//!
//! Hotplug: [`hpd_irq_event`] is `drm_helper_hpd_irq_event`. A driver calls
//! it after it published what a hotplug pass detected; every unforced
//! connector whose status or EDID changed gets `drm_sysfs_connector_
//! hotplug_event` (`change`, `HOTPLUG=1`, `CONNECTOR=<id>`) on the card's
//! primary minor, and a changed connector set `drm_sysfs_hotplug_event`
//! (`HOTPLUG=1`). A `status` write reprobes through the driver's
//! `->detect` (`crate::drm::connector_detect`) and, when the status
//! changes, sends `HOTPLUG=1`, as the poll worker's delayed event does.
//!
//! `ddc` links the connector's DDC adapter (`connector->ddc`, which a
//! driver records with [`crate::drm_i2c::set_connector_ddc`]) when it has
//! one: the i915 GMBUS pin of an HDMI connector, the AUX channel adapter of
//! a DP connector. A connector without an I2C adapter has none, as on
//! Linux.
//!
//! Not created, as on Linux without the backing object: `typec_connector`
//! (no firmware-node component binding). `power/` is the generic
//! device-core group, which NARF does not give class devices.
//!
//! Card level: `/sys/class/drm/version` (`drm_sysfs_init`) and, on x86, a
//! minor's `boot_display` when its PCI parent is the boot display
//! (`boot_display_visible`, `video_is_primary_device`).

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::sysfs::{
    class_register, kobject_add_attr, kobject_add_bin_attr, kobject_add_fallible_attr,
    kobject_add_uevent_attr, kobject_add_writable_attr, kobject_emit_uevent,
    kobject_emit_uevent_env, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

use crate::drm::card::Card;
use crate::drm::connector_state::{mode_name, ConnectorForce};
use narf_lib::tcb_arena::TcbArc;

/// `CLASS_ATTR_STRING(version, ...)` in `drm_sysfs.c`.
const DRM_CLASS_VERSION: &str = "drm 1.1.0 20060810\n";

/// `PAGE_SIZE`, the bound of a sysfs show buffer (`modes_show`'s
/// `scnprintf` leaves room for the NUL).
const SHOW_BUF: usize = 4096;

/// `/sys/class/drm/version` (`drm_sysfs_init`'s class attribute).
pub(crate) fn add_class_attrs(class_drm: &Kobject) {
    kobject_add_attr(class_drm, "version", || String::from(DRM_CLASS_VERSION));
}

/// The minor's `card_dev_groups`: `boot_display` ("1") when the minor's
/// parent is the PCI display function the firmware framebuffer lives in
/// (`video_is_primary_device` with `screen_info`, which NARF records as
/// the boot framebuffer: `sysfb::parent_pci`). Only x86 has
/// `video_is_primary_device`; elsewhere it is false.
///
/// LINUX-GAP: without a firmware framebuffer Linux falls back to the VGA
/// arbiter's default device; NARF has no VGA arbiter, so no minor gets the
/// file then.
pub(crate) fn add_minor_attrs(kobj: &Kobject, parent: Option<narf_bus::PcieAddr>) {
    #[cfg(target_arch = "x86_64")]
    if parent.is_some() && parent == crate::sysfb::parent_pci() {
        kobject_add_attr(kobj, "boot_display", || String::from("1\n"));
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = (kobj, parent);
}

/// One connector device.
struct Node {
    card: u32,
    connector: u32,
    /// `card<N>-<connector name>`.
    name: String,
    /// The card minor it was created below.
    parent: TcbArc<Kobject>,
    kobj: TcbArc<Kobject>,
}

/// Every connector device, by card.
static NODES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Node>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Run `f` on card `card`'s KMS state, `ENODEV` when the card or the
/// connector is gone (the device is about to be removed).
fn with_connector<T>(
    card: u32,
    connector: u32,
    f: impl FnOnce(&mut Card) -> Option<T>,
) -> Result<T, FsError> {
    let state = crate::drm_registry::mode_state(card).ok_or(FsError::NoDevice)?;
    let mut state = state.lock();
    state.connector(connector).map_err(|_| FsError::NoDevice)?;
    f(&mut state).ok_or(FsError::NoDevice)
}

/// `modes_show`: each mode's name and a newline, cut off at the show
/// buffer as `scnprintf` cuts it.
fn render_modes(names: impl Iterator<Item = String>) -> String {
    let mut out = String::new();
    for name in names {
        let room = (SHOW_BUF - 1).saturating_sub(out.len());
        if room == 0 {
            break;
        }
        let line = format!("{name}\n");
        let mut end = line.len().min(room);
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&line[..end]);
    }
    out
}

/// The connectors card `card` publishes, as (id, device name). None when
/// the card is gone or has no KMS state.
fn wanted(card: u32) -> Vec<(u32, String)> {
    if !crate::drm_registry::is_present(card) {
        return Vec::new();
    }
    let Some(state) = crate::drm_registry::mode_state(card) else {
        return Vec::new();
    };
    let state = state.lock();
    state
        .connectors
        .iter()
        .map(|c| (c.id, format!("card{card}-{}", c.linux_name())))
        .collect()
}

/// `n` parent steps, as a relative-path prefix.
fn up(n: usize) -> String {
    "../".repeat(n)
}

/// `drm_sysfs_connector_add`: the device, its attribute group and links.
fn add_node(card: u32, connector: u32, name: String, parent: &TcbArc<Kobject>) -> Node {
    let kobj = Kobject::new_child(parent.clone(), name.clone());
    kobject_add_writable_attr(
        &kobj,
        "status",
        move || {
            with_connector(card, connector, |c| c.connector_reported_status(connector))
                .map(|s| format!("{}\n", s.linux_name()))
                .unwrap_or_default()
        },
        move |data: &[u8]| {
            let force = ConnectorForce::from_sysfs(data);
            // The force, the driver's ->detect (run without the card
            // lock) and the reprobe.
            if crate::drm::connector_detect::status_store(card, connector, force)? {
                hotplug_event(card);
            }
            force.map(|_| ()).ok_or(FsError::InvalidData)
        },
    );
    kobject_add_fallible_attr(&kobj, "enabled", move || {
        with_connector(card, connector, |c| {
            c.update_legacy_modeset_state();
            Some(if c.connector_enabled(connector) {
                "enabled\n"
            } else {
                "disabled\n"
            })
        })
        .map(String::from)
    });
    kobject_add_fallible_attr(&kobj, "dpms", move || {
        with_connector(card, connector, |c| {
            c.update_legacy_modeset_state();
            Some(format!("{}\n", c.connector_dpms(connector).linux_name()))
        })
    });
    kobject_add_fallible_attr(&kobj, "modes", move || {
        with_connector(card, connector, |c| {
            Some(render_modes(
                c.connector_probed_modes(connector).iter().map(mode_name),
            ))
        })
    });
    kobject_add_attr(&kobj, "connector_id", move || format!("{connector}\n"));
    kobject_add_bin_attr(
        &kobj,
        "edid",
        Arc::new(move |offset: usize, buf: &mut [u8]| {
            // drm_edid_connector_property_show: bytes from `offset`, none
            // past the end or without a blob.
            let edid = with_connector(card, connector, |c| c.connector_probed_edid(connector))
                .unwrap_or_default();
            let Some(rest) = edid.get(offset..) else {
                return 0;
            };
            let n = rest.len().min(buf.len());
            buf[..n].copy_from_slice(&rest[..n]);
            n
        }),
    );
    // dev_uevent: no devt, no driver; the device type's name.
    kobject_add_uevent_attr(&kobj, String::from("DEVTYPE=drm_connector\n"));
    link_ddc(&kobj, card, connector);
    // device_add_class_symlinks: `subsystem` to the class, `device` to the
    // parent minor, and the class entry.
    let full = kobj.path();
    let below_sys = full.strip_prefix("/sys/").unwrap_or(&full);
    let depth = below_sys.split('/').count();
    kobj.add_symlink("subsystem", format!("{}class/drm", up(depth)));
    kobj.add_symlink("device", format!("../../{}", parent.name()));
    class_register("drm").add_symlink(name.clone(), format!("../../{below_sys}"));
    Node {
        card,
        connector,
        name,
        parent: parent.clone(),
        kobj,
    }
}

/// `drm_sysfs_connector_add`'s `ddc` link: to the connector's DDC adapter
/// device, when it has one; none otherwise.
fn link_ddc(kobj: &TcbArc<Kobject>, card: u32, connector: u32) {
    kobj.remove_symlink("ddc");
    let Some(adapter) = crate::drm_i2c::connector_ddc(card, connector) else {
        return;
    };
    let Some(dir) = narf_drivers_i2c::i2c_dev::adapter_kobject(&adapter) else {
        return;
    };
    kobj.add_symlink(
        "ddc",
        crate::drm_dp_aux_dev::relative_link(&kobj.path(), &dir.path()),
    );
}

/// A connector's DDC adapter was recorded or went away: bring its device's
/// `ddc` link in line.
pub(crate) fn ddc_changed(card: u32, connector: u32) {
    let _scope = crate::domain::enter();
    let kobj = NODES
        .lock()
        .iter()
        .find(|n| n.card == card && n.connector == connector)
        .map(|n| n.kobj.clone());
    if let Some(kobj) = kobj {
        link_ddc(&kobj, card, connector);
    }
}

/// `drm_sysfs_connector_remove`: out of the tree and the class.
fn remove_node(node: &Node) {
    node.parent.remove_child(&node.name);
    class_register("drm").remove_symlink(&node.name);
}

/// Bring card `card`'s connector devices in line with its connectors: a
/// device for each connector of a card with a sysfs minor, none for a
/// connector gone or renamed, or a card unplugged or re-populated. Sends
/// each device's `add`/`remove` uevent. Returns whether any device came or
/// went.
fn sync_nodes(card: u32) -> bool {
    let _scope = crate::domain::enter();
    let parent = crate::drm_sysfs_bridge::card_node(card);
    let wanted = if parent.is_some() {
        wanted(card)
    } else {
        Vec::new()
    };
    let mut events: Vec<(TcbArc<Kobject>, UeventAction)> = Vec::new();
    {
        let mut nodes = NODES.lock();
        let mut i = 0;
        while i < nodes.len() {
            let node = &nodes[i];
            let live = parent
                .as_ref()
                .is_some_and(|p| TcbArc::ptr_eq(p, &node.parent));
            let keep = node.card != card
                || (live
                    && wanted
                        .iter()
                        .any(|(id, name)| *id == node.connector && *name == node.name));
            if keep {
                i += 1;
                continue;
            }
            let node = nodes.swap_remove(i);
            remove_node(&node);
            // A device below a minor since re-created went with the old
            // minor's tree: nothing for userspace to remove.
            if live {
                events.push((node.kobj, UeventAction::Remove));
            }
        }
        if let Some(parent) = parent {
            for (id, name) in wanted {
                if nodes
                    .iter()
                    .any(|n| n.card == card && (n.connector == id || n.name == name))
                {
                    continue;
                }
                let node = add_node(card, id, name, &parent);
                events.push((node.kobj.clone(), UeventAction::Add));
                nodes.push(node);
            }
        }
    }
    for (kobj, action) in &events {
        kobject_emit_uevent(kobj, *action);
    }
    !events.is_empty()
}

/// `drm_connector_register_all` for card `card`, once its primary minor
/// is in sysfs: the connector devices (with their `add` uevents), and the
/// core's record of each connector's current state, against which later
/// hotplug passes compare.
pub(crate) fn register_connectors(card: u32) {
    let _scope = crate::domain::enter();
    sync_nodes(card);
    if let Some(state) = crate::drm_registry::mode_state(card) {
        let mut state = state.lock();
        state.update_legacy_modeset_state();
        let _ = state.check_connectors_changed();
    }
}

/// `drm_connector_unregister` for every connector of card `card` (its
/// minor is going away).
pub(crate) fn remove_connectors(card: u32) {
    let _scope = crate::domain::enter();
    let gone: Vec<Node> = {
        let mut nodes = NODES.lock();
        let mut gone = Vec::new();
        let mut i = 0;
        while i < nodes.len() {
            if nodes[i].card == card {
                gone.push(nodes.swap_remove(i));
            } else {
                i += 1;
            }
        }
        gone
    };
    for node in &gone {
        remove_node(node);
        kobject_emit_uevent(&node.kobj, UeventAction::Remove);
    }
}

/// A `change` uevent on card `card`'s primary minor carrying `env` before
/// the minor's own variables (`kobject_uevent_env` on
/// `dev->primary->kdev`). `false`, sending nothing, for a card without a
/// sysfs minor.
fn card_change_event(card: u32, env: &[(&str, &str)]) -> bool {
    let Some(kobj) = crate::drm_sysfs_bridge::card_node(card) else {
        return false;
    };
    kobject_emit_uevent_env(&kobj, UeventAction::Change, env);
    true
}

/// `drm_sysfs_hotplug_event`: `change` with `HOTPLUG=1` on card `card`.
pub fn hotplug_event(card: u32) -> bool {
    card_change_event(card, &[("HOTPLUG", "1")])
}

/// `drm_sysfs_connector_hotplug_event`: `change` with `HOTPLUG=1` and
/// `CONNECTOR=<id>` on card `card`.
pub fn connector_hotplug_event(card: u32, connector: u32) -> bool {
    let id = format!("{connector}");
    card_change_event(card, &[("HOTPLUG", "1"), ("CONNECTOR", &id)])
}

/// `drm_helper_hpd_irq_event` for card `card`, called by a driver after
/// it published a hotplug pass (outside the card lock): connector devices
/// follow the connector set; each unforced connector whose status or EDID
/// changed since the last pass gets its connector hotplug uevent; a
/// changed connector set gets `HOTPLUG=1`. Returns whether anything
/// changed.
#[inline(never)]
pub fn hpd_irq_event(card: u32) -> bool {
    let _scope = crate::domain::enter();
    let devices_changed = sync_nodes(card);
    let changed = match crate::drm_registry::mode_state(card) {
        Some(state) => {
            let mut state = state.lock();
            state.update_legacy_modeset_state();
            state.check_connectors_changed()
        }
        None => Vec::new(),
    };
    for &connector in &changed {
        connector_hotplug_event(card, connector);
    }
    if devices_changed {
        hotplug_event(card);
    }
    devices_changed || !changed.is_empty()
}

#[cfg(feature = "kernel-test")]
#[path = "drm_connector_sysfs_tests.rs"]
mod tests;
