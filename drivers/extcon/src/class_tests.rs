// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the extcon class devices: numbering and layout, the `name`,
//! `state` and `cable.<i>` attributes, and the uevents that follow
//! registration, cable changes (`extcon_sync`) and removal.
//!
//! Expected values follow `drivers/extcon/extcon.c`.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::sysfs::{class_register, get_or_create_child, get_root, Kobject};
use narf_filesystem::uevent::{UeventAction, UeventEnv, UeventReader};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::typec::TypecConnector;
use narf_lib::tcb_arena::TcbArc;

/// Where the class devices these smokes create live.
const EXTCON_DEVICES: &str = "/devices/virtual/extcon/";

/// The uevents under `prefix` since the reader's last drain. The uevent
/// ring is global: other subsystems (a deferred PCI bind, a task another
/// CPU runs) can send events in the same window, so a smoke looks only at
/// its own devices'.
fn drain_under(events: &mut UeventReader, prefix: &str) -> Vec<UeventEnv> {
    let mut mine = Vec::new();
    loop {
        let batch = events.drain(64);
        if batch.is_empty() {
            return mine;
        }
        mine.extend(batch.into_iter().filter(|e| e.devpath.starts_with(prefix)));
    }
}

fn reset() {
    __reset_for_test();
    narf_filesystem::sysfs::__reset_for_test();
}

fn finish(r: Result<(), &'static str>) -> TestResult {
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn node(parts: &[&str]) -> Option<TcbArc<Kobject>> {
    let mut cur = get_root();
    for p in parts {
        cur = cur.get_child(p)?;
    }
    Some(cur)
}

fn virt(name: &str) -> Option<TcbArc<Kobject>> {
    node(&["devices", "virtual", "extcon", name])
}

fn extra<'a>(ev: &'a UeventEnv, key: &str) -> Option<&'a str> {
    ev.extras
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn show(n: &Kobject, attr: &str) -> Option<String> {
    n.attr_show(attr)
}

/// `extcon_dev_register`: the lowest free number, the virtual-device layout
/// and class link, an empty `uevent`, `KOBJ_ADD`, `name`, `state` and one
/// `cable.<i>` group per shown cable; `extcon_dev_unregister` sends
/// `KOBJ_REMOVE` and frees the number.
fn smoke_extcon_class_register_layout() -> TestResult {
    reset();
    let r = (|| {
        let mut events = UeventReader::new();
        let a = Arc::new(TypecConnector::new("extcon-cls-a"));
        register(a.clone());
        let dev = virt("extcon0").ok_or("extcon0 node missing")?;
        let class = class_register("extcon");
        if class.get_symlink("extcon0").as_deref() != Some("../../devices/virtual/extcon/extcon0")
            || dev.get_symlink("subsystem").as_deref() != Some("../../../../class/extcon")
            || dev.get_symlink("device").is_some()
            || show(&dev, "uevent").as_deref() != Some("")
        {
            return Err("extcon0 links or uevent wrong");
        }
        let added = drain_under(&mut events, EXTCON_DEVICES);
        if added.len() != 1
            || added[0].action != UeventAction::Add
            || added[0].devpath != "/devices/virtual/extcon/extcon0"
            || added[0].subsystem != "extcon"
        {
            return Err("KOBJ_ADD missing or wrong");
        }
        if show(&dev, "name").as_deref() != Some("extcon-cls-a\n")
            || show(&dev, "state").as_deref() != Some("USB=0\nUSB-HOST=0\nDP=0\nHEADPHONE=0\n")
        {
            return Err("name or state wrong");
        }
        let groups: Vec<String> = dev
            .child_names()
            .into_iter()
            .filter(|n| n.starts_with("cable."))
            .collect();
        let names: Vec<Option<String>> = (0..4)
            .map(|i| {
                dev.get_child(&alloc::format!("cable.{i}"))
                    .and_then(|g| show(&g, "name"))
            })
            .collect();
        if groups.len() != 4
            || names
                != [
                    Some(String::from("USB\n")),
                    Some(String::from("USB-HOST\n")),
                    Some(String::from("DP\n")),
                    Some(String::from("HEADPHONE\n")),
                ]
        {
            return Err("cable groups wrong");
        }

        let b = Arc::new(TypecConnector::new("extcon-cls-b"));
        register(b.clone());
        if virt("extcon1").is_none() {
            return Err("second device not extcon1");
        }
        // A second registration of the same object adds no device.
        register(a.clone());
        if virt("extcon2").is_some() {
            return Err("registering a device twice published it twice");
        }
        let _ = drain_under(&mut events, EXTCON_DEVICES);
        unregister(&*a);
        let removed = drain_under(&mut events, EXTCON_DEVICES);
        if removed.len() != 1
            || removed[0].action != UeventAction::Remove
            || removed[0].devpath != "/devices/virtual/extcon/extcon0"
            || virt("extcon0").is_some()
            || class.get_symlink("extcon0").is_some()
            || lookup("extcon-cls-a").is_some()
        {
            return Err("unregister left the device, link or registry entry");
        }
        let c = Arc::new(TypecConnector::new("extcon-cls-c"));
        register(c.clone());
        let reused = virt("extcon0").ok_or("freed number not reused")?;
        if show(&reused, "name").as_deref() != Some("extcon-cls-c\n") {
            return Err("reused number names the wrong device");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!(
    "drivers/extcon/extcon-class",
    smoke_extcon_class_register_layout
);

/// `extcon_sync`: one `KOBJ_CHANGE` per cable change with `NAME=` and the
/// whole `STATE=`; an unchanged state, a cable Linux cannot name and an
/// unregistered device send nothing.
fn smoke_extcon_class_sync_uevents() -> TestResult {
    reset();
    let r = (|| {
        let conn = Arc::new(TypecConnector::new("extcon-sync"));
        let stray = Arc::new(TypecConnector::new("extcon-stray"));
        register(conn.clone());
        let mut events = UeventReader::new();
        conn.update_cable_state(Cable::UsbHost, true);
        let changed = drain_under(&mut events, EXTCON_DEVICES);
        if changed.len() != 1
            || changed[0].action != UeventAction::Change
            || changed[0].devpath != "/devices/virtual/extcon/extcon0"
            || extra(&changed[0], "NAME") != Some("extcon-sync")
            || extra(&changed[0], "STATE") != Some("USB=0\nUSB-HOST=1\nDP=0\nHEADPHONE=0")
        {
            return Err("KOBJ_CHANGE with NAME/STATE missing or wrong");
        }
        let cable1 = virt("extcon0")
            .and_then(|d| d.get_child("cable.1"))
            .ok_or("cable.1 missing")?;
        if show(&cable1, "state").as_deref() != Some("1\n") {
            return Err("cable.1/state not updated");
        }
        conn.update_cable_state(Cable::UsbHost, true);
        conn.update_cable_state(Cable::ThunderboltDock, true);
        stray.update_cable_state(Cable::Usb, true);
        if !drain_under(&mut events, EXTCON_DEVICES).is_empty() {
            return Err("unchanged, unnamed or unregistered cable announced");
        }
        if !conn.cable_state(Cable::ThunderboltDock) {
            return Err("hidden cable lost its in-kernel state");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!(
    "drivers/extcon/extcon-class",
    smoke_extcon_class_sync_uevents
);

/// A device with a parent sits in the parent's `extcon/` glue directory
/// with a `device` link; unregistering removes the emptied glue directory.
fn smoke_extcon_class_parent_glue_dir() -> TestResult {
    reset();
    let r = (|| {
        let platform =
            get_or_create_child(&get_or_create_child(&get_root(), "devices"), "platform");
        let parent = get_or_create_child(&platform, "INT3496:00");
        let conn = Arc::new(TypecConnector::new("extcon-parented"));
        register_with_parent(conn.clone(), Some(parent.clone()));
        let dev = node(&["devices", "platform", "INT3496:00", "extcon", "extcon0"])
            .ok_or("extcon0 not in the parent's glue directory")?;
        if dev.get_symlink("device").as_deref() != Some("../../../INT3496:00")
            || class_register("extcon").get_symlink("extcon0").as_deref()
                != Some("../../devices/platform/INT3496:00/extcon/extcon0")
        {
            return Err("parented links wrong");
        }
        unregister(&*conn);
        if parent.get_child("extcon").is_some() {
            return Err("glue directory left behind");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!(
    "drivers/extcon/extcon-class",
    smoke_extcon_class_parent_glue_dir
);

/// Tests that clear `REGISTRY` directly or reset sysfs: the next
/// registration drops the stale device and takes `extcon0`, and
/// `republish_all` restores dropped nodes once.
fn smoke_extcon_class_stale_and_republish() -> TestResult {
    reset();
    let r = (|| {
        let old = Arc::new(TypecConnector::new("extcon-old"));
        register(old.clone());
        REGISTRY.lock().clear();
        let new = Arc::new(TypecConnector::new("extcon-new"));
        register(new.clone());
        let dev = virt("extcon0").ok_or("extcon0 missing")?;
        if show(&dev, "name").as_deref() != Some("extcon-new\n") || virt("extcon1").is_some() {
            return Err("stale device kept its number");
        }
        narf_filesystem::sysfs::__reset_for_test();
        republish_all();
        republish_all();
        let dev = virt("extcon0").ok_or("extcon0 not republished")?;
        let container = node(&["devices", "virtual", "extcon"]).ok_or("container missing")?;
        if show(&dev, "name").as_deref() != Some("extcon-new\n")
            || container.child_names().len() != 1
            || class_register("extcon").get_symlink("extcon0").is_none()
        {
            return Err("republish wrong or duplicated");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!(
    "drivers/extcon/extcon-class",
    smoke_extcon_class_stale_and_republish
);
