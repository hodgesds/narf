// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Builtin backend: AML + `narf-input` called directly.
//!
//! Registration is lazy: the namespace is walked once, and only
//! devices that exist get a notify subscription (and only a lid
//! gets its state primed). A machine with none of the three HIDs
//! allocates nothing and subscribes to nothing. This leaf is
//! additive to `drivers/platform/src/lid.rs` + `buttons.rs`, which
//! keep the power-service subscribers and the wakeup events —
//! both subscribe to the same notifies; this one only reports the
//! input events Linux would (`SW_LID`, `KEY_POWER`, `KEY_SLEEP`).
//! The lid additionally registers a `Lid Switch` evdev device
//! (Linux `drivers/acpi/button.c`): logind/libinput read `SW_LID`
//! from `/dev/input/event*`, not the global ring, so without the
//! node the switch is invisible to them (#4139). The fixed power
//! button already has its node in `power::button`; the
//! control-method buttons keep reporting through the ring here.

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_aml::eval::evaluate_method;
use narf_aml::find_all_devices_by_hid;
use narf_aml::sync::register_notify_handler_in_domain;
use narf_input::evdev::{self, DeviceCaps, DeviceNode};
use narf_input::{push_global, push_key, InputEvent, KeyCode, SwitchEvent};

use alloc::boxed::Box;
use alloc::sync::Arc;

use crate::defs::{Kind, KINDS};
use crate::driver::{self, Backend};

/// The registered `Lid Switch` evdev node, leaked to `'static` on
/// first registration (the device lives for the kernel's lifetime,
/// as in Linux; there is no ACPI lid hot-unplug path). 0 = none yet.
/// Allocation happens only when a lid device actually exists.
static LID_NODE: AtomicUsize = AtomicUsize::new(0);

/// The lid-switch input device, as `acpi_button_add` declares it:
/// name `Lid Switch`, phys `PNP0C0D/button/input0`, `BUS_HOST`,
/// `EV_SW` `SW_LID` (with `EV_SYN`). Product id is left 0 rather
/// than inventing an `ACPI_BUTTON_TYPE_*` value not verified here.
pub fn lid_switch_caps() -> DeviceCaps {
    let mut caps = DeviceCaps::new();
    caps.name = alloc::string::String::from("Lid Switch");
    caps.phys = alloc::string::String::from("PNP0C0D/button/input0");
    caps.id = evdev::InputId::new(evdev::bus::HOST, 0, 0, 0);
    caps.add_sw(crate::defs::SW_LID);
    caps
}

/// Register the `Lid Switch` evdev device (idempotent) and return
/// its node. Called only when a `PNP0C0D` device exists, so a
/// lidless machine allocates nothing.
pub fn register_lid_switch() -> &'static Arc<DeviceNode> {
    let existing = LID_NODE.load(Ordering::Acquire);
    if existing != 0 {
        // SAFETY: only ever stored from the leak below.
        return unsafe { &*(existing as *const Arc<DeviceNode>) };
    }
    let (_id, node) = evdev::ROUTER.register_device(lid_switch_caps());
    let leaked: &'static Arc<DeviceNode> = Box::leak(Box::new(node));
    match LID_NODE.compare_exchange(
        0,
        leaked as *const Arc<DeviceNode> as usize,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => leaked,
        // Lost a registration race: the winner's node is the one
        // reports go to; ours stays registered but unused (the
        // register() once-guard makes this unreachable in practice).
        // SAFETY: as above.
        Err(winner) => unsafe { &*(winner as *const Arc<DeviceNode>) },
    }
}

/// The registered lid node, if a lid was found at registration.
fn lid_node() -> Option<&'static Arc<DeviceNode>> {
    match LID_NODE.load(Ordering::Acquire) {
        0 => None,
        // SAFETY: only ever stored from the leak in register_lid_switch.
        ptr => Some(unsafe { &*(ptr as *const Arc<DeviceNode>) }),
    }
}

/// The builtin backend: direct kernel calls.
#[derive(Debug)]
pub struct BuiltinBackend;

impl Backend for BuiltinBackend {
    fn report_key(&self, code: u16, pressed: bool) -> Result<(), ()> {
        push_key(KeyCode::from_evdev(code), pressed);
        Ok(())
    }

    fn report_switch(&self, code: u16, on: bool) -> Result<(), ()> {
        push_global(InputEvent::Switch(SwitchEvent { code, on }));
        if let Some(node) = lid_node() {
            evdev::dispatch_sw_to_node(node, code, on);
        }
        Ok(())
    }

    fn read_lid_closed(&self, lid_path: &str) -> Option<bool> {
        let path = alloc::format!("{lid_path}._LID");
        match evaluate_method(&path, &[]).ok()?.as_integer() {
            0 => Some(true),
            1 => Some(false),
            _ => None,
        }
    }

    fn suspended(&self) -> bool {
        narf_aml::buttons::suspended()
    }
}

/// The single builtin backend instance.
static BACKEND: BuiltinBackend = BuiltinBackend;

/// Registration runs once, however many times the facade calls it.
static REGISTERED: AtomicBool = AtomicBool::new(false);

fn lid_notify(target: &str, value: u64) {
    driver::on_notify(&BACKEND, Kind::Lid, target, value);
}

fn power_notify(target: &str, value: u64) {
    driver::on_notify(&BACKEND, Kind::PowerButton, target, value);
}

fn sleep_notify(target: &str, value: u64) {
    driver::on_notify(&BACKEND, Kind::SleepButton, target, value);
}

/// Walk the namespace for the three HIDs, subscribe to each
/// device's notifies, and prime the lid switch with its boot-time
/// state so a consumer joining late reads the truth instead of
/// waiting for the first transition.
pub fn register() {
    if REGISTERED.swap(true, Ordering::AcqRel) {
        return;
    }
    for kind in KINDS {
        for dev in find_all_devices_by_hid(kind.hid()) {
            let handler: fn(&str, u64) = match kind {
                Kind::Lid => lid_notify,
                Kind::PowerButton => power_notify,
                Kind::SleepButton => sleep_notify,
            };
            register_notify_handler_in_domain(&dev.path, handler, narf_aml::DomainId::DRIVER_3);
            if kind == Kind::Lid {
                // Node first, then prime: the primed state must land
                // in the node's EVIOCGSW state, not just the ring.
                register_lid_switch();
                driver::refresh_lid(&BACKEND, &dev.path);
            }
        }
    }
}

/// `acpi_button_resume` for the lids: report what changed during the sleep.
pub fn resume_lids() {
    if !REGISTERED.load(Ordering::Acquire) {
        return;
    }
    for dev in find_all_devices_by_hid(Kind::Lid.hid()) {
        driver::refresh_lid(&BACKEND, &dev.path);
    }
}
