// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 2006-2010 Jiri Kosina
// Linux kernel credits: see LICENSES.md.

//! The battery of a mouse, keyboard or pen that reports its charge, as
//! `/sys/class/power_supply/hid-<uniq>-battery` below the HID device (Linux
//! `drivers/hid/hid-input.c`, `hidinput_setup_battery` and what goes with it;
//! adapted December 2026).
//!
//! LINUX-GAP: reading `capacity` answers with the last value known and asks
//! the device for the next, where Linux waits for the device.

use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicU8, Ordering};

use narf_filesystem::hidraw;
use narf_filesystem::sysfs::{
    class_glue, class_register, kobject_add_attr, kobject_add_fallible_attr,
    kobject_add_uevent_attr, kobject_emit_uevent, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;
use narf_hid::descriptor::{Field, FieldKind};
use narf_hid::quirks::{BUS_BLUETOOTH, BUS_USB};
use narf_input::hid_device::{HidDevice, HidInfo, ReportType};
use narf_lib::tcb_arena::TcbArc;

const DG_STYLUS: (u16, u16) = (0x0d, 0x20);

/// `HID_BATTERY_QUIRK_*`.
const PERCENT: u8 = 1 << 0;
const FEATURE: u8 = 1 << 1;
const IGNORE: u8 = 1 << 2;

/// `hid_battery_quirks`: bus, vendor, products.
const QUIRKS: &[(u16, u16, &[u16], u8)] = &[
    (
        BUS_BLUETOOTH,
        0x05ac,
        &[0x022c, 0x0239, 0x023a, 0x0255, 0x0256],
        PERCENT | FEATURE,
    ),
    (BUS_BLUETOOTH, 0x056e, &[0x0061], IGNORE),
    (BUS_USB, 0x05e0, &[0x1200], IGNORE),
    (BUS_BLUETOOTH, 0x0b05, &[0x8502], IGNORE),
    (BUS_BLUETOOTH, 0x046d, &[0xb309], IGNORE),
    (BUS_USB, 0x04f3, &[0x2706, 0x2544], IGNORE),
];

fn quirks_of(info: &HidInfo) -> u8 {
    QUIRKS
        .iter()
        .find(|(bus, vendor, products, _)| {
            *bus == info.bus
                && u32::from(*vendor) == info.vendor
                && products.iter().any(|p| u32::from(*p) == info.product)
        })
        .map_or(0, |&(.., quirks)| quirks)
}

// How the charge is known (`battery_status`).
const UNKNOWN: u8 = 0;
const QUERIED: u8 = 1;
const REPORTED: u8 = 2;

/// "Rate limit" for telling user space.
const TELL_EVERY_NS: u64 = 30_000_000_000;

/// The battery of one device.
pub(super) struct Battery {
    state: Arc<State>,
    /// The class device and the device it hangs off, if the HID device is in
    /// sysfs.
    place: Option<(TcbArc<Kobject>, TcbArc<Kobject>)>,
}

struct State {
    hid: Arc<HidDevice>,
    name: String,
    kind: ReportType,
    report_id: u8,
    min: i32,
    max: i32,
    /// The device can be asked for the charge.
    may_ask: bool,
    asking: AtomicBool,
    capacity: AtomicI32,
    known: AtomicU8,
    charging: AtomicBool,
    told: AtomicU64,
}

impl Battery {
    /// `hidinput_setup_battery`, for the field that has the charge.
    /// `percent` is whether it is a percentage whatever its range says, and
    /// `may_ask` whether the device takes requests for reports.
    pub(super) fn new(
        hid: &Arc<HidDevice>,
        field: &Field,
        percent: bool,
        may_ask: bool,
    ) -> Option<Self> {
        let info = hid.info();
        let quirks = quirks_of(info);
        if quirks & IGNORE != 0 {
            return None;
        }
        let (min, max) = if percent || quirks & PERCENT != 0 {
            (0, 100)
        } else {
            field.as_linux.logical_range
        };
        let feature = field.kind == FieldKind::Feature || quirks & FEATURE != 0;
        // "Stylus is normally not connected to the device and thus we can't
        // query the device and get meaningful battery strength."
        let of_pen = !feature && field.as_linux.physical == DG_STYLUS;
        let unique = if info.uniq.is_empty() {
            hid.sysfs_name()
        } else {
            // As kobject_set_name_vargs has it.
            info.uniq.replace('/', "!")
        };
        let state = Arc::new(State {
            hid: hid.clone(),
            name: format!("hid-{unique}-battery"),
            kind: if feature {
                ReportType::Feature
            } else {
                ReportType::Input
            },
            report_id: field.report_id,
            min,
            max,
            may_ask: may_ask && !of_pen,
            asking: AtomicBool::new(false),
            capacity: AtomicI32::new(0),
            known: AtomicU8::new(UNKNOWN),
            charging: AtomicBool::new(false),
            told: AtomicU64::new(0),
        });
        let place = hidraw::kobject_of(hid).and_then(|parent| {
            let node = class_glue::class_device_with_parent(&parent, "power_supply", &state.name)?;
            publish(&node, &state);
            Some((node, parent))
        });
        state.clone().ask();
        Some(Self { state, place })
    }

    /// `hidinput_update_battery`: the device reported `value`.
    pub(super) fn update(&self, value: i32) {
        let state = &self.state;
        if value == 0 || !(state.min..=state.max).contains(&value) {
            return;
        }
        let capacity = state.scaled(value);
        let before = state.capacity.swap(capacity, Ordering::Relaxed);
        let known = state.known.swap(REPORTED, Ordering::Relaxed);
        let now = narf_time::monotonic_ns();
        let due = now.saturating_sub(state.told.load(Ordering::Relaxed)) >= TELL_EVERY_NS;
        if known != REPORTED || before != capacity || due {
            state.told.store(now, Ordering::Relaxed);
            self.tell();
        }
    }

    /// `hidinput_set_battery_charge_status`.
    pub(super) fn set_charging(&self, on: bool) {
        self.state.charging.store(on, Ordering::Relaxed);
    }

    /// `power_supply_changed`.
    fn tell(&self) {
        if let Some((node, _)) = &self.place {
            kobject_emit_uevent(node, UeventAction::Change);
        }
    }
}

impl Drop for Battery {
    fn drop(&mut self) {
        if let Some((node, parent)) = &self.place {
            kobject_emit_uevent(node, UeventAction::Remove);
            class_register("power_supply").remove_symlink(&self.state.name);
            parent.remove_child("power_supply");
        }
    }
}

impl State {
    /// `hidinput_scale_battery_capacity`.
    fn scaled(&self, value: i32) -> i32 {
        if self.min < self.max && (self.min..=self.max).contains(&value) {
            let (value, min, max) = (i64::from(value), i64::from(self.min), i64::from(self.max));
            ((value - min) * 100 / (max - min)) as i32
        } else {
            value
        }
    }

    /// `hidinput_query_battery_capacity`, without waiting for it.
    fn ask(self: Arc<Self>) {
        if !self.may_ask
            || self.known.load(Ordering::Relaxed) == REPORTED
            || self.asking.swap(true, Ordering::AcqRel)
        {
            return;
        }
        // Built-in domain scoping (#4011 S4): DRIVER_3 ("input"), as
        // the other HID service tasks.
        narf_scheduler::spawn_in_domain(
            async move {
                let mut report = [0u8; 4];
                report[0] = self.report_id;
                let got = self
                    .hid
                    .transport()
                    .raw_request(self.report_id, &mut report, self.kind, false)
                    .await;
                if matches!(got, Ok(n) if n >= 2) && self.known.load(Ordering::Relaxed) != REPORTED
                {
                    self.capacity
                        .store(self.scaled(i32::from(report[1])), Ordering::Relaxed);
                    self.known.store(QUERIED, Ordering::Relaxed);
                }
                self.asking.store(false, Ordering::Release);
            },
            narf_lib::id::DomainId::DRIVER_3,
        );
    }

    /// `POWER_SUPPLY_PROP_CAPACITY`.
    fn capacity(self: Arc<Self>) -> Option<i32> {
        let known = self.known.load(Ordering::Relaxed) != UNKNOWN;
        let capacity = self.capacity.load(Ordering::Relaxed);
        self.ask();
        known.then_some(capacity)
    }

    /// `POWER_SUPPLY_PROP_STATUS`.
    fn status(&self) -> &'static str {
        if self.known.load(Ordering::Relaxed) == UNKNOWN {
            "Unknown"
        } else if self.charging.load(Ordering::Relaxed) {
            "Charging"
        } else {
            "Discharging"
        }
    }

    /// `power_supply_uevent`.
    fn uevent(self: Arc<Self>) -> String {
        let mut text = format!(
            "POWER_SUPPLY_NAME={}\nPOWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_PRESENT=1\n\
             POWER_SUPPLY_ONLINE=1\n",
            self.name
        );
        let (model, status) = (self.hid.info().name.clone(), self.status());
        if let Some(capacity) = self.capacity() {
            text += &format!("POWER_SUPPLY_CAPACITY={capacity}\n");
        }
        text += &format!(
            "POWER_SUPPLY_MODEL_NAME={model}\nPOWER_SUPPLY_STATUS={status}\n\
             POWER_SUPPLY_SCOPE=Device\n"
        );
        text
    }
}

/// `hidinput_battery_props`.
fn publish(node: &TcbArc<Kobject>, state: &Arc<State>) {
    fn with(state: &Weak<State>, show: impl FnOnce(Arc<State>) -> String) -> String {
        state.upgrade().map_or_else(String::new, show)
    }
    let weak = || Arc::downgrade(state);
    kobject_add_attr(node, "type", || String::from("Battery\n"));
    kobject_add_attr(node, "scope", || String::from("Device\n"));
    kobject_add_attr(node, "present", || String::from("1\n"));
    kobject_add_attr(node, "online", || String::from("1\n"));
    let of = weak();
    kobject_add_attr(node, "model_name", move || {
        with(&of, |state| format!("{}\n", state.hid.info().name))
    });
    let of = weak();
    kobject_add_attr(node, "status", move || {
        with(&of, |state| format!("{}\n", state.status()))
    });
    let of = weak();
    kobject_add_fallible_attr(node, "capacity", move || {
        of.upgrade()
            .and_then(State::capacity)
            .map(|capacity| format!("{capacity}\n"))
            .ok_or(FsError::NoData)
    });
    // `udevadm trigger` writes it, and what it reads is as of now.
    kobject_add_uevent_attr(node, String::new());
    let of = weak();
    kobject_add_attr(node, "uevent", move || with(&of, State::uevent));
    kobject_emit_uevent(node, UeventAction::Add);
}
