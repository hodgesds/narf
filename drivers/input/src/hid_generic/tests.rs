// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! hid-generic from a report descriptor and raw reports to the events a
//! client of the node reads, and back to the LED report. What is expected is
//! what Linux `drivers/hid/hid-input.c` makes of the same bytes. Event codes
//! are written out from `include/uapi/linux/input-event-codes.h`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_filesystem::devfs_uhid::UhidFile;
use narf_filesystem::{hidraw, sysfs, wait_sync, FileOps, FsError};
use narf_hid::quirks;
use narf_input::evdev::{
    led, DeviceId, EvdevEvent, EventType, InputId, KeymapSelector, Reader, ROUTER,
};
use narf_input::hid_device::{self, HidDevice, HidInfo, HidIoError, HidTransport, ReportType};
use narf_input::{abs, btn, Modifiers};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

type Record = (u16, u16, i32);

const EV_KEY: u16 = 1;
const EV_REL: u16 = 2;
const EV_ABS: u16 = 3;
const EV_MSC: u16 = 4;
const EV_LED: u16 = 0x11;
const EV_REP: u16 = 0x14;
const MSC_SCAN: u16 = 4;
const SYN: Record = (0, 0, 0);
const BUS_USB: u16 = 3;
const BUS_BLUETOOTH: u16 = 5;

const fn scan(usage: i32) -> Record {
    (EV_MSC, MSC_SCAN, usage)
}

/// The boot keyboard of the HID specification, appendix B.1. `id` puts a
/// Report ID in.
fn keyboard(id: Option<u8>) -> Vec<u8> {
    let mut descriptor = vec![0x05, 0x01, 0x09, 0x06, 0xa1, 0x01];
    if let Some(id) = id {
        descriptor.extend_from_slice(&[0x85, id]);
    }
    descriptor.extend_from_slice(&[
        // Eight modifiers.
        0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81,
        0x02, // A reserved byte.
        0x95, 0x01, 0x75, 0x08, 0x81, 0x01, // Five LEDs and three bits of padding.
        0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, 0x95, 0x01, 0x75,
        0x03, 0x91, 0x01, // Six keys.
        0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x26, 0xff, 0x00, 0x05, 0x07, 0x19, 0x00, 0x29, 0xff,
        0x81, 0x00, 0xc0,
    ]);
    descriptor
}

/// Three buttons, X, Y and a wheel.
fn mouse(id: Option<u8>) -> Vec<u8> {
    let mut descriptor = vec![0x05, 0x01, 0x09, 0x02, 0xa1, 0x01];
    if let Some(id) = id {
        descriptor.extend_from_slice(&[0x85, id]);
    }
    descriptor.extend_from_slice(&[
        0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95,
        0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30,
        0x09, 0x31, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x03, 0x81, 0x06, 0xc0,
        0xc0,
    ]);
    descriptor
}

/// One consumer usage of 16 bits, report 2.
const CONSUMER: &[u8] = &[
    0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x85, 0x02, 0x15, 0x00, 0x26, 0xff, 0x03, 0x19, 0x00, 0x2a,
    0xff, 0x03, 0x75, 0x10, 0x95, 0x01, 0x81, 0x00, 0xc0,
];

/// Eight buttons, a hat with a null state, X and Y.
const GAMEPAD: &[u8] = &[
    0x05, 0x01, 0x09, 0x05, 0xa1, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x08, 0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x05, 0x01, 0x09, 0x39, 0x15, 0x00, 0x25, 0x07, 0x35, 0x00,
    0x46, 0x3b, 0x01, 0x65, 0x14, 0x75, 0x04, 0x95, 0x01, 0x81, 0x42, 0x75, 0x04, 0x95, 0x01, 0x81,
    0x03, 0x45, 0x00, 0x65, 0x00, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
    0x95, 0x02, 0x81, 0x02, 0xc0,
];

/// Two contacts, each a tip switch, an id, X and Y, and their count.
fn touchscreen() -> Vec<u8> {
    let mut descriptor = vec![0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, 0x01];
    for _ in 0..2 {
        descriptor.extend_from_slice(&[
            0x05, 0x0d, 0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01,
            0x95, 0x01, 0x81, 0x02, 0x95, 0x07, 0x81, 0x03, 0x09, 0x51, 0x25, 0x0f, 0x75, 0x08,
            0x95, 0x01, 0x81, 0x02, 0x05, 0x01, 0x09, 0x30, 0x26, 0xff, 0x0f, 0x75, 0x10, 0x81,
            0x02, 0x09, 0x31, 0x81, 0x02, 0xc0,
        ]);
    }
    descriptor.extend_from_slice(&[
        0x05, 0x0d, 0x09, 0x54, 0x25, 0x02, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02, 0xc0,
    ]);
    descriptor
}

/// What the device's transport was asked for.
#[derive(Debug, Default)]
struct Asked {
    outputs: Vec<Vec<u8>>,
    /// Feature reports it was given.
    set: Vec<Vec<u8>>,
    open: bool,
}

/// What the device is like to talk to.
#[derive(Clone, Debug, Default)]
struct Manner {
    /// `HID_QUIRK_*`.
    quirks: u32,
    /// The reports it answers with and takes, id first. Any other request
    /// fails.
    reports: Vec<Vec<u8>>,
}

#[derive(Debug)]
struct Wire(IrqSafeSpinLock<Asked>, Manner);

#[async_trait]
impl HidTransport for Wire {
    async fn output_report(&self, data: &[u8]) -> Result<usize, HidIoError> {
        self.0.lock().outputs.push(data.to_vec());
        Ok(data.len())
    }

    async fn raw_request(
        &self,
        id: u8,
        buf: &mut [u8],
        _kind: ReportType,
        set: bool,
    ) -> Result<usize, HidIoError> {
        let known = self.1.reports.iter().find(|report| report[0] == id);
        let known = known.ok_or(HidIoError::Io)?;
        if set {
            self.0.lock().set.push(buf.to_vec());
            return Ok(buf.len());
        }
        let n = known.len().min(buf.len());
        buf[..n].copy_from_slice(&known[..n]);
        Ok(n)
    }

    fn quirks(&self) -> u32 {
        self.1.quirks
    }

    fn open(&self) {
        self.0.lock().open = true;
    }

    fn close(&self) {
        self.0.lock().open = false;
    }
}

/// A device the driver has taken.
struct Rig {
    wire: Arc<Wire>,
    hid: Arc<HidDevice>,
    nodes: Vec<DeviceId>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        hid_device::unregister(&self.hid);
    }
}

/// Device `vendor`:`product`.
fn device(vendor: u32, product: u32, report_descriptor: Vec<u8>) -> HidInfo {
    HidInfo {
        bus: BUS_BLUETOOTH,
        vendor,
        product,
        version: 1,
        name: String::from("Rig"),
        report_descriptor,
        ..HidInfo::default()
    }
}

/// Let what was spawned run.
fn settle() {
    for _ in 0..16 {
        narf_scheduler::poll_one_round();
    }
}

impl Rig {
    fn new(report_descriptor: Vec<u8>) -> Self {
        Self::of(device(0x1234, 0x5678, report_descriptor), Manner::default())
    }

    fn of(info: HidInfo, manner: Manner) -> Self {
        hid_device::set_probe(super::probe);
        let wire = Arc::new(Wire(IrqSafeSpinLock::new(Asked::default()), manner));
        let before = ROUTER.device_ids();
        let hid = hid_device::register(info, wire.clone());
        hid.bind();
        let nodes = ROUTER
            .device_ids()
            .into_iter()
            .filter(|id| !before.contains(id))
            .collect();
        Self { wire, hid, nodes }
    }

    fn client(&self, node: usize) -> Result<Reader, &'static str> {
        let id = *self.nodes.get(node).ok_or("a node is missing")?;
        ROUTER.open_reader(id).ok_or("the node does not open")
    }

    /// What `client` reads after `report`.
    fn after(&self, client: &Reader, report: &[u8]) -> Vec<Record> {
        self.hid.report_in(report);
        read(client)
    }
}

fn read(client: &Reader) -> Vec<Record> {
    core::iter::from_fn(|| client.poll_event())
        .map(|ev| (ev.type_ as u16, ev.code, ev.value))
        .collect()
}

fn run(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    match body() {
        Ok(()) => TestResult::Pass,
        Err(what) => TestResult::Fail(what),
    }
}

fn check(holds: bool, what: &'static str) -> Result<(), &'static str> {
    holds.then_some(()).ok_or(what)
}

fn smoke_hid_generic_keyboard_types() -> TestResult {
    run(|| {
        let rig = Rig::new(keyboard(None));
        check(rig.nodes.len() == 1, "one application is one node")?;
        let client = rig.client(0)?;
        let caps = &client.node().caps;
        check(
            caps.name == "Rig" && caps.id == InputId::new(BUS_BLUETOOTH, 0x1234, 0x5678, 1),
            "the node has the device's identity",
        )?;
        for type_ in [EV_KEY, EV_MSC, EV_LED, EV_REP] {
            check(caps.evbit & (1 << type_) != 0, "a keyboard's event types")?;
        }
        // KEY_A, KEY_LEFTSHIFT, KEY_F24; no mouse button.
        check(
            [30, 42, 194].iter().all(|&code| caps.keybit.get(code)) && !caps.keybit.get(0x110),
            "a keyboard's keys",
        )?;
        check(
            rig.after(&client, &[0x02, 0, 0x04, 0, 0, 0, 0, 0])
                == [
                    scan(0x7_00e1),
                    (EV_KEY, 42, 1),
                    scan(0x7_0004),
                    (EV_KEY, 30, 1),
                    SYN,
                ],
            "Shift and A down",
        )?;
        check(
            rig.after(&client, &[0x02, 0, 0x04, 0, 0, 0, 0, 0])
                .is_empty(),
            "the same report again says nothing",
        )?;
        // B joins and A moves to the second place.
        check(
            rig.after(&client, &[0x02, 0, 0x05, 0x04, 0, 0, 0, 0])
                == [scan(0x7_0005), (EV_KEY, 48, 1), SYN],
            "a key that moved within the report is not a new press",
        )?;
        // ErrorRollOver in every place: the modifiers still count.
        check(
            rig.after(&client, &[0x00, 0, 1, 1, 1, 1, 1, 1])
                == [scan(0x7_00e1), (EV_KEY, 42, 0), SYN],
            "too many keys leave the pressed ones alone",
        )?;
        check(
            rig.after(&client, &[0; 8])
                == [
                    scan(0x7_0005),
                    (EV_KEY, 48, 0),
                    scan(0x7_0004),
                    (EV_KEY, 30, 0),
                    SYN,
                ],
            "both keys up",
        )?;
        // A and B, then C alone: place by place, as Linux goes.
        let _ = rig.after(&client, &[0, 0, 0x04, 0x05, 0, 0, 0, 0]);
        check(
            rig.after(&client, &[0, 0, 0x06, 0, 0, 0, 0, 0])
                == [
                    scan(0x7_0004),
                    (EV_KEY, 30, 0),
                    scan(0x7_0006),
                    (EV_KEY, 46, 1),
                    scan(0x7_0005),
                    (EV_KEY, 48, 0),
                    SYN,
                ],
            "one key for two",
        )?;
        let _ = rig.after(&client, &[0; 8]);
        // Bytes a report lacks are zeros.
        check(
            rig.after(&client, &[0x01]) == [scan(0x7_00e0), (EV_KEY, 29, 1), SYN],
            "a short report",
        )?;
        check(
            rig.after(&client, &[0; 8]) == [scan(0x7_00e0), (EV_KEY, 29, 0), SYN],
            "Control up",
        )
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_generic_keyboard_types
);

fn smoke_hid_generic_remapped_key() -> TestResult {
    run(|| {
        let rig = Rig::new(keyboard(None));
        let client = rig.client(0)?;
        // CapsLock is Control, as udev's hwdb writes it: by scancode.
        check(
            client
                .node()
                .set_keycode(KeymapSelector::Scancode(0x7_0039), 29),
            "EVIOCSKEYCODE by usage",
        )?;
        check(
            rig.after(&client, &[0, 0, 0x39, 0, 0, 0, 0, 0])
                == [scan(0x7_0039), (EV_KEY, 29, 1), SYN],
            "the key has its new code",
        )?;
        // The real Control stays up all the while, which releases nothing.
        check(
            rig.after(&client, &[0, 0, 0x39, 0x06, 0, 0, 0, 0])
                == [scan(0x7_0006), (EV_KEY, 46, 1), SYN],
            "Control and C",
        )?;
        check(
            rig.after(&client, &[0, 0, 0x39, 0, 0, 0, 0, 0])
                == [scan(0x7_0006), (EV_KEY, 46, 0), SYN],
            "C up",
        )?;
        check(
            rig.after(&client, &[0; 8]) == [scan(0x7_0039), (EV_KEY, 29, 0), SYN],
            "and is released under it",
        )
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_generic_remapped_key);

fn smoke_hid_generic_unplugged_with_shift_down() -> TestResult {
    run(|| {
        narf_input::__reset_modifiers_for_test();
        let rig = Rig::new(keyboard(None));
        rig.hid.report_in(&[0x02, 0, 0, 0, 0, 0, 0, 0]);
        let down = narf_input::current_modifiers().contains(Modifiers::SHIFT);
        drop(rig);
        let after = narf_input::current_modifiers();
        narf_input::__reset_modifiers_for_test();
        check(down, "the console sees Shift")?;
        check(
            !after.contains(Modifiers::SHIFT),
            "Shift does not outlive its keyboard",
        )
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_generic_unplugged_with_shift_down
);

fn smoke_hid_generic_mouse_moves() -> TestResult {
    run(|| {
        let rig = Rig::new(mouse(None));
        let client = rig.client(0)?;
        check(
            rig.after(&client, &[0x01, 5, 0xfd, 1])
                == [
                    scan(0x9_0001),
                    (EV_KEY, 0x110, 1),
                    (EV_REL, 0, 5),
                    (EV_REL, 1, -3),
                    // REL_WHEEL and REL_WHEEL_HI_RES.
                    (EV_REL, 8, 1),
                    (EV_REL, 11, 120),
                    SYN,
                ],
            "button, motion and wheel in one frame",
        )?;
        check(
            rig.after(&client, &[0x01, 5, 0, 0]) == [(EV_REL, 0, 5), SYN],
            "the same motion again is motion, and no motion is no event",
        )?;
        check(
            rig.after(&client, &[0; 4]) == [scan(0x9_0001), (EV_KEY, 0x110, 0), SYN],
            "button up",
        )
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_generic_mouse_moves);

fn smoke_hid_generic_gamepad() -> TestResult {
    run(|| {
        let rig = Rig::new(GAMEPAD.to_vec());
        let client = rig.client(0)?;
        let caps = &client.node().caps;
        // BTN_SOUTH and BTN_TR, the first and the last of eight buttons.
        check(
            caps.keybit.get(0x130) && caps.keybit.get(0x137) && !caps.keybit.get(0x120),
            "a game pad's buttons",
        )?;
        let axis = caps.abs_info(abs::ABS_X).ok_or("no ABS_X")?;
        check(
            (axis.min, axis.max, axis.fuzz, axis.flat) == (0, 255, 0, 15),
            "a game pad's axis has a dead zone",
        )?;
        let hat = caps.abs_info(abs::ABS_HAT0Y).ok_or("no ABS_HAT0Y")?;
        check((hat.min, hat.max) == (-1, 1), "the hat is two axes")?;
        check(
            rig.after(&client, &[0x01, 2, 200, 128])
                == [
                    scan(0x9_0001),
                    (EV_KEY, 0x130, 1),
                    (EV_ABS, abs::ABS_HAT0X, 1),
                    (EV_ABS, abs::ABS_X, 200),
                    (EV_ABS, abs::ABS_Y, 128),
                    SYN,
                ],
            "a button, the hat to the right and the stick",
        )?;
        check(
            rig.after(&client, &[0x01, 5, 200, 128])
                == [
                    (EV_ABS, abs::ABS_HAT0X, -1),
                    (EV_ABS, abs::ABS_HAT0Y, 1),
                    SYN,
                ],
            "the hat down and to the left",
        )?;
        check(
            rig.after(&client, &[0, 8, 200, 128])
                == [
                    scan(0x9_0001),
                    (EV_KEY, 0x130, 0),
                    (EV_ABS, abs::ABS_HAT0X, 0),
                    (EV_ABS, abs::ABS_HAT0Y, 0),
                    SYN,
                ],
            "the hat's null state is the centre",
        )
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_generic_gamepad);

fn smoke_hid_generic_nodes_by_application() -> TestResult {
    run(|| {
        let mut descriptor = keyboard(Some(1));
        descriptor.extend_from_slice(CONSUMER);
        descriptor.extend_from_slice(&mouse(Some(3)));
        let rig = Rig::new(descriptor);
        check(
            rig.nodes.len() == 2,
            "the mouse is its own node, the media keys are the keyboard's",
        )?;
        let (keys, pointer) = (rig.client(0)?, rig.client(1)?);
        check(
            keys.node().caps.name == "Rig Keyboard" && pointer.node().caps.name == "Rig Mouse",
            "the nodes are named for their applications",
        )?;
        // KEY_VOLUMEUP.
        check(
            rig.after(&keys, &[2, 0xe9, 0]) == [scan(0xc_00e9), (EV_KEY, 115, 1), SYN],
            "a media key",
        )?;
        check(
            rig.after(&keys, &[2, 0, 0]) == [scan(0xc_00e9), (EV_KEY, 115, 0), SYN],
            "a media key up",
        )?;
        check(read(&pointer).is_empty(), "none of it reaches the mouse")?;
        check(
            rig.after(&pointer, &[3, 0, 1, 0, 0]) == [(EV_REL, 0, 1), SYN],
            "report 3 is the mouse's",
        )?;
        check(
            rig.after(&keys, &[9, 1, 2, 3]).is_empty() && read(&pointer).is_empty(),
            "a report the descriptor does not have",
        )
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_generic_nodes_by_application
);

fn smoke_hid_generic_touchscreen() -> TestResult {
    run(|| {
        let rig = Rig::new(touchscreen());
        check(rig.nodes.len() == 1, "a touch screen is one node")?;
        let client = rig.client(0)?;
        let caps = &client.node().caps;
        check(
            caps.absbit.get(abs::ABS_MT_SLOT) && caps.absbit.get(abs::ABS_MT_POSITION_X),
            "a touch screen has contacts",
        )?;
        // One finger with id 5 at (0x123, 0x456).
        let mut report = [0u8; 14];
        report[0] = 1;
        report[1..7].copy_from_slice(&[1, 5, 0x23, 0x01, 0x56, 0x04]);
        report[13] = 1;
        let events = rig.after(&client, &report);
        check(
            events.contains(&(EV_ABS, abs::ABS_MT_POSITION_X, 0x123))
                && events.contains(&(EV_ABS, abs::ABS_MT_POSITION_Y, 0x456))
                && events.last() == Some(&SYN),
            "a finger goes down",
        )?;
        report[1] = 0;
        check(
            rig.after(&client, &report)
                .contains(&(EV_ABS, abs::ABS_MT_TRACKING_ID, -1)),
            "and lifts",
        )
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_generic_touchscreen);

/// A finger with its switches in one item and its coordinates in another,
/// 16 bits unsigned, and no contact count.
fn smoke_hid_generic_packed_touchscreen() -> TestResult {
    run(|| {
        let rig = Rig::new(vec![
            0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x09, 0x22, 0xa1, 0x02, 0x09, 0x32, 0x09, 0x42,
            0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x02, 0x81, 0x02, 0x95, 0x06, 0x81, 0x03,
            0x09, 0x51, 0x25, 0x0f, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02, 0x05, 0x01, 0x09, 0x30,
            0x09, 0x31, 0x26, 0xff, 0xff, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0xc0, 0xc0,
        ]);
        let client = rig.client(0)?;
        let axis = client.node().caps.abs_info(abs::ABS_MT_POSITION_Y);
        check(
            axis.is_some_and(|axis| (axis.min, axis.max) == (0, 0xffff)),
            "the range of Y",
        )?;
        let events = rig.after(&client, &[0x03, 5, 0x00, 0xff, 0x02, 0x01]);
        check(
            events.contains(&(EV_ABS, abs::ABS_MT_POSITION_X, 0xff00))
                && events.contains(&(EV_ABS, abs::ABS_MT_POSITION_Y, 0x0102)),
            "a finger goes down",
        )?;
        check(
            rig.after(&client, &[0x00, 5, 0x00, 0xff, 0x02, 0x01])
                .contains(&(EV_ABS, abs::ABS_MT_TRACKING_ID, -1)),
            "and lifts",
        )
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_generic_packed_touchscreen
);

/// Two fingers of a Win8 screen, each with Confidence in an item of its own
/// ahead of the tip switch, padding that says it is Confidence too, and with
/// X and Y twice: where it is touched and the centre of the contact.
fn smoke_hid_generic_touch_and_centre() -> TestResult {
    run(|| {
        let mut descriptor = vec![0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, 0x01];
        for _ in 0..2 {
            descriptor.extend_from_slice(&[
                0x05, 0x0d, 0x09, 0x22, 0xa1, 0x02, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01,
                0x09, 0x47, 0x81, 0x02, 0x09, 0x42, 0x81, 0x02, 0x09, 0x47, 0x95, 0x06, 0x81, 0x03,
                0x09, 0x51, 0x25, 0x0f, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02, 0x05, 0x01, 0x26, 0xff,
                0x0f, 0x75, 0x10, 0x95, 0x02, 0x09, 0x30, 0x81, 0x02, 0x09, 0x31, 0x81, 0x02, 0xc0,
            ]);
        }
        descriptor.extend_from_slice(&[
            0x05, 0x0d, 0x09, 0x54, 0x25, 0x02, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
            // The feature that says Win8: 256 bytes of vendor usage 0xc5.
            0x85, 0x44, 0x06, 0x00, 0xff, 0x09, 0xc5, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
            0x96, 0x00, 0x01, 0xb1, 0x02, 0xc0,
        ]);
        let rig = Rig::new(descriptor);
        let client = rig.client(0)?;
        let mut report = [0u8; 22];
        report[..11].copy_from_slice(&[1, 0x03, 5, 0x23, 1, 0x30, 1, 0x56, 4, 0x60, 4]);
        report[21] = 1;
        let palm = (EV_ABS, abs::ABS_MT_TOOL_TYPE, 2);
        let events = rig.after(&client, &report);
        check(
            events.contains(&(EV_ABS, abs::ABS_MT_POSITION_X, 0x123))
                && events.contains(&(EV_ABS, abs::ABS_MT_POSITION_Y, 0x456)),
            "where it is touched",
        )?;
        check(!events.contains(&palm), "with its own confidence")?;
        report[1] = 0x02;
        check(rig.after(&client, &report).contains(&palm), "and without")
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_generic_touch_and_centre
);

fn smoke_hid_generic_no_input() -> TestResult {
    run(|| {
        // A vendor collection of 8 bytes in and out: nothing for evdev.
        let rig = Rig::new(vec![
            0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00,
            0x75, 0x08, 0x95, 0x08, 0x81, 0x02, 0x09, 0x01, 0x91, 0x02, 0xc0,
        ]);
        check(rig.nodes.is_empty(), "a vendor device has no node")
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_generic_no_input);

/// Descriptors that ask for more than there is, or for nothing at all.
fn smoke_hid_generic_odd_descriptors() -> TestResult {
    run(|| {
        // A keyboard key, and an LED of no bits.
        let rig = Rig::new(vec![
            0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x09, 0x53, 0x15, 0x00, 0x25, 0x01,
            0x75, 0x08, 0x95, 0x01, 0x81, 0x02, 0x05, 0x08, 0x09, 0x01, 0x75, 0x00, 0x95, 0x01,
            0x91, 0x02, 0xc0,
        ]);
        let client = rig.client(0)?;
        check(!client.node().caps.ledbit.get(led::LED_NUML), "no LED")?;
        // NumLock, which turns one on.
        rig.hid.report_in(&[1]);
        rig.hid.report_in(&[0]);
        set_led(&client, led::LED_NUML, 1);
        for _ in 0..8 {
            narf_scheduler::poll_one_round();
        }
        narf_input::__reset_modifiers_for_test();
        check(rig.wire.0.lock().outputs.is_empty(), "nothing to send")?;
        drop(client);

        // A keyboard whose Usage Page comes after its usage.
        let mut late = keyboard(None);
        late[..4].copy_from_slice(&[0x09, 0x06, 0x05, 0x01]);
        let rig = Rig::new(late);
        check(
            rig.nodes.len() == 1 && rig.client(0)?.node().caps.keybit.get(30),
            "the page counts for the usage before it",
        )?;

        // Game pad buttons 0xff00 to 0xffff.
        let rig = Rig::new(vec![
            0x05, 0x01, 0x09, 0x05, 0xa1, 0x01, 0x05, 0x09, 0x1a, 0x00, 0xff, 0x2a, 0xff, 0xff,
            0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x10, 0x81, 0x02, 0xc0,
        ]);
        check(rig.nodes.is_empty(), "no button has such a code")?;

        // Logitech's HID++ collection beside a mouse.
        let mut receiver = mouse(Some(3));
        receiver.extend_from_slice(&[
            0x06, 0x43, 0xff, 0x0a, 0x02, 0x02, 0xa1, 0x01, 0x85, 0x11, 0x75, 0x08, 0x95, 0x13,
            0x15, 0x00, 0x26, 0xff, 0x00, 0x09, 0x02, 0x81, 0x00, 0xc0,
        ]);
        check(
            Rig::new(receiver).nodes.len() == 1,
            "a vendor collection has no node",
        )
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_generic_odd_descriptors
);

/// Usages in several ranges, and maxima that look negative.
fn smoke_hid_generic_descriptor_as_linux_reads_it() -> TestResult {
    run(|| {
        // Buttons 1 to 3 and 5 to 6, with their page after them, and X from
        // 0 to 255.
        let rig = Rig::new(vec![
            0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x19, 0x01, 0x29, 0x03, 0x19, 0x05, 0x29, 0x06,
            0x05, 0x09, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x05, 0x81, 0x02, 0x75, 0x03,
            0x95, 0x01, 0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x25, 0xff, 0x75, 0x08, 0x81, 0x02,
            0xc0,
        ]);
        let client = rig.client(0)?;
        let caps = &client.node().caps;
        check(
            [0x110, 0x111, 0x112, 0x114, 0x115]
                .iter()
                .all(|&code| caps.keybit.get(code))
                && !caps.keybit.get(0x113),
            "both ranges are buttons",
        )?;
        let axis = caps.abs_info(abs::ABS_X).ok_or("no ABS_X")?;
        check((axis.min, axis.max) == (0, 255), "an unsigned maximum")?;
        check(
            rig.after(&client, &[0x08, 0xc8])
                == [
                    scan(0x9_0005),
                    (EV_KEY, 0x114, 1),
                    (EV_ABS, abs::ABS_X, 200),
                    SYN,
                ],
            "the fourth button is button 5",
        )
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_generic_descriptor_as_linux_reads_it
);

/// A touch screen and its pen, in either order, are not mistaken for each
/// other.
fn smoke_hid_generic_touchscreen_with_pen() -> TestResult {
    run(|| {
        const PEN: &[u8] = &[
            0x05, 0x0d, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x02, 0x09, 0x20, 0xa1, 0x00, 0x09, 0x42,
            0x09, 0x32, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x02, 0x81, 0x02, 0x95, 0x06,
            0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95,
            0x02, 0x81, 0x02, 0xc0, 0xc0,
        ];
        for pen_first in [false, true] {
            let parts = [touchscreen(), PEN.to_vec()];
            let descriptor = if pen_first {
                [&parts[1][..], &parts[0][..]].concat()
            } else {
                parts.concat()
            };
            let rig = Rig::new(descriptor);
            check(rig.nodes.len() == 2, "a node each")?;
            let (touch, pen) = (
                rig.client(usize::from(pen_first))?,
                rig.client(usize::from(!pen_first))?,
            );
            let (touch_caps, pen_caps) = (&touch.node().caps, &pen.node().caps);
            check(
                touch_caps.absbit.get(abs::ABS_MT_SLOT) && touch_caps.name == "Rig",
                "the touch screen",
            )?;
            check(
                pen_caps.keybit.get(btn::BTN_TOOL_PEN)
                    && !pen_caps.absbit.get(abs::ABS_MT_SLOT)
                    && pen_caps.name == "Rig Stylus",
                "the pen",
            )?;
            // Tip and in range at (0x1234, 0x2345).
            let events = rig.after(&pen, &[2, 0x03, 0x34, 0x12, 0x45, 0x23]);
            check(
                events.contains(&(EV_ABS, abs::ABS_X, 0x1234))
                    && events.contains(&(EV_ABS, abs::ABS_Y, 0x2345))
                    && events.contains(&(EV_KEY, btn::BTN_TOUCH, 1)),
                "the pen touches",
            )?;
            check(read(&touch).is_empty(), "and no finger does")?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_generic_touchscreen_with_pen
);

/// A wheel that can report eighths of a detent, and says so with a
/// Resolution Multiplier in the Logical collection of the wheel.
const FINE_WHEEL: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x08,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x05, 0x01, 0xa1, 0x02, 0x09, 0x48,
    0x35, 0x01, 0x45, 0x08, 0x75, 0x02, 0x95, 0x01, 0xb1, 0x02, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f,
    0x35, 0x00, 0x45, 0x00, 0x75, 0x08, 0x81, 0x06, 0xc0, 0x75, 0x06, 0xb1, 0x03, 0xc0, 0xc0,
];

fn smoke_hid_generic_high_resolution_wheel() -> TestResult {
    run(|| {
        let turn = |detents: i32, parts: i32| {
            let mut events = vec![(EV_REL, 8, detents), (EV_REL, 0x0b, parts), SYN];
            events.retain(|event| event.0 != EV_REL || event.2 != 0);
            events
        };
        // It refuses: one count stays one detent.
        let rig = Rig::new(FINE_WHEEL.to_vec());
        settle();
        let client = rig.client(0)?;
        check(
            rig.after(&client, &[0, 1]) == turn(1, 120),
            "a wheel whose multiplier is not set",
        )?;
        drop((client, rig));

        let manner = Manner {
            reports: vec![vec![0, 0]],
            ..Manner::default()
        };
        let rig = Rig::of(device(0x1234, 0x5678, FINE_WHEEL.to_vec()), manner);
        settle();
        check(
            rig.wire.0.lock().set == [[0u8, 1]],
            "the multiplier is set to its largest value",
        )?;
        let client = rig.client(0)?;
        check(rig.after(&client, &[0, 1]) == turn(0, 15), "an eighth")?;
        check(
            rig.after(&client, &[0, 6]) == turn(0, 90),
            "seven of eight make no detent",
        )?;
        check(rig.after(&client, &[0, 2]) == turn(1, 30), "nine make one")?;
        check(
            rig.after(&client, &[0, 0xf7]) == turn(-1, -135),
            "and back again",
        )
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_generic_high_resolution_wheel
);

/// A pen that is turned over: the tool changes, and touches as what it is.
fn smoke_hid_generic_pen_and_eraser() -> TestResult {
    run(|| {
        // Tip Switch, Invert, Eraser, In Range and X, without a report id.
        let rig = Rig::new(vec![
            0x05, 0x0d, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x20, 0xa1, 0x00, 0x09, 0x42, 0x09, 0x3c,
            0x09, 0x45, 0x09, 0x32, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x04, 0x81, 0x02,
            0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81,
            0x02, 0xc0, 0xc0,
        ]);
        let client = rig.client(0)?;
        const PEN: u16 = 0x140;
        const RUBBER: u16 = 0x141;
        const TOUCH: u16 = 0x14a;
        check(
            rig.after(&client, &[0x08, 0x34, 0x12])
                == [(EV_KEY, PEN, 1), (EV_ABS, abs::ABS_X, 0x1234), SYN],
            "the pen comes near",
        )?;
        check(
            rig.after(&client, &[0x09, 0x34, 0x12]) == [scan(0xd_0042), (EV_KEY, TOUCH, 1), SYN],
            "and touches",
        )?;
        check(
            rig.after(&client, &[0x0a, 0x34, 0x12])
                == [
                    (EV_KEY, TOUCH, 0),
                    (EV_KEY, PEN, 0),
                    SYN,
                    (EV_KEY, RUBBER, 1),
                    SYN,
                ],
            "one tool leaves before the other comes",
        )?;
        check(
            rig.after(&client, &[0x0e, 0x34, 0x12]) == [scan(0xd_0045), (EV_KEY, TOUCH, 1), SYN],
            "the eraser touches",
        )?;
        check(
            rig.after(&client, &[0x00, 0x34, 0x12])
                == [scan(0xd_0045), (EV_KEY, TOUCH, 0), (EV_KEY, RUBBER, 0), SYN],
            "and is gone",
        )
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_generic_pen_and_eraser
);

/// Each flag, on a pad of two reports with a button, X and Y each.
fn smoke_hid_generic_quirk_flags() -> TestResult {
    run(|| {
        let mut pads = vec![0x05, 0x01, 0x09, 0x04, 0xa1, 0x01];
        for id in [1, 2] {
            pads.extend_from_slice(&[
                0x85, id, 0x05, 0x09, 0x09, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x08, 0x95, 0x01,
                0x81, 0x02, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x25, 0x64, 0x95, 0x02, 0x81, 0x02,
            ]);
        }
        pads.push(0xc0);
        let with = |quirks: u32, report_descriptor: &[u8]| {
            let manner = Manner {
                quirks,
                ..Manner::default()
            };
            Rig::of(device(0x1234, 0x5678, report_descriptor.to_vec()), manner)
        };
        check(
            with(quirks::NO_INIT_REPORTS, &pads).nodes.len() == 1,
            "one application is one node",
        )?;
        let rig = with(quirks::MULTI_INPUT, &pads);
        check(rig.nodes.len() == 2, "MULTI_INPUT: a node for each report")?;
        let second = rig.client(1)?;
        check(
            rig.after(&second, &[2, 1, 0, 0])
                .contains(&(EV_KEY, 0x120, 1)),
            "the second report is the second node's",
        )?;
        drop((second, rig));

        let rig = with(quirks::INCREMENT_USAGE_ON_DUPLICATE, &pads);
        let client = rig.client(0)?;
        check(
            rig.after(&client, &[2, 1, 0, 0]) == [scan(0x9_0001), (EV_KEY, 0x121, 1), SYN],
            "a usage that comes again has the next code",
        )?;
        drop((client, rig));

        let rig = with(quirks::X_INVERT, &pads);
        let client = rig.client(0)?;
        check(
            rig.after(&client, &[1, 0, 10, 10])
                == [(EV_ABS, abs::ABS_X, 90), (EV_ABS, abs::ABS_Y, 10), SYN],
            "X_INVERT counts X from the other end",
        )?;
        drop((client, rig));

        let rig = with(quirks::BADPAD, &pads);
        let client = rig.client(0)?;
        let axis = client.node().caps.abs_info(abs::ABS_X).ok_or("no ABS_X")?;
        check((axis.min, axis.max) == (0, 255), "BADPAD: the usual range")?;
        check(
            rig.after(&client, &[1, 0, 200, 0])
                .contains(&(EV_ABS, abs::ABS_X, 200)),
            "and what is beyond the stated one counts",
        )?;
        drop((client, rig));

        // Buttons in a vendor's application.
        let vendor = [
            0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x08, 0x15,
            0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0xc0,
        ];
        check(
            with(quirks::NO_INIT_REPORTS, &vendor).nodes.is_empty(),
            "no input application, no node",
        )?;
        check(
            with(quirks::HIDINPUT_FORCE, &vendor).nodes.len() == 1,
            "unless HIDINPUT_FORCE says so",
        )
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_generic_quirk_flags);

fn smoke_hid_generic_battery() -> TestResult {
    run(|| {
        hidraw::populate_hidraw_class();
        // X, and the charge from 0 to 200, as reports 1 and 2.
        let rig = Rig::new(vec![
            0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x01, 0x09, 0x30, 0x15, 0x81, 0x25, 0x7f,
            0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0x85, 0x02, 0x05, 0x06, 0x09, 0x20, 0x15, 0x00,
            0x26, 0xc8, 0x00, 0x81, 0x02, 0xc0,
        ]);
        let name = alloc::format!("hid-{}-battery", rig.hid.sysfs_name());
        let class = sysfs::class_register("power_supply");
        check(class.get_symlink(&name).is_some(), "it is in the class")?;
        let node = hidraw::kobject_of(&rig.hid)
            .and_then(|device| device.get_child("power_supply"))
            .and_then(|glue| glue.get_child(&name))
            .ok_or("and below the HID device")?;
        let reads = |attr: &str, want: &str| matches!(node.attr_show_result(attr), Ok(text) if text == want);
        check(
            reads("status", "Unknown\n") && node.attr_show_result("capacity").is_err(),
            "nothing is known before the first report",
        )?;
        rig.hid.report_in(&[2, 100]);
        check(
            reads("capacity", "50\n") && reads("status", "Discharging\n"),
            "half of its range is 50 percent",
        )?;
        rig.hid.report_in(&[2, 201]);
        check(
            reads("capacity", "50\n"),
            "a value out of range says nothing",
        )?;
        check(
            reads("type", "Battery\n") && reads("scope", "Device\n"),
            "it is the battery of a device",
        )?;
        drop(rig);
        check(
            class.get_symlink(&name).is_none(),
            "it goes away with the device",
        )
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_generic_battery);

/// The device `vendor`:`product` on USB.
fn usb(vendor: u32, product: u32, report_descriptor: Vec<u8>) -> Rig {
    let info = HidInfo {
        bus: BUS_USB,
        ..device(vendor, product, report_descriptor)
    };
    Rig::of(info, Manner::default())
}

/// One variable byte for each of `usages`, a page and an id, in a consumer
/// control.
fn controls(usages: &[(u16, u16)]) -> Vec<u8> {
    let mut descriptor = vec![
        0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x01,
    ];
    for (page, id) in usages {
        let ([p0, p1], [u0, u1]) = (page.to_le_bytes(), id.to_le_bytes());
        descriptor.extend_from_slice(&[0x06, p0, p1, 0x0a, u0, u1, 0x81, 0x02]);
    }
    descriptor.push(0xc0);
    descriptor
}

/// Usages that only their maker knows are the keys printed on the device.
fn smoke_hid_special_keys_by_table() -> TestResult {
    run(|| {
        // Vendor, product, usage, code: Cherry, Chicony, Topseed, Monterey,
        // Logitech, ASUS, Lenovo.
        for (vendor, product, usage, code) in [
            (0x046a, 0x0023, (0x000c, 0x301), 148),
            (0x04f2, 0x0418, (0xff00, 0x00f2), 224),
            (0x0766, 0x0204, (0xffbc, 0x005b), 0x18e),
            (0x0566, 0x3004, (0x000c, 0x15c), 128),
            (0x046d, 0xc50c, (0x000c, 0x1012), 163),
            (0x0b05, 0x1866, (0xff31, 0x007c), 248),
            (0x0b05, 0x1866, (0xff00, 0xff01), 0x101),
            (0x17ef, 0x6047, (0xffa0, 0x00f3), 225),
        ] {
            let rig = usb(vendor, product, controls(&[usage]));
            let client = rig.client(0)?;
            let scancode = (i32::from(usage.0) << 16) | i32::from(usage.1);
            check(
                rig.after(&client, &[1]) == [scan(scancode), (EV_KEY, code, 1), SYN],
                "a key of the maker's table",
            )?;
            check(
                rig.after(&client, &[0]) == [scan(scancode), (EV_KEY, code, 0), SYN],
                "and its release",
            )?;
        }
        // The same usage of any other maker is none of those keys.
        let rig = usb(
            0x1234,
            0x5678,
            controls(&[(0xff31, 0x007c), (0x000c, 0xe2)]),
        );
        let client = rig.client(0)?;
        check(
            !client.node().caps.keybit.get(248) && client.node().caps.keybit.get(113),
            "another device keeps the usual tables",
        )?;
        drop((client, rig));
        // ASUS: what is not in the table is nothing, and a report that says
        // no key is left out.
        let mut numbered = controls(&[(0xff31, 0x0011), (0xff31, 0x007c)]);
        numbered.insert(6, 0x5a);
        numbered.insert(6, 0x85);
        let rig = usb(0x0b05, 0x1866, numbered);
        let client = rig.client(0)?;
        check(
            rig.after(&client, &[0x5a, 0xec, 1]).is_empty(),
            "a report of no keys",
        )?;
        check(
            rig.after(&client, &[0x5a, 1, 1]).len() == 3,
            "only the known usage is a key",
        )?;
        drop((client, rig));
        // Lenovo's TrackPoint Keyboard II on Bluetooth: the keys of report 5
        // are its own.
        for (report, bright) in [(5, true), (6, false)] {
            let mut numbered = controls(&[(0xff00, 0x00c4), (0x000c, 0xe2)]);
            numbered.insert(6, report);
            numbered.insert(6, 0x85);
            let rig = Rig::of(device(0x17ef, 0x60e1, numbered), Manner::default());
            let client = rig.client(0)?;
            check(
                client.node().caps.keybit.get(225) == bright,
                "the same usage of another report is none of its keys",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_special_keys_by_table);

fn smoke_hid_special_microsoft_keyboard() -> TestResult {
    run(|| {
        let rig = usb(
            0x045e,
            0x00db,
            controls(&[
                (0xff00, 0xff00),
                (0xff00, 0xff01),
                (0xff00, 0xff05),
                (0x000c, 0x29d),
            ]),
        );
        let client = rig.client(0)?;
        // KEY_KPLEFTPAREN, and the wheel two steps up.
        check(
            rig.after(&client, &[0x02, 0x21, 0, 0]) == [(EV_KEY, 179, 1), (EV_REL, 8, 2), SYN],
            "the keypad's keys are bits, the wheel a direction and a speed",
        )?;
        check(
            rig.after(&client, &[0, 0x1f, 0x01, 0])
                == [(EV_KEY, 179, 0), (EV_REL, 8, -1), (EV_KEY, 184, 1), SYN],
            "the first favorites key is F14",
        )?;
        check(
            rig.after(&client, &[0, 0, 0, 1])
                == [(EV_KEY, 184, 0), scan(0xc_029d), (EV_KEY, 148, 1), SYN],
            "it is released, and Office Home is KEY_PROG1",
        )
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_special_microsoft_keyboard
);

/// A mouse with one wheel usage for both of its wheels.
fn smoke_hid_special_tilt_wheel() -> TestResult {
    run(|| {
        // Buttons 1 to 8 and a wheel, as Cypress's 04b4:0001.
        let rig = usb(
            0x04b4,
            0x0001,
            vec![
                0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x08, 0x15, 0x00,
                0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x05, 0x01, 0x09, 0x38, 0x15, 0x81,
                0x25, 0x7f, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0xc0,
            ],
        );
        let client = rig.client(0)?;
        check(
            rig.after(&client, &[0, 1]) == [(EV_REL, 8, 1), (EV_REL, 0x0b, 120), SYN],
            "the wheel",
        )?;
        check(
            rig.after(&client, &[0x10, 1]) == [(EV_REL, 6, 1), (EV_REL, 0x0c, 120), SYN],
            "with the fifth button it is the horizontal one, and that is no button",
        )
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_special_tilt_wheel);

/// An Apple keyboard: the boot report with the Fn key in place of the
/// reserved byte.
fn apple_keyboard() -> Vec<u8> {
    let mut descriptor = keyboard(None);
    let reserved = descriptor
        .windows(6)
        .position(|w| w == [0x95, 0x01, 0x75, 0x08, 0x81, 0x01])
        .unwrap_or(0);
    let boot = descriptor.splice(
        reserved..reserved + 6,
        [
            0x95, 0x01, 0x75, 0x01, 0x06, 0xff, 0x00, 0x09, 0x03, 0x81, 0x02, 0x75, 0x07, 0x81,
            0x03,
        ],
    );
    drop(boot);
    descriptor
}

fn smoke_hid_special_apple_fn_key() -> TestResult {
    run(|| {
        const FN: u16 = 0x1d0;
        // Aluminium keyboard: F1 is the brightness key unless Fn is down.
        let rig = usb(0x05ac, 0x0220, apple_keyboard());
        let client = rig.client(0)?;
        check(client.node().caps.keybit.get(FN), "KEY_FN is a key")?;
        check(
            rig.after(&client, &[0, 0, 0x3a, 0, 0, 0, 0, 0])
                == [scan(0x7_003a), (EV_KEY, 224, 1), SYN],
            "F1 dims the screen",
        )?;
        // Fn goes down while it is held: it is released as what it was.
        check(
            rig.after(&client, &[0, 1, 0x3a, 0, 0, 0, 0, 0])
                == [scan(0xff_0003), (EV_KEY, FN, 1), SYN],
            "Fn is down",
        )?;
        check(
            rig.after(&client, &[0, 1, 0, 0, 0, 0, 0, 0])
                == [scan(0x7_003a), (EV_KEY, 224, 0), SYN],
            "the key is released as what it was pressed as",
        )?;
        check(
            rig.after(&client, &[0, 1, 0x3a, 0x2a, 0, 0, 0, 0])
                == [
                    scan(0x7_003a),
                    (EV_KEY, 59, 1),
                    scan(0x7_002a),
                    (EV_KEY, 111, 1),
                    SYN,
                ],
            "with Fn it is F1, and Backspace is Delete",
        )?;
        drop((client, rig));

        // The descriptor is no Apple keyboard's anywhere else.
        let rig = usb(0x1234, 0x5678, apple_keyboard());
        let client = rig.client(0)?;
        check(
            rig.after(&client, &[0, 0, 0x3a, 0, 0, 0, 0, 0])
                == [scan(0x7_003a), (EV_KEY, 59, 1), SYN],
            "F1 of another keyboard",
        )
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_special_apple_fn_key);

/// Num Lock on an older laptop: letters are the number pad.
fn smoke_hid_special_apple_number_pad() -> TestResult {
    run(|| {
        let rig = usb(0x05ac, 0x0217, apple_keyboard());
        let client = rig.client(0)?;
        set_led(&client, led::LED_NUML, 1);
        let _ = read(&client);
        check(
            rig.after(&client, &[0, 0, 0x0d, 0, 0, 0, 0, 0])
                == [scan(0x7_000d), (EV_KEY, 79, 1), SYN],
            "J is 1",
        )?;
        set_led(&client, led::LED_NUML, 0);
        let _ = read(&client);
        check(
            rig.after(&client, &[0; 8]) == [scan(0x7_000d), (EV_KEY, 79, 0), SYN],
            "and is released as 1 after Num Lock is off",
        )?;
        check(
            rig.after(&client, &[0, 0, 0x0d, 0, 0, 0, 0, 0])
                == [scan(0x7_000d), (EV_KEY, 36, 1), SYN],
            "then it is J",
        )
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_special_apple_number_pad
);

/// ThinkPad Ultrabook Keyboard: sixteen keys of one usage, each known by its
/// place.
fn smoke_hid_special_keys_by_place() -> TestResult {
    run(|| {
        let rig = usb(
            0x17ef,
            0x6062,
            vec![
                0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01,
                0x95, 0x10, 0x81, 0x02, 0xc0,
            ],
        );
        let client = rig.client(0)?;
        check(
            rig.after(&client, &[0, 0x08]) == [scan(0xc_0001), (EV_KEY, 217, 1), SYN],
            "the twelfth is KEY_SEARCH",
        )?;
        check(
            rig.after(&client, &[0, 0x01])
                == [
                    scan(0xc_0001),
                    (EV_KEY, 0x1d1, 1),
                    scan(0xc_0001),
                    (EV_KEY, 217, 0),
                    SYN,
                ],
            "and the ninth KEY_FN_ESC",
        )
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_special_keys_by_place);

fn smoke_hid_generic_volume_knob() -> TestResult {
    run(|| {
        let rig = Rig::new(vec![
            0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x09, 0xe0, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08,
            0x95, 0x01, 0x81, 0x06, 0xc0,
        ]);
        let client = rig.client(0)?;
        // KEY_VOLUMEDOWN, once for each step.
        let step: [Record; 4] = [(EV_KEY, 114, 1), SYN, (EV_KEY, 114, 0), SYN];
        check(
            rig.after(&client, &[0xfe]) == [step, step].concat(),
            "two steps down",
        )
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_generic_volume_knob);

fn smoke_hid_generic_opens_with_clients() -> TestResult {
    run(|| {
        let rig = Rig::new(mouse(None));
        let open = || rig.wire.0.lock().open;
        check(!open(), "a mouse nobody reads stays closed")?;
        let first = rig.client(0)?;
        let second = rig.client(0)?;
        check(open(), "the first client opens it")?;
        drop(first);
        check(open(), "it stays open for the second")?;
        drop(second);
        check(!open(), "the last client closes it")?;
        // The console types on a keyboard.
        let keyboard = Rig::new(keyboard(None));
        let open = keyboard.wire.0.lock().open;
        check(open, "a keyboard is open from the start")
    })
}
kernel_test_in!(
    "drivers/input/hid_generic",
    smoke_hid_generic_opens_with_clients
);

fn set_led(client: &Reader, code: u16, value: i32) {
    client.node().dispatch(EvdevEvent {
        time: narf_time::monotonic_ns(),
        type_: EventType::Led,
        code,
        value,
    });
}

fn smoke_hid_generic_leds() -> TestResult {
    run(|| {
        for (id, lit, dark) in [
            (None, &[0u8, 0x02][..], &[0u8, 0x00][..]),
            (Some(4), &[4, 0x02][..], &[4, 0x00][..]),
        ] {
            let rig = Rig::new(keyboard(id));
            let client = rig.client(0)?;
            for (value, expected) in [(1, lit), (0, dark)] {
                set_led(&client, led::LED_CAPSL, value);
                for _ in 0..64 {
                    if !rig.wire.0.lock().outputs.is_empty() {
                        break;
                    }
                    narf_scheduler::poll_one_round();
                }
                let sent = core::mem::take(&mut rig.wire.0.lock().outputs);
                // `hid_output_report` writes no id when there is none, and
                // `hidinput_led_worker` sends what it wrote.
                let expected = if id.is_none() {
                    &expected[1..]
                } else {
                    expected
                };
                check(sent == [expected], "the LED report")?;
            }
        }
        Ok(())
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_generic_leds);

/// A device that was reset has forgotten its LEDs and its multiplier. It is
/// told both again.
fn smoke_hid_generic_reset_resume() -> TestResult {
    run(|| {
        let rig = Rig::new(keyboard(None));
        let client = rig.client(0)?;
        set_led(&client, led::LED_CAPSL, 1);
        settle();
        rig.wire.0.lock().outputs.clear();
        rig.hid.reset_resume();
        settle();
        check(
            rig.wire.0.lock().outputs == [[0x02u8]],
            "a keyboard shows its LEDs again",
        )?;
        drop((client, rig));

        let manner = Manner {
            reports: vec![vec![0, 0]],
            ..Manner::default()
        };
        let rig = Rig::of(device(0x1234, 0x5678, FINE_WHEEL.to_vec()), manner);
        settle();
        rig.wire.0.lock().set.clear();
        rig.hid.reset_resume();
        settle();
        check(
            rig.wire.0.lock().set == [[0u8, 1]],
            "the multiplier is set again",
        )
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_hid_generic_reset_resume);

// ── Through /dev/uhid ─────────────────────────────────────────────────

/// `UHID_CREATE2` for `descriptor`.
fn create2(descriptor: &[u8]) -> Vec<u8> {
    let mut event = vec![0u8; 280];
    event[0] = 11;
    event[4..12].copy_from_slice(b"uhid pad");
    event[260..262].copy_from_slice(&(descriptor.len() as u16).to_ne_bytes());
    event[262..264].copy_from_slice(&BUS_BLUETOOTH.to_ne_bytes());
    event[264..268].copy_from_slice(&0x1234u32.to_ne_bytes());
    event[268..272].copy_from_slice(&0x5678u32.to_ne_bytes());
    event.extend_from_slice(descriptor);
    event
}

/// `UHID_INPUT2`.
fn input2(report: &[u8]) -> Vec<u8> {
    let mut event = vec![12, 0, 0, 0];
    event.extend_from_slice(&(report.len() as u16).to_ne_bytes());
    event.extend_from_slice(report);
    event
}

/// The type of the next event for the process.
fn next(file: &UhidFile) -> Result<u32, FsError> {
    let mut buf = [0u8; 4];
    wait_sync(file.read(0, &mut buf))?;
    Ok(u32::from_ne_bytes(buf))
}

fn smoke_uhid_mouse_end_to_end() -> TestResult {
    run(|| {
        hid_device::set_probe(super::probe);
        let before = ROUTER.device_ids();
        let file = UhidFile::new();
        let write = |event: &[u8]| wait_sync(file.write(0, event));
        check(write(&create2(&mouse(None))).is_ok(), "UHID_CREATE2")?;
        let id = ROUTER
            .device_ids()
            .into_iter()
            .find(|id| !before.contains(id))
            .ok_or("no node for a uhid mouse")?;
        check(next(&file) == Ok(2), "UHID_START")?;
        check(
            next(&file) == Err(FsError::WouldBlock),
            "no UHID_OPEN before a client",
        )?;
        let client = ROUTER.open_reader(id).ok_or("the node does not open")?;
        check(client.node().caps.name == "uhid pad", "the name")?;
        check(next(&file) == Ok(4), "UHID_OPEN")?;
        check(write(&input2(&[0, 7, 0, 0])).is_ok(), "UHID_INPUT2")?;
        check(read(&client) == [(EV_REL, 0, 7), SYN], "the report's event")?;
        check(write(&[1, 0, 0, 0]) == Ok(4), "UHID_DESTROY")?;
        check(!client.node().is_alive(), "the node goes away")?;
        check(
            next(&file) == Ok(5) && next(&file) == Ok(3),
            "UHID_CLOSE and UHID_STOP",
        )?;
        drop(client);
        check(
            next(&file) == Err(FsError::WouldBlock),
            "a client of the old device does not close the next",
        )
    })
}
kernel_test_in!("drivers/input/hid_generic", smoke_uhid_mouse_end_to_end);
