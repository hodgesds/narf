// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which devices are joysticks, and what those report. Event types and
//! values are those of Linux `include/uapi/linux/joystick.h` and
//! `drivers/input/joydev.c`, written out.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::abs::ABS_HAT0X;
use crate::btn::{BTN_0, BTN_TOOL_FINGER};
use crate::evdev::{DeviceId, Router};

fn run(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    match body() {
        Ok(()) => TestResult::Pass,
        Err(what) => TestResult::Fail(what),
    }
}

fn check(holds: bool, what: &'static str) -> Result<(), &'static str> {
    holds.then_some(()).ok_or(what)
}

/// `(type, number, value)` of a `struct js_event`.
type Event = (u8, u8, i16);

struct Pad {
    router: Router,
    id: DeviceId,
    node: Arc<DeviceNode>,
}

impl Pad {
    fn new(caps: DeviceCaps) -> Self {
        let router = Router::new();
        let (id, node) = router.register_device(caps);
        Self { router, id, node }
    }

    fn open(&self) -> Result<JoystickReader, &'static str> {
        JoystickReader::open(self.node.clone()).ok_or("the pad must open as a joystick")
    }

    fn emit(&self, type_: EventType, code: u16, value: i32) {
        self.node.dispatch(EvdevEvent {
            time: narf_time::monotonic_ns(),
            type_,
            code,
            value,
        });
    }
}

fn events(reader: &JoystickReader) -> Vec<Event> {
    let mut buf = [0u8; JS_EVENT_SIZE * 80];
    let len = reader.read_events(&mut buf);
    buf[..len]
        .chunks_exact(JS_EVENT_SIZE)
        .map(|e| (e[6], e[7], i16::from_ne_bytes([e[4], e[5]])))
        .collect()
}

fn axis(min: i32, max: i32, flat: i32) -> AxisInfo {
    AxisInfo {
        min,
        max,
        flat,
        ..AxisInfo::default()
    }
}

/// Three buttons and three axes, declared out of order.
fn pad_caps() -> DeviceCaps {
    let mut caps = DeviceCaps::new();
    caps.add_key(BTN_0);
    caps.add_key(BTN_SOUTH);
    caps.add_key(BTN_TRIGGER);
    caps.add_abs_info(ABS_HAT0X, axis(-1, 1, 0));
    caps.add_abs_info(ABS_Y, axis(-32768, 32767, 0));
    caps.add_abs_info(ABS_X, axis(0, 255, 15));
    caps
}

fn smoke_joydev_opening_events() -> TestResult {
    run(|| {
        let pad = Pad::new(pad_caps());
        // Before anyone looks, which must not be lost.
        pad.emit(EventType::Key, BTN_SOUTH, 1);
        pad.emit(EventType::Abs, ABS_HAT0X, 1);
        let reader = pad.open()?;
        check(
            reader.readiness().mask() & READABLE != 0,
            "a new file has events",
        )?;
        // Joystick and gamepad buttons before the ones numbered lower, and
        // axes by code. X rests at 0, its end.
        let opening: [Event; 6] = [
            (0x81, 0, 0),
            (0x81, 1, 1),
            (0x81, 2, 0),
            (0x82, 0, -32767),
            (0x82, 1, 0),
            (0x82, 2, 32767),
        ];
        check(events(&reader) == opening, "buttons and axes as they stand")?;
        check(
            reader.readiness().mask() & READABLE == 0,
            "nothing is left to read",
        )?;
        check(events(&reader).is_empty(), "and nothing comes")
    })
}
kernel_test_in!("input/joydev", smoke_joydev_opening_events);

fn smoke_joydev_events() -> TestResult {
    run(|| {
        let pad = Pad::new(pad_caps());
        let reader = pad.open()?;
        events(&reader);
        for value in [1, 1, 2, 0] {
            pad.emit(EventType::Key, BTN_TRIGGER, value);
        }
        check(
            events(&reader) == [(1, 0, 1), (1, 0, 0)],
            "a press and a release, no repeats",
        )?;
        // The flat part around the middle is all 0, which X already left.
        for value in [120, 135, 64, 255] {
            pad.emit(EventType::Abs, ABS_X, value);
        }
        check(
            events(&reader) == [(2, 0, 0), (2, 0, -16216), (2, 0, 32767)],
            "an axis scaled to 16 bits",
        )?;
        // Neither is on this device.
        pad.emit(EventType::Key, BTN_LEFT, 1);
        pad.emit(EventType::Abs, ABS_Z, 9);
        pad.node.dispatch(EvdevEvent::syn_report(0));
        check(events(&reader).is_empty(), "undeclared codes and frames")
    })
}
kernel_test_in!("input/joydev", smoke_joydev_events);

fn smoke_joydev_overrun_starts_over() -> TestResult {
    run(|| {
        let pad = Pad::new(pad_caps());
        let (slow, quick) = (pad.open()?, pad.open()?);
        events(&slow);
        events(&quick);
        for press in 0..63 {
            pad.emit(EventType::Key, BTN_SOUTH, i32::from(press % 2 == 0));
        }
        check(events(&quick).len() == 63, "63 events are kept")?;
        pad.emit(EventType::Key, BTN_SOUTH, 0);
        check(events(&quick) == [(1, 1, 0)], "for each file")?;
        let again = events(&slow);
        check(
            again.len() == 6 && again[1] == (0x81, 1, 0),
            "a file 64 events behind starts from the state",
        )
    })
}
kernel_test_in!("input/joydev", smoke_joydev_overrun_starts_over);

fn smoke_joydev_grab_and_unplug() -> TestResult {
    run(|| {
        let pad = Pad::new(pad_caps());
        let reader = pad.open()?;
        events(&reader);
        let evdev = pad.router.open_reader(pad.id).ok_or("evdev must open")?;
        evdev.grab().map_err(|_| "the grab must work")?;
        pad.emit(EventType::Key, BTN_SOUTH, 1);
        check(events(&reader).is_empty(), "a grab keeps events from it")?;
        evdev.ungrab().map_err(|_| "the ungrab must work")?;
        pad.emit(EventType::Key, BTN_SOUTH, 0);
        check(events(&reader) == [(1, 1, 0)], "until it ends")?;

        let number = pad.node.joystick().map(|js| js.number());
        pad.router.unregister_device(pad.id);
        check(
            reader.readiness().mask() & HUNG_UP == HUNG_UP,
            "a file hangs up with its device",
        )?;
        check(
            JoystickReader::open(pad.node.clone()).is_none(),
            "a device that is gone cannot be opened",
        )?;
        let next = Pad::new(pad_caps());
        check(
            next.node.joystick().map(|js| js.number()) == number,
            "the next device gets its number",
        )
    })
}
kernel_test_in!("input/joydev", smoke_joydev_grab_and_unplug);

fn smoke_joydev_maps_and_corrections() -> TestResult {
    run(|| {
        let pad = Pad::new(pad_caps());
        let reader = pad.open()?;
        events(&reader);
        check(
            reader.axis_map()[..3] == [0, 1, ABS_HAT0X as u8],
            "axes by number",
        )?;
        check(
            reader.button_map()[..3] == [BTN_TRIGGER, BTN_SOUTH, BTN_0],
            "buttons by number",
        )?;
        check(
            reader.set_axis_map(&[1, 0]).is_ok() && reader.set_button_map(&[BTN_SOUTH]).is_ok(),
            "maps of a few codes",
        )?;
        pad.emit(EventType::Abs, ABS_X, 255);
        pad.emit(EventType::Key, BTN_SOUTH, 1);
        let after = events(&reader);
        // Its correction stays with the number: X is now scaled as Y was.
        check(
            after == [(2, 1, 255), (1, 1, 1)],
            "events under new numbers",
        )?;
        check(
            reader.set_axis_map(&[0x40]) == Err(BadCode)
                && reader.set_button_map(&[BTN_MISC - 1]) == Err(BadCode),
            "codes no axis or button has",
        )?;

        // No correction at all, for all three.
        reader.set_corrections(&[0; 3 * JS_CORR_SIZE]);
        check(
            reader.corrections() == [0; 3 * JS_CORR_SIZE],
            "corrections read back",
        )?;
        pad.emit(EventType::Abs, ABS_X, 77);
        check(events(&reader) == [(2, 1, 77)], "the raw value")
    })
}
kernel_test_in!("input/joydev", smoke_joydev_maps_and_corrections);

fn smoke_joydev_matches() -> TestResult {
    let is_joystick = |build: &dyn Fn(&mut DeviceCaps)| {
        let mut caps = DeviceCaps::new();
        build(&mut caps);
        is_match(&caps)
    };
    run(|| {
        check(is_joystick(&|c| c.add_abs(ABS_THROTTLE)), "a throttle")?;
        check(is_joystick(&|c| c.add_key(BTN_TRIGGER_HAPPY)), "a panel")?;
        check(!is_joystick(&|c| c.add_key(30)), "a keyboard")?;
        check(
            !is_joystick(&|c| {
                for button in [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE] {
                    c.add_key(button);
                }
                c.add_abs(ABS_X);
                c.add_abs(ABS_Y);
            }),
            "a virtual machine's pointer",
        )?;
        for tool in [BTN_TOUCH, BTN_TOOL_PEN] {
            check(
                !is_joystick(&|c| {
                    c.add_key(tool);
                    c.add_key(BTN_TOOL_FINGER);
                    c.add_abs(ABS_X);
                }),
                "a touchpad or a tablet",
            )?;
        }
        let sensor = |vendor| {
            move |c: &mut DeviceCaps| {
                c.id = InputId::new(3, vendor, 0x05c4, 0);
                c.add_prop(prop::ACCELEROMETER);
                c.add_abs(ABS_X);
            }
        };
        check(!is_joystick(&sensor(0x054c)), "a gamepad's motion sensor")?;
        check(
            is_joystick(&sensor(0x1234)),
            "any other sensor, as in Linux",
        )
    })
}
kernel_test_in!("input/joydev", smoke_joydev_matches);
