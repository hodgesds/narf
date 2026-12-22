// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PS/2 packets out of what mice, touchpads and tablets report, worked out
//! by hand from Linux `drivers/input/mousedev.c`.

use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::evdev::{DeviceId, Router};
use crate::AxisInfo;

fn run(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    match body() {
        Ok(()) => TestResult::Pass,
        Err(what) => TestResult::Fail(what),
    }
}

fn check(holds: bool, what: &'static str) -> Result<(), &'static str> {
    holds.then_some(()).ok_or(what)
}

const MS: u64 = 1_000_000;

struct Pointer {
    router: Router,
    id: DeviceId,
    node: Arc<DeviceNode>,
}

impl Pointer {
    fn new(caps: DeviceCaps) -> Self {
        let router = Router::new();
        let (id, node) = router.register_device(caps);
        Self { router, id, node }
    }

    fn open(&self) -> Result<MouseReader, &'static str> {
        MouseReader::open(self.node.clone()).ok_or("the device must open as a mouse")
    }

    /// One frame at `time`, with its `SYN_REPORT`.
    fn frame_at(&self, time: u64, events: &[(EventType, u16, i32)]) {
        for &(type_, code, value) in events {
            self.node.dispatch(EvdevEvent {
                time,
                type_,
                code,
                value,
            });
        }
        self.node.dispatch(EvdevEvent::syn_report(time));
    }

    fn frame(&self, events: &[(EventType, u16, i32)]) {
        self.frame_at(narf_time::monotonic_ns(), events);
    }
}

impl Drop for Pointer {
    fn drop(&mut self) {
        self.router.unregister_device(self.id);
    }
}

fn read(mouse: &MouseReader) -> Vec<u8> {
    let mut buf = [0u8; 16];
    let len = mouse.read(&mut buf);
    buf[..len].to_vec()
}

/// Everything there is to read, a packet at a time.
fn packets(mouse: &MouseReader) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    loop {
        match read(mouse) {
            packet if packet.is_empty() => return packets,
            packet => packets.push(packet),
        }
    }
}

/// The one packet of a mouse pulled a step back.
fn one_down() -> [Vec<u8>; 1] {
    [vec![0x28, 0, 0xff]]
}

fn mouse_caps() -> DeviceCaps {
    let mut caps = DeviceCaps::new();
    for button in [
        btn::BTN_LEFT,
        btn::BTN_RIGHT,
        btn::BTN_MIDDLE,
        btn::BTN_SIDE,
        btn::BTN_EXTRA,
    ] {
        caps.add_key(button);
    }
    caps.add_rel(rel::REL_X);
    caps.add_rel(rel::REL_Y);
    caps.add_rel(rel::REL_WHEEL);
    caps
}

fn axis(max: i32) -> AxisInfo {
    AxisInfo {
        max,
        ..AxisInfo::default()
    }
}

use EventType::{Abs, Key, Rel};

fn smoke_mousedev_ps2_packets() -> TestResult {
    run(|| {
        let mouse = Pointer::new(mouse_caps());
        let file = mouse.open()?;
        check(
            file.readiness().mask() == WRITABLE,
            "nothing to read at first",
        )?;
        // Up is a positive movement for PS/2.
        mouse.frame(&[
            (Rel, rel::REL_X, 5),
            (Rel, rel::REL_Y, -3),
            (Key, btn::BTN_LEFT, 1),
        ]);
        check(file.readiness().mask() & READABLE != 0, "now there is")?;
        check(read(&file) == [0x09, 5, 3], "movement with a button held")?;
        check(file.readiness().mask() == WRITABLE, "and no more")?;
        mouse.frame(&[(Rel, rel::REL_X, -1)]);
        mouse.frame(&[(Rel, rel::REL_X, -1)]);
        mouse.frame(&[(Key, btn::BTN_LEFT, 0)]);
        check(
            packets(&file) == [vec![0x19, 0xfe, 0], vec![0x08, 0, 0]],
            "movement adds up until a button changes",
        )?;
        mouse.frame(&[(Rel, rel::REL_X, 300)]);
        check(
            packets(&file) == [vec![0x08, 127, 0], vec![0x08, 127, 0], vec![0x08, 46, 0]],
            "a long way in steps that fit",
        )?;
        // The wheel says nothing, the side buttons are the first ones again.
        mouse.frame(&[(Rel, rel::REL_WHEEL, 1), (Key, btn::BTN_SIDE, 1)]);
        check(
            packets(&file) == [vec![0x0c, 0, 0]],
            "three buttons and no wheel",
        )
    })
}
kernel_test_in!("input/mousedev", smoke_mousedev_ps2_packets);

fn smoke_mousedev_commands() -> TestResult {
    run(|| {
        let mouse = Pointer::new(mouse_caps());
        let file = mouse.open()?;
        let ask = |commands: &[u8]| {
            file.write(commands);
            read(&file)
        };
        check(ask(&[0xf2]) == [0xfa, 0], "a plain mouse")?;
        check(ask(&[0xf3, 200, 0xf3, 100, 0xf3, 80]) == [0xfa], "a knock")?;
        check(ask(&[0xf2]) == [0xfa, 3], "makes it an IntelliMouse")?;
        mouse.frame(&[(Rel, rel::REL_WHEEL, 1), (Key, btn::BTN_SIDE, 1)]);
        check(read(&file) == [0x0c, 0, 0, 0xff], "with a wheel")?;
        mouse.frame(&[(Key, btn::BTN_SIDE, 0)]);
        read(&file);

        ask(&[0xf3, 200, 0xf3, 200, 0xf3, 80]);
        check(ask(&[0xf2]) == [0xfa, 4], "or an Explorer mouse")?;
        mouse.frame(&[(Rel, rel::REL_WHEEL, 9), (Key, btn::BTN_EXTRA, 1)]);
        // Seven notches at a time, in four bits.
        check(
            packets(&file) == [vec![0x08, 0, 0, 0x29], vec![0x08, 0, 0, 0x2e]],
            "with five buttons",
        )?;
        check(ask(&[0xe9]) == [0xfa, 0x60, 3, 200], "its status")?;
        check(ask(&[0xeb]) == [0xfa, 0x08, 0, 0, 0x20], "a poll")?;
        check(ask(&[0xff]) == [0xfa, 0xaa, 0], "a reset")?;
        check(ask(&[0xf2]) == [0xfa, 0], "and it is plain again")?;

        // An answer can be read in parts, and is lost to the next command.
        file.write(&[0xe9]);
        let mut byte = [0u8];
        check(file.read(&mut byte) == 1 && byte == [0xfa], "one byte")?;
        check(read(&file) == [0x60, 3, 200], "and the rest")?;
        file.write(&[0xe9, 0xf4]);
        check(packets(&file) == [vec![0xfa]], "the last answer alone")
    })
}
kernel_test_in!("input/mousedev", smoke_mousedev_commands);

fn smoke_mousedev_touchpad() -> TestResult {
    run(|| {
        let mut caps = DeviceCaps::new();
        caps.add_key(btn::BTN_TOUCH);
        caps.add_key(btn::BTN_TOOL_FINGER);
        caps.add_key(btn::BTN_LEFT);
        caps.add_abs_info(ABS_X, axis(1024));
        caps.add_abs_info(ABS_Y, axis(512));
        let pad = Pointer::new(caps);
        let file = pad.open()?;
        let start = 1_000 * MS;
        pad.frame_at(
            start,
            &[
                (Key, btn::BTN_TOUCH, 1),
                (Abs, ABS_X, 100),
                (Abs, ABS_Y, 200),
            ],
        );
        pad.frame_at(start + 10 * MS, &[(Abs, ABS_X, 140)]);
        check(packets(&file).is_empty(), "a finger that has just come")?;
        // 80 and 41 steps in two frames, a quarter of which count, by the
        // width of the pad for both. Down is down.
        pad.frame_at(start + 20 * MS, &[(Abs, ABS_X, 180), (Abs, ABS_Y, 241)]);
        check(
            packets(&file) == [vec![0x28, 20, (-10i8) as u8]],
            "movement over two frames",
        )?;
        // X as it was, which some drivers send with every Y, is no movement
        // however far it came two frames ago, and a frame of it none at all.
        pad.frame_at(start + 25 * MS, &[(Abs, ABS_X, 180)]);
        check(packets(&file).is_empty(), "no news")?;
        // 43 steps are 10 and 3/4, and the 1/4 left over makes it 11.
        pad.frame_at(start + 30 * MS, &[(Abs, ABS_Y, 243)]);
        check(
            packets(&file) == [vec![0x28, 0, (-11i8) as u8]],
            "and what was too small to tell before",
        )?;
        pad.frame_at(start + 300 * MS, &[(Key, btn::BTN_TOUCH, 0)]);
        check(packets(&file).is_empty(), "lifted after a while")?;

        let start = 2_000 * MS;
        pad.frame_at(start, &[(Key, btn::BTN_TOUCH, 1)]);
        pad.frame_at(start + 100 * MS, &[(Key, btn::BTN_TOUCH, 0)]);
        check(
            packets(&file) == [vec![0x09, 0, 0], vec![0x08, 0, 0]],
            "a tap is a click",
        )
    })
}
kernel_test_in!("input/mousedev", smoke_mousedev_touchpad);

fn smoke_mousedev_tablet() -> TestResult {
    run(|| {
        let mut caps = DeviceCaps::new();
        caps.add_key(btn::BTN_TOUCH);
        caps.add_abs_info(ABS_X, axis(100));
        caps.add_abs_info(ABS_Y, axis(100));
        let tablet = Pointer::new(caps);
        let file = tablet.open()?;
        // From the middle of a 1024x768 screen to its lower right.
        tablet.frame(&[(Abs, ABS_X, 100), (Abs, ABS_Y, 100)]);
        let moved = packets(&file).iter().fold((0, 0), |(x, y), packet| {
            (
                x + i32::from(packet[1] as i8),
                y + i32::from(packet[2] as i8),
            )
        });
        check(moved == (512, -384), "a position is a movement to it")?;
        tablet.frame(&[(Key, btn::BTN_TOUCH, 1)]);
        check(packets(&file) == [vec![0x09, 0, 0]], "a touch is a click")
    })
}
kernel_test_in!("input/mousedev", smoke_mousedev_tablet);

fn smoke_mousedev_mice() -> TestResult {
    run(|| {
        let first = Pointer::new(mouse_caps());
        // Kept for evdev, until someone else follows the mouse.
        first.frame(&[(Key, btn::BTN_LEFT, 1)]);
        first.frame(&[(Key, btn::BTN_LEFT, 0)]);
        let mice = MouseReader::open_mice();
        let second = Pointer::new(mouse_caps());
        first.frame(&[(Rel, rel::REL_X, 1)]);
        second.frame(&[(Rel, rel::REL_X, 2), (Key, btn::BTN_RIGHT, 1)]);
        // Apart, for the button that went down in between.
        check(
            packets(&mice) == [vec![0x08, 1, 0], vec![0x0a, 2, 0]],
            "both mice, the one plugged in later too",
        )?;
        drop(second);
        check(
            packets(&mice) == [vec![0x08, 0, 0]],
            "a mouse that goes lets go of its button",
        )?;
        check(
            mice.is_valid() && mice.readiness().mask() == WRITABLE,
            "mice itself stays",
        )?;

        // What mice read is not left over for evdev.
        let evdev = first.router.open_reader(first.id).ok_or("evdev")?;
        check(evdev.poll_event().is_none(), "no old events for evdev")?;
        drop(evdev);

        let alone = first.open()?;
        first.frame(&[(Rel, rel::REL_Y, 1)]);
        check(
            packets(&alone) == one_down() && packets(&mice) == one_down(),
            "a mouse is told of on its own node as well",
        )?;
        drop(mice);
        first.frame(&[(Rel, rel::REL_Y, 1)]);
        check(packets(&alone) == one_down(), "which outlives mice")?;
        first.router.unregister_device(first.id);
        check(
            !alone.is_valid() && alone.readiness().mask() & HUNG_UP == HUNG_UP,
            "but not the mouse",
        )
    })
}
kernel_test_in!("input/mousedev", smoke_mousedev_mice);

fn smoke_mousedev_matches() -> TestResult {
    let is_mouse = |build: &dyn Fn(&mut DeviceCaps)| {
        let mut caps = DeviceCaps::new();
        build(&mut caps);
        is_match(&caps)
    };
    run(|| {
        check(is_match(&mouse_caps()), "a mouse")?;
        check(
            is_mouse(&|c| {
                c.add_key(30);
                c.add_rel(rel::REL_WHEEL);
            }),
            "a keyboard with a wheel",
        )?;
        check(!is_mouse(&|c| c.add_key(30)), "a keyboard without")?;
        check(
            !is_mouse(&|c| {
                c.add_key(btn::BTN_SOUTH);
                c.add_abs(ABS_X);
                c.add_abs(ABS_Y);
            }),
            "a gamepad",
        )
    })
}
kernel_test_in!("input/mousedev", smoke_mousedev_matches);
