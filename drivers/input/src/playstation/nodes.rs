// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2020-2022 Sony Interactive Entertainment
// Linux sources for this file:
// - drivers/hid/hid-playstation.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/hid/hid-playstation.c
// - drivers/input/input-mt.c (GPL-2.0-only): what `input_mt_init_slots`
//   declares with INPUT_MT_POINTER, and tracking ids
// Modified 2026-12-24: rewritten in Rust for NARF; one dispatcher serves both
// controllers.
// Linux kernel credits: see LICENSES.md.

//! The three evdev nodes of a controller, and one report's events on them.

use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};

use narf_input::evdev::{
    msc, prop, DeviceCaps, DeviceId, DeviceNode, DeviceOutputs, EvdevEvent, EventType, InputId,
    MtContactUpdate, MtEvdevState, ROUTER,
};
use narf_input::ff::{Memless, RumbleSink};
use narf_input::{abs, btn, AxisInfo};

use super::report::{
    buttons0, buttons2, Calibration, Input, SensorClock, Touch, ACCEL_PER_G, ACCEL_RANGE,
    GYRO_PER_DEG_S, GYRO_RANGE,
};
use super::Pad;

/// `HID_PLAYSTATION_VERSION_PATCH`: "to allow userspace to distinguish
/// between hid-generic vs hid-playstation axis and button mapping."
const VERSION_PATCH: u16 = 0x8000;

const WIDTH: i32 = 1920;
const DUALSENSE_HEIGHT: i32 = 1080;
const DUALSHOCK4_HEIGHT: i32 = 942;
/// `TRKID_MAX`
const LAST_TRACKING_ID: i32 = 0xffff;

/// In the order of [`Input::axes`].
const AXES: [u16; 6] = [
    abs::ABS_X,
    abs::ABS_Y,
    abs::ABS_RX,
    abs::ABS_RY,
    abs::ABS_Z,
    abs::ABS_RZ,
];
const GYRO_AXES: [u16; 3] = [abs::ABS_RX, abs::ABS_RY, abs::ABS_RZ];
const ACCEL_AXES: [u16; 3] = [abs::ABS_X, abs::ABS_Y, abs::ABS_Z];

/// `ps_gamepad_buttons`: the byte and the bit of the button, in the order
/// Linux reports them. The touch pad's button belongs to the touch pad.
const BUTTONS: [(u16, usize, u8); 13] = [
    (btn::BTN_WEST, 0, buttons0::SQUARE),
    (btn::BTN_SOUTH, 0, buttons0::CROSS),
    (btn::BTN_EAST, 0, buttons0::CIRCLE),
    (btn::BTN_NORTH, 0, buttons0::TRIANGLE),
    // L1, R1, L2 and R2.
    (btn::BTN_TL, 1, 1 << 0),
    (btn::BTN_TR, 1, 1 << 1),
    (btn::BTN_TL2, 1, 1 << 2),
    (btn::BTN_TR2, 1, 1 << 3),
    // Create, or Share on a DualShock 4, and Options.
    (btn::BTN_SELECT, 1, 1 << 4),
    (btn::BTN_START, 1, 1 << 5),
    // L3 and R3, the sticks.
    (btn::BTN_THUMBL, 1, 1 << 6),
    (btn::BTN_THUMBR, 1, 1 << 7),
    (btn::BTN_MODE, 2, buttons2::PS_HOME),
];

/// `ps_gamepad_hat_mapping`, clockwise from up; the last is the centre.
const HAT: [(i32, i32); 9] = [
    (0, -1),
    (1, -1),
    (1, 0),
    (1, 1),
    (0, 1),
    (-1, 1),
    (-1, 0),
    (-1, -1),
    (0, 0),
];

/// A node that goes away with this.
struct Node(DeviceId, Arc<DeviceNode>);

impl Node {
    fn register(caps: DeviceCaps, outputs: DeviceOutputs) -> Self {
        let (id, node) = ROUTER.register_device_with(caps, outputs);
        Self(id, node)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        ROUTER.unregister_device(self.0);
    }
}

pub(super) struct Nodes {
    touchpad: Node,
    sensors: Node,
    gamepad: Node,
}

/// The motors: `dualsense_play_effect` and `dualshock4_play_effect`.
struct Motors(Weak<Pad>);

impl RumbleSink for Motors {
    fn rumble(&self, strong: u16, weak: u16) {
        if let Some(pad) = self.0.upgrade() {
            let levels = ((strong / 256) as u8, (weak / 256) as u8);
            pad.change(|state| state.changes.rumble = Some(levels));
        }
    }
}

fn axis(min: i32, max: i32) -> AxisInfo {
    AxisInfo {
        min,
        max,
        ..AxisInfo::default()
    }
}

impl Nodes {
    pub(super) fn new(pad: &Pad, address: &str) -> Self {
        let gamepad = gamepad(pad, address);
        let sensors = Node::register(sensor_caps(pad, address), DeviceOutputs::default());
        let touchpad = Node::register(touchpad_caps(pad, address), DeviceOutputs::default());
        Self {
            touchpad,
            sensors,
            gamepad,
        }
    }

    /// The game pad's name in sysfs: "Use gamepad input device name as
    /// primary device name for e.g. LEDs."
    pub(super) fn name(&self) -> String {
        format!("input{}", self.gamepad.0 .0)
    }
}

/// `ps_allocate_input_dev`.
fn identity(pad: &Pad, address: &str, suffix: &str) -> DeviceCaps {
    let info = pad.hid.info();
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        &format!("{}{suffix}", info.name),
        "",
        address,
        InputId::new(
            info.bus,
            info.vendor as u16,
            info.product as u16,
            info.version as u16 | VERSION_PATCH,
        ),
    );
    caps
}

/// `ps_gamepad_create`.
#[inline(never)]
fn gamepad(pad: &Pad, address: &str) -> Node {
    let mut caps = identity(pad, address, "");
    for code in AXES {
        caps.add_abs_info(code, axis(0, 255));
    }
    for code in [abs::ABS_HAT0X, abs::ABS_HAT0Y] {
        caps.add_abs_info(code, axis(-1, 1));
    }
    for (code, _, _) in BUTTONS {
        caps.add_key(code);
    }
    let ff = Memless::attach(&mut caps, Arc::new(Motors(pad.this.clone())));
    let node = Node::register(
        caps,
        DeviceOutputs {
            event: None,
            ff: Some(ff),
        },
    );
    // "Set initial resting state for joysticks to 128 (center)."
    for code in [abs::ABS_X, abs::ABS_Y, abs::ABS_RX, abs::ABS_RY] {
        node.1.set_abs(code, 128, axis(0, 255));
    }
    node
}

/// `ps_sensors_create`.
#[inline(never)]
fn sensor_caps(pad: &Pad, address: &str) -> DeviceCaps {
    let mut caps = identity(pad, address, " Motion Sensors");
    caps.add_prop(prop::ACCELEROMETER);
    caps.add_msc(msc::MSC_TIMESTAMP);
    let mut add = |axes: [u16; 3], range: i32, res: i32| {
        for code in axes {
            caps.add_abs_info(
                code,
                AxisInfo {
                    fuzz: 16,
                    res,
                    ..axis(-range, range)
                },
            );
        }
    };
    add(ACCEL_AXES, ACCEL_RANGE, ACCEL_PER_G);
    add(GYRO_AXES, GYRO_RANGE, GYRO_PER_DEG_S);
    caps
}

/// `ps_touchpad_create` with `input_mt_init_slots(…, 2, INPUT_MT_POINTER)`.
#[inline(never)]
fn touchpad_caps(pad: &Pad, address: &str) -> DeviceCaps {
    let height = if pad.model.is_dualsense() {
        DUALSENSE_HEIGHT
    } else {
        DUALSHOCK4_HEIGHT
    };
    let mut caps = identity(pad, address, " Touchpad");
    caps.add_prop(prop::POINTER);
    caps.add_prop(prop::BUTTONPAD);
    for code in [
        btn::BTN_LEFT,
        btn::BTN_TOUCH,
        btn::BTN_TOOL_FINGER,
        btn::BTN_TOOL_DOUBLETAP,
    ] {
        caps.add_key(code);
    }
    for (code, max) in [
        (abs::ABS_X, WIDTH - 1),
        (abs::ABS_Y, height - 1),
        (abs::ABS_MT_SLOT, 1),
        (abs::ABS_MT_TRACKING_ID, LAST_TRACKING_ID),
        (abs::ABS_MT_POSITION_X, WIDTH - 1),
        (abs::ABS_MT_POSITION_Y, height - 1),
    ] {
        caps.add_abs_info(code, axis(0, max));
    }
    caps
}

// ── Events ────────────────────────────────────────────────────────────

/// The events of one report on one node, under one `SYN_REPORT`.
struct Frame<'a> {
    node: &'a DeviceNode,
    time: u64,
    open: bool,
}

impl<'a> Frame<'a> {
    fn new(node: &'a DeviceNode, time: u64) -> Self {
        Self {
            node,
            time,
            open: false,
        }
    }

    /// `input_event`.
    fn emit(&mut self, type_: EventType, code: u16, value: i32) {
        self.open |= self.node.dispatch_change(EvdevEvent {
            time: self.time,
            type_,
            code,
            value,
        });
    }

    /// `input_sync`.
    fn sync(self) {
        if self.open {
            self.node.dispatch(EvdevEvent::syn_report(self.time));
        }
    }
}

/// What turns reports into events, and what it remembers of the last ones.
pub(super) struct Decoder {
    gamepad: Arc<DeviceNode>,
    sensors: Arc<DeviceNode>,
    touchpad: Arc<DeviceNode>,
    clock: SensorClock,
    fingers: MtEvdevState,
    /// The tracking id of the finger in each place, and the next new one.
    ids: [Option<i32>; 2],
    next_id: i32,
    /// `last_btn_mic_state`.
    mic_button: bool,
}

impl Decoder {
    pub(super) fn new(nodes: &Nodes) -> Self {
        Self {
            gamepad: nodes.gamepad.1.clone(),
            sensors: nodes.sensors.1.clone(),
            touchpad: nodes.touchpad.1.clone(),
            clock: SensorClock::default(),
            fingers: MtEvdevState::new(2),
            ids: [None; 2],
            next_id: 0,
            mic_button: false,
        }
    }

    /// Send what `input` says to the nodes. Returns whether the microphone's
    /// button of a DualSense went down.
    pub(super) fn dispatch(
        &mut self,
        input: &Input,
        calibration: &Calibration,
        dualsense: bool,
    ) -> bool {
        let now = narf_time::monotonic_ns();

        let mut frame = Frame::new(&self.gamepad, now);
        for (code, value) in AXES.into_iter().zip(input.axes) {
            frame.emit(EventType::Abs, code, value.into());
        }
        let hat = usize::from(input.buttons[0] & buttons0::HAT);
        let (x, y) = HAT[hat.min(HAT.len() - 1)];
        frame.emit(EventType::Abs, abs::ABS_HAT0X, x);
        frame.emit(EventType::Abs, abs::ABS_HAT0Y, y);
        for (code, byte, bit) in BUTTONS {
            let down = input.buttons[byte] & bit != 0;
            frame.emit(EventType::Key, code, down.into());
        }
        frame.sync();

        let mut frame = Frame::new(&self.sensors, now);
        for ((code, scale), raw) in GYRO_AXES.into_iter().zip(calibration.gyro).zip(input.gyro) {
            frame.emit(EventType::Abs, code, scale.apply(raw));
        }
        for ((code, scale), raw) in ACCEL_AXES
            .into_iter()
            .zip(calibration.accel)
            .zip(input.accel)
        {
            frame.emit(EventType::Abs, code, scale.apply(raw));
        }
        let (thirds, bits) = if dualsense { (1, 32) } else { (16, 16) };
        let micros = self.clock.advance(input.clock, thirds, bits);
        frame.emit(EventType::Msc, msc::MSC_TIMESTAMP, micros as i32);
        frame.sync();

        let pressed = input.buttons[2] & buttons2::TOUCHPAD != 0;
        match input.touches.split_last() {
            Some((last, earlier)) => {
                let (held, _) = self.fingers.button_states();
                for touches in earlier {
                    self.touch(touches, held);
                }
                self.touch(last, pressed);
            }
            // Not read since the last report, and the button is no finger.
            None => {
                let node = &self.touchpad;
                self.fingers
                    .dispatch_frame(node, &[], pressed, false, false);
            }
        }

        let mic_button = input.buttons[2] & buttons2::MIC_MUTE != 0;
        let went_down = dualsense && mic_button && !self.mic_button;
        self.mic_button = mic_button;
        went_down
    }

    /// `input_mt_report_slot_state` for both places, and the frame's end.
    fn touch(&mut self, touches: &[Touch; 2], pressed: bool) {
        let mut slot = 0;
        let updates = touches.map(|touch| {
            let id = &mut self.ids[slot];
            let (x, y) = touch.unwrap_or_default();
            if touch.is_some() && id.is_none() {
                *id = Some(self.next_id);
                self.next_id = (self.next_id + 1) & LAST_TRACKING_ID;
            } else if touch.is_none() {
                *id = None;
            }
            slot += 1;
            MtContactUpdate {
                slot: slot - 1,
                active: touch.is_some(),
                tracking_id: id.unwrap_or(-1),
                x,
                y,
                pressure: None,
                touch_major: None,
                touch_minor: None,
                distance: None,
                tool_type: None,
            }
        });
        self.fingers
            .dispatch_frame(&self.touchpad, &updates, pressed, false, false);
    }
}
