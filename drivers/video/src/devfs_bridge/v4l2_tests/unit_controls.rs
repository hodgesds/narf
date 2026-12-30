// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! What a camera's units are asked and told for the controls of its nodes.

use super::*;
use crate::uvc::ControlId;
use crate::v4l2_ioctl::{ControlState, ExtensionUnit, ExtensionUnits, UnitHookFuture};

pub(super) const SET_CUR: u8 = 0x01;
pub(super) const GET_CUR: u8 = 0x81;

/// A request: its code, the unit, the selector, and what was sent.
pub(super) type Asked = (u8, u8, u8, Vec<u8>);

#[derive(Debug, Default)]
struct State {
    /// What controls hold, by unit and selector. The others hold zeroes.
    held: Vec<((u8, u8), Vec<u8>)>,
    asked: Vec<Asked>,
    /// The requests that fail, by code, unit and selector, with their errno.
    refused: Vec<((u8, u8, u8), i64)>,
}

/// A camera whose units hold what they are set to, and which notes each request.
#[derive(Debug)]
pub(super) struct FakeUnits(IrqSafeSpinLock<State>);

impl FakeUnits {
    /// Have the controls of `dev` ask a new camera.
    pub(super) fn of(dev: &Arc<IrqSafeSpinLock<VideoDevice>>) -> Arc<Self> {
        let units = Arc::new(FakeUnits(IrqSafeSpinLock::new(State::default())));
        let index = dev.lock().index;
        set_extension_units(index, units.clone());
        units
    }

    pub(super) fn hold(&self, place: (u8, u8), data: &[u8]) {
        let mut g = self.0.lock();
        g.held.retain(|(other, _)| *other != place);
        g.held.push((place, data.to_vec()));
    }

    pub(super) fn held(&self, place: (u8, u8)) -> Option<Vec<u8>> {
        let g = self.0.lock();
        let held = g.held.iter().find(|(other, _)| *other == place);
        held.map(|(_, data)| data.clone())
    }

    pub(super) fn refuse(&self, request: (u8, u8, u8), errno: i64) {
        self.0.lock().refused.push((request, errno));
    }

    /// No request fails any more.
    pub(super) fn forgive(&self) {
        self.0.lock().refused.clear();
    }

    /// The requests since the last call.
    pub(super) fn asked(&self) -> Vec<Asked> {
        core::mem::take(&mut self.0.lock().asked)
    }
}

impl ExtensionUnits for FakeUnits {
    fn units(&self) -> Vec<ExtensionUnit> {
        Vec::new()
    }

    fn query(&self, request: u8, unit: u8, selector: u8, data: Vec<u8>) -> UnitHookFuture {
        let place = (unit, selector);
        let refused = {
            let mut g = self.0.lock();
            let sent = if request == SET_CUR {
                data.clone()
            } else {
                Vec::new()
            };
            g.asked.push((request, unit, selector, sent));
            let mut refused = g.refused.iter();
            let refused = refused.find(|(which, _)| *which == (request, unit, selector));
            refused.map(|(_, errno)| *errno)
        };
        let answer = match (refused, request) {
            (Some(errno), _) => Err(errno),
            (None, SET_CUR) => {
                self.hold(place, &data);
                Ok(data)
            }
            (None, GET_CUR) => {
                let mut held = self.held(place).unwrap_or_default();
                held.resize(data.len(), 0);
                Ok(held)
            }
            (None, _) => Err(32),
        };
        Box::pin(async move { answer })
    }
}

/// An integer control of the standard up to 100, in unit `unit`. It begins at -100, or
/// at 0 if its values have no sign.
pub(super) fn integer(unit: u8, id: ControlId) -> ControlState {
    let min = if id.is_signed() { -100 } else { 0 };
    ControlState::integer(id.v4l2_id(), id.name(), min, 100, 1, 0, 0).of(unit, id)
}

/// `__uvc_ctrl_commit`: a request sends each UVC control once, with all of its fields,
/// in the order of the units in the chain and of the controls in each, whoever has
/// mapped them, and stops at a refusal.
fn a_request_goes_by_the_order_of_the_units() -> TestResult {
    use ControlId::{Brightness, Contrast, Gain, PanAbsolute, TiltAbsolute, Zoom};
    __reset_for_test();
    // An output has unit 5 next to it, then come the Processing Unit and the camera.
    let camera = CameraInfo {
        units: vec![5, 2, 1],
        ..Default::default()
    };
    let index = register_camera(camera, Vec::new(), None);
    let Some(dev) = get_device(index) else {
        return TestResult::Fail("register_camera should give a node");
    };
    let units = FakeUnits::of(&dev);
    let controls = [
        integer(1, TiltAbsolute),
        integer(1, PanAbsolute),
        integer(1, Zoom),
        integer(2, Gain),
        integer(5, Contrast),
        integer(2, Brightness),
    ];
    set_controls(index, controls.to_vec());
    let ids = [TiltAbsolute, Zoom, Gain, PanAbsolute, Contrast, Brightness];
    let wanted: Vec<(u32, i32)> = (1..).zip(ids).map(|(v, id)| (id.v4l2_id(), v)).collect();
    let set = |unit: u8, selector: u8, data: &[u8]| (SET_CUR, unit, selector, data.to_vec());
    // The units, and in each the bits of `bmControls`.
    let all = [
        set(5, 0x03, &[5, 0]),
        set(2, 0x02, &[6, 0]),
        set(2, 0x04, &[3, 0]),
        set(1, 0x0B, &[2, 0]),
        set(1, 0x0D, &[4, 0, 0, 0, 1, 0, 0, 0]),
    ];
    let m = Mock::new(true);
    let sent = || {
        let mut asked = units.asked();
        asked.retain(|asked| asked.0 == SET_CUR);
        asked
    };
    if ext_ctrls(&dev, &m, 73, 0, &wanted).0 != 0 || !sent().is_empty() {
        return TestResult::Fail("a try must send nothing");
    }
    if ext_ctrls(&dev, &m, 72, 0, &wanted).0 != 0 || sent() != all {
        return TestResult::Fail("each control must go once, in the order of the units");
    }
    // The camera refuses pan and tilt, of which the tilt is named first.
    units.refuse((SET_CUR, 1, 0x0D), 34);
    let (ret, _, at) = ext_ctrls(&dev, &m, 72, 0, &wanted);
    if (ret, at) != (eno(34), 0) || sent().len() != 5 {
        return TestResult::Fail("a refusal must name the control");
    }
    units.refuse((SET_CUR, 2, 0x02), 34);
    let (ret, _, at) = ext_ctrls(&dev, &m, 72, 0, &wanted);
    if (ret, at) != (eno(34), 5) || sent() != all[..2] {
        return TestResult::Fail("nothing must follow a refusal, of another unit either");
    }
    // One field of a control leaves the other.
    units.forgive();
    if ext_ctrls(&dev, &m, 72, 0, &[(TiltAbsolute.v4l2_id(), -4)]).0 != 0
        || units.held((1, 0x0D)) != Some(vec![4, 0, 0, 0, 0xfc, 0xff, 0xff, 0xff])
    {
        return TestResult::Fail("a new tilt must leave the pan");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/video/v4l2",
    a_request_goes_by_the_order_of_the_units
);

/// `uvc_find_control`: an id that controls of several units have is that of the first
/// unit in the chain, and the control that decides about another is one of its own unit.
fn the_first_unit_has_the_id() -> TestResult {
    use ControlId::{AeMode, ExposureTimeAbsolute, Zoom};
    __reset_for_test();
    let camera = CameraInfo {
        units: vec![2, 1, 4],
        ..Default::default()
    };
    let index = register_camera(camera, Vec::new(), None);
    let Some(dev) = get_device(index) else {
        return TestResult::Fail("register_camera should give a node");
    };
    let units = FakeUnits::of(&dev);
    let mode = |unit: u8| {
        let mut mode = integer(unit, AeMode);
        (mode.ctrl_type, mode.min, mode.max, mode.menu_mask) = (3, 0, 3, 0b11);
        mode
    };
    let controls = vec![
        mode(4),
        integer(4, ExposureTimeAbsolute),
        integer(4, Zoom),
        mode(1),
        integer(1, Zoom),
    ];
    set_controls(index, controls);
    // The first camera has manual exposure, 1, and the second automatic, 2.
    units.hold((1, 2), &[1]);
    units.hold((4, 2), &[2]);
    units.hold((1, 0x0B), &[7, 0]);
    let [mode, time, zoom] = [AeMode, ExposureTimeAbsolute, Zoom].map(ControlId::v4l2_id);
    let m = Mock::new(true);
    if ext_ctrls(&dev, &m, 71, 0, &[(mode, 0), (zoom, 0)]) != (0, vec![1, 7], 0) {
        return TestResult::Fail("the first terminal has the mode and the zoom");
    }
    if ext_ctrls(&dev, &m, 72, 0, &[(time, 5)]).0 != eno(13) {
        return TestResult::Fail("the mode of its own terminal has the exposure time");
    }
    units.asked();
    if ext_ctrls(&dev, &m, 72, 0, &[(zoom, 9)]).0 != 0
        || units.asked() != [(SET_CUR, 1, 0x0B, vec![9, 0])]
    {
        return TestResult::Fail("the zoom should go to the first terminal alone");
    }
    // Each id is listed once.
    let mut id = 0x009a_0001;
    for want in [mode, time, zoom] {
        m.put_u32(0, 0x8000_0000 | id);
        if ioctl(&dev, &m, ioc(DIR_WR, 36, 68)) != 0 || m.get_u32(0) != want {
            return TestResult::Fail("QUERYCTRL should walk the ids");
        }
        id = want;
    }
    m.put_u32(0, 0x8000_0000 | id);
    if ioctl(&dev, &m, ioc(DIR_WR, 36, 68)) != eno(22) {
        return TestResult::Fail("the zoom is the last one");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", the_first_unit_has_the_id);

/// `__uvc_ctrl_load_cur`: what a control is needs asking for once, unless the camera
/// changes it by itself, says that it changed, or never told it.
fn the_camera_is_asked_once() -> TestResult {
    use ControlId::{Brightness, Contrast, Focus, PanAbsolute, TiltAbsolute};
    let dev = small();
    let index = dev.lock().index;
    let units = FakeUnits::of(&dev);
    let mut focus = integer(1, Focus);
    focus.info = crate::v4l2_ioctl::INFO_AUTO_UPDATE;
    let controls = vec![
        integer(2, Brightness),
        integer(2, Contrast),
        focus,
        integer(1, PanAbsolute),
        integer(1, TiltAbsolute),
    ];
    set_controls(index, controls);
    units.hold((2, 2), &[9, 0]);
    units.hold((1, 6), &[8, 0]);
    let m = Mock::new(true);
    // The errno and the value, and which requests the camera had for that.
    let ask = |nr: u32, id: ControlId, value: i32| {
        let (ret, values, _) = ext_ctrls(&dev, &m, nr, 0, &[(id.v4l2_id(), value)]);
        let asked = units.asked().into_iter().map(|asked| asked.0);
        (ret, values[0], asked.collect::<Vec<u8>>())
    };
    let (get, set) = (71, 72);
    if ask(get, Brightness, 0) != (0, 9, vec![GET_CUR])
        || ask(get, Brightness, 0) != (0, 9, vec![])
        || ask(set, Brightness, 5) != (0, 5, vec![SET_CUR])
        || ask(get, Brightness, 0) != (0, 5, vec![])
    {
        return TestResult::Fail("a value that is known should not be asked for");
    }
    units.refuse((SET_CUR, 2, 2), 34);
    if ask(set, Brightness, 7).0 != eno(34) || ask(get, Brightness, 0) != (0, 5, vec![]) {
        return TestResult::Fail("a value that the camera refused is not its value");
    }
    if ask(get, Focus, 0) != (0, 8, vec![GET_CUR]) || ask(get, Focus, 0) != (0, 8, vec![GET_CUR]) {
        return TestResult::Fail("a control that changes by itself should be asked for");
    }
    units.hold((2, 2), &[6, 0]);
    let told = crate::v4l2_ioctl::control_changed(index, (2, 2), &[6, 0]);
    narf_scheduler::block_on(told);
    if ask(get, Brightness, 0) != (0, 6, vec![GET_CUR]) {
        return TestResult::Fail("the camera should be asked after it said something");
    }
    // Pan and tilt are one control of the camera.
    if ask(set, TiltAbsolute, 3) != (0, 3, vec![GET_CUR, SET_CUR])
        || ask(set, PanAbsolute, 2) != (0, 2, vec![SET_CUR])
        || ask(get, TiltAbsolute, 0) != (0, 3, vec![])
    {
        return TestResult::Fail("a set should ask for the other field once");
    }
    // One that is set whole was not read by that.
    if ask(set, Contrast, 1) != (0, 1, vec![SET_CUR])
        || ask(get, Contrast, 0) != (0, 1, vec![GET_CUR])
    {
        return TestResult::Fail("a value that the camera never told should be asked for");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", the_camera_is_asked_once);

/// `uvc_ctrl_mappings`: the region of interest is a rectangle in the memory of the
/// program, and beside it a bit mask of what the camera adjusts by it.
fn the_region_of_interest_is_a_rectangle() -> TestResult {
    use ControlId::{Brightness, RoiAuto, RoiRect};
    const EXT_CTRLS: usize = 256;
    const RECT: usize = 320;
    let dev = small();
    let index = dev.lock().index;
    let units = FakeUnits::of(&dev);
    let control = |id: ControlId| {
        let mut control = integer(1, id);
        control.ctrl_type = id.kind().v4l2_type();
        (control.min, control.max, control.step) = (0, 0, 0);
        control.flags = crate::v4l2_ioctl::V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX;
        control
    };
    let mut rect = control(RoiRect);
    rect.flags |= crate::v4l2_ioctl::V4L2_CTRL_FLAG_HAS_PAYLOAD;
    let mut auto = control(RoiAuto);
    auto.max = 0b1001;
    set_controls(index, vec![integer(2, Brightness), rect, auto]);
    let [rect, auto, brightness] = [RoiRect, RoiAuto, Brightness].map(ControlId::v4l2_id);
    // Lines 2 to 5, columns 1 to 9, and bit 3.
    units.hold((1, 0x14), &[2, 0, 1, 0, 5, 0, 9, 0, 8, 0]);
    let mut m = Mock::new(true);
    // The request `nr` for the rectangle, for which the program says that it has `size`
    // bytes. The errno, and that size afterwards.
    let ask = |m: &Mock, nr: u32, size: u32| {
        let array = [rect, size, 0, ARG as u32 + RECT as u32, 0];
        for (i, word) in array.into_iter().enumerate() {
            m.put_u32(EXT_CTRLS + i * 4, word);
        }
        if m.compat {
            // What follows a short address is none of the kernel's.
            m.put_u32(EXT_CTRLS + 16, 77);
        }
        let address = ARG as u32 + EXT_CTRLS as u32;
        let (request, size) = if m.compat {
            ([0, 1, 0, 0, 0, address, 0, 0], 24)
        } else {
            ([0, 1, 0, 0, 0, 0, address, 0], 32)
        };
        for (i, word) in request.into_iter().enumerate() {
            m.put_u32(i * 4, word);
        }
        (
            ioctl(&dev, m, ioc(DIR_WR, nr, size)),
            m.get_u32(EXT_CTRLS + 4),
        )
    };
    let shown = |m: &Mock| [0, 4, 8, 12].map(|off| m.get_i32(RECT + off));
    for compat in [false, true] {
        m.compat = compat;
        for off in [0, 4, 8, 12] {
            m.put_u32(RECT + off, 0);
        }
        if ask(&m, 71, 16) != (0, 16) || shown(&m) != [1, 2, 9, 4] {
            return TestResult::Fail("G_EXT_CTRLS should give the rectangle");
        }
    }
    m.compat = false;
    if ask(&m, 71, 4) != (eno(28), 16) || ask(&m, 72, 20).0 != eno(22) {
        return TestResult::Fail("the size should be that of a rectangle");
    }
    for (off, value) in [(0, 3), (4, 4), (8, 5), (12, 6)] {
        m.put_u32(RECT + off, value);
    }
    if ask(&m, 72, 16).0 != 0 || units.held((1, 0x14)) != Some(vec![4, 0, 3, 0, 9, 0, 7, 0, 8, 0]) {
        return TestResult::Fail("S_EXT_CTRLS should set the rectangle alone");
    }
    if ext_ctrls(&dev, &m, 72, 0, &[(auto, 0b11)]).1 != [1]
        || units.held((1, 0x14)) != Some(vec![4, 0, 3, 0, 9, 0, 7, 0, 1, 0])
    {
        return TestResult::Fail("only the bits that the camera has should be set");
    }
    // A number is all that VIDIOC_G_CTRL and VIDIOC_S_CTRL have.
    for (nr, want) in [(27, eno(28)), (28, eno(22))] {
        m.put_u32(0, rect);
        m.put_u32(4, 0);
        if ioctl(&dev, &m, ioc(DIR_WR, nr, 8)) != want {
            return TestResult::Fail("a rectangle is no number");
        }
    }
    let query = |id: u32| {
        m.put_u32(0, id);
        let ret = ioctl(&dev, &m, ioc(DIR_WR, 103, 232));
        // The id, the type, whether it has a payload, and the size of its value.
        let told = [0, 4, 72, 76].map(|off| m.get_u32(off));
        (ret == 0).then_some((told[0], told[1], told[2] & 0x100 != 0, told[3]))
    };
    let (next, compound) = (0x8000_0000, 0x4000_0000);
    if query(compound) != Some((rect, 0x107, true, 16))
        || query(compound | rect).is_some()
        || query(next | brightness) != Some((auto, 8, false, 4))
        || query(next | compound | brightness) != Some((rect, 0x107, true, 16))
    {
        return TestResult::Fail("a rectangle is listed with NEXT_COMPOUND alone");
    }
    // No rectangle, which its last line and column say.
    let told = crate::v4l2_ioctl::control_changed(index, (1, 0x14), &[9, 0, 1, 0, 5, 0, 9, 0]);
    narf_scheduler::block_on(told);
    units.hold((1, 0x14), &[9, 0, 1, 0, 5, 0, 9, 0, 0, 0]);
    if ask(&m, 71, 16).0 != eno(5) {
        return TestResult::Fail("a camera that tells no rectangle should be EIO");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", the_region_of_interest_is_a_rectangle);
