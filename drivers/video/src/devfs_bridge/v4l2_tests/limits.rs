// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! What a camera is asked for the limits of its controls, and when.

use super::unit_controls::{integer, GET_CUR, SET_CUR};
use super::*;
use crate::uvc::ControlId;
use crate::v4l2_ioctl::{ControlState, ExtensionUnit, ExtensionUnits, UnitHookFuture};
use crate::v4l2_ioctl::{ASK_DEF, ASK_MAX, ASK_MIN, ASK_RES};

const GET_MIN: u8 = 0x82;
const GET_MAX: u8 = 0x83;
const GET_RES: u8 = 0x84;
const GET_DEF: u8 = 0x87;
const EIO: i64 = 5;
const DISABLED: u32 = 1;

type Node = Arc<IrqSafeSpinLock<VideoDevice>>;

/// A camera that answers each request for a control with one number, or fails it.
#[derive(Debug)]
struct Limits {
    answers: IrqSafeSpinLock<Vec<(u8, Result<u32, i64>)>>,
    asked: IrqSafeSpinLock<Vec<u8>>,
}

impl Limits {
    /// A camera whose default, least and greatest value and step are `told`.
    fn new(told: [u32; 4]) -> Arc<Self> {
        let camera = Limits {
            answers: IrqSafeSpinLock::new(Vec::new()),
            asked: IrqSafeSpinLock::new(Vec::new()),
        };
        for (request, value) in [GET_DEF, GET_MIN, GET_MAX, GET_RES].into_iter().zip(told) {
            camera.answer(request, Ok(value));
        }
        Arc::new(camera)
    }

    fn answer(&self, request: u8, answer: Result<u32, i64>) {
        let mut answers = self.answers.lock();
        answers.retain(|(other, _)| *other != request);
        answers.push((request, answer));
    }

    /// The requests since the last call.
    fn asked(&self) -> Vec<u8> {
        core::mem::take(&mut self.asked.lock())
    }
}

impl ExtensionUnits for Limits {
    fn units(&self) -> Vec<ExtensionUnit> {
        Vec::new()
    }

    fn query(&self, request: u8, _unit: u8, _selector: u8, data: Vec<u8>) -> UnitHookFuture {
        self.asked.lock().push(request);
        let answers = self.answers.lock();
        let answer = answers.iter().find(|(other, _)| *other == request);
        let answer = match answer {
            _ if request == SET_CUR => Ok(data),
            Some((_, Ok(value))) => {
                let mut told = value.to_le_bytes().to_vec();
                told.resize(data.len(), 0);
                Ok(told)
            }
            Some((_, Err(errno))) => Err(*errno),
            None => Err(32),
        };
        Box::pin(async move { answer })
    }
}

/// Control `id` of unit 2, or of terminal 1, whose limits the camera tells by the requests
/// `asks`.
fn asking(id: ControlId, asks: u8) -> ControlState {
    let unit = if id.selector_and_is_ct().1 { 1 } else { 2 };
    ControlState {
        ctrl_type: id.kind().v4l2_type(),
        min: 0,
        max: 0,
        step: 0,
        asks,
        ..integer(unit, id)
    }
}

/// VIDIOC_QUERYCTRL for `id`: its least and greatest value, step, default and flags.
fn limits(dev: &Node, m: &Mock, id: ControlId) -> Option<([i32; 4], u32)> {
    m.put_u32(0, id.v4l2_id());
    let done = ioctl(dev, m, ioc(DIR_WR, 36, 68)) == 0;
    done.then(|| ([40, 44, 48, 52].map(|off| m.get_i32(off)), m.get_u32(56)))
}

/// VIDIOC_S_CTRL: the errno, and the value that the control has then.
fn set(dev: &Node, m: &Mock, id: ControlId, value: i32) -> (u64, i32) {
    m.put_u32(0, id.v4l2_id());
    m.put_u32(4, value as u32);
    let ret = ioctl(dev, m, ioc(DIR_WR, 28, 8));
    (ret, m.get_i32(4))
}

/// `uvc_ctrl_populate_cache`: the camera is asked for the limits of a control by the first
/// request that needs them, and not again once it told them all.
fn limits_are_asked_for_when_needed() -> TestResult {
    use ControlId::{AutoFocus, Brightness, Gain};
    const WHICH_MAX: u32 = 0x0f03_0000;
    let dev = small();
    let index = dev.lock().index;
    let camera = Limits::new([3, 1, 9, 2]);
    camera.answer(GET_CUR, Ok(5));
    set_extension_units(index, camera.clone());
    let all = ASK_DEF | ASK_MIN | ASK_MAX | ASK_RES;
    let mut gain = asking(Gain, all);
    gain.flags = crate::v4l2_ioctl::V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX;
    let mut focus = asking(AutoFocus, ASK_DEF);
    (focus.max, focus.step) = (1, 1);
    set_controls(index, vec![asking(Brightness, all), gain, focus]);
    let m = Mock::new(true);
    if !camera.asked().is_empty()
        || ext_ctrls(&dev, &m, 71, 0, &[(Brightness.v4l2_id(), 0)]).1 != [5]
        || camera.asked() != [GET_CUR]
    {
        return TestResult::Fail("the value of a control needs no limits");
    }
    let requests = [GET_DEF, GET_MIN, GET_MAX, GET_RES];
    if limits(&dev, &m, Brightness) != Some(([1, 9, 2, 3], 0)) || camera.asked() != requests {
        return TestResult::Fail("QUERYCTRL should have the camera asked for all limits");
    }
    if limits(&dev, &m, Brightness) != Some(([1, 9, 2, 3], 0))
        || set(&dev, &m, Brightness, 100) != (0, 9)
        || camera.asked() != [SET_CUR]
    {
        return TestResult::Fail("limits that are known should not be asked for");
    }
    if set(&dev, &m, Gain, 6) != (0, 7) || camera.asked() != [&requests[..], &[SET_CUR]].concat() {
        return TestResult::Fail("a set should have the camera asked for the limits first");
    }
    let greatest = ext_ctrls(&dev, &m, 71, WHICH_MAX, &[(Gain.v4l2_id(), 0)]);
    if greatest != (0, vec![9], 0) || !camera.asked().is_empty() {
        return TestResult::Fail("G_EXT_CTRLS should tell the greatest value");
    }
    if set(&dev, &m, AutoFocus, 4) != (0, 1) || camera.asked() != [GET_CUR, SET_CUR] {
        return TestResult::Fail("a switch can be set without its default");
    }
    if limits(&dev, &m, AutoFocus) != Some(([0, 1, 1, 1], 0)) || camera.asked() != [GET_DEF] {
        return TestResult::Fail("a switch has nothing but its default to ask for");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", limits_are_asked_for_when_needed);

/// `__uvc_query_v4l2_ctrl`: a control whose limits the camera does not tell is marked for
/// good. Each request that needs them has the camera asked again, and has their errno until
/// it answers.
fn a_control_without_limits_is_disabled() -> TestResult {
    use ControlId::{AeMode, AutoFocus, Brightness, Gain};
    let dev = small();
    let index = dev.lock().index;
    let camera = Limits::new([3, 1, 9, 2]);
    camera.answer(GET_CUR, Ok(0));
    set_extension_units(index, camera.clone());
    let all = ASK_DEF | ASK_MIN | ASK_MAX | ASK_RES;
    let mut focus = asking(AutoFocus, ASK_DEF);
    (focus.max, focus.step) = (1, 1);
    let mut mode = asking(AeMode, ASK_DEF | ASK_RES);
    (mode.max, mode.step, mode.menu_mask) = (3, 1, 0b1111);
    mode.menu = AeMode.menu_names();
    set_controls(
        index,
        vec![asking(Brightness, all), asking(Gain, all), focus, mode],
    );
    let m = Mock::new(true);
    // Something went wrong on the way, so the camera is asked twice.
    camera.answer(GET_MIN, Err(EIO));
    let twice = [GET_DEF, GET_MIN, GET_DEF, GET_MIN];
    if limits(&dev, &m, Brightness) != Some(([0; 4], DISABLED)) || camera.asked() != twice {
        return TestResult::Fail("the control should be marked, without limits");
    }
    if set(&dev, &m, Brightness, 5).0 != eno(EIO) || camera.asked() != twice[..2] {
        return TestResult::Fail("to set it should fail as its limits did");
    }
    // The camera refuses to tell another one.
    camera.answer(GET_MIN, Ok(1));
    camera.answer(GET_RES, Err(34));
    let once = [GET_DEF, GET_MIN, GET_MAX, GET_RES];
    if limits(&dev, &m, Gain) != Some(([0; 4], DISABLED)) || camera.asked() != once {
        return TestResult::Fail("the step is one of the limits, and a refusal counts at once");
    }
    if set(&dev, &m, AeMode, 4).0 != eno(34) || !camera.asked().is_empty() {
        return TestResult::Fail("what no menu has needs no answer of the camera");
    }
    let item = |index: u32| {
        m.put_u32(0, AeMode.v4l2_id());
        m.put_u32(4, index);
        ioctl(&dev, &m, ioc(DIR_WR, 37, 44))
    };
    if (item(1), item(4)) != (eno(34), eno(22)) {
        return TestResult::Fail("QUERYMENU should fail as GET_RES does");
    }
    // Now it answers: automatic and aperture priority.
    camera.answer(GET_RES, Ok(0b1010));
    camera.asked();
    if limits(&dev, &m, Brightness) != Some(([1, 9, 10, 3], DISABLED)) || camera.asked() != once {
        return TestResult::Fail("the limits should be asked for again, and the mark stay");
    }
    if set(&dev, &m, Gain, 20) != (0, 9) {
        return TestResult::Fail("a control that has its limits now can be set");
    }
    if [0, 1, 2, 3].map(item) != [0, eno(22), eno(22), 0]
        || set(&dev, &m, AeMode, 2).0 != eno(22)
        || set(&dev, &m, AeMode, 3) != (0, 3)
    {
        return TestResult::Fail("the menu should have what the camera says");
    }
    // A switch without a default can be set.
    camera.answer(GET_DEF, Err(32));
    if limits(&dev, &m, AutoFocus) != Some(([0; 4], DISABLED))
        || set(&dev, &m, AutoFocus, 1) != (0, 1)
    {
        return TestResult::Fail("a switch without a default is marked, and can be set");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", a_control_without_limits_is_disabled);

/// `__uvc_queryctrl_boundaries` and `uvc_ctrl_clamp`: a control has the limits that the
/// camera says, whatever they are.
fn limits_are_as_the_camera_says_them() -> TestResult {
    use ControlId::{ExposureTimeAbsolute, Gain, PanSpeed, RoiAuto};
    let dev = small();
    let index = dev.lock().index;
    let m = Mock::new(true);
    let all = ASK_DEF | ASK_MIN | ASK_MAX | ASK_RES;
    // The least value is above the greatest, and there is no step.
    set_extension_units(index, Limits::new([7, 10, 5, 0]));
    set_controls(index, vec![asking(Gain, all)]);
    if limits(&dev, &m, Gain) != Some(([10, 5, 0, 7], 0)) {
        return TestResult::Fail("the range should be the camera's");
    }
    if [3, 5, 7, 12].map(|value| set(&dev, &m, Gain, value)) != [(0, 10), (0, 5), (0, 5), (0, 5)] {
        return TestResult::Fail("a value should be held to that range as in Linux");
    }
    // All of the bits count without a sign.
    set_extension_units(index, Limits::new([7, 1, u32::MAX, 1]));
    set_controls(index, vec![asking(ExposureTimeAbsolute, all)]);
    if limits(&dev, &m, ExposureTimeAbsolute) != Some(([1, -1, 1, 7], 0))
        || set(&dev, &m, ExposureTimeAbsolute, 500) != (0, 500)
    {
        return TestResult::Fail("the greatest exposure time has no sign");
    }
    // The bits that there are, in the last two bytes of the control.
    let units = Limits::new([0; 4]);
    set_extension_units(index, units.clone());
    let roi = asking(RoiAuto, ASK_DEF | ASK_MIN | ASK_MAX);
    set_controls(index, vec![roi]);
    if limits(&dev, &m, RoiAuto) != Some(([0; 4], 0))
        || units.asked() != [GET_DEF, GET_MIN, GET_MAX]
    {
        return TestResult::Fail("a bit mask has no step");
    }
    // A speed is as great the other way.
    set_extension_units(index, Limits::new([0x0100, 0x0100, 0x0800, 0x0100]));
    set_controls(index, vec![asking(PanSpeed, all)]);
    if limits(&dev, &m, PanSpeed) != Some(([-8, 8, 1, 1], 0)) {
        return TestResult::Fail("the least speed is the greatest one the other way");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", limits_are_as_the_camera_says_them);
