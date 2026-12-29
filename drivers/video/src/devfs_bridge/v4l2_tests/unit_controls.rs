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

/// An integer control of the standard from -100 to 100, in unit `unit`.
pub(super) fn integer(unit: u8, id: ControlId) -> ControlState {
    ControlState::integer(id.v4l2_id(), id.name(), -100, 100, 1, 0, 0).of(unit, id)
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
    units.hold((1, 0x0D), &[5, 0, 0, 0, 0xfd, 0xff, 0xff, 0xff]);
    if ext_ctrls(&dev, &m, 72, 0, &[(TiltAbsolute.v4l2_id(), -4)]).0 != 0
        || units.held((1, 0x0D)) != Some(vec![5, 0, 0, 0, 0xfc, 0xff, 0xff, 0xff])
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
