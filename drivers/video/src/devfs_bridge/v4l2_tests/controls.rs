// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Requests for controls that a camera takes in part, and what files hear.

use super::*;
use crate::v4l2_ioctl::{
    Committed, ControlHookFuture, ControlOps, ControlState, FdEvents, SetHookFuture,
};

type Node = Arc<IrqSafeSpinLock<VideoDevice>>;

const BRIGHTNESS: u32 = 0x0098_0900;
const CONTRAST: u32 = 0x0098_0901;
const SATURATION: u32 = 0x0098_0902;
const AE_MODE: u32 = 0x009a_0901;
const EXPOSURE: u32 = 0x009a_0902;

fn get(_node: usize, _id: u32) -> ControlHookFuture {
    Box::pin(async { Ok(42) })
}

/// Takes the first unit's controls and one of the next, and refuses the third.
fn set_in_part(_node: usize, values: Vec<(u32, i32)>, _commit: bool) -> SetHookFuture {
    Box::pin(async move {
        Ok(match values.as_slice() {
            [first, second, _] => Committed {
                taken: vec![(first.0, true), (second.0, false)],
                failed: Some((34, 2)),
            },
            all => Committed {
                taken: all.iter().map(|(id, _)| (*id, true)).collect(),
                failed: None,
            },
        })
    })
}

/// What the file that subscribed hears next: the control, its value and what
/// changed.
fn heard(dev: &Node, m: &Mock, events: &Arc<IrqSafeSpinLock<FdEvents>>) -> Option<[u32; 3]> {
    let got = ioctl_ev(dev, m, ioc(DIR_R, 89, 136), events) == 0;
    got.then(|| [96, 16, 8].map(|off| m.get_u32(off)))
}

fn subscribe(dev: &Node, m: &Mock, events: &Arc<IrqSafeSpinLock<FdEvents>>, id: u32) -> bool {
    m.put_u32(0, 3);
    m.put_u32(4, id);
    m.put_u32(8, 0);
    ioctl_ev(dev, m, ioc(DIR_W, 90, 32), events) == 0
}

/// `__uvc_ctrl_commit`: what the camera took before it refused a control stays,
/// `error_idx` names that control, and files hear only of units that took all.
fn a_refusal_ends_the_request() -> TestResult {
    let dev = small();
    let index = dev.lock().index;
    let m = Mock::new(true);
    let ops = ControlOps {
        get,
        set: set_in_part,
    };
    set_control_ops(index, ops);
    let events = Arc::new(IrqSafeSpinLock::new(FdEvents::new()));
    if !subscribe(&dev, &m, &events, BRIGHTNESS) || !subscribe(&dev, &m, &events, CONTRAST) {
        return TestResult::Fail("SUBSCRIBE_EVENT should succeed");
    }
    let old = dev
        .lock()
        .controls
        .iter()
        .find(|c| c.id == SATURATION)
        .map(|c| c.value);
    let wanted = [(BRIGHTNESS, 10), (CONTRAST, 20), (SATURATION, 30)];
    let (ret, _, at) = ext_ctrls(&dev, &m, 72, 0, &wanted);
    if ret != eno(34) || at != 2 {
        return TestResult::Fail("the errno and the place are those of the refused control");
    }
    let values = [BRIGHTNESS, CONTRAST, SATURATION].map(|id| {
        let g = dev.lock();
        let control = g.controls.iter().find(|c| c.id == id);
        control.map(|c| c.value)
    });
    if values != [Some(10), Some(20), old] {
        return TestResult::Fail("what the camera took should stay");
    }
    if heard(&dev, &m, &events) != Some([BRIGHTNESS, 10, 1]) || events.lock().has_events() {
        return TestResult::Fail("only a unit that took all of the request has events");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", a_refusal_ends_the_request);

/// `uvc_ctrl_send_slave_event`: with the control that decides about it a control
/// may have another value, which the camera is asked for. One that the camera
/// sets in its own time has no event yet.
fn a_dependent_control_tells_its_present_value() -> TestResult {
    let dev = small();
    let index = dev.lock().index;
    let m = Mock::new(true);
    let mut mode = ControlState::integer(AE_MODE, "Auto Exposure", 0, 3, 1, 3, 3);
    mode.ctrl_type = 3;
    mode.menu_mask = 0b1010;
    let exposure = ControlState::integer(EXPOSURE, "Exposure Time, Absolute", 1, 100, 1, 1, 1);
    let mut slow = ControlState::integer(BRIGHTNESS, "Brightness", 0, 100, 1, 1, 1);
    slow.info = crate::v4l2_ioctl::INFO_ASYNCHRONOUS;
    set_controls(index, vec![slow, mode, exposure]);
    let ops = ControlOps {
        get,
        set: set_in_part,
    };
    set_control_ops(index, ops);
    let events = Arc::new(IrqSafeSpinLock::new(FdEvents::new()));
    if ![EXPOSURE, BRIGHTNESS]
        .iter()
        .all(|id| subscribe(&dev, &m, &events, *id))
    {
        return TestResult::Fail("SUBSCRIBE_EVENT should succeed");
    }
    if ext_ctrls(&dev, &m, 72, 0, &[(AE_MODE, 1), (BRIGHTNESS, 5)]).0 != 0 {
        return TestResult::Fail("S_EXT_CTRLS should succeed");
    }
    if heard(&dev, &m, &events) != Some([EXPOSURE, 42, 3]) || events.lock().has_events() {
        return TestResult::Fail("the exposure should come with its value and flags alone");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/video/v4l2",
    a_dependent_control_tells_its_present_value
);
