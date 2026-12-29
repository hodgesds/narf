// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Requests for controls that a camera takes in part, and what files hear.

use super::*;
use crate::v4l2_ioctl::{
    Committed, ControlHookFuture, ControlOps, ControlState, FdEvents, SetHookFuture, StreamOps,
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

/// What the camera was asked to stream, and to set, last.
static WISH: IrqSafeSpinLock<Option<VsProbeCommit>> = IrqSafeSpinLock::new(None);
static SET: IrqSafeSpinLock<Vec<(u32, i32)>> = IrqSafeSpinLock::new(Vec::new());

fn probe(_node: usize, wish: VsProbeCommit) -> crate::v4l2_ioctl::ProbeHookFuture {
    *WISH.lock() = Some(wish);
    Box::pin(async move { Ok(wish) })
}

/// The stream starts, and what was set before it is forgotten.
fn start(_node: usize, _control: VsProbeCommit) -> crate::v4l2_ioctl::StreamHookFuture {
    SET.lock().clear();
    Box::pin(async { Ok(()) })
}

fn stop(_node: usize) -> crate::v4l2_ioctl::StreamHookFuture {
    Box::pin(async { Ok(()) })
}

fn set_and_note(_node: usize, values: Vec<(u32, i32)>, _commit: bool) -> SetHookFuture {
    let taken = values.iter().map(|(id, _)| (*id, true)).collect();
    *SET.lock() = values;
    let failed = None;
    Box::pin(async move { Ok(Committed { taken, failed }) })
}

/// `UVC_QUIRK_RESTORE_CTRLS_ON_INIT` and `UVC_QUIRK_PROBE_EXTRAFIELDS`: a camera
/// that forgets its controls gets the last values again when its stream starts, but
/// is not moved again, and one that wants its frame size back gets it.
fn known_weaknesses_are_made_up_for() -> TestResult {
    const PAN_RELATIVE: u32 = 0x009a_0904;
    __reset_for_test();
    let told = VsProbeCommit {
        hint: 1,
        format_index: 1,
        frame_index: 1,
        frame_interval: 333_333,
        max_video_frame_size: 12_345,
        max_payload_transfer_size: 800,
        ..Default::default()
    };
    for weak in [true, false] {
        let camera = CameraInfo {
            wants_frame_size: weak,
            forgets_controls: weak,
            ..Default::default()
        };
        let formats = crate::v4l2_ioctl::default_formats();
        let index = register_camera(camera, formats, Some(told));
        let Some(dev) = get_device(index) else {
            return TestResult::Fail("register_camera should give a node");
        };
        let control = |id| ControlState::integer(id, "Control", 0, 100, 1, 1, 1);
        set_controls(index, [BRIGHTNESS, PAN_RELATIVE].map(control).to_vec());
        let set = set_and_note;
        set_control_ops(index, ControlOps { get, set });
        set_stream_ops(index, StreamOps { probe, start, stop });
        let m = Mock::new(true);
        for (off, value) in [(0, 1), (8, 640), (12, 480), (16, YUYV)] {
            m.put_u32(off, value);
        }
        *WISH.lock() = None;
        let size = if weak { 12_345 } else { 0 };
        if ioctl(&dev, &m, ioc(DIR_WR, 64, 208)) != 0
            || WISH.lock().map(|wish| wish.max_video_frame_size) != Some(size)
        {
            return TestResult::Fail("only a camera that wants it gets its frame size");
        }
        for (id, value) in [(BRIGHTNESS, 3), (PAN_RELATIVE, 4), (BRIGHTNESS, 5)] {
            if ext_ctrls(&dev, &m, 72, 0, &[(id, value)]).0 != 0 {
                return TestResult::Fail("S_EXT_CTRLS should succeed");
            }
        }
        for off in [0, 4, 8] {
            m.put_u32(off, 1);
        }
        if ioctl(&dev, &m, ioc(DIR_WR, 8, 20)) != 0 {
            return TestResult::Fail("REQBUFS should succeed");
        }
        m.put_u32(0, 1);
        if ioctl(&dev, &m, ioc(DIR_W, 18, 4)) != 0 {
            return TestResult::Fail("STREAMON should succeed");
        }
        let again: &[(u32, i32)] = if weak { &[(BRIGHTNESS, 5)] } else { &[] };
        if *SET.lock() != again {
            return TestResult::Fail("only a camera that forgets is told again");
        }
        m.put_u32(0, 1);
        ioctl(&dev, &m, ioc(DIR_W, 19, 4));
        unregister_video(index);
    }
    SET.lock().clear();
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", known_weaknesses_are_made_up_for);

/// `uvc_ctrl_status_event`: what the camera says of a control reaches the files that
/// subscribed. The one that set it knows, once: the next value is news to it.
fn the_camera_tells_what_changed() -> TestResult {
    let dev = small();
    let index = dev.lock().index;
    let m = Mock::new(true);
    let mut slow = ControlState::integer(BRIGHTNESS, "Brightness", 0, 100, 1, 1, 1);
    slow.info = crate::v4l2_ioctl::INFO_ASYNCHRONOUS;
    let mut mode = ControlState::integer(AE_MODE, "Auto Exposure", 0, 3, 1, 3, 3);
    (mode.ctrl_type, mode.menu_mask) = (3, 0b1010);
    let exposure = ControlState::integer(EXPOSURE, "Exposure Time, Absolute", 1, 100, 1, 1, 1);
    set_controls(index, vec![slow, mode, exposure]);
    let set = set_in_part;
    set_control_ops(index, ControlOps { get, set });
    let files = [0; 2].map(|_| Arc::new(IrqSafeSpinLock::new(FdEvents::new())));
    for file in &files {
        if ![BRIGHTNESS, EXPOSURE]
            .iter()
            .all(|id| subscribe(&dev, &m, file, *id))
        {
            return TestResult::Fail("SUBSCRIBE_EVENT should succeed");
        }
    }
    m.put_u32(0, BRIGHTNESS);
    m.put_u32(4, 5);
    if ioctl_ev(&dev, &m, ioc(DIR_WR, 28, 8), &files[0]) != 0 || files[1].lock().has_events() {
        return TestResult::Fail("S_CTRL should say nothing before the camera does");
    }
    let tell = |id: u32, value: i32| {
        let own = vec![(id, value)];
        let told = crate::v4l2_ioctl::control_changed(index, (2, 2), &[], own);
        narf_scheduler::block_on(told);
    };
    tell(BRIGHTNESS, 5);
    if files[0].lock().has_events() || heard(&dev, &m, &files[1]) != Some([BRIGHTNESS, 5, 1]) {
        return TestResult::Fail("the others should hear that the control is set");
    }
    tell(BRIGHTNESS, 7);
    if files
        .iter()
        .any(|file| heard(&dev, &m, file) != Some([BRIGHTNESS, 7, 1]))
    {
        return TestResult::Fail("all should hear what the camera does by itself");
    }
    tell(AE_MODE, 1);
    if files
        .iter()
        .any(|file| heard(&dev, &m, file) != Some([EXPOSURE, 42, 3]))
    {
        return TestResult::Fail("a dependent control should be told with it");
    }
    // One that the node does not have.
    tell(SATURATION, 1);
    if files.iter().any(|file| file.lock().has_events()) {
        return TestResult::Fail("nothing else should be told");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", the_camera_tells_what_changed);

/// `uvc_video_chain`: the nodes that stream from one chain of units have its controls
/// together, with whoever subscribed to them, and the priorities of their files.
fn nodes_of_a_chain_share_its_controls() -> TestResult {
    let register = |chain_of| {
        let camera = CameraInfo {
            chain_of,
            ..Default::default()
        };
        register_camera(camera, Vec::new(), None)
    };
    let first = register(None);
    // The third is told of the second, and has its controls from the first.
    let second = register(Some(first));
    let third = register(Some(second));
    let other = register(None);
    let all = [first, second, third, other];
    let [Some(one), Some(two), Some(three), Some(alone)] = all.map(get_device) else {
        return TestResult::Fail("the nodes should be there");
    };
    let brightness = ControlState::integer(BRIGHTNESS, "Brightness", 0, 100, 1, 1, 1);
    set_controls(first, vec![brightness]);
    let m = Mock::new(true);
    let new_file = || Arc::new(IrqSafeSpinLock::new(FdEvents::new()));
    let files = [new_file(), new_file()];
    if !subscribe(&two, &m, &files[0], BRIGHTNESS) || !subscribe(&three, &m, &files[1], BRIGHTNESS)
    {
        return TestResult::Fail("each node should have the controls of the chain");
    }
    let (ret, ..) = ext_ctrls(&one, &m, 72, 0, &[(BRIGHTNESS, 10)]);
    if ret != 0
        || heard(&two, &m, &files[0]) != Some([BRIGHTNESS, 10, 1])
        || heard(&three, &m, &files[1]) != Some([BRIGHTNESS, 10, 1])
    {
        return TestResult::Fail("files of all nodes should hear of a control");
    }
    // What the camera says comes to each of its nodes, and is told once.
    for node in [first, second, third] {
        let own = vec![(BRIGHTNESS, 20)];
        let told = crate::v4l2_ioctl::control_changed(node, (2, 2), &[], own);
        narf_scheduler::block_on(told);
    }
    if heard(&two, &m, &files[0]) != Some([BRIGHTNESS, 20, 1]) || files[0].lock().has_events() {
        return TestResult::Fail("a file should hear once what the camera tells");
    }
    one.lock().opens.lock()[3] += 1;
    let highest = [&two, &three, &alone].map(|dev| dev.lock().highest_priority());
    one.lock().opens.lock()[3] -= 1;
    if highest != [3, 3, 0] {
        return TestResult::Fail("the priority is that of the chain");
    }
    for node in all {
        unregister_video(node);
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", nodes_of_a_chain_share_its_controls);
