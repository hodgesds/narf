// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Requests for controls that a camera takes in part, and what files hear.

use super::unit_controls::{integer, FakeUnits, SET_CUR};
use super::*;
use crate::uvc::ControlId;
use crate::v4l2_ioctl::{ControlState, FdEvents, StreamOps};

type Node = Arc<IrqSafeSpinLock<VideoDevice>>;

const BRIGHTNESS: u32 = 0x0098_0900;
const CONTRAST: u32 = 0x0098_0901;
const SATURATION: u32 = 0x0098_0902;
const AE_MODE: u32 = 0x009a_0901;
const EXPOSURE: u32 = 0x009a_0902;

/// The auto exposure, which is automatic, with manual and aperture priority, and the
/// exposure time that it decides about, both of unit 1.
fn exposure() -> [ControlState; 2] {
    let mut mode = ControlState::integer(AE_MODE, "Auto Exposure", 0, 3, 1, 3, 3);
    (mode.ctrl_type, mode.menu_mask) = (3, 0b1010);
    let time = ControlState::integer(EXPOSURE, "Exposure Time, Absolute", 1, 100, 1, 1, 1);
    [
        mode.of(1, ControlId::AeMode),
        time.of(1, ControlId::ExposureTimeAbsolute),
    ]
}

/// A brightness of unit 2 that takes its time.
fn slow_brightness() -> ControlState {
    ControlState {
        info: crate::v4l2_ioctl::INFO_ASYNCHRONOUS,
        ..integer(2, ControlId::Brightness)
    }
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
    let units = FakeUnits::of(&dev);
    units.refuse((SET_CUR, 3, 7), 34);
    let controls = vec![
        integer(2, ControlId::Brightness),
        integer(3, ControlId::Contrast),
        integer(3, ControlId::Saturation),
    ];
    set_controls(index, controls);
    let events = Arc::new(IrqSafeSpinLock::new(FdEvents::new()));
    if !subscribe(&dev, &m, &events, BRIGHTNESS) || !subscribe(&dev, &m, &events, CONTRAST) {
        return TestResult::Fail("SUBSCRIBE_EVENT should succeed");
    }
    let wanted = [(BRIGHTNESS, 10), (CONTRAST, 20), (SATURATION, 30)];
    let (ret, _, at) = ext_ctrls(&dev, &m, 72, 0, &wanted);
    if ret != eno(34) || at != 2 {
        return TestResult::Fail("the errno and the place are those of the refused control");
    }
    let values = [(2, 2), (3, 3), (3, 7)].map(|place| units.held(place));
    if values != [Some(vec![10, 0]), Some(vec![20, 0]), None] {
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
    let units = FakeUnits::of(&dev);
    units.hold((1, 4), &[42, 0, 0, 0]);
    let [mode, time] = exposure();
    set_controls(index, vec![slow_brightness(), mode, time]);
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

/// What the camera was asked to stream last, and its units.
static WISH: IrqSafeSpinLock<Option<VsProbeCommit>> = IrqSafeSpinLock::new(None);
static UNITS: IrqSafeSpinLock<Option<Arc<FakeUnits>>> = IrqSafeSpinLock::new(None);

fn probe(_node: usize, wish: VsProbeCommit) -> crate::v4l2_ioctl::ProbeHookFuture {
    *WISH.lock() = Some(wish);
    Box::pin(async move { Ok(wish) })
}

/// The stream starts, and what was set before it is forgotten.
fn start(_node: usize, _control: VsProbeCommit) -> crate::v4l2_ioctl::StreamHookFuture {
    if let Some(units) = &*UNITS.lock() {
        units.asked();
    }
    Box::pin(async { Ok(()) })
}

fn stop(_node: usize) -> crate::v4l2_ioctl::StreamHookFuture {
    Box::pin(async { Ok(()) })
}

/// VIDIOC_REQBUFS of one buffer, and VIDIOC_STREAMON.
fn stream_on(dev: &Node, m: &Mock) -> bool {
    for off in [0, 4, 8] {
        m.put_u32(off, 1);
    }
    let buffers = ioctl(dev, m, ioc(DIR_WR, 8, 20)) == 0;
    m.put_u32(0, 1);
    buffers && ioctl(dev, m, ioc(DIR_W, 18, 4)) == 0
}

/// `UVC_QUIRK_RESTORE_CTRLS_ON_INIT` and `UVC_QUIRK_PROBE_EXTRAFIELDS`: a camera
/// that forgets its controls gets the last values again when its stream starts, but
/// is not moved again, and one that wants its frame size back gets it.
fn known_weaknesses_are_made_up_for() -> TestResult {
    let pan_speed = ControlId::PanSpeed.v4l2_id();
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
            units: vec![2, 1],
            entities: vec![1, 2],
            ..Default::default()
        };
        let formats = crate::v4l2_ioctl::default_formats();
        let index = register_camera(camera, formats, Some(told));
        let Some(dev) = get_device(index) else {
            return TestResult::Fail("register_camera should give a node");
        };
        let units = FakeUnits::of(&dev);
        *UNITS.lock() = Some(units.clone());
        let controls = vec![
            integer(2, ControlId::Brightness),
            integer(1, ControlId::PanSpeed),
        ];
        set_controls(index, controls);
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
        for (id, value) in [(BRIGHTNESS, 3), (pan_speed, 4), (BRIGHTNESS, 5)] {
            if ext_ctrls(&dev, &m, 72, 0, &[(id, value)]).0 != 0 {
                return TestResult::Fail("S_EXT_CTRLS should succeed");
            }
        }
        if !stream_on(&dev, &m) {
            return TestResult::Fail("STREAMON should succeed");
        }
        let again = [(SET_CUR, 2, 2, vec![5, 0])];
        if units.asked() != again[usize::from(!weak)..] {
            return TestResult::Fail("only a camera that forgets is told again");
        }
        m.put_u32(0, 1);
        ioctl(&dev, &m, ioc(DIR_W, 19, 4));
        unregister_video(index);
    }
    *UNITS.lock() = None;
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", known_weaknesses_are_made_up_for);

/// `uvc_ctrl_restore_values`: the start of a stream has the controls of all chains of the
/// camera set again, in the order of the units' descriptors, those that a program only
/// tried among them. What the camera refuses is what it was before, and ends it.
fn all_chains_have_their_controls_again() -> TestResult {
    use ControlId::{Brightness, Contrast, Focus, Zoom};
    __reset_for_test();
    let told = VsProbeCommit {
        hint: 1,
        format_index: 1,
        frame_index: 1,
        frame_interval: 333_333,
        max_video_frame_size: 640 * 480 * 2, // YUYV, the first default format.
        max_payload_transfer_size: 800,
        ..Default::default()
    };
    let register = |units: Vec<u8>, camera_of| {
        let camera = CameraInfo {
            forgets_controls: true,
            entities: vec![1, 4, 2, 3],
            units,
            camera_of,
            ..Default::default()
        };
        let formats = crate::v4l2_ioctl::default_formats();
        register_camera(camera, formats, Some(told))
    };
    // Terminal 1 leads to unit 2, and terminal 4 to unit 3.
    let one = register(vec![2, 1], None);
    let two = register(vec![3, 4], Some(one));
    let other = register(vec![2, 1], None);
    let (Some(first), Some(second)) = (get_device(one), get_device(two)) else {
        return TestResult::Fail("register_camera should give a node");
    };
    let units = FakeUnits::of(&first);
    set_extension_units(two, units.clone());
    *UNITS.lock() = Some(units.clone());
    set_controls(one, vec![integer(2, Brightness), integer(1, Zoom)]);
    set_controls(two, vec![integer(3, Contrast), integer(4, Focus)]);
    set_stream_ops(one, StreamOps { probe, start, stop });
    let m = Mock::new(true);
    let ask = |dev: &Node, nr: u32, id: ControlId, value: i32| {
        ext_ctrls(dev, &m, nr, 0, &[(id.v4l2_id(), value)]).0
    };
    let (set, attempt) = (72, 73);
    // The brightness was read, so that is what it stays at.
    units.hold((2, 2), &[8, 0]);
    if ask(&first, 71, Brightness, 0) != 0
        || ask(&first, attempt, Brightness, 9) != 0
        || ask(&first, set, Zoom, 3) != 0
        || ask(&second, set, Contrast, 4) != 0
        || ask(&second, set, Contrast, 5) != 0
        || ask(&second, set, Focus, 6) != 0
    {
        return TestResult::Fail("the controls should be there");
    }
    let all = [
        (SET_CUR, 1, 0x0B, vec![3, 0]),
        (SET_CUR, 4, 0x06, vec![6, 0]),
        (SET_CUR, 2, 0x02, vec![8, 0]),
        (SET_CUR, 3, 0x03, vec![5, 0]),
    ];
    if !stream_on(&first, &m) {
        return TestResult::Fail("the first stream should start");
    }
    if units.asked() != all {
        return TestResult::Fail("each unit should have its controls again, once");
    }
    m.put_u32(0, 1);
    ioctl(&first, &m, ioc(DIR_W, 19, 4));
    // The camera refuses the last one now, and the third at the start after that.
    units.refuse((SET_CUR, 3, 0x03), 34);
    if !stream_on(&first, &m) || units.asked() != all {
        return TestResult::Fail("a refusal should not keep the camera from streaming");
    }
    m.put_u32(0, 1);
    ioctl(&first, &m, ioc(DIR_W, 19, 4));
    units.refuse((SET_CUR, 2, 0x02), 34);
    if !stream_on(&first, &m) || units.asked() != all[..3] {
        return TestResult::Fail("nothing should follow a refusal");
    }
    m.put_u32(0, 1);
    ioctl(&first, &m, ioc(DIR_W, 19, 4));
    units.forgive();
    let mut again = all;
    // What was set before the value that the camera refused.
    again[3].3 = vec![4, 0];
    if !stream_on(&first, &m) || units.asked() != again {
        return TestResult::Fail("a refused value should give way to the one before it");
    }
    m.put_u32(0, 1);
    ioctl(&first, &m, ioc(DIR_W, 19, 4));
    *UNITS.lock() = None;
    for node in [one, two, other] {
        unregister_video(node);
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", all_chains_have_their_controls_again);

/// `uvc_ctrl_status_event`: what the camera says of a control reaches the files that
/// subscribed. The one that set it knows, once: the next value is news to it.
fn the_camera_tells_what_changed() -> TestResult {
    let dev = small();
    let index = dev.lock().index;
    let m = Mock::new(true);
    let units = FakeUnits::of(&dev);
    units.hold((1, 4), &[42, 0, 0, 0]);
    let [mode, time] = exposure();
    set_controls(index, vec![slow_brightness(), mode, time]);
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
    let tell = |place: (u8, u8), value: u8| {
        let mut data = [0; 11];
        data[0] = value;
        let told = crate::v4l2_ioctl::control_changed(index, place, &data);
        narf_scheduler::block_on(told);
    };
    tell((2, 2), 5);
    if files[0].lock().has_events() || heard(&dev, &m, &files[1]) != Some([BRIGHTNESS, 5, 1]) {
        return TestResult::Fail("the others should hear that the control is set");
    }
    tell((2, 2), 7);
    if files
        .iter()
        .any(|file| heard(&dev, &m, file) != Some([BRIGHTNESS, 7, 1]))
    {
        return TestResult::Fail("all should hear what the camera does by itself");
    }
    tell((1, 2), 1);
    if files
        .iter()
        .any(|file| heard(&dev, &m, file) != Some([EXPOSURE, 42, 3]))
    {
        return TestResult::Fail("a dependent control should be told with it");
    }
    // One that the node does not have.
    tell((2, 7), 1);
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
    set_controls(first, vec![integer(2, ControlId::Brightness)]);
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
        let told = crate::v4l2_ioctl::control_changed(node, (2, 2), &[20, 0]);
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
