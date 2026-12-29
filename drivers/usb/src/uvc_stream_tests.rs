// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of the streams of a camera on the modelled transport.

use super::*;

/// The endpoints that the controller has, by DCI.
fn endpoints(transport: &FixtureTransport) -> Vec<u8> {
    transport.state.lock().endpoints.clone()
}

/// STREAMOFF gives the endpoint back, and so does a STREAMON that fails: the
/// controller does not give it out twice, and the next stream needs it.
fn smoke_uvc_streams_can_start_again() -> TestResult {
    let (transport, _, dev, ctx, events) = match uvc_fixture_bound(false, true) {
        Ok(bound) => bound,
        Err(error) => return TestResult::Fail(error),
    };
    if fixture_streamon(&dev, &events, &ctx) != Ok(fixture_eno(5)) {
        return TestResult::Fail("STREAMON should fail with the camera's refusal");
    }
    if !endpoints(&transport).is_empty() {
        return TestResult::Fail("a stream that did not start should leave no endpoint");
    }
    transport.state.lock().fail_set_interface = false;
    for _ in 0..3 {
        if fixture_streamon(&dev, &events, &ctx) != Ok(0) {
            return TestResult::Fail("STREAMON should work each time");
        }
        if endpoints(&transport) != [3] {
            return TestResult::Fail("the stream should have its endpoint");
        }
        if fixture_streamoff(&dev, &events, &ctx) != Ok(0) {
            return TestResult::Fail("STREAMOFF should work each time");
        }
        if !endpoints(&transport).is_empty() {
            return TestResult::Fail("STREAMOFF should give the endpoint back");
        }
        if let Err(error) = fixture_qbuf_all(&dev, &events, &ctx) {
            return TestResult::Fail(error);
        }
    }
    // One that a stream before left behind does not keep the next from starting.
    transport.state.lock().endpoints.push(3);
    if fixture_streamon(&dev, &events, &ctx) != Ok(0) {
        return TestResult::Fail("an endpoint left behind should not matter");
    }
    narf_drivers_video::devfs_bridge::__reset_for_test();
    crate::uvc::__reset_uvc_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/usb/uvc", smoke_uvc_streams_can_start_again);

/// `uvc_video_stop_streaming`: an interface with one setting is not told to
/// change it, and learns of the end of its stream by the endpoint.
fn smoke_uvc_one_setting_ends_by_its_endpoint() -> TestResult {
    // The endpoint belongs to setting 0, and there is no other.
    let mut blob = uvc_fixture_config_blob_bulk_only();
    let second = blob.windows(4).position(|bytes| bytes == [9, 4, 1, 1]);
    let Some(second) = second else {
        return TestResult::Fail("the camera should have a second setting");
    };
    blob.drain(second..second + 9);
    let total = (blob.len() as u16).to_le_bytes();
    blob[2..4].copy_from_slice(&total);
    let (transport, _, dev, ctx, events) = match uvc_fixture_bound_with_blob(false, false, &blob) {
        Ok(bound) => bound,
        Err(error) => return TestResult::Fail(error),
    };
    let before = transport.log().len();
    if fixture_streamon(&dev, &events, &ctx) != Ok(0)
        || fixture_streamoff(&dev, &events, &ctx) != Ok(0)
    {
        return TestResult::Fail("the camera should stream");
    }
    let log = transport.log().split_off(before);
    let changed = |transfer: &FixtureXfer| matches!(transfer, FixtureXfer::SetInterface { .. });
    if log.iter().any(changed) {
        return TestResult::Fail("there is no setting to change");
    }
    // CLEAR_FEATURE of ENDPOINT_HALT.
    let cleared = FixtureXfer::OtherControlOut {
        request: 1,
        value: 0,
    };
    if log.last() != Some(&cleared) {
        return TestResult::Fail("the camera should be told by its endpoint");
    }
    narf_drivers_video::devfs_bridge::__reset_for_test();
    crate::uvc::__reset_uvc_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/uvc",
    smoke_uvc_one_setting_ends_by_its_endpoint
);

/// VideoStreaming interface `number` of the modelled camera, which has its data
/// from terminal `link` and sends it to `endpoint`.
fn streaming_interface(number: u8, endpoint: u8, link: u8) -> Vec<u8> {
    let blob = uvc_fixture_config_blob();
    let at = |setting: u8| {
        let mut places = blob.windows(4);
        places.position(|bytes| bytes == [9, 4, 1, setting])
    };
    let (Some(first), Some(second)) = (at(0), at(1)) else {
        return Vec::new();
    };
    let mut out = blob[first..].to_vec();
    let second = second - first;
    // The interface in both settings, its header, and its endpoint.
    out[2] = number;
    out[9 + 6] = endpoint;
    out[9 + 8] = link;
    out[second + 2] = number;
    out[second + 9 + 2] = endpoint;
    out
}

/// A device with two cameras. The first streams from two chains, one with a
/// Processing Unit and one without, and the second has the stream `last`.
fn two_cameras(last: &[u8]) -> Vec<u8> {
    let camera = |id: u8| {
        let mut terminal = [0u8; 18];
        terminal[..6].copy_from_slice(&[18, 0x24, 2, id, 0x01, 0x02]);
        terminal[14] = 3;
        terminal.to_vec()
    };
    let output = |id: u8, source: u8| alloc::vec![9, 0x24, 3, id, 0x01, 0x01, 0, source, 0];
    let parts = [
        alloc::vec![9, 2, 0, 0, 5, 1, 0, 0x80, 50],
        alloc::vec![9, 4, 0, 0, 0, 0x0e, 1, 0, 0],
        alloc::vec![14, 0x24, 1, 0, 1, 0, 0, 0, 0, 0, 0, 2, 1, 2],
        camera(1),
        // Brightness alone.
        alloc::vec![11, 0x24, 5, 2, 1, 0, 0, 2, 1, 0, 0],
        output(3, 2),
        camera(4),
        output(6, 4),
        streaming_interface(1, 0x81, 3),
        streaming_interface(2, 0x82, 6),
        alloc::vec![9, 4, 3, 0, 0, 0x0e, 1, 0, 0],
        alloc::vec![13, 0x24, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 4],
        camera(1),
        output(3, 1),
        last.to_vec(),
    ];
    let mut config = parts.concat();
    let total = (config.len() as u16).to_le_bytes();
    config[2..4].copy_from_slice(&total);
    config
}

/// How many controls the video node `node` has.
fn controls_of(node: usize) -> Option<usize> {
    let device = narf_drivers_video::devfs_bridge::get_device(node)?;
    let controls = device.lock().controls.len();
    Some(controls)
}

/// `uvc_register_chains`: each stream has a node, with the controls of its chain,
/// and streams at an endpoint of its own beside the others.
fn smoke_uvc_every_stream_has_a_node() -> TestResult {
    use crate::class_registry::SuspendOutcome;
    use crate::uvc::UVC_DEVICES;
    narf_drivers_video::devfs_bridge::__reset_for_test();
    crate::uvc::__reset_uvc_for_test();
    let transport = FixtureTransport::new(false, false, Vec::new());
    transport.set_control_table(uvc_fixture_control_table());
    let config = two_cameras(&streaming_interface(4, 0x83, 3));
    let hub = Some((0xc0, 1));
    let bind = crate::uvc::bind_cameras_with_transport(&transport, 7, &config, hub);
    if narf_scheduler::block_on(bind) != Ok(alloc::vec![alloc::vec![0, 1], alloc::vec![2]]) {
        return TestResult::Fail("each camera should have a node for each stream");
    }
    let bound: Vec<(u8, u8, usize)> = {
        let devices = UVC_DEVICES.lock();
        let of = devices.iter();
        of.map(|d| (d.vc_iface, d.vs_iface, d.video_node)).collect()
    };
    let found: Vec<(u8, u8, Option<usize>)> = {
        let of = bound.iter();
        of.map(|&(vc, vs, node)| (vc, vs, controls_of(node)))
            .collect()
    };
    if found != [(0, 1, Some(1)), (0, 2, Some(0)), (3, 4, Some(0))] {
        return TestResult::Fail("a node should have the controls of its own chain");
    }
    let mut nodes: Vec<usize> = UVC_DEVICES.lock().iter().map(|d| d.video_node).collect();
    nodes.dedup();
    if nodes.len() != 3 {
        return TestResult::Fail("the nodes should have numbers of their own");
    }
    let parked = || {
        let parked = crate::uvc::suspend_uvc_port(0, 0xc0, 1);
        matches!(narf_scheduler::block_on(parked), SuspendOutcome::Parked)
    };
    if !parked() {
        return TestResult::Fail("a device that does not stream may sleep");
    }
    for (idx, want) in [(1, alloc::vec![5]), (0, alloc::vec![5, 3])] {
        let start = crate::uvc::negotiate_and_activate_video_stream_with(
            &transport,
            idx,
            uvc_fixture_wish(),
        );
        if narf_scheduler::block_on(start).is_err() || endpoints(&transport) != want {
            return TestResult::Fail("streams should run side by side");
        }
    }
    let stop = crate::uvc::deactivate_video_stream_with(&transport, 0);
    if narf_scheduler::block_on(stop).is_err() || endpoints(&transport) != [5] {
        return TestResult::Fail("the end of one stream should leave the other");
    }
    if parked() {
        return TestResult::Fail("a device does not sleep while any node streams");
    }
    crate::uvc::detach_uvc(0, 7);
    if crate::uvc::attached_uvc_count() != 0 {
        return TestResult::Fail("all nodes should go with the device");
    }
    narf_drivers_video::devfs_bridge::__reset_for_test();
    crate::uvc::__reset_uvc_for_test();
    TestResult::Pass
}
kernel_test_in!("drivers/usb/uvc", smoke_uvc_every_stream_has_a_node);

/// A camera without a format that V4L2 has a name for is none, and the other one
/// of the device is used all the same.
fn smoke_uvc_one_camera_does_without_the_other() -> TestResult {
    narf_drivers_video::devfs_bridge::__reset_for_test();
    crate::uvc::__reset_uvc_for_test();
    let transport = FixtureTransport::new(false, false, Vec::new());
    let mut last = streaming_interface(4, 0x83, 3);
    // The GUID of its format, after the interface and its header.
    last[9 + 14 + 5..][..16].fill(0xee);
    let config = two_cameras(&last);
    let bind = crate::uvc::bind_cameras_with_transport(&transport, 7, &config, None);
    if narf_scheduler::block_on(bind) != Ok(alloc::vec![alloc::vec![0, 1]]) {
        return TestResult::Fail("the camera that works should be bound");
    }
    narf_drivers_video::devfs_bridge::__reset_for_test();
    crate::uvc::__reset_uvc_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/uvc",
    smoke_uvc_one_camera_does_without_the_other
);

/// `uvc_register_chains`: a camera of which one stream has no known format is not used, and
/// another one of the device is. A stream that describes no format takes nothing from the rest.
fn smoke_uvc_a_camera_is_used_with_all_its_streams() -> TestResult {
    narf_drivers_video::devfs_bridge::__reset_for_test();
    crate::uvc::__reset_uvc_for_test();
    let transport = FixtureTransport::new(false, false, Vec::new());
    let mut config = two_cameras(&streaming_interface(4, 0x83, 3));
    let second = config.windows(4).position(|bytes| bytes == [9, 4, 2, 0]);
    let Some(second) = second else {
        return TestResult::Fail("the first camera should have a second stream");
    };
    // The GUID of its format, after the interface and its header.
    let format = second + 9 + 14;
    config[format + 5..][..16].fill(0xee);
    let bind = crate::uvc::bind_cameras_with_transport(&transport, 7, &config, None);
    if narf_scheduler::block_on(bind) != Ok(alloc::vec![alloc::vec![0]]) {
        return TestResult::Fail("only the second camera should be bound");
    }
    let mut cameras = narf_drivers_video::uvc::topology::cameras(&config);
    if cameras
        .first()
        .map(|camera| camera.usable_streams().is_none())
        != Some(true)
    {
        return TestResult::Fail("the first camera should have no use");
    }
    let camera = &mut cameras[0];
    // The header alone.
    for stream in camera.streams.iter_mut().filter(|s| s.interface == 2) {
        stream.descriptors.truncate(14);
    }
    let usable = camera.usable_streams().map(|streams| streams.len());
    if usable != Some(1) {
        return TestResult::Fail("a stream without formats should leave the other one");
    }
    narf_drivers_video::devfs_bridge::__reset_for_test();
    crate::uvc::__reset_uvc_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/uvc",
    smoke_uvc_a_camera_is_used_with_all_its_streams
);
