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
