// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! The metadata node of a camera.

use super::*;
use crate::v4l2_ioctl::{__take_frame_for_test, deliver_header};

const META: u32 = 13;
const UVCH: u32 = u32::from_le_bytes(*b"UVCH");

type Node = Arc<IrqSafeSpinLock<VideoDevice>>;

fn nodes() -> Option<(Node, Node)> {
    let video = small();
    let meta = video.lock().meta_node.clone()?;
    Some((video, meta))
}

/// The node has its own type and format, and few requests.
fn metadata_node_has_its_own_format() -> TestResult {
    let Some((video, meta)) = nodes() else {
        return TestResult::Fail("a camera should have a metadata node");
    };
    let m = Mock::new(true);
    for (dev, device_caps) in [(&video, 0x0420_0001), (&meta, 0x04a0_0000)] {
        if ioctl(dev, &m, ioc(DIR_R, 0, 104)) != 0
            || (m.get_u32(84), m.get_u32(88)) != (0x84a0_0001, device_caps)
        {
            return TestResult::Fail("QUERYCAP should tell both nodes apart");
        }
    }
    let format = |nr: u32, buf_type: u32, size: u32| {
        for off in 0..52 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(0, buf_type);
        m.put_u32(8, YUYV);
        m.put_u32(12, size);
        let ret = ioctl(&meta, &m, ioc(DIR_WR, nr, 208));
        (ret, m.get_u32(8), m.get_u32(12))
    };
    if format(4, META, 0) != (0, UVCH, 10240)
        || format(64, META, 20000) != (0, UVCH, 20000)
        || format(5, META, 1) != (0, UVCH, 10240)
        || format(4, 1, 0).0 != eno(22)
    {
        return TestResult::Fail("the format should be that of payload headers");
    }
    // G_CTRL, ENUMINPUT, EXPBUF and SUBSCRIBE_EVENT.
    for (dir, nr, size) in [
        (DIR_WR, 27, 8),
        (DIR_WR, 26, 80),
        (DIR_WR, 16, 64),
        (DIR_W, 90, 32),
    ] {
        if ioctl(&meta, &m, ioc(dir, nr, size)) != eno(25) {
            return TestResult::Fail("a metadata node has no such request");
        }
    }
    let first = video.lock().index;
    let second = meta.lock().index;
    unregister_video(first);
    if get_device(second).is_some() || !meta.lock().disconnected {
        return TestResult::Fail("the metadata node should go with its camera");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", metadata_node_has_its_own_format);

/// The headers of a frame are in the buffer that completes with it.
fn headers_come_with_their_frame() -> TestResult {
    let Some((video, meta)) = nodes() else {
        return TestResult::Fail("a camera should have a metadata node");
    };
    let m = Mock::new(true);
    let index = video.lock().index;
    let header = [
        12u8, 0x8c, 1, 2, 3, 4, // length, flags, PTS
        5, 6, 7, 8, 9, 10, // SCR
    ];
    let start = request(&video, &m, 2, 1) == 0
        && on_buffer(&video, &m, QBUF, 0) == 0
        && stream(&video, &m, true) == 0;
    m.put_u32(0, 1);
    m.put_u32(4, META);
    m.put_u32(8, 1);
    if !start || ioctl(&meta, &m, ioc(DIR_WR, 8, 20)) != 0 {
        return TestResult::Fail("both nodes should have a queue of their own");
    }
    for off in 0..22 {
        m.put_u32(off * 4, 0);
    }
    m.put_u32(4, META);
    m.put_u32(60, 1);
    if ioctl(&meta, &m, ioc(DIR_WR, QBUF, 88)) != 0 || m.get_u32(4) != META {
        return TestResult::Fail("QBUF of a metadata buffer should succeed");
    }
    m.put_u32(0, META);
    if ioctl(&meta, &m, ioc(DIR_W, 18, 4)) != 0 {
        return TestResult::Fail("STREAMON of the metadata node should succeed");
    }
    // The same clock again, no clock, and nothing at all say nothing new.
    deliver_header(index, &header, 0x123, 7);
    deliver_header(index, &header, 0x124, 7);
    deliver_header(index, &[6, 0x84, 1, 2, 3, 4], 0x125, 7);
    deliver_header(index, &[2, 0x80], 0x126, 7);
    if meta.lock().readiness.mask() & POLL_IN != 0 {
        return TestResult::Fail("metadata waits for its frame");
    }
    video.lock().deliver_frame(vec![1; SMALL as usize]);
    if meta.lock().readiness.mask() & POLL_IN == 0 {
        return TestResult::Fail("metadata should be there with its frame");
    }
    let times = |dev: &Node| {
        let g = dev.lock();
        (g.buffers[0].timestamp_ns, g.buffers[0].sequence)
    };
    if times(&meta) != times(&video) {
        return TestResult::Fail("metadata should have the time and number of its frame");
    }
    let block = __take_frame_for_test(&mut meta.lock()).unwrap_or_default();
    if block.len() != 22
        || block[..8] != 7u64.to_ne_bytes()
        || block[8..10] != 0x123u16.to_ne_bytes()
        || block[10..] != header
    {
        return TestResult::Fail("a block should be time, frame number and header");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", headers_come_with_their_frame);

/// `uvc_meta_init`: a camera with more in its headers has a format for that,
/// which has all of each header.
fn metadata_formats_are_the_cameras() -> TestResult {
    use crate::v4l2_ioctl::V4L2_META_FMT_D4XX as D4XX;
    let Some((video, meta)) = nodes() else {
        return TestResult::Fail("a camera should have a metadata node");
    };
    let index = video.lock().index;
    let m = Mock::new(true);
    let set = |cmd: u32, format: u32| {
        m.put_u32(0, META);
        m.put_u32(8, format);
        m.put_u32(12, 0);
        (ioctl(&meta, &m, ioc(DIR_WR, cmd, 208)), m.get_u32(8))
    };
    let uvch = u32::from_le_bytes(*b"UVCH");
    if set(5, D4XX) != (0, uvch) {
        return TestResult::Fail("a format that the camera lacks should be UVCH");
    }
    if !add_metadata_format(index, D4XX) || set(64, D4XX) != (0, D4XX) || set(4, 0).1 != uvch {
        return TestResult::Fail("TRY_FMT should find the format and leave the old one");
    }
    let listed = |at: u32| {
        m.put_u32(0, at);
        m.put_u32(4, META);
        (ioctl(&meta, &m, ioc(DIR_WR, 2, 64)), m.get_u32(44))
    };
    if listed(0) != (0, uvch) || listed(1) != (0, D4XX) || listed(2).0 != eno(22) {
        return TestResult::Fail("ENUM_FMT should list both");
    }
    if set(5, D4XX) != (0, D4XX) || set(4, 0).1 != D4XX {
        return TestResult::Fail("S_FMT should take the format");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", metadata_formats_are_the_cameras);
