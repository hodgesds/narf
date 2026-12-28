// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! What a camera is asked for when an application names something in between.

use super::*;
use crate::v4l2_ioctl::{nearest_frame_interval, FrameSize};

fn size(intervals: &[u32], continuous: Option<(u32, u32, u32)>) -> FrameSize {
    FrameSize {
        index: 1,
        width: 640,
        height: 480,
        max_frame_bytes: 0,
        default_interval: 333_333,
        intervals: intervals.to_vec(),
        continuous,
    }
}

/// `uvc_try_frame_interval`: a list is walked until it gets worse, and a range is
/// left only at its end.
fn frame_intervals_snap_as_in_uvcvideo() -> TestResult {
    let list = size(&[100, 200, 300], None);
    let unsorted = size(&[300, 100, 200], None);
    let range = size(&[], Some((100, 1000, 100)));
    let still = size(&[], Some((100, 1000, 0)));
    for (size, want, answer) in [
        (&list, 0, 100),
        (&list, 150, 200),
        (&list, 249, 200),
        (&list, u32::MAX, 300),
        (&unsorted, 300, 300),
        (&unsorted, 200, 200),
        (&range, 149, 100),
        (&range, 150, 200),
        (&range, 5000, 1000),
        (&still, 123, 123),
    ] {
        if nearest_frame_interval(size, want) != answer {
            return TestResult::Fail("an interval should become the camera's nearest");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", frame_intervals_snap_as_in_uvcvideo);

/// A width counts in 16 bits: 0x10280 is 640 to `uvc_v4l2_try_format`.
fn sizes_count_in_sixteen_bits() -> TestResult {
    let dev = small();
    let m = Mock::new(true);
    for off in 0..52 {
        m.put_u32(off * 4, 0);
    }
    m.put_u32(0, 1);
    m.put_u32(8, 0x1_0000 | 48);
    m.put_u32(12, 0x1_0000 | 32);
    m.put_u32(16, YUYV);
    if ioctl(&dev, &m, ioc(DIR_WR, 64, 208)) != 0 {
        return TestResult::Fail("TRY_FMT should succeed");
    }
    if (m.get_u32(8), m.get_u32(12)) != (48, 32) {
        return TestResult::Fail("TRY_FMT should answer a size of the camera");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", sizes_count_in_sixteen_bits);

/// `v4l_create_bufs` cleans the format it was given.
fn create_bufs_cleans_the_format() -> TestResult {
    let dev = small();
    let m = Mock::new(true);
    for (private, colorspace, left) in [(0, 8, 0), (0xfeed_cafe, 8, 2), (0xfeed_cafe, 99, 0)] {
        for off in 0..64 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(8, 1); // MMAP
        m.put_u32(16, 1);
        m.put_u32(44, SMALL);
        m.put_u32(48, colorspace);
        m.put_u32(52, private);
        m.put_u32(60, 2); // ycbcr_enc
        m.put_u32(64, 77); // quantization
        if ioctl(&dev, &m, ioc(DIR_WR, 92, 256)) != 0 {
            return TestResult::Fail("CREATE_BUFS of no buffer should succeed");
        }
        if m.get_u32(52) != 0xfeed_cafe || (m.get_u32(60), m.get_u32(64)) != (left, 0) {
            return TestResult::Fail("CREATE_BUFS should clean the colours");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", create_bufs_cleans_the_format);
