// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The requests of a 32-bit program, whose structures are laid out another way.

use super::*;

/// What stands after a structure, which no request may touch.
const GUARD: u32 = 0xA5A5_5A5A;

/// A 32-bit caller.
fn caller() -> Mock {
    let mut m = Mock::new(true);
    m.compat = true;
    m
}

/// Issue `cmd` with the words `fields` (offset, value) in a structure of `size`
/// bytes that is 0 otherwise. `None` if it wrote past the structure.
fn call(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    m: &Mock,
    (dir, nr, size): (u32, u32, u32),
    fields: &[(usize, u32)],
) -> Option<u64> {
    for off in (0..size as usize).step_by(4) {
        m.put_u32(off, 0);
    }
    m.put_u32(size as usize, GUARD);
    for &(off, value) in fields {
        m.put_u32(off, value);
    }
    let ret = ioctl(dev, m, ioc(dir, nr, size));
    (m.get_u32(size as usize) == GUARD).then_some(ret)
}

/// G_FMT, S_FMT, CREATE_BUFS and ENUMINPUT of a 32-bit program.
fn compat_formats_have_their_own_layout() -> TestResult {
    let dev = small();
    let m = caller();
    // type@0, then v4l2_pix_format at once.
    let format = |nr| {
        call(
            &dev,
            &m,
            (DIR_WR, nr, 204),
            &[(0, 1), (4, 48), (8, 32), (12, YUYV)],
        )
    };
    for nr in [4, 5, 64] {
        if format(nr) != Some(0)
            || [4, 8, 12, 24].map(|off| m.get_u32(off)) != [48, 32, YUYV, SMALL]
            || m.get_u32(0) != 1
        {
            return TestResult::Fail("a format should be where a 32-bit program looks");
        }
    }
    // A type that is not there, and one that a camera does not have.
    for buf_type in [0, 15, 9, 3] {
        if call(&dev, &m, (DIR_WR, 4, 204), &[(0, buf_type)]) != Some(eno(22)) {
            return TestResult::Fail("G_FMT of another type should be EINVAL");
        }
    }
    // index, count@4, memory@8, format@12, capabilities@216, max_num_buffers@224
    let create = [(4, 2), (8, 1), (12, 1), (36, SMALL)];
    if call(&dev, &m, (DIR_WR, 92, 248), &create) != Some(0)
        || [0, 4, 36, 216, 224].map(|off| m.get_u32(off)) != [0, 2, SMALL, 0x97, 32]
    {
        return TestResult::Fail("CREATE_BUFS should make two buffers");
    }
    if call(&dev, &m, (DIR_WR, 26, 76), &[]) != Some(0)
        || m.get_str(4, 32) != "Camera"
        || m.get_u32(36) != 2
    {
        return TestResult::Fail("ENUMINPUT should tell the camera");
    }
    // Only a 32-bit program has these numbers.
    let native = Mock::new(true);
    if call(&dev, &native, (DIR_WR, 4, 204), &[(0, 1)]) != Some(eno(25)) {
        return TestResult::Fail("the number should be ENOTTY to a 64-bit program");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", compat_formats_have_their_own_layout);

/// `v4l2_buffer` of a 32-bit program, with times of 64 bits and of 32.
fn compat_buffers_come_with_both_times() -> TestResult {
    let dev = small();
    let m = caller();
    if request(&dev, &m, 2, 1) != 0 || stream(&dev, &m, true) != 0 {
        return TestResult::Fail("REQBUFS and STREAMON should succeed");
    }
    // The size of the structure, and where `sequence` and what follows it are.
    for (size, tail, index) in [(76, 52, 0), (68, 44, 1)] {
        let buffer = |nr| {
            let fields = [(0, index), (4, 1), (tail + 4, 1)];
            call(&dev, &m, (DIR_WR, nr, size), &fields)
        };
        if buffer(QBUF) != Some(0) || m.get_u32(12) & 2 == 0 {
            return TestResult::Fail("QBUF should queue the buffer");
        }
        dev.lock().deliver_frame(vec![0x5A; 100]);
        if buffer(DQBUF) != Some(0) {
            return TestResult::Fail("DQBUF should give the frame");
        }
        let want = [index, 1, 100, index, 1, index << 15, SMALL];
        let got = [0, 4, 8, tail, tail + 4, tail + 8, tail + 12].map(|off| m.get_u32(off));
        if got != want {
            return TestResult::Fail("a buffer should be where a 32-bit program looks");
        }
        let at = dev.lock().buffers[index as usize].timestamp_ns / 1000;
        let (secs, usecs) = ((at / 1_000_000) as u32, (at % 1_000_000) as u32);
        let time = if size == 76 {
            [m.get_u32(20), m.get_u32(24), m.get_u32(28), m.get_u32(32)]
        } else {
            [m.get_u32(20), 0, m.get_u32(24), 0]
        };
        if time != [secs, 0, usecs, 0] {
            return TestResult::Fail("the time should have the width that was asked for");
        }
        if buffer(QUERYBUF) != Some(0) || buffer(PREPARE_BUF) != Some(0) {
            return TestResult::Fail("QUERYBUF and PREPARE_BUF should succeed");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", compat_buffers_come_with_both_times);

/// The controls and events of a 32-bit program.
fn compat_controls_and_events() -> TestResult {
    const BRIGHTNESS: u32 = 0x0098_0900;
    const ARRAY: usize = 256;
    let dev = fresh("c");
    let m = caller();
    let events = Arc::new(IrqSafeSpinLock::new(crate::v4l2_ioctl::FdEvents::new()));
    // V4L2_EVENT_SUB_FL_ALLOW_FEEDBACK is not needed: another file sets it.
    for (off, value) in [(0, 3), (4, BRIGHTNESS), (8, 0)] {
        m.put_u32(off, value);
    }
    if ioctl_ev(&dev, &m, ioc(DIR_W, 90, 32), &events) != 0 {
        return TestResult::Fail("SUBSCRIBE_EVENT should succeed");
    }
    for (size, id_at, value) in [(128u32, 92, 7u32), (120, 84, 9)] {
        m.put_u32(ARRAY, BRIGHTNESS);
        m.put_u32(ARRAY + 12, value);
        let controls = [(4, 1), (20, ARG as u32 + ARRAY as u32)];
        if call(&dev, &m, (DIR_WR, 72, 24), &controls) != Some(0)
            || m.get_u32(20) != ARG as u32 + ARRAY as u32
            || dev.lock().controls[0].value != value as i32
        {
            return TestResult::Fail("S_EXT_CTRLS should set the control");
        }
        // One that there is not: error_idx@8 comes back all the same.
        m.put_u32(ARRAY, 0xDEAD);
        if call(&dev, &m, (DIR_WR, 72, 24), &controls) != Some(eno(22)) || m.get_u32(8) != 1 {
            return TestResult::Fail("S_EXT_CTRLS should tell where it failed");
        }
        m.put_u32(size as usize, GUARD);
        if ioctl_ev(&dev, &m, ioc(DIR_R, 89, size), &events) != 0
            || m.get_u32(size as usize) != GUARD
        {
            return TestResult::Fail("DQEVENT should give the event");
        }
        // type, u.ctrl.changes, u.ctrl.value, id
        if [0, 4, 12, id_at].map(|off| m.get_u32(off)) != [3, 1, value, BRIGHTNESS] {
            return TestResult::Fail("an event should be where a 32-bit program looks");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", compat_controls_and_events);

/// A request takes what it needs from the caller, and no more.
fn requests_read_what_they_need() -> TestResult {
    let dev = fresh("c");
    let m = Mock::new(true);
    // The last words of the caller's memory, for an answer without room.
    let end = m.mem.lock().len() as u64;
    let events = Arc::new(IrqSafeSpinLock::new(crate::v4l2_ioctl::FdEvents::new()));
    let at = |arg: u64, cmd: u32| {
        run(crate::v4l2_ioctl::dispatch(
            dev.clone(),
            cmd,
            arg,
            &m,
            events.clone(),
        ))
    };
    // Too high an index: nothing after it is looked at.
    m.mem.lock()[end as usize - 4..].copy_from_slice(&9u32.to_ne_bytes());
    if at(end - 4, ioc(DIR_WR, 26, 80)) != Ok(eno(22)) {
        return TestResult::Fail("ENUMINPUT should read the index alone");
    }
    if at(end - 2, ioc(DIR_WR, 26, 80)) != Err(FsError::BadAddress) {
        return TestResult::Fail("half an index should be EFAULT");
    }
    // Planes: nine of them, two that are not there, and none.
    for (planes, want) in [
        (9u32, Ok(eno(22))),
        (2, Err(FsError::BadAddress)),
        (0, Ok(eno(22))),
    ] {
        for off in 0..22 {
            m.put_u32(off * 4, 0);
        }
        m.put_u32(4, 9);
        m.put_u32(64, end as u32);
        m.put_u32(72, planes);
        if at(ARG, ioc(DIR_WR, QBUF, 88)) != want {
            return TestResult::Fail("the planes should be looked at first");
        }
    }
    // VIDIOC_LOG_STATUS, VIDIOC_DBG_G_REGISTER, VIDIOC_DBG_G_CHIP_INFO: a
    // camera has none, and the last two are an option of the kernel's.
    for cmd in [ioc(0, 70, 0), ioc(DIR_WR, 80, 56), ioc(DIR_WR, 102, 200)] {
        if at(ARG, cmd) != Ok(eno(25)) {
            return TestResult::Fail("a camera has no status or registers to tell");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", requests_read_what_they_need);
