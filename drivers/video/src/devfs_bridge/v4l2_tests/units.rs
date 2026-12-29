// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Requests to extension units.

use super::*;
use crate::v4l2_ioctl::{ExtensionUnit, ExtensionUnits, UnitHookFuture};

const QUERY: u32 = 0xC010_7521;
const QUERY32: u32 = 0xC00C_7521;
/// Where the data is, from the start of the request.
const DATA: usize = 128;

/// Unit 4 has selectors 1 and 3 of two bytes, which can be read alone.
#[derive(Debug)]
struct Camera([u8; 16]);

impl ExtensionUnits for Camera {
    fn units(&self) -> Vec<ExtensionUnit> {
        vec![ExtensionUnit {
            id: 4,
            guid: self.0,
            controls: vec![0b101],
        }]
    }

    fn query(&self, request: u8, _unit: u8, selector: u8, data: Vec<u8>) -> UnitHookFuture {
        Box::pin(async move {
            match request {
                0x85 => Ok(vec![2, 0]),
                0x86 => Ok(vec![1]),
                0x83 => Err(32),
                _ => Ok(vec![selector; data.len()]),
            }
        })
    }
}

/// `uvc_xu_ctrl_query`: what is there, how long it is and what it can.
fn extension_units_answer_their_requests() -> TestResult {
    const LOGITECH: [u8; 16] = [
        0x82, 0x06, 0x61, 0x63, 0x70, 0x50, 0xab, 0x49, 0xb8, 0xcc, 0xb3, 0x85, 0x5e, 0x8d, 0x22,
        0x1f,
    ];
    let dev = small();
    let index = dev.lock().index;
    let mut m = Mock::new(true);
    let query = |m: &Mock, cmd: u32, unit: u8, selector: u8, request: u8, size: u32| {
        m.put_u32(0, u32::from_le_bytes([unit, selector, request, 0]));
        m.put_u32(4, size);
        m.put_u32(8, ARG as u32 + DATA as u32);
        m.put_u32(12, 0);
        m.put_u32(DATA, 0);
        ioctl(&dev, m, cmd)
    };
    if query(&m, QUERY, 4, 1, 0x81, 2) != eno(2) {
        return TestResult::Fail("a camera without units has no such unit");
    }
    set_extension_units(index, Arc::new(Camera([7; 16])));
    for (unit, selector, request, size, want) in [
        (4, 3, 0x81, 2, 0),
        (4, 3, 0x87, 2, 0),
        (5, 1, 0x81, 2, eno(2)),
        (4, 2, 0x81, 2, eno(2)),
        (4, 0, 0x81, 2, eno(2)),
        (4, 1, 0x81, 3, eno(105)),
        (4, 1, 0x01, 2, eno(56)),
        (4, 1, 0x99, 2, eno(22)),
        (4, 1, 0x83, 2, eno(32)),
    ] {
        if query(&m, QUERY, unit, selector, request, size) != want {
            return TestResult::Fail("UVCIOC_CTRL_QUERY should answer as uvc_xu_ctrl_query");
        }
        if want == 0 && m.get_u32(DATA) != 0x0303 {
            return TestResult::Fail("the data of the camera should be there");
        }
    }
    if query(&m, QUERY, 4, 1, 0x85, 2) != 0 || m.get_u32(DATA) != 2 {
        return TestResult::Fail("GET_LEN should have two bytes");
    }
    m.compat = true;
    if query(&m, QUERY32, 4, 3, 0x81, 2) != 0 || m.get_u32(DATA) != 0x0303 {
        return TestResult::Fail("a 32-bit program should have the same answer");
    }
    m.compat = false;
    set_extension_units(index, Arc::new(Camera(LOGITECH)));
    if query(&m, QUERY, 4, 1, 0x81, 2) != eno(13) {
        return TestResult::Fail("the light of a camera is not for applications");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", extension_units_answer_their_requests);
