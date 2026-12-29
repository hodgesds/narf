// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Extension Units of a camera (`uvc_xu_ctrl_query` of Linux v7.4), for
//! the built-in driver and for the module.
//!
//! Only a control that a unit's descriptor names can be asked for, by its
//! own size, and only for what GET_INFO says that it supports.

use alloc::vec::Vec;

use narf_drivers_video::uvc::control::{
    GET_CUR, GET_DEF, GET_INFO, GET_LEN, GET_MAX, GET_MIN, GET_RES, SET_CUR,
};
use narf_drivers_video::uvc::VC_EXTENSION_UNIT;
use narf_drivers_video::uvc_xu::XuQuery;

use crate::uvc_ctrl::UvcControlPipe;

const ENOENT: i64 = 2;
const EACCES: i64 = 13;
const EINVAL: i64 = 22;
const EPIPE: i64 = 32;
const EBADRQC: i64 = 56;
const ENOBUFS: i64 = 105;

const CS_INTERFACE: u8 = 0x24;

/// The controls that belong to the user's privacy
/// (`uvc_ctrl_is_privacy_control`): the unit and the selector.
const PRIVACY: [([u8; 16], u8); 2] = [
    // UVC_GUID_LOGITECH_USER_HW_CONTROL_V1
    (
        [
            0x82, 0x06, 0x61, 0x63, 0x70, 0x50, 0xab, 0x49, 0xb8, 0xcc, 0xb3, 0x85, 0x5e, 0x8d,
            0x22, 0x1f,
        ],
        1,
    ),
    // UVC_GUID_LOGITECH_PERIPHERAL
    (
        [
            0x21, 0x2d, 0xe5, 0xff, 0x30, 0x80, 0x2c, 0x4e, 0x82, 0xd9, 0xf5, 0x87, 0xd0, 0x05,
            0x40, 0xbd,
        ],
        9,
    ),
];

/// One Extension Unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    id: u8,
    guid: [u8; 16],
    /// `bmControls`, of any length.
    controls: Vec<u8>,
}

impl Unit {
    /// Parse one descriptor (UVC 1.5 table 3-12).
    fn parse(descriptor: &[u8]) -> Option<Unit> {
        let inputs = usize::from(*descriptor.get(21)?);
        let size = usize::from(*descriptor.get(22 + inputs)?);
        // `iExtension` follows the controls.
        descriptor.get(23 + inputs + size)?;
        Some(Unit {
            id: descriptor[3],
            guid: descriptor[4..20].try_into().ok()?,
            controls: descriptor[23 + inputs..][..size].to_vec(),
        })
    }

    fn has(&self, selector: u8) -> bool {
        let Some(index) = selector.checked_sub(1).map(usize::from) else {
            return false;
        };
        let byte = self.controls.get(index / 8);
        byte.is_some_and(|byte| byte & (1 << (index % 8)) != 0)
    }
}

/// The Extension Units in the class-specific descriptors of a VideoControl
/// interface.
pub fn units(mut descriptors: &[u8]) -> Vec<Unit> {
    let mut units = Vec::new();
    while let Some(&len) = descriptors.first() {
        let Some((descriptor, rest)) = descriptors.split_at_checked(usize::from(len)) else {
            break;
        };
        if len < 3 {
            break;
        }
        if descriptor[1..3] == [CS_INTERFACE, VC_EXTENSION_UNIT] {
            units.extend(Unit::parse(descriptor));
        }
        descriptors = rest;
    }
    units
}

/// The answer of `len` bytes to a GET_* request. One that is too short goes
/// on with zeroes, and one with nothing in it is none.
async fn get<P: UvcControlPipe>(
    pipe: &P,
    query: &XuQuery,
    request: u8,
    len: usize,
) -> Option<Vec<u8>> {
    let mut data = alloc::vec![0u8; len];
    let got = pipe.get(request, query.selector, query.unit, &mut data);
    let got = got.await.ok()?;
    data.get_mut(got..)?.fill(0);
    (got != 0).then_some(data)
}

/// Carry out `query` at the camera that has `units`. Returns the data of the
/// control, or a positive errno.
pub async fn query<P: UvcControlPipe>(
    pipe: &P,
    units: &[Unit],
    query: XuQuery,
) -> Result<Vec<u8>, i64> {
    let unit = units.iter().find(|unit| unit.id == query.unit);
    let unit = unit.filter(|unit| unit.has(query.selector));
    let unit = unit.ok_or(ENOENT)?;
    if PRIVACY.contains(&(unit.guid, query.selector)) {
        return Err(EACCES);
    }
    // What the control is (`uvc_ctrl_fill_xu_info`).
    let len = get(pipe, &query, GET_LEN, 2).await.ok_or(ENOENT)?;
    let info = get(pipe, &query, GET_INFO, 1).await.ok_or(ENOENT)?[0];
    let len = usize::from(u16::from_le_bytes([len[0], len[1]]));
    let (len, supported) = match query.request {
        GET_CUR => (len, info & 1 != 0),
        SET_CUR => (len, info & 2 != 0),
        GET_MIN | GET_MAX | GET_RES | GET_DEF => (len, true),
        GET_LEN => (2, true),
        GET_INFO => (1, true),
        _ => return Err(EINVAL),
    };
    if query.data.len() != len {
        return Err(ENOBUFS);
    }
    if !supported {
        return Err(EBADRQC);
    }
    if query.request != SET_CUR {
        return get(pipe, &query, query.request, len).await.ok_or(EPIPE);
    }
    let set = pipe.set(query.selector, query.unit, &query.data);
    set.await.map_err(|()| EPIPE)?;
    Ok(query.data)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    /// A camera whose control 2 has three bytes that can be read and written,
    /// and whose control 9 can only be read.
    struct Camera(IrqSafeSpinLock<[u8; 3]>);

    impl UvcControlPipe for Camera {
        async fn get(
            &self,
            request: u8,
            selector: u8,
            _unit: u8,
            buf: &mut [u8],
        ) -> Result<usize, ()> {
            let answer = match request {
                GET_LEN => alloc::vec![3, 0],
                GET_INFO => alloc::vec![if selector == 2 { 3 } else { 1 }],
                GET_CUR => self.0.lock().to_vec(),
                // Shorter than it should be.
                GET_MAX => alloc::vec![7],
                _ => return Err(()),
            };
            let len = answer.len().min(buf.len());
            buf[..len].copy_from_slice(&answer[..len]);
            Ok(len)
        }

        async fn set(&self, _selector: u8, _unit: u8, data: &[u8]) -> Result<(), ()> {
            *self.0.lock() = data.try_into().map_err(|_| ())?;
            Ok(())
        }
    }

    /// The descriptor of unit `id` with one input and controls 2 and 9.
    fn descriptor(id: u8, guid: [u8; 16]) -> Vec<u8> {
        let mut unit = alloc::vec![26, CS_INTERFACE, VC_EXTENSION_UNIT, id];
        unit.extend_from_slice(&guid);
        unit.extend_from_slice(&[2, 1, 1, 2, 0b10, 0b1]);
        unit
    }

    /// A control of an Extension Unit is reached by its unit, selector and
    /// size, and everything else has the error that Linux gives it.
    fn smoke_uvc_extension_unit_controls() -> TestResult {
        let mut blob = descriptor(4, [0x11; 16]);
        blob.push(0);
        blob[0] = 27;
        let mut private = descriptor(6, PRIVACY[1].0);
        private.push(0);
        private[0] = 27;
        blob.extend_from_slice(&private);
        // One that says that it has more controls than there are bytes.
        let mut torn = descriptor(5, [0x22; 16]);
        torn[23] = 200;
        blob.extend_from_slice(&torn);
        let units = units(&blob);
        if units.len() != 2 || units[0].id != 4 || units[1].id != 6 {
            return TestResult::Fail("only a whole descriptor is a unit");
        }
        let camera = Camera(IrqSafeSpinLock::new([1, 2, 3]));
        let ask = |unit: u8, selector: u8, request: u8, data: &[u8]| {
            let asked = XuQuery {
                unit,
                selector,
                request,
                data: data.to_vec(),
            };
            narf_scheduler::block_on(query(&camera, &units, asked))
        };
        if ask(4, 2, GET_LEN, &[0; 2]) != Ok(alloc::vec![3, 0])
            || ask(4, 2, GET_CUR, &[0; 3]) != Ok(alloc::vec![1, 2, 3])
            || ask(4, 2, GET_MAX, &[9; 3]) != Ok(alloc::vec![7, 0, 0])
        {
            return TestResult::Fail("a control must give what the camera answers");
        }
        if ask(4, 2, SET_CUR, &[4, 5, 6]).is_err() || *camera.0.lock() != [4, 5, 6] {
            return TestResult::Fail("a control must take what is set");
        }
        let refused = [
            (ask(5, 2, GET_CUR, &[0; 3]), ENOENT),
            (ask(4, 1, GET_CUR, &[0; 3]), ENOENT),
            (ask(4, 0, GET_CUR, &[0; 3]), ENOENT),
            (ask(4, 255, GET_CUR, &[0; 3]), ENOENT),
            (ask(6, 9, GET_CUR, &[0; 3]), EACCES),
            (ask(4, 2, GET_CUR, &[0; 4]), ENOBUFS),
            (ask(4, 2, 0x55, &[0; 3]), EINVAL),
            (ask(4, 9, SET_CUR, &[0; 3]), EBADRQC),
            (ask(4, 2, GET_MIN, &[0; 3]), EPIPE),
        ];
        if refused.iter().any(|(got, errno)| *got != Err(*errno)) {
            return TestResult::Fail("a request that cannot be must fail as on Linux");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_extension_unit_controls);
}
