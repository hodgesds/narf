// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Extension Units of a camera, for the built-in driver and for the module:
//! what their descriptors say, and the requests that `UVCIOC_CTRL_QUERY` has
//! for them ([`narf_drivers_video::v4l2_ioctl::ExtensionUnits`]).

use alloc::vec::Vec;

use narf_drivers_video::uvc::control::SET_CUR;
use narf_drivers_video::uvc::VC_EXTENSION_UNIT;
use narf_drivers_video::v4l2_ioctl::ExtensionUnit;

use crate::uvc_ctrl::UvcControlPipe;

const EPIPE: i64 = 32;

const CS_INTERFACE: u8 = 0x24;

/// Parse one descriptor (UVC 1.5 table 3-12).
fn parse(descriptor: &[u8]) -> Option<ExtensionUnit> {
    let inputs = usize::from(*descriptor.get(21)?);
    let size = usize::from(*descriptor.get(22 + inputs)?);
    // `iExtension` follows the controls.
    descriptor.get(23 + inputs + size)?;
    Some(ExtensionUnit {
        id: descriptor[3],
        guid: descriptor[4..20].try_into().ok()?,
        controls: descriptor[23 + inputs..][..size].to_vec(),
    })
}

/// The Extension Units in the class-specific descriptors of a VideoControl
/// interface.
pub fn units(mut descriptors: &[u8]) -> Vec<ExtensionUnit> {
    let mut units = Vec::new();
    while let Some(&len) = descriptors.first() {
        let Some((descriptor, rest)) = descriptors.split_at_checked(usize::from(len)) else {
            break;
        };
        if len < 3 {
            break;
        }
        if descriptor[1..3] == [CS_INTERFACE, VC_EXTENSION_UNIT] {
            units.extend(parse(descriptor));
        }
        descriptors = rest;
    }
    units
}

/// `uvc_query_ctrl`: send the class request `request` for control `selector` of
/// `unit`. SET_CUR sends `data`, and a GET_* answers as many bytes. An answer that
/// is too short goes on with zeroes, and one with nothing in it is none.
pub async fn query<P: UvcControlPipe>(
    pipe: &P,
    request: u8,
    unit: u8,
    selector: u8,
    mut data: Vec<u8>,
) -> Result<Vec<u8>, i64> {
    if request == SET_CUR {
        let set = pipe.set(selector, unit, &data).await;
        return set.map(|()| data).map_err(|()| EPIPE);
    }
    let got = pipe.get(request, selector, unit, &mut data).await;
    let got = got.map_err(|()| EPIPE)?;
    if got == 0 {
        return Err(EPIPE);
    }
    data.get_mut(got..).ok_or(EPIPE)?.fill(0);
    Ok(data)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_drivers_video::uvc::control::{GET_CUR, GET_MAX, GET_MIN};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    /// A camera whose controls have three bytes.
    struct Camera(IrqSafeSpinLock<[u8; 3]>);

    impl UvcControlPipe for Camera {
        async fn get(
            &self,
            request: u8,
            _selector: u8,
            _unit: u8,
            buf: &mut [u8],
        ) -> Result<usize, ()> {
            let answer = match request {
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
    fn descriptor(id: u8) -> Vec<u8> {
        let mut unit = alloc::vec![27, CS_INTERFACE, VC_EXTENSION_UNIT, id];
        unit.extend_from_slice(&[0x11; 16]);
        unit.extend_from_slice(&[2, 1, 1, 2, 0b10, 0b1, 0]);
        unit
    }

    /// A unit is what its descriptor says, a request to it carries the data of
    /// the control, and an answer that is too short goes on with zeroes.
    fn smoke_uvc_extension_unit_controls() -> TestResult {
        let mut blob = descriptor(4);
        blob.extend_from_slice(&descriptor(6));
        // One that says that it has more controls than there are bytes.
        let mut torn = descriptor(5);
        torn[23] = 200;
        blob.extend_from_slice(&torn);
        let units = units(&blob);
        let ids: Vec<u8> = units.iter().map(|unit| unit.id).collect();
        if ids != [4, 6] || units[0].controls != [0b10, 0b1] || units[0].guid != [0x11; 16] {
            return TestResult::Fail("only a whole descriptor is a unit");
        }
        let camera = Camera(IrqSafeSpinLock::new([1, 2, 3]));
        let ask = |request: u8, data: &[u8]| {
            narf_scheduler::block_on(query(&camera, request, 4, 2, data.to_vec()))
        };
        if ask(GET_CUR, &[0; 3]) != Ok(alloc::vec![1, 2, 3])
            || ask(GET_MAX, &[9; 3]) != Ok(alloc::vec![7, 0, 0])
        {
            return TestResult::Fail("a control must give what the camera answers");
        }
        if ask(SET_CUR, &[4, 5, 6]).is_err() || *camera.0.lock() != [4, 5, 6] {
            return TestResult::Fail("a control must take what is set");
        }
        if ask(GET_MIN, &[0; 3]) != Err(EPIPE) {
            return TestResult::Fail("a request that the camera refuses must fail");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_extension_unit_controls);
}
