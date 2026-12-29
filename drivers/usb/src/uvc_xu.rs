// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Extension Units of a camera, for the built-in driver and for the module:
//! what their descriptors say, and the requests that `UVCIOC_CTRL_QUERY` has
//! for them ([`narf_drivers_video::v4l2_ioctl::ExtensionUnits`]).

use alloc::vec::Vec;

use narf_drivers_video::uvc::control::{GET_CUR, GET_MAX, SET_CUR};
use narf_drivers_video::uvc::VC_EXTENSION_UNIT;
use narf_drivers_video::v4l2_ioctl::ExtensionUnit;

use crate::uvc_ctrl::{query_ctrl, UvcControlPipe};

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

/// `uvc_meta_detect_msxu`: whether the camera has metadata of Microsoft's
/// extension unit in its payload headers, after it is told to if it can.
pub async fn has_msxu_metadata<P: UvcControlPipe>(pipe: &P, units: &[ExtensionUnit]) -> bool {
    const GUID_MSXU_1_5: [u8; 16] = [
        0xdc, 0x95, 0x3f, 0x0f, 0x32, 0x26, 0x4e, 0x4c, 0x92, 0xc9, 0xa0, 0x47, 0x82, 0xf4, 0x3b,
        0xc8,
    ];
    const METADATA: u8 = 0x09;
    let Some(unit) = units.iter().find(|unit| unit.guid == GUID_MSXU_1_5) else {
        return false;
    };
    let ask = |request: u8, data: Vec<u8>| query(pipe, request, unit.id, METADATA, data);
    let some = |size: &Vec<u8>| size.iter().any(|byte| *byte != 0);
    match ask(GET_CUR, alloc::vec![0; 4]).await {
        Ok(size) if some(&size) => return true,
        Ok(_) => {}
        Err(_) => return false,
    }
    // How much there is at most, which turns it on.
    match ask(GET_MAX, alloc::vec![0; 4]).await {
        Ok(size) if some(&size) => ask(SET_CUR, size).await.is_ok(),
        _ => false,
    }
}

/// Offer what the camera of node `video` has beside the standard metadata
/// (`uvc_meta_init`).
pub(crate) fn add_metadata_formats(video: usize, d4xx: bool, msxu: bool) {
    use narf_drivers_video::devfs_bridge::add_metadata_format;
    use narf_drivers_video::v4l2_ioctl::{V4L2_META_FMT_D4XX, V4L2_META_FMT_UVC_MSXU_1_5};
    if d4xx {
        add_metadata_format(video, V4L2_META_FMT_D4XX);
    }
    if msxu {
        add_metadata_format(video, V4L2_META_FMT_UVC_MSXU_1_5);
    }
}

/// Send the class request `request` for control `selector` of `unit`
/// ([`query_ctrl`]) and answer its data: what SET_CUR sent, or what the camera
/// answers in as many bytes.
pub async fn query<P: UvcControlPipe>(
    pipe: &P,
    request: u8,
    unit: u8,
    selector: u8,
    mut data: Vec<u8>,
) -> Result<Vec<u8>, i64> {
    query_ctrl(pipe, request, unit, selector, &mut data).await?;
    Ok(data)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_drivers_video::uvc::control::GET_MIN;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    const EPIPE: i64 = 32;

    /// A camera whose controls have three bytes.
    struct Camera(IrqSafeSpinLock<[u8; 3]>);

    impl UvcControlPipe for Camera {
        async fn get(
            &self,
            request: u8,
            _selector: u8,
            _unit: u8,
            buf: &mut [u8],
        ) -> Result<usize, i64> {
            let answer = match request {
                GET_CUR => self.0.lock().to_vec(),
                // Shorter than it should be.
                GET_MAX => alloc::vec![7],
                _ => return Err(EPIPE),
            };
            let len = answer.len().min(buf.len());
            buf[..len].copy_from_slice(&answer[..len]);
            Ok(len)
        }

        async fn set(&self, _selector: u8, _unit: u8, data: &[u8]) -> Result<(), i64> {
            *self.0.lock() = data.try_into().map_err(|_| EPIPE)?;
            Ok(())
        }

        async fn refusal(&self) -> Result<u8, i64> {
            Ok(0)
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

    /// A camera whose metadata has `.0` bytes now and `.1` at most.
    struct Metadata(IrqSafeSpinLock<u8>, u8);

    impl UvcControlPipe for Metadata {
        async fn get(&self, request: u8, _: u8, _: u8, buf: &mut [u8]) -> Result<usize, i64> {
            buf.fill(0);
            buf[0] = if request == GET_MAX {
                self.1
            } else {
                *self.0.lock()
            };
            Ok(buf.len())
        }

        async fn set(&self, _: u8, _: u8, data: &[u8]) -> Result<(), i64> {
            *self.0.lock() = data[0];
            Ok(())
        }

        async fn refusal(&self) -> Result<u8, i64> {
            Ok(0)
        }
    }

    /// The metadata of Microsoft's unit is turned on where the camera has it.
    fn smoke_uvc_msxu_metadata_is_turned_on() -> TestResult {
        let unit = |guid: [u8; 16]| ExtensionUnit {
            id: 3,
            guid,
            controls: alloc::vec![0, 1],
        };
        let msxu = [
            0xdc, 0x95, 0x3f, 0x0f, 0x32, 0x26, 0x4e, 0x4c, 0x92, 0xc9, 0xa0, 0x47, 0x82, 0xf4,
            0x3b, 0xc8,
        ];
        // (the unit, bytes now, at most, whether there are any, bytes after)
        for (guid, now, most, has, after) in [
            (msxu, 0, 9, true, 9),
            (msxu, 5, 9, true, 5),
            (msxu, 0, 0, false, 0),
            ([1; 16], 0, 9, false, 0),
        ] {
            let camera = Metadata(IrqSafeSpinLock::new(now), most);
            let found = [unit(guid)];
            let found = narf_scheduler::block_on(has_msxu_metadata(&camera, &found));
            if found != has || *camera.0.lock() != after {
                return TestResult::Fail("wrong answer, or wrong size of the metadata");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_msxu_metadata_is_turned_on);
}
