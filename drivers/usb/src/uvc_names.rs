// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a camera's nodes say of it: its name, the port that it is at, the sysfs
//! directory of its interface and its inputs, for the built-in driver and for the
//! module.
//!
//! Linux ref: `uvc_probe`, `uvc_entity_set_name` and `uvc_scan_chain` in
//! `drivers/media/usb/uvc/uvc_driver.c`; `usb_make_path` (v7.4).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_drivers_video::devfs_bridge::CameraInfo;
use narf_drivers_video::uvc::quirks::{
    DISABLE_AUTOSUSPEND, IGNORE_SELECTOR_UNIT, NO_RESET_RESUME, PROBE_EXTRAFIELDS,
    RESTORE_CTRLS_ON_INIT,
};
use narf_drivers_video::uvc::story::Known;
use narf_drivers_video::uvc::topology::{self, Camera};

use crate::usbdev::UsbDev;
use crate::uvc::{
    CS_INTERFACE, ITT_CAMERA, VC_EXTENSION_UNIT, VC_INPUT_TERMINAL, VC_PROCESSING_UNIT,
    VC_SELECTOR_UNIT,
};

/// `sizeof(uvc_device::name)` and of `v4l2_capability::bus_info`, with the NUL.
const NAME_LEN: usize = 32;

/// As much of `text` as a field of [`NAME_LEN`] bytes has room for.
fn fit(mut text: String) -> String {
    let mut end = text.len().min(NAME_LEN - 1);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text
}

/// `uvc_device::name`: the product, and what the function of the interface, or
/// the interface itself, is called.
pub(crate) fn name(device: &UsbDev, config: &[u8], vc_iface: u8) -> String {
    let mut name = match &device.product {
        Some(product) => fit(product.clone()),
        None => format!(
            "UVC Camera ({:04x}:{:04x})",
            device.vendor(),
            device.product_id()
        ),
    };
    let interface = crate::usb_intf::alt_descriptor(config, vc_iface, 0).map(|d| d[8]);
    let function = function_string(config, vc_iface).or(interface);
    if let Some(function) = function.filter(|index| *index != 0) {
        name.push_str(": ");
        name.push_str(device.string(function).unwrap_or_default());
    }
    fit(name)
}

/// `iFunction` of the association that `iface` is one of, unless it is 0.
fn function_string(config: &[u8], iface: u8) -> Option<u8> {
    let mut rest = config;
    while let Some(&len) = rest.first() {
        let (descriptor, next) = rest.split_at_checked(usize::from(len))?;
        if len < 2 {
            return None;
        }
        if let [8, 0x0b, first, count, _, _, _, function] = descriptor {
            let end = u16::from(*first) + u16::from(*count);
            if iface >= *first && u16::from(iface) < end {
                return Some(*function).filter(|function| *function != 0);
            }
        }
        rest = next;
    }
    None
}

/// The inputs of the camera with the VideoControl descriptors `descriptors`, and
/// its selector unit unless its `quirks` say that it is not to be asked.
fn inputs(mut descriptors: &[u8], quirks: u32) -> (Vec<Option<(String, bool)>>, Option<u8>) {
    let mut terminals: Vec<(u8, bool)> = Vec::new();
    let mut selector: Option<(u8, Vec<u8>)> = None;
    while let Some(&len) = descriptors.first() {
        let Some((descriptor, rest)) = descriptors.split_at_checked(usize::from(len)) else {
            break;
        };
        match *descriptor {
            [_, CS_INTERFACE, VC_INPUT_TERMINAL, id, low, high, _, _, ..] => {
                // Without the bit that says that it is an input.
                let kind = u16::from_le_bytes([low, high]) & 0x7fff;
                terminals.push((id, kind == ITT_CAMERA));
            }
            [_, CS_INTERFACE, VC_SELECTOR_UNIT, id, pins, ref sources @ ..]
                if selector.is_none() && sources.len() > usize::from(pins) =>
            {
                selector = Some((id, sources[..usize::from(pins)].to_vec()));
            }
            [] | [_] => break,
            _ => {}
        }
        descriptors = rest;
    }
    let called = |&(id, camera): &(u8, bool)| {
        let kind = if camera { "Camera" } else { "Input" };
        (format!("{kind} {id}"), camera)
    };
    match selector.filter(|_| quirks & IGNORE_SELECTOR_UNIT == 0) {
        Some((unit, sources)) => {
            let source = |id: &u8| terminals.iter().find(|terminal| terminal.0 == *id);
            let inputs = sources.iter().map(|id| source(id).map(called));
            (inputs.collect(), Some(unit))
        }
        None => (
            terminals
                .first()
                .map(called)
                .into_iter()
                .map(Some)
                .collect(),
            None,
        ),
    }
}

/// The ids of the units and input terminals in `descriptors`, in their order there.
fn units(mut descriptors: &[u8]) -> Vec<u8> {
    let mut ids = Vec::new();
    while let Some(&len) = descriptors.first() {
        let Some((descriptor, rest)) = descriptors.split_at_checked(usize::from(len)) else {
            break;
        };
        match *descriptor {
            [_, CS_INTERFACE, VC_INPUT_TERMINAL | VC_SELECTOR_UNIT | VC_PROCESSING_UNIT | VC_EXTENSION_UNIT, id, ..] => {
                ids.push(id)
            }
            [] | [_] => break,
            _ => {}
        }
        descriptors = rest;
    }
    ids
}

/// [`introduce`] for each camera of a device that is offered to the loadable driver.
pub(crate) fn introduce_offered(device: &crate::device::USBDevice, ids: (u16, u16), config: &[u8]) {
    use crate::xhci::PortSpeed;
    let place = (device.controller_id(), device.slot_id());
    let revision = crate::usbdev::find(place.0, place.1).map_or(0, |d| d.bcd_device());
    let known = narf_drivers_video::uvc::quirks::lookup(ids.0, ids.1, revision);
    let known = crate::uvc_params::with_forced_quirks(known);
    let high_speed = !matches!(device.speed(), PortSpeed::Low | PortSpeed::Full);
    for camera in topology::cameras(config) {
        introduce(place, config, ids, camera.control, known.quirks, high_speed);
    }
}

/// What `uvc_probe` has the log say of the camera with the VideoControl interface `control`
/// before it has nodes, for the device in slot `slot` with the configuration `config`: that
/// it is there, whether by its `ids` (`idVendor`, `idProduct`) or as any camera, and what is
/// in its descriptors.
pub(crate) fn introduce(
    (controller, slot): (u8, u8),
    config: &[u8],
    (vendor, product): (u16, u16),
    control: u8,
    quirks: u32,
    high_speed: bool,
) {
    use narf_drivers_video::trace::{chosen, is_on, say, Flag};
    if !is_on(Flag::Probe) && !is_on(Flag::Descr) {
        return;
    }
    let mask = chosen();
    let mut tell = |flag: Flag, line: core::fmt::Arguments<'_>| {
        if mask & flag as u32 != 0 {
            say(line);
        }
    };
    let device = crate::usbdev::find(controller, slot);
    let path = device.as_ref().map_or("", |device| device.devpath.as_str());
    let revision = device.as_ref().map_or(0, |device| device.bcd_device());
    if narf_drivers_video::uvc::quirks::is_listed(vendor, product, revision) {
        tell(
            Flag::Probe,
            format_args!("Probing known UVC device {path} ({vendor:04x}:{product:04x})"),
        );
    } else {
        tell(
            Flag::Probe,
            format_args!("Probing generic UVC device {path}"),
        );
    }
    let status = crate::uvc_status::endpoint(config, control, quirks, high_speed);
    let camera = Known {
        device: device.as_ref().map_or(0, |device| device.devnum),
        quirks,
        status: status.map(|endpoint| endpoint.ep_addr),
    };
    topology::tell_camera(config, control, camera, &mut tell);
}

/// `uvc_ctrl_prune_entity`: which controls the camera with the VideoControl interface
/// `control` is known not to have, of those that were `removed`.
pub(crate) fn tell_removed(removed: &[(u8, u8, usize)], control: u8) {
    for (_, unit, index) in removed.iter().filter(|removed| removed.0 == control) {
        narf_drivers_video::uvc_dbg!(
            Control,
            "{unit}/{index} control is black listed, removing it"
        );
    }
}

/// What is known of `camera` of the device in slot `slot`, with the configuration
/// `config`, for the node of its VideoStreaming interface `interface`, which streams from
/// the chain with the descriptors `descriptors`. Its power management hears what its
/// `quirks` say of it.
pub(crate) fn describe(
    (controller, slot): (u8, u8),
    config: &[u8],
    camera: &Camera,
    (interface, descriptors): (u8, &[u8]),
    quirks: u32,
) -> CameraInfo {
    let vc_iface = camera.control;
    crate::usb_power::note_driver_knows(
        controller,
        slot,
        quirks & DISABLE_AUTOSUSPEND != 0,
        quirks & NO_RESET_RESUME != 0,
    );
    let (inputs, selector) = inputs(descriptors, quirks);
    let mut info = CameraInfo {
        name: String::from("USB Video Device"),
        inputs,
        units: units(descriptors),
        entities: units(&camera.descriptors),
        selector,
        wants_frame_size: quirks & PROBE_EXTRAFIELDS != 0,
        forgets_controls: quirks & RESTORE_CTRLS_ON_INIT != 0,
        ..Default::default()
    };
    let Some(device) = crate::usbdev::find(controller, slot) else {
        return info;
    };
    info.name = name(&device, config, vc_iface);
    info.path = device.devpath.clone();
    // `uvc_debugfs_init_stream`
    info.stats_name = format!("{}-{}-{interface}", device.busnum, device.devnum);
    if let Some(bus) = crate::usb_sysfs::bus_name_of(controller) {
        info.bus_info = fit(format!("usb-{bus}-{}", device.devpath));
    }
    let value = config.get(5).copied().unwrap_or(1);
    info.parent = crate::usb_sysfs::published_path(controller, slot).map(|path| {
        let interface = format!("{path}/{}:{value}.{vc_iface}", device.name());
        crate::usb_sysfs::kobj_at(&interface)
    });
    info
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The inputs are those of the selector unit, unless that is not to be asked,
    /// and the function that a camera is part of has a name of its own.
    fn smoke_uvc_inputs_and_names() -> TestResult {
        let descriptors = [
            // A camera (1), a composite input (2), and a selector (5) of both and
            // of one that is not there.
            &[8, 0x24, 2, 1, 0x01, 0x02, 0, 0][..],
            &[8, 0x24, 2, 2, 0x01, 0x04, 0, 0],
            &[9, 0x24, 4, 5, 3, 1, 9, 2, 0],
            // More than there is.
            &[9, 0x24, 4],
        ]
        .concat();
        let camera = Some((String::from("Camera 1"), true));
        let other = Some((String::from("Input 2"), false));
        let all = alloc::vec![camera.clone(), None, other];
        if inputs(&descriptors, 0) != (all, Some(5)) {
            return TestResult::Fail("the selector unit has the inputs");
        }
        if inputs(&descriptors, IGNORE_SELECTOR_UNIT) != (alloc::vec![camera], None) {
            return TestResult::Fail("without a selector there is one input");
        }
        if inputs(&[], 0) != (Vec::new(), None) {
            return TestResult::Fail("nothing has no inputs");
        }
        // An association of interfaces 1 and 2, called string 4.
        let config = [9, 2, 0, 0, 3, 1, 0, 0x80, 50, 8, 0x0b, 1, 2, 14, 3, 0, 4];
        let functions = [0, 1, 2, 3].map(|iface| function_string(&config, iface));
        if functions != [None, Some(4), Some(4), None] {
            return TestResult::Fail("the function names its own interfaces");
        }
        let long = fit(String::from("0123456789012345678901234567890\u{e9}"));
        if long.len() != 31 {
            return TestResult::Fail("a name has up to 31 bytes");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/uvc", smoke_uvc_inputs_and_names);
}
