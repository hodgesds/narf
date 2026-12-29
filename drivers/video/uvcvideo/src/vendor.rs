// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Cameras with the descriptors of UVC that say they are of a vendor's own class or
//! have units with a vendor's own descriptors (`uvc_ids`, `uvc_parse_vendor_control`).

use alloc::vec::Vec;

use crate::descriptor::{
    CS_INTERFACE, USB_CLASS_VIDEO, USB_VIDEO_SUBCLASS_VIDEOCONTROL,
    USB_VIDEO_SUBCLASS_VIDEOSTREAMING, VC_EXTENSION_UNIT, VC_HEADER,
};

const VENDOR_SPECIFIC: u8 = 0xff;
const LOGITECH: u16 = 0x046d;

/// The rows of `uvc_ids` with `USB_CLASS_VENDOR_SPEC`.
const CAMERAS: [(u16, u16); 9] = [
    (LOGITECH, 0x08c1),
    (LOGITECH, 0x08c2),
    (LOGITECH, 0x08c3),
    (LOGITECH, 0x08c5),
    (LOGITECH, 0x08c6),
    (LOGITECH, 0x08c7),
    (0x1871, 0x0516),
    (0x199e, 0x8102),
    (0x2833, 0x0211),
];

/// Whether the camera is one of those.
pub(crate) fn is_listed(vendor: u16, product: u16) -> bool {
    CAMERAS.contains(&(vendor, product))
}

/// Visit each descriptor of a configuration.
fn each(config: &mut [u8], mut visit: impl FnMut(&mut [u8])) {
    let mut rest = config;
    while let [len @ 2..=255, _, ..] = *rest {
        let whole = core::mem::take(&mut rest);
        let Some((descriptor, next)) = whole.split_at_mut_checked(usize::from(len)) else {
            break;
        };
        visit(descriptor);
        rest = next;
    }
}

/// Turn a descriptor of one of Logitech's units into that of the Extension Unit that
/// it is. It has a second bitmap, of which controls are relative, and a byte more
/// ahead of the index of its name.
fn standard_unit(descriptor: &mut [u8]) {
    let Some(&sources) = descriptor.get(21) else {
        return;
    };
    let controls = 23 + usize::from(sources);
    let Some(size) = descriptor.get(controls - 1).copied().map(usize::from) else {
        return;
    };
    let name = controls + 2 * size + 1;
    if name < descriptor.len() {
        descriptor[1] = CS_INTERFACE;
        descriptor[2] = VC_EXTENSION_UNIT;
        descriptor[controls + size] = descriptor[name];
    }
}

/// The configuration of device `product` of `vendor` as the parsers of UVC read it:
/// the interfaces of such a camera are of class Video, and its units have the
/// descriptors of the class.
pub fn as_video(vendor: u16, product: u16, mut config: Vec<u8>) -> Vec<u8> {
    let listed = is_listed(vendor, product);
    if !listed && vendor != LOGITECH {
        return config;
    }
    let mut control = false;
    let mut streaming = Vec::new();
    each(&mut config, |descriptor| match *descriptor {
        [_, 0x04, _, _, _, ref mut class, subclass, protocol, ..] => {
            let kind = (subclass, protocol) == (USB_VIDEO_SUBCLASS_VIDEOCONTROL, 0);
            if listed && kind && *class == VENDOR_SPECIFIC {
                *class = USB_CLASS_VIDEO;
            }
            control = *class == USB_CLASS_VIDEO && subclass == USB_VIDEO_SUBCLASS_VIDEOCONTROL;
        }
        [_, CS_INTERFACE, VC_HEADER, ..] if control => {
            let count = descriptor.get(11).copied().unwrap_or(0);
            streaming.extend(descriptor.iter().skip(12).take(usize::from(count)));
        }
        [_, 0x41, 0x01, ..] if control && vendor == LOGITECH => standard_unit(descriptor),
        _ => {}
    });
    // A stream is one that a header names, of whatever class.
    each(&mut config, |descriptor| {
        if let [_, 0x04, number, _, _, ref mut class, subclass, ..] = *descriptor {
            let named =
                subclass == USB_VIDEO_SUBCLASS_VIDEOSTREAMING && streaming.contains(&number);
            if named && *class == VENDOR_SPECIFIC {
                *class = USB_CLASS_VIDEO;
            }
        }
    });
    config
}
