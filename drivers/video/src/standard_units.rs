// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The controls of Logitech's and of ChromeOS's own units that have V4L2 ids from the
//! start (`uvc_ctrls` and `uvc_ctrl_mappings` in `drivers/media/usb/uvc/uvc_ctrl.c` of
//! Linux v7.4). They are controls of the node like those that an application maps.

use super::*;
use crate::uvc::quirks::known_info;

const COLORFX: u32 = 0x0098_091f;
const PAN_RELATIVE: u32 = 0x009a_0904;
const TILT_RELATIVE: u32 = 0x009a_0905;
const PAN_RESET: u32 = 0x009a_0906;
const TILT_RESET: u32 = 0x009a_0907;
const FOCUS_ABSOLUTE: u32 = 0x009a_090a;

/// `UVC_CTRL_DATA_TYPE_UNSIGNED` and `UVC_CTRL_DATA_TYPE_ENUM`
const DATA_UNSIGNED: u32 = 2;
const DATA_ENUM: u32 = 4;

/// `UVC_GUID_CHROMEOS_XU`
const CHROMEOS: [u8; 16] = [
    0x24, 0xe9, 0xd7, 0x74, 0xc9, 0x49, 0x45, 0x4a, 0x98, 0xa3, 0xc8, 0x07, 0x7e, 0x05, 0x1c, 0xa3,
];
/// `UVC_GUID_LOGITECH_MOTOR_CONTROL_V1`
const MOTOR: [u8; 16] = [
    0x82, 0x06, 0x61, 0x63, 0x70, 0x50, 0xab, 0x49, 0xb8, 0xcc, 0xb3, 0x85, 0x5e, 0x8d, 0x22, 0x56,
];
/// `UVC_GUID_LOGITECH_PERIPHERAL`
const PERIPHERAL: [u8; 16] = [
    0x21, 0x2d, 0xe5, 0xff, 0x30, 0x80, 0x2c, 0x4e, 0x82, 0xd9, 0xf5, 0x87, 0xd0, 0x05, 0x40, 0xbd,
];

/// A field of a control.
struct Field {
    id: u32,
    guid: [u8; 16],
    /// Its bit in `bmControls`.
    index: u8,
    selector: u8,
    /// The bytes of the control.
    len: usize,
    /// What GET_INFO is if the camera does not say.
    info: u8,
    has_resolution: bool,
    offset: usize,
    bits: usize,
    kind: u32,
    data_type: u32,
}

/// Half of the two motors' control, or one of the bits that reset them.
const fn motor(id: u32, guid: [u8; 16], has_resolution: bool) -> Field {
    let resets = id == PAN_RESET || id == TILT_RESET;
    let tilts = id == TILT_RELATIVE || id == TILT_RESET;
    let bits = if resets { 1 } else { 16 };
    Field {
        id,
        guid,
        index: resets as u8,
        selector: 1 + resets as u8,
        len: if resets { 1 } else { 4 },
        info: CAP_SET,
        has_resolution,
        offset: if tilts { bits } else { 0 },
        bits,
        kind: if resets {
            V4L2_CTRL_TYPE_BUTTON
        } else {
            V4L2_CTRL_TYPE_INTEGER
        },
        data_type: if resets { DATA_UNSIGNED } else { DATA_SIGNED },
    }
}

static FIELDS: [Field; 10] = [
    Field {
        id: COLORFX,
        guid: CHROMEOS,
        index: 3,
        selector: 4,
        len: 1,
        info: CAP_GET | CAP_SET,
        has_resolution: true,
        offset: 0,
        bits: 8,
        kind: V4L2_CTRL_TYPE_MENU,
        data_type: DATA_ENUM,
    },
    motor(PAN_RELATIVE, MOTOR, false),
    motor(TILT_RELATIVE, MOTOR, false),
    motor(PAN_RESET, MOTOR, false),
    motor(TILT_RESET, MOTOR, false),
    motor(PAN_RELATIVE, PERIPHERAL, true),
    motor(TILT_RELATIVE, PERIPHERAL, true),
    motor(PAN_RESET, PERIPHERAL, true),
    motor(TILT_RESET, PERIPHERAL, true),
    Field {
        id: FOCUS_ABSOLUTE,
        guid: MOTOR,
        index: 2,
        selector: 3,
        len: 6,
        info: CAP_GET | CAP_SET,
        has_resolution: false,
        offset: 0,
        bits: 8,
        kind: V4L2_CTRL_TYPE_INTEGER,
        data_type: DATA_UNSIGNED,
    },
];

/// `cros_colorfx_mapping`: the camera has no effect, 1, or a vivid picture, 0. The
/// other items of V4L2 are gaps.
fn color_effects() -> Vec<(u32, Option<String>)> {
    let items = names::menu(COLORFX).unwrap_or(&[]).iter().take(10);
    let items = items.enumerate().map(|(at, name)| match at {
        0 => (1, Some(String::from(*name))),
        9 => (0, Some(String::from(*name))),
        _ => (u32::MAX, None),
    });
    items.collect()
}

/// `uvc_ctrl_init_ctrl`: give the controls of the units that `/dev/video<node>` has
/// their V4L2 ids, for the camera with the ids `ids`.
pub async fn map_standard(node: usize, ids: (u16, u16)) {
    let Some(dev) = crate::devfs_bridge::get_device(node) else {
        return;
    };
    let (units, turn) = {
        let g = dev.lock();
        if g.chain.is_some() {
            return;
        }
        let Some(units) = g.extension_units.clone() else {
            return;
        };
        (units, g.control_lock.clone())
    };
    let _turn = turn.lock().await;
    for unit in units.units() {
        let fields = FIELDS.iter().filter(|field| field.guid == unit.guid);
        for field in fields.filter(|field| unit.has(field.index + 1)) {
            // Several fields may be of one control.
            let place = (unit.id, field.selector);
            let info = match unit::known_info(&dev, place) {
                Some(known) => known.info,
                None => {
                    // What the camera says wrongly is known.
                    let info = match known_info(ids, unit.id, field.selector) {
                        Some(info) => Some(info),
                        None => {
                            let said = vec![0; 1];
                            let said = units.query(unit::GET_INFO, unit.id, field.selector, said);
                            said.await.ok().and_then(|info| info.first().copied())
                        }
                    };
                    let known = UnitInfo {
                        place,
                        len: field.len,
                        info: info.unwrap_or(field.info),
                        has_resolution: field.has_resolution,
                    };
                    if unit::add_info(&dev, &unit.guid, known).is_err() {
                        continue;
                    }
                    known.info
                }
            };
            let mapping = Mapping {
                id: field.id,
                name: names::control(field.id).unwrap_or_default().into(),
                kind: field.kind,
                data_type: field.data_type,
                unit: unit.id,
                selector: field.selector,
                len: field.len,
                info,
                offset: field.offset,
                bits: field.bits,
                menu: if field.id == COLORFX {
                    color_effects()
                } else {
                    Vec::new()
                },
                has_resolution: field.has_resolution,
                restored: field.id == COLORFX,
            };
            put_in(&dev, &unit.guid, mapping);
        }
    }
}
