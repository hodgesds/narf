// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Controls of extension units that an application gives a V4L2 id.

use super::*;
use crate::v4l2_ioctl::{ExtensionUnit, ExtensionUnits, UnitHookFuture};

const MAP: u32 = 0xC060_7520;
const MAP32: u32 = 0xC058_7520;
/// Where the menu is, from the start of the request.
const MENU: usize = 128;

const GUID: [u8; 16] = [7; 16];
const LOGITECH: [u8; 16] = [
    0x82, 0x06, 0x61, 0x63, 0x70, 0x50, 0xab, 0x49, 0xb8, 0xcc, 0xb3, 0x85, 0x5e, 0x8d, 0x22, 0x1f,
];
/// A control that V4L2 has no name for, and its GAMMA.
const LED: u32 = 0x0A04_6D05;
const FREQUENCY: u32 = 0x0A04_6D06;
const GAMMA: u32 = 0x0098_0910;

/// Unit 4 has selector 1, of four bytes.
#[derive(Debug)]
struct Camera(IrqSafeSpinLock<Vec<u8>>);

impl ExtensionUnits for Camera {
    fn units(&self) -> Vec<ExtensionUnit> {
        [(4, GUID), (5, LOGITECH)]
            .into_iter()
            .map(|(id, guid)| ExtensionUnit {
                id,
                guid,
                controls: vec![1],
            })
            .collect()
    }

    fn query(&self, request: u8, _unit: u8, _selector: u8, data: Vec<u8>) -> UnitHookFuture {
        let answer = match request {
            0x01 => {
                *self.0.lock() = data.clone();
                Ok(data)
            }
            0x81 => Ok(self.0.lock().clone()),
            0x82 => Ok(vec![0, 0xf6, 0, 0]),
            0x83 => Ok(vec![0xff, 20, 0xff, 0xff]),
            0x85 => Ok(vec![4, 0]),
            0x86 => Ok(vec![3]),
            0x87 => Ok(vec![4, 5, 0, 0]),
            // GET_RES, which not every camera has.
            _ => Err(32),
        };
        Box::pin(async move { answer })
    }
}

/// `struct uvc_xu_control_mapping`, as far as the tests change it.
struct Map {
    id: u32,
    name: u8,
    guid: [u8; 16],
    /// The selector, the bits and where they begin.
    field: [u8; 3],
    kind: u32,
    data_type: u32,
    items: u32,
}

const LED_MAP: Map = Map {
    id: LED,
    name: b'L',
    guid: GUID,
    field: [1, 8, 8],
    kind: 1,
    data_type: 1,
    items: 0,
};

fn map(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, m: &Mock, cmd: u32, map: &Map) -> u64 {
    for off in 0..24 {
        m.put_u32(off * 4, 0);
    }
    m.put_u32(0, map.id);
    m.put_u32(4, u32::from(map.name));
    for (i, word) in map.guid.chunks_exact(4).enumerate() {
        m.put_u32(
            36 + i * 4,
            u32::from_le_bytes([word[0], word[1], word[2], word[3]]),
        );
    }
    let [selector, bits, offset] = map.field;
    m.put_u32(52, u32::from_le_bytes([selector, bits, offset, 0]));
    m.put_u32(56, map.kind);
    m.put_u32(60, map.data_type);
    m.put_u32(64, ARG as u32 + MENU as u32);
    m.put_u32(if cmd == MAP32 { 68 } else { 72 }, map.items);
    // Two items: "a" is 4 for the camera, and "b" is 9.
    for (i, (value, name)) in [(4, b'a'), (9, b'b')].into_iter().enumerate() {
        m.put_u32(MENU + i * 36, value);
        m.put_u32(MENU + i * 36 + 4, u32::from(name));
    }
    ioctl(dev, m, cmd)
}

/// `uvc_ioctl_xu_ctrl_map` and `uvc_ctrl_add_mapping`: what may be mapped.
fn mappings_are_checked() -> TestResult {
    let dev = small();
    let index = dev.lock().index;
    let m = Mock::new(true);
    if map(&dev, &m, MAP, &LED_MAP) != eno(2) {
        return TestResult::Fail("a camera without units has nothing to map");
    }
    let camera = Arc::new(Camera(IrqSafeSpinLock::new(vec![0; 4])));
    set_extension_units(index, camera);
    let refused = [
        (
            eno(22),
            Map {
                data_type: 6,
                ..LED_MAP
            },
        ),
        (
            eno(13),
            Map {
                guid: LOGITECH,
                ..LED_MAP
            },
        ),
        (eno(22), Map { name: 0, ..LED_MAP }),
        (eno(25), Map { kind: 5, ..LED_MAP }),
        (eno(22), Map { kind: 3, ..LED_MAP }),
        (
            eno(22),
            Map {
                kind: 3,
                items: 33,
                ..LED_MAP
            },
        ),
        (
            eno(22),
            Map {
                id: LED | (1 << 31),
                ..LED_MAP
            },
        ),
        (
            eno(2),
            Map {
                guid: [8; 16],
                ..LED_MAP
            },
        ),
        (
            eno(2),
            Map {
                field: [2, 8, 8],
                ..LED_MAP
            },
        ),
        (
            eno(22),
            Map {
                field: [1, 33, 0],
                ..LED_MAP
            },
        ),
        (
            eno(22),
            Map {
                field: [1, 8, 25],
                ..LED_MAP
            },
        ),
        (0, LED_MAP),
        (eno(17), LED_MAP),
    ];
    for (want, wanted) in &refused {
        if map(&dev, &m, MAP, wanted) != *want {
            return TestResult::Fail("UVCIOC_CTRL_MAP should answer as in uvcvideo");
        }
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", mappings_are_checked);

/// A field of a unit's control is a control of the node: it has its name and its
/// limits, and setting it leaves the other fields.
fn a_mapped_control_is_one_of_the_node() -> TestResult {
    let dev = small();
    let index = dev.lock().index;
    let mut m = Mock::new(true);
    let camera = Arc::new(Camera(IrqSafeSpinLock::new(vec![4, 0xff, 7, 8])));
    set_extension_units(index, camera.clone());
    let menu = Map {
        id: FREQUENCY,
        field: [1, 8, 0],
        kind: 3,
        data_type: 4,
        items: 2,
        ..LED_MAP
    };
    // V4L2 has a name for this one.
    let gamma = Map {
        id: GAMMA,
        name: 0,
        field: [1, 12, 16],
        data_type: 2,
        ..LED_MAP
    };
    if map(&dev, &m, MAP, &LED_MAP) != 0 || map(&dev, &m, MAP, &menu) != 0 {
        return TestResult::Fail("UVCIOC_CTRL_MAP should succeed");
    }
    m.compat = true;
    if map(&dev, &m, MAP32, &gamma) != 0 {
        return TestResult::Fail("a 32-bit program should map a control too");
    }
    m.compat = false;
    let limits = |id: u32| {
        m.put_u32(0, id);
        let ret = ioctl(&dev, &m, ioc(DIR_WR, 36, 68));
        // The name begins at 8, then the least, the greatest, step and default.
        (
            ret,
            m.get_u32(8),
            [40, 44, 48, 52].map(|off| m.get_i32(off)),
        )
    };
    if limits(LED) != (0, u32::from(b'L'), [-10, 20, 0, 5])
        || limits(FREQUENCY) != (0, u32::from(b'L'), [0, 1, 1, 0])
        || limits(GAMMA).1 != u32::from_le_bytes(*b"Gamm")
    {
        return TestResult::Fail("QUERYCTRL should tell name and limits");
    }
    let item = |index: u32| {
        m.put_u32(0, FREQUENCY);
        m.put_u32(4, index);
        (ioctl(&dev, &m, ioc(DIR_WR, 37, 44)), m.get_u32(8))
    };
    if item(1) != (0, u32::from(b'b')) || item(2).0 != eno(22) {
        return TestResult::Fail("QUERYMENU should tell the items");
    }
    if ext_ctrls(&dev, &m, 71, 0, &[(LED, 0), (FREQUENCY, 0), (GAMMA, 0)])
        != (0, vec![-1, 0, 0x807], 0)
    {
        return TestResult::Fail("G_EXT_CTRLS should read the fields");
    }
    if ext_ctrls(&dev, &m, 73, 0, &[(LED, 99)]) != (0, vec![20], 0)
        || *camera.0.lock() != [4, 0xff, 7, 8]
    {
        return TestResult::Fail("TRY_EXT_CTRLS should hold the value to its limits alone");
    }
    if ext_ctrls(
        &dev,
        &m,
        72,
        0,
        &[(LED, -2), (0x0098_0900, 1), (FREQUENCY, 1)],
    )
    .0 != 0
        || *camera.0.lock() != [9, 0xfe, 7, 8]
    {
        return TestResult::Fail("S_EXT_CTRLS should change these fields alone");
    }
    if ext_ctrls(&dev, &m, 72, 0, &[(FREQUENCY, 2)]).0 != eno(34) {
        return TestResult::Fail("an item that is not there should be ERANGE");
    }
    unregister_video(index);
    TestResult::Pass
}
kernel_test_in!("drivers/video/v4l2", a_mapped_control_is_one_of_the_node);
