// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 1999 Andreas Gal
// SPDX-FileCopyrightText: 2000-2005 Vojtech Pavlik <vojtech@suse.cz>
// SPDX-FileCopyrightText: 2006-2007 Jiri Kosina
// Linux kernel credits: see LICENSES.md.

//! Corrections to the report descriptors of single devices: `report_fixup` of
//! Linux's HID drivers (`drivers/hid/hid-apple.c`, `hid-asus.c`,
//! `hid-aureal.c`, `hid-cherry.c`, `hid-chicony.c`, `hid-cypress.c`,
//! `hid-elecom.c`, `hid-glorious.c`, `hid-holtek-kbd.c`, `hid-holtek-mouse.c`,
//! `hid-kye.c`, `hid-lenovo.c`, `hid-lg.c`, `hid-microsoft.c`,
//! `hid-monterey.c`, `hid-ortek.c`, `hid-petalynx.c`, `hid-redragon.c`,
//! `hid-saitek.c`, `hid-samsung.c`, `hid-semitek.c`, `hid-sunplus.c`,
//! `hid-zydacron.c`; adapted December 2026).
//!
//! [`apply`] changes a descriptor only if the device is the one the correction
//! is for, the descriptor has the length it is for, and every byte that is
//! about to be read or written is what the correction expects. A descriptor
//! that differs stays as it is.

use alloc::vec::Vec;

use crate::quirks::{takes_special_driver, Id, BUS_BLUETOOTH, BUS_I2C, BUS_USB};

/// How long the descriptor is.
#[derive(Copy, Clone, Debug)]
enum Size {
    Is(usize),
    /// Or longer.
    Min(usize),
}

/// Bytes and where they are.
type Bytes = &'static [(usize, &'static [u8])];

/// What to do once `Fixup::expect` is there.
#[derive(Copy, Clone, Debug)]
enum Change {
    /// Put these bytes in the place of what is there.
    Write(Bytes),
    /// Lower one byte if it is above this.
    Cap(usize, u8),
    /// Put bytes in between.
    Insert(usize, &'static [u8]),
    /// Take the first byte away and put these in the place of the next ones.
    Shorten(&'static [u8]),
    /// Another descriptor.
    Replace(&'static [u8]),
}

struct Fixup {
    bus: u16,
    vendor: u16,
    /// All of the vendor's for none.
    products: &'static [u16],
    /// Only this interface of a USB device.
    interface: Option<u8>,
    size: Size,
    expect: Bytes,
    change: Change,
}

impl Fixup {
    fn is_for(&self, id: Id, interface: Option<u8>, descriptor: &[u8]) -> bool {
        let long_enough = match self.size {
            Size::Is(size) => descriptor.len() == size,
            Size::Min(size) => descriptor.len() >= size,
        };
        self.bus == id.bus
            && self.vendor == id.vendor
            && (self.products.is_empty() || self.products.contains(&id.product))
            && (self.interface.is_none() || self.interface == interface)
            && long_enough
            && self
                .expect
                .iter()
                .all(|&(at, bytes)| descriptor.get(at..at + bytes.len()) == Some(bytes))
    }
}

impl Change {
    fn apply(self, descriptor: &mut Vec<u8>) {
        match self {
            Change::Write(writes) => {
                for &(at, bytes) in writes {
                    if let Some(place) = descriptor.get_mut(at..at + bytes.len()) {
                        place.copy_from_slice(bytes);
                    }
                }
            }
            Change::Cap(at, most) => {
                if let Some(byte) = descriptor.get_mut(at) {
                    *byte = (*byte).min(most);
                }
            }
            Change::Insert(at, bytes) => {
                if at <= descriptor.len() {
                    descriptor.splice(at..at, bytes.iter().copied());
                }
            }
            Change::Shorten(bytes) => {
                if descriptor.len() > bytes.len() {
                    descriptor.remove(0);
                    descriptor[..bytes.len()].copy_from_slice(bytes);
                }
            }
            Change::Replace(other) => {
                descriptor.clear();
                descriptor.extend_from_slice(other);
            }
        }
    }
}

/// Correct `descriptor`, which the device `id` sent (`hid_driver.report_fixup`).
/// `interface` is the interface of a USB device. Whether anything changed.
///
/// `hid.ignore_special_drivers` leaves every descriptor as it is.
pub fn apply(id: Id, interface: Option<u8>, descriptor: &mut Vec<u8>) -> bool {
    if !takes_special_driver(id) {
        return false;
    }
    if (id.bus, id.vendor) == (BUS_USB, 0x04b4) && BARCODE_SCANNERS.contains(&id.product) {
        return swap_minimum_and_maximum(descriptor);
    }
    let mut changed = false;
    for fixup in FIXUPS {
        if fixup.is_for(id, interface, descriptor) {
            fixup.change.apply(descriptor);
            changed = true;
        }
    }
    changed
}

/// Cypress scanners.
const BARCODE_SCANNERS: &[u16] = &[0xde61, 0xde64, 0xbca1, 0xed81];

/// `cp_rdesc_fixup`: "Some Cypress barcode readers from HID 1.10 have min and
/// max swapped".
fn swap_minimum_and_maximum(descriptor: &mut [u8]) -> bool {
    let mut changed = false;
    // Up to the last four bytes, which are looked at too.
    for at in 0..descriptor.len().saturating_sub(4) {
        let items = &mut descriptor[at..at + 4];
        if items[0] == 0x29 && items[2] == 0x19 {
            items[0] = 0x19;
            items[2] = 0x29;
            items.swap(1, 3);
            changed = true;
        }
    }
    changed
}

/// The Apple keyboards whose Japanese layout has a wrong range of keys.
const APPLE_JIS: &[u16] = &[
    0x0219, 0x021c, 0x022b, 0x0225, 0x0232, 0x0238, 0x0241, 0x0244, 0x0247, 0x0254, 0x025b, 0x024b,
    0x024e, 0x0264, 0x0292, 0x0274,
];
/// The ones whose battery is in the collection that has their keys on USB.
const APPLE_BATTERY: &[u16] = &[
    0x0267, 0x026c, 0x029a, 0x029c, 0x029f, 0x0320, 0x0321, 0x0322,
];

/// Key codes 0 to 0x65 (`Logical Maximum`) that go up to 0xdd.
const ASUS_I2C: &[u16] = &[0x8585, 0x4b42];
const ASUS_T100: &[u16] = &[0x17e0, 0x1807];

/// Holtek mice whose consumer usages go beyond what there are.
const HOLTEK_MICE: &[u16] = &[0xa067, 0xa072, 0xa0c2];
const HOLTEK_MICE_2: &[u16] = &[0xa04a, 0xa070, 0xa081];

/// ELECOM mice with more buttons than their descriptors say, by layout.
const ELECOM_6_BUTTONS: &[u16] = &[0x00fb, 0x018f, 0x00fc, 0x00fd];
const ELECOM_8_BUTTONS: &[u16] = &[0x00fe, 0x00ff, 0x010c, 0x019b, 0x010d];
const ELECOM_6_BUTTONS_2: &[u16] = &[0x018c, 0x018e];
const ELECOM_8_BUTTONS_2: &[u16] = &[0x018d, 0x011c];
const ELECOM_8_BUTTONS_3: &[u16] = &[0x01aa, 0x01ab, 0x01ac];

/// A device on USB, whichever its interface.
const fn usb(
    vendor: u16,
    products: &'static [u16],
    size: Size,
    expect: Bytes,
    change: Change,
) -> Fixup {
    Fixup {
        bus: BUS_USB,
        vendor,
        products,
        interface: None,
        size,
        expect,
        change,
    }
}

impl Fixup {
    const fn on(self, bus: u16) -> Self {
        Self { bus, ..self }
    }

    const fn interface(self, interface: u8) -> Self {
        Self {
            interface: Some(interface),
            ..self
        }
    }
}

/// Some rows are for one device and follow one another: each looks at what the
/// one before it left.
const FIXUPS: &[Fixup] = &[
    // Apple. "fixing up Magic Keyboard JIS report descriptor"
    usb(
        0x05ac,
        &[],
        Size::Min(71),
        &[(64, &[0x65]), (70, &[0x65])],
        Change::Write(&[(64, &[0xe7]), (70, &[0xe7])]),
    ),
    usb(
        0x05ac,
        &[],
        Size::Min(71),
        &[(64, &[0x65]), (70, &[0x65])],
        Change::Write(&[(64, &[0xe7]), (70, &[0xe7])]),
    )
    .on(BUS_BLUETOOTH),
    // "fixing up MacBook JIS keyboard report descriptor"
    usb(
        0x05ac,
        APPLE_JIS,
        Size::Min(60),
        &[(53, &[0x65]), (59, &[0x65])],
        Change::Write(&[(53, &[0xe7]), (59, &[0xe7])]),
    ),
    // "fixing up Magic Keyboard battery report descriptor": the vendor's
    // collection with the battery and the keys becomes a keyboard's, and its
    // Usage Page item a byte shorter.
    usb(
        0x05ac,
        APPLE_BATTERY,
        Size::Is(83),
        &[(46, &[0x84]), (58, &[0x85])],
        Change::Shorten(&[0x05, 0x01, 0x09, 0x06]),
    ),
    // Asus: laptops' keyboards, the T100, and the G752, whose keys have no
    // usages.
    usb(
        0x0b05,
        ASUS_I2C,
        Size::Min(56),
        &[(54, &[0x25, 0x65])],
        Change::Write(&[(55, &[0xdd])]),
    )
    .on(BUS_I2C),
    usb(
        0x0b05,
        ASUS_T100,
        Size::Is(76),
        &[(73, &[0x81, 0x01])],
        Change::Write(&[(74, &[0x00])]),
    ),
    usb(
        0x0b05,
        ASUS_T100,
        Size::Is(101),
        &[(73, &[0x81, 0x01])],
        Change::Write(&[(74, &[0x00])]),
    ),
    usb(
        0x0b05,
        &[0x1822],
        Size::Is(75),
        &[(61, &[0x15, 0x00])],
        Change::Insert(61, &[0x19, 0x00, 0x2a, 0xff, 0x00]),
    ),
    // Aureal Cy se W-01RN.
    usb(
        0x0755,
        &[0x2626],
        Size::Min(54),
        &[(52, &[0x25, 0x01])],
        Change::Write(&[(53, &[0x65])]),
    ),
    // Cherry CyMotion.
    usb(
        0x046a,
        &[0x0023, 0x0027],
        Size::Min(18),
        &[(11, &[0x3c, 0x02])],
        Change::Write(&[(11, &[0xff, 0x03]), (16, &[0xff, 0x03])]),
    ),
    // Acer Switch 12.
    usb(
        0x04f2,
        &[0x1421],
        Size::Min(128),
        &[(64, &[0xff, 0x7f]), (69, &[0xff, 0x7f])],
        Change::Write(&[(65, &[0x2f]), (70, &[0x2f])]),
    )
    .interface(1),
    // Varmilo VA104M.
    usb(
        0x04b4,
        &[0x07b1],
        Size::Is(25),
        &[
            (0, &[0x05, 0x0c, 0x09, 0x01]),
            (6, &[0x19, 0x00]),
            (11, &[0x16, 0x3c, 0x02]),
        ],
        Change::Write(&[(12, &[0x00, 0x00])]),
    ),
    // ELECOM BM084: a horizontal wheel that is not there.
    usb(
        0x056e,
        &[0x0061],
        Size::Min(48),
        &[(46, &[0x05, 0x0c])],
        Change::Write(&[(47, &[0x00])]),
    )
    .on(BUS_BLUETOOTH),
    usb(
        0x056e,
        &[0x00e6],
        Size::Min(32),
        &[
            (14, &[0x29]),
            (20, &[0x95]),
            (22, &[0x75, 0x01]),
            (28, &[0x75]),
        ],
        Change::Write(&[(15, &[8]), (21, &[8]), (29, &[0])]),
    ),
    usb(
        0x056e,
        ELECOM_6_BUTTONS,
        Size::Min(32),
        &[
            (12, &[0x95]),
            (14, &[0x75, 0x01]),
            (20, &[0x29]),
            (30, &[0x75]),
        ],
        Change::Write(&[(13, &[6]), (21, &[6]), (31, &[2])]),
    ),
    usb(
        0x056e,
        ELECOM_8_BUTTONS,
        Size::Min(32),
        &[
            (12, &[0x95]),
            (14, &[0x75, 0x01]),
            (20, &[0x29]),
            (30, &[0x75]),
        ],
        Change::Write(&[(13, &[8]), (21, &[8]), (31, &[0])]),
    ),
    usb(
        0x056e,
        ELECOM_6_BUTTONS_2,
        Size::Min(32),
        &[
            (16, &[0x29]),
            (22, &[0x95]),
            (24, &[0x75, 0x01]),
            (30, &[0x75]),
        ],
        Change::Write(&[(17, &[6]), (23, &[6]), (31, &[2])]),
    ),
    usb(
        0x056e,
        ELECOM_8_BUTTONS_2,
        Size::Min(32),
        &[
            (16, &[0x29]),
            (22, &[0x95]),
            (24, &[0x75, 0x01]),
            (30, &[0x75]),
        ],
        Change::Write(&[(17, &[8]), (23, &[8]), (31, &[0])]),
    ),
    usb(
        0x056e,
        ELECOM_8_BUTTONS_3,
        Size::Min(32),
        &[
            (16, &[0x29]),
            (22, &[0x75, 0x01]),
            (24, &[0x95]),
            (28, &[0x75]),
        ],
        Change::Write(&[(17, &[8]), (25, &[8]), (29, &[0])]),
    ),
    // Glorious Model O and D, and Model I.
    usb(
        0x258a,
        &[0x0033, 0x0036],
        Size::Is(213),
        &[
            (84, &[0x81, 0x03]),
            (112, &[0x81, 0x03]),
            (140, &[0x81, 0x03]),
        ],
        Change::Write(&[(85, &[0x06]), (113, &[0x06]), (141, &[0x06])]),
    ),
    usb(
        0x22d4,
        &[0x1503],
        Size::Is(156),
        &[(41, &[0x01])],
        Change::Write(&[(41, &[0x00])]),
    ),
    // Holtek.
    usb(
        0x04d9,
        &[0xa055],
        Size::Min(0),
        &[],
        Change::Replace(HOLTEK_KEYBOARD),
    )
    .interface(1),
    usb(
        0x04d9,
        HOLTEK_MICE,
        Size::Min(122),
        &[(115, &[0xff, 0x7f]), (120, &[0xff, 0x7f])],
        Change::Write(&[(116, &[0x2f]), (121, &[0x2f])]),
    )
    .interface(1),
    usb(
        0x04d9,
        HOLTEK_MICE_2,
        Size::Min(113),
        &[(106, &[0xff, 0x7f]), (111, &[0xff, 0x7f])],
        Change::Write(&[(107, &[0x2f]), (112, &[0x2f])]),
    )
    .interface(1),
    // KYE/Genius: the Ergo mouse's buttons are not LEDs; and consumer usages
    // that go beyond what there are.
    usb(
        0x0458,
        &[0x0087],
        Size::Min(75),
        &[
            (61, &[0x05, 0x08, 0x19, 0x08, 0x29, 0x0f]),
            (71, &[0x75, 0x08, 0x95, 0x01]),
        ],
        Change::Write(&[
            (61, &[0x05, 0x09, 0x19, 0x04, 0x29, 0x07]),
            (71, &[0x75, 0x01, 0x95, 0x08]),
        ]),
    ),
    usb(
        0x0458,
        &[0x0138, 0x0153],
        Size::Min(135),
        &[(104, &[0x05, 0x0c, 0x09, 0x01]), (114, &[0x2a])],
        Change::Cap(116, 0x2f),
    ),
    usb(
        0x0458,
        &[0x4018],
        Size::Min(114),
        &[(83, &[0x05, 0x0c, 0x09, 0x01]), (93, &[0x2a])],
        Change::Cap(95, 0x2f),
    ),
    // Lenovo: the ThinkPad Pro dock, and the TrackPoint Keyboard II.
    usb(
        0x17ef,
        &[0x6067],
        Size::Min(153),
        &[(
            140,
            &[
                0x05, 0x88, 0x09, 0x01, 0xa1, 0x01, 0x85, 0x04, 0x19, 0x00, 0x2a, 0xff, 0xff,
            ],
        )],
        Change::Write(&[(151, &[0x01, 0x00])]),
    ),
    usb(
        0x17ef,
        &[0x60e1],
        Size::Min(263),
        &[(
            234,
            &[
                0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x85, 0x05, 0x1a, 0xf1, 0x00, 0x2a, 0xfc,
                0x00, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x0d, 0x81, 0x02, 0x95, 0x03, 0x81,
                0x01,
            ],
        )],
        Change::Write(&[
            (244, &[0x00]),
            (247, &[0xff]),
            (252, &[0xff]),
            (254, &[0x08]),
            (256, &[0x01]),
            (258, &[0x00]),
            (260, &[0x01]),
        ]),
    )
    .on(BUS_BLUETOOTH),
    // The Yoga Slim 7x keyboard, whose key codes go up to 0xdd.
    usb(
        0x048d,
        &[0x8987],
        Size::Is(176),
        &[(
            52,
            &[0x15, 0x00, 0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0xdd],
        )],
        Change::Write(&[(55, &[0xdd])]),
    )
    .on(BUS_I2C),
    // Logitech: the S510 and MX3000 receivers, whose keys go beyond what they
    // say; the 3D mice, whose axes are absolute; and the Wii wheel.
    usb(
        0x046d,
        &[0xc50c, 0xc513, 0xc517],
        Size::Min(91),
        &[(83, &[0x26, 0x8c, 0x02])],
        Change::Write(&[(84, &[0x4d, 0x10]), (89, &[0x4d, 0x10])]),
    ),
    usb(
        0x046d,
        &[0xc623, 0xc626],
        Size::Min(51),
        &[(32, &[0x81, 0x06]), (49, &[0x81, 0x06])],
        Change::Write(&[(33, &[0x02]), (50, &[0x02])]),
    ),
    usb(
        0x046d,
        &[0xc29c],
        Size::Min(101),
        &[(41, &[0x95, 0x0b]), (47, &[0x05, 0x09])],
        Change::Write(&[(41, &[0x05, 0x09]), (47, &[0x95, 0x0b])]),
    ),
    // Microsoft Wireless Desktop Receiver 1028: Usage Minimum and Maximum in
    // the place of the physical ones.
    usb(
        0x045e,
        &[0x00f9],
        Size::Is(571),
        &[(557, &[0x19]), (559, &[0x29])],
        Change::Write(&[(557, &[0x35]), (559, &[0x45])]),
    ),
    // Genius KB29E: its buttons are consumer usages.
    usb(
        0x0566,
        &[0x3004],
        Size::Min(31),
        &[(29, &[0x05, 0x09])],
        Change::Write(&[(30, &[0x0c])]),
    ),
    // Ortek and Skycable: key codes 0 to 1.
    usb(
        0x05a4,
        &[0x1700, 0x2000, 0x8003],
        Size::Min(56),
        &[(54, &[0x25, 0x01])],
        Change::Write(&[(55, &[0x92])]),
    ),
    usb(
        0x1223,
        &[0x3f07],
        Size::Min(54),
        &[(52, &[0x25, 0x01])],
        Change::Write(&[(53, &[0x65])]),
    ),
    // Petalynx Maxter remote.
    usb(
        0x18b1,
        &[0x0037],
        Size::Min(62),
        &[(39, &[0x2a, 0xf5, 0x00]), (59, &[0x26, 0xf9, 0x00])],
        Change::Write(&[(40, &[0xfa]), (60, &[0xfa])]),
    ),
    // Redragon Asura and Semitek: bits that are declared an array of keys.
    usb(
        0x0c45,
        &[0x760b],
        Size::Min(102),
        &[(100, &[0x81, 0x00])],
        Change::Write(&[(101, &[0x02])]),
    ),
    usb(
        0x1ea7,
        &[0x0907],
        Size::Is(203),
        &[(0x83, &[0x81, 0x00])],
        Change::Write(&[(0x84, &[0x02])]),
    ),
    // Saitek PS1000: an axis that is none, and buttons declared constant.
    usb(
        0x06a3,
        &[0x0621],
        Size::Is(137),
        &[
            (20, &[0x09, 0x33]),
            (94, &[0x81, 0x03]),
            (110, &[0x81, 0x03]),
        ],
        Change::Write(&[(20, &[0x15, 0x00]), (95, &[0x02]), (111, &[0x02])]),
    ),
    // Samsung's infrared receiver, by firmware.
    usb(
        0x0419,
        &[0x0001],
        Size::Is(184),
        &[(175, &[0x25, 0x40, 0x75, 0x30, 0x95, 0x01]), (182, &[0x40])],
        Change::Write(&[
            (176, &[0xff]),
            (178, &[0x08]),
            (180, &[0x06]),
            (182, &[0x42]),
        ]),
    ),
    usb(
        0x0419,
        &[0x0001],
        Size::Is(203),
        &[(192, &[0x15, 0x00, 0x25, 0x12])],
        Change::Write(&[(193, &[0x01]), (195, &[0x0f])]),
    ),
    usb(
        0x0419,
        &[0x0001],
        Size::Is(135),
        &[(124, &[0x15, 0x00, 0x25, 0x11])],
        Change::Write(&[(125, &[0x01]), (127, &[0x0e])]),
    ),
    usb(
        0x0419,
        &[0x0001],
        Size::Is(171),
        &[(160, &[0x15, 0x00, 0x25, 0x01])],
        Change::Write(&[(161, &[0x01]), (163, &[0x03])]),
    ),
    // Sunplus wireless desktop.
    usb(
        0x04fc,
        &[0x05d8],
        Size::Min(112),
        &[(104, &[0x26, 0x80, 0x03])],
        Change::Write(&[(105, &[0x03, 0x21]), (110, &[0x03, 0x21])]),
    ),
    // Zydacron remote control: a vendor page for consumer usages.
    usb(
        0x13ec,
        &[0x0006],
        Size::Min(253),
        &[
            (0x96, &[0xbc, 0xff]),
            (0xca, &[0xbc, 0xff]),
            (0xe1, &[0xbc, 0xff]),
        ],
        Change::Write(&[
            (0x96, &[0x0c, 0x00]),
            (0xca, &[0x0c, 0x00]),
            (0xe1, &[0x0c, 0x00]),
        ]),
    ),
];

/// `holtek_kbd_rdesc_fixed`: the second interface of the Holtek On-Line Grip
/// keyboards, with consumer usages up to 0x2fff and with the LEDs.
const HOLTEK_KEYBOARD: &[u8] = &[
    0x05, 0x01, 0x09, 0x80, 0xa1, 0x01, 0x85, 0x01, 0x19, 0x81, 0x29, 0x83, 0x15, 0x00, 0x25, 0x01,
    0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0xc0, 0x05, 0x0c, 0x09,
    0x01, 0xa1, 0x01, 0x85, 0x02, 0x19, 0x00, 0x2a, 0xff, 0x2f, 0x15, 0x00, 0x26, 0xff, 0x2f, 0x95,
    0x01, 0x75, 0x10, 0x81, 0x00, 0xc0, 0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x85, 0x03, 0x95, 0x38,
    0x75, 0x01, 0x15, 0x00, 0x25, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x19, 0x00, 0x29, 0x2f,
    0x81, 0x02, 0xc0, 0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x85, 0x04, 0x95, 0x38, 0x75, 0x01, 0x15,
    0x00, 0x25, 0x01, 0x05, 0x07, 0x19, 0x30, 0x29, 0x67, 0x81, 0x02, 0xc0, 0x05, 0x01, 0x09, 0x06,
    0xa1, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x03,
    0x91, 0x02, 0x95, 0x05, 0x91, 0x01, 0xc0,
];

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::quirks;
    use alloc::vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A descriptor of the shape `fixup` is for, of zeros besides.
    fn wanted(fixup: &Fixup) -> Vec<u8> {
        let (Size::Is(size) | Size::Min(size)) = fixup.size;
        let mut descriptor = vec![0u8; size];
        for &(at, bytes) in fixup.expect {
            if let Some(place) = descriptor.get_mut(at..at + bytes.len()) {
                place.copy_from_slice(bytes);
            }
        }
        if let Change::Cap(at, most) = fixup.change {
            descriptor[at] = most + 1;
        }
        descriptor
    }

    /// Every row changes the descriptor it is for, and leaves one alone that
    /// is a byte shorter, that differs in one byte, or that another device or
    /// interface sent.
    fn smoke_hid_fixup_only_what_it_expects() -> TestResult {
        for fixup in FIXUPS {
            let id = Id {
                bus: fixup.bus,
                vendor: fixup.vendor,
                product: fixup.products.first().copied().unwrap_or(1),
            };
            let before = wanted(fixup);
            let mut after = before.clone();
            if !fixup.is_for(id, fixup.interface, &before) {
                return TestResult::Fail("a correction must fit into the length it asks for");
            }
            fixup.change.apply(&mut after);
            if after == before {
                return TestResult::Fail("a correction must change something");
            }
            let other = Id {
                product: 0xfffe,
                ..id
            };
            if (!fixup.products.is_empty() && fixup.is_for(other, fixup.interface, &before))
                || (fixup.interface.is_some() && fixup.is_for(id, Some(0), &before))
            {
                return TestResult::Fail("a correction is for its device and interface only");
            }
            if let Some(short) = before.len().checked_sub(1) {
                if fixup.is_for(id, fixup.interface, &before[..short]) {
                    return TestResult::Fail("a shorter descriptor must stay as it is");
                }
            }
            for &(at, _) in fixup.expect {
                let mut differs = before.clone();
                differs[at] ^= 0xff;
                if fixup.is_for(id, fixup.interface, &differs) {
                    return TestResult::Fail("a descriptor that differs must stay as it is");
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("hid/fixup", smoke_hid_fixup_only_what_it_expects);

    fn smoke_hid_fixup_apply() -> TestResult {
        let holtek = Id {
            bus: BUS_USB,
            vendor: 0x04d9,
            product: 0xa055,
        };
        let mut keyboard = vec![0x05, 0x01];
        if apply(holtek, Some(0), &mut keyboard) || keyboard != [0x05, 0x01] {
            return TestResult::Fail("the first interface keeps its descriptor");
        }
        let was = quirks::ignore_special_drivers();
        quirks::set_ignore_special_drivers(true);
        let kept = !apply(holtek, Some(1), &mut keyboard);
        quirks::set_ignore_special_drivers(was);
        if !kept {
            return TestResult::Fail("hid.ignore_special_drivers leaves descriptors alone");
        }
        if !was && (!apply(holtek, Some(1), &mut keyboard) || crate::parse(&keyboard).is_err()) {
            return TestResult::Fail("the second interface gets a descriptor that parses");
        }
        let scanner = Id {
            vendor: 0x04b4,
            product: 0xde61,
            ..holtek
        };
        let mut swapped = vec![0x05, 0x01, 0x29, 7, 0x19, 3, 0x15, 0, 0x29, 1, 0x19];
        let corrected = [0x05, 0x01, 0x19, 3, 0x29, 7, 0x15, 0, 0x29, 1, 0x19];
        if !was && (!apply(scanner, None, &mut swapped) || swapped != corrected) {
            return TestResult::Fail("a maximum before its minimum changes places with it");
        }
        for len in 0..5 {
            let mut short = [0x29u8, 7, 0x19, 3, 0][..len].to_vec();
            let _ = apply(scanner, None, &mut short);
            if short.len() != len {
                return TestResult::Fail("a short descriptor keeps its length");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("hid/fixup", smoke_hid_fixup_apply);
}
