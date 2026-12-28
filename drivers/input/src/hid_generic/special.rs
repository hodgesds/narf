// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 1999 Andreas Gal
// SPDX-FileCopyrightText: 2000-2005 Vojtech Pavlik
// SPDX-FileCopyrightText: 2005 Michael Haboustak
// SPDX-FileCopyrightText: 2006-2008 Jiri Kosina
// Linux kernel credits: see LICENSES.md.

//! What single makers' devices mean by usages that no table has, or that they
//! use in their own way: the `input_mapping` and `event` halves of Linux's
//! special HID drivers. The report descriptors those drivers correct are
//! corrected before this driver sees them ([`narf_hid::fixup`]).
//!
//! From Linux `drivers/hid/`: `hid-asus.c`, `hid-cherry.c`, `hid-chicony.c`,
//! `hid-lenovo.c`, `hid-lg.c`, `hid-monterey.c`, `hid-petalynx.c`,
//! `hid-samsung.c`, `hid-sunplus.c`, `hid-topseed.c` and `hid-zydacron.c`;
//! adapted December 2026. Apple's are in [`apple`], Microsoft's in
//! [`microsoft`], and what is odd about wheels and buttons in
//! [`wheels`](super::wheels).

use alloc::boxed::Box;

use narf_hid::descriptor::{Field, FieldFlags};
use narf_hid::quirks::{self, Id, BUS_BLUETOOTH, BUS_USB};
use narf_input::hid_device::HidInfo;

use super::apple;
use super::codes::*;
use super::microsoft;
use super::wheels::{ButtonKeyboard, Repeating, ScrollPoint, TiltWheel};
use super::{full, Draft, Frame, Target, Usage, BUTTON, CONSUMER, KEYBOARD as KEYBOARD_PAGE};

/// `struct hid_driver`, as far as input goes. A device has one, or none.
pub(super) trait Special: Send {
    /// Flags to add to `hdev->quirks`.
    fn quirks(&self) -> u32 {
        0
    }

    /// `->input_mapping`: what `hid`, usage `index` of `field`, is. `None`
    /// leaves it to the tables for every device.
    fn map(&self, draft: &mut Draft, field: &Field, hid: u32, index: usize) -> Option<Target>;

    /// `->input_mapped`, once all usages of a field are.
    fn mapped(&self, _draft: &mut Draft, _layout: &mut Field, _usages: &[Usage]) {}

    /// `->raw_event`: whether the report counts.
    fn raw_event(&mut self, _report: &mut [u8]) -> bool {
        true
    }

    /// `->event`: whether that was all there is to do for `value`.
    fn event(
        &mut self,
        _frame: &mut Frame<'_>,
        _layout: &Field,
        _usage: &Usage,
        _value: i32,
    ) -> bool {
        false
    }
}

pub(super) const MS_VENDOR: u16 = 0xff00;
const ASUS_VENDOR: u16 = 0xff31;
pub(super) const LOGITECH_VENDOR: u16 = 0xffbc;
/// `HID_UP_LNVENDOR`.
const LENOVO_VENDOR: u16 = 0xffa0;

/// The keys of one usage page of a device.
struct Row {
    bus: u16,
    vendor: u16,
    products: &'static [u16],
    page: u16,
    /// Only this report of them.
    report: Option<u8>,
    keys: &'static [(u16, u16)],
    /// A usage of the page that is not in `keys` is nothing.
    only: bool,
    /// The keys repeat.
    repeats: bool,
}

const fn usb(vendor: u16, products: &'static [u16], page: u16, keys: &'static [(u16, u16)]) -> Row {
    Row {
        bus: BUS_USB,
        vendor,
        products,
        page,
        report: None,
        keys,
        only: false,
        repeats: false,
    }
}

impl Row {
    const fn on(self, bus: u16) -> Self {
        Self { bus, ..self }
    }

    const fn in_report(self, id: u8) -> Self {
        Self {
            report: Some(id),
            ..self
        }
    }

    const fn only(self) -> Self {
        Self { only: true, ..self }
    }

    const fn repeating(self) -> Self {
        Self {
            repeats: true,
            ..self
        }
    }

    fn is_for(&self, id: Id) -> bool {
        (self.bus, self.vendor) == (id.bus, id.vendor) && self.products.contains(&id.product)
    }
}

#[rustfmt::skip]
const TOPSEED: &[(u16, u16)] = &[
    (0x00c, WLAN), (0x00d, MEDIA), (0x010, ZOOM), (0x024, MENU), (0x025, TV), (0x027, MODE),
    (0x031, AUDIO), (0x032, TEXT), (0x033, CHANNEL), (0x047, MP3), (0x048, TV2), (0x049, CAMERA),
    (0x04a, VIDEO), (0x04b, ANGLE), (0x04c, LANGUAGE), (0x04d, SUBTITLE), (0x050, RADIO),
    (0x05a, TEXT), (0x05b, RED), (0x05c, GREEN), (0x05d, YELLOW), (0x05e, BLUE),
];

/// Chicony's, and what ASUS keyboards say on the same page.
#[rustfmt::skip]
const CHICONY: &[(u16, u16)] = &[
    (0xff01, BTN_1), (0xff02, BTN_1 + 1), (0xff03, BTN_1 + 2), (0xff04, BTN_1 + 3),
    (0xff05, BTN_1 + 4), (0xff06, BTN_1 + 5), (0xff07, BTN_1 + 6), (0xff08, BTN_1 + 7),
    (0xff09, BTN_1 + 8), (0xff0a, BTN_A), (0xff0b, BTN_B), (0x00f1, WLAN),
    (0x00f2, BRIGHTNESSDOWN), (0x00f3, BRIGHTNESSUP), (0x00f4, DISPLAY_OFF), (0x00f7, CAMERA),
    (0x00f8, PROG1),
];

#[rustfmt::skip]
const ULTRA_X_REMOTE: &[(u16, u16)] = &[
    (0x004, AGAIN), (0x00d, HOME), (0x024, SHUFFLE), (0x025, TV), (0x026, MENU), (0x031, AUDIO),
    (0x032, TEXT), (0x033, LAST), (0x047, MP3), (0x048, DVD), (0x049, MEDIA), (0x04a, VIDEO),
    (0x04b, ANGLE), (0x04c, LANGUAGE), (0x04d, SUBTITLE), (0x051, RED), (0x052, CLOSE),
];

#[rustfmt::skip]
const LOGITECH_WIRELESS: &[(u16, u16)] = &[
    (0x1001, MESSENGER), (0x1003, SOUND), (0x1004, VIDEO), (0x1005, AUDIO), (0x100a, DOCUMENTS),
    (0x100f, FN_1), (0x1010, FN_2), (0x1011, PREVIOUSSONG), (0x1012, NEXTSONG), (0x1013, CAMERA),
    (0x1014, MESSENGER), (0x1015, RECORD), (0x1016, PLAYER), (0x1017, EJECTCD), (0x1018, MEDIA),
    (0x1019, PROG1), (0x101a, PROG2), (0x101b, PROG3), (0x101c, CYCLEWINDOWS), (0x101f, ZOOMIN),
    (0x1020, ZOOMOUT), (0x1021, ZOOMRESET), (0x1023, CLOSE), (0x1027, MENU), (0x1028, ANGLE),
    (0x1029, SHUFFLE), (0x102a, BACK), (0x102b, CYCLEWINDOWS), (0x102d, WWW), (0x1031, OK),
    (0x1032, CANCEL), (0x1041, BATTERY), (0x1042, WORDPROCESSOR), (0x1043, SPREADSHEET),
    (0x1044, PRESENTATION), (0x1045, UNDO), (0x1046, REDO), (0x1047, PRINT), (0x1048, SAVE),
    (0x1049, PROG1), (0x104a, PROG2), (0x104b, PROG3), (0x104c, PROG4),
];

#[rustfmt::skip]
const ZYDACRON: &[(u16, u16)] = &[
    (0x04, RADIO), (0x0d, PVR), (0x10, MODE), (0x24, MENU), (0x25, TV), (0x30, SCREEN),
    (0x32, TEXT), (0x47, AUDIO), (0x48, DVD), (0x49, AUX), (0x4a, VIDEO), (0x70, INFO),
];

#[rustfmt::skip]
const SAMSUNG: &[(u16, u16)] = &[
    (0x183, MEDIA), (0x195, EMAIL), (0x196, CALC), (0x197, COMPUTER), (0x22b, SEARCH),
    (0x22c, WWW), (0x22d, BACK), (0x22e, FORWARD), (0x22f, FAVORITES), (0x230, REFRESH),
    (0x231, STOP),
];

#[rustfmt::skip]
const ASUS: &[(u16, u16)] = &[
    (0x10, BRIGHTNESSDOWN), (0x20, BRIGHTNESSUP), (0x35, DISPLAY_OFF), (0x38, PROG1),
    (0x4b, F14), (0x4e, FN_ESC), (0x5c, PROG3), (0x6a, F13), (0x6b, F21), (0x6c, SLEEP),
    (0x7c, MICMUTE), (0x7e, EMOJI_PICKER), (0x82, CAMERA), (0x88, RFKILL), (0x92, CALC),
    (0x99, PROG4), (0xa5, F15), (0xa6, F16), (0xa7, F17), (0xa8, F18), (0xae, FN_F5),
    (0xb2, PROG2), (0xb3, PROG3), (0xb5, CALC), (0xba, PROG2), (0xc4, KBDILLUMUP),
    (0xc5, KBDILLUMDOWN), (0xc7, KBDILLUMTOGGLE),
];

const ASUS_KEYBOARDS: &[u16] = &[
    0x1822, 0x1837, 0x1854, 0x1866, 0x1869, 0x18c6, 0x196b, 0x19b6, 0x1a30, 0x1abe, 0x1b4c,
];
/// Keyboards of tablets, with every consumer usage in their descriptor.
const ASUS_TABLETS: &[u16] = &[0x17e0, 0x1807];

/// ThinkPad Compact Keyboard with TrackPoint.
#[rustfmt::skip]
const THINKPAD_COMPACT: &[(u16, u16)] = &[
    (0xf1, F20), (0xf2, BRIGHTNESSDOWN), (0xf3, BRIGHTNESSUP), (0xf4, SWITCHVIDEOMODE),
    (0xf5, WLAN), (0xf6, CONFIG), (0xf8, SCALE), (0xf9, FILE), (0xfa, FN_ESC),
];

/// ThinkPad TrackPoint Keyboard II.
#[rustfmt::skip]
const THINKPAD_TRACKPOINT_2: &[(u16, u16)] = &[
    (0xb5, FN_ESC), (0xb6, BLUETOOTH), (0xb7, KEYBOARD), (0xb8, PROG1),
    (0xb9, SELECTIVE_SCREENSHOT), (0xbb, F20), (0xbc, CONFIG), (0xc1, NOTIFICATION_CENTER),
    (0xc3, BRIGHTNESSDOWN), (0xc4, BRIGHTNESSUP),
];

const ROWS: &[Row] = &[
    usb(
        0x046a,
        &[0x0023, 0x0027],
        CONSUMER,
        &[(0x301, PROG1), (0x302, PROG2), (0x303, PROG3)],
    ),
    usb(
        0x04f2,
        &[0x0418, 0x1123, 0x1236, 0x1421],
        MS_VENDOR,
        CHICONY,
    )
    .repeating(),
    usb(0x0766, &[0x0204], LOGITECH_VENDOR, TOPSEED),
    usb(0x046e, &[0x5577, 0x5578], LOGITECH_VENDOR, TOPSEED),
    usb(0x1784, &[0x0004], LOGITECH_VENDOR, TOPSEED),
    usb(0x04f2, &[0x0618], LOGITECH_VENDOR, TOPSEED),
    usb(0x04f2, &[0x1408], LOGITECH_VENDOR, TOPSEED).on(BUS_BLUETOOTH),
    usb(
        0x18b1,
        &[0x0037],
        LOGITECH_VENDOR,
        &[
            (0x05a, TEXT),
            (0x05b, RED),
            (0x05c, GREEN),
            (0x05d, YELLOW),
            (0x05e, BLUE),
        ],
    ),
    usb(0x18b1, &[0x0037], CONSUMER, &[(0x0f6, NEXT), (0x0fa, BACK)]),
    usb(
        0x04fc,
        &[0x05d8],
        CONSUMER,
        &[(0x2003, ZOOMIN), (0x2103, ZOOMOUT)],
    ),
    usb(
        0x0566,
        &[0x3004],
        CONSUMER,
        &[
            (0x156, WORDPROCESSOR),
            (0x157, SPREADSHEET),
            (0x158, PRESENTATION),
            (0x15c, STOP),
        ],
    ),
    usb(0x13ec, &[0x0006], CONSUMER, ZYDACRON),
    usb(0x0419, &[0x0600], CONSUMER, SAMSUNG),
    usb(0x046d, &[0xc101], LOGITECH_VENDOR, ULTRA_X_REMOTE).repeating(),
    usb(
        0x046d,
        &[0xc50c, 0xc513, 0xc517],
        CONSUMER,
        LOGITECH_WIRELESS,
    ),
    usb(0x0b05, ASUS_KEYBOARDS, ASUS_VENDOR, ASUS)
        .only()
        .repeating(),
    usb(0x0b05, ASUS_TABLETS, ASUS_VENDOR, ASUS)
        .only()
        .repeating(),
    usb(0x0b05, ASUS_KEYBOARDS, MS_VENDOR, CHICONY).repeating(),
    usb(0x0b05, ASUS_TABLETS, MS_VENDOR, CHICONY).repeating(),
    usb(0x04f2, &[0x1125], ASUS_VENDOR, ASUS).only().repeating(),
    usb(0x04f2, &[0x1125], MS_VENDOR, CHICONY).repeating(),
    usb(0x0c45, &[0x5112], ASUS_VENDOR, ASUS).only().repeating(),
    usb(0x17ef, &[0x6009], BUTTON, &[(0x10, F20)]),
    usb(0x17ef, &[0x6047], LENOVO_VENDOR, THINKPAD_COMPACT),
    usb(0x17ef, &[0x6048], MS_VENDOR, THINKPAD_COMPACT).on(BUS_BLUETOOTH),
    usb(0x17ef, &[0x60ee], 0xff0a, THINKPAD_TRACKPOINT_2).in_report(5),
    // "In BT mode, there are two HID_UP_MSVENDOR pages. Use only the page
    // that contains report ID == 5."
    usb(0x17ef, &[0x60e1], MS_VENDOR, THINKPAD_TRACKPOINT_2)
        .on(BUS_BLUETOOTH)
        .in_report(5),
];

/// A device whose keys are in [`ROWS`].
struct Keys {
    id: Id,
}

impl Special for Keys {
    fn quirks(&self) -> u32 {
        match (self.id.vendor, self.id.product) {
            (0x04f2, 0x0418 | 0x1123 | 0x1236 | 0x1421) => quirks::INPUT_PER_APP,
            _ => 0,
        }
    }

    fn map(&self, draft: &mut Draft, field: &Field, hid: u32, _index: usize) -> Option<Target> {
        let (page, usage) = ((hid >> 16) as u16, hid as u16);
        let rows = ROWS.iter().filter(|r| {
            r.page == page && r.is_for(self.id) && r.report.is_none_or(|id| id == field.report_id)
        });
        for row in rows {
            draft.repeats |= row.repeats;
            if let Some(&(_, code)) = row.keys.iter().find(|(known, _)| *known == usage) {
                return Some(draft.key(hid, code));
            }
            if row.only {
                return Some(Target::Nothing);
            }
        }
        // "The descriptor has all consumer usages": those that are keys.
        let tablet = self.id.vendor == 0x0b05 && ASUS_TABLETS.contains(&self.id.product);
        if tablet && page == CONSUMER && !matches!(usage, 0xe2 | 0xe9 | 0xea) {
            return Some(Target::Nothing);
        }
        None
    }

    fn mapped(&self, _draft: &mut Draft, layout: &mut Field, usages: &[Usage]) {
        // Logitech's Ultra X remote calls its keys relative, and says when
        // they are released.
        if (self.id.vendor, self.id.product) == (0x046d, 0xc101)
            && usages.iter().any(|u| matches!(u.target, Target::Key(_)))
        {
            layout.flags.remove(FieldFlags::RELATIVE);
        }
    }

    fn raw_event(&mut self, report: &mut [u8]) -> bool {
        match (self.id.vendor, self.id.product, &*report) {
            // The ROG N-Key keyboards say things on the hotkey report that
            // are no keys.
            (
                0x0b05,
                0x1866 | 0x18c6 | 0x19b6 | 0x1a30 | 0x1abe | 0x1b4c,
                [0x5a, 0x02 | 0x8a | 0x9e | 0xea | 0xec, ..] | [0x5d | 0x5e, ..],
            )
            // Claymore II has an empty report of its own.
            | (0x0b05, 0x196b, [0x02, 0x00]) => false,
            // "Fn-F12 report holds down many other keys, and its own key is
            // outside the usage page range."
            (0x17ef, 0x6047 | 0x6048, [0x15, 0x94, 0x01, ..]) => {
                report[1] = 0;
                true
            }
            _ => true,
        }
    }
}

/// ThinkPad keyboards of tablets, whose keys are told apart by where they are
/// in the field.
struct ThinkPadTablet {
    /// Ultrabook Keyboard rather than X1 Tablet.
    ultrabook: bool,
}

const ULTRABOOK_KEYS: &[(usize, u16)] = &[
    (8, FN_ESC),
    (9, F20),
    (10, CONFIG),
    (11, SEARCH),
    (12, FILE),
];

const X1_TABLET_KEYS: &[(usize, u16)] = &[
    (0, BLUETOOTH),
    (1, KEYBOARD),
    (2, MACRO1),
    (3, SELECTIVE_SCREENSHOT),
    (8, FN_ESC),
    (9, MICMUTE),
    (10, CONFIG),
    (13, SWITCHVIDEOMODE),
    (14, WLAN),
];

impl Special for ThinkPadTablet {
    fn map(&self, draft: &mut Draft, _field: &Field, hid: u32, index: usize) -> Option<Target> {
        let keys = if self.ultrabook {
            ULTRABOOK_KEYS
        } else {
            X1_TABLET_KEYS
        };
        const CONTROL: u32 = full(CONSUMER, 0x01);
        // "The Ultrabook Keyboard sends a spurious F23 key-press when
        // resuming from suspend and it does not actually have a F23 key."
        const F23: u32 = full(KEYBOARD_PAGE, 0x72);
        const SYSRQ_KEY: u32 = full(KEYBOARD_PAGE, 0x9a);
        match hid {
            CONTROL => {
                let &(_, code) = keys.iter().find(|(place, _)| *place == index)?;
                draft.caps.add_key(code);
                // All of them have the one scancode.
                Some(Target::Fixed(code))
            }
            F23 if self.ultrabook => Some(Target::Nothing),
            SYSRQ_KEY if !self.ultrabook => Some(draft.key(hid, SYSRQ)),
            _ => None,
        }
    }
}

/// The driver for a device, unless `hid.ignore_special_drivers` or a quirk
/// says that it gets none.
pub(super) fn of(info: &HidInfo) -> Option<Box<dyn Special>> {
    let id = Id {
        bus: info.bus,
        vendor: info.vendor as u16,
        product: info.product as u16,
    };
    if !quirks::takes_special_driver(id) {
        return None;
    }
    if let Some(driver) = apple::of(id, info) {
        return Some(Box::new(driver));
    }
    if id.vendor == 0x045e {
        if let Some(driver) = microsoft::of(id) {
            return Some(Box::new(driver));
        }
    }
    match (id.bus, id.vendor, id.product) {
        (BUS_USB, 0x17ef, 0x6062) => Some(Box::new(ThinkPadTablet { ultrabook: true })),
        (BUS_USB, 0x17ef, 0x60a3 | 0x60b5) => Some(Box::new(ThinkPadTablet { ultrabook: false })),
        (BUS_USB, 0x04b3, 0x3100 | 0x3103 | 0x3105 | 0x3108 | 0x3109)
        | (BUS_USB, 0x17ef, 0x6049) => Some(Box::new(ScrollPoint)),
        (BUS_USB, 0x046d, 0xc30a | 0xc512) => Some(Box::new(ButtonKeyboard)),
        (BUS_USB, 0x046d, 0xc704 | 0xc714) | (BUS_USB, 0x045e, 0x076c) => {
            Some(Box::new(Repeating { media: false }))
        }
        // The diNovo Mini.
        (BUS_USB, 0x046d, 0xc71f) => Some(Box::new(Repeating { media: true })),
        (BUS_USB, 0x09da, 0x0006) => Some(Box::new(TiltWheel::by_button(7))),
        (BUS_USB, 0x09da, 0x000a | 0x001a | 0x022b) => Some(Box::new(TiltWheel::by_orientation())),
        (BUS_USB, 0x04b4, 0x0001) => Some(Box::new(TiltWheel::by_button(5))),
        // The keys are on the second interface.
        (BUS_USB, 0x0419, 0x0600) if !info.phys.ends_with("/input1") => None,
        _ => ROWS
            .iter()
            .any(|row| row.is_for(id))
            .then(|| Box::new(Keys { id }) as Box<dyn Special>),
    }
}
