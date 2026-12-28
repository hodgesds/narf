// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 1999 Andreas Gal
// SPDX-FileCopyrightText: 2000-2005 Vojtech Pavlik
// SPDX-FileCopyrightText: 2005 Michael Haboustak
// SPDX-FileCopyrightText: 2006-2008 Jiri Kosina
// Linux kernel credits: see LICENSES.md.

//! Keyboards and mice of Microsoft (Linux `drivers/hid/hid-microsoft.c`;
//! adapted December 2026).

use narf_hid::descriptor::Field;
use narf_hid::quirks::{self, Id, BUS_BLUETOOTH, BUS_USB};
use narf_input::evdev::{rel, EventType};

use super::codes::*;
use super::special::{Special, MS_VENDOR};
use super::{full, Draft, Frame, Target, Usage, CONSUMER, DIGITIZER, GENERIC_DESKTOP};

/// What a Microsoft device needs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Microsoft {
    /// The Natural and Comfort keyboards.
    Ergonomic {
        /// Which of the favorites keys is down.
        favorite: u16,
    },
    /// Presenter mice.
    Presenter,
    /// Its collections are for the input driver whatever they say.
    Force,
    /// It fails when it is asked for a report.
    NoGet,
    SurfaceDial,
}

const MS_KEYPAD: u32 = full(MS_VENDOR, 0xff00);
const MS_WHEEL: u32 = full(MS_VENDOR, 0xff01);
/// "This byte contains a copy of the modifier keys byte of a standard hid
/// keyboard report."
const MS_MODIFIERS: u32 = full(MS_VENDOR, 0xff02);
const MS_FAVORITES: u32 = full(MS_VENDOR, 0xff05);

impl Special for Microsoft {
    fn quirks(&self) -> u32 {
        match self {
            Self::Force => quirks::HIDINPUT_FORCE,
            Self::NoGet => quirks::NOGET,
            Self::SurfaceDial => quirks::INPUT_PER_APP,
            Self::Ergonomic { .. } | Self::Presenter => 0,
        }
    }

    fn map(&self, draft: &mut Draft, _field: &Field, hid: u32, _index: usize) -> Option<Target> {
        let (page, usage) = ((hid >> 16) as u16, hid as u16);
        let mut keys = |codes: &[u16]| {
            for &code in codes {
                draft.caps.add_key(code);
            }
            Some(Target::Vendor)
        };
        let code = match (self, page, usage) {
            // "Office Home" and "Task Pane".
            (Self::Ergonomic { .. }, CONSUMER, 0x29d) => PROG1,
            (Self::Ergonomic { .. }, CONSUMER, 0x29e) => PROG2,
            (Self::Ergonomic { .. }, MS_VENDOR, 0xfd06) => CHAT,
            (Self::Ergonomic { .. }, MS_VENDOR, 0xfd07) => PHONE,
            (Self::Ergonomic { .. }, ..) if hid == MS_KEYPAD => {
                return keys(&[KPEQUAL, KPLEFTPAREN, KPRIGHTPAREN]);
            }
            (Self::Ergonomic { .. }, ..) if hid == MS_FAVORITES => {
                let target = keys(&[F14, F15, F16, F17, F18]);
                draft.repeats = true;
                return target;
            }
            (Self::Ergonomic { .. }, ..) if hid == MS_WHEEL => {
                draft.caps.add_rel(rel::REL_WHEEL);
                return Some(Target::Vendor);
            }
            (Self::Ergonomic { .. }, ..) if hid == MS_MODIFIERS => {
                return Some(Target::Nothing);
            }
            (Self::Presenter, MS_VENDOR, 0xfd08) => FORWARD,
            (Self::Presenter, MS_VENDOR, 0xfd09) => BACK,
            (Self::Presenter, MS_VENDOR, 0xfd0b) => PLAYPAUSE,
            (Self::Presenter, MS_VENDOR, 0xfd0e) => CLOSE,
            (Self::Presenter, MS_VENDOR, 0xfd0f) => PLAY,
            (Self::SurfaceDial, 0xff07 | DIGITIZER, _)
            | (Self::SurfaceDial, GENERIC_DESKTOP, 0x30 | 0x31 | 0xc6) => {
                return Some(Target::Nothing);
            }
            _ => return None,
        };
        Some(draft.key(hid, code))
    }

    fn event(&mut self, frame: &mut Frame<'_>, _layout: &Field, usage: &Usage, value: i32) -> bool {
        let Self::Ergonomic { favorite } = self else {
            return false;
        };
        match usage.hid {
            MS_KEYPAD => {
                for (bit, code) in [(1, KPEQUAL), (2, KPLEFTPAREN), (4, KPRIGHTPAREN)] {
                    frame.report_key(code, value & bit != 0);
                }
            }
            MS_WHEEL => {
                let step = ((value & 0x60) >> 5) + 1;
                match value & 0x1f {
                    0x01 => frame.emit(EventType::Rel, rel::REL_WHEEL, step),
                    0x1f => frame.emit(EventType::Rel, rel::REL_WHEEL, -step),
                    _ => {}
                }
            }
            MS_FAVORITES => {
                let code = match value {
                    0x01 => F14,
                    0x02 => F15,
                    0x04 => F16,
                    0x08 => F17,
                    0x10 => F18,
                    _ => 0,
                };
                if code != *favorite && *favorite != 0 {
                    frame.report_key(*favorite, false);
                }
                if code != 0 {
                    frame.report_key(code, true);
                }
                *favorite = code;
            }
            _ => return false,
        }
        true
    }
}

/// What the device `id` needs, if it needs something.
pub(super) fn of(id: Id) -> Option<Microsoft> {
    Some(match (id.bus, id.product) {
        (
            BUS_USB,
            0x0048 | 0x00b4 | 0x00db | 0x00dc | 0x00e3 | 0x00f9 | 0x071d | 0x0730 | 0x0732 | 0x0750,
        ) => Microsoft::Ergonomic { favorite: 0 },
        (BUS_USB, 0x0713) | (BUS_BLUETOOTH, 0x0701) => Microsoft::Presenter,
        (BUS_USB, 0x003b | 0x07da) => Microsoft::Force,
        (BUS_USB, 0x009d) => Microsoft::NoGet,
        (BUS_BLUETOOTH, 0x091b) => Microsoft::SurfaceDial,
        _ => return None,
    })
}
