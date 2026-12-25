// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 1999 Andreas Gal
// SPDX-FileCopyrightText: 2000-2005 Vojtech Pavlik
// SPDX-FileCopyrightText: 2005 Michael Haboustak
// SPDX-FileCopyrightText: 2006-2008 Jiri Kosina
// Linux kernel credits: see LICENSES.md.

//! Mice and keyboards whose wheels, or buttons, are not what their
//! descriptors say (Linux `drivers/hid/`: `hid-a4tech.c`, `hid-cypress.c`,
//! `hid-lenovo.c` and `hid-lg.c`; adapted December 2026).

use narf_hid::descriptor::Field;
use narf_input::evdev::{rel, EventType};

use super::codes::MEDIA;
use super::special::{Special, LOGITECH_VENDOR};
use super::{application, full, Draft, Frame, Target, Usage, BUTTON, GD_MOUSE, GENERIC_DESKTOP};

/// Mice whose Z axis is the horizontal wheel: IBM's and Lenovo's ScrollPoint.
pub(super) struct ScrollPoint;

impl Special for ScrollPoint {
    fn map(&self, draft: &mut Draft, _field: &Field, hid: u32, _index: usize) -> Option<Target> {
        (hid == full(GENERIC_DESKTOP, 0x32)).then(|| {
            draft.caps.add_rel(rel::REL_HWHEEL);
            Target::Rel(rel::REL_HWHEEL)
        })
    }
}

/// Logitech's older keyboards that number keys as buttons, and send each turn
/// of a wheel as a button too.
pub(super) struct ButtonKeyboard;

/// `e_keymap`.
#[rustfmt::skip]
const BUTTON_KEYS: [u8; 77] = [
      0,216,  0,213,175,156,  0,  0,  0,  0,
    144,  0,  0,  0,  0,  0,  0,  0,  0,212,
    174,167,152,161,112,  0,  0,  0,154,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,183,184,185,186,187,
    188,189,190,191,192,193,194,
];

impl Special for ButtonKeyboard {
    fn map(&self, draft: &mut Draft, field: &Field, hid: u32, _index: usize) -> Option<Target> {
        if (hid >> 16) as u16 != BUTTON {
            return None;
        }
        let button = hid as u16;
        if application(field) == GD_MOUSE {
            return matches!(button, 7 | 8).then_some(Target::Nothing);
        }
        match BUTTON_KEYS.get(usize::from(button)) {
            None | Some(0) => None,
            Some(&code) => Some(draft.spare_key(hid, u16::from(code))),
        }
    }
}

/// Mice whose devices repeat a usage on purpose: both have the code.
pub(super) struct Repeating {
    /// It has a Media key on Logitech's page (`lg_dinovo_mapping`).
    pub(super) media: bool,
}

impl Special for Repeating {
    fn map(&self, draft: &mut Draft, _field: &Field, hid: u32, _index: usize) -> Option<Target> {
        draft.repeated_usages = true;
        (self.media && hid == full(LOGITECH_VENDOR, 0x00d)).then(|| draft.key(hid, MEDIA))
    }
}

/// Mice with one wheel usage for both wheels.
#[derive(Default)]
pub(super) struct TiltWheel {
    /// The button that says that it is the horizontal one, while it is down.
    button: u16,
    /// Else a usage after the wheel says which it was.
    orientation: bool,
    horizontal: bool,
    delayed: i32,
}

/// `A4_WHEEL_ORIENTATION`.
const WHEEL_ORIENTATION: u32 = full(GENERIC_DESKTOP, 0xb8);

impl TiltWheel {
    pub(super) fn by_button(button: u16) -> Self {
        Self {
            button,
            ..Self::default()
        }
    }

    pub(super) fn by_orientation() -> Self {
        Self {
            orientation: true,
            ..Self::default()
        }
    }

    fn turn(frame: &mut Frame<'_>, horizontal: bool, value: i32) {
        let (detents, hi_res) = if horizontal {
            (rel::REL_HWHEEL, rel::REL_HWHEEL_HI_RES)
        } else {
            (rel::REL_WHEEL, rel::REL_WHEEL_HI_RES)
        };
        frame.emit(EventType::Rel, detents, value);
        frame.emit(EventType::Rel, hi_res, value.saturating_mul(120));
    }
}

impl Special for TiltWheel {
    fn map(&self, _draft: &mut Draft, _field: &Field, hid: u32, _index: usize) -> Option<Target> {
        (self.orientation && hid == WHEEL_ORIENTATION).then_some(Target::Vendor)
    }

    fn mapped(&self, draft: &mut Draft, _layout: &mut Field, usages: &[Usage]) {
        if usages
            .iter()
            .any(|u| matches!(u.target, Target::Wheel { .. }))
        {
            draft.caps.add_rel(rel::REL_HWHEEL);
            draft.caps.add_rel(rel::REL_HWHEEL_HI_RES);
        }
    }

    fn event(&mut self, frame: &mut Frame<'_>, _layout: &Field, usage: &Usage, value: i32) -> bool {
        let wheel = matches!(usage.target, Target::Wheel { .. });
        if self.orientation {
            if wheel {
                self.delayed = value;
            } else if usage.hid == WHEEL_ORIENTATION {
                Self::turn(frame, value != 0, self.delayed);
            } else {
                return false;
            }
            return true;
        }
        if usage.hid == full(BUTTON, self.button) {
            self.horizontal = value != 0;
            return true;
        }
        if wheel && self.horizontal {
            Self::turn(frame, true, value);
            return true;
        }
        false
    }
}
