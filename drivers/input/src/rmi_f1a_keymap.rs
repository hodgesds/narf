// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RMI F1A capacitive-button keymap validation (Refs #2783).
//!
//! The F1A edge decode landed; the keymap it decodes against
//! remains. F1A buttons are keymap-driven in Linux
//! (`rmi_f1a.c`): platform data supplies the evdev key code
//! per button index, and a bad keymap — duplicate codes, a
//! code outside the evdev range, more buttons than the
//! function reports — produces phantom keys or dead buttons.
//! The keymap must be validated at probe, where the failure
//! is a clean probe error, not at press time.
//!
//! This module validates a proposed keymap against the F1A
//! button count and renders the lookup the attention handler
//! uses. Pure; the probe wiring slice supplies platform data.

/// Maximum F1A buttons.
pub const F1A_MAX_BUTTONS: usize = 16;
/// Highest evdev key code accepted (KEY_MAX).
pub const EVDEV_KEY_MAX: u16 = 0x2ff;
/// Key code meaning "no key mapped" in a keymap entry.
pub const KEY_RESERVED: u16 = 0;

/// Why a keymap was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeymapError {
    /// Keymap longer than the F1A button count.
    TooManyEntries {
        /// Entries supplied.
        entries: usize,
        /// Buttons the function reports.
        buttons: u8,
    },
    /// Key code outside the evdev range.
    CodeOutOfRange {
        /// Button index.
        index: usize,
        /// Offending code.
        code: u16,
    },
    /// Same key code mapped to two buttons: press/release
    /// accounting in evdev cannot distinguish them, so one
    /// button's release would clear the other's press.
    DuplicateCode {
        /// Duplicated code.
        code: u16,
    },
    /// Every entry is KEY_RESERVED: the function would
    /// report nothing; probe should not claim it.
    AllUnmapped,
}

/// A validated F1A keymap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F1aKeymap {
    codes: [u16; F1A_MAX_BUTTONS],
    buttons: u8,
}

impl F1aKeymap {
    /// Validate `codes` against the F1A `button_count`.
    ///
    /// A keymap shorter than the button count is legal: the
    /// unmapped tail buttons report nothing. KEY_RESERVED
    /// entries are legal individually (a button the platform
    /// does not use) but not for every button.
    pub fn validate(codes: &[u16], button_count: u8) -> Result<Self, KeymapError> {
        if codes.len() > button_count as usize || codes.len() > F1A_MAX_BUTTONS {
            return Err(KeymapError::TooManyEntries {
                entries: codes.len(),
                buttons: button_count,
            });
        }
        let mut keymap = Self {
            codes: [KEY_RESERVED; F1A_MAX_BUTTONS],
            buttons: button_count,
        };
        let mut any_mapped = false;
        for (index, &code) in codes.iter().enumerate() {
            if code > EVDEV_KEY_MAX {
                return Err(KeymapError::CodeOutOfRange { index, code });
            }
            if code != KEY_RESERVED {
                if keymap.codes[..index].contains(&code) {
                    return Err(KeymapError::DuplicateCode { code });
                }
                any_mapped = true;
            }
            keymap.codes[index] = code;
        }
        if !any_mapped {
            return Err(KeymapError::AllUnmapped);
        }
        Ok(keymap)
    }

    /// Key code for a button index; `None` when unmapped or
    /// out of range.
    pub fn code_for(&self, button: usize) -> Option<u16> {
        if button >= self.buttons as usize {
            return None;
        }
        match self.codes[button] {
            KEY_RESERVED => None,
            code => Some(code),
        }
    }

    /// Number of buttons the function reports.
    pub const fn buttons(&self) -> u8 {
        self.buttons
    }

    /// Number of buttons actually mapped to keys.
    pub fn mapped_count(&self) -> usize {
        self.codes[..self.buttons as usize]
            .iter()
            .filter(|c| **c != KEY_RESERVED)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // evdev codes: BTN_LEFT-ish range is for buttons; F1A maps
    // to keys like KEY_BACK / KEY_FORWARD / KEY_SEARCH.
    const KEY_BACK: u16 = 158;
    const KEY_FORWARD: u16 = 159;
    const KEY_SEARCH: u16 = 217;

    #[test]
    fn valid_keymap_looks_up() {
        let keymap = F1aKeymap::validate(&[KEY_BACK, KEY_FORWARD, KEY_SEARCH], 3).unwrap();
        assert_eq!(keymap.code_for(0), Some(KEY_BACK));
        assert_eq!(keymap.code_for(2), Some(KEY_SEARCH));
        assert_eq!(keymap.code_for(3), None);
        assert_eq!(keymap.buttons(), 3);
        assert_eq!(keymap.mapped_count(), 3);
    }

    #[test]
    fn short_keymap_and_reserved_entries_legal() {
        let keymap = F1aKeymap::validate(&[KEY_BACK, KEY_RESERVED], 4).unwrap();
        assert_eq!(keymap.code_for(1), None);
        assert_eq!(keymap.code_for(3), None);
        assert_eq!(keymap.mapped_count(), 1);
    }

    #[test]
    fn duplicate_and_out_of_range_refused() {
        assert_eq!(
            F1aKeymap::validate(&[KEY_BACK, KEY_BACK], 2),
            Err(KeymapError::DuplicateCode { code: KEY_BACK })
        );
        assert_eq!(
            F1aKeymap::validate(&[0xffff], 1),
            Err(KeymapError::CodeOutOfRange {
                index: 0,
                code: 0xffff
            })
        );
    }

    #[test]
    fn too_many_and_all_unmapped_refused() {
        assert_eq!(
            F1aKeymap::validate(&[KEY_BACK, KEY_FORWARD, KEY_SEARCH], 2),
            Err(KeymapError::TooManyEntries {
                entries: 3,
                buttons: 2
            })
        );
        assert_eq!(
            F1aKeymap::validate(&[KEY_RESERVED, KEY_RESERVED], 2),
            Err(KeymapError::AllUnmapped)
        );
        assert_eq!(F1aKeymap::validate(&[], 2), Err(KeymapError::AllUnmapped));
    }
}
