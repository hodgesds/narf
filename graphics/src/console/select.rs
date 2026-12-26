// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The selection as it is on the screen: cells with their colors exchanged, and the
//! pointer of a mouse. What is selected is the VT layer's to decide.
//!
//! Linux ref: `drivers/tty/vt/selection.c`, `drivers/tty/vt/vt.c` (`invert_screen`,
//! `complement_pos`).

use super::font::with_vc;
use super::{FbConsole, GLOBAL_FB_CONSOLE};
use core::ops::Range;
use narf_console::vt::VtSelectOps;

/// `struct vc_selection`, and the pointer.
#[derive(Debug, Default)]
pub(super) struct Selection {
    /// The VT that has it, 0 for none.
    vt: u32,
    cells: Range<usize>,
    /// The cell that has the pointer on it, and what it is without.
    pointer: Option<(usize, u16)>,
}

impl FbConsole {
    /// `clear_selection`, if VT `vt` has it.
    pub(super) fn clear_selection(&mut self, vt: u32) {
        if self.selection.vt != vt || vt == 0 {
            return;
        }
        self.hide_pointer();
        let old = core::mem::take(&mut self.selection);
        if let Some(screen) = self.screen_mut(vt) {
            screen.vc.invert(old.cells);
        }
    }

    /// The same, whichever has it: every screen is about to change.
    pub(super) fn drop_selection(&mut self) {
        self.clear_selection(self.selection.vt);
    }

    pub(super) fn select(&mut self, vt: u32, new: Range<usize>) {
        if self.selection.vt != vt {
            self.drop_selection();
            self.selection.vt = vt;
        }
        self.hide_pointer();
        let old = core::mem::replace(&mut self.selection.cells, new.clone());
        let Some(screen) = self.screen_mut(vt) else {
            return;
        };
        if old.is_empty() {
            screen.vc.invert(new);
            return;
        }
        // What is in one of the two and not in the other.
        let between = |a: usize, b: usize| a.min(b)..a.max(b);
        screen.vc.invert(between(old.start, new.start));
        screen.vc.invert(between(old.end, new.end));
    }

    /// The cell under the pointer as it is without.
    fn hide_pointer(&mut self) {
        let Some((at, cell)) = self.selection.pointer.take() else {
            return;
        };
        if let Some(screen) = self.screen_mut(self.selection.vt) {
            screen.vc.replace_cell(at, cell);
        }
    }

    pub(super) fn point(&mut self, vt: u32, at: Option<usize>) {
        if self.selection.vt != vt {
            self.drop_selection();
            self.selection.vt = vt;
        }
        self.hide_pointer();
        let Some(screen) = self.screen_mut(vt) else {
            return;
        };
        let vc = &mut screen.vc;
        let mask = vc.complement;
        let under = at.and_then(|at| Some((at, *vc.cells().get(at)?)));
        if let Some((at, cell)) = under {
            vc.replace_cell(at, cell ^ mask);
        }
        self.selection.pointer = under;
    }
}

/// `narf_console`'s access to it.
pub(super) static SELECT_OPS: VtSelectOps = VtSelectOps {
    select: |vt, cells| {
        if let Some(c) = GLOBAL_FB_CONSOLE.lock().as_mut() {
            c.select(vt, cells);
        }
    },
    point: |vt, at| {
        if let Some(c) = GLOBAL_FB_CONSOLE.lock().as_mut() {
            c.point(vt, at);
        }
    },
    bytes: |vt| {
        let (map, charset, mask) =
            with_vc(vt, |vc| (vc.map().clone(), vc.translate, vc.glyph_mask()))?;
        Some((map.bytes(charset), mask))
    },
    modes: |vt| {
        let modes = with_vc(vt, |vc| (vc.modes.mouse, vc.modes.bracketed_paste));
        modes.unwrap_or_default()
    },
};
