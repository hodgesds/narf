// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Drawing the shown VT: the cells, the cursor, and the space beside the text.
//!
//! Linux ref: `drivers/video/fbdev/core/fbcon.c`, `bitblit.c`.

use super::{FbConsole, Screen};
use crate::vt::vc::{Palette, Vc, COLOR_TABLE};
use crate::Pixel32;
use core::ops::Range;

/// What a cell has to be drawn as is unlike this.
pub(super) const NOTHING: u32 = u32::MAX;

/// The most pixels that are drawn with the console locked: 64 characters of the built-in
/// font, or one of the largest there is.
const PIECE_PX: u32 = 8192;

/// How far the framebuffer is behind the cells of the shown VT.
#[derive(Debug, Default)]
pub(super) struct Progress {
    /// Rows that may have changed since they were drawn.
    rows: Range<u32>,
    /// The cell that has the cursor on it.
    pub(super) cursor: Option<usize>,
    /// The cursor is on. It blinks, and is never on before something makes it blink.
    pub(super) cursor_on: bool,
    /// The space beside the text has to be cleared, from this row of pixels of the text
    /// region on.
    pub(super) margins: Option<u32>,
    /// The colors that the cells were drawn with.
    palette: Palette,
    /// Nothing was drawn but the background (`fbcon_blanked`), of the text and of the
    /// bands around it.
    blank: bool,
    blank_bands: bool,
}

/// How a cell is drawn: its glyph, the hardware's colors of the character and the
/// background, and how many rows at its bottom are the cursor.
fn key(vc: &Vc, cell: u16, cursor: u32) -> u32 {
    let (glyph, fg, bg) = vc.split_cell(cell);
    u32::from(glyph) | u32::from(fg) << 9 | u32::from(bg) << 13 | cursor << 17
}

/// `bit_cursor`: how high the cursor `shape` is in a font of rows of `height` pixels.
fn cursor_rows(shape: u32, height: u32) -> u32 {
    match shape & 0xf {
        1 => 0,
        2 if height < 10 => 1,
        2 => 2,
        3 => height / 3,
        4 => height / 2,
        5 => height * 2 / 3,
        _ => height,
    }
}

/// `add_softcursor`: the colors of the cell under a cursor that changes them.
fn soft_cursor(shape: u32, cell: u16) -> u16 {
    const ON: u32 = 0x10;
    const ALWAYS_BG: u32 = 0x20;
    const INVERT_FG_BG: u32 = 0x40;
    const FG: u16 = 0x0700;
    const BG: u16 = 0x7000;
    if shape & ON == 0 {
        return cell;
    }
    let mut new = (cell | ((shape >> 8) as u16 & 0xff00)) ^ (shape as u16 & 0xff00);
    if shape & ALWAYS_BG != 0 && cell & BG == new & BG {
        new ^= BG;
    }
    if shape & INVERT_FG_BG != 0 && new & FG == (new & BG) >> 4 {
        new ^= FG;
    }
    new
}

/// The pixel for a color of the hardware (`fbcon_set_palette`).
fn pixel(palette: &Palette, color: u8) -> Pixel32 {
    let [r, g, b] = palette[usize::from(COLOR_TABLE[usize::from(color & 0xf)])];
    Pixel32::rgb(r, g, b)
}

impl FbConsole {
    /// The background color of the shown VT.
    pub(super) fn background(&self) -> Pixel32 {
        let palette = self.shown().map_or(&self.palette, |s| &s.vc.palette);
        pixel(palette, 0)
    }

    /// Draw every cell again: what is on the framebuffer may be another program's.
    pub fn repaint_all(&mut self) {
        self.forget_drawn();
        self.draw_all();
    }

    pub(super) fn draw_all(&mut self) {
        while self.draw_piece() {}
    }

    /// Draw cells of the shown VT that are not on the framebuffer yet, up to
    /// [`PIECE_PX`], and look at no more cells than that; true if there may be more.
    pub(super) fn draw_piece(&mut self) -> bool {
        if !self.painting {
            return false;
        }
        if let Some(from) = self.progress.margins {
            self.progress.margins = self.clear_margins(from);
            return true;
        }
        let top = self.text_top();
        let Some(screen) = self.screens[self.vt as usize].as_deref_mut() else {
            return false;
        };
        let progress = &mut self.progress;
        let mut changed = screen.vc.take_dirty();
        if progress.palette != screen.vc.palette {
            progress.palette = screen.vc.palette;
            screen.drawn.fill(NOTHING);
            changed = 0..screen.vc.size().1;
        }
        let blank = narf_console::vt::blanked();
        if progress.blank != blank {
            progress.blank = blank;
            changed = 0..screen.vc.size().1;
        }
        let Screen { vc, drawn } = screen;
        let (cols, rows) = vc.size();
        let mut note = |rows: Range<u32>| {
            let all = &mut progress.rows;
            *all = if all.start >= all.end {
                rows
            } else {
                all.start.min(rows.start)..all.end.max(rows.end)
            };
        };
        if !changed.is_empty() {
            note(changed);
        }
        let shape = vc.cursor_shape().filter(|_| progress.cursor_on && !blank);
        let cursor = shape.map(|_| vc.here());
        if progress.cursor != cursor {
            for at in [progress.cursor, cursor].into_iter().flatten() {
                let row = at as u32 / cols;
                note(row..row + 1);
            }
            progress.cursor = cursor;
        }
        let font = vc.font().clone();
        let mut left = PIECE_PX;
        let size = font.width() * font.height();
        while progress.rows.start < progress.rows.end.min(rows) {
            let row = progress.rows.start;
            for col in 0..cols {
                let at = (row * cols + col) as usize;
                // `fbcon_generic_blank`: a space in black on black.
                let mut cell = if blank {
                    u16::from(b' ')
                } else {
                    vc.cells()[at]
                };
                let mut under = 0;
                if let Some((shape, _)) = shape.filter(|_| cursor == Some(at)) {
                    cell = soft_cursor(shape, cell);
                    under = cursor_rows(shape, font.height());
                }
                let want = key(vc, cell, under);
                if drawn[at] == want {
                    continue;
                }
                if left < size {
                    return true;
                }
                left -= size;
                drawn[at] = want;
                let (glyph, fg, bg) = vc.split_cell(cell);
                let colors = [fg, bg].map(|color| pixel(&vc.palette, color));
                let place = (col * font.width(), top + row * font.height());
                self.fb.draw_glyph(place, &font, glyph, colors, under);
            }
            progress.rows.start += 1;
            // A row that was looked at counts too, drawn or not.
            left = left.saturating_sub(cols);
            if left == 0 {
                return true;
            }
        }
        progress.rows = 0..0;
        false
    }

    /// Clear the header and the footer when the screen goes blank, and paint the header
    /// again afterwards. The footer's painter does that itself.
    pub(super) fn blank_bands(&mut self) {
        let blank = narf_console::vt::blanked();
        if !self.painting || self.progress.blank_bands == blank {
            return;
        }
        self.progress.blank_bands = blank;
        let (width, top, bg) = (self.fb.width, self.text_top(), self.background());
        if blank && self.header_px > 0 {
            self.fb.fill_rect(0, 0, width, top, bg);
        } else if self.header_px > 0 {
            crate::splash::repaint_pinned(&mut self.fb, top);
        }
        if blank {
            let bottom = top + self.text_height();
            self.fb.fill_rect(0, bottom, width, self.footer_px, bg);
        }
    }

    /// `fbcon_clear_margins`: the part of the text region that the grid leaves free, from
    /// row `from` of its pixels on. The answer is where to go on.
    fn clear_margins(&mut self, from: u32) -> Option<u32> {
        let vc = &self.shown()?.vc;
        let (cols, rows) = vc.size();
        let (right, bottom) = (cols * vc.font().width(), rows * vc.font().height());
        let (top, width) = (self.text_top(), self.fb.width);
        let (height, bg) = (self.text_height(), self.background());
        // Beside the text, then below it.
        let (left, end) = if from < bottom {
            (right, bottom.min(height))
        } else {
            (0, height)
        };
        let most = PIECE_PX / width.saturating_sub(left).max(1);
        let count = most.max(1).min(end.saturating_sub(from));
        self.fb.fill_rect(left, top + from, width, count, bg);
        let next = from + count;
        (next < height && count > 0).then_some(next)
    }
}
