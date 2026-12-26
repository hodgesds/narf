// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The screen of a VT (`struct vc_data`): its cells, its cursor, the attributes of what
//! is written next, and what the control functions do to them. [`super::escape`] reads
//! the output and calls these.
//!
//! A cell is a glyph and an attribute: the glyph in the low 8 bits, or 9 with a font of
//! 512 glyphs (`vc_hi_font_mask`), above them four bits for the color of the character
//! and the rest for that of the background. The character that a cell stands for is
//! kept beside it (`vc_uni_lines`), for the font may not have it.
//!
//! Nothing here allocates while output is written. What a change concerns is noted in
//! [`Vc::take_dirty`] for whoever draws.
//!
//! Linux ref: `drivers/tty/vt/vt.c`.

use super::font::Font;
use super::unimap::{Charset, UniMap};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

/// `color_table`: which color of the hardware an SGR color is, and the reverse.
pub const COLOR_TABLE: [u8; 16] = [0, 4, 2, 6, 1, 5, 3, 7, 8, 12, 10, 14, 9, 13, 11, 15];

/// `vc_palette`: red, green and blue of the 16 colors, in the order of SGR.
pub type Palette = [[u8; 3]; 16];

/// `default_red`, `default_grn`, `default_blu` as Linux has them at boot.
pub const PALETTE: Palette = [
    [0x00, 0x00, 0x00],
    [0xaa, 0x00, 0x00],
    [0x00, 0xaa, 0x00],
    [0xaa, 0x55, 0x00],
    [0x00, 0x00, 0xaa],
    [0xaa, 0x00, 0xaa],
    [0x00, 0xaa, 0xaa],
    [0xaa, 0xaa, 0xaa],
    [0x55, 0x55, 0x55],
    [0xff, 0x55, 0x55],
    [0x55, 0xff, 0x55],
    [0xff, 0xff, 0x55],
    [0x55, 0x55, 0xff],
    [0xff, 0x55, 0xff],
    [0x55, 0xff, 0xff],
    [0xff, 0xff, 0xff],
];

/// `default_color`, `default_underline_color`, `default_italic_color`, and
/// `vc_halfcolor`.
const DEFAULT_COLOR: u8 = 7;
const UNDERLINE_COLOR: u8 = 3;
const ITALIC_COLOR: u8 = 2;
const HALF_BRIGHT_COLOR: u8 = 8;

/// `CUR_UNDERLINE`, `cur_default`.
pub const DEFAULT_CURSOR: u32 = 2;
/// `DEFAULT_CURSOR_BLINK_MS`.
pub const DEFAULT_BLINK_MS: u16 = 200;
/// `VC_TABSTOPS_COUNT`.
pub const TAB_STOPS: u32 = 256;
/// `vc_s_complement_mask`: how the pointer of a selection is shown.
pub const COMPLEMENT_MASK: u16 = 0x7700;

/// `enum vc_intensity`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intensity {
    HalfBright,
    Normal,
    Bold,
}

/// `struct vc_state`: what `ESC 7` saves.
#[derive(Clone, Copy, Debug)]
pub struct State {
    pub x: u32,
    pub y: u32,
    pub color: u8,
    pub intensity: Intensity,
    pub italic: bool,
    pub underline: bool,
    pub blink: bool,
    pub reverse: bool,
    /// `Gx_charset`, and `charset`: which of the two is in use.
    pub charsets: [Charset; 2],
    pub charset: usize,
}

/// The modes that a control function switches and a reset sets.
#[derive(Clone, Copy, Debug)]
pub struct Modes {
    /// `vc_utf`, `vc_disp_ctrl`, `vc_toggle_meta`.
    pub utf8: bool,
    pub show_controls: bool,
    pub toggle_meta: bool,
    /// `vc_decscnm`, `vc_decom`, `vc_decawm`, `vc_deccm`, `vc_decim`.
    pub reverse_screen: bool,
    pub origin: bool,
    pub wrap: bool,
    pub cursor: bool,
    pub insert: bool,
    /// `VC_CRLF` of the keyboard, which a line feed heeds.
    pub newline: bool,
    /// `vc_report_mouse`, `vc_bracketed_paste`.
    pub mouse: u8,
    pub bracketed_paste: bool,
}

impl Modes {
    /// Those that `reset_terminal` sets.
    pub const RESET: Self = Self {
        utf8: true,
        show_controls: false,
        toggle_meta: false,
        reverse_screen: false,
        origin: false,
        wrap: true,
        cursor: true,
        insert: false,
        newline: false,
        mouse: 0,
        bracketed_paste: false,
    };
}

/// Whether text that scrolls goes up or down (`enum con_scroll`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scroll {
    Up,
    Down,
}

/// The alternate screen's other one (`vc_saved_screen`). The memory is there from the
/// start.
#[derive(Debug)]
struct SavedScreen {
    active: bool,
    cols: u32,
    rows: u32,
    cells: Vec<u16>,
    chars: Vec<u32>,
}

/// `struct vc_data`.
#[derive(Debug)]
pub struct Vc {
    cols: u32,
    rows: u32,
    /// `vc_screenbuf`, `vc_uni_lines`: `cols * rows` of each.
    cells: Vec<u16>,
    chars: Vec<u32>,
    other: SavedScreen,
    pub state: State,
    pub saved: State,
    /// `vc_need_wrap`: the last column was written, and the next character begins a
    /// row.
    pub wrap_next: bool,
    /// `vc_top`, `vc_bottom`: the rows that scroll.
    pub top: u32,
    pub bottom: u32,
    pub modes: Modes,
    /// `vc_translate`.
    pub translate: Charset,
    /// `vc_attr`, and the cell that an erased one becomes (`vc_video_erase_char`).
    attr: u8,
    erase: u16,
    /// `vc_def_color`, `vc_ulcolor`, `vc_halfcolor`.
    default_color: u8,
    pub underline_color: u8,
    pub half_color: u8,
    pub palette: Palette,
    /// `default_red` and the others, for `ESC ] R`.
    default_palette: Palette,
    /// `vc_cursor_type`, `vc_cur_blink_ms`, `vc_complement_mask`.
    pub cursor_type: u32,
    pub blink_ms: u16,
    pub complement: u16,
    /// `vc_tab_stop`.
    pub tabs: [u64; TAB_STOPS as usize / 64],
    pub parser: super::escape::Parser,
    font: Arc<Font>,
    map: Arc<UniMap>,
    /// Rows that changed since the last [`Self::take_dirty`].
    dirty: Range<u32>,
    /// How many cells the present [`Self::write`] has moved or erased.
    pub(super) work: usize,
}

impl Vc {
    /// `vc_allocate`: an empty screen of `cols` columns and `rows` rows, at least one of
    /// each.
    pub fn new(cols: u32, rows: u32, font: Arc<Font>, map: Arc<UniMap>, palette: Palette) -> Self {
        let (cols, rows) = (cols.max(1), rows.max(1));
        let size = (cols * rows) as usize;
        let state = State {
            x: 0,
            y: 0,
            color: DEFAULT_COLOR,
            intensity: Intensity::Normal,
            italic: false,
            underline: false,
            blink: false,
            reverse: false,
            charsets: [Charset::Latin1, Charset::Graphics],
            charset: 0,
        };
        let mut vc = Self {
            cols,
            rows,
            cells: vec![0; size],
            chars: vec![u32::from(b' '); size],
            other: SavedScreen {
                active: false,
                cols,
                rows,
                cells: vec![0; size],
                chars: vec![0; size],
            },
            state,
            saved: state,
            wrap_next: false,
            top: 0,
            bottom: rows,
            modes: Modes::RESET,
            translate: Charset::Latin1,
            attr: 0,
            erase: 0,
            default_color: DEFAULT_COLOR,
            underline_color: UNDERLINE_COLOR,
            half_color: HALF_BRIGHT_COLOR,
            palette,
            default_palette: palette,
            cursor_type: DEFAULT_CURSOR,
            blink_ms: DEFAULT_BLINK_MS,
            complement: COMPLEMENT_MASK,
            tabs: [0; TAB_STOPS as usize / 64],
            parser: super::escape::Parser::default(),
            font,
            map,
            dirty: 0..rows,
            work: 0,
        };
        vc.reset(true);
        vc
    }

    /// Columns and rows.
    pub fn size(&self) -> (u32, u32) {
        (self.cols, self.rows)
    }
    /// Column and row.
    pub fn cursor(&self) -> (u32, u32) {
        (self.state.x, self.state.y)
    }
    /// The last column was written, so the next character goes to the next row.
    pub fn wraps_next(&self) -> bool {
        self.wrap_next
    }
    pub fn cells(&self) -> &[u16] {
        &self.cells
    }
    /// The Unicode character of each cell.
    pub fn chars(&self) -> &[u32] {
        &self.chars
    }
    pub fn font(&self) -> &Arc<Font> {
        &self.font
    }
    pub fn map(&self) -> &Arc<UniMap> {
        &self.map
    }
    pub fn set_map(&mut self, map: Arc<UniMap>) {
        self.map = map;
    }
    /// `con_set_cmap`: the colors from now on, and after a reset of the palette.
    pub fn set_palette(&mut self, palette: Palette) {
        self.default_palette = palette;
        self.reset_palette();
    }
    /// `reset_palette`.
    pub fn reset_palette(&mut self) {
        self.palette = self.default_palette;
        self.touch(0..self.rows);
    }
    /// `vc_def_color`.
    pub fn default_color(&self) -> u8 {
        self.default_color
    }
    /// `vc_cursor_type` if the program wants the cursor shown (DECTCEM), and how long it
    /// is on and off.
    pub fn cursor_shape(&self) -> Option<(u32, u16)> {
        self.modes
            .cursor
            .then_some((self.cursor_type, self.blink_ms))
    }

    /// `vc_hi_font_mask`: the font has 512 glyphs.
    pub fn wide_glyphs(&self) -> bool {
        self.font.count() == 512
    }

    /// `vc_s_complement_mask`.
    pub fn default_complement(&self) -> u16 {
        COMPLEMENT_MASK << u16::from(self.wide_glyphs())
    }

    /// The bits of a cell that are the glyph.
    pub fn glyph_mask(&self) -> u16 {
        if self.wide_glyphs() {
            0x1ff
        } else {
            0xff
        }
    }

    /// The glyph of `cell`, and the hardware's colors of the character and the
    /// background (`attr_fgcol`, `attr_bgcol`).
    pub fn split_cell(&self, cell: u16) -> (u16, u8, u8) {
        let shift = if self.wide_glyphs() { 9 } else { 8 };
        (
            cell & self.glyph_mask(),
            (cell >> shift) as u8 & 0xf,
            (cell >> (shift + 4)) as u8 & 0xf,
        )
    }

    /// The rows that changed since the last call.
    pub fn take_dirty(&mut self) -> Range<u32> {
        core::mem::replace(&mut self.dirty, 0..0)
    }

    pub fn touch(&mut self, rows: Range<u32>) {
        self.dirty = if self.dirty.is_empty() {
            rows
        } else {
            self.dirty.start.min(rows.start)..self.dirty.end.max(rows.end)
        };
    }

    /// The cell at the cursor.
    pub fn here(&self) -> usize {
        (self.state.y * self.cols + self.state.x) as usize
    }

    /// `build_attr`.
    fn build_attr(&self, state: &State, intensity: Intensity, reverse: bool) -> u8 {
        let mut attr = state.color;
        if state.italic {
            attr = (attr & 0xf0) | ITALIC_COLOR;
        } else if state.underline {
            attr = (attr & 0xf0) | self.underline_color;
        } else if intensity == Intensity::HalfBright {
            attr = (attr & 0xf0) | self.half_color;
        }
        if reverse {
            attr = (attr & 0x88) | (attr.rotate_right(4) & 0x77);
        }
        if state.blink {
            attr ^= 0x80;
        }
        if intensity == Intensity::Bold {
            attr ^= 0x08;
        }
        if self.wide_glyphs() {
            attr <<= 1;
        }
        attr
    }

    /// `update_attr`: after a change of the state, the font or a color.
    pub fn update_attr(&mut self) {
        let state = self.state;
        let screen = self.modes.reverse_screen;
        self.attr = self.build_attr(&state, state.intensity, state.reverse ^ screen);
        let plain = State {
            italic: false,
            underline: false,
            ..state
        };
        let erase = self.build_attr(&plain, Intensity::Normal, screen);
        self.erase = u16::from(b' ') | (u16::from(erase) << 8);
    }

    /// `default_attr`.
    pub fn default_attr(&mut self) {
        self.state.intensity = Intensity::Normal;
        self.state.italic = false;
        self.state.underline = false;
        self.state.reverse = false;
        self.state.blink = false;
        self.state.color = self.default_color;
    }

    /// `CSI 8 ]`: the attributes are the default ones from now on.
    pub fn keep_attr(&mut self) {
        self.default_color = if self.wide_glyphs() {
            self.attr >> 1
        } else {
            self.attr
        };
        self.default_attr();
        self.update_attr();
    }

    /// `reset_terminal`; the keyboard's part of it is the caller's.
    pub fn reset(&mut self, clear: bool) {
        self.top = 0;
        self.bottom = self.rows;
        self.parser = super::escape::Parser::default();
        self.translate = Charset::Latin1;
        self.state.charsets = [Charset::Latin1, Charset::Graphics];
        self.state.charset = 0;
        self.modes = Modes::RESET;
        self.other.active = false;
        self.cursor_type = DEFAULT_CURSOR;
        self.complement = self.default_complement();
        self.blink_ms = DEFAULT_BLINK_MS;
        self.default_attr();
        self.update_attr();
        // Every eighth column.
        self.tabs = [0x0101_0101_0101_0101; TAB_STOPS as usize / 64];
        self.goto(0, 0);
        self.saved = self.state;
        if clear {
            self.erase_screen(2);
        }
    }

    /// `gotoxy`: the cursor goes to the nearest place on the screen, or in the scrolling
    /// region with DECOM.
    pub fn goto(&mut self, x: i32, y: i32) {
        let rows = if self.modes.origin {
            self.top..self.bottom
        } else {
            0..self.rows
        };
        self.state.x = x.clamp(0, self.cols as i32 - 1) as u32;
        self.state.y = y.clamp(rows.start as i32, rows.end as i32 - 1) as u32;
        self.wrap_next = false;
    }

    /// `gotoxay`: `y` counts from the top of the scrolling region with DECOM.
    pub fn goto_origin(&mut self, x: i32, y: i32) {
        let top = if self.modes.origin { self.top } else { 0 };
        self.goto(x, y.saturating_add(top as i32));
    }

    /// `restore_cur`.
    pub fn restore_cursor(&mut self) {
        self.state = self.saved;
        self.goto(self.state.x as i32, self.state.y as i32);
        self.translate = self.state.charsets[self.state.charset];
        self.update_attr();
    }

    /// Erase `count` cells from `first` on.
    fn clear(&mut self, first: usize, count: usize) {
        self.work += count;
        self.cells[first..first + count].fill(self.erase);
        self.chars[first..first + count].fill(u32::from(b' '));
        let cols = self.cols as usize;
        self.touch((first / cols) as u32..(first + count).div_ceil(cols) as u32);
    }

    /// `con_scroll`: move the rows from `top` up to `bottom` by `count`.
    pub fn scroll(&mut self, top: u32, bottom: u32, way: Scroll, count: u32) {
        if bottom > self.rows || top >= bottom {
            return;
        }
        let rows = bottom - top;
        let count = if count >= rows { rows - 1 } else { count };
        if count == 0 {
            return;
        }
        let cols = self.cols as usize;
        let (first, last) = (top as usize * cols, bottom as usize * cols);
        let moved = count as usize * cols;
        self.work += last - first - moved;
        let (from, to, free) = match way {
            Scroll::Up => (first + moved..last, first, last - moved),
            Scroll::Down => (first..last - moved, first + moved, first),
        };
        self.cells.copy_within(from.clone(), to);
        self.chars.copy_within(from, to);
        self.clear(free, moved);
        self.touch(top..bottom);
    }

    /// `lf`.
    pub fn line_feed(&mut self) {
        if self.state.y + 1 == self.bottom {
            self.scroll(self.top, self.bottom, Scroll::Up, 1);
        } else if self.state.y + 1 < self.rows {
            self.state.y += 1;
        }
        self.wrap_next = false;
    }

    /// `ri`.
    pub fn reverse_line_feed(&mut self) {
        if self.state.y == self.top {
            self.scroll(self.top, self.bottom, Scroll::Down, 1);
        } else if self.state.y > 0 {
            self.state.y -= 1;
        }
        self.wrap_next = false;
    }

    /// `cr`.
    pub fn carriage_return(&mut self) {
        self.state.x = 0;
        self.wrap_next = false;
    }

    /// `bs`.
    pub fn backspace(&mut self) {
        if self.state.x > 0 {
            self.state.x -= 1;
            self.wrap_next = false;
        }
    }

    /// `csi_J`: from the cursor on, up to the cursor, or all.
    pub fn erase_screen(&mut self, what: u32) {
        let (here, all) = (self.here(), self.cells.len());
        match what {
            0 => self.clear(here, all - here),
            1 => self.clear(0, here + 1),
            2 | 3 => self.clear(0, all),
            _ => return,
        }
        self.wrap_next = false;
    }

    /// DECALN: the letter E in every cell.
    pub fn fill_with_e(&mut self) {
        let letter = (self.erase & !self.glyph_mask()) | u16::from(b'E');
        self.work += self.cells.len();
        self.cells.fill(letter);
        self.chars.fill(u32::from(b'E'));
        self.touch(0..self.rows);
        self.wrap_next = false;
    }

    /// `csi_K`: the same of the cursor's row.
    pub fn erase_line(&mut self, what: u32) {
        let (here, x) = (self.here(), self.state.x as usize);
        let cols = self.cols as usize;
        match what {
            0 => self.clear(here, cols - x),
            1 => self.clear(here - x, x + 1),
            2 => self.clear(here - x, cols),
            _ => return,
        }
        self.wrap_next = false;
    }

    /// `csi_X`: `count` characters from the cursor on. Here and below at least one, and
    /// at most those that there are.
    pub fn erase_chars(&mut self, count: u32) {
        let count = count.clamp(1, self.cols - self.state.x);
        self.clear(self.here(), count as usize);
        self.wrap_next = false;
    }

    /// `insert_char`: the rest of the row makes room for `count` characters.
    pub fn insert_chars(&mut self, count: u32) {
        let left = self.cols - self.state.x;
        let (here, count) = (self.here(), count.clamp(1, left) as usize);
        let end = here + left as usize;
        self.cells.copy_within(here..end - count, here + count);
        self.chars.copy_within(here..end - count, here + count);
        self.clear(here, count);
        self.wrap_next = false;
    }

    /// `delete_char`.
    pub fn delete_chars(&mut self, count: u32) {
        let left = self.cols - self.state.x;
        let (here, count) = (self.here(), count.clamp(1, left) as usize);
        let end = here + left as usize;
        self.cells.copy_within(here + count..end, here);
        self.chars.copy_within(here + count..end, here);
        self.clear(end - count, count);
        self.wrap_next = false;
    }

    /// `csi_L`, `csi_M`: insert rows at the cursor's, or delete them.
    pub fn shift_lines(&mut self, way: Scroll, count: u32) {
        let count = count.clamp(1, self.rows - self.state.y);
        self.scroll(self.state.y, self.bottom, way, count);
        self.wrap_next = false;
    }

    /// `vc_invert_attr`, on the attribute bits of a cell.
    fn inverted(&self, cell: u16) -> u16 {
        if self.wide_glyphs() {
            (cell & 0x11ff) | ((cell & 0xe000) >> 4) | ((cell & 0x0e00) << 4)
        } else {
            (cell & 0x88ff) | ((cell & 0x7000) >> 4) | ((cell & 0x0700) << 4)
        }
    }

    /// `invert_screen`: exchange the colors of `cells`. Twice is as before.
    pub fn invert(&mut self, cells: Range<usize>) {
        let cells = cells.start..cells.end.min(self.cells.len());
        if cells.is_empty() {
            return;
        }
        self.work += cells.len();
        for at in cells.clone() {
            self.cells[at] = self.inverted(self.cells[at]);
        }
        let cols = self.cols as usize;
        self.touch((cells.start / cols) as u32..cells.end.div_ceil(cols) as u32);
    }

    /// Another glyph and attribute for the cell `at`, which exists, for the same character.
    pub fn replace_cell(&mut self, at: usize, cell: u16) {
        self.cells[at] = cell;
        let row = at as u32 / self.cols;
        self.touch(row..row + 1);
    }

    /// Put `glyph` for the character `c` at the cursor, with the attributes that are
    /// set, or their inverse.
    pub fn put(&mut self, glyph: u16, c: u32, inverse: bool) {
        let mask = self.glyph_mask();
        let mut cell = (glyph & mask) | ((u16::from(self.attr) << 8) & !mask);
        if inverse {
            cell = self.inverted(cell);
        }
        let here = self.here();
        self.cells[here] = cell;
        self.chars[here] = c;
        self.touch(self.state.y..self.state.y + 1);
        if self.state.x + 1 == self.cols {
            self.wrap_next = self.modes.wrap;
        } else {
            self.state.x += 1;
        }
    }

    /// `vc_uniscr_getc`: the character `back` places before the next one, 0 for none.
    pub fn char_before(&self, back: u32) -> u32 {
        let next = self.state.x + u32::from(self.wrap_next);
        match next.checked_sub(back) {
            Some(x) if x < self.cols => self.chars[(self.state.y * self.cols + x) as usize],
            _ => 0,
        }
    }

    /// `vt_console_print`: the text of a kernel message. Only a line feed, a carriage
    /// return and a backspace are more than a glyph, and no state of the program's
    /// output changes but the place of the cursor.
    pub fn print(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if b == 0x08 {
                self.backspace();
                continue;
            }
            if matches!(b, b'\n' | b'\r') || self.wrap_next {
                if b != b'\r' {
                    self.line_feed();
                }
                self.carriage_return();
                if matches!(b, b'\n' | b'\r') {
                    continue;
                }
            }
            let last = self.state.x + 1 == self.cols;
            self.put(u16::from(b), u32::from(b), false);
            // This wraps in every mode.
            self.wrap_next |= last;
        }
    }

    /// `enter_alt_screen`: keep the screen and the cursor, and start with an empty one.
    pub fn enter_other_screen(&mut self) {
        if self.other.active {
            return;
        }
        self.other.active = true;
        self.work += self.cells.len();
        (self.other.cols, self.other.rows) = (self.cols, self.rows);
        self.other.cells.clear();
        self.other.cells.extend_from_slice(&self.cells);
        self.other.chars.clear();
        self.other.chars.extend_from_slice(&self.chars);
        self.saved = self.state;
        self.erase_screen(3);
    }

    /// `leave_alt_screen`.
    pub fn leave_other_screen(&mut self) {
        if !self.other.active {
            return;
        }
        self.other.active = false;
        self.work += self.cells.len();
        let width = self.other.cols.min(self.cols) as usize;
        let (old, new) = (self.other.cols as usize, self.cols as usize);
        let from = self.other.cells.chunks_exact(old);
        for (to, from) in self.cells.chunks_exact_mut(new).zip(from) {
            to[..width].copy_from_slice(&from[..width]);
        }
        let from = self.other.chars.chunks_exact(old);
        for (to, from) in self.chars.chunks_exact_mut(new).zip(from) {
            to[..width].copy_from_slice(&from[..width]);
        }
        self.restore_cursor();
        self.touch(0..self.rows);
    }

    /// `vc_do_resize`: the text on a screen of `cols` columns and `rows` rows, the rows
    /// from `first` on. Allocates.
    fn refit(&mut self, cols: u32, rows: u32, first: u32) {
        let size = (cols * rows) as usize;
        let (mut cells, mut chars) = (vec![self.erase; size], vec![u32::from(b' '); size]);
        let (width, old) = (cols.min(self.cols) as usize, self.cols as usize);
        let from = self
            .cells
            .chunks_exact(old)
            .zip(self.chars.chunks_exact(old));
        let to = cells
            .chunks_exact_mut(cols as usize)
            .zip(chars.chunks_exact_mut(cols as usize));
        for (to, from) in to.zip(from.skip(first as usize)) {
            to.0[..width].copy_from_slice(&from.0[..width]);
            to.1[..width].copy_from_slice(&from.1[..width]);
        }
        (self.cells, self.chars) = (cells, chars);
        // Room for the larger of the two screens, so that a switch allocates nothing.
        let other = &mut self.other;
        other.cells.reserve(size.saturating_sub(other.cells.len()));
        other.chars.reserve(size.saturating_sub(other.chars.len()));
        (self.cols, self.rows) = (cols, rows);
        // "do part of a reset_terminal()"
        self.top = 0;
        self.bottom = rows;
        self.touch(0..rows);
    }

    /// `vc_do_resize` as a program asks for it: the rows from the top stay, or if the
    /// cursor is below them those around it, and the cursor stays in its row of the
    /// screen as far as there is one.
    pub fn resize(&mut self, cols: u32, rows: u32) {
        let (cols, rows) = (cols.max(1), rows.max(1));
        if (cols, rows) == (self.cols, self.rows) {
            return;
        }
        let y = self.state.y;
        let first = if y <= rows {
            0
        } else if self.rows - y < rows {
            self.rows - rows
        } else {
            y - rows / 2
        };
        self.update_attr();
        self.refit(cols, rows, first);
        self.goto(self.state.x as i32, self.state.y as i32);
        self.saved = self.state;
    }

    /// A resize for the console's own needs, which loses no text above the cursor that
    /// fits: rows go at the top, and the cursor stays on its text.
    pub fn refit_newest(&mut self, cols: u32, rows: u32) {
        let (cols, rows) = (cols.max(1), rows.max(1));
        if (cols, rows) == (self.cols, self.rows) {
            return;
        }
        let first = (self.state.y + 1).saturating_sub(rows);
        let wrap_next = self.wrap_next && cols == self.cols;
        let x = self.state.x + u32::from(self.wrap_next && cols > self.cols);
        self.refit(cols, rows, first);
        self.goto(x as i32, (self.state.y - first) as i32);
        self.wrap_next = wrap_next;
        self.saved = self.state;
    }

    /// `fbcon_do_set_font`, but for the size of the screen: the cells change if the font
    /// has 512 glyphs and the one before had not, or the reverse (`set_vc_hi_font`).
    pub fn set_font(&mut self, font: Arc<Font>) {
        let was_wide = self.wide_glyphs();
        self.font = font;
        self.touch(0..self.rows);
        let wide = self.wide_glyphs();
        if wide == was_wide {
            return;
        }
        let convert = |cell: u16| {
            if wide {
                ((cell & 0xff00) << 1) | (cell & 0xff)
            } else {
                ((cell & 0xfe00) >> 1) | (cell & 0xff)
            }
        };
        self.cells
            .iter_mut()
            .for_each(|cell| *cell = convert(*cell));
        let saved = &mut self.other.cells;
        saved.iter_mut().for_each(|cell| *cell = convert(*cell));
        self.complement = if wide {
            self.complement << 1
        } else {
            self.complement >> 1
        };
        self.update_attr();
    }

    /// `vcs_write`: replace the bits of `mask` in the cells from `first` on, which exist,
    /// by those of `values`.
    pub fn write_cells(&mut self, first: usize, values: &[u16], mask: u16) {
        let end = first.saturating_add(values.len()).min(self.cells.len());
        let glyphs = self.glyph_mask();
        for (at, value) in (first..end).zip(values) {
            let cell = (self.cells[at] & !mask) | (value & mask);
            self.cells[at] = cell;
            self.chars[at] = self.map.character(cell & glyphs);
        }
        if first < end {
            let cols = self.cols as usize;
            self.touch((first / cols) as u32..end.div_ceil(cols) as u32);
        }
    }

    /// `putconsxy`.
    pub fn set_cursor(&mut self, x: u32, y: u32) {
        let place = |n: u32| i32::try_from(n).unwrap_or(i32::MAX);
        self.goto(place(x), place(y));
    }
}
