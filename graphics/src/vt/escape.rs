// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The output of a VT: characters, and the control functions of console_codes(4).
//!
//! Linux ref: `drivers/tty/vt/vt.c` (`do_con_write`, `do_con_trol`).

use super::ucs;
use super::unimap::{Charset, Lookup};
use super::vc::{Intensity, Scroll, Vc, COLOR_TABLE, DEFAULT_BLINK_MS, DEFAULT_CURSOR, TAB_STOPS};
use core::fmt::Write;
use narf_console::vt::{VtAnswer, VtEvent, KBD_CURSOR, KBD_KEYPAD, KBD_NEWLINE, KBD_REPEAT};

/// `NPAR`: parameters of a control sequence; more end it.
const PARAMS: usize = 16;

/// `DEFAULT_BELL_PITCH`, `DEFAULT_BELL_DURATION`.
const BELL_PITCH: u32 = 750;
const BELL_MS: u32 = 125;

const ESC: u8 = 0x1b;
/// The CSI of eight bits (`ASCII_EXT_CSI`).
const CSI: u8 = 0x9b;
const REPLACEMENT: u32 = 0xfffd;
/// Zero width space: the second column of a wide character.
const ZERO_WIDTH_SPACE: u32 = 0x200b;
/// Makes the character before it a wide one.
const VARIATION_16: u32 = 0xfe0f;

/// `enum vc_ctl_state`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Expect {
    #[default]
    Text,
    /// After `ESC`.
    Escape,
    /// After `CSI`.
    Csi,
    Parameters,
    /// `CSI [`: a function key, whose next character is dropped.
    FunctionKey,
    /// `ESC #`, `ESC (`, `ESC )`, `ESC %`.
    Hash,
    Charset(usize),
    Percent,
    /// A sequence with characters that this knows no meaning of.
    IgnoredCsi,
    /// `ESC ]`, and `ESC ] P`.
    Osc,
    Palette,
    /// The text of an OSC, APC, PM or DCS string.
    String,
}

/// Where in a sequence or a character the output is.
#[derive(Clone, Copy, Debug, Default)]
pub struct Parser {
    expect: Expect,
    /// `vc_priv`: the character after `CSI`, or 0.
    private: u8,
    /// `vc_par`, and `vc_npar`: the index of the last one.
    params: [u32; PARAMS],
    last: usize,
    /// `vc_utf_char`, `vc_utf_count`: the character so far and how many bytes follow,
    /// and how many have.
    utf_char: u32,
    utf_left: u8,
    utf_got: usize,
    /// `vc_bell_pitch`, `vc_bell_duration` if the program set them.
    bell: Option<(u32, u32)>,
}

impl Parser {
    fn clear_params(&mut self) {
        self.params = [0; PARAMS];
        self.last = 0;
    }

    /// `vc_translate_unicode`: the character that ends with byte `b`, `None` if it goes
    /// on, and whether `b` belongs to the next one.
    fn utf8(&mut self, b: u8) -> (Option<u32>, bool) {
        const LARGEST: [u32; 4] = [0x7f, 0x7ff, 0xffff, 0x10_ffff];
        if b & 0xc0 == 0x80 {
            if self.utf_left == 0 {
                return (Some(REPLACEMENT), false);
            }
            self.utf_char = (self.utf_char << 6) | u32::from(b & 0x3f);
            self.utf_got += 1;
            self.utf_left -= 1;
            if self.utf_left > 0 {
                return (None, false);
            }
            let c = self.utf_char;
            let good = c > LARGEST[self.utf_got - 1]
                && c <= LARGEST[self.utf_got]
                && !(0xd800..=0xdfff).contains(&c);
            return (Some(if good { c } else { REPLACEMENT }), false);
        }
        if self.utf_left > 0 {
            self.utf_left = 0;
            return (Some(REPLACEMENT), true);
        }
        let (left, bits) = match b {
            0..=0x7f => return (Some(u32::from(b)), false),
            0xc0..=0xdf => (1, b & 0x1f),
            0xe0..=0xef => (2, b & 0x0f),
            0xf0..=0xf7 => (3, b & 0x07),
            _ => return (Some(REPLACEMENT), false),
        };
        (self.utf_left, self.utf_got, self.utf_char) = (left, 0, u32::from(bits));
        (None, false)
    }
}

/// How many cells one [`Vc::write`] moves or erases before it stops: the caller has the
/// console locked.
const MOST_WORK: usize = 1 << 16;

impl Vc {
    /// `do_con_write`: a program wrote `bytes`. The answer is how many of them were
    /// taken: those up to one that asks for something, which the caller sees to before
    /// it goes on with the rest, or up to the one that made `MOST_WORK` complete.
    pub fn write(&mut self, bytes: &[u8]) -> (usize, Option<VtEvent>) {
        self.work = 0;
        for (at, &b) in bytes.iter().enumerate() {
            // A byte that ends a broken character is looked at twice.
            loop {
                let (again, event) = self.write_byte(b);
                if event.is_some() {
                    return (at + 1, event);
                }
                if !again {
                    break;
                }
            }
            if self.work >= MOST_WORK {
                return (at + 1, None);
            }
        }
        (bytes.len(), None)
    }

    /// One byte, and whether it is to be written again.
    fn write_byte(&mut self, b: u8) -> (bool, Option<VtEvent>) {
        if self.parser.expect != Expect::Text {
            return (false, self.control(b));
        }
        let (mut c, mut again) = (u32::from(b), false);
        // What to show: the same but for another character set.
        let shown = if self.modes.utf8 && !self.modes.show_controls {
            let (whole, broken) = self.parser.utf8(b);
            let Some(whole) = whole else {
                return (false, None);
            };
            (c, again) = (whole, broken);
            whole
        } else {
            let high = if self.modes.toggle_meta { 0x80 } else { 0 };
            u32::from(self.translate.to_unicode(b | high))
        };
        if self.is_control(shown, c) {
            return (false, self.control(b));
        }
        self.show(shown, c);
        (again, None)
    }

    /// `vc_is_control`.
    fn is_control(&self, shown: u32, c: u32) -> bool {
        /// NUL, BEL to SI, CAN, SUB and ESC: codes that do something.
        const ACTION: u32 = 1 | 0xff80 | 1 << 24 | 1 << 26 | 1 << 27;
        /// NUL, BS, LF, FF, CR, SO, SI and ESC, which no mode makes visible.
        const ALWAYS: u32 = 1 | 1 << 8 | 1 << 10 | 0xf << 12 | 1 << 27;
        let visible = self.modes.show_controls;
        match c {
            _ if shown == 0 => true,
            0..=0x1f if visible => ALWAYS & (1 << c) != 0,
            0..=0x1f => self.modes.utf8 || ACTION & (1 << c) != 0,
            0x7f => !visible,
            _ => c == u32::from(CSI),
        }
    }

    /// `vc_process_ucs`: how many columns `c` takes, and what is shown for it. A mark
    /// goes to the character before it.
    fn columns(&mut self, shown: &mut u32, c: &mut u32) -> u32 {
        if ucs::is_double_width(*c) {
            return 2;
        }
        if !ucs::is_zero_width(*c) {
            return 1;
        }
        let space = u32::from(b' ');
        if ucs::is_double_width(self.char_before(2)) {
            // It takes the place of the second column.
            self.rewind();
            *shown = space;
            return 1;
        }
        let before = self.char_before(1);
        if *c == VARIATION_16 && before != 0 {
            *shown = space;
            return 1;
        }
        match ucs::recompose(before, *c) {
            Some(whole) => {
                self.rewind();
                (*shown, *c) = (whole, whole);
                1
            }
            None => 0,
        }
    }

    /// `vc_con_rewind`.
    fn rewind(&mut self) {
        if self.state.x > 0 && !self.wrap_next {
            self.state.x -= 1;
        }
        self.wrap_next = false;
    }

    /// `vc_get_glyph`: `Err(true)` if there is nothing to show, `Err(false)` if the font
    /// cannot show it.
    fn glyph(&self, mut c: u32) -> Result<u16, bool> {
        let mask = self.glyph_mask();
        // A simpler character may need a simpler one itself. There are never many.
        for _ in 0..8 {
            match self.map().glyph(c) {
                Lookup::Glyph(glyph) if glyph <= mask => return Ok(glyph),
                Lookup::Nothing => return Err(true),
                _ => {}
            }
            let bytes = !self.modes.utf8 || self.modes.show_controls || c < 128;
            if bytes && c <= u32::from(mask) {
                return Ok(c as u16);
            }
            match ucs::fallback(c) {
                Some(simple) => c = simple,
                None if c == REPLACEMENT => break,
                None => c = REPLACEMENT,
            }
        }
        Err(false)
    }

    /// `vc_con_write_normal`: show `shown` for the character `c`.
    fn show(&mut self, mut shown: u32, mut c: u32) {
        let mut columns = 1;
        if self.modes.utf8 && !self.modes.show_controls {
            columns = self.columns(&mut shown, &mut c);
        }
        if columns == 0 {
            return;
        }
        let (mut glyph, inverse) = match self.glyph(shown) {
            Ok(glyph) => (glyph, false),
            Err(true) => return,
            Err(false) => (self.glyph(u32::from(b'?')).unwrap_or(u16::from(b'?')), true),
        };
        loop {
            if self.wrap_next {
                self.carriage_return();
                self.line_feed();
            }
            if self.modes.insert {
                self.insert_chars(1);
            }
            self.put(glyph, c, inverse);
            columns -= 1;
            if columns == 0 {
                return;
            }
            glyph = self.glyph(u32::from(b' ')).unwrap_or(u16::from(b' '));
            c = ZERO_WIDTH_SPACE;
        }
    }

    /// `handle_ascii`: the controls that work inside of a sequence too. `None` if `b` is
    /// none.
    fn ascii_control(&mut self, b: u8) -> Option<Option<VtEvent>> {
        match b {
            0 | 0x7f => {}
            0x07 if self.parser.expect == Expect::String => self.parser.expect = Expect::Text,
            0x07 => {
                let (pitch, ms) = self.parser.bell.unwrap_or((BELL_PITCH, BELL_MS));
                return Some((ms != 0).then_some(VtEvent::Bell { pitch, ms }));
            }
            0x08 => self.backspace(),
            b'\t' => {
                let last = self.size().0 - 1;
                let stop = (self.state.x + 1..last.min(TAB_STOPS)).find(|&x| self.tab_stop(x));
                self.state.x = stop.unwrap_or(last);
            }
            b'\n' | 0x0b | 0x0c => {
                self.line_feed();
                if self.modes.newline {
                    self.carriage_return();
                }
            }
            b'\r' => self.carriage_return(),
            // SO, SI.
            0x0e | 0x0f => {
                self.state.charset = usize::from(b == 0x0e);
                self.translate = self.state.charsets[self.state.charset];
                self.modes.show_controls = b == 0x0e;
            }
            0x18 | 0x1a => self.parser.expect = Expect::Text,
            ESC => self.parser.expect = Expect::Escape,
            CSI => self.parser.expect = Expect::Csi,
            _ => return None,
        }
        Some(None)
    }

    fn tab_stop(&self, x: u32) -> bool {
        self.tabs[x as usize / 64] & (1 << (x % 64)) != 0
    }

    /// `do_con_trol`.
    fn control(&mut self, b: u8) -> Option<VtEvent> {
        if self.parser.expect == Expect::String && matches!(b, 0x08..=0x0d) {
            return None;
        }
        if let Some(event) = self.ascii_control(b) {
            return event;
        }
        // Most characters end what they belong to.
        match core::mem::take(&mut self.parser.expect) {
            Expect::Text | Expect::FunctionKey => {}
            Expect::Escape => return self.escape(b),
            Expect::Osc => match b {
                b'P' => {
                    self.parser.clear_params();
                    self.parser.expect = Expect::Palette;
                }
                b'R' => self.reset_palette(),
                b'0'..=b'9' => self.parser.expect = Expect::String,
                _ => {}
            },
            Expect::Palette => self.palette_digit(b),
            Expect::Csi => {
                self.parser.clear_params();
                self.parser.private = 0;
                self.parser.expect = Expect::Parameters;
                match b {
                    b'[' => self.parser.expect = Expect::FunctionKey,
                    b'?' | b'>' | b'=' | b'<' => self.parser.private = b,
                    _ => return self.parameter(b),
                }
            }
            Expect::Parameters => return self.parameter(b),
            Expect::IgnoredCsi if matches!(b, 0x20..=0x3f) => {
                self.parser.expect = Expect::IgnoredCsi;
            }
            Expect::IgnoredCsi => {}
            Expect::Percent => match b {
                b'@' => self.modes.utf8 = false,
                b'G' | b'8' => self.modes.utf8 = true,
                _ => {}
            },
            // DECALN.
            Expect::Hash if b == b'8' => self.fill_with_e(),
            Expect::Hash => {}
            Expect::Charset(which) => {
                self.state.charsets[which] = match b {
                    b'0' => Charset::Graphics,
                    b'B' => Charset::Latin1,
                    b'U' => Charset::IbmPc,
                    b'K' => Charset::User,
                    _ => self.state.charsets[which],
                };
                self.translate = self.state.charsets[self.state.charset];
            }
            Expect::String => self.parser.expect = Expect::String,
        }
        None
    }

    /// `ESC ] P nrrggbb`: a digit of a color.
    fn palette_digit(&mut self, b: u8) {
        let Some(digit) = char::from(b).to_digit(16) else {
            return;
        };
        self.parser.params[self.parser.last] = digit;
        self.parser.last += 1;
        if self.parser.last < 7 {
            self.parser.expect = Expect::Palette;
            return;
        }
        let digits = self.parser.params;
        let part = |at: usize| (digits[at] * 16 + digits[at + 1]) as u8;
        self.palette[digits[0] as usize] = [part(1), part(3), part(5)];
        self.touch(0..self.size().1);
    }

    /// `handle_esc`.
    fn escape(&mut self, b: u8) -> Option<VtEvent> {
        let keyboard = |on, off| Some(VtEvent::Keyboard { on, off });
        match b {
            b'[' => self.parser.expect = Expect::Csi,
            b']' => self.parser.expect = Expect::Osc,
            b'_' | b'^' | b'P' => self.parser.expect = Expect::String,
            b'%' => self.parser.expect = Expect::Percent,
            b'(' => self.parser.expect = Expect::Charset(0),
            b')' => self.parser.expect = Expect::Charset(1),
            b'#' => self.parser.expect = Expect::Hash,
            b'E' => {
                self.carriage_return();
                self.line_feed();
            }
            b'M' => self.reverse_line_feed(),
            b'D' => self.line_feed(),
            b'H' if self.state.x < TAB_STOPS => {
                self.tabs[self.state.x as usize / 64] |= 1 << (self.state.x % 64);
            }
            b'Z' => return Some(terminal_id()),
            b'7' => self.saved = self.state,
            b'8' => self.restore_cursor(),
            b'c' => {
                self.reset(true);
                return Some(VtEvent::ResetKeyboard);
            }
            b'>' => return keyboard(0, KBD_KEYPAD),
            b'=' => return keyboard(KBD_KEYPAD, 0),
            _ => {}
        }
        None
    }

    /// A character of a control sequence after its introducer.
    fn parameter(&mut self, b: u8) -> Option<VtEvent> {
        self.parser.expect = Expect::Parameters;
        let last = self.parser.last;
        match b {
            b';' if last < PARAMS - 1 => self.parser.last += 1,
            b'0'..=b'9' => {
                let value = self.parser.params[last].wrapping_mul(10);
                self.parser.params[last] = value.wrapping_add(u32::from(b - b'0'));
            }
            0x20..=0x3f => self.parser.expect = Expect::IgnoredCsi,
            _ => {
                self.parser.expect = Expect::Text;
                return match self.parser.private {
                    0 => self.csi(b),
                    b'?' => self.csi_dec(b),
                    _ => None,
                };
            }
        }
        None
    }

    /// `csi_ECMA`.
    fn csi(&mut self, b: u8) -> Option<VtEvent> {
        let [first, second] = [0, 1].map(|at| self.parser.params[at]);
        let (x, y) = (self.state.x as i32, self.state.y as i32);
        // How far to move, 0 for 1, and a place counted from 1.
        let by = first.max(1) as i32;
        let place = |n: u32| n.saturating_sub(1) as i32;
        match b {
            b'G' | b'`' => self.goto(place(first), y),
            b'A' => self.goto(x, y.wrapping_sub(by)),
            b'B' | b'e' => self.goto(x, y.wrapping_add(by)),
            b'C' | b'a' => self.goto(x.wrapping_add(by), y),
            b'D' => self.goto(x.wrapping_sub(by), y),
            b'E' => self.goto(0, y.wrapping_add(by)),
            b'F' => self.goto(0, y.wrapping_sub(by)),
            b'd' => self.goto_origin(x, place(first)),
            b'H' | b'f' => self.goto_origin(place(second), place(first)),
            b'J' => self.erase_screen(first),
            b'K' => self.erase_line(first),
            b'L' => self.shift_lines(Scroll::Down, first),
            b'M' => self.shift_lines(Scroll::Up, first),
            b'P' => self.delete_chars(first),
            b'X' => self.erase_chars(first),
            b'@' => self.insert_chars(first),
            b'c' if first == 0 => return Some(terminal_id()),
            b'g' if first == 0 && self.state.x < TAB_STOPS => {
                // As in Linux, which sets it.
                self.tabs[self.state.x as usize / 64] |= 1 << (self.state.x % 64);
            }
            b'g' if first == 3 => self.tabs = [0; TAB_STOPS as usize / 64],
            b'h' | b'l' => return self.ansi_modes(b == b'h'),
            b'm' => self.attributes(),
            b'n' => return self.report(first),
            // 0, 1, 2, 3 for none, Scroll, Num and Caps Lock.
            b'q' if first < 4 => {
                return Some(VtEvent::Lamps(if first < 3 { first as u8 } else { 4 }));
            }
            b'r' => {
                let rows = self.size().1;
                let top = first.max(1);
                let bottom = if second == 0 { rows } else { second };
                if top < bottom && bottom <= rows {
                    (self.top, self.bottom) = (top - 1, bottom);
                    self.goto_origin(0, 0);
                }
            }
            b's' => self.saved = self.state,
            b'u' => self.restore_cursor(),
            b']' => return self.setterm(first, second),
            _ => {}
        }
        None
    }

    /// `csi_DEC`: `CSI ?`.
    fn csi_dec(&mut self, b: u8) -> Option<VtEvent> {
        let params = self.parser.params;
        match b {
            b'h' | b'l' => return self.dec_modes(b == b'h'),
            // `CUR_MAKE`.
            b'c' if params[0] != 0 => {
                self.cursor_type = params[0] | params[1] << 8 | params[2] << 16;
                self.touch_cursor();
            }
            b'c' => {
                self.cursor_type = DEFAULT_CURSOR;
                self.touch_cursor();
            }
            b'm' if params[0] != 0 => {
                self.complement = (params[0] << 8 | params[1]) as u16;
            }
            b'm' => self.complement = self.default_complement(),
            b'n' => return self.report(params[0]),
            _ => {}
        }
        None
    }

    fn touch_cursor(&mut self) {
        self.touch(self.state.y..self.state.y + 1);
    }

    /// DSR: the terminal is well, or where the cursor is.
    fn report(&self, what: u32) -> Option<VtEvent> {
        if what == 5 {
            return Some(VtEvent::Answer(VtAnswer::new(b"\x1b[0n")));
        }
        if what != 6 {
            return None;
        }
        let top = if self.modes.origin { self.top } else { 0 };
        let mut text = Text::default();
        let _ = write!(
            text,
            "\x1b[{};{}R",
            self.state.y + top + 1,
            self.state.x + 1
        );
        Some(VtEvent::Answer(VtAnswer::new(&text.bytes[..text.len])))
    }

    /// `csi_hl`.
    fn ansi_modes(&mut self, on: bool) -> Option<VtEvent> {
        let mut event = None;
        for at in 0..=self.parser.last {
            match self.parser.params[at] {
                3 => self.modes.show_controls = on,
                4 => self.modes.insert = on,
                20 => {
                    self.modes.newline = on;
                    event = Some(keyboard_mode(KBD_NEWLINE, on));
                }
                _ => {}
            }
        }
        event
    }

    /// `csi_DEC_hl`.
    fn dec_modes(&mut self, on: bool) -> Option<VtEvent> {
        let mut keys = 0;
        for at in 0..=self.parser.last {
            match self.parser.params[at] {
                1 => keys |= KBD_CURSOR,
                5 if self.modes.reverse_screen != on => {
                    self.modes.reverse_screen = on;
                    self.invert(0..self.cells().len());
                    self.update_attr();
                }
                6 => {
                    self.modes.origin = on;
                    self.goto_origin(0, 0);
                }
                7 => self.modes.wrap = on,
                8 => keys |= KBD_REPEAT,
                9 => self.modes.mouse = u8::from(on),
                25 => {
                    self.modes.cursor = on;
                    self.touch_cursor();
                }
                1000 => self.modes.mouse = if on { 2 } else { 0 },
                1049 if on => self.enter_other_screen(),
                1049 => self.leave_other_screen(),
                2004 => self.modes.bracketed_paste = on,
                _ => {}
            }
        }
        (keys != 0).then(|| keyboard_mode(keys, on))
    }

    /// `csi_RSB`: the sequences of setterm(1).
    fn setterm(&mut self, what: u32, value: u32) -> Option<VtEvent> {
        const MOST_MINUTES: u32 = 60;
        let given = self.parser.last >= 1;
        let (pitch, ms) = self.parser.bell.unwrap_or((BELL_PITCH, BELL_MS));
        match what {
            1 if value < 16 => {
                self.underline_color = COLOR_TABLE[value as usize];
                self.update_attr();
            }
            2 if value < 16 => {
                self.half_color = COLOR_TABLE[value as usize];
                self.update_attr();
            }
            8 => self.keep_attr(),
            9 => return Some(VtEvent::BlankAfter(value.min(MOST_MINUTES) * 60)),
            10 => self.parser.bell = Some((if given { value } else { BELL_PITCH }, ms)),
            11 => {
                let ms = if given { value } else { BELL_MS };
                let ms = if ms < 2000 { ms } else { 0 };
                self.parser.bell = Some((pitch, ms));
            }
            12 if value >= 1 => return Some(VtEvent::Switch(Some(value))),
            13 => return Some(VtEvent::Unblank),
            14 => return Some(VtEvent::PowerDownAfter(value.min(MOST_MINUTES) * 60)),
            15 => return Some(VtEvent::Switch(None)),
            16 => {
                self.blink_ms = match u16::try_from(value) {
                    Ok(ms) if given && ms >= 50 => ms,
                    _ => DEFAULT_BLINK_MS,
                };
            }
            _ => {}
        }
        None
    }

    /// `csi_m`.
    fn attributes(&mut self) {
        let mut at = 0;
        while at <= self.parser.last {
            let value = self.parser.params[at];
            let color = |first: u32| COLOR_TABLE[(value - first) as usize];
            match value {
                0 => self.default_attr(),
                1 => self.state.intensity = Intensity::Bold,
                2 => self.state.intensity = Intensity::HalfBright,
                3 => self.state.italic = true,
                4 | 21 => self.state.underline = true,
                5 => self.state.blink = true,
                7 => self.state.reverse = true,
                10 => {
                    self.translate = self.state.charsets[self.state.charset];
                    self.modes.show_controls = false;
                    self.modes.toggle_meta = false;
                }
                11 | 12 => {
                    self.translate = Charset::IbmPc;
                    self.modes.show_controls = true;
                    self.modes.toggle_meta = value == 12;
                }
                22 => self.state.intensity = Intensity::Normal,
                23 => self.state.italic = false,
                24 => self.state.underline = false,
                25 => self.state.blink = false,
                27 => self.state.reverse = false,
                30..=37 => self.set_foreground(color(30)),
                90..=97 => {
                    self.state.intensity = Intensity::Bold;
                    self.set_foreground(color(90));
                }
                40..=47 => self.set_background(color(40)),
                100..=107 => self.set_background(color(100)),
                39 => self.set_foreground(self.default_color()),
                49 => self.set_background(self.default_color() >> 4),
                38 | 48 => {
                    let rgb;
                    (at, rgb) = self.extended_color(at + 1);
                    match rgb {
                        Some(rgb) if value == 38 => self.rgb_foreground(rgb),
                        // Rather too dark than too bright.
                        Some([r, g, b]) => {
                            self.set_background((r & 0x80) >> 5 | (g & 0x80) >> 6 | b >> 7);
                        }
                        None => {}
                    }
                }
                _ => {}
            }
            at += 1;
        }
        self.update_attr();
    }

    fn set_foreground(&mut self, color: u8) {
        self.state.color = (self.state.color & 0xf0) | (color & 0x0f);
    }

    fn set_background(&mut self, color: u8) {
        self.state.color = (self.state.color & 0x0f) | (color << 4);
    }

    /// `vc_t416_color`: the color whose parameters begin at `at`, and the last of them.
    /// Red, green and blue may each have more than 8 bits, which do not count.
    fn extended_color(&self, at: usize) -> (usize, Option<[u8; 3]>) {
        let (params, last) = (&self.parser.params, self.parser.last);
        if at > last {
            return (at, None);
        }
        if params[at] == 5 && at < last {
            return (at + 1, Some(rgb_from_256(params[at + 1])));
        }
        if params[at] == 2 && at + 3 <= last {
            let rgb = [1, 2, 3].map(|i| params[at + i] as u8);
            return (at + 3, Some(rgb));
        }
        (at, None)
    }

    /// `rgb_foreground`: the nearest of the 16 colors.
    fn rgb_foreground(&mut self, [r, g, b]: [u8; 3]) {
        let max = r.max(g).max(b);
        let bit = |part: u8, bit: u8| if part > max / 2 { bit } else { 0 };
        let mut hue = bit(r, 4) | bit(g, 2) | bit(b, 1);
        self.state.intensity = if hue == 7 && max <= 0x55 {
            hue = 0;
            Intensity::Bold
        } else if max > 0xaa {
            Intensity::Bold
        } else {
            Intensity::Normal
        };
        self.set_foreground(hue);
    }
}

/// `rgb_from_256`: the 16 colors, a cube of six by six by six, and greys.
fn rgb_from_256(i: u32) -> [u8; 3] {
    let mix = |on, off| [1, 2, 4].map(|bit| if i & bit != 0 { on } else { off });
    match i {
        0..=7 => mix(0xaa, 0x00),
        8..=15 => mix(0xff, 0x55),
        16..=231 => [36, 6, 1].map(|step| ((i - 16) / step % 6 * 255 / 6) as u8),
        _ => [i.wrapping_mul(10).wrapping_sub(2312) as u8; 3],
    }
}

fn keyboard_mode(bits: u8, on: bool) -> VtEvent {
    let (on, off) = if on { (bits, 0) } else { (0, bits) };
    VtEvent::Keyboard { on, off }
}

/// `respond_ID`: a VT102.
fn terminal_id() -> VtEvent {
    VtEvent::Answer(VtAnswer::new(b"\x1b[?6c"))
}

/// Room for the longest answer.
#[derive(Default)]
struct Text {
    bytes: [u8; 24],
    len: usize,
}

impl Write for Text {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        let room = self.bytes.get_mut(self.len..end).ok_or(core::fmt::Error)?;
        room.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}
