// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the layer of the VT devices and the console that draws them share: neither
//! can call the other.

use alloc::vec::Vec;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use narf_lib::readiness::WaitQueue;
use narf_lib::sync::IrqSafeSpinLock;

/// `UNI_DIRECT_BASE`: a character that names a position in the font.
const DIRECT: u16 = 0xf000;

/// `translations[USER_MAP]`.
static SCREEN_MAP: IrqSafeSpinLock<[u16; 256]> = IrqSafeSpinLock::new(direct_map());

const fn direct_map() -> [u16; 256] {
    let mut map = [0u16; 256];
    let mut byte = 0;
    while byte < 256 {
        map[byte] = DIRECT | byte as u16;
        byte += 1;
    }
    map
}

/// The character set that `ESC ( K` chooses: the Unicode character for each byte
/// (`GIO_UNISCRNMAP`). At boot each is the glyph at its place in the font.
pub fn screen_map() -> [u16; 256] {
    *SCREEN_MAP.lock()
}

/// One entry of [`screen_map`].
pub fn screen_map_entry(byte: u8) -> u16 {
    SCREEN_MAP.lock()[usize::from(byte)]
}

/// `PIO_UNISCRNMAP`.
pub fn set_screen_map(map: &[u16; 256]) {
    *SCREEN_MAP.lock() = *map;
}

/// `conv_8bit_to_uni`: the character that `byte` is in the screen map.
pub fn byte_to_unicode(byte: u8) -> u32 {
    let c = screen_map_entry(byte);
    if c == DIRECT | u16::from(byte) {
        u32::from(byte)
    } else {
        u32::from(c)
    }
}

/// `conv_uni_to_8bit`: the byte that is `c` in the screen map.
pub fn unicode_to_byte(c: u32) -> Option<u8> {
    let map = SCREEN_MAP.lock();
    (0..=u8::MAX).find(|&byte| {
        let entry = u32::from(map[usize::from(byte)]);
        let direct = u32::from(DIRECT | u16::from(byte));
        entry == c || (entry == direct && c == u32::from(byte))
    })
}

/// Bits of [`VtEvent::Keyboard`]: `VC_APPLIC`, `VC_CKMODE`, `VC_REPEAT` and `VC_CRLF`.
pub const KBD_KEYPAD: u8 = 1 << 0;
pub const KBD_CURSOR: u8 = 1 << 1;
pub const KBD_REPEAT: u8 = 1 << 2;
pub const KBD_NEWLINE: u8 = 1 << 3;

/// A few characters that a VT types by itself (`respond_string`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VtAnswer {
    bytes: [u8; 24],
    len: u8,
}

impl VtAnswer {
    /// The first 24 bytes of `text`, which are more than an answer has.
    pub fn new(text: &[u8]) -> Self {
        let len = text.len().min(24);
        let mut bytes = [0; 24];
        bytes[..len].copy_from_slice(&text[..len]);
        Self {
            bytes,
            len: len as u8,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// What a control function in the output of a VT asks for that is not about its screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VtEvent {
    /// The answer to a question, which the program reads (DSR, DA).
    Answer(VtAnswer),
    /// Modes of the keyboard, `KBD_*`: those that are on from now on, and those that are
    /// off.
    Keyboard { on: u8, off: u8 },
    /// `vt_reset_keyboard`.
    ResetKeyboard,
    /// `vt_set_led_state`.
    Lamps(u8),
    /// `set_console`: show this VT, or the last one.
    Switch(Option<u32>),
    /// `kd_mksound`: a tone of so many hertz for so many milliseconds.
    Bell { pitch: u32, ms: u32 },
    /// `blankinterval`: blank the screen after so many seconds without a key, 0 for
    /// never.
    BlankAfter(u32),
    /// `vesa_off_interval`: and power it down after so many more.
    PowerDownAfter(u32),
    /// `poke_blanked_console`.
    Unblank,
}

/// `fn(vt, event)`, 0 for none.
static EVENT_HOOK: AtomicUsize = AtomicUsize::new(0);
/// `fn(vt, cols, rows)`, 0 for none.
static SIZE_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install who sees to the events of the VTs. It is called with no console lock held, but
/// by a CPU that may hold locks of the tty that the output is for.
pub fn set_event_hook(hook: fn(u32, VtEvent)) {
    EVENT_HOOK.store(hook as usize, Ordering::Release);
}

/// The output of VT `vt` asks for `event`.
pub(crate) fn event(vt: u32, event: VtEvent) {
    let raw = EVENT_HOOK.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: stored from a function of this type by `set_event_hook`; fn pointers
        // and usize share size and alignment.
        let hook: fn(u32, VtEvent) = unsafe { core::mem::transmute(raw) };
        hook(vt, event);
    }
}

/// Install who tells the tty of a VT its size, where that is not the one of
/// [`crate::set_text_grid`].
pub fn set_size_hook(hook: fn(u32, u16, u16)) {
    SIZE_HOOK.store(hook as usize, Ordering::Release);
}

/// The text of VT `vt` has `cols` columns and `rows` rows from now on.
pub fn size_changed(vt: u32, cols: u32, rows: u32) {
    let raw = SIZE_HOOK.load(Ordering::Acquire);
    if raw != 0 && cols != 0 && rows != 0 {
        // SAFETY: as for the event hook, by `set_size_hook`.
        let hook: fn(u32, u16, u16) = unsafe { core::mem::transmute(raw) };
        let most = |n: u32| n.min(u32::from(u16::MAX)) as u16;
        hook(vt, most(cols), most(rows));
    }
}

/// Whoever has the framebuffer now has it instead of the console.
static TAKEN: AtomicBool = AtomicBool::new(false);
/// The console has it again, and somebody else drew on it.
static RETURNED: AtomicBool = AtomicBool::new(false);

/// The console's hook was detached for somebody who draws, or attached again.
pub(crate) fn note_taken(taken: bool) {
    if !taken && TAKEN.load(Ordering::Acquire) {
        RETURNED.store(true, Ordering::Release);
    }
    TAKEN.store(taken, Ordering::Release);
}

/// Whether nobody has taken the framebuffer from the console.
pub fn has_framebuffer() -> bool {
    !TAKEN.load(Ordering::Acquire) && !crate::fb_user_owned()
}

/// Whether the console draws: it has the framebuffer, and the VT is in text mode.
pub fn drawing() -> bool {
    crate::shown_vt().1 && has_framebuffer()
}

/// Whether the console has the framebuffer back from somebody since the last call.
pub fn take_returned() -> bool {
    RETURNED.load(Ordering::Acquire) && RETURNED.swap(false, Ordering::AcqRel)
}

/// `struct console_font`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VtFont {
    /// Of a glyph, in pixels.
    pub width: u32,
    pub height: u32,
    /// How many glyphs there are, and how many rows each has in `data`.
    pub count: u32,
    pub pitch: u32,
    /// The rows of the glyphs, whole bytes, the left pixel in the highest bit.
    pub data: Vec<u8>,
}

/// Why a [`VtFontOps`] function did nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VtFontError {
    /// There is no framebuffer console.
    NoConsole,
    /// It cannot show such a font.
    Invalid,
    /// A glyph has more rows than were asked for.
    TooHigh,
    /// It knows no font of this name.
    Unknown,
}

/// A character and the glyph for it (`struct unipair`).
pub type VtUniPair = (u16, u16);
/// Red, green and blue of the 16 colors, in the order of SGR.
pub type VtPalette = [[u8; 3]; 16];

/// The fonts of the framebuffer console, their maps and its colors, for the ioctls. The
/// first argument is a VT that has a screen ([`crate::prepare_vt`]). None of them draws.
#[derive(Debug)]
pub struct VtFontOps {
    /// `con_font_get`: the font, with so many rows for each glyph.
    pub font: fn(u32, u32) -> Result<VtFont, VtFontError>,
    /// `con_font_set`.
    pub set_font: fn(u32, &VtFont) -> Result<(), VtFontError>,
    /// `con_font_default`: a font that is there from boot on, by its name.
    pub set_named_font: fn(u32, Option<&[u8]>) -> Result<(), VtFontError>,
    /// `con_get_unimap`; `None` without a console.
    pub map: fn(u32) -> Option<Vec<VtUniPair>>,
    /// `con_set_unimap`, or `con_clear_unimap` for `None`. False without a console.
    pub set_map: fn(u32, Option<&[VtUniPair]>) -> bool,
    /// `conv_uni_to_pc`: the glyph for a character.
    pub glyph: fn(u32, u32) -> Option<u16>,
    /// `con_get_cmap`: the colors that a VT starts with.
    pub palette: fn() -> Option<VtPalette>,
    /// `con_set_cmap`: those, and the ones that every VT has now.
    pub set_palette: fn(&VtPalette),
}

static FONT_OPS: AtomicPtr<VtFontOps> = AtomicPtr::new(core::ptr::null_mut());

/// Install the framebuffer console's [`VtFontOps`].
pub fn set_font_ops(ops: &'static VtFontOps) {
    FONT_OPS.store(core::ptr::from_ref(ops).cast_mut(), Ordering::Release);
}

/// The installed [`VtFontOps`], with a screen for `vt`.
pub fn font_ops(vt: u32) -> Option<&'static VtFontOps> {
    // SAFETY: null, or stored from a `&'static VtFontOps` by `set_font_ops`; nothing
    // writes through it.
    let ops = unsafe { FONT_OPS.load(Ordering::Acquire).as_ref() }?;
    crate::prepare_vt(vt);
    Some(ops)
}

/// Replace the installed [`VtFontOps`] and return the previous ones. Test-only.
#[doc(hidden)]
pub fn __test_swap_font_ops(ops: Option<&'static VtFontOps>) -> Option<&'static VtFontOps> {
    let new = ops.map_or(core::ptr::null_mut(), |ops| {
        core::ptr::from_ref(ops).cast_mut()
    });
    // SAFETY: as in `font_ops`.
    unsafe { FONT_OPS.swap(new, Ordering::AcqRel).as_ref() }
}

/// Font or colors of VT `vt` changed: tell its tty the size of its text and have it
/// drawn.
pub fn refresh(vt: u32) {
    if let Some((cols, rows)) = crate::vt_text_size(vt) {
        size_changed(vt, cols, rows);
        crate::vt_text_changed(vt);
        crate::draw_vt();
    }
}

/// `fbcon_cursor_noblink`.
static CURSOR_STEADY: AtomicBool = AtomicBool::new(false);
/// The cursor's timer runs.
static CURSOR_TIMER: AtomicBool = AtomicBool::new(false);
/// It is to start, once [`flush_cursor_wake`] can wake a task.
static CURSOR_WAKE: AtomicBool = AtomicBool::new(false);
/// Where the task of that timer waits while no cursor blinks.
pub static CURSOR_WAIT: WaitQueue = WaitQueue::new();

/// Whether `/sys/class/graphics/fbcon/cursor_blink` lets the cursor blink.
pub fn cursor_may_blink() -> bool {
    !CURSOR_STEADY.load(Ordering::Acquire)
}

/// Write `/sys/class/graphics/fbcon/cursor_blink`. A cursor that does not blink is on.
pub fn set_cursor_blink(on: bool) {
    CURSOR_STEADY.store(!on, Ordering::Release);
    crate::draw_vt();
}

/// Read it: -1 without a framebuffer console, else whether the timer runs.
pub fn cursor_blink() -> i32 {
    match crate::vt_text_size(crate::shown_vt().0) {
        Some(_) => i32::from(CURSOR_TIMER.load(Ordering::Acquire)),
        None => -1,
    }
}

/// The console's timer runs from now on, or not.
pub fn set_cursor_timer(on: bool) {
    CURSOR_TIMER.store(on, Ordering::Release);
}

/// A cursor that blinks was drawn: have the timer run. This may be the output of any code
/// at all, so nobody is woken here.
pub fn want_cursor_timer() {
    if !CURSOR_TIMER.load(Ordering::Acquire) {
        CURSOR_WAKE.store(true, Ordering::Release);
    }
}

pub(crate) fn flush_cursor_wake() {
    if CURSOR_WAKE.load(Ordering::Acquire) && CURSOR_WAKE.swap(false, Ordering::AcqRel) {
        CURSOR_WAIT.wake(1);
    }
}

/// The selection on the screen of a VT, for `TIOCLINUX`. The first argument is a VT that
/// has a screen. None of them draws.
#[derive(Debug)]
pub struct VtSelectOps {
    /// `highlight`: show these cells with their colors exchanged, and those shown so
    /// before as they are. Output to the VT and a switch end it.
    pub select: fn(u32, Range<usize>),
    /// `highlight_pointer`: show the pointer in this cell, or nowhere.
    pub point: fn(u32, Option<usize>),
    /// `inverse_translate`: for each glyph the byte that shows it in the VT's character
    /// set, and the bits of a cell that are the glyph.
    pub bytes: fn(u32) -> Option<(Vec<u8>, u16)>,
    /// `vc_report_mouse`, `vc_bracketed_paste`.
    pub modes: fn(u32) -> (u8, bool),
}

static SELECT_OPS: AtomicPtr<VtSelectOps> = AtomicPtr::new(core::ptr::null_mut());

/// Install the framebuffer console's [`VtSelectOps`].
pub fn set_select_ops(ops: &'static VtSelectOps) {
    SELECT_OPS.store(core::ptr::from_ref(ops).cast_mut(), Ordering::Release);
}

/// The installed [`VtSelectOps`].
pub fn select_ops() -> Option<&'static VtSelectOps> {
    // SAFETY: null, or stored from a `&'static VtSelectOps` by `set_select_ops`; nothing
    // writes through it.
    unsafe { SELECT_OPS.load(Ordering::Acquire).as_ref() }
}

/// Replace the installed [`VtSelectOps`] and return the previous ones. Test-only.
#[doc(hidden)]
pub fn __test_swap_select_ops(ops: Option<&'static VtSelectOps>) -> Option<&'static VtSelectOps> {
    let new = ops.map_or(core::ptr::null_mut(), |ops| {
        core::ptr::from_ref(ops).cast_mut()
    });
    // SAFETY: as in `select_ops`.
    unsafe { SELECT_OPS.swap(new, Ordering::AcqRel).as_ref() }
}

/// `kmsg_con`: the VT that kernel messages go to, 0 for the one in the foreground.
static KMSG_VT: AtomicU32 = AtomicU32::new(0);

/// `vt_get_kmsg_redirect`. While there is no such VT, it is the one in the foreground.
pub fn kmsg_vt() -> u32 {
    KMSG_VT.load(Ordering::Acquire)
}

/// `vt_kmsg_redirect`.
pub fn set_kmsg_vt(vt: u32) {
    KMSG_VT.store(vt, Ordering::Release);
}

/// `console_blanked`: the console shows an empty screen.
static BLANKED: AtomicBool = AtomicBool::new(false);

pub fn blanked() -> bool {
    BLANKED.load(Ordering::Acquire)
}

/// `con_blank`: the console shows an empty screen or the text from the next draw on.
pub fn set_blanked(on: bool) {
    BLANKED.store(on, Ordering::Release);
}

/// Have the console draw what changed. Called with no lock held.
pub fn redraw() {
    crate::draw_vt();
}
