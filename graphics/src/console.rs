// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Framebuffer-backed text console.
//!
//! `FbConsole` wraps a `Framebuffer` with a glyph-grid cursor. It
//! exposes `write_bytes` which: draws each printable byte as an
//! 8×8 glyph at the cursor, advances the cursor, handles `\n` and
//! `\r`, and scrolls the visible area up by one row when the cursor
//! falls off the bottom.
//!
//! Scroll shifts the character grid in RAM and paints changed cells only.
//! It never reads pixels from device memory. Palette changes and external
//! drawing through `fb_mut` force the next scroll to repaint every cell.

use core::fmt;

use alloc::vec;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::{font8x8, Framebuffer, Pixel32};

const GLYPH_W: u32 = 8;
const GLYPH_H: u32 = 8;
/// Vertical offset from the top of the framebuffer to the first
/// glyph row. The top 32 px are the build stripe + beacon row,
/// painted by `narf_memory::beacon`. The console below the offset
/// stays free for text. Without this offset, beacons overwrite
/// the first text row constantly and the boot log looks blank.
const TOP_PX_OFFSET: u32 = 32;
/// Height of the band above the first text row (see `TOP_PX_OFFSET`).
/// A header pinned with [`FbConsole::set_reserved`] extends below it.
pub const TOP_BAND_PX: u32 = TOP_PX_OFFSET;

/// Bottom band kept free of console text for a fixed panel that some
/// other painter owns (the `narf-fb` status panel), as `(px, min_width)`.
/// Applied by every console installed after it is set, and to the one
/// already installed. `min_width` mirrors the panel's own "too narrow to
/// paint" cut-off, so a console the panel never paints over keeps its
/// whole height. Packed into one atomic: `px << 16 | min_width`.
static RESERVED_FOOTER: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[derive(Debug)]
pub struct FbConsole {
    fb: Framebuffer,
    cols: u32,
    rows: u32,
    /// Cursor in glyph-cell coordinates (col, row).
    cur_col: u32,
    cur_row: u32,
    pub fg: Pixel32,
    pub bg: Pixel32,
    /// Glyph character shadow — `cols * rows` bytes, ASCII per cell.
    /// 0x00 means "no glyph" (clear cell, background colour).
    /// Scroll compares adjacent rows here before writing device memory.
    chars: Vec<u8>,
    scroll_palette: (Pixel32, Pixel32),
    repaint_scroll: bool,
    /// Extra pixels below the `TOP_PX_OFFSET` band pinned for a header
    /// (the end-of-boot splash's title bar + sloth row). Text never
    /// scrolls into it.
    header_px: u32,
    /// Pixels at the bottom of the framebuffer kept free of text (the
    /// status panel). Text never scrolls into it.
    footer_px: u32,
}

impl FbConsole {
    /// Wrap a framebuffer. The console paints a `bg`-coloured
    /// background and starts the cursor at (0, 0).
    pub fn new(mut fb: Framebuffer, fg: Pixel32, bg: Pixel32) -> Self {
        let cols = fb.width / GLYPH_W;
        // Reserve the top TOP_PX_OFFSET px for the beacon strip;
        // text rows operate below that band only.
        let rows = (fb.height.saturating_sub(TOP_PX_OFFSET)) / GLYPH_H;
        // Clear ONLY the text region — the top band (build stripe
        // + beacons) was painted by the boot path before this
        // console got installed and contains useful diagnostic
        // state. A full `fb.clear(bg)` would wipe all of it.
        let text_h = rows * GLYPH_H;
        fb.fill_rect(0, TOP_PX_OFFSET, fb.width, text_h, bg);
        let chars = vec![0u8; (cols * rows) as usize];
        Self {
            fb,
            cols,
            rows,
            cur_col: 0,
            cur_row: 0,
            fg,
            bg,
            chars,
            scroll_palette: (fg, bg),
            repaint_scroll: false,
            header_px: 0,
            footer_px: 0,
        }
    }

    /// Top of the text region: the beacon band plus any pinned header.
    fn text_top(&self) -> u32 {
        TOP_PX_OFFSET + self.header_px
    }

    /// Pin `header_px` pixels below the top band and keep `footer_px`
    /// pixels at the bottom free of text, shrinking the text grid to
    /// fit between them. The newest text is kept: rows that no longer
    /// fit fall off the top, as if they had scrolled away. The new text
    /// region is repainted from the grid; any band the console gives up
    /// is cleared to the background once, and is the caller's to paint
    /// from then on. Returns the new `(cols, rows)`.
    ///
    /// A request that would leave no text row is clamped so at least
    /// one row survives: a console the caller can't see at all would
    /// silently swallow the boot log.
    pub fn set_reserved(&mut self, header_px: u32, footer_px: u32) -> (u32, u32) {
        let usable = self.fb.height.saturating_sub(TOP_PX_OFFSET);
        let (header_px, footer_px) = if header_px.saturating_add(footer_px) + GLYPH_H > usable {
            // Drop the footer first (it is a convenience for a panel
            // that repaints anyway), then trim the header.
            let header_px = header_px.min(usable.saturating_sub(GLYPH_H));
            (header_px, 0)
        } else {
            (header_px, footer_px)
        };
        let new_rows = (usable - header_px - footer_px) / GLYPH_H;
        let old_top = self.text_top();
        let old_bottom = old_top + self.rows * GLYPH_H;
        let cols = self.cols as usize;
        // Keep the newest rows (those up to and including the cursor's).
        let used = if self.rows == 0 { 0 } else { self.cur_row + 1 };
        let keep = used.min(new_rows);
        let first = (used - keep) as usize;
        let mut chars = vec![0u8; cols * new_rows as usize];
        let src = &self.chars[first * cols..(first + keep as usize) * cols];
        chars[..src.len()].copy_from_slice(src);
        self.chars = chars;
        self.rows = new_rows;
        self.header_px = header_px;
        self.footer_px = footer_px;
        self.cur_row = keep.saturating_sub(1);
        if keep == 0 {
            self.cur_col = 0;
        }
        // Clear what the old text region covered outside the new one,
        // then redraw the new region from the grid.
        let new_top = self.text_top();
        let new_bottom = new_top + self.rows * GLYPH_H;
        if old_top < new_top {
            let h = new_top.min(old_bottom).saturating_sub(old_top);
            self.fb.fill_rect(0, old_top, self.fb.width, h, self.bg);
        }
        if old_bottom > new_bottom {
            let y = new_bottom.max(old_top);
            self.fb
                .fill_rect(0, y, self.fb.width, old_bottom - y, self.bg);
        }
        self.repaint_all();
        (self.cols, self.rows)
    }

    /// Pixels pinned for a header below the top band.
    pub fn header_px(&self) -> u32 {
        self.header_px
    }

    /// Pixels kept free of text at the bottom.
    pub fn footer_px(&self) -> u32 {
        self.footer_px
    }

    /// Footer this console should keep for the globally registered
    /// bottom panel (see [`reserve_footer`]): `0` when none is
    /// registered or the framebuffer is narrower than the panel paints.
    fn registered_footer(&self) -> u32 {
        let v = RESERVED_FOOTER.load(core::sync::atomic::Ordering::Acquire);
        let (px, min_width) = (v >> 16, v & 0xFFFF);
        if px == 0 || self.fb.width < min_width {
            0
        } else {
            px
        }
    }

    pub fn cols(&self) -> u32 {
        self.cols
    }
    pub fn rows(&self) -> u32 {
        self.rows
    }
    pub fn cursor(&self) -> (u32, u32) {
        (self.cur_col, self.cur_row)
    }
    /// Borrow the underlying framebuffer mutably. Used by the splash
    /// composer to draw a title bar background underneath the text
    /// the console will paint over the top.
    pub fn fb_mut(&mut self) -> &mut crate::Framebuffer {
        self.repaint_scroll = true;
        &mut self.fb
    }
    /// Reset the cursor to the top-left without clearing the FB.
    pub fn home(&mut self) {
        self.cur_col = 0;
        self.cur_row = 0;
    }
    /// Clear + reset cursor.
    pub fn reset_with_bg(&mut self, bg: crate::Pixel32) {
        self.bg = bg;
        self.fb.clear(bg);
        self.repaint_scroll = true;
        self.cur_col = 0;
        self.cur_row = 0;
    }

    /// Write a single byte, handling control characters and wrap.
    pub fn write_byte(&mut self, b: u8) {
        // Remember even a temporary palette change: a caller may draw with
        // a different colour, then restore the old palette before scrolling.
        self.repaint_scroll |= self.scroll_palette != (self.fg, self.bg);
        match b {
            b'\n' => self.newline(),
            b'\r' => {
                self.cur_col = 0;
            }
            b'\t' => {
                // Advance to next 8-cell tab stop.
                let next = (self.cur_col + 8) & !7;
                while self.cur_col < next.min(self.cols) {
                    self.write_byte(b' ');
                }
            }
            // Backspace — useful for shells later.
            0x08 => {
                if self.cur_col > 0 {
                    self.cur_col -= 1;
                    let x = self.cur_col * GLYPH_W;
                    let y = self.text_top() + self.cur_row * GLYPH_H;
                    self.fb.fill_rect(x, y, GLYPH_W, GLYPH_H, self.bg);
                    let idx = (self.cur_row * self.cols + self.cur_col) as usize;
                    if let Some(c) = self.chars.get_mut(idx) {
                        *c = 0;
                    }
                }
            }
            _ => {
                if self.cur_col >= self.cols {
                    self.newline();
                }
                let x = self.cur_col * GLYPH_W;
                let y = self.text_top() + self.cur_row * GLYPH_H;
                let g = font8x8::lookup(b);
                self.fb.draw_glyph_8x8(x, y, &g, self.fg, self.bg);
                let idx = (self.cur_row * self.cols + self.cur_col) as usize;
                if let Some(c) = self.chars.get_mut(idx) {
                    *c = b;
                }
                self.cur_col += 1;
            }
        }
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_byte(b);
        }
    }
}

impl fmt::Write for FbConsole {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_bytes(s.as_bytes());
        Ok(())
    }
}

impl FbConsole {
    fn newline(&mut self) {
        self.cur_col = 0;
        if self.rows == 0 {
            return;
        }
        if self.cur_row + 1 >= self.rows {
            // Screen full — scroll up one glyph row. The previous
            // wrap-to-row-0 behaviour was cheap but unreadable on
            // real-HW boot ("newest line is somewhere on screen
            // depending on where the cursor was at wrap time").
            //
            // Compare character rows in RAM before painting. Repainting
            // every blank cell of a 4K screen for each boot-log newline
            // makes console output itself a substantial synchronous wait.
            self.scroll_up_one_row();
            // cur_row stays at rows-1; cursor returns to bottom-
            // left for the next line.
        } else {
            self.cur_row += 1;
            // Clear the row we're about to write to so old text
            // doesn't bleed through.
            let y = self.text_top() + self.cur_row * GLYPH_H;
            self.fb.fill_rect(0, y, self.fb.width, GLYPH_H, self.bg);
        }
    }

    /// Scroll from the RAM character grid, without device-memory reads or
    /// writes to cells whose rendered contents remain the same.
    fn scroll_up_one_row(&mut self) {
        self.scroll_up_one_row_with(Self::paint_cell);
    }

    // The paint callback lets tests count actual cell redraws without adding
    // counters or hooks to the production console. Production monomorphizes
    // this with the direct framebuffer painter above.
    fn scroll_up_one_row_with(
        &mut self,
        mut paint: impl FnMut(&mut Framebuffer, u32, u32, u8, Pixel32, Pixel32),
    ) {
        if self.rows == 0 {
            return;
        }
        let cols = self.cols as usize;
        let rows = self.rows as usize;
        let repaint = self.repaint_scroll || self.scroll_palette != (self.fg, self.bg);
        let top = self.text_top();
        for row in 0..rows {
            let y = top + (row as u32) * GLYPH_H;
            for col in 0..cols {
                let x = (col as u32) * GLYPH_W;
                let idx = row * cols + col;
                let old = self.chars[idx];
                // Traverse top to bottom: the source row has not moved yet.
                let next = if row + 1 < rows {
                    self.chars[idx + cols]
                } else {
                    0
                };
                let blank = |b| b == 0 || b == b' ';
                if repaint || !(old == next || (blank(old) && blank(next))) {
                    paint(&mut self.fb, x, y, next, self.fg, self.bg);
                }
                self.chars[idx] = next;
            }
        }
        self.scroll_palette = (self.fg, self.bg);
        self.repaint_scroll = false;
        // Cursor lands at the (now-cleared) bottom row.
        self.cur_row = self.rows - 1;
    }

    /// Repaint every cell of the text region from the RAM character grid,
    /// without scrolling or moving the cursor. The grid is the source of
    /// truth for what the text console should show; the physical pixels
    /// may have diverged while another scanout owner held the framebuffer
    /// (a DRM master compositor draws over it, and the console hook is
    /// detached for the whole time it owns the scanout). A VT switch that
    /// only flips state and waits for new output leaves the old owner's
    /// pixels on screen as ghost text — this is the repaint that removes
    /// them. Also clears a pending `repaint_scroll` and re-syncs the
    /// scroll palette, since every cell was just painted with the current
    /// palette. Linux `complete_change_console` redraws the new console's
    /// screen the same way (`redraw_screen`); NARF's VTs share one grid,
    /// so the repaint redraws that grid.
    pub fn repaint_all(&mut self) {
        self.repaint_all_with(Self::paint_cell);
    }

    // The paint callback lets tests count actual cell redraws without adding
    // counters or hooks to the production console. Production monomorphizes
    // this with the direct framebuffer painter above.
    fn repaint_all_with(
        &mut self,
        mut paint: impl FnMut(&mut Framebuffer, u32, u32, u8, Pixel32, Pixel32),
    ) {
        let cols = self.cols as usize;
        let rows = self.rows as usize;
        let top = self.text_top();
        for row in 0..rows {
            let y = top + (row as u32) * GLYPH_H;
            for col in 0..cols {
                let x = (col as u32) * GLYPH_W;
                paint(
                    &mut self.fb,
                    x,
                    y,
                    self.chars[row * cols + col],
                    self.fg,
                    self.bg,
                );
            }
        }
        self.scroll_palette = (self.fg, self.bg);
        self.repaint_scroll = false;
    }

    fn paint_cell(fb: &mut Framebuffer, x: u32, y: u32, b: u8, fg: Pixel32, bg: Pixel32) {
        if b == 0 || b == b' ' {
            fb.fill_rect(x, y, GLYPH_W, GLYPH_H, bg);
        } else {
            fb.draw_glyph_8x8(x, y, &font8x8::lookup(b), fg, bg);
        }
    }
}

mod scroll_tests;

/// Process-wide console writer registered by the boot path. Held
/// behind a coarse IRQ-safe lock so `console::write_str` can fan
/// out to it without re-entry hazards.
pub static GLOBAL_FB_CONSOLE: IrqSafeSpinLock<Option<FbConsole>> = IrqSafeSpinLock::new(None);
/// Shared monotonic boot framebuffer publication gate. A closed gate never
/// reopens, and withdrawal never erases its registration history.
#[derive(Debug)]
pub struct BootFramebufferAdmission {
    ever: bool,
    closed: bool,
}
impl BootFramebufferAdmission {
    pub const fn new() -> Self {
        Self {
            ever: false,
            closed: false,
        }
    }
    pub fn is_closed(&self) -> bool {
        self.closed
    }
    pub fn publish(&mut self) -> bool {
        if self.closed {
            return false;
        }
        self.ever = true;
        true
    }
    pub fn close_if_never(&mut self, clear: bool) -> bool {
        if self.closed {
            return true;
        }
        if self.ever || !clear {
            return false;
        }
        self.closed = true;
        true
    }
}
impl Default for BootFramebufferAdmission {
    fn default() -> Self {
        Self::new()
    }
}
static BOOT_CONSOLE_ADMISSION: IrqSafeSpinLock<BootFramebufferAdmission> =
    IrqSafeSpinLock::new(BootFramebufferAdmission::new());
/// One-way serial-boot exclusion, serialized with console publication. It
/// succeeds only before any framebuffer console was ever installed.
pub fn close_boot_framebuffer_console() -> bool {
    let mut admission = BOOT_CONSOLE_ADMISSION.lock();
    admission.close_if_never(GLOBAL_FB_CONSOLE.lock().is_none())
}

/// True iff a global FbConsole is currently installed. Used by
/// `frame::bare_main`'s Late `fb-console-install` initcall to avoid
/// re-installing on top of a working early-install (which would
/// clear the FB, wiping all the boot output above the FB-console
/// area — beacons, build stripe, and the kernel init log).
pub fn is_installed() -> bool {
    GLOBAL_FB_CONSOLE.lock().is_some()
}

/// Install a framebuffer console; subsequent calls to `write_str`
/// (via the hook below) will mirror kernel logs onto it. If a
/// console is already installed, the new one replaces it.
///
/// The console's text grid is published to `narf_console`, which passes it
/// on to the console tty's `TIOCGWINSZ` (Linux: `vc_do_resize` →
/// `tty_do_resize`). That happens after the lock is dropped: the grid hook
/// may signal the tty's foreground process group.
///
/// Returns the installed text grid as `(cols, rows)`, after any footer
/// registered with [`reserve_footer`] was applied, or `None` when the
/// boot console was already closed and nothing was installed.
pub fn install_fb_console(mut c: FbConsole) -> Option<(u32, u32)> {
    let footer = c.registered_footer();
    if footer != c.footer_px() {
        c.set_reserved(c.header_px(), footer);
    }
    let (cols, rows) = (c.cols(), c.rows());
    {
        let mut admission = BOOT_CONSOLE_ADMISSION.lock();
        if !admission.publish() {
            return None;
        }
        *GLOBAL_FB_CONSOLE.lock() = Some(c);
    }
    narf_console::set_text_grid(cols, rows);
    Some((cols, rows))
}

/// Rebase the installed FbConsole's underlying pixel buffer in
/// place. Used by `frame::bare_main`'s Stage::Late
/// `fb-wc-remap` initcall — after ioremap-WC produces a fresh
/// write-combining virt for the framebuffer, this points the
/// existing FbConsole at the new mapping so subsequent text
/// writes get burst-transactioned instead of crawling through
/// uncached MMIO. Preserves cursor position + scrollback (the
/// pre-existing pixels at the old virt remain but are no longer
/// reached by FbConsole).
///
/// No-op if no FbConsole is installed.
///
/// # Safety
/// `new_base` must point at a writable mapping of at least
/// `stride * height * 4` bytes for the active console; the new
/// mapping must outlive the console.
pub unsafe fn rebase_installed(new_base: *mut u32) {
    let mut g = GLOBAL_FB_CONSOLE.lock();
    if let Some(c) = g.as_mut() {
        // SAFETY: forwarding caller's contract; Framebuffer's
        // `set_base` does the same mapping-lifetime check.
        // SAFETY: Valid memory or trusted environment
        unsafe { c.fb.set_base(new_base) };
    }
}

/// Repaint the installed framebuffer console's whole text region from its
/// character grid (see [`FbConsole::repaint_all`]). Installed as the
/// VT-switch hook by the boot path: a completed VT switch calls this with
/// the newly active VT, so the text console's grid is redrawn over
/// whatever the previous scanout owner left in the pixels.
///
/// A header pinned by the end-of-boot splash is repainted with it.
///
/// No-op if no FbConsole is installed.
pub fn repaint_installed(_vt: u32) {
    let mut g = GLOBAL_FB_CONSOLE.lock();
    if let Some(c) = g.as_mut() {
        c.repaint_all();
        // The header band above the text region was drawn over too.
        if c.header_px > 0 {
            let height = TOP_PX_OFFSET + c.header_px;
            crate::splash::repaint_pinned(&mut c.fb, height);
        }
    }
}

/// Register a bottom panel `px` pixels tall that another painter owns
/// (the `narf-fb` status panel) and keep console text out of it: the
/// installed console shrinks now, and every console installed later
/// starts shrunk. `min_width` is the narrowest framebuffer the panel
/// paints on; narrower consoles keep their full height. `px` and
/// `min_width` saturate at 65535.
///
/// Without this the console's last rows and the panel share the
/// bottom of the screen, and once the boot log reaches them each
/// repaint of one overwrites the other.
pub fn reserve_footer(px: u32, min_width: u32) {
    let packed = (px.min(0xFFFF) << 16) | min_width.min(0xFFFF);
    RESERVED_FOOTER.store(packed, core::sync::atomic::Ordering::Release);
    let grid = {
        let mut g = GLOBAL_FB_CONSOLE.lock();
        g.as_mut().and_then(|c| {
            let footer = c.registered_footer();
            (footer != c.footer_px()).then(|| c.set_reserved(c.header_px(), footer))
        })
    };
    if let Some((cols, rows)) = grid {
        narf_console::set_text_grid(cols, rows);
    }
}

/// Hook for `narf-console` / kernel-log fan-out. Bytes go through
/// the same path as a serial write — no formatting on this side.
///
/// A dying CPU writes the panic report here and cannot wait for good: the
/// console's holder may be a CPU it stopped, or the drawing it interrupted.
/// It tries for a moment, then leaves the screen as it is.
pub fn write_bytes(bytes: &[u8]) {
    /// A few milliseconds: a CPU that still runs has drawn its line by then.
    const DYING_TRIES: u32 = 1 << 16;
    let mut g = if narf_console::may_not_wait() {
        (0..DYING_TRIES).find_map(|_| {
            core::hint::spin_loop();
            GLOBAL_FB_CONSOLE.try_lock()
        })
    } else {
        Some(GLOBAL_FB_CONSOLE.lock())
    };
    if let Some(c) = g.as_deref_mut().and_then(Option::as_mut) {
        c.write_bytes(bytes);
    }
}

/// Test-only: tear down the global console.
#[doc(hidden)]
pub fn __reset_for_test() {
    *GLOBAL_FB_CONSOLE.lock() = None;
    narf_console::set_text_grid(0, 0);
}
