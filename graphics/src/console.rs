// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Framebuffer-backed text console: the screens of the virtual terminals
//! ([`crate::vt::vc::Vc`]) and the framebuffer that one of them is on.
//!
//! Output only changes the cells of a screen, in memory, under the console's lock.
//! What is on the framebuffer is brought in line with them afterwards, by [`draw`], a
//! small piece under the lock at a time. It draws the cells that differ from what it
//! drew there last, so a scroll costs the characters that moved, and it never reads
//! pixels from device memory. A repaint ([`FbConsole::repaint_all`]) forgets what was
//! drawn.
//!
//! Linux ref: `drivers/video/fbdev/core/fbcon.c`, `drivers/tty/vt/vt.c`.

use core::fmt;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_console::vt::VtEvent;
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

use crate::vt::font::Font;
use crate::vt::unimap::UniMap;
use crate::vt::vc::{Palette, Vc, PALETTE};
use crate::{Framebuffer, Pixel32};

pub mod cursor;
mod draw;
mod font;
mod select;
mod tests;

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

/// VT numbers go from 1 to 63 (`MAX_NR_CONSOLES`).
const VT_SLOTS: usize = 64;

/// The most cells of a screen: `vc_do_resize` gives them at most `KMALLOC_MAX_SIZE`
/// bytes, 4 MiB, two for each.
const MAX_CELLS: u32 = 2 << 20;

/// Whether the text of a VT can have `cols` columns and `rows` rows.
fn size_allowed(cols: u32, rows: u32) -> bool {
    let cells = cols.checked_mul(rows);
    cells.is_some_and(|cells| (1..=MAX_CELLS).contains(&cells))
}

/// The screen of a VT, and what of it is on the framebuffer.
#[derive(Debug)]
struct Screen {
    vc: Vc,
    /// What was drawn last in the place of each cell ([`draw::key`]) while the VT is
    /// shown.
    drawn: Vec<u32>,
}

impl Screen {
    /// Allocates.
    fn new(vc: Vc) -> Box<Self> {
        let drawn = vec![draw::NOTHING; vc.cells().len()];
        Box::new(Self { vc, drawn })
    }

    /// The size of the screen changed, or nothing is known of the framebuffer. Allocates
    /// for a larger screen.
    fn forget_drawn(&mut self) {
        self.drawn.clear();
        self.drawn.resize(self.vc.cells().len(), draw::NOTHING);
        self.vc.touch(0..self.vc.size().1);
    }
}

#[derive(Debug)]
pub struct FbConsole {
    fb: Framebuffer,
    /// The VT that is shown. It has a screen.
    vt: u32,
    /// The screens, by VT number; `None` for a VT that has had no output and has never
    /// been shown.
    screens: Vec<Option<Box<Screen>>>,
    /// The colors that a new VT starts with (`default_red` and the others).
    palette: Palette,
    /// Off for as long as a display driver has the framebuffer ([`set_painting`]).
    painting: bool,
    /// Extra pixels below the `TOP_PX_OFFSET` band pinned for a header
    /// (the end-of-boot splash's title bar + sloth row). Text never
    /// scrolls into it.
    header_px: u32,
    /// Pixels at the bottom of the framebuffer kept free of text (the
    /// status panel). Text never scrolls into it.
    footer_px: u32,
    progress: draw::Progress,
    selection: select::Selection,
}

impl FbConsole {
    /// Wrap a framebuffer. The console paints a `bg`-coloured
    /// background and starts the cursor of VT 1 at (0, 0). `fg` and `bg` are the colors
    /// 7 and 0 of its palette, those of plain text; the others are Linux's.
    pub fn new(mut fb: Framebuffer, fg: Pixel32, bg: Pixel32) -> Self {
        let mut palette = PALETTE;
        for (color, pixel) in [(0, bg), (7, fg)] {
            let [_, r, g, b] = pixel.raw().to_be_bytes();
            palette[color] = [r, g, b];
        }
        let font = Font::built_in();
        // Clear ONLY the text region — the top band (build stripe
        // + beacons) was painted by the boot path before this
        // console got installed and contains useful diagnostic
        // state. A full `fb.clear(bg)` would wipe all of it.
        let text_h = fb.height.saturating_sub(TOP_PX_OFFSET);
        fb.fill_rect(0, TOP_PX_OFFSET, fb.width, text_h, bg);
        let mut console = Self {
            fb,
            vt: 1,
            screens: core::iter::repeat_with(|| None).take(VT_SLOTS).collect(),
            palette,
            painting: true,
            header_px: 0,
            footer_px: 0,
            progress: draw::Progress::default(),
            selection: select::Selection::default(),
        };
        let (cols, rows) = console.grid(&font);
        let map = Arc::new(UniMap::code_page_437());
        let vc = Vc::new(cols, rows, Arc::new(font), map, palette);
        console.screens[1] = Some(Screen::new(vc));
        console
    }

    /// Top of the text region: the beacon band plus any pinned header.
    fn text_top(&self) -> u32 {
        TOP_PX_OFFSET + self.header_px
    }

    /// How high the text region is.
    fn text_height(&self) -> u32 {
        self.fb
            .height
            .saturating_sub(self.text_top() + self.footer_px)
    }

    /// Columns and rows of `font` that the text region has room for; 0 for none.
    fn grid(&self, font: &Font) -> (u32, u32) {
        (
            self.fb.width / font.width(),
            self.text_height() / font.height(),
        )
    }

    /// The screen that is shown.
    fn shown(&self) -> Option<&Screen> {
        self.screens.get(self.vt as usize)?.as_deref()
    }
    fn shown_mut(&mut self) -> Option<&mut Screen> {
        self.screens.get_mut(self.vt as usize)?.as_deref_mut()
    }
    fn screen(&self, vt: u32) -> Option<&Screen> {
        self.screens.get(vt as usize)?.as_deref()
    }
    fn screen_mut(&mut self, vt: u32) -> Option<&mut Screen> {
        self.screens.get_mut(vt as usize)?.as_deref_mut()
    }

    /// Give every VT as many columns and rows as its font has room for, and keep the
    /// newest text (`fbcon_set_all_vcs`). Allocates.
    fn refit_screens(&mut self) {
        self.drop_selection();
        for vt in 0..self.screens.len() {
            let Some(font) = self.screens[vt].as_ref().map(|s| s.vc.font().clone()) else {
                continue;
            };
            let (cols, rows) = self.grid(&font);
            if let Some(screen) = self.screens[vt].as_mut() {
                screen.vc.refit_newest(cols, rows);
                screen.forget_drawn();
            }
        }
    }

    /// Pin `header_px` pixels below the top band and keep `footer_px`
    /// pixels at the bottom free of text, shrinking the text grid to
    /// fit between them. The newest text is kept: rows that no longer
    /// fit fall off the top, as if they had scrolled away. All of the new
    /// text region is drawn with the next [`draw`]; any band the console
    /// gives up is cleared to the background once, and is the caller's to
    /// paint from then on. Returns the new `(cols, rows)`.
    ///
    /// A request that would leave no text row is clamped so at least
    /// one row survives: a console the caller can't see at all would
    /// silently swallow the boot log.
    pub fn set_reserved(&mut self, header_px: u32, footer_px: u32) -> (u32, u32) {
        let usable = self.fb.height.saturating_sub(TOP_PX_OFFSET);
        let line = self.shown().map_or(8, |s| s.vc.font().height());
        let (header_px, footer_px) = if header_px.saturating_add(footer_px) + line > usable {
            // Drop the footer first (it is a convenience for a panel
            // that repaints anyway), then trim the header.
            (header_px.min(usable.saturating_sub(line)), 0)
        } else {
            (header_px, footer_px)
        };
        let (old_top, old_bottom) = (self.text_top(), self.text_top() + self.text_height());
        self.header_px = header_px;
        self.footer_px = footer_px;
        self.refit_screens();
        let (top, bottom) = (self.text_top(), self.text_top() + self.text_height());
        if self.painting {
            let (width, bg) = (self.fb.width, self.background());
            let above = top.min(old_bottom).saturating_sub(old_top);
            self.fb.fill_rect(0, old_top, width, above, bg);
            let below = old_bottom.saturating_sub(bottom.max(old_top));
            self.fb.fill_rect(0, bottom.max(old_top), width, below, bg);
        }
        self.progress.margins = Some(0);
        (self.cols(), self.rows())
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

    /// The size of the text of the VT that is shown, nothing if the framebuffer has no
    /// room for a character.
    fn size(&self) -> (u32, u32) {
        let Some(vc) = self.shown().map(|s| &s.vc) else {
            return (0, 0);
        };
        let (cols, rows) = self.grid(vc.font());
        if cols == 0 || rows == 0 {
            (0, 0)
        } else {
            vc.size()
        }
    }

    pub fn cols(&self) -> u32 {
        self.size().0
    }
    pub fn rows(&self) -> u32 {
        self.size().1
    }
    /// Whether the console draws what is written.
    pub fn painting(&self) -> bool {
        self.painting
    }
    /// Column and row of the next character of the shown VT; the column after the last
    /// one if that goes to the next row.
    pub fn cursor(&self) -> (u32, u32) {
        let Some(vc) = self.shown().map(|s| &s.vc) else {
            return (0, 0);
        };
        let (x, y) = vc.cursor();
        (x + u32::from(vc.wraps_next()), y)
    }
    /// Borrow the underlying framebuffer mutably. Used by the splash
    /// composer to draw a title bar background underneath the text
    /// the console will paint over the top.
    pub fn fb_mut(&mut self) -> &mut crate::Framebuffer {
        self.forget_drawn();
        &mut self.fb
    }

    /// Something else drew on the framebuffer: whatever is drawn next draws all.
    fn forget_drawn(&mut self) {
        if let Some(screen) = self.shown_mut() {
            screen.forget_drawn();
        }
        self.progress.cursor = None;
    }

    /// Write kernel text to the shown VT ([`Vc::print`]) and draw it.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.print(self.vt, bytes);
        self.draw_all();
    }

    fn print(&mut self, vt: u32, bytes: &[u8]) {
        self.clear_selection(vt);
        if let Some(screen) = self.screen_mut(vt) {
            screen.vc.print(bytes);
        }
    }

    /// The VT that kernel messages go to: the shown one, or the one they are redirected
    /// to if there is such a VT.
    fn kmsg_target(&self) -> u32 {
        let vt = narf_console::vt::kmsg_vt();
        if self.screen(vt).is_some() {
            vt
        } else {
            self.vt
        }
    }

    /// Whether VT `vt` can have a screen and has none yet.
    fn lacks_screen(&self, vt: u32) -> bool {
        vt != 0 && self.screens.get(vt as usize).is_some_and(Option::is_none)
    }

    /// The font and the map of a new VT, which are those of the shown one, and its size
    /// (`fbcon_init`).
    fn new_screen_like(&self) -> Option<NewScreen> {
        let vc = &self.shown()?.vc;
        Some(NewScreen {
            size: self.grid(vc.font()),
            font: vc.font().clone(),
            map: vc.map().clone(),
            palette: self.palette,
        })
    }

    /// Make VT `vt` the one that is shown, with an empty screen if it has none, which
    /// allocates. Draws nothing.
    fn show(&mut self, vt: u32) {
        if vt == self.vt || vt == 0 || vt as usize >= self.screens.len() {
            return;
        }
        if self.lacks_screen(vt) {
            let Some(new) = self.new_screen_like() else {
                return;
            };
            self.screens[vt as usize] = Some(new.build());
        }
        self.clear_selection(self.vt);
        self.vt = vt;
        self.forget_drawn();
    }

    /// Catch up with the VT layer, which may have switched while this console
    /// was not installed.
    fn follow_vt(&mut self) {
        self.show(narf_console::shown_vt().0);
    }

    /// Take over the screens of `old`, a console of another size (`vc_do_resize`): of
    /// each the rows that fit, as wide as fits, and those up to the cursor's before those
    /// at the top.
    fn adopt(&mut self, mut old: FbConsole) {
        if old.shown().is_none() {
            return;
        }
        old.drop_selection();
        self.screens = old.screens;
        self.vt = old.vt;
        self.palette = old.palette;
        self.painting = old.painting;
        self.refit_screens();
        self.progress.margins = Some(0);
    }

    /// `fbcon_resize`, `vc_do_resize`: `cols` columns and `rows` rows for the text of VT
    /// `vt`, 0 for as many as it has, in the top left of what the console has of the
    /// screen. `None` if there is no room for them, or they are too many. Allocates.
    fn resize(&mut self, vt: u32, cols: u32, rows: u32) -> Option<(u32, u32)> {
        let (font, size) = self
            .screen(vt)
            .map(|s| (s.vc.font().clone(), s.vc.size()))?;
        let or_same = |new: u32, old: u32| if new == 0 { old } else { new };
        let (cols, rows) = (or_same(cols, size.0), or_same(rows, size.1));
        let most = self.grid(&font);
        if cols > most.0 || rows > most.1 || !size_allowed(cols, rows) {
            return None;
        }
        let shown = vt == self.vt;
        self.clear_selection(vt);
        if let Some(screen) = self.screen_mut(vt).filter(|_| (cols, rows) != size) {
            screen.vc.resize(cols, rows);
            screen.forget_drawn();
            if shown {
                self.progress.margins = Some(0);
            }
        }
        Some((cols, rows))
    }
}

/// What a new screen is made of.
#[derive(Debug)]
struct NewScreen {
    size: (u32, u32),
    font: Arc<Font>,
    map: Arc<UniMap>,
    palette: Palette,
}

impl NewScreen {
    /// Allocates.
    fn build(self) -> Box<Screen> {
        let (cols, rows) = self.size;
        Screen::new(Vc::new(cols, rows, self.font, self.map, self.palette))
    }
}

impl fmt::Write for FbConsole {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_bytes(s.as_bytes());
        Ok(())
    }
}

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
/// (via the hooks of [`install_hooks`]) will mirror kernel logs onto it. If a
/// console is already installed, the new one replaces it and takes over the text
/// of every VT.
///
/// The console's text grid is published to `narf_console`, which passes it
/// on to the ttys of the VTs (Linux: `vc_do_resize` → `tty_do_resize`). That
/// happens after the lock is dropped: the grid hook may signal a tty's
/// foreground process group.
///
/// Returns the installed text grid as `(cols, rows)`, after any footer
/// registered with [`reserve_footer`] was applied, or `None` when the
/// boot console was already closed and nothing was installed.
pub fn install_fb_console(mut c: FbConsole) -> Option<(u32, u32)> {
    let footer = c.registered_footer();
    if footer != c.footer_px() {
        c.set_reserved(c.header_px(), footer);
    }
    {
        let mut admission = BOOT_CONSOLE_ADMISSION.lock();
        if !admission.publish() {
            return None;
        }
        let mut installed = GLOBAL_FB_CONSOLE.lock();
        if let Some(old) = installed.take() {
            c.adopt(old);
        }
        c.follow_vt();
        *installed = Some(c);
    }
    let grid = publish_sizes();
    draw();
    Some(grid)
}

/// Tell the ttys how large the text of the VTs is: that of the shown one, which a new VT
/// gets too, and then each one's own. Returns the former.
pub(crate) fn publish_sizes() -> (u32, u32) {
    let (grid, sizes) = {
        let g = GLOBAL_FB_CONSOLE.lock();
        let Some(c) = g.as_ref() else {
            return (0, 0);
        };
        let grid = c.size();
        let screens = c.screens.iter().enumerate();
        let sizes: Vec<(u32, (u32, u32))> = screens
            .filter_map(|(vt, screen)| Some((vt as u32, screen.as_ref()?.vc.size())))
            .filter(|_| grid != (0, 0))
            .collect();
        (grid, sizes)
    };
    narf_console::set_text_grid(grid.0, grid.1);
    for (vt, (cols, rows)) in sizes {
        narf_console::vt::size_changed(vt, cols, rows);
    }
    grid
}

/// Have the console output paths of `narf_console` use this console, from boot on.
pub fn install_hooks() {
    narf_console::set_fb_hook(print);
    narf_console::set_vt_switch_hook(repaint_installed);
    narf_console::set_vt_screen_hooks(prepare_vt, write_vt);
    narf_console::set_vt_text_ops(&VT_TEXT_OPS);
    narf_console::vt::set_font_ops(&font::FONT_OPS);
    narf_console::vt::set_select_ops(&select::SELECT_OPS);
}

/// Rebase the installed FbConsole's underlying pixel buffer in
/// place. Used by `frame::bare_main`'s Stage::Late
/// `fb-wc-remap` initcall — after ioremap-WC produces a fresh
/// write-combining virt for the framebuffer, this points the
/// existing FbConsole at the new mapping so subsequent text
/// writes get burst-transactioned instead of crawling through
/// uncached MMIO. The text and the pixels stay.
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

/// Put the text of the VT in the foreground (`narf_console::shown_vt`) on the
/// installed framebuffer console, and paint all of it. Installed as the VT-switch hook
/// by the boot path: a completed VT switch calls this, so the VT's text replaces the
/// previous one's and whatever the previous scanout owner left in the pixels.
/// Nothing is painted while the VT is in graphics mode.
///
/// A header pinned by the end-of-boot splash is repainted with it.
///
/// No-op if no FbConsole is installed.
pub fn repaint_installed(_vt: u32) {
    if let Some(c) = GLOBAL_FB_CONSOLE.lock().as_mut() {
        c.follow_vt();
        c.forget_drawn();
        if !c.painting || !narf_console::shown_vt().1 {
            return;
        }
        // A smaller grid (`VT_RESIZE`) does not cover all that was drawn over.
        c.progress.margins = Some(0);
        // The header band above the text region was drawn over too.
        if c.header_px > 0 && !narf_console::vt::blanked() {
            let height = TOP_PX_OFFSET + c.header_px;
            crate::splash::repaint_pinned(&mut c.fb, height);
        }
    }
    draw();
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
    let changed = {
        let mut g = GLOBAL_FB_CONSOLE.lock();
        g.as_mut().is_some_and(|c| {
            let footer = c.registered_footer();
            let changed = footer != c.footer_px();
            if changed {
                c.set_reserved(c.header_px(), footer);
            }
            changed
        })
    };
    if changed {
        publish_sizes();
    }
}

/// A display driver takes the pixels of the installed console away (`false`), or
/// gives them back (`true`). Meanwhile the console keeps the text of every VT
/// and touches no pixel; the caller has it painted afterwards
/// ([`repaint_installed`]). When this returns, no write from before it is still
/// drawing.
pub fn set_painting(on: bool) {
    if let Some(c) = GLOBAL_FB_CONSOLE.lock().as_mut() {
        c.painting = on;
        c.forget_drawn();
    }
}

/// Whether a console is installed and draws what is written.
pub fn is_painting() -> bool {
    GLOBAL_FB_CONSOLE
        .lock()
        .as_ref()
        .is_some_and(FbConsole::painting)
}

type Installed = IrqSafeSpinLockGuard<'static, Option<FbConsole>>;

/// The console for kernel text, and whether this CPU is dying.
///
/// A dying CPU writes the panic report here and cannot wait for good: the
/// console's holder may be a CPU it stopped, or the drawing it interrupted.
/// It tries for a moment, then leaves the screen as it is.
fn lock_for_print() -> (Option<Installed>, bool) {
    /// A few milliseconds: a CPU that still runs has drawn its piece by then.
    const DYING_TRIES: u32 = 1 << 16;
    if !narf_console::may_not_wait() {
        return (Some(GLOBAL_FB_CONSOLE.lock()), false);
    }
    let guard = (0..DYING_TRIES).find_map(|_| {
        core::hint::spin_loop();
        GLOBAL_FB_CONSOLE.try_lock()
    });
    (guard, true)
}

/// Hook for `narf-console` / kernel-log fan-out (`vt_console_print`): put `bytes` on the
/// screen of the VT that shows kernel messages, in memory. The caller has them drawn
/// ([`draw`]) once it holds no lock. Only a dying CPU draws here, and shows a screen that
/// was blank (`unblank_screen`).
pub fn print(bytes: &[u8]) {
    let (mut g, dying) = lock_for_print();
    let Some(c) = g.as_deref_mut().and_then(Option::as_mut) else {
        return;
    };
    if dying {
        c.print(c.kmsg_target(), bytes);
        narf_console::vt::set_blanked(false);
        // In graphics mode too: the report comes first.
        if narf_console::vt::has_framebuffer() {
            c.draw_all();
        }
        return;
    }
    // This may allocate the screen of a VT.
    c.follow_vt();
    c.print(c.kmsg_target(), bytes);
}

/// [`print`], and draw it.
pub fn write_bytes(bytes: &[u8]) {
    print(bytes);
    draw();
}

/// `narf_console`'s hook for the output of the tty of VT `vt` (`con_write`), in memory:
/// see [`Vc::write`]. Output for a VT that has no screen ([`prepare_vt`]) is lost.
pub fn write_vt(vt: u32, bytes: &[u8]) -> (usize, Option<VtEvent>) {
    let mut g = GLOBAL_FB_CONSOLE.lock();
    let Some(c) = g.as_mut() else {
        return (bytes.len(), None);
    };
    c.clear_selection(vt);
    match c.screen_mut(vt) {
        Some(screen) => screen.vc.write(bytes),
        None => (bytes.len(), None),
    }
}

/// Draw what changed on the installed console, a piece under its lock at a time. Between
/// two of them this CPU takes interrupts, or if the caller masked them, answers the
/// requests of others. Nothing is drawn while the VT is in graphics mode or a program has
/// the display (`fbcon_is_inactive`), and all of it once the program has given it back.
/// A dying CPU has drawn its text already ([`print`]).
pub fn draw() {
    if narf_console::may_not_wait() || !narf_console::vt::drawing() {
        return;
    }
    if let Some(c) = GLOBAL_FB_CONSOLE.lock().as_mut() {
        if narf_console::vt::take_returned() {
            c.forget_drawn();
            c.progress.margins = Some(0);
        }
        c.show_cursor();
        c.blank_bands();
    }
    draw_changed();
}

fn draw_changed() {
    while GLOBAL_FB_CONSOLE
        .lock()
        .as_mut()
        .is_some_and(|c| c.draw_piece())
    {
        narf_lib::sync::service_masked_work();
    }
}

/// `narf_console`'s hook that makes sure VT `vt` has a screen to write to. The
/// memory for it is allocated with no lock held.
pub fn prepare_vt(vt: u32) {
    let new = match GLOBAL_FB_CONSOLE.lock().as_ref() {
        Some(c) if c.lacks_screen(vt) => c.new_screen_like(),
        _ => return,
    };
    let Some(new) = new else {
        return;
    };
    let size = new.size;
    let screen = new.build();
    if let Some(c) = GLOBAL_FB_CONSOLE.lock().as_mut() {
        if c.lacks_screen(vt) {
            c.screens[vt as usize] = Some(screen);
        }
    }
    // Its tty may still have the size of a screen that was freed.
    narf_console::vt::size_changed(vt, size.0, size.1);
}

/// `narf_console`'s access to the text of the VTs.
pub static VT_TEXT_OPS: narf_console::VtTextOps = narf_console::VtTextOps {
    size: |vt| {
        let g = GLOBAL_FB_CONSOLE.lock();
        let c = g.as_ref()?;
        Some(c.screen(vt).map_or(c.size(), |s| s.vc.size()))
    },
    read: vt_text,
    write: |vt, first, cells, mask| {
        if let Some(c) = GLOBAL_FB_CONSOLE.lock().as_mut() {
            c.clear_selection(vt);
            if let Some(screen) = c.screen_mut(vt) {
                screen.vc.write_cells(first, cells, mask);
            }
        }
    },
    set_cursor: |vt, col, row| {
        if let Some(c) = GLOBAL_FB_CONSOLE.lock().as_mut() {
            if let Some(screen) = c.screen_mut(vt) {
                screen.vc.set_cursor(col, row);
            }
        }
    },
    free: |vt| {
        let freed = GLOBAL_FB_CONSOLE
            .lock()
            .as_mut()
            .filter(|c| c.vt != vt)
            .and_then(|c| {
                c.clear_selection(vt);
                c.screens.get_mut(vt as usize).and_then(Option::take)
            });
        drop(freed);
    },
    resize: |vt, cols, rows| GLOBAL_FB_CONSOLE.lock().as_mut()?.resize(vt, cols, rows),
    draw,
};

fn vt_text(vt: u32) -> Option<narf_console::VtText> {
    let size = |c: &FbConsole| c.screen(vt).map_or(c.size(), |s| s.vc.size());
    let (cols, rows) = GLOBAL_FB_CONSOLE.lock().as_ref().map(size)?;
    let len = (cols * rows) as usize;
    // Allocated with no lock held.
    let mut text = narf_console::VtText {
        cols,
        rows,
        cursor: (0, 0),
        // A space in grey on black.
        cells: vec![0x0720; len],
        chars: vec![0x20; len],
    };
    // A part at a time, as `vcs_read` has it.
    for first in (0..len).step_by(2048) {
        let g = GLOBAL_FB_CONSOLE.lock();
        let Some(vc) = g.as_ref()?.screen(vt).map(|s| &s.vc) else {
            return Some(text);
        };
        if vc.size() != (cols, rows) {
            // Another size since.
            return None;
        }
        let part = first..len.min(first + 2048);
        text.cursor = vc.cursor();
        text.cells[part.clone()].copy_from_slice(&vc.cells()[part.clone()]);
        text.chars[part.clone()].copy_from_slice(&vc.chars()[part]);
    }
    Some(text)
}

/// Test-only: tear down the global console.
#[doc(hidden)]
pub fn __reset_for_test() {
    *GLOBAL_FB_CONSOLE.lock() = None;
    narf_console::set_text_grid(0, 0);
}
