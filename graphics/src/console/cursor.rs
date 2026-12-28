// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The blinking of the cursor (`fb_flashcursor`).

use super::{draw_changed, FbConsole, GLOBAL_FB_CONSOLE};
use core::sync::atomic::{AtomicBool, Ordering};
use narf_console::vt;

/// Somebody calls [`blink`], so there is a cursor. The boot log has none before.
pub(super) static SHOWN: AtomicBool = AtomicBool::new(false);

impl FbConsole {
    /// For how long the cursor is on and off, if it blinks. One that is a change of
    /// colors (`CUR_SW`) does not.
    fn blinks(&self) -> Option<u16> {
        const CUR_SW: u32 = 0x10;
        let shape = self.shown()?.vc.cursor_shape();
        let may = self.painting && vt::cursor_may_blink() && !vt::blanked();
        shape
            .filter(|(kind, _)| may && kind & CUR_SW == 0)
            .map(|(_, ms)| ms)
    }

    /// The text is about to be drawn: the cursor with it.
    pub(super) fn show_cursor(&mut self) {
        self.progress.cursor_on = SHOWN.load(Ordering::Acquire);
        if self.blinks().is_some() {
            vt::want_cursor_timer();
        }
    }
}

/// The cursor goes on or off. The answer is for how many milliseconds; `None` if there is
/// none that blinks, or none on the screen. Then there is nothing to do before
/// [`narf_console::vt::CURSOR_WAIT`] wakes.
pub fn blink() -> Option<u16> {
    SHOWN.store(true, Ordering::Release);
    let ms = {
        let mut console = GLOBAL_FB_CONSOLE.lock();
        let console = console.as_mut().filter(|_| vt::drawing());
        let ms = console.and_then(|c| {
            let ms = c.blinks()?;
            c.progress.cursor_on = !c.progress.cursor_on;
            Some(ms)
        });
        // Under the lock, for whoever draws the cursor next.
        vt::set_cursor_timer(ms.is_some());
        ms
    };
    if ms.is_some() {
        draw_changed();
    }
    ms
}
