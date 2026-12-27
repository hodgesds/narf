// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! When the screen of the text console goes blank: after `consoleblank=` seconds without
//! a key, or when a program asks for it (`TIOCLINUX`, `CSI 9 ; n ]`). A key shows the text
//! again.
//!
//! LINUX-GAP: the monitor is not powered down, so `TIOCL_SETVESABLANK` and `CSI 14 ; n ]`
//! change nothing, as in Linux with a framebuffer driver that has no `fb_blank`.
//!
//! Linux ref: `drivers/tty/vt/vt.c` (`do_blank_screen`, `poke_blanked_console`).

use alloc::boxed::Box;
use core::future::Future;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::Poll;
use narf_lib::readiness::WaitQueue;
use narf_lib::sync::SharedRegistryLock;

use crate::vt::{active_vt, kd_mode, KD_TEXT, VT_EVENT_BLANK, VT_EVENT_UNBLANK};

#[path = "vt_blank_tests.rs"]
mod tests;

struct State {
    /// `blankinterval`: seconds, 0 for never.
    interval: u32,
    /// `console_blanked`: the VT that was shown when the screen went blank, or a program
    /// put it into graphics mode. 0 for none.
    blanked: u32,
    /// The latter, whether or not the screen was blank before: text mode ends it.
    graphics: bool,
    /// `ignore_poke`: a program blanked the screen, and only a program shows it again.
    ignore_poke: bool,
    /// `console_timer`: when the screen goes blank, in nanoseconds since boot.
    deadline: Option<u64>,
}

static STATE: SharedRegistryLock<State> = SharedRegistryLock::new(State {
    interval: 0,
    blanked: 0,
    graphics: false,
    ignore_poke: false,
    deadline: None,
});

/// Where the task of the timer waits for an earlier deadline than it knows.
static EARLIER: WaitQueue = WaitQueue::new();
/// `do_poke_blanked_console`.
static POKE: AtomicBool = AtomicBool::new(false);

impl State {
    /// `mod_timer(&console_timer, ...)`, or `timer_delete` without an interval. The
    /// answer is whether the task has to know.
    fn start_timer(&mut self) -> bool {
        let before = self.deadline;
        let wait = u64::from(self.interval) * 1_000_000_000;
        self.deadline = (wait != 0).then(|| narf_time::monotonic_ns().saturating_add(wait));
        match (before, self.deadline) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(before), Some(now)) => now < before,
        }
    }
}

fn in_text_mode(vt: u32) -> bool {
    kd_mode(vt) == KD_TEXT
}

/// `consoleblank=`.
pub(crate) fn interval() -> u32 {
    STATE.lock().interval
}

/// `CSI 9 ; n ]`, once [`poke_if_asked`] runs.
pub(crate) fn set_interval(seconds: u32) {
    STATE.lock().interval = seconds;
    ask_poke();
}

/// A key was pressed. Any lock may be held.
pub(crate) fn ask_poke() {
    POKE.store(true, Ordering::Release);
}

/// [`poke`], if [`ask_poke`] was called since.
pub(crate) fn poke_if_asked() {
    if POKE.swap(false, Ordering::AcqRel) {
        poke();
    }
}

/// `poke_blanked_console`: somebody is there. Called with no lock held, as all below.
pub(crate) fn poke() {
    if !in_text_mode(active_vt()) {
        return;
    }
    let mut state = STATE.lock();
    if state.ignore_poke {
        state.deadline = None;
        return;
    }
    if state.blanked != 0 {
        drop(state);
        unblank();
        return;
    }
    let earlier = state.start_timer();
    drop(state);
    if earlier {
        EARLIER.wake(1);
    }
}

/// `do_blank_screen(0)`.
fn blank() {
    let vt = active_vt();
    let text = in_text_mode(vt);
    {
        let mut state = STATE.lock();
        state.deadline = None;
        if state.blanked != 0 {
            return;
        }
        (state.blanked, state.graphics) = (vt, !text);
    }
    // "don't blank graphics"
    if text {
        narf_console::vt::set_blanked(true);
        narf_console::vt::redraw();
        crate::vt::post_event(VT_EVENT_BLANK, vt, vt);
    }
}

/// `TIOCL_BLANKSCREEN`: "until explicitly unblanked, not only poked".
pub(crate) fn blank_until_asked() {
    STATE.lock().ignore_poke = true;
    blank();
}

/// `do_unblank_screen`.
pub(crate) fn unblank() {
    let vt = active_vt();
    let text = in_text_mode(vt);
    let earlier = {
        let mut state = STATE.lock();
        state.ignore_poke = false;
        if state.blanked == 0 || !text {
            return;
        }
        (state.blanked, state.graphics) = (0, false);
        state.start_timer()
    };
    if earlier {
        EARLIER.wake(1);
    }
    narf_console::vt::set_blanked(false);
    narf_console::vt::redraw();
    crate::vt::post_event(VT_EVENT_UNBLANK, vt, vt);
}

/// `console_blanked`: the number of the VT whose text the screen does not show, or 0.
pub(crate) fn blanked() -> u32 {
    STATE.lock().blanked
}

/// The VT in the foreground is another one, or has another mode (`KDSETMODE`,
/// `complete_change_console`).
pub(crate) fn mode_changed(vt: u32) {
    if in_text_mode(vt) {
        if STATE.lock().graphics {
            unblank();
        }
        return;
    }
    let mut state = STATE.lock();
    if state.blanked == 0 {
        state.blanked = vt;
    }
    // Whatever made the screen blank, the text comes back with text mode.
    state.graphics = true;
}

/// Blank the screen when nobody has touched the keyboard for as long as `consoleblank=`
/// says, from now on. Once, at boot. Returns the id of the task that does it.
pub fn spawn_task() -> narf_scheduler::TaskId {
    let seconds = narf_boot::args().value("consoleblank");
    STATE.lock().interval = seconds.and_then(|s| s.parse().ok()).unwrap_or(0);
    poke();
    narf_scheduler::spawn(timer())
}

/// `console_timer`.
async fn timer() {
    /// Nobody else waits there.
    const WAITER: u64 = 0;
    let mut sleep = None;
    core::future::poll_fn(move |cx| loop {
        // Queue first: a deadline that is set after the look wakes this again.
        let _ = EARLIER.arm(WAITER, 1, cx.waker(), || 0);
        let Some(deadline) = STATE.lock().deadline else {
            sleep = None;
            return Poll::Pending;
        };
        let left = deadline.saturating_sub(narf_time::monotonic_ns());
        if left == 0 {
            blank();
            continue;
        }
        // For the deadline as it is now: each key moves it on.
        let timer = sleep.insert(Box::pin(narf_time::sleep_ms(left.div_ceil(1_000_000))));
        if timer.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
    })
    .await
}

/// Test-only: the state at boot, without a timer.
#[doc(hidden)]
pub(crate) fn __reset_for_test() {
    let mut state = STATE.lock();
    (state.interval, state.blanked, state.graphics) = (0, 0, false);
    (state.ignore_poke, state.deadline) = (false, None);
    drop(state);
    POKE.store(false, Ordering::Release);
    narf_console::vt::set_blanked(false);
}
