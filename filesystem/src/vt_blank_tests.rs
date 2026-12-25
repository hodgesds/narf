// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use crate::vt::{set_kd_mode, wait_event, KD_GRAPHICS};
use core::task::{Context, Waker};
use narf_kernel_test::{kernel_test_in, TestResult};

/// The state at boot, before and after a test.
struct Fresh;
impl Fresh {
    fn new() -> Self {
        crate::vt::__reset_for_test();
        Self
    }
}
impl Drop for Fresh {
    fn drop(&mut self) {
        crate::vt::__reset_for_test();
    }
}

/// The screen goes blank for a program and comes back for a program, and for a key if no
/// program asked. `VT_WAITEVENT` hears of both.
fn smoke_vt_blank_ends_with_a_key_or_a_program() -> TestResult {
    let _fresh = Fresh::new();
    let shown = || (blanked(), narf_console::vt::blanked());
    let mut cx = Context::from_waker(Waker::noop());
    let mut went = Box::pin(wait_event(VT_EVENT_BLANK));
    let mut came = Box::pin(wait_event(VT_EVENT_UNBLANK));
    let idle = went.as_mut().poll(&mut cx).is_pending() && came.as_mut().poll(&mut cx).is_pending();
    blank_until_asked();
    ask_poke();
    poke_if_asked();
    let by_program = shown();
    let went = went.as_mut().poll(&mut cx);
    let early = came.as_mut().poll(&mut cx).is_ready();
    unblank();
    let back = shown();
    let came = came.as_mut().poll(&mut cx);
    blank();
    let blank = shown();
    ask_poke();
    poke_if_asked();
    let by_key = shown();
    if by_program != (1, true) || back != (0, false) {
        return TestResult::Fail("a key ended what a program asked for, or a program did not");
    }
    if blank != (1, true) || by_key != (0, false) {
        return TestResult::Fail("a key did not show the text again");
    }
    if !idle
        || early
        || went != Poll::Ready(Ok([VT_EVENT_BLANK, 1, 1]))
        || came != Poll::Ready(Ok([VT_EVENT_UNBLANK, 1, 1]))
    {
        return TestResult::Fail("VT_WAITEVENT does not hear of the blank screen");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_blank_ends_with_a_key_or_a_program
);

/// The timer runs from the last key on, and only with an interval.
fn smoke_vt_blank_timer_starts_again_with_a_key() -> TestResult {
    let _fresh = Fresh::new();
    let deadline = || STATE.lock().deadline;
    poke();
    let none = deadline();
    set_interval(60);
    let asked = deadline();
    poke_if_asked();
    let first = deadline();
    poke();
    let second = deadline();
    STATE.lock().deadline = Some(0);
    let mut cx = Context::from_waker(Waker::noop());
    let mut timer = Box::pin(timer());
    let waits = timer.as_mut().poll(&mut cx).is_pending();
    let expired = (blanked(), deadline());
    poke();
    let again = (blanked(), deadline().is_some());
    EARLIER.disarm(0);
    if none.is_some() || asked.is_some() || first.is_none() || second < first {
        return TestResult::Fail("a key does not start the timer, or it runs without interval");
    }
    if !waits || expired != (1, None) || again != (0, true) {
        return TestResult::Fail("the screen is not blank after the time");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_blank_timer_starts_again_with_a_key
);

/// `TIOCL_BLANKEDSCREEN` tells of a VT in graphics mode too, whose screen is its
/// program's.
fn smoke_vt_graphics_mode_is_not_blanked() -> TestResult {
    let _fresh = Fresh::new();
    let set = set_kd_mode(1, KD_GRAPHICS).is_ok();
    poke();
    blank();
    let graphics = (blanked(), narf_console::vt::blanked());
    let text = set_kd_mode(1, KD_TEXT).is_ok();
    if !set || !text || graphics != (1, false) || blanked() != 0 {
        return TestResult::Fail("graphics mode is not what console_blanked says");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_graphics_mode_is_not_blanked
);

/// Text mode shows the text, also of a screen that was blank before graphics mode.
fn smoke_vt_text_mode_ends_a_blank_screen() -> TestResult {
    let _fresh = Fresh::new();
    blank_until_asked();
    let set = set_kd_mode(1, KD_GRAPHICS).is_ok() && set_kd_mode(1, KD_TEXT).is_ok();
    if !set || (blanked(), narf_console::vt::blanked()) != (0, false) {
        return TestResult::Fail("the screen is still blank in text mode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt/process",
    smoke_vt_text_mode_ends_a_blank_screen
);
