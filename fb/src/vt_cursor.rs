// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The timer of the text console's cursor (`fbcon_add_cursor_work`).

use core::task::Poll;
use narf_console::vt::CURSOR_WAIT;
use narf_graphics::console::cursor::blink;

/// Have the cursor of the text console blink from now on. Once, at boot. Returns the id
/// of the task that does it.
pub fn spawn() -> narf_scheduler::TaskId {
    /// Nobody else waits there.
    const WAITER: u64 = 0;
    narf_scheduler::spawn(async {
        loop {
            let ms = core::future::poll_fn(|cx| {
                // Queue first: a cursor that appears after the look wakes this again.
                let _ = CURSOR_WAIT.arm(WAITER, 1, cx.waker(), || 0);
                blink().map_or(Poll::Pending, Poll::Ready)
            })
            .await;
            CURSOR_WAIT.disarm(WAITER);
            narf_time::sleep_ms(u64::from(ms)).await;
        }
    })
}
