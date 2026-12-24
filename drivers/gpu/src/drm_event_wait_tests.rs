// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A DRM file's `event_wait` as `poll` and `epoll` see it through the card
//! and render nodes.
//!
//! Linux: drivers/gpu/drm/drm_file.c (`drm_poll`, `drm_read`,
//! `drm_send_event_helper`), which waits on and wakes
//! `drm_file::event_wait`; amdgpu_dm's `dm_pflip_high_irq` sends the
//! flip-complete event from the pageflip interrupt.
//!
//! The pollers here arm the same `FileOps` hooks the poll and epoll layers
//! arm (`arm_readiness` for a one-shot `poll`, `arm_readiness_persistent`
//! for an epoll registration) with a counting waker, and another task
//! completes the flip. Every assertion is on that waker, never on time.

use super::{DriCardFile, DriDir};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use narf_filesystem::{DirOps, FileOps, FsError, POLL_IN};
use narf_kernel_test::{kernel_test_in, TestResult};

/// Display 2's flip log: nothing else in the test image presents there.
const DISPLAY: u8 = 2;
const CRTC: u32 = 9;
const POLLER: u64 = 0xD2_E7E7;

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl alloc::task::Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting_waker() -> (Arc<WakeCount>, Waker) {
    let count = Arc::new(WakeCount::default());
    (count.clone(), Waker::from(count))
}

fn wakes(count: &WakeCount) -> usize {
    count.0.load(Ordering::SeqCst)
}

/// A fresh card, as a compositor opens `/dev/dri/card<N>`.
fn register_card() -> u32 {
    let card = crate::drm::card::Card::new("narf-test", "NARF test GPU driver", (0, 1, 0));
    crate::drm_registry::register_drm_card_with_state(
        Arc::new(super::BochsCard::new(alloc::format!(
            "card{}",
            crate::drm_registry::count()
        ))),
        card,
    )
}

/// Queue the flip-complete event of `ticket`, as PAGE_FLIP does for a
/// display that flips in hardware.
fn queue_flip(file: &DriCardFile, user_data: u64, ticket: u64) -> bool {
    let Some(mode_state) = crate::drm_registry::mode_state(file.index) else {
        return false;
    };
    let queued = mode_state.lock().queue_hw_flip_event(
        &mut file.events.lock(),
        user_data,
        CRTC,
        DISPLAY,
        ticket,
    );
    queued.is_ok()
}

/// `read(2)` of one event: the user_data of what was read.
fn read_event(file: &dyn FileOps) -> Result<u64, FsError> {
    let mut buf = [0u8; 32];
    let mut read = file.read(0, &mut buf);
    match read.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(Ok(32)) => {}
        Poll::Ready(Ok(_)) => return Err(FsError::InvalidData),
        Poll::Ready(Err(e)) => return Err(e),
        Poll::Pending => return Err(FsError::Busy),
    }
    drop(read);
    let mut user_data = [0u8; 8];
    user_data.copy_from_slice(&buf[8..16]);
    Ok(u64::from_le_bytes(user_data))
}

/// Complete `display`'s flips up to `ticket` from another task, as the
/// display driver's flip handling does, and run that task to its end.
fn complete_from_task(display: u8, ticket: u64) -> bool {
    let done = Arc::new(AtomicBool::new(false));
    let flag = done.clone();
    narf_scheduler::spawn(async move {
        crate::drm::card::complete_flip_ticket(display, Some(ticket));
        flag.store(true, Ordering::Release);
    });
    narf_scheduler::responsive_spin_until(
        || {
            narf_scheduler::poll_one_round_nested();
            done.load(Ordering::Acquire)
        },
        narf_time::Deadline::after_ns(1_000_000_000),
    )
}

/// `poll(2)` on a card fd whose event waits for a hardware flip parks on
/// `event_wait`, publishes no timer to stand in for the flip, and is woken
/// by the flip's completion in another task — not by another display's.
fn drm_card_fd_poll_wakes_when_another_task_completes_the_flip() -> TestResult {
    let Some(file) = DriCardFile::new(register_card()) else {
        return TestResult::Fail("could not open the test card node");
    };
    let ticket = crate::drm::card::flips(DISPLAY).lock().reserve();
    if !queue_flip(&file, 0xF11B_0001, ticket) {
        return TestResult::Fail("hardware flip event not queued");
    }
    let (count, waker) = counting_waker();
    match file.arm_readiness(POLLER, POLL_IN, &waker) {
        Some(Poll::Pending) => {}
        Some(Poll::Ready(_)) => return TestResult::Fail("flip event readable before its flip"),
        None => return TestResult::Fail("card fd poll has no wait queue"),
    }
    if file.poll_deadline().is_some() {
        file.disarm_readiness(POLLER);
        return TestResult::Fail("card fd poll published a recheck deadline");
    }
    // Another display's flip leaves this poller parked.
    let other = crate::drm::card::flips(DISPLAY + 1).lock().reserve();
    if !complete_from_task(DISPLAY + 1, other) {
        file.disarm_readiness(POLLER);
        return TestResult::Fail("other display's completion task did not run");
    }
    if wakes(&count) != 0 {
        file.disarm_readiness(POLLER);
        return TestResult::Fail("another display's flip woke the poller");
    }
    let ran = complete_from_task(DISPLAY, ticket);
    // The completing task has finished: its wake has happened or never will.
    let woke = wakes(&count);
    file.disarm_readiness(POLLER);
    if !ran {
        return TestResult::Fail("completion task did not run");
    }
    if woke == 0 {
        return TestResult::Fail("flip completion did not wake the parked poller");
    }
    if file.poll_readiness() & POLL_IN == 0 {
        return TestResult::Fail("woken poller finds no readable event");
    }
    if read_event(&file) != Ok(0xF11B_0001) {
        return TestResult::Fail("woken poller did not read the flip's event");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm/event_wait",
    drm_card_fd_poll_wakes_when_another_task_completes_the_flip
);

/// An epoll registration on a card fd stays on `event_wait` for its life.
/// Level-triggered: the event stays readable after the wake until it is
/// read. Edge-triggered: each later flip completion is a fresh wake on the
/// same registration, with nothing re-armed in between.
fn drm_card_fd_epoll_wakes_level_and_edge_triggered() -> TestResult {
    let Some(file) = DriCardFile::new(register_card()) else {
        return TestResult::Fail("could not open the test card node");
    };
    let (first, second) = {
        let mut log = crate::drm::card::flips(DISPLAY).lock();
        (log.reserve(), log.reserve())
    };
    if !queue_flip(&file, 0xE90_0001, first) || !queue_flip(&file, 0xE90_0002, second) {
        return TestResult::Fail("hardware flip events not queued");
    }
    let (count, waker) = counting_waker();
    match file.arm_readiness_persistent(POLLER, POLL_IN, &waker) {
        Some(0) => {}
        Some(_) => return TestResult::Fail("epoll seeded a ready event before any flip"),
        None => return TestResult::Fail("card fd epoll has no wait queue"),
    }
    let result = (|| {
        if !complete_from_task(DISPLAY, first) {
            return TestResult::Fail("first completion task did not run");
        }
        let after_first = wakes(&count);
        if after_first == 0 {
            return TestResult::Fail("first flip did not wake the epoll registration");
        }
        // Level: readable until read, however often epoll looks again.
        if file.poll_readiness() & POLL_IN == 0 || file.poll_readiness() & POLL_IN == 0 {
            return TestResult::Fail("level-triggered readiness did not hold until read");
        }
        if read_event(&file) != Ok(0xE90_0001) {
            return TestResult::Fail("first flip's event not read first");
        }
        if file.poll_readiness() & POLL_IN != 0 {
            return TestResult::Fail("second event readable before its flip");
        }
        // Edge: the next flip wakes the same registration again.
        if !complete_from_task(DISPLAY, second) {
            return TestResult::Fail("second completion task did not run");
        }
        if wakes(&count) <= after_first {
            return TestResult::Fail("second flip did not wake the epoll registration");
        }
        if read_event(&file) != Ok(0xE90_0002) {
            return TestResult::Fail("second flip's event not read");
        }
        TestResult::Pass
    })();
    file.disarm_readiness(POLLER);
    result
}
kernel_test_in!(
    "drivers/gpu/drm/event_wait",
    drm_card_fd_epoll_wakes_level_and_edge_triggered
);

/// A flip that completes before its poller arms is seen by the arm itself:
/// `drm_poll` queues on `event_wait` before it looks at the queue.
fn drm_card_fd_poll_sees_a_flip_completed_before_it_armed() -> TestResult {
    let Some(file) = DriCardFile::new(register_card()) else {
        return TestResult::Fail("could not open the test card node");
    };
    let ticket = crate::drm::card::flips(DISPLAY).lock().reserve();
    if !queue_flip(&file, 0xA1_0001, ticket) || !complete_from_task(DISPLAY, ticket) {
        return TestResult::Fail("flip event not queued and completed");
    }
    let (_count, waker) = counting_waker();
    match file.arm_readiness(POLLER, POLL_IN, &waker) {
        Some(Poll::Ready(ready)) if ready & POLL_IN != 0 => TestResult::Pass,
        _ => {
            file.disarm_readiness(POLLER);
            TestResult::Fail("arm missed a flip completed before it")
        }
    }
}
kernel_test_in!(
    "drivers/gpu/drm/event_wait",
    drm_card_fd_poll_sees_a_flip_completed_before_it_armed
);

/// A render node has no events (no KMS ioctl is `DRM_RENDER_ALLOW`):
/// `drm_poll` reports nothing and parks, and `drm_read` is `EAGAIN` for a
/// non-blocking file, not an end-of-file read of zero bytes.
fn drm_render_fd_poll_parks_and_read_would_block() -> TestResult {
    let index = register_card();
    let Some(render) = DriDir
        .lookup(&alloc::format!("renderD{}", 128 + index))
        .and_then(super::open_node)
    else {
        return TestResult::Fail("could not open the test render node");
    };
    if render.poll_readiness() != 0 {
        return TestResult::Fail("render node reports readiness with no event");
    }
    let (count, waker) = counting_waker();
    let armed = render.arm_readiness(POLLER, POLL_IN, &waker);
    render.disarm_readiness(POLLER);
    if !matches!(armed, Some(Poll::Pending)) || wakes(&count) != 0 {
        return TestResult::Fail("render node poll did not park on its wait queue");
    }
    if read_event(&*render) != Err(FsError::WouldBlock) {
        return TestResult::Fail("render node read without an event did not block");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm/event_wait",
    drm_render_fd_poll_parks_and_read_would_block
);
