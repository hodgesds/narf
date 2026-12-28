// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tasks that stand for a device's URB completion handlers.
//!
//! Linux hands a completed URB back on the CPU that took the host
//! controller's interrupt: `usb_hcd_giveback_urb` queues the controller's
//! work on `system_bh_wq` there, the completion handler (`rx_complete`)
//! queues the network device's own (`usbnet_bh_work`) on the same CPU, and
//! that one hands the frames to the stack. So the frames of one flow stay in
//! order, and the per-CPU receive backlog of one CPU gets them.

use alloc::boxed::Box;
use core::future::Future;

use narf_scheduler::TaskId;

/// Spawn `task`, which takes the completions of a device on `controller`,
/// on the CPU that controller's interrupt goes to. It moves along when the
/// interrupt does ([`narf_interrupts::irq_thread`]).
#[track_caller]
pub(crate) fn spawn_giveback<F>(controller: u8, task: F) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    // On the heap, so that the two ways below do not each keep a copy of a
    // large pump in this stack frame.
    let task = Box::pin(task);
    match crate::xhci::controller_by_id(controller).and_then(|c| c.irq_vector) {
        Some(vector) => narf_interrupts::irq_thread::spawn_irq_thread(vector, task),
        // Without an interrupt to follow (a polled or a legacy controller)
        // one fixed CPU: a pump that wanders lets the receive backlogs of two
        // CPUs reorder the frames of a flow.
        None => narf_scheduler::spawn_on_boot_cpu(task),
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use core::sync::atomic::{AtomicBool, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    /// The receive pump of a USB network device is an interrupt task of its
    /// controller, so it runs, and moves, with the interrupt.
    fn smoke_usb_giveback_follows_controller_interrupt() -> TestResult {
        static DONE: AtomicBool = AtomicBool::new(false);
        let Some(controller) = crate::xhci::first_controller() else {
            return TestResult::Skip("no xHCI controller");
        };
        let Some(vector) = controller.irq_vector else {
            return TestResult::Skip("xHCI controller without an interrupt");
        };
        DONE.store(false, Ordering::Release);
        let id = spawn_giveback(controller.id(), async {
            while !DONE.load(Ordering::Acquire) {
                narf_scheduler::yield_now().await;
            }
        });
        let follows = narf_interrupts::irq_thread::irq_threads(vector).contains(&id);
        DONE.store(true, Ordering::Release);
        if follows {
            TestResult::Pass
        } else {
            TestResult::Fail("completion task does not follow the controller's interrupt")
        }
    }
    kernel_test_in!(
        "drivers/usb/giveback",
        smoke_usb_giveback_follows_controller_interrupt
    );
}
