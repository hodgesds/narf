// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - drivers/usb/core/hcd-pci.c (GPL-2.0+): usb_hcd_pci_shutdown.
//   Original author: David Brownell
// Linux kernel credits: see LICENSES.md.

//! What USB does before a reboot, a power-off or a kexec.
//!
//! The disks write their caches, the ports leave link power management
//! (`usb_port`), and last the host controllers stop: whoever comes next, the
//! firmware or another kernel, finds no DMA and no interrupt of theirs. Each step
//! ends after a limited time, whatever the hardware does.

use alloc::boxed::Box;

use narf_power::system::register_shutdown_hook;

/// `sd_shutdown`.
fn shut_down_disks() {
    for xhci in crate::xhci::controllers() {
        if !xhci.needs_recovery() {
            narf_scheduler::block_on_spin(Box::pin(crate::msc::flush_for_shutdown(&xhci)));
        }
    }
}

/// `usb_hcd_pci_shutdown`, and `usb_hcd_platform_shutdown` for a controller that
/// is no PCI function. The last one found goes first, as in `device_shutdown`.
fn shut_down_hosts() {
    for controller in crate::legacy::controllers().iter().rev() {
        controller.shut_down();
    }
    for xhci in crate::xhci::controllers().iter().rev() {
        xhci.shut_down();
    }
}

/// The hooks run in the reverse order, and after those of the drivers, which
/// register later.
pub(crate) fn register() {
    register_shutdown_hook("usb-host", shut_down_hosts);
    crate::usb_port::register_shutdown();
    register_shutdown_hook("usb-disk", shut_down_disks);
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_power::system::__swap_shutdown_hooks_for_test as swap_hooks;

    /// The disks and the ports need their controller, so it stops last.
    fn smoke_usb_hosts_shut_down_last() -> TestResult {
        let hooks = swap_hooks(Vec::new());
        super::register();
        let ours = swap_hooks(hooks);
        if ours
            .iter()
            .rev()
            .map(|(name, _)| *name)
            .ne(["usb-disk", "usb-port", "usb-host"])
        {
            return TestResult::Fail("the controllers stop before what needs them");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/shutdown", smoke_usb_hosts_shut_down_last);
}
