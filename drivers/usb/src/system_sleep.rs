// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/core/driver.c (GPL-2.0): usb_suspend, usb_resume.
// - drivers/usb/core/hub.c (GPL-2.0): usb_port_suspend, usb_port_resume,
//   finish_port_resume.
// - drivers/hid/usbhid/hid-core.c (GPL-2.0): keyboards wake by default.
// Linux kernel credits: see LICENSES.md.

//! System sleep of the USB buses: suspend-to-idle and S3.
//!
//! This runs once every class driver has prepared, and undoes itself before
//! the first one resumes. Each xHCI controller is held first, so that its
//! supervisor and the drivers start nothing new. Then the keyboards may
//! wake the system, and the bus goes down (`xhci::sleep`). The controllers
//! themselves follow in the device phase.
//!
//! Hibernation leaves the buses up, because the image may go to a USB disk.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_power::device_pm::DevicePmError;
use narf_power::system_pm::{AsyncSystemPm, SystemPmFuture, SystemSleepState};

use crate::attach::HUBS;
use crate::control;
use crate::hub::UsbHub;
use crate::xhci::{self, Xhci};
use crate::{hid, usb_power};

/// `USB_RESUME_TIMEOUT` and TRSMRCY: a hub port signals the resume, then
/// the device has time to recover (`usb_port_resume`).
const PORT_RESUME_MS: u64 = 40 + 10;
/// `usb_port_suspend`: a device has up to 10 ms to suspend.
const PORT_SUSPEND_MS: u64 = 10;

/// What wakes the system on one controller.
#[derive(Debug, Default)]
struct Armed {
    /// Slots with DEVICE_REMOTE_WAKEUP set.
    devices: Vec<u8>,
    /// Hub ports with PORT_SUSPEND set, in the order they went down.
    ports: Vec<(u8, u8)>,
}

/// The hub ports between the devices in `slots` and the root hub, each
/// after every port behind it. `port_of` gives the hub port of a slot.
fn ports_above(slots: &[u8], port_of: impl Fn(u8) -> Option<(u8, u8)>) -> Vec<(u8, u8)> {
    let port_of = &port_of;
    // USB allows five hubs in a row.
    let above =
        |slot: u8| core::iter::successors(port_of(slot), move |&(hub, _)| port_of(hub)).take(5);
    let mut ports: Vec<(usize, (u8, u8))> = slots
        .iter()
        .flat_map(|&slot| above(slot))
        .map(|port| (above(port.0).count(), port))
        .collect();
    ports.sort_unstable_by(|a, b| b.cmp(a));
    ports.dedup();
    ports.into_iter().map(|(_, port)| port).collect()
}

fn hub(xhci: &Xhci, slot: u8) -> Option<UsbHub> {
    let hubs = HUBS.of(xhci.id()).lock();
    hubs.iter().find(|h| h.hub.slot_id == slot).map(|h| h.hub)
}

/// `usb_enable_remote_wakeup` for every device that wakes by default: the
/// boot keyboards (`usbhid_start`). Many hubs pass a wakeup on only from a
/// suspended port, so the ports above such a device suspend too.
async fn arm(xhci: &Xhci) -> Armed {
    let mut armed = Armed::default();
    for slot in hid::boot_keyboard_slots(xhci.id()) {
        if !usb_power::can_wakeup(xhci.id(), slot) {
            continue;
        }
        let setup = control::set_feature_device_remote_wakeup();
        let sent = xhci.control_out(
            slot,
            setup.bm_request_type,
            setup.b_request,
            setup.w_value,
            setup.w_index,
            &[],
        );
        // A device that refuses does not prevent the suspend.
        if sent.await.is_ok() {
            armed.devices.push(slot);
        }
    }
    for (slot, port) in ports_above(&armed.devices, |s| usb_power::hub_port_of(xhci.id(), s)) {
        let Some(hub) = hub(xhci, slot) else {
            continue;
        };
        if hub.port_suspend(xhci, port).await.is_ok() {
            armed.ports.push((slot, port));
            narf_time::sleep_ms(PORT_SUSPEND_MS).await;
        }
    }
    armed
}

/// `usb_port_resume` and `finish_port_resume` for what [`arm`] did.
async fn disarm(xhci: &Xhci, armed: &Armed) {
    for &(slot, port) in armed.ports.iter().rev() {
        if let Some(hub) = hub(xhci, slot) {
            if hub.port_resume(xhci, port).await.is_ok() {
                narf_time::sleep_ms(PORT_RESUME_MS).await;
            }
        }
    }
    for &slot in &armed.devices {
        let setup = control::clear_feature_device_remote_wakeup();
        // The supervisor finds out if the device is gone.
        let _ = xhci
            .control_out(
                slot,
                setup.bm_request_type,
                setup.b_request,
                setup.w_value,
                setup.w_index,
                &[],
            )
            .await;
    }
}

async fn suspend(xhci: &Xhci) -> Result<Armed, DevicePmError> {
    xhci.hold_for_sleep().await?;
    let armed = if xhci.needs_recovery() {
        Armed::default()
    } else {
        let _user = xhci.sleep_user();
        arm(xhci).await
    };
    if let Err(error) = xhci.suspend_bus().await {
        resume(xhci, &armed).await;
        return Err(error);
    }
    Ok(armed)
}

async fn resume(xhci: &Xhci, armed: &Armed) {
    if xhci.resume_bus().await {
        let _user = xhci.sleep_user();
        disarm(xhci, armed).await;
    } else {
        // The slots are gone with the reset. The class drivers resume next
        // and must not use them.
        crate::attach::detach_all_bindings(xhci.id());
    }
    // hub_activate(HUB_RESUME) looks at every port of every hub.
    for hub in HUBS.of(xhci.id()).lock().iter_mut() {
        hub.walk_pending = true;
    }
    xhci.release_after_sleep();
}

struct UsbSystemPm {
    armed: IrqSafeSpinLock<Vec<(u8, Armed)>>,
}

impl UsbSystemPm {
    async fn resume_all(&self) {
        let armed = core::mem::take(&mut *self.armed.lock());
        for xhci in xhci::controllers() {
            if !xhci.held_for_sleep() {
                continue;
            }
            match armed.iter().find(|(id, _)| *id == xhci.id()) {
                Some((_, armed)) => resume(&xhci, armed).await,
                None => resume(&xhci, &Armed::default()).await,
            }
        }
    }
}

impl AsyncSystemPm for UsbSystemPm {
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        self.prepare_suspend_target(SystemSleepState::S3)
    }

    fn prepare_suspend_target<'a>(&'a self, target: SystemSleepState) -> SystemPmFuture<'a> {
        Box::pin(async move {
            if !matches!(target, SystemSleepState::S0Idle | SystemSleepState::S3) {
                return Ok(());
            }
            for xhci in xhci::controllers() {
                match suspend(&xhci).await {
                    Ok(armed) => self.armed.lock().push((xhci.id(), armed)),
                    Err(error) => {
                        self.resume_all().await;
                        return Err(error);
                    }
                }
            }
            Ok(())
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async move {
            self.resume_all().await;
            Ok(())
        })
    }
}

pub(crate) fn register() {
    narf_power::system_pm::register_async_system_pm(
        "usb-bus",
        Arc::new(UsbSystemPm {
            armed: IrqSafeSpinLock::new(Vec::new()),
        }),
    );
}

#[cfg(feature = "kernel-test")]
#[path = "system_sleep_tests.rs"]
mod tests;
