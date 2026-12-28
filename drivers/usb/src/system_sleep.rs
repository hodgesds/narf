// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/core/driver.c (GPL-2.0): usb_suspend, choose_wakeup,
//   usb_resume.
// - drivers/usb/core/hub.c (GPL-2.0): usb_port_suspend, usb_port_resume,
//   finish_port_resume.
// Linux kernel credits: see LICENSES.md.

//! System sleep of the USB buses: suspend-to-idle, S3 and hibernation.
//!
//! This runs once every class driver has prepared, and undoes itself before
//! the first one resumes. Each xHCI controller is held first, so that its
//! supervisor, its disks and the drivers start nothing new. Then the devices
//! whose `power/wakeup` allows it may wake the system, and the bus goes down
//! (`xhci::sleep`). The controllers themselves follow in the device phase.
//! EHCI, OHCI and UHCI controllers do the same in `legacy::sleep`.
//!
//! Hibernation takes the buses down twice, for the snapshot and for the
//! power-off, and has them up in between, because the image may go to a USB
//! disk. That is why this only holds the controllers then, and their disks go
//! on. The device phase takes each bus down with its controller ([`take_down`],
//! [`bring_up`]).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_power::device_pm::DevicePmError;
use narf_power::system_pm::{AsyncSystemPm, SystemPmFuture, SystemSleepState};

use crate::attach::HUBS;
use crate::hub::UsbHub;
use crate::usb_power::Sleeper;
use crate::xhci::{self, Xhci};
use crate::{attach, control, legacy, msc, reset_resume, usb2_lpm, usb_power};

/// `USB_RESUME_TIMEOUT` and TRSMRCY: a hub port signals the resume, then
/// the device has time to recover (`usb_port_resume`).
pub(crate) const PORT_RESUME_MS: u64 = 40 + 10;
/// `usb_port_suspend`: a device has up to 10 ms to suspend.
pub(crate) const PORT_SUSPEND_MS: u64 = 10;

/// What wakes the system on one controller.
#[derive(Debug, Default)]
pub(crate) struct Armed {
    /// The devices with remote wakeup set.
    pub(crate) devices: Vec<Sleeper>,
    /// Hub ports that suspended, in the order they went down.
    pub(crate) ports: Vec<(u8, u8)>,
    /// A device lost its port ([`cut_off`]), so that it needs a reset.
    cut_off: bool,
}

/// The hub ports between the devices in `slots` and the root hub, each
/// after every port behind it. `port_of` gives the hub port of a slot.
pub(crate) fn ports_above(slots: &[u8], port_of: impl Fn(u8) -> Option<(u8, u8)>) -> Vec<(u8, u8)> {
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

/// What [`arm`] did on each controller whose bus sleeps.
static ARMED: IrqSafeSpinLock<Vec<(u8, Armed)>> = IrqSafeSpinLock::new(Vec::new());

pub(crate) fn keep_armed(controller: u8, armed: Armed) {
    ARMED.lock().push((controller, armed));
}

pub(crate) fn take_armed(controller: u8) -> Armed {
    let mut all = ARMED.lock();
    let found = all.iter().position(|(id, _)| *id == controller);
    found.map_or_else(Armed::default, |at| all.swap_remove(at).1)
}

/// The root ports of `controller` with a device behind them that wakes the
/// system.
pub(crate) fn armed_root_ports(controller: u8) -> Vec<u8> {
    let all = ARMED.lock();
    let armed = all.iter().filter(|(id, _)| *id == controller);
    armed
        .flat_map(|(_, armed)| armed.devices.iter().map(|device| device.root_port))
        .collect()
}

fn hub(xhci: &Xhci, slot: u8) -> Option<UsbHub> {
    let hubs = HUBS.of(xhci.id()).lock();
    hubs.iter().find(|h| h.hub.slot_id == slot).map(|h| h.hub)
}

/// `usb_enable_remote_wakeup` and `usb_disable_remote_wakeup`. Whether the
/// device took it.
async fn set_remote_wakeup(xhci: &Xhci, device: &Sleeper, on: bool) -> bool {
    let setup = control::remote_wakeup(device.super_speed, on);
    xhci.control_out(
        device.slot,
        setup.bm_request_type,
        setup.b_request,
        setup.w_value,
        setup.w_index,
        &[],
    )
    .await
    .is_ok()
}

/// `choose_wakeup`: a device that runtime PM has suspended sleeps with the
/// remote wakeup that its driver wanted then. It resumes, so that [`arm`] can
/// follow its `power/wakeup`. A driver that parked such a device takes it up
/// again after the sleep (`attach::parked_port_woke`).
async fn resume_idle_devices(xhci: &Xhci) {
    for device in usb_power::suspended_devices(xhci.id()) {
        match device.hub_port {
            Some((hub, port)) => attach::resume_port(xhci, hub, port).await,
            None => usb_power::resume_root_device(xhci, device.root_port).await,
        }
        narf_time::sleep_ms(PORT_RESUME_MS).await;
        if device.remote_wakeup {
            // One that is gone is found after the sleep.
            set_remote_wakeup(xhci, &device, false).await;
        }
    }
}

/// `usb_port_suspend` for every device. One whose `power/wakeup` allows it may
/// wake the system, if anything `wakes` it. Many USB 2 hubs pass a wakeup on
/// only from a suspended port, so the ports above such a device suspend. The
/// other USB 2 ports follow the root hub's (global suspend).
async fn arm(xhci: &Xhci, wakes: bool) -> Armed {
    let mut armed = Armed::default();
    let devices = if wakes {
        usb_power::wakeup_devices(xhci.id())
    } else {
        Vec::new()
    };
    for device in devices {
        // A device that refuses does not prevent the suspend.
        if set_remote_wakeup(xhci, &device, true).await {
            if let Some(hub) = hub(xhci, device.slot).filter(UsbHub::is_super_speed) {
                hub.wake_from_ports(xhci).await;
            }
            armed.devices.push(device);
        }
    }
    armed.cut_off = cut_off(xhci).await;
    let port_of = |slot| usb_power::hub_port_of(xhci.id(), slot);
    let slots: Vec<u8> = armed.devices.iter().map(|d| d.slot).collect();
    for (slot, port) in ports_above(&slots, port_of) {
        let Some(hub) = hub(xhci, slot).filter(|hub| !hub.is_super_speed()) else {
            continue;
        };
        if hub.port_suspend(xhci, port).await.is_ok() {
            armed.ports.push((slot, port));
            narf_time::sleep_ms(PORT_SUSPEND_MS).await;
        }
    }
    // SuperSpeed has no global suspend: every link goes to U3 by itself, and a
    // hub's own only after those behind it.
    for (slot, port) in ports_above(&usb_power::slots(xhci.id()), port_of) {
        let Some(hub) = hub(xhci, slot).filter(UsbHub::is_super_speed) else {
            continue;
        };
        if hub.enter_u3(xhci, port).await.is_ok() {
            armed.ports.push((slot, port));
            narf_time::sleep_ms(PORT_SUSPEND_MS).await;
        }
    }
    armed
}

/// `usb_port_disable` of `usb_suspend`, for the devices with
/// `USB_QUIRK_DISCONNECT_SUSPEND`. Whether there is one.
async fn cut_off(xhci: &Xhci) -> bool {
    let devices = usb_power::devices_to_cut_off(xhci.id());
    for device in &devices {
        match device.hub_port {
            Some((slot, port)) => {
                if let Some(hub) = hub(xhci, slot) {
                    // Without it the device may end the sleep, no more.
                    let _ = hub.port_disable(xhci, port).await;
                }
            }
            None => xhci.disable_root_port(device.root_port),
        }
    }
    !devices.is_empty()
}

/// `usb_port_resume` and `finish_port_resume` for what [`arm`] did.
async fn disarm(xhci: &Xhci, armed: &Armed) {
    for &(slot, port) in armed.ports.iter().rev() {
        if let Some(hub) = hub(xhci, slot) {
            if hub.is_super_speed() {
                if hub.leave_u3(xhci, port).await.is_ok_and(|moved| moved) {
                    narf_time::sleep_ms(PORT_RESUME_MS).await;
                }
                continue;
            }
            if attach::hub_port_suspend_change(xhci, slot, port).await == Some(true) {
                usb_power::hub_port_woke(xhci.id(), slot, port);
            }
            if hub.port_resume(xhci, port).await.is_ok() {
                narf_time::sleep_ms(PORT_RESUME_MS).await;
            }
        }
    }
    for device in &armed.devices {
        // The supervisor finds out if the device is gone.
        set_remote_wakeup(xhci, device, false).await;
    }
}

async fn suspend(xhci: &Xhci) -> Result<Armed, DevicePmError> {
    xhci.hold_for_sleep().await?;
    let result = go_down(xhci, true).await;
    if result.is_err() {
        release(xhci);
    }
    result
}

/// Put the bus of a controller to sleep that is held. After an error it is
/// awake.
async fn go_down(xhci: &Xhci, wakes: bool) -> Result<Armed, DevicePmError> {
    let armed = if xhci.needs_recovery() {
        Some(Armed::default())
    } else {
        let _user = xhci.sleep_user();
        resume_idle_devices(xhci).await;
        if msc::flush_for_sleep(xhci).await {
            usb2_lpm::disable_all(xhci).await;
            Some(arm(xhci, wakes).await)
        } else {
            None
        }
    };
    let Some(armed) = armed else {
        // The bus is still up, and nothing is armed.
        come_up(xhci, &Armed::default()).await;
        return Err(DevicePmError::DriverError);
    };
    if let Err(error) = xhci.suspend_bus(wakes).await {
        come_up(xhci, &armed).await;
        return Err(error);
    }
    Ok(armed)
}

/// Wake the bus of a controller that stays held.
async fn come_up(xhci: &Xhci, armed: &Armed) {
    let slept = xhci.bus_sleeps();
    let kept = xhci.resume_bus().await;
    if kept {
        let _user = xhci.sleep_user();
        disarm(xhci, armed).await;
    }
    if slept || !kept || armed.cut_off {
        // The class drivers resume next. They must not find a device that lost
        // its state.
        Box::pin(reset_resume::run(xhci, kept)).await;
    }
    if !xhci.needs_recovery() {
        let _user = xhci.sleep_user();
        usb2_lpm::enable_all(xhci).await;
    }
}

fn release(xhci: &Xhci) {
    crate::usbfs::notify_resume(xhci.id(), None);
    // hub_activate(HUB_RESUME) looks at every port of every hub.
    for hub in HUBS.of(xhci.id()).lock().iter_mut() {
        hub.walk_pending = true;
    }
    xhci.release_after_sleep();
}

/// Hold a controller for a hibernation. Its supervisor and the drivers start
/// nothing new, and its disks go on.
async fn hold_for_image(xhci: &Xhci) -> Result<(), DevicePmError> {
    xhci.hold_for_sleep().await?;
    if !xhci.needs_recovery() {
        let _user = xhci.sleep_user();
        resume_idle_devices(xhci).await;
    }
    xhci.let_disks_run(true);
    Ok(())
}

/// The bus's part of the freeze and of the power-off in a hibernation.
pub(crate) async fn take_down(xhci: &Xhci, wakes: bool) -> Result<(), DevicePmError> {
    if !xhci.quiet_in_sleep().await {
        return Err(DevicePmError::Busy);
    }
    keep_armed(xhci.id(), go_down(xhci, wakes).await?);
    Ok(())
}

/// The bus's part of the thaw.
pub(crate) async fn bring_up(xhci: &Xhci) {
    come_up(xhci, &take_armed(xhci.id())).await;
}

struct UsbSystemPm;

async fn resume_all() {
    for xhci in xhci::controllers() {
        if xhci.held_for_sleep() {
            bring_up(&xhci).await;
            release(&xhci);
        }
    }
    legacy::sleep::resume_all().await;
}

/// Prepare every controller for `target`. After an error some of them are.
async fn prepare_all(target: SystemSleepState) -> Result<(), DevicePmError> {
    let image = target == SystemSleepState::S4;
    for xhci in xhci::controllers() {
        if image {
            hold_for_image(&xhci).await?;
        } else {
            keep_armed(xhci.id(), suspend(&xhci).await?);
        }
    }
    for controller in legacy::controllers() {
        if image {
            legacy::sleep::hold_for_image(&controller).await?;
        } else {
            keep_armed(controller.id(), legacy::sleep::suspend(&controller).await?);
        }
    }
    Ok(())
}

impl AsyncSystemPm for UsbSystemPm {
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        self.prepare_suspend_target(SystemSleepState::S3)
    }

    fn prepare_suspend_target<'a>(&'a self, target: SystemSleepState) -> SystemPmFuture<'a> {
        Box::pin(async move {
            if !matches!(
                target,
                SystemSleepState::S0Idle | SystemSleepState::S3 | SystemSleepState::S4
            ) {
                return Ok(());
            }
            let result = prepare_all(target).await;
            if result.is_err() {
                resume_all().await;
            }
            result
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async move {
            resume_all().await;
            Ok(())
        })
    }
}

pub(crate) fn register() {
    narf_power::system_pm::register_async_system_pm("usb-bus", Arc::new(UsbSystemPm));
}

#[cfg(feature = "kernel-test")]
#[path = "system_sleep_tests.rs"]
mod tests;
