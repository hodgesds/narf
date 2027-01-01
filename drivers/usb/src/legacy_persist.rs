// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/core/hub.c (GPL-2.0): check_port_resume_type,
//   wait_for_connected, finish_port_resume, usb_reset_and_verify_device,
//   hub_port_init, hub_activate.
// - drivers/usb/core/driver.c (GPL-2.0): usb_resume_device,
//   usb_resume_interface, unbind_marked_interfaces, rebind_marked_interfaces.
// Linux kernel credits: see LICENSES.md.

//! USB persist behind an EHCI, OHCI or UHCI controller. What happens to a
//! device and which drivers go on is decided in [`crate::reset_resume`].
//!
//! The supervisor does this between two rounds, while the resume of the bus
//! waits for it ([`super::sleep`]). A device keeps its address and its entry in
//! the device table, so that its drivers find it. One that does not go on
//! loses its port, and the next round detaches it.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_time::Deadline;

use super::{
    config_endpoints, give_address, hub_port_reset, hub_port_status, power_hub_ports, read_config,
    At, Bound, LegacyController, PortOutcome, ResetAgain,
};
use crate::reset_resume::{
    decide, drivers_go_on, let_go, resume_drivers, Policy, Port, Step, CONNECT_MS, CONNECT_POLL_MS,
    PORT_INIT_TRIES,
};
use crate::usbdev::{self, UsbDev};
use crate::{class_registry, control, hid, hub, usb_authorization, usb_port, usb_power};

/// The devices of a controller, by address.
type Devices = BTreeMap<u8, Bound>;

/// The hub that `device` is on, with its port there.
fn hub_of<'a>(bound: &'a Devices, device: &Bound) -> Option<(&'a Bound, u8)> {
    let (slot, port) = device.parent?;
    Some((bound.get(&slot)?, port))
}

/// Whether there is a device on the port of `device`.
async fn connected(controller: &LegacyController, bound: &Devices, device: &Bound) -> bool {
    match hub_of(bound, device) {
        Some((above, port)) => hub_port_status(above, port)
            .await
            .is_some_and(|status| status & u32::from(hub::PSTAT_CONNECTION) != 0),
        None => controller.port_connected(device.root_port),
    }
}

/// The port of `device`. A device that does not answer although its port is on
/// counts as lost if it `goes_on` after a reset (`retry_reset_resume`).
async fn port_state(
    controller: &LegacyController,
    bound: &Devices,
    device: &Bound,
    goes_on: bool,
) -> Port {
    let on = match hub_of(bound, device) {
        Some((above, port)) => match hub_port_status(above, port).await {
            Some(status) => status & u32::from(hub::PSTAT_ENABLE) != 0,
            None => return Port::Unknown,
        },
        None => controller.port_enabled(device.root_port),
    };
    let same = |now| usb_authorization::same_descriptor(&device.descriptor, &now);
    if on && (!goes_on || device_descriptor(device).await.is_some_and(same)) {
        Port::On
    } else {
        Port::Lost
    }
}

async fn device_descriptor(device: &Bound) -> Option<[u8; 18]> {
    let mut descriptor = [0u8; 18];
    let read = device.usb.control_in(0x80, 6, 0x0100, 0, &mut descriptor);
    (read.await == Ok(descriptor.len())).then_some(descriptor)
}

/// Whether `device`, which was just reset and addressed, is the device `dev`
/// that it was before.
async fn unchanged(device: &Bound, dev: &UsbDev) -> bool {
    let Some(descriptor) = device_descriptor(device).await else {
        return false;
    };
    if !usb_authorization::same_descriptor(&dev.descriptor, &descriptor) {
        return false;
    }
    let bos = if dev.bcd_usb() >= 0x0201 {
        crate::bos::fetch_legacy(&device.usb, crate::usb_quirks::of_dev(dev)).await
    } else {
        None
    };
    let mut configs = Vec::new();
    for index in 0..dev.configs.len() {
        configs.extend(read_config(&device.usb, index as u8).await);
    }
    let serial = hid::identity::device_string(&device.usb, descriptor[16]);
    usbdev::same_sets(dev, bos.as_ref(), &configs)
        && usbdev::same_serial(dev.serial.as_deref(), serial).await
}

/// Switch the port of `device` off, so that the supervisor detaches it and
/// enumerates what is there.
async fn give_up(controller: &LegacyController, bound: &Devices, device: &Bound) {
    match hub_of(bound, device) {
        Some((above, port)) => {
            let _ = above
                .usb
                .control_out(
                    hub::RT_HOST_TO_DEV_CLASS_OTHER,
                    hub::REQ_CLEAR_FEATURE,
                    hub::PORT_ENABLE,
                    u16::from(port),
                    &[],
                )
                .await;
        }
        None => controller.disable_port(device.root_port),
    }
}

/// `usb_reset_and_verify_device`. False if the device is gone, does not work or
/// is another one.
async fn restore(
    controller: &Arc<LegacyController>,
    bound: &Devices,
    device: &Bound,
    dev: &UsbDev,
    connected_by: Deadline,
) -> bool {
    while !connected(controller, bound, device).await {
        if connected_by.expired() {
            return false;
        }
        narf_time::sleep_ms(CONNECT_POLL_MS).await;
    }
    let (slot, generation) = (device.usb.slot_id(), device.usb.generation());
    // What was queued before the reset does not come any more.
    if let Some(token) = controller.pending_token(slot, generation, 1) {
        let _ = controller.stop_token(&token).await;
    }
    controller.drop_configuration(slot, generation).await;

    let speed = device.usb.speed();
    let above = hub_of(bound, device);
    let hub_quirks = above
        .and_then(|(above, _)| above.rec.as_deref())
        .map_or(0, crate::usb_quirks::of_dev);
    let at = At {
        root_port: device.root_port,
        parent: device.parent,
        speed,
        tt: controller.translator(slot),
    };
    for _ in 0..PORT_INIT_TRIES {
        if controller.halted() {
            return false;
        }
        let (reset, again) = match above {
            Some((hub, port)) => (
                hub_port_reset(hub, port).await,
                ResetAgain::Hub { hub, port },
            ),
            None => (
                match controller.port_reset(device.root_port).await {
                    PortOutcome::Speed(speed) => Some(speed),
                    PortOutcome::Companion | PortOutcome::Gone => None,
                },
                ResetAgain::Root(device.root_port),
            ),
        };
        match reset {
            Some(now) if now == speed => {}
            // `hub_port_init` allows no change of the speed.
            Some(_) => return false,
            None => continue,
        }
        if give_address(controller, at, hub_quirks, slot, again).await {
            // From here on the device answers as `slot` again.
            controller.remove_device(0).await;
            return unchanged(device, dev).await && configure(controller, device, dev).await;
        }
    }
    false
}

/// The configuration that `dev` had, and its drivers' part of the reset
/// (`usb_resume_interface` with `reset_resume`).
async fn configure(controller: &LegacyController, device: &Bound, dev: &UsbDev) -> bool {
    let value = dev.config_value();
    let Some(config) = dev.active_config() else {
        return value == 0;
    };
    let setup = control::set_configuration(value);
    let set = device.usb.control_out(
        setup.bm_request_type,
        setup.b_request,
        setup.w_value,
        setup.w_index,
        &[],
    );
    if set.await.is_err() {
        return false;
    }
    // Every interface is at setting 0 again.
    dev.set_config_value(value);
    let endpoints = config_endpoints(config);
    if !endpoints.is_empty() && device.usb.configure_endpoints(&endpoints).await.is_err() {
        return false;
    }
    if device.hub_ports.is_some() {
        // `hub_reset_resume`: its ports have lost their power.
        let Some(descriptor) = controller.hub_descriptor(dev.slot) else {
            return false;
        };
        power_hub_ports(&device.usb, &descriptor).await;
        usb_port::hub_was_reset(controller.id, dev.slot);
        return true;
    }
    resume_drivers(None, dev, config).await
}

/// The step for each device, parents first.
async fn plan(controller: &LegacyController, bound: &Devices) -> Vec<(u8, Step)> {
    let mut slots: Vec<u8> = bound.keys().copied().collect();
    slots.sort_by_key(|&slot| controller.topo_level(slot));
    let mut steps: Vec<(u8, Step)> = Vec::new();
    for slot in slots {
        let Some((device, dev)) = in_slot(bound, slot) else {
            continue;
        };
        let above = steps
            .iter()
            .find(|(hub, _)| device.parent.is_some_and(|(above, _)| above == *hub))
            .map_or(Step::Stay, |&(_, step)| step);
        let policy = Policy {
            in_place: device.hub_ports.is_some() || drivers_go_on(dev),
            persist: usb_power::persist_enabled(dev),
            quirks: crate::usb_quirks::of_dev(dev),
        };
        let port = if above == Step::Stay {
            port_state(controller, bound, device, policy.in_place).await
        } else {
            Port::Lost
        };
        steps.push((slot, decide(port, above, policy)));
    }
    steps
}

/// A device that is in the registry.
fn in_slot(bound: &Devices, slot: u8) -> Option<(&Bound, &Arc<UsbDev>)> {
    let device = bound.get(&slot)?;
    Some((device, device.rec.as_ref()?))
}

/// `usb_resume` for the devices of a controller whose bus slept. Every wait in
/// here has a limit.
pub(super) async fn run(controller: &Arc<LegacyController>, bound: &Devices) {
    // The devices of one that does not work go in the next round, and so do
    // those that are lost while a driver still binds.
    if controller.halted() || class_registry::probing(controller.id, None) {
        return;
    }
    let steps = Box::pin(plan(controller, bound)).await;
    let mut unbound: Vec<(Arc<UsbDev>, Vec<u8>)> = Vec::new();
    // Children first, so that a hub is still there for them.
    for &(slot, step) in steps.iter().rev() {
        let Some((device, dev)) = in_slot(bound, slot) else {
            continue;
        };
        match step {
            Step::Stay => {}
            Step::Reset => unbound.push((dev.clone(), let_go(dev).await)),
            Step::Detach => give_up(controller, bound, device).await,
        }
    }
    let mut connected_by = Deadline::after_ms(CONNECT_MS);
    let mut gone: Vec<u8> = Vec::new();
    for &(slot, _) in steps.iter().filter(|(_, step)| *step == Step::Reset) {
        let Some((device, dev)) = in_slot(bound, slot) else {
            continue;
        };
        // Its hub did not come back.
        if device.parent.is_some_and(|(hub, _)| gone.contains(&hub)) {
            gone.push(slot);
            continue;
        }
        if !Box::pin(restore(controller, bound, device, dev, connected_by)).await {
            gone.push(slot);
            give_up(controller, bound, device).await;
            continue;
        }
        if device.hub_ports.is_some() {
            connected_by = Deadline::after_ms(CONNECT_MS);
        }
        if let Some(config) = dev.active_config() {
            let changed = Box::pin(hid::raw::reset_resume(dev, config)).await;
            unbound.push((dev.clone(), changed));
        }
    }
    unbound.retain(|(dev, _)| !gone.contains(&dev.slot));
    for (dev, ifaces) in &unbound {
        for &iface in ifaces {
            usb_authorization::rebind_interface(dev, iface);
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "legacy_persist_tests.rs"]
mod tests;
