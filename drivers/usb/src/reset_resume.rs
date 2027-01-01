// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/core/hub.c (GPL-2.0): check_port_resume_type,
//   wait_for_connected, finish_port_resume, usb_reset_and_verify_device,
//   hub_port_init.
// - drivers/usb/core/driver.c (GPL-2.0): usb_resume_device,
//   usb_resume_interface, unbind_marked_interfaces, rebind_marked_interfaces.
// Linux kernel credits: see LICENSES.md.

//! USB persist: devices that go on after a sleep in which their port lost its
//! state, or their controller was reset.
//!
//! Such a device has forgotten its address and its configuration. If its
//! `power/persist` allows it, it is reset, addressed and configured again, and
//! it stays the device it was, provided that all of its descriptors and its
//! serial number are the same as before. Otherwise another device may have
//! come to the port, so the old one is disconnected.
//!
//! The drivers that can go on with a device after a reset are those that have a
//! `reset_resume` in Linux ([`DRIVERS`]), hubs, HID, and modules that say so. A
//! device with another driver is disconnected and found again by the supervisor,
//! which binds the driver anew.
//!
//! All of this runs in the resume of the bus, before the class drivers resume
//! and while the supervisor is still held. So it must not wait for either.
//!
//! This file does it for an xHCI. `legacy::persist` does for EHCI, OHCI and
//! UHCI, with the same decisions and the same drivers.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::sync::SharedRegistryLock;
use narf_scheduler::TaskId;
use narf_time::Deadline;

use crate::attach::{self, HUBS};
use crate::hub::{self, UsbHub};
use crate::usb_quirks::flags;
use crate::usbdev::{self, Link, Owner, UsbDev};
use crate::xhci::{PortSpeed, Route, Topology, Xhci, MAX_CONTROLLERS};
use crate::{
    asix, cdc_acm, class_registry, control, hid, module_datapath, msc, serial, uac, usb3_lpm,
    usb_authorization, usb_port, usb_power, usbfs, usbnet, uvc,
};

/// `wait_for_connected`: how long a device may take to show up on its port.
pub(crate) const CONNECT_MS: u64 = 2_000;
pub(crate) const CONNECT_POLL_MS: u64 = 20;
/// `PORT_INIT_TRIES`.
pub(crate) const PORT_INIT_TRIES: usize = 4;
/// The driver of the interfaces that [`hid`] binds.
const USBHID: &str = "usbhid";

/// The controllers on which [`run`] works now.
static RUNNING: [AtomicBool; MAX_CONTROLLERS] = [const { AtomicBool::new(false) }; MAX_CONTROLLERS];

/// The recovery epoch of each controller for which [`run`] has already dropped
/// the bindings of the devices that are gone.
static SETTLED: [AtomicU64; MAX_CONTROLLERS] =
    [const { AtomicU64::new(u64::MAX) }; MAX_CONTROLLERS];

/// Whether [`run`] sets the devices of `controller` up again. Its disks take
/// no request then.
pub(crate) fn is_running(controller: u8) -> bool {
    RUNNING
        .get(usize::from(controller))
        .is_some_and(|running| running.load(Ordering::SeqCst))
}

struct Running(u8);

impl Running {
    fn start(controller: u8) -> Self {
        Self::set(controller, true);
        Self(controller)
    }

    fn set(controller: u8, on: bool) {
        if let Some(running) = RUNNING.get(usize::from(controller)) {
            running.store(on, Ordering::SeqCst);
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        Self::set(self.0, false);
    }
}

/// The root ports whose device went on after the reset that began `epoch`, as
/// a bit mask. `None` if [`run`] did not follow that reset, so that every
/// binding still has to go.
pub(crate) fn claimed_after_reset(xhci: &Xhci, epoch: u64) -> Option<u128> {
    let settled = SETTLED.get(usize::from(xhci.id()))?;
    if settled.load(Ordering::SeqCst) != epoch {
        return None;
    }
    let ports = (1..=xhci.max_ports()).filter(|&port| xhci.slot_for_route(port, 0).is_some());
    Some(ports.fold(0u128, |mask, port| mask | (1u128 << (port & 127))))
}

/// What a port says about its device after the sleep.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Port {
    /// It is on, and the device kept its state.
    On,
    /// It lost its power, or the device is not there or does not answer.
    Lost,
    /// The hub gives no answer. The supervisor looks into it.
    Unknown,
}

/// What happens to a device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// It kept its state and goes on.
    Stay,
    /// It is reset and goes on (`udev->reset_resume`).
    Reset,
    /// It is disconnected. The supervisor finds what is on the port.
    Detach,
}

/// What decides about a device, apart from its port.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Policy {
    /// Its drivers can go on after a reset.
    pub(crate) in_place: bool,
    /// `udev->persist_enabled`.
    pub(crate) persist: bool,
    /// Its `USB_QUIRK_*` flags.
    pub(crate) quirks: u32,
}

/// `check_port_resume_type` and the start of `finish_port_resume`. `above` is
/// the step of the hub that the device is on.
pub(crate) fn decide(port: Port, above: Step, policy: Policy) -> Step {
    if above == Step::Detach {
        return Step::Detach;
    }
    // A hub that is reset switches its ports off.
    let lost = above == Step::Reset || port == Port::Lost;
    let wanted = port != Port::Unknown && policy.quirks & flags::RESET_RESUME != 0;
    if !lost && !wanted {
        return Step::Stay;
    }
    let allowed = policy.quirks & flags::RESET == 0 && (policy.persist || !lost);
    if allowed && policy.in_place {
        Step::Reset
    } else {
        Step::Detach
    }
}

/// `hub_port_init`: "Don't allow speed changes at reset, except usb 3.0 to
/// faster".
fn may_change_speed(before: PortSpeed, now: PortSpeed) -> bool {
    now == before || (before, now) == (PortSpeed::Super, PortSpeed::SuperPlus)
}

/// What a driver does after a reset of its device. False if it cannot go on.
type Resumed<'a> = Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

/// A driver's part of the reset, with the device's configuration set again.
/// What the driver's own resume from a system sleep does comes after it.
enum Resume {
    /// A driver for xHCI only.
    Xhci(for<'a> fn(&'a Xhci, &'a UsbDev, &'a [u8]) -> Resumed<'a>),
    /// One that works on every host controller.
    Any(for<'a> fn(&'a UsbDev, &'a [u8]) -> Resumed<'a>),
}

/// A driver with a `reset_resume`.
struct Driver {
    /// Its names on the interfaces that it holds.
    names: &'static [&'static str],
    /// Whether it drives `(controller, slot)`.
    drives: fn(u8, u8) -> bool,
    resume: Resume,
}

/// The drivers of whole devices. One device may have several of them, such as a
/// camera with a microphone.
static DRIVERS: &[Driver] = &[
    Driver {
        names: &["usb-storage"],
        drives: msc::is_bound,
        resume: Resume::Xhci(|xhci, dev, config| {
            Box::pin(async move { msc::reset_resume(xhci, dev.slot, config).await.is_ok() })
        }),
    },
    Driver {
        names: &["cdc_acm"],
        drives: cdc_acm::is_bound,
        resume: Resume::Xhci(|xhci, dev, config| {
            Box::pin(async move { cdc_acm::reset_resume(xhci, dev.slot, config).await.is_ok() })
        }),
    },
    Driver {
        names: &["usbserial_generic"],
        drives: serial::port::reset_resumes,
        resume: Resume::Xhci(|xhci, dev, config| {
            Box::pin(async move {
                serial::port::reset_resume(xhci, dev.slot, config)
                    .await
                    .is_ok()
            })
        }),
    },
    Driver {
        names: &["uvcvideo"],
        drives: uvc::is_bound,
        resume: Resume::Xhci(|xhci, dev, _| {
            Box::pin(async move {
                uvc::reset_resume_with(xhci, dev.slot).await;
                true
            })
        }),
    },
    Driver {
        names: &["snd-usb-audio"],
        drives: uac::is_bound,
        resume: Resume::Xhci(|xhci, dev, config| {
            Box::pin(async move {
                let ids = (dev.vendor(), dev.product_id());
                uac::reset_resume(xhci, dev.slot, ids, config).await.is_ok()
            })
        }),
    },
    Driver {
        names: &[USBHID],
        drives: hid::touchpad::is_bound,
        resume: Resume::Xhci(|xhci, dev, config| {
            Box::pin(hid::touchpad::reset_resume(xhci, dev, config))
        }),
    },
    Driver {
        names: &[USBHID],
        drives: hid::rmi_elan::is_bound,
        resume: Resume::Xhci(|xhci, dev, config| {
            Box::pin(hid::rmi_elan::reset_resume(xhci, dev, config))
        }),
    },
    Driver {
        names: &[USBHID],
        drives: hid::wacom::is_bound,
        resume: Resume::Xhci(|xhci, dev, config| {
            Box::pin(hid::wacom::reset_resume(xhci, dev, config))
        }),
    },
    // The network adapters. A class of the USB forum has another name here than
    // the vendors' chips, r8152, ax88179 and lan95xx.
    Driver {
        names: &["cdc_ether", CLASS_DRIVER],
        drives: usbnet::is_bound,
        resume: Resume::Any(|dev, config| {
            Box::pin(usbnet::reset_resume(dev.controller, dev.slot, config))
        }),
    },
    Driver {
        names: &[CLASS_DRIVER],
        drives: asix::is_bound,
        resume: Resume::Any(|dev, _| Box::pin(asix::reset_resume(dev.controller, dev.slot))),
    },
];

/// The name of the drivers in the class registry.
const CLASS_DRIVER: &str = "narf_module";

/// Those of [`DRIVERS`] that drive `dev`.
fn drivers_of(dev: &UsbDev) -> impl Iterator<Item = &'static Driver> {
    let (controller, slot) = (dev.controller, dev.slot);
    DRIVERS
        .iter()
        .filter(move |driver| (driver.drives)(controller, slot))
}

/// Whether the drivers of `dev` can go on after a reset. A device without a
/// driver can as well: it keeps its `authorized`. usbfs is no driver here, its
/// claims end with the reset, as in Linux.
fn goes_on(dev: &UsbDev) -> bool {
    is_hub(dev) || drivers_go_on(dev) && !hid::has_boot_driver(dev.controller, dev.slot)
}

/// [`goes_on`] for a device that is no hub.
pub(crate) fn drivers_go_on(dev: &UsbDev) -> bool {
    if module_datapath::reset_resumes(module_token(dev)) {
        return true;
    }
    let goes_on = |(iface, owner): (u8, Owner)| match owner {
        Owner::File(_) => true,
        Owner::Driver(name) => {
            hid::raw::binds_interface(dev.controller, dev.slot, iface)
                || drivers_of(dev).any(|driver| driver.names.contains(&name))
        }
    };
    dev.claims().into_iter().all(goes_on)
}

fn module_token(dev: &UsbDev) -> u64 {
    class_registry::module_usb_token(dev.controller, dev.slot)
}

fn is_hub(dev: &UsbDev) -> bool {
    HUBS.of(dev.controller)
        .lock()
        .iter()
        .any(|h| h.hub.slot_id == dev.slot)
}

/// The port that a device is on.
enum Place {
    Root(u8),
    Hub {
        hub: UsbHub,
        route: Route,
        tier: u32,
        port: u8,
    },
}

impl Place {
    fn of(dev: &UsbDev) -> Option<Self> {
        if dev.parent_slot.is_none() {
            return Some(Self::Root(dev.root_port));
        }
        let (slot, port) = dev.hub_port()?;
        let hubs = HUBS.of(dev.controller).lock();
        let parent = hubs.iter().find(|h| h.hub.slot_id == slot)?;
        Some(Self::Hub {
            hub: parent.hub,
            route: parent.route_string,
            tier: parent.tier,
            port,
        })
    }

    async fn state(&self, xhci: &Xhci) -> Port {
        let on = match self {
            Self::Root(port) => xhci.root_port_enabled(*port),
            Self::Hub { hub, port, .. } => match hub.port_status(xhci, *port).await {
                Ok(status) => status & u32::from(hub::PSTAT_ENABLE) != 0,
                Err(_) => return Port::Unknown,
            },
        };
        if on {
            Port::On
        } else {
            Port::Lost
        }
    }

    async fn connected(&self, xhci: &Xhci) -> bool {
        match self {
            Self::Root(port) => xhci.port_connected(*port),
            Self::Hub { hub, port, .. } => hub
                .port_status(xhci, *port)
                .await
                .is_ok_and(|status| status & u32::from(hub::PSTAT_CONNECTION) != 0),
        }
    }

    /// `hub_port_warm_reset_required`: the link hangs, so that the port may
    /// not show its device before it is reset.
    async fn hangs(&self, xhci: &Xhci) -> bool {
        match self {
            // [`run`] frees them all at once.
            Self::Root(_) => false,
            Self::Hub { hub, port, .. } => hub
                .port_status(xhci, *port)
                .await
                .is_ok_and(|status| hub.needs_warm_reset(status)),
        }
    }

    /// `wait_for_connected`, and what `check_port_resume_type` makes of a port
    /// that shows no device.
    async fn wait_connected(&self, xhci: &Xhci, by: Deadline) -> bool {
        loop {
            if self.connected(xhci).await {
                return true;
            }
            if by.expired() {
                return self.hangs(xhci).await;
            }
            narf_time::sleep_ms(CONNECT_POLL_MS).await;
        }
    }

    /// `hub_port_reset`. Gives the link that the device has now.
    async fn reset(&self, xhci: &Xhci) -> Option<Link> {
        match self {
            Self::Root(port) => {
                xhci.port_reset(*port).await.ok()?;
                Some(Link {
                    speed: xhci.port_speed(*port)?,
                    lanes: xhci.port_lanes(*port),
                })
            }
            Self::Hub { hub, port, .. } => {
                // The supervisor need not compare the device once more, unless
                // the connection changes again.
                let _ = xhci
                    .control_out(
                        hub.slot_id,
                        hub::RT_HOST_TO_DEV_CLASS_OTHER,
                        hub::REQ_CLEAR_FEATURE,
                        hub::C_PORT_CONNECTION,
                        u16::from(*port),
                        &[],
                    )
                    .await;
                hub.port_reset(xhci, *port).await.ok()?;
                let (speed, lanes) = hub.port_link(xhci, *port).await.ok()?;
                Some(Link { speed, lanes })
            }
        }
    }

    fn topology(&self, speed: PortSpeed) -> Topology {
        match self {
            Self::Root(_) => Topology::ROOT,
            Self::Hub {
                hub,
                route,
                tier,
                port,
            } => hub.child_topology(*route, *tier, *port, speed),
        }
    }
}

/// The port of `dev`. A device whose port is on but that does not answer counts
/// as lost if it `goes_on` after a reset (`retry_reset_resume`).
async fn port_state(xhci: &Xhci, dev: &UsbDev, goes_on: bool) -> Port {
    let Some(place) = Place::of(dev) else {
        return Port::Unknown;
    };
    let port = place.state(xhci).await;
    if port == Port::On && goes_on && !usbdev::still_there(xhci, dev.slot, false).await {
        return Port::Lost;
    }
    port
}

/// The step for each of `devs`, which come parents first. After a reset of the
/// controller (`kept` is false) every device has lost its state.
async fn plan(xhci: &Xhci, devs: Vec<Arc<UsbDev>>, kept: bool) -> Vec<(Arc<UsbDev>, Step)> {
    let mut steps: Vec<(Arc<UsbDev>, Step)> = Vec::new();
    for dev in devs {
        let above = steps
            .iter()
            .find(|(hub, _)| dev.parent_slot == Some(hub.slot))
            .map_or(if kept { Step::Stay } else { Step::Reset }, |&(_, s)| s);
        let policy = Policy {
            in_place: goes_on(&dev),
            persist: usb_power::persist_enabled(&dev),
            quirks: crate::usb_quirks::of_dev(&dev),
        };
        let port = if above == Step::Stay {
            port_state(xhci, &dev, policy.in_place).await
        } else {
            Port::Lost
        };
        let step = decide(port, above, policy);
        steps.push((dev, step));
    }
    steps
}

/// `unbind_marked_interfaces`: the programs that use `dev` through usbfs lose
/// its interfaces. Gives their numbers. The drivers of a device that is reset
/// can go on.
pub(crate) async fn let_go(dev: &UsbDev) -> Vec<u8> {
    let mut ifaces = Vec::new();
    for (iface, owner) in dev.claims() {
        if matches!(owner, Owner::File(_)) {
            usbfs::disconnect_interface(dev, iface).await;
            ifaces.push(iface);
        }
    }
    ifaces
}

/// `usb_disconnect`. Nothing here waits for a driver, which may itself wait for
/// the end of the resume.
fn disconnect(dev: &UsbDev) {
    // The hub goes first, so nothing below finds it again.
    let _ = attach::take_hub(dev.controller, dev.slot);
    attach::unbind_classes(dev.controller, dev.slot);
    let _ = hid::raw::drop_bindings(dev);
    usbdev::remove(dev.controller, dev.slot);
}

/// `usb_reset_and_verify_device`. False if the device is gone, does not work or
/// is another one. Its slot is free then.
async fn restore(xhci: &Xhci, dev: &UsbDev, connected_by: Deadline) -> bool {
    let Some(place) = Place::of(dev) else {
        return false;
    };
    if !place.wait_connected(xhci, connected_by).await {
        return false;
    }
    for _ in 0..PORT_INIT_TRIES {
        if xhci.needs_recovery() {
            return false;
        }
        match place.reset(xhci).await {
            Some(link) if may_change_speed(dev.speed(), link.speed) => dev.set_link(link),
            Some(_) => return false,
            None => continue,
        }
        if xhci.take_slot(dev.slot).await.is_err() {
            continue;
        }
        let addressed = xhci
            .readdress_device(
                dev.slot,
                dev.generation,
                dev.root_port,
                dev.speed(),
                place.topology(dev.speed()),
            )
            .await
            .is_ok();
        let same = addressed && usbdev::unchanged(xhci, dev).await;
        if same {
            usb3_lpm::after_reset(xhci, dev).await;
        }
        if same && configure(xhci, dev).await {
            usb3_lpm::configured(xhci, dev).await;
            return true;
        }
        let _ = xhci.give_back_slot(dev.slot).await;
        if addressed {
            return false;
        }
    }
    false
}

/// The configuration that `dev` had, and its drivers' part of the reset
/// (`usb_resume_interface` with `reset_resume`).
async fn configure(xhci: &Xhci, dev: &UsbDev) -> bool {
    let value = dev.config_value();
    let Some(config) = dev.active_config() else {
        return value == 0;
    };
    let setup = control::set_configuration(value);
    let set = xhci
        .control_out(
            dev.slot,
            setup.bm_request_type,
            setup.b_request,
            setup.w_value,
            setup.w_index,
            &[],
        )
        .await;
    if set.is_err() {
        return false;
    }
    // Every interface is at setting 0 again.
    dev.set_config_value(value);
    if is_hub(dev) {
        return restart_hub(xhci, dev, config).await;
    }
    resume_drivers(Some(xhci), dev, config).await
}

/// The drivers' part of the reset of `dev`, which is on `xhci` or on another
/// kind of controller. False if one cannot go on.
pub(crate) async fn resume_drivers(xhci: Option<&Xhci>, dev: &UsbDev, config: &[u8]) -> bool {
    let token = module_token(dev);
    if module_datapath::reset_resumes(token) && module_datapath::reset_resume(token).await.is_err()
    {
        return false;
    }
    for driver in drivers_of(dev) {
        let resumed = match (&driver.resume, xhci) {
            (Resume::Any(resume), _) => resume(dev, config).await,
            (Resume::Xhci(resume), Some(xhci)) => resume(xhci, dev, config).await,
            (Resume::Xhci(_), None) => false,
        };
        if !resumed {
            return false;
        }
    }
    true
}

/// `hub_reset_resume`: the hub is set up as in its probe, and its ports get
/// their power back.
async fn restart_hub(xhci: &Xhci, dev: &UsbDev, config: &[u8]) -> bool {
    let Some(iface) = hub::find_hub_interface(config) else {
        return false;
    };
    let (_, _, protocol) = dev.class_triple();
    let Ok(mut hub) = UsbHub::attach(xhci, dev.slot, iface, protocol, dev.speed(), config).await
    else {
        return false;
    };
    let marked = xhci
        .mark_as_hub(
            dev.slot,
            hub.descriptor.num_ports,
            hub.is_multi_tt(),
            hub.descriptor.tt_think_time(),
        )
        .await;
    if marked.is_err() {
        return false;
    }
    // Without it the supervisor's walk sees the changes of the ports.
    let _ = hub.activate(xhci).await;
    usb_port::hub_was_reset(xhci.id(), dev.slot);
    let mut hubs = HUBS.of(xhci.id()).lock();
    let Some(binding) = hubs.iter_mut().find(|h| h.hub.slot_id == dev.slot) else {
        return false;
    };
    binding.hub = hub;
    binding.suspended_downstream = 0;
    true
}

// ── Runtime PM ──────────────────────────────────────────────────────

/// A device that a task resets because its port resumed.
struct InReset {
    controller: u8,
    slot: u8,
    task: TaskId,
}

static IN_RESET: SharedRegistryLock<Vec<InReset>> = SharedRegistryLock::new(Vec::new());

/// The right to resume a device that needs a reset then. Until it is dropped,
/// the other tasks that want the device wait in [`wait_for_reset`].
pub(crate) struct ResumeTurn {
    controller: u8,
    slot: u8,
}

impl ResumeTurn {
    /// `None` if another task has it.
    pub(crate) fn take(controller: u8, slot: u8) -> Option<Self> {
        let mut resets = IN_RESET.lock();
        if resets
            .iter()
            .any(|r| (r.controller, r.slot) == (controller, slot))
        {
            return None;
        }
        resets.push(InReset {
            controller,
            slot,
            task: narf_scheduler::current_task_id(),
        });
        Some(Self { controller, slot })
    }
}

impl Drop for ResumeTurn {
    fn drop(&mut self) {
        let me = (self.controller, self.slot);
        IN_RESET.lock().retain(|r| (r.controller, r.slot) != me);
    }
}

/// How long a task waits for the reset by another one.
const RESET_WAIT_MS: u64 = 40_000;

/// Whether a task other than the running one resets the device in `slot`. The
/// one that does has its drivers use the device meanwhile.
fn others_reset(controller: u8, slot: impl Fn() -> Option<u8>) -> bool {
    let resets = IN_RESET.lock();
    if resets.is_empty() {
        return false;
    }
    let (me, slot) = (narf_scheduler::current_task_id(), slot());
    resets
        .iter()
        .any(|r| r.controller == controller && Some(r.slot) == slot && r.task != me)
}

/// Wait while another task resets the device on port `port` of the hub in
/// `hub_slot`.
pub(crate) async fn wait_for_reset(controller: u8, hub_slot: u8, port: u8) {
    let slot = || usb_power::slot_on(controller, hub_slot, port);
    let deadline = Deadline::after_ms(RESET_WAIT_MS);
    while others_reset(controller, slot) && !deadline.expired() {
        narf_time::sleep_ms(1).await;
    }
}

/// `usb_port_resume` of a device with `USB_QUIRK_RESET_RESUME`: its port is
/// awake again, and now it is reset, and its drivers go on with it. A device
/// that does not come back is disconnected, and the supervisor looks at the
/// port again.
///
/// Boxed with a named type: the drivers use the resume of a port themselves.
pub(crate) fn after_port_resume<'a>(
    xhci: &'a Xhci,
    slot: u8,
) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        let controller = xhci.id();
        let Some(dev) = usbdev::find(controller, slot) else {
            return;
        };
        let mut unbound = let_go(&dev).await;
        // `restore` finds out if it did not go.
        let _ = xhci.give_back_slot(slot).await;
        if Box::pin(restore(xhci, &dev, Deadline::after_ms(CONNECT_MS))).await {
            if let Some(config) = dev.active_config() {
                unbound.extend(Box::pin(hid::raw::reset_resume(&dev, config)).await);
            }
            for iface in unbound {
                usb_authorization::rebind_interface(&dev, iface);
            }
            return;
        }
        disconnect(&dev);
        usb_authorization::port_disconnected(controller, dev.root_port, dev.route);
        if let Some((hub, port)) = dev.hub_port() {
            attach::forget_child(controller, hub, port);
        }
        xhci.request_port_check();
    })
}

// ── A system sleep, continued ───────────────────────────────────────

/// Take apart what does not go on, after a reset of the controller, which freed
/// every slot.
fn drop_all_but(xhci: &Xhci, resets: &[u8]) {
    let controller = xhci.id();
    usb_authorization::controller_reset_except(controller, resets);
    attach::detach_bindings_except(controller, resets);
    // Of the hubs' ports only those with a device that goes on stay taken.
    let taken: Vec<(u8, u8)> = usbdev::all()
        .iter()
        .filter(|d| d.controller == controller)
        .filter_map(|d| d.hub_port())
        .collect();
    for hub in HUBS.of(controller).lock().iter_mut() {
        hub.bound_downstream &= taken
            .iter()
            .filter(|(slot, _)| *slot == hub.hub.slot_id)
            .fold(0u64, |ports, (_, port)| ports | (1u64 << (port & 63)));
    }
    if let Some(settled) = SETTLED.get(usize::from(controller)) {
        settled.store(xhci.recovery_epoch(), Ordering::SeqCst);
    }
}

/// `usb_resume` for the devices of a controller that is held after a sleep.
/// `kept` is false if the controller was reset, so that no slot is left. Every
/// wait in here has a limit.
pub(crate) async fn run(xhci: &Xhci, kept: bool) {
    let controller = xhci.id();
    let _running = Running::start(controller);
    if xhci.needs_recovery()
        || class_registry::probing(controller, None)
        || !xhci.quiet_in_sleep().await
    {
        // The supervisor resets the controller, waits for the drivers that are
        // still binding, or looks at each port.
        if !kept {
            usb_authorization::controller_reset(controller);
            attach::detach_all_bindings(controller);
        }
        return;
    }
    let _user = xhci.sleep_user();

    let mut devs = usbdev::all();
    devs.retain(|d| d.controller == controller);
    devs.sort_by_key(|d| attach::route_level(d.route));
    let mut steps = Box::pin(plan(xhci, devs, kept)).await;

    // Children first, so that a hub is still there for them.
    let mut unbound: Vec<(Arc<UsbDev>, Vec<u8>)> = Vec::new();
    for (dev, step) in steps.iter().rev() {
        match step {
            Step::Reset => unbound.push((dev.clone(), let_go(dev).await)),
            Step::Detach if kept => disconnect(dev),
            Step::Detach | Step::Stay => {}
        }
        if kept && *step != Step::Stay {
            // `restore` finds out if it did not go.
            let _ = xhci.give_back_slot(dev.slot).await;
        }
    }
    steps.retain(|&(_, step)| step == Step::Reset);
    if !kept {
        let resets: Vec<u8> = steps.iter().map(|(dev, _)| dev.slot).collect();
        drop_all_but(xhci, &resets);
    }

    if !steps.is_empty() {
        // A USB 3 root port that hangs shows no device before that.
        xhci.reset_stuck_ports().await;
    }
    // The ports of all devices settle at the same time. Those of a hub do once
    // it has its power back.
    let mut connected_by = Deadline::after_ms(CONNECT_MS);
    let mut gone: Vec<u8> = Vec::new();
    for (dev, _) in &steps {
        // Its hub did not come back.
        let orphan = dev.parent_slot.is_some_and(|hub| gone.contains(&hub));
        if !orphan && Box::pin(restore(xhci, dev, connected_by)).await {
            if is_hub(dev) {
                connected_by = Deadline::after_ms(CONNECT_MS);
            }
            if let Some(config) = dev.active_config() {
                let changed = Box::pin(hid::raw::reset_resume(dev, config)).await;
                unbound.push((dev.clone(), changed));
            }
            continue;
        }
        gone.push(dev.slot);
        disconnect(dev);
        // What is on the port now is a new device.
        usb_authorization::port_disconnected(controller, dev.root_port, dev.route);
    }
    unbound.retain(|(dev, _)| !gone.contains(&dev.slot));
    for (dev, ifaces) in &unbound {
        for &iface in ifaces {
            usb_authorization::rebind_interface(dev, iface);
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "reset_resume_tests.rs"]
mod tests;
