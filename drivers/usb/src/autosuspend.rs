// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/core/driver.c (GPL-2.0): usb_runtime_suspend,
//   usb_autoresume_device, usb_autosuspend_device.
// - drivers/usb/core/hub.c (GPL-2.0): hub_suspend, hub_quiesce, hub_resume,
//   hub_activate, usb_port_suspend, usb_port_resume, usb_remote_wakeup,
//   hub_id_table.
// Linux kernel credits: see LICENSES.md.

//! One device goes to sleep while the system runs, and wakes up again.
//!
//! `usb_power` says which device may sleep, and `attach::idle_suspend_pass`
//! when. This is how: [`suspend`] and [`wake`], for a device on a root port or
//! on the port of a hub.
//!
//! A hub sleeps once every device behind it does. It stays able to wake the
//! host, for a new device as well as for one that signals. Nothing reaches a
//! device behind a hub that sleeps, so a device wakes up from the root hub
//! down. The supervisor then looks at the ports of each hub that woke.
//!
//! A port changes under a [`Turn`]. A driver that wants its device counts as a
//! user first and asks [`is_down`] after that, and [`suspend`] takes the turn
//! first and looks for users after that. So they cannot miss each other.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_time::{monotonic_ns, Deadline};

use crate::attach::{self, HubBinding, HUBS, IDLE_SUSPEND_NS};
use crate::hub::UsbHub;
use crate::system_sleep::{set_remote_wakeup, PORT_SUSPEND_MS};
use crate::usbdev::{self, UsbDev};
use crate::xhci::Xhci;
use crate::{uac, usb2_lpm, usb_power};

/// `USB_SS_PORT_U0_WAKE_TIME`: after a SuperSpeed hub woke up, the links behind
/// it get this long to train before it may sleep again.
const LINK_TRAINING_NS: u64 = 200 * 1_000_000;
/// `hub_activate`: the same links need this long to say whether they woke up.
const LINK_WAKE_MS: u64 = 20;
/// How long a port waits for its turn. Five hubs may have to wake up in it.
const TURN_MS: u64 = 5_000;

/// The port that a device is on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    Root(u8),
    /// The slot of a hub, and its port.
    Hub(u8, u8),
}

/// The ports that change now, with their controllers.
static TURNS: IrqSafeSpinLock<[Option<(u8, Place)>; 32]> = IrqSafeSpinLock::new([None; 32]);

/// The right to suspend or to resume one port.
struct Turn(u8, Place);

impl Turn {
    fn try_take(controller: u8, place: Place) -> Option<Self> {
        let mut turns = TURNS.lock();
        if turns.contains(&Some((controller, place))) {
            return None;
        }
        *turns.iter_mut().find(|turn| turn.is_none())? = Some((controller, place));
        Some(Self(controller, place))
    }

    async fn take(controller: u8, place: Place) -> Option<Self> {
        let deadline = Deadline::after_ms(TURN_MS);
        loop {
            let turn = Self::try_take(controller, place);
            if turn.is_some() || deadline.expired() {
                return turn;
            }
            narf_time::sleep_ms(1).await;
        }
    }

    fn is_taken(controller: u8, which: impl Fn(Place) -> bool) -> bool {
        let turns = TURNS.lock();
        turns
            .iter()
            .flatten()
            .any(|&(id, place)| id == controller && which(place))
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut turns = TURNS.lock();
        let ours = Some((self.0, self.1));
        if let Some(turn) = turns.iter_mut().find(|turn| **turn == ours) {
            *turn = None;
        }
    }
}

/// Whether the device at `place` sleeps, or changes that now.
pub(crate) fn is_down(controller: u8, place: Place) -> bool {
    sleeps(controller, place) || Turn::is_taken(controller, |taken| taken == place)
}

fn sleeps(controller: u8, place: Place) -> bool {
    match place {
        Place::Root(port) => usb_power::sleeping_root_ports(controller).contains(&port),
        Place::Hub(slot, port) => {
            let hubs = HUBS.of(controller).lock();
            let hub = hubs.iter().find(|h| h.hub.slot_id == slot);
            hub.is_some_and(|h| h.suspended_downstream & bit(port) != 0)
        }
    }
}

fn bit(port: u8) -> u64 {
    1u64 << (port & 63)
}

fn hub_in(controller: u8, slot: u8) -> Option<UsbHub> {
    let hubs = HUBS.of(controller).lock();
    hubs.iter().find(|h| h.hub.slot_id == slot).map(|h| h.hub)
}

/// Record that the device at `place` sleeps, or that it is awake. It had its
/// last use at `busy_ns`.
fn note(controller: u8, place: Place, asleep: bool, busy_ns: u64) {
    match place {
        Place::Root(port) => usb_power::note_root_port_suspend(controller, port, asleep),
        Place::Hub(slot, port) => {
            let mut hubs = HUBS.of(controller).lock();
            if let Some(h) = hubs.iter_mut().find(|h| h.hub.slot_id == slot) {
                if asleep {
                    h.suspended_downstream |= bit(port);
                } else {
                    h.suspended_downstream &= !bit(port);
                }
            }
            drop(hubs);
            usb_power::note_port_suspend(controller, slot, port, asleep);
        }
    }
    mark_busy(controller, place, busy_ns);
}

/// `usb_mark_last_busy`: the idle time of the device at `place` starts at `ns`,
/// which may be in the future.
pub(crate) fn mark_busy(controller: u8, place: Place, ns: u64) {
    match place {
        Place::Root(port) => usb_power::mark_root_busy(controller, port, ns),
        Place::Hub(slot, port) => {
            let mut hubs = HUBS.of(controller).lock();
            if let Some(h) = hubs.iter_mut().find(|h| h.hub.slot_id == slot) {
                h.last_activity_tick[usize::from(port & 63)] = ns;
            }
        }
    }
}

// ── Hubs ────────────────────────────────────────────────────────────

/// `HUB_QUIRK_DISABLE_AUTOSUSPEND`, by idVendor and idProduct.
const STAYS_AWAKE: [(u16, u16); 4] = [
    (0x0424, 0x5534),
    (0x04b4, 0x6570),
    (0x0451, 0x8142),
    (0x0451, 0x8140),
];
/// `HUB_QUIRK_CHECK_PORT_AUTOSUSPEND`: the hubs of this vendor may lose a
/// change that comes while they go to sleep (`USB_VENDOR_GENESYS_LOGIC`).
const LOSES_CHANGES: u16 = 0x05e3;

/// Whether `h` may sleep as far as its ports go: the supervisor has looked at
/// them, it hears of their changes, and every device behind it sleeps.
pub(crate) fn ports_sleep(h: &HubBinding) -> bool {
    let awake = h.bound_downstream & !h.suspended_downstream;
    h.hub.status.is_some() && !h.walk_pending && awake == 0
}

/// Whether nobody uses the hub `dev` (`hub_suspend`, `runtime_active_kids`).
pub(crate) fn hub_is_idle(dev: &UsbDev) -> bool {
    let slot = dev.slot;
    if STAYS_AWAKE.contains(&(dev.vendor(), dev.product_id())) {
        return false;
    }
    // A device that wakes up holds its turn before it asks about the hub.
    let behind = |place| matches!(place, Place::Hub(hub, _) if hub == slot);
    if Turn::is_taken(dev.controller, behind) {
        return false;
    }
    let hubs = HUBS.of(dev.controller).lock();
    let hub = hubs.iter().find(|h| h.hub.slot_id == slot);
    hub.is_some_and(ports_sleep)
}

/// `hub_suspend`. False if the hub has something to report, or does not work.
async fn quiesce_hub(xhci: &Xhci, dev: &UsbDev, hub: &UsbHub) -> bool {
    let Some(status) = hub.status else {
        return false;
    };
    if dev.vendor() == LOSES_CHANGES && hub.has_port_change(xhci).await {
        return false;
    }
    if hub.is_super_speed() {
        hub.wake_from_ports(xhci).await;
    }
    if !xhci.pause_endpoint(hub.slot_id, status.dci).await {
        xhci.continue_endpoint(hub.slot_id, status.dci);
        return false;
    }
    true
}

/// `hub_resume`: the hub in `slot` woke up. The supervisor looks at its ports,
/// one of which may be the reason.
async fn activate_hub(xhci: &Xhci, place: Place, hub: &UsbHub) {
    if hub.is_super_speed() {
        narf_time::sleep_ms(LINK_WAKE_MS).await;
        mark_busy(xhci.id(), place, monotonic_ns() + LINK_TRAINING_NS);
    }
    if let Some(status) = hub.status {
        xhci.continue_endpoint(hub.slot_id, status.dci);
    }
    attach::set_walk_pending(xhci.id(), hub.slot_id, true);
    xhci.kick_supervisor();
}

// ── Any device ──────────────────────────────────────────────────────

/// `usb_runtime_suspend` for the idle device at `place`. Its drivers have
/// `parked` it if they had to. Whether it sleeps now. If not, it gets another
/// idle time.
pub(crate) async fn suspend(xhci: &Xhci, place: Place, parked: bool) -> bool {
    let done = try_suspend(xhci, place, parked).await;
    if !done {
        mark_busy(xhci.id(), place, monotonic_ns() + IDLE_SUSPEND_NS);
        if let Place::Hub(hub, _) = place {
            if parked {
                // The driver goes on once it sees that its port is awake.
                attach::set_walk_pending(xhci.id(), hub, true);
            }
        }
    }
    done
}

async fn try_suspend(xhci: &Xhci, place: Place, parked: bool) -> bool {
    let controller = xhci.id();
    let Some(_turn) = Turn::try_take(controller, place) else {
        return false;
    };
    let dev = usb_power::slot_at(controller, place).and_then(|s| usbdev::find(controller, s));
    // `autosuspend_check` again: somebody may have started to use it.
    let wakes = match &dev {
        Some(dev) => match usb_power::wakeup_if_idle(dev) {
            Some(wakes) => wakes,
            None => return false,
        },
        None => false,
    };
    let hub = dev.as_ref().and_then(|dev| hub_in(controller, dev.slot));
    if let (Some(dev), Some(hub)) = (&dev, &hub) {
        if !quiesce_hub(xhci, dev, hub).await {
            return false;
        }
    }
    let armed = wakes && arm(xhci, place, true).await;
    if (armed || !wakes || parked) && suspend_port(xhci, place, dev.as_deref()).await {
        if let Some(dev) = &dev {
            uac::autosuspended(controller, dev.slot);
        }
        note(controller, place, true, monotonic_ns());
        return true;
    }
    if armed {
        arm(xhci, place, false).await;
    }
    if let Some((slot, status)) = hub.and_then(|hub| Some((hub.slot_id, hub.status?))) {
        xhci.continue_endpoint(slot, status.dci);
    }
    false
}

/// `usb_enable_remote_wakeup` or `usb_disable_remote_wakeup` for the device at
/// `place`, which remembers it.
async fn arm(xhci: &Xhci, place: Place, on: bool) -> bool {
    let Some(device) = usb_power::sleeper_at(xhci.id(), place) else {
        return false;
    };
    let done = set_remote_wakeup(xhci, &device, on).await;
    usb_power::set_armed(xhci.id(), device.slot, on && done);
    done
}

/// `usb_port_suspend`, once the remote wakeup is set.
async fn suspend_port(xhci: &Xhci, place: Place, dev: Option<&UsbDev>) -> bool {
    let done = match place {
        Place::Root(port) => {
            if let Some(dev) = dev {
                usb2_lpm::disable(xhci, dev).await;
            }
            let done = xhci.root_port_suspend(port);
            if let Some(dev) = dev.filter(|_| !done) {
                // Without L1 the device only needs more power.
                let _ = usb2_lpm::enable(xhci, dev).await;
            }
            done
        }
        Place::Hub(slot, port) => match hub_in(xhci.id(), slot) {
            Some(hub) => hub.port_suspend(xhci, port).await.is_ok(),
            None => false,
        },
    };
    if done {
        narf_time::sleep_ms(PORT_SUSPEND_MS).await;
    }
    done
}

/// `usb_autoresume_device` for the device at `place`: the hubs above it wake up
/// first. Whether this is what woke it.
///
/// What the device itself needs after that is up to the callers:
/// `attach::resume_port` and `usb_power::resume_root_device`.
pub(crate) async fn wake(xhci: &Xhci, place: Place) -> bool {
    let controller = xhci.id();
    // From the device up to the first one that is awake.
    let mut turns = Vec::new();
    let mut next = Some(place);
    while let Some(place) = next {
        let Some(turn) = Turn::take(controller, place).await else {
            return false;
        };
        if !sleeps(controller, place) {
            break;
        }
        turns.push(turn);
        next = match place {
            Place::Root(_) => None,
            Place::Hub(hub, _) => usb_power::place_of(controller, hub),
        };
    }
    let found = !turns.is_empty();
    while let Some(turn) = turns.pop() {
        if !wake_one(xhci, turn.1).await {
            return false;
        }
    }
    found
}

/// `usb_port_resume` for the device at `place`, whose hub is awake.
async fn wake_one(xhci: &Xhci, place: Place) -> bool {
    let controller = xhci.id();
    let dev = usb_power::slot_at(controller, place).and_then(|s| usbdev::find(controller, s));
    let hub = dev.as_ref().and_then(|dev| hub_in(controller, dev.slot));
    let awake = match place {
        Place::Root(port) => xhci.root_port_resume(port).await,
        Place::Hub(slot, port) => match hub_in(controller, slot) {
            Some(above) => above.port_resume(xhci, port).await.is_ok(),
            None => false,
        },
    };
    if !awake {
        if hub.is_some() {
            // Nothing behind it can be reached. The supervisor asks the hub,
            // and disconnects it if there is no answer.
            if let Place::Hub(above, _) = place {
                attach::set_walk_pending(controller, above, true);
            }
            xhci.request_port_check();
        }
        return false;
    }
    let busy_ns = match place {
        // Its driver marks the use for which it woke the device.
        Place::Hub(..) if hub.is_none() => u64::MAX,
        _ => monotonic_ns(),
    };
    note(controller, place, false, busy_ns);
    let Some(dev) = dev else {
        return true;
    };
    if usb_power::is_armed(controller, dev.slot) {
        // One that is gone is found by its driver, or by the supervisor.
        arm(xhci, place, false).await;
    }
    if let Some(hub) = &hub {
        activate_hub(xhci, place, hub).await;
    }
    true
}

// ── Remote wakeup ───────────────────────────────────────────────────

/// `usb_remote_wakeup` for the devices on root ports that signal it.
pub(crate) async fn wake_from_root_ports(xhci: &Xhci) {
    for port in usb_power::sleeping_root_ports(xhci.id()) {
        if xhci.root_port_wakes(port) {
            usb_power::resume_root_device(xhci, port).await;
        }
    }
}

/// `usb_remote_wakeup` for the devices behind the hubs that are awake.
pub(crate) async fn wake_from_hub_ports(xhci: &Xhci) {
    let controller = xhci.id();
    let asleep: Vec<(u8, u8)> = {
        let hubs = HUBS.of(controller).lock();
        let ports = hubs.iter().flat_map(|h| {
            let asleep = move |port: &u8| h.suspended_downstream & bit(*port) != 0;
            let ports = (1..=h.hub.descriptor.num_ports.min(63)).filter(asleep);
            ports.map(move |port| (h.hub.slot_id, port))
        });
        ports.collect()
    };
    for (slot, port) in asleep {
        if attach::hub_port_suspend_change(xhci, slot, port).await == Some(true) {
            usb_power::resume_at(xhci, Place::Hub(slot, port)).await;
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "autosuspend_tests.rs"]
mod tests;
