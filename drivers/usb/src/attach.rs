// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB device-attach dispatcher with hub recursion — clean-room.
//!
//! References (public, non-GPL only):
//! - **eXtensible Host Controller Interface for Universal Serial Bus
//!   (xHCI)** Revision 1.2, May 2019 (Intel). §4.5.2 (Route String),
//!   §4.6.5 (Address Device), §6.2.2 (Slot Context Hub bit / TT
//!   fields).
//!   <https://www.intel.com/content/www/us/en/products/docs/io/universal-serial-bus/extensible-host-controler-interface-usb-xhci.html>
//! - **Universal Serial Bus Specification Revision 2.0** §11
//!   (Hub Specification).
//!   <https://www.usb.org/document-library/usb-20-specification>
//! - **Universal Serial Bus 3.2 Specification** Revision 1.1, June
//!   2022 (USB-IF). §10 (USB 3.x hub class extensions).
//!   <https://www.usb.org/document-library/usb-32-revision-11-june-2022>
//!
//! No GPL/BSD source code (Linux, FreeBSD, NetBSD, U-Boot) consulted.
//!
//! ## Shape
//!
//! - [`try_attach_root`] — drive port_reset → enable_slot →
//!   address_device on a root-hub port, GET_DESCRIPTOR(DEVICE), then
//!   dispatch to the right class driver (HID kbd, HID mouse, MSC,
//!   USB Hub). On hub class, the slot is marked-as-hub via
//!   `xhci.mark_as_hub` and a [`UsbHub`] handle is parked in [`HUBS`]
//!   for the supervisor to walk.
//!
//! - [`try_attach_via_hub`] — same dispatch, but the port_reset is
//!   issued through the parent hub's class request and the
//!   `address_device_with` call carries a `Topology` describing the
//!   route through the hub chain. Used to enumerate one downstream
//!   device of an already-bound hub.
//!
//! - [`HUBS`] — global registry of all bound `UsbHub` instances,
//!   keyed by route depth so the supervisor can walk in BFS order.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;

use crate::fingerprint;
use crate::hid;
use crate::hid::mouse;
use crate::hub::{self, UsbHub};
use crate::xhci::{self, PortSpeed, Xhci};

/// USB Device Class triple values we recognise (§9.6.1 of USB 2.0).
const DEV_CLASS_HUB: u8 = 0x09;

/// What did the attach attempt produce?
#[derive(Debug)]
pub enum AttachOutcome {
    /// Device bound as a HID Boot Keyboard. Slot stays alive.
    Keyboard,
    /// Device bound as a HID Boot Mouse. Slot stays alive.
    Mouse,
    /// Device bound as a HID Precision Touchpad (PTP). Slot stays
    /// alive; entry was added to `hid::touchpad::TOUCHPADS`.
    Touchpad,
    /// Device bound as a Wacom graphics tablet (issue #4139). Slot
    /// stays alive; entry added to `hid::wacom::TABLETS`.
    WacomTablet,
    /// Device bound as a USB-HID RMI4 / Elan touchpad (Synaptics /
    /// Elan vendor HID protocols, issue #1681). Slot stays alive;
    /// entry was added to `hid::rmi_elan::RMI_ELAN_DEVICES`.
    RmiElanTouchpad,
    /// Device bound as a generic HID interface — the last-resort
    /// fallback when no specific HID class driver claimed it, or
    /// when a vendor probe (RMI/Elan, #1681) failed and fell back.
    /// Slot stays alive; entry was added to
    /// `hid::generic::GENERIC_DEVICES`.
    GenericHid,
    /// Device bound as a HID Consumer Control interface (Usage Page
    /// 0x0C: volume, media transport, brightness, sleep). Slot stays
    /// alive; entry added to `hid::consumer::CONSUMER_DEVICES`.
    ConsumerControl,
    /// Device bound as a CDC-ACM serial adaptor (USB-to-serial
    /// dongle, Arduino-style virtual COM port). Slot stays alive;
    /// entry was added to `cdc_acm::ACM_DEVICES`.
    SerialAcm,
    /// Device bound as a vendor USB-serial adapter (FTDI /
    /// CP210x / PL2303 / CH341, VID/PID-matched by
    /// `serial::identify`). Slot stays alive; entry was added to
    /// `serial::port::SERIAL_PORTS` and a `/dev/ttyUSB<N>` node
    /// published via `serial::devfs_bridge`.
    SerialVendor,
    /// Device bound as a USB Mass Storage device (UAS queued
    /// streams on SuperSpeed, BOT otherwise/fallback, #833). Slot
    /// stays alive; entry was added to `msc::MSC_DEVICES` and the
    /// block-layer registration / partition scan runs from the
    /// caller's hot path.
    MassStorage,
    /// Device bound as a USB Audio Class device (headset / mic /
    /// USB-DAC). Slot stays alive; entry in `uac::UAC_DEVICES`.
    /// Iso streaming path is a follow-up.
    AudioClass,
    /// Device bound as a USB Video Class device (webcam). Slot
    /// stays alive; entry in `uvc::UVC_DEVICES` and a `/dev/video<N>`
    /// node are registered. Streaming starts after PROBE/COMMIT.
    VideoClass,
    /// Device bound as a CDC-NCM ethernet adapter (USB-Ethernet
    /// dongle, tethered phone). Slot stays alive; entry in
    /// `cdc_ncm::CDC_NCM_DEVICES`; NTB TX/RX run through the
    /// record's bulk endpoints (negotiated at bind).
    NetworkClass,
    /// Device bound as a USB Bluetooth HCI controller (class 0xE0 /
    /// 0x01 / 0x01). Slot stays alive; entry in
    /// `btusb::BTUSB_DEVICES`. ACL data plane is a follow-up.
    Bluetooth,
    /// Device bound as a USB hub. Slot stays alive; entry was added
    /// to [`HUBS`] for downstream walking.
    Hub,
    /// Device recognised as a Windows Biometric Device Interface
    /// (WBDI) fingerprint reader via MS OS 2.0 Compatible-ID
    /// descriptor (compatible_id="WINUSB", sub_compatible_id="WBDI").
    /// Slot stays alive; recogniser logs the match for a future
    /// userland driver. Vendor command codec is intentionally NOT
    /// implemented clean-room (Goodix / Synaptics-Validity / ELAN
    /// formats are libfprint-derived).
    WbdiFingerprint,
    /// Device matched the explicit USB VID/PID fingerprint table
    /// (Synaptics, Goodix, ELAN). Slot stays alive; endpoints
    /// configured. Vendor command protocol is userspace-only.
    Fingerprint,
    /// Device bound as a USB CCID smart-card reader (class 0x0B /
    /// subclass 0x00 / protocol 0x00). Slot stays alive; entry in
    /// `ccid::CCID_READERS`. PC/SC daemon attaches via /dev/ccid0.
    CcidReader,
    /// No class driver for the device, but at least one HID interface bound
    /// through usbhid (`hid::raw`): keyboards, mice, FIDO authenticators,
    /// vendor HID. Slot stays alive.
    RawHid,
    /// No kernel driver at all: the device stays addressed and
    /// configured, owned by the registry, for usbfs (Linux keeps an
    /// unbound device the same way). Slot stays alive.
    Unbound,
    /// Device claimed by a driver registered in the USB class-driver
    /// registry (e.g. rtl8xxxu USB-WiFi). Slot stays alive; the
    /// registered driver owns the device.
    UsbClassDriver,
    /// Enumeration failed, or (from the cascade alone) no class driver
    /// took the device. Out of `dispatch_after_address` it means the
    /// slot was disabled to free it for re-use.
    UnknownClass,
}

/// Per-hub registry entry. Holds the bound hub plus the route info
/// the supervisor needs to recurse: the route-string + tier of the
/// parent so we can compute the downstream device's topology with
/// `Topology::for_downstream`.
#[derive(Debug)]
pub struct HubBinding {
    pub hub: UsbHub,
    /// Route string of the path to *this* hub. Tier-0 hubs (sitting
    /// directly on the root hub) have route_string=0.
    pub route_string: xhci::Route,
    /// Number of hub hops from root to *this* hub. Used so a
    /// downstream device's tier = parent_tier + 1 in the route-string
    /// encoding.
    pub tier: u32,
    /// Root-hub port this hub's path originates from. Per xHCI
    /// §4.5.2 every downstream device shares this Root Hub Port
    /// Number in its Slot Context.
    pub root_hub_port: u8,
    /// Bitmask of downstream ports we've already bound *something*
    /// on (so the supervisor doesn't re-attach the same device on
    /// every cycle). Max 64 ports per hub fits in u64 — real hubs
    /// have ≤15 by convention.
    pub bound_downstream: u64,
    /// Bitmask of downstream ports the host has put into Suspend
    /// (via `UsbHub::port_suspend`). Tracked separately from
    /// `bound_downstream` because a port can be both bound and
    /// suspended (the device is bound but idle long enough to
    /// be suspended for power-saving).
    pub suspended_downstream: u64,
    /// Per-port last-activity tick. Stamped by
    /// [`mark_ports_bound`] when the port binds (bind is activity —
    /// a port's idle window runs from bind, not from the boot epoch
    /// the array initialises to), then refreshed by
    /// [`mark_port_activity`] whenever a port's bound device
    /// completes a transfer; if (now - last) exceeds the idle
    /// threshold, the supervisor suspends the port.
    /// `u64::MAX` means "active right now, never let it be
    /// suspended on the next pass" (used as a sentinel after
    /// `port_resume`).
    pub last_activity_tick: [u64; 64],
    /// The supervisor has to walk this hub's ports: it was just bound,
    /// its status-change endpoint reported a change, or a port attempt
    /// failed with retry budget left (Linux `hub->event_bits`).
    pub walk_pending: bool,
}

#[cfg(feature = "kernel-test")]
#[path = "attach_walk_tests.rs"]
mod walk_tests;

/// Registry of bound hubs, one per controller (slot ids are only unique
/// within a controller), each BFS-ordered (the supervisor walks
/// it linearly each cycle, and tier-N hubs always appear after every
/// tier-(N-1) hub that hosts them, so a downstream walk in registry
/// order always processes a parent before its children).
pub static HUBS: xhci::PerController<Vec<HubBinding>> = crate::per_controller_vec!();

/// Number of populated 4-bit hops in an xHCI route string. A hub on a
/// root-hub port has route zero/tier zero; a hub reached through port N
/// of that hub has one populated nibble and tier one.
pub(crate) const fn route_tier(route_string: xhci::Route) -> u32 {
    let route = (route_string & xhci::ROUTE_STRING_MASK) as u32;
    if route == 0 {
        0
    } else {
        let significant_bits = 32 - route.leading_zeros();
        significant_bits.div_ceil(4)
    }
}

/// Linux `MAX_TOPO_LEVEL`: the level (root hub 0, a device on a root port
/// 1) at which a device may sit but no hub may.
pub(crate) const MAX_TOPO_LEVEL: u32 = 6;

/// `udev->level` of the device behind `route_string`.
pub(crate) const fn route_level(route_string: xhci::Route) -> u32 {
    route_tier(route_string) + 1
}

/// Idle window before the supervisor suspends a downstream port,
/// in nanoseconds. 30 seconds matches Linux's
/// `usb.autosuspend_delay_ms` default of 2000 ms / 2 s — we pick
/// a longer default to avoid suspend churn during typing pauses;
/// real laptops override this via a tunable.
pub const IDLE_SUSPEND_NS: u64 = 30 * 1_000_000_000;

/// Mark a downstream port as having seen activity *now*. Called
/// from each class driver's pump path so the supervisor's idle
/// timer resets on each interrupt-IN / bulk transfer that
/// completes. `parent_hub_slot` is the xHCI slot id of the hub
/// the device is attached to; `port` is the per-hub port number.
/// The hub is resolved by slot id under one lock hold, never by
/// a cached [`HUBS`] index: hub detach removes entries with
/// `retain`, which shifts every later index, so a cached index
/// can silently name the wrong hub after a detach (#892).
pub fn mark_port_activity(controller: u8, parent_hub_slot: u8, port: u8) {
    let now = narf_time::monotonic_ns();
    let mut g = HUBS.of(controller).lock();
    let pos = g.iter().position(|h| h.hub.slot_id == parent_hub_slot);
    if let Some(h) = pos.and_then(|p| g.get_mut(p)) {
        if let Some(slot) = h.last_activity_tick.get_mut(port as usize & 63) {
            *slot = now;
        }
    }
}

/// Record that the downstream ports in `bits` of hub
/// `parent_hub_slot` have just been bound, stamping each newly
/// bound port's last-activity tick to *now*. Called by the
/// supervisor in place of a bare `bound_downstream |= bits`:
/// without the stamp the tick keeps its initial value of 0 (the
/// boot epoch), so a device bound after the machine has been up
/// for [`IDLE_SUSPEND_NS`] would be suspended on the very next
/// pass — it never got an idle window (#840). The hub is
/// resolved by slot id (see [`mark_port_activity`]).
pub fn mark_ports_bound(controller: u8, parent_hub_slot: u8, bits: u64) {
    let now = narf_time::monotonic_ns();
    let mut g = HUBS.of(controller).lock();
    let pos = g.iter().position(|h| h.hub.slot_id == parent_hub_slot);
    if let Some(h) = pos.and_then(|p| g.get_mut(p)) {
        h.bound_downstream |= bits;
        let mut rest = bits;
        while rest != 0 {
            let p = rest.trailing_zeros() as usize;
            rest &= rest - 1;
            if let Some(slot) = h.last_activity_tick.get_mut(p & 63) {
                *slot = now;
            }
        }
    }
}

/// Find the [`HUBS`] index of the hub occupying xHCI slot
/// `slot_id`. Retained as the documented resolver for tests
/// and for callers that hold a slot id but need an index for a
/// single atomic snapshot; long-lived hub context is keyed by
/// slot id instead (see [`mark_port_activity`]), because
/// `retain` on hub detach shifts every later index.
///
/// First-match is unambiguous: at most one entry can carry a
/// given slot id at any time, even once slot ids recycle — the
/// composition this branch must stay correct under once slot
/// reclamation (queue 10) and hub detach (queue 11) land. The
/// invariant rests on four pillars, each verifiable in-tree:
///   1. Entries are created at exactly one site — the hub arm
///      of `dispatch_after_address` — one push per successful
///      hub bind of an addressed slot.
///   2. A slot id returns to the allocatable pool only via
///      `Xhci::reclaim_slot`, through `release_slot` after successful
///      Disable Slot completion. `detach_slot` removes every HUBS
///      entry for the slot before releasing it. Enumeration failures
///      release their slot before any successful binding is published.
///      Failed or cancelled disable operations retain the reservation
///      and DMA rather than returning an ambiguous slot to the pool.
///   3. Wholesale controller recovery clears HUBS entirely
///      (`detach_all_bindings`) in the same supervisor step
///      that observes the recovery-epoch change, before any
///      re-enumeration can push a fresh entry.
///   4. Attach and detach both run in the single supervisor
///      task, and this helper's only production caller is the
///      supervisor's attach walk — no interleaving can observe
///      a half-detached registry or bind a child under a hub
///      whose entry is being removed.
///      A stale live entry would have to survive its occupant's
///      detach, which pillar 2 makes impossible: removal strictly
///      precedes reuse.
pub fn hub_index_for_slot(controller: u8, slot_id: u8) -> Option<usize> {
    let g = HUBS.of(controller).lock();
    g.iter().position(|h| h.hub.slot_id == slot_id)
}

/// Consume every completed hub status-change transfer on `xhci_dev`
/// (each is resubmitted) and acknowledge hub-level changes. True when
/// any hub reported a change, so the supervisor walks the hubs' ports
/// now — Linux `hub_irq` → `kick_hub_wq` → `hub_event`.
pub async fn hub_status_changed(xhci_dev: &crate::xhci::Xhci) -> bool {
    let hubs: Vec<UsbHub> = HUBS
        .of(xhci_dev.id())
        .lock()
        .iter()
        .filter(|h| h.hub.status.is_some())
        .map(|h| h.hub)
        .collect();
    let mut changed = false;
    for hub in &hubs {
        let Some(bits) = hub.take_status_change(xhci_dev) else {
            continue;
        };
        if bits & 1 != 0 {
            hub.clear_hub_change(xhci_dev).await;
        }
        if bits != 0 {
            changed = true;
            set_walk_pending(xhci_dev.id(), hub.slot_id, true);
        }
    }
    changed
}

/// Whether a hub on `controller` has a port walk pending.
pub fn hub_walk_pending(controller: u8) -> bool {
    HUBS.of(controller).lock().iter().any(|h| h.walk_pending)
}

/// Whether a hub on `controller` has no status-change endpoint, so its
/// port changes are seen only by walking it.
pub fn has_hub_without_status(controller: u8) -> bool {
    HUBS.of(controller)
        .lock()
        .iter()
        .any(|h| h.hub.status.is_none())
}

/// Monotonic ns at which the earliest bound, awake downstream port's
/// idle window ends on `controller` — when [`idle_suspend_pass`] next has
/// work (Linux arms the autosuspend timer for exactly that:
/// `pm_runtime_autosuspend_expiration`). HID ports, which the pass never
/// suspends, and ports resumed but not yet active (`u64::MAX`) set none.
pub fn next_idle_suspend_ns(controller: u8) -> Option<u64> {
    // HID registries first: the pumps nest their registry lock outside
    // HUBS, never the other way round.
    let hid = hid::hub_ports(controller);
    // Each device's power/ policy (usb_power) before HUBS, like HID.
    let delays = crate::usb_power::idle_delays(controller);
    let g = HUBS.of(controller).lock();
    next_idle_suspend_at(&g[..], &hid, |slot, port| {
        crate::usb_power::delay_for(&delays, slot, port)
    })
}

/// [`next_idle_suspend_ns`] over a registry snapshot, with each port's
/// idle delay from `delay` (`None`: the port is never suspended).
pub(crate) fn next_idle_suspend_at(
    hubs: &[HubBinding],
    hid: &[(u8, u8)],
    delay: impl Fn(u8, u8) -> Option<u64>,
) -> Option<u64> {
    let mut next: Option<u64> = None;
    for h in hubs {
        for p in 1..=h.hub.descriptor.num_ports.min(63) {
            let bit = 1u64 << p;
            if h.bound_downstream & bit == 0
                || h.suspended_downstream & bit != 0
                || hid.contains(&(h.hub.slot_id, p))
            {
                continue;
            }
            let tick = h.last_activity_tick[usize::from(p)];
            if tick == u64::MAX {
                continue;
            }
            let Some(window) = delay(h.hub.slot_id, p) else {
                continue;
            };
            let at = tick.saturating_add(window);
            next = Some(next.map_or(at, |n| n.min(at)));
        }
    }
    next
}

/// Mark (or clear) hub `hub_slot`'s pending port walk.
pub fn set_walk_pending(controller: u8, hub_slot: u8, pending: bool) {
    let mut g = HUBS.of(controller).lock();
    if let Some(h) = g.iter_mut().find(|h| h.hub.slot_id == hub_slot) {
        h.walk_pending = pending;
    }
}

/// Slot ids of the hubs whose ports the supervisor walks this cycle:
/// those with a walk pending (just bound, a status-change report, a port
/// to retry — Linux `hub_event` for a hub whose `event_bits` are set),
/// and hubs without a status-change endpoint, whose changes nothing
/// reports.
pub(crate) fn hubs_to_walk(hubs: &[HubBinding]) -> Vec<u8> {
    hubs.iter()
        .filter(|h| h.walk_pending || h.hub.status.is_none())
        .map(|h| h.hub.slot_id)
        .collect()
}

/// Pure per-port suspend decision behind [`idle_suspend_pass`]:
/// a port is idle-expired when its last-activity tick is at least
/// `window` old ([`IDLE_SUSPEND_NS`] unless the device's
/// `power/autosuspend_delay_ms` says otherwise). The `u64::MAX`
/// sentinel (stamped by [`resume_port`]) never expires — the class driver that resumed
/// the port replaces it with a real tick on its next completed
/// transfer via [`mark_port_activity`].
pub(crate) fn port_idle_expired(last_activity_tick: u64, now: u64, window: u64) -> bool {
    last_activity_tick != u64::MAX && now.saturating_sub(last_activity_tick) >= window
}

/// Select the (parent hub slot id, port) pairs
/// [`idle_suspend_pass`] should suspend from a registry
/// snapshot: bound, not already suspended, and idle-expired.
/// Slot ids, not [`HUBS`] indices: the pass re-resolves each
/// pair after an await, and a detach between snapshot and
/// re-resolution would shift a cached index onto the wrong
/// hub (#892). Split out from the pass itself so the
/// selection policy is unit-testable without a controller.
///
/// The live pass uses [`idle_suspend_candidates_by`] with each device's
/// own delay; this default-delay form remains for the candidate-selection
/// test, whose module is x86_64-only, hence the aarch64 allowance.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn idle_suspend_candidates(hubs: &[HubBinding], now: u64) -> Vec<(u8, u8)> {
    idle_suspend_candidates_by(hubs, now, |_, _| Some(IDLE_SUSPEND_NS))
}

/// [`idle_suspend_candidates`] with each port's idle delay from `delay`
/// (its device's `power/autosuspend_delay_ms`; `None` when its
/// `power/control` or a negative delay forbids suspend).
pub(crate) fn idle_suspend_candidates_by(
    hubs: &[HubBinding],
    now: u64,
    delay: impl Fn(u8, u8) -> Option<u64>,
) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    for h in hubs.iter() {
        let num_ports = h.hub.descriptor.num_ports.min(64);
        for p in 1..=num_ports {
            let bit = 1u64 << (p as u32 & 63);
            // Only consider bound + non-suspended ports.
            if h.bound_downstream & bit == 0 {
                continue;
            }
            if h.suspended_downstream & bit != 0 {
                continue;
            }
            let tick = h.last_activity_tick[p as usize & 63];
            if delay(h.hub.slot_id, p).is_some_and(|window| port_idle_expired(tick, now, window)) {
                out.push((h.hub.slot_id, p));
            }
        }
    }
    out
}

/// Drop HID-bound ports from the idle-suspend candidates. Linux leaves
/// USB HID devices at `power/control=on` (never autosuspended) unless
/// remote wakeup is armed, and NARF arms none: a suspended keyboard
/// cannot signal a key press, and the next interrupt transfer to it
/// fails with a USB Transaction Error that halts the endpoint. On the
/// RX 6750 XT desktop this killed the keyboard and mouse 30 s after they
/// attached.
pub(crate) fn without_hid_ports(mut candidates: Vec<(u8, u8)>, hid: &[(u8, u8)]) -> Vec<(u8, u8)> {
    candidates.retain(|port| !hid.contains(port));
    candidates
}

/// Walk every bound hub + suspend any downstream port whose last
/// activity is older than `IDLE_SUSPEND_NS`. Called once per
/// supervisor cycle. Suspended ports stay in `bound_downstream`
/// (the device is still bound, just gated); the supervisor's
/// next-resume hook (a class driver requesting a transfer) calls
/// [`resume_port`] which clears the suspend bit on the hub side.
pub async fn idle_suspend_pass(xhci_dev: &crate::xhci::Xhci) -> usize {
    let now = narf_time::monotonic_ns();
    // Snapshot under the lock, dispatch outside so control
    // transfers (which can sleep) don't hold the registry lock.
    // Pairs are (parent hub slot id, port); each pair is
    // re-resolved by slot id after the await, so a detach that
    // shifts [`HUBS`] indices between snapshot and clear can
    // neither suspend the wrong hub nor set the wrong hub's
    // suspend bit (#892).
    let delays = crate::usb_power::idle_delays(xhci_dev.id());
    let work: alloc::vec::Vec<(u8, u8)> = {
        let g = HUBS.of(xhci_dev.id()).lock();
        idle_suspend_candidates_by(&g[..], now, |slot, port| {
            crate::usb_power::delay_for(&delays, slot, port)
        })
    };
    let work = without_hid_ports(work, &hid::hub_ports(xhci_dev.id()));
    let mut suspended = 0;
    for (slot, p) in &work {
        // Class suspend hooks run BEFORE gating (#1256): a driver
        // with a live device on this port parks its datapath and
        // arms remote wakeup first, because a gated port blocks
        // all transfers including the arming control transfer.
        // If any hook reports a failed park, SKIP gating this
        // cycle — the unparked device's pump would otherwise
        // break on the gated port with no resume path. The pass
        // retries next cycle; a detach in between drops the
        // candidate (its bound bit clears). Ports claimed by no
        // hook gate exactly as before.
        let report = crate::class_registry::dispatch_suspend(xhci_dev.id(), *slot, *p).await;
        if report.failed > 0 {
            // Retry after another idle window, not on every pass (Linux
            // re-arms autosuspend only after the device is busy again).
            mark_port_activity(xhci_dev.id(), *slot, *p);
            continue;
        }
        // Snapshot the bound hub out of the registry lock so we don't
        // hold the IrqSafeSpinLock across the .await.
        let hub_copy: Option<crate::hub::UsbHub> = {
            let g = HUBS.of(xhci_dev.id()).lock();
            g.iter().find(|h| h.hub.slot_id == *slot).map(|h| h.hub)
        };
        let h = match hub_copy {
            Some(h) => h,
            None => continue,
        };
        if h.port_suspend(xhci_dev, *p).await.is_ok() {
            {
                let mut g = HUBS.of(xhci_dev.id()).lock();
                if let Some(h) = g.iter_mut().find(|h| h.hub.slot_id == *slot) {
                    h.suspended_downstream |= 1u64 << (*p as u32 & 63);
                }
            }
            crate::usb_power::note_port_suspend(xhci_dev.id(), *slot, *p, true);
            suspended += 1;
        } else {
            // A refused suspend waits a new idle window too.
            mark_port_activity(xhci_dev.id(), *slot, *p);
        }
    }
    // Root-port devices with explicit power/control=auto
    // (#3747): arm device remote wakeup where supported, then
    // suspend the root port itself (PLS=U3 + wake enables).
    // The root-port default stays "on" (Daniel call owed), so
    // this only fires on an explicit opt-in.
    for (root_port, slot, wakes) in crate::usb_power::root_suspend_candidates(xhci_dev.id()) {
        if wakes {
            // SET_FEATURE(DEVICE_REMOTE_WAKEUP=1), recipient
            // device (USB 2.0 §9.4.9); failure does not block
            // suspend — wake-on-connect/disconnect still arms.
            let _ = xhci_dev.control_out(slot, 0x00, 3, 1, 0, &[]).await;
        }
        if xhci_dev.root_port_suspend(root_port) {
            crate::usb_power::note_root_port_suspend(xhci_dev.id(), root_port, true);
            suspended += 1;
        }
    }
    suspended
}

/// The device on port `port` of hub `hub_slot` is gone. The supervisor walks
/// the hub and enumerates what is there.
pub(crate) fn forget_child(controller: u8, hub_slot: u8, port: u8) {
    let bit = 1u64 << (u32::from(port) & 63);
    let mut hubs = HUBS.of(controller).lock();
    if let Some(h) = hubs.iter_mut().find(|h| h.hub.slot_id == hub_slot) {
        h.bound_downstream &= !bit;
        h.suspended_downstream &= !bit;
        h.walk_pending = true;
    }
}

/// Resume a previously suspended downstream port — called by a
/// class driver before it issues the next transfer that would
/// otherwise return NAK on a gated D+/D- pair. Idempotent:
/// no-op if the port wasn't suspended. The hub is resolved by
/// slot id both before and after the await (see
/// [`mark_port_activity`]): re-resolving by a cached index
/// after the await could clear the wrong hub's suspend bit
/// if a detach shifted [`HUBS`] in between (#892).
///
/// A device with `USB_QUIRK_RESET_RESUME` is reset, and its drivers take it up
/// again before this returns ([`crate::reset_resume::after_port_resume`]).
pub async fn resume_port(xhci_dev: &crate::xhci::Xhci, parent_hub_slot: u8, port: u8) {
    let bit = 1u64 << (port as u32 & 63);
    crate::reset_resume::wait_for_reset(xhci_dev.id(), parent_hub_slot, port).await;
    let hub_copy: Option<crate::hub::UsbHub> = {
        let g = HUBS.of(xhci_dev.id()).lock();
        match g.iter().find(|h| h.hub.slot_id == parent_hub_slot) {
            Some(h) if h.suspended_downstream & bit != 0 => Some(h.hub),
            _ => None,
        }
    };
    let h = match hub_copy {
        Some(h) => h,
        None => return,
    };
    let reset = crate::usb_power::resets_on_resume(xhci_dev.id(), parent_hub_slot, port);
    let turn = match reset {
        Some(slot) => match crate::reset_resume::ResumeTurn::take(xhci_dev.id(), slot) {
            Some(turn) => Some(turn),
            None => {
                // Another task was faster.
                crate::reset_resume::wait_for_reset(xhci_dev.id(), parent_hub_slot, port).await;
                return;
            }
        },
        None => None,
    };
    // Issue CLEAR_FEATURE(PORT_SUSPEND) + ack the change bit without
    // holding the registry lock across the .await.
    if h.port_resume(xhci_dev, port).await.is_ok() {
        {
            let mut g = HUBS.of(xhci_dev.id()).lock();
            if let Some(h) = g.iter_mut().find(|h| h.hub.slot_id == parent_hub_slot) {
                h.suspended_downstream &= !bit;
                // Sentinel value: prevent re-suspend on the very next
                // pass — let class driver do real work first.
                h.last_activity_tick[port as usize & 63] = u64::MAX;
            }
        }
        crate::usb_power::note_port_suspend(xhci_dev.id(), parent_hub_slot, port, false);
        if let Some(slot) = reset {
            crate::reset_resume::after_port_resume(xhci_dev, slot).await;
        }
        if let Some(slot) = crate::usb_power::slot_on(xhci_dev.id(), parent_hub_slot, port) {
            crate::usbfs::notify_resume(xhci_dev.id(), Some(slot));
        }
    }
    drop(turn);
}

/// CLEAR_TT_BUFFER on the parent hub of a split-transaction
/// device, resolved by slot id (see [`mark_port_activity`]):
/// the recovery a split error behind a high-speed hub needs
/// before the endpoint is retried (Linux `usb_clear_tt_buffer`,
/// tracker #3747). Returns `false` when the hub is gone or the
/// request failed, so the caller can escalate to a port reset.
/// The registry lock is not held across the control transfer.
pub async fn clear_tt_buffer_for(
    xhci_dev: &crate::xhci::Xhci,
    parent_hub_slot: u8,
    port: u8,
    device_address: u8,
    endpoint: u8,
    ep_type: hub::TtEndpointType,
    direction_in: bool,
) -> bool {
    let hub_copy: Option<crate::hub::UsbHub> = {
        let g = HUBS.of(xhci_dev.id()).lock();
        g.iter()
            .find(|h| h.hub.slot_id == parent_hub_slot)
            .map(|h| h.hub)
    };
    let Some(h) = hub_copy else {
        return false;
    };
    h.clear_tt_buffer(
        xhci_dev,
        port,
        device_address,
        endpoint,
        ep_type,
        direction_in,
    )
    .await
    .is_ok()
}

/// Decode the remote-wakeup-signaled edge from a full 32-bit
/// hub port status word (GET_STATUS on a hub port, USB 2.0
/// §11.24.2.7.2: `wPortStatus` in the low 16 bits, `wPortChange`
/// in the high 16). A suspended device that signals remote
/// wakeup sets the `C_PORT_SUSPEND` change bit — bit 2 of the
/// high half, i.e. bit 18 of the word. This is NOT the
/// `PORT_SUSPEND` SET-feature selector (2) nor the
/// `C_PORT_SUSPEND` CLEAR-feature selector (18): those select
/// features, this reads a change bit. Pure, so tests pin it
/// without a hub.
pub fn suspend_change_set(status_word: u32) -> bool {
    (status_word >> 16) & (1u32 << 2) != 0
}

/// NIC pump loop decision for one turn, from the record's flags
/// (shared by the r8152/NCM/ECM pumps, #1256). Detach dominates
/// suspend: a parked pump exits on detach, it never parks a
/// detached record. Suspend parks without transfers, error
/// counts, or link sampling; otherwise the pump transfers.
/// Pinned by tests; each family's loop just matches on this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NicPumpAction {
    Exit,
    Park,
    Transfer,
}

pub fn nic_pump_action(detached: bool, suspended: bool, pump_running: bool) -> NicPumpAction {
    if !pump_running || detached {
        NicPumpAction::Exit
    } else if suspended {
        NicPumpAction::Park
    } else {
        NicPumpAction::Transfer
    }
}

/// Read one hub port's status and report whether its device has
/// signaled a remote-wakeup edge (the `C_PORT_SUSPEND` change bit
/// in the status word). Used by the NIC wake-watch step: a
/// suspended NIC port is resumed only on an observed signal, so
/// idle ports stay suspended and autosuspend + WoL keep working.
/// Returns `None` when the hub is gone or the status read fails
/// (no signal observed — the port stays suspended and the watch
/// retries next cycle).
pub async fn hub_port_suspend_change(
    xhci_dev: &crate::xhci::Xhci,
    parent_hub_slot: u8,
    port: u8,
) -> Option<bool> {
    let hub_copy: Option<crate::hub::UsbHub> = {
        let g = HUBS.of(xhci_dev.id()).lock();
        g.iter()
            .find(|h| h.hub.slot_id == parent_hub_slot)
            .map(|h| h.hub)
    };
    let hub = hub_copy?;
    match hub.port_status(xhci_dev, port).await {
        Ok(word) => Some(suspend_change_set(word)),
        Err(_) => None,
    }
}

/// Whether the driver of a parked device has to take it up again: the device
/// signals a remote wakeup, or its port is awake already, as after a system
/// sleep.
pub async fn parked_port_woke(xhci_dev: &crate::xhci::Xhci, parent_hub_slot: u8, port: u8) -> bool {
    !hub_port_is_suspended(xhci_dev.id(), parent_hub_slot, port)
        || hub_port_suspend_change(xhci_dev, parent_hub_slot, port).await == Some(true)
}

/// True iff `port` of hub `parent_hub_slot` is currently marked
/// suspended in the registry — the bookkeeping bit
/// [`idle_suspend_pass`] sets and [`resume_port`] clears. This
/// is a registry read, not a hardware probe (the hardware-side
/// equivalent is `UsbHub::port_is_suspended`). Resolved by
/// slot id (see [`mark_port_activity`]).
pub fn hub_port_is_suspended(controller: u8, parent_hub_slot: u8, port: u8) -> bool {
    let g = HUBS.of(controller).lock();
    match g.iter().find(|h| h.hub.slot_id == parent_hub_slot) {
        Some(h) => h.suspended_downstream & (1u64 << (port as u32 & 63)) != 0,
        None => false,
    }
}

/// Pure selection behind the supervisor's HID wake step: the
/// subset of `ports` — hub contexts recorded by class-driver
/// bindings — that names a bound, currently-suspended port.
/// Split out from `hid::resume_suspended_hub_ports` so the
/// selection policy is unit-testable without a controller,
/// mirroring [`idle_suspend_candidates`]. Duplicate pairs in
/// `ports` (a composite device can bind two classes on one
/// port) collapse to one entry.
pub(crate) fn suspended_ports_among(hubs: &[HubBinding], ports: &[(u8, u8)]) -> Vec<(u8, u8)> {
    let mut out: Vec<(u8, u8)> = Vec::new();
    for &(slot, port) in ports {
        let bit = 1u64 << (port as u32 & 63);
        let selected = match hubs.iter().find(|h| h.hub.slot_id == slot) {
            Some(h) => h.bound_downstream & bit != 0 && h.suspended_downstream & bit != 0,
            None => false,
        };
        if selected && !out.contains(&(slot, port)) {
            out.push((slot, port));
        }
    }
    out
}

/// Terminal slot cleanup shared by failed enumeration and detach.
/// Successful Disable Slot completion is the quiescence proof required
/// before reclamation. A failed or cancelled disable retains ownership.
pub(crate) async fn release_slot(
    xhci_dev: &Xhci,
    slot_id: u8,
) -> Result<(), crate::xhci::XhciError> {
    // The slot's device record goes with it (`usb_disconnect`).
    crate::usbdev::remove(xhci_dev.id(), slot_id);
    xhci_dev.disable_slot(slot_id).await?;
    xhci_dev.reclaim_slot(slot_id)
}

/// Bring-up visibility for enumeration failures, which otherwise collapse
/// into a silent `UnknownClass`: one line per (root port, route, step),
/// at most [`ATTACH_LOG_LIMIT`] per boot.
const ATTACH_LOG_LIMIT: usize = 64;
static ATTACH_LOGGED: IrqSafeSpinLock<
    alloc::collections::BTreeSet<(u8, u8, xhci::Route, &'static str)>,
> = IrqSafeSpinLock::new(alloc::collections::BTreeSet::new());

fn note_attach_log(
    controller: u8,
    root_port: u8,
    route: xhci::Route,
    is_failure: bool,
    step: &'static str,
    detail: &dyn core::fmt::Debug,
) {
    {
        let mut logged = ATTACH_LOGGED.lock();
        if logged.len() >= ATTACH_LOG_LIMIT || !logged.insert((controller, root_port, route, step))
        {
            return;
        }
    }
    use core::fmt::Write as _;
    let sep = if is_failure { " failed at " } else { " " };
    let _ = writeln!(
        narf_console::Writer,
        "  usb-attach: xhci{} root_port={} route=0x{:05x}{}{}: {:?}",
        controller,
        root_port,
        route & xhci::ROUTE_STRING_MASK,
        sep,
        step,
        detail
    );
}

pub(crate) fn note_attach_failure(
    controller: u8,
    root_port: u8,
    route: xhci::Route,
    step: &'static str,
    detail: &dyn core::fmt::Debug,
) {
    note_attach_log(controller, root_port, route, true, step, detail);
}

fn note_attach_info(
    controller: u8,
    root_port: u8,
    route: xhci::Route,
    step: &'static str,
    detail: &dyn core::fmt::Debug,
) {
    note_attach_log(controller, root_port, route, false, step, detail);
}

fn log_attach_outcome(controller: u8, root_port: u8, route: xhci::Route, outcome: &AttachOutcome) {
    if matches!(outcome, AttachOutcome::UnknownClass) {
        note_attach_failure(controller, root_port, route, "class_match", outcome);
    } else {
        note_attach_info(controller, root_port, route, "attached", outcome);
    }
}

/// Drive enumeration for a device on root-hub `port`. Returns the
/// outcome so the supervisor can update its claimed-bitmask state.
/// Slot is freed on failure (UnknownClass / class-driver error).
pub async fn try_attach_root(xhci_dev: &Xhci, port: u8) -> AttachOutcome {
    // port_reset → enable_slot → address_device (root-hub topology).
    // Each step runs against the controller's PORTSC register set.
    if let Err(e) = xhci_dev.port_reset(port).await {
        note_attach_failure(
            xhci_dev.id(),
            port,
            0,
            "port_reset",
            &(e, xhci_dev.portsc(port)),
        );
        return AttachOutcome::UnknownClass;
    }
    let speed = match xhci_dev.port_speed(port) {
        Some(s) => s,
        None => {
            note_attach_failure(xhci_dev.id(), port, 0, "port_speed", &xhci_dev.portsc(port));
            return AttachOutcome::UnknownClass;
        }
    };
    let slot_id = match xhci_dev.enable_slot().await {
        Ok(s) => s,
        Err(e) => {
            note_attach_failure(xhci_dev.id(), port, 0, "enable_slot", &e);
            return AttachOutcome::UnknownClass;
        }
    };
    if let Err(e) = xhci_dev.address_device(slot_id, port, speed).await {
        note_attach_failure(
            xhci_dev.id(),
            port,
            0,
            "address_device",
            &(e, speed, slot_id),
        );
        let _ = release_slot(xhci_dev, slot_id).await;
        return AttachOutcome::UnknownClass;
    }
    let outcome = dispatch_after_address(
        xhci_dev,
        slot_id,
        port,
        (speed, xhci_dev.port_lanes(port)),
        /*route*/ 0,
        /*root_port*/ port,
        /*parent_hub_slot*/ None,
    )
    .await;
    log_attach_outcome(xhci_dev.id(), port, 0, &outcome);
    outcome
}

/// Drive enumeration for a device on `hub_port` of an already-bound
/// `parent`. Uses the hub-class request `port_reset` + the
/// topology-aware `address_device_with`. Returns the outcome and the
/// caller updates `parent.bound_downstream` on success.
pub async fn try_attach_via_hub(
    xhci_dev: &Xhci,
    parent: &UsbHub,
    parent_route: xhci::Route,
    parent_tier: u32,
    parent_root_port: u8,
    hub_port: u8,
) -> AttachOutcome {
    let child_route =
        xhci::Topology::for_downstream(parent_route, parent_tier, hub_port).route_string;
    if let Err(e) = parent.port_reset(xhci_dev, hub_port).await {
        note_attach_failure(
            xhci_dev.id(),
            parent_root_port,
            child_route,
            "hub_port_reset",
            &e,
        );
        return AttachOutcome::UnknownClass;
    }
    let (speed, lanes) = match parent.port_link(xhci_dev, hub_port).await {
        Ok(s) => s,
        Err(e) => {
            note_attach_failure(
                xhci_dev.id(),
                parent_root_port,
                child_route,
                "hub_port_speed",
                &e,
            );
            return AttachOutcome::UnknownClass;
        }
    };
    let slot_id = match xhci_dev.enable_slot().await {
        Ok(s) => s,
        Err(e) => {
            note_attach_failure(
                xhci_dev.id(),
                parent_root_port,
                child_route,
                "enable_slot",
                &e,
            );
            return AttachOutcome::UnknownClass;
        }
    };
    let topology = parent.child_topology(parent_route, parent_tier, hub_port, speed);
    // For an LS/FS device attached to a high-speed hub, the
    // controller needs the parent hub's slot ID + the port the
    // device sits on (xHCI 1.2 §6.2.2 dword2[7:0] / [15:8]) so it
    // can route Transaction-Translator traffic correctly. HS+
    // devices leave these fields zero. UsbHub retains its negotiated
    // upstream speed, so child_topology only supplies TT metadata
    // when the parent is High and the child is Low/Full.
    if let Err(e) = xhci_dev
        .address_device_with(slot_id, parent_root_port, speed, topology)
        .await
    {
        note_attach_failure(
            xhci_dev.id(),
            parent_root_port,
            child_route,
            "address_device",
            &(e, speed, slot_id, topology),
        );
        let _ = release_slot(xhci_dev, slot_id).await;
        return AttachOutcome::UnknownClass;
    }
    let outcome = dispatch_after_address(
        xhci_dev,
        slot_id,
        hub_port,
        (speed, lanes),
        topology.route_string,
        parent_root_port,
        Some(parent.slot_id),
    )
    .await;
    log_attach_outcome(
        xhci_dev.id(),
        parent_root_port,
        topology.route_string,
        &outcome,
    );
    outcome
}

/// Tear down whatever is bound to `slot_id` — the disconnect-side
/// counterpart of [`try_attach_root`] / [`try_attach_via_hub`],
/// driven by the supervisor when a claimed port's connection
/// disappears (or a bound hub port's does).
///
/// Order is load-bearing:
///   1. Class bindings first, while the slot is still addressed:
///      every supervisor-pumped class drops its binding for the
///      slot (evdev nodes unregister, so `/dev/input/event<N>`
///      disappears), and registered class drivers get their
///      `dispatch_unbind` hook — a hook that reports failure
///      does not abort the remaining hooks (#893). After this
///      step nothing polls the slot.
///   2. Hub subtree: if the slot is a hub, every bound downstream
///      device is detached recursively (their ports die with the
///      hub), after the hub's own [`HUBS`] entry is removed.
///   3. Controller teardown: Disable Slot (its completion is the
///      hardware-quiescence proof), then `reclaim_slot` releases
///      all of the slot's DMA and returns the id to the pool, so a
///      replug re-runs attach from scratch — possibly on the same
///      slot id, always under a fresh generation.
///
/// Errors from the controller steps are deliberately swallowed: on
/// a genuine unplug the device is gone either way, and a slot whose
/// reclaim refuses (Disable Slot failed) stays retired rather than
/// returning to the pool half-alive. Classes the supervisor does
/// not pump (CCID) have no
/// per-class binding removal yet — their slot is disabled and
/// reclaimed here, but their class-level registries are a
/// documented follow-up in #748. btusb is NOT in that set: its
/// unbind hook (`btusb::detach_btusb_slot`, registered in
/// `btusb::register_initcalls`) runs via `dispatch_unbind` in step
/// 1 above, stopping the pump and unregistering the controller
/// (mgmt INDEX_REMOVED, sysfs removal, BTUSB_DEVICES removal;
/// #890). CDC-NCM + r8152 + CDC-ECM + RNDIS are
/// NOT in that set: their unbind hooks
/// (`cdc_ncm::detach_ncm_slot`, `r8152::detach_r8152_slot`,
/// `cdc_ecm::detach_ecm_slot`, `rndis::detach_rndis_slot`,
/// registered in their
/// `register_initcalls` / `register`) run via `dispatch_unbind`
/// in step 1 above, tombstoning the slot's binding and
/// unregistering its net iface. UVC is not in that set either: its
/// unbind hook (`uvc::detach_uvc`, registered in
/// `uvc::register_initcalls`) runs via `dispatch_unbind` in step 1
/// above, dropping the slot's UVC binding and unregistering its
/// `/dev/video<N>` node. UAC is not in that set either: its unbind
/// hook (`uac::detach_uac_slot`, registered in
/// `uac::register_initcalls`) runs via `dispatch_unbind` in step 1
/// above, dropping the slot's UAC devices and unregistering their
/// sound cards (#1318).
/// `hdev->maxchild` of the hub in `slot_id` of `controller`: the port count
/// its hub descriptor gave, `None` when that slot is not a bound hub.
pub(crate) fn hub_num_ports(controller: u8, slot_id: u8) -> Option<u8> {
    if let Some(c) = crate::legacy::controller_by_id(controller) {
        return c.hub_descriptor(slot_id).map(|hub| hub.num_ports);
    }
    HUBS.of(controller)
        .lock()
        .iter()
        .find(|h| h.hub.slot_id == slot_id)
        .map(|h| h.hub.descriptor.num_ports)
}

pub async fn detach_slot(xhci_dev: &Xhci, slot_id: u8) {
    unbind_device(xhci_dev, slot_id).await;
    // 3. Controller teardown + DMA reclamation (queue 10).
    let _ = release_slot(xhci_dev, slot_id).await;
}

/// Wait until no bind runs for the device in `slot_id`, whose transfers may run
/// into their deadlines. The controller's other devices keep reporting
/// meanwhile, as in the other waits of the supervisor (Linux completes their
/// URBs in the interrupt).
async fn wait_for_bind(xhci_dev: &Xhci, slot_id: u8) {
    let controller = xhci_dev.id();
    if crate::class_registry::probing(controller, Some(slot_id)) {
        crate::resume_bound_ports(xhci_dev).await;
        crate::enumeration_wait::run(
            crate::class_registry::wait_for_probes(controller, Some(slot_id)),
            || crate::pump_bound_devices(xhci_dev),
        )
        .await;
    }
}

/// Steps 1 and 2 of [`detach_slot`]: every class binding of the device in
/// `slot_id`, then, for a hub, the devices below it and its registry
/// entry. The slot stays.
pub(crate) async fn unbind_device(xhci_dev: &Xhci, slot_id: u8) {
    let controller = xhci_dev.id();
    wait_for_bind(xhci_dev, slot_id).await;
    // 1. Class bindings.
    unbind_classes(controller, slot_id);
    hid::raw::detach(controller, slot_id).await;

    // 2. Hub subtree, then the hub's own registry entry.
    unbind_hub_subtree(xhci_dev, slot_id).await;
}

/// The class bindings of `(controller, slot_id)` except usbhid's, which
/// binds per interface, and the HID devices those bindings published.
pub(crate) fn unbind_classes(controller: u8, slot_id: u8) {
    hid::detach_boot_keyboard(controller, slot_id);
    hid::keyboard::unregister_keyboard_evdev(controller, slot_id);
    mouse::detach_mouse(controller, slot_id);
    hid::wacom::detach_wacom(controller, slot_id);
    hid::touchpad::unregister_touchpad_evdev(controller, slot_id);
    hid::rmi_elan::unregister_rmi_elan_evdev(controller, slot_id);
    hid::consumer::detach_consumer(controller, slot_id);
    hid::generic::unregister_generic_evdev(controller, slot_id);
    crate::cdc_acm::detach_acm(controller, slot_id);
    crate::serial::port::detach_serial(controller, slot_id);
    crate::xpad::detach_xpad(controller, slot_id);
    crate::class_registry::dispatch_unbind(controller, slot_id);
    hid::raw::unpublish(controller, slot_id);
}

/// `hub_disconnect`: drop the registry entry of hub `slot_id`, then detach
/// every device that was below it.
async fn unbind_hub_subtree(xhci_dev: &Xhci, slot_id: u8) {
    // The entry goes first, so nothing below finds the hub again.
    let Some(h) = take_hub(xhci_dev.id(), slot_id) else {
        return;
    };
    for dp in 1..=h.hub.descriptor.num_ports.min(63) {
        if h.bound_downstream & (1u64 << dp) == 0 {
            continue;
        }
        let route = xhci::Topology::for_downstream(h.route_string, h.tier, dp).route_string;
        if let Some(child) = xhci_dev.slot_for_route(h.root_hub_port, route) {
            if child != slot_id {
                alloc::boxed::Box::pin(detach_slot(xhci_dev, child)).await;
            }
        }
    }
}

/// Take hub `slot_id` out of the registry.
pub(crate) fn take_hub(controller: u8, slot_id: u8) -> Option<HubBinding> {
    let mut hubs = HUBS.of(controller).lock();
    let at = hubs.iter().position(|h| h.hub.slot_id == slot_id)?;
    Some(hubs.remove(at))
}

/// Drop every binding on `controller` its supervisor owns, without touching the
/// controller. Called when the controller recovery epoch changes
/// (`Xhci::recover_controller` has already invalidated every
/// generation, dropped every `Device` and reset the slot table, so
/// all bindings reference dead slots by construction).
///
/// What this drops, exactly: the supervisor-pumped classes are
/// cleared from their own registries (boot + report keyboards,
/// mouse, tablet, touchpad, RMI/Elan touchpad, consumer, generic, ACM, xpad), every bound
/// MSC device is removed from `MSC_DEVICES` and unpublished via
/// `msc::unbind_all_msc`, every bound fingerprint reader (including
/// WBDI-bridged sensors) is removed and unpublished via
/// `fingerprint::unbind_all_fp`
/// (#922), and the hub registry is cleared.
/// Registered class drivers' per-slot unbind hooks run first, as on an
/// unplug: they are all that UAC, btusb and module drivers have. Classes with
/// no hook and neither a pumped clear nor a wholesale unbind here (CCID /
/// CTAP) keep their class-level registries across recovery — the
/// documented remainder of #748. CDC-NCM + r8152 + CDC-ECM +
/// RNDIS are
/// NOT in that set: `cdc_ncm::detach_all_ncm`,
/// `r8152::detach_all_r8152`, `cdc_ecm::detach_all_ecm` and
/// `rndis::detach_all_rndis`
/// tombstone every binding and unregister every net iface, so
/// re-enumeration cannot append a second live iface for the
/// same adapter. UVC is not in that set either: `uvc::detach_all_uvc` drops every
/// UVC binding and unregisters every video node, so re-enumeration
/// cannot append a second live node for the same camera. The MSC
/// call is load-bearing, not symmetry: a surviving `MSC_DEVICES`
/// entry would make re-enumeration append a second live adapter for
/// the same BOT device (queue 16, Concern C); the fingerprint clear serves the
/// same purpose for re-enumerated readers.
pub fn detach_all_bindings(controller: u8) {
    detach_bindings_except(controller, &[]);
}

/// [`detach_all_bindings`], but the devices in the slots `keep` stay: those that
/// go on after the reset (`reset_resume`).
pub(crate) fn detach_bindings_except(controller: u8, keep: &[u8]) {
    // Before the registry forgets which slots were bound.
    for dev in crate::usbdev::all() {
        if dev.controller == controller && !keep.contains(&dev.slot) {
            crate::class_registry::dispatch_unbind(controller, dev.slot);
        }
    }
    crate::usbdev::remove_controller(controller, keep);
    hid::clear_boot_keyboards(controller);
    hid::keyboard::unregister_all_keyboards(controller);
    mouse::clear_mice(controller);
    hid::wacom::detach_all(controller, keep);
    hid::touchpad::unregister_all_touchpads(controller, keep);
    hid::rmi_elan::unregister_all_rmi_elan(controller, keep);
    hid::consumer::clear_consumers(controller);
    hid::generic::unregister_all_generic(controller);
    hid::raw::detach_all(controller, keep);
    crate::cdc_acm::clear_acm(controller, keep);
    crate::serial::port::clear_serial(controller, keep);
    crate::xpad::clear_xpad(controller);
    crate::msc::unbind_all_msc(controller, keep);
    crate::fingerprint::unbind_all_fp(controller);
    crate::cdc_ncm::detach_all_ncm(controller, keep);
    crate::r8152::detach_all_r8152(controller, keep);
    crate::cdc_ecm::detach_all_ecm(controller, keep);
    crate::rndis::detach_all_rndis(controller);
    crate::ax88179::detach_all_ax(controller, keep);
    crate::asix::detach_all(controller, keep);
    crate::uvc::detach_all_uvc(controller, keep);
    HUBS.of(controller)
        .lock()
        .retain(|h| keep.contains(&h.hub.slot_id));
}

/// Free function so the dispatcher logic stays one place. `port` is
/// the per-hub port number used purely for HID-side error logging
/// dedup; `root_port` is the root-hub port that anchors the path.
/// `parent_hub_slot` is the xHCI slot id of the parent hub when
/// the device sits behind one (`None` on a root port); class
/// drivers that participate in hub idle-suspend (MSC and the
/// pumped HID classes) record it with their port so they can
/// resume / feed their port. Slot id, not [`HUBS`] index: the
/// recorded context outlives the bind cycle, and hub detach
/// shifts every later index (#892).
async fn dispatch_after_address(
    xhci_dev: &Xhci,
    slot_id: u8,
    port: u8,
    (speed, lanes): (PortSpeed, (u8, u8)),
    this_route: xhci::Route,
    root_port: u8,
    parent_hub_slot: Option<u8>,
) -> AttachOutcome {
    // GET_DESCRIPTOR(DEVICE) — bDeviceClass at offset +4 (USB 2.0
    // §9.6.1). 0x09 = Hub. 0x00 = "look at interface class" — most
    // devices go that route; we still try kbd/mouse below in that
    // case because their class lives at the interface.
    // Also capture idVendor (+8) and idProduct (+10) for explicit
    // VID/PID matches (fingerprint readers with vendor class 0xFF
    // that don't advertise MS OS 2.0 WBDI descriptors).
    let (dev_class, dev_protocol, dev_vid, dev_pid, descriptor) =
        match xhci_dev.get_device_descriptor(slot_id).await {
            Ok(d) => {
                let vid = u16::from_le_bytes([d[8], d[9]]);
                let pid = u16::from_le_bytes([d[10], d[11]]);
                note_attach_info(
                    xhci_dev.id(),
                    root_port,
                    this_route,
                    "addressed",
                    &(slot_id, speed, vid, pid, d[4], d[7]),
                );
                (d[4], d[6], vid, pid, d)
            }
            Err(e) => {
                note_attach_failure(
                    xhci_dev.id(),
                    root_port,
                    this_route,
                    "device_descriptor",
                    &(e, slot_id, speed),
                );
                let _ = release_slot(xhci_dev, slot_id).await;
                return AttachOutcome::UnknownClass;
            }
        };

    // usb_dev_authorized, decided before the device becomes visible so
    // its `authorized` never reads a stale answer.
    let admitted = crate::usbdev::busnum_for(xhci_dev, root_port).is_none_or(|bus| {
        crate::usb_authorization::admit(bus, (xhci_dev.id(), root_port, this_route), &descriptor)
    });

    // The device's registry record: bus/device numbers, devpath, every
    // configuration descriptor and the strings (usb_new_device). Class
    // binders below run against the live slot either way.
    let authorized = crate::usbdev::register(
        xhci_dev,
        slot_id,
        descriptor,
        crate::usbdev::Placement {
            root_port,
            route: this_route,
            speed,
            parent_slot: parent_hub_slot,
            lanes,
        },
    )
    .await
    .map_or(admitted, |dev| crate::usb_authorization::confirm(&dev));

    if !authorized {
        // usb_generic_driver_probe: an unauthorized device stays
        // unconfigured and no driver binds.
        note_attach_info(
            xhci_dev.id(),
            root_port,
            this_route,
            "unauthorized",
            &slot_id,
        );
        return AttachOutcome::Unbound;
    }

    bind_addressed(
        xhci_dev,
        Addressed {
            slot_id,
            port,
            speed,
            route: this_route,
            root_port,
            parent_hub_slot,
            class: dev_class,
            protocol: dev_protocol,
            vid: dev_vid,
            pid: dev_pid,
        },
        true,
    )
    .await
}

/// An addressed device the bind phase runs against.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Addressed {
    pub slot_id: u8,
    /// The port on its parent: the xHCI port on a root port.
    pub port: u8,
    pub speed: PortSpeed,
    pub route: xhci::Route,
    pub root_port: u8,
    pub parent_hub_slot: Option<u8>,
    /// bDeviceClass / bDeviceProtocol / idVendor / idProduct.
    pub class: u8,
    pub protocol: u8,
    pub vid: u16,
    pub pid: u16,
}

impl Addressed {
    /// Registered device `dev`, as its enumeration addressed it.
    pub(crate) fn of(dev: &crate::usbdev::UsbDev) -> Self {
        let d = &dev.descriptor;
        Self {
            slot_id: dev.slot,
            port: match dev.parent_slot {
                None => dev.root_port,
                Some(_) => crate::usb_sysfs_ext::port_on_parent(dev),
            },
            speed: dev.speed(),
            route: dev.route,
            root_port: dev.root_port,
            parent_hub_slot: dev.parent_slot,
            class: d[4],
            protocol: d[6],
            vid: u16::from_le_bytes([d[8], d[9]]),
            pid: u16::from_le_bytes([d[10], d[11]]),
        }
    }
}

/// The bind phase of enumeration, from the configuration choice on
/// (`usb_new_device` → `usb_set_configuration` → driver probe): the hub
/// driver for a hub, the class cascade otherwise. `release` frees the slot
/// when a hub cannot be bound (enumeration); in place (authorization) the
/// device stays addressed.
async fn bind_addressed(xhci_dev: &Xhci, a: Addressed, release: bool) -> AttachOutcome {
    if a.class == DEV_CLASS_HUB {
        return match bind_hub(xhci_dev, &a).await {
            Ok(outcome) => outcome,
            Err(()) => {
                if release {
                    let _ = release_slot(xhci_dev, a.slot_id).await;
                }
                AttachOutcome::UnknownClass
            }
        };
    }
    let outcome = class_cascade(
        xhci_dev,
        a.slot_id,
        a.port,
        a.speed,
        a.parent_hub_slot,
        a.vid,
        a.pid,
    )
    .await;
    settle_outcome(xhci_dev, a.slot_id, a.port, outcome).await
}

/// The hub arm of the bind phase: SET_CONFIGURATION, `hub_probe`
/// (`UsbHub::attach`), the slot's hub context and the status-change
/// endpoint, then the hub's registry entry, interface and port devices.
/// `Err` when the hub cannot be bound; the caller decides about the slot.
async fn bind_hub(xhci_dev: &Xhci, a: &Addressed) -> Result<AttachOutcome, ()> {
    let Addressed {
        slot_id,
        port,
        speed,
        route: this_route,
        root_port,
        protocol: dev_protocol,
        ..
    } = *a;
    // Pull the configuration descriptor to find the hub
    // interface number (USB 2.0 §11.12.1: a hub presents
    // exactly one interface, class 0x09).
    let mut head = [0u8; 9];
    let n = xhci_dev.get_config_descriptor(slot_id, 0, &mut head).await;
    if n.is_err() || head.iter().take(2).all(|b| *b == 0) {
        note_attach_failure(
            xhci_dev.id(),
            root_port,
            this_route,
            "hub_config_head",
            &(n, head),
        );
        return Err(());
    }
    let total = u16::from_le_bytes([head[2], head[3]]) as usize;
    if !(9..=4096).contains(&total) {
        return Err(());
    }
    let cfg_value = head[5];
    let mut full = alloc::vec![0u8; total];
    let n2 = match xhci_dev.get_config_descriptor(slot_id, 0, &mut full).await {
        Ok(n) => n,
        Err(e) => {
            note_attach_failure(xhci_dev.id(), root_port, this_route, "hub_config", &e);
            return Err(());
        }
    };
    if n2 < total {
        full.truncate(n2);
    }
    let iface = match hub::find_hub_interface(&full) {
        Some(i) => i,
        None => {
            note_attach_failure(
                xhci_dev.id(),
                root_port,
                this_route,
                "hub_interface",
                &full.len(),
            );
            return Err(());
        }
    };
    // SET_CONFIGURATION before any class request (USB 2.0
    // §9.4.7) — without it, `UsbHub::attach`'s
    // GET_DESCRIPTOR(Hub) would STALL.
    if let Err(e) = xhci_dev
        .control_out(
            slot_id,
            0x00,
            hid::STD_REQ_SET_CONFIGURATION,
            cfg_value as u16,
            0,
            &[],
        )
        .await
    {
        note_attach_failure(
            xhci_dev.id(),
            root_port,
            this_route,
            "hub_set_configuration",
            &e,
        );
        return Err(());
    }
    let usb = crate::usbdev::find(xhci_dev.id(), slot_id);
    if let Some(usb) = &usb {
        // usb_set_configuration: the hub's interface appears whether or
        // not `hub` may bind to it.
        usb.set_config_value(cfg_value);
        if !crate::usb_authorization::interface_authorized(usb, iface) {
            // usb_probe_interface: an unauthorized interface stays unbound.
            crate::usb_sysfs::publish_interfaces(usb);
            return Ok(AttachOutcome::Unbound);
        }
    }
    let mut bound = match UsbHub::attach(xhci_dev, slot_id, iface, dev_protocol, speed, &full).await
    {
        Ok(b) => b,
        Err(hub::HubError::TooDeep) => {
            // `hub_probe` failed with -E2BIG: the device stays configured
            // without a driver.
            note_attach_failure(
                xhci_dev.id(),
                root_port,
                this_route,
                "hub_attach",
                &format_args!("Unsupported bus topology: hub nested too deep"),
            );
            if let Some(usb) = &usb {
                crate::usb_sysfs::publish_interfaces(usb);
            }
            return Ok(AttachOutcome::Unbound);
        }
        Err(e) => {
            note_attach_failure(xhci_dev.id(), root_port, this_route, "hub_attach", &e);
            return Err(());
        }
    };
    // Flip the slot context's Hub bit + Number of Ports so the
    // controller sizes its TT-routing state for downstream
    // enumeration (xHCI 1.2 §6.2.2 dword0[26], dword1[31:24]).
    // Do not publish children against an unconfigured hub/TT context.
    if let Err(e) = xhci_dev
        .mark_as_hub(
            slot_id,
            bound.descriptor.num_ports,
            bound.is_multi_tt(),
            bound.descriptor.tt_think_time(),
        )
        .await
    {
        note_attach_failure(xhci_dev.id(), root_port, this_route, "mark_as_hub", &e);
        return Err(());
    }
    // Submit the status-change transfer (Linux `hub_activate`). A
    // hub without it still works through the supervisor's walk.
    if let Err(e) = bound.activate(xhci_dev).await {
        note_attach_failure(
            xhci_dev.id(),
            root_port,
            this_route,
            "hub_status_endpoint",
            &e,
        );
    }
    // Tier of THIS hub = number of 4-bit nibbles already
    // populated in `this_route`. For a tier-0 hub the route is
    // 0 and tier is 0; downstream-of-hub devices will use
    // tier+1 when calling `Topology::for_downstream`.
    let tier = route_tier(this_route);
    let _ = port; // port retained for parity with via_hub log-dedup
    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  usb-hub: attached on root_port={} route=0x{:05x} tier={} num_ports={} multi_tt={} tt={}",
            root_port,
            this_route & xhci::ROUTE_STRING_MASK,
            tier,
            bound.descriptor.num_ports,
            bound.is_multi_tt(),
            bound.descriptor.tt_think_time(),
        );
    }
    let descriptor = bound.descriptor;
    HUBS.of(xhci_dev.id()).lock().push(HubBinding {
        hub: bound,
        route_string: this_route,
        tier,
        root_hub_port: root_port,
        bound_downstream: 0,
        suspended_downstream: 0,
        last_activity_tick: [0u64; 64],
        walk_pending: true,
    });
    if let Some(usb) = &usb {
        let _ = usb.claim(iface, crate::usbdev::Owner::Driver("hub"));
        crate::usb_sysfs::publish_interfaces(usb);
        crate::usb_port::publish_hub_ports(usb, &descriptor);
    }
    Ok(AttachOutcome::Hub)
}

/// Whether the boot keyboard interface of the device in `slot`, if it has
/// one, may bind.
fn boot_keyboard_authorized(controller: u8, slot: u8) -> bool {
    let Some(dev) = crate::usbdev::find(controller, slot) else {
        return true;
    };
    let Some(cfg) = dev.configs.first() else {
        return true;
    };
    hid::find_boot_keyboard(cfg)
        .ok()
        .is_none_or(|(i, _)| crate::usb_authorization::interface_authorized(&dev, i))
}

// ── Authorization in place ──────────────────────────────────────────

/// Resume the hub port `dev` sits on if the idle pass suspended it
/// (`usb_autoresume_device` before a configuration change).
async fn resume_for_change(xhci_dev: &Xhci, dev: &crate::usbdev::UsbDev) {
    if let Some(parent) = dev.parent_slot {
        let port = crate::usb_sysfs_ext::port_on_parent(dev);
        if hub_port_is_suspended(xhci_dev.id(), parent, port) {
            resume_port(xhci_dev, parent, port).await;
        }
    }
}

/// Drop endpoints `dcis` of `dev` from the controller, waiting a while
/// for a binding that is letting go of one.
async fn drop_endpoints(
    xhci_dev: &Xhci,
    dev: &crate::usbdev::UsbDev,
    dcis: &[u8],
) -> Result<(), crate::xhci::XhciError> {
    const TRIES: u32 = 20;
    let mut tries = 0;
    loop {
        match xhci_dev
            .drop_endpoints_generation(dev.slot, dev.generation, dcis)
            .await
        {
            Err(crate::xhci::XhciError::NotReady) if tries < TRIES => {
                tries += 1;
                narf_time::sleep_ms(10).await;
            }
            r => return r,
        }
    }
}

/// The configured endpoint contexts of the current settings of `ifaces`.
fn interface_dcis(xhci_dev: &Xhci, dev: &crate::usbdev::UsbDev, ifaces: &[u8]) -> Vec<u8> {
    let Some(config) = dev.active_config() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &iface in ifaces {
        let alt = dev.alt_setting(iface);
        for ep in crate::usb_intf::alt_endpoints(config, iface, alt) {
            let dci = (ep[2] & 0xf) * 2 + (ep[2] >> 7);
            if xhci_dev
                .endpoint_kind(dev.slot, dev.generation, dci)
                .is_some()
                && !out.contains(&dci)
            {
                out.push(dci);
            }
        }
    }
    out
}

/// `usb_deauthorize_device` → `usb_set_configuration(udev, -1)` in place:
/// usbfs files lose their interfaces and URBs, every class driver (and a
/// hub's devices) is unbound, the endpoints leave the controller, the
/// device gets SET_CONFIGURATION(0) and its interfaces are removed. Its
/// slot, address and device number stay. `Err` when an endpoint stayed
/// busy (the caller re-enumerates the device instead).
pub(crate) async fn unconfigure_in_place(
    xhci_dev: &Xhci,
    dev: &Arc<crate::usbdev::UsbDev>,
) -> Result<(), crate::xhci::XhciError> {
    resume_for_change(xhci_dev, dev).await;
    for (iface, owner) in dev.claims() {
        if matches!(owner, crate::usbdev::Owner::File(_)) {
            crate::usbfs::disconnect_interface(dev, iface).await;
        }
    }
    unbind_device(xhci_dev, dev.slot).await;
    crate::usb_port::remove_hub_ports(dev);
    let dcis = xhci_dev.configured_dcis(dev.slot, dev.generation);
    drop_endpoints(xhci_dev, dev, &dcis).await?;
    // The device is unconfigured whatever it answers (usb_set_configuration
    // "All the old state is gone").
    let _ = xhci_dev
        .control_out_generation(
            dev.slot,
            dev.generation,
            0x00,
            hid::STD_REQ_SET_CONFIGURATION,
            0,
            0,
            &[],
        )
        .await;
    dev.set_config_value(0);
    Ok(())
}

/// `usb_authorize_device` in place: choose and set a configuration and
/// bind drivers, as enumeration would have. The device stays addressed
/// whatever binds.
pub(crate) async fn configure_in_place(
    xhci_dev: &Xhci,
    dev: &Arc<crate::usbdev::UsbDev>,
) -> AttachOutcome {
    resume_for_change(xhci_dev, dev).await;
    bind_addressed(xhci_dev, Addressed::of(dev), false).await
}

/// Bind the configured, wholly unbound device `dev` again: its endpoints
/// leave the controller and the bind phase runs, so a class binder meets
/// the device's authorized interfaces as at enumeration.
async fn rebind_in_place(xhci_dev: &Xhci, dev: &Arc<crate::usbdev::UsbDev>) {
    let dcis = xhci_dev.configured_dcis(dev.slot, dev.generation);
    if drop_endpoints(xhci_dev, dev, &dcis).await.is_ok() {
        let _ = bind_addressed(xhci_dev, Addressed::of(dev), false).await;
    }
}

/// `usb_forced_unbind_intf` for interface `iface` of `dev`.
///
/// - A usbfs file loses the interface and its URBs on it.
/// - Raw HID's binding and its endpoints go.
/// - A hub's devices are disconnected and its ports removed.
/// - A class binder holds the whole device: it is unbound from every
///   interface it held, and the device is bound again without the
///   deauthorized interface if nothing else holds one.
pub(crate) async fn unbind_interface_forced(
    xhci_dev: &Xhci,
    dev: &Arc<crate::usbdev::UsbDev>,
    iface: u8,
) {
    use crate::usbdev::Owner;
    let controller = xhci_dev.id();
    match dev.owner(iface) {
        None => {}
        Some(Owner::File(_)) => crate::usbfs::disconnect_interface(dev, iface).await,
        Some(Owner::Driver("usbhid")) if hid::raw::binds_interface(controller, dev.slot, iface) => {
            resume_for_change(xhci_dev, dev).await;
            let dcis = interface_dcis(xhci_dev, dev, &[iface]);
            hid::raw::unbind_interface(controller, dev.slot, iface).await;
            let _ = drop_endpoints(xhci_dev, dev, &dcis).await;
        }
        Some(Owner::Driver("hub")) => {
            resume_for_change(xhci_dev, dev).await;
            let dcis = interface_dcis(xhci_dev, dev, &[iface]);
            unbind_hub_subtree(xhci_dev, dev.slot).await;
            crate::usb_port::remove_hub_ports(dev);
            dev.release(iface, &Owner::Driver("hub"));
            let _ = drop_endpoints(xhci_dev, dev, &dcis).await;
        }
        Some(Owner::Driver(_)) => {
            // LINUX-GAP: the class binder lets go of the whole device. What a
            // bind still publishes has to be there for it to find.
            wait_for_bind(xhci_dev, dev.slot).await;
            resume_for_change(xhci_dev, dev).await;
            unbind_classes(controller, dev.slot);
            let raw: Vec<u8> = dev
                .claims()
                .into_iter()
                .map(|(i, _)| i)
                .filter(|&i| hid::raw::binds_interface(controller, dev.slot, i))
                .collect();
            let released =
                dev.release_drivers(|i, o| *o == Owner::Driver("usbhid") && raw.contains(&i));
            let dcis = interface_dcis(xhci_dev, dev, &released);
            if drop_endpoints(xhci_dev, dev, &dcis).await.is_ok() && dev.claims().is_empty() {
                rebind_in_place(xhci_dev, dev).await;
            }
        }
    }
}

/// `drivers_probe` for interface `iface` of `dev` (`device_attach` →
/// `usb_probe_interface`): nothing for an unauthorized, bound or
/// unconfigured one. Raw HID binds a HID interface on its own; any other
/// interface is probed by binding the device again, which needs the whole
/// device unbound.
pub(crate) async fn probe_interface(xhci_dev: &Xhci, dev: &Arc<crate::usbdev::UsbDev>, iface: u8) {
    let Some(config) = dev.active_config().map(|c| c.to_vec()) else {
        return;
    };
    if dev.owner(iface).is_some()
        || !crate::usb_authorization::authorized((dev.controller, dev.root_port, dev.route))
        || !crate::usb_authorization::interface_authorized(dev, iface)
    {
        return;
    }
    resume_for_change(xhci_dev, dev).await;
    if dev.claims().is_empty() {
        rebind_in_place(xhci_dev, dev).await;
        return;
    }
    if let Some(offset) = hid::raw::hid_interface_offsets(&config)
        .into_iter()
        .find(|&o| config.get(o + 2) == Some(&iface))
    {
        let _ = hid::raw::bind_interface(dev, &config, offset).await;
    }
    // LINUX-GAP: another interface is bound, so a whole-device class
    // binder cannot probe this one.
}

/// `usb_choose_configuration` (drivers/usb/core/generic.c), without its
/// power-budget and RNDIS rules: the first configuration whose first
/// interface is not vendor-specific on a non-vendor device, else the
/// first configuration.
pub fn choose_configuration(dev: &crate::usbdev::UsbDev) -> Option<u8> {
    const USB_CLASS_VENDOR_SPEC: u8 = 0xff;
    let mut best = None;
    for cfg in &dev.configs {
        let Some(&value) = cfg.get(5) else { continue };
        let first = crate::usbdev::interfaces_of(cfg).first().map(|i| i.class);
        if dev.class_triple().0 != USB_CLASS_VENDOR_SPEC
            && first.is_some_and(|c| c != USB_CLASS_VENDOR_SPEC)
        {
            return Some(value);
        }
        best.get_or_insert(value);
    }
    best
}

/// Which interfaces of configuration `cfg` a class binder holds after
/// returning `outcome`. HID-class binders hold the one HID interface they
/// drive; other binders hold every non-HID interface, leaving any HID
/// interfaces of a composite device to raw HID.
/// The Linux driver that binds the interfaces a class binder claimed, as
/// usbfs `GETDRIVER` and sysfs report it. NARF binders with no Linux
/// counterpart (fingerprint, CCID: Linux leaves those to libusb) keep a
/// `narf_` name so no tool mistakes them for an in-tree Linux driver.
pub(crate) fn driver_name(outcome: &AttachOutcome) -> &'static str {
    match outcome {
        AttachOutcome::Keyboard
        | AttachOutcome::Mouse
        | AttachOutcome::Touchpad
        | AttachOutcome::WacomTablet
        | AttachOutcome::RmiElanTouchpad
        | AttachOutcome::GenericHid
        | AttachOutcome::ConsumerControl
        | AttachOutcome::RawHid => "usbhid",
        AttachOutcome::SerialAcm => "cdc_acm",
        AttachOutcome::SerialVendor => "usbserial_generic",
        AttachOutcome::MassStorage => "usb-storage",
        AttachOutcome::AudioClass => "snd-usb-audio",
        AttachOutcome::VideoClass => "uvcvideo",
        AttachOutcome::NetworkClass => "cdc_ether",
        AttachOutcome::Bluetooth => "btusb",
        AttachOutcome::Hub => "hub",
        AttachOutcome::WbdiFingerprint | AttachOutcome::Fingerprint => "narf_fingerprint",
        AttachOutcome::CcidReader => "narf_ccid",
        AttachOutcome::UsbClassDriver => "narf_module",
        AttachOutcome::Unbound | AttachOutcome::UnknownClass => "",
    }
}

/// Which of the two USB A/V class functions a configuration carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AvFunctions {
    /// A VideoControl interface (class 0x0E, subclass 0x01).
    pub video: bool,
    /// An AudioControl interface the UAC binder can decode.
    pub audio: bool,
}

/// The A/V functions of `cfg`. A webcam with a microphone reports both.
pub(crate) fn av_functions(cfg: &[u8]) -> AvFunctions {
    AvFunctions {
        video: crate::uvc::find_video_control_interface(cfg).is_some(),
        audio: crate::uac::UacTopology::parse(cfg).is_ok(),
    }
}

/// The interfaces a class binder holds, each with the driver that owns it.
/// A webcam's microphone is an audio function inside the video device
/// (Linux binds `snd-usb-audio` to its AudioControl/AudioStreaming
/// interfaces and `uvcvideo` to the video ones), so for `VideoClass`
/// the audio-class interfaces go to `snd-usb-audio` when its binder
/// took them (`audio_bound`) and stay unclaimed otherwise.
pub(crate) fn claims_for(
    outcome: &AttachOutcome,
    cfg: &[u8],
    audio_bound: bool,
) -> alloc::vec::Vec<(u8, &'static str)> {
    let owner = driver_name(outcome);
    let hid_iface = match outcome {
        AttachOutcome::Keyboard => hid::find_boot_keyboard(cfg).ok().map(|(i, _)| i),
        AttachOutcome::Mouse => hid::mouse::find_boot_mouse(cfg).ok().map(|(i, _)| i),
        AttachOutcome::Touchpad => hid::touchpad::find_hid_interface(cfg).map(|(i, _, _)| i),
        AttachOutcome::ConsumerControl => {
            hid::consumer::find_consumer_interface(cfg).map(|(i, _, _)| i)
        }
        _ => {
            let video = matches!(outcome, AttachOutcome::VideoClass);
            return crate::usbdev::interfaces_of(cfg)
                .into_iter()
                .filter(|i| i.class != 0x03)
                .filter_map(|i| {
                    if video && i.class == crate::uac::USB_CLASS_AUDIO {
                        audio_bound.then_some((i.number, driver_name(&AttachOutcome::AudioClass)))
                    } else {
                        Some((i.number, owner))
                    }
                })
                .collect();
        }
    };
    hid_iface.into_iter().map(|i| (i, owner)).collect()
}

/// Settle what the cascade decided (`usb_new_device` → `usb_set_configuration`
/// → driver binding):
///
/// - A class binder took the device: record the configuration it set,
///   claim the interfaces it holds, and bind the device's remaining HID
///   interfaces through usbhid (a headset's volume keys).
/// - None did: keep the device addressed, set the configuration Linux
///   would choose, and bind its HID interfaces through usbhid (`RawHid`:
///   keyboards, mice, authenticators) or leave it for usbfs (`Unbound`).
///   Only a device without a registry record is released.
async fn settle_outcome(
    xhci_dev: &Xhci,
    slot_id: u8,
    port: u8,
    outcome: AttachOutcome,
) -> AttachOutcome {
    let Some(usb) = crate::usbdev::find(xhci_dev.id(), slot_id) else {
        if matches!(outcome, AttachOutcome::UnknownClass) {
            log_unknown_device_classes(xhci_dev, slot_id, port).await;
            let _ = release_slot(xhci_dev, slot_id).await;
        }
        return outcome;
    };
    if !matches!(outcome, AttachOutcome::UnknownClass) {
        // Every class binder configures index 0.
        if let Some(cfg) = usb.configs.first() {
            if let Some(&value) = cfg.get(5) {
                usb.set_config_value(value);
            }
            let audio_bound = matches!(outcome, AttachOutcome::VideoClass)
                && crate::uac::is_bound(xhci_dev.id(), slot_id);
            for (iface, driver) in claims_for(&outcome, cfg, audio_bound) {
                if crate::usb_authorization::interface_authorized(&usb, iface) {
                    let _ = usb.claim(iface, crate::usbdev::Owner::Driver(driver));
                }
            }
        }
        crate::usb_sysfs::publish_interfaces(&usb);
        hid::raw::bind_unclaimed(&usb).await;
        return outcome;
    }
    if let Some(value) = choose_configuration(&usb) {
        let set = xhci_dev
            .control_out_generation(
                slot_id,
                usb.generation,
                0x00,
                0x09,
                u16::from(value),
                0,
                &[],
            )
            .await;
        if set.is_ok() {
            usb.set_config_value(value);
            crate::usb_sysfs::publish_interfaces(&usb);
        }
    }
    if hid::raw::bind_unclaimed(&usb).await > 0 {
        return AttachOutcome::RawHid;
    }
    // LINUX-GAP: a keyboard whose report descriptor cannot be used still
    // types, by the boot protocol.
    if hid::raw::has_boot_keyboard(&usb)
        && boot_keyboard_authorized(xhci_dev.id(), slot_id)
        && hid::try_bind_kbd_already_addressed(xhci_dev, slot_id, port, usb.speed(), usb.hub_port())
            .await
            .is_ok()
    {
        return AttachOutcome::Keyboard;
    }
    log_unknown_device_classes(xhci_dev, slot_id, port).await;
    AttachOutcome::Unbound
}

/// The class-probe cascade for a non-hub device: the first binder that
/// takes the device wins. `UnknownClass` when none does; the slot is
/// left to the caller.
async fn class_cascade(
    xhci_dev: &Xhci,
    slot_id: u8,
    port: u8,
    speed: PortSpeed,
    parent_hub_slot: Option<u8>,
    dev_vid: u16,
    dev_pid: u16,
) -> AttachOutcome {
    // Not a hub — run the class-probe cascade. The dispatcher owns
    // slot lifecycle: each class binder is called with the same
    // already-addressed `slot_id` and MUST NOT call `disable_slot`
    // internally on failure. Only after every fallback has returned
    // UnknownClass do we disable_slot here (the terminal-mismatch
    // path). Linux pattern: `drivers/usb/core/hub.c::usb_new_device`
    // → `usb_set_configuration` → per-driver probe; the device
    // remains addressed until the dispatcher gives up.
    //
    // Order: tablet → PTP touchpad → RMI4 / Elan touchpad → CDC-ACM →
    // MSC → UVC (+ its UAC function) → UAC → CDC-NCM → btusb → WBDI
    // fingerprint, each by the config descriptor blob. Keyboards, mice and
    // other HID interfaces are usbhid's and bind after them.
    // PTP touchpad / CDC-ACM serial / MSC / UAC / UVC / CDC-NCM /
    // btusb: every binder downstream consumes the device's
    // full configuration descriptor. Fetch once + hand to each in
    // turn so we don't issue multiple GET_DESCRIPTOR(CONFIG) round-
    // trips.
    // usb_probe_interface refuses an unauthorized interface: the binders
    // see the configuration without them.
    let authorized_view =
        |cfg: alloc::vec::Vec<u8>| match crate::usbdev::find(xhci_dev.id(), slot_id) {
            Some(dev) => {
                let (vid, pid) = (dev.vendor(), dev.product_id());
                let quirks = crate::usb_quirks::of_dev(&dev);
                let parsed = crate::usb_quirks::without_ignored_endpoints(vid, pid, quirks, &cfg);
                crate::usb_intf::strip_interfaces(parsed.as_deref().unwrap_or(&cfg), |i| {
                    crate::usb_authorization::interface_authorized(&dev, i)
                })
            }
            None => cfg,
        };
    if let Some(cfg_blob) = fetch_full_config(xhci_dev, slot_id)
        .await
        .map(authorized_view)
    {
        // Wacom tablet (issue #4139): VID/PID table match wins over
        // the generic HID shapes below — a tablet in pen mode does
        // not present a PTP descriptor, and binding it as mouse/
        // generic would lose pressure/tilt.
        if hid::wacom::is_wacom_tablet(dev_vid, dev_pid)
            && hid::wacom::try_bind_wacom_already_addressed(
                xhci_dev, slot_id, dev_vid, dev_pid, &cfg_blob,
            )
            .await
            .is_ok()
        {
            return AttachOutcome::WacomTablet;
        }
        // PTP touchpad first — HID class with Report descriptor
        // shape matching a precision-touchpad device.
        if let Some((iface, hid_off, ep)) = hid::touchpad::find_hid_interface(&cfg_blob) {
            if hid::touchpad::try_bind_touchpad_already_addressed(
                xhci_dev,
                slot_id,
                iface,
                hid_off,
                &cfg_blob,
                ep,
                hid::identity::BindTopology {
                    port,
                    hub_port: parent_hub_slot.map(|slot| (slot, port)),
                },
            )
            .await
            .is_ok()
            {
                return AttachOutcome::Touchpad;
            }
        }
        // USB-HID RMI4 / Elan touchpad — Synaptics / Elan silicon
        // that speaks the vendor RMI4-over-HID / Elan HID protocols
        // instead of PTP (issue #1681). VID/PID-classified, plus
        // the HID_GROUP_RMI group route for Synaptics VIDs with
        // no table row (issue #1718); runs after PTP so a PTP-shaped
        // device keeps its PTP bind. A failed RMI probe falls back
        // to generic HID inside the binder, so the device is never
        // dropped here; a failed Elan probe declines the bind
        // instead (issue #2796 — Linux `elan_probe` fails into
        // `hid_hw_stop`), and the device falls through the rest of
        // the cascade unbound.
        if let Ok(outcome) = hid::rmi_elan::try_bind_rmi_elan_already_addressed(
            xhci_dev,
            slot_id,
            dev_vid,
            dev_pid,
            &cfg_blob,
            hid::identity::BindTopology {
                port,
                hub_port: parent_hub_slot.map(|slot| (slot, port)),
            },
        )
        .await
        {
            return outcome;
        }
        // Every other HID interface binds in `settle_outcome`, beside
        // whatever binds the device's other functions.
        // RNDIS ethernet — any of the four RNDIS triples
        // (classic 0x02/0x02/0xFF, wireless 0xE0/0x01/0x03,
        // ActiveSync 0xEF/0x01/0x01, Misc WWAN 0xEF/0x04/0x01;
        // see rndis::RNDIS_VARIANTS). Tried BEFORE CDC-ACM on
        // purpose: the ACM finder used to be protocol-blind
        // (it matched any 0x02/0x02 Comm interface) and its
        // bind treats SET_LINE_CODING failures as non-fatal,
        // so an RNDIS device would otherwise be claimed as a
        // serial port. The RNDIS finder requires an RNDIS
        // triple, so a real modem falls through this attempt
        // untouched; the ACM finder now also skips 0xFF
        // interfaces as defence in depth (#1370). Bluetooth
        // (0xE0/0x01/0x01) and the other later attempts are
        // equally safe: the wireless triple's protocol byte
        // (0x03) separates it from Bluetooth (0x01).
        // `rndis-module-only` hands RNDIS functions to `rndis_host.ko`:
        // they fall through to the class registry's module matches.
        if !cfg!(feature = "rndis-module-only")
            && crate::rndis::try_bind_rndis_already_addressed(xhci_dev, slot_id, &cfg_blob)
                .await
                .is_ok()
        {
            return AttachOutcome::NetworkClass;
        }
        // CDC-ACM serial — Comm + Data interface pair (bare or
        // IAD-led composite).
        // `acm-module-only` hands ACM functions to cdc_acm.ko.
        if !cfg!(feature = "acm-module-only")
            && crate::cdc_acm::find_acm_interfaces(&cfg_blob).is_some()
            && crate::cdc_acm::try_bind_cdc_acm_already_addressed(
                xhci_dev,
                slot_id,
                &cfg_blob,
                speed,
                parent_hub_slot.map(|slot| (slot, port)),
            )
            .await
            .is_ok()
        {
            return AttachOutcome::SerialAcm;
        }
        // USB Mass Storage — UAS (08/06/62, queued streams) on
        // SuperSpeed with BOT (08/06/50) fallback, BOT otherwise
        // (#833). The bind walks the config blob itself and
        // declines when no MSC interface matches.
        // `msc-module-only` hands sticks to a loadable driver: they
        // fall through to the class registry's module matches below.
        if !cfg!(feature = "msc-module-only") {
            if let Ok(_idx) = crate::msc::try_bind_msc_already_addressed(
                xhci_dev,
                slot_id,
                &cfg_blob,
                parent_hub_slot.map(|slot| (slot, port)),
            )
            .await
            {
                return AttachOutcome::MassStorage;
            }
        }
        // `uvc-module-only` hands UVC cameras to a loadable driver. The
        // module is offered the whole device, so neither the built-in
        // video binder nor the audio binder may take any of a camera's
        // functions, its microphone included: the camera falls through to
        // the class registry's module matches below.
        let leave_video_to_module = cfg!(feature = "uvc-module-only")
            && crate::uvc::find_video_control_interface(&cfg_blob).is_some();
        // USB Video Class — class 0x0E, subclass 0x01 (VC). The hub
        // context rides in the same shape the registry probes receive
        // (MSC/NCM precedent): parent hub slot + downstream port,
        // None on a root port — the #807 hub idle-suspend accounting
        // and TX-demand resume filter on it.
        //
        // Video goes before audio because a webcam with a microphone
        // is one device carrying both functions, and Linux binds
        // uvcvideo and snd-usb-audio to their own interfaces of it.
        // Trying audio first and returning on success left such a
        // camera without a /dev/video node. The order between the two
        // matters: the UVC bind issues SET_CONFIGURATION and leaves
        // every VideoStreaming interface at alt 0, while the UAC bind
        // selects AudioStreaming alternates that a later
        // SET_CONFIGURATION would reset, so audio binds second.
        if !leave_video_to_module {
            if let Ok(_idx) = crate::uvc::try_bind_video_already_addressed(
                xhci_dev,
                slot_id,
                &cfg_blob,
                parent_hub_slot.map(|slot| (slot, port)),
            )
            .await
            {
                if av_functions(&cfg_blob).audio {
                    if let Err(e) = crate::uac::try_bind_audio_already_addressed(
                        xhci_dev,
                        slot_id,
                        (dev_vid, dev_pid),
                        &cfg_blob,
                    )
                    .await
                    {
                        use core::fmt::Write;
                        let _ = writeln!(
                            narf_console::Writer,
                            "usb: slot {} video bound, its audio function did not: {:?}",
                            slot_id,
                            e
                        );
                    }
                }
                return AttachOutcome::VideoClass;
            }
        }
        // USB Audio Class — class 0x01, subclass 0x01 (AC).
        if !leave_video_to_module {
            if let Ok(_idx) = crate::uac::try_bind_audio_already_addressed(
                xhci_dev,
                slot_id,
                (dev_vid, dev_pid),
                &cfg_blob,
            )
            .await
            {
                return AttachOutcome::AudioClass;
            }
        }
        // CDC-NCM ethernet — class 0x02 (Comm), subclass 0x0D.
        // The hub context rides in the same shape the registry
        // probes receive (MSC precedent): parent hub slot +
        // downstream port, None on a root port.
        // `ncm-module-only` hands NCM functions to `cdc_ncm.ko`.
        if !cfg!(feature = "ncm-module-only")
            && crate::cdc_ncm::try_bind_ncm_already_addressed(
                xhci_dev,
                slot_id,
                &cfg_blob,
                parent_hub_slot.map(|slot| (slot, port)),
            )
            .await
            .is_ok()
        {
            return AttachOutcome::NetworkClass;
        }
        // CDC-ECM ethernet — class 0x02 (Comm), subclass 0x06.
        // Tried after NCM: the finders are subclass-gated, so an
        // ECM device falls through NCM's attempt (NotEcm) and an
        // NCM device falls through ECM's the same way. Same
        // outcome: one Ethernet iface either way.
        // `ecm-module-only` hands ECM functions to cdc_ecm.ko.
        if !cfg!(feature = "ecm-module-only") {
            if let Ok(_idx) = crate::cdc_ecm::try_bind_ecm_already_addressed(
                xhci_dev,
                slot_id,
                &cfg_blob,
                parent_hub_slot.map(|slot| (slot, port)),
            )
            .await
            {
                return AttachOutcome::NetworkClass;
            }
        }
        // USB Bluetooth HCI — class 0xE0 / subclass 0x01 / proto 0x01.
        // `find_bt_endpoints` walks the config blob; if no matching
        // interface is present it returns NotBluetooth and we fall
        // through to the unknown-class log. The hub context rides
        // in the same shape the registry probes receive (MSC
        // precedent): parent hub slot + downstream port, None on a
        // root port — the btusb bind records it for autosuspend
        // activity accounting (#820).
        // The binder is btusb's (`narf-drivers-bluetooth-btusb`), installed
        // through `bluetooth_hooks`; without it a Bluetooth device falls
        // through to the class registry below.
        if crate::bluetooth_hooks::bind(
            xhci_dev,
            slot_id,
            dev_vid,
            dev_pid,
            &cfg_blob,
            parent_hub_slot.map(|slot| (slot, port)),
        )
        .await
        {
            return AttachOutcome::Bluetooth;
        }
        // Explicit USB-ID fingerprint match — Synaptics, Goodix,
        // ELAN, Validity (single authority table, issue #918).
        // Runs before the WBDI cascade because many of these devices
        // expose vendor class 0xFF but omit the MS OS 2.0 descriptor,
        // so the WBDI recogniser would never fire for them. At most
        // ~10 lines per the scope spec.
        //
        // The fingerprint bind path (table bind + WBDI
        // recogniser/bridge) talks to the controller through the
        // `FpTransport` seam, so fixtures can drive it against a
        // modelled device; production builds the transport for the
        // controller this cascade already holds.
        let fp_transport = crate::fingerprint::XhciFpTransport::for_controller(xhci_dev.id());
        if fingerprint::classify_vid_pid(dev_vid, dev_pid).is_some()
            && fingerprint::try_bind_fingerprint_already_addressed(
                &fp_transport,
                slot_id,
                dev_vid,
                dev_pid,
                &cfg_blob,
            )
            .await
            .is_ok()
        {
            return AttachOutcome::Fingerprint;
        }
        // USB CCID smart-card reader — class 0x0B / subclass 0x00 /
        // protocol 0x00. Off by default: as on Linux, pcscd drives
        // readers itself through usbfs, so the interface is left
        // unclaimed. `usb-ccid` restores the in-kernel `/dev/ccid<N>`.
        #[cfg(feature = "usb-ccid")]
        if crate::ccid::try_bind_ccid_already_addressed(xhci_dev, slot_id, &cfg_blob)
            .await
            .is_ok()
        {
            return AttachOutcome::CcidReader;
        }
        // FIDO2 authenticators (CTAP2 over USB HID, issue #999) are not
        // bound here: like every HID interface no input binder takes,
        // they bind as raw HID in `settle_outcome` (`/dev/hidrawN`), and
        // `ctap` finds them in the HID registry.
        // Vendor USB-serial adapter (FTDI / Silicon Labs CP210x /
        // Prolific PL2303 / WCH CH341) — exact VID/PID match via
        // `serial::identify`; the binder programs the default line
        // format from the family's vendor programming guide and
        // publishes /dev/ttyUSB<N>. Placed after the class-based
        // probes (a CDC-ACM device with a serial VID must still
        // bind as ACM above) and before the WBDI sniff.
        // `ftdi-module-only` / `ch341-module-only` / `cp210x-module-only` /
        // `pl2303-module-only` hand that family's parts to a loadable
        // driver: they fall through to the class registry's module
        // matches below.
        let serial_family = crate::serial::identify(dev_vid, dev_pid);
        let leave_to_module = (cfg!(feature = "ftdi-module-only")
            && serial_family == Some(crate::serial::ChipFamily::Ftdi))
            || (cfg!(feature = "ch341-module-only")
                && serial_family == Some(crate::serial::ChipFamily::Ch341))
            || (cfg!(feature = "cp210x-module-only")
                && serial_family == Some(crate::serial::ChipFamily::Cp210x))
            || (cfg!(feature = "pl2303-module-only")
                && serial_family == Some(crate::serial::ChipFamily::Pl2303));
        if !leave_to_module
            && serial_family.is_some()
            && crate::serial::port::try_bind_serial_already_addressed(
                xhci_dev,
                slot_id,
                dev_vid,
                dev_pid,
                &cfg_blob,
                parent_hub_slot.map(|slot| (slot, port)),
            )
            .await
            .is_ok()
        {
            return AttachOutcome::SerialVendor;
        }
        // WBDI fingerprint reader — Microsoft Biometric Device
        // Interface, identified by an MS OS 2.0 Compatible-ID
        // descriptor of WINUSB with a WBDI sub-compatible-ID.
        // Last in the cascade because the table bind above already
        // claimed every known VID/PID; this step catches only
        // readers the table missed, and never shadows a table bind.
        // Recognition is bridged into the fingerprint stack
        // (fingerprint::try_bridge_wbdi_already_addressed): the
        // reader gets endpoints + a FingerprintDevice in
        // FP_DEVICES, consumable through /dev/fp<N> by registry
        // index via the devfs provider registry. The bridge is
        // non-fatal — if it fails, the outcome is still
        // WbdiFingerprint and the slot stays alive exactly as
        // recognition alone left it (#919). (The "WINBIO" wording
        // this comment previously carried was wrong: the code has
        // always matched WINUSB/WBDI.)
        if let Ok(entry) =
            crate::wbdi::try_bind_wbdi_already_addressed(&fp_transport, slot_id, &cfg_blob).await
        {
            match crate::fingerprint::try_bridge_wbdi_already_addressed(
                &fp_transport,
                slot_id,
                &cfg_blob,
            )
            .await
            {
                Ok(fp_idx) => {
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "  usb-wbdi: slot={} iface={} transport bound fp{}",
                        slot_id,
                        entry.vendor_iface,
                        fp_idx
                    );
                }
                Err(e) => {
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "  usb-wbdi: slot={} iface={} recognised but transport bridge failed: {:?}; slot stays alive, no fingerprint device registered",
                        slot_id, entry.vendor_iface, e
                    );
                }
            }
            return AttachOutcome::WbdiFingerprint;
        }

        // USB class-driver registry — VID/PID or interface-class
        // match for drivers registered at Stage::Subsys (e.g.
        // rtl8xxxu USB-WiFi dongles). Run it after every built-in
        // class probe so a broad registered match cannot steal a
        // device that has a dedicated binder. Passing the full
        // configuration descriptor is load-bearing: class-only
        // matches must inspect interface triples, not treat an
        // unknown 0000:0000 VID/PID as a wildcard for every device.
        if let Some(c) = xhci::controller_by_id(xhci_dev.id()) {
            use alloc::sync::Arc;
            // Wrap the slot in a USBDevice with the VID/PID we already
            // fetched so dispatch_probe can read vendor/product IDs
            // without a second GET_DESCRIPTOR round-trip.
            let mut dev = crate::device::USBDevice::new(c, slot_id, port, speed);
            dev.set_ids(dev_vid, dev_pid);
            let dev = Arc::new(dev);
            if crate::class_registry::dispatch_probe(
                dev,
                &cfg_blob,
                parent_hub_slot.map(|slot| (slot, port)),
            ) {
                return AttachOutcome::UsbClassDriver;
            }
        }
    }

    // Terminal mismatch: every class probe returned UnknownClass. The
    // caller (`settle_outcome`) decides what becomes of the device.
    AttachOutcome::UnknownClass
}

/// Read the device's first configuration descriptor in full so the
/// per-class binders can search it for their interface signature
/// without re-issuing GET_DESCRIPTOR. Returns the full blob (header
/// + interface + endpoint descriptors), or None on any error.
async fn fetch_full_config(xhci_dev: &Xhci, slot_id: u8) -> Option<alloc::vec::Vec<u8>> {
    let mut head = [0u8; 9];
    xhci_dev
        .get_config_descriptor(slot_id, 0, &mut head)
        .await
        .ok()?;
    let total = u16::from_le_bytes([head[2], head[3]]) as usize;
    if !(9..=4096).contains(&total) {
        return None;
    }
    let mut full = alloc::vec![0u8; total];
    let n = xhci_dev
        .get_config_descriptor(slot_id, 0, &mut full)
        .await
        .ok()?;
    if n < total {
        full.truncate(n);
    }
    Some(full)
}

/// Walk the device's configuration descriptor and log the
/// (class, subclass, protocol) triple of every interface descriptor.
/// Useful for "what's on this port that we don't recognise" diagnosis
/// on real hardware. Quiet on failure — the device is being given up
/// on regardless.
async fn log_unknown_device_classes(xhci_dev: &Xhci, slot_id: u8, port: u8) {
    use core::fmt::Write as _;
    let mut head = [0u8; 9];
    if xhci_dev
        .get_config_descriptor(slot_id, 0, &mut head)
        .await
        .is_err()
    {
        return;
    }
    let total = u16::from_le_bytes([head[2], head[3]]) as usize;
    if !(9..=4096).contains(&total) {
        return;
    }
    let mut full = alloc::vec![0u8; total];
    let n = match xhci_dev.get_config_descriptor(slot_id, 0, &mut full).await {
        Ok(n) => n,
        Err(_) => return,
    };
    if n < total {
        full.truncate(n);
    }
    // USB 2.0 §9.6.5: Interface Descriptor is 9 bytes, type=4.
    // bInterfaceClass at +5, bSubClass at +6, bProtocol at +7.
    let mut i = 0usize;
    while i + 2 <= full.len() {
        let len = full[i] as usize;
        if len < 2 || i + len > full.len() {
            break;
        }
        if full[i + 1] == 4 && len >= 9 {
            let cls = full[i + 5];
            let sub = full[i + 6];
            let prot = full[i + 7];
            let s = match (cls, sub) {
                (0x03, _) => "HID",
                (0x08, _) => "Mass-Storage",
                (0x09, _) => "Hub",
                (0x0A, _) => "CDC-Data",
                (0x02, _) => "CDC-Comms",
                (0x0E, 0x01) => "UVC-VideoControl",
                (0x0E, 0x02) => "UVC-VideoStreaming",
                (0x0E, _) => "Video",
                (0x01, _) => "Audio",
                (0x0B, _) => "CCID",
                (0xE0, 0x01) => "USB-Bluetooth",
                (0xFE, 0x01) => "DFU",
                (0xFF, _) => "Vendor",
                _ => "?",
            };
            // Once per (port, class triple): a retried device would
            // otherwise repeat every interface's line on each attempt.
            static SEEN: IrqSafeSpinLock<alloc::collections::BTreeSet<(u8, u8, u8, u8)>> =
                IrqSafeSpinLock::new(alloc::collections::BTreeSet::new());
            if !SEEN.lock().insert((port, cls, sub, prot)) {
                i += len;
                continue;
            }
            let _ = writeln!(
                narf_console::Writer,
                "  usb-attach: port={} slot={} unknown class {:02x}/{:02x}/{:02x} ({})",
                port,
                slot_id,
                cls,
                sub,
                prot,
                s
            );
        }
        i += len;
    }
}
