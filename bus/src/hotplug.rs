// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCIe Native Hot Plug event dispatch.
//!
//! Spec: `bus/specification/spec.md` §3.4 — Stage 3 covers the event
//! type + listener registration surface. Real hardware event sources
//! (Attention Button / Presence Detect Changed interrupts on PCIe
//! downstream bridges, ACPI `Notify(0|1)` from firmware) arrive with
//! the Stage-4 `interrupts/` routing work; until then the canonical
//! dispatch path is `hotplug_isr` (wired by `pcie_port`, #1847),
//! which routes presence-detect transitions through `SlotPolicy`
//! power control into `dispatch_event`; tests also drive
//! `dispatch_event` directly.
//!
//! Cap-gating: `register_listener` requires a live
//! `Cap<BusRegistryCap, Grant>`. Dispatch is not cap-gated — the
//! intent is that only the bus driver (TCB) calls it, and Stage-4's
//! PCIe-bridge IRQ handler will be the sole caller on real hardware.

use alloc::vec::Vec;
use core::fmt;
use narf_lib::tcb_arena::TcbArc;
use narf_memory::PhysAddr;

use narf_capabilities::{Cap, CapError, Grant};
use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::DeviceId;
use crate::registry::BusRegistryCap;

/// A hot-plug event. `Attach` carries full device identification so
/// listeners can decide whether they care; `Detach` is just the
/// coordinate because by the time the event fires the device is gone
/// and its `DeviceId` may not be readable from config space anymore.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum HotplugEvent {
    Attach { addr: BusAddr, device_id: DeviceId },
    Detach { addr: BusAddr },
}

impl fmt::Debug for HotplugEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HotplugEvent::Attach { addr, device_id } => f
                .debug_struct("Attach")
                .field("addr", addr)
                .field("device_id", device_id)
                .finish(),
            HotplugEvent::Detach { addr } => f.debug_struct("Detach").field("addr", addr).finish(),
        }
    }
}

/// Subscriber interface. Listeners are `Send + Sync` so the Stage-4
/// IRQ-driven dispatch can fan out from the bridge interrupt directly
/// without bouncing through another task.
pub trait HotplugListener: Send + Sync {
    fn on_event(&self, ev: HotplugEvent);
}

/// Errors surfaced by the hot-plug subsystem.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HotplugError {
    /// The authority cap was revoked before registration completed.
    AuthorityRevoked,
}

impl From<CapError> for HotplugError {
    fn from(_: CapError) -> Self {
        HotplugError::AuthorityRevoked
    }
}

// The listener list is stored under the simplest primitive that
// satisfies the Stage-3 invariant: exactly one writer at a time (the
// bridge ISR) fanning out to N readers. `IrqSafeSpinLock` suffices —
// the same contention argument that justifies it in `net/` and
// `drivers/` applies. Stage-4 moves this behind the `rcu/` reader path
// so dispatch never blocks on a registration.
static LISTENERS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<TcbArc<dyn HotplugListener>>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Register a hot-plug listener.
///
/// Cap-gated on the `Cap<BusRegistryCap, Grant>` authority — the
/// rationale is the same as for `register_loopback` in `net/`: only
/// the subsystem minted this authority is allowed to subscribe to
/// global device events, because listeners can observe the identities
/// of every device that appears on the bus.
pub fn register_listener(
    authority: &Cap<BusRegistryCap, Grant>,
    listener: TcbArc<dyn HotplugListener>,
) -> Result<(), HotplugError> {
    authority.check_live()?;
    LISTENERS.lock().push(listener);
    Ok(())
}

/// Fire a hot-plug event to every registered listener. Called by the
/// bus driver on a real PCIe bridge IRQ (Stage 4) or by tests that
/// want to exercise the listener path directly.
///
/// Not cap-gated: dispatch is the bus driver's private responsibility
/// and the trust boundary lives at registration time.
pub fn dispatch_event(ev: HotplugEvent) {
    // Copy the Arc list out of the lock so listeners can themselves
    // call back into `register_listener` without deadlocking.
    let list: Vec<TcbArc<dyn HotplugListener>> = {
        let g = LISTENERS.lock();
        g.clone().into()
    };
    for l in list.iter() {
        l.on_event(ev);
    }
}

/// Count of currently-registered listeners — useful for tests.
pub fn listener_count() -> usize {
    LISTENERS.lock().len()
}

/// Test-only: clear the listener list. The Stage-3 harness runs all
/// tests in one process and `register_listener` appends globally;
/// without this helper, tests that inspect the count would observe
/// leftover state from a previous run. Not cap-gated — scope is the
/// harness only.
#[doc(hidden)]
pub fn __clear_listeners() {
    LISTENERS.lock().clear();
}

// ── Driver-match integration ───────────────────────────────────────
//
// Drivers don't subscribe to hot-plug directly — they don't have
// access to the registry authority and they don't want to filter
// every event globally. Instead the bus crate ships a *default
// dispatcher* that listens for Attach / Detach and:
//
//   * On `Attach`: re-runs probe_all_pci so any driver in the match
//     table that claims the new device gets bound.
//   * On `Detach`: routes the detach through
//     `driver_match::detach`, which clears the binding record for
//     that address and invokes the bound driver's registered remove
//     hook (bus spec §9.6) so the driver tears the device down.
//
// Real PCIe hot-plug ISRs (Attention Button / Presence Detect
// Changed at the bridge) wire into `dispatch_event` once the Stage-4
// interrupts/ routing lands. Until then the dispatcher's value is
// (a) tests can synthesize events to verify driver bind/unbind, and
// (b) it's the seam every future hot-plug event source plugs into.

struct DefaultDispatcher;

impl HotplugListener for DefaultDispatcher {
    fn on_event(&self, ev: HotplugEvent) {
        match ev {
            HotplugEvent::Attach { .. } => {
                // Enumerate first (#1847): a newly inserted
                // function is not in the registry, so re-probing
                // the stale registry alone never binds it. Rescan
                // the host windows (Linux `pci_rescan_bus` on
                // pciehp insert), which registers and probes the
                // new functions, then probe_all for anything the
                // rescan registered without binding. The
                // dispatcher uses the bootstrap authority — same
                // trust boundary as the original boot-time probe.
                // device_initial_probe: not while drivers_autoprobe is off.
                if crate::pci_driver_core::drivers_autoprobe() {
                    let auth = crate::registry::bootstrap_registry_authority();
                    if let Ok(added) = crate::pci_remove::rescan_all(&auth) {
                        HOTPLUG_RESCAN_ADDED_COUNT
                            .fetch_add(added as u64, core::sync::atomic::Ordering::Relaxed);
                    }
                    let _ = crate::driver_match::probe_all(&auth);
                }
            }
            HotplugEvent::Detach { addr } => {
                // Route the detach to the driver that bound the
                // device: `driver_match::detach` drops the binding
                // record `probe_all` made and invokes the driver's
                // registered remove hook (bus spec §9.6) — NVMe's
                // hook tears its controller down. The separate
                // `narf_drivers::BoundDriver` inventory (vendor/device
                // pairs, no bus coordinate) is still not reaped here;
                // that cleanup belongs to the lifecycle framework.
                let auth = crate::registry::bootstrap_registry_authority();
                let _ = crate::driver_match::detach(&auth, addr);
            }
        }
    }
}

/// Install the default dispatcher — re-probe on Attach, clear
/// bound entry on Detach. Idempotent on the listener list (a
/// second install adds a second listener, but they fire in
/// registration order and the duplicate is harmless except for
/// the tiny extra dispatch cost).
///
/// Boot path calls this in Stage::Subsys after `bus::init` has
/// run, so any subsequent `dispatch_event` (whether from a real
/// IRQ or a test) drives the framework end-to-end.
pub fn install_default_dispatcher() -> Result<(), HotplugError> {
    let auth = crate::registry::bootstrap_registry_authority();
    register_listener(&auth, TcbArc::new(DefaultDispatcher))
}

// ── PCIe Express cap walker + slot-control surface ─────────────────
//
// PCIe hot-plug lives behind the device's PCI Express capability
// (cap_id 0x10) in the standard cap list at config offset 0x34
// (Capabilities Pointer). Within the PCIe cap:
//   +0x14 : Slot Capabilities (DW)  — bit 6 = HotPlugCapable
//   +0x18 : Slot Control       (W)  — interrupt-enable bits
//   +0x1A : Slot Status        (W)  — W1C status bits (same layout)
//
// Spec: PCIe 6.0 §7.5.3 (PCI Express Capability Structure).

/// PCI capability ID for PCI Express.
pub const PCIE_CAP_ID: u8 = 0x10;

/// PCIe cap register offsets (relative to the start of the PCIe
/// capability block).
pub mod pcie_cap {
    pub const SLOT_CAPABILITIES: u16 = 0x14;
    pub const SLOT_CONTROL: u16 = 0x18;
    pub const SLOT_STATUS: u16 = 0x1A;
}

/// Slot Capabilities bits (PCIe 6.0 §7.5.3.9 Table 7-25).
/// All bits are read-only; the hardware asserts what it supports
/// at power-on and software cannot change them.
pub mod slot_cap {
    /// Attention Button Present (bit 0).
    pub const ATTENTION_BUTTON: u32 = 1 << 0;
    /// Power Controller Present (bit 1). When set, software may
    /// turn slot power on/off via the Slot Control register.
    pub const POWER_CONTROLLER: u32 = 1 << 1;
    /// MRL Sensor Present (bit 2). Manually-operated Retention
    /// Latch sensor for safe extraction.
    pub const MRL_SENSOR: u32 = 1 << 2;
    /// Attention Indicator Present (bit 3).
    pub const ATTENTION_INDICATOR: u32 = 1 << 3;
    /// Power Indicator Present (bit 4). LED that follows the
    /// power-controller state.
    pub const POWER_INDICATOR: u32 = 1 << 4;
    /// Hot-Plug Surprise (bit 5). Indicates the device can be
    /// removed without operator intervention — requires firmware
    /// / OS support for surprise removal.
    pub const HOT_PLUG_SURPRISE: u32 = 1 << 5;
    /// HotPlugCapable — set when the slot can generate hot-plug
    /// events (typically root ports + downstream switch ports).
    pub const HOT_PLUG_CAPABLE: u32 = 1 << 6;
    /// Slot Power Limit Value (bits[14:7], 8 bits). Encoded
    /// power limit value; see §7.5.3.9 for the unit scale.
    pub const SLOT_POWER_LIMIT_VALUE_MASK: u32 = 0x7F80;
    pub const SLOT_POWER_LIMIT_VALUE_SHIFT: u32 = 7;
    /// Slot Power Limit Scale (bits[16:15]).
    pub const SLOT_POWER_LIMIT_SCALE_MASK: u32 = 0x0001_8000;
    pub const SLOT_POWER_LIMIT_SCALE_SHIFT: u32 = 15;
    /// Electromechanical Interlock Present (bit 17).
    pub const ELECTROMECHANICAL_INTERLOCK: u32 = 1 << 17;
    /// No Command Completed Support (bit 18). When set, the slot
    /// does not assert Command Completed after a write to Slot
    /// Control; software must not wait for it.
    pub const NO_COMMAND_COMPLETED: u32 = 1 << 18;
    /// Physical Slot Number (bits[31:19], 13 bits).
    pub const PHYSICAL_SLOT_NUM_MASK: u32 = 0xFFF8_0000;
    pub const PHYSICAL_SLOT_NUM_SHIFT: u32 = 19;
}

/// Slot Control / Slot Status bit positions (same layout for
/// both — Control enables the events, Status reports them
/// W1C-style). PCIe 6.0 §7.5.3.10 (Control) / §7.5.3.11 (Status).
pub mod slot_bits {
    pub const ATTENTION_BUTTON_PRESSED: u16 = 1 << 0;
    pub const POWER_FAULT_DETECTED: u16 = 1 << 1;
    pub const MRL_SENSOR_CHANGED: u16 = 1 << 2;
    pub const PRESENCE_DETECT_CHANGED: u16 = 1 << 3;
    pub const COMMAND_COMPLETED: u16 = 1 << 4;
    /// Data Link Layer State Changed, of Slot Status only.
    pub const DATA_LINK_STATE_CHANGED: u16 = 1 << 8;
    /// Slot Control: master switch for hot-plug interrupt
    /// generation. Per-event enable bits 0..4 only fire when
    /// this is also set.
    pub const HOT_PLUG_INTERRUPT_ENABLE: u16 = 1 << 5;
    /// Data Link Layer State Changed Enable (bit 12 of Control /
    /// bit 8 of Status). When set in Control, fires an interrupt
    /// when the DL layer goes active / inactive.
    pub const DATA_LINK_STATE_CHANGED_ENABLE: u16 = 1 << 12;
}

/// Slot Control power-control bits (PCIe 6.0 §7.5.3.10).
/// These are two-bit fields in the 16-bit Slot Control register,
/// each encoding Off/Blink/On for an indicator LED, or
/// On/Off for the power controller.
pub mod slot_ctrl {
    /// Attention Indicator Control (bits[7:6]):
    ///   00 = reserved, 01 = On, 10 = Blink, 11 = Off.
    pub const ATTN_IND_MASK: u16 = 0x00C0;
    pub const ATTN_IND_ON: u16 = 0x0040;
    pub const ATTN_IND_BLINK: u16 = 0x0080;
    pub const ATTN_IND_OFF: u16 = 0x00C0;

    /// Power Indicator Control (bits[9:8]):
    ///   00 = reserved, 01 = On, 10 = Blink, 11 = Off.
    pub const PWR_IND_MASK: u16 = 0x0300;
    pub const PWR_IND_ON: u16 = 0x0100;
    pub const PWR_IND_BLINK: u16 = 0x0200;
    pub const PWR_IND_OFF: u16 = 0x0300;

    /// Power Controller Control (bit 10):
    ///   0 = power on, 1 = power off.
    /// Only meaningful when `slot_cap::POWER_CONTROLLER` is set.
    pub const POWER_CONTROLLER_OFF: u16 = 1 << 10;

    /// Electromechanical Interlock Control (bit 11):
    ///   Write 1 to toggle the latch (open ↔ closed).
    pub const EMI_CONTROL: u16 = 1 << 11;
}

/// Slot Status presence-detect state bit (bit 6 of Slot Status,
/// §7.5.3.11). This is a *read-only* state bit, not W1C — it
/// reflects the current hardware state after a PDC transition.
pub const SLOT_STATUS_PRESENCE_DETECT_STATE: u16 = 1 << 6;

/// Slot Status MRL sensor state bit (bit 5, read-only).
pub const SLOT_STATUS_MRL_SENSOR_STATE: u16 = 1 << 5;

/// Presence-detect debounce window — 100 ms per PCIe CEM §2.6.2.
/// Real hardware may need a shorter window (≥50 ms is spec minimum)
/// but 100 ms is the conventional safe value matched by Linux
/// pciehp_core.c `BLINKTIME_MIN_MS`. The value is in milliseconds
/// and must be interpreted by whichever delay primitive the caller
/// has available (TSC spin, timer callback, etc.).
pub const PRESENCE_DETECT_DEBOUNCE_MS: u64 = 100;

/// Decoded Slot Capabilities register. All fields are RO at runtime;
/// this struct is built once per hot-plug-capable port during init and
/// then consulted by the hotplug ISR + power-control path.
///
/// Reference: Linux `drivers/pci/hotplug/pciehp_hpc.c` pcie_get_device_status.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SlotCaps {
    /// Attention Button is wired on this slot.
    pub attn_button: bool,
    /// Slot has a software-controlled power controller.
    pub power_ctrl: bool,
    /// MRL (Manual Retention Latch) sensor present.
    pub mrl_sensor: bool,
    /// Attention Indicator LED present.
    pub attn_indicator: bool,
    /// Power Indicator LED present.
    pub pwr_indicator: bool,
    /// Surprise-removal capable (device can disappear without notice).
    pub hp_surprise: bool,
    /// This slot is hot-plug capable (generates PDC events).
    pub hp_capable: bool,
    /// No Command Completed support — do not wait for CC after
    /// writing Slot Control.
    pub no_cmd_complete: bool,
    /// Electromechanical Interlock present.
    pub emi_present: bool,
    /// Physical Slot Number (13-bit).
    pub slot_number: u16,
}

impl SlotCaps {
    /// Decode a raw Slot Capabilities DWORD (PCIe 6.0 §7.5.3.9).
    pub fn decode(raw: u32) -> Self {
        Self {
            attn_button: raw & slot_cap::ATTENTION_BUTTON != 0,
            power_ctrl: raw & slot_cap::POWER_CONTROLLER != 0,
            mrl_sensor: raw & slot_cap::MRL_SENSOR != 0,
            attn_indicator: raw & slot_cap::ATTENTION_INDICATOR != 0,
            pwr_indicator: raw & slot_cap::POWER_INDICATOR != 0,
            hp_surprise: raw & slot_cap::HOT_PLUG_SURPRISE != 0,
            hp_capable: raw & slot_cap::HOT_PLUG_CAPABLE != 0,
            no_cmd_complete: raw & slot_cap::NO_COMMAND_COMPLETED != 0,
            emi_present: raw & slot_cap::ELECTROMECHANICAL_INTERLOCK != 0,
            slot_number: ((raw & slot_cap::PHYSICAL_SLOT_NUM_MASK)
                >> slot_cap::PHYSICAL_SLOT_NUM_SHIFT) as u16,
        }
    }
}

/// Walk the device's standard PCI cap list and return the
/// offset of the PCI Express capability (cap_id 0x10), or
/// `None` if the device doesn't carry one. Bounded at 48
/// iterations.
///
/// # Safety
/// `cfg_phys` must point at a 256-byte (or 4 KiB) PCI config
/// region the CPU can reach.
pub unsafe fn find_pcie_cap_offset(cfg_phys: u64) -> Option<u8> {
    // Config space is reached through the segment's mapped ECAM
    // window; falls back to the raw address when no segment is
    // registered (unit tests hand us an ordinary buffer).
    let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    // SAFETY: caller-asserted live config space; offset 0x34 is
    // the standard Capabilities Pointer.
    // SAFETY: Valid memory or trusted environment
    let mut off = unsafe { core::ptr::read_volatile((cfg_phys + 0x34) as *const u8) };
    for _ in 0..48 {
        if off < 0x40 {
            return None;
        }
        // SAFETY: offset bounded.
        let header = unsafe { core::ptr::read_volatile((cfg_phys + off as u64) as *const u16) };
        if header == 0 || header == u16::MAX {
            return None;
        }
        let cap_id = (header & 0xFF) as u8;
        let next = ((header >> 8) & 0xFF) as u8;
        if cap_id == PCIE_CAP_ID {
            return Some(off);
        }
        if next == 0 {
            return None;
        }
        off = next;
    }
    None
}

/// Read Slot Capabilities for a PCIe cap at `pcie_off`.
///
/// # Safety
/// Caller-asserted live config space + valid PCIe cap offset.
pub unsafe fn read_slot_capabilities(cfg_phys: u64, pcie_off: u8) -> u32 {
    // Config space is reached through the segment's mapped ECAM
    // window; falls back to the raw address when no segment is
    // registered (unit tests hand us an ordinary buffer).
    let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    // SAFETY: caller assertion.
    unsafe {
        core::ptr::read_volatile(
            (cfg_phys + pcie_off as u64 + pcie_cap::SLOT_CAPABILITIES as u64) as *const u32,
        )
    }
}

/// Read + W1C-clear Slot Status. Returns the bits that were
/// set (and have now been cleared by the write).
///
/// # Safety
/// Caller-asserted live config space + valid PCIe cap offset.
pub unsafe fn read_and_clear_slot_status(cfg_phys: u64, pcie_off: u8) -> u16 {
    // Config space is reached through the segment's mapped ECAM
    // window; falls back to the raw address when no segment is
    // registered (unit tests hand us an ordinary buffer).
    let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    // SAFETY: caller assertion.
    let sts = unsafe {
        core::ptr::read_volatile(
            (cfg_phys + pcie_off as u64 + pcie_cap::SLOT_STATUS as u64) as *const u16,
        )
    };
    if sts != 0 {
        // SAFETY: same.
        unsafe {
            core::ptr::write_volatile(
                (cfg_phys + pcie_off as u64 + pcie_cap::SLOT_STATUS as u64) as *mut u16,
                sts,
            );
        }
    }
    sts
}

/// Everything that happened at a slot, with its state as of the last look.
/// `look` is [`read_and_clear_slot_status`]. It is asked until nothing is new:
/// with an MSI a port sends no other interrupt before all its event bits were
/// zero at the same time, and one may be set between the read and the clear of
/// another (Linux `pciehp_isr`).
fn slot_events(mut look: impl FnMut() -> u16) -> u16 {
    let mut events = 0;
    let mut status = 0;
    // An event that does not go away, as of a fault that lasts, is no new one.
    for _ in 0..8 {
        status = look();
        if status == u16::MAX {
            // The port does not answer.
            return 0;
        }
        events |= event_bits(status);
        if event_bits(status) == 0 {
            break;
        }
    }
    events | status
}

/// Read-modify-write Slot Control to OR in the requested bits
/// (typically `HOT_PLUG_INTERRUPT_ENABLE | PRESENCE_DETECT_CHANGED`
/// to enable presence-detect-driven hot-plug events).
///
/// # Safety
/// Caller-asserted live config space + valid PCIe cap offset
/// + caller owns the device exclusively.
pub unsafe fn enable_slot_irqs(cfg_phys: u64, pcie_off: u8, bits: u16) {
    // Config space is reached through the segment's mapped ECAM
    // window; falls back to the raw address when no segment is
    // registered (unit tests hand us an ordinary buffer).
    let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    // SAFETY: caller assertion.
    unsafe {
        let cur = core::ptr::read_volatile(
            (cfg_phys + pcie_off as u64 + pcie_cap::SLOT_CONTROL as u64) as *const u16,
        );
        core::ptr::write_volatile(
            (cfg_phys + pcie_off as u64 + pcie_cap::SLOT_CONTROL as u64) as *mut u16,
            cur | bits,
        );
    }
}

/// `ctrl->pending_events`: the events that [`take_slot_events`] took and
/// [`hotplug_isr`] has not seen, by the configuration space of the port.
static TAKEN_EVENTS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u64, u16)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// The event bits of Slot Status, those that [`slot_control_enable`] turns on
/// and those that firmware may have. None if the port is gone.
const fn event_bits(status: u16) -> u16 {
    if status == u16::MAX {
        return 0;
    }
    status
        & (slot_bits::ATTENTION_BUTTON_PRESSED
            | slot_bits::POWER_FAULT_DETECTED
            | slot_bits::MRL_SENSOR_CHANGED
            | slot_bits::PRESENCE_DETECT_CHANGED
            | slot_bits::COMMAND_COMPLETED
            | slot_bits::DATA_LINK_STATE_CHANGED)
}

/// `pciehp_isr` for a port on an INTx line, which is asserted for as long as an
/// event is in Slot Status: take the events out and keep them for
/// [`hotplug_isr`]. Returns whether there were any.
pub(crate) fn take_slot_events(port: &crate::BusDevice) -> bool {
    use crate::pci_cfg::{self as cfg, exp};
    let crate::BusKind::Pcie { cfg_phys, .. } = port.kind else {
        return false;
    };
    // The slot interrupts only if it is told to.
    let enabled = cfg::pcie_read16(port, exp::SLTCTL)
        .is_some_and(|c| c & slot_bits::HOT_PLUG_INTERRUPT_ENABLE != 0);
    if !enabled {
        return false;
    }
    let events = cfg::pcie_read16(port, exp::SLTSTA).map_or(0, event_bits);
    if events == 0 {
        return false;
    }
    cfg::pcie_write16(port, exp::SLTSTA, events);
    keep_events(cfg_phys.raw(), events);
    true
}

fn keep_events(port: u64, events: u16) {
    let mut taken = TAKEN_EVENTS.lock();
    match taken.iter_mut().find(|t| t.0 == port) {
        Some(t) => t.1 |= events,
        None => taken.push((port, events)),
    }
}

/// The events kept for the port, once.
fn taken_events(port: u64) -> u16 {
    TAKEN_EVENTS
        .lock()
        .iter_mut()
        .find(|t| t.0 == port)
        .map_or(0, |t| core::mem::take(&mut t.1))
}

/// Hot-plug ISR — runs in IRQ context. Walks every PCIe
/// device, reads SlotStatus on every hot-plug-capable bridge,
/// dispatches the corresponding `HotplugEvent` via the
/// existing dispatcher.
///
/// Detach vs attach: PRESENCE_DETECT_CHANGED indicates a state
/// transition; SlotStatus.PresenceDetectState (bit 6) tells us
/// the new state. The dispatched event uses the bridge's own
/// BusAddr as the slot identifier — consumers (the bus rescan
/// path) re-probe to learn the new device's actual function.
///
/// Stateless re-walk on every fire — acceptable because hot-
/// plug is rare. Caller wires this into a vector when MSI for
/// the bridge is set up.
pub fn hotplug_isr() {
    use core::sync::atomic::Ordering;
    for d in crate::devices().iter() {
        let cfg_phys = match d.kind {
            crate::BusKind::Pcie { cfg_phys, .. } => cfg_phys.raw(),
            _ => continue,
        };
        // `_OSC`: slots under a root whose firmware kept native
        // hot-plug are firmware's to service (Linux registers pciehp
        // only with `native_pcie_hotplug`).
        let native = crate::pci_osc::native_control(d.addr);
        if native & crate::pci_osc::control::NATIVE_HOTPLUG == 0 {
            continue;
        }
        // SAFETY: cfg_phys from ECAM enumeration; cap walker
        // bounded.
        // SAFETY: Valid memory or trusted environment
        let pcie_off = match unsafe { find_pcie_cap_offset(cfg_phys) } {
            Some(o) => o,
            None => continue,
        };
        // SAFETY: cap offset just validated.
        let scap = unsafe { read_slot_capabilities(cfg_phys, pcie_off) };
        if scap & slot_cap::HOT_PLUG_CAPABLE == 0 {
            continue;
        }
        // SAFETY: same.
        let sts = slot_events(|| unsafe { read_and_clear_slot_status(cfg_phys, pcie_off) });
        let sts = sts | taken_events(cfg_phys);
        // Attention / MRL / power-fault (#1847): counted, and a
        // power fault cuts slot power when a controller is
        // present — leaving a faulted slot powered is the unsafe
        // default. Button/MRL policy (operator-requested removal)
        // has no consumer yet; the counts are the record until
        // one lands, and enabling the sources means the events
        // are no longer silently eaten.
        if sts & slot_bits::ATTENTION_BUTTON_PRESSED != 0 {
            HOTPLUG_ATTENTION_COUNT.fetch_add(1, Ordering::Relaxed);
            // Attention-button consumer (#1847): the press is the
            // operator's power toggle. Read Slot Control for the
            // current power state and route through SlotPolicy
            // like the presence path.
            let caps = SlotCaps::decode(scap);
            // SAFETY: cfg_phys/pcie_off validated above; ECAM window
            // resolution as in read_and_clear_slot_status.
            let slot_control = unsafe {
                let cfg_va = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
                core::ptr::read_volatile(
                    (cfg_va + pcie_off as u64 + pcie_cap::SLOT_CONTROL as u64) as *const u16,
                )
            };
            let policy = SlotPolicy::from_caps(cfg_phys, pcie_off, &caps);
            // SAFETY: as above.
            unsafe {
                match attention_button_action(sts, &caps, slot_control) {
                    AttentionAction::Insert => policy.on_insert(d.addr, d.id),
                    AttentionAction::Remove => policy.on_remove(d.addr),
                    AttentionAction::None => {}
                }
            }
        }
        if sts & slot_bits::MRL_SENSOR_CHANGED != 0 {
            HOTPLUG_MRL_COUNT.fetch_add(1, Ordering::Relaxed);
            // MRL-open consumer (#1847): the retention latch is
            // open, so the card is being extracted — dispatch
            // Detach and cut slot power (Linux pciehp powers the
            // slot off on MRL open) instead of leaving a powered
            // slot under an open latch. Skipped when presence
            // also changed in this event: the presence path below
            // owns that transition and a second Detach would
            // double-report the removal.
            if mrl_open_removal(sts) {
                let policy = SlotPolicy::from_caps(cfg_phys, pcie_off, &SlotCaps::decode(scap));
                // SAFETY: cfg_phys/pcie_off validated above.
                unsafe { policy.on_remove(d.addr) };
            }
        }
        if sts & slot_bits::POWER_FAULT_DETECTED != 0 {
            HOTPLUG_POWER_FAULT_COUNT.fetch_add(1, Ordering::Relaxed);
            if SlotCaps::decode(scap).power_ctrl {
                // SAFETY: cfg_phys/pcie_off validated above.
                unsafe { slot_power_off(cfg_phys, pcie_off) };
            }
        }
        if sts & slot_bits::PRESENCE_DETECT_CHANGED != 0 {
            HOTPLUG_EVENT_COUNT.fetch_add(1, Ordering::Relaxed);
            // SAFETY: same.
            // Through the mapped ECAM window; the raw address faults.
            let pd_state = unsafe { slot_presence_detected(cfg_phys, pcie_off) };
            // Route through SlotPolicy (#1847): insert powers the
            // slot on before Attach dispatch, remove dispatches
            // Detach before power-off, when a power controller is
            // present. Slots without one keep the bare dispatch.
            let policy = SlotPolicy::from_caps(cfg_phys, pcie_off, &SlotCaps::decode(scap));
            // SAFETY: cfg_phys/pcie_off validated above; ECAM window.
            unsafe {
                if pd_state {
                    policy.on_insert(d.addr, d.id);
                } else {
                    policy.on_remove(d.addr);
                }
            }
        }
    }
}

/// Hot-plug event count — bumped by `hotplug_isr` each time
/// it observes a presence-detect change. Diagnostic.
pub static HOTPLUG_EVENT_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Functions registered by the Attach-path bus rescan (#1847).
pub static HOTPLUG_RESCAN_ADDED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Occupied slots powered on by the boot slot scan (#1847).
pub static HOTPLUG_BOOT_POWERED_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Boot slot-scan decision (#1847): an occupied slot whose power
/// controller firmware left off must be powered and attached at
/// probe — Linux `pciehp` powers occupied slots during
/// `pciehp_probe`. An occupied powered slot was already
/// enumerated at boot; an empty slot stays off. Pure over the
/// Slot Status / Slot Control snapshots + decoded caps.
pub const fn boot_slot_needs_power(sts: u16, slot_control: u16, caps: &SlotCaps) -> bool {
    caps.power_ctrl
        && sts & SLOT_STATUS_PRESENCE_DETECT_STATE != 0
        && slot_control & slot_ctrl::POWER_CONTROLLER_OFF != 0
}

/// Boot slot scan for one hot-plug port (#1847): if the slot is
/// occupied but firmware left it unpowered, power it and run
/// the insert policy (Attach dispatch rescans + binds). Returns
/// whether it powered the slot. Called from `pcieport` probe
/// after the slot interrupt is armed, so the presence transition
/// the power-on causes is also observed.
///
/// # Safety
/// Caller-asserted live config space + valid PCIe cap offset.
pub unsafe fn boot_scan_slot(
    cfg_phys: u64,
    pcie_off: u8,
    caps: &SlotCaps,
    addr: crate::addr::BusAddr,
    device_id: crate::device::DeviceId,
) -> bool {
    // SAFETY: caller assertion; mapped ECAM window resolution as
    // in read_and_clear_slot_status.
    let (sts, slot_control) = unsafe {
        let cfg_va = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
        (
            core::ptr::read_volatile(
                (cfg_va + pcie_off as u64 + pcie_cap::SLOT_STATUS as u64) as *const u16,
            ),
            core::ptr::read_volatile(
                (cfg_va + pcie_off as u64 + pcie_cap::SLOT_CONTROL as u64) as *const u16,
            ),
        )
    };
    if !boot_slot_needs_power(sts, slot_control, caps) {
        return false;
    }
    HOTPLUG_BOOT_POWERED_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let policy = SlotPolicy::from_caps(cfg_phys, pcie_off, caps);
    // SAFETY: caller assertion.
    unsafe { policy.on_insert(addr, device_id) };
    true
}
/// Attention-button presses observed by `hotplug_isr` (#1847).
pub static HOTPLUG_ATTENTION_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// MRL sensor changes observed by `hotplug_isr` (#1847).
pub static HOTPLUG_MRL_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Power faults observed by `hotplug_isr` (#1847). A fault cuts
/// slot power when a power controller is present (Linux
/// `pciehp` power-fault handling); the count is the record.
pub static HOTPLUG_POWER_FAULT_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Whether a Slot Status snapshot demands the MRL-open removal
/// path (#1847): MRL changed, the latch state reads open
/// (`SLOT_STATUS_MRL_SENSOR_STATE`, PCIe §7.5.3.11: 1 = open),
/// and presence did not change in the same event (that path
/// owns the transition). Pure decision, fixture-tested.
pub const fn mrl_open_removal(sts: u16) -> bool {
    sts & slot_bits::MRL_SENSOR_CHANGED != 0
        && sts & SLOT_STATUS_MRL_SENSOR_STATE != 0
        && sts & slot_bits::PRESENCE_DETECT_CHANGED == 0
}

/// What an attention-button press asks for (#1847): Linux
/// `pciehp` treats the button as the operator's power toggle —
/// press on a powered, occupied slot requests removal, press on
/// an unpowered, occupied slot requests insertion.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AttentionAction {
    /// No action: no press, empty slot, no power controller to
    /// toggle, or presence changed in the same event (that path
    /// owns the transition).
    None,
    /// Power the occupied slot on and dispatch Attach.
    Insert,
    /// Dispatch Detach and cut slot power.
    Remove,
}

/// Pure attention-button decision over one Slot Status snapshot,
/// the slot caps, and the current Slot Control word (power state
/// is `POWER_CONTROLLER_OFF`, bit 10: set = off). The 5 s
/// cancel window Linux gives a removal press needs a timer the
/// ISR does not have; the press is acted on immediately and
/// that narrowing is recorded here rather than hidden.
pub const fn attention_button_action(
    sts: u16,
    caps: &SlotCaps,
    slot_control: u16,
) -> AttentionAction {
    if sts & slot_bits::ATTENTION_BUTTON_PRESSED == 0
        || sts & slot_bits::PRESENCE_DETECT_CHANGED != 0
        || sts & SLOT_STATUS_PRESENCE_DETECT_STATE == 0
        || !caps.attn_button
        || !caps.power_ctrl
    {
        return AttentionAction::None;
    }
    if slot_control & slot_ctrl::POWER_CONTROLLER_OFF != 0 {
        AttentionAction::Insert
    } else {
        AttentionAction::Remove
    }
}

/// Slot Control interrupt enables for a slot with `caps` (#1847):
/// the master hot-plug interrupt enable plus every per-event
/// enable whose source the slot actually has — presence-detect
/// always, attention-button only with a button, MRL only with a
/// sensor, power-fault only with a power controller (a fault on
/// a slot software cannot power off has no action to take).
/// Linux `pciehp` enables the same set from the same caps
/// (`pciehp_enable_interrupt`).
pub const fn slot_control_enable(caps: &SlotCaps) -> u16 {
    let mut bits = slot_bits::HOT_PLUG_INTERRUPT_ENABLE | slot_bits::PRESENCE_DETECT_CHANGED;
    if caps.attn_button {
        bits |= slot_bits::ATTENTION_BUTTON_PRESSED;
    }
    if caps.mrl_sensor {
        bits |= slot_bits::MRL_SENSOR_CHANGED;
    }
    if caps.power_ctrl {
        bits |= slot_bits::POWER_FAULT_DETECTED;
    }
    bits
}

// ── Power control ──────────────────────────────────────────────────
//
// PCIe Slot Control bit 10 (POWER_CONTROLLER_OFF): 0 = on, 1 = off.
// Only ports with SlotCaps.POWER_CONTROLLER should exercise these
// helpers. Ref: Linux pciehp_hpc.c pciehp_set_power_state().

/// Assert slot power on by clearing the Power Controller bit in
/// Slot Control. Has no effect on slots without a power controller
/// (`slot_cap::POWER_CONTROLLER` not set).
///
/// Optionally sets the Power Indicator to Blink while power ramps,
/// then On. The indicator transition here is immediate (no delay);
/// callers that want the blink period must re-call after the delay.
///
/// # Safety
/// Caller-asserted live config space + valid PCIe cap offset
/// + caller owns the device exclusively.
pub unsafe fn slot_power_on(cfg_phys: u64, pcie_off: u8) {
    // Config space is reached through the segment's mapped ECAM
    // window; falls back to the raw address when no segment is
    // registered (unit tests hand us an ordinary buffer).
    let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    // SAFETY: caller assertion.
    unsafe {
        let addr = (cfg_phys + pcie_off as u64 + pcie_cap::SLOT_CONTROL as u64) as *mut u16;
        let cur = core::ptr::read_volatile(addr as *const u16);
        // Clear POWER_CONTROLLER_OFF (bit 10) to turn power on.
        // Set Power Indicator to On (bits[9:8] = 0b01).
        let new = (cur & !slot_ctrl::POWER_CONTROLLER_OFF & !slot_ctrl::PWR_IND_MASK)
            | slot_ctrl::PWR_IND_ON;
        core::ptr::write_volatile(addr, new);
    }
}

/// Assert slot power off by setting the Power Controller bit in
/// Slot Control, and set the Power Indicator to Off.
///
/// # Safety
/// Same as `slot_power_on`.
pub unsafe fn slot_power_off(cfg_phys: u64, pcie_off: u8) {
    // Config space is reached through the segment's mapped ECAM
    // window; falls back to the raw address when no segment is
    // registered (unit tests hand us an ordinary buffer).
    let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    // SAFETY: caller assertion.
    unsafe {
        let addr = (cfg_phys + pcie_off as u64 + pcie_cap::SLOT_CONTROL as u64) as *mut u16;
        let cur = core::ptr::read_volatile(addr as *const u16);
        // Set POWER_CONTROLLER_OFF (bit 10) to cut power.
        // Set Power Indicator to Off (bits[9:8] = 0b11).
        let new = (cur | slot_ctrl::POWER_CONTROLLER_OFF) & !slot_ctrl::PWR_IND_MASK
            | slot_ctrl::PWR_IND_OFF;
        core::ptr::write_volatile(addr, new);
    }
}

/// Read the current Presence Detect State from Slot Status (bit 6,
/// read-only — not the W1C PDC event bit). Returns `true` when a
/// device is electrically present in the slot.
///
/// # Safety
/// Caller-asserted live config space + valid PCIe cap offset.
pub unsafe fn slot_presence_detected(cfg_phys: u64, pcie_off: u8) -> bool {
    // Config space is reached through the segment's mapped ECAM
    // window; falls back to the raw address when no segment is
    // registered (unit tests hand us an ordinary buffer).
    let cfg_phys = crate::ecam::va_for(PhysAddr::new(cfg_phys)).unwrap_or(cfg_phys);
    // SAFETY: caller assertion.
    let sts = unsafe {
        core::ptr::read_volatile(
            (cfg_phys + pcie_off as u64 + pcie_cap::SLOT_STATUS as u64) as *const u16,
        )
    };
    sts & SLOT_STATUS_PRESENCE_DETECT_STATE != 0
}

// ── Insert / Remove path (soft model) ─────────────────────────────
//
// The full hardware path (Hot Reset → Config-space scan → driver
// probe) requires the IRQ + delay infrastructure from Stage-4.
// These helpers encode the *policy* decisions so the ISR can call
// them once those primitives are available.
//
// Insert path (Linux pciehp_hpc.c pciehp_check_presence):
//   1. Wait PRESENCE_DETECT_DEBOUNCE_MS for signal to stabilise.
//   2. Re-read Slot Status — bail if PDState already went away.
//   3. If slot has POWER_CONTROLLER: call slot_power_on().
//   4. Dispatch HotplugEvent::Attach to listeners.
//   (Re-enumeration of the bus segment happens in DefaultDispatcher.)
//
// Remove path:
//   1. Dispatch HotplugEvent::Detach immediately (device is gone).
//   2. If slot has POWER_CONTROLLER: call slot_power_off().
//   3. Listeners tear down driver state / BAR mappings.

/// Policy record for a single hot-plug port. Built from `SlotCaps`
/// during port initialisation; consulted by the ISR on every event.
#[derive(Copy, Clone, Debug)]
pub struct SlotPolicy {
    /// Config space physical address.
    pub cfg_phys: u64,
    /// Byte offset of the PCIe capability in config space.
    pub pcie_cap_off: u8,
    /// Whether software may control slot power.
    pub has_power_ctrl: bool,
}

impl SlotPolicy {
    /// Build a `SlotPolicy` from a `SlotCaps` + physical cfg address.
    pub fn from_caps(cfg_phys: u64, pcie_cap_off: u8, caps: &SlotCaps) -> Self {
        Self {
            cfg_phys,
            pcie_cap_off,
            has_power_ctrl: caps.power_ctrl,
        }
    }

    /// Execute the insert policy: power on (if supported) and
    /// dispatch Attach. The caller is responsible for the debounce
    /// delay before calling this function.
    ///
    /// `addr` and `device_id` identify the slot's bus address and
    /// the newly-inserted device's identity.
    ///
    /// # Safety
    /// Caller-asserted live config space; called after debounce.
    pub unsafe fn on_insert(&self, addr: crate::addr::BusAddr, device_id: crate::device::DeviceId) {
        if self.has_power_ctrl {
            // SAFETY: caller assertion; config space is live.
            unsafe { slot_power_on(self.cfg_phys, self.pcie_cap_off) };
        }
        dispatch_event(HotplugEvent::Attach { addr, device_id });
    }

    /// Execute the remove policy: dispatch Detach and power off
    /// (if supported).
    ///
    /// # Safety
    /// Caller-asserted live config space.
    pub unsafe fn on_remove(&self, addr: crate::addr::BusAddr) {
        dispatch_event(HotplugEvent::Detach { addr });
        if self.has_power_ctrl {
            // SAFETY: caller assertion.
            unsafe { slot_power_off(self.cfg_phys, self.pcie_cap_off) };
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod slot_enable_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_slot_control_enable() -> TestResult {
        let bare = SlotCaps::decode(slot_cap::HOT_PLUG_CAPABLE);
        if slot_control_enable(&bare)
            != slot_bits::HOT_PLUG_INTERRUPT_ENABLE | slot_bits::PRESENCE_DETECT_CHANGED
        {
            return TestResult::Fail("bare slot must enable presence-detect only");
        }
        let full = SlotCaps::decode(
            slot_cap::HOT_PLUG_CAPABLE
                | slot_cap::ATTENTION_BUTTON
                | slot_cap::MRL_SENSOR
                | slot_cap::POWER_CONTROLLER,
        );
        let want = slot_bits::HOT_PLUG_INTERRUPT_ENABLE
            | slot_bits::PRESENCE_DETECT_CHANGED
            | slot_bits::ATTENTION_BUTTON_PRESSED
            | slot_bits::MRL_SENSOR_CHANGED
            | slot_bits::POWER_FAULT_DETECTED;
        if slot_control_enable(&full) != want {
            return TestResult::Fail("full slot must enable every sourced event");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/hotplug", smoke_slot_control_enable);

    /// An event that comes while another one is being cleared is seen, or the
    /// port would never interrupt again.
    fn smoke_slot_events_until_none_is_left() -> TestResult {
        use slot_bits::{MRL_SENSOR_CHANGED, PRESENCE_DETECT_CHANGED};
        let run = |looks: &[u16]| {
            let mut next = looks.iter().copied();
            let mut asked = 0;
            let events = slot_events(|| {
                asked += 1;
                next.next().unwrap_or(0)
            });
            (events, asked)
        };
        let present = SLOT_STATUS_PRESENCE_DETECT_STATE;
        if run(&[present]) != (present, 1) {
            return TestResult::Fail("a slot with no event was asked again, or got one");
        }
        let looks = [
            MRL_SENSOR_CHANGED | present,
            PRESENCE_DETECT_CHANGED | present,
            0,
        ];
        if run(&looks) != (MRL_SENSOR_CHANGED | PRESENCE_DETECT_CHANGED, 3) {
            return TestResult::Fail("an event between the read and the clear was lost");
        }
        if run(&[u16::MAX]) != (0, 1) {
            return TestResult::Fail("a port that does not answer had events");
        }
        if run(&[MRL_SENSOR_CHANGED; 20]) != (MRL_SENSOR_CHANGED, 8) {
            return TestResult::Fail("an event that stays keeps the worker");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/hotplug", smoke_slot_events_until_none_is_left);

    fn smoke_mrl_open_removal() -> TestResult {
        let open = slot_bits::MRL_SENSOR_CHANGED | SLOT_STATUS_MRL_SENSOR_STATE;
        if !mrl_open_removal(open) {
            return TestResult::Fail("MRL open must demand removal");
        }
        // Latch closed again: no removal.
        if mrl_open_removal(slot_bits::MRL_SENSOR_CHANGED) {
            return TestResult::Fail("MRL close must not remove");
        }
        // Presence changed in the same event: presence path owns it.
        if mrl_open_removal(open | slot_bits::PRESENCE_DETECT_CHANGED) {
            return TestResult::Fail("presence change must own the transition");
        }
        // State bit alone (no change event) is not an extraction.
        if mrl_open_removal(SLOT_STATUS_MRL_SENSOR_STATE) {
            return TestResult::Fail("MRL state without change must not remove");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/hotplug", smoke_mrl_open_removal);
}

#[cfg(any(test, feature = "kernel-test"))]
mod attention_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_attention_button_action() -> TestResult {
        let caps = SlotCaps::decode(
            slot_cap::HOT_PLUG_CAPABLE | slot_cap::ATTENTION_BUTTON | slot_cap::POWER_CONTROLLER,
        );
        let occupied = slot_bits::ATTENTION_BUTTON_PRESSED | SLOT_STATUS_PRESENCE_DETECT_STATE;
        // Powered occupied slot: press requests removal.
        if attention_button_action(occupied, &caps, 0) != AttentionAction::Remove {
            return TestResult::Fail("press on powered slot must remove");
        }
        // Unpowered occupied slot: press requests insertion.
        if attention_button_action(occupied, &caps, slot_ctrl::POWER_CONTROLLER_OFF)
            != AttentionAction::Insert
        {
            return TestResult::Fail("press on unpowered slot must insert");
        }
        // Empty slot, presence transition, and no-controller slots
        // never toggle.
        if attention_button_action(slot_bits::ATTENTION_BUTTON_PRESSED, &caps, 0)
            != AttentionAction::None
            || attention_button_action(occupied | slot_bits::PRESENCE_DETECT_CHANGED, &caps, 0)
                != AttentionAction::None
        {
            return TestResult::Fail("empty/transitioning slot must not toggle");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/hotplug", smoke_attention_button_action);

    fn smoke_boot_slot_needs_power() -> TestResult {
        let caps = SlotCaps::decode(slot_cap::HOT_PLUG_CAPABLE | slot_cap::POWER_CONTROLLER);
        let occupied = SLOT_STATUS_PRESENCE_DETECT_STATE;
        if !boot_slot_needs_power(occupied, slot_ctrl::POWER_CONTROLLER_OFF, &caps) {
            return TestResult::Fail("occupied unpowered slot must power at boot scan");
        }
        // Already powered, empty, and no-controller slots: no-op.
        let no_ctrl = SlotCaps::decode(slot_cap::HOT_PLUG_CAPABLE);
        if boot_slot_needs_power(occupied, 0, &caps)
            || boot_slot_needs_power(0, slot_ctrl::POWER_CONTROLLER_OFF, &caps)
            || boot_slot_needs_power(occupied, slot_ctrl::POWER_CONTROLLER_OFF, &no_ctrl)
        {
            return TestResult::Fail("boot scan must only power occupied controlled slots");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/hotplug", smoke_boot_slot_needs_power);

    /// The events of a slot on an INTx line reach the worker once.
    fn smoke_taken_slot_events() -> TestResult {
        // No port has its configuration space here.
        const PORT: u64 = 1;
        let live = SLOT_STATUS_PRESENCE_DETECT_STATE | SLOT_STATUS_MRL_SENSOR_STATE;
        if event_bits(live) != 0 || event_bits(u16::MAX) != 0 {
            return TestResult::Fail("the state of a slot is no event");
        }
        if event_bits(live | slot_bits::PRESENCE_DETECT_CHANGED | 0x0100)
            != slot_bits::PRESENCE_DETECT_CHANGED | 0x0100
        {
            return TestResult::Fail("an event would hold the line");
        }
        keep_events(PORT, slot_bits::PRESENCE_DETECT_CHANGED);
        keep_events(PORT, slot_bits::POWER_FAULT_DETECTED);
        if taken_events(PORT)
            != slot_bits::PRESENCE_DETECT_CHANGED | slot_bits::POWER_FAULT_DETECTED
        {
            return TestResult::Fail("an event was lost");
        }
        if taken_events(PORT) != 0 {
            return TestResult::Fail("an event was reported twice");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/hotplug", smoke_taken_slot_events);
}
