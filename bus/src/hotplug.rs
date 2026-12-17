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
//! dispatch path is the manual `dispatch_event` hook, which is how the
//! Stage-3 tests drive the subsystem.
//!
//! Cap-gating: `register_listener` requires a live
//! `Cap<BusRegistryCap, Grant>`. Dispatch is not cap-gated — the
//! intent is that only the bus driver (TCB) calls it. On real hardware
//! the caller is a slot's thread ([`start_slot`]), which the PCIe port
//! interrupt wakes ([`slot_isr`]): an attach probes drivers and a detach
//! removes them, and either may sleep. Linux runs this in `pciehp_ist`,
//! the interrupt's thread, never in the hard-IRQ handler.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU32, Ordering};
use core::task::{Context, Poll, Waker};
use narf_memory::PhysAddr;

use narf_capabilities::{Cap, CapError, Grant};
use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::{BusDevice, DeviceId};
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
static LISTENERS: IrqSafeSpinLock<Vec<Arc<dyn HotplugListener>>> = IrqSafeSpinLock::new(Vec::new());

/// Register a hot-plug listener.
///
/// Cap-gated on the `Cap<BusRegistryCap, Grant>` authority — the
/// rationale is the same as for `register_loopback` in `net/`: only
/// the subsystem minted this authority is allowed to subscribe to
/// global device events, because listeners can observe the identities
/// of every device that appears on the bus.
pub fn register_listener(
    authority: &Cap<BusRegistryCap, Grant>,
    listener: Arc<dyn HotplugListener>,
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
    let list: Vec<Arc<dyn HotplugListener>> = {
        let g = LISTENERS.lock();
        g.clone()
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
        // `pciehp_configure_device` / `pciehp_unconfigure_device` take
        // `pci_lock_rescan_remove`: a slot's bind or unbind is serialised
        // with every other slot's and with the sysfs `rescan` and `remove`
        // stores.
        let _rescan_remove = crate::pci_remove::lock_rescan_remove_blocking();
        match ev {
            HotplugEvent::Attach { .. } => {
                // Try to bind the new device. probe_all_pci is
                // cap-gated, but the dispatcher uses the bootstrap
                // authority — same trust boundary as the original
                // boot-time probe.
                // device_initial_probe: not while drivers_autoprobe is off.
                if crate::pci_driver_core::drivers_autoprobe() {
                    let auth = crate::registry::bootstrap_registry_authority();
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
    register_listener(&auth, Arc::new(DefaultDispatcher))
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

// ── Slot interrupt and slot thread (Linux `pciehp_isr` / `pciehp_ist`) ──
//
// Linux requests each hot-plug port's interrupt with
// `request_threaded_irq(irq, pciehp_isr, pciehp_ist)`: the hard-IRQ half
// reads and clears Slot Status, ORs the event bits into
// `ctrl->pending_events` and returns `IRQ_WAKE_THREAD`; the port's IRQ
// thread (`irq_thread`, one kthread per handler) takes the bits with
// `atomic_xchg` and handles them. Handling an event binds or unbinds
// drivers, which sleeps, and one slot's events are handled one at a time.
// NARF gives each slot a stackful kernel task for that thread: a driver
// probe or remove it runs may wait (`narf_scheduler::block_on` parks the
// task while the executor keeps running), and no shared worker is held
// while it does. Slots serialise with each other only through
// `pci_lock_rescan_remove`, as in Linux.

/// Slot Status bit 8, Data Link Layer State Changed
/// (`PCI_EXP_SLTSTA_DLLSC`).
const SLOT_STATUS_DLL_STATE_CHANGED: u16 = 1 << 8;

/// The Slot Status event bits `pciehp_isr` keeps. The others are state
/// (presence detect, MRL sensor, electromechanical interlock).
const SLOT_EVENT_BITS: u16 = slot_bits::ATTENTION_BUTTON_PRESSED
    | slot_bits::POWER_FAULT_DETECTED
    | slot_bits::PRESENCE_DETECT_CHANGED
    | slot_bits::COMMAND_COMPLETED
    | SLOT_STATUS_DLL_STATE_CHANGED;

/// One hot-plug slot: Linux's `struct controller` (`pciehp.h`) reduced to
/// the hand-off between the port interrupt and the slot's thread.
pub struct HotplugSlot {
    /// The root or downstream port the Slot registers belong to.
    port: BusDevice,
    cfg_phys: u64,
    pcie_off: u8,
    /// `ctrl->pending_events`: event bits the interrupt took from Slot
    /// Status that the thread has not handled yet.
    pending: AtomicU32,
    /// The thread's waker while it waits for events. The interrupt wakes
    /// it by reference: dropping a waker there could free its task's wake
    /// state in interrupt context.
    waiter: IrqSafeSpinLock<Option<Waker>>,
}

impl HotplugSlot {
    /// The slot of `port`, whose PCI Express capability is at `pcie_off`
    /// in the config space at `cfg_phys`. Nothing runs until
    /// [`start_slot`].
    pub fn new(port: BusDevice, cfg_phys: u64, pcie_off: u8) -> Self {
        Self {
            port,
            cfg_phys,
            pcie_off,
            pending: AtomicU32::new(0),
            waiter: IrqSafeSpinLock::new(None),
        }
    }

    /// The port this slot belongs to.
    pub fn port(&self) -> BusDevice {
        self.port
    }

    /// Event bits latched and not yet taken by the thread.
    pub fn pending_events(&self) -> u16 {
        self.pending.load(Ordering::Acquire) as u16
    }

    /// The thread's wait: `irq_thread` sleeping until the interrupt wakes
    /// it, then `pciehp_ist`'s `atomic_xchg(&ctrl->pending_events, 0)`.
    fn poll_events(&self, cx: &mut Context<'_>) -> Poll<u16> {
        let taken = self.pending.swap(0, Ordering::AcqRel);
        if taken != 0 {
            narf_scheduler::set_idle_worker(cx.waker(), false);
            return Poll::Ready(taken as u16);
        }
        let stale = {
            let mut waiter = self.waiter.lock();
            if waiter.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                None
            } else {
                waiter.replace(cx.waker().clone())
            }
        };
        // Outside the lock: the waker this replaced may be the last
        // reference to an old wake state.
        drop(stale);
        // Events latched after the swap above may have found no waker.
        // Both sides read-modify-write `pending`, so either this swap sees
        // them or their latch sees the waker stored above.
        let taken = self.pending.swap(0, Ordering::AcqRel);
        if taken != 0 {
            narf_scheduler::set_idle_worker(cx.waker(), false);
            Poll::Ready(taken as u16)
        } else {
            // Waiting for an interrupt is not work: a CPU whose only parked
            // tasks are idle threads like this one counts as empty, as with
            // idle workqueue workers.
            narf_scheduler::set_idle_worker(cx.waker(), true);
            Poll::Pending
        }
    }
}

impl fmt::Debug for HotplugSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HotplugSlot")
            .field("port", &self.port.addr)
            .field("pcie_off", &self.pcie_off)
            .field("pending", &self.pending_events())
            .finish_non_exhaustive()
    }
}

/// Every slot started, for the life of its port. NARF never removes a
/// port, so a slot and its thread are never torn down.
static SLOTS: IrqSafeSpinLock<Vec<&'static HotplugSlot>> = IrqSafeSpinLock::new(Vec::new());

/// The slots started so far.
pub fn slots() -> Vec<&'static HotplugSlot> {
    SLOTS.lock().clone()
}

/// Start `slot`'s thread and keep the slot (`request_threaded_irq`, which
/// creates the handler's IRQ thread). Events [`slot_isr`] latched before
/// the thread first runs are handled then.
pub fn start_slot(slot: &'static HotplugSlot) {
    SLOTS.lock().push(slot);
    spawn_slot_thread(slot);
}

/// Spawn the thread that handles `slot`'s events, without recording the
/// slot.
pub(crate) fn spawn_slot_thread(slot: &'static HotplugSlot) -> narf_scheduler::TaskId {
    narf_scheduler::spawn_stackful(slot_thread(slot))
}

/// `pciehp_ist` for one slot, as its IRQ thread runs it: sleep until the
/// interrupt latches events, take them all, handle them, and sleep
/// again.
async fn slot_thread(slot: &'static HotplugSlot) {
    loop {
        let events = core::future::poll_fn(|cx| slot.poll_events(cx)).await;
        handle_slot_events(slot, events);
    }
}

/// Hot-plug interrupt for `slot`, the hard-IRQ half (`pciehp_isr`): read
/// and clear Slot Status until presence-detect stays clear, latch the
/// event bits for the slot's thread and wake it (`IRQ_WAKE_THREAD`).
/// Returns whether there were events (`IRQ_NONE` when not). It neither
/// allocates nor blocks; the probe or remove an event leads to runs on
/// the thread.
pub fn slot_isr(slot: &HotplugSlot) -> bool {
    let status = drain_slot_events(|| {
        // SAFETY: the port's config space and its PCI Express capability
        // offset were validated when the port was wired (`pcie_port`).
        unsafe { read_and_clear_slot_status(slot.cfg_phys, slot.pcie_off) }
    });
    latch_slot_events(slot, status)
}

/// `pciehp_isr`'s tail: keep the event bits of `status`, OR them into the
/// slot's pending events (`atomic_or(events, &ctrl->pending_events)`)
/// and wake the thread. Returns whether there were any.
pub(crate) fn latch_slot_events(slot: &HotplugSlot, status: u16) -> bool {
    let events = status & SLOT_EVENT_BITS;
    if events == 0 {
        return false;
    }
    slot.pending.fetch_or(u32::from(events), Ordering::AcqRel);
    if let Some(waker) = slot.waiter.lock().as_ref() {
        waker.wake_by_ref();
    }
    true
}

/// Read and clear a slot's events with `read_and_clear` until
/// presence-detect reads clear, and return every bit read. In MSI mode a
/// port sends a new message only once every enabled event bit is clear
/// (PCIe r6.0 §6.7.3.4), and `pcie_port` enables presence-detect alone:
/// a change between a read and its clear would leave the bit set and the
/// slot silent from then on. `pciehp_isr` re-reads Slot Status for the
/// same reason (`goto read_status`).
///
/// A read of all ones is a port that no longer answers (surprise-removed
/// with the device above it), whose presence-detect bit would read set
/// forever: it ends the drain and contributes nothing, as `pciehp_isr`
/// returns `IRQ_NONE` on `PCI_POSSIBLE_ERROR(status)`.
pub(crate) fn drain_slot_events(mut read_and_clear: impl FnMut() -> u16) -> u16 {
    let mut events = 0;
    loop {
        let sts = read_and_clear();
        if sts == u16::MAX {
            return events;
        }
        events |= sts;
        if sts & slot_bits::PRESENCE_DETECT_CHANGED == 0 {
            return events;
        }
    }
}

/// `pciehp_ist`'s handling of the events `pcie_port` enables: on a
/// presence-detect change, read Presence Detect State and dispatch an
/// attach or a detach for the slot's port
/// (`pciehp_handle_presence_or_link_change`). Runs on the slot's thread,
/// so a listener — the default dispatcher's driver probe or remove — may
/// sleep.
fn handle_slot_events(slot: &HotplugSlot, events: u16) {
    if events & slot_bits::PRESENCE_DETECT_CHANGED == 0 {
        return;
    }
    HOTPLUG_EVENT_COUNT.fetch_add(1, Ordering::Relaxed);
    // SAFETY: as in `slot_isr`. Through the mapped ECAM window; the raw
    // address faults.
    let present = unsafe { slot_presence_detected(slot.cfg_phys, slot.pcie_off) };
    if present {
        dispatch_event(HotplugEvent::Attach {
            addr: slot.port.addr,
            device_id: slot.port.id,
        });
    } else {
        dispatch_event(HotplugEvent::Detach {
            addr: slot.port.addr,
        });
    }
}

/// Hot-plug event count — bumped by a slot's thread each time it
/// handles a presence-detect change. Diagnostic.
pub static HOTPLUG_EVENT_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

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
