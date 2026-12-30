// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/host/ehci-hub.c (GPL-2.0+): ehci_bus_suspend,
//   ehci_bus_resume, ehci_adjust_port_wakeup_flags,
//   ehci_handover_companion_ports, persist_enabled_on_companion.
// - drivers/usb/host/ehci-hcd.c (GPL-2.0+): ehci_suspend, ehci_resume,
//   ehci_zx_wakeup_clear, ehci_shutdown.
// - drivers/usb/host/ohci-hub.c (GPL-1.0+): ohci_rh_suspend, ohci_rh_resume.
// - drivers/usb/host/ohci-hcd.c (GPL-1.0+): ohci_suspend, ohci_resume,
//   ohci_restart, ohci_shutdown.
// - drivers/usb/host/ohci-pci.c (GPL-1.0+): ohci_pci_quirks.
// - drivers/usb/host/uhci-hcd.c (GPL-2.0): suspend_rh, wakeup_rh,
//   finish_reset.
// - drivers/usb/host/uhci-pci.c (GPL-2.0): uhci_pci_suspend,
//   uhci_pci_resume, uhci_pci_resume_detect_interrupts_are_broken,
//   uhci_pci_global_suspend_mode_is_broken, uhci_shutdown.
// - drivers/usb/host/pci-quirks.c (GPL-2.0): uhci_check_and_reset_hc,
//   uhci_reset_hc.
//   Original authors: David Brownell; Alan Stern; Roman Weissgaerber
// Linux kernel credits: see LICENSES.md.

//! System sleep of EHCI, OHCI and UHCI controllers.
//!
//! The "usb-bus" hook (`system_sleep`) holds each controller, so that its
//! supervisor starts nothing new, arms the devices that may wake the system,
//! and puts the bus to sleep. The controller itself follows in the device
//! phase ([`ControllerPm`]), below which the PCI layer uses D3. In a
//! hibernation the hook only holds the controller, and the device phase takes
//! the bus down with it.
//!
//! What was queued stays queued, and goes on after the sleep. A controller
//! that lost its state starts again with all ports off. The devices that can go
//! on after a reset are then set up again (`super::persist`). The supervisor
//! sees that the others are gone, and enumerates them anew.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use core::task::Poll;
use narf_lib::tcb_arena::TcbArc;

use narf_bus::{BusDevice, BusDeviceCap, DeviceId};
use narf_capabilities::{Cap, Write};
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::device_pm::{DevicePmError, DevicePmOps};
use narf_time::Deadline;

use super::{
    controllers, delay_ms, log_line, wait_until, Kind, LegacyController, PortOutcome, CONTROLLERS,
    EHCI_COMMAND, EHCI_INTERRUPTS, OHCI_INTERRUPTS, OHCI_LISTS,
};
use crate::device::USBDevice;
use crate::ehci::{self, op_regs, UsbSts};
use crate::ohci::{self, HcControl, HcRhPortStatus, Hcfs};
use crate::system_sleep::{
    keep_armed, ports_above, take_armed, Armed, PORT_RESUME_MS, PORT_SUSPEND_MS,
};
use crate::uhci::{self, UsbCmd as UhciCmd};
use crate::usb_power::Sleeper;
use crate::{attach, control, hub, usb_power, usbdev};

/// How long work in progress may keep a suspend waiting. An enumeration step
/// has its own shorter limits.
const WORK_MS: u64 = 10_000; // linux: n/a (Linux freezes hub_wq, 20 s)
/// How long a controller may take to stop, to start, or to leave a schedule.
const STATE_MS: u64 = 100;
/// `ehci_halt`: how long an EHCI controller may take to stop in a shutdown.
const EHCI_HALT_MS: u64 = 2;
/// `USB_RESUME_TIMEOUT`: resume signalling on an EHCI port.
const RESUME_SIGNAL_MS: u64 = 40;
/// TRSMRCY, before the first transfer after a resume.
const RESUME_RECOVERY_MS: u64 = 10;
/// `ohci_rh_suspend`: the last descriptors come back up to 6 ms after the
/// lists went off.
const OHCI_DRAIN_MS: u64 = 8;
/// `ohci_rh_resume`: some controllers need more than the 20 ms of USB.
const OHCI_RESUME_MS: u64 = 20 + 12 + 1;
/// `wakeup_rh`: Global Resume.
const UHCI_RESUME_MS: u64 = 20;

/// `HcFmInterval.FrameIntervalToggle`.
const OHCI_FIT: u32 = 1 << 31;
/// `HcCommandStatus`: ControlListFilled and BulkListFilled.
const OHCI_LISTS_FILLED: u32 = 1 << 1 | 1 << 2;
/// `OHCI_HCR`: HostControllerReset, there too.
const OHCI_HCR: u32 = 1 << 0;
/// `UHCI_USBLEGSUP`, its R/WC bits, and its read-only and reserved ones.
const USBLEGSUP: u16 = 0xC0;
const USBLEGSUP_RWC: u16 = 0x8F00;
const USBLEGSUP_RO: u16 = 0x5040;
/// `USBRES_INTEL`: which ports wake the system without PME.
const USBRES_INTEL: u16 = 0xC4;
const USBRES_BOTH_PORTS: u8 = 0b11;
/// `USBINTR`: Resume Interrupt Enable.
const UHCI_INTR_RESUME: u16 = 1 << 1;

const VENDOR_INTEL: u16 = 0x8086;
const VENDOR_GENESYS: u16 = 0x17A0;

/// Set in [`Sleep::users`] while a suspend holds the controller.
const HELD: u32 = 1 << 0; // linux: n/a (narf's own state)
/// The supervisor is in a round.
const WORKING: u32 = 1 << 1; // linux: n/a (narf's own state)
/// The supervisor shall set up the devices that lost their state.
const PERSIST_ASKED: u32 = 1 << 2; // linux: n/a (narf's own state)
/// It does.
const PERSISTING: u32 = 1 << 3; // linux: n/a (narf's own state)

/// How long the resume waits for that. A device may take 2 s to show up.
const PERSIST_MS: u64 = 30_000; // linux: n/a (each device has its own limits)

/// What the supervisor does next.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Round {
    /// It looks at the ports.
    Normal,
    /// The bus resumes: [`super::persist::run`].
    Persist,
}

/// The sleep state of one controller.
#[derive(Debug)]
pub(super) struct Sleep {
    /// [`HELD`], [`WORKING`], [`PERSIST_ASKED`] and [`PERSISTING`]. One word,
    /// so that a suspend and a new round cannot miss each other.
    users: AtomicU32,
    /// `do_remote_wakeup` of the root hub in this sleep.
    hub_wakes: AtomicBool,
    /// The suspend has stopped the bus, so that a resume has to start it.
    stopped: AtomicBool,
    /// The bus is suspended (`HC_STATE_SUSPENDED`).
    bus_suspended: AtomicBool,
    /// The controller has to start anew.
    lost: AtomicBool,
    /// Its transfers are stopped in a boot that restores an image.
    paused: AtomicBool,
    /// This kernel took the controller down to power the machine off. Not set
    /// in a hibernation image, which is taken before.
    powered_off: AtomicBool,
    /// EHCI ports that this suspend put to sleep (`bus_suspended`).
    ports: IrqSafeSpinLock<Vec<u8>>,
    /// EHCI ports that a companion had at the suspend (`owned_ports`).
    companion_ports: IrqSafeSpinLock<Vec<u8>>,
    /// `fminterval` of an OHCI controller: some lose it in D3.
    frame_interval: AtomicU32,
    /// USBLEGSUP of a UHCI controller, as bring-up left it.
    legacy_support: AtomicU16,
}

impl Sleep {
    pub(super) fn new() -> Self {
        Self {
            users: AtomicU32::new(0),
            hub_wakes: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            bus_suspended: AtomicBool::new(false),
            lost: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            powered_off: AtomicBool::new(false),
            ports: IrqSafeSpinLock::new(Vec::new()),
            companion_ports: IrqSafeSpinLock::new(Vec::new()),
            frame_interval: AtomicU32::new(0),
            legacy_support: AtomicU16::new(0),
        }
    }

    fn try_work(&self) -> bool {
        self.users
            .compare_exchange(0, WORKING, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    fn try_round(&self) -> Option<Round> {
        if self.try_work() {
            return Some(Round::Normal);
        }
        let take =
            |users| (users & PERSIST_ASKED != 0).then_some(users & !PERSIST_ASKED | PERSISTING);
        self.users
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, take)
            .ok()
            .map(|_| Round::Persist)
    }

    fn held(&self) -> bool {
        self.users.load(Ordering::SeqCst) & HELD != 0
    }

    /// Wait for the end of the supervisor's round on a held controller.
    async fn drained(&self) -> bool {
        settles(WORK_MS, || self.users.load(Ordering::SeqCst) == HELD).await
    }
}

/// Wait up to `ms` for `done`.
async fn settles(ms: u64, done: impl Fn() -> bool) -> bool {
    let deadline = Deadline::after_ms(ms);
    while !done() {
        if deadline.expired() {
            return false;
        }
        narf_time::sleep_ms(1).await;
    }
    true
}

/// `broken_suspend`: the root hubs of these OHCI controllers cannot wake the
/// system.
fn wakes_from_bus(id: &DeviceId) -> bool {
    let subsystem = (id.subsystem_vendor, id.subsystem_id);
    !matches!(
        (id.vendor, id.device, subsystem),
        (0x1022, 0x740C, _) // AMD 756
            | (0x10B9, 0x5237, (0x1179, 0x0004)) // Toshiba Portege 4000
            | (0x1283, 0x8152, _) // ITE 8152
    )
}

/// `OHCI_QUIRK_GLOBAL_SUSPEND`: the bus only suspends well once each port has.
fn suspends_ports_first(id: &DeviceId) -> bool {
    matches!((id.vendor, id.device), (0x1002, 0x4397..=0x4399))
}

/// `zx_wakeup_clear_needed`: a Zhaoxin EHCI keeps the wakeup of a connect.
fn keeps_wake_signal(id: &DeviceId, revision: u8) -> bool {
    (id.vendor, id.device) == (0x1D17, 0x3104) && revision & 0xF0 == 0x90
}

/// What wakes the system on an EHCI port: only what can happen there, or the
/// port cannot save power.
fn ehci_wake_bits(portsc: u32) -> u32 {
    use ehci::PortSc;
    PortSc::WAKE_ON_OVERCURRENT
        | if portsc & PortSc::CURRENT_CONNECT_STATUS != 0 {
            PortSc::WAKE_ON_DISCONNECT
        } else {
            PortSc::WAKE_ON_CONNECT
        }
}

/// `ehci_bus_suspend` for one port: the value to write, and whether the port
/// suspends. EHCI has no suspend of the whole bus. A companion has its own
/// ports.
fn ehci_suspend_step(portsc: u32, hub_wakes: bool) -> (u32, bool) {
    use ehci::PortSc;
    let before = portsc & !PortSc::RWC_MASK;
    let state = PortSc::PORT_OWNER | PortSc::PORT_ENABLED | PortSc::SUSPEND;
    let moves = before & state == PortSc::PORT_ENABLED;
    let mut after = before & !PortSc::WAKE_MASK;
    if moves {
        after |= PortSc::SUSPEND;
    }
    if hub_wakes {
        after |= ehci_wake_bits(before);
    }
    (after, moves)
}

/// `ehci_bus_resume` for one port: the value to write, and whether the port
/// resumes. `ours` when the suspend put it to sleep.
fn ehci_resume_step(portsc: u32, ours: bool) -> (u32, bool) {
    use ehci::PortSc;
    let after = portsc & !(PortSc::RWC_MASK | PortSc::WAKE_MASK);
    let moves = ours && after & PortSc::SUSPEND != 0;
    if moves {
        (after | PortSc::FORCE_PORT_RESUME, true)
    } else {
        (after, false)
    }
}

/// What `ohci_resume` does with a controller whose HcControl is `control`:
/// true if it still sleeps as the suspend left it, or wakes from there.
fn ohci_kept(control: u32) -> bool {
    control & (HcControl::INTERRUPT_ROUTING | OHCI_LISTS | HcControl::ISOCH_ENABLE) == 0
        && matches!(HcControl(control).hcfs(), Hcfs::Suspend | Hcfs::Resume)
}

/// `suspend_rh`: whether the bus of a UHCI controller goes into Global Suspend
/// and signals a wakeup. The two only work together, and a device cannot be
/// told apart from a port that changes, so it takes the wakeup of the root
/// hub.
fn uhci_wakes(vendor: u16, asus_a7v8x: bool, ports: &[u16], hub_wakes: bool) -> bool {
    use uhci::PortSc;
    let any = |bit: u16| ports.iter().any(|port| port & bit != 0);
    // Some boards leave the over-current input of a port open, and a
    // controller by Intel then signals all the time.
    let no_signal = vendor == VENDOR_GENESYS || vendor == VENDOR_INTEL && any(PortSc::OVERCURRENT);
    let wakes_at_once = asus_a7v8x && any(PortSc::CURRENT_CONNECT_STATUS);
    hub_wakes && !no_signal && !wakes_at_once
}

/// `uhci_check_and_reset_hc`: whether a controller still is as the suspend
/// left it. One that sleeps without Global Suspend never counts as such.
fn uhci_kept(legacy_support: u16, command: u16, interrupts: u16) -> bool {
    let state = UhciCmd::RUN_STOP | UhciCmd::CONFIGURE_FLAG | UhciCmd::ENTER_GLOBAL_SUSPEND;
    legacy_support & !(USBLEGSUP_RO | USBLEGSUP_RWC) == 0
        && command & state == UhciCmd::CONFIGURE_FLAG | UhciCmd::ENTER_GLOBAL_SUSPEND
        && interrupts & !UHCI_INTR_RESUME == 0
}

/// Whether the board is the one of `uhci_pci_global_suspend_mode_is_broken`.
fn is_asus_a7v8x() -> bool {
    let mut board = [narf_firmware_smbios::SmbiosBaseboard::ZERO];
    narf_firmware_smbios::copy_baseboard(&mut board) > 0
        && board[0].product.split(|&byte| byte == 0).next() == Some(b"A7V8X".as_slice())
}

/// The bit of a port's status that says that a device signals a resume.
fn resume_bit(kind: Kind) -> u32 {
    match kind {
        Kind::Ehci => ehci::PortSc::FORCE_PORT_RESUME,
        // The whole bus resumes instead.
        Kind::Ohci => 0,
        Kind::Uhci => u32::from(uhci::PortSc::RESUME_DETECT),
    }
}

/// The change bits of a port's status; writing them back clears them.
fn change_bits(kind: Kind) -> u32 {
    match kind {
        Kind::Ehci => ehci::PortSc::RWC_MASK,
        Kind::Ohci => HcRhPortStatus::RWC_MASK,
        Kind::Uhci => u32::from(uhci::PortSc::RWC_MASK),
    }
}

impl LegacyController {
    /// Start a round of the supervisor; waits while a suspend holds the
    /// controller (Linux: `hub_wq` is frozen), until the resume needs it.
    pub(super) async fn begin_round(&self) -> Round {
        core::future::poll_fn(|cx| {
            if let Some(round) = self.sleep.try_round() {
                return Poll::Ready(round);
            }
            self.register_waker(cx.waker());
            // The release may have come before the waker.
            self.sleep.try_round().map_or(Poll::Pending, Poll::Ready)
        })
        .await
    }

    pub(super) fn end_persist(&self) {
        self.sleep.users.fetch_and(!PERSISTING, Ordering::SeqCst);
    }

    pub(super) fn end_round(&self) {
        self.sleep.users.fetch_and(!WORKING, Ordering::SeqCst);
    }

    fn hold_supervisor(&self) {
        self.sleep.users.fetch_or(HELD, Ordering::SeqCst);
    }

    fn release(&self) {
        let bits = HELD | PERSIST_ASKED;
        self.sleep.users.fetch_and(!bits, Ordering::SeqCst);
        self.kick();
    }

    fn pci_id(&self) -> Option<&DeviceId> {
        self.function.as_ref().map(|(device, _)| &device.id)
    }

    /// `device_can_wakeup` of the root hub.
    pub(crate) fn root_hub_can_wake(&self) -> bool {
        self.kind != Kind::Ohci || self.pci_id().is_none_or(wakes_from_bus)
    }

    /// `device_may_wakeup` of the root hub.
    fn root_hub_wakes(&self) -> bool {
        crate::usbdev::legacy_busnum(self.id).is_some()
            && usb_power::root_hub_may_wake(self.id, false)
    }

    fn write_port(&self, port: u8, value: u32) {
        let (offset, _) = self.port_status(port);
        match self.kind {
            Kind::Ehci | Kind::Ohci => self.regs.write32(offset, value),
            Kind::Uhci => self.regs.write16(offset, value as u16),
        }
    }

    /// Port `port` goes off until it is reset (`hub_port_disable`).
    pub(super) fn disable_port(&self, port: u8) {
        let status = self.port_status(port).1;
        let keep = status & !change_bits(self.kind);
        let value = match self.kind {
            Kind::Ehci => keep & !ehci::PortSc::PORT_ENABLED,
            // ClearPortEnable.
            Kind::Ohci => 1,
            Kind::Uhci => keep & !u32::from(uhci::PortSc::PORT_ENABLE),
        };
        self.write_port(port, value);
    }

    /// The changes from before the sleep do not wake the system. The
    /// supervisor goes by what a port shows, not by its changes.
    fn clear_port_changes(&self) {
        for port in 1..=self.n_ports {
            let status = self.port_status(port).1;
            if status & change_bits(self.kind) != 0 {
                self.write_port(
                    port,
                    match self.kind {
                        Kind::Ehci | Kind::Uhci => status,
                        // The other bits are commands.
                        Kind::Ohci => status & change_bits(self.kind),
                    },
                );
            }
        }
    }

    fn port_resumes(&self, port: u8) -> bool {
        self.port_status(port).1 & resume_bit(self.kind) != 0
    }

    fn hc_control(&self) -> HcControl {
        HcControl(self.regs.read32(ohci::regs::HC_CONTROL as u64))
    }

    /// `HCD_WAKEUP_PENDING`: a device or a port wakes the system right now. A
    /// port does so with a change, if the root hub may.
    fn wake_pending(&self) -> bool {
        let hub_wakes = self.sleep.hub_wakes.load(Ordering::SeqCst);
        let changed = |port| self.port_status(port).1 & change_bits(self.kind) != 0;
        (1..=self.n_ports).any(|port| self.port_resumes(port) || hub_wakes && changed(port))
            || self.kind == Kind::Ohci && self.hc_control().hcfs() == Hcfs::Resume
    }

    /// `pm_wakeup_event` for what ended the sleep.
    fn note_wakeup(&self) {
        for port in (1..=self.n_ports).filter(|&port| self.port_resumes(port)) {
            usb_power::root_port_woke(self.id, port);
        }
        if self.sleep.hub_wakes.load(Ordering::SeqCst) && self.wake_pending() {
            usb_power::root_hub_woke(self.id, false);
        }
    }

    /// `hcd_bus_suspend` on a held controller. After an error
    /// [`Self::resume_bus`] brings the bus back. The root hub does not wake the
    /// system if `wakes` is false.
    async fn suspend_bus(&self, wakes: bool) -> Result<(), DevicePmError> {
        let sleep = &self.sleep;
        let hub_wakes = wakes && self.root_hub_wakes();
        sleep.hub_wakes.store(hub_wakes, Ordering::SeqCst);
        if self.halted() {
            // It does not work. The resume starts it anew.
            sleep.lost.store(true, Ordering::SeqCst);
        } else {
            // A resume that is in progress would not end any more.
            if hub_wakes && (1..=self.n_ports).any(|port| self.port_resumes(port)) {
                return Err(DevicePmError::Busy);
            }
            self.clear_port_changes();
            sleep.stopped.store(true, Ordering::SeqCst);
            let stopped = match self.kind {
                Kind::Ehci => self.ehci_bus_suspend(hub_wakes).await,
                Kind::Ohci => self.ohci_bus_suspend(hub_wakes).await,
                Kind::Uhci => self.uhci_bus_suspend(hub_wakes).await,
            };
            if !stopped {
                sleep.lost.store(true, Ordering::SeqCst);
            } else if hub_wakes && self.wake_pending() {
                return Err(DevicePmError::Busy);
            }
        }
        sleep.bus_suspended.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// `hcd_bus_resume`, whether [`Self::suspend_bus`] ended well or not. A
    /// controller that lost its state starts anew, without its devices. False
    /// for such a one.
    async fn resume_bus(&self) -> bool {
        let sleep = &self.sleep;
        let slept = sleep.bus_suspended.swap(false, Ordering::SeqCst);
        let stopped = sleep.stopped.swap(false, Ordering::SeqCst);
        let mut kept = !sleep.lost.swap(false, Ordering::SeqCst);
        if kept && stopped {
            if slept {
                self.note_wakeup();
            }
            kept = match self.kind {
                Kind::Ehci => self.ehci_bus_resume().await,
                Kind::Ohci => self.ohci_bus_resume().await,
                Kind::Uhci => self.uhci_bus_resume().await,
            };
        }
        let companion_ports = core::mem::take(&mut *sleep.companion_ports.lock());
        if !kept {
            self.restart();
            if !companion_ports.is_empty() && companion_device_persists() {
                self.ehci_hand_over(&companion_ports).await;
            }
        }
        kept
    }

    /// `usb_root_hub_lost_power`: every port is off afterwards.
    fn restart(&self) {
        self.sleep.ports.lock().clear();
        self.stop();
        // What was unlinked is free once nothing runs.
        if wait_until(STATE_MS, || self.halted()) {
            self.reap();
        }
        let started = match self.kind {
            Kind::Ehci => self.ehci_start(),
            Kind::Ohci => self.ohci_start(),
            Kind::Uhci => self.uhci_start(),
        };
        if let Err(why) = started {
            self.stop();
            log_line(format_args!(
                "  {}{}: no start after the sleep: {}",
                self.kind.name(),
                self.id,
                why
            ));
            return;
        }
        for port in 1..=self.n_ports {
            if self.port_enabled(port) {
                self.disable_port(port);
            }
        }
        self.rebuild_schedules(&mut self.inner.lock());
        self.running.store(true, Ordering::Release);
    }

    // ── EHCI ────────────────────────────────────────────────────────

    /// `ehci_quiesce`.
    fn ehci_stop_schedules(&self) {
        use ehci::UsbCmd;
        let command = self.regs.read32(self.op(op_regs::USBCMD));
        let off = UsbCmd::PERIODIC_SCHEDULE_ENABLE
            | UsbCmd::ASYNC_SCHEDULE_ENABLE
            | UsbCmd::INTERRUPT_ON_ASYNC_ADVANCE_DOORBELL;
        self.regs.write32(self.op(op_regs::USBCMD), command & !off);
    }

    fn ehci_schedules_stopped(&self) -> bool {
        let running = UsbSts::PERIODIC_SCHEDULE_STATUS | UsbSts::ASYNC_SCHEDULE_STATUS;
        self.regs.read32(self.op(op_regs::USBSTS)) & running == 0
    }

    /// The interrupts of a suspended bus. A port only interrupts if the root
    /// hub may wake the system.
    fn ehci_sleep_interrupts(&self) -> u32 {
        if self.sleep.hub_wakes.load(Ordering::SeqCst) {
            EHCI_INTERRUPTS
        } else {
            EHCI_INTERRUPTS & !UsbSts::PORT_CHANGE_DETECT
        }
    }

    async fn ehci_bus_suspend(&self, hub_wakes: bool) -> bool {
        self.ehci_stop_schedules();
        if !settles(STATE_MS, || self.ehci_schedules_stopped()).await {
            return false;
        }
        let mut suspended = Vec::new();
        *self.sleep.companion_ports.lock() = (1..=self.n_ports)
            .filter(|&port| self.companion_owns(port))
            .collect();
        for port in 1..=self.n_ports {
            let (value, moves) = ehci_suspend_step(self.port_status(port).1, hub_wakes);
            self.write_port(port, value);
            if moves {
                suspended.push(port);
            }
        }
        // Some controllers take the change to the idle state of full speed
        // for a disconnect. Some devices need a microframe.
        narf_time::sleep_ms(if hub_wakes { 5 } else { 1 }).await;
        *self.sleep.ports.lock() = suspended;
        // ehci_halt.
        self.regs.write32(self.op(op_regs::USBINTR), 0);
        let command = self.regs.read32(self.op(op_regs::USBCMD));
        self.regs
            .write32(self.op(op_regs::USBCMD), command & !ehci::UsbCmd::RUN_STOP);
        if !settles(STATE_MS, || self.halted()).await {
            return false;
        }
        self.ack_advance();
        self.reap();
        self.regs
            .write32(self.op(op_regs::USBINTR), self.ehci_sleep_interrupts());
        true
    }

    async fn ehci_bus_resume(&self) -> bool {
        use ehci::PortSc;
        self.regs.write32(self.op(op_regs::USBINTR), 0);
        self.ehci_set_schedules();
        let schedules =
            ehci::UsbCmd::PERIODIC_SCHEDULE_ENABLE | ehci::UsbCmd::ASYNC_SCHEDULE_ENABLE;
        self.regs
            .write32(self.op(op_regs::USBCMD), EHCI_COMMAND & !schedules);
        if !settles(STATE_MS, || !self.halted()).await {
            return false;
        }
        // Some controllers show a suspended port as awake at first.
        let state = PortSc::PORT_ENABLED | PortSc::SUSPEND | PortSc::FORCE_PORT_RESUME;
        let awake = |port| self.port_status(port).1 & state == PortSc::PORT_ENABLED;
        if (1..=self.n_ports).any(awake) {
            narf_time::sleep_ms(8).await;
        }
        let ours = core::mem::take(&mut *self.sleep.ports.lock());
        let mut resuming = Vec::new();
        for port in 1..=self.n_ports {
            let (value, moves) = ehci_resume_step(self.port_status(port).1, ours.contains(&port));
            self.write_port(port, value);
            if moves {
                resuming.push(port);
            }
        }
        if !resuming.is_empty() {
            narf_time::sleep_ms(RESUME_SIGNAL_MS).await;
            for &port in &resuming {
                let end = PortSc::RWC_MASK | PortSc::SUSPEND | PortSc::FORCE_PORT_RESUME;
                self.write_port(port, self.port_status(port).1 & !end);
            }
            narf_time::sleep_ms(RESUME_RECOVERY_MS).await;
        }
        self.regs
            .write32(self.op(op_regs::USBINTR), EHCI_INTERRUPTS);
        self.regs.write32(self.op(op_regs::USBCMD), EHCI_COMMAND);
        true
    }

    /// `ehci_handover_companion_ports`: a controller that starts anew takes all
    /// `ports`. A reset gives them back to the companion, whose devices could
    /// not go on without it.
    async fn ehci_hand_over(&self, ports: &[u8]) {
        for &port in ports {
            if self.port_powered(port) == Some(false) {
                self.set_port_power(port, true);
            }
        }
        // The connections take some time to appear.
        narf_time::sleep_ms(20).await;
        for &port in ports {
            if self.companion_owns(port) {
                continue;
            }
            if let PortOutcome::Speed(_) = self.ehci_port_reset(port).await {
                // Another device, which the supervisor enumerates.
                self.disable_port(port);
            }
        }
    }

    /// `ehci_adjust_port_wakeup_flags`: only a controller that `wakes` the
    /// system keeps the wake bits of its ports.
    fn ehci_set_wake(&self, wakes: bool) {
        use ehci::PortSc;
        if !self.sleep.hub_wakes.load(Ordering::SeqCst) {
            return;
        }
        for port in 1..=self.n_ports {
            let status = self.port_status(port).1;
            let quiet = status & !(PortSc::RWC_MASK | PortSc::WAKE_MASK);
            let bits = if wakes { ehci_wake_bits(status) } else { 0 };
            self.write_port(port, quiet | bits);
        }
    }

    /// `ehci_zx_wakeup_clear`.
    fn ehci_clear_kept_wake(&self) {
        use ehci::PortSc;
        const PORT: u8 = 5;
        let Some((device, cap)) = &self.function else {
            return;
        };
        let revision = narf_bus::pci::read_config8(cap, device, 0x08).unwrap_or(0);
        if self.n_ports < PORT || !keeps_wake_signal(&device.id, revision) {
            return;
        }
        let status = self.port_status(PORT).1 & !PortSc::TEST_MASK;
        self.write_port(PORT, status | PortSc::TEST_FORCE_ENABLE);
        delay_ms(1);
        self.write_port(PORT, self.port_status(PORT).1 & !PortSc::TEST_MASK);
        delay_ms(1);
        self.write_port(
            PORT,
            self.port_status(PORT).1 | PortSc::CONNECT_STATUS_CHANGE,
        );
    }

    /// `ehci_resume`. Whether the controller kept its state.
    fn ehci_leave_d3(&self) -> bool {
        self.ehci_clear_kept_wake();
        // FLAG_CF: a reset clears it.
        if self.regs.read32(self.op(op_regs::CONFIGFLAG)) != 1 {
            return false;
        }
        self.ehci_set_wake(true);
        self.regs
            .write32(self.op(op_regs::USBINTR), self.ehci_sleep_interrupts());
        true
    }

    /// `ehci_silence_controller`: all ports go off, as some firmware takes an armed
    /// one for a wakeup, and then to the companions, for the firmware.
    fn ehci_silence(&self) {
        use ehci::{PortSc, UsbCmd};
        self.regs.write32(self.op(op_regs::USBINTR), 0);
        let on = UsbCmd::RUN_STOP | UsbCmd::INTERRUPT_ON_ASYNC_ADVANCE_DOORBELL;
        let command = self.regs.read32(self.op(op_regs::USBCMD));
        self.regs.write32(self.op(op_regs::USBCMD), command & !on);
        let _ = wait_until(EHCI_HALT_MS, || self.halted());
        for port in (1..=self.n_ports).rev() {
            let status = self.port_status(port).1;
            self.write_port(port, status & !(PortSc::RWC_MASK | PortSc::PORT_POWER));
            self.write_port(port, PortSc::RWC_MASK);
        }
        self.regs.write32(self.op(op_regs::CONFIGFLAG), 0);
        // The write has to arrive.
        let _ = self.regs.read32(self.op(op_regs::CONFIGFLAG));
    }

    // ── OHCI ────────────────────────────────────────────────────────

    /// `ohci_shutdown`: a reset, after which the controller is suspended.
    fn ohci_shut_down(&self) {
        use ohci::regs;
        self.ohci_write(regs::HC_INTERRUPT_DISABLE, u32::MAX);
        let interval = self.regs.read32(regs::HC_FM_INTERVAL as u64);
        self.ohci_write(regs::HC_COMMAND_STATUS, OHCI_HCR);
        // The write has to arrive.
        let _ = self.regs.read32(regs::HC_COMMAND_STATUS as u64);
        narf_scheduler::responsive_spin_until(|| false, Deadline::after_us(10));
        self.ohci_write(regs::HC_FM_INTERVAL, interval);
    }

    fn ohci_write(&self, register: usize, value: u32) {
        self.regs.write32(register as u64, value);
    }

    fn ohci_stop_lists(&self) {
        let control = self.hc_control().0 & !(OHCI_LISTS | HcControl::ISOCH_ENABLE);
        self.ohci_write(ohci::regs::HC_CONTROL, control);
    }

    fn ohci_start_lists(&self) {
        let control = self.hc_control().0 | OHCI_LISTS;
        self.ohci_write(ohci::regs::HC_CONTROL, control);
        self.ohci_write(ohci::regs::HC_COMMAND_STATUS, OHCI_LISTS_FILLED);
    }

    /// `ohci_rh_suspend`.
    async fn ohci_bus_suspend(&self, hub_wakes: bool) -> bool {
        use ohci::{intr, regs};
        let interval = self.regs.read32(regs::HC_FM_INTERVAL as u64);
        self.sleep.frame_interval.store(interval, Ordering::SeqCst);
        self.ohci_stop_lists();
        narf_time::sleep_ms(OHCI_DRAIN_MS).await;
        if self.pci_id().is_some_and(suspends_ports_first) {
            for port in 1..=self.n_ports {
                let state =
                    HcRhPortStatus::PORT_ENABLE_STATUS | HcRhPortStatus::PORT_SUSPEND_STATUS;
                if self.port_status(port).1 & state == HcRhPortStatus::PORT_ENABLE_STATUS {
                    // SetPortSuspend.
                    self.write_port(port, HcRhPortStatus::PORT_SUSPEND_STATUS);
                }
            }
        }
        let mut control = self.hc_control().0;
        // ohci_pci_reset: the PCI function can wake the system.
        if self
            .function
            .as_ref()
            .is_some_and(|(device, _)| narf_bus::wakeup::device_can_wakeup(device))
        {
            control |= HcControl::REMOTE_WAKEUP_CONNECTED;
        }
        let wake = intr::ROOT_HUB_STATUS_CHANGE | intr::RESUME_DETECTED;
        if hub_wakes {
            control |= HcControl::REMOTE_WAKEUP_ENABLE;
            self.ohci_write(regs::HC_INTERRUPT_ENABLE, wake);
        } else {
            control &= !HcControl::REMOTE_WAKEUP_ENABLE;
            self.ohci_write(regs::HC_INTERRUPT_DISABLE, wake);
        }
        self.ohci_write(
            regs::HC_CONTROL,
            HcControl(control).with_hcfs(Hcfs::Suspend).0,
        );
        // No resume until the devices have suspended.
        narf_time::sleep_ms(5).await;
        self.reap();
        true
    }

    /// `ohci_rh_resume`.
    async fn ohci_bus_resume(&self) -> bool {
        use ohci::regs;
        let control = self.hc_control();
        if !ohci_kept(control.0) {
            return false;
        }
        if control.hcfs() == Hcfs::Suspend {
            self.ohci_write(regs::HC_CONTROL, control.with_hcfs(Hcfs::Resume).0);
        }
        narf_time::sleep_ms(OHCI_RESUME_MS).await;
        if self.hc_control().hcfs() != Hcfs::Resume {
            return false;
        }
        for register in [
            regs::HC_CONTROL_HEAD_ED,
            regs::HC_CONTROL_CURRENT_ED,
            regs::HC_BULK_HEAD_ED,
            regs::HC_BULK_CURRENT_ED,
            regs::HC_PERIOD_CURRENT_ED,
        ] {
            self.ohci_write(register, 0);
        }
        self.ohci_write(regs::HC_HCCA, self.inner.lock().arena.base());
        self.ohci_set_timing();
        self.ohci_write(regs::HC_INTERRUPT_ENABLE, OHCI_INTERRUPTS);
        let running = HcControl(0).with_hcfs(Hcfs::Operational).0;
        self.ohci_write(regs::HC_CONTROL, running);
        narf_time::sleep_ms(3).await;
        let wired = control.0 & HcControl::REMOTE_WAKEUP_CONNECTED;
        self.ohci_write(regs::HC_CONTROL, running | wired);
        narf_time::sleep_ms(RESUME_RECOVERY_MS).await;
        // The heads of the lists.
        self.rebuild_schedules(&mut self.inner.lock());
        self.ohci_start_lists();
        true
    }

    /// `periodic_reinit`: D3 may change the length of a frame.
    fn ohci_set_timing(&self) {
        use ohci::regs;
        let interval = self.sleep.frame_interval.load(Ordering::SeqCst);
        // The controller takes a new length when the toggle changes.
        let toggle = !self.regs.read32(regs::HC_FM_INTERVAL as u64) & OHCI_FIT;
        self.ohci_write(regs::HC_FM_INTERVAL, interval & !OHCI_FIT | toggle);
        let frame = interval & 0x3FFF;
        self.ohci_write(regs::HC_PERIODIC_START, frame * 9 / 10);
        self.ohci_write(regs::HC_LS_THRESHOLD, 0x628);
    }

    /// `ohci_resume`. Whether the controller kept its state.
    fn ohci_leave_d3(&self) -> bool {
        use ohci::{intr, regs};
        if !ohci_kept(self.hc_control().0) {
            return false;
        }
        for port in 1..=self.n_ports {
            // SetPortPower.
            self.write_port(port, HcRhPortStatus::PORT_POWER_STATUS);
        }
        self.ohci_write(regs::HC_INTERRUPT_ENABLE, intr::MASTER_INTERRUPT_ENABLE);
        delay_ms(20);
        true
    }

    // ── UHCI ────────────────────────────────────────────────────────

    fn uhci_write(&self, register: usize, value: u16) {
        self.regs.write16(register as u64, value);
    }

    fn set_config16(&self, offset: u16, value: u16) {
        if let Some((device, cap)) = &self.function {
            let _ = narf_bus::pci::write_config16(cap, device, offset, value);
        }
    }

    /// Which ports wake the system beside PME, on a controller by Intel.
    fn set_intel_wake(&self, ports: u8) {
        if let Some((device, cap)) = &self.function {
            if device.id.vendor == VENDOR_INTEL {
                let _ = narf_bus::pci::write_config8(cap, device, USBRES_INTEL, ports);
            }
        }
    }

    /// `suspend_rh`, up to the wait for the halt.
    fn uhci_stop(&self, wakes: bool) {
        use uhci::regs;
        let (interrupts, suspend) = if wakes {
            (UHCI_INTR_RESUME, UhciCmd::ENTER_GLOBAL_SUSPEND)
        } else {
            (0, 0)
        };
        self.uhci_write(regs::USBINTR, interrupts);
        self.uhci_write(regs::USBCMD, UhciCmd::CONFIGURE_FLAG | suspend);
    }

    async fn uhci_bus_suspend(&self, hub_wakes: bool) -> bool {
        let ports: Vec<u16> = (1..=self.n_ports)
            .map(|port| self.port_status(port).1 as u16)
            .collect();
        let vendor = self.pci_id().map_or(0, |id| id.vendor);
        self.uhci_stop(uhci_wakes(vendor, is_asus_a7v8x(), &ports, hub_wakes));
        if !settles(STATE_MS, || self.halted()).await {
            return false;
        }
        self.reap();
        true
    }

    /// `wakeup_rh`: signal a resume on the whole bus.
    fn uhci_signal_resume(&self) {
        use uhci::regs;
        let command = self.regs.read16(regs::USBCMD as u64);
        let suspend = command & UhciCmd::ENTER_GLOBAL_SUSPEND;
        self.uhci_write(
            regs::USBCMD,
            UhciCmd::FORCE_GLOBAL_RESUME | UhciCmd::CONFIGURE_FLAG | suspend,
        );
    }

    async fn uhci_bus_resume(&self) -> bool {
        self.uhci_signal_resume();
        narf_time::sleep_ms(UHCI_RESUME_MS).await;
        // The end of the signal takes some microseconds.
        self.uhci_write(uhci::regs::USBCMD, UhciCmd::CONFIGURE_FLAG);
        narf_time::sleep_ms(1).await;
        self.uhci_run();
        narf_time::sleep_ms(RESUME_RECOVERY_MS).await;
        !self.halted()
    }

    /// `uhci_reset_hc` and `finish_reset`.
    fn uhci_reset(&self) {
        use uhci::regs;
        self.set_config16(USBLEGSUP, USBLEGSUP_RWC);
        self.uhci_write(regs::USBCMD, UhciCmd::HOST_CONTROLLER_RESET);
        delay_ms(1);
        self.uhci_write(regs::USBINTR, 0);
        self.uhci_write(regs::USBCMD, 0);
        for port in 1..=self.n_ports {
            self.write_port(port, 0);
        }
    }

    /// `uhci_pci_suspend`.
    fn uhci_enter_d3(&self, wakes: bool) {
        if let Some((device, cap)) = &self.function {
            let found = narf_bus::pci::read_config16(cap, device, USBLEGSUP).unwrap_or(0);
            self.sleep
                .legacy_support
                .store(found & !USBLEGSUP_RWC, Ordering::SeqCst);
        }
        // No interrupts from here on.
        self.set_config16(USBLEGSUP, 0);
        if wakes {
            self.set_intel_wake(USBRES_BOTH_PORTS);
        }
    }

    /// `uhci_pci_resume`. Whether the controller kept its state: the firmware
    /// may have used it for a keyboard.
    fn uhci_leave_d3(&self) -> bool {
        use uhci::regs;
        let legacy_support = self.function.as_ref().map_or(0, |(device, cap)| {
            narf_bus::pci::read_config16(cap, device, USBLEGSUP).unwrap_or(u16::MAX)
        });
        let kept = uhci_kept(
            legacy_support,
            self.regs.read16(regs::USBCMD as u64),
            self.regs.read16(regs::USBINTR as u64),
        );
        if !kept {
            self.uhci_reset();
        }
        self.uhci_configure();
        self.set_config16(USBLEGSUP, self.sleep.legacy_support.load(Ordering::SeqCst));
        self.set_intel_wake(0);
        kept
    }

    // ── The controller in the device phase ──────────────────────────

    /// `suspend_common`. `wakes` when the controller may wake the system.
    fn suspend_controller(&self, wakes: bool) -> Result<(), DevicePmError> {
        // check_root_hub_suspended.
        if !self.sleep.bus_suspended.load(Ordering::SeqCst) {
            return Err(DevicePmError::Busy);
        }
        let works = !self.sleep.lost.load(Ordering::SeqCst);
        match self.kind {
            Kind::Ehci => {
                if works && !wakes {
                    self.ehci_set_wake(false);
                }
                self.regs.write32(self.op(op_regs::USBINTR), 0);
            }
            Kind::Ohci => self.ohci_write(
                ohci::regs::HC_INTERRUPT_DISABLE,
                ohci::intr::MASTER_INTERRUPT_ENABLE,
            ),
            Kind::Uhci => self.uhci_enter_d3(works && wakes),
        }
        if works && wakes && self.wake_pending() {
            self.resume_controller();
            return Err(DevicePmError::Busy);
        }
        self.put_out_of_reach();
        Ok(())
    }

    fn put_out_of_reach(&self) {
        self.regs.asleep.store(true, Ordering::SeqCst);
        // Whoever was at the registers holds one of these (`synchronize_irq`).
        drop(CONTROLLERS.lock());
        drop(self.inner.lock());
    }

    /// `usb_hcd_pci_shutdown`, or `uhci_shutdown`, before a reboot, a power-off or
    /// a kexec. The controller does no DMA from here on, and nothing uses it again.
    pub(crate) fn shut_down(&self) {
        if self.regs.asleep() {
            return;
        }
        self.hold_supervisor();
        let _ = wait_until(STATE_MS, || self.sleep.users.load(Ordering::SeqCst) == HELD);
        match self.kind {
            Kind::Ehci => self.ehci_silence(),
            Kind::Ohci => self.ohci_shut_down(),
            // uhci_hc_died.
            Kind::Uhci => self.uhci_reset(),
        }
        self.put_out_of_reach();
        if self.kind != Kind::Uhci {
            // pci_disable_device.
            if let Some((device, cap)) = &self.function {
                let bus_master = narf_bus::pci::cmd::BUS_MASTER;
                let _ = narf_bus::pci::clear_command(cap, device, bus_master);
            }
        }
    }

    /// `resume_common`. Starting a controller that lost its state is left to
    /// [`Self::resume_bus`]: an EHCI controller takes ports from its
    /// companions, which have to be there first.
    fn resume_controller(&self) {
        self.regs.asleep.store(false, Ordering::SeqCst);
        let kept = match self.kind {
            Kind::Ehci => self.ehci_leave_d3(),
            Kind::Ohci => self.ohci_leave_d3(),
            Kind::Uhci => self.uhci_leave_d3(),
        };
        if !kept {
            self.sleep.lost.store(true, Ordering::SeqCst);
        }
    }

    /// Stop the transfers in a boot that restores an image, where nobody holds
    /// the controller. The bus does not suspend, except on UHCI, which has
    /// nothing less.
    fn pause(&self) -> Result<(), DevicePmError> {
        self.hold_supervisor();
        self.sleep.paused.store(true, Ordering::SeqCst);
        if self.halted() {
            return Ok(());
        }
        self.sleep.stopped.store(true, Ordering::SeqCst);
        let paused = match self.kind {
            Kind::Ehci => {
                self.ehci_stop_schedules();
                wait_until(STATE_MS, || self.ehci_schedules_stopped())
            }
            Kind::Ohci => {
                self.ohci_stop_lists();
                delay_ms(OHCI_DRAIN_MS);
                true
            }
            Kind::Uhci => {
                self.uhci_stop(true);
                wait_until(STATE_MS, || self.halted())
            }
        };
        if paused {
            return Ok(());
        }
        self.unpause();
        Err(DevicePmError::DriverError)
    }

    fn unpause(&self) {
        self.sleep.paused.store(false, Ordering::SeqCst);
        if self.sleep.stopped.swap(false, Ordering::SeqCst) {
            match self.kind {
                Kind::Ehci => self.regs.write32(self.op(op_regs::USBCMD), EHCI_COMMAND),
                Kind::Ohci => self.ohci_start_lists(),
                Kind::Uhci => {
                    self.uhci_signal_resume();
                    delay_ms(UHCI_RESUME_MS);
                    self.uhci_write(uhci::regs::USBCMD, UhciCmd::CONFIGURE_FLAG);
                    delay_ms(1);
                    self.uhci_run();
                    delay_ms(RESUME_RECOVERY_MS);
                }
            }
        }
        self.release();
    }

    /// The restored image finds a controller that the boot kernel used. The
    /// "usb-bus" hook starts it anew.
    fn restore(&self) {
        self.hold_supervisor();
        self.regs.asleep.store(false, Ordering::SeqCst);
        if self.kind == Kind::Uhci {
            self.uhci_reset();
        }
        self.sleep.lost.store(true, Ordering::SeqCst);
    }
}

/// Put the bus and the controller to sleep in the device phase of a
/// hibernation. After an error both are awake.
fn take_down(
    controller: &Arc<LegacyController>,
    bus_wakes: bool,
    wakes: bool,
) -> Result<(), DevicePmError> {
    let result =
        narf_scheduler::block_on_spin(Box::pin(go_down(controller, bus_wakes))).and_then(|armed| {
            keep_armed(controller.id, armed);
            controller.suspend_controller(wakes)
        });
    if result.is_err() {
        bring_up(controller);
    }
    result
}

/// The other way round. The controller stays held. The end of the sleep looks
/// after devices that lost their state ([`resume_all`]): their supervisor does
/// not run here.
fn bring_up(controller: &Arc<LegacyController>) {
    if controller.regs.asleep.load(Ordering::SeqCst) {
        controller.resume_controller();
    }
    let armed = take_armed(controller.id);
    narf_scheduler::block_on_spin(Box::pin(resume(controller, &armed)));
}

/// `usb_hcd_pci_pm_ops` over one controller.
struct ControllerPm {
    controller: Arc<LegacyController>,
    device: BusDevice,
}

impl DevicePmOps for ControllerPm {
    fn suspend(&self) -> Result<(), DevicePmError> {
        self.controller
            .suspend_controller(narf_bus::wakeup::device_may_wakeup(&self.device))
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        self.controller.resume_controller();
        Ok(())
    }
    /// `hcd_pci_freeze`: nothing wakes the system during the snapshot.
    fn freeze(&self) -> Result<(), DevicePmError> {
        if self.controller.sleep.held() {
            take_down(&self.controller, false, false)
        } else {
            self.controller.pause()
        }
    }
    fn thaw(&self) -> Result<(), DevicePmError> {
        if self.controller.sleep.paused.load(Ordering::SeqCst) {
            self.controller.unpause();
        } else {
            bring_up(&self.controller);
        }
        Ok(())
    }
    /// `hcd_pci_suspend`: a device or a port may wake the machine from S4.
    fn poweroff(&self) -> Result<(), DevicePmError> {
        if self.controller.sleep.held() {
            let wakes = narf_bus::wakeup::device_may_wakeup(&self.device);
            take_down(&self.controller, true, wakes)?;
        } else {
            self.controller.pause()?;
        }
        self.controller
            .sleep
            .powered_off
            .store(true, Ordering::SeqCst);
        Ok(())
    }
    /// In the restored image, or after a power-off that failed, which left the
    /// controller as [`Self::poweroff`] did.
    fn restore(&self) -> Result<(), DevicePmError> {
        if self
            .controller
            .sleep
            .powered_off
            .swap(false, Ordering::SeqCst)
        {
            return self.thaw();
        }
        self.controller.restore();
        Ok(())
    }
}

/// Register the controller's system sleep, below which the PCI layer uses D3.
/// The controller may wake the system from there by default
/// (`usb_hcd_pci_probe`: `device_wakeup_enable`).
pub(super) fn register_pm(
    controller: &Arc<LegacyController>,
    device: &BusDevice,
    cap: &Cap<BusDeviceCap, Write>,
) {
    let pci = narf_power::pci_pm::PciDevPm::new(*cap, *device);
    if controller.kind == Kind::Uhci && device.id.vendor == VENDOR_INTEL {
        // It wakes the system without PME.
        let _ = narf_bus::wakeup::device_set_wakeup_capable(cap, device, true);
    }
    // A function that cannot wake is no error.
    let _ = narf_bus::wakeup::device_set_wakeup_enable(cap, device, true);
    let pm = TcbArc::new(ControllerPm {
        controller: controller.clone(),
        device: *device,
    });
    let name = alloc::format!("{}{}", controller.kind.name(), controller.id);
    narf_power::pci_pm::register_pci_driver_pm(&name, pci, pm);
}

// ── The devices ─────────────────────────────────────────────────────

fn device_in(controller: &Arc<LegacyController>, slot: u8) -> Option<USBDevice> {
    let (port, speed) = controller.device_info(slot)?;
    Some(USBDevice::new_legacy(controller.clone(), slot, port, speed))
}

/// `usb_enable_remote_wakeup` and `usb_disable_remote_wakeup`. Whether the
/// device took it.
async fn set_remote_wakeup(controller: &Arc<LegacyController>, device: &Sleeper, on: bool) -> bool {
    let Some(usb) = device_in(controller, device.slot) else {
        return false;
    };
    let setup = control::remote_wakeup(false, on);
    usb.control_out(
        setup.bm_request_type,
        setup.b_request,
        setup.w_value,
        setup.w_index,
        &[],
    )
    .await
    .is_ok()
}

/// SET_FEATURE or CLEAR_FEATURE for port `port` of the hub in `slot`.
async fn port_feature(
    controller: &Arc<LegacyController>,
    (slot, port): (u8, u8),
    request: u8,
    feature: u16,
) -> bool {
    let Some(usb) = device_in(controller, slot) else {
        return false;
    };
    usb.control_out(
        hub::RT_HOST_TO_DEV_CLASS_OTHER,
        request,
        feature,
        u16::from(port),
        &[],
    )
    .await
    .is_ok()
}

/// Whether a device ended the suspend of port `port` of the hub in `slot`.
async fn port_woke(controller: &Arc<LegacyController>, (slot, port): (u8, u8)) -> bool {
    let Some(usb) = device_in(controller, slot) else {
        return false;
    };
    let mut status = [0u8; 4];
    let read = usb
        .control_in(
            hub::RT_DEV_TO_HOST_CLASS_OTHER,
            hub::REQ_GET_STATUS,
            0,
            u16::from(port),
            &mut status,
        )
        .await;
    read == Ok(4) && attach::suspend_change_set(u32::from_le_bytes(status))
}

/// `usb_port_suspend` for the devices that may wake the system, and
/// `usb_port_disable` for those that end every sleep. The other devices follow
/// their root port.
async fn arm(controller: &Arc<LegacyController>, wakes: bool) -> Armed {
    let mut armed = Armed::default();
    let devices = if wakes {
        usb_power::wakeup_devices(controller.id)
    } else {
        Vec::new()
    };
    for device in devices {
        // A device that refuses does not prevent the suspend.
        if set_remote_wakeup(controller, &device, true).await {
            armed.devices.push(device);
        }
    }
    for device in usb_power::devices_to_cut_off(controller.id) {
        // It gets a reset at the resume.
        match device.hub_port {
            Some(at) => {
                port_feature(controller, at, hub::REQ_CLEAR_FEATURE, hub::PORT_ENABLE).await;
            }
            None => controller.disable_port(device.root_port),
        }
    }
    let slots: Vec<u8> = armed.devices.iter().map(|device| device.slot).collect();
    for at in ports_above(&slots, |slot| usb_power::hub_port_of(controller.id, slot)) {
        if port_feature(controller, at, hub::REQ_SET_FEATURE, hub::PORT_SUSPEND).await {
            armed.ports.push(at);
            narf_time::sleep_ms(PORT_SUSPEND_MS).await;
        }
    }
    armed
}

/// `usb_port_resume` and `finish_port_resume` for what [`arm`] did. The
/// supervisor finds out if a device is gone.
async fn disarm(controller: &Arc<LegacyController>, armed: &Armed) {
    for &at in armed.ports.iter().rev() {
        if port_woke(controller, at).await {
            usb_power::hub_port_woke(controller.id, at.0, at.1);
        }
        if port_feature(controller, at, hub::REQ_CLEAR_FEATURE, hub::PORT_SUSPEND).await {
            port_feature(controller, at, hub::REQ_CLEAR_FEATURE, hub::C_PORT_SUSPEND).await;
            narf_time::sleep_ms(PORT_RESUME_MS).await;
        }
    }
    for device in &armed.devices {
        set_remote_wakeup(controller, device, false).await;
    }
}

/// Hold `controller` for a hibernation: its supervisor starts nothing new.
pub(crate) async fn hold_for_image(
    controller: &Arc<LegacyController>,
) -> Result<(), DevicePmError> {
    controller.hold_supervisor();
    if controller.sleep.drained().await {
        return Ok(());
    }
    controller.release();
    Err(DevicePmError::Busy)
}

/// Put the bus of `controller` to sleep. After an error it is awake.
pub(crate) async fn suspend(controller: &Arc<LegacyController>) -> Result<Armed, DevicePmError> {
    hold_for_image(controller).await?;
    let result = go_down(controller, true).await;
    if result.is_err() {
        persist(core::slice::from_ref(controller)).await;
        controller.release();
    }
    result
}

/// The same for a controller that is held, which it stays.
async fn go_down(controller: &Arc<LegacyController>, wakes: bool) -> Result<Armed, DevicePmError> {
    let armed = if controller.halted() {
        Armed::default()
    } else {
        arm(controller, wakes).await
    };
    if let Err(error) = controller.suspend_bus(wakes).await {
        resume(controller, &armed).await;
        return Err(error);
    }
    Ok(armed)
}

async fn resume(controller: &Arc<LegacyController>, armed: &Armed) {
    if controller.resume_bus().await {
        disarm(controller, armed).await;
    }
}

/// `persist_enabled_on_companion`: whether a device of a companion may go on
/// after it lost its power.
fn companion_device_persists() -> bool {
    let mut companions = controllers();
    companions.retain(|controller| controller.kind != Kind::Ehci);
    usbdev::all().iter().any(|dev| {
        companions.iter().any(|c| c.id == dev.controller)
            && dev.class_triple().0 != usb_power::DEV_CLASS_HUB
            && usb_power::persist_enabled(dev)
    })
}

/// Have the supervisors of the held controllers look after the devices that
/// lost their state. The class drivers resume next, and must not find such a
/// device.
async fn persist(held: &[Arc<LegacyController>]) {
    let devices = usbdev::all();
    let has_devices = |c: &&Arc<LegacyController>| devices.iter().any(|d| d.controller == c.id);
    let asked: Vec<&Arc<LegacyController>> = held.iter().filter(has_devices).collect();
    for controller in &asked {
        controller
            .sleep
            .users
            .fetch_or(PERSIST_ASKED, Ordering::SeqCst);
        controller.kick();
    }
    let done = |c: &Arc<LegacyController>| {
        c.sleep.users.load(Ordering::SeqCst) & (PERSIST_ASKED | PERSISTING) == 0
    };
    settles(PERSIST_MS, || asked.iter().all(|c| done(c))).await;
}

/// Wake every bus that sleeps, and let go of the controllers. An EHCI
/// controller comes after its companions (`ehci_wait_for_companions`): one that
/// starts anew takes all ports first.
pub(crate) async fn resume_all() {
    let mut held = controllers();
    held.retain(|controller| controller.sleep.held());
    held.sort_by_key(|controller| controller.kind == Kind::Ehci);
    for controller in &held {
        resume(controller, &take_armed(controller.id)).await;
    }
    // Once each port is with the controller that has it.
    persist(&held).await;
    for controller in &held {
        crate::usbfs::notify_resume(controller.id, None);
        controller.release();
    }
}

#[cfg(feature = "kernel-test")]
#[path = "legacy_sleep_tests.rs"]
mod tests;
