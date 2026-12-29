// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/host/xhci.c (GPL-2.0): xhci_suspend, xhci_resume,
//   xhci_save_registers, xhci_restore_registers, xhci_disable_hub_port_wake.
// - drivers/usb/host/xhci-hub.c (GPL-2.0): xhci_bus_suspend,
//   xhci_bus_resume, xhci_stop_device, xhci_ring_device.
// - drivers/usb/host/xhci-pci.c (GPL-2.0): xhci_pci_suspend,
//   xhci_pci_resume, xhci_pci_poweroff_late.
// - drivers/usb/core/hcd-pci.c (GPL-2.0+): usb_hcd_pci_pm_ops.
//   Original authors: Sarah Sharp; Mathias Nyman; David Brownell
// Linux kernel credits: see LICENSES.md.

//! System sleep of one controller.
//!
//! The bus sleeps first, in the asynchronous phase
//! (`Xhci::suspend_bus`, Linux `xhci_bus_suspend`): no new command or
//! control transfer starts, the endpoints stop with their transfers still
//! queued, and the enabled ports go to U3. The controller follows with its
//! PCI function ([`ControllerPm`], Linux `xhci_suspend`): it halts and saves
//! its state, and the PCI layer puts it into D3 with PME armed.
//!
//! The resume runs the other way. A controller that kept its state goes on
//! where it stopped. One that lost it is reset, and the devices behind it
//! are set up again (Linux `xhci_resume` with `reset_registers`).
//!
//! Around a hibernation image the bus sleeps and wakes with its controller, in
//! the callbacks of the device phase (`hcd_pci_freeze`, `hcd_pci_poweroff`).
//! The asynchronous phase only holds the controller, and in between the disks
//! run, since the image may go to one of them.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll};

use narf_bus::{BusDevice, MmioRegion};
use narf_lib::readiness::WaitQueue;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::device_pm::{DevicePmError, DevicePmOps};
use narf_power::pci_pm::PciDevPm;
use narf_time::Deadline;

use super::op::{self, PortLinkState, PortStatus};
use super::quirks::{self, Quirks};
use super::{
    bulk_owner, Xhci, XhciError, CTRL_TR_TRBS, DCI_CONTROL_EP, IR_BASE_OFF, IR_ERDP_HI, IR_ERDP_LO,
    IR_ERSTBA_HI, IR_ERSTBA_LO, IR_ERSTSZ, IR_IMAN, IR_IMOD, TRB_CYCLE_BIT,
    TRB_TYPE_SET_TR_DEQUEUE_CMD, TRB_TYPE_SHIFT, TRB_TYPE_STOP_ENDPOINT_CMD,
    TRB_TYPE_TRANSFER_EVENT,
};
use crate::system_sleep;

/// `XHCI_MAX_HALT_USEC * 2`: how long the controller may take to halt.
const HALT_MS: u64 = 64;
/// The same with `XHCI_SLOW_SUSPEND`.
const SLOW_HALT_MS: u64 = 640;
/// `xhci_suspend`: how long a state save may take.
const SAVE_MS: u64 = 20;
/// `xhci_resume`: a controller that lost power may be not ready for long.
const READY_MS: u64 = 10_000;
/// `xhci_resume`: some controllers take over 55 ms to restore.
const RESTORE_MS: u64 = 100;
/// `XHCI_RESET_SHORT_USEC`.
const RESET_MS: u64 = 250;
/// How long a shutdown waits for work in progress, and for a reset in progress.
const LAST_WORK_MS: u64 = 100; // linux: n/a (Linux takes xhci->lock)
const LAST_RESET_MS: u64 = 1000; // linux: n/a (Linux takes xhci->lock)
/// `xhci_resume`: how long the controller may take to run again.
const RUN_MS: u64 = 250;
/// `XHCI_PORT_POLLING_LFPS_TIME`, and how often it is waited out.
const POLLING_MS: u64 = 36;
const POLLING_WAITS: usize = 10;
/// `xhci_bus_suspend`: `usleep_range(5000, 10000)` once ports suspended.
const PORTS_SETTLE_MS: u64 = 10;
/// `USB_RESUME_TIMEOUT`: resume signalling on a USB 2 port.
const RESUME_SIGNAL_MS: u64 = 40;
/// `xhci_bus_resume`: how long a port may take to reach U0.
const PORT_U0_MS: u64 = 10;
/// `hcd_bus_resume`: TRSMRCY, before the first transfer after a resume.
const RESUME_RECOVERY_MS: u64 = 10;
/// How long work in progress may keep a suspend waiting. An enumeration
/// step has its own shorter limits.
const WORK_MS: u64 = 10_000; // linux: n/a (Linux freezes hub_wq, 20 s)

/// `SUSPEND_PORT_FOR_TRB(1)`: the endpoint stops for a port suspend.
const TRB_SUSPEND_PORT: u32 = 1 << 23;
/// Completion codes `COMP_STOPPED` to `COMP_STOPPED_SHORT_PACKET`.
const STOPPED: u8 = 26;
const STOPPED_SHORT_PACKET: u8 = 28;
/// `EP_STATE_DISABLED`, `EP_STATE_RUNNING`.
const EP_DISABLED: u8 = 0;
const EP_RUNNING: u8 = 1;

pub(super) const WAKE_BITS: u32 = op::PORTSC_WCE | op::PORTSC_WDE | op::PORTSC_WOE;

/// Set in [`Sleep::users`] while a suspend holds the controller.
const HELD: u32 = 1 << 31; // linux: n/a (narf's own count)
/// Event bit of [`Sleep::released`].
const RELEASED: u32 = 1; // linux: n/a (narf's own wait queue)

/// The transfer that Stop Endpoint interrupted, from its Stopped event.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct StoppedTransfer {
    slot: u8,
    dci: u8,
    trb: u64,
    /// Bytes not transferred.
    left: u32,
}

/// The sleep state of one controller.
pub(super) struct Sleep {
    /// Work in progress on the controller, and [`HELD`]. One word, so that
    /// a suspend and new work cannot miss each other.
    users: AtomicU32,
    /// Work that waits for the end of the suspend.
    released: WaitQueue,
    /// The controller is held, but the disks go on: it is awake for a
    /// hibernation image.
    disks_run: AtomicBool,
    /// The bus sleep may set wakeups up. Not for the snapshot of a
    /// hibernation (`choose_wakeup`).
    wakes: AtomicBool,
    /// The slot doorbells are shut: transfers queue without starting.
    doorbells_shut: IrqSafeSpinLock<bool>,
    /// Stopped events come from the suspend's own Stop Endpoint commands.
    stopping: AtomicBool,
    /// The slot and DCI that [`Xhci::pause_endpoint`] stops now.
    pausing: IrqSafeSpinLock<Option<(u8, u8)>>,
    interrupted: IrqSafeSpinLock<Option<StoppedTransfer>>,
    /// The bus is suspended (`HC_STATE_SUSPENDED`).
    bus_suspended: AtomicBool,
    /// Root ports that this suspend put into U3 (`bus_state->bus_suspended`).
    ports: IrqSafeSpinLock<Vec<u8>>,
    registers: IrqSafeSpinLock<Option<Saved>>,
    /// The registers are out of reach (`HCD_FLAG_HW_ACCESSIBLE` clear).
    asleep: AtomicBool,
    /// The controller has to be reset before its next use.
    lost: AtomicBool,
    /// The supervisor has yet to look for devices lost in the sleep.
    check_ports: AtomicBool,
    /// This kernel took the controller down to power the machine off. Not set
    /// in a hibernation image, which is taken before.
    powered_off: AtomicBool,
    /// The system goes down: nobody starts the controller again.
    retired: AtomicBool,
}

/// Work in progress on a controller; a suspend waits for its end.
pub(crate) struct User<'a>(&'a Sleep);

impl Drop for User<'_> {
    fn drop(&mut self) {
        self.0.users.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Waits until a suspend lets go of the controller. See [`Sleep::enter`].
pub(super) struct Enter<'a> {
    sleep: &'a Sleep,
    id: u64,
    joins: bool,
}

impl<'a> Future for Enter<'a> {
    type Output = User<'a>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<User<'a>> {
        let (sleep, joins) = (self.sleep, self.joins);
        let mut user = sleep.try_enter(joins);
        if user.is_none() {
            // Registered before the second try, so a release in between is
            // not missed.
            let _ = sleep.released.arm(self.id, RELEASED, cx.waker(), || {
                user = sleep.try_enter(joins);
                u32::from(user.is_some())
            });
        }
        user.map_or(Poll::Pending, Poll::Ready)
    }
}

impl Drop for Enter<'_> {
    fn drop(&mut self) {
        self.sleep.released.disarm(self.id);
    }
}

impl Sleep {
    pub(super) fn new() -> Self {
        Self {
            users: AtomicU32::new(0),
            released: WaitQueue::new(),
            disks_run: AtomicBool::new(false),
            wakes: AtomicBool::new(true),
            doorbells_shut: IrqSafeSpinLock::new(false),
            stopping: AtomicBool::new(false),
            pausing: IrqSafeSpinLock::new(None),
            interrupted: IrqSafeSpinLock::new(None),
            bus_suspended: AtomicBool::new(false),
            ports: IrqSafeSpinLock::new(Vec::new()),
            registers: IrqSafeSpinLock::new(None),
            asleep: AtomicBool::new(false),
            lost: AtomicBool::new(false),
            check_ports: AtomicBool::new(false),
            powered_off: AtomicBool::new(false),
            retired: AtomicBool::new(false),
        }
    }

    fn try_enter(&self, joins: bool) -> Option<User<'_>> {
        self.users
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |users| {
                let shut = if joins {
                    users == HELD && !self.disks_run.load(Ordering::SeqCst)
                } else {
                    users & HELD != 0
                };
                (!shut).then_some(users + 1)
            })
            .ok()
            .map(|_| User(self))
    }

    /// Start work on the controller; waits while a suspend holds it. Work
    /// that `joins` may also start while other work still runs, because it
    /// may be a step of that work, which has to end.
    pub(super) fn enter(&self, joins: bool) -> Enter<'_> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Enter {
            sleep: self,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            joins,
        }
    }

    fn hold(&self) {
        self.users.fetch_or(HELD, Ordering::SeqCst);
    }

    fn held(&self) -> bool {
        self.users.load(Ordering::SeqCst) & HELD != 0
    }

    fn let_disks_run(&self, on: bool) {
        self.disks_run.store(on, Ordering::SeqCst);
        if on {
            self.released.wake(RELEASED);
        }
    }

    fn release(&self) {
        self.disks_run.store(false, Ordering::SeqCst);
        self.users.fetch_and(!HELD, Ordering::SeqCst);
        self.released.wake(RELEASED);
    }

    /// Wait for the end of the work in progress on a held controller.
    async fn drained(&self, ms: u64) -> bool {
        let deadline = Deadline::after_ms(ms);
        while self.users.load(Ordering::SeqCst) != HELD {
            if deadline.expired() {
                return false;
            }
            narf_time::sleep_ms(1).await;
        }
        true
    }

    /// Run `ring` unless the doorbells are shut. A shut doorbell is rung
    /// by the resume.
    pub(super) fn ring(&self, ring: impl FnOnce()) {
        let shut = self.doorbells_shut.lock();
        if !*shut {
            ring();
        }
    }

    pub(super) fn retired(&self) -> bool {
        self.retired.load(Ordering::SeqCst)
    }

    pub(super) fn asleep(&self) -> bool {
        self.asleep.load(Ordering::SeqCst)
    }

    /// Whether `event` only says that the suspend stopped an endpoint. The
    /// transfer stays queued, so its owner must not see the event.
    pub(super) fn take_stopped(&self, event: &[u32; 4]) -> bool {
        let code = (event[2] >> 24) as u8;
        let (slot, dci) = ((event[3] >> 24) as u8, ((event[3] >> 16) & 31) as u8);
        if !self.stopping.load(Ordering::SeqCst) && *self.pausing.lock() != Some((slot, dci))
            || (event[3] >> TRB_TYPE_SHIFT) & 0x3f != TRB_TYPE_TRANSFER_EVENT
            || !(STOPPED..=STOPPED_SHORT_PACKET).contains(&code)
        {
            return false;
        }
        if code == STOPPED {
            self.interrupted.lock().get_or_insert(StoppedTransfer {
                slot,
                dci,
                trb: (u64::from(event[0]) | u64::from(event[1]) << 32) & !15,
                left: event[2] & 0xff_ffff,
            });
        }
        true
    }
}

/// A 32-bit register: operational, of interrupter 0, or at an offset from
/// the start of the register window.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Reg {
    Op(u64),
    Ir0(u64),
    Window(u64),
}

pub(super) const USBCMD: Reg = Reg::Op(op::OP_USBCMD);
pub(super) const USBSTS: Reg = Reg::Op(op::OP_USBSTS);

/// `struct s3_save`, in the order of `xhci_restore_registers`.
const SAVED: [Reg; 12] = [
    USBCMD,
    Reg::Op(op::OP_DNCTRL),
    Reg::Op(op::OP_DCBAAP),
    Reg::Op(op::OP_DCBAAP + 4),
    Reg::Op(op::OP_CONFIG),
    Reg::Ir0(IR_ERSTSZ),
    Reg::Ir0(IR_ERSTBA_LO),
    Reg::Ir0(IR_ERSTBA_HI),
    Reg::Ir0(IR_ERDP_LO),
    Reg::Ir0(IR_ERDP_HI),
    Reg::Ir0(IR_IMAN),
    Reg::Ir0(IR_IMOD),
];

/// The registers that a controller does not keep in D3.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct Saved {
    values: [u32; SAVED.len()],
    /// The controller finished its own save (`!broken_suspend`).
    complete: bool,
}

/// What a restore found.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Restored {
    /// The controller runs with its old state.
    Kept,
    /// The controller has lost its state and needs a reset.
    Lost,
    /// The controller did not answer in time.
    Stuck,
}

/// Register access of the suspend and the resume.
pub(super) trait Regs {
    fn read(&self, reg: Reg) -> u32;
    fn write(&self, reg: Reg, value: u32);
    /// `xhci_handshake`: wait up to `ms` for `reg & mask == want`.
    fn wait(&self, reg: Reg, mask: u32, want: u32, ms: u64) -> bool;
}

/// `xhci_suspend` step 2: clear Run/Stop and wait for the halt.
pub(super) fn halt<R: Regs>(regs: &R, quirks: Quirks) -> bool {
    let ms = if quirks.slow_halt {
        SLOW_HALT_MS
    } else {
        HALT_MS
    };
    regs.write(USBCMD, regs.read(USBCMD) & !op::USBCMD_RS);
    regs.wait(USBSTS, op::USBSTS_HCH, op::USBSTS_HCH, ms)
}

/// `xhci_shutdown`: the controller stops and signals nothing more. The reset is
/// for the models that would wake the machine or slow its next boot.
pub(super) fn shut_down<R: Regs>(regs: &R, quirks: Quirks) {
    let on = op::USBCMD_RS | op::USBCMD_INTE | op::USBCMD_HSEE | op::USBCMD_EWE;
    regs.write(USBCMD, regs.read(USBCMD) & !on);
    let halted = regs.wait(USBSTS, op::USBSTS_HCH, op::USBSTS_HCH, quirks::MAX_HALT_MS);
    let resets = quirks.spurious_wakeup || quirks.no_u3_at_boot;
    // A controller that is gone reads as all ones.
    if !resets || !halted || regs.read(USBSTS) == u32::MAX {
        return;
    }
    regs.write(USBCMD, regs.read(USBCMD) | op::USBCMD_HCRST);
    // XHCI_INTEL_HOST, which all of them are: no access for 1 ms.
    let _ = narf_scheduler::responsive_spin_until(|| false, Deadline::after_ms(1));
    if regs.wait(USBCMD, op::USBCMD_HCRST, 0, RESET_MS) {
        let _ = regs.wait(USBSTS, op::USBSTS_CNR, 0, RESET_MS);
    }
}

/// `xhci_suspend` steps 3 and 4: keep the registers and have the controller
/// save its own state. `None` when the save failed.
pub(super) fn save<R: Regs>(regs: &R, quirks: Quirks) -> Option<Saved> {
    let values = SAVED.map(|reg| regs.read(reg));
    regs.write(USBCMD, regs.read(USBCMD) | op::USBCMD_CSS);
    let complete = regs.wait(USBSTS, op::USBSTS_SSS, 0, SAVE_MS);
    let failed = regs.read(USBSTS) & (op::USBSTS_SRE | op::USBSTS_HCE) != 0;
    if !complete && (!quirks.save_may_hang || failed) {
        return None;
    }
    Some(Saved { values, complete })
}

/// `xhci_resume`, the way without a reset. `command_ring` is the emptied
/// command ring with its cycle bit.
pub(super) fn restore<R: Regs>(regs: &R, saved: &Saved, command_ring: u64) -> Restored {
    if !regs.wait(USBSTS, op::USBSTS_CNR, 0, READY_MS) {
        return Restored::Stuck;
    }
    for (reg, value) in SAVED.into_iter().zip(saved.values) {
        regs.write(reg, value);
    }
    regs.write(Reg::Op(op::OP_CRCR), command_ring as u32);
    regs.write(Reg::Op(op::OP_CRCR + 4), (command_ring >> 32) as u32);
    regs.write(USBCMD, regs.read(USBCMD) | op::USBCMD_CRS);
    if !regs.wait(USBSTS, op::USBSTS_RSS, 0, RESTORE_MS) {
        return Restored::Stuck;
    }
    if regs.read(USBSTS) & (op::USBSTS_SRE | op::USBSTS_HCE) != 0 {
        return Restored::Lost;
    }
    regs.write(USBCMD, regs.read(USBCMD) | op::USBCMD_RS);
    if regs.wait(USBSTS, op::USBSTS_HCH, 0, RUN_MS) {
        Restored::Kept
    } else {
        Restored::Stuck
    }
}

/// One port's part in a bus suspend or resume.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct PortStep {
    /// The PORTSC value to write, if any.
    pub(super) write: Option<u32>,
    /// The port changes its link state.
    pub(super) moves: bool,
}

/// The change bits that `xhci_hub_status_data` reports.
const CHANGES: u32 = op::PORTSC_CSC
    | op::PORTSC_PEC
    | op::PORTSC_OCC
    | op::PORTSC_PLC
    | op::PORTSC_WRC
    | op::PORTSC_CEC;

/// `HCD_WAKEUP_PENDING`: a port asks for the wake right now. A device does so
/// with the resume signal, and the port itself with a change if its root hub
/// may wake the system.
pub(super) fn wake_pending(portsc: u32, hub_wakes: bool) -> bool {
    link(portsc) == Some(PortLinkState::Resume) || hub_wakes && portsc & CHANGES != 0
}

/// `xhci_port_state_to_neutral`.
pub(super) fn neutral(portsc: u32) -> u32 {
    PortStatus::clear_changes_value(portsc, 0) & !(op::PORTSC_LWS | op::PORTSC_WPR)
}

/// `portsc` with a write strobe that moves the link to `state`.
fn with_link(portsc: u32, state: PortLinkState) -> u32 {
    portsc & !op::PORTSC_PLS_MASK | (state as u32) << op::PORTSC_PLS_SHIFT | op::PORTSC_LWS
}

fn link(portsc: u32) -> Option<PortLinkState> {
    PortLinkState::from_portsc(portsc)
}

/// `xhci_bus_suspend` for one port, and `usb_port_suspend` for the device on
/// it: an enabled port in U0, U1 or U2 goes to U3. If the
/// root hub may wake the system (`hub_wakes`), the port does so for an
/// over-current and for a connect, or for a disconnect if it has a device. A
/// device's own remote wakeup does not need these bits.
pub(super) fn port_suspend_step(portsc: u32, hub_wakes: bool) -> PortStep {
    let before = neutral(portsc);
    let moves = portsc & op::PORTSC_PED != 0 && op::port_is_active(portsc);
    let mut after = before & !WAKE_BITS;
    if hub_wakes {
        after |= op::PORTSC_WOE;
        after |= if portsc & op::PORTSC_CCS != 0 {
            op::PORTSC_WDE
        } else {
            op::PORTSC_WCE
        };
    }
    if moves {
        after = with_link(after, PortLinkState::U3Suspended);
    }
    PortStep {
        write: (after != before).then_some(after),
        moves,
    }
}

/// `xhci_bus_resume` for one port. `ours` when the suspend put it into U3.
/// A port that slept before the suspend stays there with its wake bits.
pub(super) fn port_resume_step(portsc: u32, ours: bool, usb3: bool) -> PortStep {
    let before = neutral(portsc);
    let quiet = before & !WAKE_BITS;
    let (after, moves) = match (link(portsc), ours) {
        (Some(PortLinkState::U3Suspended), true) if usb3 => {
            (with_link(quiet, PortLinkState::U0), true)
        }
        (Some(PortLinkState::U3Suspended), true) => (with_link(quiet, PortLinkState::Resume), true),
        (Some(PortLinkState::U3Suspended), false) => (before | WAKE_BITS, false),
        // The device woke the port already. A USB 3 one waits for U0
        // (`handle_port_status`).
        (Some(PortLinkState::Resume), true) if usb3 => (with_link(quiet, PortLinkState::U0), true),
        (Some(PortLinkState::Resume), true) => (quiet, true),
        _ => (quiet, false),
    };
    PortStep {
        write: (after != before).then_some(after),
        moves,
    }
}

/// `xhci_disable_hub_port_wake`: a port with nothing on it and no connect
/// change pending gets its change bit cleared once more.
pub(super) fn empty_port_ack(portsc: u32) -> Option<u32> {
    (portsc & (op::PORTSC_CSC | op::PORTSC_CCS) == 0).then_some(neutral(portsc) | op::PORTSC_CSC)
}

/// `xhci_pci_poweroff_late` for one port with a device: a port in U3 goes
/// off, unless its device `wakes` the system.
pub(super) fn port_poweroff_step(portsc: u32, wakes: bool) -> Option<u32> {
    (link(portsc) == Some(PortLinkState::U3Suspended) && !wakes)
        .then_some(neutral(portsc) | op::PORTSC_PED)
}

/// The registers of a mapped controller.
pub(super) struct MmioRegs {
    pub(super) mmio: MmioRegion,
    pub(super) op_off: u64,
    pub(super) rts_off: u64,
}

impl MmioRegs {
    fn offset(&self, reg: Reg) -> u64 {
        match reg {
            Reg::Op(offset) => self.op_off + offset,
            Reg::Ir0(offset) => self.rts_off + IR_BASE_OFF + offset,
            Reg::Window(offset) => offset,
        }
    }
}

impl Regs for MmioRegs {
    fn read(&self, reg: Reg) -> u32 {
        // SAFETY: a register of this controller. One outside its window
        // reads as all ones, like one of a controller that is gone.
        unsafe { self.mmio.try_read32(self.offset(reg)) }.unwrap_or(u32::MAX)
    }
    fn write(&self, reg: Reg, value: u32) {
        // SAFETY: as above; bring-up, reset, suspend and resume own the
        // controller.
        unsafe { self.mmio.try_write32(self.offset(reg), value) };
    }
    fn wait(&self, reg: Reg, mask: u32, want: u32, ms: u64) -> bool {
        narf_scheduler::responsive_spin_until(
            || self.read(reg) & mask == want,
            Deadline::after_ms(ms),
        )
    }
}

impl Xhci {
    /// Start new work, such as a round of the supervisor or the next packet
    /// of an audio stream; waits while a suspend holds the controller (Linux:
    /// `hub_wq` is frozen).
    pub(crate) async fn begin_work(&self) -> User<'_> {
        self.sleep.enter(false).await
    }

    /// [`Self::begin_operation`] for a caller that cannot wait: `None` while
    /// a suspend holds the controller.
    pub(crate) fn try_begin_operation(&self) -> Option<User<'_>> {
        self.sleep.try_enter(true)
    }

    /// Start one operation of a class driver. See [`Sleep::enter`].
    pub(super) async fn begin_operation(&self) -> User<'_> {
        self.sleep.enter(true).await
    }

    /// Keep new work off the controller and wait for the end of what runs.
    pub(crate) async fn hold_for_sleep(&self) -> Result<(), DevicePmError> {
        self.sleep.hold();
        if self.sleep.drained(WORK_MS).await {
            return Ok(());
        }
        self.sleep.release();
        Err(DevicePmError::Busy)
    }

    pub(crate) fn held_for_sleep(&self) -> bool {
        self.sleep.held()
    }

    /// Whether a disk has to wait for the end of a suspend.
    pub(crate) fn holds_disks(&self) -> bool {
        self.sleep.held() && !self.sleep.disks_run.load(Ordering::SeqCst)
    }

    /// Whether the disks run on a controller that is held. Everything else
    /// waits.
    pub(crate) fn let_disks_run(&self, on: bool) {
        self.sleep.let_disks_run(on);
    }

    /// Wait until nothing runs any more on a controller that a suspend holds.
    pub(crate) async fn quiet_in_sleep(&self) -> bool {
        self.sleep.drained(WORK_MS).await
    }

    /// Whether [`Self::suspend_bus`] put the bus to sleep.
    pub(crate) fn bus_sleeps(&self) -> bool {
        self.sleep.bus_suspended.load(Ordering::SeqCst)
    }

    /// The suspend's own use of a controller that it holds.
    pub(crate) fn sleep_user(&self) -> User<'_> {
        self.sleep.users.fetch_add(1, Ordering::SeqCst);
        User(&self.sleep)
    }

    /// End [`Self::hold_for_sleep`]. The supervisor looks at every port, as
    /// Linux `hub_activate(HUB_RESUME)` has `hub_wq` do.
    pub(crate) fn release_after_sleep(&self) {
        self.stuck_ports.forget();
        self.sleep.check_ports.store(true, Ordering::SeqCst);
        self.sleep.release();
        self.wake_supervisor();
    }

    /// Have the supervisor look at every port, as after a sleep.
    pub(crate) fn request_port_check(&self) {
        self.sleep.check_ports.store(true, Ordering::SeqCst);
        self.wake_supervisor();
    }

    /// Whether the supervisor has yet to look at the ports after a sleep.
    pub(crate) fn port_check_pending(&self) -> bool {
        self.sleep.check_ports.load(Ordering::SeqCst)
    }

    /// [`Self::port_check_pending`], for the cycle that does the check.
    pub(crate) fn take_port_check(&self) -> bool {
        self.sleep.check_ports.swap(false, Ordering::SeqCst)
    }

    /// Whether root port `port` is on. One with a device that is not lost
    /// power, or its device was replaced.
    pub(crate) fn root_port_enabled(&self, port: u8) -> bool {
        self.portsc(port).is_some_and(|v| v & op::PORTSC_PED != 0)
    }

    /// `xhci_disable_port`: root port `port` goes off until it is reset.
    pub(crate) fn disable_root_port(&self, port: u8) {
        if let Some(portsc) = self.portsc(port) {
            self.write_portsc(port, neutral(portsc) | op::PORTSC_PED);
        }
    }

    pub(super) fn regs(&self) -> MmioRegs {
        MmioRegs {
            mmio: self.mmio,
            op_off: self.op_off,
            rts_off: self.rts_off,
        }
    }

    pub(super) fn write_portsc(&self, port: u8, value: u32) {
        let port = u64::from(port) - 1;
        let offset = self.op_off + op::OP_PORTSC_BASE + port * op::PORT_REGS_STRIDE;
        // SAFETY: every caller has read this port's PORTSC, which checks
        // the port number.
        unsafe { self.mmio.write32(offset, value) };
    }

    /// `xhci_bus_suspend` on a controller held by [`Self::hold_for_sleep`].
    /// A controller that does not work is left for the reset of the resume.
    /// After an error [`Self::resume_bus`] brings the bus back. No root hub
    /// wakes the system if `wakes` is false.
    pub(crate) async fn suspend_bus(&self, wakes: bool) -> Result<(), DevicePmError> {
        self.sleep.wakes.store(wakes, Ordering::SeqCst);
        if !self.sleep.drained(WORK_MS).await {
            return Err(DevicePmError::Busy);
        }
        *self.sleep.doorbells_shut.lock() = true;
        self.sleep.stopping.store(true, Ordering::SeqCst);
        if self.needs_recovery() || self.stop_endpoints().await.is_err() || self.needs_recovery() {
            self.sleep.lost.store(true, Ordering::SeqCst);
        } else {
            self.suspend_ports().await?;
        }
        self.sleep.bus_suspended.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// `xhci_stop_device` for every device, the control endpoint last.
    async fn stop_endpoints(&self) -> Result<(), XhciError> {
        for slot in 1..=self.caps.max_slots {
            for dci in self.endpoints_in(slot, |state| state == EP_RUNNING) {
                self.stop_endpoint(slot, dci).await?;
            }
        }
        Ok(())
    }

    /// Stop an endpoint before its device suspends. Its transfers stay queued.
    async fn stop_endpoint(&self, slot: u8, dci: u8) -> Result<(), XhciError> {
        *self.sleep.interrupted.lock() = None;
        let target = u32::from(slot) << 24 | u32::from(dci) << 16;
        // Context State Error: the endpoint had stopped by itself.
        self.run_command([
            0,
            0,
            0,
            TRB_TYPE_STOP_ENDPOINT_CMD << TRB_TYPE_SHIFT | target | TRB_SUSPEND_PORT,
        ])
        .await?;
        if let Some(dequeue) = self.skipped_transfer(slot, dci) {
            self.run_command(Self::endpoint_command_words(
                TRB_TYPE_SET_TR_DEQUEUE_CMD,
                slot,
                dci,
                dequeue,
            ))
            .await?;
        }
        Ok(())
    }

    /// Stop one endpoint of a device that suspends while the system runs. False
    /// if it does not work, or if one of its transfers has just ended. It has to
    /// go on then ([`Self::continue_endpoint`]). Only the supervisor calls this.
    pub(crate) async fn pause_endpoint(&self, slot: u8, dci: u8) -> bool {
        if self
            .endpoints_in(slot, |state| state == EP_RUNNING)
            .iter()
            .all(|&running| running != dci)
        {
            return false;
        }
        *self.sleep.pausing.lock() = Some((slot, dci));
        let stopped = self.stop_endpoint(slot, dci).await.is_ok();
        *self.sleep.pausing.lock() = None;
        stopped && !self.has_transfer_event(slot, dci)
    }

    /// What is queued on an endpoint after [`Self::pause_endpoint`] goes on.
    pub(crate) fn continue_endpoint(&self, slot: u8, dci: u8) {
        self.ring_slot_doorbell(slot, u32::from(dci));
    }

    async fn run_command(&self, words: [u32; 4]) -> Result<(), XhciError> {
        let command = self.submit_command_record(words[0], words[1], words[2], words[3])?;
        self.await_command_event(command, |event| {
            bulk_owner::command_pointer_matches(event, command)
        })
        .await
        .map(|_| ())
    }

    /// The endpoints of the device in `slot` whose context state passes
    /// `wanted`, the highest first.
    fn endpoints_in(&self, slot: u8, wanted: impl Fn(u8) -> bool) -> Vec<u8> {
        let devices = self.devices.lock();
        let Some(device) = devices.get(usize::from(slot)).and_then(Option::as_ref) else {
            return Vec::new();
        };
        (1..=31u8)
            .rev()
            .filter(|&dci| {
                dci == DCI_CONTROL_EP as u8
                    || dci >= 2
                        && device
                            .eps
                            .get(usize::from(dci - 2))
                            .is_some_and(Option::is_some)
            })
            .filter(|&dci| wanted(self.read_endpoint_context(device, dci).0))
            .collect()
    }

    /// The interrupted transfer of an endpoint that stopped past it, as a
    /// dequeue pointer. A controller has to stop on the transfer, but
    /// QEMU's drops it. Only a transfer that moved no data is run again.
    fn skipped_transfer(&self, slot: u8, dci: u8) -> Option<u64> {
        let stopped = self.sleep.interrupted.lock().take()?;
        if (stopped.slot, stopped.dci) != (slot, dci) {
            return None;
        }
        let devices = self.devices.lock();
        let device = devices.get(usize::from(slot)).and_then(Option::as_ref)?;
        let ring = if u32::from(dci) == DCI_CONTROL_EP {
            &device.ctrl_tr
        } else {
            let endpoint = device
                .eps
                .get(usize::from(dci - 2))
                .and_then(Option::as_ref)?;
            if endpoint.streams.is_some() {
                return None;
            }
            &endpoint.tr
        };
        let offset = stopped.trb.checked_sub(ring.dma_addr().raw())?;
        if offset >= (CTRL_TR_TRBS * 16) as u64 {
            return None;
        }
        // SAFETY: `offset` is a TRB of the retained transfer ring.
        let (length, control) = unsafe {
            (
                core::ptr::read_volatile(ring.cpu_ptr_at::<u32>(offset + 8)),
                core::ptr::read_volatile(ring.cpu_ptr_at::<u32>(offset + 12)),
            )
        };
        let (_, dequeue) = self.read_endpoint_context(device, dci);
        (dequeue & !15 != stopped.trb && stopped.left == length & 0x1_ffff)
            .then_some(stopped.trb | u64::from(control & TRB_CYCLE_BIT))
    }

    async fn suspend_ports(&self) -> Result<(), DevicePmError> {
        // Every port is looked at before any is written.
        let mut writes = Vec::new();
        for port in 1..=self.caps.max_ports {
            let mut portsc = self.portsc(port).unwrap_or(0);
            // Give a USB 3 link in training time to finish. It may be
            // stuck, so it does not prevent the suspend.
            for _ in 0..POLLING_WAITS {
                if self.port_protocol(port) != 3 || link(portsc) != Some(PortLinkState::Polling) {
                    break;
                }
                narf_time::sleep_ms(POLLING_MS).await;
                portsc = self.portsc(port).unwrap_or(0);
            }
            if portsc & op::PORTSC_OCA != 0 {
                return Err(DevicePmError::Busy);
            }
            let hub_wakes = self.root_hub_wakes(port);
            let step = port_suspend_step(portsc, hub_wakes);
            if step.moves && hub_wakes && portsc & op::PORTSC_CSC != 0 {
                return Err(DevicePmError::Busy);
            }
            if let Some(value) = step.write {
                writes.push((port, value, step.moves));
            }
        }
        let mut moved = false;
        for (port, value, moves) in writes {
            if moves {
                self.sleep.ports.lock().push(port);
                moved = true;
            }
            self.write_portsc(port, value);
        }
        if moved {
            narf_time::sleep_ms(PORTS_SETTLE_MS).await;
        }
        // hcd_bus_suspend: "Did we race with a root-hub wakeup event?"
        let raced = |port| {
            self.root_hub_wakes(port)
                && self
                    .portsc(port)
                    .is_some_and(|portsc| wake_pending(portsc, true))
        };
        if (1..=self.caps.max_ports).any(raced) {
            return Err(DevicePmError::Busy);
        }
        Ok(())
    }

    /// Whether the root hub that `port` is on may wake the system.
    fn root_hub_wakes(&self, port: u8) -> bool {
        self.sleep.wakes.load(Ordering::SeqCst)
            && crate::usb_power::root_hub_may_wake(self.id(), self.port_protocol(port) == 3)
    }

    /// Whether a device or a port wakes the system right now.
    fn any_wake_pending(&self) -> bool {
        (1..=self.caps.max_ports).any(|port| {
            self.portsc(port)
                .is_some_and(|portsc| wake_pending(portsc, self.root_hub_wakes(port)))
        })
    }

    /// Bring the bus back after [`Self::suspend_bus`], whether that ended
    /// well or not. False when the controller had to be reset: its slots are
    /// gone, and its devices have to be set up again (`reset_resume`).
    pub(crate) async fn resume_bus(&self) -> bool {
        let kept = !self.sleep.lost.swap(false, Ordering::SeqCst);
        if kept {
            self.resume_ports().await;
        } else {
            self.reset_after_sleep();
        }
        self.sleep.bus_suspended.store(false, Ordering::SeqCst);
        self.sleep.stopping.store(false, Ordering::SeqCst);
        *self.sleep.doorbells_shut.lock() = false;
        if kept {
            self.restart_endpoints();
        }
        kept
    }

    /// `xhci_resume` with `reset_registers`, then `hub_power_on`.
    fn reset_after_sleep(&self) {
        self.sleep.ports.lock().clear();
        if self.recover_controller().is_err() {
            // The supervisor tries again.
            self.request_recovery("reset after sleep failed");
            return;
        }
        for port in 1..=self.caps.max_ports {
            if self.portsc(port).is_some_and(|v| v & op::PORTSC_PP == 0) {
                self.set_port_power(port, true);
            }
        }
        for port in 1..=self.caps.max_ports {
            self.reset_missing_cas(port, self.portsc(port).unwrap_or(0));
        }
    }

    /// `xhci_bus_resume`.
    async fn resume_ports(&self) {
        let ours = core::mem::take(&mut *self.sleep.ports.lock());
        let mut moving = Vec::new();
        let mut signalling = false;
        for port in 1..=self.caps.max_ports {
            let Some(portsc) = self.portsc(port) else {
                continue;
            };
            if self.reset_missing_cas(port, portsc) {
                continue;
            }
            let usb3 = self.port_protocol(port) == 3;
            let step = port_resume_step(portsc, ours.contains(&port), usb3);
            if step.moves && link(portsc) == Some(PortLinkState::Resume) {
                crate::usb_power::root_port_woke(self.id(), port);
            }
            if wake_pending(portsc, true) {
                crate::usb_power::root_hub_woke(self.id(), usb3);
            }
            if let Some(value) = step.write {
                self.write_portsc(port, value);
            }
            if step.moves {
                moving.push((port, usb3));
                signalling |= !usb3;
            }
        }
        if signalling {
            narf_time::sleep_ms(RESUME_SIGNAL_MS).await;
        }
        for &(port, usb3) in &moving {
            if !usb3 {
                let portsc = self.portsc(port).unwrap_or(0);
                // Clear PLC, to see the change to U0.
                self.write_portsc(port, neutral(portsc) | op::PORTSC_PLC);
                self.write_portsc(port, with_link(neutral(portsc), PortLinkState::U0));
            }
        }
        for &(port, _) in &moving {
            let deadline = Deadline::after_ms(PORT_U0_MS);
            loop {
                let portsc = self.portsc(port).unwrap_or(0);
                if portsc & op::PORTSC_PLC != 0 {
                    self.write_portsc(port, neutral(portsc) | op::PORTSC_PLC);
                    break;
                }
                if deadline.expired() {
                    break;
                }
                narf_scheduler::yield_now().await;
            }
        }
        if !moving.is_empty() {
            narf_time::sleep_ms(RESUME_RECOVERY_MS).await;
        }
    }

    /// `xhci_ring_device` for every device: what was queued goes on.
    fn restart_endpoints(&self) {
        for slot in 1..=self.caps.max_slots {
            for dci in self.endpoints_in(slot, |state| state != EP_DISABLED) {
                for stream in self.queued_streams(slot, dci) {
                    self.ring_slot_doorbell_stream(slot, u32::from(dci), stream);
                }
            }
        }
    }

    /// The stream IDs to ring for one endpoint; 0 without streams.
    fn queued_streams(&self, slot: u8, dci: u8) -> Vec<u32> {
        let devices = self.devices.lock();
        devices
            .get(usize::from(slot))
            .and_then(Option::as_ref)
            .and_then(|device| device.eps.get(usize::from(dci.checked_sub(2)?)))
            .and_then(Option::as_ref)
            .and_then(|endpoint| endpoint.streams.as_ref())
            .map_or_else(|| alloc::vec![0], |streams| streams.owners.active_streams())
    }

    /// `xhci_pci_suspend`. `wakes` when the controller may wake the system.
    fn suspend_controller(&self, wakes: bool) -> Result<(), DevicePmError> {
        // check_root_hub_suspended.
        if !self.sleep.bus_suspended.load(Ordering::SeqCst) {
            return Err(DevicePmError::Busy);
        }
        self.prepare_d3();
        if let Err(error) = self.stop_controller(wakes) {
            self.quirks.d3_refused(&self.regs());
            return Err(error);
        }
        // HCD_WAKEUP_PENDING again (`suspend_common`): a device may have
        // asked for the wake while the controller stopped.
        if wakes && !self.sleep.lost.load(Ordering::SeqCst) && self.any_wake_pending() {
            self.resume_controller()?;
            return Err(DevicePmError::Busy);
        }
        self.put_to_sleep();
        Ok(())
    }

    /// What `xhci_pci_suspend` does before `xhci_suspend`.
    fn prepare_d3(&self) {
        self.function.enable_rtd3(&self.quirks);
        self.quirks.before_d3(&self.regs());
    }

    /// What `xhci_pci_resume` does before `xhci_resume`. The firmware may
    /// have given shared ports back to the EHCI controller.
    fn leave_d3(&self) {
        if self.quirks.shared_ports {
            quirks::take_shared_ports(&self.function);
        }
        self.quirks.after_d3(&self.regs());
    }

    /// `xhci_suspend`.
    fn stop_controller(&self, wakes: bool) -> Result<(), DevicePmError> {
        let regs = self.regs();
        if self.sleep.lost.load(Ordering::SeqCst) {
            // A dead controller has nothing to save (HCD_DEAD).
            let _ = halt(&regs, self.quirks);
            return Ok(());
        }
        if wakes && self.any_wake_pending() {
            return Err(DevicePmError::Busy);
        }
        for port in 1..=self.caps.max_ports {
            if let Some(value) = self.portsc(port).and_then(empty_port_ack) {
                self.write_portsc(port, value);
            }
        }
        if self.quirks.suspend_delay {
            let _ = narf_scheduler::responsive_spin_until(|| false, Deadline::after_ms(1));
        }
        let saved = halt(&regs, self.quirks)
            .then(|| {
                self.command_completions.lock().clear();
                self.cmd_last_completion.store(0, Ordering::Release);
                self.reset_command_ring();
                save(&regs, self.quirks)
            })
            .flatten();
        if saved.is_none() {
            // It stays halted, as Linux leaves it. The resume resets it.
            self.sleep.lost.store(true, Ordering::SeqCst);
            return Err(DevicePmError::DriverError);
        }
        *self.sleep.registers.lock() = saved;
        Ok(())
    }

    /// The registers go out of reach with D3. The interrupt handler runs
    /// under the registry lock, so it has seen this once the lock was free
    /// (`xhci_msix_sync_irqs`).
    fn put_to_sleep(&self) {
        self.sleep.asleep.store(true, Ordering::SeqCst);
        drop(super::CONTROLLERS.lock());
    }

    /// `xhci_resume`, up to the running controller. A reset is left to
    /// [`Self::resume_bus`], which may sleep.
    fn resume_controller(&self) -> Result<(), DevicePmError> {
        self.leave_d3();
        // Before Run/Stop: an interrupt that nobody handles would be lost.
        self.sleep.asleep.store(false, Ordering::SeqCst);
        let Some(saved) = self.sleep.registers.lock().take() else {
            return Ok(());
        };
        let ring = self.cmd_ring.dma_addr().raw() | u64::from(TRB_CYCLE_BIT);
        let restored = if self.quirks.reset_on_resume || !saved.complete {
            Restored::Lost
        } else {
            restore(&self.regs(), &saved, ring)
        };
        if restored != Restored::Kept {
            // The reset sets the flow control.
            self.sleep.lost.store(true, Ordering::SeqCst);
        } else if self.quirks.asmedia_flow_control {
            quirks::set_asmedia_flow_control(&self.function);
        }
        if restored == Restored::Stuck {
            return Err(DevicePmError::DriverError);
        }
        Ok(())
    }

    /// `usb_hcd_pci_shutdown` with `xhci_pci_shutdown`, before a reboot, a
    /// power-off or a kexec. The controller does no DMA from here on, and nothing
    /// uses it again.
    pub(crate) fn shut_down(&self) {
        if self.sleep.asleep() {
            return;
        }
        self.sleep.hold();
        let _ = narf_scheduler::responsive_spin_until(
            || self.sleep.users.load(Ordering::SeqCst) == HELD,
            Deadline::after_ms(LAST_WORK_MS),
        );
        *self.sleep.doorbells_shut.lock() = true;
        self.retire();
        if self.quirks.spurious_reboot {
            quirks::give_ports_back(&self.function);
        }
        shut_down(&self.regs(), self.quirks);
        self.put_to_sleep();
        self.function.turn_off(self.quirks.spurious_wakeup);
    }

    /// Whoever still waits for a transfer may take the end of the controller for
    /// a fault. It must not start it again. A reset in progress ends first, or
    /// finds this before it starts the controller.
    fn retire(&self) {
        let retired = &self.sleep.retired;
        let _ = narf_scheduler::responsive_spin_until(
            || {
                let slots = self.lock_slots();
                if slots.is_ok() {
                    retired.store(true, Ordering::SeqCst);
                }
                slots.is_ok()
            },
            Deadline::after_ms(LAST_RESET_MS),
        );
        retired.store(true, Ordering::SeqCst);
    }

    /// The restored hibernation image finds a controller that the boot
    /// kernel used (`power_lost` in `xhci_pci_resume`).
    fn restore_after_power_loss(&self) {
        self.sleep.hold();
        *self.sleep.registers.lock() = None;
        self.sleep.lost.store(true, Ordering::SeqCst);
        self.sleep.asleep.store(false, Ordering::SeqCst);
    }

    /// Put the bus and the controller to sleep in the device phase of a
    /// hibernation: `usb_suspend` for the devices, `xhci_bus_suspend` and
    /// `hcd_pci_freeze` or `hcd_pci_suspend`. After an error both are awake.
    fn take_down(&self, bus_wakes: bool, wakes: bool) -> Result<(), DevicePmError> {
        self.let_disks_run(false);
        // The tasks that this waits for use the controller by polling it, as
        // it does.
        let bus = Box::pin(system_sleep::take_down(self, bus_wakes));
        let result =
            narf_scheduler::block_on_spin(bus).and_then(|()| self.suspend_controller(wakes));
        if result.is_err() {
            let _ = self.bring_back();
        }
        result
    }

    /// The other way round (`hcd_pci_resume`, `xhci_bus_resume`, `usb_resume`).
    /// The controller stays held, and its disks run.
    fn bring_back(&self) -> Result<(), DevicePmError> {
        if self.sleep.asleep() {
            // One that does not answer is reset with its bus.
            let _ = self.resume_controller();
        }
        narf_scheduler::block_on_spin(Box::pin(system_sleep::bring_up(self)));
        self.let_disks_run(true);
        if self.needs_recovery() {
            Err(DevicePmError::DriverError)
        } else {
            Ok(())
        }
    }

    /// Stop the controller and nothing else, in a boot that restores an image:
    /// nobody holds the controller there.
    fn pause(&self) -> Result<(), DevicePmError> {
        if halt(&self.regs(), self.quirks) {
            Ok(())
        } else {
            Err(DevicePmError::DriverError)
        }
    }

    fn unpause(&self) -> Result<(), DevicePmError> {
        let regs = self.regs();
        regs.write(USBCMD, regs.read(USBCMD) | op::USBCMD_RS);
        let running = regs.wait(USBSTS, op::USBSTS_HCH, 0, RUN_MS);
        self.wake_supervisor();
        if running {
            Ok(())
        } else {
            Err(DevicePmError::DriverError)
        }
    }
}

/// `usb_hcd_pci_pm_ops` over one controller.
pub(super) struct ControllerPm {
    pub(super) xhci: Arc<Xhci>,
    pub(super) device: BusDevice,
    /// The PCI layer below this driver, for a PCI controller.
    pub(super) pci: Option<Arc<PciDevPm>>,
}

impl ControllerPm {
    /// Whether the PCI layer may use D3cold for this sleep.
    fn choose_d3(&self) {
        if let Some(pci) = &self.pci {
            let idle = narf_power::suspend::pm_suspend_no_platform();
            pci.set_d3cold_allowed(self.xhci.quirks.d3cold_allowed(idle));
        }
    }
}

impl DevicePmOps for ControllerPm {
    fn suspend(&self) -> Result<(), DevicePmError> {
        self.choose_d3();
        self.xhci
            .suspend_controller(narf_bus::wakeup::device_may_wakeup(&self.device))
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        self.xhci.resume_controller()
    }
    /// `hcd_pci_freeze`: nothing wakes the system during the snapshot.
    fn freeze(&self) -> Result<(), DevicePmError> {
        if self.xhci.held_for_sleep() {
            self.xhci.take_down(false, false)
        } else {
            self.xhci.pause()
        }
    }
    fn thaw(&self) -> Result<(), DevicePmError> {
        if self.xhci.held_for_sleep() {
            self.xhci.bring_back()
        } else {
            self.xhci.unpause()
        }
    }
    /// `hcd_pci_suspend`: a device or a port may wake the machine from S4.
    fn poweroff(&self) -> Result<(), DevicePmError> {
        self.choose_d3();
        let xhci = &self.xhci;
        if xhci.held_for_sleep() {
            xhci.take_down(true, narf_bus::wakeup::device_may_wakeup(&self.device))?;
        } else {
            xhci.prepare_d3();
            if let Err(error) = xhci.pause() {
                xhci.quirks.d3_refused(&xhci.regs());
                return Err(error);
            }
        }
        xhci.sleep.powered_off.store(true, Ordering::SeqCst);
        Ok(())
    }
    /// The next boot is slow on some machines with a port in U3.
    fn poweroff_late(&self) -> Result<(), DevicePmError> {
        let xhci = &self.xhci;
        if !xhci.quirks.no_u3_at_boot {
            return Ok(());
        }
        let armed: Vec<u8> = if narf_bus::wakeup::device_may_wakeup(&self.device) {
            system_sleep::armed_root_ports(xhci.id())
        } else {
            Vec::new()
        };
        for port in 1..=xhci.caps.max_ports {
            if xhci.slot_for_route(port, 0).is_none() {
                continue;
            }
            let portsc = xhci.portsc(port).unwrap_or(0);
            if let Some(value) = port_poweroff_step(portsc, armed.contains(&port)) {
                xhci.write_portsc(port, value);
                // If the power stays on, the supervisor finds the device
                // again.
                xhci.sleep.check_ports.store(true, Ordering::SeqCst);
            }
        }
        Ok(())
    }
    /// In the restored image, or after a power-off that failed. The second
    /// finds the controller as [`Self::poweroff`] left it, and wakes it as
    /// after any sleep: the image that is now obsolete may be on a USB disk.
    /// The first resets it (`PMSG_RESTORE`), which the bus does later.
    fn restore(&self) -> Result<(), DevicePmError> {
        let xhci = &self.xhci;
        if xhci.sleep.powered_off.swap(false, Ordering::SeqCst) {
            if !xhci.sleep.asleep() {
                xhci.leave_d3();
            }
            return self.thaw();
        }
        xhci.leave_d3();
        xhci.restore_after_power_loss();
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
#[path = "sleep_tests.rs"]
mod tests;
