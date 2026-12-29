// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The sleep of a controller against a register model. A wait in the model
//! ends at once, so no test can hang, and no hardware is written.
use super::*;
use core::cell::{Cell, RefCell};
use core::task::Waker;
use narf_kernel_test::{kernel_test_in, TestResult};

const CRCR: Reg = Reg::Op(op::OP_CRCR);

/// How the modelled controller behaves.
#[derive(Copy, Clone, Default)]
struct Behaviour {
    never_halts: bool,
    never_saves: bool,
    never_ready: bool,
    never_restores: bool,
    save_error: bool,
    restore_error: bool,
}

struct Model {
    behaviour: Behaviour,
    values: RefCell<Vec<(Reg, u32)>>,
    writes: RefCell<Vec<(Reg, u32)>>,
    status: Cell<u32>,
}

impl Model {
    /// A running controller whose saved registers all differ.
    fn new(behaviour: Behaviour) -> Self {
        let mut values: Vec<(Reg, u32)> = SAVED
            .iter()
            .enumerate()
            .map(|(i, &reg)| (reg, 0x1000 + i as u32))
            .collect();
        values[0].1 = op::USBCMD_RS | op::USBCMD_INTE;
        let status = if behaviour.never_ready {
            op::USBSTS_CNR
        } else {
            0
        };
        Self {
            behaviour,
            values: RefCell::new(values),
            writes: RefCell::new(Vec::new()),
            status: Cell::new(status),
        }
    }

    /// D3 takes the registers away and leaves the controller halted.
    fn lose_power(&self) {
        self.values.borrow_mut().clear();
        self.writes.borrow_mut().clear();
        self.status.set(self.status.get() | op::USBSTS_HCH);
    }
}

impl Regs for Model {
    fn read(&self, reg: Reg) -> u32 {
        if reg == USBSTS {
            return self.status.get();
        }
        let values = self.values.borrow();
        values
            .iter()
            .find(|(r, _)| *r == reg)
            .map_or(0, |(_, v)| *v)
    }

    fn write(&self, reg: Reg, value: u32) {
        self.writes.borrow_mut().push((reg, value));
        let mut kept = value;
        if reg == USBCMD {
            let mut status = self.status.get() & !op::USBSTS_HCH;
            if value & op::USBCMD_RS == 0 && !self.behaviour.never_halts {
                status |= op::USBSTS_HCH;
            }
            if value & op::USBCMD_CSS != 0 {
                if self.behaviour.never_saves {
                    status |= op::USBSTS_SSS;
                }
                if self.behaviour.save_error {
                    status |= op::USBSTS_SRE;
                }
            }
            if value & op::USBCMD_CRS != 0 {
                if self.behaviour.never_restores {
                    status |= op::USBSTS_RSS;
                }
                if self.behaviour.restore_error {
                    status |= op::USBSTS_SRE;
                }
            }
            self.status.set(status);
            // CSS and CRS read as zero.
            kept &= !(op::USBCMD_CSS | op::USBCMD_CRS);
        }
        let mut values = self.values.borrow_mut();
        values.retain(|(r, _)| *r != reg);
        values.push((reg, kept));
    }

    fn wait(&self, reg: Reg, mask: u32, want: u32, _ms: u64) -> bool {
        self.read(reg) & mask == want
    }
}

/// The controller halts before the save. After D3 every register is back,
/// with the restore bit after them and Run/Stop last.
fn smoke_xhci_sleep_saves_and_restores_the_registers() -> TestResult {
    let model = Model::new(Behaviour::default());
    if !halt(&model, Quirks::default()) || model.read(USBSTS) & op::USBSTS_HCH == 0 {
        return TestResult::Fail("the controller did not halt");
    }
    let Some(saved) = save(&model, Quirks::default()) else {
        return TestResult::Fail("a clean save failed");
    };
    let last = model.writes.borrow().last().copied();
    if last != Some((USBCMD, op::USBCMD_INTE | op::USBCMD_CSS)) {
        return TestResult::Fail("the save bit was not set on the halted controller");
    }
    model.lose_power();
    if restore(&model, &saved, 0x1_2345_6001) != Restored::Kept {
        return TestResult::Fail("a clean restore failed");
    }
    let mut expected: Vec<(Reg, u32)> = SAVED
        .iter()
        .enumerate()
        .map(|(i, &reg)| (reg, 0x1000 + i as u32))
        .collect();
    expected[0].1 = op::USBCMD_INTE;
    expected.push((CRCR, 0x2345_6001));
    expected.push((Reg::Op(op::OP_CRCR + 4), 1));
    expected.push((USBCMD, op::USBCMD_INTE | op::USBCMD_CRS));
    expected.push((USBCMD, op::USBCMD_INTE | op::USBCMD_RS));
    if *model.writes.borrow() != expected {
        return TestResult::Fail("the restore wrote other registers or another order");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/sleep",
    smoke_xhci_sleep_saves_and_restores_the_registers
);

/// A restore error means the state is gone, so the controller must not run
/// on. A controller that does not answer is told apart from that.
fn smoke_xhci_sleep_notices_a_lost_state() -> TestResult {
    let saved = Saved {
        values: [0; SAVED.len()],
        complete: true,
    };
    for (behaviour, expected) in [
        (
            Behaviour {
                restore_error: true,
                ..Default::default()
            },
            Restored::Lost,
        ),
        (
            Behaviour {
                never_restores: true,
                ..Default::default()
            },
            Restored::Stuck,
        ),
        (
            Behaviour {
                never_ready: true,
                ..Default::default()
            },
            Restored::Stuck,
        ),
    ] {
        let model = Model::new(behaviour);
        model.lose_power();
        if restore(&model, &saved, 1) != expected {
            return TestResult::Fail("a failed restore was reported wrongly");
        }
        if model.read(USBCMD) & op::USBCMD_RS != 0 {
            return TestResult::Fail("a controller without its state was started");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/sleep",
    smoke_xhci_sleep_notices_a_lost_state
);

/// A controller that does not halt or save refuses the suspend. The models
/// whose save may hang go on, and are reset at the resume.
fn smoke_xhci_sleep_refuses_a_failed_save() -> TestResult {
    let never_halts = Model::new(Behaviour {
        never_halts: true,
        ..Default::default()
    });
    if halt(&never_halts, Quirks::default()) {
        return TestResult::Fail("a running controller was reported halted");
    }
    let hangs = Behaviour {
        never_saves: true,
        ..Default::default()
    };
    if save(&Model::new(hangs), Quirks::default()).is_some() {
        return TestResult::Fail("a save that never ended was accepted");
    }
    let raven = Quirks::of(0x1022, 0x15e0, 0);
    if save(&Model::new(hangs), raven).is_none_or(|saved| saved.complete) {
        return TestResult::Fail("the save quirk did not mark the state unreliable");
    }
    let fails = Behaviour {
        save_error: true,
        ..hangs
    };
    if save(&Model::new(fails), raven).is_some() {
        return TestResult::Fail("the save quirk hid a save error");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/sleep",
    smoke_xhci_sleep_refuses_a_failed_save
);

fn port(state: PortLinkState, bits: u32) -> u32 {
    op::PORTSC_PP | (state as u32) << op::PORTSC_PLS_SHIFT | bits
}

/// Only an enabled port in U0, U1 or U2 goes to U3, no write disables a port, and no
/// port stays armed for connect or disconnect.
fn smoke_xhci_ports_go_to_u3() -> TestResult {
    let on = op::PORTSC_CCS | op::PORTSC_PED;
    let step = port_suspend_step(
        port(PortLinkState::U0, on | op::PORTSC_WCE | op::PORTSC_CSC),
        false,
    );
    let asleep = port(PortLinkState::U3Suspended, op::PORTSC_CCS | op::PORTSC_LWS);
    if step
        != (PortStep {
            write: Some(asleep),
            moves: true,
        })
    {
        return TestResult::Fail("an enabled port was not sent to U3 cleanly");
    }
    for resting in [PortLinkState::U1, PortLinkState::U2] {
        if port_suspend_step(port(resting, on), false).write != Some(asleep) {
            return TestResult::Fail("a port in U1 or U2 was not sent to U3");
        }
    }
    let untouched = PortStep {
        write: None,
        moves: false,
    };
    for quiet in [
        port(PortLinkState::RxDetect, 0),
        port(PortLinkState::Polling, op::PORTSC_CCS),
        port(PortLinkState::U3Suspended, on),
    ] {
        if port_suspend_step(quiet, false) != untouched {
            return TestResult::Fail("a port that is not in U0 was written");
        }
    }
    if empty_port_ack(port(PortLinkState::RxDetect, 0))
        != Some(port(PortLinkState::RxDetect, op::PORTSC_CSC))
        || empty_port_ack(port(PortLinkState::U3Suspended, on)).is_some()
        || empty_port_ack(port(PortLinkState::RxDetect, op::PORTSC_CSC)).is_some()
    {
        return TestResult::Fail("the connect change of a port was cleared wrongly");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/xhci/sleep", smoke_xhci_ports_go_to_u3);

/// Once `power/wakeup` of the root hub is on, a port with a device wakes the
/// system when it goes, an empty one when a device comes, and a change that is
/// there already keeps the system awake.
fn smoke_xhci_root_hub_wakes_on_connect() -> TestResult {
    let empty = port(PortLinkState::RxDetect, 0);
    let on = op::PORTSC_CCS | op::PORTSC_PED;
    let written = |portsc| port_suspend_step(portsc, true).write;
    if written(empty) != Some(empty | op::PORTSC_WCE | op::PORTSC_WOE)
        || written(port(PortLinkState::U0, on))
            != Some(port(
                PortLinkState::U3Suspended,
                op::PORTSC_CCS | op::PORTSC_LWS | op::PORTSC_WDE | op::PORTSC_WOE,
            ))
    {
        return TestResult::Fail("a port does not wake on connect or disconnect");
    }
    let changed = empty | op::PORTSC_CSC;
    if !wake_pending(changed, true) || wake_pending(changed, false) || wake_pending(empty, true) {
        return TestResult::Fail("a connect change counts only if the root hub may wake");
    }
    if !wake_pending(port(PortLinkState::Resume, on), false) {
        return TestResult::Fail("a device wakes the system whatever its root hub may do");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/sleep",
    smoke_xhci_root_hub_wakes_on_connect
);

/// A USB 2 port signals the resume first and a USB 3 port goes straight to
/// U0. Ports that the suspend did not touch, or that lost their device, are
/// left where they are.
fn smoke_xhci_ports_come_back_from_u3() -> TestResult {
    let on = op::PORTSC_CCS | op::PORTSC_PED;
    let asleep = port(PortLinkState::U3Suspended, on);
    let to = |state| PortStep {
        write: Some(port(state, op::PORTSC_CCS | op::PORTSC_LWS)),
        moves: true,
    };
    if port_resume_step(asleep, true, false) != to(PortLinkState::Resume)
        || port_resume_step(asleep, true, true) != to(PortLinkState::U0)
    {
        return TestResult::Fail("a port of the suspend did not start to resume");
    }
    let woken = port_resume_step(port(PortLinkState::Resume, on), true, false);
    if !woken.moves || woken.write.is_some() {
        return TestResult::Fail("a port that its device woke was not finished");
    }
    if port_resume_step(port(PortLinkState::Resume, on), true, true) != to(PortLinkState::U0) {
        return TestResult::Fail("a USB 3 port that its device woke does not reach U0");
    }
    if port_resume_step(port(PortLinkState::RxDetect, 0), true, false).moves {
        return TestResult::Fail("a port that lost its device was resumed");
    }
    let earlier = port_resume_step(asleep, false, false);
    if earlier.moves
        || earlier.write != Some(port(PortLinkState::U3Suspended, op::PORTSC_CCS | WAKE_BITS))
    {
        return TestResult::Fail("a port that slept before the suspend was changed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/xhci/sleep", smoke_xhci_ports_come_back_from_u3);

/// A power-off turns off a port in U3 and nothing else, and leaves the port
/// of a device that wakes the system.
fn smoke_xhci_poweroff_leaves_no_port_in_u3() -> TestResult {
    let on = op::PORTSC_CCS | op::PORTSC_PED;
    let asleep = port(PortLinkState::U3Suspended, on | op::PORTSC_PLC);
    if port_poweroff_step(asleep, false) != Some(port(PortLinkState::U3Suspended, on)) {
        return TestResult::Fail("a port in U3 was not turned off cleanly");
    }
    if port_poweroff_step(asleep, true).is_some()
        || port_poweroff_step(port(PortLinkState::U0, on), false).is_some()
    {
        return TestResult::Fail("a port that may stay on was turned off");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/sleep",
    smoke_xhci_poweroff_leaves_no_port_in_u3
);

/// The result of one poll.
fn poll<'a>(enter: &mut Enter<'a>) -> Option<User<'a>> {
    match Pin::new(enter).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(user) => Some(user),
        Poll::Pending => None,
    }
}

/// While a suspend holds the controller, running work and its own steps go
/// on, new work waits, and the release lets it in.
fn smoke_xhci_hold_drains_and_keeps_new_work_out() -> TestResult {
    let sleep = Sleep::new();
    let Some(cycle) = poll(&mut sleep.enter(false)) else {
        return TestResult::Fail("work waited without a suspend");
    };
    sleep.hold();
    let Some(step) = poll(&mut sleep.enter(true)) else {
        return TestResult::Fail("a step of running work was kept out, which cannot end then");
    };
    if poll(&mut sleep.enter(false)).is_some() {
        return TestResult::Fail("the supervisor started a cycle during a suspend");
    }
    drop(step);
    drop(cycle);
    if sleep.users.load(Ordering::SeqCst) != HELD {
        return TestResult::Fail("finished work still counts");
    }
    let mut late = sleep.enter(true);
    if poll(&mut late).is_some() {
        return TestResult::Fail("new work started on a drained controller");
    }
    sleep.release();
    let entered = poll(&mut late).is_some();
    drop(late);
    if !entered || sleep.released.waiter_count() != 0 {
        return TestResult::Fail("waiting work did not start after the suspend");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/sleep",
    smoke_xhci_hold_drains_and_keeps_new_work_out
);

/// Between the snapshot and the power-off of a hibernation the disks run on a
/// controller that is held, and nothing else does. The bus sleeps only without
/// them.
fn smoke_xhci_disks_run_for_the_image() -> TestResult {
    let sleep = Sleep::new();
    sleep.hold();
    let mut disk = sleep.enter(true);
    if poll(&mut disk).is_some() {
        return TestResult::Fail("a disk ran on a controller that goes to sleep");
    }
    sleep.let_disks_run(true);
    let Some(command) = poll(&mut disk) else {
        return TestResult::Fail("a disk cannot take the image");
    };
    if poll(&mut sleep.enter(false)).is_some() {
        return TestResult::Fail("the supervisor runs during a hibernation");
    }
    sleep.let_disks_run(false);
    drop(command);
    if sleep.users.load(Ordering::SeqCst) != HELD || poll(&mut sleep.enter(true)).is_some() {
        return TestResult::Fail("a disk started before the power-off");
    }
    // The next suspend starts without it.
    sleep.let_disks_run(true);
    sleep.release();
    sleep.hold();
    if poll(&mut sleep.enter(true)).is_some() {
        return TestResult::Fail("a disk ran in the suspend after a hibernation");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/xhci/sleep", smoke_xhci_disks_run_for_the_image);

/// The Stopped events of the suspend do not reach the transfer's owner, and
/// the first one of an endpoint is kept. Real completions pass. A shut
/// doorbell does not ring.
fn smoke_xhci_sleep_keeps_queued_transfers() -> TestResult {
    let sleep = Sleep::new();
    let event = |code: u8, trb: u32| {
        [
            trb,
            0,
            u32::from(code) << 24 | 8,
            TRB_TYPE_TRANSFER_EVENT << TRB_TYPE_SHIFT | 3 << 16 | 2 << 24,
        ]
    };
    if sleep.take_stopped(&event(STOPPED, 0x40)) {
        return TestResult::Fail("a Stopped event outside a suspend was taken");
    }
    // One endpoint stops for a device that suspends alone.
    for (endpoint, taken) in [((2, 3), true), ((2, 5), false), ((4, 3), false)] {
        *sleep.pausing.lock() = Some(endpoint);
        if sleep.take_stopped(&event(STOPPED, 0x40)) != taken {
            return TestResult::Fail("the wrong endpoint's Stopped event was taken");
        }
    }
    *sleep.pausing.lock() = None;
    *sleep.interrupted.lock() = None;
    sleep.stopping.store(true, Ordering::SeqCst);
    if !sleep.take_stopped(&event(STOPPED, 0x40))
        || !sleep.take_stopped(&event(STOPPED, 0x50))
        || !sleep.take_stopped(&event(STOPPED_SHORT_PACKET, 0x60))
    {
        return TestResult::Fail("the suspend's own Stopped event reached the transfer");
    }
    if sleep.take_stopped(&event(1, 0x40)) || sleep.take_stopped(&event(13, 0x40)) {
        return TestResult::Fail("a completed transfer was lost in the suspend");
    }
    let first = StoppedTransfer {
        slot: 2,
        dci: 3,
        trb: 0x40,
        left: 8,
    };
    if *sleep.interrupted.lock() != Some(first) {
        return TestResult::Fail("the interrupted transfer was not kept");
    }
    let rung = Cell::new(0);
    sleep.ring(|| rung.set(rung.get() + 1));
    *sleep.doorbells_shut.lock() = true;
    sleep.ring(|| rung.set(rung.get() + 1));
    if rung.get() != 1 {
        return TestResult::Fail("a doorbell rang in the suspend");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/sleep",
    smoke_xhci_sleep_keeps_queued_transfers
);

/// The controller refuses to sleep below a running bus, before it touches
/// any register (`check_root_hub_suspended`).
fn smoke_xhci_controller_does_not_sleep_below_a_running_bus() -> TestResult {
    let Some(xhci) = crate::xhci::first_controller() else {
        return TestResult::Skip("no controller");
    };
    if xhci.sleep.bus_suspended.load(Ordering::SeqCst) {
        return TestResult::Skip("the bus is suspended");
    }
    if xhci.suspend_controller(true) != Err(DevicePmError::Busy) || xhci.sleep.asleep() {
        return TestResult::Fail("a controller went to sleep below a running bus");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/sleep",
    smoke_xhci_controller_does_not_sleep_below_a_running_bus
);

/// `xhci_shutdown`: the controller stops with its interrupts off. Only some models
/// are reset too, and only once they have stopped.
fn smoke_xhci_shutdown_stops_the_controller() -> TestResult {
    let writes = |behaviour, device| {
        let model = Model::new(behaviour);
        shut_down(&model, Quirks::of(0x8086, device, 0));
        model.writes.take()
    };
    let stop = (USBCMD, 0);
    let reset = (USBCMD, op::USBCMD_HCRST);
    let works = Behaviour::default();
    // Panther Point is not reset.
    if writes(works, 0x461e) != [stop] || writes(works, 0x1e31) != [stop] {
        return TestResult::Fail("the controller did not just stop");
    }
    // Lynx Point-LP, Wildcat Point-LP and Tiger Lake.
    for device in [0x9c31, 0x9cb1, 0xa0ed] {
        if writes(works, device) != [stop, reset] {
            return TestResult::Fail("a model that needs the reset did not get it");
        }
    }
    let never_halts = Behaviour {
        never_halts: true,
        ..Default::default()
    };
    if writes(never_halts, 0x9c31) != [stop] {
        return TestResult::Fail("a running controller was reset");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/sleep",
    smoke_xhci_shutdown_stops_the_controller
);
