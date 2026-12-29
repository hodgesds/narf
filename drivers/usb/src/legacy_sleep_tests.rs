// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a sleep writes to an EHCI, OHCI or UHCI controller, and when one
//! counts as kept. The registers are ordinary memory; no hardware is used.
use super::*;
use crate::ehci::PortSc;
use crate::legacy::legacy_tests::rig;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::block_on_spin;

const CONNECTED: u32 = PortSc::PORT_POWER | PortSc::CURRENT_CONNECT_STATUS;
const RUNNING: u32 = CONNECTED | PortSc::PORT_ENABLED;

fn smoke_legacy_sleep_ehci_port_steps() -> TestResult {
    let suspend = [
        (RUNNING, false, RUNNING | PortSc::SUSPEND, true),
        // A change bit is not written back.
        (
            RUNNING | PortSc::CONNECT_STATUS_CHANGE,
            true,
            RUNNING | PortSc::SUSPEND | PortSc::WAKE_ON_OVERCURRENT | PortSc::WAKE_ON_DISCONNECT,
            true,
        ),
        (
            PortSc::PORT_POWER,
            true,
            PortSc::PORT_POWER | PortSc::WAKE_ON_OVERCURRENT | PortSc::WAKE_ON_CONNECT,
            false,
        ),
        // Of a companion, and suspended before.
        (
            RUNNING | PortSc::PORT_OWNER,
            false,
            RUNNING | PortSc::PORT_OWNER,
            false,
        ),
        (
            RUNNING | PortSc::SUSPEND,
            false,
            RUNNING | PortSc::SUSPEND,
            false,
        ),
    ];
    for (before, hub_wakes, after, moves) in suspend {
        if ehci_suspend_step(before, hub_wakes) != (after, moves) {
            return TestResult::Fail("an EHCI port suspended with the wrong bits");
        }
    }
    let asleep = RUNNING | PortSc::SUSPEND;
    let resume = [
        (
            asleep | PortSc::WAKE_MASK,
            true,
            asleep | PortSc::FORCE_PORT_RESUME,
            true,
        ),
        (asleep, false, asleep, false),
        // The device went, and the port with it.
        (
            PortSc::PORT_POWER | PortSc::CONNECT_STATUS_CHANGE,
            true,
            PortSc::PORT_POWER,
            false,
        ),
    ];
    for (before, ours, after, moves) in resume {
        if ehci_resume_step(before, ours) != (after, moves) {
            return TestResult::Fail("an EHCI port resumed with the wrong bits");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/legacy-sleep",
    smoke_legacy_sleep_ehci_port_steps
);

/// The PCI layer may cut the power, and the firmware may use a controller.
fn smoke_legacy_sleep_tells_a_lost_controller() -> TestResult {
    let asleep = HcControl(0).with_hcfs(Hcfs::Suspend).0;
    let woken = HcControl(0).with_hcfs(Hcfs::Resume).0;
    let running = HcControl(0).with_hcfs(Hcfs::Operational).0;
    for (control, kept) in [
        (asleep | HcControl::REMOTE_WAKEUP_ENABLE, true),
        (woken, true),
        (running, false),
        (0, false),
        (asleep | HcControl::INTERRUPT_ROUTING, false),
        (asleep | HcControl::CONTROL_LIST_ENABLE, false),
        (u32::MAX, false),
    ] {
        if ohci_kept(control) != kept {
            return TestResult::Fail("OHCI: wrong answer about the state");
        }
    }
    let command = UhciCmd::CONFIGURE_FLAG | UhciCmd::ENTER_GLOBAL_SUSPEND;
    for (legacy_support, command, interrupts, kept) in [
        (0, command, UHCI_INTR_RESUME, true),
        (USBLEGSUP_RO, command, 0, true),
        (0x2000, command, 0, false),
        (0, 0, 0, false),
        (0, UhciCmd::CONFIGURE_FLAG, 0, false),
        (0, command | UhciCmd::RUN_STOP, 0, false),
        (0, command, 0xF, false),
        (u16::MAX, u16::MAX, u16::MAX, false),
    ] {
        if uhci_kept(legacy_support, command, interrupts) != kept {
            return TestResult::Fail("UHCI: wrong answer about the state");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/legacy-sleep",
    smoke_legacy_sleep_tells_a_lost_controller
);

fn smoke_legacy_sleep_wake_faults() -> TestResult {
    use crate::uhci::PortSc as UhciPort;
    let connected = [UhciPort::CURRENT_CONNECT_STATUS, 0];
    let open_input = [0, UhciPort::OVERCURRENT];
    let other = 0x1106;
    for (vendor, a7v8x, ports, hub_wakes, wakes) in [
        (VENDOR_INTEL, false, connected, true, true),
        (VENDOR_INTEL, false, connected, false, false),
        (VENDOR_INTEL, false, open_input, true, false),
        (other, false, open_input, true, true),
        (VENDOR_GENESYS, false, connected, true, false),
        (other, true, connected, true, false),
        (other, true, [0, 0], true, true),
    ] {
        if uhci_wakes(vendor, a7v8x, &ports, hub_wakes) != wakes {
            return TestResult::Fail("UHCI: wrong choice of the wakeup");
        }
    }
    let id = |vendor, device, subsystem_vendor, subsystem_id| DeviceId {
        vendor,
        device,
        class: 0x0C_03_10,
        subsystem_vendor,
        subsystem_id,
    };
    if wakes_from_bus(&id(0x1022, 0x740C, 0, 0))
        || wakes_from_bus(&id(0x10B9, 0x5237, 0x1179, 4))
        || !wakes_from_bus(&id(0x10B9, 0x5237, 0, 0))
        || !suspends_ports_first(&id(0x1002, 0x4398, 0, 0))
        || suspends_ports_first(&id(0x1002, 0x4396, 0, 0))
        || !keeps_wake_signal(&id(0x1D17, 0x3104, 0, 0), 0x91)
        || keeps_wake_signal(&id(0x1106, 0x3104, 0, 0), 0x91)
    {
        return TestResult::Fail("a controller model was taken for another");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/legacy-sleep", smoke_legacy_sleep_wake_faults);

/// A held controller gets no new round of its supervisor, and is quiet only
/// once the last one has ended.
fn smoke_legacy_sleep_holds_the_supervisor() -> TestResult {
    let Some((c, _window)) = rig(Kind::Ehci) else {
        return TestResult::Skip("no DMA memory");
    };
    if !c.sleep.try_work() {
        return TestResult::Fail("no round on a controller that is awake");
    }
    c.hold_supervisor();
    if c.sleep.users.load(Ordering::SeqCst) == HELD {
        return TestResult::Fail("quiet in the middle of a round");
    }
    c.end_round();
    if c.sleep.try_work() || !block_on_spin(c.sleep.drained()) {
        return TestResult::Fail("a round started on a held controller");
    }
    c.release();
    if !c.sleep.try_work() {
        return TestResult::Fail("no round after the sleep");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/legacy-sleep",
    smoke_legacy_sleep_holds_the_supervisor
);

/// The resume has the supervisor look after the devices while it holds the
/// controller, and a suspend waits for the end of that.
fn smoke_legacy_sleep_asks_for_persist() -> TestResult {
    let Some((c, _window)) = rig(Kind::Ehci) else {
        return TestResult::Skip("no DMA memory");
    };
    c.hold_supervisor();
    if c.sleep.try_round().is_some() {
        return TestResult::Fail("a round on a held controller");
    }
    c.sleep.users.fetch_or(PERSIST_ASKED, Ordering::SeqCst);
    if c.sleep.try_round() != Some(Round::Persist) || c.sleep.try_round().is_some() {
        return TestResult::Fail("the supervisor does not look after the devices once");
    }
    // The hook gave up waiting.
    c.release();
    if c.sleep.try_round().is_some() {
        return TestResult::Fail("a round while the devices are set up");
    }
    c.end_persist();
    if c.sleep.try_round() != Some(Round::Normal) {
        return TestResult::Fail("no round after the sleep");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/legacy-sleep",
    smoke_legacy_sleep_asks_for_persist
);

/// An EHCI that starts anew gives the ports of its companion back.
fn smoke_legacy_sleep_ehci_hands_ports_over() -> TestResult {
    let Some((mut c, _window)) = rig(Kind::Ehci) else {
        return TestResult::Skip("no DMA memory");
    };
    c.n_companions = 1;
    c.regs.write32(c.op(op_regs::USBSTS), UsbSts::HC_HALTED);
    c.write_port(1, CONNECTED | PortSc::PORT_OWNER);
    if !block_on_spin(c.ehci_bus_suspend(false)) || *c.sleep.companion_ports.lock() != [1] {
        return TestResult::Fail("the suspend did not see the companion's port");
    }
    // The controller took the port. Its device is not a fast one, so that a
    // reset does not enable the port.
    c.write_port(1, CONNECTED);
    block_on_spin(c.ehci_hand_over(&[1]));
    if !c.companion_owns(1) {
        return TestResult::Fail("the companion did not get its port back");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/legacy-sleep",
    smoke_legacy_sleep_ehci_hands_ports_over
);

fn smoke_legacy_sleep_ehci_controller() -> TestResult {
    let Some((c, _window)) = rig(Kind::Ehci) else {
        return TestResult::Skip("no DMA memory");
    };
    let read = |register| c.regs.read32(c.op(register));
    c.regs.write32(c.op(op_regs::USBCMD), EHCI_COMMAND);
    c.regs.write32(c.op(op_regs::CONFIGFLAG), 1);
    c.regs.write32(c.op(op_regs::USBSTS), UsbSts::HC_HALTED);
    c.write_port(1, RUNNING);
    if !block_on_spin(c.ehci_bus_suspend(false)) {
        return TestResult::Fail("the bus did not suspend");
    }
    if c.port_status(1).1 != RUNNING | PortSc::SUSPEND
        || read(op_regs::USBCMD) & EHCI_COMMAND & 0xFFFF != 0
        || read(op_regs::USBINTR) & UsbSts::PORT_CHANGE_DETECT != 0
    {
        return TestResult::Fail("the bus did not suspend as it has to");
    }
    if c.suspend_controller(false).is_ok() {
        return TestResult::Fail("the controller slept before its bus");
    }
    c.sleep.bus_suspended.store(true, Ordering::SeqCst);
    if c.suspend_controller(false).is_err() || read(op_regs::CONFIGFLAG) != u32::MAX {
        return TestResult::Fail("the registers are in reach in D3");
    }
    c.resume_controller();
    if c.sleep.lost.load(Ordering::SeqCst) || read(op_regs::USBINTR) == 0 {
        return TestResult::Fail("a controller that kept its state counts as lost");
    }
    c.regs.write32(c.op(op_regs::USBSTS), 0);
    if !block_on_spin(c.ehci_bus_resume())
        || c.port_status(1).1 != RUNNING
        || read(op_regs::USBCMD) != EHCI_COMMAND
        || read(op_regs::USBINTR) != EHCI_INTERRUPTS
        || read(op_regs::PERIODICLISTBASE) != c.inner.lock().arena.base()
    {
        return TestResult::Fail("the bus did not come back");
    }
    // The power was gone.
    c.regs.write32(c.op(op_regs::CONFIGFLAG), 0);
    c.resume_controller();
    if !c.sleep.lost.load(Ordering::SeqCst) {
        return TestResult::Fail("a lost state went unnoticed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/legacy-sleep",
    smoke_legacy_sleep_ehci_controller
);

fn smoke_legacy_sleep_ohci_controller() -> TestResult {
    use crate::ohci::regs;
    const INTERVAL: u32 = 0x2778_2EDF;
    let Some((c, _window)) = rig(Kind::Ohci) else {
        return TestResult::Skip("no DMA memory");
    };
    c.ohci_write(regs::HC_FM_INTERVAL, INTERVAL);
    c.ohci_start_lists();
    if !block_on_spin(c.ohci_bus_suspend(false)) || !ohci_kept(c.hc_control().0) {
        return TestResult::Fail("the bus did not suspend");
    }
    // D3 loses the length of a frame.
    c.ohci_write(regs::HC_FM_INTERVAL, 0);
    if !block_on_spin(c.ohci_bus_resume()) {
        return TestResult::Fail("the bus did not resume");
    }
    let read = |register: usize| c.regs.read32(register as u64);
    if c.halted()
        || c.hc_control().0 & OHCI_LISTS != OHCI_LISTS
        || read(regs::HC_FM_INTERVAL) != INTERVAL | OHCI_FIT
        || read(regs::HC_PERIODIC_START) != 0x2EDF * 9 / 10
        || read(regs::HC_HCCA) != c.inner.lock().arena.base()
    {
        return TestResult::Fail("the bus did not come back");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/legacy-sleep",
    smoke_legacy_sleep_ohci_controller
);

fn smoke_legacy_sleep_uhci_controller() -> TestResult {
    use crate::uhci::regs;
    let Some((c, _window)) = rig(Kind::Uhci) else {
        return TestResult::Skip("no DMA memory");
    };
    let read = |register: usize| c.regs.read16(register as u64);
    c.uhci_run();
    for (hub_wakes, suspend) in [(true, UhciCmd::ENTER_GLOBAL_SUSPEND), (false, 0)] {
        c.uhci_write(regs::USBSTS, uhci::UsbSts::HC_HALTED);
        if !block_on_spin(c.uhci_bus_suspend(hub_wakes))
            || read(regs::USBCMD) != UhciCmd::CONFIGURE_FLAG | suspend
        {
            return TestResult::Fail("the bus did not suspend as it has to");
        }
        c.sleep.lost.store(false, Ordering::SeqCst);
        c.resume_controller();
        // Without Global Suspend nothing tells it from another state.
        if c.sleep.lost.load(Ordering::SeqCst) == hub_wakes {
            return TestResult::Fail("wrong answer about the state");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/legacy-sleep",
    smoke_legacy_sleep_uhci_controller
);

/// The snapshot and the power-off of a hibernation put the bus to sleep with
/// its controller. In between it is awake, and still held. A boot that restores
/// an image only stops the lists.
fn smoke_legacy_sleep_around_an_image() -> TestResult {
    let Some((c, _window)) = rig(Kind::Ohci) else {
        return TestResult::Skip("no DMA memory");
    };
    let c = Arc::new(c);
    c.ohci_start_lists();
    if block_on_spin(hold_for_image(&c)).is_err() || c.halted() {
        return TestResult::Fail("the bus is not awake for the memory of the image");
    }
    for _ in 0..2 {
        if take_down(&c, false, false).is_err() || !c.regs.asleep.load(Ordering::SeqCst) {
            return TestResult::Fail("the controller did not sleep");
        }
        // The register window is open again to look at the bus.
        c.regs.asleep.store(false, Ordering::SeqCst);
        let control = c.hc_control();
        c.regs.asleep.store(true, Ordering::SeqCst);
        if control.hcfs() != Hcfs::Suspend || !ohci_kept(control.0) {
            return TestResult::Fail("the bus did not sleep");
        }
        bring_up(&c);
        if c.regs.asleep.load(Ordering::SeqCst)
            || c.halted()
            || c.hc_control().0 & OHCI_LISTS != OHCI_LISTS
            || !c.sleep.held()
        {
            return TestResult::Fail("the bus is not awake for the image");
        }
    }
    c.release();
    if c.pause().is_err() || c.halted() || c.hc_control().0 & OHCI_LISTS != 0 {
        return TestResult::Fail("the lists run while the image comes back");
    }
    c.unpause();
    if c.sleep.held() || c.hc_control().0 & OHCI_LISTS != OHCI_LISTS {
        return TestResult::Fail("the controller did not go on without an image");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/legacy-sleep",
    smoke_legacy_sleep_around_an_image
);

/// A companion keeps the port that it got until the hardware takes it back.
fn smoke_legacy_companion_keeps_its_port() -> TestResult {
    let Some((c, _window)) = rig(Kind::Ehci) else {
        return TestResult::Skip("no DMA memory");
    };
    // EHCI shows nothing on a port of a companion.
    c.write_port(1, PortSc::PORT_POWER | PortSc::PORT_OWNER);
    if !c.companion_owns(1) {
        return TestResult::Fail("the port was taken back with a device on it");
    }
    c.write_port(1, CONNECTED);
    if c.companion_owns(1) {
        return TestResult::Fail("a port that came back counts as the companion's");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/legacy-sleep",
    smoke_legacy_companion_keeps_its_port
);

/// `usb_hcd_pci_shutdown`: the controller is off, and nobody reaches it any more.
fn smoke_legacy_controllers_shut_down() -> TestResult {
    use crate::ohci::regs as ohci_regs;
    use crate::uhci::regs as uhci_regs;
    const INTERVAL: u32 = 0x2778_2EDF;
    for kind in [Kind::Ehci, Kind::Ohci, Kind::Uhci] {
        let Some((c, _window)) = rig(kind) else {
            return TestResult::Skip("no DMA memory");
        };
        match kind {
            Kind::Ehci => {
                c.regs.write32(c.op(op_regs::USBCMD), EHCI_COMMAND);
                c.regs.write32(c.op(op_regs::USBINTR), EHCI_INTERRUPTS);
                c.regs.write32(c.op(op_regs::CONFIGFLAG), 1);
                c.write_port(1, RUNNING | PortSc::WAKE_MASK);
            }
            Kind::Ohci => c.ohci_write(ohci_regs::HC_FM_INTERVAL, INTERVAL),
            Kind::Uhci => {
                c.uhci_run();
                c.write_port(1, 0x95);
            }
        }
        c.shut_down();
        if !c.regs.asleep() || !c.sleep.held() {
            return TestResult::Fail("a controller that is off can still be used");
        }
        // The register window is open again to look at the controller.
        c.regs.asleep.store(false, Ordering::SeqCst);
        let off = match kind {
            Kind::Ehci => {
                let read = |register| c.regs.read32(c.op(register));
                read(op_regs::USBCMD) & ehci::UsbCmd::RUN_STOP == 0
                    && read(op_regs::USBINTR) == 0
                    && read(op_regs::CONFIGFLAG) == 0
                    // The model keeps the bits that a write would clear.
                    && c.port_status(1).1 == PortSc::RWC_MASK
            }
            Kind::Ohci => {
                let read = |register: usize| c.regs.read32(register as u64);
                read(ohci_regs::HC_COMMAND_STATUS) == OHCI_HCR
                    && read(ohci_regs::HC_INTERRUPT_DISABLE) == u32::MAX
                    && read(ohci_regs::HC_FM_INTERVAL) == INTERVAL
            }
            Kind::Uhci => {
                let read = |register: usize| c.regs.read16(register as u64);
                read(uhci_regs::USBCMD) == 0
                    && read(uhci_regs::USBINTR) == 0
                    && c.port_status(1).1 == 0
            }
        };
        if !off {
            return TestResult::Fail("a controller is not off as Linux leaves it");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/legacy-sleep",
    smoke_legacy_controllers_shut_down
);
