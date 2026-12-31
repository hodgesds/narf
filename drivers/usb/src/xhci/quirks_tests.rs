// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The quirks of controller models against models of their registers and of
//! their configuration space. No hardware is written and no wait can hang.
use super::*;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use narf_kernel_test::{kernel_test_in, TestResult};

/// Registers that keep what is written.
#[derive(Default)]
struct Registers {
    values: RefCell<Vec<(Reg, u32)>>,
    writes: RefCell<Vec<(Reg, u32)>>,
}

impl Registers {
    fn with(values: &[(Reg, u32)]) -> Self {
        Self {
            values: RefCell::new(values.to_vec()),
            ..Default::default()
        }
    }
}

impl Regs for Registers {
    fn read(&self, reg: Reg) -> u32 {
        let values = self.values.borrow();
        values
            .iter()
            .find(|(r, _)| *r == reg)
            .map_or(0, |(_, v)| *v)
    }
    fn write(&self, reg: Reg, value: u32) {
        self.writes.borrow_mut().push((reg, value));
        let mut values = self.values.borrow_mut();
        values.retain(|(r, _)| *r != reg);
        values.push((reg, value));
    }
    fn wait(&self, reg: Reg, mask: u32, want: u32, _ms: u64) -> bool {
        self.read(reg) & mask == want
    }
}

/// Each model gets the quirks that `xhci_pci_quirks` gives it, and one
/// without a quirk gets none.
fn smoke_xhci_quirks_follow_the_controller() -> TestResult {
    let intel = |device| Quirks::of(INTEL_VENDOR, device, 0);
    for device in [
        0x9d2f, 0xa12f, 0x22b5, 0x0aa8, 0x1aa8, 0x5aa8, 0x19d0, 0xa3af,
    ] {
        let quirks = intel(device);
        let cas = !matches!(device, 0x0aa8 | 0x1aa8 | 0xa3af);
        if !quirks.stuck_pme
            || quirks.missing_cas != cas
            || quirks.ssic_ports != (device == 0x22b5)
            || quirks.no_u3_at_boot
        {
            return TestResult::Fail("an Intel controller got the wrong quirks");
        }
    }
    // Every Intel controller can do U1 and U2.
    let plain_intel = Quirks {
        usb3_lpm: Some(LpmHost::Intel),
        ..Default::default()
    };
    for device in [0xa0ed, 0x51ed, 0x54ed] {
        let expected = Quirks {
            no_u3_at_boot: true,
            ..plain_intel
        };
        if intel(device) != expected {
            return TestResult::Fail("a Tiger Lake or Alder Lake PCH got the wrong quirks");
        }
    }
    let raven2 = Quirks::of(0x1022, 0x15e5, 0);
    if !raven2.reset_on_resume || !raven2.sparse_control {
        return TestResult::Fail("AMD Raven 2 lacks a quirk");
    }
    if !Quirks::of(0x1106, 0x3483, 0).reset_on_resume
        || !Quirks::of(0x1b21, 0x1142, 0).asmedia_flow_control
        || !Quirks::of(0x1912, 0x0014, 0).zero_64bit_registers
        || Quirks::of(0x1912, 0x0014, 0).reset_on_resume
    {
        return TestResult::Fail("a VIA, ASMedia or Renesas controller got the wrong quirks");
    }
    if !Quirks::of(0x1b73, 0x1000, 4).slow_halt || Quirks::of(0x1b73, 0x1000, 3).slow_halt {
        return TestResult::Fail("the slow halt does not follow the revision");
    }
    // Panther Point, Lynx Point-LP, Wildcat Point-LP and Lynx Point.
    let at_power_off = [0x1e31, 0x9c31, 0x9cb1, 0x8c31].map(|device| {
        let quirks = intel(device);
        (quirks.spurious_reboot, quirks.spurious_wakeup)
    });
    if at_power_off != [(true, false), (true, true), (true, true), (false, false)] {
        return TestResult::Fail("the wrong models get the workarounds of a power-off");
    }
    if Quirks::of(0x1022, 0x15b9, 0) != Quirks::default() || intel(0x461e) != plain_intel {
        return TestResult::Fail("a controller without quirks got one");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/quirks",
    smoke_xhci_quirks_follow_the_controller
);

/// AMD Renoir may not lose power in suspend-to-idle, and a controller whose
/// ports have to be read never.
fn smoke_xhci_d3cold_is_barred_by_quirks() -> TestResult {
    let renoir = Quirks::of(0x1022, 0x1639, 0);
    if renoir.d3cold_allowed(true)
        || !renoir.d3cold_allowed(false)
        || !Quirks::default().d3cold_allowed(true)
    {
        return TestResult::Fail("D3cold is not barred for suspend-to-idle on Renoir alone");
    }
    let polled = Quirks {
        compliance_timer: true,
        ..Default::default()
    };
    if polled.d3cold_allowed(true) || polled.d3cold_allowed(false) {
        return TestResult::Fail("a controller with the compliance timer may lose its power");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/quirks",
    smoke_xhci_d3cold_is_barred_by_quirks
);

/// The compliance timer needs both strings, and the ports are switched only
/// beside an Intel EHCI controller.
fn smoke_xhci_quirks_follow_the_machine() -> TestResult {
    let hp = b"Hewlett-Packard\0\0";
    for product in [
        &b"HP Z420 Workstation\0"[..],
        b"HP Z820 Workstation",
        b"HP Z1 Workstation",
    ] {
        if !has_faulty_redriver(hp, product) {
            return TestResult::Fail("a machine with the redriver was not recognised");
        }
    }
    if has_faulty_redriver(hp, b"HP Z440 Workstation")
        || has_faulty_redriver(b"LENOVO", b"Z420")
        || has_faulty_redriver(b"", b"")
    {
        return TestResult::Fail("a machine without the redriver got the timer");
    }
    let id = |vendor, class| DeviceId {
        vendor,
        device: 0x1e31,
        class,
        subsystem_vendor: 0,
        subsystem_id: 0,
    };
    let xhci = id(INTEL_VENDOR, 0x0c_03_30);
    let ehci = id(INTEL_VENDOR, CLASS_EHCI);
    let foreign = id(0x1022, CLASS_EHCI);
    if !shares_ports(&xhci, [xhci, foreign, ehci].into_iter())
        || shares_ports(&xhci, [xhci, foreign].into_iter())
        || shares_ports(&id(0x1022, 0x0c_03_30), [ehci].into_iter())
    {
        return TestResult::Fail("shared ports do not follow the EHCI controller");
    }
    let sony = DeviceId {
        subsystem_vendor: 0x104d,
        subsystem_id: 0x90a8,
        ..xhci
    };
    if shares_ports(&sony, [ehci].into_iter()) {
        return TestResult::Fail("the model that cannot switch its ports was switched");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/quirks",
    smoke_xhci_quirks_follow_the_machine
);

/// Before D3 the old PME is cleared and the SSIC ports are marked unused, and
/// after D3 the PME is cleared again and the ports count as used. A refused
/// suspend gives only the ports back.
fn smoke_xhci_quirks_write_around_d3() -> TestResult {
    let [ssic0, ssic1] = SSIC_PORT_CFG2;
    let start = [
        (PMCTRL, 0x5),
        (ssic0, SSIC_PROG_DONE | 1),
        (ssic1, SSIC_PROG_DONE | 2),
    ];
    let cherry_view = Quirks::of(INTEL_VENDOR, 0x22b5, 0);
    let regs = Registers::with(&start);
    cherry_view.before_d3(&regs);
    let unused = SSIC_PORT_UNUSED;
    let before = vec![
        (PMCTRL, PMCTRL_INTERNAL_PME | 0x5),
        (ssic0, 1),
        (ssic0, unused | 1),
        (ssic0, SSIC_PROG_DONE | unused | 1),
        (ssic1, 2),
        (ssic1, unused | 2),
        (ssic1, SSIC_PROG_DONE | unused | 2),
    ];
    if *regs.writes.borrow() != before {
        return TestResult::Fail("the writes before D3 are wrong");
    }
    let used = vec![
        (ssic0, unused | 1),
        (ssic0, 1),
        (ssic0, SSIC_PROG_DONE | 1),
        (ssic1, unused | 2),
        (ssic1, 2),
        (ssic1, SSIC_PROG_DONE | 2),
    ];
    regs.writes.borrow_mut().clear();
    cherry_view.d3_refused(&regs);
    if *regs.writes.borrow() != used {
        return TestResult::Fail("a refused suspend did not give the SSIC ports back");
    }
    let regs = Registers::with(&start);
    cherry_view.before_d3(&regs);
    regs.writes.borrow_mut().clear();
    cherry_view.after_d3(&regs);
    let mut after = used;
    after.push((PMCTRL, PMCTRL_INTERNAL_PME | 0x5));
    if *regs.writes.borrow() != after {
        return TestResult::Fail("the writes after D3 are wrong");
    }
    let regs = Registers::with(&[(SPARSE_CNTL_ENABLE, SPARSE_DISABLE | 1)]);
    Quirks::of(0x1022, 0x15e5, 0).before_d3(&regs);
    if *regs.writes.borrow() != [(SPARSE_CNTL_ENABLE, 1)] {
        return TestResult::Fail("the sparse control bit stays set on Raven 2");
    }
    let regs = Registers::with(&start);
    Quirks::default().before_d3(&regs);
    Quirks::default().after_d3(&regs);
    if !regs.writes.borrow().is_empty() {
        return TestResult::Fail("a controller without quirks was written");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/xhci/quirks", smoke_xhci_quirks_write_around_d3);

/// Only registers with an address above 4 GiB are cleared, on every
/// interrupter, once the controller no longer signals faults.
fn smoke_xhci_zeroes_high_addresses_before_a_reset() -> TestResult {
    let dcbaa = Reg::Op(op::OP_DCBAAP);
    let dcbaa_high = Reg::Op(op::OP_DCBAAP + 4);
    let erst = Reg::Ir0(IR_STRIDE + IR_ERSTBA_LO);
    let erst_high = Reg::Ir0(IR_STRIDE + IR_ERSTBA_HI);
    let regs = Registers::with(&[
        (USBCMD, op::USBCMD_HSEE | op::USBCMD_INTE),
        (dcbaa, 0x1000),
        (dcbaa_high, 1),
        (Reg::Ir0(IR_ERSTBA_LO), 0x2000),
        (erst, 0x3000),
        (erst_high, 1),
    ]);
    zero_64bit_registers(&regs, 2);
    let expected = [
        (USBCMD, op::USBCMD_INTE),
        (USBSTS, op::USBSTS_HSE),
        (dcbaa, 0),
        (dcbaa_high, 0),
        (erst, 0),
        (erst_high, 0),
    ];
    if *regs.writes.borrow() != expected {
        return TestResult::Fail("the wrong registers were cleared before the reset");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/quirks",
    smoke_xhci_zeroes_high_addresses_before_a_reset
);

/// A configuration space with the ASMedia control register.
#[derive(Default)]
struct Space {
    writes: RefCell<Vec<(u16, u32)>>,
    /// What the control register reads once `ready_for` commands were
    /// written. It reads 0 until then.
    control: Cell<u8>,
    ready_for: usize,
}

impl Config for Space {
    fn read8(&self, _offset: u16) -> u8 {
        let commands = self.writes.borrow();
        let commands = commands.iter().filter(|(o, _)| *o == ASMT_CONTROL);
        if commands.count() >= self.ready_for {
            self.control.get()
        } else {
            0
        }
    }
    fn write8(&self, offset: u16, value: u8) {
        self.write32(offset, u32::from(value));
    }
    fn read32(&self, offset: u16) -> u32 {
        match offset {
            INTEL_USB3PRM => 0xf,
            INTEL_USB2PRM => 0x3fff,
            _ => 0,
        }
    }
    fn write32(&self, offset: u16, value: u32) {
        self.writes.borrow_mut().push((offset, value));
    }
    fn wait(&self, _ms: u64, mut done: impl FnMut() -> bool) -> bool {
        done()
    }
}

/// The controller takes every port that its masks offer, SuperSpeed first.
fn smoke_xhci_takes_the_ports_from_ehci() -> TestResult {
    let space = Space::default();
    take_shared_ports(&space);
    if *space.writes.borrow() != [(INTEL_USB3_PSSEN, 0xf), (INTEL_XUSB2PR, 0x3fff)] {
        return TestResult::Fail("the shared ports were not switched in order");
    }
    let space = Space::default();
    give_ports_back(&space);
    if *space.writes.borrow() != [(INTEL_USB3_PSSEN, 0), (INTEL_XUSB2PR, 0)] {
        return TestResult::Fail("the EHCI controller did not get the ports back");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/quirks",
    smoke_xhci_takes_the_ports_from_ehci
);

/// The flow control is one register command, address first. A controller that
/// stays busy or is gone gets no further write.
fn smoke_xhci_sets_the_asmedia_flow_control() -> TestResult {
    let command = |word0, word1| {
        [
            (ASMT_DATA_WRITE0, word0),
            (ASMT_DATA_WRITE1, word1),
            (ASMT_CONTROL, u32::from(ASMT_CONTROL_WRITE)),
        ]
    };
    let address = command(0x10423, 0xfa30);
    let space = Space::default();
    set_asmedia_flow_control(&space);
    if *space.writes.borrow() != [address, command(0xba, 0)].concat() {
        return TestResult::Fail("the flow control was not written");
    }
    for control in [ASMT_CONTROL_WRITE, u8::MAX] {
        let stuck = Space {
            control: Cell::new(control),
            ready_for: 1,
            ..Default::default()
        };
        set_asmedia_flow_control(&stuck);
        if *stuck.writes.borrow() != address {
            return TestResult::Fail("a controller that did not take the address got the data");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/xhci/quirks",
    smoke_xhci_sets_the_asmedia_flow_control
);
