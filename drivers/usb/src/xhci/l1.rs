// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/host/xhci.c (GPL-2.0): xhci_set_usb2_hardware_lpm,
//   xhci_change_max_exit_latency.
// - drivers/usb/host/xhci-mem.c (GPL-2.0): xhci_add_in_port.
// - drivers/usb/host/xhci-port.h, xhci-ext-caps.h (GPL-2.0): PORTPMSC and
//   PORTHLPMC of a USB 2 port, XHCI_HLC, XHCI_BLC.
//   Original authors: Sarah Sharp; Andiry Xu; Mathias Nyman
// Linux kernel credits: see LICENSES.md.

//! The registers of USB 2 link power management. `usb2_lpm` decides.

use narf_time::Deadline;

use super::op::PortLinkState;
use super::{
    Xhci, XhciError, CAP_CAPLENGTH, CAP_HCSPARAMS3, OP_PORTSC_BASE, PORT_REGS_STRIDE,
    TRB_TYPE_EVAL_CONTEXT_CMD,
};

pub(super) const PORTPMSC: u64 = 0x4;
const PORTHLPMC: u64 = 0xC;

const PORT_RWE: u32 = 1 << 3;
const PORT_HIRD_MASK: u32 = 0xF << 4;
const PORT_L1DS_MASK: u32 = 0xFF << 8;
const PORT_HLE: u32 = 1 << 16;

/// `XHCI_HLC` and `XHCI_BLC` of a Supported Protocol Capability.
const HLC: u32 = 1 << 19;
const BLC: u32 = 1 << 20;

/// How long the link may take to become active.
const ACTIVE_MS: u64 = 10;

/// What a root port can do with L1.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum L1Port {
    None,
    /// It takes the wakeup time as HIRD.
    Hird,
    /// It takes the wakeup time as BESL.
    Besl,
}

/// `xhci_add_in_port`: the ports of a Supported Protocol Capability with these
/// bits (dword 2). The version of the controller is not looked at here.
pub(super) fn port_of(major: u8, protocol: u32) -> L1Port {
    if major == 3 || protocol & HLC == 0 {
        L1Port::None
    } else if protocol & BLC != 0 {
        L1Port::Besl
    } else {
        L1Port::Hird
    }
}

/// PORTPMSC with everything set but the bit that starts L1. That bit follows
/// in a write of its own.
pub(super) fn prepared(portpmsc: u32, slot: u8, besl: u8) -> u32 {
    (portpmsc & !PORT_HIRD_MASK) | (u32::from(besl & 0xF) << 4) | PORT_RWE | (u32::from(slot) << 8)
}

/// PORTPMSC without L1.
pub(super) fn stopped(portpmsc: u32) -> u32 {
    portpmsc & !(PORT_HLE | PORT_RWE | PORT_HIRD_MASK | PORT_L1DS_MASK)
}

impl Xhci {
    pub(super) fn port_reg(&self, port: u8, register: u64) -> Option<u64> {
        (1..=self.caps.max_ports).contains(&port).then(|| {
            self.op_off + OP_PORTSC_BASE + (u64::from(port) - 1) * PORT_REGS_STRIDE + register
        })
    }

    /// What root port `port` can do. Controllers before xHCI 1.0 have no L1
    /// without software.
    pub(crate) fn l1_port(&self, port: u8) -> L1Port {
        // SAFETY: mapped MMIO; a read-only capability register, whose upper
        // half is HCIVERSION.
        let version = unsafe { self.mmio.read32(CAP_CAPLENGTH) } >> 16;
        if version < 0x100 {
            return L1Port::None;
        }
        self.l1_ports[usize::from(port)]
    }

    /// `HCS_U2_LATENCY`.
    pub(crate) fn u2_exit_latency_us(&self) -> u16 {
        // SAFETY: mapped MMIO; a read-only capability register.
        (unsafe { self.mmio.read32(CAP_HCSPARAMS3) } >> 16) as u16
    }

    /// Write `value` and read it back, which flushes the write.
    pub(super) fn write_port_reg(&self, offset: u64, value: u32) -> u32 {
        // SAFETY: mapped MMIO; `port_reg` checked the port.
        unsafe {
            self.mmio.write32(offset, value);
            self.mmio.read32(offset)
        }
    }

    pub(crate) fn write_porthlpmc(&self, port: u8, value: u32) {
        if let Some(offset) = self.port_reg(port, PORTHLPMC) {
            self.write_port_reg(offset, value);
        }
    }

    /// Let the link of the device in `slot` rest between transfers.
    pub(crate) fn start_l1(&self, port: u8, slot: u8, besl: u8) {
        let Some(offset) = self.port_reg(port, PORTPMSC) else {
            return;
        };
        // SAFETY: mapped MMIO; `port_reg` checked the port.
        let before = unsafe { self.mmio.read32(offset) };
        let now = self.write_port_reg(offset, prepared(before, slot, besl));
        self.write_port_reg(offset, now | PORT_HLE);
    }

    pub(crate) fn stop_l1(&self, port: u8) {
        let Some(offset) = self.port_reg(port, PORTPMSC) else {
            return;
        };
        // SAFETY: mapped MMIO; `port_reg` checked the port.
        let before = unsafe { self.mmio.read32(offset) };
        self.write_port_reg(offset, stopped(before));
    }

    /// Wait until the link of `port` is in U0. It may take a while longer.
    pub(crate) async fn wait_for_active_link(&self, port: u8) {
        let deadline = Deadline::after_ms(ACTIVE_MS);
        while self.portsc(port).and_then(PortLinkState::from_portsc) != Some(PortLinkState::U0) {
            if deadline.expired() {
                return;
            }
            narf_scheduler::yield_now().await;
        }
    }

    /// `xhci_change_max_exit_latency`: how long the link of the device in
    /// `slot` may take to wake up.
    pub(crate) async fn set_max_exit_latency(&self, slot: u8, us: u16) -> Result<(), XhciError> {
        self.change_slot_context(slot, TRB_TYPE_EVAL_CONTEXT_CMD, |_, words| {
            let changes = words[1] & 0xFFFF != u32::from(us);
            words[1] = (words[1] & !0xFFFF) | u32::from(us);
            changes
        })
        .await
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The words that Linux writes to a port, and which ports can do L1. No
    /// register is touched.
    fn smoke_xhci_l1_port_words() -> TestResult {
        // The test mode in bits 28 to 31 is not L1's.
        const OTHER: u32 = 5 << 28;
        let before = OTHER | PORT_HLE | 0x7F << 8 | 0xF << 4 | PORT_RWE;
        let on = prepared(stopped(before), 9, 4);
        if on != OTHER | 9 << 8 | 4 << 4 | PORT_RWE {
            return TestResult::Fail("a port is told the wrong device or time");
        }
        if stopped(on | PORT_HLE) != OTHER {
            return TestResult::Fail("L1 leaves something behind");
        }
        if port_of(2, HLC | BLC) != L1Port::Besl
            || port_of(2, HLC) != L1Port::Hird
            || port_of(2, BLC) != L1Port::None
            || port_of(3, HLC | BLC) != L1Port::None
        {
            return TestResult::Fail("wrong ports can do L1");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/xhci/l1", smoke_xhci_l1_port_words);
}
