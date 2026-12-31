// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/host/xhci.c (GPL-2.0): compliance_mode_recovery,
//   compliance_mode_recovery_timer_init, xhci_all_ports_seen_u0.
// - drivers/usb/host/xhci-hub.c (GPL-2.0): xhci_hub_report_usb3_link_state,
//   xhci_del_comp_mod_timer, xhci_port_missing_cas_quirk.
//   Original authors: Sarah Sharp; Mathias Nyman
// - drivers/usb/core/hub.c (GPL-2.0): hub_port_reset, hub_port_wait_reset.
// Linux kernel credits: see LICENSES.md.

//! USB 3 root ports that hang before they report a device. Only a warm
//! reset frees such a port.
//!
//! - A controller that finds a device but cannot connect to it, as after a
//!   sleep without power, sets Cold Attach Status (xHCI 1.2, 4.19.8).
//! - Some Intel controllers do not set it after a sleep
//!   (`XHCI_MISSING_CAS`). The bus resume looks for the link state instead.
//! - Behind an SN65LVPE502CP redriver a port can end up in compliance mode,
//!   which raises no event (`XHCI_COMP_MODE_QUIRK`). The supervisor of such a
//!   controller looks at the ports every 2 s, until each has been in U0 once.
//!   After that a port does not get there any more, until the next sleep or
//!   reset.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_time::Deadline;

use super::op::{self, PortLinkState, PortResetKind};
use super::sleep::{neutral, WAKE_BITS};
use super::Xhci;

/// `COMP_MODE_RCVRY_MSECS`.
const COMPLIANCE_CHECK_NS: u64 = 2_000_000_000;
/// `PORT_RESET_TRIES`, `HUB_BH_RESET_TIME` and `HUB_RESET_TIMEOUT`.
const RESET_TRIES: usize = 5;
const RESET_POLL_MS: u64 = 50;
const RESET_TIMEOUT_MS: u64 = 800;

/// Whether a USB 3 port hangs. Compliance mode counts only with the timer
/// (`xhci_hub_report_usb3_link_state`).
fn is_stuck(portsc: u32, compliance_timer: bool) -> bool {
    portsc & op::PORTSC_CCS == 0
        && (portsc & op::PORTSC_CAS != 0
            || compliance_timer
                && PortLinkState::from_portsc(portsc) == Some(PortLinkState::ComplianceMode))
}

/// `xhci_port_missing_cas_quirk`: the warm reset of a USB 3 port that hangs
/// after a sleep, unless the controller shows it by itself.
pub(super) fn missing_cas_step(portsc: u32) -> Option<u32> {
    (portsc & (op::PORTSC_CCS | op::PORTSC_CAS) == 0
        && matches!(
            PortLinkState::from_portsc(portsc),
            Some(PortLinkState::Polling | PortLinkState::ComplianceMode)
        ))
    .then_some(neutral(portsc) & !WAKE_BITS | op::PORTSC_WPR)
}

/// A set of root ports.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Ports([u128; 2]);

impl Ports {
    fn set(&mut self, port: u8, member: bool) {
        let word = &mut self.0[usize::from(port >> 7)];
        let bit = 1u128 << (port & 127);
        *word = if member { *word | bit } else { *word & !bit };
    }

    fn contains(&self, port: u8) -> bool {
        self.0[usize::from(port >> 7)] & (1u128 << (port & 127)) != 0
    }
}

/// What the looks at the ports have found so far.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Seen {
    /// The ports that were in U0 (`port_status_u0`).
    u0: Ports,
    /// The ports that hung at the last look.
    stuck: Ports,
    /// When the next compliance check is due, in monotonic ns
    /// (`comp_mode_recovery_timer`).
    check_at: Option<u64>,
}

impl Seen {
    /// Look at the USB 3 `ports`. Returns those to reset now: a port that did
    /// not hang before, or any that hangs when the check is due. A port that
    /// stays stuck is so not reset over and over.
    fn look(&mut self, ports: &[(u8, u32)], compliance_timer: bool, now: u64) -> Vec<u8> {
        let due = self.check_at.is_some_and(|at| at <= now);
        let mut reset = Vec::new();
        for &(port, portsc) in ports {
            let stuck = is_stuck(portsc, compliance_timer);
            if stuck && (due || !self.stuck.contains(port)) {
                reset.push(port);
            }
            self.stuck.set(port, stuck);
            if PortLinkState::from_portsc(portsc) == Some(PortLinkState::U0) {
                self.u0.set(port, true);
            }
        }
        if !compliance_timer || ports.iter().all(|&(port, _)| self.u0.contains(port)) {
            self.check_at = None;
        } else if due || self.check_at.is_none() {
            self.check_at = Some(now.saturating_add(COMPLIANCE_CHECK_NS));
        }
        reset
    }
}

pub(super) struct StuckPorts(IrqSafeSpinLock<Seen>);

impl StuckPorts {
    pub(super) fn new() -> Self {
        Self(IrqSafeSpinLock::new(Seen::default()))
    }

    /// `compliance_mode_recovery_timer_init`: after a sleep or a reset every
    /// port may hang again.
    pub(super) fn forget(&self) {
        *self.0.lock() = Seen::default();
    }
}

impl Xhci {
    /// Free the USB 3 root ports that hang. Part of a supervisor cycle.
    pub(crate) async fn reset_stuck_ports(&self) {
        let ports: Vec<(u8, u32)> = (1..=self.caps.max_ports)
            .filter(|&port| self.port_protocol(port) == 3)
            .filter_map(|port| Some((port, self.portsc(port)?)))
            .collect();
        let stuck = self.stuck_ports.0.lock().look(
            &ports,
            self.quirks.compliance_timer,
            narf_time::monotonic_ns(),
        );
        for port in stuck {
            self.warm_reset(port).await;
        }
    }

    /// When the supervisor has to call [`Self::reset_stuck_ports`] without an
    /// event, in monotonic ns.
    pub(crate) fn compliance_check_at(&self) -> Option<u64> {
        self.stuck_ports.0.lock().check_at
    }

    /// `hub_port_reset` with a warm reset, for a port without a device.
    async fn warm_reset(&self, port: u8) {
        for _ in 0..RESET_TRIES {
            let portsc = self.portsc(port).unwrap_or(0);
            if !is_stuck(portsc, self.quirks.compliance_timer) {
                return;
            }
            self.write_portsc(
                port,
                op::port_reset_write_value(portsc, PortResetKind::Warm),
            );
            let deadline = Deadline::after_ms(RESET_TIMEOUT_MS);
            let portsc = loop {
                narf_time::sleep_ms(RESET_POLL_MS).await;
                let portsc = self.portsc(port).unwrap_or(0);
                if portsc & (op::PORTSC_PR | op::PORTSC_CCS) == op::PORTSC_CCS || deadline.expired()
                {
                    break portsc;
                }
            };
            // C_RESET, C_BH_PORT_RESET and C_PORT_LINK_STATE. The next cycle
            // needs the connect change.
            let done = op::PORTSC_PRC | op::PORTSC_WRC | op::PORTSC_PLC;
            self.write_portsc(port, neutral(portsc) | done);
        }
    }

    /// Apply [`missing_cas_step`] to `port`; whether it was reset.
    pub(super) fn reset_missing_cas(&self, port: u8, portsc: u32) -> bool {
        if !self.quirks.missing_cas || self.port_protocol(port) != 3 {
            return false;
        }
        let Some(value) = missing_cas_step(portsc) else {
            return false;
        };
        self.write_portsc(port, value);
        // Flush the write.
        let _ = self.portsc(port);
        true
    }
}

#[cfg(feature = "kernel-test")]
#[path = "stuck_ports_tests.rs"]
mod tests;
