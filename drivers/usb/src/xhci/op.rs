// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/usb/host/xhci.h (GPL-2.0) — PORTSC bit positions
//   (PORT_WCE/WDE/WOE, PORT_DR, PORT_WPR) and PLS encodings.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci.h
//   Original authors: Sarah Sharp; Mathias Nyman
// - drivers/usb/host/xhci-hub.c (GPL-2.0) — warm-reset selection
//   for Inactive/Compliance link states.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci-hub.c
//   Original authors: Sarah Sharp; Mathias Nyman
// Modified for NARF. Attribution updated 2026-12-14.

//! xHCI 1.2 Operational Register definitions (§5.4).
//!
//! Operational registers sit at `BAR0 + CAPLENGTH`. They are the
//! mutable controller-state surface: USBCMD/USBSTS, PAGESIZE, CRCR,
//! DCBAAP, CONFIG, and the per-port register set starting at
//! offset 0x400.
//!
//! This file factors out *decode helpers* for the bitfields. The
//! register-read calls themselves live in `super` (xhci/mod.rs) so
//! the MMIO unsafety stays local to the bring-up + ISR paths.

#![allow(dead_code)]

/// Operational-register byte offsets, relative to op_base = BAR0 + CAPLENGTH.
pub const OP_USBCMD: u64 = 0x00;
pub const OP_USBSTS: u64 = 0x04;
pub const OP_PAGESIZE: u64 = 0x08;
pub const OP_DNCTRL: u64 = 0x14;
pub const OP_CRCR: u64 = 0x18;
pub const OP_DCBAAP: u64 = 0x30;
pub const OP_CONFIG: u64 = 0x38;
/// Port Register Set base offset (§5.4.8). One 16-byte block per port.
pub const OP_PORTSC_BASE: u64 = 0x400;
pub const PORT_REGS_STRIDE: u64 = 0x10;

// USBCMD bits (§5.4.1).
pub const USBCMD_RS: u32 = 1 << 0; // Run/Stop
pub const USBCMD_HCRST: u32 = 1 << 1; // Host Controller Reset
pub const USBCMD_INTE: u32 = 1 << 2; // Interrupter Enable
pub const USBCMD_HSEE: u32 = 1 << 3; // Host System Error Enable
pub const USBCMD_LHCRST: u32 = 1 << 7; // Light Host Controller Reset
pub const USBCMD_CSS: u32 = 1 << 8; // Controller Save State
pub const USBCMD_CRS: u32 = 1 << 9; // Controller Restore State
pub const USBCMD_EWE: u32 = 1 << 10; // Enable Wrap Event

// USBSTS bits (§5.4.2).
pub const USBSTS_HCH: u32 = 1 << 0; // Host Controller Halted
pub const USBSTS_HSE: u32 = 1 << 2; // Host System Error
pub const USBSTS_EINT: u32 = 1 << 3; // Event Interrupt
pub const USBSTS_PCD: u32 = 1 << 4; // Port Change Detect
pub const USBSTS_SSS: u32 = 1 << 8; // Save State Status
pub const USBSTS_RSS: u32 = 1 << 9; // Restore State Status
pub const USBSTS_SRE: u32 = 1 << 10; // Save/Restore Error
pub const USBSTS_CNR: u32 = 1 << 11; // Controller Not Ready
pub const USBSTS_HCE: u32 = 1 << 12; // Host Controller Error

// PORTSC bits (§5.4.8).
pub const PORTSC_CCS: u32 = 1 << 0; // Current Connect Status (RO)
pub const PORTSC_PED: u32 = 1 << 1; // Port Enabled / Disabled (RW1C)
pub const PORTSC_OCA: u32 = 1 << 3; // Over-current Active
pub const PORTSC_PR: u32 = 1 << 4; // Port Reset (RWS)
/// PLS — Port Link State, bits[8:5].
pub const PORTSC_PLS_SHIFT: u32 = 5;
pub const PORTSC_PLS_MASK: u32 = 0xF << PORTSC_PLS_SHIFT;
pub const PORTSC_PP: u32 = 1 << 9; // Port Power
/// Port Speed, bits[13:10].
pub const PORTSC_SPEED_SHIFT: u32 = 10;
pub const PORTSC_SPEED_MASK: u32 = 0xF << PORTSC_SPEED_SHIFT;
pub const PORTSC_LWS: u32 = 1 << 16; // Port Link State Write Strobe
pub const PORTSC_CSC: u32 = 1 << 17; // Connect Status Change (RW1C)
pub const PORTSC_PEC: u32 = 1 << 18; // Port Enable Change (RW1C)
pub const PORTSC_WRC: u32 = 1 << 19; // Warm Port Reset Change (RW1C)
pub const PORTSC_OCC: u32 = 1 << 20; // Over-current Change (RW1C)
pub const PORTSC_PRC: u32 = 1 << 21; // Port Reset Change (RW1C)
pub const PORTSC_PLC: u32 = 1 << 22; // Port Link State Change (RW1C)
pub const PORTSC_CEC: u32 = 1 << 23; // Port Config Error Change (RW1C)
/// Cold Attach Status (Linux `PORT_CAS`, RO): a USB 3 device is there, but
/// the port needs a warm reset to connect to it.
pub const PORTSC_CAS: u32 = 1 << 24;
/// Wake on Connect Enable (Linux `PORT_WCE`): a connect on this
/// port wakes a suspended controller. Arming is the root-port
/// suspend slice (#3747); the bit is named here so neutral
/// writebacks preserve it.
pub const PORTSC_WCE: u32 = 1 << 25;
/// Wake on Disconnect Enable (Linux `PORT_WDE`).
pub const PORTSC_WDE: u32 = 1 << 26;
/// Wake on Over-current Enable (Linux `PORT_WOE`).
pub const PORTSC_WOE: u32 = 1 << 27;
/// Device Removable (Linux `PORT_DR`, RO): the attached device is
/// not removable. Never written back as a request; preserved by
/// neutral writebacks.
pub const PORTSC_DR: u32 = 1 << 30;
/// Warm Port Reset (Linux `PORT_WPR`, RWS): USB3-only reset that
/// also retrains the link from Inactive/ComplianceMode, where a
/// hot reset (`PORTSC_PR`) cannot recover the port. Self-clears;
/// completion latches `PORTSC_WRC`.
pub const PORTSC_WPR: u32 = 1 << 31;
/// Aggregate of all RW1C change bits in PORTSC[23:17].
pub const PORTSC_CHG_MASK: u32 = 0x00FE_0000;

/// PORTSC.PLS encoding (§5.4.8 Table 5-27).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortLinkState {
    U0 = 0,
    U1 = 1,
    U2 = 2,
    U3Suspended = 3,
    Disabled = 4,
    RxDetect = 5,
    Inactive = 6,
    Polling = 7,
    Recovery = 8,
    HotReset = 9,
    ComplianceMode = 10,
    TestMode = 11,
    Resume = 15,
}

impl PortLinkState {
    pub fn from_portsc(v: u32) -> Option<Self> {
        let pls = (v >> PORTSC_PLS_SHIFT) & 0xF;
        Some(match pls {
            0 => Self::U0,
            1 => Self::U1,
            2 => Self::U2,
            3 => Self::U3Suspended,
            4 => Self::Disabled,
            5 => Self::RxDetect,
            6 => Self::Inactive,
            7 => Self::Polling,
            8 => Self::Recovery,
            9 => Self::HotReset,
            10 => Self::ComplianceMode,
            11 => Self::TestMode,
            15 => Self::Resume,
            _ => return None,
        })
    }
}

/// Decoded PORTSC view useful for tests + diagnostics.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PortStatus {
    pub connected: bool,
    pub enabled: bool,
    pub powered: bool,
    pub reset_in_progress: bool,
    pub over_current: bool,
    pub link_state: Option<PortLinkState>,
    pub speed_code: u8,
    pub csc: bool,
    pub prc: bool,
}

impl PortStatus {
    pub fn decode(v: u32) -> Self {
        Self {
            connected: (v & PORTSC_CCS) != 0,
            enabled: (v & PORTSC_PED) != 0,
            powered: (v & PORTSC_PP) != 0,
            reset_in_progress: (v & PORTSC_PR) != 0,
            over_current: (v & PORTSC_OCA) != 0,
            link_state: PortLinkState::from_portsc(v),
            speed_code: ((v & PORTSC_SPEED_MASK) >> PORTSC_SPEED_SHIFT) as u8,
            csc: (v & PORTSC_CSC) != 0,
            prc: (v & PORTSC_PRC) != 0,
        }
    }

    /// Compose a safe RW1C writeback that preserves RO/RWS state while
    /// clearing the requested change bits. xHCI requires you NOT touch
    /// the PR bit while clearing changes, otherwise you accidentally
    /// re-trigger reset on some controllers.
    pub fn clear_changes_value(orig: u32, clear: u32) -> u32 {
        // Strip all change-bits from the live value, then OR back only
        // the bits the caller wants to clear (RW1C).
        let preserved = orig & !(PORTSC_CHG_MASK | PORTSC_PED | PORTSC_PR);
        preserved | (clear & PORTSC_CHG_MASK)
    }
}

/// Which reset a root port needs (Linux `xhci-hub.c`
/// `xhci_set_port_feature` / hub.c `hub_port_reset`): a USB3 port
/// whose link sits in Inactive or ComplianceMode does not answer a
/// hot reset — the link itself must retrain, which is what the
/// warm (BH) reset does. Every other state, and every USB2 port,
/// takes the hot reset.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortResetKind {
    Hot,
    Warm,
}

pub fn port_reset_kind(portsc: u32, usb3: bool) -> PortResetKind {
    if usb3
        && matches!(
            PortLinkState::from_portsc(portsc),
            Some(PortLinkState::Inactive | PortLinkState::ComplianceMode)
        )
    {
        PortResetKind::Warm
    } else {
        PortResetKind::Hot
    }
}

/// PORTSC value that starts a reset of `kind` from the live value
/// `orig`: neutral writeback (PED/PR/LWS never echoed — echoing
/// LWS with the live PLS would command a link-state transition)
/// plus PP and exactly one reset bit. The reset-completion change
/// bits (PRC/WRC) are cleared in the same write so
/// [`port_reset_complete`] sees this reset's edge, not a stale
/// latch from an earlier one. Wake-enable bits (WCE/WDE/WOE) are
/// preserved.
pub fn port_reset_write_value(orig: u32, kind: PortResetKind) -> u32 {
    let neutral =
        PortStatus::clear_changes_value(orig, PORTSC_PRC | PORTSC_WRC) & !PORTSC_LWS & !PORTSC_WPR;
    let bit = match kind {
        PortResetKind::Hot => PORTSC_PR,
        PortResetKind::Warm => PORTSC_WPR,
    };
    neutral | PORTSC_PP | bit
}

/// Whether a reset of `kind` has completed in `portsc`: the reset
/// bit self-cleared and its change bit latched (PRC for hot, WRC
/// for warm; a warm reset may latch PRC as well, so WRC alone is
/// the completion signal Linux waits on).
pub fn port_reset_complete(portsc: u32, kind: PortResetKind) -> bool {
    match kind {
        PortResetKind::Hot => portsc & PORTSC_PR == 0 && portsc & PORTSC_PRC != 0,
        PortResetKind::Warm => portsc & PORTSC_WPR == 0 && portsc & PORTSC_WRC != 0,
    }
}

/// PORTSC value that suspends a root port (Linux
/// `xhci_set_link_state` to `XDEV_U3` from
/// `xhci_set_port_feature(PORT_SUSPEND)`): neutral writeback,
/// PLS=U3 with LWS strobe, and the wake enables armed
/// (WCE/WDE/WOE) so connect/disconnect/over-current on the
/// suspended port raises a Port Status Change Event — the
/// remote-wake half #3747 lacked. `None` when the port has no
/// enabled device or is not in U0/U1/U2 (suspending RxDetect/
/// Inactive/Compliance would strand the link).
pub fn port_suspend_write_value(orig: u32) -> Option<u32> {
    if orig & PORTSC_CCS == 0 || orig & PORTSC_PED == 0 {
        return None;
    }
    if !port_is_active(orig) {
        return None;
    }
    let neutral = PortStatus::clear_changes_value(orig, PORTSC_PLC) & !PORTSC_PLS_MASK;
    Some(
        neutral
            | PORTSC_PP
            | ((PortLinkState::U3Suspended as u32) << PORTSC_PLS_SHIFT)
            | PORTSC_LWS
            | PORTSC_WCE
            | PORTSC_WDE
            | PORTSC_WOE,
    )
}

/// PORTSC value that resumes a suspended root port. USB3
/// links go straight to U0 (Linux `xhci_set_link_state`
/// `XDEV_U0`); USB2 ports first take PLS=Resume (15) so the
/// device sees resume signalling, then U0 after the resume
/// interval — `resume_signalling` selects that first write.
/// Wake enables stay armed. `None` when not in U3, or in Resume
/// for the second write.
pub fn port_resume_write_value(orig: u32, usb3: bool, resume_signalling: bool) -> Option<u32> {
    match PortLinkState::from_portsc(orig) {
        Some(PortLinkState::U3Suspended) => {}
        Some(PortLinkState::Resume) if !resume_signalling => {}
        _ => return None,
    }
    let target = if !usb3 && resume_signalling {
        PortLinkState::Resume
    } else {
        PortLinkState::U0
    };
    let neutral = PortStatus::clear_changes_value(orig, PORTSC_PLC) & !PORTSC_PLS_MASK;
    Some(
        neutral
            | PORTSC_PP
            | ((target as u32) << PORTSC_PLS_SHIFT)
            | PORTSC_LWS
            | PORTSC_WCE
            | PORTSC_WDE
            | PORTSC_WOE,
    )
}

/// Whether `portsc` shows a suspended root port (PLS=U3).
pub fn port_is_suspended(portsc: u32) -> bool {
    PortLinkState::from_portsc(portsc) == Some(PortLinkState::U3Suspended)
}

/// Whether the link is in U0, or in U1 or U2, which it leaves by itself when
/// there is something to transfer.
pub(crate) fn port_is_active(portsc: u32) -> bool {
    matches!(
        PortLinkState::from_portsc(portsc),
        Some(PortLinkState::U0 | PortLinkState::U1 | PortLinkState::U2)
    )
}
