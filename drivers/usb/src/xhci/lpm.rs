// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/usb/host/xhci.h (GPL-2.0) — PORTPMSC field layout
//   (PORT_U1_TIMEOUT / PORT_U2_TIMEOUT / PORT_FLA).
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci.h
//   Original authors: Sarah Sharp; Mathias Nyman
// - drivers/usb/host/xhci-pci.c (GPL-2.0) — XHCI_LPM_SUPPORT
//   quirk assignment, incl. the VIA VL805.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci-pci.c
//   Original authors: Sarah Sharp; Mathias Nyman
// - drivers/usb/host/xhci-hub.c (GPL-2.0) —
//   xhci_set_usb3_lpm_timeout PORTPMSC programming shape.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci-hub.c
//   Original authors: Sarah Sharp; Mathias Nyman
// Modified for NARF. Attribution updated 2026-12-14.

//! USB3 Link Power Management (U1/U2) PORTPMSC model (#3747).
//!
//! NARF already answers the capability questions —
//! `Xhci::root_hub_lpm_capable` (HCSPARAMS3 exit latencies) and
//! BOS `lpm_capable` (`usb_device_supports_lpm`) — but programs
//! no LPM state: no PORTPMSC write exists anywhere in the tree,
//! which is why the VL805 firmware slice (#3565) left Linux's
//! `XHCI_LPM_SUPPORT` quirk unimplemented. This module is the
//! pure half of closing that: the PORTPMSC field encode/decode,
//! the quirk gate that decides whether this controller may do
//! LPM at all, and the timeout plan. The MMIO setter is
//! `Xhci::set_port_lpm_timeouts`.
//!
//! Deliberately not here (remainder on #3747): enabling LPM in
//! enumeration (device `SET_FEATURE(U1_ENABLE/U2_ENABLE)`, SEL
//! computation, timeout policy defaults), and USB2 L1/BESL
//! (the USB2 PORTPMSC layout differs). Nothing calls the setter
//! yet, so port behaviour is unchanged.

/// PORTPMSC offset within the 16-byte port register set
/// (xHCI 1.2 §5.4.8: PORTSC / PORTPMSC / PORTLI / PORTHLPMC).
pub const PORTPMSC_OFFSET: u64 = 0x04;

/// Force Link PM Accept (Linux `PORT_FLA`, USB3 PORTPMSC bit 16):
/// the port accepts U1/U2 entry requests from the device even
/// when the timeout would not yet have expired.
pub const PORTPMSC_FLA: u32 = 1 << 16;

/// Timeout field value that disables U1/U2 entry for the port.
pub const LPM_TIMEOUT_DISABLED: u8 = 0;
/// Timeout field value for "never time out" (xHCI 1.2 §5.4.8:
/// 0xFF is infinite for both U1TO and U2TO). A plan never
/// produces it from a finite request; see [`plan_timeouts`].
pub const LPM_TIMEOUT_INFINITE: u8 = 0xFF;

/// U1/U2 inactivity timeouts for one USB3 root port, in
/// PORTPMSC field units: U1 in microseconds, U2 in 256 µs
/// increments (xHCI 1.2 §5.4.8). Zero disables that state.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LpmTimeouts {
    pub u1: u8,
    pub u2: u8,
}

impl LpmTimeouts {
    pub const DISABLED: Self = Self { u1: 0, u2: 0 };

    pub const fn any_enabled(self) -> bool {
        self.u1 != LPM_TIMEOUT_DISABLED || self.u2 != LPM_TIMEOUT_DISABLED
    }

    /// Encode into a PORTPMSC value, preserving every bit outside
    /// the U1TO [7:0] / U2TO [15:8] fields (FLA and reserved bits
    /// belong to whoever set them).
    pub const fn encode_into(self, portpmsc: u32) -> u32 {
        (portpmsc & !0xFFFF) | (self.u1 as u32) | ((self.u2 as u32) << 8)
    }

    pub const fn decode(portpmsc: u32) -> Self {
        Self {
            u1: (portpmsc & 0xFF) as u8,
            u2: ((portpmsc >> 8) & 0xFF) as u8,
        }
    }
}

/// Whether this host controller may do USB3 LPM at all. Linux
/// gates it on the `XHCI_LPM_SUPPORT` quirk
/// (`xhci_usb3_lpm_capable`): controllers not quirk-listed get
/// no LPM even if HCSPARAMS3 advertises exit latencies, because
/// too many implementations mishandle it. The table here starts
/// with the controllers this tree has a seam for — the VIA
/// VL805 (#3565) and the Alder Lake PCH/TCSS pair (#3828) — and
/// grows by quirk entries, not by default. Linux sets
/// XHCI_LPM_SUPPORT for every Intel vendor xHCI
/// (`xhci_pci_quirks`); widening this table to vendor-wide Intel
/// is the #3747 LPM-default call, not taken here.
pub const fn lpm_supported(vendor: u16, device: u16) -> bool {
    // VIA VL805: `xhci_pci_quirks` sets XHCI_LPM_SUPPORT.
    (vendor == super::VIA_VENDOR && device == super::VIA_VL805)
        // Alder Lake PCH (51ed) + TCSS/TB4 (461e): Intel vendor
        // quirk in Linux `xhci_pci_quirks`.
        || (vendor == super::INTEL_VENDOR
            && matches!(
                device,
                super::INTEL_ADL_PCH_XHCI | super::INTEL_ADL_TCSS_XHCI
            ))
}

/// Decide the timeouts to program for one port, or `None` to
/// leave LPM off. Inputs are the answers the tree already
/// computes: the quirk gate, the root hub's HCSPARAMS3 exit
/// latencies, the device's BOS SuperSpeed exit latencies
/// (`bU1DevExitLat` / `wU2DevExitLat`, via `Bos::ss`), and the
/// requested timeouts (policy — enumeration's choice, not this
/// model's). LPM stays off when the controller is not
/// quirk-listed, when either side advertises no exit latency
/// for a state, or when nothing was requested. A requested
/// 0xFF (infinite) is clamped to 0xFE: infinite timeout means
/// the link never enters the state the caller asked to enable,
/// which is a policy bug, not a setting.
pub fn plan_timeouts(
    vendor: u16,
    device: u16,
    hc_u1_exit_us: u8,
    hc_u2_exit_us: u16,
    dev_u1_exit_us: u8,
    dev_u2_exit_us: u16,
    requested: LpmTimeouts,
) -> Option<LpmTimeouts> {
    if !lpm_supported(vendor, device) {
        return None;
    }
    let clamp = |t: u8| {
        if t == LPM_TIMEOUT_INFINITE {
            LPM_TIMEOUT_INFINITE - 1
        } else {
            t
        }
    };
    let plan = LpmTimeouts {
        u1: if hc_u1_exit_us != 0 && dev_u1_exit_us != 0 {
            clamp(requested.u1)
        } else {
            LPM_TIMEOUT_DISABLED
        },
        u2: if hc_u2_exit_us != 0 && dev_u2_exit_us != 0 {
            clamp(requested.u2)
        } else {
            LPM_TIMEOUT_DISABLED
        },
    };
    plan.any_enabled().then_some(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portpmsc_round_trip_preserves_fla() {
        let t = LpmTimeouts { u1: 10, u2: 20 };
        let v = t.encode_into(PORTPMSC_FLA | 0xDEAD_0000);
        assert_eq!(v & PORTPMSC_FLA, PORTPMSC_FLA);
        assert_eq!(LpmTimeouts::decode(v), t);
        assert_eq!(LpmTimeouts::DISABLED.encode_into(v) & 0xFFFF, 0);
    }

    #[test]
    fn vl805_is_the_only_lpm_quirk_entry() {
        assert!(lpm_supported(
            super::super::VIA_VENDOR,
            super::super::VIA_VL805
        ));
        // Alder Lake PCH + TCSS xHCI (#3828): Intel LPM quirk.
        assert!(lpm_supported(
            super::super::INTEL_VENDOR,
            super::super::INTEL_ADL_PCH_XHCI
        ));
        assert!(lpm_supported(
            super::super::INTEL_VENDOR,
            super::super::INTEL_ADL_TCSS_XHCI
        ));
        // Other Intel xHCI stays unlisted until the #3747
        // vendor-wide LPM-default call; QEMU/AMD likewise.
        assert!(!lpm_supported(0x8086, 0x7AE0));
        assert!(!lpm_supported(0x1B36, 0x000D));
        assert!(!lpm_supported(0x1022, 0x15B9));
    }

    #[test]
    fn plan_requires_quirk_and_both_exit_latencies() {
        let (v, d) = (super::super::VIA_VENDOR, super::super::VIA_VL805);
        let req = LpmTimeouts { u1: 5, u2: 6 };
        assert_eq!(plan_timeouts(v, d, 1, 10, 1, 10, req), Some(req));
        // Not quirk-listed.
        assert_eq!(plan_timeouts(0x1022, 0x15B9, 1, 10, 1, 10, req), None);
        // Device advertises no U1 exit latency: U1 off, U2 stays.
        assert_eq!(
            plan_timeouts(v, d, 1, 10, 0, 10, req),
            Some(LpmTimeouts { u1: 0, u2: 6 })
        );
        // Nothing requested / nothing survives.
        assert_eq!(
            plan_timeouts(v, d, 1, 10, 1, 10, LpmTimeouts::DISABLED),
            None
        );
        assert_eq!(plan_timeouts(v, d, 0, 0, 1, 10, req), None);
        // Infinite clamps to the largest finite timeout.
        assert_eq!(
            plan_timeouts(v, d, 1, 10, 1, 10, LpmTimeouts { u1: 0xFF, u2: 0xFF }),
            Some(LpmTimeouts { u1: 0xFE, u2: 0xFE })
        );
    }
}
