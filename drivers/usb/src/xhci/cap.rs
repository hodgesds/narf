// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! xHCI 1.2 Capability Register definitions (§5.3).
//!
//! Capability registers sit at BAR0 + 0 and describe the controller's
//! immutable parameters: `CAPLENGTH` (offset to operational regs),
//! `HCIVERSION`, `HCSPARAMS1/2/3`, `HCCPARAMS1/2`, `DBOFF` (offset to
//! doorbell array), `RTSOFF` (offset to runtime registers).
//!
//! The numeric constants are co-located with the implementation in
//! `super` (xhci/mod.rs) because the bring-up code reads these via
//! `MmioRegion::read32`. This file factors out the *decode* helpers
//! so anyone reading the spec can find the field layouts in one
//! place — see [`decode_hcsparams1`], [`decode_hccparams1`] and the
//! re-exported [`XhciCaps`] struct.

#![allow(dead_code)]

pub use super::XhciCaps;

/// Capability-register byte offsets (relative to BAR0 + 0). xHCI §5.3.
pub const CAP_CAPLENGTH: u64 = 0x00;
pub const CAP_HCIVERSION: u64 = 0x02;
pub const CAP_HCSPARAMS1: u64 = 0x04;
pub const CAP_HCSPARAMS2: u64 = 0x08;
pub const CAP_HCSPARAMS3: u64 = 0x0C;
pub const CAP_HCCPARAMS1: u64 = 0x10;
pub const CAP_DBOFF: u64 = 0x14;
pub const CAP_RTSOFF: u64 = 0x18;
pub const CAP_HCCPARAMS2: u64 = 0x1C;

/// Decoded HCSPARAMS1 (§5.3.3).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HcsParams1 {
    pub max_slots: u8,
    pub max_intrs: u16,
    pub max_ports: u8,
}

impl HcsParams1 {
    /// Decode the raw 32-bit register value into the three fields.
    /// `MaxSlots` is bits[7:0]; `MaxIntrs` is bits[18:8] (11 bits);
    /// `MaxPorts` is bits[31:24].
    pub const fn decode(v: u32) -> Self {
        Self {
            max_slots: (v & 0xFF) as u8,
            max_intrs: ((v >> 8) & 0x7FF) as u16,
            max_ports: ((v >> 24) & 0xFF) as u8,
        }
    }
}

/// Decoded HCSPARAMS2 (§5.3.4). MAXSCRATCHPAD_BUFS combines high bits
/// (bits[25:21]) and low bits (bits[31:27]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HcsParams2 {
    /// Isochronous Scheduling Threshold.
    pub ist: u8,
    /// Event Ring Segment Table Max — log2 of the maximum number of
    /// segments an interrupter can use.
    pub erst_max: u8,
    /// Number of scratchpad-buffer pointer pages the controller wants
    /// the OS to allocate. Reassembled from the high/low halves.
    pub max_scratchpad_bufs: u32,
}

impl HcsParams2 {
    pub const fn decode(v: u32) -> Self {
        let lo = (v >> 27) & 0x1F;
        let hi = (v >> 21) & 0x1F;
        let bufs = (hi << 5) | lo;
        Self {
            ist: (v & 0xF) as u8,
            erst_max: ((v >> 4) & 0xF) as u8,
            max_scratchpad_bufs: bufs,
        }
    }
}

/// Decoded HCSPARAMS3 (§5.3.5). Latency advertisements for U1/U2.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HcsParams3 {
    /// U1 Device Exit Latency, microseconds.
    pub u1_exit_latency_us: u8,
    /// U2 Device Exit Latency, microseconds.
    pub u2_exit_latency_us: u16,
}

impl HcsParams3 {
    pub const fn decode(v: u32) -> Self {
        Self {
            u1_exit_latency_us: (v & 0xFF) as u8,
            u2_exit_latency_us: ((v >> 16) & 0xFFFF) as u16,
        }
    }
}

/// Decoded HCCPARAMS1 (§5.3.6). The fields the bring-up path reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HccParams1 {
    /// AC64 — 64-bit DMA addressing supported.
    pub ac64: bool,
    /// BNC — Bandwidth Negotiation Capability.
    pub bnc: bool,
    /// CSZ — Context Size: 0 = 32 byte, 1 = 64 byte.
    pub csz_64byte: bool,
    /// PPC — Port Power Control.
    pub ppc: bool,
    /// PIND — Port Indicators.
    pub pind: bool,
    /// LHRC — Light Host Controller Reset Capability.
    pub lhrc: bool,
    /// LTC — Latency Tolerance Messaging Capability.
    pub ltc: bool,
    /// NSS — No Secondary SID Support.
    pub nss: bool,
    /// xECP — Extended Capabilities Pointer (DWORD units from MMIO base).
    pub xecp_dwords: u16,
    /// MaxPSASize — Max Primary Stream Array Size encode.
    pub max_psa_size: u8,
}

impl HccParams1 {
    pub const fn decode(v: u32) -> Self {
        Self {
            ac64: (v & 0x1) != 0,
            bnc: (v & (1 << 1)) != 0,
            csz_64byte: (v & (1 << 2)) != 0,
            ppc: (v & (1 << 3)) != 0,
            pind: (v & (1 << 4)) != 0,
            lhrc: (v & (1 << 5)) != 0,
            ltc: (v & (1 << 6)) != 0,
            nss: (v & (1 << 7)) != 0,
            max_psa_size: ((v >> 12) & 0xF) as u8,
            xecp_dwords: ((v >> 16) & 0xFFFF) as u16,
        }
    }

    /// Maximum bulk-stream count this host controller can offer
    /// (xHCI 1.2 §5.3.6 Table 5-13): the Primary Stream Array holds
    /// `2^(MaxPSASize+1)` entries; a `MaxPSASize` of 0 means streams
    /// are not supported. The usable stream IDs are 1..=this value
    /// (stream 0 is reserved).
    pub const fn max_streams(&self) -> u32 {
        hc_max_streams(self.max_psa_size)
    }
}

/// Maximum bulk-stream count a host controller offers, from its
/// HCCPARAMS1 `MaxPSASize` field (xHCI 1.2 §5.3.6 Table 5-13): the
/// Primary Stream Array holds `2^(MaxPSASize+1)` entries; 0 means
/// streams are not supported. `MaxPSASize` is a 4-bit field, so the
/// result tops out at 65536.
pub const fn hc_max_streams(max_psa_size: u8) -> u32 {
    // The field is 4 bits wide; a wider input is clamped to the
    // field maximum rather than shifting out of range. (`u8::min`
    // is not const on this toolchain, so the clamp is an `if`.)
    let n = if max_psa_size > 15 { 15 } else { max_psa_size };
    if n == 0 {
        0
    } else {
        1u32 << (n as u32 + 1)
    }
}

/// Convenience: decode HCSPARAMS1 directly.
pub fn decode_hcsparams1(v: u32) -> HcsParams1 {
    HcsParams1::decode(v)
}

/// Convenience: decode HCCPARAMS1 directly.
pub fn decode_hccparams1(v: u32) -> HccParams1 {
    HccParams1::decode(v)
}

/// LPM timeout planning for census gap 2: U1/U2 timeout fields are single
/// bytes in PORTPMSC, so out-of-range encodings are refused rather than
/// truncated; a device capable of neither state gets LPM disabled, and
/// U2-only devices never get a U1 timeout programmed.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XhciLpmTimeoutInput {
    /// u1 timeout units.
    pub u1_timeout_units: u32,
    /// u2 timeout units.
    pub u2_timeout_units: u32,
    /// u1 capable.
    pub u1_capable: bool,
    /// u2 capable.
    pub u2_capable: bool,
}

/// Outcome of the PORTPMSC U1/U2 timeout plan core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XhciLpmTimeoutDecision {
    /// ProgramU1U2.
    ProgramU1U2,
    /// ProgramU2Only.
    ProgramU2Only,
    /// ProgramU1Only.
    ProgramU1Only,
    /// DisableLpm.
    DisableLpm,
    /// RefuseTimeoutRange.
    RefuseTimeoutRange,
}

/// Decide the xhci lpm timeout outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_xhci_lpm_timeout(input: XhciLpmTimeoutInput) -> XhciLpmTimeoutDecision {
    if input.u1_timeout_units > 255 || input.u2_timeout_units > 255 {
        return XhciLpmTimeoutDecision::RefuseTimeoutRange;
    }
    if !input.u1_capable && !input.u2_capable {
        return XhciLpmTimeoutDecision::DisableLpm;
    }
    if input.u1_capable && input.u2_capable {
        return XhciLpmTimeoutDecision::ProgramU1U2;
    }
    if input.u2_capable {
        return XhciLpmTimeoutDecision::ProgramU2Only;
    }
    XhciLpmTimeoutDecision::ProgramU1Only
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn xhci_lpm_timeout_decision_code(decision: XhciLpmTimeoutDecision) -> u32 {
    match decision {
        XhciLpmTimeoutDecision::ProgramU1U2 => 0,
        XhciLpmTimeoutDecision::ProgramU2Only => 1,
        XhciLpmTimeoutDecision::ProgramU1Only => 2,
        XhciLpmTimeoutDecision::DisableLpm => 3,
        XhciLpmTimeoutDecision::RefuseTimeoutRange => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn xhci_lpm_timeout_is_refusal(decision: XhciLpmTimeoutDecision) -> bool {
    matches!(decision, XhciLpmTimeoutDecision::RefuseTimeoutRange)
}

#[cfg(test)]
mod xhci_lpm_timeout_wave3700_tests {
    use super::*;

    #[test]
    fn xhci_lpm_timeout_decision_table() {
        assert_eq!(
            decide_xhci_lpm_timeout(XhciLpmTimeoutInput {
                u1_timeout_units: 256,
                u2_timeout_units: 10,
                u1_capable: true,
                u2_capable: true
            }),
            XhciLpmTimeoutDecision::RefuseTimeoutRange
        );
        assert_eq!(
            decide_xhci_lpm_timeout(XhciLpmTimeoutInput {
                u1_timeout_units: 10,
                u2_timeout_units: 10,
                u1_capable: false,
                u2_capable: false
            }),
            XhciLpmTimeoutDecision::DisableLpm
        );
        assert_eq!(
            decide_xhci_lpm_timeout(XhciLpmTimeoutInput {
                u1_timeout_units: 10,
                u2_timeout_units: 10,
                u1_capable: true,
                u2_capable: true
            }),
            XhciLpmTimeoutDecision::ProgramU1U2
        );
        assert_eq!(
            decide_xhci_lpm_timeout(XhciLpmTimeoutInput {
                u1_timeout_units: 10,
                u2_timeout_units: 10,
                u1_capable: false,
                u2_capable: true
            }),
            XhciLpmTimeoutDecision::ProgramU2Only
        );
        assert_eq!(
            decide_xhci_lpm_timeout(XhciLpmTimeoutInput {
                u1_timeout_units: 10,
                u2_timeout_units: 10,
                u1_capable: true,
                u2_capable: false
            }),
            XhciLpmTimeoutDecision::ProgramU1Only
        );
        assert_eq!(
            xhci_lpm_timeout_decision_code(XhciLpmTimeoutDecision::ProgramU1U2),
            0
        );
        assert!(xhci_lpm_timeout_is_refusal(
            XhciLpmTimeoutDecision::RefuseTimeoutRange
        ));
    }
}
