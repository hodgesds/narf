// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RMI F11 query-capability decode chain (Refs #2780).
//!
//! NARF reads F11 Query1 (finger count) and the control maxima,
//! and nothing else: `has_abs` / `has_rel` / `has_gestures` /
//! `has_dribble` / `has_palm_det` / `has_pen` / `has_proximity`
//! from Query9/11/12/27/28 are never decoded, so report-mode,
//! dribble, palm, pen and abs/rel selection cannot be driven by
//! what the device actually advertises. Linux `rmi_f11.c`
//! decodes the full chain in probe and lets each capability
//! gate the corresponding control writes and evdev axes.
//!
//! This module decodes the query register block into a typed
//! capability set and derives the configuration decisions probe
//! must make from it: which report mode is legal, whether
//! dribble may be enabled, whether palm detection can be armed,
//! and which evdev axes the device may advertise. Register
//! layout follows the F11 query map as documented in the Linux
//! driver: Query0 carries the general capability bits, Query1
//! the finger count and feature bits, and the extended queries
//! are present only when Query0 says so — reading them
//! unconditionally is how absent registers turn into phantom
//! capabilities, so presence is modelled explicitly.

/// F11 Query0 bit: absolute pointing present.
pub const F11_QUERY0_HAS_ABS: u8 = 1 << 0;
/// F11 Query0 bit: relative pointing present.
pub const F11_QUERY0_HAS_REL: u8 = 1 << 1;
/// F11 Query0 bit: gestures present.
pub const F11_QUERY0_HAS_GESTURES: u8 = 1 << 2;
/// F11 Query0 bit: extended queries (9/11/12/27/28) present.
pub const F11_QUERY0_HAS_EXTENDED: u8 = 1 << 3;

/// Raw F11 query register block as read at probe. Extended
/// registers are `None` when Query0 did not advertise them;
/// callers must not fabricate zeroes, because a zeroed Query27
/// and an absent Query27 mean different things for palm/pen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F11QueryBlock {
    /// Query0: general capabilities.
    pub query0: u8,
    /// Query1: finger count in the low bits, feature bits above.
    pub query1: u8,
    /// Query9: dribble / palm-detect presence, when advertised.
    pub query9: Option<u8>,
    /// Query11: pen / proximity presence, when advertised.
    pub query11: Option<u8>,
    /// Query12: report-mode support, when advertised.
    pub query12: Option<u8>,
    /// Query27: palm-detect tuning presence, when advertised.
    pub query27: Option<u8>,
    /// Query28: pen tuning presence, when advertised.
    pub query28: Option<u8>,
}

/// Decoded F11 capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F11Capabilities {
    /// Absolute pointing.
    pub has_abs: bool,
    /// Relative pointing.
    pub has_rel: bool,
    /// Gesture reporting.
    pub has_gestures: bool,
    /// Maximum simultaneous fingers (Query1 low bits, +1 encoded
    /// on the wire as in Linux: stored value is count-1).
    pub max_fingers: u8,
    /// Dribble (low-power finger tracking) supported.
    pub has_dribble: bool,
    /// Palm detection supported.
    pub has_palm_det: bool,
    /// Pen reporting supported.
    pub has_pen: bool,
    /// Proximity reporting supported.
    pub has_proximity: bool,
    /// Continuous report mode supported (vs reduced).
    pub has_continuous_mode: bool,
}

/// Report mode probe may select for this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum F11ReportMode {
    /// Reduced: report on change only. Always legal.
    Reduced,
    /// Continuous: report every scan. Legal only when Query12
    /// advertises it.
    Continuous,
}

/// Configuration decisions derived from the capability set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F11ConfigDecision {
    /// Report mode to program.
    pub report_mode: F11ReportMode,
    /// Whether dribble may be enabled in control registers.
    pub dribble_allowed: bool,
    /// Whether palm detection may be armed.
    pub palm_det_allowed: bool,
    /// Whether ABS_MT axes may be advertised to evdev.
    pub advertise_abs_mt: bool,
    /// Whether REL axes may be advertised to evdev.
    pub advertise_rel: bool,
    /// Whether pen tool axes may be advertised.
    pub advertise_pen: bool,
    /// Slot count to allocate: fingers clamped to the driver's
    /// slot ceiling so a lying Query1 cannot over-allocate.
    pub slots: u8,
}

/// Driver slot ceiling for F11 devices.
pub const F11_MAX_SLOTS: u8 = 16;

/// Decode the query block. Extended capabilities are only
/// honoured when Query0 advertises the extended block *and* the
/// register was actually read; either missing means absent.
pub fn decode_f11_query(block: &F11QueryBlock) -> F11Capabilities {
    let extended = block.query0 & F11_QUERY0_HAS_EXTENDED != 0;
    let ext = |reg: Option<u8>| if extended { reg.unwrap_or(0) } else { 0 };
    let q9 = ext(block.query9);
    let q11 = ext(block.query11);
    let q12 = ext(block.query12);
    F11Capabilities {
        has_abs: block.query0 & F11_QUERY0_HAS_ABS != 0,
        has_rel: block.query0 & F11_QUERY0_HAS_REL != 0,
        has_gestures: block.query0 & F11_QUERY0_HAS_GESTURES != 0,
        // Query1 low three bits store fingers-1 (Linux
        // `rmi_f11.c` query1 decode); saturate at the slot cap
        // in the decision, not here, so the raw fact survives.
        max_fingers: (block.query1 & 0x07) + 1,
        has_dribble: q9 & (1 << 0) != 0,
        has_palm_det: q9 & (1 << 1) != 0,
        has_pen: q11 & (1 << 0) != 0,
        has_proximity: q11 & (1 << 1) != 0,
        has_continuous_mode: q12 & (1 << 0) != 0,
    }
}

/// Derive probe configuration from capabilities and platform
/// requests. Platform data may *request* dribble/palm/continuous,
/// but the device capability is the ceiling: requesting what
/// the hardware does not advertise degrades to off, never to a
/// control write the firmware did not offer.
pub fn decide_f11_config(
    caps: &F11Capabilities,
    want_continuous: bool,
    want_dribble: bool,
    want_palm_det: bool,
) -> F11ConfigDecision {
    F11ConfigDecision {
        report_mode: if want_continuous && caps.has_continuous_mode {
            F11ReportMode::Continuous
        } else {
            F11ReportMode::Reduced
        },
        dribble_allowed: want_dribble && caps.has_dribble,
        palm_det_allowed: want_palm_det && caps.has_palm_det,
        advertise_abs_mt: caps.has_abs,
        advertise_rel: caps.has_rel,
        advertise_pen: caps.has_pen,
        slots: caps.max_fingers.min(F11_MAX_SLOTS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(query0: u8, query1: u8) -> F11QueryBlock {
        F11QueryBlock {
            query0,
            query1,
            query9: None,
            query11: None,
            query12: None,
            query27: None,
            query28: None,
        }
    }

    #[test]
    fn query0_and_finger_count_decode() {
        let caps = decode_f11_query(&block(
            F11_QUERY0_HAS_ABS | F11_QUERY0_HAS_GESTURES,
            4, // 5 fingers, stored as count-1
        ));
        assert!(caps.has_abs && caps.has_gestures && !caps.has_rel);
        assert_eq!(caps.max_fingers, 5);
    }

    #[test]
    fn extended_caps_require_advertisement_and_read() {
        // Registers read but Query0 does not advertise extended:
        // phantom capabilities must not appear.
        let mut b = block(F11_QUERY0_HAS_ABS, 0);
        b.query9 = Some(0b11);
        b.query11 = Some(0b11);
        let caps = decode_f11_query(&b);
        assert!(!caps.has_dribble && !caps.has_palm_det && !caps.has_pen);
        // Advertised but not read: also absent.
        let b = block(F11_QUERY0_HAS_ABS | F11_QUERY0_HAS_EXTENDED, 0);
        let caps = decode_f11_query(&b);
        assert!(!caps.has_dribble && !caps.has_proximity);
        // Both: present.
        let mut b = block(F11_QUERY0_HAS_ABS | F11_QUERY0_HAS_EXTENDED, 0);
        b.query9 = Some(0b11);
        b.query11 = Some(0b10);
        b.query12 = Some(0b01);
        let caps = decode_f11_query(&b);
        assert!(caps.has_dribble && caps.has_palm_det);
        assert!(!caps.has_pen && caps.has_proximity);
        assert!(caps.has_continuous_mode);
    }

    #[test]
    fn platform_requests_are_capped_by_capability() {
        let caps = decode_f11_query(&block(F11_QUERY0_HAS_ABS, 0));
        let decision = decide_f11_config(&caps, true, true, true);
        assert_eq!(decision.report_mode, F11ReportMode::Reduced);
        assert!(!decision.dribble_allowed);
        assert!(!decision.palm_det_allowed);
        assert!(decision.advertise_abs_mt);
        assert!(!decision.advertise_rel);
    }

    #[test]
    fn capable_device_gets_requested_config() {
        let mut b = block(
            F11_QUERY0_HAS_ABS | F11_QUERY0_HAS_REL | F11_QUERY0_HAS_EXTENDED,
            9 & 0x07,
        );
        b.query9 = Some(0b11);
        b.query11 = Some(0b01);
        b.query12 = Some(0b01);
        let caps = decode_f11_query(&b);
        let decision = decide_f11_config(&caps, true, true, true);
        assert_eq!(decision.report_mode, F11ReportMode::Continuous);
        assert!(decision.dribble_allowed && decision.palm_det_allowed);
        assert!(decision.advertise_rel && decision.advertise_pen);
    }

    #[test]
    fn slots_clamped_to_ceiling() {
        let caps = F11Capabilities {
            has_abs: true,
            has_rel: false,
            has_gestures: false,
            max_fingers: 250,
            has_dribble: false,
            has_palm_det: false,
            has_pen: false,
            has_proximity: false,
            has_continuous_mode: false,
        };
        assert_eq!(decide_f11_config(&caps, false, false, false).slots, 16);
    }
}
