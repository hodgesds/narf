// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RMI F12 query decode: dribble, descriptors, report mode
//! (Refs #2780).
//!
//! NARF's F12 probe checks only Query0 bit 0 (descriptors); the
//! `has_dribble` bit (Query0 bit 3) is never read, so dribble
//! can neither be enabled on devices that offer it nor kept off
//! devices that do not, and the descriptor walk that determines
//! the data-report layout is not driven by the advertised
//! descriptor count. Linux `rmi_f12.c` reads the whole Query0,
//! applies dribble from platform data gated on the bit, and
//! walks the packet descriptors to build the report parser.
//!
//! This module decodes Query0 plus the descriptor header into
//! typed capabilities and derives the probe decisions: dribble
//! admission, whether the descriptor walk is required before
//! the pump may start, and the maximum report length the pump
//! buffer must hold. A device advertising descriptors it does
//! not provide, or a report length beyond the transport buffer,
//! is a probe failure here rather than a truncated report at
//! runtime.

/// F12 Query0 bit 0: packet descriptors present.
pub const F12_QUERY0_HAS_DESCRIPTORS: u8 = 1 << 0;
/// F12 Query0 bit 1: absolute pointing present.
pub const F12_QUERY0_HAS_ABS: u8 = 1 << 1;
/// F12 Query0 bit 2: relative pointing present.
pub const F12_QUERY0_HAS_REL: u8 = 1 << 2;
/// F12 Query0 bit 3: dribble supported.
pub const F12_QUERY0_HAS_DRIBBLE: u8 = 1 << 3;
/// F12 Query0 bit 4: palm detection supported.
pub const F12_QUERY0_HAS_PALM_DET: u8 = 1 << 4;
/// F12 Query0 bit 5: pen supported.
pub const F12_QUERY0_HAS_PEN: u8 = 1 << 5;

/// Largest F12 data report the pump buffer accepts. Reports
/// claiming more are a probe-time rejection, not a runtime
/// truncation.
pub const F12_MAX_REPORT_LEN: u16 = 256;

/// Raw F12 query facts read at probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F12QueryBlock {
    /// Query0 capability bits.
    pub query0: u8,
    /// Number of packet descriptors the device advertises
    /// (0 when the descriptor bit is clear).
    pub descriptor_count: u8,
    /// Total data-report length in bytes, summed from the
    /// descriptors (or the fixed layout when none are present).
    pub report_len: u16,
    /// Maximum fingers from the F12 query registers.
    pub max_fingers: u8,
}

/// Decoded F12 capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F12Capabilities {
    /// Packet descriptors present and must be walked.
    pub has_descriptors: bool,
    /// Absolute pointing.
    pub has_abs: bool,
    /// Relative pointing.
    pub has_rel: bool,
    /// Dribble supported (Query0 bit 3 — the bit NARF never read).
    pub has_dribble: bool,
    /// Palm detection supported.
    pub has_palm_det: bool,
    /// Pen supported.
    pub has_pen: bool,
}

/// Why F12 probe must fail on this query block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum F12ProbeError {
    /// Descriptor bit set but zero descriptors advertised: the
    /// report layout is unknowable.
    DescriptorsAdvertisedButAbsent,
    /// Descriptors present but the bit is clear: layout source
    /// disagrees with itself; trust neither.
    DescriptorsPresentButUnadvertised,
    /// Report length exceeds the pump buffer.
    ReportTooLong {
        /// Claimed report length.
        len: u16,
    },
    /// Zero-length report: nothing to pump.
    ReportEmpty,
    /// Neither abs nor rel pointing: not a pointing device.
    NoPointing,
    /// Zero fingers on an abs device.
    NoFingers,
}

/// Probe decisions derived from a valid query block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F12ConfigDecision {
    /// Decoded capabilities.
    pub caps: F12Capabilities,
    /// Dribble may be enabled (requested *and* advertised).
    pub dribble_allowed: bool,
    /// The descriptor walk must complete before the pump starts.
    pub descriptor_walk_required: bool,
    /// Pump buffer size to allocate: report length rounded up to
    /// the transport's 8-byte granularity.
    pub pump_buffer_len: u16,
    /// Slot count to allocate, clamped to the driver ceiling.
    pub slots: u8,
}

/// Driver slot ceiling for F12 devices.
pub const F12_MAX_SLOTS: u8 = 16;

/// Decode Query0 into capabilities.
pub const fn decode_f12_query0(query0: u8) -> F12Capabilities {
    F12Capabilities {
        has_descriptors: query0 & F12_QUERY0_HAS_DESCRIPTORS != 0,
        has_abs: query0 & F12_QUERY0_HAS_ABS != 0,
        has_rel: query0 & F12_QUERY0_HAS_REL != 0,
        has_dribble: query0 & F12_QUERY0_HAS_DRIBBLE != 0,
        has_palm_det: query0 & F12_QUERY0_HAS_PALM_DET != 0,
        has_pen: query0 & F12_QUERY0_HAS_PEN != 0,
    }
}

/// Validate the query block and derive probe configuration.
/// `want_dribble` is the platform-data request; the Query0 bit
/// is the ceiling, exactly as Linux gates `has_dribble`.
pub fn decide_f12_config(
    block: &F12QueryBlock,
    want_dribble: bool,
) -> Result<F12ConfigDecision, F12ProbeError> {
    let caps = decode_f12_query0(block.query0);
    if caps.has_descriptors && block.descriptor_count == 0 {
        return Err(F12ProbeError::DescriptorsAdvertisedButAbsent);
    }
    if !caps.has_descriptors && block.descriptor_count != 0 {
        return Err(F12ProbeError::DescriptorsPresentButUnadvertised);
    }
    if block.report_len == 0 {
        return Err(F12ProbeError::ReportEmpty);
    }
    if block.report_len > F12_MAX_REPORT_LEN {
        return Err(F12ProbeError::ReportTooLong {
            len: block.report_len,
        });
    }
    if !caps.has_abs && !caps.has_rel {
        return Err(F12ProbeError::NoPointing);
    }
    if caps.has_abs && block.max_fingers == 0 {
        return Err(F12ProbeError::NoFingers);
    }
    Ok(F12ConfigDecision {
        caps,
        dribble_allowed: want_dribble && caps.has_dribble,
        descriptor_walk_required: caps.has_descriptors,
        pump_buffer_len: block.report_len.div_ceil(8) * 8,
        slots: block.max_fingers.min(F12_MAX_SLOTS),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(query0: u8) -> F12QueryBlock {
        F12QueryBlock {
            query0,
            descriptor_count: 0,
            report_len: 32,
            max_fingers: 5,
        }
    }

    #[test]
    fn dribble_bit_is_bit3_and_gates_enable() {
        let caps = decode_f12_query0(F12_QUERY0_HAS_ABS | F12_QUERY0_HAS_DRIBBLE);
        assert!(caps.has_dribble);
        let decision =
            decide_f12_config(&block(F12_QUERY0_HAS_ABS | F12_QUERY0_HAS_DRIBBLE), true).unwrap();
        assert!(decision.dribble_allowed);
        // Requested but not advertised: stays off.
        let decision = decide_f12_config(&block(F12_QUERY0_HAS_ABS), true).unwrap();
        assert!(!decision.dribble_allowed);
        // Advertised but not requested: stays off.
        let decision =
            decide_f12_config(&block(F12_QUERY0_HAS_ABS | F12_QUERY0_HAS_DRIBBLE), false).unwrap();
        assert!(!decision.dribble_allowed);
    }

    #[test]
    fn descriptor_bit_and_count_must_agree() {
        let mut b = block(F12_QUERY0_HAS_ABS | F12_QUERY0_HAS_DESCRIPTORS);
        assert_eq!(
            decide_f12_config(&b, false),
            Err(F12ProbeError::DescriptorsAdvertisedButAbsent)
        );
        b.descriptor_count = 3;
        let decision = decide_f12_config(&b, false).unwrap();
        assert!(decision.descriptor_walk_required);
        let mut b = block(F12_QUERY0_HAS_ABS);
        b.descriptor_count = 1;
        assert_eq!(
            decide_f12_config(&b, false),
            Err(F12ProbeError::DescriptorsPresentButUnadvertised)
        );
    }

    #[test]
    fn report_length_bounds() {
        let mut b = block(F12_QUERY0_HAS_ABS);
        b.report_len = 0;
        assert_eq!(
            decide_f12_config(&b, false),
            Err(F12ProbeError::ReportEmpty)
        );
        b.report_len = F12_MAX_REPORT_LEN + 1;
        assert_eq!(
            decide_f12_config(&b, false),
            Err(F12ProbeError::ReportTooLong {
                len: F12_MAX_REPORT_LEN + 1
            })
        );
        b.report_len = 33;
        assert_eq!(decide_f12_config(&b, false).unwrap().pump_buffer_len, 40);
    }

    #[test]
    fn pointing_and_fingers_required() {
        assert_eq!(
            decide_f12_config(&block(0), false),
            Err(F12ProbeError::NoPointing)
        );
        let mut b = block(F12_QUERY0_HAS_ABS);
        b.max_fingers = 0;
        assert_eq!(decide_f12_config(&b, false), Err(F12ProbeError::NoFingers));
        // Rel-only device with no fingers is legal.
        let mut b = block(F12_QUERY0_HAS_REL);
        b.max_fingers = 0;
        assert!(decide_f12_config(&b, false).is_ok());
    }

    #[test]
    fn slots_clamped() {
        let mut b = block(F12_QUERY0_HAS_ABS | F12_QUERY0_HAS_PALM_DET | F12_QUERY0_HAS_PEN);
        b.max_fingers = 32;
        let decision = decide_f12_config(&b, false).unwrap();
        assert_eq!(decision.slots, F12_MAX_SLOTS);
        assert!(decision.caps.has_palm_det && decision.caps.has_pen);
    }
}
