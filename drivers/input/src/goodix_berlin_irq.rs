// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Goodix Berlin IRQ status decode (Refs #3001).
//!
//! The Berlin (GT9916-class) remainder includes the IRQ pump:
//! Berlin parts report through a different status layout than
//! GT9xx — touch, pen, and key events share one status word
//! with per-event validity, and the pump must clear the
//! interrupt in the order the firmware expects or the line
//! stays asserted. The power-on sequence decision landed;
//! the status decode the pump consumes remains.
//!
//! This module decodes the Berlin status word and renders the
//! pump obligations per event class. Pure; the IRQ wiring
//! slice reads the status register and matches on the result.

/// Status bit: touch data ready.
pub const BERLIN_STATUS_TOUCH: u16 = 1 << 0;
/// Status bit: pen data ready.
pub const BERLIN_STATUS_PEN: u16 = 1 << 1;
/// Status bit: touch-key data ready.
pub const BERLIN_STATUS_KEY: u16 = 1 << 2;
/// Status bit: gesture event ready.
pub const BERLIN_STATUS_GESTURE: u16 = 1 << 3;
/// Status bit: firmware error / ESD event.
pub const BERLIN_STATUS_ERROR: u16 = 1 << 7;
/// Touch count field shift.
pub const BERLIN_COUNT_SHIFT: u16 = 8;
/// Touch count field mask.
pub const BERLIN_COUNT_MASK: u16 = 0x0f;

/// Maximum Berlin touches.
pub const BERLIN_MAX_TOUCHES: u8 = 10;

/// Decoded Berlin IRQ status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BerlinIrqStatus {
    /// Touch data ready.
    pub touch_ready: bool,
    /// Pen data ready.
    pub pen_ready: bool,
    /// Key data ready.
    pub key_ready: bool,
    /// Gesture event ready.
    pub gesture_ready: bool,
    /// Firmware error event: recovery required.
    pub error: bool,
    /// Touch count claimed by firmware.
    pub touch_count: u8,
}

/// Pump obligations for one IRQ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BerlinPumpObligations {
    /// Read the touch report.
    pub read_touch: bool,
    /// Read the pen report.
    pub read_pen: bool,
    /// Read the key report.
    pub read_key: bool,
    /// Read the gesture report.
    pub read_gesture: bool,
    /// Run ESD/error recovery (reset + re-init) instead of
    /// reading reports.
    pub run_recovery: bool,
    /// Clear the interrupt status register. Always required,
    /// and last: clearing before reading loses the event.
    pub clear_irq_last: bool,
}

/// Decode the raw status word.
pub const fn decode_berlin_status(raw: u16) -> BerlinIrqStatus {
    BerlinIrqStatus {
        touch_ready: raw & BERLIN_STATUS_TOUCH != 0,
        pen_ready: raw & BERLIN_STATUS_PEN != 0,
        key_ready: raw & BERLIN_STATUS_KEY != 0,
        gesture_ready: raw & BERLIN_STATUS_GESTURE != 0,
        error: raw & BERLIN_STATUS_ERROR != 0,
        touch_count: ((raw >> BERLIN_COUNT_SHIFT) & BERLIN_COUNT_MASK) as u8,
    }
}

/// Render pump obligations from decoded status.
///
/// An error event pre-empts report reads: firmware state is
/// untrustworthy until recovery runs. A touch count above the
/// Berlin maximum clamps at read time; here it is reported
/// as claimed so the pump can count the firmware lie.
pub const fn pump_obligations(status: &BerlinIrqStatus) -> BerlinPumpObligations {
    if status.error {
        return BerlinPumpObligations {
            read_touch: false,
            read_pen: false,
            read_key: false,
            read_gesture: false,
            run_recovery: true,
            clear_irq_last: true,
        };
    }
    BerlinPumpObligations {
        read_touch: status.touch_ready,
        read_pen: status.pen_ready,
        read_key: status.key_ready,
        read_gesture: status.gesture_ready,
        run_recovery: false,
        clear_irq_last: true,
    }
}

/// Touch count the pump may actually read: claimed count
/// clamped to the Berlin maximum, and zero when touch data
/// is not ready regardless of the count field.
pub const fn readable_touch_count(status: &BerlinIrqStatus) -> u8 {
    if !status.touch_ready {
        return 0;
    }
    if status.touch_count > BERLIN_MAX_TOUCHES {
        BERLIN_MAX_TOUCHES
    } else {
        status.touch_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_bits_and_count_decode() {
        let raw = BERLIN_STATUS_TOUCH | BERLIN_STATUS_PEN | (3 << BERLIN_COUNT_SHIFT);
        let status = decode_berlin_status(raw);
        assert!(status.touch_ready && status.pen_ready);
        assert!(!status.key_ready && !status.error);
        assert_eq!(status.touch_count, 3);
        assert_eq!(readable_touch_count(&status), 3);
    }

    #[test]
    fn obligations_follow_ready_bits() {
        let status =
            decode_berlin_status(BERLIN_STATUS_TOUCH | BERLIN_STATUS_KEY | BERLIN_STATUS_GESTURE);
        let obligations = pump_obligations(&status);
        assert!(obligations.read_touch);
        assert!(!obligations.read_pen);
        assert!(obligations.read_key && obligations.read_gesture);
        assert!(!obligations.run_recovery);
        assert!(obligations.clear_irq_last);
    }

    #[test]
    fn error_preempts_reads_and_runs_recovery() {
        let status = decode_berlin_status(
            BERLIN_STATUS_ERROR | BERLIN_STATUS_TOUCH | (5 << BERLIN_COUNT_SHIFT),
        );
        let obligations = pump_obligations(&status);
        assert!(obligations.run_recovery);
        assert!(!obligations.read_touch);
        assert!(obligations.clear_irq_last);
    }

    #[test]
    fn count_clamped_and_gated_on_ready() {
        let status = decode_berlin_status(BERLIN_STATUS_TOUCH | (15 << BERLIN_COUNT_SHIFT));
        assert_eq!(readable_touch_count(&status), BERLIN_MAX_TOUCHES);
        let status = decode_berlin_status(4 << BERLIN_COUNT_SHIFT);
        assert_eq!(readable_touch_count(&status), 0);
    }

    #[test]
    fn empty_status_only_clears() {
        let status = decode_berlin_status(0);
        let obligations = pump_obligations(&status);
        assert!(!obligations.read_touch && !obligations.run_recovery);
        assert!(obligations.clear_irq_last);
    }
}
