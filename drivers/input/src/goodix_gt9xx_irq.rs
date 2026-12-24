// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Goodix GT9xx IRQ status decode and report walk (Refs #2810).
//!
//! Without a probe/IRQ path the GT9xx codec is dead code: the
//! status register that says how many touches are pending,
//! whether the buffer is ready, and whether a touch key or pen
//! is present is never read, and the per-touch records are
//! never walked. Linux `goodix_ts_work_func` reads the status
//! byte, bails when the buffer-ready bit is clear, walks
//! `touch_num` 8-byte records, then clears the status register
//! to re-arm the IRQ — forgetting the clear is the classic
//! one-interrupt-then-dead touchpad.
//!
//! This module is the decode + walk decision: status byte in,
//! typed frame out, including the obligations (clear status,
//! release vanished touches) the IRQ wiring slice must honour.

/// Status bit 7: buffer ready; data may be read.
pub const GT9XX_STATUS_READY: u8 = 1 << 7;
/// Status bit 6: touch key present in the report.
pub const GT9XX_STATUS_KEY: u8 = 1 << 6;
/// Status bit 5: pen present in the report.
pub const GT9XX_STATUS_PEN: u8 = 1 << 5;
/// Low nibble mask: number of touches in the report.
pub const GT9XX_STATUS_COUNT_MASK: u8 = 0x0f;
/// Bytes per touch record.
pub const GT9XX_TOUCH_RECORD_LEN: usize = 8;
/// Maximum touches GT9xx reports.
pub const GT9XX_MAX_TOUCHES: usize = 10;

/// One decoded touch record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gt9xxTouch {
    /// Track ID (slot identity across frames).
    pub track_id: u8,
    /// X coordinate.
    pub x: u16,
    /// Y coordinate.
    pub y: u16,
    /// Contact size / pressure proxy.
    pub size: u16,
}

/// Decoded IRQ frame plus the obligations it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gt9xxFrame {
    /// Buffer was ready; when false the frame is empty and the
    /// only obligation is clearing status.
    pub ready: bool,
    /// Touches decoded, in report order.
    pub touches: [Option<Gt9xxTouch>; GT9XX_MAX_TOUCHES],
    /// Number of valid entries in `touches`.
    pub touch_count: usize,
    /// A touch key is present after the touch records.
    pub key_present: bool,
    /// A pen is present in the report.
    pub pen_present: bool,
    /// The status register must be cleared to re-arm the IRQ.
    /// Always true after an IRQ, ready or not.
    pub clear_status: bool,
}

/// Decode one IRQ report: status byte followed by
/// `touch_count` records of 8 bytes (track id, x LE, y LE,
/// size LE, reserved).
///
/// A not-ready status yields an empty frame (spurious IRQ or
/// a race with the clear). A count claiming more records than
/// the buffer holds is clamped to what is present — the
/// alternative, trusting the count, reads past the transfer.
/// Counts above the GT9xx maximum clamp to the maximum.
pub fn decode_gt9xx_frame(report: &[u8]) -> Gt9xxFrame {
    let mut frame = Gt9xxFrame {
        ready: false,
        touches: [None; GT9XX_MAX_TOUCHES],
        touch_count: 0,
        key_present: false,
        pen_present: false,
        clear_status: true,
    };
    let Some(&status) = report.first() else {
        return frame;
    };
    if status & GT9XX_STATUS_READY == 0 {
        return frame;
    }
    frame.ready = true;
    frame.key_present = status & GT9XX_STATUS_KEY != 0;
    frame.pen_present = status & GT9XX_STATUS_PEN != 0;
    let claimed = (status & GT9XX_STATUS_COUNT_MASK) as usize;
    let available = report.len().saturating_sub(1) / GT9XX_TOUCH_RECORD_LEN;
    let count = claimed.min(available).min(GT9XX_MAX_TOUCHES);
    for i in 0..count {
        let base = 1 + i * GT9XX_TOUCH_RECORD_LEN;
        let record = &report[base..base + GT9XX_TOUCH_RECORD_LEN];
        frame.touches[i] = Some(Gt9xxTouch {
            track_id: record[0] & 0x0f,
            x: u16::from_le_bytes([record[1], record[2]]),
            y: u16::from_le_bytes([record[3], record[4]]),
            size: u16::from_le_bytes([record[5], record[6]]),
        });
    }
    frame.touch_count = count;
    frame
}

/// Track IDs live in `previous` but absent from `frame`:
/// the touches the caller must release. GT9xx reports only
/// current touches, so release is by absence — missing this
/// is the stuck-finger bug.
pub fn vanished_track_ids(previous: &[u8], frame: &Gt9xxFrame) -> ([u8; GT9XX_MAX_TOUCHES], usize) {
    let mut vanished = [0u8; GT9XX_MAX_TOUCHES];
    let mut len = 0usize;
    if !frame.ready {
        return (vanished, 0);
    }
    for &id in previous {
        let present = frame.touches[..frame.touch_count]
            .iter()
            .any(|t| t.map(|touch| touch.track_id) == Some(id));
        if !present && len < GT9XX_MAX_TOUCHES {
            vanished[len] = id;
            len += 1;
        }
    }
    (vanished, len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(status: u8, touches: &[(u8, u16, u16, u16)]) -> alloc::vec::Vec<u8> {
        let mut bytes = alloc::vec![status];
        for &(id, x, y, size) in touches {
            bytes.push(id);
            bytes.extend_from_slice(&x.to_le_bytes());
            bytes.extend_from_slice(&y.to_le_bytes());
            bytes.extend_from_slice(&size.to_le_bytes());
            bytes.push(0);
        }
        bytes
    }

    #[test]
    fn ready_frame_decodes_touches() {
        let frame = decode_gt9xx_frame(&report(
            GT9XX_STATUS_READY | 2,
            &[(0, 100, 200, 30), (1, 300, 400, 25)],
        ));
        assert!(frame.ready && frame.clear_status);
        assert_eq!(frame.touch_count, 2);
        assert_eq!(
            frame.touches[0],
            Some(Gt9xxTouch {
                track_id: 0,
                x: 100,
                y: 200,
                size: 30
            })
        );
        assert_eq!(frame.touches[1].unwrap().track_id, 1);
        assert!(!frame.key_present && !frame.pen_present);
    }

    #[test]
    fn not_ready_and_empty_frames_still_clear_status() {
        let frame = decode_gt9xx_frame(&report(2, &[(0, 1, 2, 3)]));
        assert!(!frame.ready);
        assert_eq!(frame.touch_count, 0);
        assert!(frame.clear_status);
        let frame = decode_gt9xx_frame(&[]);
        assert!(!frame.ready && frame.clear_status);
    }

    #[test]
    fn key_and_pen_bits_decode() {
        let frame = decode_gt9xx_frame(&report(
            GT9XX_STATUS_READY | GT9XX_STATUS_KEY | GT9XX_STATUS_PEN,
            &[],
        ));
        assert!(frame.key_present && frame.pen_present);
        assert_eq!(frame.touch_count, 0);
    }

    #[test]
    fn claimed_count_clamped_to_buffer() {
        // Status claims 9 touches, buffer holds 1 record.
        let frame = decode_gt9xx_frame(&report(GT9XX_STATUS_READY | 9, &[(3, 10, 20, 5)]));
        assert_eq!(frame.touch_count, 1);
    }

    #[test]
    fn vanished_touches_released_by_absence() {
        let frame = decode_gt9xx_frame(&report(GT9XX_STATUS_READY | 1, &[(1, 10, 20, 5)]));
        let (vanished, len) = vanished_track_ids(&[0, 1, 2], &frame);
        assert_eq!(&vanished[..len], &[0, 2]);
        // Not-ready frame releases nothing.
        let frame = decode_gt9xx_frame(&report(0, &[]));
        assert_eq!(vanished_track_ids(&[0], &frame).1, 0);
    }
}
