// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UAS task management IU (issue #833).
//!
//! Abort and reset in UAS are Task Management IUs on the
//! command pipe, answered by a Response IU. This module is the
//! TMF IU layout (UAS spec section 6.2.4) as a checked codec;
//! the submission path that sends it is the remainder.

/// UAS Task Management IU fields (wire: IU ID byte, reserved,
/// tag, function, LUN; represented here as words).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UasTaskMgmtIu {
    /// Information unit ID, always 0x05 for TMF.
    pub iu_id: u32,
    /// Tag of the task being managed (0 for resets).
    pub tag: u32,
    /// Task management function code.
    pub function: u32,
    /// LUN, high word.
    pub lun_hi: u32,
    /// LUN, low word.
    pub lun_lo: u32,
}

/// Wire length of [`UasTaskMgmtIu`] in bytes.
pub const UASTASKMGMTIU_LEN: usize = 20;

impl UasTaskMgmtIu {
    /// Encode as little-endian words, in field order.
    pub fn encode(&self) -> [u8; 20] {
        let mut buf = [0u8; 20];
        buf[0..4].copy_from_slice(&self.iu_id.to_le_bytes());
        buf[4..8].copy_from_slice(&self.tag.to_le_bytes());
        buf[8..12].copy_from_slice(&self.function.to_le_bytes());
        buf[12..16].copy_from_slice(&self.lun_hi.to_le_bytes());
        buf[16..20].copy_from_slice(&self.lun_lo.to_le_bytes());
        buf
    }

    /// Decode; `None` on a short buffer. Trailing bytes are
    /// ignored so a longer future revision still parses.
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 20 {
            return None;
        }
        let word = |i: usize| u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        Some(Self {
            iu_id: word(0),
            tag: word(4),
            function: word(8),
            lun_hi: word(12),
            lun_lo: word(16),
        })
    }

    pub const IU_ID_TMF: u32 = 0x05;
    /// Abort the task named by the tag.
    pub const TMF_ABORT_TASK: u32 = 0x01;
    /// Abort all tasks on the LUN.
    pub const TMF_ABORT_TASK_SET: u32 = 0x02;
    /// Clear the task set.
    pub const TMF_CLEAR_TASK_SET: u32 = 0x04;
    /// Logical unit reset.
    pub const TMF_LU_RESET: u32 = 0x08;
    /// I_T nexus reset.
    pub const TMF_IT_NEXUS_RESET: u32 = 0x10;
    /// Clear ACA.
    pub const TMF_CLEAR_ACA: u32 = 0x40;
    /// Query task.
    pub const TMF_QUERY_TASK: u32 = 0x80;
    /// Query task set.
    pub const TMF_QUERY_TASK_SET: u32 = 0x81;
    /// Query asynchronous event.
    pub const TMF_QUERY_ASYNC_EVENT: u32 = 0x82;

    /// Build a TMF IU, refusing unknown functions and a tag on
    /// the reset functions that must not carry one.
    pub fn new(tag: u32, function: u32, lun: u64) -> Option<Self> {
        let known = matches!(
            function,
            Self::TMF_ABORT_TASK
                | Self::TMF_ABORT_TASK_SET
                | Self::TMF_CLEAR_TASK_SET
                | Self::TMF_LU_RESET
                | Self::TMF_IT_NEXUS_RESET
                | Self::TMF_CLEAR_ACA
                | Self::TMF_QUERY_TASK
                | Self::TMF_QUERY_TASK_SET
                | Self::TMF_QUERY_ASYNC_EVENT
        );
        if !known {
            return None;
        }
        if function == Self::TMF_IT_NEXUS_RESET && tag != 0 {
            return None;
        }
        Some(Self {
            iu_id: Self::IU_ID_TMF,
            tag,
            function,
            lun_hi: (lun >> 32) as u32,
            lun_lo: lun as u32,
        })
    }

    pub fn lun(&self) -> u64 {
        ((self.lun_hi as u64) << 32) | self.lun_lo as u64
    }

    /// Whether this function drains the whole queue (the
    /// caller must fail or requeue everything outstanding).
    pub fn drains_queue(&self) -> bool {
        matches!(
            self.function,
            Self::TMF_ABORT_TASK_SET
                | Self::TMF_CLEAR_TASK_SET
                | Self::TMF_LU_RESET
                | Self::TMF_IT_NEXUS_RESET
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_short_refused() {
        let v = UasTaskMgmtIu {
            iu_id: 5,
            tag: 7,
            function: 1,
            lun_hi: 0,
            lun_lo: 0,
        };
        let buf = v.encode();
        assert_eq!(buf.len(), UASTASKMGMTIU_LEN);
        assert_eq!(UasTaskMgmtIu::decode(&buf), Some(v));
        assert_eq!(UasTaskMgmtIu::decode(&buf[..buf.len() - 1]), None);
    }

    #[test]
    fn construction_rules() {
        let iu = UasTaskMgmtIu::new(7, UasTaskMgmtIu::TMF_ABORT_TASK, 0x1234).expect("abort task");
        assert_eq!(iu.iu_id, 0x05);
        assert_eq!(iu.lun(), 0x1234);
        assert!(!iu.drains_queue());
        assert_eq!(UasTaskMgmtIu::new(1, 0x03, 0), None);
        assert_eq!(
            UasTaskMgmtIu::new(1, UasTaskMgmtIu::TMF_IT_NEXUS_RESET, 0),
            None
        );
        let reset = UasTaskMgmtIu::new(0, UasTaskMgmtIu::TMF_LU_RESET, 0).expect("lu reset");
        assert!(reset.drains_queue());
    }
}
