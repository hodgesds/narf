// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UFS command UPIU builder (issue #938).
//!
//! The UFS codecs exist without a host driver. The command
//! UPIU is the unit the host submits per SCSI command; this
//! builder validates the fields a submission path must get
//! right (tag, LUN, CDB bounds) before any DMA exists.

/// UFS Command UPIU header fields (UFS spec section 10.6).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UfsCommandUpiu {
    /// Transaction type, 0x01 for command.
    pub transaction_type: u32,
    /// Flags: read/write direction bits.
    pub flags: u32,
    /// Logical unit number.
    pub lun: u32,
    /// Task tag, unique among outstanding.
    pub task_tag: u32,
    /// Command set type, 0 = SCSI.
    pub command_set_type: u32,
    /// Expected data transfer length.
    pub data_transfer_length: u32,
}

/// Wire length of [`UfsCommandUpiu`] in bytes.
pub const UFSCOMMANDUPIU_LEN: usize = 24;

impl UfsCommandUpiu {
    /// Encode as little-endian words, in field order.
    pub fn encode(&self) -> [u8; 24] {
        let mut buf = [0u8; 24];
        buf[0..4].copy_from_slice(&self.transaction_type.to_le_bytes());
        buf[4..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..12].copy_from_slice(&self.lun.to_le_bytes());
        buf[12..16].copy_from_slice(&self.task_tag.to_le_bytes());
        buf[16..20].copy_from_slice(&self.command_set_type.to_le_bytes());
        buf[20..24].copy_from_slice(&self.data_transfer_length.to_le_bytes());
        buf
    }

    /// Decode; `None` on a short buffer. Trailing bytes are
    /// ignored so a longer future revision still parses.
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 24 {
            return None;
        }
        let word = |i: usize| u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        Some(Self {
            transaction_type: word(0),
            flags: word(4),
            lun: word(8),
            task_tag: word(12),
            command_set_type: word(16),
            data_transfer_length: word(20),
        })
    }

    pub const TRANSACTION_COMMAND: u32 = 0x01;
    /// Write direction flag (host to device).
    pub const FLAG_WRITE: u32 = 0x20;
    /// Read direction flag (device to host).
    pub const FLAG_READ: u32 = 0x40;
    pub const COMMAND_SET_SCSI: u32 = 0;
    /// CDB bytes carried inline in the command UPIU.
    pub const CDB_INLINE_LEN: usize = 16;

    /// Build a command UPIU header, refusing a zero tag (tag 0
    /// is reserved), both/neither direction flags on a data
    /// command, and a non-SCSI command set this driver does
    /// not speak.
    pub fn new(write: bool, lun: u32, task_tag: u32, data_transfer_length: u32) -> Option<Self> {
        if task_tag == 0 || task_tag > 31 || lun > 255 {
            return None;
        }
        Some(Self {
            transaction_type: Self::TRANSACTION_COMMAND,
            flags: if write {
                Self::FLAG_WRITE
            } else {
                Self::FLAG_READ
            },
            lun,
            task_tag,
            command_set_type: Self::COMMAND_SET_SCSI,
            data_transfer_length,
        })
    }

    /// Whether a CDB of `cdb_len` bytes fits the inline field
    /// (longer CDBs need the extended header this slice does
    /// not build, and are refused rather than truncated).
    pub fn cdb_fits(cdb_len: usize) -> bool {
        cdb_len > 0 && cdb_len <= Self::CDB_INLINE_LEN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_short_refused() {
        let v = UfsCommandUpiu {
            transaction_type: 1,
            flags: 32,
            lun: 0,
            task_tag: 1,
            command_set_type: 0,
            data_transfer_length: 4096,
        };
        let buf = v.encode();
        assert_eq!(buf.len(), UFSCOMMANDUPIU_LEN);
        assert_eq!(UfsCommandUpiu::decode(&buf), Some(v));
        assert_eq!(UfsCommandUpiu::decode(&buf[..buf.len() - 1]), None);
    }

    #[test]
    fn construction_rules() {
        let u = UfsCommandUpiu::new(false, 0, 1, 4096).expect("read cmd");
        assert_eq!(u.flags, UfsCommandUpiu::FLAG_READ);
        assert_eq!(UfsCommandUpiu::new(true, 0, 0, 0), None);
        assert_eq!(UfsCommandUpiu::new(true, 0, 32, 0), None);
        assert!(UfsCommandUpiu::cdb_fits(16));
        assert!(!UfsCommandUpiu::cdb_fits(32));
        assert!(!UfsCommandUpiu::cdb_fits(0));
    }
}
