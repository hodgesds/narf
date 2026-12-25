// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Grounded MFI (MegaRAID Firmware Interface) wire formats for the
//! datapath programme (#3955), slice 1: admission formats only.
//!
//! Sources, named in-tree (`megaraid.rs` references
//! `linux/drivers/scsi/megaraid/`): Linux
//! `drivers/scsi/megaraid/megaraid_sas.h` (MFI_CMD_OP, MFI_STATE_*,
//! MEGAMFI_FRAME_SIZE, frame flags) and the DCMD frame layout it
//! defines. Nothing is invented: register offsets for the inbound
//! queue port / outbound doorbell are generation-specific
//! (legacy MFI vs Fusion MPI2.5) and are deliberately NOT encoded
//! here until the transport slice names which generation it
//! drives; probe still declines without touching hardware.
//!
//! The frame is 64 bytes, little-endian, field-by-field (packed
//! on-disk records are untrusted; no `repr(C)` casts).

/// `MEGAMFI_FRAME_SIZE`.
pub const FRAME_SIZE: usize = 64;

/// `MFI_STATE_MASK`: firmware state in the top nibble of
/// outbound_msg_0.
pub const STATE_MASK: u32 = 0xF000_0000;
/// `MFI_STATE_READY`.
pub const STATE_READY: u32 = 0xB000_0000;
/// `MFI_STATE_OPERATIONAL`.
pub const STATE_OPERATIONAL: u32 = 0xC000_0000;
/// `MFI_STATE_FAULT`.
pub const STATE_FAULT: u32 = 0xF000_0000;

/// Whether an outbound_msg_0 value reports firmware able to take
/// commands (READY or OPERATIONAL, Linux `megasas_transition_to_ready`
/// accepts both).
pub const fn fw_accepts_commands(outbound_msg_0: u32) -> bool {
    matches!(outbound_msg_0 & STATE_MASK, STATE_READY | STATE_OPERATIONAL)
}

/// `enum MFI_CMD_OP` (megaraid_sas.h).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Cmd {
    Init = 0x00,
    LdRead = 0x01,
    LdWrite = 0x02,
    LdScsiIo = 0x03,
    PdScsiIo = 0x04,
    Dcmd = 0x05,
    Abort = 0x06,
    Smp = 0x07,
    Stp = 0x08,
}

/// Frame direction flags (`MFI_FRAME_DIR_*`).
pub mod dir {
    pub const NONE: u16 = 0x0000;
    pub const WRITE: u16 = 0x0008;
    pub const READ: u16 = 0x0010;
    pub const BOTH: u16 = 0x0018;
}

/// `MR_DCMD_CTRL_GET_INFO`: controller info DCMD opcode, the
/// enumeration entry point a datapath slice issues first.
pub const DCMD_CTRL_GET_INFO: u32 = 0x0101_0000;

/// One DCMD frame, encoded field-by-field at the offsets
/// megaraid_sas.h defines: cmd 0, sense_len 1, cmd_status 2,
/// scsi_status 3, target_id 4, lun 5, cdb_len 6, sge_count 7,
/// context 8, pad_0 12, flags 16, timeout 18, data_xfer_len 20,
/// opcode 24, mbox 28..40, then the SGL at 40.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DcmdFrame {
    pub opcode: u32,
    pub flags: u16,
    pub data_xfer_len: u32,
    pub sge_count: u8,
    pub context: u32,
}

impl DcmdFrame {
    /// Encode into a zeroed 64-byte frame. `cmd_status` starts at
    /// 0xFF, the firmware-completion sentinel Linux polls
    /// (`dcmd->cmd_status = 0xFF` before issue).
    pub fn encode(&self) -> [u8; FRAME_SIZE] {
        let mut frame = [0u8; FRAME_SIZE];
        frame[0] = Cmd::Dcmd as u8;
        frame[2] = 0xFF;
        frame[7] = self.sge_count;
        frame[8..12].copy_from_slice(&self.context.to_le_bytes());
        frame[16..18].copy_from_slice(&self.flags.to_le_bytes());
        frame[20..24].copy_from_slice(&self.data_xfer_len.to_le_bytes());
        frame[24..28].copy_from_slice(&self.opcode.to_le_bytes());
        frame
    }

    /// Admission for issuing this DCMD: firmware accepting
    /// commands, a non-zero opcode, direction flags coherent with
    /// the transfer length, and an SGE count the 64-byte frame can
    /// carry inline descriptors for (Linux caps the inline SGL;
    /// chained frames are the transport slice's concern).
    pub fn admits_issue(&self, outbound_msg_0: u32) -> bool {
        if !fw_accepts_commands(outbound_msg_0) || self.opcode == 0 {
            return false;
        }
        let dir_bits = self.flags & dir::BOTH;
        if self.data_xfer_len == 0 {
            return dir_bits == dir::NONE && self.sge_count == 0;
        }
        dir_bits != dir::NONE && self.sge_count >= 1 && self.sge_count <= 4
    }
}

/// Completion check: firmware writes cmd_status; 0xFF means still
/// outstanding, anything else is the MFI status byte.
pub const fn completion_status(frame: &[u8; FRAME_SIZE]) -> Option<u8> {
    match frame[2] {
        0xFF => None,
        status => Some(status),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dcmd_frame_layout_and_admission() {
        let frame = DcmdFrame {
            opcode: DCMD_CTRL_GET_INFO,
            flags: dir::READ,
            data_xfer_len: 4096,
            sge_count: 1,
            context: 7,
        };
        let bytes = frame.encode();
        assert_eq!(bytes[0], Cmd::Dcmd as u8);
        assert_eq!(bytes[2], 0xFF);
        assert_eq!(
            u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
            DCMD_CTRL_GET_INFO
        );
        assert_eq!(completion_status(&bytes), None);
        assert!(frame.admits_issue(STATE_OPERATIONAL));
        assert!(frame.admits_issue(STATE_READY | 0x1234));
        assert!(!frame.admits_issue(STATE_FAULT));
        let mut done = bytes;
        done[2] = 0;
        assert_eq!(completion_status(&done), Some(0));
    }

    #[test]
    fn incoherent_dcmd_refused() {
        let base = DcmdFrame {
            opcode: DCMD_CTRL_GET_INFO,
            flags: dir::NONE,
            data_xfer_len: 4096,
            sge_count: 1,
            context: 0,
        };
        assert!(!base.admits_issue(STATE_READY));
        let zero_op = DcmdFrame {
            opcode: 0,
            flags: dir::READ,
            ..base
        };
        assert!(!zero_op.admits_issue(STATE_READY));
    }
}
