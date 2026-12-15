// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pure RTSX/SD wire codec shared by both builds of this crate.
//!
//! The built-in driver (`rtsx/`) programs the same registers
//! through kernel types; the loadable module (`module_probe.rs`)
//! has no kernel crates and encodes its host-command-buffer
//! batches with these helpers over the KSYMTAB exports. Layouts
//! mirror Linux `include/linux/rtsx_pci.h` and
//! `drivers/mmc/host/rtsx_pci_sdmmc.c` (GPL-2.0-or-later); the CSD
//! capacity decode mirrors
//! `narf-drivers-storage-core::sd_proto::Csd::parse_shifted`.

/// Supported Realtek RTSX PCIe card-reader device IDs (Linux
/// `drivers/mfd/rtsx_pcr.c` table, extended with the RTS52xx IDs
/// from `drivers/misc/cardreader`) with their driver names.
pub const DEVICE_IDS: &[(u16, &[u8])] = &[
    (0x5209, b"rtsx-rts5209"),
    (0x5229, b"rtsx-rts5229"),
    (0x5289, b"rtsx-rts5289"),
    (0x5227, b"rtsx-rts5227"),
    (0x522A, b"rtsx-rts522a"),
    (0x5249, b"rtsx-rts5249"),
    (0x5287, b"rtsx-rts5287"),
    (0x5286, b"rtsx-rts5286"),
    (0x524A, b"rtsx-rts524a"),
    (0x525A, b"rtsx-rts525a"),
    (0x5260, b"rtsx-rts5260"),
    (0x5261, b"rtsx-rts5261"),
    (0x5228, b"rtsx-rts5228"),
    (0x5264, b"rtsx-rts5264"),
];

/// Host-command-buffer entry types (bits[31:30]).
pub const CMD_READ: u32 = 0;
pub const CMD_WRITE: u32 = 1;
pub const CMD_CHECK: u32 = 2;

/// Encode one 4-byte host-command-buffer entry:
/// `[31:30] type | [29:16] addr (14 bits) | [15:8] mask | [7:0] data`.
pub const fn cmd_entry(kind: u32, addr: u16, mask: u8, data: u8) -> u32 {
    (kind << 30) | (((addr as u32) & 0x3FFF) << 16) | ((mask as u32) << 8) | (data as u32)
}

/// Encode a HAIMR single-register transaction: TRANS_START |
/// (WRITE) | (addr & 0x3FFF) << 16 | mask << 8 | data.
pub const fn haimr_word(write: bool, addr: u16, mask: u8, data: u8) -> u32 {
    (1 << 31)
        | if write { 1 << 30 } else { 0 }
        | (((addr as u32) & 0x3FFF) << 16)
        | ((mask as u32) << 8)
        | (data as u32)
}

/// Build the SD command frame header + argument bytes the host
/// writes to SD_CMD0..SD_CMD4 (the controller generates CRC7).
pub const fn sd_cmd_frame(index: u8, arg: u32) -> [u8; 5] {
    [
        0x40 | (index & 0x3F),
        (arg >> 24) as u8,
        (arg >> 16) as u8,
        (arg >> 8) as u8,
        arg as u8,
    ]
}

/// SD_CFG2 composite response-type bytes (Linux `SD_RSP_TYPE_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RspType {
    /// No response (CMD0).
    None,
    /// 48-bit R1.
    R1,
    /// 136-bit R2 (CID/CSD via ping-pong buffer).
    R2,
    /// 48-bit R1b (busy wait, CMD7).
    R1b,
    /// 48-bit R3 (OCR, no CRC7 check).
    R3,
}

impl RspType {
    /// The SD_CFG2 byte for this response type.
    pub const fn cfg2(self) -> u8 {
        match self {
            RspType::None => 0x04,
            RspType::R1 => 0x01,
            RspType::R2 => 0x02,
            RspType::R1b => 0x09,
            RspType::R3 => 0x05,
        }
    }
    /// Whether the controller checks response CRC7.
    pub const fn crc_checked(self) -> bool {
        !matches!(self, RspType::None | RspType::R3)
    }
    /// Whether this is the 136-bit response.
    pub const fn is_long(self) -> bool {
        matches!(self, RspType::R2)
    }
}

/// Convert an R2 frame from the ping-pong buffer (header byte +
/// 15 register bytes; the controller strips CRC7+end) into the
/// shifted `[u32; 4]` layout `csd_capacity_bytes` consumes.
pub fn r2_frame_to_shifted_words(frame: &[u8; 16]) -> [u32; 4] {
    let b = |i: usize| frame[i] as u32;
    [
        (b(12) << 24) | (b(13) << 16) | (b(14) << 8) | b(15),
        (b(8) << 24) | (b(9) << 16) | (b(10) << 8) | b(11),
        (b(4) << 24) | (b(5) << 16) | (b(6) << 8) | b(7),
        (b(1) << 16) | (b(2) << 8) | b(3),
    ]
}

/// Command argument for a block address (block-addressed SDHC/
/// SDXC, byte-addressed SDSC); `None` past the 32-bit argument.
pub const fn card_addr(high_capacity: bool, lba: u64) -> Option<u32> {
    if high_capacity {
        if lba <= u32::MAX as u64 {
            Some(lba as u32)
        } else {
            None
        }
    } else {
        if lba <= (u32::MAX as u64) / 512 {
            Some((lba * 512) as u32)
        } else {
            None
        }
    }
}

/// Capacity in bytes from a shifted CSD register; mirrors
/// `sd_proto::Csd::parse_shifted`. `None` for an unknown CSD
/// structure — capacity is never invented.
pub fn csd_capacity_bytes(r: &[u32; 4]) -> Option<u64> {
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&r[3].to_be_bytes());
    bytes[4..8].copy_from_slice(&r[2].to_be_bytes());
    bytes[8..12].copy_from_slice(&r[1].to_be_bytes());
    bytes[12..16].copy_from_slice(&r[0].to_be_bytes());
    let csd = &bytes[1..16];
    match (csd[0] >> 6) & 0x03 {
        0 => {
            let read_bl_len = (csd[5] & 0x0F) as u32;
            let c_size = (((csd[6] as u32) & 0x03) << 10)
                | ((csd[7] as u32) << 2)
                | (((csd[8] as u32) & 0xC0) >> 6);
            let c_size_mult = (((csd[9] as u32) & 0x03) << 1) | (((csd[10] as u32) >> 7) & 1);
            Some((c_size as u64 + 1) * (1u64 << (c_size_mult + 2)) * (1u64 << read_bl_len))
        }
        1 => {
            let c_size =
                (((csd[7] as u32) & 0x3F) << 16) | ((csd[8] as u32) << 8) | (csd[9] as u32);
            Some((c_size as u64 + 1) * 512 * 1024)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_entry_layout() {
        // WRITE_REG SD_TRANSFER (0xFDB3 & 0x3FFF = 0x3DB3), mask
        // 0xFF, data SD_TM_CMD_RSP|START = 0x88.
        assert_eq!(
            cmd_entry(CMD_WRITE, 0xFDB3, 0xFF, 0x88),
            (1 << 30) | (0x3DB3 << 16) | (0xFF << 8) | 0x88
        );
        assert_eq!(cmd_entry(CMD_READ, 0xFA00, 0, 0), 0x3A00 << 16);
        assert_eq!(
            cmd_entry(CMD_CHECK, 0xFDB3, 0x60, 0x60),
            (2 << 30) | (0x3DB3 << 16) | (0x60 << 8) | 0x60
        );
    }

    #[test]
    fn haimr_and_frame() {
        assert_eq!(
            haimr_word(true, 0xFC00, 0x01, 0x00),
            (1 << 31) | (1 << 30) | (0x3C00 << 16) | (1 << 8)
        );
        assert_eq!(haimr_word(false, 0xFDA3, 0, 0), (1 << 31) | (0x3DA3 << 16));
        // CMD17 at block 0x12345678.
        assert_eq!(
            sd_cmd_frame(17, 0x1234_5678),
            [0x51, 0x12, 0x34, 0x56, 0x78]
        );
        assert_eq!(sd_cmd_frame(0, 0), [0x40, 0, 0, 0, 0]);
    }

    #[test]
    fn rsp_types() {
        assert_eq!(RspType::None.cfg2(), 0x04);
        assert_eq!(RspType::R1.cfg2(), 0x01);
        assert_eq!(RspType::R2.cfg2(), 0x02);
        assert_eq!(RspType::R1b.cfg2(), 0x09);
        assert_eq!(RspType::R3.cfg2(), 0x05);
        assert!(RspType::R2.is_long() && RspType::R2.crc_checked());
        assert!(!RspType::R3.crc_checked());
    }

    #[test]
    fn r2_shift_and_csd() {
        // Frame: header 0x3F, then a CSD v2.0 register with
        // C_SIZE = 0x3FFF (16 GiB) in logical bytes 7..9.
        let mut frame = [0u8; 16];
        frame[0] = 0x3F;
        frame[1] = 0x40; // logical byte 0: structure 1
        frame[8] = 0x00; // logical byte 7
        frame[9] = 0x3F; // logical byte 8
        frame[10] = 0xFF; // logical byte 9
        let words = r2_frame_to_shifted_words(&frame);
        assert_eq!(words[3], 0x0040_0000);
        assert_eq!(csd_capacity_bytes(&words), Some(0x4000 * 512 * 1024));
        // An all-zero CSD decodes to 4 bytes; identify rejects
        // anything under one block rather than publishing it.
        assert_eq!(csd_capacity_bytes(&[0; 4]), Some(4));
    }

    #[test]
    fn addressing_and_ids() {
        assert_eq!(card_addr(true, 7), Some(7));
        assert_eq!(card_addr(false, 7), Some(3584));
        assert_eq!(card_addr(false, u64::MAX), None);
        assert_eq!(DEVICE_IDS.len(), 14);
        assert!(DEVICE_IDS.iter().any(|(id, _)| *id == 0x522A));
    }
}
