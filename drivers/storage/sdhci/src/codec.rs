// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pure SDHCI/SD wire codec shared by both builds of this crate.
//!
//! The built-in driver (`sdhci.rs`) programs the same registers
//! through kernel types; the loadable module (`module_probe.rs`)
//! has no kernel crates and encodes its commands with these
//! helpers over the KSYMTAB MMIO exports. Register layout is SDHCI
//! 3.00 §2; the CSD capacity decode mirrors
//! `narf-drivers-storage-core::sd_proto::Csd::parse_shifted` (SD
//! Physical Layer Simplified Spec §5.3), which the module build
//! cannot link. Linux lineage: `drivers/mmc/host/sdhci.c`
//! (GPL-2.0-or-later).

/// Command response types (SDHCI §2.2.6).
pub const RESP_NONE: u16 = 0b00;
pub const RESP_136: u16 = 0b01;
pub const RESP_48: u16 = 0b10;
pub const RESP_48_BUSY: u16 = 0b11;

const CMD_CRC_EN: u16 = 1 << 3;
const CMD_INDEX_EN: u16 = 1 << 4;
const CMD_DATA_PRES: u16 = 1 << 5;

/// Encode the Command register write for SD command `idx`.
pub const fn make_cmd(idx: u8, resp_kind: u16, has_data: bool) -> u16 {
    let mut v = ((idx as u16) << 8) | resp_kind;
    match resp_kind {
        RESP_136 => v |= CMD_CRC_EN,
        RESP_48 | RESP_48_BUSY => v |= CMD_CRC_EN | CMD_INDEX_EN,
        _ => {}
    }
    if has_data {
        v |= CMD_DATA_PRES;
    }
    v
}

/// Base clock in Hz from the Capabilities register: spec 3.00+
/// bits[15:8] × 1 MHz, spec ≤2.00 bits[13:8] × 1 MHz. 0 when the
/// controller reports no base clock. `spec_version` is the low
/// byte of Host Version (2 = 3.00).
pub const fn caps_base_clock_hz(caps: u32, spec_version: u8) -> u32 {
    let mhz = if spec_version >= 2 {
        (caps & 0x0000_FF00) >> 8
    } else {
        (caps & 0x0000_3F00) >> 8
    };
    mhz * 1_000_000
}

/// Divisor that brings `base_hz` to at most `target_hz`: even
/// divisors up to 2046 on spec 3.00+, powers of two up to 256
/// before that (SDHCI §2.2.14).
pub const fn clock_divisor(base_hz: u32, target_hz: u32, spec_300: bool) -> u32 {
    if target_hz == 0 || base_hz <= target_hz {
        return 1;
    }
    let div = base_hz.div_ceil(target_hz);
    if spec_300 {
        let d = div.next_multiple_of(2);
        if d < 2046 {
            d
        } else {
            2046
        }
    } else {
        let d = div.next_power_of_two();
        if d < 256 {
            d
        } else {
            256
        }
    }
}

/// Encode a divisor into the Clock Control divider field (10-bit
/// split encoding holding `divisor / 2`).
pub const fn clock_control_word(divisor: u32) -> u16 {
    let d = (divisor >> 1) as u16;
    ((d & 0xFF) << 8) | (((d >> 8) & 0x03) << 6)
}

/// R1 status error bits (SD spec §4.10.1): the mask the built-in
/// driver's `R1Status::has_error` applies.
pub const fn r1_has_error(r1: u32) -> bool {
    const ERROR_MASK: u32 = (1 << 31)
        | (1 << 30)
        | (1 << 29)
        | (1 << 28)
        | (1 << 27)
        | (1 << 26)
        | (1 << 24)
        | (1 << 23)
        | (1 << 22)
        | (1 << 21)
        | (1 << 20);
    r1 & ERROR_MASK != 0
}

/// Current-state field of an R1 response (bits[12:9]); 4 = tran.
pub const fn r1_current_state(r1: u32) -> u8 {
    ((r1 >> 9) & 0xF) as u8
}

/// Command argument for a block address: block-addressed for
/// SDHC/SDXC (CCS=1), byte-addressed for SDSC. `None` when the
/// address does not fit the 32-bit argument.
pub const fn card_addr(ccs: bool, lba: u64) -> Option<u32> {
    if ccs {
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

/// Capacity in bytes from a CSD register in the SDHCI shifted
/// layout (`r[3]` most significant, CRC7+end byte stripped, the
/// logical register in bits[119:0]). Mirrors
/// `sd_proto::Csd::parse_shifted`; `None` for an unknown CSD
/// structure version — capacity is never invented.
pub fn csd_capacity_bytes(r: &[u32; 4]) -> Option<u64> {
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&r[3].to_be_bytes());
    bytes[4..8].copy_from_slice(&r[2].to_be_bytes());
    bytes[8..12].copy_from_slice(&r[1].to_be_bytes());
    bytes[12..16].copy_from_slice(&r[0].to_be_bytes());
    let csd = &bytes[1..16];
    match (csd[0] >> 6) & 0x03 {
        0 => {
            // CSD v1.0 (SDSC): (C_SIZE+1) × 2^(C_SIZE_MULT+2) ×
            // 2^READ_BL_LEN.
            let read_bl_len = (csd[5] & 0x0F) as u32;
            let c_size = (((csd[6] as u32) & 0x03) << 10)
                | ((csd[7] as u32) << 2)
                | (((csd[8] as u32) & 0xC0) >> 6);
            let c_size_mult = (((csd[9] as u32) & 0x03) << 1) | (((csd[10] as u32) >> 7) & 1);
            let mult = 1u64 << (c_size_mult + 2);
            let block_len = 1u64 << read_bl_len;
            Some((c_size as u64 + 1) * mult * block_len)
        }
        1 => {
            // CSD v2.0 (SDHC/SDXC): (C_SIZE+1) × 512 KiB.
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
    fn make_cmd_encodings() {
        // CMD17 read single block: index<<8 | data | CRC | index | R48.
        assert_eq!(make_cmd(17, RESP_48, true), 0x113A);
        // CMD0: no response, no checks.
        assert_eq!(make_cmd(0, RESP_NONE, false), 0x0000);
        // CMD2: R136, CRC only.
        assert_eq!(make_cmd(2, RESP_136, false), 0x0209);
        // CMD7: R48 busy.
        assert_eq!(make_cmd(7, RESP_48_BUSY, false), 0x071B);
    }

    #[test]
    fn clock_math() {
        // 100 MHz base (caps bits[15:8] = 100), spec 3.00.
        assert_eq!(caps_base_clock_hz(100 << 8, 2), 100_000_000);
        assert_eq!(caps_base_clock_hz(0, 2), 0);
        // 100 MHz -> 400 kHz needs divisor 250 (even, spec 3.00).
        assert_eq!(clock_divisor(100_000_000, 400_000, true), 250);
        // 100 MHz -> 25 MHz: divisor 4.
        assert_eq!(clock_divisor(100_000_000, 25_000_000, true), 4);
        // Already at/below target: divisor 1.
        assert_eq!(clock_divisor(25_000_000, 25_000_000, true), 1);
        // Spec 2.00: powers of two, capped at 256.
        assert_eq!(clock_divisor(100_000_000, 400_000, false), 256);
        // Divider field holds divisor/2, split across [15:8]/[7:6].
        assert_eq!(clock_control_word(250), 125 << 8);
        assert_eq!(clock_control_word(2046), (255 << 8) | (3 << 6));
        assert_eq!(clock_control_word(1), 0);
    }

    #[test]
    fn r1_and_addressing() {
        assert!(!r1_has_error(0x0000_0900)); // tran state, ready
        assert!(r1_has_error(1 << 22)); // illegal command
        assert_eq!(r1_current_state(0x0000_0900), 4);
        assert_eq!(card_addr(true, 12345), Some(12345));
        assert_eq!(card_addr(false, 2), Some(1024));
        assert_eq!(card_addr(true, u64::from(u32::MAX) + 1), None);
        assert_eq!(card_addr(false, u64::MAX), None);
    }

    #[test]
    fn csd_v2_capacity() {
        // Build a shifted CSD v2.0 with C_SIZE = 0x3FFF (16 GiB):
        // structure=1 at logical byte0 top bits; C_SIZE at logical
        // bytes 7(low6)/8/9. Logical bytes sit at bytes[1..16] of
        // the 16-byte big-endian field, r[3] first.
        let mut logical = [0u8; 15];
        logical[0] = 0x40;
        logical[7] = 0x00;
        logical[8] = 0x3F;
        logical[9] = 0xFF;
        let mut field = [0u8; 16];
        field[1..16].copy_from_slice(&logical);
        let r = [
            u32::from_be_bytes([field[12], field[13], field[14], field[15]]),
            u32::from_be_bytes([field[8], field[9], field[10], field[11]]),
            u32::from_be_bytes([field[4], field[5], field[6], field[7]]),
            u32::from_be_bytes([field[0], field[1], field[2], field[3]]),
        ];
        assert_eq!(csd_capacity_bytes(&r), Some(0x4000 * 512 * 1024));
        // Unknown structure version refuses.
        let mut bad = r;
        bad[3] |= 0x00C0_0000;
        assert_eq!(csd_capacity_bytes(&bad), None);
    }
}
