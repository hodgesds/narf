// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2003-2004 Red Hat, Inc.  All rights reserved.
// Copyright 2003-2005 Jeff Garzik
// Linux sources for portions of this file:
// - include/linux/ata.h (ata_id_*), drivers/ata/libata-core.c
//   (ata_id_n_sectors, ata_id_string), drivers/ata/libata-scsi.c
//   (ata_scsiop_inq_b0, ata_scsiop_read_cap) (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/tree/v6.8/drivers/ata
// Modified 2026-12-22: moved here from the AHCI driver, which these were
// written for, so that every ATA host shares them.
// Linux kernel credits: see LICENSES.md.

//! What an IDENTIFY DEVICE block says, and the command payloads and
//! choices that follow from it: shared by the ATA host drivers.

/// ATA feature set decoded from an IDENTIFY DEVICE block (#841).
/// Pure function of the 512-byte block — see
/// [`identify_ata_features`]. All fields describe what the DEVICE
/// reports; whether the driver uses a feature is the driver's
/// business (flush/write_fua/trim consult these).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AtaFeatures {
    /// LBA48 addressing (IDENTIFY word 83 bit 10, with the word's
    /// validity signature). Gates FLUSH CACHE EXT / WRITE DMA EXT.
    pub lba48: bool,
    /// A write cache is present (word 82 bit 5).
    pub write_cache_supported: bool,
    /// A write cache is currently ENABLED (word 85 bit 5): writes
    /// may complete before reaching the medium.
    pub write_cache_enabled: bool,
    /// FLUSH CACHE (0xE7) supported (word 82 bit 12).
    pub flush_cache: bool,
    /// FLUSH CACHE EXT (0xEA) supported (word 83 bit 13).
    pub flush_cache_ext: bool,
    /// WRITE DMA FUA EXT (0x3D) supported (word 84 bit 10).
    pub write_fua_ext: bool,
    /// DATA SET MANAGEMENT (0x06) with the TRIM feature bit
    /// supported (word 169 bit 0).
    pub trim: bool,
    /// Maximum 512-byte blocks per DATA SET MANAGEMENT command
    /// (word 105). 1 when the word reads 0, per the ACS.
    pub dsm_max_blocks: u16,
    /// Nominal media rotation rate (word 217): 1 = non-rotating
    /// (solid state), 0 = not reported, else RPM.
    pub rotation_rate: u16,
    /// log2 of logical sectors per physical sector (word 106, with
    /// its validity signature and bit 13; libata
    /// `ata_id_log2_per_physical_sector`).
    pub log2_per_physical: u8,
    /// Logical sectors from LBA 0 to the first physical-sector
    /// boundary (word 209; libata `ata_id_logical_sector_offset`).
    pub lowest_aligned_lba: u16,
}

/// Linux `ATA_MAX_TRIM_RNUM`: range entries in one 512-byte DATA SET
/// MANAGEMENT payload block — what libata advertises as the maximum
/// WRITE SAME/UNMAP length (`ata_scsiop_inq_b0`: 65535 × 64 sectors).
const ATA_MAX_TRIM_RNUM: u32 = 64;

/// The medium topology of a disk with logical sectors of `sector_bytes`
/// (at most 64 KiB) as Linux derives it through libata's SCSI
/// translation and `sd` (READ CAPACITY(16) bytes 13–15, VPD B0/B1):
/// physical sector size and alignment from words 106/209, rotation from
/// word 217 (`sd_read_block_characteristics`: only a reported rate of 1
/// clears `BLK_FEAT_ROTATIONAL`), and a TRIM reach of 65535 × 64 logical
/// sectors.
pub fn ata_topology(f: &AtaFeatures, sector_bytes: u32) -> narf_block::BlockTopology {
    narf_block::BlockTopology {
        physical_block_size: sector_bytes << f.log2_per_physical.min(15),
        alignment_offset: u32::from(f.lowest_aligned_lba) * sector_bytes,
        rotational: f.rotation_rate != 1,
        // `sd.c` sets `BLK_FEAT_ADD_RANDOM` with `BLK_FEAT_ROTATIONAL`
        // and clears both for a reported rate of 1.
        add_random: f.rotation_rate != 1,
        max_discard_sectors: if f.trim {
            // In 512-byte sectors.
            u32::from(u16::MAX) * ATA_MAX_TRIM_RNUM * (sector_bytes / 512)
        } else {
            0
        },
        ..Default::default()
    }
}

/// Decode the feature words of an IDENTIFY DEVICE block.
/// Words 82–85 carry a validity signature in their top two bits
/// (`01b` = valid); features behind an invalid word are reported
/// as absent, matching libata's `ata_id_has_*` helpers.
pub fn identify_ata_features(id: &[u8; 512]) -> AtaFeatures {
    let word = |n: usize| -> u16 { u16::from_le_bytes([id[2 * n], id[2 * n + 1]]) };
    let w82 = word(82);
    let w83 = word(83);
    let w84 = word(84);
    let w85 = word(85);
    let valid83 = w83 & 0xC000 == 0x4000;
    let valid84 = w84 & 0xC000 == 0x4000;
    let dsm_max = word(105);
    let w106 = word(106);
    let log2_per_physical = if w106 & 0xC000 == 0x4000 && w106 & (1 << 13) != 0 {
        (w106 & 0xF) as u8
    } else {
        0
    };
    let w209 = word(209);
    let lowest_aligned_lba = if log2_per_physical > 1 && w209 & 0xC000 == 0x4000 {
        let first = w209 & 0x3FFF;
        if first > 0 {
            (1u16 << log2_per_physical).wrapping_sub(first)
        } else {
            0
        }
    } else {
        0
    };
    AtaFeatures {
        rotation_rate: word(217),
        log2_per_physical,
        lowest_aligned_lba,
        lba48: valid83 && w83 & (1 << 10) != 0,
        write_cache_supported: w82 & (1 << 5) != 0,
        write_cache_enabled: w82 & (1 << 5) != 0 && w85 & (1 << 5) != 0,
        flush_cache: w82 & (1 << 12) != 0,
        flush_cache_ext: valid83 && w83 & (1 << 13) != 0,
        write_fua_ext: valid84 && w84 & (1 << 10) != 0,
        trim: word(169) & 1 != 0,
        dsm_max_blocks: if dsm_max == 0 { 1 } else { dsm_max },
    }
}

/// Encode one 512-byte DATA SET MANAGEMENT range block: up to 64
/// ranges, each 8 bytes — 48-bit LBA little-endian followed by a
/// 16-bit sector count little-endian (ACS, DATA SET MANAGEMENT
/// parameter layout). Unused entries are zero. Returns how many
/// of `ranges` were consumed. Pure — the byte-exact fixture for
/// the TRIM path (#841).
pub fn encode_dsm_range_block(ranges: &[(u64, u16)], out: &mut [u8; 512]) -> usize {
    *out = [0u8; 512];
    let n = ranges.len().min(64);
    for (i, &(lba, count)) in ranges.iter().take(n).enumerate() {
        let base = i * 8;
        out[base..base + 6].copy_from_slice(&lba.to_le_bytes()[..6]);
        out[base + 6..base + 8].copy_from_slice(&count.to_le_bytes());
    }
    n
}

/// Decode the model-number string from an IDENTIFY DEVICE response.
/// ATA strings are byte-swapped per pair (ATA-8 §7.16.7.36): byte 54
/// = char 0 high, byte 55 = char 0 low, etc. 40 bytes total.
///
/// ATA word 27 = byte offset 54; 20 words (40 bytes) for the model.
pub fn identify_model(id: &[u8; 512]) -> [u8; 40] {
    let mut out = [b' '; 40];
    for i in 0..20 {
        out[i * 2] = id[54 + i * 2 + 1];
        out[i * 2 + 1] = id[54 + i * 2];
    }
    out
}

/// Decode an ATA string field (byte-swapped per pair, space/NUL
/// padded) into a trimmed `String`. Same encoding as
/// [`identify_model`]; used for the registry's `DiskIdentity` (#931).
fn ata_string(id: &[u8; 512], first_word: usize, words: usize) -> alloc::string::String {
    let mut bytes = alloc::vec::Vec::with_capacity(words * 2);
    for i in 0..words {
        bytes.push(id[(first_word + i) * 2 + 1]);
        bytes.push(id[(first_word + i) * 2]);
    }
    while matches!(bytes.last(), Some(b' ' | 0)) {
        bytes.pop();
    }
    alloc::string::String::from_utf8_lossy(&bytes).into_owned()
}

/// IDENTIFY serial number (words 10–19), trimmed.
pub fn identify_serial(id: &[u8; 512]) -> alloc::string::String {
    ata_string(id, 10, 10)
}

/// IDENTIFY firmware revision (words 23–26), trimmed.
pub fn identify_firmware(id: &[u8; 512]) -> alloc::string::String {
    ata_string(id, 23, 4)
}

/// IDENTIFY model string (words 27–46), trimmed.
pub fn identify_model_string(id: &[u8; 512]) -> alloc::string::String {
    ata_string(id, 27, 20)
}

/// Extract the LBA-28 addressable sector count from an IDENTIFY
/// DEVICE response (ATA-8 §7.16 word 60–61, byte offsets 120–123).
/// Returns 0 if 28-bit LBA is not supported. A non-zero value here
/// always means at least 28-bit LBA is available.
pub fn identify_lba28_capacity(id: &[u8; 512]) -> u32 {
    // Word 60 is low word, word 61 is high word (LE pair).
    let lo = u16::from_le_bytes([id[120], id[121]]) as u32;
    let hi = u16::from_le_bytes([id[122], id[123]]) as u32;
    (hi << 16) | lo
}

/// Extract the LBA-48 addressable sector count from an IDENTIFY
/// DEVICE response (ATA-8 §7.16 words 100–103, byte offsets
/// 200–207). Words 82–83 (bytes 164–167) bit 10 of word 83 gates
/// LBA-48 support. Returns 0 if device does not support 48-bit LBA.
pub fn identify_lba48_capacity(id: &[u8; 512]) -> u64 {
    // Word 83 bit 10 = LBA-48 supported (ATA-8 §7.16.7.83 table 21).
    let word83 = u16::from_le_bytes([id[166], id[167]]);
    if word83 & (1 << 10) == 0 {
        return 0;
    }
    // Words 100..103 = 64-bit total LBA count (LE quad-word).
    let b = &id[200..208];
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// User-addressable sectors (Linux `ata_id_n_sectors` for an LBA
/// device): the LBA48 count when word 83 reports 48-bit support and it
/// is non-zero, else the LBA28 count.
pub fn identify_n_sectors(id: &[u8; 512]) -> u64 {
    let lba48 = identify_lba48_capacity(id);
    if lba48 != 0 {
        lba48
    } else {
        identify_lba28_capacity(id) as u64
    }
}

/// Bytes of a logical sector (libata `ata_id_logical_sector_size`): words
/// 117–118 count 16-bit words, if word 106 with its validity signature
/// says so in bit 12; 512 otherwise. What the disk says, whether or not a
/// block layer can use it.
pub fn identify_sector_bytes(id: &[u8; 512]) -> u32 {
    let word = |n: usize| u16::from_le_bytes([id[2 * n], id[2 * n + 1]]);
    if word(106) & 0xD000 == 0x5000 {
        ((u32::from(word(118)) << 16) | u32::from(word(117))).saturating_mul(2)
    } else {
        512
    }
}

/// Extract the supported-feature bitmask from IDENTIFY DEVICE words
/// 82 (byte 164) and 83 (byte 166). The upper byte of word 83 must
/// read `0x40`/`0xC0` (validity marker); if it doesn't, word 83 is
/// invalid and only word 82's low 16 bits are returned.
/// Returns `(word82, word83)` as raw values for further decoding.
pub fn identify_features(id: &[u8; 512]) -> (u16, u16) {
    let w82 = u16::from_le_bytes([id[164], id[165]]);
    let w83 = u16::from_le_bytes([id[166], id[167]]);
    (w82, w83)
}

/// Which FLUSH CACHE variant a disk takes, if any (#841): EXT on
/// LBA48 devices that support it, plain FLUSH CACHE otherwise
/// (libata `ata_do_flush`). `None` = the device reports no flush
/// command at all.
pub fn flush_ext_choice(f: &AtaFeatures) -> Option<bool> {
    if f.flush_cache_ext && f.lba48 {
        Some(true)
    } else if f.flush_cache {
        Some(false)
    } else if f.flush_cache_ext {
        Some(true)
    } else {
        None
    }
}

/// Whether a block device's flush must fail — rather than silently
/// succeed — for a disk with these IDENTIFY features (#841).
/// Pure function of the features so the kernel-test smoke can pin
/// it without hardware: the only combination that must fail is a
/// write cache reported enabled whose drain command does not exist
/// — writes may sit in a volatile cache no command can drain, so
/// success would claim a durability the device never provides. Every other combination is honest: a
/// flush command drains the cache, and a cache-less disk has
/// nothing to drain.
pub fn flush_must_fail(f: &AtaFeatures) -> bool {
    f.write_cache_enabled && flush_ext_choice(f).is_none()
}
