// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pure AHCI/ATA wire codec shared by both builds of this crate.
//!
//! The built-in driver (`ahci.rs`) programs the same registers through
//! kernel types; the loadable module (`module_probe.rs`) has no kernel
//! crates and builds its command structures with these encoders over
//! the KSYMTAB DMA exports. Keeping the byte layouts here — compiled
//! in both configurations and fixture-tested on the host — means the
//! `.ko` cannot drift from the values the built-in path is known to
//! program. Register/bit values mirror AHCI 1.3.1 and the ATA
//! IDENTIFY DEVICE layout (ACS), as in Linux `drivers/ata/ahci.c` /
//! `libata` (GPL-2.0-or-later).

/// Per-port register block base: port `n` at `0x100 + 0x80 * n`
/// (AHCI 1.3.1 §3.3).
pub const fn port_off(port: u8) -> u64 {
    0x100 + (port as u64) * 0x80
}

/// Device class decoded from `PxSIG` + `PxSSTS.DET`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortKind {
    /// No device, or PHY communication not established (DET != 3).
    None,
    /// SATA disk (`PxSIG = 0x00000101`).
    Sata,
    /// ATAPI device (`PxSIG = 0xEB140101`).
    Atapi,
    /// Enclosure management bridge (`PxSIG = 0xC33C0101`).
    Semb,
    /// Port multiplier (`PxSIG = 0x96690101`).
    Pmp,
    /// Link up, signature not recognised.
    Unknown(u32),
}

/// Classify a port from its signature and SATA status registers.
/// DET (bits[3:0]) must read 3 — device present, PHY communication
/// established — before the signature means anything.
pub const fn classify(sig: u32, ssts: u32) -> PortKind {
    if ssts & 0x0F != 3 {
        return PortKind::None;
    }
    match sig {
        0x0000_0101 => PortKind::Sata,
        0xEB14_0101 => PortKind::Atapi,
        0xC33C_0101 => PortKind::Semb,
        0x9669_0101 => PortKind::Pmp,
        other => PortKind::Unknown(other),
    }
}

/// Linux `ahci_save_initial_config` port-map rules: a PI with more
/// ports than CAP.NP advertises is discarded, and below AHCI 1.3 an
/// empty PI is fabricated from CAP.NP.
pub const fn effective_port_map(cap: u32, vs: u32, pi: u32) -> u32 {
    let nr = (cap & 0x1F) + 1;
    let mut map = pi;
    if map != 0 && map.count_ones() > nr {
        map = 0;
    }
    if map == 0 && vs < 0x0001_0300 {
        map = if nr >= 32 { u32::MAX } else { (1u32 << nr) - 1 };
    }
    map
}

/// Encode the 16 significant bytes of an H2D Register FIS (type
/// 0x27, C bit set) for `opcode` at 48-bit `lba` with a 16-bit
/// sector `count`. The device byte carries LBA mode (0x40), as
/// libata programs it. Non-data commands pass `lba = count = 0`.
pub const fn fis_h2d(opcode: u8, lba: u64, count: u16) -> [u8; 16] {
    [
        0x27,
        0x80,
        opcode,
        0, // features (low)
        lba as u8,
        (lba >> 8) as u8,
        (lba >> 16) as u8,
        0x40, // device: LBA mode
        (lba >> 24) as u8,
        (lba >> 32) as u8,
        (lba >> 40) as u8,
        0, // features (high)
        count as u8,
        (count >> 8) as u8,
        0, // ICC
        0, // control
    ]
}

/// Encode command-list slot 0's first 16 bytes: CFL = 5 dwords
/// (H2D Register FIS), W bit for host-to-device data, PRDT length,
/// the HBA-written byte count (zeroed), and the command-table DMA
/// address (AHCI 1.3.1 §4.2.2).
pub const fn cmd_list_entry(write: bool, prdt_len: u16, cmd_tbl_addr: u64) -> [u8; 16] {
    let flags = 5u32 | if write { 1 << 6 } else { 0 };
    let dw0 = ((prdt_len as u32) << 16) | flags;
    let mut out = [0u8; 16];
    out[0] = dw0 as u8;
    out[1] = (dw0 >> 8) as u8;
    out[2] = (dw0 >> 16) as u8;
    out[3] = (dw0 >> 24) as u8;
    // out[4..8]: PRD byte count, written by the HBA.
    let mut i = 0;
    while i < 8 {
        out[8 + i] = (cmd_tbl_addr >> (8 * i)) as u8;
        i += 1;
    }
    out
}

/// Encode one PRDT entry: data DMA address, reserved dword, and
/// `bytes - 1` (interrupt-on-completion clear — the module polls).
/// `bytes` must be non-zero and at most 4 MiB (AHCI 1.3.1 §4.2.3.3).
pub const fn prdt_entry(data_addr: u64, bytes: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        out[i] = (data_addr >> (8 * i)) as u8;
        i += 1;
    }
    let count = bytes - 1;
    out[12] = count as u8;
    out[13] = (count >> 8) as u8;
    out[14] = (count >> 16) as u8;
    out[15] = (count >> 24) as u8;
    out
}

/// The IDENTIFY DEVICE facts the module datapath needs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Identify {
    /// User-addressable logical sectors (LBA48 words 100..103 when
    /// LBA48 is supported and non-zero, else LBA28 words 60..61).
    pub sectors: u64,
    /// LBA48 addressing (word 83 bit 10, validity signature checked).
    /// Gates READ/WRITE DMA EXT and FLUSH CACHE EXT.
    pub lba48: bool,
    /// Logical sector size in bytes: 512 unless word 106 (validity
    /// signature + bit 12) reports words 117..118.
    pub logical_sector_size: u32,
    /// A write cache is present and enabled (words 82/85 bit 5).
    pub write_cache_enabled: bool,
    /// FLUSH CACHE (0xE7) supported (word 82 bit 12).
    pub flush_cache: bool,
    /// FLUSH CACHE EXT (0xEA) supported (word 83 bit 13).
    pub flush_cache_ext: bool,
}

/// Decode an IDENTIFY DEVICE block. `None` when the capacity reads
/// zero or the reported logical sector size is not a power of two
/// in 512..=65536 — the module publishes only geometry it can serve
/// exactly, never an invented one.
pub fn parse_identify(id: &[u8; 512]) -> Option<Identify> {
    let word = |n: usize| u16::from_le_bytes([id[2 * n], id[2 * n + 1]]);
    let w82 = word(82);
    let w83 = word(83);
    let w85 = word(85);
    let valid83 = w83 & 0xC000 == 0x4000;
    let lba48 = valid83 && w83 & (1 << 10) != 0;
    let sectors48 = u64::from(word(100))
        | (u64::from(word(101)) << 16)
        | (u64::from(word(102)) << 32)
        | (u64::from(word(103)) << 48);
    let sectors28 = u64::from(word(60)) | (u64::from(word(61)) << 16);
    let sectors = if lba48 && sectors48 != 0 {
        sectors48
    } else {
        sectors28
    };
    if sectors == 0 {
        return None;
    }
    let w106 = word(106);
    let logical_sector_size = if w106 & 0xC000 == 0x4000 && w106 & (1 << 12) != 0 {
        // In 16-bit words (libata `ata_id_logical_sector_size`).
        (u32::from(word(117)) | (u32::from(word(118)) << 16)).saturating_mul(2)
    } else {
        512
    };
    if !(512..=65536).contains(&logical_sector_size) || !logical_sector_size.is_power_of_two() {
        return None;
    }
    Some(Identify {
        sectors,
        lba48,
        logical_sector_size,
        write_cache_enabled: w82 & (1 << 5) != 0 && w85 & (1 << 5) != 0,
        flush_cache: w82 & (1 << 12) != 0,
        flush_cache_ext: valid83 && w83 & (1 << 13) != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_requires_link_up() {
        assert_eq!(classify(0x0000_0101, 3), PortKind::Sata);
        assert_eq!(classify(0x0000_0101, 0), PortKind::None);
        assert_eq!(classify(0x0000_0101, 1), PortKind::None);
        assert_eq!(classify(0xEB14_0101, 0x103), PortKind::Atapi);
        assert_eq!(classify(0x9669_0101, 3), PortKind::Pmp);
        assert_eq!(classify(0xDEAD_BEEF, 3), PortKind::Unknown(0xDEAD_BEEF));
    }

    #[test]
    fn port_map_linux_rules() {
        // CAP.NP = 5 (6 ports), PI sane: kept.
        assert_eq!(effective_port_map(5, 0x0001_0301, 0b101), 0b101);
        // PI claims more ports than CAP.NP: discarded; AHCI 1.3
        // does not fabricate.
        assert_eq!(effective_port_map(1, 0x0001_0301, 0b1111), 0);
        // Empty PI below 1.3: fabricated from CAP.NP.
        assert_eq!(effective_port_map(3, 0x0001_0200, 0), 0b1111);
        assert_eq!(effective_port_map(3, 0x0001_0300, 0), 0);
    }

    #[test]
    fn fis_read_dma_ext_byte_exact() {
        // READ DMA EXT (0x25), LBA 0x0000_1234_5678, count 128.
        let fis = fis_h2d(0x25, 0x0000_1234_5678, 128);
        assert_eq!(
            fis,
            [
                0x27, 0x80, 0x25, 0x00, 0x78, 0x56, 0x34, 0x40, 0x12, 0x00, 0x00, 0x00, 0x80, 0x00,
                0x00, 0x00
            ]
        );
        // FLUSH CACHE EXT is a non-data FIS with LBA mode set.
        let flush = fis_h2d(0xEA, 0, 0);
        assert_eq!(flush[2], 0xEA);
        assert_eq!(flush[7], 0x40);
    }

    #[test]
    fn cmd_list_and_prdt_byte_exact() {
        let entry = cmd_list_entry(true, 1, 0x0000_0001_2345_6000);
        // dw0 = PRDT len 1 << 16 | W (bit 6) | CFL 5.
        assert_eq!(&entry[0..4], &[0x45, 0x00, 0x01, 0x00]);
        assert_eq!(&entry[4..8], &[0, 0, 0, 0]);
        assert_eq!(
            &entry[8..16],
            &[0x00, 0x60, 0x45, 0x23, 0x01, 0x00, 0x00, 0x00]
        );
        let prdt = prdt_entry(0x0000_0002_0000_0000, 65_536);
        assert_eq!(&prdt[12..16], &[0xFF, 0xFF, 0x00, 0x00]);
    }

    fn identify_block() -> [u8; 512] {
        let mut id = [0u8; 512];
        let mut put = |n: usize, v: u16| {
            id[2 * n] = v as u8;
            id[2 * n + 1] = (v >> 8) as u8;
        };
        // Word 82: write cache + FLUSH CACHE. Word 83 (valid):
        // LBA48 + FLUSH CACHE EXT. Word 85: write cache enabled.
        put(82, (1 << 5) | (1 << 12));
        put(83, 0x4000 | (1 << 10) | (1 << 13));
        put(85, 1 << 5);
        // LBA48 capacity: 0x0000_0001_0000_0000 sectors.
        put(102, 1);
        id
    }

    #[test]
    fn identify_lba48_512() {
        let id = identify_block();
        let parsed = parse_identify(&id).expect("valid block parses");
        assert_eq!(parsed.sectors, 1 << 32);
        assert!(parsed.lba48);
        assert_eq!(parsed.logical_sector_size, 512);
        assert!(parsed.write_cache_enabled);
        assert!(parsed.flush_cache && parsed.flush_cache_ext);
    }

    #[test]
    fn identify_4kn_and_rejections() {
        let mut id = identify_block();
        // Word 106 valid + bit 12: logical size in words 117..118.
        id[212] = 0x00;
        id[213] = 0x50; // 0x5000 = valid signature + bit 12
        id[234] = 0x00;
        id[235] = 0x08; // word 117 = 2048 words
        let parsed = parse_identify(&id).expect("4Kn parses");
        assert_eq!(parsed.logical_sector_size, 4096);
        id[235] = 0x80;
        let parsed = parse_identify(&id).expect("64 KiB sectors parse");
        assert_eq!(parsed.logical_sector_size, 65536);

        // Zero capacity never publishes.
        assert_eq!(parse_identify(&[0u8; 512]), None);
        // A non-power-of-two logical size is refused, not rounded.
        id[234] = 0x01;
        id[235] = 0x02; // 513 words
        assert_eq!(parse_identify(&id), None);
    }

    #[test]
    fn identify_lba28_fallback() {
        let mut id = [0u8; 512];
        id[120] = 0x00;
        id[121] = 0x80; // word 60 = 0x8000
        id[122] = 0x01; // word 61 = 1 -> 0x0001_8000 sectors
        let parsed = parse_identify(&id).expect("LBA28 parses");
        assert_eq!(parsed.sectors, 0x0001_8000);
        assert!(!parsed.lba48);
    }
}
