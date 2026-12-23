// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright(c) 1999 - 2006 Intel Corporation.
// Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/intel/e100.c
// Modified 2026-12-22: structures rewritten as Rust offsets and encoders.
// Linux kernel credits: see LICENSES.md.

//! Register, command block and receive frame layouts of the 8255x.

/// Control/Status Registers, from BAR 0.
pub mod csr {
    pub const STATUS: u64 = 0;
    pub const STAT_ACK: u64 = 1;
    pub const CMD_LO: u64 = 2;
    pub const CMD_HI: u64 = 3;
    pub const GEN_PTR: u64 = 4;
    pub const PORT: u64 = 8;
    pub const EEPROM_CTRL: u64 = 14;
    pub const MDI_CTRL: u64 = 16;
    pub const LEN: u64 = 24;
}

/// `STATUS`: the receive unit ran out of frame descriptors.
pub const RUS_NO_RES: u8 = 0x08;

/// `STAT_ACK`: receive unit not ready (out of descriptors).
pub const STAT_RNR: u8 = 0x10;
/// `STAT_ACK` of a function that is gone.
pub const STAT_NOT_PRESENT: u8 = 0xFF;

/// `CMD_HI`.
pub const IRQ_UNMASK: u8 = 0x00;
pub const IRQ_MASK_ALL: u8 = 0x01;
pub const IRQ_SW_GEN: u8 = 0x02;

/// `CMD_LO`: command unit and receive unit commands.
pub mod scb {
    pub const CUC_NOP: u8 = 0x00;
    pub const RUC_START: u8 = 0x01;
    pub const RUC_LOAD_BASE: u8 = 0x06;
    pub const CUC_START: u8 = 0x10;
    pub const CUC_RESUME: u8 = 0x20;
    pub const CUC_DUMP_ADDR: u8 = 0x40;
    pub const CUC_LOAD_BASE: u8 = 0x60;
    pub const CUC_DUMP_RESET: u8 = 0x70;
}

/// What the chip stores after the counters of a `CUC_DUMP_RESET`.
pub const DUMP_RESET_COMPLETE: u32 = 0xA007;

/// `PORT`.
pub const PORT_SOFTWARE_RESET: u32 = 0;
pub const PORT_SELFTEST: u32 = 1;
pub const PORT_SELECTIVE_RESET: u32 = 2;

/// `MDI_CTRL`.
pub const MDI_WRITE: u32 = 0x0400_0000;
pub const MDI_READ: u32 = 0x0800_0000;
pub const MDI_READY: u32 = 0x1000_0000;

/// The MAC generation: the PCI revision, by which features appeared.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mac(pub u8);

impl Mac {
    pub const D100_A: Mac = Mac(0);
    pub const D100_C: Mac = Mac(2);
    pub const D101_A4: Mac = Mac(4);
    pub const D101M: Mac = Mac(8);
    pub const D101S: Mac = Mac(9);
    pub const D102: Mac = Mac(12);
    pub const D102_F: Mac = Mac(15);
    pub const D102_10: Mac = Mac(16);

    /// The ICH LAN functions number their revisions on their own and are
    /// all 82559s.
    pub const fn new(revision: u8, ich: bool) -> Self {
        match revision {
            _ if ich => Self::D101M,
            0xFF => Self::D100_A,
            r => Mac(r),
        }
    }

    /// Offset of the completion word in the counter dump, which grew twice.
    pub fn dump_complete_at(self) -> usize {
        if self < Mac::D101_A4 {
            64
        } else if self < Mac::D101M {
            76
        } else {
            80
        }
    }

    /// The microcode image this MAC runs, and whether it must have it:
    /// the 82551's also repairs its receive unit, the others only bundle
    /// interrupts.
    pub fn ucode(self, ich: bool) -> Option<(&'static str, bool)> {
        match self {
            _ if ich => None,
            Mac::D101M => Some(("e100/d101m_ucode.bin", false)),
            Mac::D101S => Some(("e100/d101s_ucode.bin", false)),
            Mac::D102_F | Mac::D102_10 => Some(("e100/d102e_ucode.bin", true)),
            _ => None,
        }
    }
}

pub const VENDOR_INTEL: u16 = 0x8086;

/// The ids Linux binds, and whether the function is an ICH's.
pub const DEVICES: &[(u16, bool)] = &[
    (0x1029, false),
    (0x1030, false),
    (0x1031, true),
    (0x1032, true),
    (0x1033, true),
    (0x1034, true),
    (0x1038, true),
    (0x1039, true),
    (0x103A, true),
    (0x103B, true),
    (0x103C, true),
    (0x103D, true),
    (0x103E, true),
    (0x1050, true),
    (0x1051, true),
    (0x1052, true),
    (0x1053, true),
    (0x1054, true),
    (0x1055, true),
    (0x1056, true),
    (0x1057, true),
    (0x1059, false),
    (0x1064, true),
    (0x1065, true),
    (0x1066, true),
    (0x1067, true),
    (0x1068, true),
    (0x1069, true),
    (0x106A, true),
    (0x106B, true),
    (0x1091, true),
    (0x1092, true),
    (0x1093, true),
    (0x1094, true),
    (0x1095, true),
    (0x10FE, true),
    (0x1209, false),
    (0x1229, false),
    (0x2449, true),
    (0x2459, true),
    (0x245D, true),
    (0x27DC, true),
];

/// EEPROM words.
pub mod eeprom {
    pub const CNFG_MDIX: usize = 0x03;
    pub const PHY_IFACE: usize = 0x06;
    pub const ID: usize = 0x0A;
    pub const CONFIG_ASF: usize = 0x0D;
    pub const SMBUS_ADDR: usize = 0x90;

    pub const MDIX_ENABLED: u16 = 0x0080;
    pub const ID_WOL: u16 = 0x0020;
    pub const ASF: u16 = 0x8000;
    pub const GCL: u16 = 0x4000;

    /// The words, its checksum in the last one, add up to this.
    pub const SUM: u16 = 0xBABA;

    /// Whether the image is whole.
    pub fn valid(words: &[u16]) -> bool {
        !words.is_empty() && words.iter().fold(0u16, |s, w| s.wrapping_add(*w)) == SUM
    }

    /// The board has a PHY without a management interface: none, an i82503
    /// or a Seeq 80c24.
    pub fn without_mii(words: &[u16]) -> bool {
        words
            .get(PHY_IFACE)
            .is_some_and(|w| matches!(w >> 8 & 0x0F, 0 | 3 | 6))
    }
}

/// Command block flags.
pub mod cb {
    pub const COMPLETE: u16 = 0x8000;
    pub const OK: u16 = 0x2000;

    pub const IAADDR: u16 = 0x0001;
    pub const CONFIG: u16 = 0x0002;
    pub const MULTI: u16 = 0x0003;
    pub const TX: u16 = 0x0004;
    pub const UCODE: u16 = 0x0005;
    pub const DUMP: u16 = 0x0006;
    /// Transmit in flexible mode: the data is behind a buffer list.
    pub const TX_SF: u16 = 0x0008;
    /// Longest delay of the completion interrupt.
    pub const CID: u16 = 0x1F00;
    pub const I: u16 = 0x2000;
    pub const S: u16 = 0x4000;
    pub const EL: u16 = 0x8000;

    /// Offsets in a command block.
    pub const STATUS: usize = 0;
    pub const COMMAND: usize = 2;
    pub const LINK: usize = 4;
    pub const BODY: usize = 8;
    /// The buffer descriptor of a transmit block.
    pub const TBD: usize = 16;
}

/// Words of a microcode image; three offset bytes follow them.
pub const UCODE_WORDS: usize = 134;
/// Bytes of a command block: header and the largest body, the microcode.
pub const CB_BYTES: usize = cb::BODY + UCODE_WORDS * 4;
/// Most addresses the multicast filter takes.
pub const MAX_MULTICAST: usize = 64;

/// Receive frame descriptor; the frame follows it.
pub mod rfd {
    pub const STATUS: usize = 0;
    pub const COMMAND: usize = 2;
    pub const LINK: usize = 4;
    pub const RBD: usize = 8;
    pub const ACTUAL: usize = 12;
    pub const SIZE: usize = 14;
    pub const DATA: usize = 16;
    /// `VLAN_ETH_FRAME_LEN + ETH_FCS_LEN`.
    pub const DATA_LEN: usize = 1518 + 4;
}

/// Largest frame carried without its FCS: `ETH_DATA_LEN + VLAN_ETH_HLEN`.
pub const MAX_FRAME: usize = 1518;

/// What the transmit block of a frame of `len` bytes at `data` holds after
/// its header, itself at bus address `at`.
pub fn tcb(at: u32, data: u32, len: u16, threshold: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&(at + cb::TBD as u32).to_le_bytes());
    // b[4..6], bytes in the block itself, is 0.
    b[6] = threshold;
    b[7] = 1;
    b[8..12].copy_from_slice(&data.to_le_bytes());
    b[12..14].copy_from_slice(&len.to_le_bytes());
    b
}

/// Where transmitted frames turn around for the self-test.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum Loopback {
    #[default]
    None = 0,
    Mac = 1,
    Phy = 3,
}

/// What the configuration command depends on.
#[derive(Copy, Clone, Debug)]
pub struct Config {
    pub mac: Mac,
    /// The PHY is on the MII, not an i82503 serial interface.
    pub mii: bool,
    pub adaptive_ifs: u8,
    pub force_full_duplex: bool,
    pub promiscuous: bool,
    pub all_multicast: bool,
    pub loopback: Loopback,
}

impl Config {
    /// `e100_configure`'s `struct config`.
    pub fn encode(&self) -> [u8; 32] {
        let mut c = [0u8; 32];
        c[0] = 0x16; // byte count
        c[1] = 0x08; // rx FIFO limit 8, tx FIFO limit 0
        c[2] = self.adaptive_ifs;
        // direct rx DMA, standard TCB, standard statistics.
        c[6] = 1 << 1 | 1 << 4 | 1 << 5;
        c[7] = 1 | 3 << 1; // discard short frames, 3 underrun retries
        c[8] = u8::from(self.mii);
        // No source address insertion, 7 byte preamble.
        c[10] = 0x6 | 1 << 3 | 2 << 4 | (self.loopback as u8) << 6;
        c[12] = 6 << 4; // inter-frame spacing 96
        c[14] = 0xF2;
        c[15] = 1 << 3 | 1 << 6;
        c[17] = 0x40; // flow control delay
        c[18] = 1 << 1 | 7 << 4 | 1 << 7; // pad short frames, no priority FC
                                          // Follow the FDX# pin; no PME for magic packets while running.
        c[19] = 1 << 7 | 1 << 1;
        c[20] = 0x1F | 1 << 5;
        c[21] = 0x05;
        if self.force_full_duplex {
            c[19] |= 1 << 6;
        }
        if self.promiscuous || self.loopback != Loopback::None {
            c[6] |= 1 << 7; // save bad frames
            c[7] &= !1; // and short ones
            c[15] |= 1;
        }
        if self.all_multicast {
            c[21] |= 1 << 3;
        }
        if self.mac >= Mac::D101_A4 {
            c[19] |= 1 << 2; // no transmit flow control
            c[3] |= 1; // memory write and invalidate
            c[6] &= !(1 << 4); // extended TCB
            c[18] |= 1 << 3; // long frames: VLAN tags
            if self.mac >= Mac::D101M {
                c[6] |= 1 << 2; // TCO statistics
                if self.mac >= Mac::D102_10 {
                    c[0] = 0x20;
                    c[22] |= 1;
                }
            } else {
                c[6] &= !(1 << 5); // extended statistics
            }
        }
        c
    }
}

/// Ready a microcode image for loading (`e100_setup_ucode`), or `None` when
/// it is not one: interrupts are delayed up to `INTDELAY` 1536 and bundle at
/// most 6 frames of any size.
pub fn patch_ucode(image: &[u8]) -> Option<[u8; UCODE_WORDS * 4]> {
    const INT_DELAY: u16 = 1536;
    const BUNDLE_MAX: u16 = 6;
    const BUNDLE_SMALL: u16 = 0xFFFF;
    let (words, offsets) = image.split_at_checked(UCODE_WORDS * 4)?;
    let offsets: [u8; 3] = offsets.try_into().ok()?;
    let mut code: [u8; UCODE_WORDS * 4] = words.try_into().ok()?;
    for (word, value) in offsets.iter().zip([INT_DELAY, BUNDLE_MAX, BUNDLE_SMALL]) {
        let at = usize::from(*word) * 4;
        code.get_mut(at..at + 2)?
            .copy_from_slice(&value.to_le_bytes());
    }
    Some(code)
}

/// The counters since the last dump, in `struct stats` order.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Dump {
    pub tx_good: u32,
    pub tx_max_collisions: u32,
    pub tx_late_collisions: u32,
    pub tx_underruns: u32,
    pub tx_lost_crs: u32,
    pub tx_deferred: u32,
    pub tx_single_collisions: u32,
    pub tx_multiple_collisions: u32,
    pub tx_total_collisions: u32,
    pub rx_good: u32,
    pub rx_crc: u32,
    pub rx_alignment: u32,
    pub rx_resource: u32,
    pub rx_overrun: u32,
    pub rx_cdt: u32,
    pub rx_short: u32,
    pub tx_pause: u32,
    pub rx_pause: u32,
    pub rx_fc_unsupported: u32,
    pub tx_tco: u16,
    pub rx_tco: u16,
}

pub const DUMP_BYTES: usize = 84;

impl Dump {
    /// Read the counters `mac` has.
    pub fn decode(b: &[u8; DUMP_BYTES], mac: Mac) -> Self {
        let w = |i: usize| u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
        let mut d = Self {
            tx_good: w(0),
            tx_max_collisions: w(1),
            tx_late_collisions: w(2),
            tx_underruns: w(3),
            tx_lost_crs: w(4),
            tx_deferred: w(5),
            tx_single_collisions: w(6),
            tx_multiple_collisions: w(7),
            tx_total_collisions: w(8),
            rx_good: w(9),
            rx_crc: w(10),
            rx_alignment: w(11),
            rx_resource: w(12),
            rx_overrun: w(13),
            rx_cdt: w(14),
            rx_short: w(15),
            ..Self::default()
        };
        if mac >= Mac::D101_A4 {
            d.tx_pause = w(16);
            d.rx_pause = w(17);
            d.rx_fc_unsupported = w(18);
            if mac >= Mac::D101M {
                d.tx_tco = w(19) as u16;
                d.rx_tco = (w(19) >> 16) as u16;
            }
        }
        d
    }
}

/// `e100_adjust_adaptive_ifs`: the inter-frame spacing after a period with
/// `frames` sent and `collisions` on a half-duplex link.
pub fn adapt_ifs(ifs: u8, frames: u32, collisions: u32, mbps: u32) -> u8 {
    let min_frames = if mbps == 100 { 1000 } else { 100 };
    if frames / 32 < collisions && frames > min_frames {
        if ifs < 60 {
            return ifs + 5;
        }
    } else if frames < min_frames && ifs >= 5 {
        return ifs - 5;
    }
    ifs
}
