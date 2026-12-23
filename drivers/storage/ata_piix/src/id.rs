// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2003-2004 Red Hat, Inc.  All rights reserved.
// Copyright 2003-2004 Jeff Garzik
// Linux sources for portions of this file:
// - drivers/ata/libata-core.c (ata_id_xfermask, ata_pio_need_iordy,
//   ata_dev_quirks), drivers/ata/libata-eh.c (ata_eh_categorize_error,
//   ata_eh_speed_down_verdict), include/linux/ata.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/tree/v6.8/drivers/ata
// Modified 2026-12-22: rewritten in Rust for NARF; only what a parallel or
// IDE-mode channel needs.
// Linux kernel credits: see LICENSES.md.

//! What the driver reads out of IDENTIFY data beyond the shared
//! [`ata_id`](narf_drivers_storage_core::ata_id) decoders: transfer modes,
//! geometry, known-bad devices; and the policy that slows a failing device
//! down.

use alloc::vec::Vec;

use narf_drivers_storage_core::ata_id;

use crate::chip::Mode;

/// One IDENTIFY (PACKET) DEVICE block.
pub type Id = [u8; 512];

pub fn word(id: &Id, n: usize) -> u16 {
    u16::from_le_bytes([id[2 * n], id[2 * n + 1]])
}

/// ATA major version, 0 when not reported.
pub fn major_version(id: &Id) -> u32 {
    match word(id, 80) {
        0xFFFF => 0,
        w => (1..=14).rev().find(|b| w & (1 << b) != 0).unwrap_or(0),
    }
}

pub fn is_ata(id: &Id) -> bool {
    word(id, 0) & 0x8000 == 0
}

pub fn is_cfa(id: &Id) -> bool {
    matches!(word(id, 0), 0x848A | 0x844A) || word(id, 83) & 0xC004 == 0x4004
}

pub fn has_lba(id: &Id) -> bool {
    word(id, 49) & (1 << 9) != 0
}

pub fn has_iordy(id: &Id) -> bool {
    word(id, 49) & (1 << 11) != 0
}

/// IORDY for `pio`: mandatory from mode 3, used below it when offered.
pub fn need_iordy(id: &Id, pio: u8) -> bool {
    pio > 2 || has_iordy(id)
}

/// Sectors of an LBA or CHS device (Linux `ata_id_n_sectors`).
pub fn sectors(id: &Id) -> u64 {
    if has_lba(id) {
        return ata_id::identify_n_sectors(id);
    }
    let (heads, spt, cyls) = chs(id);
    u64::from(cyls) * u64::from(heads) * u64::from(spt)
}

/// `(heads, sectors per track, cylinders)` of the active translation.
pub fn chs(id: &Id) -> (u16, u16, u16) {
    let (cyl, head, spt) = (word(id, 54), word(id, 55), word(id, 56));
    if word(id, 53) & 1 != 0 && cyl != 0 && head != 0 && head <= 16 && spt != 0 {
        (head, spt, cyl)
    } else {
        (word(id, 3), word(id, 6), word(id, 1))
    }
}

/// Transfer modes as one bit mask per kind.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Modes {
    pub pio: u8,
    pub mwdma: u8,
    pub udma: u8,
}

impl Modes {
    pub const ALL: Modes = Modes {
        pio: 0x1F,
        mwdma: 0x07,
        udma: 0xFF,
    };

    /// The modes the device supports (`ata_id_xfermask`), without the
    /// CompactFlash extensions no PIIX offers.
    pub fn of_device(id: &Id) -> Modes {
        let pio = if word(id, 53) & 2 != 0 {
            (word(id, 64) as u8 & 3) << 3 | 7
        } else {
            match word(id, 51) >> 8 {
                m @ 0..=4 => ((2u16 << m) - 1) as u8,
                _ => 1,
            }
        };
        Modes {
            pio,
            mwdma: word(id, 63) as u8 & 7,
            udma: if word(id, 53) & 4 != 0 {
                word(id, 88) as u8
            } else {
                0
            },
        }
    }

    pub fn and(self, o: Modes) -> Modes {
        Modes {
            pio: self.pio & o.pio,
            mwdma: self.mwdma & o.mwdma,
            udma: self.udma & o.udma,
        }
    }

    pub fn best_pio(self) -> u8 {
        self.pio.checked_ilog2().unwrap_or(0) as u8
    }

    pub fn best_dma(self) -> Option<Mode> {
        self.udma
            .checked_ilog2()
            .map(|n| Mode::Udma(n as u8))
            .or_else(|| self.mwdma.checked_ilog2().map(|n| Mode::Mwdma(n as u8)))
    }
}

// ── known-bad devices ─────────────────────────────────────────────

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Quirks {
    /// DMA corrupts or hangs.
    pub no_dma: bool,
    pub no_trim: bool,
    /// A configuration pseudo-device, not a disk.
    pub disable: bool,
}

const NODMA: Quirks = Quirks {
    no_dma: true,
    no_trim: false,
    disable: false,
};
const NONE: Quirks = Quirks {
    no_dma: false,
    ..NODMA
};
const NOTRIM: Quirks = Quirks {
    no_trim: true,
    ..NONE
};
const DISABLE: Quirks = Quirks {
    disable: true,
    ..NONE
};

/// Model, firmware (both glob patterns; empty firmware: any) and quirks:
/// the entries of Linux `__ata_dev_quirks` that apply without NCQ, link
/// power management or transfers over 128 sectors.
const QUIRKS: &[(&str, &str, Quirks)] = &[
    ("WDC AC11000H", "", NODMA),
    ("WDC AC22100H", "", NODMA),
    ("WDC AC32500H", "", NODMA),
    ("WDC AC33100H", "", NODMA),
    ("WDC AC31600H", "", NODMA),
    ("WDC AC32100H", "24.09P07", NODMA),
    ("WDC AC23200L", "21.10N21", NODMA),
    ("Compaq CRD-8241B", "", NODMA),
    ("CRD-8400B", "", NODMA),
    ("CRD-848[02]B", "", NODMA),
    ("CRD-84", "", NODMA),
    ("SanDisk SDP3B", "", NODMA),
    ("SanDisk SDP3B-64", "", NODMA),
    ("SANYO CD-ROM CRD", "", NODMA),
    ("HITACHI CDR-8", "", NODMA),
    ("HITACHI CDR-8[34]35", "", NODMA),
    ("Toshiba CD-ROM XM-6202B", "", NODMA),
    ("TOSHIBA CD-ROM XM-1702BC", "", NODMA),
    ("CD-532E-A", "", NODMA),
    ("E-IDE CD-ROM CR-840", "", NODMA),
    ("CD-ROM Drive/F5A", "", NODMA),
    ("WPI CDD-820", "", NODMA),
    ("SAMSUNG CD-ROM SC-148C", "", NODMA),
    ("SAMSUNG CD-ROM SC", "", NODMA),
    ("ATAPI CD-ROM DRIVE 40X MAXIMUM", "", NODMA),
    ("_NEC DV5800A", "", NODMA),
    ("SAMSUNG CD-ROM SN-124", "N001", NODMA),
    ("Seagate STT20000A", "", NODMA),
    (" 2GB ATA Flash Disk", "ADMA428M", NODMA),
    ("VRFDFC22048UCHC-TE*", "", NODMA),
    ("Config  Disk", "", DISABLE),
    ("ASMT109x- Config", "", DISABLE),
    ("SuperSSpeed S238*", "", NOTRIM),
    ("M88V29*", "", NOTRIM),
];

/// Shell-style match with `*` and `[…]` sets, as the table uses
/// (Linux `glob_match`).
pub fn glob(mut pat: &[u8], mut s: &[u8]) -> bool {
    // After the last `*`: the rest of the pattern, and the text it was last
    // tried on. A mismatch lets the `*` take one byte more.
    let mut star: Option<(&[u8], &[u8])> = None;
    loop {
        let next = match (pat, s) {
            ([], []) => return true,
            ([b'*', rest @ ..], _) => {
                star = Some((rest, s));
                Some((rest, s))
            }
            ([b'[', rest @ ..], [c, tail @ ..]) => rest
                .iter()
                .position(|&b| b == b']')
                .filter(|&end| rest[..end].contains(c))
                .map(|end| (&rest[end + 1..], tail)),
            ([p, rest @ ..], [c, tail @ ..]) if p == c => Some((rest, tail)),
            _ => None,
        };
        (pat, s) = match (next, star) {
            (Some(next), _) => next,
            (None, Some((rest, [_, tail @ ..]))) => {
                star = Some((rest, tail));
                (rest, tail)
            }
            (None, _) => return false,
        };
    }
}

pub fn quirks(id: &Id) -> Quirks {
    let model = ata_id::identify_model_string(id);
    let rev = ata_id::identify_firmware(id);
    QUIRKS
        .iter()
        .find(|(m, r, _)| {
            glob(m.as_bytes(), model.as_bytes())
                && (r.is_empty() || glob(r.as_bytes(), rev.as_bytes()))
        })
        .map_or(NONE, |(_, _, q)| *q)
}

// ── slowing down ──────────────────────────────────────────────────

/// Errors that count against a transfer mode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// CRC or other bus error.
    Bus,
    /// Timeout, or a device that broke the protocol.
    Timeout,
    /// The device failed an I/O command without a media reason.
    Device,
}

/// A device's error history and how far it was slowed down.
#[derive(Clone, Debug, Default)]
pub struct SpeedDown {
    history: Vec<(u64, Trouble)>,
    steps: u8,
}

const HISTORY: usize = 32;
const TEN_MINUTES_NS: u64 = 600 * 1_000_000_000;

impl SpeedDown {
    /// Record `t` at `now` and take away modes from `allowed` if the last
    /// ten minutes call for it (`ata_eh_speed_down`). `pata`: falling back
    /// to PIO helps (it does not on a SATA disk). Whether modes changed.
    pub fn record(&mut self, now: u64, t: Trouble, allowed: &mut Modes, pata: bool) -> bool {
        if self.history.len() == HISTORY {
            self.history.remove(0);
        }
        self.history.push((now, t));
        let count = |k: Trouble| {
            self.history
                .iter()
                .filter(|(at, h)| *h == k && now.saturating_sub(*at) <= TEN_MINUTES_NS)
                .count()
        };
        let (bus, tout, dev) = (
            count(Trouble::Bus),
            count(Trouble::Timeout),
            count(Trouble::Device),
        );
        let dma = allowed.best_dma().is_some();
        let before = *allowed;
        if (bus + tout > 3 || dev > 6) && self.steps < 2 {
            match (dma, self.steps) {
                (true, 0) => {
                    // One mode down, but never out of DMA altogether.
                    if allowed.udma.count_ones() > 1 {
                        allowed.udma &= !(1 << allowed.udma.ilog2());
                    } else if allowed.udma == 0 && allowed.mwdma.count_ones() > 1 {
                        allowed.mwdma &= !(1 << allowed.mwdma.ilog2());
                    }
                }
                (true, _) => {
                    if allowed.udma & 0x07 != 0 {
                        allowed.udma &= 0x07;
                    }
                }
                (false, 0) => {
                    if allowed.pio.count_ones() > 1 {
                        allowed.pio &= !(1 << allowed.pio.ilog2());
                    }
                }
                (false, _) => allowed.pio &= 1,
            }
            self.steps += 1;
        }
        if *allowed == before && tout + dev > 3 && self.steps >= 2 && pata && dma {
            allowed.mwdma = 0;
            allowed.udma = 0;
            self.steps = 0;
        }
        if *allowed == before {
            return false;
        }
        // The slower device starts with a clean record.
        self.history.clear();
        true
    }
}
