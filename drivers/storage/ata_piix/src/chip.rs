// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2003-2005 Red Hat Inc
// Copyright 2003-2005 Jeff Garzik
// Copyright (C) 1998-1999 Andrzej Krzysztofowicz
// Copyright (C) 1998-2000 Andre Hedrick
// Copyright (C) 2003 Red Hat Inc
// Linux sources for this file:
// - drivers/ata/ata_piix.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/ata/ata_piix.c
// Modified 2026-12-22: tables and timing programming rewritten in Rust for
// NARF over an abstract config space.
// Linux kernel credits: see LICENSES.md.

//! What each PIIX/ICH generation can do, and how its timing registers in
//! PCI configuration space are programmed.

use Model::*;

/// 16-bit-wide I/O-configuration, address-map and port registers.
pub const IOCFG: u16 = 0x54;
pub const ICH5_PMR: u16 = 0x90;
pub const ICH5_PCS: u16 = 0x92;

/// Modes 0..=4, as every generation offers.
pub const PIO4: u8 = 0x1F;

/// PCI configuration space of the controller.
pub trait Config: Send + Sync {
    fn read32(&self, off: u16) -> u32;
    fn write32(&self, off: u16, val: u32);

    fn read16(&self, off: u16) -> u16 {
        (self.read32(off & !3) >> (8 * (off & 2))) as u16
    }
    fn write16(&self, off: u16, val: u16) {
        let sh = 8 * (off & 2);
        let v = self.read32(off & !3) & !(0xFFFF << sh) | u32::from(val) << sh;
        self.write32(off & !3, v);
    }
    fn read8(&self, off: u16) -> u8 {
        (self.read32(off & !3) >> (8 * (off & 3))) as u8
    }
    fn write8(&self, off: u16, val: u8) {
        let sh = 8 * (off & 3);
        let v = self.read32(off & !3) & !(0xFF << sh) | u32::from(val) << sh;
        self.write32(off & !3, v);
    }
}

/// Controller generations (Linux `enum piix_controller_ids`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Model {
    /// PIIX3: multiword DMA only.
    PiixMwdma,
    /// PIIX4: UDMA/33.
    Piix33,
    /// PIIX4 as VMware emulates it: spurious DMA error bits.
    PiixVmw,
    Ich33,
    Ich66,
    Ich100,
    /// ICH7: no MWDMA1.
    Ich100NoMwdma1,
    Ich5Sata,
    Ich6Sata,
    Ich6mSata,
    Ich8Sata,
    Ich8Sata2,
    /// Locks up when its second port is enabled.
    Ich8mApple,
    Tolapai,
    Ich8SataSnb,
    Ich8Sata2Snb,
    Ich8Sata2Byt,
}

impl Model {
    pub fn is_sata(self) -> bool {
        !matches!(
            self,
            PiixMwdma | Piix33 | PiixVmw | Ich33 | Ich66 | Ich100 | Ich100NoMwdma1
        )
    }
    /// PATA side of an ICH: a cable detect and clock selection at `IOCFG`.
    pub fn is_ich_pata(self) -> bool {
        matches!(self, Ich33 | Ich66 | Ich100 | Ich100NoMwdma1)
    }
    pub fn udma_mask(self) -> u8 {
        match self {
            PiixMwdma => 0,
            Piix33 | PiixVmw | Ich33 => 0x07,
            Ich66 => 0x1F,
            Ich100 | Ich100NoMwdma1 => 0x3F,
            _ => 0x7F,
        }
    }
    pub fn mwdma_mask(self) -> u8 {
        match self {
            Ich100NoMwdma1 => 0x04,
            _ if self.is_sata() => 0x07,
            _ => 0x06,
        }
    }
    /// SATA registers behind the index/data pair in BAR 5.
    pub fn has_sidpr(self) -> bool {
        matches!(
            self,
            Ich8Sata | Ich8Sata2 | Ich8SataSnb | Ich8Sata2Snb | Ich8Sata2Byt
        )
    }
    /// 32-bit PIO is broken on some chipsets of this generation.
    pub fn pio16_only(self) -> bool {
        matches!(self, Ich8SataSnb | Ich8Sata2Snb | Ich8Sata2Byt)
    }
    /// Firmware may have left INTx disabled.
    pub fn check_intx(self) -> bool {
        self.is_sata() || matches!(self, Ich100 | Ich100NoMwdma1)
    }
    pub fn map_db(self) -> Option<&'static MapDb> {
        Some(match self {
            Ich5Sata => &ICH5_MAP,
            Ich6Sata => &ICH6_MAP,
            Ich6mSata => &ICH6M_MAP,
            Ich8Sata | Ich8SataSnb => &ICH8_MAP,
            Ich8Sata2 | Ich8Sata2Snb | Ich8Sata2Byt | Tolapai => &TWO_PORT_MAP,
            Ich8mApple => &ICH8M_APPLE_MAP,
            _ => return None,
        })
    }
}

/// Device IDs (Linux `piix_pci_tbl`), Intel vendor.
pub const IDS: &[(u16, Model)] = &[
    (0x7010, PiixMwdma),
    (0x7111, Piix33),
    (0x7199, Piix33),
    (0x7601, Piix33),
    (0x84CA, Piix33),
    (0x2411, Ich66),
    (0x2421, Ich33),
    (0x244A, Ich100),
    (0x244B, Ich100),
    (0x248A, Ich100),
    (0x248B, Ich100),
    (0x24C1, Ich100),
    (0x24CA, Ich100),
    (0x24CB, Ich100),
    (0x24DB, Ich100),
    (0x245B, Ich100),
    (0x25A2, Ich100),
    (0x266F, Ich100),
    (0x27DF, Ich100NoMwdma1),
    (0x269E, Ich100NoMwdma1),
    (0x2850, Ich100),
    (0x24D1, Ich5Sata),
    (0x24DF, Ich5Sata),
    (0x25A3, Ich5Sata),
    (0x25B0, Ich5Sata),
    (0x2651, Ich6Sata),
    (0x2652, Ich6Sata),
    (0x2653, Ich6mSata),
    (0x27C0, Ich6Sata),
    (0x27C4, Ich6mSata),
    (0x2680, Ich6Sata),
    (0x2820, Ich8Sata),
    (0x2825, Ich8Sata2),
    (0x2828, Ich8Sata),
    (0x2920, Ich8Sata),
    (0x2921, Ich8Sata2),
    (0x2926, Ich8Sata2),
    (0x2928, Ich8Sata2),
    (0x292D, Ich8Sata2),
    (0x292E, Ich8Sata),
    (0x5028, Tolapai),
    (0x3A00, Ich8Sata),
    (0x3A06, Ich8Sata2),
    (0x3A20, Ich8Sata),
    (0x3A26, Ich8Sata2),
    (0x3B20, Ich8Sata),
    (0x3B21, Ich8Sata2),
    (0x3B26, Ich8Sata2),
    (0x3B28, Ich8Sata),
    (0x3B2D, Ich8Sata2),
    (0x3B2E, Ich8Sata),
    (0x1C00, Ich8SataSnb),
    (0x1C01, Ich8SataSnb),
    (0x1C08, Ich8Sata2),
    (0x1C09, Ich8Sata2),
    (0x1D00, Ich8SataSnb),
    (0x1D08, Ich8Sata2),
    (0x1E00, Ich8SataSnb),
    (0x1E01, Ich8SataSnb),
    (0x1E08, Ich8Sata2),
    (0x1E09, Ich8Sata2),
    (0x8C00, Ich8SataSnb),
    (0x8C01, Ich8SataSnb),
    (0x8C08, Ich8Sata2Snb),
    (0x8C09, Ich8Sata2),
    (0x9C00, Ich8SataSnb),
    (0x9C01, Ich8SataSnb),
    (0x9C08, Ich8Sata2),
    (0x9C09, Ich8Sata2),
    (0x2326, Ich8Sata2),
    (0x1F20, Ich8SataSnb),
    (0x1F21, Ich8SataSnb),
    (0x1F30, Ich8Sata2),
    (0x1F31, Ich8Sata2),
    (0x8D00, Ich8SataSnb),
    (0x8D08, Ich8Sata2Snb),
    (0x8D60, Ich8SataSnb),
    (0x8D68, Ich8Sata2),
    (0x0F20, Ich8Sata2Byt),
    (0x0F21, Ich8Sata2Byt),
    (0x23A6, Ich8Sata2),
    (0x8C88, Ich8Sata2Snb),
    (0x8C89, Ich8Sata2Snb),
    (0x8C80, Ich8SataSnb),
    (0x8C81, Ich8SataSnb),
];

/// The generation of a function; subsystem IDs single out VMware's PIIX4
/// and Apple's ICH8M.
pub fn model(device: u16, sub_vendor: u16, sub_device: u16) -> Option<Model> {
    match (device, sub_vendor, sub_device) {
        (0x7111, 0x15AD, 0x1976) => return Some(PiixVmw),
        (0x2828, 0x106B, 0x00A0 | 0x00A1 | 0x00A3) => return Some(Ich8mApple),
        _ => {}
    }
    IDS.iter().find(|(d, _)| *d == device).map(|(_, m)| *m)
}

// ── SATA port map ─────────────────────────────────────────────────

/// What sits at a taskfile position.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Slot {
    /// SATA port `n`.
    Port(u8),
    /// The channel is parallel ATA.
    Ide,
    Absent,
    Reserved,
}

/// Port maps of a generation, selected by `ICH5_PMR & mask`.
#[derive(Debug)]
pub struct MapDb {
    pub mask: u8,
    pub port_enable: u16,
    /// Primary master and slave, secondary master and slave.
    map: &'static [[Slot; 4]],
}

const P0: Slot = Slot::Port(0);
const P1: Slot = Slot::Port(1);
const P2: Slot = Slot::Port(2);
const P3: Slot = Slot::Port(3);
const ID: Slot = Slot::Ide;
const NA: Slot = Slot::Absent;
const RESERVED: [Slot; 4] = [Slot::Reserved; 4];

static ICH5_MAP: MapDb = MapDb {
    mask: 7,
    port_enable: 0x3,
    map: &[
        [P0, NA, P1, NA],
        [P1, NA, P0, NA],
        RESERVED,
        RESERVED,
        [P0, P1, ID, ID],
        [P1, P0, ID, ID],
        [ID, ID, P0, P1],
        [ID, ID, P1, P0],
    ],
};
static ICH6_MAP: MapDb = MapDb {
    mask: 3,
    port_enable: 0xF,
    map: &[
        [P0, P2, P1, P3],
        [ID, ID, P1, P3],
        [P0, P2, ID, ID],
        RESERVED,
    ],
};
/// Map 1 is undocumented but seen on ICH6M and ICH7M notebooks.
static ICH6M_MAP: MapDb = MapDb {
    mask: 3,
    port_enable: 0x5,
    map: &[
        [P0, P2, NA, NA],
        [ID, ID, P1, P3],
        [P0, P2, ID, ID],
        RESERVED,
    ],
};
static ICH8_MAP: MapDb = MapDb {
    mask: 3,
    port_enable: 0xF,
    map: &[[P0, P2, P1, P3], RESERVED, [P0, P2, ID, ID], RESERVED],
};
static TWO_PORT_MAP: MapDb = MapDb {
    mask: 3,
    port_enable: 0x3,
    map: &[[P0, NA, P1, NA], RESERVED, RESERVED, RESERVED],
};
static ICH8M_APPLE_MAP: MapDb = MapDb {
    mask: 3,
    port_enable: 0x1,
    map: &[[P0, NA, NA, NA], RESERVED, [P0, P2, ID, ID], RESERVED],
};

impl MapDb {
    pub fn select(&self, pmr: u8) -> [Slot; 4] {
        self.map[usize::from(pmr & self.mask)]
    }
}

/// One channel as the host set it up.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChannelInfo {
    /// Capabilities; a parallel channel of a SATA function is an ICH/100.
    pub model: Model,
    pub slave: bool,
}

/// Both channels of a function with port map `map` (`None`: PATA).
pub fn channels(model: Model, map: Option<[Slot; 4]>) -> [ChannelInfo; 2] {
    let one = |c: usize| match map {
        None => ChannelInfo { model, slave: true },
        Some(m) if m[2 * c] == Slot::Ide => ChannelInfo {
            model: Ich100,
            slave: true,
        },
        Some(m) => ChannelInfo {
            model,
            slave: matches!(m[2 * c + 1], Slot::Port(_)),
        },
    };
    [one(0), one(1)]
}

// ── cables ────────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Cable {
    Pata40,
    Pata80,
    /// A short 40-wire cable good for the faster modes.
    Pata40Short,
    Sata,
}

/// Laptops with short 40-wire cables (Linux `ich_laptop`): device,
/// subsystem vendor, subsystem device.
const SHORT_CABLES: &[(u16, u16, u16)] = &[
    (0x27DF, 0x0005, 0x0280),
    (0x27DF, 0x1025, 0x0102),
    (0x27DF, 0x1025, 0x0110),
    (0x27DF, 0x1028, 0x02B0),
    (0x27DF, 0x1043, 0x1267),
    (0x27DF, 0x103C, 0x30A1),
    (0x27DF, 0x103C, 0x361A),
    (0x27DF, 0x1071, 0xD221),
    (0x27DF, 0x152D, 0x0778),
    (0x24CA, 0x1025, 0x0061),
    (0x24CA, 0x1025, 0x003D),
    (0x24CA, 0x10CF, 0x11AB),
    (0x266F, 0x1025, 0x0066),
    (0x2653, 0x1043, 0x82D8),
    (0x27DF, 0x104D, 0x900E),
];

/// The cable of `channel`, from what the firmware detected (`iocfg`).
pub fn cable(model: Model, channel: u8, iocfg: u32, ids: (u16, u16, u16)) -> Cable {
    if model.is_sata() {
        return Cable::Sata;
    }
    if !model.is_ich_pata() {
        return Cable::Pata40;
    }
    if SHORT_CABLES.contains(&ids) {
        return Cable::Pata40Short;
    }
    if iocfg & (0x30 << (2 * channel)) == 0 {
        Cable::Pata40
    } else {
        Cable::Pata80
    }
}

// ── transfer modes and timings ────────────────────────────────────

/// A drive's transfer mode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    Pio(u8),
    Mwdma(u8),
    Udma(u8),
}

impl Mode {
    /// The SET FEATURES transfer-mode value.
    pub fn xfer(self) -> u8 {
        match self {
            Mode::Pio(n) => 0x08 | n,
            Mode::Mwdma(n) => 0x20 | n,
            Mode::Udma(n) => 0x40 | n,
        }
    }
    pub fn is_dma(self) -> bool {
        !matches!(self, Mode::Pio(_))
    }
}

/// What the timing registers need to know of a drive.
#[derive(Copy, Clone, Debug)]
pub struct DriveTiming {
    pub channel: u8,
    pub slave: bool,
    /// The PIO mode of the drive.
    pub pio: u8,
    pub iordy: bool,
    /// A disk, not a packet device: prefetch and posting allowed.
    pub disk: bool,
}

/// Program PIO timings good for mode `pio` (`piix_set_timings`). Clears the
/// DMA timing enable and the drive's UDMA enable; a DMA mode is set after.
/// Callers serialise per function: both channels share registers.
pub fn set_pio(cfg: &dyn Config, model: Model, d: DriveTiming, pio: u8) {
    /// Sample point and recovery time per mode.
    const TIMINGS: [(u16, u16); 5] = [(0, 0), (0, 0), (1, 0), (2, 1), (2, 3)];
    let (isp, rct) = TIMINGS[usize::from(pio.min(4))];
    let mut control = 0u16;
    if pio >= 2 {
        control |= 1; // fast timing
    }
    if d.iordy {
        control |= 2;
    }
    if d.disk {
        control |= 4; // prefetch and posting
    }
    if d.pio < pio {
        control |= 8; // fast timing for DMA only, PIO in mode 0
    }
    let master_reg = if d.channel == 0 { 0x40 } else { 0x42 };
    let mut master = cfg.read16(master_reg);
    let mut slave = None;
    if d.slave {
        master = master & 0xFF0F | control << 4;
        let nibble = (isp << 2 | rct) as u8;
        slave = Some(if d.channel == 0 {
            cfg.read8(0x44) & 0xF0 | nibble
        } else {
            cfg.read8(0x44) & 0x0F | nibble << 4
        });
    } else {
        master = master & 0xCCF0 | control | isp << 12 | rct << 8;
    }
    // Separate slave timing register.
    master |= 0x4000;
    cfg.write16(master_reg, master);
    if let Some(v) = slave {
        cfg.write8(0x44, v);
    }
    if model.udma_mask() != 0 {
        let bit = 1u8 << (2 * d.channel + u8::from(d.slave));
        cfg.write8(0x48, cfg.read8(0x48) & !bit);
    }
}

/// Program a DMA mode (`do_pata_set_dmamode`), after [`set_pio`].
pub fn set_dma(cfg: &dyn Config, model: Model, d: DriveTiming, mode: Mode) {
    match mode {
        Mode::Pio(_) => {}
        // MWDMA runs on the PIO timings.
        Mode::Mwdma(n) => set_pio(cfg, model, d, [0, 3, 4][usize::from(n.min(2))]),
        Mode::Udma(n) => {
            let devid = u16::from(2 * d.channel + u8::from(d.slave));
            // Odd modes use cycle time 1, even ones 2, mode 0 zero.
            let speed = u16::from((2 - (n & 1)).min(n));
            let t = cfg.read16(0x4A) & !(3 << (4 * devid)) | speed << (4 * devid);
            cfg.write16(0x4A, t);
            if model.is_ich_pata() {
                let clock: u16 = match n {
                    5 => 0x1000,
                    3 | 4 => 1,
                    _ => 0,
                };
                let c = cfg.read16(IOCFG) & !(0x1001 << devid) | clock << devid;
                cfg.write16(IOCFG, c);
            }
            cfg.write8(0x48, cfg.read8(0x48) | 1 << devid);
        }
    }
}
