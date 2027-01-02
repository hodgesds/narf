//! Samsung GS201 (Google Tensor G2, Pixel 7 "panther") pinctrl /
//! GPIO / external-interrupt (EINT) driver model.
//!
//! Host/fixture/model only: every register access goes through the
//! [`Mmio`] trait, so the same code runs against a fixture register
//! file in tests and (once M1 lands the board glue) against real
//! MMIO. **No silicon validation has happened** — the phone was not
//! touched for this lane; see "Evidence and unknowns" below.
//!
//! ## Evidence and unknowns
//!
//! - **[DT]** Controller bases, bank names, wakeup-EINT presence,
//!   per-pin GIC interrupts on the alive banks, pinmux states
//!   (`samsung,pins` / `samsung,pin-function` / `-pud` / `-drv` /
//!   `-val` / `-con-pdn` / `-pud-pdn`) and the `gpio-keys` buttons
//!   are parsed generically from the device tree
//!   ([`parse_controllers`], [`parse_gpio_keys`]). The stock GS201
//!   tree carries nine `google,gs201-pinctrl` controllers:
//!   `0x1084_0000` / `0x10c4_0000` (PERIC0/1, `gpp*`),
//!   `0x1184_0000` (`gph0/1`), `0x1444_0000` (`gph2/4`),
//!   `0x1446_0000` (`gph3`), `0x1794_0000` (`gps3`),
//!   `0x17a8_0000` (`gps0..2`), `0x180d_0000` (ALIVE, `gpa0..5,9,10`)
//!   and `0x180e_0000` (FAR_ALIVE, `gpa6..8,11`). Only the two alive
//!   controllers carry a `samsung,exynos7-wakeup-eint` child and
//!   per-pin interrupts (44 + 22 = 66 wakeup EINTs); the rest share
//!   one combined interrupt each. Alive pin counts are therefore
//!   DT-verified. Note `gpa2` has 4 pins on GS201, not the 5 of
//!   GS101 — the table below follows the DT, not GS101.
//! - **[Linux GS101]** Register layout follows the upstream Samsung
//!   pinctrl driver for GS101 (`drivers/pinctrl/samsung/
//!   pinctrl-exynos{,-arm64}.c`, `pinctrl-samsung.h`): bank stride
//!   `0x20`, per-bank `CON/DAT/PUD/DRV` at `+0x00/04/08/0c` (plus
//!   `CONPDN/PUDPDN` at `+0x10/14` on non-alive banks), field widths
//!   CON 4 / DAT 1 / PUD 4 / DRV 4 / CONPDN 2 / PUDPDN 4, EINT
//!   `ECON/EFLTCON/EMASK/EPEND` windows at `+0x700/800/900/a00` with
//!   one register per bank in bank order, EINT trigger field 4 bits
//!   (level-low 0, level-high 1, edge-falling 2, edge-rising 3,
//!   edge-both 4), CON function 0=input, 1=output, `0xf`=EINT, PUD
//!   0=none, 1=down, 3=up. Non-alive pin counts and bank order are
//!   the GS101 table (the DT does not state them); the FLTCON
//!   register-per-bank packing (a second FLTCON register only when
//!   a bank has more than 4 pins) is the GS101 rule, applied to the
//!   GS201 pin counts — so alive FLTCON offsets after `gpa2` differ
//!   from GS101 by construction, not by measurement.
//!   References: <https://lore.kernel.org/lkml/20250307-pinctrl-fltcon-suspend-v4-1-2d775e486036@linaro.org/>
//!   (GS101 bank tables + FLTCON offsets),
//!   <https://lore.kernel.org/lkml/20250619-gs101-eint-mask-v1-2-89438cfd7499@linaro.org/T/>
//!   (wakeup-mask registers).
//! - **[DT + Linux]** Wakeup-mask registers live in the PMU at
//!   offsets `0x3a80/0x3a84/0x3a88` for EINT[31:0]/[63:32]/[66:64]
//!   on GS101; the GS201 DT states the same three offsets
//!   (`cpupm/wakeup-mask/eint-wakeup-masks`). A set bit masks the
//!   wakeup source; clearing it enables wake. GS201 has 66 wakeup
//!   EINTs, so bits 66.. of the third register are unused here.
//! - **[unknown]** GS201 splits GS101's HSI2 controller (`gph2/3/4`)
//!   into `0x1444_0000` (`gph2/4`) and `0x1446_0000` (`gph3`), so
//!   the per-bank EINT register offsets inside those two
//!   controllers cannot be derived from GS101. Those banks are
//!   marked [`EintKind::UnknownOffset`] and EINT programming on
//!   them is refused rather than guessed; GPIO/pinmux still work.
//!   Everything register-level is silicon-owed: first hardware
//!   contact must verify bank stride, EINT windows and the wakeup
//!   mask polarity before any of this drives a real pin.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;

/// Compatible string of every GS201 pin controller in the DT.
pub const COMPATIBLE: &str = "google,gs201-pinctrl";
/// Compatible string of the wakeup-EINT child node (alive banks).
pub const WAKEUP_EINT_COMPATIBLE: &str = "samsung,exynos7-wakeup-eint";

/// CON field value: GPIO input.
pub const FUNC_INPUT: u32 = 0;
/// CON field value: GPIO output.
pub const FUNC_OUTPUT: u32 = 1;
/// CON field value: external interrupt.
pub const FUNC_EINT: u32 = 0xf;
/// PUD field value: no pull.
pub const PUD_NONE: u32 = 0;
/// PUD field value: pull-down.
pub const PUD_DOWN: u32 = 1;
/// PUD field value: pull-up.
pub const PUD_UP: u32 = 3;

// Per-bank register offsets (Linux GS101 bank types, see header).
const REG_CON: u32 = 0x00;
const REG_DAT: u32 = 0x04;
const REG_PUD: u32 = 0x08;
const REG_DRV: u32 = 0x0c;
const REG_CONPDN: u32 = 0x10;
const REG_PUDPDN: u32 = 0x14;
/// Bank stride inside a controller.
pub const BANK_STRIDE: u32 = 0x20;

// EINT windows, relative to the controller base.
const EINT_CON_BASE: u32 = 0x700;
/// EFLTCON window base (filter config; per-bank offsets are in
/// [`BankDesc::fltcon_offset`]). Exposed for suspend/resume
/// save-restore in a later lane; not programmed here.
pub const EINT_FLTCON_BASE: u32 = 0x800;
const EINT_MASK_BASE: u32 = 0x900;
const EINT_PEND_BASE: u32 = 0xa00;

/// PMU offsets of the three EINT wakeup-mask registers.
pub const WAKEUP_MASK_OFFSETS: [u32; 3] = [0x3a80, 0x3a84, 0x3a88];

/// 32-bit MMIO access, offset relative to a controller (or PMU)
/// base. Fixtures implement this over a register array; board glue
/// will implement it over a mapped window. Offsets are byte
/// offsets and must be 4-byte aligned.
pub trait Mmio {
    /// Read the 32-bit register at `offset`.
    fn read32(&self, offset: u32) -> u32;
    /// Write `value` to the 32-bit register at `offset`.
    fn write32(&mut self, offset: u32, value: u32);
}

/// Driver error surface. Every failure is a refusal to guess:
/// unknown banks/pins/offsets never fall back to a plausible value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Bank name not present in this controller / table.
    UnknownBank,
    /// Pin index outside the bank's pin count.
    InvalidPin,
    /// Field value does not fit its register field, or is not a
    /// documented encoding (e.g. PUD 2).
    InvalidValue,
    /// Operation needs a register this bank type does not have
    /// (CONPDN/PUDPDN on an alive bank, DAT write while input).
    Unsupported,
    /// EINT register offset for this bank is not derivable from
    /// available evidence (split HSI2 controllers); refused.
    UnknownEintOffset,
    /// A pinmux state references a pin/bank that does not resolve.
    UnresolvedPin,
    /// Wakeup EINT index outside the 66 GS201 wakeup sources.
    InvalidEint,
}

/// Which external-interrupt flavour a bank supports.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EintKind {
    /// Wakeup EINT (alive banks): per-pin GIC interrupt plus a
    /// PMU wakeup-mask bit.
    Wakeup,
    /// Plain GPIO EINT: combined controller interrupt, pending
    /// register identifies the pin.
    Gpio,
    /// EINT exists in principle but its register offset inside
    /// this controller is unknown (see module header).
    UnknownOffset,
}

/// EINT trigger encoding (ECON field, 4 bits per pin).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Trigger {
    /// Level, active low.
    LevelLow = 0,
    /// Level, active high.
    LevelHigh = 1,
    /// Falling edge.
    EdgeFalling = 2,
    /// Rising edge.
    EdgeRising = 3,
    /// Both edges.
    EdgeBoth = 4,
}

/// Static description of one pin bank.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BankDesc {
    /// Bank name as in the DT (`gpa0`, `gpp18`, ...).
    pub name: &'static str,
    /// Number of pins. Alive banks: DT-verified; others: GS101
    /// table (silicon-owed).
    pub nr_pins: u8,
    /// Offset of the bank's CON register in its controller.
    pub pctl_offset: u32,
    /// Offset of this bank's register inside each EINT window
    /// (ECON/EMASK/EPEND), or `None` when unknown.
    pub eint_offset: Option<u32>,
    /// Offset of this bank's first FLTCON register inside the
    /// EFLTCON window, or `None` when unknown.
    pub fltcon_offset: Option<u32>,
    /// EINT flavour.
    pub eint: EintKind,
    /// Alive bank type: no CONPDN/PUDPDN registers.
    pub alive: bool,
}

impl BankDesc {
    /// FLTCON registers this bank occupies: a second register
    /// exists only when the bank has more than 4 pins (GS101 rule).
    pub fn fltcon_regs(&self) -> u32 {
        if self.nr_pins > 4 {
            2
        } else {
            1
        }
    }

    fn check_pin(&self, pin: u8) -> Result<(), Error> {
        if pin < self.nr_pins {
            Ok(())
        } else {
            Err(Error::InvalidPin)
        }
    }
}

/// Static description of one pin controller.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ControllerDesc {
    /// Human name (GS101 block name where one exists).
    pub name: &'static str,
    /// MMIO base from the DT `reg` property.
    pub base: u64,
    /// Window size from the DT `reg` property.
    pub size: u64,
    /// Banks in DT order.
    pub banks: &'static [BankDesc],
}

const fn bank(
    name: &'static str,
    nr_pins: u8,
    index: u32,
    eint_offset: Option<u32>,
    fltcon_offset: Option<u32>,
    eint: EintKind,
    alive: bool,
) -> BankDesc {
    BankDesc {
        name,
        nr_pins,
        pctl_offset: index * BANK_STRIDE,
        eint_offset,
        fltcon_offset,
        eint,
        alive,
    }
}

// Bank tables. Order, stride and EINT/FLTCON offsets follow the
// GS101 rules in the module header; alive pin counts follow the
// GS201 DT (gpa2 = 4 pins). FLTCON offsets are the cumulative
// 4/8-byte packing of fltcon_regs() in bank order.
static ALIVE_BANKS: &[BankDesc] = &[
    bank("gpa0", 8, 0, Some(0x00), Some(0x00), EintKind::Wakeup, true),
    bank("gpa1", 7, 1, Some(0x04), Some(0x08), EintKind::Wakeup, true),
    bank("gpa2", 4, 2, Some(0x08), Some(0x10), EintKind::Wakeup, true),
    bank("gpa3", 4, 3, Some(0x0c), Some(0x14), EintKind::Wakeup, true),
    bank("gpa4", 4, 4, Some(0x10), Some(0x18), EintKind::Wakeup, true),
    bank("gpa5", 7, 5, Some(0x14), Some(0x1c), EintKind::Wakeup, true),
    bank("gpa9", 8, 6, Some(0x18), Some(0x24), EintKind::Wakeup, true),
    bank(
        "gpa10",
        2,
        7,
        Some(0x1c),
        Some(0x2c),
        EintKind::Wakeup,
        true,
    ),
];
static FAR_ALIVE_BANKS: &[BankDesc] = &[
    bank("gpa6", 8, 0, Some(0x00), Some(0x00), EintKind::Wakeup, true),
    bank("gpa7", 4, 1, Some(0x04), Some(0x08), EintKind::Wakeup, true),
    bank("gpa8", 8, 2, Some(0x08), Some(0x0c), EintKind::Wakeup, true),
    bank(
        "gpa11",
        2,
        3,
        Some(0x0c),
        Some(0x14),
        EintKind::Wakeup,
        true,
    ),
];
static GSA_CORE_BANKS: &[BankDesc] = &[
    bank("gps0", 2, 0, Some(0x00), Some(0x00), EintKind::Gpio, false),
    bank("gps1", 8, 1, Some(0x04), Some(0x04), EintKind::Gpio, false),
    bank("gps2", 3, 2, Some(0x08), Some(0x0c), EintKind::Gpio, false),
];
// GS101 marks gps3 wakeup/alive; the GS201 DT gives it no
// wakeup-eint child and no interrupts, so it is modelled as a
// plain GPIO-EINT bank of alive type. Silicon-owed.
static GSA_CTRL_BANKS: &[BankDesc] = &[bank(
    "gps3",
    6,
    0,
    Some(0x00),
    Some(0x00),
    EintKind::Gpio,
    true,
)];
static PERIC0_BANKS: &[BankDesc] = &[
    bank("gpp0", 5, 0, Some(0x00), Some(0x00), EintKind::Gpio, false),
    bank("gpp1", 4, 1, Some(0x04), Some(0x08), EintKind::Gpio, false),
    bank("gpp2", 4, 2, Some(0x08), Some(0x0c), EintKind::Gpio, false),
    bank("gpp3", 2, 3, Some(0x0c), Some(0x10), EintKind::Gpio, false),
    bank("gpp4", 4, 4, Some(0x10), Some(0x14), EintKind::Gpio, false),
    bank("gpp5", 2, 5, Some(0x14), Some(0x18), EintKind::Gpio, false),
    bank("gpp6", 4, 6, Some(0x18), Some(0x1c), EintKind::Gpio, false),
    bank("gpp7", 2, 7, Some(0x1c), Some(0x20), EintKind::Gpio, false),
    bank("gpp8", 4, 8, Some(0x20), Some(0x24), EintKind::Gpio, false),
    bank("gpp9", 2, 9, Some(0x24), Some(0x28), EintKind::Gpio, false),
    bank(
        "gpp10",
        4,
        10,
        Some(0x28),
        Some(0x2c),
        EintKind::Gpio,
        false,
    ),
    bank(
        "gpp11",
        2,
        11,
        Some(0x2c),
        Some(0x30),
        EintKind::Gpio,
        false,
    ),
    bank(
        "gpp12",
        4,
        12,
        Some(0x30),
        Some(0x34),
        EintKind::Gpio,
        false,
    ),
    bank(
        "gpp13",
        2,
        13,
        Some(0x34),
        Some(0x38),
        EintKind::Gpio,
        false,
    ),
    bank(
        "gpp14",
        4,
        14,
        Some(0x38),
        Some(0x3c),
        EintKind::Gpio,
        false,
    ),
    bank(
        "gpp15",
        2,
        15,
        Some(0x3c),
        Some(0x40),
        EintKind::Gpio,
        false,
    ),
    bank(
        "gpp16",
        4,
        16,
        Some(0x40),
        Some(0x44),
        EintKind::Gpio,
        false,
    ),
    bank(
        "gpp17",
        2,
        17,
        Some(0x44),
        Some(0x48),
        EintKind::Gpio,
        false,
    ),
    bank(
        "gpp18",
        4,
        18,
        Some(0x48),
        Some(0x4c),
        EintKind::Gpio,
        false,
    ),
    bank(
        "gpp19",
        4,
        19,
        Some(0x4c),
        Some(0x50),
        EintKind::Gpio,
        false,
    ),
];
static PERIC1_BANKS: &[BankDesc] = &[
    bank("gpp20", 8, 0, Some(0x00), Some(0x00), EintKind::Gpio, false),
    bank("gpp21", 4, 1, Some(0x04), Some(0x08), EintKind::Gpio, false),
    bank("gpp22", 2, 2, Some(0x08), Some(0x0c), EintKind::Gpio, false),
    bank("gpp23", 8, 3, Some(0x0c), Some(0x10), EintKind::Gpio, false),
    bank("gpp24", 4, 4, Some(0x10), Some(0x18), EintKind::Gpio, false),
    bank("gpp25", 4, 5, Some(0x14), Some(0x1c), EintKind::Gpio, false),
    bank("gpp26", 5, 6, Some(0x18), Some(0x20), EintKind::Gpio, false),
    bank("gpp27", 4, 7, Some(0x1c), Some(0x28), EintKind::Gpio, false),
];
static HSI1_BANKS: &[BankDesc] = &[
    bank("gph0", 6, 0, Some(0x00), Some(0x00), EintKind::Gpio, false),
    bank("gph1", 7, 1, Some(0x04), Some(0x08), EintKind::Gpio, false),
];
// GS201 splits GS101 HSI2 (gph2/3/4) across two controllers;
// EINT offsets inside them are unknown and refused.
static HSI2A_BANKS: &[BankDesc] = &[
    bank("gph2", 6, 0, None, None, EintKind::UnknownOffset, false),
    bank("gph4", 6, 1, None, None, EintKind::UnknownOffset, false),
];
static HSI2B_BANKS: &[BankDesc] = &[bank(
    "gph3",
    2,
    0,
    None,
    None,
    EintKind::UnknownOffset,
    false,
)];

/// All nine GS201 pin controllers, in wakeup-EINT numbering order
/// (ALIVE first, then FAR_ALIVE; the rest have no wakeup EINTs).
pub static CONTROLLERS: &[ControllerDesc] = &[
    ControllerDesc {
        name: "alive",
        base: 0x180d_0000,
        size: 0x1000,
        banks: ALIVE_BANKS,
    },
    ControllerDesc {
        name: "far-alive",
        base: 0x180e_0000,
        size: 0x1000,
        banks: FAR_ALIVE_BANKS,
    },
    ControllerDesc {
        name: "peric0",
        base: 0x1084_0000,
        size: 0x1000,
        banks: PERIC0_BANKS,
    },
    ControllerDesc {
        name: "peric1",
        base: 0x10c4_0000,
        size: 0x1000,
        banks: PERIC1_BANKS,
    },
    ControllerDesc {
        name: "hsi1",
        base: 0x1184_0000,
        size: 0x1000,
        banks: HSI1_BANKS,
    },
    ControllerDesc {
        name: "hsi2a",
        base: 0x1444_0000,
        size: 0x1000,
        banks: HSI2A_BANKS,
    },
    ControllerDesc {
        name: "hsi2b",
        base: 0x1446_0000,
        size: 0x1000,
        banks: HSI2B_BANKS,
    },
    ControllerDesc {
        name: "gsa-ctrl",
        base: 0x1794_0000,
        size: 0x1000,
        banks: GSA_CTRL_BANKS,
    },
    ControllerDesc {
        name: "gsa-core",
        base: 0x17a8_0000,
        size: 0x1000,
        banks: GSA_CORE_BANKS,
    },
];

/// Look up a controller description by MMIO base.
pub fn controller_by_base(base: u64) -> Option<&'static ControllerDesc> {
    CONTROLLERS.iter().find(|c| c.base == base)
}

/// Look up `(controller, bank)` by bank name (`gpa8`, ...).
pub fn bank_by_name(name: &str) -> Option<(&'static ControllerDesc, &'static BankDesc)> {
    for ctrl in CONTROLLERS {
        if let Some(b) = ctrl.banks.iter().find(|b| b.name == name) {
            return Some((ctrl, b));
        }
    }
    None
}

/// Total wakeup EINTs on GS201 (alive + far-alive pins): 66.
pub fn wakeup_eint_count() -> u32 {
    CONTROLLERS
        .iter()
        .flat_map(|c| c.banks.iter())
        .filter(|b| b.eint == EintKind::Wakeup)
        .map(|b| b.nr_pins as u32)
        .sum()
}

/// Wakeup-EINT index of a wakeup bank pin, counting alive banks
/// then far-alive banks in table order (the Linux GS101 numbering
/// rule, applied to the GS201 counts). `None` for non-wakeup banks
/// or out-of-range pins. Examples from the panther overlay:
/// `gpa10-1` (volume-down) = 43, `gpa8-5` (volume-up) = 61.
pub fn wakeup_eint_index(bank_name: &str, pin: u8) -> Option<u32> {
    let mut next = 0u32;
    for ctrl in CONTROLLERS {
        for b in ctrl.banks {
            if b.eint != EintKind::Wakeup {
                continue;
            }
            if b.name == bank_name {
                return if pin < b.nr_pins {
                    Some(next + pin as u32)
                } else {
                    None
                };
            }
            next += b.nr_pins as u32;
        }
    }
    None
}

/// `(PMU offset, bit)` of the wakeup-mask bit for EINT `index`.
pub fn wakeup_mask_location(index: u32) -> Result<(u32, u32), Error> {
    if index >= wakeup_eint_count() {
        return Err(Error::InvalidEint);
    }
    Ok((WAKEUP_MASK_OFFSETS[(index / 32) as usize], index % 32))
}

/// Enable or disable wakeup for EINT `index` through the PMU
/// wakeup-mask registers. A set mask bit blocks wakeup, so
/// enabling wake clears the bit (Linux GS101 semantics).
pub fn set_wakeup_mask(pmu: &mut dyn Mmio, index: u32, wake_enable: bool) -> Result<(), Error> {
    let (offset, bit) = wakeup_mask_location(index)?;
    let cur = pmu.read32(offset);
    let next = if wake_enable {
        cur & !(1 << bit)
    } else {
        cur | (1 << bit)
    };
    pmu.write32(offset, next);
    Ok(())
}

fn set_field(mmio: &mut dyn Mmio, offset: u32, shift: u32, width: u32, value: u32) {
    let mask = ((1u32 << width) - 1) << shift;
    let cur = mmio.read32(offset);
    mmio.write32(offset, (cur & !mask) | ((value << shift) & mask));
}

fn get_field(mmio: &dyn Mmio, offset: u32, shift: u32, width: u32) -> u32 {
    (mmio.read32(offset) >> shift) & ((1u32 << width) - 1)
}

/// One pin controller bound to an [`Mmio`] window.
pub struct Controller<'a> {
    desc: &'static ControllerDesc,
    mmio: &'a mut dyn Mmio,
}

impl core::fmt::Debug for Controller<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Controller")
            .field("desc", &self.desc)
            .finish_non_exhaustive()
    }
}

impl<'a> Controller<'a> {
    /// Bind a controller description to its MMIO window.
    pub fn new(desc: &'static ControllerDesc, mmio: &'a mut dyn Mmio) -> Self {
        Self { desc, mmio }
    }

    /// The static description this controller was bound from.
    pub fn desc(&self) -> &'static ControllerDesc {
        self.desc
    }

    fn bank(&self, name: &str) -> Result<&'static BankDesc, Error> {
        self.desc
            .banks
            .iter()
            .find(|b| b.name == name)
            .ok_or(Error::UnknownBank)
    }

    /// Set a pin's CON function field (0=input, 1=output,
    /// `0xf`=EINT, other values are peripheral mux functions as
    /// named by DT pinmux states).
    pub fn set_function(&mut self, bank: &str, pin: u8, function: u32) -> Result<(), Error> {
        let b = self.bank(bank)?;
        b.check_pin(pin)?;
        if function > 0xf {
            return Err(Error::InvalidValue);
        }
        set_field(
            self.mmio,
            b.pctl_offset + REG_CON,
            pin as u32 * 4,
            4,
            function,
        );
        Ok(())
    }

    /// Read a pin's CON function field.
    pub fn function(&self, bank: &str, pin: u8) -> Result<u32, Error> {
        let b = self.bank(bank)?;
        b.check_pin(pin)?;
        Ok(get_field(
            self.mmio,
            b.pctl_offset + REG_CON,
            pin as u32 * 4,
            4,
        ))
    }

    /// Set a pin's pull (`PUD_NONE` / `PUD_DOWN` / `PUD_UP`).
    pub fn set_pull(&mut self, bank: &str, pin: u8, pud: u32) -> Result<(), Error> {
        let b = self.bank(bank)?;
        b.check_pin(pin)?;
        if !matches!(pud, PUD_NONE | PUD_DOWN | PUD_UP) {
            return Err(Error::InvalidValue);
        }
        set_field(self.mmio, b.pctl_offset + REG_PUD, pin as u32 * 4, 4, pud);
        Ok(())
    }

    /// Set a pin's drive-strength field (raw 4-bit value; DT
    /// states use 0..=3, the field itself is 4 bits wide).
    pub fn set_drive(&mut self, bank: &str, pin: u8, drv: u32) -> Result<(), Error> {
        let b = self.bank(bank)?;
        b.check_pin(pin)?;
        if drv > 0xf {
            return Err(Error::InvalidValue);
        }
        set_field(self.mmio, b.pctl_offset + REG_DRV, pin as u32 * 4, 4, drv);
        Ok(())
    }

    /// Configure a pin as a GPIO input or output. When switching
    /// to output, `value` is written to DAT first so the pin never
    /// glitches to the stale DAT level.
    pub fn gpio_direction(
        &mut self,
        bank: &str,
        pin: u8,
        output: bool,
        value: bool,
    ) -> Result<(), Error> {
        let b = self.bank(bank)?;
        b.check_pin(pin)?;
        if output {
            set_field(
                self.mmio,
                b.pctl_offset + REG_DAT,
                pin as u32,
                1,
                value as u32,
            );
            self.set_function(bank, pin, FUNC_OUTPUT)
        } else {
            self.set_function(bank, pin, FUNC_INPUT)
        }
    }

    /// Read a pin's DAT bit (pin level / driven value).
    pub fn gpio_read(&self, bank: &str, pin: u8) -> Result<bool, Error> {
        let b = self.bank(bank)?;
        b.check_pin(pin)?;
        Ok(get_field(self.mmio, b.pctl_offset + REG_DAT, pin as u32, 1) != 0)
    }

    /// Drive an output pin. Refused while the pin is not
    /// configured as a GPIO output.
    pub fn gpio_write(&mut self, bank: &str, pin: u8, value: bool) -> Result<(), Error> {
        let b = self.bank(bank)?;
        b.check_pin(pin)?;
        if self.function(bank, pin)? != FUNC_OUTPUT {
            return Err(Error::Unsupported);
        }
        set_field(
            self.mmio,
            b.pctl_offset + REG_DAT,
            pin as u32,
            1,
            value as u32,
        );
        Ok(())
    }

    fn eint_regs(&self, bank: &str, pin: u8) -> Result<(&'static BankDesc, u32), Error> {
        let b = self.bank(bank)?;
        b.check_pin(pin)?;
        let off = b.eint_offset.ok_or(Error::UnknownEintOffset)?;
        Ok((b, off))
    }

    /// Configure a pin as an external interrupt: CON function
    /// `0xf`, ECON trigger field, and EINT masked until
    /// [`Controller::eint_unmask`] is called.
    pub fn eint_configure(&mut self, bank: &str, pin: u8, trigger: Trigger) -> Result<(), Error> {
        let (_b, off) = self.eint_regs(bank, pin)?;
        self.eint_mask(bank, pin)?;
        set_field(
            self.mmio,
            EINT_CON_BASE + off,
            pin as u32 * 4,
            4,
            trigger as u32,
        );
        self.set_function(bank, pin, FUNC_EINT)
    }

    /// Mask a pin's EINT (EMASK bit set).
    pub fn eint_mask(&mut self, bank: &str, pin: u8) -> Result<(), Error> {
        let (_b, off) = self.eint_regs(bank, pin)?;
        set_field(self.mmio, EINT_MASK_BASE + off, pin as u32, 1, 1);
        Ok(())
    }

    /// Unmask a pin's EINT (EMASK bit clear).
    pub fn eint_unmask(&mut self, bank: &str, pin: u8) -> Result<(), Error> {
        let (_b, off) = self.eint_regs(bank, pin)?;
        set_field(self.mmio, EINT_MASK_BASE + off, pin as u32, 1, 0);
        Ok(())
    }

    /// Whether a pin's EINT is pending (EPEND bit).
    pub fn eint_pending(&self, bank: &str, pin: u8) -> Result<bool, Error> {
        let (_b, off) = self.eint_regs(bank, pin)?;
        Ok(get_field(self.mmio, EINT_PEND_BASE + off, pin as u32, 1) != 0)
    }

    /// Acknowledge a pin's EINT by writing 1 to its EPEND bit
    /// (write-1-to-clear; other pins' pending bits are preserved
    /// by writing only this bit).
    pub fn eint_ack(&mut self, bank: &str, pin: u8) -> Result<(), Error> {
        let (_b, off) = self.eint_regs(bank, pin)?;
        self.mmio.write32(EINT_PEND_BASE + off, 1 << pin);
        Ok(())
    }

    /// Raw pending mask of a whole bank (combined-interrupt
    /// demultiplexing for non-alive controllers).
    pub fn eint_pending_mask(&self, bank: &str) -> Result<u32, Error> {
        let b = self.bank(bank)?;
        let off = b.eint_offset.ok_or(Error::UnknownEintOffset)?;
        let mask = (1u32 << b.nr_pins) - 1;
        Ok(self.mmio.read32(EINT_PEND_BASE + off) & mask)
    }

    /// Apply a DT pinmux state (see [`PinState`]) to this
    /// controller. All pins are validated before any register is
    /// written, so a bad state never half-applies. Pins belonging
    /// to other controllers are refused — apply per controller.
    pub fn apply_state(&mut self, state: &PinState) -> Result<(), Error> {
        // Validate first.
        for p in &state.pins {
            let b = self.bank(&p.bank).map_err(|_| Error::UnresolvedPin)?;
            b.check_pin(p.pin).map_err(|_| Error::UnresolvedPin)?;
            if (state.con_pdn.is_some() || state.pud_pdn.is_some()) && b.alive {
                return Err(Error::Unsupported);
            }
        }
        if let Some(f) = state.function {
            if f > 0xf {
                return Err(Error::InvalidValue);
            }
        }
        if let Some(pud) = state.pud {
            if !matches!(pud, PUD_NONE | PUD_DOWN | PUD_UP) {
                return Err(Error::InvalidValue);
            }
        }
        if state.drv.is_some_and(|d| d > 0xf)
            || state.con_pdn.is_some_and(|c| c > 0x3)
            || state.pud_pdn.is_some_and(|p| p > 0xf)
            || state.value.is_some_and(|v| v > 1)
        {
            return Err(Error::InvalidValue);
        }
        for p in &state.pins {
            let b = self.bank(&p.bank)?;
            if let Some(v) = state.value {
                set_field(self.mmio, b.pctl_offset + REG_DAT, p.pin as u32, 1, v);
            }
            if let Some(f) = state.function {
                self.set_function(&p.bank, p.pin, f)?;
            }
            if let Some(pud) = state.pud {
                self.set_pull(&p.bank, p.pin, pud)?;
            }
            if let Some(drv) = state.drv {
                self.set_drive(&p.bank, p.pin, drv)?;
            }
            if let Some(con_pdn) = state.con_pdn {
                if con_pdn > 0x3 {
                    return Err(Error::InvalidValue);
                }
                set_field(
                    self.mmio,
                    b.pctl_offset + REG_CONPDN,
                    p.pin as u32 * 2,
                    2,
                    con_pdn,
                );
            }
            if let Some(pud_pdn) = state.pud_pdn {
                if pud_pdn > 0xf {
                    return Err(Error::InvalidValue);
                }
                set_field(
                    self.mmio,
                    b.pctl_offset + REG_PUDPDN,
                    p.pin as u32 * 4,
                    4,
                    pud_pdn,
                );
            }
        }
        Ok(())
    }
}

/// One pin reference from a DT `samsung,pins` string (`gpa8-5`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinRef {
    /// Bank name (`gpa8`).
    pub bank: String,
    /// Pin index within the bank.
    pub pin: u8,
}

/// Parse one `samsung,pins` entry (`<bank>-<pin>`).
pub fn parse_pin_ref(s: &str) -> Option<PinRef> {
    let (bank, pin) = s.rsplit_once('-')?;
    if bank.is_empty() {
        return None;
    }
    let pin: u8 = pin.parse().ok()?;
    Some(PinRef {
        bank: String::from(bank),
        pin,
    })
}

/// A DT pinmux state: a child node of a pin controller carrying
/// `samsung,pins` plus optional configuration properties. Every
/// field is optional in the DT; absent means "leave as-is".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinState {
    /// State node name (`uart0-bus`, `key-volup`, ...).
    pub name: String,
    /// DT phandle, for resolving consumer `pinctrl-0` references.
    pub phandle: Option<u32>,
    /// Pins the state applies to.
    pub pins: Vec<PinRef>,
    /// `samsung,pin-function`.
    pub function: Option<u32>,
    /// `samsung,pin-pud`.
    pub pud: Option<u32>,
    /// `samsung,pin-drv`.
    pub drv: Option<u32>,
    /// `samsung,pin-val` (initial DAT value).
    pub value: Option<u32>,
    /// `samsung,pin-con-pdn` (power-down CON, non-alive only).
    pub con_pdn: Option<u32>,
    /// `samsung,pin-pud-pdn` (power-down PUD, non-alive only).
    pub pud_pdn: Option<u32>,
}

/// One pinmux configuration field two states can disagree on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PinConflictField {
    /// `samsung,pin-function`.
    Function,
    /// `samsung,pin-pud`.
    Pull,
    /// `samsung,pin-drv`.
    Drive,
    /// `samsung,pin-val`.
    Value,
    /// `samsung,pin-con-pdn`.
    ConPdn,
    /// `samsung,pin-pud-pdn`.
    PudPdn,
}

/// Two states claim one pin with differing values for one field:
/// applying both would leave the pin in whichever state ran last,
/// so the audit refuses instead of picking a winner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinStateConflict {
    /// Bank of the contested pin.
    pub bank: String,
    /// Pin index within the bank.
    pub pin: u8,
    /// Field the states disagree on.
    pub field: PinConflictField,
    /// Earlier state in audit order.
    pub first_state: String,
    /// Later state in audit order.
    pub second_state: String,
    /// `first_state`'s value for `field`.
    pub first_value: u32,
    /// `second_state`'s value for `field`.
    pub second_value: u32,
}

/// Why the pinmux-state audit refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinAuditError {
    /// A state references a bank/pin the static GS201 table does
    /// not know; it could never be applied, so it is not waved
    /// through as conflict-free.
    UnresolvedPin {
        /// State carrying the bad reference.
        state: String,
        /// Bank name as written in the DT.
        bank: String,
        /// Pin index as written in the DT.
        pin: u8,
    },
    /// Two states disagree on one pin (see [`PinStateConflict`]).
    Conflict(PinStateConflict),
}

fn audit_states(states: &[&PinState]) -> Result<(), PinAuditError> {
    for state in states {
        for p in &state.pins {
            let known =
                bank_by_name(&p.bank).is_some_and(|(_, bank)| bank.check_pin(p.pin).is_ok());
            if !known {
                return Err(PinAuditError::UnresolvedPin {
                    state: state.name.clone(),
                    bank: p.bank.clone(),
                    pin: p.pin,
                });
            }
        }
    }
    for (i, first) in states.iter().enumerate() {
        for second in &states[i + 1..] {
            for p in &first.pins {
                if !second.pins.contains(p) {
                    continue;
                }
                // Absent means "leave as-is", so only a field both
                // states set, to different values, conflicts. An
                // identical re-claim (default + consumer state) is
                // legitimate sharing, not a conflict.
                let fields = [
                    (PinConflictField::Function, first.function, second.function),
                    (PinConflictField::Pull, first.pud, second.pud),
                    (PinConflictField::Drive, first.drv, second.drv),
                    (PinConflictField::Value, first.value, second.value),
                    (PinConflictField::ConPdn, first.con_pdn, second.con_pdn),
                    (PinConflictField::PudPdn, first.pud_pdn, second.pud_pdn),
                ];
                for (field, a, b) in fields {
                    if let (Some(a), Some(b)) = (a, b) {
                        if a != b {
                            return Err(PinAuditError::Conflict(PinStateConflict {
                                bank: p.bank.clone(),
                                pin: p.pin,
                                field,
                                first_state: first.name.clone(),
                                second_state: second.name.clone(),
                                first_value: a,
                                second_value: b,
                            }));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Audit a set of DT pinmux states before any is applied: every
/// pin must resolve against the static GS201 table, and no pin
/// may be claimed by two states with differing function, pull,
/// drive, value or power-down configuration. Run over the states
/// a consumer set will apply together (e.g. a `pinctrl-0` list);
/// mutually exclusive states that are never co-applied (sleep vs
/// default) are audited in separate sets.
pub fn audit_pin_states(states: &[PinState]) -> Result<(), PinAuditError> {
    audit_states(&states.iter().collect::<Vec<_>>())
}

/// Audit every pinmux state of every parsed controller as one
/// co-applied set: catches cross-controller claims too (bank
/// names are unique across GS201 controllers, so a pin identity
/// needs no controller qualifier).
pub fn audit_controller_states(controllers: &[DtController]) -> Result<(), PinAuditError> {
    audit_states(
        &controllers
            .iter()
            .flat_map(|c| c.states.iter())
            .collect::<Vec<_>>(),
    )
}

/// A pin bank as found in the DT, enriched from the static table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtBank {
    /// Bank node name.
    pub name: String,
    /// Full DT path of the bank node, for resolving its
    /// per-pin interrupts through the interrupt-parent chain
    /// (`of_irq`); empty in hand-built fixtures that never
    /// route an IRQ.
    pub path: String,
    /// DT phandle (gpio-keys / interrupt-parent references).
    pub phandle: Option<u32>,
    /// `#gpio-cells` (2 on GS201).
    pub gpio_cells: Option<u32>,
    /// `#interrupt-cells` (3 on GS201).
    pub interrupt_cells: Option<u32>,
    /// Number of GIC interrupts listed for this bank (per-pin on
    /// alive banks, so this is the DT-verified pin count there).
    pub nr_interrupts: usize,
    /// Static table entry, when the bank is known.
    pub desc: Option<&'static BankDesc>,
}

/// A pin controller as found in the DT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtController {
    /// Node name (`pinctrl@180d0000`).
    pub node: String,
    /// Full DT path of the controller node; empty in
    /// hand-built fixtures.
    pub path: String,
    /// `reg` base.
    pub base: u64,
    /// `reg` size.
    pub size: u64,
    /// DT phandle.
    pub phandle: Option<u32>,
    /// Whether a `samsung,exynos7-wakeup-eint` child is present.
    pub wakeup_eint: bool,
    /// Number of GIC interrupts listed on the controller node.
    pub nr_interrupts: usize,
    /// GPIO banks (children with `gpio-controller`).
    pub banks: Vec<DtBank>,
    /// Pinmux states (children with `samsung,pins`).
    pub states: Vec<PinState>,
    /// Static table entry, when the base is known.
    pub desc: Option<&'static ControllerDesc>,
}

/// One DT node's properties: (name, raw value) pairs.
type PropList = Vec<(String, Vec<u8>)>;

/// Named DT child nodes with their properties.
type NamedPropLists = Vec<(String, PropList)>;

fn prop_cells(props: &[(String, Vec<u8>)], name: &str) -> Vec<u32> {
    for (n, v) in props {
        if n == name {
            return v
                .chunks_exact(4)
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
        }
    }
    Vec::new()
}

fn prop_u32(props: &[(String, Vec<u8>)], name: &str) -> Option<u32> {
    prop_cells(props, name).first().copied()
}

fn prop_present(props: &[(String, Vec<u8>)], name: &str) -> bool {
    props.iter().any(|(n, _)| n == name)
}

fn prop_string_list(props: &[(String, Vec<u8>)], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (n, v) in props {
        if n == name {
            for part in v.split(|&b| b == 0) {
                if !part.is_empty() {
                    if let Ok(s) = core::str::from_utf8(part) {
                        out.push(String::from(s));
                    }
                }
            }
        }
    }
    out
}

fn collect_props(props: fdt::PropIter<'_>) -> PropList {
    props
        .map(|(n, v)| (String::from(n), Vec::from(v)))
        .collect()
}

/// Parse every `google,gs201-pinctrl` controller from a DT blob,
/// generically: bases, banks, wakeup-EINT children and pinmux
/// states all come from the tree; the static table only enriches
/// known banks with register geometry. Unknown controllers/banks
/// are returned with `desc: None` rather than dropped.
pub fn parse_controllers(blob: &[u8]) -> Vec<DtController> {
    // First pass: record controller nodes and their children.
    struct Raw {
        node: String,
        path: String,
        props: PropList,
        children: NamedPropLists,
    }
    let mut controllers: Vec<Raw> = Vec::new();
    // Node names of controllers, to attach depth-2 children.
    fdt::walk_with_cells(blob, |path, props, cells| {
        let depth = path.depth();
        if depth == 1 {
            let props = collect_props(props);
            let compat = prop_string_list(&props, "compatible");
            if compat.iter().any(|c| c == COMPATIBLE) {
                let _ = cells;
                controllers.push(Raw {
                    node: String::from(path.last_segment()),
                    path: alloc::format!("/{}", path.last_segment()),
                    props,
                    children: Vec::new(),
                });
            }
        } else if depth == 2 {
            let parent = path.segment(0).unwrap_or("");
            if let Some(raw) = controllers.iter_mut().find(|c| c.node == parent) {
                raw.children
                    .push((String::from(path.last_segment()), collect_props(props)));
            }
        }
    });

    let mut out = Vec::new();
    for raw in controllers {
        // reg: #address-cells=2, #size-cells=1 on GS201 root; the
        // walker default is the same, and every GS201 pinctrl reg
        // is <0 base size>. Decode generically from cell count.
        let reg = prop_cells(&raw.props, "reg");
        let (base, size) = match reg.len() {
            3.. => (((reg[0] as u64) << 32) | reg[1] as u64, reg[2] as u64),
            2 => (reg[0] as u64, reg[1] as u64),
            1 => (reg[0] as u64, 0),
            _ => (0, 0),
        };
        let desc = controller_by_base(base);
        let mut banks = Vec::new();
        let mut states = Vec::new();
        let mut wakeup_eint = false;
        for (name, props) in &raw.children {
            let compat = prop_string_list(props, "compatible");
            if compat.iter().any(|c| c == WAKEUP_EINT_COMPATIBLE) {
                wakeup_eint = true;
                continue;
            }
            if prop_present(props, "gpio-controller") {
                banks.push(DtBank {
                    name: name.clone(),
                    path: alloc::format!("{}/{}", raw.path, name),
                    phandle: prop_u32(props, "phandle"),
                    gpio_cells: prop_u32(props, "#gpio-cells"),
                    interrupt_cells: prop_u32(props, "#interrupt-cells"),
                    nr_interrupts: prop_cells(props, "interrupts").len() / 3,
                    desc: desc.and_then(|d| d.banks.iter().find(|b| b.name == name)),
                });
            } else if prop_present(props, "samsung,pins") {
                states.push(PinState {
                    name: name.clone(),
                    phandle: prop_u32(props, "phandle"),
                    pins: prop_string_list(props, "samsung,pins")
                        .iter()
                        .filter_map(|s| parse_pin_ref(s))
                        .collect(),
                    function: prop_u32(props, "samsung,pin-function"),
                    pud: prop_u32(props, "samsung,pin-pud"),
                    drv: prop_u32(props, "samsung,pin-drv"),
                    value: prop_u32(props, "samsung,pin-val"),
                    con_pdn: prop_u32(props, "samsung,pin-con-pdn"),
                    pud_pdn: prop_u32(props, "samsung,pin-pud-pdn"),
                });
            }
        }
        out.push(DtController {
            node: raw.node,
            path: raw.path,
            base,
            size,
            phandle: prop_u32(&raw.props, "phandle"),
            wakeup_eint,
            nr_interrupts: prop_cells(&raw.props, "interrupts").len() / 3,
            banks,
            states,
            desc,
        });
    }
    out
}

/// One `gpio-keys` button from the DT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpioKey {
    /// `label` property, when present.
    pub label: Option<String>,
    /// `linux,code` (evdev key code: 114/115 volume, 116 power).
    pub code: Option<u32>,
    /// GPIO specifier: bank phandle, pin, flags cell.
    pub gpio_phandle: u32,
    /// Pin within the bank.
    pub pin: u32,
    /// Flags cell (`gpios` third cell; Samsung trees use 15).
    pub flags: u32,
    /// `wakeup-source` present.
    pub wakeup_source: bool,
    /// `debounce-interval` in ms, when present.
    pub debounce_ms: Option<u32>,
}

/// A parsed `gpio-keys` consumer node, ready for the input lane
/// (#5685): buttons plus the pinmux states it references.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpioKeys {
    /// Buttons in DT order.
    pub keys: Vec<GpioKey>,
    /// `pinctrl-names` (`default`, ...).
    pub pinctrl_names: Vec<String>,
    /// Phandles from `pinctrl-0`, in order.
    pub pinctrl_0: Vec<u32>,
}

impl GpioKeys {
    /// Resolve a button's GPIO phandle against parsed controllers,
    /// returning `(controller base, bank name)`.
    pub fn resolve<'c>(
        &self,
        key: &GpioKey,
        controllers: &'c [DtController],
    ) -> Option<(u64, &'c str)> {
        for ctrl in controllers {
            for bank in &ctrl.banks {
                if bank.phandle == Some(key.gpio_phandle) {
                    return Some((ctrl.base, &bank.name));
                }
            }
        }
        None
    }

    /// Resolve the `pinctrl-0` state phandles against parsed
    /// controllers, in reference order. Unresolved phandles are
    /// skipped; compare lengths to detect a partial resolve.
    pub fn resolve_states<'c>(&self, controllers: &'c [DtController]) -> Vec<&'c PinState> {
        let mut out = Vec::new();
        for ph in &self.pinctrl_0 {
            for ctrl in controllers {
                if let Some(s) = ctrl.states.iter().find(|s| s.phandle == Some(*ph)) {
                    out.push(s);
                }
            }
        }
        out
    }
}

/// Parse the (first) `gpio-keys` node from a DT blob. The stock
/// panther tree merges the overlay into `/gpio_keys` with
/// volume-down on `gpa10-1` and volume-up on `gpa8-5`, both
/// wakeup sources, plus `key-voldown`/`key-volup`/`key-power`
/// pinmux states in `pinctrl-0` (power itself is a PMIC key, not
/// a GPIO key). Returns `None` when no such node exists.
pub fn parse_gpio_keys(blob: &[u8]) -> Option<GpioKeys> {
    let mut found: Option<(u8, PropList)> = None;
    let mut buttons: NamedPropLists = Vec::new();
    fdt::walk_nodes(blob, |path, props| {
        let props = collect_props(props);
        let compat = prop_string_list(&props, "compatible");
        if compat.iter().any(|c| c == "gpio-keys") {
            found = Some((path.depth(), props));
            buttons.clear();
        } else if let Some((depth, _)) = &found {
            if path.depth() == depth + 1 {
                buttons.push((String::from(path.last_segment()), props));
            }
        }
    });
    let (_depth, props) = found?;
    let mut keys = Vec::new();
    for (_name, bprops) in &buttons {
        let gpios = prop_cells(bprops, "gpios");
        if gpios.len() < 2 {
            continue;
        }
        keys.push(GpioKey {
            label: prop_string_list(bprops, "label").into_iter().next(),
            code: prop_u32(bprops, "linux,code"),
            gpio_phandle: gpios[0],
            pin: gpios[1],
            flags: gpios.get(2).copied().unwrap_or(0),
            wakeup_source: prop_present(bprops, "wakeup-source"),
            debounce_ms: prop_u32(bprops, "debounce-interval"),
        });
    }
    Some(GpioKeys {
        keys,
        pinctrl_names: prop_string_list(&props, "pinctrl-names"),
        pinctrl_0: prop_cells(&props, "pinctrl-0"),
    })
}
