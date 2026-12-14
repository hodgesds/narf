// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/clk/bcm/clk-bcm2835.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/clk/bcm/clk-bcm2835.c
//   Original authors: Broadcom; Stephen Warren; Eric Anholt
// - include/dt-bindings/clock/bcm2835.h (GPL-2.0)
//   Clock specifier ids mirrored from the Linux header.
//   Original authors: Broadcom
// - Documentation/devicetree/bindings/clock/brcm,bcm2835-cprman.yaml
//   (GPL-2.0-only OR BSD-2-Clause) and arch/arm/boot/dts/broadcom/
//   bcm283x.dtsi / bcm2711.dtsi (GPL-2.0): node shapes and values
//   mirrored in the fixture tests.
// Modified for NARF. Attribution updated 2026-12-13.

//! CPRMAN clock provider (`brcm,bcm2835-cprman` /
//! `brcm,bcm2711-cprman`, Pi 4, #1052, tracker #3565).
//!
//! This is the register-level provider the clock framework
//! (#3665) left as its Pi remainder: every consumer on the Pi 4
//! (PL011 `uartclk`, BCM2835 I2C/SPI core clock, SDHCI EMMC2)
//! points its `clocks` at the CPRMAN, so until this registers
//! those resolutions defer and firmware-programmed settings
//! stand. The model follows Linux `clk-bcm2835.c`:
//!
//! - The specifier cell is a `dt-bindings/clock/bcm2835.h` id:
//!   PLLs (0..=4), PLL channels (5..=16, 32..=35), generator
//!   clocks (the `CM_*CTL`/`CM_*DIV` pairs), the `peri_image`
//!   gate (29), and `BCM2711_CLOCK_EMMC2` (51, BCM2711 only).
//!   PLLH and its channels exist only on BCM2835, as in Linux's
//!   `SOC_BCM2835` table entries; asking a BCM2711 for one (or
//!   a BCM2835 for EMMC2) is [`narf_clk::ClockError::InvalidSpecifier`],
//!   not a guessed register.
//! - Rates are recalculated from the registers the firmware
//!   left, never invented: a PLL's rate is the oscillator rate
//!   (the tree's stated `clk_osc` fixed-clock, resolved through
//!   the framework — 54 MHz on the Pi 4 tree, 19.2 MHz on
//!   BCM283x, neither hardcoded here) scaled by
//!   `(ndiv + fdiv/2^20) / pdiv`, with the feedback predivider
//!   doubling on BCM2835 only (on BCM2711 those ANA1 bits are
//!   VCO range, and Linux zeroes the mask — misreading them
//!   was the aux-UART-gibberish bug). A channel divides its
//!   PLL (`CLK_DIVIDER_MAX_AT_ZERO`: field 0 is 256; PLLH
//!   RCAL/PIX divide by a further fixed 10). A generator
//!   divides its mux-selected parent by its 12.12 fixed-point
//!   divider, of which only `int_bits`/`frac_bits` are
//!   populated per clock; the UART clock's rate is rounded up
//!   the way Linux's `round_up` does. So the Pi 4 UARTCLK
//!   question (48 vs 54 MHz) is answered by whatever divider
//!   and parent the firmware actually programmed, read back
//!   here — no value is baked in.
//! - A parent this provider cannot state a rate for — `gnd`,
//!   `testdebug*`, a DSI PHY parent, PLLH on BCM2711, or an
//!   oscillator the tree did not state — is
//!   [`narf_clk::ClockError::RateUnknown`]. Consumers keep
//!   their firmware settings in that case, as they do on
//!   `Deferred`.
//! - Prepare/unprepare are Linux's `bcm2835_clock_on/off`
//!   (set `CM_ENABLE | CM_GATE`, clear `CM_ENABLE` and wait
//!   out `CM_BUSY`), the PLL divider on/off (channel-disable
//!   bit + hold), and the `peri_image` gate bit. Every write
//!   carries the `CM_PASSWORD` top byte. Critical clocks
//!   (VPU, GP1, GP2, PLLC_PER, PLLD_PER — Linux
//!   `CLK_IS_CRITICAL`) are never gated off by an unprepare:
//!   the firmware and the bus depend on them. The VPU clock
//!   has no enable bit at all, as in Linux.
//!
//! What this slice does not do, by design:
//! - PLL or channel `set_rate`, and parent switching. The
//!   firmware owns the PLLs on the Pi (it moves PLLC under
//!   thermal/voltage pressure without telling the ARM), and
//!   Linux's PLL set-rate path rewrites ANA registers whose
//!   safe sequencing is a hardware-validation question.
//!   Generator `set_rate`/`round_rate` are implemented for
//!   the current parent (Linux `choose_div` clamping), and
//!   refused while the generator is enabled — Linux gates
//!   the clock through the framework (`CLK_SET_RATE_GATE`);
//!   this framework has no such gate dance yet, so the
//!   refusal is the honest form. Rate changes that need a
//!   different parent go through the firmware mailbox clock
//!   provider instead.
//! - The TCNT measurement mux, debugfs, and the SDRAM
//!   parent-critical reference Linux takes at probe.
//! - Hardware validation. No Pi is attached to this lane;
//!   validation is fixture-only (register model + Pi-shaped
//!   DT), and the first hardware run should compare the
//!   reported UART/VPU/EMMC2 rates against the firmware's
//!   `GET_CLOCK_RATE` answers before trusting a divisor
//!   derived from them.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_clk::ClockError;
use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

/// The BCM2835 devicetree compatible.
pub const COMPATIBLE_BCM2835: &str = "brcm,bcm2835-cprman";
/// The BCM2711 (Pi 4) devicetree compatible.
pub const COMPATIBLE_BCM2711: &str = "brcm,bcm2711-cprman";

/// `CM_PASSWORD`: the top byte every CPRMAN write must carry.
pub const CM_PASSWORD: u32 = 0x5a00_0000;
/// `CM_ENABLE`.
pub const CM_ENABLE: u32 = 1 << 4;
/// `CM_KILL`.
pub const CM_KILL: u32 = 1 << 5;
/// `CM_GATE` (bit 6).
pub const CM_GATE: u32 = 1 << 6;
/// `CM_BUSY`.
pub const CM_BUSY: u32 = 1 << 7;
/// `CM_FRAC`: fractional divider in use.
pub const CM_FRAC: u32 = 1 << 9;
/// `CM_SRC_MASK`: the parent mux field.
pub const CM_SRC_MASK: u32 = 0xf;
/// `CM_DIV_FRAC_BITS`: fractional bits in the 12.12 divider.
pub const CM_DIV_FRAC_BITS: u32 = 12;
/// `CM_DIV_FRAC_MASK`.
pub const CM_DIV_FRAC_MASK: u32 = (1 << CM_DIV_FRAC_BITS) - 1;

/// The binding's `reg` size (`<0x7e101000 0x2000>`); the probe
/// refuses a smaller window rather than mapping past it. The
/// A2W PLL registers live at offsets `0x1000..0x2000`.
pub const REG_WINDOW: u64 = 0x2000;

/// Bounded `CM_BUSY` polls after gating a generator off.
/// Linux waits with a 100 ms timeout and logs on expiry; this
/// provider has no clocksource contract to measure that with,
/// so the bound is a poll count, not a timing claim — expiry
/// gives up exactly as Linux's does (the divider finishes its
/// cycle on its own; nothing here can hurry it).
const BUSY_POLLS: u32 = 100_000;

/// Which SoC's clock table applies (Linux `SOC_BCM2835` /
/// `SOC_BCM2711`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Soc {
    /// BCM2835/6/7: PLLH present, no EMMC2, PLL feedback
    /// predivider present.
    Bcm2835,
    /// BCM2711 (Pi 4): EMMC2 present, no PLLH, no PLL
    /// feedback predivider.
    Bcm2711,
}

/// Clock specifier ids (`include/dt-bindings/clock/bcm2835.h`),
/// only the ones this provider resolves by name; the table
/// below carries the rest.
pub mod id {
    /// `BCM2835_CLOCK_TIMER`.
    pub const TIMER: u32 = 17;
    /// `BCM2835_CLOCK_UART` (PL011 `uartclk`).
    pub const UART: u32 = 19;
    /// `BCM2835_CLOCK_VPU` (the core clock I2C/SPI divide).
    pub const VPU: u32 = 20;
    /// `BCM2835_CLOCK_EMMC`.
    pub const EMMC: u32 = 28;
    /// `BCM2835_CLOCK_PERI_IMAGE`.
    pub const PERI_IMAGE: u32 = 29;
    /// `BCM2835_CLOCK_PWM`.
    pub const PWM: u32 = 30;
    /// `BCM2835_CLOCK_GP0`.
    pub const GP0: u32 = 38;
    /// `BCM2711_CLOCK_EMMC2` (the Pi 4 SD-card clock).
    pub const EMMC2: u32 = 51;
}

/// 32-bit register access to the CPRMAN window (MMIO in
/// production, a register model in the smokes). Writes are
/// raw; the provider ORs in [`CM_PASSWORD`] itself, as
/// Linux's `cprman_write` does.
pub trait CprmanIo: Send + Sync {
    /// `readl(base + off)`.
    fn read32(&self, off: usize) -> u32;
    /// `writel(val, base + off)`.
    fn write32(&self, off: usize, val: u32);
}

/// The ioremapped window.
struct Mmio {
    va: usize,
}

impl CprmanIo for Mmio {
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: `va` maps the node's whole `reg` window as Device
        // memory for the kernel's lifetime; every offset used is
        // inside the binding's 0x2000 window and 4-byte aligned.
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }

    fn write32(&self, off: usize, val: u32) {
        // SAFETY: as in `read32`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) }
    }
}

// ── PLLs and channels ─────────────────────────────────────────────

struct PllDesc {
    /// Specifier id.
    id: u32,
    /// `A2W_PLLx_CTRL`.
    a2w_ctrl: usize,
    /// `A2W_PLLx_FRAC`.
    frac: usize,
    /// `A2W_PLLx_ANA0` (ANA1 is `+4`).
    ana0: usize,
    /// Feedback-predivider mask in ANA1 (BCM2835 only).
    fb_prediv_mask: u32,
    /// BCM2835-only PLL (PLLH).
    bcm2835_only: bool,
}

/// `bcm2835_ana_default.fb_prediv_mask`.
const FB_PREDIV_DEFAULT: u32 = 1 << 14;
/// `bcm2835_ana_pllh.fb_prediv_mask`.
const FB_PREDIV_PLLH: u32 = 1 << 11;

const PLLS: &[PllDesc] = &[
    PllDesc {
        id: 0,
        a2w_ctrl: 0x1100,
        frac: 0x1200,
        ana0: 0x1010,
        fb_prediv_mask: FB_PREDIV_DEFAULT,
        bcm2835_only: false,
    },
    PllDesc {
        id: 1,
        a2w_ctrl: 0x11e0,
        frac: 0x12e0,
        ana0: 0x10f0,
        fb_prediv_mask: FB_PREDIV_DEFAULT,
        bcm2835_only: false,
    },
    PllDesc {
        id: 2,
        a2w_ctrl: 0x1120,
        frac: 0x1220,
        ana0: 0x1030,
        fb_prediv_mask: FB_PREDIV_DEFAULT,
        bcm2835_only: false,
    },
    PllDesc {
        id: 3,
        a2w_ctrl: 0x1140,
        frac: 0x1240,
        ana0: 0x1050,
        fb_prediv_mask: FB_PREDIV_DEFAULT,
        bcm2835_only: false,
    },
    PllDesc {
        id: 4,
        a2w_ctrl: 0x1160,
        frac: 0x1260,
        ana0: 0x1070,
        fb_prediv_mask: FB_PREDIV_PLLH,
        bcm2835_only: true,
    },
];

struct ChannelDesc {
    /// Specifier id.
    id: u32,
    /// Parent PLL specifier id.
    pll: u32,
    /// `CM_PLLx` (hold/load bits).
    cm_reg: usize,
    /// `A2W_PLLx_<channel>` divider register.
    a2w_reg: usize,
    /// `CM_PLLx_HOLD<channel>` (0 for PLLH channels).
    hold_mask: u32,
    /// `CM_PLLx_LOAD<channel>`.
    load_mask: u32,
    /// Fixed divider after the channel (PLLH RCAL/PIX: 10).
    fixed_divider: u32,
    /// Linux `CLK_IS_CRITICAL`: never gated off here.
    critical: bool,
}

const CHANNELS: &[ChannelDesc] = &[
    // PLLA channels.
    ChannelDesc {
        id: 5,
        pll: 0,
        cm_reg: 0x104,
        a2w_reg: 0x1400,
        hold_mask: 1 << 5,
        load_mask: 1 << 4,
        fixed_divider: 1,
        critical: false,
    },
    ChannelDesc {
        id: 6,
        pll: 0,
        cm_reg: 0x104,
        a2w_reg: 0x1500,
        hold_mask: 1 << 7,
        load_mask: 1 << 6,
        fixed_divider: 1,
        critical: false,
    },
    ChannelDesc {
        id: 32,
        pll: 0,
        cm_reg: 0x104,
        a2w_reg: 0x1300,
        hold_mask: 1 << 1,
        load_mask: 1 << 0,
        fixed_divider: 1,
        critical: false,
    },
    ChannelDesc {
        id: 33,
        pll: 0,
        cm_reg: 0x104,
        a2w_reg: 0x1600,
        hold_mask: 1 << 3,
        load_mask: 1 << 2,
        fixed_divider: 1,
        critical: false,
    },
    // PLLB_ARM.
    ChannelDesc {
        id: 7,
        pll: 1,
        cm_reg: 0x170,
        a2w_reg: 0x13e0,
        hold_mask: 1 << 1,
        load_mask: 1 << 0,
        fixed_divider: 1,
        critical: false,
    },
    // PLLC channels. PLLC_PER is critical in Linux.
    ChannelDesc {
        id: 8,
        pll: 2,
        cm_reg: 0x108,
        a2w_reg: 0x1620,
        hold_mask: 1 << 1,
        load_mask: 1 << 0,
        fixed_divider: 1,
        critical: false,
    },
    ChannelDesc {
        id: 9,
        pll: 2,
        cm_reg: 0x108,
        a2w_reg: 0x1420,
        hold_mask: 1 << 3,
        load_mask: 1 << 2,
        fixed_divider: 1,
        critical: false,
    },
    ChannelDesc {
        id: 10,
        pll: 2,
        cm_reg: 0x108,
        a2w_reg: 0x1320,
        hold_mask: 1 << 5,
        load_mask: 1 << 4,
        fixed_divider: 1,
        critical: false,
    },
    ChannelDesc {
        id: 11,
        pll: 2,
        cm_reg: 0x108,
        a2w_reg: 0x1520,
        hold_mask: 1 << 7,
        load_mask: 1 << 6,
        fixed_divider: 1,
        critical: true,
    },
    // PLLD channels. PLLD_PER is critical: the firmware
    // assumes it is never disabled by the ARM.
    ChannelDesc {
        id: 12,
        pll: 3,
        cm_reg: 0x10c,
        a2w_reg: 0x1440,
        hold_mask: 1 << 5,
        load_mask: 1 << 4,
        fixed_divider: 1,
        critical: false,
    },
    ChannelDesc {
        id: 13,
        pll: 3,
        cm_reg: 0x10c,
        a2w_reg: 0x1540,
        hold_mask: 1 << 7,
        load_mask: 1 << 6,
        fixed_divider: 1,
        critical: true,
    },
    ChannelDesc {
        id: 34,
        pll: 3,
        cm_reg: 0x10c,
        a2w_reg: 0x1340,
        hold_mask: 1 << 1,
        load_mask: 1 << 0,
        fixed_divider: 1,
        critical: false,
    },
    ChannelDesc {
        id: 35,
        pll: 3,
        cm_reg: 0x10c,
        a2w_reg: 0x1640,
        hold_mask: 1 << 3,
        load_mask: 1 << 2,
        fixed_divider: 1,
        critical: false,
    },
    // PLLH channels (BCM2835 only; enforced via the PLL).
    ChannelDesc {
        id: 14,
        pll: 4,
        cm_reg: 0x110,
        a2w_reg: 0x1460,
        hold_mask: 0,
        load_mask: 1 << 2,
        fixed_divider: 10,
        critical: false,
    },
    ChannelDesc {
        id: 15,
        pll: 4,
        cm_reg: 0x110,
        a2w_reg: 0x1360,
        hold_mask: 0,
        load_mask: 1 << 1,
        fixed_divider: 1,
        critical: false,
    },
    ChannelDesc {
        id: 16,
        pll: 4,
        cm_reg: 0x110,
        a2w_reg: 0x1560,
        hold_mask: 0,
        load_mask: 1 << 0,
        fixed_divider: 10,
        critical: false,
    },
];

// ── Generator clocks ──────────────────────────────────────────────

/// Which parent mux a generator's `CM_SRC` field indexes
/// (Linux's `bcm2835_clock_*_parents` arrays; the index is
/// the hardware source value).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Mux {
    /// gnd, xosc, testdebug0, testdebug1.
    Osc,
    /// Osc mux, then plla_per, pllc_per, plld_per, pllh_aux.
    Per,
    /// Osc mux, then plla_core, pllc_core0, plld_core,
    /// pllh_aux, pllc_core1, pllc_core2.
    Vpu,
    /// PCM's restricted mux: only xosc (1) and plld_per (6)
    /// are real parents.
    Pcm,
    /// DSI pixel: parents past the osc mux are DSI PHY
    /// clocks this provider does not model.
    Dsi,
}

struct GenDesc {
    /// Specifier id.
    id: u32,
    /// `CM_*CTL`.
    ctl: usize,
    /// `CM_*DIV`.
    div: usize,
    /// Populated integer divider bits.
    int_bits: u32,
    /// Populated fractional divider bits.
    frac_bits: u32,
    mux: Mux,
    /// MASH clock: divider clamps to `[2, 2^int_bits - 1]`.
    mash: bool,
    /// Linux `CLK_IS_CRITICAL`: never gated off here.
    critical: bool,
    /// Linux `round_up` (UART only).
    round_up: bool,
    /// BCM2711-only generator (EMMC2).
    bcm2711_only: bool,
}

const fn gen(id: u32, ctl: usize, int_bits: u32, frac_bits: u32, mux: Mux) -> GenDesc {
    GenDesc {
        id,
        ctl,
        div: ctl + 4,
        int_bits,
        frac_bits,
        mux,
        mash: false,
        critical: false,
        round_up: false,
        bcm2711_only: false,
    }
}

/// Linux's generator table (`clk_desc_array` clock entries),
/// register offsets and divider widths verbatim.
const GENERATORS: &[GenDesc] = &[
    gen(17, 0x0e8, 6, 12, Mux::Osc), // timer
    gen(18, 0x090, 4, 0, Mux::Osc),  // otp
    GenDesc {
        round_up: true,
        ..gen(19, 0x0f0, 10, 12, Mux::Per)
    }, // uart
    GenDesc {
        critical: true,
        ..gen(20, 0x008, 12, 8, Mux::Vpu)
    }, // vpu
    gen(21, 0x038, 4, 8, Mux::Vpu),  // v3d
    gen(22, 0x030, 4, 8, Mux::Vpu),  // isp
    gen(23, 0x028, 4, 8, Mux::Vpu),  // h264
    gen(24, 0x0f8, 4, 0, Mux::Per),  // vec
    gen(25, 0x088, 4, 8, Mux::Per),  // hsm
    gen(26, 0x1a8, 6, 0, Mux::Vpu),  // sdram (CM_SDCCTL)
    gen(27, 0x0e0, 5, 0, Mux::Osc),  // tsens
    gen(28, 0x1c0, 4, 8, Mux::Per),  // emmc
    GenDesc {
        mash: true,
        ..gen(30, 0x0a0, 12, 12, Mux::Per)
    }, // pwm
    GenDesc {
        mash: true,
        ..gen(31, 0x098, 12, 12, Mux::Pcm)
    }, // pcm
    gen(36, 0x1b8, 4, 0, Mux::Per),  // aveo
    gen(37, 0x168, 5, 0, Mux::Per),  // dft
    GenDesc {
        mash: true,
        ..gen(38, 0x070, 12, 12, Mux::Per)
    }, // gp0
    GenDesc {
        mash: true,
        critical: true,
        ..gen(39, 0x078, 12, 12, Mux::Per)
    }, // gp1
    GenDesc {
        critical: true,
        ..gen(40, 0x080, 12, 12, Mux::Per)
    }, // gp2
    GenDesc {
        mash: true,
        ..gen(41, 0x0a8, 12, 12, Mux::Per)
    }, // slim
    gen(42, 0x0b0, 4, 8, Mux::Per),  // smi
    gen(43, 0x0c8, 6, 0, Mux::Osc),  // tec
    gen(44, 0x068, 4, 8, Mux::Per),  // dpi
    gen(45, 0x040, 4, 8, Mux::Per),  // cam0
    gen(46, 0x048, 4, 8, Mux::Per),  // cam1
    gen(47, 0x058, 4, 8, Mux::Per),  // dsi0e
    gen(48, 0x158, 4, 8, Mux::Per),  // dsi1e
    gen(49, 0x060, 0, 0, Mux::Dsi),  // dsi0p
    gen(50, 0x160, 0, 0, Mux::Dsi),  // dsi1p
    GenDesc {
        bcm2711_only: true,
        ..gen(51, 0x1d0, 4, 8, Mux::Per)
    }, // emmc2
];

/// `CM_PERIICTL`: the `peri_image` gate off the VPU clock.
const CM_PERIICTL: usize = 0x020;

// ── Provider ──────────────────────────────────────────────────────

/// The CPRMAN clock provider. `osc_hz` is the tree-stated
/// oscillator rate (`None` when the tree did not state one:
/// every rate that derives from it is then `RateUnknown`,
/// never a default).
pub struct CprmanProvider<T: CprmanIo> {
    io: T,
    soc: Soc,
    osc_hz: Option<u64>,
    /// Serialises register read-modify-write, as Linux's
    /// `regs_lock` does.
    lock: IrqSafeSpinLock<()>,
}

impl<T: CprmanIo> core::fmt::Debug for CprmanProvider<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CprmanProvider")
            .field("soc", &self.soc)
            .field("osc_hz", &self.osc_hz)
            .finish_non_exhaustive()
    }
}

impl<T: CprmanIo> CprmanProvider<T> {
    pub fn new(io: T, soc: Soc, osc_hz: Option<u64>) -> Self {
        Self {
            io,
            soc,
            osc_hz: osc_hz.filter(|&hz| hz != 0),
            lock: IrqSafeSpinLock::new(()),
        }
    }

    /// The underlying register access (fixture models read
    /// their logs back through this).
    pub fn io(&self) -> &T {
        &self.io
    }

    fn read(&self, off: usize) -> u32 {
        self.io.read32(off)
    }

    /// `cprman_write`: every write carries the password.
    fn write(&self, off: usize, val: u32) {
        self.io.write32(off, CM_PASSWORD | (val & !CM_PASSWORD));
    }

    fn pll(&self, id: u32) -> Result<&'static PllDesc, ClockError> {
        let desc = PLLS
            .iter()
            .find(|d| d.id == id)
            .ok_or(ClockError::InvalidSpecifier)?;
        if desc.bcm2835_only && self.soc == Soc::Bcm2711 {
            return Err(ClockError::InvalidSpecifier);
        }
        Ok(desc)
    }

    fn channel(&self, id: u32) -> Result<&'static ChannelDesc, ClockError> {
        let desc = CHANNELS
            .iter()
            .find(|d| d.id == id)
            .ok_or(ClockError::InvalidSpecifier)?;
        // A PLLH channel on BCM2711 is as invalid as the PLL.
        self.pll(desc.pll)?;
        Ok(desc)
    }

    fn generator(&self, id: u32) -> Result<&'static GenDesc, ClockError> {
        let desc = GENERATORS
            .iter()
            .find(|d| d.id == id)
            .ok_or(ClockError::InvalidSpecifier)?;
        if desc.bcm2711_only && self.soc == Soc::Bcm2835 {
            return Err(ClockError::InvalidSpecifier);
        }
        Ok(desc)
    }

    /// Linux `bcm2835_pll_get_rate`: oscillator scaled by
    /// `(ndiv + fdiv/2^20) / pdiv`, predivider doubling on
    /// BCM2835 only.
    fn pll_rate(&self, desc: &PllDesc) -> Result<u64, ClockError> {
        let osc = self.osc_hz.ok_or(ClockError::RateUnknown)?;
        let a2w = self.read(desc.a2w_ctrl);
        let mut ndiv = u64::from(a2w & 0x3ff);
        let pdiv = u64::from((a2w >> 12) & 0x7);
        let mut fdiv = u64::from(self.read(desc.frac) & ((1 << 20) - 1));
        if pdiv == 0 {
            return Err(ClockError::RateUnknown);
        }
        let prediv_mask = if self.soc == Soc::Bcm2711 {
            0
        } else {
            desc.fb_prediv_mask
        };
        if self.read(desc.ana0 + 4) & prediv_mask != 0 {
            ndiv *= 2;
            fdiv *= 2;
        }
        let rate = (osc
            .checked_mul((ndiv << 20) + fdiv)
            .ok_or(ClockError::Hardware)?
            / pdiv)
            >> 20;
        if rate == 0 {
            return Err(ClockError::RateUnknown);
        }
        Ok(rate)
    }

    /// A PLL channel's rate: PLL rate over the 8-bit channel
    /// divider (field 0 is 256, `CLK_DIVIDER_MAX_AT_ZERO`),
    /// then the fixed divider.
    fn channel_rate(&self, desc: &ChannelDesc) -> Result<u64, ClockError> {
        let pll = self.pll(desc.pll)?;
        let parent = self.pll_rate(pll)?;
        let field = u64::from(self.read(desc.a2w_reg) & 0xff);
        let div = if field == 0 { 256 } else { field };
        let rate = parent / div / u64::from(desc.fixed_divider);
        if rate == 0 {
            return Err(ClockError::RateUnknown);
        }
        Ok(rate)
    }

    /// The rate of the parent a generator's mux currently
    /// selects. Parents with no statable rate are
    /// `RateUnknown`, as documented at the module level.
    fn parent_rate(&self, desc: &GenDesc) -> Result<u64, ClockError> {
        let src = self.read(desc.ctl) & CM_SRC_MASK;
        // Channel ids by mux index, Linux's parent arrays.
        // Index 1 is the oscillator in every mux.
        let channel = match (desc.mux, src) {
            (_, 1) => return self.osc_hz.ok_or(ClockError::RateUnknown),
            (Mux::Per, 4) => 6,  // plla_per
            (Mux::Per, 5) => 11, // pllc_per
            (Mux::Per, 6) => 13, // plld_per
            (Mux::Per, 7) => 15, // pllh_aux
            (Mux::Vpu, 4) => 5,  // plla_core
            (Mux::Vpu, 5) => 8,  // pllc_core0
            (Mux::Vpu, 6) => 12, // plld_core
            (Mux::Vpu, 7) => 15, // pllh_aux
            (Mux::Vpu, 8) => 9,  // pllc_core1
            (Mux::Vpu, 9) => 10, // pllc_core2
            (Mux::Pcm, 6) => 13, // plld_per, PCM's only PLL parent
            _ => return Err(ClockError::RateUnknown),
        };
        // PLLH on BCM2711: the channel lookup refuses, and a
        // rate we cannot state is RateUnknown, not a specifier
        // error — the consumer's specifier was fine.
        let chan = self.channel(channel).map_err(|_| ClockError::RateUnknown)?;
        self.channel_rate(chan)
    }

    /// Linux `bcm2835_clock_rate_from_divisor`.
    fn rate_from_divisor(desc: &GenDesc, parent: u64, div: u32) -> Result<u64, ClockError> {
        if desc.int_bits == 0 && desc.frac_bits == 0 {
            return Ok(parent);
        }
        let div = (div >> (CM_DIV_FRAC_BITS - desc.frac_bits))
            & ((1u32 << (desc.int_bits + desc.frac_bits)) - 1);
        if div == 0 {
            return Err(ClockError::RateUnknown);
        }
        let rate = (parent << desc.frac_bits) / u64::from(div);
        if rate == 0 {
            return Err(ClockError::RateUnknown);
        }
        Ok(rate)
    }

    /// Linux `bcm2835_round_rate` (the UART clock's
    /// `round_up`): a rate within 0.1% below a round decimal
    /// value is reported as that value.
    fn round_rate_up(rate: u64) -> u64 {
        let limit = rate / 100_000;
        let mut scaler = 1u64;
        while scaler < limit {
            scaler *= 10;
        }
        if rate.div_ceil(scaler) % 1000 == 0 {
            rate.div_ceil(scaler) * scaler
        } else {
            rate
        }
    }

    fn generator_rate(&self, desc: &GenDesc) -> Result<u64, ClockError> {
        let parent = self.parent_rate(desc)?;
        if desc.int_bits == 0 && desc.frac_bits == 0 {
            return Ok(parent);
        }
        let rate = Self::rate_from_divisor(desc, parent, self.read(desc.div))?;
        Ok(if desc.round_up {
            Self::round_rate_up(rate)
        } else {
            rate
        })
    }

    /// Linux `bcm2835_clock_choose_div`: the 12.12 divider
    /// field for `rate` off `parent`, clamped per clock kind.
    fn choose_div(desc: &GenDesc, rate: u64, parent: u64) -> u32 {
        let unused_frac_mask = ((1u32 << (CM_DIV_FRAC_BITS - desc.frac_bits)) - 1) >> 1;
        let mut div = ((parent << CM_DIV_FRAC_BITS) / rate.max(1)) as u32;
        div &= !unused_frac_mask;
        let (mindiv, maxdiv) = if desc.mash {
            (
                2 << CM_DIV_FRAC_BITS,
                ((1u32 << desc.int_bits) - 1) << CM_DIV_FRAC_BITS,
            )
        } else {
            let top = desc.int_bits + CM_DIV_FRAC_BITS;
            let bottom = CM_DIV_FRAC_BITS - desc.frac_bits;
            (
                1 << CM_DIV_FRAC_BITS,
                ((1u32 << top) - 1) & (!0u32 << bottom),
            )
        };
        div.clamp(mindiv, maxdiv)
    }

    fn spec_id(specifier: &[u32]) -> Result<u32, ClockError> {
        specifier
            .first()
            .copied()
            .ok_or(ClockError::InvalidSpecifier)
    }
}

impl<T: CprmanIo> narf_clk::ClockProvider for CprmanProvider<T> {
    fn rate(&self, specifier: &[u32]) -> Result<u64, ClockError> {
        let id = Self::spec_id(specifier)?;
        if let Ok(desc) = self.pll(id) {
            return self.pll_rate(desc);
        }
        if let Ok(desc) = self.channel(id) {
            return self.channel_rate(desc);
        }
        if id == id::PERI_IMAGE {
            // A gate off the VPU clock: its rate is the VPU's.
            return self.generator_rate(self.generator(id::VPU)?);
        }
        self.generator_rate(self.generator(id)?)
    }

    fn set_rate(&self, specifier: &[u32], rate_hz: u64) -> Result<u64, ClockError> {
        let id = Self::spec_id(specifier)?;
        // PLLs, channels and the gate: firmware-owned or
        // rate-less; refused, as documented.
        let desc = self.generator(id).map_err(|_| ClockError::Unsupported)?;
        if rate_hz == 0 || (desc.int_bits == 0 && desc.frac_bits == 0) {
            return Err(ClockError::Unsupported);
        }
        let _guard = self.lock.lock();
        // Linux gates the clock through the framework before
        // reprogramming the divider; without that dance, an
        // enabled generator (the VPU clock excepted — it has
        // no enable bit) is refused rather than glitched.
        if id != id::VPU && self.read(desc.ctl) & CM_ENABLE != 0 {
            return Err(ClockError::Unsupported);
        }
        let parent = self.parent_rate(desc)?;
        let div = Self::choose_div(desc, rate_hz, parent);
        let ctl = self.read(desc.ctl) & !CM_FRAC;
        let ctl = if div & CM_DIV_FRAC_MASK != 0 {
            ctl | CM_FRAC
        } else {
            ctl
        };
        self.write(desc.ctl, ctl);
        self.write(desc.div, div);
        Self::rate_from_divisor(desc, parent, div)
    }

    fn round_rate(&self, specifier: &[u32], rate_hz: u64) -> Result<u64, ClockError> {
        let id = Self::spec_id(specifier)?;
        let desc = self.generator(id).map_err(|_| ClockError::Unsupported)?;
        if rate_hz == 0 || (desc.int_bits == 0 && desc.frac_bits == 0) {
            return self.rate(specifier);
        }
        let parent = self.parent_rate(desc)?;
        let div = Self::choose_div(desc, rate_hz, parent);
        Self::rate_from_divisor(desc, parent, div)
    }

    fn prepare(&self, specifier: &[u32]) -> Result<(), ClockError> {
        let id = Self::spec_id(specifier)?;
        if self.pll(id).is_ok() {
            // The firmware keeps the PLLs running; preparing
            // one here neither powers it up nor (in
            // unprepare) down. Linux's pll_on/off sequence is
            // a hardware-validation question, not a default.
            return Ok(());
        }
        if let Ok(desc) = self.channel(id) {
            let _guard = self.lock.lock();
            // Linux divider_on: clear channel-disable, then
            // clear hold.
            let a2w = self.read(desc.a2w_reg) & !(1 << 8);
            self.write(desc.a2w_reg, a2w);
            let cm = self.read(desc.cm_reg) & !desc.hold_mask;
            self.write(desc.cm_reg, cm);
            return Ok(());
        }
        if id == id::PERI_IMAGE {
            return Ok(()); // The gate bit is enable's, as in Linux.
        }
        let desc = self.generator(id)?;
        if id == id::VPU {
            return Ok(()); // No enable bit; always running.
        }
        let _guard = self.lock.lock();
        // Linux clock_on.
        let ctl = self.read(desc.ctl) | CM_ENABLE | CM_GATE;
        self.write(desc.ctl, ctl);
        Ok(())
    }

    fn unprepare(&self, specifier: &[u32]) {
        let Ok(id) = Self::spec_id(specifier) else {
            return;
        };
        if let Ok(desc) = self.channel(id) {
            if desc.critical {
                return;
            }
            let _guard = self.lock.lock();
            // Linux divider_off: hold, then channel-disable.
            let cm = (self.read(desc.cm_reg) & !desc.load_mask) | desc.hold_mask;
            self.write(desc.cm_reg, cm);
            let a2w = self.read(desc.a2w_reg) | (1 << 8);
            self.write(desc.a2w_reg, a2w);
            return;
        }
        if id == id::PERI_IMAGE || id == id::VPU {
            return;
        }
        let Ok(desc) = self.generator(id) else {
            return; // PLLs and unknown ids: nothing to gate.
        };
        if desc.critical {
            return;
        }
        {
            let _guard = self.lock.lock();
            // Linux clock_off.
            let ctl = self.read(desc.ctl) & !CM_ENABLE;
            self.write(desc.ctl, ctl);
        }
        // BUSY stays high until the divider completes its
        // cycle; wait it out, bounded (see BUSY_POLLS).
        for _ in 0..BUSY_POLLS {
            if self.read(desc.ctl) & CM_BUSY == 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    fn enable(&self, specifier: &[u32]) -> Result<(), ClockError> {
        let id = Self::spec_id(specifier)?;
        if id == id::PERI_IMAGE {
            let _guard = self.lock.lock();
            let ctl = self.read(CM_PERIICTL) | CM_GATE;
            self.write(CM_PERIICTL, ctl);
            return Ok(());
        }
        // Everything else gates in prepare, as in Linux
        // (its clock ops have no enable). Validate the id so
        // a bogus specifier still fails here.
        self.rate(specifier).map(|_| ()).or_else(|e| match e {
            ClockError::InvalidSpecifier => Err(e),
            _ => Ok(()),
        })
    }

    fn disable(&self, specifier: &[u32]) {
        if Self::spec_id(specifier) == Ok(id::PERI_IMAGE) {
            let _guard = self.lock.lock();
            let ctl = self.read(CM_PERIICTL) & !CM_GATE;
            self.write(CM_PERIICTL, ctl);
        }
    }
}

// ── Devicetree discovery and probe ────────────────────────────────

/// One parsed DT CPRMAN node, `reg` translated through
/// ancestor `ranges` (Pi 4: `cprman@7e101000` under `/soc` →
/// `0xfe101000`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtCprman {
    /// Full node path, e.g. `/soc/cprman@7e101000`.
    pub path: String,
    /// Translated register base.
    pub reg: u64,
    /// Register window size.
    pub reg_size: u64,
    /// The node's phandle: the provider registry key every
    /// consumer's `clocks` entry names.
    pub phandle: u32,
    /// Which SoC table the compatible selects.
    pub soc: Soc,
    /// The oscillator parent specifier (`clocks` first entry:
    /// phandle + cells), when the node declares one.
    pub osc: Option<(u32, Vec<u32>)>,
}

/// Why DT discovery declined.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    /// No enabled CPRMAN node.
    NotFound,
    /// `reg` missing, untranslatable, or smaller than the
    /// binding's window.
    BadReg,
    /// `#clock-cells` missing or not 1 (the binding's const).
    BadClockCells,
    /// No `phandle`: consumers could never name this provider.
    NoPhandle,
}

/// Find and parse the enabled CPRMAN node of `blob`. The
/// first enabled node wins, as in Linux (one CPRMAN per SoC).
pub fn find_dt(blob: &[u8]) -> Result<DtCprman, DtError> {
    let mut found: Option<Result<DtCprman, DtError>> = None;
    fdt::walk_with_translation(blob, |path, props, cells, translator| {
        if found.is_some() || fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let mut soc = None;
        let mut reg = None;
        let mut clock_cells = None;
        let mut clocks = None;
        for (name, value) in props {
            match name {
                "compatible" => {
                    if fdt::compatible_matches(value, COMPATIBLE_BCM2711) {
                        soc = Some(Soc::Bcm2711);
                    } else if fdt::compatible_matches(value, COMPATIBLE_BCM2835) {
                        soc = Some(Soc::Bcm2835);
                    }
                }
                "reg" => reg = translator.translate_reg(cells, value, 0),
                "#clock-cells" => {
                    clock_cells = value
                        .get(..4)
                        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
                }
                "clocks" => clocks = Some(Vec::from(value)),
                _ => {}
            }
        }
        let Some(soc) = soc else {
            return;
        };
        let mut full = String::new();
        for i in 0..path.depth() as usize {
            full.push('/');
            full.push_str(path.segment(i).unwrap_or(""));
        }
        // The oscillator is the first `clocks` entry (Linux's
        // parent order: xosc, then the DSI PHY clocks).
        let osc = clocks.and_then(|raw| {
            narf_clk::parse_dt_clocks(&raw, None, |phandle| {
                narf_clk::dt_provider_cells(blob, phandle).or(Some(0))
            })
            .ok()
            .and_then(|specs| specs.into_iter().next())
            .map(|spec| (spec.phandle, spec.cells))
        });
        found = Some(parse_dt_node(
            full,
            reg,
            clock_cells,
            fdt::prop_phandle(props),
            soc,
            osc,
        ));
    });
    found.ok_or(DtError::NotFound)?
}

fn parse_dt_node(
    path: String,
    reg: Option<(u64, u64)>,
    clock_cells: Option<u32>,
    phandle: Option<u32>,
    soc: Soc,
    osc: Option<(u32, Vec<u32>)>,
) -> Result<DtCprman, DtError> {
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= REG_WINDOW)
        .ok_or(DtError::BadReg)?;
    if clock_cells != Some(1) {
        return Err(DtError::BadClockCells);
    }
    let phandle = phandle.ok_or(DtError::NoPhandle)?;
    Ok(DtCprman {
        path,
        reg,
        reg_size,
        phandle,
        soc,
        osc,
    })
}

static BOUND: IrqSafeSpinLock<Option<DtCprman>> = IrqSafeSpinLock::new(None);

/// Whether a CPRMAN provider is bound.
pub fn bound() -> bool {
    BOUND.lock().is_some()
}

/// The bound node's DT description, once probed.
pub fn dt_info() -> Option<DtCprman> {
    BOUND.lock().clone()
}

/// Register the DT match. The Stage::Device `probe_all_dt`
/// walk binds the enabled node in tree order — the CPRMAN
/// node sits ahead of its consumers in the BCM283x/BCM2711
/// trees, so PL011/I2C/SPI/SDHCI resolutions find the
/// provider registered. On a tree without one (every x86_64
/// boot, QEMU `virt`) nothing binds.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm2835-cprman",
        compatible: &[COMPATIBLE_BCM2835, COMPATIBLE_BCM2711],
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = find_dt(blob).map_err(|e| match e {
        DtError::NotFound => narf_bus::ProbeError::NotForThisDriver,
        _ => narf_bus::ProbeError::BadDevice,
    })?;
    if node.path != path {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    if BOUND.lock().is_some() {
        return Ok(());
    }
    // The oscillator rate is whatever the tree states: register
    // the fixed clocks first, then resolve the CPRMAN's parent.
    // An unstated oscillator leaves osc_hz None (RateUnknown),
    // it does not block registration — gating still works.
    narf_clk::register_dt_fixed_clocks(blob);
    let osc_hz = node
        .osc
        .as_ref()
        .and_then(|(phandle, cells)| narf_clk::lookup(*phandle, cells).ok())
        .and_then(|clock| clock.rate().ok());
    // SAFETY: the DT node is this driver's exclusive claim (the bus
    // DT-match registry binds a node at most once) and `reg` is the
    // firmware-described register window, at least the binding's
    // 0x2000 bytes.
    let region = unsafe {
        narf_memory::ioremap::ioremap(
            node.reg,
            node.reg_size,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let provider = CprmanProvider::new(
        Mmio {
            va: region.va() as usize,
        },
        node.soc,
        osc_hz,
    );
    let _ = writeln!(
        narf_console::Writer,
        "  bcm2835-cprman {}: bound at {:#x}, osc {}",
        node.path,
        node.reg,
        match osc_hz {
            Some(hz) => alloc::format!("{hz} Hz"),
            None => String::from("unstated"),
        },
    );
    narf_clk::register_provider(node.phandle, Arc::new(provider));
    *BOUND.lock() = Some(node);
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "bcm2835_cprman_tests.rs"]
mod tests;
