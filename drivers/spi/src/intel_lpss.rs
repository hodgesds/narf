// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2016 - 2022, Intel Corporation
// Linux sources for portions of this file:
// - drivers/spi/spi-intel-pci.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/spi/spi-intel-pci.c
//   Original authors: Intel Corporation
// - drivers/spi/spi-pxa2xx.c (GPL-2.0-or-later): lpss_platforms,
//   lpss_ssp_setup, lpss_ssp_select_cs, lpss_ssp_cs_control,
//   ssp_get_clk_div, pxa2xx_spi_fw_translate_cs.
//   Copyright (C) 2005 Stephen Street / StreetFire Sound Labs
//   Copyright (C) 2013, 2021 Intel Corporation
// - drivers/acpi/x86/lpss.c (GPL-2.0-only): acpi_lpss_suspend and
//   acpi_lpss_resume.
//   Copyright (C) 2013, Intel Corporation
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/spi/spi-pxa2xx.c
// Modified for NARF. Attribution updated 2026-12-22.

//! Intel LPSS SPI controller — SSP / DW APB SSI core.
//!
//! # Hardware coverage
//!
//! This driver targets the Intel PCH/PCU SPI flash controller and the
//! LPSS SSP SPI controller as found on:
//!
//! - Skylake:    8086:9DA4 (PCH SPI flash, CNL-type)
//! - Tiger Lake: 8086:A0A4 (PCH SPI flash, CNL-type)
//! - Alder Lake: 8086:7AA4 (PCH SPI flash, CNL-type)
//! - Raptor Lake: 8086:51A4
//! - Lynx Point LPSS SSP: 8086:9C65/9C66 (Haswell platform)
//! - Sunrise Point LPSS: 8086:9D24 (Skylake platform)
//!
//! The PCI device table is derived from Linux `drivers/spi/spi-intel-pci.c`
//! and `drivers/spi/spi-pxa2xx-pci.c`.
//!
//! # Register map source
//!
//! Linux `drivers/spi/spi-intel-pci.c` (GPL-2.0-or-later):
//!   https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/spi/spi-intel-pci.c
//!
//! Linux `drivers/spi/spi-pxa2xx.c` (GPL-2.0-or-later, SSP register map):
//!   https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/spi/spi-pxa2xx.c
//!
//! # SSP register layout (32-bit MMIO at BAR0)
//!
//! From spi-pxa2xx.h / spi-pxa2xx.c:
//!
//! ```text
//! 0x00  SSCR0  — control register 0 (DSS, FRF, SSE, SCR, EDSS, NCS, FRDC)
//! 0x04  SSCR1  — control register 1 (TINTE, PINTE, IFS, STRF, EFWR, RFT, TFT,
//!                MWDS, SPH, SPO, LBM, RWOT, TRAIL, SFRMDIR, SCLKDIR, ECRA/B,
//!                SCFR, TTELP, TTE)
//! 0x08  SSSR   — status register (TNF, RNE, BSY, TFS, RFS, ROR, TUR, PINT,
//!                TINT, EOC, TFL, RFL, CSS, BCE)
//! 0x10  SSDR   — data register (FIFO read/write port)
//! 0x28  SSTO   — timeout register
//! 0x2C  SSPSP  — programmable serial protocol register
//! 0x30  SSTSA  — TX time slot active
//! 0x34  SSRSA  — RX time slot active
//! 0x38  SSTSS  — time slot status
//! 0x3C  SSACD  — audio clock divider
//! 0x40  SSACDD — audio clock dithering divider
//! 0x44  SSITF  — TX FIFO level (LPSS only)
//! 0x48  SSIRF  — RX FIFO level (LPSS only)
//! ```
//!
//! LPSS private registers (at the offset of [`LpssVariant::priv_offset`]):
//!
//! ```text
//! LPSS_PRIV_CLOCK_GATE  0x38  — clock gate control [1:0]: 0x3=force-on, 0x0=off
//! LPSS_CS_CONTROL       0x18  — chip select control: SW_MODE [0], CS_HIGH [1],
//!                               output select [2] (Braswell)
//! ```
//!
//! # Stage-1 Status
//!
//! Full PIO data path implemented. `transfer()` and `transfer_full_duplex()`
//! use the SSP FIFO with busy-wait polling on TNF/RNE. `set_mode()`,
//! `set_freq()`, and `set_cs()` are fully functional.
//!
//! Deferred: DMA mode, slave mode, SoundWire-over-SPI.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_bus::MmioRegion;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::acpi_device_pm::{acpi_dev_resume, acpi_dev_suspend};
use narf_power::device_pm::{DevicePmError, DevicePmOps};
use narf_power::lpss_iosf;

use crate::{SpiBus, SpiError, SpiMode};

// ── PCI device table ───────────────────────────────────────────────

pub const INTEL_PCI_VENDOR: u16 = 0x8086;

pub const INTEL_LPSS_SPI_PCI_DEVICES: &[(u16, &str)] = &[
    (0x9D24, "Skylake-LP PCH SPI"),
    (0x9DA4, "Skylake/Kaby Lake PCH-LP SPI"),
    (0xA0A4, "Tiger Lake PCH SPI"),
    (0x7AA4, "Alder Lake PCH SPI"),
    (0x51A4, "Raptor Lake PCH SPI"),
    (0x7E23, "Meteor Lake PCH SPI"),
    (0x02A4, "Ice Lake PCH SPI"),
    (0x34A4, "Ice Lake PCH SPI"),
    (0x06A4, "Comet Lake PCH SPI"),
    (0x19E0, "Apollo Lake SPI"),
    (0x31A4, "Gemini Lake SPI"),
    (0x9C65, "Lynx Point LPSS SSP0"),
    (0x9C66, "Lynx Point LPSS SSP1"),
    (0x9CE5, "Wildcat Point LPSS SSP0"),
    (0x9CE6, "Wildcat Point LPSS SSP1"),
];

// ── ACPI HIDs ──────────────────────────────────────────────────────

const INTEL_LPSS_SPI_ACPI_HIDS: &[&str] = &[
    "80860F0E", "8086228E", "INT33C0", "INT33C1", "INT3430", "INT3431",
];

// ── SSP register offsets ───────────────────────────────────────────

const SSCR0: u64 = 0x00;
const SSCR1: u64 = 0x04;
const SSSR: u64 = 0x08;
const SSDR: u64 = 0x10;

// ── LPSS Private Registers ─────────────────────────────────────────
//
// Offsets from the variant's private register block (`lpss_platforms`).
const LPSS_PRIV_CLOCK_GATE: u64 = 0x38;
const LPSS_CS_CONTROL: u64 = 0x18;
/// `LPSS_PRV_REG_COUNT` (drivers/acpi/x86/lpss.c): the private registers that
/// a sleep loses.
const LPSS_PRV_REG_COUNT: usize = 9;

/// `enum pxa_ssp_type`, for the variants ACPI describes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LpssVariant {
    /// `LPSS_LPT_SSP`: Lynx Point and Wildcat Point.
    Lpt,
    /// `LPSS_BYT_SSP`: Bay Trail.
    Byt,
    /// `LPSS_BSW_SSP`: Braswell and Cherry Trail.
    Bsw,
}

impl LpssVariant {
    /// `pxa2xx_spi_acpi_match`.
    pub fn from_hid(hid: &str) -> Option<Self> {
        match hid {
            "INT33C0" | "INT33C1" | "INT3430" | "INT3431" => Some(Self::Lpt),
            "80860F0E" => Some(Self::Byt),
            "8086228E" => Some(Self::Bsw),
            _ => None,
        }
    }

    /// `lpss_config.offset`.
    fn priv_offset(self) -> u64 {
        match self {
            Self::Lpt => 0x800,
            Self::Byt | Self::Bsw => 0x400,
        }
    }

    /// `(cs_sel_mask, cs_sel_shift)`: only Braswell selects an output.
    fn cs_select(self) -> (u32, u32) {
        match self {
            Self::Bsw => (1 << 2, 2),
            Self::Lpt | Self::Byt => (0, 0),
        }
    }
}

// ── SSCR0 bit definitions ──────────────────────────────────────────
const SSCR0_SSE: u32 = 1 << 7; // SSP enable
const SSCR0_FRF_SPI: u32 = 0b00 << 4; // Motorola SPI frame format
const SSCR0_DSS_8BIT: u32 = 0b0111; // Data size select: 8 bits
const SSCR0_SCR_MASK: u32 = 0x000F_FF00; // Serial Clock Rate, 12 bits

/// The SSP input clock, assumed: no clock provider describes it. Also the
/// fastest bit rate.
const LPSS_CLK: u32 = 100_000_000;

// ── SSCR1 bit definitions ──────────────────────────────────────────
const SSCR1_SPO: u32 = 1 << 3; // Clock polarity
const SSCR1_SPH: u32 = 1 << 4; // Clock phase (CPHA)

// ── SSSR bit definitions ───────────────────────────────────────────
const SSSR_TNF: u32 = 1 << 2; // TX FIFO not full
const SSSR_RNE: u32 = 1 << 3; // RX FIFO not empty
const SSSR_BSY: u32 = 1 << 4; // SSP busy

// ── CS_CONTROL bit definitions ─────────────────────────────────────
const CS_CONTROL_SW_MODE: u32 = 1 << 0;
const CS_CONTROL_CS_HIGH: u32 = 1 << 1;

// ── FIFO parameters ────────────────────────────────────────────────
pub const INTEL_SSP_FIFO_DEPTH: usize = 16;

// ── Busy-wait budget ───────────────────────────────────────────────
const BUSY_WAIT_POLLS: u32 = 1_000_000;

// ── Driver struct ──────────────────────────────────────────────────

/// One Intel LPSS SPI controller instance.
pub struct IntelLpssSpi {
    name: String,
    regs: MmioRegion,
    variant: LpssVariant,
    mode: AtomicU32,
    cs: AtomicU32,
    speed_hz: AtomicU32,
    /// `SPI_CONTROLLER_SUSPENDED`.
    suspended: AtomicBool,
    /// `prv_reg_ctx`.
    private: IrqSafeSpinLock<[u32; LPSS_PRV_REG_COUNT]>,
}

impl core::fmt::Debug for IntelLpssSpi {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IntelLpssSpi")
            .field("name", &self.name)
            .field("regs", &self.regs)
            .finish()
    }
}

impl IntelLpssSpi {
    pub fn new(name: String, regs: MmioRegion, variant: LpssVariant) -> Self {
        Self {
            name,
            regs,
            variant,
            mode: AtomicU32::new(SpiMode::Mode0 as u32),
            cs: AtomicU32::new(0),
            speed_hz: AtomicU32::new(50_000_000),
            suspended: AtomicBool::new(false),
            private: IrqSafeSpinLock::new([0; LPSS_PRV_REG_COUNT]),
        }
    }

    #[inline]
    unsafe fn read32(&self, off: u64) -> u32 {
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe { self.regs.read32(off) }
    }

    #[inline]
    unsafe fn write32(&self, off: u64, val: u32) {
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe { self.regs.write32(off, val) }
    }

    unsafe fn enable_ssp(&self) {
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let cr0 = unsafe { self.read32(SSCR0) };
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe { self.write32(SSCR0, cr0 | SSCR0_SSE) };
    }

    unsafe fn disable_ssp(&self) {
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let cr0 = unsafe { self.read32(SSCR0) };
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe { self.write32(SSCR0, cr0 & !SSCR0_SSE) };
    }

    unsafe fn apply_mode_bits(&self) {
        let mode = self.mode.load(Ordering::Relaxed);
        let cpol = (mode & 0b10) != 0;
        let cpha = (mode & 0b01) != 0;
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let cr1 = unsafe { self.read32(SSCR1) };
        let mut new = cr1 & !(SSCR1_SPO | SSCR1_SPH);
        if cpol {
            new |= SSCR1_SPO;
        }
        if cpha {
            new |= SSCR1_SPH;
        }
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe { self.write32(SSCR1, new) };
    }

    /// Initialize the SSP for 8-bit SPI master mode.
    pub fn init(&self) -> Result<(), SpiError> {
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            // Force-on LPSS clock gate
            if self.variant == LpssVariant::Lpt {
                self.write_priv(LPSS_PRIV_CLOCK_GATE, 0x3);
            }
            // lpss_ssp_setup(): software drives chip select, high.
            let value = CS_CONTROL_SW_MODE | CS_CONTROL_CS_HIGH;
            self.update_priv(LPSS_CS_CONTROL, value, value);

            self.disable_ssp();
            self.write32(SSCR0, SSCR0_FRF_SPI | SSCR0_DSS_8BIT);
            self.apply_mode_bits();
            self.enable_ssp();
        }
        Ok(())
    }

    /// Write a private register, if the window reaches it.
    ///
    /// # Safety
    /// As [`Self::write32`].
    unsafe fn write_priv(&self, reg: u64, val: u32) {
        let off = self.variant.priv_offset() + reg;
        if self.regs.contains(off, 4) {
            // SAFETY: bounds checked above; the caller serialises.
            unsafe { self.write32(off, val) };
        }
    }

    /// `__lpss_ssp_update_priv`. Returns whether the register changed.
    ///
    /// # Safety
    /// As [`Self::write32`].
    unsafe fn update_priv(&self, reg: u64, mask: u32, val: u32) -> bool {
        let off = self.variant.priv_offset() + reg;
        if !self.regs.contains(off, 4) {
            return false;
        }
        // SAFETY: bounds checked above; the caller serialises.
        unsafe {
            let old = self.read32(off);
            let new = (old & !mask) | (val & mask);
            if new != old {
                self.write32(off, new);
            }
            new != old
        }
    }

    /// `lpss_ssp_cs_control`: drive chip select low (`assert`) or high.
    fn cs_control(&self, assert: bool) {
        // SAFETY: the caller holds the bus.
        unsafe {
            if assert {
                let (mask, shift) = self.variant.cs_select();
                let cs = self.cs.load(Ordering::Relaxed);
                if mask != 0 && self.update_priv(LPSS_CS_CONTROL, mask, cs << shift) {
                    // The output select latches after two clocks; changing
                    // the level sooner glitches the previous output.
                    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(
                        1_000_000_000 / u64::from(LPSS_CLK / 2),
                    ));
                }
            }
            let level = if assert { 0 } else { CS_CONTROL_CS_HIGH };
            self.update_priv(LPSS_CS_CONTROL, CS_CONTROL_CS_HIGH, level);
        }
    }

    /// Clock `len` bytes with chip select low throughout.
    fn message(&self, tx: &[u8], rx: &mut [u8], len: usize) -> Result<(), SpiError> {
        if len == 0 {
            return Ok(());
        }
        self.check_running()?;
        self.cs_control(true);
        let done = self.clock_bytes(tx, rx, len);
        self.cs_control(false);
        done
    }

    fn clock_bytes(&self, tx: &[u8], rx: &mut [u8], len: usize) -> Result<(), SpiError> {
        for i in 0..len {
            // TX
            self.busy_wait_status(SSSR_TNF, SSSR_TNF)?;
            let b = tx.get(i).copied().unwrap_or(0);
            // SAFETY: Valid MMIO bounds or trusted driver environment
            unsafe { self.write32(SSDR, b as u32) };

            // RX
            self.busy_wait_status(SSSR_RNE, SSSR_RNE)?;
            // SAFETY: Valid MMIO bounds or trusted driver environment
            let b = unsafe { self.read32(SSDR) } as u8;
            if let Some(slot) = rx.get_mut(i) {
                *slot = b;
            }
        }
        self.busy_wait_not_busy()
    }

    fn check_running(&self) -> Result<(), SpiError> {
        if self.suspended.load(Ordering::Acquire) {
            return Err(SpiError::Suspended);
        }
        Ok(())
    }

    /// The registers that the window reaches of the private block that a sleep
    /// loses.
    fn private_registers(&self) -> impl Iterator<Item = u64> {
        let regs = self.regs;
        (self.variant.priv_offset()..)
            .step_by(4)
            .take(LPSS_PRV_REG_COUNT)
            .filter(move |&off| regs.contains(off, 4))
    }

    fn busy_wait_status(&self, mask: u32, want: u32) -> Result<(), SpiError> {
        for _ in 0..BUSY_WAIT_POLLS {
            // SAFETY: Valid MMIO bounds or trusted driver environment
            if (unsafe { self.read32(SSSR) } & mask) == want {
                return Ok(());
            }
        }
        Err(SpiError::Timeout)
    }

    fn busy_wait_not_busy(&self) -> Result<(), SpiError> {
        self.busy_wait_status(SSSR_BSY, 0)
    }
}

impl SpiBus for IntelLpssSpi {
    fn transfer(&self, tx: &[u8], rx: &mut [u8]) -> Result<(), SpiError> {
        let len = tx.len().max(rx.len());
        self.message(tx, rx, len)
    }

    fn transfer_full_duplex(&self, tx: &mut [u8], rx: &mut [u8]) -> Result<(), SpiError> {
        let len = tx.len().max(rx.len());
        self.message(tx, rx, len)
    }

    fn set_mode(&self, mode: SpiMode) -> Result<(), SpiError> {
        self.check_running()?;
        self.mode.store(mode as u32, Ordering::Relaxed);
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            self.disable_ssp();
            self.apply_mode_bits();
            self.enable_ssp();
        }
        Ok(())
    }

    fn set_freq(&self, hz: u32) -> Result<(), SpiError> {
        if hz == 0 {
            return Err(SpiError::FrequencyOutOfRange);
        }
        // ssp_get_clk_div(): round the divider up, so the bit rate never
        // exceeds `hz`. A rate below what 12 bits divide down to is refused.
        let scr = LPSS_CLK.div_ceil(hz.min(LPSS_CLK)) - 1;
        if scr > SSCR0_SCR_MASK >> 8 {
            return Err(SpiError::FrequencyOutOfRange);
        }
        self.check_running()?;
        self.speed_hz.store(hz, Ordering::Relaxed);
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            self.disable_ssp();
            let cr0 = self.read32(SSCR0);
            self.write32(SSCR0, (cr0 & !SSCR0_SCR_MASK) | (scr << 8));
            self.enable_ssp();
        }
        Ok(())
    }

    /// Chosen here, driven by the next transfer.
    fn set_cs(&self, cs: u8) -> Result<(), SpiError> {
        if cs > 3 {
            return Err(SpiError::InvalidCs);
        }
        self.cs.store(cs as u32, Ordering::Relaxed);
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }

    /// Named after its ACPI node.
    fn acpi_companion(&self) -> Option<String> {
        Some(self.name.clone())
    }

    fn max_speed_hz(&self) -> u32 {
        LPSS_CLK
    }

    /// `pxa2xx_spi_fw_translate_cs`: Bay Trail and Braswell firmware counts
    /// `DeviceSelection` from 1.
    fn translate_acpi_cs(&self, device_selection: u16) -> Option<u8> {
        let cs = match self.variant {
            LpssVariant::Lpt => device_selection,
            LpssVariant::Byt | LpssVariant::Bsw => device_selection.checked_sub(1)?,
        };
        u8::try_from(cs).ok()
    }

    fn supports_messages(&self) -> bool {
        true
    }

    /// The hardware has no limit; the polled FIFO holds the bus, and its
    /// task on the CPU, for a whole message, so keep that short.
    fn max_message_size(&self) -> usize {
        4096
    }
}

// ── System sleep ───────────────────────────────────────────────────

/// How long a message in progress may keep the bus.
const MESSAGE_MS: u64 = 500;

/// `pxa2xx_spi_pm_ops`, and what the ACPI LPSS driver does around it in the
/// late suspend and the early resume. `acpi` is the ACPI device.
pub(crate) struct LpssSpiPm {
    pub(crate) spi: Arc<IntelLpssSpi>,
    pub(crate) acpi: Option<String>,
}

impl DevicePmOps for LpssSpiPm {
    /// `pxa2xx_spi_suspend`: end the message in progress, refuse more, and turn
    /// the port off.
    fn suspend(&self) -> Result<(), DevicePmError> {
        let lock = crate::registry::entry(self.spi.name()).map(|(_, lock)| lock);
        let mut bus = None;
        if let Some(lock) = &lock {
            narf_scheduler::responsive_spin_until(
                || {
                    bus = lock.try_lock();
                    bus.is_some()
                },
                narf_time::Deadline::after_ms(MESSAGE_MS),
            );
            if bus.is_none() {
                return Err(DevicePmError::Busy);
            }
        }
        self.spi.suspended.store(true, Ordering::Release);
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe { self.spi.disable_ssp() };
        Ok(())
    }

    /// `acpi_lpss_suspend`.
    fn suspend_late(&self) -> Result<(), DevicePmError> {
        let mut private = self.spi.private.lock();
        for (off, value) in self.spi.private_registers().zip(private.iter_mut()) {
            // SAFETY: Valid MMIO bounds or trusted driver environment
            *value = unsafe { self.spi.read32(off) };
        }
        drop(private);
        let status = self.acpi.as_deref().map_or(0, acpi_dev_suspend);
        if self.acpi.is_some() {
            lpss_iosf::enter_d3_state();
        }
        if status != 0 {
            // The core does not resume a device whose late suspend failed.
            let _ = self.resume_early();
            return Err(DevicePmError::DriverError);
        }
        Ok(())
    }

    /// `acpi_lpss_resume`.
    fn resume_early(&self) -> Result<(), DevicePmError> {
        if let Some(path) = &self.acpi {
            lpss_iosf::exit_d3_state();
            if acpi_dev_resume(path) != 0 {
                return Err(DevicePmError::DriverError);
            }
            // acpi_lpss_d3_to_d0_delay: Braswell needs none.
            if self.spi.variant != LpssVariant::Bsw {
                let deadline = narf_time::Deadline::after_ms(10);
                narf_scheduler::responsive_spin_until(|| false, deadline);
            }
        }
        let private = *self.spi.private.lock();
        for (off, value) in self.spi.private_registers().zip(private) {
            // SAFETY: Valid MMIO bounds or trusted driver environment
            unsafe { self.spi.write32(off, value) };
        }
        Ok(())
    }

    /// `pxa2xx_spi_resume`. Linux programs the port with each message; here
    /// the clock and the mode are set again.
    fn resume(&self) -> Result<(), DevicePmError> {
        self.spi.init().map_err(|_| DevicePmError::DriverError)?;
        self.spi.suspended.store(false, Ordering::Release);
        self.spi
            .set_freq(self.spi.speed_hz.load(Ordering::Relaxed))
            .map_err(|_| DevicePmError::DriverError)
    }
}

// ── Discovery ──────────────────────────────────────────────────────

pub fn probe_all() -> usize {
    use core::fmt::Write;
    let mut count = 0usize;
    for &hid in INTEL_LPSS_SPI_ACPI_HIDS {
        let Some(variant) = LpssVariant::from_hid(hid) else {
            continue;
        };
        for node in narf_aml::find_all_devices_by_hid(hid) {
            let _ = writeln!(
                narf_console::Writer,
                "  intel-lpss-spi: probing {} (HID={})",
                node.path,
                hid
            );
            if let Some(()) = probe_one(&node.path, variant) {
                count += 1;
            }
        }
    }
    count
}

fn probe_one(path: &str, variant: LpssVariant) -> Option<()> {
    use core::fmt::Write;
    use narf_aml::resource::ResourceItem;

    let items = narf_aml::prt_crs::evaluate_crs_for(path).ok()?;
    let mut mmio: Option<(u64, u64)> = None;
    for item in items {
        match item {
            ResourceItem::Memory32Fixed { base, length, .. } if mmio.is_none() => {
                mmio = Some((base as u64, length as u64));
            }
            ResourceItem::Memory32 { min, length, .. } if mmio.is_none() => {
                mmio = Some((min as u64, length as u64));
            }
            _ => {}
        }
    }
    let (base, len) = match mmio {
        Some(m) => m,
        None => {
            let _ = writeln!(
                narf_console::Writer,
                "  intel-lpss-spi: {} _CRS had no memory range",
                path
            );
            return None;
        }
    };

    // The data register is the highest one a transfer needs; the private
    // block is optional.
    if len < SSDR + 4 {
        let _ = writeln!(
            narf_console::Writer,
            "  intel-lpss-spi: {path} invalid MMIO range {base:#x}+{len:#x}"
        );
        return None;
    }
    // SAFETY: the range is this device's `_CRS` memory resource, and the
    // serialized platform probe is its only owner.
    let claim = match unsafe { narf_bus::claim_mmio(base, len, path) } {
        Ok(claim) => claim,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "  intel-lpss-spi: {path} MMIO mapping failed: {error:?}"
            );
            return None;
        }
    };
    let drv = Arc::new(IntelLpssSpi::new(path.to_string(), claim.region(), variant));
    if drv.init().is_err() {
        return None;
    }
    claim.keep();
    crate::registry::register_unique(drv.clone());
    lpss_iosf::init();
    let pm = LpssSpiPm {
        spi: drv,
        acpi: Some(path.to_string()),
    };
    narf_power::device_pm::register_device_pm_ops(path, TcbArc::new(pm));
    let _ = writeln!(
        narf_console::Writer,
        "  intel-lpss-spi: {} registered mmio={:#x}+{:#x}",
        path,
        base,
        len
    );
    Some(())
}

#[doc(hidden)]
pub fn recognised_hids() -> &'static [&'static str] {
    INTEL_LPSS_SPI_ACPI_HIDS
}

#[doc(hidden)]
pub fn recognised_pci_ids() -> &'static [(u16, &'static str)] {
    INTEL_LPSS_SPI_PCI_DEVICES
}

#[doc(hidden)]
pub fn __new_for_test(name: String, regs: MmioRegion) -> IntelLpssSpi {
    IntelLpssSpi::new(name, regs, LpssVariant::Lpt)
}
