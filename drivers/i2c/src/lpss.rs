// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux sources for portions of this file:
// - drivers/i2c/busses/i2c-designware-platdrv.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/i2c/busses/i2c-designware-platdrv.c
//   Original authors: Texas Instruments, MontaVista Software Inc., Provigent Ltd
// - drivers/i2c/busses/i2c-designware-baytrail.c (GPL-2.0), v7.4
//   Original authors: Intel Corporation
// - drivers/acpi/x86/lpss.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/acpi/x86/lpss.c
//   Original authors: Intel Corporation
// - drivers/mfd/intel-lpss-pci.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/mfd/intel-lpss-pci.c
//   Original authors: Intel Corporation
// - drivers/mfd/intel-lpss.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/mfd/intel-lpss.c
//   Original authors: Intel Corporation
// Modified for NARF. Attribution updated 2026-12-04.

//! Intel PCH LPSS I2C controller — Synopsys DesignWare core, INT3xxx /
//! 80860Fxx / 808622xx ACPI HIDs.
//!
//! Stage-1 implementation — discovery + MMIO mapping + LPSS ungate +
//! DW I2C programming + PIO transactions.
//!
//! Bus speed: when any device on the bus declares a
//! `ConnectionSpeed` in its `_CRS` `I2cSerialBus` descriptor, the
//! composed speed (#772, `crate::dw_speed`) is programmed at
//! `enable()` — but only on HIDs whose DW input clock is grounded
//! (see [`ic_clk_khz_for_hid`]); the counts are never derived from
//! a guessed clock. With no declaration, or an ungrounded clock,
//! the fixed constants below are programmed, as before #772.
//!
//! What "LPSS" means here
//! ----------------------
//! Intel's "Low-Power Sub-System" wraps the same DesignWare APB I2C IP
//! AMD FCH uses, but adds:
//! - An LPSS-private register page above the DW core (at offset 0x200, or
//!   0x800 up to Broadwell and on the Atoms, see `Wrapper`; holds
//!   PCH-specific clock-gating + reset bits).
//! - On some Bay Trail and Cherry Trail machines the P-Unit uses the bus too,
//!   to talk to the power chip. The namespace says so with `_SEM`. Then the
//!   driver gets the bus from the P-Unit for each transfer
//!   (`narf_power::iosf_mbi`, `i2c-designware-baytrail.c`).
//! - Presentation varies by generation: ACPI MMIO platform devices
//!   ("LPSS-ACPI" mode) on some, PCI functions bound by Linux
//!   `intel_lpss_pci` on others — Alder Lake-P Serial IO I2C #0/#1
//!   (`8086:51e8`/`51e9`) are PCI functions, claimed below.
//!
//! Sources (all public, cited per the project's GPL-2.0-or-later
//! relicense):
//! - Linux `drivers/i2c/busses/i2c-designware-platdrv.c` — the
//!   `dw_i2c_acpi_match` table is the authoritative source for the
//!   HID list below.
//! - Linux `drivers/acpi/acpi_lpss.c` and `drivers/mfd/intel-lpss.c` —
//!   LPSS register layout + ACPI-presented LPSS device wiring.
//! - Intel "Tiger Lake Platform Controller Hub EDS Vol 2", "Alder
//!   Lake-P PCH EDS" — LPSS register set + IC_COMP_TYPE confirmation.
//! - Synopsys "DW_apb_i2c Databook" — DW core register map.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use async_trait::async_trait;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_aml::resource::ResourceItem;
use narf_bus::{BusDevice, BusDeviceCap, MatchKind, PciMatch};
use narf_capabilities::{Cap, Write};
use narf_lib::mutex::Mutex as AsyncMutex;
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};
use narf_memory::PhysAddr;
use narf_power::iosf_mbi::PmicBus;
use narf_power::lpss_iosf;
use narf_power::runtime_pm::{RuntimePmDevice, SchedulerEnv};
use narf_scheduler::{block_on_spin, responsive_spin_until};

use crate::dw::{DwRegs, MmioDwRegs};
use crate::dw_pm::{self, AdapterSleep, DwPm, DwSleep, Power, Sharer};
use crate::{I2cBus, I2cError, I2cOp};

// ── ACPI HIDs we recognise ─────────────────────────────────────────

// Only ids Linux binds to an I2C controller: `intel_lpss_acpi_ids`
// (drivers/mfd/intel-lpss-acpi.c) I2C entries and `dw_i2c_acpi_match`
// (drivers/i2c/busses/i2c-designware-platdrv.c). INT34C5 (Tiger Lake
// pinctrl), INTC1009 (mei vsc-tp) and INTC1010 (no Linux match) are not
// I2C controllers and are not listed.
const LPSS_I2C_HIDS: &[&str] = &[
    // Cannon Lake
    "INT34B7", "INT34BA", // Sunrise Point
    "INT3446", "INT3447", // Haswell / Broadwell
    "INT33C2", "INT33C3", "INT3432", "INT3433", // Bay Trail / Cherry Trail
    "80860F41", "808622C1",
];

// ── PCI ids we claim ───────────────────────────────────────────────

/// Intel.
pub const LPSS_PCI_VENDOR: u16 = 0x8086;
/// Alder Lake-P Serial IO I2C Controller #0 (Linux
/// `intel_lpss_pci_ids[]`, `bxt_i2c_info`).
pub const LPSS_I2C_ADL_P_0: u16 = 0x51e8;
/// Alder Lake-P Serial IO I2C Controller #1 (same Linux entry).
pub const LPSS_I2C_ADL_P_1: u16 = 0x51e9;

/// Every PCI device ID this driver claims, in one `const` so
/// `register_pci_driver` and the match-table smoke cannot drift.
/// Linux's table carries further `bxt_i2c_info` ids (ADL-P #2
/// `0x51ea`, `0x51c5`, i2c6/7 `0x51d8`/`0x51d9`, other generations);
/// only the Alder Lake-P #0/#1 functions of #3828 are claimed here.
pub const SUPPORTED_PCI_DEVICE_IDS: &[u16] = &[LPSS_I2C_ADL_P_0, LPSS_I2C_ADL_P_1];

/// `true` iff this driver claims `did` as a PCI LPSS I2C function.
pub fn is_supported_pci_device(did: u16) -> bool {
    SUPPORTED_PCI_DEVICE_IDS.contains(&did)
}

/// DW input clock for the claimed PCI functions: Linux
/// `bxt_i2c_info.clk_rate` is 133 MHz (`drivers/mfd/intel-lpss-pci.c`),
/// the same platform info both Alder Lake-P ids map to.
pub const LPSS_PCI_IC_CLK_KHZ: u32 = 133_000;

// ── DW I2C register offsets ────────────────────────────────────────
const IC_CON: u64 = 0x00;
const IC_TAR: u64 = 0x04;
const IC_DATA_CMD: u64 = 0x10;
const IC_SS_SCL_HCNT: u64 = 0x14;
const IC_SS_SCL_LCNT: u64 = 0x18;
const IC_FS_SCL_HCNT: u64 = 0x1c;
const IC_FS_SCL_LCNT: u64 = 0x20;
const IC_INTR_MASK: u64 = 0x30;
const IC_RAW_INTR_STAT: u64 = 0x34;
const IC_RX_TL: u64 = 0x38;
const IC_TX_TL: u64 = 0x3c;
const IC_CLR_INTR: u64 = 0x40;
const IC_CLR_TX_ABRT: u64 = 0x54;
const IC_ENABLE: u64 = 0x6c;
const IC_STATUS: u64 = 0x70;
const IC_RXFLR: u64 = 0x78;
const IC_TX_ABRT_SOURCE: u64 = 0x80;
const IC_ENABLE_STATUS: u64 = 0x9c;
const IC_COMP_TYPE: u64 = 0xfc;

// ── LPSS Private Registers ─────────────────────────────────────────
const LPSS_PRIV_OFFSET: u64 = 0x200;
/// The private registers that a sleep may lose, from the first on.
const LPSS_PRIV_REG_COUNT: usize = 9;
const LPSS_PRIV_RESETS: u64 = LPSS_PRIV_OFFSET + 0x04;
const LPSS_PRIV_REMAP_ADDR: u64 = LPSS_PRIV_OFFSET + 0x40;

/// `prv_offset` of the I2C controllers in `drivers/acpi/x86/lpss.c`.
const ACPI_LPSS_PRIV_OFFSET: u64 = 0x800;
/// `LPSS_RESETS` there, with `LPSS_RESETS_RESET_FUNC | LPSS_RESETS_RESET_APB`.
const ACPI_LPSS_RESETS: u64 = ACPI_LPSS_PRIV_OFFSET + 0x04;
const ACPI_LPSS_RESET_BITS: u32 = 0b11;
/// The enable bit of the clock gate, in the first private register.
const ACPI_LPSS_CLK_GATE: u32 = 1 << 0;
/// The clock of `clk-lpss-atom`.
const ACPI_LPSS_CLK_KHZ: u32 = 100_000;
/// `fixed_clk_rate` of `byt_i2c_setup`.
const ATOM_FAST_CLK_KHZ: u32 = 133_000;
/// `acpi_lpss_d3_to_d0_delay`.
const ACPI_LPSS_D3_TO_D0_MS: u64 = 10;

/// Bay Trail and Cherry Trail (`ACCESS_NO_IRQ_SUSPEND`, `resume_from_noirq`).
fn is_atom(hid: &str) -> bool {
    matches!(hid, "80860F41" | "808622C1")
}

/// What Intel put around the core.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Wrapper {
    /// From Sunrise Point on (`drivers/mfd/intel-lpss.c`). In a sleep the
    /// controller is in reset.
    Mfd,
    /// Haswell, Broadwell and the Atoms (`drivers/acpi/x86/lpss.c`).
    Acpi {
        /// `LPSS_CLK_GATE`.
        gate: bool,
        /// Without `LPSS_NO_D3_DELAY`.
        d3_delay: bool,
    },
}

impl Wrapper {
    /// `acpi_lpss_device_ids`.
    fn for_hid(hid: &str) -> Self {
        match hid {
            // lpt_i2c_dev_desc
            "INT33C2" | "INT33C3" | "INT3432" | "INT3433" => Self::Acpi {
                gate: true,
                d3_delay: true,
            },
            // byt_i2c_dev_desc
            "80860F41" => Self::Acpi {
                gate: false,
                d3_delay: true,
            },
            // bsw_i2c_dev_desc
            "808622C1" => Self::Acpi {
                gate: false,
                d3_delay: false,
            },
            _ => Self::Mfd,
        }
    }

    const fn private_offset(self) -> u64 {
        match self {
            Self::Mfd => LPSS_PRIV_OFFSET,
            Self::Acpi { .. } => ACPI_LPSS_PRIV_OFFSET,
        }
    }

    /// The private registers that a sleep may lose.
    fn private_registers(self) -> impl Iterator<Item = u64> {
        (self.private_offset()..)
            .step_by(4)
            .take(LPSS_PRIV_REG_COUNT)
    }

    /// How much of the window the driver uses.
    const fn window(self) -> u64 {
        match self {
            Self::Mfd => LPSS_PRIV_REMAP_ADDR + 8,
            Self::Acpi { .. } => ACPI_LPSS_PRIV_OFFSET + 4 * LPSS_PRIV_REG_COUNT as u64,
        }
    }

    /// After the device was powered on.
    fn wait_d3_to_d0(self) {
        if matches!(self, Self::Acpi { d3_delay: true, .. }) {
            responsive_spin_until(
                || false,
                narf_time::Deadline::after_ms(ACPI_LPSS_D3_TO_D0_MS),
            );
        }
    }
}

// ── IC_CON bits ────────────────────────────────────────────────────
const IC_CON_MASTER_MODE: u32 = 1 << 0;
const IC_CON_SPEED_FAST: u32 = 0b10 << 1; // 400 kHz
const IC_CON_IC_SLAVE_DISABLE: u32 = 1 << 6;
const IC_CON_RESTART_EN: u32 = 1 << 5;

// ── IC_DATA_CMD bits ───────────────────────────────────────────────
const DATA_CMD_READ: u32 = 1 << 8;
const DATA_CMD_STOP: u32 = 1 << 9;

// ── IC_RAW_INTR_STAT bits ──────────────────────────────────────────
const INTR_TX_ABRT: u32 = 1 << 6;

// ── IC_STATUS bits ─────────────────────────────────────────────────
const STATUS_ACTIVITY: u32 = 1 << 0;
const STATUS_TFNF: u32 = 1 << 1; // TX FIFO not full
const STATUS_TFE: u32 = 1 << 2; // TX FIFO empty
const STATUS_RFNE: u32 = 1 << 3; // RX FIFO not empty

// ── IC_COMP_TYPE expected value ────────────────────────────────────
const DW_COMP_TYPE_MAGIC: u32 = 0x4457_0140;

// ── DW_apb_i2c clock + timing constants ────────────────────────────
// Nominal 100 kHz / 400 kHz defaults.
const SS_HCNT: u32 = 0x01b0;
const SS_LCNT: u32 = 0x01fb;
const FS_HCNT: u32 = 0x002f;
const FS_LCNT: u32 = 0x006a;

// ── Bus mutex timeout ──────────────────────────────────────────────
const TRANSFER_TIMEOUT_POLLS: u32 = 100_000;

/// One Intel LPSS I2C controller.
///
/// Generic over the register backend `R` (the `DwRegs` seam in
/// `crate::dw`): production uses `MmioDwRegs`; fixtures plug the
/// behavioural DW model so the transfer state machine can run
/// end-to-end without silicon (#1029).
pub struct LpssI2c<R = MmioDwRegs> {
    name: String,
    mmio_base: PhysAddr,
    mmio_len: u64,
    regs: R,
    irq_vector: Option<u8>,
    bus: AsyncMutex<()>,
    enabled: AtomicBool,
    /// Whether the system sleeps, which ends every transfer.
    sleep: AdapterSleep,
    /// The runtime power management, once the probe has set it up.
    runtime: OnceLock<TcbArc<RuntimePmDevice>>,
    wrapper: Wrapper,
    /// The P-Unit of a Bay Trail or Cherry Trail uses the bus too. Then the
    /// controller stays on (`shared_with_punit`).
    punit: Option<Arc<PmicBus>>,
    /// `priv_ctx`: the private registers while the controller is off.
    private: IrqSafeSpinLock<[u32; LPSS_PRIV_REG_COUNT]>,
    last_target: AtomicU8,
    /// DW core input clock in kHz for this controller's HID, when
    /// grounded ([`ic_clk_khz_for_hid`]). `None` = not grounded;
    /// speed-derived programming is then disabled (#772).
    ic_clk_khz: Option<u32>,
    /// Composed `_CRS` bus speed for this controller's bus
    /// (#772), set by probe via [`crate::dw_speed::bus_speed_hz`]
    /// before `enable()`. `None` = nothing on the bus declares a
    /// speed; `enable()` keeps the fixed default constants.
    bus_speed_hz: Option<u32>,
    /// The adapter's parent below `/sys/devices` (`adap->dev.parent`),
    /// set by probe from [`crate::adapter_parent::designware_parent`].
    parent: Option<String>,
    /// ACPI companion namespace object, when known: the controller's
    /// own node on the ACPI path, the PCI function's companion
    /// (`acpi_use_parent_companion`) on the PCI path.
    companion: Option<String>,
}

/// DW input clock (kHz) per ACPI HID, grounded in Linux
/// `drivers/mfd/intel-lpss-acpi.c`'s `intel_lpss_platform_info`
/// table (`clk_rate` of the matching `*_i2c_info`):
/// - `INT3446` / `INT3447` (Sunrise Point I2C) → `spt_i2c_info`,
///   120 MHz.
/// - `INT34B7` (Cannon Lake-lineage I2C, incl. Tiger Lake) →
///   `cnl_i2c_info`, 216 MHz.
///
/// The controllers of `drivers/acpi/x86/lpss.c` have their clock from
/// `LpssI2c::acpi_lpss_clk_khz`, which looks at the hardware.
///
/// Every other HID in [`LPSS_I2C_HIDS`] returns `None` here: the
/// sources above do not pin a rate for them (several are
/// PCI-mode or predate the table), so #772 speed programming
/// stays off for those controllers rather than deriving counts
/// from a guessed clock. Extend the table only with a cited
/// rate, per HID.
pub fn ic_clk_khz_for_hid(hid: &str) -> Option<u32> {
    match hid {
        "INT3446" | "INT3447" => Some(120_000),
        "INT34B7" => Some(216_000),
        _ => None,
    }
}

impl<R> core::fmt::Debug for LpssI2c<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LpssI2c")
            .field("name", &self.name)
            .field("mmio_base", &self.mmio_base)
            .field("mmio_len", &self.mmio_len)
            .field("irq_vector", &self.irq_vector)
            .field("enabled", &self.enabled.load(Ordering::Relaxed))
            .finish()
    }
}

impl LpssI2c<MmioDwRegs> {
    pub fn new(name: String, regs: narf_bus::MmioRegion, irq_vector: Option<u8>) -> Self {
        Self::with_regs(
            name,
            regs.phys,
            regs.len,
            irq_vector,
            MmioDwRegs::new(&regs),
        )
    }
}

impl<R: DwRegs> LpssI2c<R> {
    /// Construct a controller over a caller-supplied register
    /// backend. This is the fixture seam (#1029): production goes
    /// through [`LpssI2c::new`], which builds the `MmioDwRegs`
    /// backend; smokes pass the behavioural DW model instead.
    /// `mmio_base` is retained for diagnostics + bounds assertions;
    /// all register traffic goes through `regs`.
    pub fn with_regs(
        name: String,
        mmio_base: PhysAddr,
        mmio_len: u64,
        irq_vector: Option<u8>,
        regs: R,
    ) -> Self {
        let companion = Some(name.clone());
        Self {
            name,
            mmio_base,
            mmio_len,
            regs,
            irq_vector,
            bus: AsyncMutex::new(()),
            enabled: AtomicBool::new(false),
            sleep: AdapterSleep::new(),
            runtime: OnceLock::new(),
            wrapper: Wrapper::Mfd,
            punit: None,
            private: IrqSafeSpinLock::new([0; LPSS_PRIV_REG_COUNT]),
            last_target: AtomicU8::new(0xff),
            ic_clk_khz: None,
            bus_speed_hz: None,
            parent: None,
            companion,
        }
    }

    /// A controller of Bay Trail, whose bus the P-Unit may share.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn bay_trail_for_test(self, punit: Option<Arc<PmicBus>>) -> Self {
        Self {
            wrapper: Wrapper::for_hid("80860F41"),
            punit,
            ..self
        }
    }

    /// Record the DW input clock for this controller (#772), in
    /// kHz — see [`ic_clk_khz_for_hid`]. Probe calls this before
    /// `enable()`.
    pub fn set_ic_clk_khz(&mut self, ic_clk_khz: Option<u32>) {
        self.ic_clk_khz = ic_clk_khz;
    }

    /// Record the composed `_CRS` bus speed for this controller's
    /// bus (#772). Probe calls this before `enable()`; `None`
    /// (the default) keeps the fixed-constant programming.
    pub fn set_bus_speed_hz(&mut self, speed_hz: Option<u32>) {
        self.bus_speed_hz = speed_hz;
    }

    /// The bus speed recorded by [`Self::set_bus_speed_hz`], for
    /// probe logging.
    pub fn bus_speed_hz(&self) -> Option<u32> {
        self.bus_speed_hz
    }

    /// Record the adapter's parent device, a path below `/sys/devices`
    /// (`adap->dev.parent = dev->dev` in `i2c_dw_probe`). Probe calls
    /// this before registering the adapter.
    pub fn set_sysfs_parent(&mut self, parent: Option<String>) {
        self.parent = parent;
    }

    /// Record the ACPI companion (see the `companion` field). The
    /// ACPI probe leaves the default (the controller's own node);
    /// the PCI probe records the function's companion, or `None`
    /// when firmware gives it none.
    pub fn set_acpi_companion(&mut self, companion: Option<String>) {
        self.companion = companion;
    }

    /// # Safety
    /// `off + 4` must lie within the MMIO window described by
    /// `self.mmio_base..self.mmio_base + self.mmio_len`, and that window
    /// must be a valid, mapped DW I2C register region. The caller is
    /// responsible for any ordering/exclusivity required by the register.
    #[inline]
    unsafe fn read32(&self, off: u64) -> u32 {
        debug_assert!(off + 4 <= self.mmio_len);
        // SAFETY: `off` is a register offset the caller has
        // guaranteed lies inside the window (see the `# Safety`
        // contract above), and the backend upholds the DwRegs
        // contract for that window.
        unsafe { self.regs.read32(off) }
    }

    /// # Safety
    /// `off + 4` must lie within the MMIO window described by
    /// `self.mmio_base..self.mmio_base + self.mmio_len`, and that window
    /// must be a valid, mapped DW I2C register region. The caller is
    /// responsible for any ordering/exclusivity required by the register.
    #[inline]
    unsafe fn write32(&self, off: u64, val: u32) {
        debug_assert!(off + 4 <= self.mmio_len);
        // SAFETY: `off` is a register offset the caller has
        // guaranteed lies inside the window (see the `# Safety`
        // contract above), and the backend upholds the DwRegs
        // contract for that window.
        unsafe { self.regs.write32(off, val) }
    }

    /// Read IC_COMP_TYPE and confirm we're talking to a DW I2C IP.
    /// Ungates the LPSS core first so the register file responds.
    pub fn probe_component_type(&self) -> Result<(), I2cError> {
        match self.wrapper {
            Wrapper::Mfd => self.ungate_mfd(),
            Wrapper::Acpi { gate, .. } => {
                // lpss_deassert_reset, and the clock for i2c_dw_prepare_clk.
                self.set_bits(ACPI_LPSS_RESETS, ACPI_LPSS_RESET_BITS);
                if gate {
                    self.set_bits(ACPI_LPSS_PRIV_OFFSET, ACPI_LPSS_CLK_GATE);
                }
            }
        }

        // SAFETY: IC_COMP_TYPE is a fixed DW I2C register offset well within
        // the mapped MMIO window; probe runs serially so we have exclusive
        // access to the register file.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let ct = unsafe { self.read32(IC_COMP_TYPE) };
        if ct == DW_COMP_TYPE_MAGIC {
            Ok(())
        } else {
            Err(I2cError::BadHardware)
        }
    }

    fn set_bits(&self, off: u64, bits: u32) {
        // SAFETY: a private register of the controller's window, for the probe or
        // the holder of the bus.
        unsafe { self.write32(off, self.read32(off) | bits) };
    }

    /// The input clock that `drivers/acpi/x86/lpss.c` gives the controller, once
    /// it is out of reset.
    fn acpi_lpss_clk_khz(&self) -> Option<u32> {
        let Wrapper::Acpi { gate, .. } = self.wrapper else {
            return None;
        };
        // SAFETY: the first private register of the controller's window.
        let fast = !gate && unsafe { self.read32(ACPI_LPSS_PRIV_OFFSET) } != 0;
        Some(if fast {
            ATOM_FAST_CLK_KHZ
        } else {
            ACPI_LPSS_CLK_KHZ
        })
    }

    fn ungate_mfd(&self) {
        // SAFETY: probe-time, exclusive access to the MMIO window.
        unsafe {
            // Un-gate LPSS core
            self.write32(LPSS_PRIV_RESETS, 0);
            self.write32(LPSS_PRIV_RESETS, 0x7); // FUNC | APB | IDMA
                                                 // Program Remap Address (64-bit)
            self.write32(
                LPSS_PRIV_REMAP_ADDR,
                (self.mmio_base.raw() & 0xFFFFFFFF) as u32,
            );
            self.write32(
                LPSS_PRIV_REMAP_ADDR + 4,
                (self.mmio_base.raw() >> 32) as u32,
            );
        }
    }

    /// Program the controller as a 7-bit master with restart
    /// enabled.
    ///
    /// Timing: when probe recorded both a composed `_CRS` bus
    /// speed ([`Self::set_bus_speed_hz`], #772) and a grounded
    /// input clock ([`Self::set_ic_clk_khz`]), the SCL counts are
    /// derived via [`crate::dw_speed::timings_for`] and
    /// `IC_CON.SPEED` selects the composed mode; otherwise the
    /// fixed 400 kHz constants are programmed, byte-for-byte the
    /// pre-#772 behaviour.
    pub fn enable(&self) -> Result<(), I2cError> {
        let (speed_bits, ss_hcnt, ss_lcnt, fs_hcnt, fs_lcnt) =
            match (self.bus_speed_hz, self.ic_clk_khz) {
                (Some(hz), Some(ic_clk_khz)) => {
                    let t = crate::dw_speed::timings_for(ic_clk_khz, hz);
                    (
                        t.mode.ic_con_speed_bits(),
                        t.ss_hcnt,
                        t.ss_lcnt,
                        t.fs_hcnt,
                        t.fs_lcnt,
                    )
                }
                _ => (IC_CON_SPEED_FAST, SS_HCNT, SS_LCNT, FS_HCNT, FS_LCNT),
            };
        // SAFETY: bus mutex held externally or run serially during probe.
        unsafe {
            self.write32(IC_ENABLE, 0);
            for _ in 0..1000 {
                if self.read32(IC_ENABLE_STATUS) & 1 == 0 {
                    break;
                }
            }
            self.write32(
                IC_CON,
                IC_CON_MASTER_MODE | speed_bits | IC_CON_IC_SLAVE_DISABLE | IC_CON_RESTART_EN,
            );
            self.write32(IC_SS_SCL_HCNT, ss_hcnt);
            self.write32(IC_SS_SCL_LCNT, ss_lcnt);
            self.write32(IC_FS_SCL_HCNT, fs_hcnt);
            self.write32(IC_FS_SCL_LCNT, fs_lcnt);
            self.write32(IC_RX_TL, 0);
            self.write32(IC_TX_TL, 0);
            self.write32(IC_INTR_MASK, 0);
            let _ = self.read32(IC_CLR_INTR);
            self.write32(IC_ENABLE, 1);
        }
        self.enabled.store(true, Ordering::Release);
        Ok(())
    }

    pub fn disable(&self) {
        // SAFETY: IC_ENABLE is a fixed DW I2C register offset within the
        // mapped MMIO window; clearing it disables the controller.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            self.write32(IC_ENABLE, 0);
        }
        self.enabled.store(false, Ordering::Release);
    }

    fn program_target(&self, addr: u8) {
        // SAFETY: all offsets (IC_ENABLE, IC_ENABLE_STATUS, IC_TAR) are fixed
        // DW I2C register offsets within the mapped MMIO window; the caller
        // (transfer) holds the bus mutex, so access is exclusive.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            self.write32(IC_ENABLE, 0);
            for _ in 0..1000 {
                if self.read32(IC_ENABLE_STATUS) & 1 == 0 {
                    break;
                }
            }
            self.write32(IC_TAR, (addr as u32) & 0x7f);
            self.write32(IC_ENABLE, 1);
        }
        self.last_target.store(addr, Ordering::Release);
    }

    /// Write what [`DwSleep::stop`] saved.
    fn restore_private(&self) {
        let private = self.private.lock();
        for (off, value) in self.wrapper.private_registers().zip(private.iter()) {
            // SAFETY: a private register of the controller's window, which nobody
            // uses before the controller is enabled.
            unsafe { self.write32(off, *value) };
        }
    }

    fn check_abort(&self) -> Result<(), I2cError> {
        // SAFETY: IC_RAW_INTR_STAT is a fixed DW I2C register offset within
        // the mapped MMIO window; called only from transfer with the bus
        // mutex held, so access is exclusive.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let raw = unsafe { self.read32(IC_RAW_INTR_STAT) };
        if raw & INTR_TX_ABRT != 0 {
            // SAFETY: IC_TX_ABRT_SOURCE is a fixed register offset within the
            // mapped MMIO window; exclusive access via the bus mutex.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            let src = unsafe { self.read32(IC_TX_ABRT_SOURCE) };
            // SAFETY: IC_CLR_TX_ABRT is a fixed register offset within the
            // mapped MMIO window; reading it clears the abort latch.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            let _ = unsafe { self.read32(IC_CLR_TX_ABRT) };
            if src & 0b1001 != 0 {
                Err(I2cError::Nack)
            } else if src & (1 << 12) != 0 {
                Err(I2cError::ArbLost)
            } else {
                Err(I2cError::Abort(src))
            }
        } else {
            Ok(())
        }
    }
}

impl<R: DwRegs> DwSleep for LpssI2c<R> {
    fn bus(&self) -> &AsyncMutex<()> {
        &self.bus
    }
    fn sleep(&self) -> &AdapterSleep {
        &self.sleep
    }
    fn runtime(&self) -> &OnceLock<TcbArc<RuntimePmDevice>> {
        &self.runtime
    }
    fn sharer(&self) -> Option<Sharer<'_>> {
        self.punit.as_ref().map(Sharer::Punit)
    }
    /// Save the private registers (`acpi_lpss_save_ctx`). With
    /// `intel_lpss_suspend`, put the controller into reset.
    fn stop(&self) {
        if self.punit.is_none() {
            dw_pm::disable(&self.regs);
        }
        let mut private = self.private.lock();
        for (off, value) in self.wrapper.private_registers().zip(private.iter_mut()) {
            // SAFETY: a private register of the controller's window; the caller
            // holds the bus.
            *value = unsafe { self.read32(off) };
        }
        drop(private);
        match self.wrapper {
            // SAFETY: as above, and the controller is off.
            Wrapper::Mfd => unsafe { self.write32(LPSS_PRIV_RESETS, 0) },
            // SAFETY: as above. i2c_dw_prepare_clk stops the clock.
            Wrapper::Acpi { gate: true, .. } => unsafe {
                let gate = self.read32(ACPI_LPSS_PRIV_OFFSET);
                self.write32(ACPI_LPSS_PRIV_OFFSET, gate & !ACPI_LPSS_CLK_GATE);
            },
            Wrapper::Acpi { gate: false, .. } => {}
        }
    }
    /// With `intel_lpss_resume`, or `acpi_lpss_resume`.
    fn start(&self) -> Result<(), I2cError> {
        if self.wrapper == Wrapper::Mfd {
            dw_pm::wait_powered(|| self.probe_component_type())?;
            self.restore_private();
        } else {
            self.wrapper.wait_d3_to_d0();
            self.restore_private();
            dw_pm::wait_powered(|| self.probe_component_type())?;
        }
        self.last_target.store(0xff, Ordering::Release);
        self.enable()
    }
}

#[async_trait]
impl<R: DwRegs> I2cBus for LpssI2c<R> {
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        if !self.enabled.load(Ordering::Acquire) {
            return Err(I2cError::BadHardware);
        }
        self.sleep.check(&self.name)?;
        let _active = dw_pm::active(self).await?;
        let _bus_guard = self.bus.lock().await;
        self.sleep.check(&self.name)?;
        let _punit = match &self.punit {
            Some(bus) => Some(dw_pm::block_punit(bus).await?),
            None => None,
        };

        if self.last_target.load(Ordering::Acquire) != addr {
            self.program_target(addr);
        }

        let total_ops = ops.len();
        for (i, op) in ops.iter_mut().enumerate() {
            let is_last = i + 1 == total_ops;
            match op {
                I2cOp::Write(data) => {
                    let len = data.len();
                    for (j, &byte) in data.iter().enumerate() {
                        let last_byte = j + 1 == len;
                        let mut cmd = byte as u32;
                        if is_last && last_byte {
                            cmd |= DATA_CMD_STOP;
                        }
                        wait_until(
                            || {
                                self.check_abort()?;
                                // SAFETY: IC_STATUS is a fixed register offset
                                // within the mapped MMIO window; bus mutex held.
                                // SAFETY: Valid MMIO bounds or trusted driver environment
                                Ok(unsafe { self.read32(IC_STATUS) } & STATUS_TFNF != 0)
                            },
                            TRANSFER_TIMEOUT_POLLS,
                        )
                        .await?;
                        // SAFETY: IC_DATA_CMD is a fixed register offset within
                        // the mapped MMIO window; bus mutex held and TFNF was
                        // just observed, so the TX FIFO has room.
                        // SAFETY: Valid MMIO bounds or trusted driver environment
                        unsafe {
                            self.write32(IC_DATA_CMD, cmd);
                        }
                    }
                }
                I2cOp::Read(buf) => {
                    let len = buf.len();
                    let mut issued = 0usize;
                    let mut received = 0usize;
                    while received < len {
                        while issued < len {
                            // SAFETY: IC_STATUS is a fixed register offset
                            // within the mapped MMIO window; bus mutex held.
                            // SAFETY: Valid MMIO bounds or trusted driver environment
                            let tfnf = unsafe { self.read32(IC_STATUS) } & STATUS_TFNF != 0;
                            if !tfnf {
                                break;
                            }
                            let last_byte = issued + 1 == len;
                            let mut cmd = DATA_CMD_READ;
                            if is_last && last_byte {
                                cmd |= DATA_CMD_STOP;
                            }
                            // SAFETY: IC_DATA_CMD is a fixed register offset
                            // within the mapped MMIO window; bus mutex held and
                            // TFNF was just observed, so the TX FIFO has room.
                            // SAFETY: Valid MMIO bounds or trusted driver environment
                            unsafe {
                                self.write32(IC_DATA_CMD, cmd);
                            }
                            issued += 1;
                        }
                        wait_until(
                            || {
                                self.check_abort()?;
                                // SAFETY: IC_STATUS is a fixed register offset
                                // within the mapped MMIO window; bus mutex held.
                                // SAFETY: Valid MMIO bounds or trusted driver environment
                                Ok(unsafe { self.read32(IC_STATUS) } & STATUS_RFNE != 0)
                            },
                            TRANSFER_TIMEOUT_POLLS,
                        )
                        .await?;
                        // SAFETY: IC_RXFLR is a fixed register offset within the
                        // mapped MMIO window; bus mutex held.
                        // SAFETY: Valid MMIO bounds or trusted driver environment
                        let avail = unsafe { self.read32(IC_RXFLR) } as usize;
                        let take = avail.min(len - received);
                        for _ in 0..take {
                            // SAFETY: IC_DATA_CMD is a fixed register offset
                            // within the mapped MMIO window; `take <= avail` so
                            // the RX FIFO holds an unread byte; bus mutex held.
                            // SAFETY: Valid MMIO bounds or trusted driver environment
                            buf[received] = unsafe { self.read32(IC_DATA_CMD) } as u8;
                            received += 1;
                        }
                    }
                }
            }
        }

        wait_until(
            || {
                self.check_abort()?;
                // SAFETY: IC_STATUS is a fixed register offset within the
                // mapped MMIO window; bus mutex held.
                // SAFETY: Valid MMIO bounds or trusted driver environment
                let st = unsafe { self.read32(IC_STATUS) };
                Ok(st & STATUS_ACTIVITY == 0 && st & STATUS_TFE != 0)
            },
            TRANSFER_TIMEOUT_POLLS,
        )
        .await?;

        self.check_abort()?;
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }

    /// The controller's ACPI node, which the probe uses as the registry
    /// key: `i2c_dw_probe` sets it as the adapter's node (`device_set_node`).
    fn acpi_companion(&self) -> Option<String> {
        self.companion.clone()
    }

    fn sysfs_parent(&self) -> Option<String> {
        self.parent.clone()
    }

    /// `i2c_dw_probe_master` leaves `adap->name` empty, so
    /// `i2c_dw_probe` names it "Synopsys DesignWare I2C adapter"; the
    /// registry key stays the ACPI path.
    fn adapter_name(&self) -> &str {
        "Synopsys DesignWare I2C adapter"
    }
}

async fn wait_until<F>(mut cond: F, max_polls: u32) -> Result<(), I2cError>
where
    F: FnMut() -> Result<bool, I2cError>,
{
    for _ in 0..max_polls {
        if cond()? {
            return Ok(());
        }
        narf_scheduler::yield_now().await;
    }
    Err(I2cError::Timeout)
}

// ── Discovery ──────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct CtrlResources {
    mmio_base: u64,
    mmio_len: u64,
    gsi: Option<u32>,
    irq_flags: u8,
}

fn decode_ctrl_crs(path: &str) -> Option<CtrlResources> {
    let items = narf_aml::prt_crs::evaluate_crs_for(path).ok()?;
    let mut mmio: Option<(u64, u64)> = None;
    let mut gsi: Option<u32> = None;
    let mut irq_flags: u8 = 0;
    for item in items {
        match item {
            ResourceItem::Memory32Fixed { base, length, .. } => {
                if mmio.is_none() {
                    mmio = Some((base as u64, length as u64));
                }
            }
            ResourceItem::Memory32 { min, length, .. } => {
                if mmio.is_none() {
                    mmio = Some((min as u64, length as u64));
                }
            }
            ResourceItem::AddressSpace32 {
                kind: 0,
                min,
                length,
                ..
            } => {
                if mmio.is_none() {
                    mmio = Some((min as u64, length as u64));
                }
            }
            ResourceItem::AddressSpace64 {
                kind: 0,
                min,
                length,
                ..
            } => {
                if mmio.is_none() {
                    mmio = Some((min, length));
                }
            }
            ResourceItem::ExtendedIrq { flags, gsis } => {
                if let Some(&g) = gsis.first() {
                    gsi = Some(g);
                    irq_flags = flags;
                }
            }
            _ => {}
        }
    }
    let (mmio_base, mmio_len) = mmio?;
    Some(CtrlResources {
        mmio_base,
        mmio_len,
        gsi,
        irq_flags,
    })
}

pub fn probe_all() -> usize {
    let mut count = 0usize;
    for &hid in LPSS_I2C_HIDS {
        for node in narf_aml::find_all_devices_by_hid(hid) {
            if probe_one(hid, &node.path).is_some() {
                count += 1;
            }
        }
    }
    count
}

/// `acpi_dev_uid_to_integer`, with 0 for what is no number.
fn uid_number(uid: &narf_aml::Value) -> u64 {
    match uid {
        narf_aml::Value::String(text) => text.parse().unwrap_or(0),
        number => number.as_integer(),
    }
}

fn probe_one(hid: &str, path: &str) -> Option<()> {
    use core::fmt::Write;

    // Select only this driver-owned ACPI device. Copy its own scalar Name
    // assignments before _CRS, then admit only present/enabled hardware.
    if let Err(error) = narf_aml::prepare_device_names(path) {
        let _ = writeln!(
            narf_console::Writer,
            "  platform: {path} Name preparation failed: {error:?}"
        );
        return None;
    }
    match narf_aml::device_status(path) {
        Ok(status) if status & 3 == 3 => {}
        Ok(_) => return None,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "  platform: {path} _STA failed: {error:?}"
            );
            return None;
        }
    }
    let res = decode_ctrl_crs(path)?;
    // The low identity map is gone before Device initcalls. Map the
    // complete firmware-owned controller window as device memory first.
    let wrapper = Wrapper::for_hid(hid);
    if res.mmio_base % 4 != 0 || res.mmio_len < wrapper.window() {
        let _ = writeln!(
            narf_console::Writer,
            "  i2c: {path} invalid MMIO range {:#x}+{:#x}",
            res.mmio_base,
            res.mmio_len
        );
        return None;
    }
    // i2c_dw_baytrail_probe_lock_support. The host bridge was enumerated before,
    // so a P-Unit without a mailbox gets none later.
    let shared = narf_aml::eval::evaluate_object(&format!("{path}._SEM"), &[])
        .is_ok_and(|shared| shared.as_integer() != 0);
    let punit = if shared {
        let Some(bus) = narf_power::iosf_mbi::pmic_bus() else {
            let _ = writeln!(
                narf_console::Writer,
                "  lpss-i2c: {path}: no mailbox to the P-Unit that shares the bus"
            );
            return None;
        };
        let _ = writeln!(
            narf_console::Writer,
            "  lpss-i2c: {path}: I2C bus managed by PUNIT"
        );
        let uid = narf_aml::eval::evaluate_object(&format!("{path}._UID"), &[]);
        lpss_iosf::ignore_shared_i2c(uid.map_or(0, |uid| uid_number(&uid)));
        Some(bus)
    } else {
        None
    };
    // SAFETY: this serial platform probe owns the controller's CRS window;
    // the mapping covers every driver register and remains cache-owned.
    let claim = match unsafe { narf_bus::claim_mmio(res.mmio_base, res.mmio_len, path) } {
        Ok(claim) => claim,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c: {path} MMIO mapping failed: {error:?}"
            );
            return None;
        }
    };
    let mapping = claim.region();

    // The ACPI PM domain powers the device on before the probe
    // (acpi_lpss_activate).
    let mut power = Power::acpi(path);
    power.up();
    power.lpss = matches!(wrapper, Wrapper::Acpi { .. });
    if power.lpss {
        lpss_iosf::init();
    }
    wrapper.wait_d3_to_d0();

    let irq_vec = res.gsi.and_then(|gsi| try_route_irq(gsi, res.irq_flags));

    let mut driver = LpssI2c::with_regs(
        path.to_string(),
        mapping.phys,
        mapping.len,
        irq_vec,
        MmioDwRegs::new(&mapping),
    );
    driver.wrapper = wrapper;
    driver.punit = punit;

    let probed = block_on_spin(dw_pm::with_lock(&driver, || driver.probe_component_type()));
    if let Err(e) = probed.unwrap_or_else(Err) {
        let _ = writeln!(
            narf_console::Writer,
            "  lpss-i2c: {} probe failed ({:?}) at {:#x}",
            path,
            e,
            res.mmio_base
        );
        return None;
    }
    // #772: record the grounded input clock for this HID and the
    // composed _CRS bus speed (slowest declared wins, Linux
    // i2c_acpi_find_bus_speed semantics). enable() derives the
    // SCL counts only when both are known.
    let ic_clk_khz = driver
        .acpi_lpss_clk_khz()
        .or_else(|| ic_clk_khz_for_hid(hid));
    driver.set_ic_clk_khz(ic_clk_khz);
    driver.set_bus_speed_hz(crate::dw_speed::bus_speed_hz(path));
    let bus_speed = driver.bus_speed_hz();
    let enabled = block_on_spin(dw_pm::with_lock(&driver, || driver.enable()));
    if let Err(e) = enabled.unwrap_or_else(Err) {
        let _ = writeln!(
            narf_console::Writer,
            "  lpss-i2c: {} enable failed ({:?})",
            path,
            e
        );
        return None;
    }

    // i2c_dw_probe: `adap->dev.parent = dev->dev`, the controller's
    // platform device.
    driver.set_sysfs_parent(crate::adapter_parent::designware_parent(hid, path));
    claim.keep();
    let driver = Arc::new(driver);
    let rpm = dw_pm::enable_runtime(path, &driver, &power, TcbArc::new(SchedulerEnv));
    if driver.punit.is_some() {
        rpm.get_noresume();
    }
    dw_pm::publish_runtime(driver.parent.as_deref(), &rpm);
    let registered = crate::registry::register_unique(driver.clone());
    let pm = TcbArc::new(DwPm {
        controller: driver,
        power,
        smart_suspend: !is_atom(hid),
        direct_complete: false,
        noirq: is_atom(hid),
    });
    narf_power::device_pm::register_device_pm_ops(path, pm.clone());
    DwPm::register_async(&pm, path);
    let _ = rpm.put();
    let _ = writeln!(
        narf_console::Writer,
        "  lpss-i2c: detected at MMIO={:#x}+{:#x} {} irq=GSI{}->v{} bus-speed={}",
        res.mmio_base,
        res.mmio_len,
        path,
        res.gsi
            .map(|g| format!("{}", g))
            .unwrap_or_else(|| "?".into()),
        irq_vec
            .map(|v| format!("{}", v))
            .unwrap_or_else(|| "polled".into()),
        match (bus_speed, ic_clk_khz) {
            (Some(hz), Some(_)) => format!("{}Hz (_CRS)", hz),
            // Declared but not programmable: this HID's input
            // clock is ungrounded, so enable() kept the defaults.
            (Some(hz), None) => format!("{}Hz declared, clock ungrounded", hz),
            (None, _) => "default".to_string(),
        },
    );
    let _ = registered;
    Some(())
}

#[cfg(target_arch = "x86_64")]
fn try_route_irq(gsi: u32, acpi_flags: u8) -> Option<u8> {
    let v = narf_interrupts::vector::alloc().ok()?;
    let pol = if acpi_flags & (1 << 2) != 0 {
        narf_acpi::ioapic::POLARITY_LOW
    } else {
        narf_acpi::ioapic::POLARITY_HIGH
    };
    let trig = if acpi_flags & (1 << 1) == 0 {
        narf_acpi::ioapic::TRIGGER_LEVEL
    } else {
        narf_acpi::ioapic::TRIGGER_EDGE
    };
    let action = narf_interrupts::IrqAction {
        name: "lpss-i2c",
        cookie: 0,
        handler: noop_irq,
        domain: narf_lib::id::DomainId::DRIVER_3,
    };
    action.install(v);
    // SAFETY: `v` was freshly allocated via `vector::alloc` above and its
    // handler (`noop_irq`) was installed on the line immediately above, so
    // the dispatch slot is configured before the GSI is routed to it — the
    // contract `route_gsi_to_vector` requires.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    if unsafe { narf_acpi::ioapic::route_gsi_to_vector(gsi, v, 0, pol | trig) } {
        Some(v)
    } else {
        action.remove(v);
        let _ = narf_interrupts::vector::free(v);
        None
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn try_route_irq(_gsi: u32, _acpi_flags: u8) -> Option<u8> {
    None
}

#[cfg(target_arch = "x86_64")]
fn noop_irq(_cookie: u64) -> narf_interrupts::IrqStatus {
    narf_interrupts::IrqStatus::Handled
}

/// PCI probe for the claimed Serial IO functions: BAR0 is the DW
/// core with the LPSS private page at [`LPSS_PRIV_OFFSET`], as on
/// the ACPI path. Polled like the rest of this driver
/// (`IC_INTR_MASK` stays 0), so INTx is disabled and no MSI is
/// routed — Linux's threaded IRQ handler is a remainder, not
/// needed for the transfer state machine to run.
pub fn probe_pci(
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
) -> Result<(), narf_bus::ProbeError> {
    use core::fmt::Write as _;
    if device.id.vendor != LPSS_PCI_VENDOR || !is_supported_pci_device(device.id.device) {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // SAFETY: probe owns the device's cfg space + BARs for the
    // duration of this call.
    let mmio =
        unsafe { narf_bus::map_bar(&device, 0) }.map_err(|_| narf_bus::ProbeError::BadDevice)?;
    if mmio.len < LPSS_PRIV_REMAP_ADDR + 8 {
        return Err(narf_bus::ProbeError::BadDevice);
    }
    let (name, parent) = match device.kind {
        narf_bus::BusKind::Pcie { addr, .. } => {
            let (_slot, path) = crate::i801::pci_names(addr);
            (
                format!(
                    "lpss-i2c-{:02x}:{:02x}.{}",
                    addr.bus, addr.device, addr.function
                ),
                Some(path),
            )
        }
        _ => (String::from("lpss-i2c-pci-unknown"), None),
    };
    let companion = parent
        .as_deref()
        .and_then(crate::adapter_parent::pci_function_companion);
    let mut driver = LpssI2c::with_regs(
        name.clone(),
        mmio.phys,
        mmio.len,
        None,
        MmioDwRegs::new(&mmio),
    );
    driver.set_ic_clk_khz(Some(LPSS_PCI_IC_CLK_KHZ));
    // A companion's children may declare ConnectionSpeed (#772),
    // exactly as on the ACPI path.
    driver.set_bus_speed_hz(companion.as_deref().and_then(crate::dw_speed::bus_speed_hz));
    driver.set_sysfs_parent(parent);
    driver.set_acpi_companion(companion);
    driver
        .probe_component_type()
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    driver
        .enable()
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let _ = writeln!(
        narf_console::Writer,
        "  lpss-i2c: detected at PCI {:04x}:{:04x} {} (polled)",
        device.id.vendor,
        device.id.device,
        name
    );
    let direct_complete = driver.companion.is_none();
    let driver = Arc::new(driver);
    // The PCI layer saves the function and puts it into D3, at run time too.
    let runtime = narf_power::runtime_pm_pci::register_pci_device(
        &name,
        cap,
        device,
        dw_pm::runtime_ops(&driver, Power::default()),
        None,
        TcbArc::new(SchedulerEnv),
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    dw_pm::use_autosuspend(&*driver, &runtime.device);
    crate::registry::register_unique(driver.clone());
    let pci = narf_power::pci_pm::PciDevPm::new(cap, device);
    narf_power::runtime_pm_pci::link_pci_dev_pm(&runtime, Some(&pci));
    let pm = TcbArc::new(DwPm {
        controller: driver,
        power: Power::default(),
        smart_suspend: direct_complete,
        direct_complete,
        noirq: false,
    });
    narf_power::pci_pm::register_pci_driver_pm(&name, pci, pm.clone());
    DwPm::register_async(&pm, &name);
    // intel_lpss_pci_probe: pm_runtime_put and pm_runtime_allow.
    let _ = runtime.device.put();
    runtime.device.allow();
    Ok(())
}

/// Register the PCI LPSS I2C driver — one match entry per device ID.
pub fn register_pci_driver() {
    for did in SUPPORTED_PCI_DEVICE_IDS.iter().copied() {
        narf_bus::register_pci_driver(PciMatch {
            name: "intel-lpss-i2c",
            kind: MatchKind::VendorDevice {
                vendor: LPSS_PCI_VENDOR,
                device: did,
            },
            probe: probe_pci,
        });
    }
}

#[doc(hidden)]
pub fn recognised_hids() -> &'static [&'static str] {
    LPSS_I2C_HIDS
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::dw_model::DwModel;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `acpi_lpss_device_ids` and `byt_i2c_setup`: where the private registers
    /// are, and the clock.
    fn smoke_acpi_lpss_layout_and_clock() -> TestResult {
        for hid in LPSS_I2C_HIDS {
            let acpi = matches!(Wrapper::for_hid(hid), Wrapper::Acpi { .. });
            if acpi == (hid.starts_with("INT34B") || hid.starts_with("INT344")) {
                return TestResult::Fail("a controller has the registers of another one");
            }
        }
        let model = DwModel::new();
        let name = "smoke-lpss-clock".to_string();
        let new = |model: &DwModel| {
            LpssI2c::with_regs(name.clone(), PhysAddr::new(0), 4096, None, model.clone())
        };
        if new(&model).acpi_lpss_clk_khz().is_some() {
            return TestResult::Fail("a clock from registers that the chip lacks");
        }
        let driver = new(&model).bay_trail_for_test(None);
        if driver.probe_component_type().is_err() || model.stored_reg(0x804) != 0b11 {
            return TestResult::Fail("the controller was not taken out of reset");
        }
        if model.stored_reg(0x204) != 0 {
            return TestResult::Fail("a register of a later chip was written");
        }
        if driver.acpi_lpss_clk_khz() != Some(100_000) {
            return TestResult::Fail("the clock of clk-lpss-atom");
        }
        driver.set_bits(0x800, 1);
        if driver.acpi_lpss_clk_khz() != Some(133_000) {
            return TestResult::Fail("the fixed clock of byt_i2c_setup");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-i2c", smoke_acpi_lpss_layout_and_clock);
}

#[doc(hidden)]
pub fn __new_for_test(name: String, mmio_base: PhysAddr, mmio_len: u64) -> LpssI2c {
    LpssI2c::new(
        name,
        narf_bus::MmioRegion::over_memory(mmio_base.raw(), mmio_len),
        None,
    )
}
