// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/usb/dwc2/hw.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/dwc2/hw.h
//   Original authors: Synopsys, Inc.
// - drivers/usb/dwc2/core.c, drivers/usb/dwc2/platform.c (GPL-2.0-or-later)
//   Core identification (`dwc2_get_hwparams`) and the
//   `brcm,bcm2835-usb` platform match.
// - arch/arm/boot/dts/broadcom/bcm283x.dtsi (GPL-2.0)
//   Node shapes and values mirrored in the fixture tests.
// Modified for NARF. Attribution updated 2026-12-14.

//! DesignWare DWC2 USB2 OTG core (`brcm,bcm2835-usb`, Pi 4,
//! tracker #3565) — first slice: DT claim, core identification,
//! and the FIFO sizing plan.
//!
//! The Pi 4's DWC2 is the USB-C OTG port (`usb@7e980000`); the
//! four USB-A ports sit behind the VL805 xHCI on PCIe and are
//! already served. Until now nothing in tree claimed this node
//! at all, so a firmware DT that enables it left the controller
//! unbound and unidentified.
//!
//! This slice binds the enabled node, maps its window, verifies
//! the core is really a DWC2 (`GSNPSID`, as Linux
//! `dwc2_get_hwparams` does), decodes `GHWCFG2`/`GHWCFG3`, and
//! computes the receive / non-periodic-TX / periodic-TX FIFO
//! partition from the tree's `g-rx-fifo-size`,
//! `g-np-tx-fifo-size`, and per-endpoint `g-tx-fifo-size`
//! properties (32-bit words, the Linux dwc2 binding units)
//! checked against the hardware data-FIFO depth. Those are
//! the gadget-side sizes the binding defines; the host FIFO
//! partition is a separate parameter set the host slice
//! derives, and is not read off these properties. Global interrupts are masked
//! (`GAHBCFG.GLBL_INTR_EN` cleared, the state Linux
//! `dwc2_core_init` establishes before programming) and the
//! identified core is recorded for the host-channel slice.
//!
//! What this slice does not do, by design:
//! - No host enumeration, channel programming, or transfers,
//!   and no peripheral/gadget mode: a `dr_mode = "peripheral"`
//!   node is declined rather than claimed and left dark, and
//!   `otg` is recorded but only its host side will be served.
//! - The interrupt is recorded from the tree, not bound: with
//!   global interrupts masked there is nothing to service yet.
//!   On the Pi the line is the ARMCTRL cascade (`<2 9>`), which
//!   the channel slice binds through `bcm2835_intc`.
//! - No core soft reset or PHY/clock programming: the firmware
//!   leaves the core clocked on the native-Image route, as it
//!   does for the PL011 and EMMC2, and resetting a core whose
//!   mode we have not yet taken over would be the first
//!   observable act of the host slice, not of identification.
//! - Hardware validation. No Pi is attached to this lane;
//!   validation is fixture-only (register model + Pi-shaped
//!   DT), and the first hardware run should confirm the logged
//!   `GSNPSID`/channel count before trusting FIFO programming.

extern crate alloc;

use alloc::string::String;
use core::fmt::Write as _;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

/// The devicetree compatible (BCM2835 through BCM2711). Linux
/// also matches the generic `snps,dwc2`; this driver claims
/// only the Broadcom glue until another SoC's clocks/PHY are
/// understood, so it cannot steal a core it cannot drive.
pub const COMPATIBLE: &str = "brcm,bcm2835-usb";

/// Register offsets (Linux `drivers/usb/dwc2/hw.h`).
pub mod regs {
    /// `GOTGCTL`.
    pub const GOTGCTL: usize = 0x000;
    /// `GAHBCFG`.
    pub const GAHBCFG: usize = 0x008;
    /// `GUSBCFG`.
    pub const GUSBCFG: usize = 0x00c;
    /// `GRSTCTL`.
    pub const GRSTCTL: usize = 0x010;
    /// `GINTSTS`.
    pub const GINTSTS: usize = 0x014;
    /// `GINTMSK`.
    pub const GINTMSK: usize = 0x018;
    /// `GRXFSIZ`.
    pub const GRXFSIZ: usize = 0x024;
    /// `GNPTXFSIZ`.
    pub const GNPTXFSIZ: usize = 0x028;
    /// `GSNPSID`.
    pub const GSNPSID: usize = 0x040;
    /// `GHWCFG2`.
    pub const GHWCFG2: usize = 0x048;
    /// `GHWCFG3`.
    pub const GHWCFG3: usize = 0x04c;
    /// `GHWCFG4`.
    pub const GHWCFG4: usize = 0x050;
    /// `HPTXFSIZ` (host periodic TX FIFO size).
    pub const HPTXFSIZ: usize = 0x100;
    /// `HCFG`.
    pub const HCFG: usize = 0x400;
    /// `HPRT` (the single root port).
    pub const HPRT: usize = 0x440;
    /// First host channel register block (`HCCHAR0`); channels
    /// stride `0x20` (Linux `HC_BASE`/`HC_OFFSET`).
    pub const HC_BASE: usize = 0x500;
    /// Host channel register stride.
    pub const HC_STRIDE: usize = 0x20;
}

/// `GAHBCFG_GLBL_INTR_EN` (Linux `hw.h`).
const GAHBCFG_GLBL_INTR_EN: u32 = 1 << 0;
/// `GUSBCFG_FORCEHOSTMODE` / `GUSBCFG_FORCEDEVMODE` (Linux `hw.h`).
pub const GUSBCFG_FORCEHOSTMODE: u32 = 1 << 29;
pub const GUSBCFG_FORCEDEVMODE: u32 = 1 << 30;
/// `GINTSTS_CURMODE_HOST` (Linux `hw.h`): set in host mode.
pub const GINTSTS_CURMODE_HOST: u32 = 1 << 0;

/// Smallest `reg` window this driver accepts: through the host
/// channel blocks for the architectural maximum of 16 channels
/// (`HC_BASE + 16 * HC_STRIDE = 0x700`), rounded up. The Pi
/// node describes `0x10000`.
const REG_WINDOW: u64 = 0x1000;

/// 32-bit register access to the core window (MMIO in
/// production, a register model in the smokes).
pub trait Dwc2Io: Send + Sync {
    /// `readl(base + off)`.
    fn read32(&self, off: usize) -> u32;
    /// `writel(val, base + off)`.
    fn write32(&self, off: usize, val: u32);
}

/// The ioremapped window.
#[derive(Debug)]
pub struct Mmio {
    va: usize,
}

impl Dwc2Io for Mmio {
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: `va` maps the node's whole `reg` window as
        // Device memory for the kernel's lifetime; every offset
        // used is inside the accepted `REG_WINDOW` minimum and
        // 4-byte aligned.
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }

    fn write32(&self, off: usize, val: u32) {
        // SAFETY: as in `read32`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) }
    }
}

/// The tree's `dr_mode` (Linux `usb_dr_mode`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DrMode {
    /// `dr_mode = "host"`.
    Host,
    /// `dr_mode = "peripheral"`: declined by this driver.
    Peripheral,
    /// `dr_mode = "otg"`, or absent (the binding default).
    Otg,
}

/// One parsed DT node, `reg` already translated to a CPU
/// physical address through ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtUsb {
    /// Full node path, for the bus probe contract.
    pub path: String,
    /// CPU physical base of the register window.
    pub reg: u64,
    /// Register window size.
    pub reg_size: u64,
    /// Raw `interrupts` specifier cells (Pi: ARMCTRL `<2 9>`).
    pub interrupts: [u32; 3],
    /// Total `interrupts` cells stated (the first specifier
    /// is in `interrupts`; the Pi 4 tree states two GIC
    /// specifiers, six cells).
    pub interrupt_cells: usize,
    /// The tree's `dr_mode`.
    pub dr_mode: DrMode,
    /// `g-rx-fifo-size`, in 32-bit words, if stated.
    pub rx_fifo_words: Option<u32>,
    /// `g-np-tx-fifo-size`, in 32-bit words, if stated.
    pub np_tx_fifo_words: Option<u32>,
    /// `g-tx-fifo-size`: per-IN-endpoint TX depths in words
    /// (endpoint 1 first), as stated.
    pub tx_fifo_words: [u32; 15],
    /// How many `tx_fifo_words` entries the tree stated.
    pub tx_fifo_count: usize,
}

/// Why a DT node or a core was declined.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Dwc2Error {
    /// No enabled `brcm,bcm2835-usb` node in the tree.
    NotFound,
    /// `reg` missing, untranslatable, or smaller than the
    /// host register blocks.
    BadReg,
    /// `dr_mode` is a string the binding does not define.
    BadDrMode,
    /// A FIFO size property is zero or larger than the
    /// 16-bit depth fields can encode.
    BadFifoSize,
    /// `GSNPSID` is not a DWC2 core id.
    NotDwc2,
    /// The stated FIFO partition exceeds the hardware
    /// data-FIFO depth (`GHWCFG3`).
    FifoOverflow,
    /// `dr_mode = "peripheral"`: no gadget driver yet.
    PeripheralOnly,
}

/// A DWC2 core as `GSNPSID` + `GHWCFG2` + `GHWCFG3` describe
/// it (Linux `dwc2_get_hwparams` field derivations).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CoreInfo {
    /// Raw `GSNPSID` (`0x4f542xxx` / `0x4f543xxx`).
    pub snpsid: u32,
    /// Host channels: `GHWCFG2` field 14:17, plus one.
    pub host_channels: u8,
    /// Device endpoints: `GHWCFG2` field 10:13, plus one.
    pub dev_endpoints: u8,
    /// Architecture (`GHWCFG2` bits 3:4): 0 slave-only,
    /// 1 external DMA, 2 internal DMA.
    pub architecture: u8,
    /// Operating mode (`GHWCFG2` bits 0:2, `GHWCFG2_OP_MODE_*`).
    pub op_mode: u8,
    /// `GHWCFG2_DYNAMIC_FIFO`: FIFO sizes are programmable.
    pub dynamic_fifo: bool,
    /// Data FIFO depth in 32-bit words (`GHWCFG3` bits 16:31).
    pub dfifo_depth_words: u32,
}

impl CoreInfo {
    /// Whether the silicon can host at all: a host-capable
    /// operating mode (HNP/SRP, no-HNP/SRP, or the host-only
    /// modes 5/6) with at least one host channel.
    pub fn host_capable(&self) -> bool {
        self.host_channels > 0 && matches!(self.op_mode, 0 | 1 | 2 | 5 | 6)
    }
}

/// Decode `GSNPSID`/`GHWCFG2`/`GHWCFG3`. Linux
/// `dwc2_get_hwparams` accepts only `0x4f542xxx` and
/// `0x4f543xxx` core ids; anything else is not this core
/// (a wrong `reg` translation lands here, not in a hang).
pub fn decode_core(snpsid: u32, hwcfg2: u32, hwcfg3: u32) -> Result<CoreInfo, Dwc2Error> {
    if !matches!(snpsid & 0xffff_f000, 0x4f54_2000 | 0x4f54_3000) {
        return Err(Dwc2Error::NotDwc2);
    }
    Ok(CoreInfo {
        snpsid,
        host_channels: (((hwcfg2 >> 14) & 0xf) as u8).saturating_add(1),
        dev_endpoints: (((hwcfg2 >> 10) & 0xf) as u8).saturating_add(1),
        architecture: ((hwcfg2 >> 3) & 0x3) as u8,
        op_mode: (hwcfg2 & 0x7) as u8,
        dynamic_fifo: hwcfg2 & (1 << 19) != 0,
        dfifo_depth_words: (hwcfg3 >> 16) & 0xffff,
    })
}

/// The gadget FIFO partition the tree states, validated
/// against the hardware DFIFO, with the register encodings
/// precomputed. Start addresses are cumulative from zero in
/// RX, non-periodic TX, then per-endpoint TX order;
/// `GNPTXFSIZ` encodes `depth | start << 16` (Linux
/// `FIFOSIZE_DEPTH`/`FIFOSIZE_STARTADDR`), and each
/// `DPTXFSIZn` the host/gadget slice programs encodes the
/// same way from `tx_start_words`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FifoPlan {
    /// `GRXFSIZ` value (depth only).
    pub grxfsiz: u32,
    /// `GNPTXFSIZ` value.
    pub gnptxfsiz: u32,
    /// Cumulative start word of each stated TX FIFO.
    pub tx_start_words: [u32; 15],
    /// Total words claimed, checked against the DFIFO depth.
    pub total_words: u32,
}

/// Build the FIFO plan from the tree's stated sizes. The RX
/// and non-periodic sizes must be stated: this driver invents
/// no partition for a tree that does not describe one (the Pi
/// tree states all of them). Each depth must fit the 16-bit
/// fields and the sum must fit the hardware DFIFO.
pub fn fifo_plan(node: &DtUsb, core: &CoreInfo) -> Result<Option<FifoPlan>, Dwc2Error> {
    let (Some(rx), Some(np_tx)) = (node.rx_fifo_words, node.np_tx_fifo_words) else {
        return Ok(None);
    };
    let tx = &node.tx_fifo_words[..node.tx_fifo_count];
    if rx == 0
        || np_tx == 0
        || rx > 0xffff
        || np_tx > 0xffff
        || tx.iter().any(|&d| d == 0 || d > 0xffff)
    {
        return Err(Dwc2Error::BadFifoSize);
    }
    let total = rx + np_tx + tx.iter().sum::<u32>();
    if total > core.dfifo_depth_words {
        return Err(Dwc2Error::FifoOverflow);
    }
    let mut tx_start_words = [0u32; 15];
    let mut start = rx + np_tx;
    for (slot, &depth) in tx_start_words.iter_mut().zip(tx) {
        *slot = start;
        start += depth;
    }
    Ok(Some(FifoPlan {
        grxfsiz: rx,
        gnptxfsiz: np_tx | (rx << 16),
        tx_start_words,
        total_words: total,
    }))
}

/// The `GUSBCFG` force-mode bits the host slice will set for
/// `mode`, or the refusal for a peripheral-only tree. `otg`
/// forces host: with no gadget driver, host is the only side
/// this kernel can serve, and leaving the ID pin to decide
/// would make the port's role a cable accident.
pub fn force_mode_bits(mode: DrMode) -> Result<u32, Dwc2Error> {
    match mode {
        DrMode::Host | DrMode::Otg => Ok(GUSBCFG_FORCEHOSTMODE),
        DrMode::Peripheral => Err(Dwc2Error::PeripheralOnly),
    }
}

/// Identify the core behind `io` and mask its global
/// interrupts, returning what the silicon reports. This is the
/// whole hardware touch of this slice: three reads and one
/// read-modify-write that can only silence the core.
pub fn identify<T: Dwc2Io>(io: &T) -> Result<CoreInfo, Dwc2Error> {
    let core = decode_core(
        io.read32(regs::GSNPSID),
        io.read32(regs::GHWCFG2),
        io.read32(regs::GHWCFG3),
    )?;
    let gahbcfg = io.read32(regs::GAHBCFG);
    io.write32(regs::GAHBCFG, gahbcfg & !GAHBCFG_GLBL_INTR_EN);
    Ok(core)
}

fn first_cell(value: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = value.get(..4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

/// Find and parse the enabled `brcm,bcm2835-usb` node.
pub fn find_dt(blob: &[u8]) -> Result<DtUsb, Dwc2Error> {
    let mut found: Option<Result<DtUsb, Dwc2Error>> = None;
    fdt::walk_with_translation(blob, |path, props, cells, translator| {
        if found.is_some() || fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let mut matched = false;
        let mut reg = None;
        let mut interrupts = [0u32; 3];
        let mut interrupt_cells = 0usize;
        let mut dr_mode = Ok(DrMode::Otg);
        let mut rx_fifo_words = None;
        let mut np_tx_fifo_words = None;
        let mut tx_fifo_words = [0u32; 15];
        let mut tx_fifo_count = 0usize;
        for (name, value) in props {
            match name {
                "compatible" => matched = fdt::compatible_matches(value, COMPATIBLE),
                "reg" => reg = translator.translate_reg(cells, value, 0),
                "interrupts" => {
                    interrupt_cells = value.len() / 4;
                    for (i, chunk) in value.chunks_exact(4).take(3).enumerate() {
                        if let Some(cell) = first_cell(chunk) {
                            interrupts[i] = cell;
                        }
                    }
                }
                "dr_mode" => {
                    dr_mode = match value.split(|&b| b == 0).next() {
                        Some(b"host") => Ok(DrMode::Host),
                        Some(b"peripheral") => Ok(DrMode::Peripheral),
                        Some(b"otg") => Ok(DrMode::Otg),
                        _ => Err(Dwc2Error::BadDrMode),
                    };
                }
                "g-rx-fifo-size" => rx_fifo_words = first_cell(value),
                "g-np-tx-fifo-size" => np_tx_fifo_words = first_cell(value),
                "g-tx-fifo-size" => {
                    for (i, chunk) in value.chunks_exact(4).take(15).enumerate() {
                        if let Some(cell) = first_cell(chunk) {
                            tx_fifo_words[i] = cell;
                            tx_fifo_count = i + 1;
                        }
                    }
                }
                _ => {}
            }
        }
        if !matched {
            return;
        }
        let mut full = String::new();
        for i in 0..path.depth() as usize {
            full.push('/');
            full.push_str(path.segment(i).unwrap_or(""));
        }
        found = Some(parse_dt_node(
            full,
            reg,
            interrupts,
            interrupt_cells,
            dr_mode,
            rx_fifo_words,
            np_tx_fifo_words,
            tx_fifo_words,
            tx_fifo_count,
        ));
    });
    found.ok_or(Dwc2Error::NotFound)?
}

#[allow(clippy::too_many_arguments)]
fn parse_dt_node(
    path: String,
    reg: Option<(u64, u64)>,
    interrupts: [u32; 3],
    interrupt_cells: usize,
    dr_mode: Result<DrMode, Dwc2Error>,
    rx_fifo_words: Option<u32>,
    np_tx_fifo_words: Option<u32>,
    tx_fifo_words: [u32; 15],
    tx_fifo_count: usize,
) -> Result<DtUsb, Dwc2Error> {
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= REG_WINDOW)
        .ok_or(Dwc2Error::BadReg)?;
    Ok(DtUsb {
        path,
        reg,
        reg_size,
        interrupts,
        interrupt_cells,
        dr_mode: dr_mode?,
        rx_fifo_words,
        np_tx_fifo_words,
        tx_fifo_words,
        tx_fifo_count,
    })
}

/// A bound, identified core: its DT description, what the
/// silicon reported, and the FIFO plan if the tree stated one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    /// The DT node that was claimed.
    pub node: DtUsb,
    /// The identified core.
    pub core: CoreInfo,
    /// The FIFO partition, when the tree stated all sizes.
    pub fifo: Option<FifoPlan>,
}

static BOUND: IrqSafeSpinLock<Option<Bound>> = IrqSafeSpinLock::new(None);

/// The bound core, once probed: the host-channel slice
/// consumes this.
pub fn bound() -> Option<Bound> {
    BOUND.lock().clone()
}

/// Register the DT match. The Stage::Device `probe_all_dt`
/// walk binds the enabled node in tree order. On a tree
/// without one (every x86_64 boot, QEMU `virt`) nothing binds.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "dwc2",
        compatible: &[COMPATIBLE],
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = find_dt(blob).map_err(|e| match e {
        Dwc2Error::NotFound => narf_bus::ProbeError::NotForThisDriver,
        _ => narf_bus::ProbeError::BadDevice,
    })?;
    if node.path != path {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    if BOUND.lock().is_some() {
        return Ok(());
    }
    // Decline a peripheral-only tree before touching hardware:
    // claiming it would leave the port dark with no gadget
    // driver to serve it.
    force_mode_bits(node.dr_mode).map_err(|_| narf_bus::ProbeError::Other("dwc2 peripheral"))?;
    // SAFETY: the DT node is this driver's exclusive claim (the
    // bus DT-match registry binds a node at most once) and `reg`
    // is the firmware-described register window, at least the
    // accepted `REG_WINDOW` bytes.
    let region = unsafe {
        narf_memory::ioremap::ioremap(
            node.reg,
            node.reg_size,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let io = Mmio {
        va: region.va() as usize,
    };
    let core = identify(&io).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let fifo = fifo_plan(&node, &core).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let _ = writeln!(
        narf_console::Writer,
        "  dwc2 {}: bound at {:#x}, core {:#010x}, {} host channels, \
         dfifo {} words, mode {:?}, host-capable {}, fifo {:?} \
         (global irq masked; host slice pending)",
        node.path,
        node.reg,
        core.snpsid,
        core.host_channels,
        core.dfifo_depth_words,
        node.dr_mode,
        core.host_capable(),
        fifo.map(|f| f.total_words),
    );
    *BOUND.lock() = Some(Bound { node, core, fifo });
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "dwc2_tests.rs"]
mod tests;
