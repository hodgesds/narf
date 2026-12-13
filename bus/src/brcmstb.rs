// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/pci/controller/pcie-brcmstb.c (GPL-2.0+)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/pci/controller/pcie-brcmstb.c
//   Original authors: Broadcom
// - arch/arm/boot/dts/broadcom/bcm2711.dtsi (GPL-2.0)
//   Node shapes and values mirrored in the fixture tests.
// Modified for NARF. Attribution updated 2026-12-13.

//! Broadcom STB PCIe root complex (`brcm,bcm2711-pcie`, Pi 4 item 9
//! of tracker #3565) — the host bridge the Pi 4's USB xHCI sits
//! behind.
//!
//! This controller is **not** ECAM and has no DesignWare-style iATU.
//! Linux `pcie-brcmstb.c` (`bcm2711_cfg`, generic offsets) drives it
//! as:
//!
//! * Root-complex config space is the register block itself
//!   (`brcm_pcie_map_bus`: root bus, devfn 0 only, `base + where`).
//! * Downstream config space is indexed: write
//!   `PCIE_ECAM_OFFSET(bus, devfn, 0)` to `EXT_CFG_INDEX`
//!   (`base + 0x9000`), then access `EXT_CFG_DATA` (`base + 0x8000`)
//!   plus the register offset. An access with the link down aborts
//!   the CPU, so Linux refuses it; so do we.
//! * Outbound (CPU → PCIe) windows are the four
//!   `PCIE_MISC_CPU_2_PCIE_MEM_WIN{0..3}` register groups
//!   (`brcm_pcie_set_outbound_win`), programmed from the node's
//!   `ranges`.
//! * The inbound (PCIe → CPU, DMA) viewport is RC BAR2
//!   (`brcm_pcie_get_inbound_wins` + `set_inbound_win_registers`),
//!   derived from `dma-ranges`: BAR1/BAR3 disabled, BAR2 sized to
//!   the next power of two covering the DMA range (the Pi 4
//!   wrapper cannot reach past the first 3 GiB, so firmware edits
//!   `dma-ranges` per RAM size).
//!
//! [`setup`] follows `brcm_pcie_setup` + `brcm_pcie_start_link` for
//! BCM2711: bridge/PERST# reset, SerDes out of IDDQ, `MISC_CTRL`,
//! inbound windows, SCB size, bridge class code, outbound windows,
//! little-endian inbound, PERST# deassert, link-up poll.
//!
//! Deliberately not in this slice (remainder on #3565):
//! - The internal MSI controller (`brcm_pcie_enable_msi`,
//!   `PCIE_MISC_MSI_*`, INTR2). The node's own interrupt resolves
//!   through its interrupt-parent chain and is bound to a dispatch
//!   vector with `IRQF_NO_AUTOEN` (masked until the MSI controller
//!   slice can quiesce it); downstream INTx routing through the
//!   node's `interrupt-map` is `of_irq::pci_intx`, fixture-pinned
//!   on the raspi4b shape. Downstream drivers still poll or use
//!   whatever they already use.
//! - SSC (`brcm,enable-ssc` MDIO sequence; parsed, not applied —
//!   Linux treats SSC failure as non-fatal), clkreq/L1SS policy
//!   (`brcm_config_clkreq`), ASPM advertisement, link-speed cap
//!   (`max-link-speed`), suspend/resume, and the `rescal` reset
//!   (no reset framework; firmware leaves it deasserted on the
//!   native-Image boot route, as it does the clocks).
//! - DMA-address constraint enforcement: the inbound viewport is
//!   programmed, but nothing yet keeps DMA allocations inside
//!   `dma-ranges` (the 3 GiB wrapper bug). That is allocator work,
//!   shared with the EMMC2 `dma-ranges` gap.
//! - A config-access lock held across the dereference. The indexed
//!   window is registered with [`crate::ecam`] so every existing
//!   config accessor works unchanged, but `ptr_for` programs
//!   `EXT_CFG_INDEX` and returns a pointer the caller dereferences
//!   afterwards; two CPUs racing config accesses to *different*
//!   downstream functions could interleave. Boot/probe access is
//!   BSP-serial; a `pci_ops`-style locked accessor is the fix and
//!   touches every caller, so it is its own slice.
//!
//! Enumeration appends the root bridge (00:00.0) and the single
//! downstream bus (bus 1, where the Pi 4's VL805 xHCI lives) to the
//! registry with ECAM-shaped synthetic `cfg_phys` keys
//! (`reg + (bus << 20 | dev << 15 | fn << 12)`); the indexed ECAM
//! segment translates them back. The bridge's secondary/subordinate
//! bus numbers and memory window are programmed here (Linux's PCI
//! core does that in `pci_assign_unassigned_bridge_resources`;
//! NARF's flat walker assumes firmware did it, and on the Pi
//! nobody has), and the BAR pool is re-based onto the outbound
//! window with its CPU↔PCI offset so `assign_unprogrammed_bars`
//! writes PCI addresses into BARs while drivers map CPU addresses.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_firmware_fdt as fdt;
use narf_memory::PhysAddr;

use crate::addr::{BusAddr, PcieAddr};
use crate::device::{BusDevice, BusKind, DeviceId};
use crate::driver_match::ProbeError;

/// `brcm_pcie_match` row this driver claims.
pub const DT_COMPATIBLE: [&str; 1] = ["brcm,bcm2711-pcie"];

// ── Register offsets (Linux `pcie-brcmstb.c`, BCM2711 = generic) ──

/// `PCIE_RC_CFG_VENDOR_VENDOR_SPECIFIC_REG1`.
const RC_CFG_VENDOR_SPECIFIC_REG1: u64 = 0x0188;
/// `..._ENDIAN_MODE_BAR2_MASK`.
const ENDIAN_MODE_BAR2_MASK: u32 = 0xc;
/// `PCIE_RC_CFG_PRIV1_ID_VAL3`.
const RC_CFG_PRIV1_ID_VAL3: u64 = 0x043c;
/// `..._CLASS_CODE_MASK`.
const PRIV1_ID_VAL3_CLASS_CODE_MASK: u32 = 0x00ff_ffff;
/// PCIe-to-PCI bridge class code Linux writes into the RC.
const CLASS_CODE_PCI_BRIDGE: u32 = 0x060400;
/// `PCIE_MISC_MISC_CTRL`.
const MISC_CTRL: u64 = 0x4008;
const MISC_CTRL_RCB_64B: u32 = 0x80;
const MISC_CTRL_RCB_MPS: u32 = 0x400;
const MISC_CTRL_SCB_ACCESS_EN: u32 = 0x1000;
const MISC_CTRL_CFG_READ_UR: u32 = 0x2000;
const MISC_CTRL_MAX_BURST_MASK: u32 = 0x0030_0000;
const MISC_CTRL_SCB0_SIZE_MASK: u32 = 0xf800_0000;
/// `PCIE_MISC_CPU_2_PCIE_MEM_WIN0_LO`; window stride 8.
const MEM_WIN_LO: u64 = 0x400c;
/// `PCIE_MISC_CPU_2_PCIE_MEM_WIN0_HI`; window stride 8.
const MEM_WIN_HI: u64 = 0x4010;
/// `PCIE_MISC_RC_BAR1_CONFIG_LO`; BAR stride 8 (BAR1/2/3).
const RC_BAR_CONFIG_LO: u64 = 0x402c;
const RC_BAR_CONFIG_LO_SIZE_MASK: u32 = 0x1f;
/// `PCIE_MISC_PCIE_STATUS`.
const PCIE_STATUS: u64 = 0x4068;
const STATUS_PHYLINKUP: u32 = 0x10;
const STATUS_DL_ACTIVE: u32 = 0x20;
const STATUS_PORT_RC: u32 = 0x80;
/// `PCIE_MISC_CPU_2_PCIE_MEM_WIN0_BASE_LIMIT`; window stride 4.
const MEM_WIN_BASE_LIMIT: u64 = 0x4070;
const BASE_LIMIT_BASE_MASK: u32 = 0xfff0;
const BASE_LIMIT_LIMIT_MASK: u32 = 0xfff0_0000;
/// `PCIE_MISC_CPU_2_PCIE_MEM_WIN0_BASE_HI`; window stride 8.
const MEM_WIN_BASE_HI: u64 = 0x4080;
/// `PCIE_MISC_CPU_2_PCIE_MEM_WIN0_LIMIT_HI`; window stride 8.
const MEM_WIN_LIMIT_HI: u64 = 0x4084;
const WIN_HI_MASK: u32 = 0xff;
/// `PCIE_HARD_DEBUG` (generic offsets table).
const HARD_DEBUG: u64 = 0x4204;
const HARD_DEBUG_SERDES_IDDQ: u32 = 0x0800_0000;
/// `EXT_CFG_DATA` (generic offsets table).
const EXT_CFG_DATA: u64 = 0x8000;
/// `EXT_CFG_INDEX` (generic offsets table).
const EXT_CFG_INDEX: u64 = 0x9000;
/// `RGR1_SW_INIT_1` (generic offsets table).
const RGR1_SW_INIT_1: u64 = 0x9210;
const SW_INIT_PERST: u32 = 0x1;
const SW_INIT_GENERIC: u32 = 0x2;

/// `BRCM_NUM_PCIE_OUT_WINS`.
pub const MAX_OUTBOUND_WINS: usize = 4;
/// Downstream bus number: the RC has one downstream link, and
/// Linux numbers it 1 (`pci_scan_child_bus` from the root bus).
pub const DOWNSTREAM_BUS: u8 = 1;

/// One outbound `ranges` window: CPU physical → PCI bus address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Window {
    pub cpu: u64,
    pub pci: u64,
    pub size: u64,
    pub prefetchable: bool,
    pub mem64: bool,
}

/// The `dma-ranges` inbound viewport as Linux derives it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Inbound {
    /// PCI address the viewport starts at (`lowest_pcie_addr`).
    pub pci_offset: u64,
    /// CPU address from `dma-ranges` (recorded; BAR2's CPU side is
    /// hardwired to the start of system memory in hardware).
    pub cpu: u64,
    /// `dma-ranges` size as described.
    pub size: u64,
    /// Power-of-two viewport size actually programmed
    /// (`memc_size[0]`, `1 << fls64(size - 1)`).
    pub viewport: u64,
}

/// One parsed `brcm,bcm2711-pcie` node, `reg` and window CPU
/// addresses already translated through ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    pub reg: u64,
    pub reg_size: u64,
    pub domain: u16,
    pub outbound: [Option<Window>; MAX_OUTBOUND_WINS],
    pub inbound: Inbound,
    /// Raw `interrupts` specifier cells, recorded not bound.
    pub interrupts: [u32; 6],
    pub interrupt_cells: usize,
    /// `brcm,enable-ssc` present (parsed, not applied; see module
    /// docs).
    pub enable_ssc: bool,
}

impl Host {
    pub fn outbound_windows(&self) -> impl Iterator<Item = Window> + '_ {
        self.outbound.iter().flatten().copied()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    NotOurs,
    BadReg,
    BadRanges,
    BadDmaRanges,
    /// `PCIE_MISC_PCIE_STATUS` says endpoint mode, not RC.
    NotRootComplex,
    LinkDown,
}

fn cells_of(value: &[u8]) -> impl Iterator<Item = u32> + '_ {
    value
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

fn cell(value: &[u8], index: usize) -> Option<u32> {
    let c = value.get(index * 4..index * 4 + 4)?;
    Some(u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

/// Decode one PCI `ranges`/`dma-ranges` entry: child address is the
/// PCI binding's 3 cells (`phys.hi` space code + 64-bit address),
/// then the parent address (`parent_cells` cells, translated to a
/// CPU address by `translator`), then the 2-cell size. Returns
/// `(pci_addr, cpu_addr, size, prefetchable, mem64)` for memory
/// spaces, `None` for I/O space or a malformed entry.
fn decode_range_entry(
    value: &[u8],
    at: usize,
    parent_cells: u32,
    translator: &fdt::Translator<'_>,
) -> Option<(u64, u64, u64, bool, bool)> {
    let hi = cell(value, at)?;
    // PCI Bus Binding §2.2.1.1: phys.hi bits 25:24 space code
    // (01 I/O, 10 mem32, 11 mem64), bit 30 prefetchable.
    let space = (hi >> 24) & 0x3;
    if space != 0x2 && space != 0x3 {
        return None;
    }
    let pci = (u64::from(cell(value, at + 1)?) << 32) | u64::from(cell(value, at + 2)?);
    let mut cpu_bus = 0u64;
    for i in 0..parent_cells as usize {
        cpu_bus = (cpu_bus << 32) | u64::from(cell(value, at + 3 + i)?);
    }
    let size_at = at + 3 + parent_cells as usize;
    let size = (u64::from(cell(value, size_at)?) << 32) | u64::from(cell(value, size_at + 1)?);
    if size == 0 {
        return None;
    }
    let cpu = translator.translate(cpu_bus)?;
    Some((pci, cpu, size, hi & (1 << 30) != 0, space == 0x3))
}

/// Parse the host node at `path` (the bus DT-match probe contract:
/// whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<Host, Error> {
    let mut found: Option<Result<Host, Error>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() {
            return;
        }
        let mut full = alloc::string::String::new();
        for i in 0..node_path.depth() as usize {
            full.push('/');
            full.push_str(node_path.segment(i).unwrap_or(""));
        }
        if full != path {
            return;
        }
        found = Some(parse_props(props, cells, translator));
    });
    found.unwrap_or(Err(Error::NotOurs))
}

fn parse_props(
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
    translator: &fdt::Translator<'_>,
) -> Result<Host, Error> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(Error::NotOurs);
    }
    let mut ours = false;
    let mut reg = None;
    let mut ranges = None;
    let mut dma_ranges = None;
    let mut interrupts = None;
    let mut enable_ssc = false;
    let mut domain = 0u32;
    let mut address_cells = None;
    let mut size_cells = None;
    for (name, value) in props {
        match name {
            "compatible" => {
                ours = fdt::compatible_matches(value, DT_COMPATIBLE[0]);
            }
            "reg" => reg = translator.translate_reg(cells, value, 0),
            "ranges" => ranges = Some(value),
            "dma-ranges" => dma_ranges = Some(value),
            "interrupts" => interrupts = Some(value),
            "brcm,enable-ssc" => enable_ssc = true,
            "linux,pci-domain" if value.len() >= 4 => {
                domain = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
            }
            "#address-cells" if value.len() >= 4 => {
                address_cells = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            }
            "#size-cells" if value.len() >= 4 => {
                size_cells = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            }
            _ => {}
        }
    }
    if !ours {
        return Err(Error::NotOurs);
    }
    // The PCI binding fixes the child cells at 3/2; anything else
    // is a node shape this driver does not understand.
    if address_cells != Some(3) || size_cells != Some(2) {
        return Err(Error::BadRanges);
    }
    let domain = u16::try_from(domain).map_err(|_| Error::BadRanges)?;
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= RGR1_SW_INIT_1 + 4)
        .ok_or(Error::BadReg)?;
    if cells.address == 0 || cells.address > 2 {
        return Err(Error::BadRanges);
    }
    let entry_cells = 3 + cells.address as usize + 2;

    let ranges = ranges.ok_or(Error::BadRanges)?;
    if ranges.len() % (entry_cells * 4) != 0 {
        return Err(Error::BadRanges);
    }
    let mut outbound = [None; MAX_OUTBOUND_WINS];
    let mut n_out = 0usize;
    for at in (0..ranges.len() / 4).step_by(entry_cells) {
        // I/O-space entries are skipped, as Linux skips non-MEM
        // windows; a malformed memory entry is an error.
        let hi = cell(ranges, at).ok_or(Error::BadRanges)?;
        if (hi >> 24) & 0x3 == 0x1 {
            continue;
        }
        let (pci, cpu, size, prefetchable, mem64) =
            decode_range_entry(ranges, at, cells.address, translator).ok_or(Error::BadRanges)?;
        // The window registers encode the CPU base/limit in MiB.
        if cpu % (1 << 20) != 0 || size % (1 << 20) != 0 {
            return Err(Error::BadRanges);
        }
        if n_out >= MAX_OUTBOUND_WINS {
            return Err(Error::BadRanges);
        }
        outbound[n_out] = Some(Window {
            cpu,
            pci,
            size,
            prefetchable,
            mem64,
        });
        n_out += 1;
    }
    if n_out == 0 {
        return Err(Error::BadRanges);
    }

    let dma = dma_ranges.ok_or(Error::BadDmaRanges)?;
    if dma.len() % (entry_cells * 4) != 0 || dma.is_empty() {
        return Err(Error::BadDmaRanges);
    }
    // Linux folds every dma-ranges entry into one viewport at the
    // lowest PCI address; the Pi describes exactly one.
    let mut lowest: Option<(u64, u64)> = None;
    let mut total = 0u64;
    for at in (0..dma.len() / 4).step_by(entry_cells) {
        let (pci, cpu, size, _, _) =
            decode_range_entry(dma, at, cells.address, translator).ok_or(Error::BadDmaRanges)?;
        total = total.checked_add(size).ok_or(Error::BadDmaRanges)?;
        if lowest.is_none_or(|(p, _)| pci < p) {
            lowest = Some((pci, cpu));
        }
    }
    let (pci_offset, cpu) = lowest.ok_or(Error::BadDmaRanges)?;
    // `memc_size[0] = 1 << fls64(tot_size - 1)`: next power of two.
    let viewport = total
        .checked_sub(1)
        .map(|t| 1u64 << (64 - t.leading_zeros()))
        .ok_or(Error::BadDmaRanges)?;
    // Linux's inbound validation, verbatim in effect.
    if viewport == 0
        || pci_offset & (viewport - 1) != 0
        || (pci_offset < (1 << 32) && pci_offset > (1 << 31))
    {
        return Err(Error::BadDmaRanges);
    }

    let mut specifier = [0u32; 6];
    let mut interrupt_cells = 0usize;
    if let Some(raw) = interrupts {
        if raw.len() % 4 != 0 {
            return Err(Error::BadRanges);
        }
        for (slot, c) in specifier.iter_mut().zip(cells_of(raw)) {
            *slot = c;
            interrupt_cells += 1;
        }
    }

    Ok(Host {
        reg,
        reg_size,
        domain,
        outbound,
        inbound: Inbound {
            pci_offset,
            cpu,
            size: total,
            viewport,
        },
        interrupts: specifier,
        interrupt_cells,
        enable_ssc,
    })
}

// ── Register access ────────────────────────────────────────────────

/// The controller register block. The live implementation is MMIO;
/// fixtures substitute a recording model so setup, window encoding
/// and config translation are testable without hardware.
pub trait Regs {
    fn read32(&mut self, offset: u64) -> u32;
    fn write32(&mut self, offset: u64, value: u32);
    fn read16(&mut self, offset: u64) -> u16;
    fn write16(&mut self, offset: u64, value: u16);
    fn read8(&mut self, offset: u64) -> u8;
    fn write8(&mut self, offset: u64, value: u8);
    /// `usleep_range`/`msleep` in the Linux sequence.
    fn delay_us(&mut self, us: u32);
}

/// Live MMIO register block at a mapped VA.
#[derive(Debug)]
pub struct MmioRegs {
    pub va: u64,
}

impl Regs for MmioRegs {
    fn read32(&mut self, offset: u64) -> u32 {
        // SAFETY: `va` is the ioremap of the DT-described register
        // block; offsets are the documented register offsets.
        unsafe { narf_arch::mmio::read32(self.va + offset) }
    }
    fn write32(&mut self, offset: u64, value: u32) {
        // SAFETY: same register block.
        unsafe { narf_arch::mmio::write32(self.va + offset, value) }
    }
    fn read16(&mut self, offset: u64) -> u16 {
        // SAFETY: same register block, naturally aligned.
        unsafe { narf_arch::mmio::read16(self.va + offset) }
    }
    fn write16(&mut self, offset: u64, value: u16) {
        // SAFETY: same register block, naturally aligned.
        unsafe { narf_arch::mmio::write16(self.va + offset, value) }
    }
    fn read8(&mut self, offset: u64) -> u8 {
        // SAFETY: same register block.
        unsafe { narf_arch::mmio::read8(self.va + offset) }
    }
    fn write8(&mut self, offset: u64, value: u8) {
        // SAFETY: same register block.
        unsafe { narf_arch::mmio::write8(self.va + offset, value) }
    }
    fn delay_us(&mut self, us: u32) {
        let _ = narf_scheduler::responsive_spin_until(
            || false,
            narf_time::Deadline::after_us(u64::from(us)),
        );
    }
}

fn replace_bits(value: u32, field: u32, mask: u32) -> u32 {
    let shift = mask.trailing_zeros();
    (value & !mask) | ((field << shift) & mask)
}

fn update32<R: Regs>(regs: &mut R, offset: u64, field: u32, mask: u32) {
    let tmp = regs.read32(offset);
    regs.write32(offset, replace_bits(tmp, field, mask));
}

/// `brcm_pcie_encode_ibar_size`: non-linear RC BAR size encoding.
pub fn encode_ibar_size(size: u64) -> u32 {
    if size == 0 {
        return 0;
    }
    let log2 = 63 - size.leading_zeros();
    if (12..=15).contains(&log2) {
        log2 - 12 + 0x1c
    } else if (16..=36).contains(&log2) {
        log2 - 15
    } else {
        0
    }
}

/// `brcm_pcie_set_outbound_win`.
pub fn set_outbound_win<R: Regs>(regs: &mut R, win: usize, window: Window) {
    let win = win as u64;
    regs.write32(MEM_WIN_LO + win * 8, window.pci as u32);
    regs.write32(MEM_WIN_HI + win * 8, (window.pci >> 32) as u32);
    let cpu_mb = window.cpu / (1 << 20);
    let limit_mb = (window.cpu + window.size - 1) / (1 << 20);
    let mut tmp = regs.read32(MEM_WIN_BASE_LIMIT + win * 4);
    tmp = replace_bits(tmp, cpu_mb as u32, BASE_LIMIT_BASE_MASK);
    tmp = replace_bits(tmp, limit_mb as u32, BASE_LIMIT_LIMIT_MASK);
    regs.write32(MEM_WIN_BASE_LIMIT + win * 4, tmp);
    // Upper bits: the MiB values above the 12-bit base/limit fields.
    let high_shift = BASE_LIMIT_BASE_MASK.count_ones();
    update32(
        regs,
        MEM_WIN_BASE_HI + win * 8,
        (cpu_mb >> high_shift) as u32,
        WIN_HI_MASK,
    );
    update32(
        regs,
        MEM_WIN_LIMIT_HI + win * 8,
        (limit_mb >> high_shift) as u32,
        WIN_HI_MASK,
    );
}

/// `set_inbound_win_registers` for the BCM2711 shape: BAR1 and
/// BAR3 disabled, BAR2 the main viewport.
fn set_inbound_wins<R: Regs>(regs: &mut R, inbound: Inbound) {
    for (bar, size, pci_offset) in [
        (1u64, 0u64, 0u64),
        (2, inbound.viewport, inbound.pci_offset),
        (3, 0, 0),
    ] {
        let offset = RC_BAR_CONFIG_LO + 8 * (bar - 1);
        let lo = replace_bits(
            pci_offset as u32,
            encode_ibar_size(size),
            RC_BAR_CONFIG_LO_SIZE_MASK,
        );
        regs.write32(offset, lo);
        regs.write32(offset + 4, (pci_offset >> 32) as u32);
    }
}

/// `brcm_pcie_link_up`.
pub fn link_up<R: Regs>(regs: &mut R) -> bool {
    let status = regs.read32(PCIE_STATUS);
    status & STATUS_DL_ACTIVE != 0 && status & STATUS_PHYLINKUP != 0
}

/// `brcm_pcie_setup` + `brcm_pcie_start_link` (BCM2711), minus
/// the pieces listed as remainder in the module docs.
pub fn setup<R: Regs>(regs: &mut R, host: &Host) -> Result<(), Error> {
    // Reset the bridge; ensure PERST# is asserted (some bootloaders
    // deassert it). BCM2711 asserts PERST# inside setup.
    update32(regs, RGR1_SW_INIT_1, 1, SW_INIT_GENERIC);
    update32(regs, RGR1_SW_INIT_1, 1, SW_INIT_PERST);
    regs.delay_us(100);
    update32(regs, RGR1_SW_INIT_1, 0, SW_INIT_GENERIC);

    // SerDes out of IDDQ, then wait for it to stabilise.
    let tmp = regs.read32(HARD_DEBUG) & !HARD_DEBUG_SERDES_IDDQ;
    regs.write32(HARD_DEBUG, tmp);
    regs.delay_us(100);

    // SCB access, UR mode for config reads, 128-byte max burst
    // (BCM2711 encoding 0), RCB MPS + 64B modes.
    let mut tmp = regs.read32(MISC_CTRL);
    tmp = replace_bits(tmp, 1, MISC_CTRL_SCB_ACCESS_EN);
    tmp = replace_bits(tmp, 1, MISC_CTRL_CFG_READ_UR);
    tmp = replace_bits(tmp, 0, MISC_CTRL_MAX_BURST_MASK);
    tmp = replace_bits(tmp, 1, MISC_CTRL_RCB_MPS);
    tmp = replace_bits(tmp, 1, MISC_CTRL_RCB_64B);
    regs.write32(MISC_CTRL, tmp);

    set_inbound_wins(regs, host.inbound);

    if regs.read32(PCIE_STATUS) & STATUS_PORT_RC == 0 {
        return Err(Error::NotRootComplex);
    }

    // SCB0 size: ilog2(memc_size) - 15.
    let scb_size = (63 - host.inbound.viewport.leading_zeros()) - 15;
    update32(regs, MISC_CTRL, scb_size, MISC_CTRL_SCB0_SIZE_MASK);

    // Show the right class for a PCIe-PCIe bridge (the default is
    // endpoint mode).
    update32(
        regs,
        RC_CFG_PRIV1_ID_VAL3,
        CLASS_CODE_PCI_BRIDGE,
        PRIV1_ID_VAL3_CLASS_CODE_MASK,
    );

    for (win, window) in host.outbound_windows().enumerate() {
        set_outbound_win(regs, win, window);
    }

    // PCIe→SCB endian mode for the inbound window: little-endian.
    update32(regs, RC_CFG_VENDOR_SPECIFIC_REG1, 0, ENDIAN_MODE_BAR2_MASK);

    // Start the link: deassert PERST#, 100 ms per PCIe CEM, then
    // poll for link-up for up to another 100 ms.
    update32(regs, RGR1_SW_INIT_1, 0, SW_INIT_PERST);
    regs.delay_us(100_000);
    for _ in 0..20 {
        if link_up(regs) {
            return Ok(());
        }
        regs.delay_us(5_000);
    }
    if link_up(regs) {
        Ok(())
    } else {
        Err(Error::LinkDown)
    }
}

// ── Config-space access (`brcm_pcie_map_bus`) ─────────────────────

/// Where a config access lands, or `None` when Linux's
/// `map_bus` returns NULL (root-bus devfn ≠ 0, or link down —
/// the access would abort the CPU).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConfigTarget {
    /// Root complex registers at `base + offset`.
    Root { offset: u64 },
    /// Downstream: program `EXT_CFG_INDEX` with `index`, access
    /// `EXT_CFG_DATA + offset`.
    Indexed { index: u32, offset: u64 },
}

pub fn config_target<R: Regs>(
    regs: &mut R,
    bus: u8,
    devfn: u8,
    offset: u64,
) -> Option<ConfigTarget> {
    if offset >= 4096 {
        return None;
    }
    if bus == 0 {
        return (devfn == 0).then_some(ConfigTarget::Root { offset });
    }
    if !link_up(regs) {
        return None;
    }
    // PCIE_ECAM_OFFSET(bus, devfn, 0).
    let index = (u32::from(bus) << 20) | (u32::from(devfn) << 12);
    Some(ConfigTarget::Indexed { index, offset })
}

fn target_offset<R: Regs>(regs: &mut R, bus: u8, devfn: u8, offset: u64) -> Option<u64> {
    match config_target(regs, bus, devfn, offset)? {
        ConfigTarget::Root { offset } => Some(offset),
        ConfigTarget::Indexed { index, offset } => {
            regs.write32(EXT_CFG_INDEX, index);
            Some(EXT_CFG_DATA + offset)
        }
    }
}

/// Config read; absent/refused reads as all-ones, as a config
/// cycle that gets no response does.
pub fn config_read32<R: Regs>(regs: &mut R, bus: u8, devfn: u8, offset: u64) -> u32 {
    if offset & 3 != 0 {
        return u32::MAX;
    }
    match target_offset(regs, bus, devfn, offset) {
        Some(at) => regs.read32(at),
        None => u32::MAX,
    }
}

pub fn config_write32<R: Regs>(regs: &mut R, bus: u8, devfn: u8, offset: u64, value: u32) {
    if offset & 3 != 0 {
        return;
    }
    if let Some(at) = target_offset(regs, bus, devfn, offset) {
        regs.write32(at, value);
    }
}

pub fn config_read16<R: Regs>(regs: &mut R, bus: u8, devfn: u8, offset: u64) -> u16 {
    if offset & 1 != 0 {
        return u16::MAX;
    }
    match target_offset(regs, bus, devfn, offset) {
        Some(at) => regs.read16(at),
        None => u16::MAX,
    }
}

pub fn config_write16<R: Regs>(regs: &mut R, bus: u8, devfn: u8, offset: u64, value: u16) {
    if offset & 1 != 0 {
        return;
    }
    if let Some(at) = target_offset(regs, bus, devfn, offset) {
        regs.write16(at, value);
    }
}

pub fn config_read8<R: Regs>(regs: &mut R, bus: u8, devfn: u8, offset: u64) -> u8 {
    match target_offset(regs, bus, devfn, offset) {
        Some(at) => regs.read8(at),
        None => u8::MAX,
    }
}

pub fn config_write8<R: Regs>(regs: &mut R, bus: u8, devfn: u8, offset: u64, value: u8) {
    if let Some(at) = target_offset(regs, bus, devfn, offset) {
        regs.write8(at, value);
    }
}

/// Program the root bridge's type-1 header for the single
/// downstream bus: bus numbers, memory window over the first
/// outbound window, memory decode + bus mastering. (Linux's PCI
/// core resource assignment; see module docs.)
pub fn program_bridge<R: Regs>(regs: &mut R, host: &Host) {
    // Primary 0, secondary/subordinate = downstream bus.
    let buses = (u32::from(DOWNSTREAM_BUS) << 8) | (u32::from(DOWNSTREAM_BUS) << 16);
    let tmp = config_read32(regs, 0, 0, 0x18);
    config_write32(regs, 0, 0, 0x18, (tmp & 0xff00_0000) | buses);
    if let Some(window) = host.outbound_windows().next() {
        // Memory Base/Limit (0x20): 1 MiB granularity, bits 15:4 /
        // 31:20. The outbound PCI window is MiB-aligned by parse.
        let base = ((window.pci >> 20) as u32 & 0x0fff) << 4;
        let limit = (((window.pci + window.size - 1) >> 20) as u32 & 0x0fff) << 20;
        config_write32(regs, 0, 0, 0x20, limit | base);
    }
    // Command: MEM_SPACE | BUS_MASTER.
    let command = config_read16(regs, 0, 0, 0x04);
    config_write16(regs, 0, 0, 0x04, command | 0x0006);
}

/// Walk the root bridge and the downstream bus, mirroring the
/// ECAM walker's per-function decode (`crate::pcie`).
pub fn enumerate<R: Regs>(regs: &mut R, host: &Host) -> Vec<BusDevice> {
    let mut devices = Vec::new();
    for bus in [0, DOWNSTREAM_BUS] {
        for dev in 0..32u8 {
            if bus == 0 && dev != 0 {
                continue;
            }
            let vendor_device = config_read32(regs, bus, dev << 3, 0);
            let vendor = vendor_device as u16;
            if vendor == 0xffff || vendor == 0 {
                continue;
            }
            let header = config_read8(regs, bus, dev << 3, 0x0e);
            let max_fn = if header & 0x80 != 0 { 8 } else { 1 };
            for function in 0..max_fn {
                let devfn = (dev << 3) | function;
                let vd = config_read32(regs, bus, devfn, 0);
                let vendor = vd as u16;
                if vendor == 0xffff || vendor == 0 {
                    continue;
                }
                let class = (config_read32(regs, bus, devfn, 0x08) >> 8) & 0x00ff_ffff;
                let subsys = config_read32(regs, bus, devfn, 0x2c);
                let addr = PcieAddr::new(host.domain, bus, dev, function);
                devices.push(BusDevice {
                    addr: BusAddr::Pcie(addr),
                    id: DeviceId {
                        vendor,
                        device: (vd >> 16) as u16,
                        class,
                        subsystem_vendor: subsys as u16,
                        subsystem_id: (subsys >> 16) as u16,
                    },
                    kind: BusKind::Pcie {
                        addr,
                        // ECAM-shaped synthetic key; the indexed
                        // segment registered in `dt_probe`
                        // translates it (see module docs).
                        cfg_phys: PhysAddr::new(host.reg + addr.ecam_offset()),
                    },
                });
            }
        }
    }
    devices
}

// ── DT probe ───────────────────────────────────────────────────────

static PROBED: AtomicBool = AtomicBool::new(false);

/// Bound host interrupt line (masked, NO_AUTOEN), kept for the
/// kernel's lifetime.
static IRQ_LINES: narf_lib::sync::IrqSafeSpinLock<
    alloc::vec::Vec<narf_interrupts::shared_intx::SharedLine>,
> = narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// Deliveries seen if the line is unmasked before the MSI
/// controller slice lands; the source cannot be cleared here.
static IRQ_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn pcie_irq(_cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    IRQ_COUNT.fetch_add(1, Ordering::AcqRel);
    narf_interrupts::dispatch::IrqStatus::None
}

/// Register the DT match. The Stage::Device `probe_all_dt` walk
/// binds the enabled node.
pub fn register_dt_driver() {
    crate::register_dt_driver(crate::DtMatch {
        name: "brcmstb-pcie",
        compatible: &DT_COMPATIBLE,
        probe: dt_probe,
    });
}

/// Probe the boot Devicetree's host node directly, ahead of the
/// PCI driver walk: the functions behind this bridge must be in
/// the registry before `probe_all_pci` binds drivers, which the
/// generic DT walk's timing does not guarantee. Only this
/// driver's node is probed here; the later `probe_all_dt` walk
/// records the binding (the probe itself is once-only). Returns
/// 1 when a host bound, 0 otherwise (no DTB, no node, link down).
pub fn probe_boot_dt() -> usize {
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let Some(phys) = crate::boot_dtb() else {
        return 0;
    };
    // SAFETY: the boot path reserved the firmware DTB in RAM
    // covered by the kernel direct map; `discover` validates the
    // header and bounds the slice by the blob's own totalsize.
    let Some(blob) = (unsafe { fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) }) else {
        return 0;
    };
    let mut path = None;
    fdt::walk_nodes(blob, |node_path, props| {
        if path.is_some() || fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let ours = props.into_iter().any(|(name, value)| {
            name == "compatible" && fdt::compatible_matches(value, DT_COMPATIBLE[0])
        });
        if ours {
            let mut full = alloc::string::String::new();
            for i in 0..node_path.depth() as usize {
                full.push('/');
                full.push_str(node_path.segment(i).unwrap_or(""));
            }
            path = Some(full);
        }
    });
    match path {
        Some(path) => usize::from(dt_probe(blob, &path).is_ok()),
        None => 0,
    }
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), ProbeError> {
    let host = parse_node(blob, path).map_err(|e| match e {
        Error::NotOurs => ProbeError::NotForThisDriver,
        _ => ProbeError::BadDevice,
    })?;
    if PROBED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    // SAFETY: the DT node is this driver's exclusive claim (the
    // bus DT-match registry binds a node at most once) and `reg`
    // is the firmware-described register window.
    let mapping = unsafe {
        narf_memory::ioremap::ioremap(
            host.reg,
            host.reg_size,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .map_err(|_| ProbeError::BadDevice)?;
    let mut regs = MmioRegs { va: mapping.va() };
    if setup(&mut regs, &host).is_err() {
        PROBED.store(false, Ordering::Release);
        return Err(ProbeError::BadDevice);
    }
    // Register the indexed config window under the ECAM-shaped
    // synthetic keys `enumerate` mints, so every existing config
    // accessor (BAR sizing, capabilities, MSI-X) reaches the
    // downstream functions. Two buses: root + downstream.
    // SAFETY: `host.reg`/`mapping` name this controller, owned by
    // this probe; the mapping lives for the kernel's lifetime.
    if !unsafe {
        crate::ecam::map_indexed_segment(
            PhysAddr::new(host.reg),
            2 << 20,
            mapping.va(),
            EXT_CFG_INDEX,
            EXT_CFG_DATA,
            PCIE_STATUS,
            STATUS_DL_ACTIVE | STATUS_PHYLINKUP,
        )
    } {
        PROBED.store(false, Ordering::Release);
        return Err(ProbeError::BadDevice);
    }
    program_bridge(&mut regs, &host);
    // BAR allocation pool over the outbound window, with the
    // CPU↔PCI offset: BARs get PCI addresses, drivers map CPU
    // addresses. This replaces the QEMU-virt pool `bare_main`
    // installed, which names RAM on this board.
    if let Some(window) = host.outbound_windows().next() {
        crate::bar::init_mmio_pool_window(window.cpu, window.pci, window.size);
    }
    let devices = enumerate(&mut regs, &host);
    for device in &devices {
        if let BusKind::Pcie { addr, .. } = device.kind {
            if addr.bus != 0 {
                // SAFETY: BSP, exclusive config access during the
                // Device-stage probe walk; downstream functions
                // only (the bridge header is not BARs).
                let _ = unsafe { crate::assign_unprogrammed_bars(device) };
            }
        }
    }
    crate::pci_remove::record_host_window(PhysAddr::new(host.reg), host.domain, 0, DOWNSTREAM_BUS);
    crate::append_devices(devices);
    // Bind the host's own DT interrupt, masked (NO_AUTOEN, see
    // module docs). Failure is non-fatal: enumeration above is
    // the datapath either way.
    // SAFETY: GIC init precedes DT probes; the handler only
    // counts and the line stays masked.
    if let Ok(line) = unsafe {
        narf_interrupts::of_irq::request_of_gic_spi(
            blob,
            path,
            0,
            "brcmstb-pcie",
            0,
            pcie_irq,
            true,
        )
    } {
        IRQ_LINES.lock().push(line);
    }
    Ok(())
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "brcmstb_tests.rs"]
mod tests;
