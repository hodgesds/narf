// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/spi/spi-bcm2835.c (GPL-2.0-or-later)
//   Register offsets, CS bit definitions and the reset sequence
//   (clear TA/interrupts/DMA, write DONE, clear both FIFOs,
//   DLEN = 0) mirror that driver.
// - arch/arm/boot/dts/broadcom/bcm283x.dtsi, bcm2711.dtsi (GPL-2.0)
//   Node shapes mirrored in the fixture tests (`spi@7e204000`,
//   BCM2711 SPI3-6 at `0x7e204600`+).
// Modified for NARF. Attribution updated 2026-12-13.

//! Broadcom BCM2835 SPI master (`brcm,bcm2835-spi`), the Pi 4's
//! SPI0 and SPI3-6 hosts (issue #3572, tracker #3565).
//!
//! Linux binds the compatible in `spi-bcm2835.c`. This slice is a
//! polled PIO master over a fixture-testable register seam,
//! registered into the crate's bus registry from the DT platform
//! probe (`reg` translated through ancestor `ranges`,
//! `0x7e204000` -> `0xfe204000` on Pi 4): a transfer programs
//! `DLEN`, asserts `TA` with the configured mode/CS, feeds and
//! drains the FIFO on `TXD`/`RXD`, waits for `DONE`, then runs
//! the Linux reset sequence.
//!
//! What this slice does not do, by design / unresolved:
//! - Clock rate: the probe resolves `clocks` through the clock
//!   framework (#1052), prepare/enables it, and when the
//!   provider states a core rate, [`BcmSpi::with_core_clock`]
//!   enables [`SpiBus::set_freq`]. On the Pi 4 the provider is
//!   the CPRMAN, which has no clock provider yet, so resolution
//!   defers, `set_freq` returns
//!   [`SpiError::FrequencyOutOfRange`], and transfers run at the
//!   firmware-programmed `CLK` divider — no core rate is
//!   invented.
//! - Interrupts and DMA: parsed/recorded, not bound; transfers
//!   poll. `cs-gpios` (GPIO chip-selects) are not parsed; only
//!   the controller's own CS lines (`num-cs`, defaulting to the
//!   three CS encodings the hardware exposes) are driven.
//! - 3-wire mode and CS-high polarity per device. The AUX
//!   SPI1/SPI2 controllers (`brcm,bcm2835-aux-spi`) are a
//!   different register block, handled in [`super::bcm2835aux`].

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

use crate::registry::BusLock;
use crate::{SpiBus, SpiError, SpiMode};

/// `of_match_table` row this driver claims.
pub const DT_COMPATIBLE: [&str; 1] = ["brcm,bcm2835-spi"];

// Register offsets (`spi-bcm2835.c`).
const REG_CS: u64 = 0x00;
const REG_FIFO: u64 = 0x04;
const REG_CLK: u64 = 0x08;
const REG_DLEN: u64 = 0x0c;
#[allow(dead_code)]
const REG_LTOH: u64 = 0x10;
#[allow(dead_code)]
const REG_DC: u64 = 0x14;

// CS bits.
const CS_CS_MASK: u32 = 0b11;
const CS_CPHA: u32 = 1 << 2;
const CS_CPOL: u32 = 1 << 3;
const CS_CLEAR_TX: u32 = 1 << 4;
const CS_CLEAR_RX: u32 = 1 << 5;
#[allow(dead_code)]
const CS_CSPOL: u32 = 1 << 6;
const CS_TA: u32 = 1 << 7;
const CS_DMAEN: u32 = 1 << 8;
const CS_INTD: u32 = 1 << 9;
const CS_INTR: u32 = 1 << 10;
const CS_DONE: u32 = 1 << 16;
const CS_RXD: u32 = 1 << 17;
const CS_TXD: u32 = 1 << 18;

/// Poll budget per wait, matching the other polled drivers here.
const POLL_BUDGET: u32 = 1_000_000;

/// Register-level access to one SPI window.
pub trait BcmRegs: Send + Sync + core::fmt::Debug {
    fn read32(&self, off: u64) -> u32;
    fn write32(&self, off: u64, val: u32);
}

/// Production [`BcmRegs`] over an ioremapped window.
#[derive(Debug)]
pub struct MmioRegs {
    va: u64,
}

impl MmioRegs {
    /// # Safety
    /// `va` must be a live kernel mapping of at least `0x18`
    /// bytes of this SPI block, owned exclusively by the
    /// constructed controller.
    pub unsafe fn new(va: u64) -> Self {
        Self { va }
    }
}

impl BcmRegs for MmioRegs {
    fn read32(&self, off: u64) -> u32 {
        // SAFETY: constructor contract; offsets are the block's
        // 4-byte-aligned registers below 0x18.
        unsafe { narf_arch::mmio::read32(self.va + off) }
    }
    fn write32(&self, off: u64, val: u32) {
        // SAFETY: constructor contract, as read32.
        unsafe { narf_arch::mmio::write32(self.va + off, val) }
    }
}

/// One parsed DT node, `reg` already translated to a CPU physical
/// address through ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtNode {
    pub reg: u64,
    pub reg_size: u64,
    /// Raw `interrupts` specifier cells.
    pub interrupts: Vec<u32>,
    /// `clocks` provider phandle + first specifier cell, when the
    /// node declares one.
    pub clock: Option<(u32, u32)>,
    /// `num-cs`: chip-select count. The binding default is the
    /// three CS lines the CS register encodes; nodes that wire
    /// fewer declare it.
    pub num_cs: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    NotOurs,
    BadReg,
}

fn cells_of(value: &[u8]) -> impl Iterator<Item = u32> + '_ {
    value
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

fn full_path(path: &fdt::Path<'_>) -> String {
    let mut full = String::new();
    for i in 0..path.depth() as usize {
        full.push('/');
        full.push_str(path.segment(i).unwrap_or(""));
    }
    if full.is_empty() {
        full.push('/');
    }
    full
}

/// Parse the SPI node at `path` (the bus DT-match probe contract:
/// whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtNode, DtError> {
    let mut found: Option<Result<DtNode, DtError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() || full_path(node_path) != path {
            return;
        }
        found = Some(parse_props(blob, props, cells, translator));
    });
    found.unwrap_or(Err(DtError::NotOurs))
}

fn parse_props(
    blob: &[u8],
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
    translator: &fdt::Translator<'_>,
) -> Result<DtNode, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut ours = false;
    let mut reg = None;
    let mut interrupts = Vec::new();
    let mut clocks = None;
    let mut num_cs = 3;
    for (name, value) in props {
        match name {
            "compatible" => {
                if fdt::compatible_matches(value, DT_COMPATIBLE[0]) {
                    ours = true;
                }
            }
            "reg" => reg = translator.translate_reg(cells, value, 0),
            "interrupts" => interrupts = cells_of(value).collect(),
            "clocks" => clocks = Some(value),
            "num-cs" if value.len() >= 4 => {
                num_cs = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
            }
            _ => {}
        }
    }
    if !ours {
        return Err(DtError::NotOurs);
    }
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= 0x18)
        .ok_or(DtError::BadReg)?;
    let clock = clocks.and_then(|raw| {
        let mut iter = cells_of(raw);
        let phandle = iter.next()?;
        let mut provider_cells = None;
        fdt::for_phandle(blob, phandle, |_, props, _| {
            provider_cells = fdt::prop_u32(props, "#clock-cells");
        });
        let specifier = match provider_cells {
            Some(0) => 0,
            Some(_) => iter.next()?,
            None => return None,
        };
        Some((phandle, specifier))
    });
    Ok(DtNode {
        reg,
        reg_size,
        interrupts,
        clock,
        num_cs,
    })
}

#[derive(Debug)]
struct State {
    mode: SpiMode,
    cs: u8,
}

/// The BCM2835 SPI master.
#[derive(Debug)]
pub struct BcmSpi<R: BcmRegs> {
    name: String,
    regs: R,
    num_cs: u32,
    /// Core clock rate when known; gates `set_freq` (module docs).
    core_hz: Option<u32>,
    /// The resolved core clock, held prepared/enabled for the
    /// life of the bus; `None` when resolution deferred.
    clock: Option<narf_clk::Clock>,
    state: IrqSafeSpinLock<State>,
    /// One transfer at a time. Leaves interrupts alone: a transfer lasts
    /// as long as the bytes take on the wire.
    engine: BusLock,
}

impl<R: BcmRegs> BcmSpi<R> {
    pub fn new(name: String, regs: R, num_cs: u32) -> Self {
        let bus = Self {
            name,
            regs,
            num_cs,
            core_hz: None,
            clock: None,
            engine: BusLock::default(),
            state: IrqSafeSpinLock::new(State {
                mode: SpiMode::Mode0,
                cs: 0,
            }),
        };
        bus.reset_hw();
        bus
    }

    /// Construct with a known core clock rate, enabling
    /// [`SpiBus::set_freq`].
    pub fn with_core_clock(name: String, regs: R, num_cs: u32, core_hz: u32) -> Self {
        let mut bus = Self::new(name, regs, num_cs);
        bus.core_hz = Some(core_hz);
        bus
    }

    /// The resolved core clock held by this bus, when the
    /// probe's clock-framework resolution succeeded.
    pub fn clock(&self) -> Option<&narf_clk::Clock> {
        self.clock.as_ref()
    }

    /// `bcm2835_spi_reset_hw`: disable interrupts/DMA/transfer,
    /// write DONE (the spec calls it read-only; Linux writes it
    /// because transmission otherwise sometimes breaks), clear
    /// both FIFOs, zero DLEN.
    fn reset_hw(&self) {
        let mut cs = self.regs.read32(REG_CS);
        cs &= !(CS_INTR | CS_INTD | CS_DMAEN | CS_TA);
        cs |= CS_DONE | CS_CLEAR_RX | CS_CLEAR_TX;
        self.regs.write32(REG_CS, cs);
        self.regs.write32(REG_DLEN, 0);
    }

    fn cs_value(&self, state: &State) -> u32 {
        let mut cs = u32::from(state.cs) & CS_CS_MASK;
        if state.mode.cpha() {
            cs |= CS_CPHA;
        }
        if state.mode.cpol() {
            cs |= CS_CPOL;
        }
        cs
    }

    fn wait_cs(&self, mask: u32) -> Result<(), SpiError> {
        for _ in 0..POLL_BUDGET {
            if self.regs.read32(REG_CS) & mask != 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(SpiError::Timeout)
    }
}

/// `CLK` divider value for `hz` from a `core_hz` core clock, or
/// `None` when unrepresentable. Rounded up to an even divider
/// (odd values are rounded down by the hardware); a divider of
/// 65536 encodes as 0 in the 16-bit field.
pub fn divider_for(core_hz: u32, hz: u32) -> Option<u32> {
    if core_hz == 0 || hz == 0 {
        return None;
    }
    let mut divider = core_hz.div_ceil(hz);
    if divider % 2 != 0 {
        divider += 1;
    }
    if divider < 2 {
        divider = 2;
    }
    if divider > 65_536 {
        return None;
    }
    Some(divider & 0xffff)
}

impl<R: BcmRegs> SpiBus for BcmSpi<R> {
    fn transfer(&self, tx: &[u8], rx: &mut [u8]) -> Result<(), SpiError> {
        let len = core::cmp::max(tx.len(), rx.len());
        if len > u16::MAX as usize {
            return Err(SpiError::BufferTooLarge);
        }
        let _engine = self.engine.lock();
        let cs = self.cs_value(&self.state.lock());
        self.regs.write32(REG_DLEN, len as u32);
        self.regs
            .write32(REG_CS, cs | CS_CLEAR_RX | CS_CLEAR_TX | CS_TA);
        let mut sent = 0;
        let mut received = 0;
        // Interleave feed and drain: the FIFO is 64 bytes, and
        // transmission halts when the RX FIFO fills.
        while sent < len || received < len {
            let status = self.regs.read32(REG_CS);
            let mut progressed = false;
            if sent < len && status & CS_TXD != 0 {
                let byte = if sent < tx.len() { tx[sent] } else { 0 };
                self.regs.write32(REG_FIFO, u32::from(byte));
                sent += 1;
                progressed = true;
            }
            if received < len && status & CS_RXD != 0 {
                let byte = self.regs.read32(REG_FIFO) as u8;
                if received < rx.len() {
                    rx[received] = byte;
                }
                received += 1;
                progressed = true;
            }
            if !progressed {
                // Bounded wait for either FIFO to move.
                let mut budget = POLL_BUDGET;
                loop {
                    let status = self.regs.read32(REG_CS);
                    if (sent < len && status & CS_TXD != 0)
                        || (received < len && status & CS_RXD != 0)
                    {
                        break;
                    }
                    budget -= 1;
                    if budget == 0 {
                        self.reset_hw();
                        return Err(SpiError::Timeout);
                    }
                    core::hint::spin_loop();
                }
            }
        }
        let done = self.wait_cs(CS_DONE);
        self.reset_hw();
        done
    }

    fn transfer_full_duplex(&self, tx: &mut [u8], rx: &mut [u8]) -> Result<(), SpiError> {
        let len = core::cmp::min(tx.len(), rx.len());
        // Copy TX out first: transfer reads tx while writing rx,
        // and the slices may be the same buffer.
        let mut staging = alloc::vec![0u8; len];
        staging.copy_from_slice(&tx[..len]);
        self.transfer(&staging, &mut rx[..len])
    }

    fn set_mode(&self, mode: SpiMode) -> Result<(), SpiError> {
        self.state.lock().mode = mode;
        Ok(())
    }

    fn set_freq(&self, hz: u32) -> Result<(), SpiError> {
        let core_hz = self.core_hz.ok_or(SpiError::FrequencyOutOfRange)?;
        let divider = divider_for(core_hz, hz).ok_or(SpiError::FrequencyOutOfRange)?;
        self.regs.write32(REG_CLK, divider);
        Ok(())
    }

    fn set_cs(&self, cs: u8) -> Result<(), SpiError> {
        if u32::from(cs) >= self.num_cs || cs > 2 {
            return Err(SpiError::InvalidCs);
        }
        self.state.lock().cs = cs;
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }

    /// Named after its Devicetree node.
    fn of_node(&self) -> Option<String> {
        Some(self.name.clone())
    }

    fn num_chipselect(&self) -> u8 {
        self.num_cs.min(3) as u8
    }

    /// Half the core clock (`ctlr->max_speed_hz`).
    fn max_speed_hz(&self) -> u32 {
        self.core_hz.unwrap_or(0) / 2
    }

    /// `TA` stays set, and with it the hardware chip select low, for the
    /// whole of [`SpiBus::transfer`].
    fn supports_messages(&self) -> bool {
        true
    }

    /// `DLEN` allows 65535; the bus stays locked, and its task on the CPU,
    /// for a whole message, so keep that short: 3 ms at 10 MHz.
    fn max_message_size(&self) -> usize {
        4096
    }
}

/// Register the DT match. The Stage::Device `probe_all_dt` walk
/// binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm2835-spi",
        compatible: &DT_COMPATIBLE,
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        DtError::BadReg => narf_bus::ProbeError::BadDevice,
    })?;
    if crate::registry::find(path).is_some() {
        return Ok(());
    }
    // SAFETY: the DT node is this driver's exclusive claim (the
    // bus DT-match registry binds a node at most once) and `reg`
    // is the firmware-described register window.
    let region = unsafe {
        narf_memory::ioremap::ioremap(
            node.reg,
            node.reg_size,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // SAFETY: region.va() is the live mapping just made; the
    // mapping is cache-owned and outlives the registered bus.
    let regs = unsafe { MmioRegs::new(region.va()) };
    // Clock framework (#1052): register the tree's fixed clocks,
    // then resolve this node's core clock. Deferred (the Pi 4
    // CPRMAN has no provider yet) leaves set_freq gated off and
    // the firmware CLK divider in place.
    narf_clk::register_dt_fixed_clocks(blob);
    let clock = node.clock.and_then(|(phandle, specifier)| {
        let clock = narf_clk::lookup_recorded(phandle, specifier).ok()?;
        clock.prepare_enable().ok()?;
        Some(clock)
    });
    let core_hz = clock
        .as_ref()
        .and_then(|clock| clock.rate().ok())
        .filter(|&rate| rate != 0 && rate <= u64::from(u32::MAX))
        .map(|rate| rate as u32);
    let mut bus = match core_hz {
        Some(core_hz) => BcmSpi::with_core_clock(String::from(path), regs, node.num_cs, core_hz),
        None => BcmSpi::new(String::from(path), regs, node.num_cs),
    };
    bus.clock = clock;
    crate::registry::register_unique(Arc::new(bus));
    Ok(())
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "bcm2835_tests.rs"]
mod tests;
