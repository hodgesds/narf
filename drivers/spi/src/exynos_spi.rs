// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/spi/spi-s3c64xx.c (GPL-2.0-or-later)
//   Register offsets, bit definitions and the GS101 port
//   configuration (FIFO depth 64, RX/TX level masks,
//   TX_DONE bit 25, clk_div 4, CS-auto quirk, 32-bit IO)
//   mirror that driver.
// - Documentation/devicetree/bindings/spi/samsung,spi.yaml
//   (GPL-2.0-only OR BSD-2-Clause) Compatible strings,
//   `num-cs`, and the `samsung,spi-feedback-delay`
//   controller-data property.
// Modified for NARF.

//! Samsung Exynos SPI master (s3c64xx IP), the GS201
//! (Pixel 7 `panther`) SPI host (tracker #5676, D4 #5694).
//!
//! Evidence: the BCM4775 GNSS (#5729) sits on SPI CS0 at
//! 26 MHz, mode 3 (`spi-cpol` + `spi-cpha`), with Samsung
//! controller-data (`spi-feedback-delay = 1`, chip-select
//! mode present) in the stock panther DTBO; the ST54/ST33
//! secure elements are likewise SPI devices. No Exynos SPI
//! driver existed in tree. Mainline binds `google,gs101-spi`
//! (GS101, the GS201 predecessor) to `spi-s3c64xx` with the
//! port configuration used here; that compatible is claimed,
//! plus `samsung,exynos850-spi`, whose Linux port config is
//! the same CS-auto shape. The vendor panther DT's exact SPI
//! compatible string is not yet evidenced — if it differs,
//! the probe simply does not bind and the string is added
//! with evidence, never guessed into the match table beyond
//! the two sourced rows above.
//!
//! Polled PIO master over a fixture-testable register seam:
//! byte transfer size, packet count programmed, channels on,
//! CS asserted (auto-CS quirk), TX FIFO fed / RX FIFO
//! drained on `STATUS` levels, completion on TX_DONE.
//! `write_then_read` is one full-duplex transfer, so CS
//! stays asserted across both phases.
//!
//! Honest limits:
//! - Clock: the GS101 config is `clk_from_cmu` — the CMU
//!   owns the rate and the prescaler is not programmed.
//!   `set_freq` therefore only refuses rates above the known
//!   ceiling (`core / clk_div`); it cannot slow the bus.
//!   Firmware/CMU rate stands until a GS201 CMU provider
//!   can set it.
//! - One hardware chip-select (CS-auto); `num-cs > 1` nodes
//!   register but selecting CS > 0 refuses `InvalidCs`
//!   (GPIO chip-selects are a wiring remainder).
//! - DMA, slave mode, multi-word transfer sizes and
//!   interrupts (parsed, not bound) are absent.
//! - Silicon UNRUN.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

use crate::{SpiBus, SpiError, SpiMode};

/// `of_match_table` rows this driver claims.
pub const DT_COMPATIBLE: [&str; 2] = ["google,gs101-spi", "samsung,exynos850-spi"];

// Register offsets (`spi-s3c64xx.c`).
const REG_CH_CFG: u64 = 0x00;
// Clock config: not programmed while the rate comes from the
// CMU (`clk_from_cmu`); kept in the register map.
#[allow(dead_code)]
const REG_CLK_CFG: u64 = 0x04;
const REG_MODE_CFG: u64 = 0x08;
const REG_CS: u64 = 0x0c;
const REG_INT_EN: u64 = 0x10;
const REG_STATUS: u64 = 0x14;
const REG_TX_DATA: u64 = 0x18;
const REG_RX_DATA: u64 = 0x1c;
const REG_PACKET_CNT: u64 = 0x20;
const REG_PENDING_CLR: u64 = 0x24;
#[allow(dead_code)]
const REG_SWAP_CFG: u64 = 0x28;
const REG_FB_CLK: u64 = 0x2c;

// CH_CFG bits.
const CH_HS_EN: u32 = 1 << 6;
const CH_SW_RST: u32 = 1 << 5;
#[allow(dead_code)]
const CH_SLAVE: u32 = 1 << 4;
const CH_CPOL_L: u32 = 1 << 3;
const CH_CPHA_B: u32 = 1 << 2;
const CH_RXCH_ON: u32 = 1 << 1;
const CH_TXCH_ON: u32 = 1 << 0;

// CLK_CFG bits (prescaler; not programmed, module docs).
#[allow(dead_code)]
const CLK_ENCLK_ENABLE: u32 = 1 << 8;

// MODE_CFG bits.
const MODE_RX_RDY_LVL_SHIFT: u32 = 11;
#[allow(dead_code)]
const MODE_TXDMA_ON: u32 = 1 << 1;
#[allow(dead_code)]
const MODE_RXDMA_ON: u32 = 1 << 2;

// CS_REG bits.
const CS_NSC_CNT_2: u32 = 2 << 4;
const CS_AUTO: u32 = 1 << 1;
const CS_SIG_INACT: u32 = 1 << 0;

// STATUS bits / fields (GS101 port config).
const ST_RX_FIFO_MASK: u32 = 0x1ff << 15;
const ST_TX_FIFO_MASK: u32 = 0x1ff << 6;
const ST_TX_DONE: u32 = 1 << 25;
const ST_RX_OVERRUN: u32 = 1 << 5;
const ST_RX_UNDERRUN: u32 = 1 << 4;
const ST_TX_OVERRUN: u32 = 1 << 3;
const ST_TX_UNDERRUN: u32 = 1 << 2;
const ST_ERRORS: u32 = ST_RX_OVERRUN | ST_RX_UNDERRUN | ST_TX_OVERRUN | ST_TX_UNDERRUN;

fn rx_fifo_level(status: u32) -> u32 {
    (status & ST_RX_FIFO_MASK) >> 15
}
fn tx_fifo_level(status: u32) -> u32 {
    (status & ST_TX_FIFO_MASK) >> 6
}

// PACKET_CNT bits.
const PACKET_CNT_EN: u32 = 1 << 16;
const PACKET_CNT_MASK: u32 = 0xffff;

// PENDING_CLR bits.
const PND_CLR_ALL: u32 = 0x1f;

/// GS101 port configuration (`spi-s3c64xx.c`).
pub const FIFO_DEPTH: u32 = 64;
pub const CLK_DIV: u32 = 4;
/// Poll budget per wait, matching the other polled drivers.
const POLL_BUDGET: u32 = 1_000_000;

/// Register-level access to one SPI window. GS201 USI blocks
/// allow only 32-bit accesses (`use_32bit_io` in Linux).
pub trait ExynosSpiRegs: Send + Sync + core::fmt::Debug {
    fn read32(&self, off: u64) -> u32;
    fn write32(&self, off: u64, val: u32);
}

/// Production [`ExynosSpiRegs`] over an ioremapped window.
#[derive(Debug)]
pub struct MmioRegs {
    va: u64,
}

impl MmioRegs {
    /// # Safety
    /// `va` must be a live kernel mapping of at least `0x30`
    /// bytes of this SPI block, owned exclusively by the
    /// constructed controller.
    pub unsafe fn new(va: u64) -> Self {
        Self { va }
    }
}

impl ExynosSpiRegs for MmioRegs {
    fn read32(&self, off: u64) -> u32 {
        // SAFETY: constructor contract; offsets are the
        // block's 4-byte-aligned registers below 0x30.
        unsafe { narf_arch::mmio::read32(self.va + off) }
    }
    fn write32(&self, off: u64, val: u32) {
        // SAFETY: constructor contract, as read32.
        unsafe { narf_arch::mmio::write32(self.va + off, val) }
    }
}

/// One parsed DT node, `reg` already translated through
/// ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtNode {
    pub reg: u64,
    pub reg_size: u64,
    pub interrupts: Vec<u32>,
    /// `clocks` provider phandle + first specifier cell.
    pub clock: Option<(u32, u32)>,
    /// `num-cs` (binding default 1).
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

/// Parse the SPI node at `path`.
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
    let mut num_cs = 1;
    for (name, value) in props {
        match name {
            "compatible" => {
                if DT_COMPATIBLE
                    .iter()
                    .any(|c| fdt::compatible_matches(value, c))
                {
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
        .filter(|(_, size)| *size >= 0x30)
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
    /// `samsung,spi-feedback-delay` of the selected device
    /// (0..=3, FB_CLK field width).
    feedback_delay: u32,
}

/// The Exynos SPI master.
#[derive(Debug)]
pub struct ExynosSpi<R: ExynosSpiRegs> {
    name: String,
    regs: R,
    num_cs: u32,
    /// Core (CMU) clock rate when known; bounds `set_freq`.
    core_hz: Option<u32>,
    clock: Option<narf_clk::Clock>,
    state: IrqSafeSpinLock<State>,
    engine: IrqSafeSpinLock<()>,
}

impl<R: ExynosSpiRegs> ExynosSpi<R> {
    pub fn new(name: String, regs: R, num_cs: u32) -> Self {
        let bus = Self {
            name,
            regs,
            num_cs: core::cmp::max(num_cs, 1),
            core_hz: None,
            clock: None,
            state: IrqSafeSpinLock::new(State {
                mode: SpiMode::Mode0,
                cs: 0,
                feedback_delay: 0,
            }),
            engine: IrqSafeSpinLock::new(()),
        };
        bus.reset();
        bus
    }

    pub fn with_core_clock(name: String, regs: R, num_cs: u32, core_hz: u32) -> Self {
        let mut bus = Self::new(name, regs, num_cs);
        bus.core_hz = Some(core_hz);
        bus
    }

    pub fn clock(&self) -> Option<&narf_clk::Clock> {
        self.clock.as_ref()
    }

    /// Linux `s3c64xx_flush_fifo` shape: packet count off,
    /// channels off, software reset pulse, pending cleared,
    /// interrupts masked (this driver polls).
    fn reset(&self) {
        self.regs.write32(REG_PACKET_CNT, 0);
        let ch = self.regs.read32(REG_CH_CFG) & !(CH_RXCH_ON | CH_TXCH_ON);
        self.regs.write32(REG_CH_CFG, ch | CH_SW_RST);
        self.regs.write32(REG_CH_CFG, ch & !CH_SW_RST);
        self.regs.write32(REG_INT_EN, 0);
        self.regs.write32(REG_PENDING_CLR, PND_CLR_ALL);
        self.regs
            .write32(REG_CS, CS_NSC_CNT_2 | CS_AUTO | CS_SIG_INACT);
    }

    /// Program the selected device's feedback delay
    /// (`samsung,spi-feedback-delay`, FB_CLK[1:0]). Values
    /// above the field width refuse.
    pub fn set_feedback_delay(&self, delay: u32) -> Result<(), SpiError> {
        if delay > 3 {
            return Err(SpiError::HwError(delay));
        }
        self.state.lock().feedback_delay = delay;
        Ok(())
    }

    fn transfer_inner(&self, tx: &[u8], rx: &mut [u8]) -> Result<(), SpiError> {
        let len = core::cmp::max(tx.len(), rx.len());
        if len == 0 {
            return Ok(());
        }
        if len > PACKET_CNT_MASK as usize {
            return Err(SpiError::BufferTooLarge);
        }
        let (mode, feedback_delay) = {
            let state = self.state.lock();
            (state.mode, state.feedback_delay)
        };
        self.regs.write32(REG_FB_CLK, feedback_delay & 3);
        // Byte transfer size (MODE_CFG TSZ fields are 0),
        // RX ready level 1 so RX drains promptly.
        self.regs.write32(REG_MODE_CFG, 1 << MODE_RX_RDY_LVL_SHIFT);
        self.regs
            .write32(REG_PACKET_CNT, PACKET_CNT_EN | len as u32);
        let mut ch = CH_HS_EN | CH_RXCH_ON | CH_TXCH_ON;
        if mode.cpol() {
            ch |= CH_CPOL_L;
        }
        if mode.cpha() {
            ch |= CH_CPHA_B;
        }
        self.regs.write32(REG_CH_CFG, ch);
        // Assert CS (auto-CS quirk: SIG_INACT clear = active).
        self.regs.write32(REG_CS, CS_NSC_CNT_2 | CS_AUTO);

        let mut sent = 0usize;
        let mut received = 0usize;
        let result = (|| {
            for _ in 0..POLL_BUDGET {
                let status = self.regs.read32(REG_STATUS);
                if status & ST_ERRORS != 0 {
                    return Err(SpiError::HwError(status));
                }
                while sent < len && tx_fifo_level(self.regs.read32(REG_STATUS)) < FIFO_DEPTH {
                    let byte = if sent < tx.len() { tx[sent] } else { 0 };
                    self.regs.write32(REG_TX_DATA, u32::from(byte));
                    sent += 1;
                }
                let avail = core::cmp::min(rx_fifo_level(status) as usize, len - received);
                for _ in 0..avail {
                    let byte = self.regs.read32(REG_RX_DATA) as u8;
                    if received < rx.len() {
                        rx[received] = byte;
                    }
                    received += 1;
                }
                if received == len && self.regs.read32(REG_STATUS) & ST_TX_DONE != 0 {
                    return Ok(());
                }
                core::hint::spin_loop();
            }
            Err(SpiError::Timeout)
        })();

        // Deassert CS and stop the channels on every path.
        self.regs
            .write32(REG_CS, CS_NSC_CNT_2 | CS_AUTO | CS_SIG_INACT);
        self.regs
            .write32(REG_CH_CFG, ch & !(CH_RXCH_ON | CH_TXCH_ON));
        self.regs.write32(REG_PACKET_CNT, 0);
        result
    }
}

impl<R: ExynosSpiRegs> SpiBus for ExynosSpi<R> {
    fn transfer(&self, tx: &[u8], rx: &mut [u8]) -> Result<(), SpiError> {
        let _guard = self.engine.lock();
        self.transfer_inner(tx, rx)
    }

    fn transfer_full_duplex(&self, tx: &mut [u8], rx: &mut [u8]) -> Result<(), SpiError> {
        if tx.len() != rx.len() {
            return Err(SpiError::BufferTooLarge);
        }
        let _guard = self.engine.lock();
        // Copy TX out first: rx may alias the caller's view
        // of the same transaction buffer.
        let tx_copy: Vec<u8> = tx.to_vec();
        self.transfer_inner(&tx_copy, rx)?;
        tx.copy_from_slice(rx);
        Ok(())
    }

    fn set_mode(&self, mode: SpiMode) -> Result<(), SpiError> {
        self.state.lock().mode = mode;
        Ok(())
    }

    fn set_freq(&self, hz: u32) -> Result<(), SpiError> {
        if hz == 0 {
            return Err(SpiError::FrequencyOutOfRange);
        }
        // clk_from_cmu: the CMU owns the rate (module docs).
        // Refuse only what the known ceiling cannot reach.
        if let Some(core_hz) = self.core_hz {
            if hz > core_hz / CLK_DIV {
                return Err(SpiError::FrequencyOutOfRange);
            }
        }
        Ok(())
    }

    fn set_cs(&self, cs: u8) -> Result<(), SpiError> {
        if u32::from(cs) >= self.num_cs || cs > 0 {
            // One hardware CS (module docs); GPIO CS is a
            // wiring remainder, refused not faked.
            return Err(SpiError::InvalidCs);
        }
        self.state.lock().cs = cs;
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn of_node(&self) -> Option<String> {
        Some(self.name.clone())
    }

    fn num_chipselect(&self) -> u8 {
        u8::try_from(self.num_cs).unwrap_or(u8::MAX)
    }

    fn max_speed_hz(&self) -> u32 {
        self.core_hz.map_or(0, |core_hz| core_hz / CLK_DIV)
    }

    fn supports_messages(&self) -> bool {
        // write_then_read is a single transfer here, CS held.
        true
    }
}

/// Register the DT match. The Stage::Device `probe_all_dt`
/// walk binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "exynos-spi",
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
    // SAFETY: the DT node is this driver's exclusive claim
    // and `reg` is the firmware-described register window.
    let region = unsafe { narf_bus::claim_mmio(node.reg, node.reg_size, path) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?
        .keep();
    // SAFETY: region.virt is the live mapping just made.
    let regs = unsafe { MmioRegs::new(region.virt) };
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
        Some(core_hz) => ExynosSpi::with_core_clock(String::from(path), regs, node.num_cs, core_hz),
        None => ExynosSpi::new(String::from(path), regs, node.num_cs),
    };
    bus.clock = clock;
    // register_unique also creates the DT child devices
    // behind this controller (of_node = the node path).
    crate::registry::register_unique(Arc::new(bus));
    Ok(())
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "exynos_spi_tests.rs"]
mod tests;
