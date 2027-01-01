// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/linux/serial_s3c.h (GPL-2.0-or-later)
//   Register offsets and ULCON/UCON/UFCON bit definitions
//   mirror that header; UFRACVAL at 0x2c is the Exynos
//   fractional divisor register (`has_fracval` in
//   drivers/tty/serial/samsung_tty.c).
// - Documentation/devicetree/bindings/serial/samsung_uart.yaml
//   (GPL-2.0-only OR BSD-2-Clause) Compatible strings,
//   `clocks`/`clock-names`, `samsung,uart-fifosize`.
// Modified for NARF.

//! Samsung Exynos UART (s3c2410-family register file), the
//! GS201 (Pixel 7 `panther`) serial host (tracker #5676,
//! D4 #5694).
//!
//! Evidence: the stock panther base DT carries twenty
//! `samsung,exynos-uart` nodes (`serial@10900000` …
//! `serial@181c0000`, `reg` size 0x1000, all disabled in the
//! base tree; overlays enable the wired ones), and the
//! BCM4389 Bluetooth (#5739) sits behind the APM UART.
//! No Exynos UART driver existed in tree. GS101/GS201 USI
//! blocks allow only 32-bit register accesses, which is
//! all this driver issues.
//!
//! Polled port over a fixture-testable register seam,
//! registered in the serial registry as
//! [`crate::registry::UartFamily::Exynos`] so no consumer
//! rebuilds it as an 8250 or PL011. Baud programming uses
//! UBRDIV + UFRACVAL: `baud = clock / (16 * (UBRDIV + 1 +
//! UFRACVAL/16))`, which is what makes multi-megabaud BT
//! rates reachable from a CMU clock that does not divide
//! evenly.
//!
//! Honest limits:
//! - The clock is whatever the node's `clocks` resolves to;
//!   when it cannot be resolved or states no rate the probe
//!   defers before touching registers (the bcm2835-aux
//!   posture) — no baud-clock rate is invented, so ports
//!   bind only once a GS201 CMU provider states rates.
//! - USI option/clock-gating setup (HWACG manual control)
//!   is not modelled: the vendor DT shape for the USI
//!   wrapper on panther is not yet evidenced, and poking
//!   wrapper registers by guess could gate the block off.
//!   Named remainder with the CMU provider.
//! - Interrupts are parsed and recorded, not bound; RX/TX
//!   poll `UTRSTAT`. DMA, modem control beyond registry
//!   publication, and console integration are absent.
//! - Bluetooth H4/H5 binding refuses the Exynos family for
//!   now (no byte-port rebuild yet); the bound port is
//!   reachable polled via [`ports`]. Wiring BT over this
//!   UART is the consumer slice.
//! - Silicon UNRUN.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

use crate::registry::{self, UartFamily, UartInfo};
use crate::uart_8250::UartBase;

/// `of_match_table` rows this driver claims. The first is
/// the string in the stock panther base DT.
pub const DT_COMPATIBLE: [&str; 2] = ["samsung,exynos-uart", "google,gs101-uart"];
/// Baud programmed when the node states no `current-speed`.
pub const DEFAULT_BAUD: u32 = 115_200;
/// Registry names by bind index (the registry name is
/// `&'static`); ports past the table share the last name
/// and are distinguished by base address.
const NAMES: [&str; 8] = [
    "EXYNOS-UART-0",
    "EXYNOS-UART-1",
    "EXYNOS-UART-2",
    "EXYNOS-UART-3",
    "EXYNOS-UART-4",
    "EXYNOS-UART-5",
    "EXYNOS-UART-6",
    "EXYNOS-UART-7",
];

// Register offsets (`serial_s3c.h`).
const REG_ULCON: u64 = 0x00;
const REG_UCON: u64 = 0x04;
const REG_UFCON: u64 = 0x08;
#[allow(dead_code)]
const REG_UMCON: u64 = 0x0c;
const REG_UTRSTAT: u64 = 0x10;
#[allow(dead_code)]
const REG_UERSTAT: u64 = 0x14;
#[allow(dead_code)]
const REG_UFSTAT: u64 = 0x18;
#[allow(dead_code)]
const REG_UMSTAT: u64 = 0x1c;
const REG_UTXH: u64 = 0x20;
const REG_URXH: u64 = 0x24;
const REG_UBRDIV: u64 = 0x28;
const REG_UFRACVAL: u64 = 0x2c;

// ULCON bits.
const ULCON_CS8: u32 = 3;
#[allow(dead_code)]
const ULCON_STOPB: u32 = 1 << 2;
#[allow(dead_code)]
const ULCON_PEVEN: u32 = 5 << 3;
#[allow(dead_code)]
const ULCON_PODD: u32 = 4 << 3;

// UCON bits: RX/TX mode fields select interrupt-or-polling
// (01); level-triggered interrupt selection.
const UCON_RXIRQMODE: u32 = 1 << 0;
const UCON_TXIRQMODE: u32 = 1 << 2;
const UCON_RXILEVEL: u32 = 1 << 8;
const UCON_TXILEVEL: u32 = 1 << 9;

// UFCON bits.
const UFCON_FIFOMODE: u32 = 1 << 0;
const UFCON_RESETRX: u32 = 1 << 1;
const UFCON_RESETTX: u32 = 1 << 2;

// UTRSTAT bits.
const UTRSTAT_RXDR: u32 = 1 << 0;
const UTRSTAT_TXFE: u32 = 1 << 1;
#[allow(dead_code)]
const UTRSTAT_TXE: u32 = 1 << 2;

/// Poll budget per TX wait.
const POLL_BUDGET: u32 = 1_000_000;

/// UBRDIV/UFRACVAL pair and the baud they achieve, or
/// `None` when unrepresentable (zero inputs, or the clock
/// cannot reach the rate: divisor would underflow).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BaudDivisor {
    pub ubrdiv: u32,
    pub ufracval: u32,
    pub achieved: u32,
}

pub fn divisor_for(clock_hz: u32, baud: u32) -> Option<BaudDivisor> {
    if clock_hz == 0 || baud == 0 {
        return None;
    }
    // D = clock / (16 * baud); UBRDIV + 1 = floor(D),
    // UFRACVAL = round(frac(D) * 16). Work in D*16 units:
    // d16 = clock / baud, rounded to nearest.
    let d16 = (u64::from(clock_hz) + u64::from(baud) / 2) / u64::from(baud);
    if d16 < 16 {
        // Even UBRDIV=0/UFRACVAL=0 runs faster than asked
        // by more than the fractional step can correct.
        return None;
    }
    let ubrdiv = u32::try_from(d16 / 16 - 1).ok()?;
    if ubrdiv > 0xffff {
        return None;
    }
    let ufracval = (d16 % 16) as u32;
    let achieved = (u64::from(clock_hz) / d16) as u32;
    Some(BaudDivisor {
        ubrdiv,
        ufracval,
        achieved,
    })
}

/// Register-level access to one UART window.
pub trait ExynosUartRegs: Send + Sync + core::fmt::Debug {
    fn read32(&self, off: u64) -> u32;
    fn write32(&self, off: u64, val: u32);
}

/// Production [`ExynosUartRegs`] over an ioremapped window.
#[derive(Debug)]
pub struct MmioRegs {
    va: u64,
}

impl MmioRegs {
    /// # Safety
    /// `va` must be a live kernel mapping of at least `0x30`
    /// bytes of this UART block, owned exclusively by the
    /// constructed port.
    pub unsafe fn new(va: u64) -> Self {
        Self { va }
    }
}

impl ExynosUartRegs for MmioRegs {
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
    pub path: String,
    pub reg: u64,
    pub reg_size: u64,
    pub interrupts: Vec<u32>,
    /// `clocks` provider phandle + first specifier cell
    /// (the baud clock), when declared.
    pub clock: Option<(u32, u32)>,
    /// `current-speed`, when stated.
    pub current_speed: Option<u32>,
    /// `samsung,uart-fifosize`, when stated.
    pub fifo_size: Option<u32>,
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

/// Parse the UART node at `path`.
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtNode, DtError> {
    let mut found: Option<Result<DtNode, DtError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() || full_path(node_path) != path {
            return;
        }
        found = Some(parse_props(blob, path, props, cells, translator));
    });
    found.unwrap_or(Err(DtError::NotOurs))
}

fn parse_props(
    blob: &[u8],
    path: &str,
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
    let mut current_speed = None;
    let mut fifo_size = None;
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
            "current-speed" => current_speed = cells_of(value).next(),
            "samsung,uart-fifosize" => fifo_size = cells_of(value).next(),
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
        path: String::from(path),
        reg,
        reg_size,
        interrupts,
        clock,
        current_speed,
        fifo_size,
    })
}

/// A bound Exynos UART port, polled.
#[derive(Debug)]
pub struct ExynosUart<R: ExynosUartRegs> {
    regs: R,
    clock_hz: u32,
    clock: Option<narf_clk::Clock>,
}

impl<R: ExynosUartRegs> ExynosUart<R> {
    pub fn new(regs: R, clock_hz: u32) -> Self {
        Self {
            regs,
            clock_hz,
            clock: None,
        }
    }

    pub fn clock_hz(&self) -> u32 {
        self.clock_hz
    }

    /// Program 8N1, FIFO mode with both FIFOs reset,
    /// interrupt-or-polling RX/TX mode, and the baud
    /// divisor. Returns the achieved baud, or `None` when
    /// the rate is unrepresentable from the clock (nothing
    /// is programmed then).
    pub fn configure(&self, baud: u32) -> Option<u32> {
        let divisor = divisor_for(self.clock_hz, baud)?;
        self.regs.write32(REG_ULCON, ULCON_CS8);
        self.regs
            .write32(REG_UFCON, UFCON_FIFOMODE | UFCON_RESETRX | UFCON_RESETTX);
        self.regs.write32(
            REG_UCON,
            UCON_RXIRQMODE | UCON_TXIRQMODE | UCON_RXILEVEL | UCON_TXILEVEL,
        );
        self.regs.write32(REG_UBRDIV, divisor.ubrdiv);
        self.regs.write32(REG_UFRACVAL, divisor.ufracval);
        Some(divisor.achieved)
    }

    /// Transmit one byte, polling TX FIFO empty. `false`
    /// when the poll budget expires (stuck/blocked port).
    pub fn write_byte(&self, byte: u8) -> bool {
        for _ in 0..POLL_BUDGET {
            if self.regs.read32(REG_UTRSTAT) & UTRSTAT_TXFE != 0 {
                self.regs.write32(REG_UTXH, u32::from(byte));
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    /// Receive one byte when RX data is ready.
    pub fn read_byte(&self) -> Option<u8> {
        if self.regs.read32(REG_UTRSTAT) & UTRSTAT_RXDR != 0 {
            Some(self.regs.read32(REG_URXH) as u8)
        } else {
            None
        }
    }

    /// Whether the TX FIFO is empty.
    pub fn tx_empty(&self) -> bool {
        self.regs.read32(REG_UTRSTAT) & UTRSTAT_TXFE != 0
    }
}

static BOUND: IrqSafeSpinLock<Vec<(String, Arc<ExynosUart<MmioRegs>>)>> =
    IrqSafeSpinLock::new(Vec::new());

/// Snapshot of bound ports as (DT path, port) pairs.
pub fn ports() -> Vec<(String, Arc<ExynosUart<MmioRegs>>)> {
    BOUND.lock().clone()
}

/// Register the DT match. The Stage::Device `probe_all_dt`
/// walk binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "exynos-uart",
        compatible: &DT_COMPATIBLE,
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        DtError::BadReg => narf_bus::ProbeError::BadDevice,
    })?;
    if BOUND.lock().iter().any(|(p, _)| p == &node.path) {
        return Ok(());
    }
    // Clock first, before mapping or touching registers:
    // the divisor derives from the rate the provider
    // reports. Without either, defer (module docs).
    narf_clk::register_dt_fixed_clocks(blob);
    let clock = node.clock.and_then(|(phandle, specifier)| {
        let clock = narf_clk::lookup_recorded(phandle, specifier).ok()?;
        clock.prepare_enable().ok()?;
        Some(clock)
    });
    let clock_hz = clock
        .as_ref()
        .and_then(|clock| clock.rate().ok())
        .filter(|&rate| rate != 0 && rate <= u64::from(u32::MAX))
        .map(|rate| rate as u32);
    let (clock, clock_hz) = match (clock, clock_hz) {
        (Some(clock), Some(clock_hz)) => (clock, clock_hz),
        _ => {
            return Err(narf_bus::ProbeError::Other(
                "exynos-uart: baud clock unavailable, deferring",
            ));
        }
    };
    // SAFETY: the DT node is this driver's exclusive claim
    // and `reg` is the firmware-described register window.
    let claim = unsafe { narf_bus::claim_mmio(node.reg, node.reg_size, path) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let region = claim.region();
    let baud = node
        .current_speed
        .filter(|&speed| speed != 0)
        .unwrap_or(DEFAULT_BAUD);
    // SAFETY: region.virt is the live mapping just made.
    let mut port = ExynosUart::new(unsafe { MmioRegs::new(region.virt) }, clock_hz);
    port.clock = Some(clock);
    let achieved = port
        .configure(baud)
        .ok_or(narf_bus::ProbeError::BadDevice)?;
    claim.keep();
    let _ = writeln!(
        narf_console::Writer,
        "  exynos-uart {}: bound at {:#x}, clock {clock_hz} Hz, baud {baud} (achieved {achieved})",
        node.path,
        node.reg,
    );
    let base = UartBase::Mmio(PhysAddr::new(node.reg));
    let index = BOUND.lock().len();
    if !registry::uarts().iter().any(|u| u.base == base) {
        registry::register(UartInfo {
            base,
            // 32-bit registers at their byte offsets; no
            // 8250-style stride applies.
            reg_shift: 0,
            clock_hz,
            irq: None,
            name: NAMES[core::cmp::min(index, NAMES.len() - 1)],
            baud,
            kind: UartFamily::Exynos,
            regs: Some(region),
        });
    }
    let console = narf_firmware_fdt::console::stdout_console_node(blob);
    if console.is_none_or(|console| console.base != node.reg) {
        crate::serdev::controller_add(
            base,
            crate::serdev::ControllerNode::Of(narf_bus::of_bus::OfNode {
                blob,
                path: node.path.clone(),
            }),
        );
    }
    BOUND.lock().push((node.path.clone(), Arc::new(port)));
    Ok(())
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "exynos_uart_tests.rs"]
mod tests;
