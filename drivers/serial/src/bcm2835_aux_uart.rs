// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/tty/serial/8250/8250_bcm2835aux.c
//   (GPL-2.0-or-later) The mini-UART as a 16550-like
//   port: `regshift = 2`, 8-deep FIFOs, the extra CNTL
//   register at index 8, and the clock taken from the
//   node's `clocks` (the aux gate), never assumed.
// - Documentation/devicetree/bindings/serial/
//   brcm,bcm2835-aux-uart.txt (GPL-2.0) and
//   arch/arm/boot/dts/broadcom/bcm283x.dtsi (GPL-2.0):
//   `serial@7e215040`, `reg = <0x7e215040 0x40>`,
//   `clocks = <&aux BCM2835_AUX_CLOCK_UART>`; the node
//   shape mirrored in the fixture tests.
// - BCM2835 ARM Peripherals, section 2.2 (Mini UART):
//   register offsets, CNTL/STAT/BAUD fields, and
//   baud = clock / (8 * (divisor + 1)).
// Modified for NARF. Attribution updated 2026-12-15.

//! BCM2835/BCM2711 mini-UART (`brcm,bcm2835-aux-uart`,
//! Pi 4 `uart1`, tracker #3565): the AUX block's
//! 16550-like UART, polled, registered in the serial
//! registry as [`crate::registry::UartFamily::Bcm2835Aux`]
//! so no consumer mistakes it for a plain 8250 (its
//! baud divisor lives in the BAUD register, not behind
//! LCR DLAB, and line control is 7/8-bit only — no
//! parity, no stop-bit selection).
//!
//! The clock is whatever the node's `clocks` resolves
//! to: the aux gate clock (specifier
//! `BCM2835_AUX_CLOCK_UART`) parented on the CPRMAN VPU
//! clock. The probe prepare/enables it — that is what
//! sets the mini-UART's bit in `AUX_ENABLES` — reads
//! the rate the provider reports, and derives the BAUD
//! divisor from that rate. No core frequency is
//! hardcoded anywhere in this driver: the historical
//! 250 MHz assumption (and the 48-vs-54 MHz PL011
//! question) is exactly the gibberish-console bug the
//! clock framework exists to prevent. When the clock
//! cannot be resolved or states no rate, the probe
//! defers before mapping or touching registers, the
//! same posture as the AUX SPI probe (#3835).
//!
//! RX is interrupt-driven when the tree describes
//! the nested AUX interrupt controller
//! (`brcm,bcm2835-aux-intc`): the probe binds child 0
//! through the demux, arms IER receive, and the
//! handler drains the 8-deep FIFO into a ring
//! [`MiniUart::read_byte`] pops before polling the
//! FIFO. When the cascade does not resolve, IER
//! stays masked and RX polls, exactly as before.
//!
//! What this slice does not do, by design / unresolved:
//! - TX interrupts: IER transmit stays masked and TX
//!   polls LSR, as Linux's 8250 core drives this port
//!   only once a tty layer owns the write path.
//! - Console integration: `chosen/stdout-path` naming
//!   the mini-UART (the Pi's default `serial0` when
//!   Bluetooth owns the PL011) is honoured by the early
//!   console, which preserves the firmware-programmed
//!   baud until this probe re-derives the divisor from
//!   the resolved aux clock. Early console RX stays
//!   polled; the probed port's RX is interrupt-driven
//!   (above).
//! - Flow control: CNTL auto-RTS/auto-CTS are left
//!   off, as Linux `8250_bcm2835aux` leaves them.
//! - Pin muxing: GPIO 14/15 ALT5 selection is the
//!   pinctrl/GPIO slice's job, as on Linux.
//! - Hardware validation. No Pi is attached to this
//!   lane; validation is fixture-only (register model +
//!   Pi-shaped DT).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

use crate::registry::{self, UartFamily, UartInfo};
use crate::uart_8250::UartBase;

/// The devicetree compatible (BCM2835 through BCM2711).
pub const COMPATIBLE: &str = "brcm,bcm2835-aux-uart";
/// The binding's `reg` size (`<0x7e215040 0x40>`); the
/// probe refuses a window too small for the BAUD
/// register.
pub const REG_WINDOW: u64 = 0x40;
/// Registry name for the (single) mini-UART.
pub const NAME: &str = "AUXUART-0";
/// Baud programmed when the node states no
/// `current-speed`: the conventional console rate,
/// derived from the resolved clock, not assumed of it.
pub const DEFAULT_BAUD: u32 = 115_200;

// Register offsets from the mini-UART base (BCM2835 ARM
// Peripherals 2.2; the first eight are the 16550 layout
// at regshift 2, CNTL/STAT/BAUD are the AUX extras).
const REG_IO: usize = 0x00;
const REG_IER: usize = 0x04;
#[allow(dead_code)]
const REG_IIR: usize = 0x08;
const REG_LCR: usize = 0x0c;
#[allow(dead_code)]
const REG_MCR: usize = 0x10;
const REG_LSR: usize = 0x14;
#[allow(dead_code)]
const REG_MSR: usize = 0x18;
#[allow(dead_code)]
const REG_SCRATCH: usize = 0x1c;
const REG_CNTL: usize = 0x20;
const REG_STAT: usize = 0x24;
const REG_BAUD: usize = 0x28;

// LCR bits.
const LCR_8BIT: u32 = 1 << 0;
// LSR bits.
const LSR_DATA_READY: u32 = 1 << 0;
const LSR_TX_EMPTY: u32 = 1 << 5;
// CNTL bits (`8250_bcm2835aux.c`).
const CNTL_RXEN: u32 = 1 << 0;
const CNTL_TXEN: u32 = 1 << 1;
// IER bits (BCM2835 ARM Peripherals 2.2): bit 0
// enables the receive interrupt, bit 1 transmit.
const IER_RX: u32 = 1 << 0;
/// IRQ RX ring capacity. The FIFO is 8 deep; the ring
/// absorbs a burst while the consumer is scheduled
/// out, and overflow drops (counted, never blocking
/// the handler).
pub const RX_RING_CAPACITY: usize = 256;
/// FIFO drains per IRQ delivery, bounded so a
/// continuously arriving stream cannot pin the
/// handler; the level source re-fires if bytes remain.
const RX_DRAIN_MAX: usize = 64;

/// BAUD divisor for `baud` from a `clock_hz` aux clock:
/// baud = clock / (8 * (divisor + 1)), rounded to the
/// nearest divisor as Linux's 8250 core rounds. `None`
/// when unrepresentable (zero clock/baud, baud above
/// clock/4, which rounds to no step at all, or a
/// divisor wider than the 16-bit register), where
/// Linux clips the baud to the supported range.
pub fn divisor_for(clock_hz: u32, baud: u32) -> Option<u16> {
    if clock_hz == 0 || baud == 0 {
        return None;
    }
    let denom = u64::from(baud) * 8;
    let steps = (u64::from(clock_hz) + denom / 2) / denom;
    if steps == 0 || steps > u64::from(u16::MAX) + 1 {
        return None;
    }
    Some((steps - 1) as u16)
}

/// The baud a `divisor` actually achieves at
/// `clock_hz` (what the registry reports is the
/// requested rate; this is the honest achieved one).
pub fn achieved_baud(clock_hz: u32, divisor: u16) -> u32 {
    if clock_hz == 0 {
        return 0;
    }
    clock_hz / (8 * (u32::from(divisor) + 1))
}

/// 32-bit register access to the mini-UART window (MMIO
/// in production, a register model in the smokes).
pub trait UartIo: Send + Sync + core::fmt::Debug {
    fn read32(&self, off: usize) -> u32;
    fn write32(&self, off: usize, val: u32);
}

/// The ioremapped window.
#[derive(Debug)]
pub struct Mmio {
    va: usize,
}

impl UartIo for Mmio {
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: `va` maps the node's whole `reg` window
        // as Device memory for the kernel's lifetime;
        // every offset used is inside the binding's 0x40
        // window and 4-byte aligned.
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }
    fn write32(&self, off: usize, val: u32) {
        // SAFETY: as in `read32`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) }
    }
}

/// Why configuring the port refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UartError {
    /// The requested baud is unrepresentable at the
    /// resolved clock rate ([`divisor_for`]).
    BadBaud,
}

/// IRQ RX ring: handler pushes, `read_byte` pops.
/// Full drops the newest byte and counts it.
#[derive(Debug)]
struct RxRing {
    buf: [u8; RX_RING_CAPACITY],
    head: usize,
    tail: usize,
    dropped: u64,
}

impl RxRing {
    const fn new() -> Self {
        Self {
            buf: [0; RX_RING_CAPACITY],
            head: 0,
            tail: 0,
            dropped: 0,
        }
    }
    fn push(&mut self, byte: u8) {
        let next = (self.head + 1) % RX_RING_CAPACITY;
        if next == self.tail {
            self.dropped += 1;
            return;
        }
        self.buf[self.head] = byte;
        self.head = next;
    }
    fn pop(&mut self) -> Option<u8> {
        if self.head == self.tail {
            return None;
        }
        let byte = self.buf[self.tail];
        self.tail = (self.tail + 1) % RX_RING_CAPACITY;
        Some(byte)
    }
}

/// One mini-UART port.
#[derive(Debug)]
pub struct MiniUart<I: UartIo> {
    io: I,
    /// Aux clock rate the divisor derives from, as the
    /// provider reported it at probe.
    clock_hz: u32,
    /// The resolved aux clock, held prepared/enabled
    /// for the life of the port: dropping it would
    /// clear the `AUX_ENABLES` bit under a live port.
    clock: Option<narf_clk::Clock>,
    state: IrqSafeSpinLock<Option<u32>>,
    rx: IrqSafeSpinLock<RxRing>,
}

impl<I: UartIo> MiniUart<I> {
    pub fn new(io: I, clock_hz: u32, clock: Option<narf_clk::Clock>) -> Self {
        Self {
            io,
            clock_hz,
            clock,
            state: IrqSafeSpinLock::new(None),
            rx: IrqSafeSpinLock::new(RxRing::new()),
        }
    }

    /// The aux clock rate in Hz.
    pub fn clock_hz(&self) -> u32 {
        self.clock_hz
    }

    /// The resolved aux clock held by this port, when
    /// the probe's resolution succeeded.
    pub fn clock(&self) -> Option<&narf_clk::Clock> {
        self.clock.as_ref()
    }

    /// Baud last programmed by [`MiniUart::configure`],
    /// when it has run.
    pub fn baud(&self) -> Option<u32> {
        *self.state.lock()
    }

    /// Program 8-bit, no-parity (the hardware has no
    /// parity) at `baud`: quiesce RX/TX while LCR/BAUD
    /// change, keep IER masked (the probe arms receive
    /// only after the demux child is bound, module
    /// docs), then enable RX and TX.
    pub fn configure(&self, baud: u32) -> Result<u32, UartError> {
        let divisor = divisor_for(self.clock_hz, baud).ok_or(UartError::BadBaud)?;
        let mut state = self.state.lock();
        self.io.write32(REG_CNTL, 0);
        self.io.write32(REG_IER, 0);
        self.io.write32(REG_LCR, LCR_8BIT);
        self.io.write32(REG_BAUD, u32::from(divisor));
        self.io.write32(REG_CNTL, CNTL_RXEN | CNTL_TXEN);
        *state = Some(baud);
        Ok(achieved_baud(self.clock_hz, divisor))
    }

    /// Write one byte, blocking until the TX FIFO can
    /// accept it (LSR TX-empty, the 16550 THRE shape).
    pub fn write_byte(&self, byte: u8) {
        while self.io.read32(REG_LSR) & LSR_TX_EMPTY == 0 {
            core::hint::spin_loop();
        }
        self.io.write32(REG_IO, u32::from(byte));
    }

    /// Read one received byte: IRQ ring first, then
    /// the RX FIFO directly (the polled fallback, and
    /// bytes that arrived before IER was armed).
    pub fn read_byte(&self) -> Option<u8> {
        if let Some(byte) = self.rx.lock().pop() {
            return Some(byte);
        }
        if self.io.read32(REG_LSR) & LSR_DATA_READY == 0 {
            return None;
        }
        Some(self.io.read32(REG_IO) as u8)
    }

    /// Arm the receive interrupt (IER bit 0). Call
    /// only with the demux child bound; the child is
    /// enabled after this, so no delivery can precede
    /// the handler.
    pub fn enable_rx_irq(&self) {
        self.io.write32(REG_IER, IER_RX);
    }

    /// Mask every interrupt source (IER = 0), the
    /// polled posture.
    pub fn disable_irqs(&self) {
        self.io.write32(REG_IER, 0);
    }

    /// Drain the RX FIFO into the ring; the IRQ
    /// handler's whole job. Returns bytes moved.
    /// Bounded by [`RX_DRAIN_MAX`] (module docs).
    pub fn irq_rx_drain(&self) -> usize {
        let mut moved = 0;
        while moved < RX_DRAIN_MAX && self.io.read32(REG_LSR) & LSR_DATA_READY != 0 {
            let byte = self.io.read32(REG_IO) as u8;
            self.rx.lock().push(byte);
            moved += 1;
        }
        moved
    }

    /// Bytes dropped on ring overflow since probe.
    pub fn rx_dropped(&self) -> u64 {
        self.rx.lock().dropped
    }

    /// Raw STAT word: FIFO levels and idle/full flags
    /// for the interrupt slice and diagnostics.
    pub fn stat(&self) -> u32 {
        self.io.read32(REG_STAT)
    }
}

/// One parsed DT node, `reg` already translated to a CPU
/// physical address through ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtUart {
    pub path: String,
    pub reg: u64,
    pub reg_size: u64,
    /// Raw `interrupts` specifier cells (the one-cell
    /// AUX child specifier when the tree describes the
    /// demux), recorded for diagnostics; binding
    /// resolves through `of_irq`, not these cells.
    pub interrupts: Vec<u32>,
    /// `clocks` provider phandle + specifier (the aux
    /// gate, specifier 0), when declared.
    pub clock: Option<(u32, u32)>,
    /// `current-speed`, when the tree states the rate
    /// firmware left the port at.
    pub current_speed: Option<u32>,
}

/// Why DT discovery declined.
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

/// Parse the mini-UART node at `path` (the bus DT-match
/// probe contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtUart, DtError> {
    let mut found: Option<Result<DtUart, DtError>> = None;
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
) -> Result<DtUart, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut ours = false;
    let mut reg = None;
    let mut interrupts = Vec::new();
    let mut clocks = None;
    let mut current_speed = None;
    for (name, value) in props {
        match name {
            "compatible" => ours = fdt::compatible_matches(value, COMPATIBLE),
            "reg" => reg = translator.translate_reg(cells, value, 0),
            "interrupts" => interrupts = cells_of(value).collect(),
            "clocks" => clocks = Some(value),
            "current-speed" => current_speed = cells_of(value).next(),
            _ => {}
        }
    }
    if !ours {
        return Err(DtError::NotOurs);
    }
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= REG_WINDOW)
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
    Ok(DtUart {
        path: String::from(path),
        reg,
        reg_size,
        interrupts,
        clock,
        current_speed,
    })
}

/// One bound mini-UART: its DT node, the port, and
/// the AUX demux child line retaining IRQ delivery
/// (`None` when RX polls).
type BoundMiniUart = (
    DtUart,
    Arc<MiniUart<Mmio>>,
    Option<narf_interrupts::bcm2835_aux_intc::ChildLine>,
);

static BOUND: IrqSafeSpinLock<Vec<BoundMiniUart>> = IrqSafeSpinLock::new(Vec::new());

/// AUX child 0 handler: drain the FIFO into the ring.
/// `None` when the FIFO was empty (spurious or a
/// sibling's delivery misrouted), so the demux/parent
/// accounting stays honest.
fn aux_uart_irq(_cookie: u64) -> narf_interrupts::IrqStatus {
    match port() {
        Some(port) if port.irq_rx_drain() > 0 => narf_interrupts::IrqStatus::Handled,
        _ => narf_interrupts::IrqStatus::None,
    }
}

/// Whether a mini-UART is bound.
pub fn bound() -> bool {
    !BOUND.lock().is_empty()
}

/// The bound port, once probed: polled consumers reach
/// the hardware through this handle (or rebuild one
/// from the registry entry's `virt`).
pub fn port() -> Option<Arc<MiniUart<Mmio>>> {
    BOUND.lock().first().map(|(_, port, _)| port.clone())
}

/// Register the DT match. The Stage::Device
/// `probe_all_dt` walk binds the enabled node in tree
/// order; the aux clock node sits ahead of this one, so
/// the gate provider is registered when this probe
/// resolves its clock. A disabled node (the base Pi
/// tree's `uart1` until an overlay enables it) binds
/// nothing.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm2835-aux-uart",
        compatible: &[COMPATIBLE],
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        DtError::BadReg => narf_bus::ProbeError::BadDevice,
    })?;
    if BOUND.lock().iter().any(|(n, _, _)| n.path == node.path) {
        return Ok(());
    }
    // Clock first, before mapping or touching registers:
    // prepare/enable is what ungates the block in
    // AUX_ENABLES, and the divisor derives from the
    // rate the provider reports. Without either, defer
    // (module docs) — never a hardcoded core rate.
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
                "bcm2835-aux-uart: aux clock unavailable, deferring",
            ));
        }
    };
    // SAFETY: the DT node is this driver's exclusive
    // claim (the bus DT-match registry binds a node at
    // most once) and `reg` is the firmware-described
    // register window, at least the binding's 0x40
    // bytes.
    let claim = unsafe { narf_bus::claim_mmio(node.reg, node.reg_size, path) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let region = claim.region();
    let baud = node
        .current_speed
        .filter(|&speed| speed != 0)
        .unwrap_or(DEFAULT_BAUD);
    let port = Arc::new(MiniUart::new(
        Mmio {
            va: region.virt as usize,
        },
        clock_hz,
        Some(clock),
    ));
    let achieved = port
        .configure(baud)
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    claim.keep();
    let _ = writeln!(
        narf_console::Writer,
        "  bcm2835-aux-uart {}: bound at {:#x}, clock {clock_hz} Hz, \
         baud {baud} (achieved {achieved})",
        node.path,
        node.reg,
    );
    let base = UartBase::Mmio(PhysAddr::new(node.reg));
    if !registry::uarts().iter().any(|u| u.base == base) {
        registry::register(UartInfo {
            base,
            // 16550 layout at 4-byte stride (Linux
            // regshift = 2); CNTL/STAT/BAUD sit past the
            // 8250 file, which is why the kind is its own
            // family rather than Uart8250.
            reg_shift: 2,
            clock_hz,
            // The AUX child line is bound through the
            // demux below, not an ISA-style line.
            irq: None,
            name: NAME,
            baud,
            kind: UartFamily::Bcm2835Aux,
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
    // Bind AUX child 0 through the demux when the tree
    // describes it: request masked, publish the port
    // (the handler reaches it through `port()`), arm
    // IER receive, then enable the child. Any refusal
    // leaves the polled posture with IER masked.
    // SAFETY: the GIC/ARMCTRL cascade precedes device
    // probes; the handler and the bound port live for
    // the kernel's lifetime once pushed below, and the
    // child stays software-masked until `enable`.
    let child = unsafe {
        narf_interrupts::bcm2835_aux_intc::request_child(
            blob,
            &node.path,
            0,
            narf_interrupts::IrqAction {
                name: "bcm2835-aux-uart",
                cookie: 0,
                handler: aux_uart_irq,
                domain: narf_lib::id::DomainId::DRIVER_3,
            },
            true,
        )
    }
    .ok();
    let irq_bound = child.is_some();
    BOUND.lock().push((node, port.clone(), child));
    if irq_bound {
        port.enable_rx_irq();
        if let Some((_, _, Some(line))) = BOUND.lock().last() {
            line.enable();
        }
    }
    let _ = writeln!(
        narf_console::Writer,
        "  bcm2835-aux-uart RX: {}",
        if irq_bound {
            "interrupt-driven via AUX demux child 0"
        } else {
            "polled (no AUX demux in tree)"
        }
    );
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "bcm2835_aux_uart_tests.rs"]
mod tests;

// ── Mini-UART console route (#3565 remainder) ───────────────
//
// Pi default `serial0` is the mini-UART when Bluetooth owns
// the PL011. The early console route is chosen from the
// DT `chosen/stdout-path` (via `/aliases`): a path naming
// the AUX UART node selects mini-UART, a PL011 path keeps
// PL011, and anything unrecognised falls back to PL011
// (the pre-existing console), never to silence.

/// Which UART the early console drives.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConsoleRoute {
    Pl011,
    MiniUart,
}

/// Resolve `stdout-path` (already alias-expanded, options
/// after `:` stripped by the caller or here) to a route.
/// `aux_path` / `pl011_path` are the DT node paths of the
/// two UARTs when present.
pub fn console_route(
    stdout_path: Option<&str>,
    aux_path: Option<&str>,
    pl011_path: Option<&str>,
) -> ConsoleRoute {
    let Some(path) = stdout_path else {
        return ConsoleRoute::Pl011;
    };
    let path = path.split(':').next().unwrap_or(path);
    if aux_path == Some(path) {
        return ConsoleRoute::MiniUart;
    }
    if pl011_path == Some(path) {
        return ConsoleRoute::Pl011;
    }
    // Compatible-string forms some firmware writes.
    if path.contains("aux-uart") || path.contains("mini-uart") {
        return ConsoleRoute::MiniUart;
    }
    ConsoleRoute::Pl011
}

/// Default baud when `current-speed` is absent: 115200,
/// the Pi firmware console rate (Daniel call recorded on
/// #3565; a stated `current-speed` always wins).
pub fn console_baud(current_speed: Option<u32>) -> u32 {
    current_speed.filter(|b| *b > 0).unwrap_or(115_200)
}

/// Early page-table RAM donation plan (#3565 item 2):
/// donate RAM below the linear-map window only in whole
/// 2 MiB blocks that do not overlap the kernel image,
/// DTB, or spin-table release words. Returns the donatable
/// `(base, len)` runs from `ram` after carving `reserved`.
pub fn donatable_runs(ram: (u64, u64), reserved: &[(u64, u64)]) -> alloc::vec::Vec<(u64, u64)> {
    const BLOCK: u64 = 2 * 1024 * 1024;
    let mut runs = alloc::vec::Vec::new();
    let start = ram.0.div_ceil(BLOCK) * BLOCK;
    let end = (ram.0 + ram.1) / BLOCK * BLOCK;
    let mut cur = start;
    while cur + BLOCK <= end {
        let block = (cur, BLOCK);
        let overlaps = reserved
            .iter()
            .any(|r| block.0 < r.0 + r.1 && r.0 < block.0 + block.1);
        if overlaps {
            cur += BLOCK;
            continue;
        }
        match runs.last_mut() {
            Some((base, len)) if cur == *base + *len => *len += BLOCK,
            _ => runs.push(block),
        }
        cur += BLOCK;
    }
    runs
}

#[cfg(test)]
mod console_route_tests {
    use super::*;

    #[test]
    fn route_and_baud() {
        let aux = "/soc/serial@7e215040";
        let pl011 = "/soc/serial@7e201000";
        assert_eq!(
            console_route(Some(aux), Some(aux), Some(pl011)),
            ConsoleRoute::MiniUart
        );
        assert_eq!(
            console_route(
                Some("/soc/serial@7e201000:115200n8"),
                Some(aux),
                Some(pl011)
            ),
            ConsoleRoute::Pl011
        );
        assert_eq!(
            console_route(None, Some(aux), Some(pl011)),
            ConsoleRoute::Pl011
        );
        assert_eq!(console_baud(None), 115_200);
        assert_eq!(console_baud(Some(9600)), 9600);
    }

    #[test]
    fn donation_carves_reserved() {
        let runs = donatable_runs((0, 16 * 1024 * 1024), &[(0x80000, 0x100000)]);
        // First 2 MiB block holds the image: donated from 2 MiB.
        assert_eq!(runs, alloc::vec![(2 * 1024 * 1024, 14 * 1024 * 1024)]);
    }
}
