// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/spi/spi-bcm2835aux.c (GPL-2.0-or-later)
//   Register offsets, CNTL0/CNTL1/STAT bit definitions, the
//   variable-width 3-byte FIFO chunk packing, the TXHOLD-vs-IO
//   write choice, the reset sequence (CNTL1 = 0, CNTL0 =
//   CLEARFIFO) and the SPEED divider formula mirror that driver.
// - arch/arm/boot/dts/broadcom/bcm283x.dtsi (GPL-2.0)
//   Node shapes mirrored in the fixture tests (`spi@7e215080`,
//   `spi@7e2150c0`, `reg = <... 0x40>`).
// Modified for NARF. Attribution updated 2026-12-14.

//! Broadcom BCM2835 auxiliary SPI master
//! (`brcm,bcm2835-aux-spi`), the Pi's SPI1/SPI2 hosts in the AUX
//! block shared with the mini-UART (tracker #3565).
//!
//! Linux binds the compatible in `spi-bcm2835aux.c`; this is a
//! different register block from the main SPI0/SPI3-6 hosts in
//! [`super::bcm2835`]. This slice is a polled PIO master over a
//! fixture-testable register seam, registered into the crate's
//! bus registry from the DT platform probe (`reg` translated
//! through ancestor `ranges`, `0x7e215080` -> `0xfe215080` on
//! Pi 4): a transfer programs `CNTL1`/`CNTL0` (enable,
//! variable-width, MSB-first, CPOL edge select, SPEED divider),
//! feeds the FIFO in variable-width chunks of up to 3 bytes
//! (`TXHOLD` while more chunks remain, `IO` for the last, as
//! Linux does), drains `IO` on `STAT` RX level, then runs the
//! Linux reset sequence.
//!
//! What this slice does not do, by design / unresolved:
//! - AUX block enable: on Linux the `clocks` provider is
//!   `clk-bcm2835-aux`, and its prepare/enable is what sets this
//!   peripheral's bit in the shared `AUX_ENABLES` register; the
//!   SPI driver itself never touches that register. NARF's
//!   provider is `bcm2835_aux_clk` in `drivers/platform`; the
//!   probe resolves `clocks` through the clock framework and,
//!   when resolution or the rate fails (no provider bound, or
//!   its parent VPU rate unstated), refuses *before* mapping or
//!   touching the registers, leaving the node unbound for a
//!   later walk (the DT registry's deferred-probe posture). No
//!   clock rate is invented, and a bus whose block may still
//!   be clock-gated is never registered.
//! - Chip-selects: Linux does not rely on the native CS lines
//!   (they assert together and ignore CS-high) and uses
//!   `cs-gpios`; `num_chipselect = 1` is kept only for legacy
//!   DT. `cs-gpios` are not parsed here either, so only CS0 is
//!   accepted and no GPIO CS is driven.
//! - CPHA: Linux advertises `SPI_CPOL | SPI_CS_HIGH | SPI_NO_CS`
//!   only — no `SPI_CPHA` — and its prepare path selects the
//!   in/out edges from CPOL alone. Modes 1 and 3 are therefore
//!   refused rather than silently run as modes 0/2.
//! - Interrupts: SPI1/SPI2 bind AUX demux children 1/2
//!   (`bcm2835_aux_intc`, as the mini-UART binds child 0)
//!   when the tree describes them. A bound bus runs
//!   transfers interrupt-driven in Linux's shape
//!   (`spi-bcm2835aux.c`): `CNTL1` TXEMPTY|IDLE enables
//!   armed per transfer, the handler runs the FIFO helper,
//!   TXEMPTY dropped once everything is queued, both
//!   dropped at completion. The synchronous `SpiBus`
//!   caller waits for the handler to finish the owned
//!   staging buffers; no caller buffer is touched from
//!   IRQ context. Without a demux in tree the polled
//!   transfer is unchanged.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

use crate::registry::BusLock;
use crate::{SpiBus, SpiError, SpiMode};

/// `of_match_table` row this driver claims.
pub const DT_COMPATIBLE: [&str; 1] = ["brcm,bcm2835-aux-spi"];

// Register offsets (`spi-bcm2835aux.c`). Note the datasheet's
// IO/PEEK order is swapped versus Linux; Linux is followed.
const REG_CNTL0: u64 = 0x00;
const REG_CNTL1: u64 = 0x04;
const REG_STAT: u64 = 0x08;
#[allow(dead_code)]
const REG_PEEK: u64 = 0x0c;
const REG_IO: u64 = 0x20;
const REG_TXHOLD: u64 = 0x30;

// CNTL0 bits.
const CNTL0_SPEED_SHIFT: u32 = 20;
const CNTL0_SPEED_MAX: u32 = 0xfff;
#[allow(dead_code)]
const CNTL0_CS_MASK: u32 = 0x000e_0000;
const CNTL0_VAR_WIDTH: u32 = 1 << 14;
const CNTL0_ENABLE: u32 = 1 << 11;
const CNTL0_IN_RISING: u32 = 1 << 10;
const CNTL0_CLEARFIFO: u32 = 1 << 9;
const CNTL0_OUT_RISING: u32 = 1 << 8;
const CNTL0_CPOL: u32 = 1 << 7;
const CNTL0_MSBF_OUT: u32 = 1 << 6;

// CNTL1 bits. TXEMPTY/IDLE are the interrupt enables
// Linux arms per transfer (`bcm2835aux_spi_interrupt`
// refuses delivery when both are clear).
const CNTL1_TXEMPTY: u32 = 1 << 7;
const CNTL1_IDLE: u32 = 1 << 6;
const CNTL1_MSBF_IN: u32 = 1 << 1;

// STAT bits.
const STAT_RX_LVL_MASK: u32 = 0x00ff_0000;
const STAT_TX_FULL: u32 = 1 << 10;
#[allow(dead_code)]
const STAT_BUSY: u32 = 1 << 6;

/// Bytes per variable-width FIFO chunk (Linux packs up to 3).
const CHUNK: usize = 3;
/// Linux keeps at most 12 bytes pending in the FIFO.
const MAX_PENDING: usize = 12;
/// Poll budget per wait, matching the other polled drivers here.
const POLL_BUDGET: u32 = 1_000_000;

/// Register-level access to one AUX SPI window.
pub trait AuxRegs: Send + Sync + core::fmt::Debug {
    fn read32(&self, off: u64) -> u32;
    fn write32(&self, off: u64, val: u32);
}

/// Production [`AuxRegs`] over an ioremapped window.
#[derive(Debug)]
pub struct MmioRegs {
    va: u64,
}

impl MmioRegs {
    /// # Safety
    /// `va` must be a live kernel mapping of at least `0x34`
    /// bytes of this AUX SPI block, owned exclusively by the
    /// constructed controller.
    pub unsafe fn new(va: u64) -> Self {
        Self { va }
    }
}

impl AuxRegs for MmioRegs {
    fn read32(&self, off: u64) -> u32 {
        // SAFETY: constructor contract; offsets are the block's
        // 4-byte-aligned registers below 0x34.
        unsafe { narf_arch::mmio::read32(self.va + off) }
    }
    fn write32(&self, off: u64, val: u32) {
        // SAFETY: constructor contract, as read32.
        unsafe { narf_arch::mmio::write32(self.va + off, val) }
    }
}

/// One parsed DT node, `reg` already translated to a CPU
/// physical address through ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtNode {
    pub reg: u64,
    pub reg_size: u64,
    /// Raw `interrupts` specifier cells (the shared AUX IRQ).
    pub interrupts: Vec<u32>,
    /// `clocks` provider phandle + first specifier cell, when
    /// the node declares one. On Linux this is the aux clock
    /// whose enable ungates the block (module docs).
    pub clock: Option<(u32, u32)>,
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

/// Parse the AUX SPI node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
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
            _ => {}
        }
    }
    if !ours {
        return Err(DtError::NotOurs);
    }
    // The window must cover TXHOLD at 0x30; DT declares 0x40.
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= 0x34)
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
    })
}

/// CNTL0 `SPEED` field for `hz` from a `core_hz` aux clock, or
/// `None` when unrepresentable. Linux computes
/// `ceil(clk / (2 * hz)) - 1` (effective rate
/// `clk / (2 * (speed + 1))`) and clamps to the field maximum;
/// here a request slower than the field allows, or faster than
/// `core_hz / 2`, is refused instead of clamped, per the
/// [`SpiBus::set_freq`] contract.
pub fn speed_for(core_hz: u32, hz: u32) -> Option<u32> {
    if core_hz == 0 || hz == 0 || hz > core_hz / 2 {
        return None;
    }
    let speed = core_hz.div_ceil(2 * hz).saturating_sub(1);
    if speed > CNTL0_SPEED_MAX {
        return None;
    }
    Some(speed)
}

#[derive(Debug)]
struct State {
    mode: SpiMode,
    /// CNTL0 SPEED field; slowest until `set_freq` programs it,
    /// so an unconfigured bus never clocks faster than asked.
    speed: u32,
}

/// One interrupt-driven transfer's owned staging state.
/// The handler moves FIFO chunks between the hardware and
/// these buffers; the waiting caller copies `rx` out at
/// completion. Installed per transfer and cleared before
/// the next, so a stale delivery after timeout/completion
/// finds either nothing or the next transfer's state with
/// its own `CNTL1` enables armed — never a dead buffer.
#[derive(Debug)]
struct Xfer {
    tx: Vec<u8>,
    rx: Vec<u8>,
    sent: usize,
    received: usize,
    pending: usize,
    done: bool,
}

/// The BCM2835 auxiliary SPI master.
#[derive(Debug)]
pub struct AuxSpi<R: AuxRegs> {
    name: String,
    regs: R,
    /// Aux clock rate when known; gates `set_freq` (module docs).
    core_hz: Option<u32>,
    /// The resolved aux clock, held prepared/enabled for the
    /// life of the bus; `None` only for fixture construction.
    clock: Option<narf_clk::Clock>,
    state: IrqSafeSpinLock<State>,
    /// One transfer at a time. Leaves interrupts alone: a transfer lasts
    /// as long as the bytes take on the wire.
    engine: BusLock,
    /// AUX demux child bound (probe sets this once the
    /// child line is enabled); transfers then run
    /// interrupt-driven instead of polling.
    irq_bound: core::sync::atomic::AtomicBool,
    /// In-flight interrupt-driven transfer, if any.
    xfer: IrqSafeSpinLock<Option<Xfer>>,
}

impl<R: AuxRegs> AuxSpi<R> {
    pub fn new(name: String, regs: R) -> Self {
        let bus = Self {
            name,
            regs,
            core_hz: None,
            clock: None,
            engine: BusLock::default(),
            state: IrqSafeSpinLock::new(State {
                mode: SpiMode::Mode0,
                speed: CNTL0_SPEED_MAX,
            }),
            irq_bound: core::sync::atomic::AtomicBool::new(false),
            xfer: IrqSafeSpinLock::new(None),
        };
        bus.reset_hw();
        bus
    }

    /// Construct with a known aux clock rate, enabling
    /// [`SpiBus::set_freq`].
    pub fn with_core_clock(name: String, regs: R, core_hz: u32) -> Self {
        let mut bus = Self::new(name, regs);
        bus.core_hz = Some(core_hz);
        bus
    }

    /// The resolved aux clock held by this bus, when the
    /// probe's clock-framework resolution succeeded.
    pub fn clock(&self) -> Option<&narf_clk::Clock> {
        self.clock.as_ref()
    }

    /// `bcm2835aux_spi_reset_hw`: interrupts off, FIFO cleared,
    /// controller disabled.
    fn reset_hw(&self) {
        self.regs.write32(REG_CNTL1, 0);
        self.regs.write32(REG_CNTL0, CNTL0_CLEARFIFO);
    }

    fn cntl0_value(&self, state: &State) -> u32 {
        // Linux `prepare_message`: enable + variable width +
        // MSB-first out; CPOL selects the edge bits (module
        // docs on CPHA).
        let mut cntl0 =
            CNTL0_ENABLE | CNTL0_VAR_WIDTH | CNTL0_MSBF_OUT | (state.speed << CNTL0_SPEED_SHIFT);
        if state.mode.cpol() {
            cntl0 |= CNTL0_CPOL | CNTL0_OUT_RISING;
        } else {
            cntl0 |= CNTL0_IN_RISING;
        }
        cntl0
    }

    /// Whether the AUX demux child is bound and enabled.
    pub fn irq_bound(&self) -> bool {
        self.irq_bound.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Install the staging state and arm the hardware for
    /// an interrupt-driven transfer of `len` bytes. The
    /// mode/speed snapshot is taken and the state lock
    /// dropped before waiting: holding an IRQ-masking lock
    /// across the wait would keep the handler off this CPU.
    fn begin_irq_transfer(&self, tx: &[u8], len: usize) {
        let cntl0 = {
            let state = self.state.lock();
            self.cntl0_value(&state)
        };
        let mut staging = alloc::vec![0u8; len];
        let copy = core::cmp::min(tx.len(), len);
        staging[..copy].copy_from_slice(&tx[..copy]);
        *self.xfer.lock() = Some(Xfer {
            tx: staging,
            rx: alloc::vec![0u8; len],
            sent: 0,
            received: 0,
            pending: 0,
            done: false,
        });
        self.regs
            .write32(REG_CNTL1, CNTL1_MSBF_IN | CNTL1_TXEMPTY | CNTL1_IDLE);
        self.regs.write32(REG_CNTL0, cntl0);
        // Initial FIFO fill, as Linux fills before waiting;
        // the handler takes over from the first delivery.
        self.irq_helper();
    }

    /// `bcm2835aux_spi_transfer_helper` + the interrupt
    /// handler's enable management: drain/fill FIFO chunks
    /// for the in-flight transfer. `false` when no transfer
    /// is installed or both `CNTL1` enables are clear
    /// (Linux's shared-IRQ refusal), so spurious/sibling
    /// deliveries stay `IRQ_NONE`-honest.
    fn irq_helper(&self) -> bool {
        let mut guard = self.xfer.lock();
        let Some(x) = guard.as_mut() else {
            return false;
        };
        if self.regs.read32(REG_CNTL1) & (CNTL1_TXEMPTY | CNTL1_IDLE) == 0 {
            return false;
        }
        let len = x.tx.len();
        // Bounded: each pass moves at least one chunk or
        // stops, and the FIFO holds at most MAX_PENDING.
        for _ in 0..64 {
            let mut progressed = false;
            if x.received < len && self.regs.read32(REG_STAT) & STAT_RX_LVL_MASK != 0 {
                let count = core::cmp::min(len - x.received, CHUNK);
                let data = self.regs.read32(REG_IO);
                for i in 0..count {
                    let shift = 8 * (count - 1 - i);
                    x.rx[x.received + i] = (data >> shift) as u8;
                }
                x.received += count;
                x.pending = x.pending.saturating_sub(count);
                progressed = true;
            }
            if x.sent < len
                && x.pending < MAX_PENDING
                && self.regs.read32(REG_STAT) & STAT_TX_FULL == 0
            {
                let count = core::cmp::min(len - x.sent, CHUNK);
                let mut data = (count as u32 * 8) << 24;
                for i in 0..count {
                    data |= u32::from(x.tx[x.sent + i]) << (8 * (2 - i));
                }
                x.sent += count;
                x.pending += count;
                let reg = if x.sent < len { REG_TXHOLD } else { REG_IO };
                self.regs.write32(reg, data);
                progressed = true;
            }
            if !progressed {
                break;
            }
        }
        if x.received >= len {
            x.done = true;
            // Both enables off; the waiter resets the block.
            self.regs.write32(REG_CNTL1, CNTL1_MSBF_IN);
        } else if x.sent >= len {
            // Everything queued: only IDLE remains armed.
            self.regs.write32(REG_CNTL1, CNTL1_MSBF_IN | CNTL1_IDLE);
        }
        true
    }

    /// Interrupt-driven transfer: stage, arm, wait for the
    /// handler. Timeout masks the source and clears the
    /// staging state before returning, so no late delivery
    /// can touch this transfer afterwards.
    fn transfer_irq(&self, tx: &[u8], rx: &mut [u8], len: usize) -> Result<(), SpiError> {
        self.begin_irq_transfer(tx, len);
        let mut budget = POLL_BUDGET;
        let mut seen = 0;
        loop {
            let (done, received) = self
                .xfer
                .lock()
                .as_ref()
                .map_or((false, seen), |x| (x.done, x.received));
            if done {
                break;
            }
            // The budget bounds a stall, not the whole transfer.
            if received != seen {
                seen = received;
                budget = POLL_BUDGET;
            }
            budget -= 1;
            if budget == 0 {
                // Under the lock, so a handler on another CPU cannot arm the
                // interrupts again after the reset.
                let mut xfer = self.xfer.lock();
                self.reset_hw();
                *xfer = None;
                return Err(SpiError::Timeout);
            }
            // A caller with interrupts masked on the CPU the line is routed
            // to keeps the handler out: do its work from here.
            if budget % 1024 == 0 {
                self.irq_helper();
            }
            core::hint::spin_loop();
        }
        let taken_x = self.xfer.lock().take();
        if let Some(x) = taken_x {
            let copy = core::cmp::min(rx.len(), x.rx.len());
            rx[..copy].copy_from_slice(&x.rx[..copy]);
        }
        self.reset_hw();
        Ok(())
    }
}

impl<R: AuxRegs> SpiBus for AuxSpi<R> {
    fn transfer(&self, tx: &[u8], rx: &mut [u8]) -> Result<(), SpiError> {
        let len = core::cmp::max(tx.len(), rx.len());
        if len == 0 {
            return Ok(());
        }
        let _engine = self.engine.lock();
        if self.irq_bound() {
            return self.transfer_irq(tx, rx, len);
        }
        let cntl0 = self.cntl0_value(&self.state.lock());
        self.regs.write32(REG_CNTL1, CNTL1_MSBF_IN);
        self.regs.write32(REG_CNTL0, cntl0);
        let mut sent = 0usize;
        let mut received = 0usize;
        let mut pending = 0usize;
        let mut budget = POLL_BUDGET;
        while received < len {
            let mut progressed = false;
            // Drain first (Linux `transfer_helper` order).
            if self.regs.read32(REG_STAT) & STAT_RX_LVL_MASK != 0 {
                let count = core::cmp::min(len - received, CHUNK);
                let data = self.regs.read32(REG_IO);
                // Linux `rd_fifo` unpacking: a full chunk is
                // big-endian in the low 24 bits, shorter chunks
                // are right-aligned.
                for i in 0..count {
                    let shift = 8 * (count - 1 - i);
                    if received + i < rx.len() {
                        rx[received + i] = (data >> shift) as u8;
                    }
                }
                received += count;
                pending = pending.saturating_sub(count);
                progressed = true;
            }
            if sent < len && pending < MAX_PENDING && self.regs.read32(REG_STAT) & STAT_TX_FULL == 0
            {
                let count = core::cmp::min(len - sent, CHUNK);
                let mut data = (count as u32 * 8) << 24;
                for i in 0..count {
                    let byte = if sent + i < tx.len() { tx[sent + i] } else { 0 };
                    data |= u32::from(byte) << (8 * (2 - i));
                }
                sent += count;
                pending += count;
                // TXHOLD holds CS across chunks; IO releases it
                // after the final chunk (Linux `wr_fifo`).
                let reg = if sent < len { REG_TXHOLD } else { REG_IO };
                self.regs.write32(reg, data);
                progressed = true;
            }
            if progressed {
                budget = POLL_BUDGET;
            } else {
                budget -= 1;
                if budget == 0 {
                    self.reset_hw();
                    return Err(SpiError::Timeout);
                }
                core::hint::spin_loop();
            }
        }
        self.reset_hw();
        Ok(())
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
        // No SPI_CPHA in Linux's mode_bits for this controller
        // (module docs); refuse instead of mis-clocking.
        if mode.cpha() {
            return Err(SpiError::BadHardware);
        }
        self.state.lock().mode = mode;
        Ok(())
    }

    fn set_freq(&self, hz: u32) -> Result<(), SpiError> {
        let core_hz = self.core_hz.ok_or(SpiError::FrequencyOutOfRange)?;
        let speed = speed_for(core_hz, hz).ok_or(SpiError::FrequencyOutOfRange)?;
        self.state.lock().speed = speed;
        Ok(())
    }

    fn set_cs(&self, cs: u8) -> Result<(), SpiError> {
        // Native CS is legacy CS0 only; GPIO CS is unparsed
        // (module docs).
        if cs != 0 {
            return Err(SpiError::InvalidCs);
        }
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }

    /// Named after its Devicetree node.
    fn of_node(&self) -> Option<String> {
        Some(self.name.clone())
    }

    /// No CPHA (`spi-bcm2835aux.c` mode_bits: `SPI_CPOL | SPI_CS_HIGH |
    /// SPI_NO_CS`, of which only CPOL is driven here).
    fn mode_bits(&self) -> u32 {
        crate::spidev::mode::CPOL
    }

    fn max_speed_hz(&self) -> u32 {
        self.core_hz.unwrap_or(0) / 2
    }

    /// `TXHOLD` keeps chip select low between chunks of one
    /// [`SpiBus::transfer`].
    fn supports_messages(&self) -> bool {
        true
    }

    /// The hardware has no limit; as for the main controller, this bounds
    /// the time the bus stays locked.
    fn max_message_size(&self) -> usize {
        4096
    }
}

/// Register the DT match. The Stage::Device `probe_all_dt` walk
/// binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm2835-aux-spi",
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
    // Clock first, before mapping or touching registers: on
    // Linux the aux clock's prepare/enable ungates the block
    // (AUX_ENABLES), and probe fails without it. The
    // bcm2835-aux-clk provider registers ahead of this node
    // in the tree walk; if it or its parent rate is absent,
    // resolution defers and the node stays unbound for a
    // later walk (module docs).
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
    let (clock, core_hz) = match (clock, core_hz) {
        (Some(clock), Some(core_hz)) => (clock, core_hz),
        _ => {
            return Err(narf_bus::ProbeError::Other(
                "bcm2835-aux-spi: aux clock unavailable, deferring",
            ));
        }
    };
    // SAFETY: the DT node is this driver's exclusive claim (the
    // bus DT-match registry binds a node at most once) and `reg`
    // is the firmware-described register window.
    let region = unsafe { narf_bus::claim_mmio(node.reg, node.reg_size, path) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?
        .keep();
    // SAFETY: region.virt is the live mapping just made; the
    // mapping is cache-owned and outlives the registered bus.
    let regs = unsafe { MmioRegs::new(region.virt) };
    let mut bus = AuxSpi::with_core_clock(String::from(path), regs, core_hz);
    bus.clock = Some(clock);
    let bus = Arc::new(bus);
    crate::registry::register_unique(bus.clone());
    // Bind the AUX demux child (SPI1 = 1, SPI2 = 2) when
    // the tree describes it: request masked, publish the
    // bus (the handler reaches it through `BOUND`), then
    // enable the child. `CNTL1` enables stay masked until
    // a transfer arms them, so enabling the child cannot
    // deliver into an idle bus. Any refusal leaves the
    // polled posture.
    // SAFETY: the GIC/ARMCTRL cascade precedes device
    // probes; the handler and bound bus live for the
    // kernel's lifetime once pushed below, and the child
    // stays software-masked until `enable`.
    let child = narf_interrupts::of_irq::resolve_aux_by_path(blob, path, 0)
        .filter(|hwirq| matches!(*hwirq, 1 | 2))
        .and_then(|hwirq| {
            // SAFETY: see the cascade/lifetime argument above;
            // the child stays masked until `enable` after BOUND push.
            unsafe {
                narf_interrupts::bcm2835_aux_intc::request_child(
                    blob,
                    path,
                    0,
                    narf_interrupts::IrqAction {
                        name: "bcm2835-aux-spi",
                        cookie: u64::from(hwirq),
                        handler: aux_spi_irq,
                        domain: narf_lib::id::DomainId::DRIVER_3,
                    },
                    true,
                )
            }
            .ok()
        });
    let irq_bound = child.is_some();
    BOUND.lock().push((String::from(path), bus.clone(), child));
    if irq_bound {
        bus.irq_bound
            .store(true, core::sync::atomic::Ordering::Release);
        if let Some((_, _, Some(line))) = BOUND.lock().last() {
            line.enable();
        }
    }
    Ok(())
}

/// One bound AUX SPI bus and its demux child line
/// (`None` when transfers poll).
type BoundAuxSpi = (
    String,
    Arc<AuxSpi<MmioRegs>>,
    Option<narf_interrupts::bcm2835_aux_intc::ChildLine>,
);

static BOUND: IrqSafeSpinLock<Vec<BoundAuxSpi>> = IrqSafeSpinLock::new(Vec::new());

/// AUX child 1/2 handler: run the FIFO helper for the
/// bus the cookie's hwirq names. `None` when no such bus
/// is bound or the helper refuses (no transfer / enables
/// clear), keeping demux accounting honest.
fn aux_spi_irq(cookie: u64) -> narf_interrupts::IrqStatus {
    let bus = BOUND
        .lock()
        .iter()
        .find(|(_, _, child)| {
            child
                .as_ref()
                .is_some_and(|c| u64::from(c.hwirq()) == cookie)
        })
        .map(|(_, bus, _)| bus.clone());
    match bus {
        Some(bus) if bus.irq_helper() => narf_interrupts::IrqStatus::Handled,
        _ => narf_interrupts::IrqStatus::None,
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "bcm2835aux_tests.rs"]
mod tests;
