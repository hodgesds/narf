// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/i2c/busses/i2c-bcm2835.c (GPL-2.0-or-later)
//   BSC register offsets and C/S bit definitions mirror that
//   driver.
// - arch/arm/boot/dts/broadcom/bcm283x.dtsi, bcm2711.dtsi (GPL-2.0)
//   Node shapes mirrored in the fixture tests (`i2c@7e205000`,
//   `i2c@7e804000`, BCM2711 BSC3-6 at `0x7e205600`+).
// Modified for NARF. Attribution updated 2026-12-13.

//! Broadcom Serial Controller (BSC) I2C master
//! (`brcm,bcm2835-i2c`), the Pi 4's BSC0/1/3/4/5/6 hosts
//! (issue #3572, tracker #3565).
//!
//! Linux binds the compatible in `i2c-bcm2835.c`. This slice is a
//! polled PIO master over a fixture-testable register seam,
//! registered into the crate's adapter registry from the DT
//! platform probe (`reg` translated through ancestor `ranges`,
//! `0x7e205000` -> `0xfe205000` on Pi 4): each [`I2cOp`] runs as
//! one BSC transfer (`A`/`DLEN` programmed, FIFO cleared, `ST`
//! started, FIFO fed/drained on `TXD`/`RXD`, completion on
//! `DONE`, `ERR` -> [`I2cError::Nack`], `CLKT` ->
//! [`I2cError::Timeout`]).
//!
//! What this slice does not do, by design / unresolved:
//! - Repeated START between ops: the BSC has no combined-transfer
//!   mode in the Linux driver either — a write-then-read pair runs
//!   as two transfers with a STOP between, which some register-
//!   addressed devices tolerate and some do not. Flagged, not
//!   hidden: callers needing atomicity must not rely on it here.
//! - Clock rate: the probe resolves `clocks` through the clock
//!   framework (#1052), prepare/enables it, and when the
//!   provider states a core rate and the node declares
//!   `clock-frequency`, programs `DIV` from both
//!   ([`BcmI2c::with_core_clock`]). On the Pi 4 the provider is
//!   the CPRMAN, which has no clock provider yet, so resolution
//!   defers and the firmware-programmed divider is left in place
//!   (the same posture as the PL011 console and SDHCI DT
//!   probes) — no core rate is invented. `DEL`/`CLKT` timing
//!   derivation from the core rate is not modelled and those
//!   registers are left alone.
//! - Interrupts: parsed and recorded, not bound; transfers poll.
//! - 10-bit addressing, DMA, and the BSC slave mode.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

use crate::{I2cBus, I2cError, I2cOp};

/// `of_match_table` row this driver claims.
pub const DT_COMPATIBLE: [&str; 1] = ["brcm,bcm2835-i2c"];

// BSC register offsets (`i2c-bcm2835.c`).
const REG_C: u64 = 0x00;
const REG_S: u64 = 0x04;
const REG_DLEN: u64 = 0x08;
const REG_A: u64 = 0x0c;
const REG_FIFO: u64 = 0x10;
const REG_DIV: u64 = 0x14;
#[allow(dead_code)]
const REG_DEL: u64 = 0x18;
#[allow(dead_code)]
const REG_CLKT: u64 = 0x1c;

// C bits.
const C_READ: u32 = 1 << 0;
const C_CLEAR: u32 = 0b11 << 4;
const C_ST: u32 = 1 << 7;
#[allow(dead_code)]
const C_INTD: u32 = 1 << 8;
#[allow(dead_code)]
const C_INTT: u32 = 1 << 9;
#[allow(dead_code)]
const C_INTR: u32 = 1 << 10;
const C_I2CEN: u32 = 1 << 15;

// S bits.
#[allow(dead_code)]
const S_TA: u32 = 1 << 0;
const S_DONE: u32 = 1 << 1;
const S_TXD: u32 = 1 << 4;
const S_RXD: u32 = 1 << 5;
const S_ERR: u32 = 1 << 8;
const S_CLKT: u32 = 1 << 9;

/// Poll budget per wait. A BSC byte at the slowest standard rate
/// is ~90 us; this bounds a stuck bus without a timer dependency
/// in the transfer path, matching the other polled drivers here.
const POLL_BUDGET: u32 = 1_000_000;

/// Register-level access to one BSC window.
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
    /// `va` must be a live kernel mapping of at least `0x20`
    /// bytes of this BSC block, owned exclusively by the
    /// constructed controller.
    pub unsafe fn new(va: u64) -> Self {
        Self { va }
    }
}

impl BcmRegs for MmioRegs {
    fn read32(&self, off: u64) -> u32 {
        // SAFETY: constructor contract; offsets are the block's
        // 4-byte-aligned registers below 0x20.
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
    /// `clock-frequency`: the requested bus rate, when declared.
    pub clock_frequency: Option<u32>,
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

/// Parse the BSC node at `path` (the bus DT-match probe contract:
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
    let mut clock_frequency = None;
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
            "clock-frequency" if value.len() >= 4 => {
                clock_frequency =
                    Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            }
            _ => {}
        }
    }
    if !ours {
        return Err(DtError::NotOurs);
    }
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= 0x20)
        .ok_or(DtError::BadReg)?;
    // The provider decides how many specifier cells follow the
    // phandle; CPRMAN declares one. A clocks property whose
    // provider is missing is recorded as absent, not fatal: the
    // divider is firmware-programmed either way (module docs).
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
        clock_frequency,
    })
}

/// The BSC I2C master.
#[derive(Debug)]
pub struct BcmI2c<R: BcmRegs> {
    name: String,
    regs: R,
    /// The resolved core clock, held prepared/enabled for the
    /// life of the adapter; `None` when resolution deferred
    /// (Pi 4 CPRMAN) and the firmware divider stands.
    clock: Option<narf_clk::Clock>,
    /// Serialises transfers; held only across polled register
    /// work, never across an await.
    lock: IrqSafeSpinLock<()>,
}

impl<R: BcmRegs> BcmI2c<R> {
    pub fn new(name: String, regs: R) -> Self {
        let bus = Self {
            name,
            regs,
            clock: None,
            lock: IrqSafeSpinLock::new(()),
        };
        bus.reset();
        bus
    }

    /// Construct with a known core clock: program `DIV` for
    /// `bus_hz`. The divider is rounded up to an even value (the
    /// hardware rounds an odd divider down, which would run the
    /// bus faster than requested). Returns `None` when the
    /// divider does not fit the 16-bit field.
    pub fn with_core_clock(name: String, regs: R, core_hz: u32, bus_hz: u32) -> Option<Self> {
        let divider = divider_for(core_hz, bus_hz)?;
        let bus = Self::new(name, regs);
        bus.regs.write32(REG_DIV, divider);
        Some(bus)
    }

    /// The resolved core clock held by this adapter, when the
    /// probe's clock-framework resolution succeeded.
    pub fn clock(&self) -> Option<&narf_clk::Clock> {
        self.clock.as_ref()
    }

    /// Disable interrupts, clear the FIFO, enable the controller:
    /// the state every transfer here assumes.
    fn reset(&self) {
        self.regs.write32(REG_C, C_CLEAR);
        self.regs.write32(REG_S, S_DONE | S_ERR | S_CLKT);
        self.regs.write32(REG_C, C_I2CEN);
    }

    fn wait_status(&self, mask: u32) -> Result<u32, I2cError> {
        for _ in 0..POLL_BUDGET {
            let status = self.regs.read32(REG_S);
            if status & (S_ERR | S_CLKT) != 0 {
                return Err(status_error(status));
            }
            if status & mask != 0 {
                return Ok(status);
            }
            core::hint::spin_loop();
        }
        Err(I2cError::Timeout)
    }

    /// One BSC transfer: `write` bytes out, or `read` bytes in.
    fn transfer_one(
        &self,
        addr: u8,
        write: Option<&[u8]>,
        read: Option<&mut [u8]>,
    ) -> Result<(), I2cError> {
        let len = write.map_or_else(|| read.as_ref().map_or(0, |r| r.len()), |w| w.len());
        if len > u16::MAX as usize {
            return Err(I2cError::InvalidArgs);
        }
        self.regs.write32(REG_A, u32::from(addr));
        self.regs.write32(REG_DLEN, len as u32);
        self.regs.write32(REG_S, S_DONE | S_ERR | S_CLKT);
        self.regs.write32(REG_C, C_I2CEN | C_CLEAR);
        let mut control = C_I2CEN | C_ST;
        if read.is_some() {
            control |= C_READ;
        }
        self.regs.write32(REG_C, control);
        if let Some(bytes) = write {
            for &byte in bytes {
                self.wait_status(S_TXD)?;
                self.regs.write32(REG_FIFO, u32::from(byte));
            }
        }
        if let Some(buf) = read {
            for slot in buf.iter_mut() {
                self.wait_status(S_RXD)?;
                *slot = self.regs.read32(REG_FIFO) as u8;
            }
        }
        // DONE: transfer complete, STOP issued. ERR/CLKT surface
        // through wait_status on the way.
        self.wait_status(S_DONE)?;
        self.regs.write32(REG_S, S_DONE);
        Ok(())
    }

    fn transfer_sync(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        if addr > 0x7f {
            return Err(I2cError::InvalidArgs);
        }
        let _guard = self.lock.lock();
        for op in ops.iter_mut() {
            match op {
                I2cOp::Write(bytes) => self.transfer_one(addr, Some(bytes), None)?,
                I2cOp::Read(buf) => self.transfer_one(addr, None, Some(buf))?,
            }
        }
        Ok(())
    }
}

fn status_error(status: u32) -> I2cError {
    if status & S_CLKT != 0 {
        I2cError::Timeout
    } else {
        // ERR: the slave did not ACK.
        I2cError::Nack
    }
}

/// `DIV` value for `bus_hz` from a `core_hz` core clock, or
/// `None` when unrepresentable.
pub fn divider_for(core_hz: u32, bus_hz: u32) -> Option<u32> {
    if core_hz == 0 || bus_hz == 0 {
        return None;
    }
    let mut divider = core_hz.div_ceil(bus_hz);
    if divider % 2 != 0 {
        divider += 1;
    }
    if divider > 0xffff {
        return None;
    }
    Some(divider)
}

#[async_trait]
impl<R: BcmRegs> I2cBus for BcmI2c<R> {
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        // Polled PIO: no await points, so the spinlock inside is
        // never held across a suspension.
        self.transfer_sync(addr, ops)
    }

    fn name(&self) -> &str {
        &self.name
    }

    /// Named after its Devicetree node; its available children
    /// become clients at registration (`of_i2c_register_devices`).
    fn of_node(&self) -> Option<alloc::string::String> {
        Some(self.name.clone())
    }
}

/// Register the DT match. The Stage::Device `probe_all_dt` walk
/// binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm2835-i2c",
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
    let region = unsafe { narf_bus::claim_mmio(node.reg, node.reg_size, path) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?
        .keep();
    // SAFETY: region.virt is the live mapping just made; the
    // mapping is cache-owned and outlives the registered bus.
    let regs = unsafe { MmioRegs::new(region.virt) };
    // Clock framework (#1052): register the tree's fixed clocks,
    // then resolve this node's core clock. Deferred (the Pi 4
    // CPRMAN has no provider yet) or a provider that cannot
    // state a rate leaves the firmware divider in place.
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
    // Program DIV only when both rates are known and the
    // divider fits; otherwise the firmware divider stands.
    let program_div = match (core_hz, node.clock_frequency) {
        (Some(core_hz), Some(bus_hz)) => divider_for(core_hz, bus_hz).is_some(),
        _ => false,
    };
    let mut bus = if program_div {
        // Both rates checked above; with_core_clock re-derives
        // the same divider, so it cannot refuse here.
        BcmI2c::with_core_clock(
            String::from(path),
            regs,
            core_hz.unwrap_or(0),
            node.clock_frequency.unwrap_or(0),
        )
        .expect("divider checked representable above")
    } else {
        BcmI2c::new(String::from(path), regs)
    };
    bus.clock = clock;
    crate::registry::register_unique(Arc::new(bus));
    Ok(())
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "bcm2835_tests.rs"]
mod tests;
