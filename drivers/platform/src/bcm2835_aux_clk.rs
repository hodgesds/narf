// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/clk/bcm/clk-bcm2835-aux.c (GPL-2.0-or-later)
//   The AUX gate clocks: one `AUX_ENABLES` bit per
//   peripheral (mini-UART, SPI1, SPI2), parented on the
//   clock the node's `clocks` names (the CPRMAN VPU
//   clock in the BCM283x/BCM2711 trees).
// - include/dt-bindings/clock/bcm2835-aux.h (GPL-2.0)
//   Clock specifier values 0/1/2 below.
// - Documentation/devicetree/bindings/clock/
//   brcm,bcm2835-aux.yaml (GPL-2.0-only OR
//   BSD-2-Clause) and arch/arm/boot/dts/broadcom/
//   bcm283x.dtsi (GPL-2.0): `aux@7e215000`,
//   `reg = <0x7e215000 0x8>`, `#clock-cells = <1>`,
//   `clocks = <&clocks BCM2835_CLOCK_VPU>`; the node
//   shape mirrored in the fixture tests.
// Modified for NARF. Attribution updated 2026-12-15.

//! BCM2835/BCM2711 auxiliary clock provider
//! (`brcm,bcm2835-aux`, Pi 4, tracker #3565): the three
//! gate clocks Linux `clk-bcm2835-aux` registers for the
//! AUX block — mini-UART (0), SPI1 (1), SPI2 (2) — each
//! one bit of the shared `AUX_ENABLES` register,
//! parented on the VPU clock.
//!
//! This is the provider the AUX consumers were deferring
//! on: the AUX SPI probe (#3835) resolves its `clocks`
//! through the clock framework and refuses to bind while
//! resolution fails, because without the gate the block
//! may still be clock-gated and its registers read as
//! zero. With this provider registered under the aux
//! node's phandle, that resolution succeeds, the
//! prepare/enable chain ungates the peripheral, and the
//! rate the consumer derives its divider from is the
//! parent VPU rate the CPRMAN provider reports — never
//! a hardcoded core frequency.
//!
//! Semantics follow Linux's gate clocks as this
//! framework models them: `prepare`/`unprepare` chain
//! to the parent, `enable` enables the parent then sets
//! the peripheral's `AUX_ENABLES` bit, `disable` clears
//! the bit then disables the parent. The framework
//! refcounts per specifier, so the bit drops only when
//! the last consumer of that peripheral lets go, and
//! the other peripherals' bits are never touched. A
//! gate cannot move its rate: `set_rate` refuses, and
//! `round_rate` is the parent's current rate.
//!
//! What this slice does not do, by design / unresolved:
//! - The nested AUX interrupt controller is not this
//!   provider: it lives in `interrupts`
//!   (`bcm2835_aux_intc`, the dedicated
//!   `brcm,bcm2835-aux-intc` node) and demultiplexes
//!   `AUX_IRQ` to per-peripheral lines.
//!   [`AuxClkProvider::irq_status`] still exposes the
//!   raw status word for diagnostics.
//! - Pin muxing for the AUX pins (pinctrl/GPIO slice).
//! - Hardware validation. No Pi is attached to this
//!   lane; validation is fixture-only (register model +
//!   Pi-shaped DT).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_clk::{Clock, ClockError, ClockProvider};
use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

/// The devicetree compatible (BCM2835 through BCM2711).
pub const COMPATIBLE: &str = "brcm,bcm2835-aux";
/// The binding's `reg` size (`<0x7e215000 0x8>`: the IRQ
/// status and enables registers); the probe refuses a
/// smaller window.
pub const REG_WINDOW: u64 = 0x8;
/// `BCM2835_AUX_CLOCK_UART` (dt-bindings): the mini-UART
/// gate, `AUX_ENABLES` bit 0.
pub const CLOCK_UART: u32 = 0;
/// `BCM2835_AUX_CLOCK_SPI1`: the SPI1 gate, bit 1.
pub const CLOCK_SPI1: u32 = 1;
/// `BCM2835_AUX_CLOCK_SPI2`: the SPI2 gate, bit 2.
pub const CLOCK_SPI2: u32 = 2;
/// `BCM2835_AUX_CLOCK_COUNT`.
pub const CLOCK_COUNT: u32 = 3;

// Register offsets (`clk-bcm2835-aux.c`).
const REG_IRQ: usize = 0x00;
const REG_ENABLES: usize = 0x04;

/// The `AUX_ENABLES` bit for a clock specifier, or
/// `None` for a specifier the binding does not define.
pub fn enable_bit(specifier: &[u32]) -> Option<u32> {
    match specifier {
        [id] if *id < CLOCK_COUNT => Some(1 << id),
        _ => None,
    }
}

/// 32-bit register access to the AUX window (MMIO in
/// production, a register model in the smokes).
pub trait AuxIo: Send + Sync + core::fmt::Debug {
    fn read32(&self, off: usize) -> u32;
    fn write32(&self, off: usize, val: u32);
}

/// The ioremapped window.
#[derive(Debug)]
pub struct Mmio {
    va: usize,
}

impl AuxIo for Mmio {
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: `va` maps the node's whole `reg` window
        // as Device memory for the kernel's lifetime;
        // every offset used is inside the binding's 0x8
        // window and 4-byte aligned.
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }
    fn write32(&self, off: usize, val: u32) {
        // SAFETY: as in `read32`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) }
    }
}

/// The AUX gate-clock provider. `parent` is the clock
/// the node's `clocks` named (the CPRMAN VPU clock),
/// when it resolved at probe; without it the gates
/// still ungate their peripherals but no rate can be
/// stated, so rate queries return
/// [`ClockError::RateUnknown`] and consumers that need
/// a rate defer rather than guess one.
#[derive(Debug)]
pub struct AuxClkProvider<I: AuxIo> {
    io: I,
    parent: Option<Clock>,
    /// Serialises the `AUX_ENABLES` read-modify-write:
    /// three peripherals share the register, and two
    /// consumers enabling different gates concurrently
    /// must not lose each other's bit.
    lock: IrqSafeSpinLock<()>,
}

impl<I: AuxIo> AuxClkProvider<I> {
    pub fn new(io: I, parent: Option<Clock>) -> Self {
        Self {
            io,
            parent,
            lock: IrqSafeSpinLock::new(()),
        }
    }

    /// The underlying register access (fixture models
    /// read their state back through it).
    pub fn io(&self) -> &I {
        &self.io
    }

    /// The resolved parent clock, when probe found one.
    pub fn parent(&self) -> Option<&Clock> {
        self.parent.as_ref()
    }

    /// Raw `AUX_IRQ` status: bit per peripheral with a
    /// pending interrupt (UART 0, SPI1 1, SPI2 2), the
    /// word the nested-interrupt-controller slice will
    /// demultiplex (module docs).
    pub fn irq_status(&self) -> u32 {
        self.io.read32(REG_IRQ)
    }

    /// Whether `specifier`'s gate bit is currently set.
    pub fn is_enabled(&self, specifier: &[u32]) -> Option<bool> {
        let bit = enable_bit(specifier)?;
        Some(self.io.read32(REG_ENABLES) & bit != 0)
    }

    fn set_gate(&self, bit: u32, on: bool) {
        let _guard = self.lock.lock();
        let enables = self.io.read32(REG_ENABLES);
        let next = if on { enables | bit } else { enables & !bit };
        if next != enables {
            self.io.write32(REG_ENABLES, next);
        }
    }
}

impl<I: AuxIo> ClockProvider for AuxClkProvider<I> {
    fn rate(&self, specifier: &[u32]) -> Result<u64, ClockError> {
        if enable_bit(specifier).is_none() {
            return Err(ClockError::InvalidSpecifier);
        }
        // A gate passes its parent's rate through; with
        // no resolved parent there is no rate to state.
        match &self.parent {
            Some(parent) => parent.rate(),
            None => Err(ClockError::RateUnknown),
        }
    }

    fn prepare(&self, specifier: &[u32]) -> Result<(), ClockError> {
        if enable_bit(specifier).is_none() {
            return Err(ClockError::InvalidSpecifier);
        }
        match &self.parent {
            Some(parent) => parent.prepare(),
            None => Ok(()),
        }
    }

    fn unprepare(&self, specifier: &[u32]) {
        if enable_bit(specifier).is_none() {
            return;
        }
        if let Some(parent) = &self.parent {
            parent.unprepare();
        }
    }

    fn enable(&self, specifier: &[u32]) -> Result<(), ClockError> {
        let bit = enable_bit(specifier).ok_or(ClockError::InvalidSpecifier)?;
        // Parent first, as Linux's framework enables a
        // gate's parent before the gate itself; if the
        // parent refuses, the bit stays clear.
        if let Some(parent) = &self.parent {
            parent.enable()?;
        }
        self.set_gate(bit, true);
        Ok(())
    }

    fn disable(&self, specifier: &[u32]) {
        let Some(bit) = enable_bit(specifier) else {
            return;
        };
        self.set_gate(bit, false);
        if let Some(parent) = &self.parent {
            parent.disable();
        }
    }
}

/// One parsed DT node, `reg` already translated to a CPU
/// physical address through ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtAux {
    pub path: String,
    pub reg: u64,
    pub reg_size: u64,
    /// The node's phandle: consumers' `clocks` entries
    /// name this provider by it, so it is required.
    pub phandle: u32,
    /// Parent `clocks` provider phandle + specifier
    /// (the CPRMAN VPU clock, specifier 20 in the Pi 4
    /// tree), when declared.
    pub parent: Option<(u32, u32)>,
}

/// Why DT discovery declined.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    NotOurs,
    BadReg,
    /// No phandle, or `#clock-cells` missing/not 1 (the
    /// binding's const): consumers could never name this
    /// provider as described.
    BadNode,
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

/// Parse the aux node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtAux, DtError> {
    let mut found: Option<Result<DtAux, DtError>> = None;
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
) -> Result<DtAux, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut ours = false;
    let mut reg = None;
    let mut clocks = None;
    let mut clock_cells = None;
    for (name, value) in props {
        match name {
            "compatible" => ours = fdt::compatible_matches(value, COMPATIBLE),
            "reg" => reg = translator.translate_reg(cells, value, 0),
            "clocks" => clocks = Some(value),
            "#clock-cells" => clock_cells = cells_of(value).next(),
            _ => {}
        }
    }
    if !ours {
        return Err(DtError::NotOurs);
    }
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= REG_WINDOW)
        .ok_or(DtError::BadReg)?;
    let phandle = fdt::prop_phandle(props)
        .filter(|_| clock_cells == Some(1))
        .ok_or(DtError::BadNode)?;
    let parent = clocks.and_then(|raw| {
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
    Ok(DtAux {
        path: String::from(path),
        reg,
        reg_size,
        phandle,
        parent,
    })
}

static BOUND: IrqSafeSpinLock<Vec<(DtAux, Arc<AuxClkProvider<Mmio>>)>> =
    IrqSafeSpinLock::new(Vec::new());

/// Whether an aux clock provider is bound.
pub fn bound() -> bool {
    !BOUND.lock().is_empty()
}

/// The bound nodes' DT descriptions.
pub fn dt_info() -> Vec<DtAux> {
    BOUND.lock().iter().map(|(node, _)| node.clone()).collect()
}

/// Register the DT match. The Stage::Device
/// `probe_all_dt` walk binds the enabled node in tree
/// order — the aux node sits ahead of its consumers
/// (mini-UART, SPI1/SPI2 are its siblings later in the
/// `/soc` node), so their clock resolutions find this
/// provider registered.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm2835-aux-clk",
        compatible: &[COMPATIBLE],
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        _ => narf_bus::ProbeError::BadDevice,
    })?;
    if BOUND.lock().iter().any(|(n, _)| n.path == node.path) {
        return Ok(());
    }
    // The CPRMAN node sits ahead of this one in the
    // tree, so its provider is registered by the time
    // the walk reaches here. An unresolved parent does
    // not block registration (the CPRMAN probe takes the
    // same posture with its oscillator): the gates work,
    // rates report unknown, and rate-needing consumers
    // defer honestly.
    narf_clk::register_dt_fixed_clocks(blob);
    let parent = node
        .parent
        .and_then(|(phandle, specifier)| narf_clk::lookup_recorded(phandle, specifier).ok());
    let parent_rate = parent.as_ref().and_then(|clock| clock.rate().ok());
    // SAFETY: the DT node is this driver's exclusive
    // claim (the bus DT-match registry binds a node at
    // most once) and `reg` is the firmware-described
    // register window, at least the binding's 0x8 bytes.
    let region = unsafe {
        narf_memory::ioremap::ioremap(
            node.reg,
            node.reg_size,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let _ = writeln!(
        narf_console::Writer,
        "  bcm2835-aux-clk {}: bound at {:#x}, parent rate {}",
        node.path,
        node.reg,
        match parent_rate {
            Some(rate) => {
                let mut text = String::new();
                let _ = write!(text, "{rate} Hz");
                text
            }
            None => String::from("unknown (rates defer)"),
        },
    );
    let provider = narf_lib::sync::shared_arc(AuxClkProvider::new(
        Mmio {
            va: region.va() as usize,
        },
        parent,
    ));
    narf_clk::register_provider(node.phandle, provider.clone());
    BOUND.lock().push((node, provider));
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "bcm2835_aux_clk_tests.rs"]
mod tests;
