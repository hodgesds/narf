// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/pinctrl/bcm/pinctrl-bcm2835.c (GPL-2.0-or-later)
//   Register offsets, FSEL encoding, BCM2711 pull registers and the
//   54/58 pin counts mirror that driver.
// - Documentation/devicetree/bindings/pinctrl/brcm,bcm2835-gpio.yaml
//   `brcm,pins` / `brcm,function` / `brcm,pull` child-node shape
//   (pull: 0 = none, 1 = down, 2 = up).
// - arch/arm/boot/dts/broadcom/bcm283x.dtsi, bcm2711.dtsi (GPL-2.0)
//   Node shapes mirrored in the fixture tests (`gpio@7e200000`,
//   `reg = <0x7e200000 0xb4>`, two GIC interrupt specifiers on
//   BCM2711).
// Modified for NARF. Attribution updated 2026-12-13.

//! Broadcom BCM2711 / BCM2835 GPIO + pinctrl (`brcm,bcm2711-gpio`,
//! `brcm,bcm2835-gpio`), the Pi 4 pinmux provider every other node's
//! `pinctrl-0` references (issue #3572, tracker #3565).
//!
//! Linux binds both compatibles in `pinctrl-bcm2835.c`: one block
//! that is simultaneously the GPIO controller, the pinmux, the
//! pinconf (pull) provider and a GPIO interrupt controller. This
//! slice implements, over a fixture-testable register seam:
//! - function select (input / output / alt0-alt5, the datasheet's
//!   non-sequential FSEL encoding),
//! - output set/clear (`GPSET`/`GPCLR`) and level read (`GPLEV`),
//! - BCM2711 pull up/down/none (`GPIO_PUP_PDN_CNTRL_REG0..3` at
//!   `0xe4`, two bits per pin: 0 = none, 1 = up, 2 = down),
//! - event-detect interrupt configuration (`GPREN`/`GPFEN`/
//!   `GPHEN`/`GPLEN` + `GPEDS` clear) behind the crate's
//!   [`GpioController`] trait, with a demux entry point
//!   ([`BcmGpio::handle_irq`]) for whoever binds the bank IRQs,
//! - parsing of the legacy `brcm,pins`/`brcm,function`/`brcm,pull`
//!   pinctrl child nodes and applying a parsed group
//!   ([`BcmGpio::apply_pin_group`]),
//! - the DT platform probe: `reg` translated through ancestor
//!   `ranges` (`0x7e200000` -> `0xfe200000` on Pi 4), interrupts and
//!   `#gpio-cells` recorded, controller registered by node path.
//!
//! What this slice does not do, by design / unresolved:
//! - Bank IRQ binding: both specifiers resolve through the node's
//!   interrupt-parent chain to GIC SPIs and are requested at probe
//!   (`narf_interrupts::of_irq::request_of_gic_spi`, Linux
//!   `irq_of_parse_and_map` + `request_irq`); `handle_irq` is the
//!   demux and clears `GPEDS`, so the level lines are unmasked.
//! - Consumer `pinctrl-0` resolution: pin groups are parsed and
//!   applicable, but nothing walks a consumer's `pinctrl-0` phandle
//!   to the group yet, so firmware pin state still covers boot
//!   exactly as the issue describes. Applying every child group at
//!   probe would be wrong: groups are alternatives (e.g. the same
//!   pins under several functions).
//! - BCM2835 (pre-2711) pull: the `GPPUD`/`GPPUDCLK` sequence needs
//!   the datasheet's timed waits between the control write, the
//!   clock assert and the release; that timing is not modelled
//!   here, so on `brcm,bcm2835-gpio` a pull request is refused
//!   (`BadHardware`) rather than half-applied. BCM2711 pull is a
//!   plain register field and is implemented.
//! - The generic pinctrl binding (`pins`/`function`/`bias-*`) and
//!   drive-strength pinconf are not parsed.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

use crate::{GpioController, GpioError, GpioIrqConfig, GpioIrqHandler, GpioPull};

/// `of_match_table` rows this driver claims, most specific first.
pub const DT_COMPATIBLE: [&str; 2] = ["brcm,bcm2711-gpio", "brcm,bcm2835-gpio"];

// Register offsets (`pinctrl-bcm2835.c`).
const GPFSEL0: u64 = 0x00;
const GPSET0: u64 = 0x1c;
const GPCLR0: u64 = 0x28;
const GPLEV0: u64 = 0x34;
const GPEDS0: u64 = 0x40;
const GPREN0: u64 = 0x4c;
const GPFEN0: u64 = 0x58;
const GPHEN0: u64 = 0x64;
const GPLEN0: u64 = 0x70;
const GPAREN0: u64 = 0x7c;
const GPAFEN0: u64 = 0x88;
/// BCM2711 `GPIO_PUP_PDN_CNTRL_REG0`; one register per 16 pins.
const PUP_PDN_CNTRL0: u64 = 0xe4;

/// Highest register byte this driver touches, exclusive. The DT
/// `reg` size is `0xb4`, which ends before the BCM2711 pull
/// registers at `0xe4`; Linux maps the resource and accesses the
/// pull registers past its end (the mapping is page-rounded), and
/// the probe here maps at least this much for the same reason.
pub const REG_WINDOW: u64 = PUP_PDN_CNTRL0 + 16;

/// Which SoC generation a node is (`bcm2711` vs `bcm2835` data in
/// Linux): pin count and the pull mechanism differ.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Chip {
    Bcm2835,
    Bcm2711,
}

impl Chip {
    fn of_compatible(compatible: &str) -> Option<Self> {
        match compatible {
            "brcm,bcm2711-gpio" => Some(Self::Bcm2711),
            "brcm,bcm2835-gpio" => Some(Self::Bcm2835),
            _ => None,
        }
    }

    /// `BCM2835_NUM_GPIOS` / `BCM2711_NUM_GPIOS`.
    pub fn pin_count(self) -> u16 {
        match self {
            Self::Bcm2835 => 54,
            Self::Bcm2711 => 58,
        }
    }
}

/// Pin function, carrying its raw 3-bit FSEL encoding
/// (`enum bcm2835_fsel`): the alt functions are deliberately not
/// in numeric order in hardware.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PinFunction {
    Input = 0,
    Output = 1,
    Alt5 = 2,
    Alt4 = 3,
    Alt0 = 4,
    Alt1 = 5,
    Alt2 = 6,
    Alt3 = 7,
}

impl PinFunction {
    /// Decode a raw FSEL field (also the `brcm,function` DT value,
    /// which carries the same encoding).
    pub fn from_fsel(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Input,
            1 => Self::Output,
            2 => Self::Alt5,
            3 => Self::Alt4,
            4 => Self::Alt0,
            5 => Self::Alt1,
            6 => Self::Alt2,
            7 => Self::Alt3,
            _ => return None,
        })
    }
}

/// Register-level access to one GPIO block. Production is
/// [`MmioRegs`]; fixtures plug a behavioural model.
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
    /// `va` must be a live kernel mapping of at least
    /// [`REG_WINDOW`] bytes of this GPIO block, owned exclusively
    /// by the constructed controller.
    pub unsafe fn new(va: u64) -> Self {
        Self { va }
    }
}

impl BcmRegs for MmioRegs {
    fn read32(&self, off: u64) -> u32 {
        // SAFETY: constructor contract; offsets are the block's
        // 4-byte-aligned registers below REG_WINDOW.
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
    pub chip: Chip,
    pub reg: u64,
    pub reg_size: u64,
    /// Raw `interrupts` specifier cells (Pi 4: two GIC triples).
    pub interrupts: Vec<u32>,
    pub gpio_cells: Option<u32>,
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

/// Parse the GPIO node at `path` (the bus DT-match probe contract:
/// whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtNode, DtError> {
    let mut found: Option<Result<DtNode, DtError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() || full_path(node_path) != path {
            return;
        }
        found = Some(parse_props(props, cells, translator));
    });
    found.unwrap_or(Err(DtError::NotOurs))
}

fn parse_props(
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
    translator: &fdt::Translator<'_>,
) -> Result<DtNode, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut chip = None;
    let mut reg = None;
    let mut interrupts = Vec::new();
    let mut gpio_cells = None;
    for (name, value) in props {
        match name {
            "compatible" => {
                fdt::for_each_compatible_string(value, |c| {
                    if chip.is_none() {
                        chip = Chip::of_compatible(c);
                    }
                });
            }
            "reg" => reg = translator.translate_reg(cells, value, 0),
            "interrupts" => interrupts = cells_of(value).collect(),
            "#gpio-cells" if value.len() >= 4 => {
                gpio_cells = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            }
            _ => {}
        }
    }
    let chip = chip.ok_or(DtError::NotOurs)?;
    // The FSEL/level/event registers end at 0x90; a window smaller
    // than that is not this block. The 0xb4 DT size is accepted
    // (see REG_WINDOW for the pull registers past it).
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= GPAFEN0 + 8)
        .ok_or(DtError::BadReg)?;
    Ok(DtNode {
        chip,
        reg,
        reg_size,
        interrupts,
        gpio_cells,
    })
}

/// One legacy pinctrl child group (`brcm,pins` plus optional
/// per-pin or broadcast `brcm,function` / `brcm,pull`), resolved
/// to one entry per pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinGroup {
    pub name: String,
    pub pins: Vec<PinConfig>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PinConfig {
    pub pin: u16,
    pub function: Option<PinFunction>,
    /// `None` = the group does not touch pull; `Some(GpioPull::
    /// None)` = explicitly no pull (`brcm,pull = <0>`).
    pub pull: Option<GpioPull>,
}

/// Parse every pinctrl child group of the GPIO node at `path`.
/// Children without `brcm,pins` are skipped (they are not pin
/// groups); a group whose function/pull list is neither broadcast
/// (one value) nor per-pin, or that names an out-of-range pin or
/// an unknown pull value, is dropped whole rather than applied
/// partially.
pub fn parse_pin_groups(blob: &[u8], path: &str, chip: Chip) -> Vec<PinGroup> {
    let mut groups = Vec::new();
    fdt::walk_nodes(blob, |node_path, props| {
        let full = full_path(node_path);
        let Some(rest) = full.strip_prefix(path) else {
            return;
        };
        // Direct children only: "/<name>" with no further slash.
        let Some(name) = rest.strip_prefix('/') else {
            return;
        };
        if name.is_empty() || name.contains('/') {
            return;
        }
        let mut pins = None;
        let mut functions = None;
        let mut pulls = None;
        for (prop, value) in props {
            match prop {
                "brcm,pins" => pins = Some(cells_of(value).collect::<Vec<_>>()),
                "brcm,function" => functions = Some(cells_of(value).collect::<Vec<_>>()),
                "brcm,pull" => pulls = Some(cells_of(value).collect::<Vec<_>>()),
                _ => {}
            }
        }
        let Some(pins) = pins else { return };
        if let Some(group) = resolve_group(name, &pins, functions, pulls, chip) {
            groups.push(group);
        }
    });
    groups
}

fn broadcast(values: &Option<Vec<u32>>, index: usize, count: usize) -> Option<Option<u32>> {
    match values {
        None => Some(None),
        Some(v) if v.len() == 1 => Some(Some(v[0])),
        Some(v) if v.len() == count => Some(Some(v[index])),
        Some(_) => None,
    }
}

fn resolve_group(
    name: &str,
    pins: &[u32],
    functions: Option<Vec<u32>>,
    pulls: Option<Vec<u32>>,
    chip: Chip,
) -> Option<PinGroup> {
    let mut out = Vec::with_capacity(pins.len());
    for (i, &pin) in pins.iter().enumerate() {
        if pin >= u32::from(chip.pin_count()) {
            return None;
        }
        let function = match broadcast(&functions, i, pins.len())? {
            None => None,
            Some(v) => Some(PinFunction::from_fsel(v)?),
        };
        // Binding values: 0 = none, 1 = down, 2 = up. Note this is
        // not the BCM2711 register encoding (1 = up, 2 = down).
        let pull = match broadcast(&pulls, i, pins.len())? {
            None => None,
            Some(0) => Some(GpioPull::None),
            Some(1) => Some(GpioPull::Down),
            Some(2) => Some(GpioPull::Up),
            Some(_) => return None,
        };
        out.push(PinConfig {
            pin: pin as u16,
            function,
            pull,
        });
    }
    Some(PinGroup {
        name: String::from(name),
        pins: out,
    })
}

const MAX_PINS: usize = 58;

#[derive(Debug)]
struct State {
    handlers: [Option<GpioIrqHandler>; MAX_PINS],
}

/// The BCM2711/BCM2835 GPIO controller.
#[derive(Debug)]
pub struct BcmGpio<R: BcmRegs> {
    name: String,
    chip: Chip,
    regs: R,
    state: IrqSafeSpinLock<State>,
}

impl<R: BcmRegs> BcmGpio<R> {
    pub fn new(name: String, chip: Chip, regs: R) -> Self {
        Self {
            name,
            chip,
            regs,
            state: IrqSafeSpinLock::new(State {
                handlers: [None; MAX_PINS],
            }),
        }
    }

    pub fn chip(&self) -> Chip {
        self.chip
    }

    fn check_pin(&self, pin: u16) -> Result<(), GpioError> {
        if pin >= self.chip.pin_count() {
            Err(GpioError::InvalidPin)
        } else {
            Ok(())
        }
    }

    /// Current FSEL of `pin`.
    pub fn function(&self, pin: u16) -> Result<PinFunction, GpioError> {
        self.check_pin(pin)?;
        let reg = GPFSEL0 + u64::from(pin / 10) * 4;
        let shift = u32::from(pin % 10) * 3;
        let raw = (self.regs.read32(reg) >> shift) & 0x7;
        PinFunction::from_fsel(raw).ok_or(GpioError::BadHardware)
    }

    /// Mux `pin` to `function`. Like Linux's
    /// `bcm2835_pinctrl_fsel_set`, a transition between two
    /// non-input functions passes through input first, so the pin
    /// is never driven by two functions at once.
    pub fn set_function(&self, pin: u16, function: PinFunction) -> Result<(), GpioError> {
        self.check_pin(pin)?;
        let current = self.function(pin)?;
        if current == function {
            return Ok(());
        }
        if current != PinFunction::Input && function != PinFunction::Input {
            self.write_fsel(pin, PinFunction::Input);
        }
        self.write_fsel(pin, function);
        Ok(())
    }

    fn write_fsel(&self, pin: u16, function: PinFunction) {
        let reg = GPFSEL0 + u64::from(pin / 10) * 4;
        let shift = u32::from(pin % 10) * 3;
        let val = self.regs.read32(reg);
        let val = (val & !(0x7u32 << shift)) | ((function as u32) << shift);
        self.regs.write32(reg, val);
    }

    /// Set pull up/down/none. BCM2711 only (see module docs);
    /// `GpioPull::Default` leaves the pin untouched.
    pub fn set_pull(&self, pin: u16, pull: GpioPull) -> Result<(), GpioError> {
        self.check_pin(pin)?;
        if pull == GpioPull::Default {
            return Ok(());
        }
        if self.chip != Chip::Bcm2711 {
            return Err(GpioError::BadHardware);
        }
        // Register encoding: 0 = none, 1 = up, 2 = down.
        let code = match pull {
            GpioPull::None => 0,
            GpioPull::Up => 1,
            GpioPull::Down => 2,
            GpioPull::Default => unreachable!(),
        };
        let reg = PUP_PDN_CNTRL0 + u64::from(pin / 16) * 4;
        let shift = u32::from(pin % 16) * 2;
        let val = self.regs.read32(reg);
        let val = (val & !(0x3u32 << shift)) | (code << shift);
        self.regs.write32(reg, val);
        Ok(())
    }

    /// Apply one parsed pinctrl group: pull first, then mux, so a
    /// pin never floats through its function change unpulled when
    /// the group asks for a pull.
    pub fn apply_pin_group(&self, group: &PinGroup) -> Result<(), GpioError> {
        for cfg in &group.pins {
            if let Some(pull) = cfg.pull {
                self.set_pull(cfg.pin, pull)?;
            }
            if let Some(function) = cfg.function {
                self.set_function(cfg.pin, function)?;
            }
        }
        Ok(())
    }

    fn set_event_bit(&self, base: u64, pin: u16, on: bool) {
        let reg = base + u64::from(pin / 32) * 4;
        let bit = 1u32 << (pin % 32);
        let val = self.regs.read32(reg);
        self.regs
            .write32(reg, if on { val | bit } else { val & !bit });
    }

    /// Demux one bank IRQ: scan `GPEDS`, clear the pending bits
    /// (write-1-to-clear), and call the registered handlers.
    /// Returns how many pins fired. Handlers run after the state
    /// lock is dropped, in pin order.
    pub fn handle_irq(&self) -> usize {
        let mut fired: [Option<GpioIrqHandler>; MAX_PINS] = [None; MAX_PINS];
        let mut count = 0;
        {
            let state = self.state.lock();
            for bank in 0..2u16 {
                let pending = self.regs.read32(GPEDS0 + u64::from(bank) * 4);
                if pending != 0 {
                    self.regs.write32(GPEDS0 + u64::from(bank) * 4, pending);
                }
                for bit in 0..32u16 {
                    let pin = bank * 32 + bit;
                    if pin >= self.chip.pin_count() {
                        break;
                    }
                    if pending & (1u32 << bit) != 0 {
                        fired[pin as usize] = state.handlers[pin as usize];
                        count += 1;
                    }
                }
            }
        }
        for (pin, handler) in fired.iter().enumerate() {
            if let Some(handler) = handler {
                handler(pin as u16);
            }
        }
        count
    }
}

impl<R: BcmRegs> GpioController for BcmGpio<R> {
    fn name(&self) -> &str {
        &self.name
    }

    fn pin_count(&self) -> u16 {
        self.chip.pin_count()
    }

    fn read_pin(&self, pin: u16) -> Result<bool, GpioError> {
        self.check_pin(pin)?;
        let level = self.regs.read32(GPLEV0 + u64::from(pin / 32) * 4);
        Ok(level & (1u32 << (pin % 32)) != 0)
    }

    fn set_pin(&self, pin: u16, value: bool) -> Result<(), GpioError> {
        self.check_pin(pin)?;
        if self.function(pin)? != PinFunction::Output {
            return Err(GpioError::WrongDirection);
        }
        let base = if value { GPSET0 } else { GPCLR0 };
        self.regs
            .write32(base + u64::from(pin / 32) * 4, 1u32 << (pin % 32));
        Ok(())
    }

    fn register_irq(
        &self,
        pin: u16,
        pull: GpioPull,
        irq: GpioIrqConfig,
        handler: GpioIrqHandler,
    ) -> Result<(), GpioError> {
        self.check_pin(pin)?;
        {
            let mut state = self.state.lock();
            match state.handlers[pin as usize] {
                Some(existing) if existing as usize != handler as usize => {
                    return Err(GpioError::AlreadyRegistered);
                }
                _ => state.handlers[pin as usize] = Some(handler),
            }
        }
        self.set_pull(pin, pull)?;
        self.set_function(pin, PinFunction::Input)?;
        // Exactly one detect type per registration: clear all four
        // synchronous enables plus the async pair, then set the
        // requested one. Polarity 0 = active high / rising,
        // 1 = active low / falling, 2 = both edges (level+both is
        // not a hardware mode; it degrades to both edges).
        for base in [GPREN0, GPFEN0, GPHEN0, GPLEN0, GPAREN0, GPAFEN0] {
            self.set_event_bit(base, pin, false);
        }
        match (irq.level_triggered, irq.polarity) {
            (true, 0) => self.set_event_bit(GPHEN0, pin, true),
            (true, 1) => self.set_event_bit(GPLEN0, pin, true),
            (_, 0) => self.set_event_bit(GPREN0, pin, true),
            (_, 1) => self.set_event_bit(GPFEN0, pin, true),
            _ => {
                self.set_event_bit(GPREN0, pin, true);
                self.set_event_bit(GPFEN0, pin, true);
            }
        }
        // Drop any stale pending event from before the enable.
        self.regs
            .write32(GPEDS0 + u64::from(pin / 32) * 4, 1u32 << (pin % 32));
        Ok(())
    }

    fn unregister_irq(&self, pin: u16) {
        if self.check_pin(pin).is_err() {
            return;
        }
        for base in [GPREN0, GPFEN0, GPHEN0, GPLEN0, GPAREN0, GPAFEN0] {
            self.set_event_bit(base, pin, false);
        }
        self.regs
            .write32(GPEDS0 + u64::from(pin / 32) * 4, 1u32 << (pin % 32));
        self.state.lock().handlers[pin as usize] = None;
    }
}

/// Bound bank lines, kept for the kernel's lifetime.
static IRQ_LINES: IrqSafeSpinLock<Vec<narf_interrupts::shared_intx::SharedLine>> =
    IrqSafeSpinLock::new(Vec::new());

/// Bank IRQ action: demux `GPEDS` (clears the pending bits, which
/// drops the level line) into the per-pin handlers.
fn gpio_bank_irq(cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    // SAFETY: cookie is the registry-owned `Arc<BcmGpio<MmioRegs>>`
    // installed by `dt_probe`; it is never freed.
    let ctrl = unsafe { &*(cookie as *const BcmGpio<MmioRegs>) };
    if ctrl.handle_irq() == 0 {
        narf_interrupts::dispatch::IrqStatus::None
    } else {
        narf_interrupts::dispatch::IrqStatus::Handled
    }
}

/// Register the DT match. The Stage::Device `probe_all_dt` walk
/// binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm2835-gpio",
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
    // is the firmware-described register window; REG_WINDOW
    // extends the mapping to the BCM2711 pull registers the DT
    // size (0xb4) stops short of, as Linux's page-rounded mapping
    // does.
    let region = unsafe { narf_bus::claim_mmio(node.reg, node.reg_size.max(REG_WINDOW), path) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?
        .keep();
    // SAFETY: region.virt is the live mapping just made, of at
    // least REG_WINDOW bytes; it is leaked into the registered
    // mapping is cache-owned and outlives the registered
    // controller.
    let regs = unsafe { MmioRegs::new(region.virt) };
    let ctrl = Arc::new(BcmGpio::new(String::from(path), node.chip, regs));
    // Drop stale GPEDS events, then bind both bank IRQs. The
    // controller Arc is kept by the registry (and IRQ_LINES'
    // cookie names it), so the handler's pointer stays live.
    let _ = ctrl.handle_irq();
    let cookie = Arc::as_ptr(&ctrl) as u64;
    for index in 0..2 {
        // SAFETY: GIC init precedes Device-stage DT probes; cookie
        // is the registry-owned controller above.
        match unsafe {
            narf_interrupts::of_irq::request_of_gic_spi(
                blob,
                path,
                index,
                narf_interrupts::IrqAction {
                    name: "bcm2835-gpio",
                    cookie,
                    handler: gpio_bank_irq,
                    domain: narf_lib::id::DomainId::DRIVER_3,
                },
                false,
            )
        } {
            Ok(line) => IRQ_LINES.lock().push(line),
            Err(e) => {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "  bcm2835-gpio: bank IRQ {index} not bound: {e:?}"
                );
            }
        }
    }
    crate::registry::register_unique(ctrl);
    Ok(())
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "bcm2835_tests.rs"]
mod tests;
