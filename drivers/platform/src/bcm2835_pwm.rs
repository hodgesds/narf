// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/pwm/pwm-bcm2835.c (GPL-2.0-or-later)
//   Register offsets, CTL bit definitions, mark-space
//   mode selection, and the period/duty tick conversion
//   from the clock rate mirror that driver.
// - Documentation/devicetree/bindings/pwm/brcm,bcm2835-pwm.yaml
//   (GPL-2.0-only OR BSD-2-Clause) and
//   arch/arm/boot/dts/broadcom/bcm283x.dtsi, bcm2711.dtsi
//   (GPL-2.0): node shapes mirrored in the fixture tests
//   (`pwm@7e20c000` / `pwm@7e20c800`, `#pwm-cells = <2>`,
//   PWM clock with an assigned rate).
// Modified for NARF. Attribution updated 2026-12-14.

//! BCM2835/BCM2711 PWM controller (`brcm,bcm2835-pwm`,
//! Pi 4, tracker #3565): two mark-space channels per
//! controller (the Pi 4 has two controllers, `pwm0` at
//! `0x7e20c000` and `pwm1` at `0x7e20c800`), registered
//! into the `narf_pwm` controller registry under the
//! node's phandle so DT consumers (`pwm-fan`, LEDs,
//! backlights) resolve it the way they resolve any other
//! PWM controller.
//!
//! Period/duty conversion needs the PWM clock rate. The
//! probe resolves `clocks` through the clock framework
//! (the CPRMAN PWM generator, specifier 30), applies the
//! node's `assigned-clock-rates` itself — the clock
//! framework has no assigned-clock pass yet, and Linux
//! applies them before probe — then prepare/enables the
//! clock and records the rate it actually reports. If no
//! rate can be stated, the controller still binds but
//! [`PwmDevice::set_config`] refuses rather than
//! programming ticks from a guessed rate (the tree's
//! assigned rate is a request, not a measurement).
//!
//! What this slice does not do, by design / unresolved:
//! - FIFO/serialiser mode (USEF), repeat-last (RPTL), and
//!   DMA pacing (DMAC): Linux `pwm-bcm2835` uses none of
//!   them for the PWM framework either. The analog-audio
//!   path that streams samples through this FIFO
//!   (Linux `bcm2835-audio` / `snd-bcm2835`, firmware
//!   driven) is a different driver and remains absent —
//!   binding this controller does not make the headphone
//!   jack work.
//! - Pin muxing: GPIO ALT-function selection for the PWM
//!   pins is the pinctrl/GPIO slice's job, as on Linux.
//! - Hardware validation. No Pi is attached to this lane;
//!   validation is fixture-only (register model + Pi-shaped
//!   DT).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use async_trait::async_trait;
use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;
use narf_pwm::{Polarity, PwmConfig, PwmDevice, PwmError};

/// The devicetree compatible (BCM2835 through BCM2711).
pub const COMPATIBLE: &str = "brcm,bcm2835-pwm";
/// The binding's `reg` size (`<0x7e20c000 0x28>`); the
/// probe refuses a smaller window.
pub const REG_WINDOW: u64 = 0x28;
/// Channels per controller.
pub const CHANNELS: u32 = 2;

// Register offsets (`pwm-bcm2835.c`).
const REG_CTL: usize = 0x00;
#[allow(dead_code)]
const REG_STA: usize = 0x04;
#[allow(dead_code)]
const REG_DMAC: usize = 0x08;
const REG_RNG1: usize = 0x10;
const REG_DAT1: usize = 0x14;
#[allow(dead_code)]
const REG_FIF1: usize = 0x18;
const REG_RNG2: usize = 0x20;
const REG_DAT2: usize = 0x24;

// CTL bits, per channel at `channel * 8` (channel 2's
// field starts at bit 8). CLRF (bit 6, FIFO clear) sits
// in channel 1's field but is global; it is excluded
// from channel 1's mask so configuring channel 1 never
// clears the FIFO as a side effect.
const CTL_PWEN: u32 = 1 << 0;
#[allow(dead_code)]
const CTL_MODE: u32 = 1 << 1;
#[allow(dead_code)]
const CTL_RPTL: u32 = 1 << 2;
#[allow(dead_code)]
const CTL_SBIT: u32 = 1 << 3;
const CTL_POLA: u32 = 1 << 4;
#[allow(dead_code)]
const CTL_USEF: u32 = 1 << 5;
const CTL_MSEN: u32 = 1 << 7;

fn ctl_shift(channel: u32) -> u32 {
    channel * 8
}

fn ctl_mask(channel: u32) -> u32 {
    if channel == 0 {
        0xbf // bits 0-5 and 7; bit 6 is CLRF
    } else {
        0xff << 8
    }
}

fn rng_reg(channel: u32) -> usize {
    if channel == 0 {
        REG_RNG1
    } else {
        REG_RNG2
    }
}

fn dat_reg(channel: u32) -> usize {
    if channel == 0 {
        REG_DAT1
    } else {
        REG_DAT2
    }
}

/// 32-bit register access to the PWM window (MMIO in
/// production, a register model in the smokes).
pub trait PwmIo: Send + Sync + core::fmt::Debug {
    fn read32(&self, off: usize) -> u32;
    fn write32(&self, off: usize, val: u32);
}

/// The ioremapped window.
#[derive(Debug)]
pub struct Mmio {
    va: usize,
}

impl PwmIo for Mmio {
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: `va` maps the node's whole `reg` window as
        // Device memory for the kernel's lifetime; every
        // offset used is inside the binding's 0x28 window
        // and 4-byte aligned.
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }
    fn write32(&self, off: usize, val: u32) {
        // SAFETY: as in `read32`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) }
    }
}

/// Period/duty ticks for `config` at clock rate
/// `rate_hz`: RNG is the period in clock ticks, DAT the
/// high time in ticks (mark-space mode), both rounded to
/// nearest as Linux `pwm-bcm2835` converts. `None` when
/// the request is unrepresentable (zero frequency, duty
/// longer than the period, or ticks overflowing the
/// 32-bit registers).
pub fn ticks(rate_hz: u64, config: &PwmConfig) -> Option<(u32, u32)> {
    if rate_hz == 0 || config.frequency_hz == 0 {
        return None;
    }
    let period_ns = 1_000_000_000u64 / u64::from(config.frequency_hz);
    if config.duty_cycle_ns > period_ns {
        return None;
    }
    // u128 intermediates: rate * period_ns overflows u64
    // at the rates a CPRMAN generator can report.
    let rng = (u128::from(rate_hz) * u128::from(period_ns) + 500_000_000) / 1_000_000_000;
    let dat =
        (u128::from(rate_hz) * u128::from(config.duty_cycle_ns) + 500_000_000) / 1_000_000_000;
    if rng == 0 || rng > u128::from(u32::MAX) || dat > rng {
        return None;
    }
    Some((rng as u32, dat as u32))
}

#[derive(Debug, Default)]
struct State {
    config: [Option<PwmConfig>; 2],
    enabled: [bool; 2],
}

/// One PWM controller.
#[derive(Debug)]
pub struct Pwm<I: PwmIo> {
    io: I,
    /// Clock rate the ticks are computed from, when the
    /// probe could state one. `None` refuses set_config.
    rate_hz: Option<u64>,
    /// Resolved clock, held prepared/enabled for the life
    /// of the controller when resolution succeeded.
    clock: Option<narf_clk::Clock>,
    state: IrqSafeSpinLock<State>,
}

impl<I: PwmIo> Pwm<I> {
    pub fn new(io: I, rate_hz: Option<u64>, clock: Option<narf_clk::Clock>) -> Self {
        Self {
            io,
            rate_hz,
            clock,
            state: IrqSafeSpinLock::new(State::default()),
        }
    }

    /// The clock rate ticks are computed from, if stated.
    pub fn rate_hz(&self) -> Option<u64> {
        self.rate_hz
    }

    /// The resolved clock held prepared/enabled by this
    /// controller, when resolution succeeded.
    pub fn clock(&self) -> Option<&narf_clk::Clock> {
        self.clock.as_ref()
    }

    fn write_ctl(&self, channel: u32, bits: u32) {
        let ctl = self.io.read32(REG_CTL);
        let next = (ctl & !ctl_mask(channel)) | ((bits << ctl_shift(channel)) & ctl_mask(channel));
        self.io.write32(REG_CTL, next);
    }

    fn ctl_bits(config: &PwmConfig, enabled: bool) -> u32 {
        let mut bits = CTL_MSEN;
        if config.polarity == Polarity::Inversed {
            // POLA inverts the output: DAT stays the active
            // (low) time's complement — the pin is high for
            // period - duty, which is what inversed
            // polarity means.
            bits |= CTL_POLA;
        }
        if enabled {
            bits |= CTL_PWEN;
        }
        bits
    }

    /// Synchronous core of [`PwmDevice::set_config`].
    pub fn configure(&self, channel: u32, config: &PwmConfig) -> Result<(), PwmError> {
        if channel >= CHANNELS {
            return Err(PwmError::InvalidChannel);
        }
        let rate = self.rate_hz.ok_or(PwmError::HardwareError)?;
        let (rng, dat) = ticks(rate, config).ok_or(PwmError::InvalidConfig)?;
        let mut state = self.state.lock();
        let enabled = state.enabled[channel as usize];
        if enabled {
            // Quiesce the channel while RNG/DAT change so a
            // torn period never reaches the pin.
            self.write_ctl(channel, Self::ctl_bits(config, false));
        }
        self.io.write32(rng_reg(channel), rng);
        self.io.write32(dat_reg(channel), dat);
        self.write_ctl(channel, Self::ctl_bits(config, enabled));
        state.config[channel as usize] = Some(*config);
        Ok(())
    }

    /// Synchronous core of [`PwmDevice::enable`]. Enabling
    /// an unconfigured channel is refused: there is no
    /// period to enable.
    pub fn enable_channel(&self, channel: u32) -> Result<(), PwmError> {
        if channel >= CHANNELS {
            return Err(PwmError::InvalidChannel);
        }
        let mut state = self.state.lock();
        let config = state.config[channel as usize].ok_or(PwmError::InvalidConfig)?;
        self.write_ctl(channel, Self::ctl_bits(&config, true));
        state.enabled[channel as usize] = true;
        Ok(())
    }

    /// Synchronous core of [`PwmDevice::disable`]. PWEN
    /// and POLA both clear so the pin rests flat low
    /// regardless of the configured polarity.
    pub fn disable_channel(&self, channel: u32) -> Result<(), PwmError> {
        if channel >= CHANNELS {
            return Err(PwmError::InvalidChannel);
        }
        let mut state = self.state.lock();
        self.write_ctl(channel, CTL_MSEN);
        state.enabled[channel as usize] = false;
        Ok(())
    }
}

#[async_trait]
impl<I: PwmIo> PwmDevice for Pwm<I> {
    async fn set_config(&self, channel: u32, config: &PwmConfig) -> Result<(), PwmError> {
        self.configure(channel, config)
    }

    async fn enable(&self, channel: u32) -> Result<(), PwmError> {
        self.enable_channel(channel)
    }

    async fn disable(&self, channel: u32) -> Result<(), PwmError> {
        self.disable_channel(channel)
    }

    fn channel_count(&self) -> u32 {
        CHANNELS
    }
}

/// One parsed DT node, `reg` already translated to a CPU
/// physical address through ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtPwm {
    pub path: String,
    pub reg: u64,
    pub reg_size: u64,
    /// The node's phandle: consumers' `pwms` entries name
    /// this controller by it, so it is required.
    pub phandle: u32,
    /// `clocks` provider phandle + specifier (PWM = 30 on
    /// the CPRMAN), when declared.
    pub clock: Option<(u32, u32)>,
    /// `assigned-clock-rates` first entry, when stated
    /// (10 MHz in the Pi trees). A request the probe
    /// applies, never a rate it assumes.
    pub assigned_rate_hz: Option<u32>,
}

/// Why DT discovery declined.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    NotOurs,
    BadReg,
    /// No phandle, or `#pwm-cells` missing/not 2 (the
    /// binding's const): consumers could never name this
    /// controller as described.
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

/// Parse the PWM node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtPwm, DtError> {
    let mut found: Option<Result<DtPwm, DtError>> = None;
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
) -> Result<DtPwm, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut ours = false;
    let mut reg = None;
    let mut clocks = None;
    let mut pwm_cells = None;
    let mut assigned_rate_hz = None;
    for (name, value) in props {
        match name {
            "compatible" => ours = fdt::compatible_matches(value, COMPATIBLE),
            "reg" => reg = translator.translate_reg(cells, value, 0),
            "clocks" => clocks = Some(value),
            "#pwm-cells" => pwm_cells = cells_of(value).next(),
            "assigned-clock-rates" => assigned_rate_hz = cells_of(value).next(),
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
        .filter(|_| pwm_cells == Some(2))
        .ok_or(DtError::BadNode)?;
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
    Ok(DtPwm {
        path: String::from(path),
        reg,
        reg_size,
        phandle,
        clock,
        assigned_rate_hz,
    })
}

static BOUND: IrqSafeSpinLock<Vec<(DtPwm, Arc<Pwm<Mmio>>)>> = IrqSafeSpinLock::new(Vec::new());

/// How many PWM controllers are bound (two on a Pi 4
/// tree that enables both).
pub fn bound_count() -> usize {
    BOUND.lock().len()
}

/// The bound nodes' DT descriptions.
pub fn dt_info() -> Vec<DtPwm> {
    BOUND.lock().iter().map(|(node, _)| node.clone()).collect()
}

/// Register the DT match. The Stage::Device `probe_all_dt`
/// walk binds each enabled node in tree order.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm2835-pwm",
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
    // SAFETY: the DT node is this driver's exclusive claim
    // (the bus DT-match registry binds a node at most once)
    // and `reg` is the firmware-described register window,
    // at least the binding's 0x28 bytes.
    let region = unsafe {
        narf_memory::ioremap::ioremap(
            node.reg,
            node.reg_size,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // The CPRMAN node sits ahead of this one in the tree,
    // so its provider is registered by the time the walk
    // reaches here.
    narf_clk::register_dt_fixed_clocks(blob);
    let clock = node
        .clock
        .and_then(|(phandle, specifier)| narf_clk::lookup_recorded(phandle, specifier).ok());
    // Apply assigned-clock-rates before enabling, as the
    // Linux DT core would; then record the rate the clock
    // actually reports. Any failure leaves the rate
    // unstated and set_config refusing (module docs).
    let rate_hz = clock.as_ref().and_then(|clock| {
        if let Some(assigned) = node.assigned_rate_hz {
            clock.set_rate(u64::from(assigned)).ok()?;
        }
        clock.prepare_enable().ok()?;
        clock.rate().ok().filter(|&rate| rate != 0)
    });
    let _ = writeln!(
        narf_console::Writer,
        "  bcm2835-pwm {}: bound at {:#x}, clock rate {}",
        node.path,
        node.reg,
        match rate_hz {
            Some(rate) => {
                let mut text = String::new();
                let _ = write!(text, "{rate} Hz");
                text
            }
            None => String::from("unknown (set_config refuses)"),
        },
    );
    let dev = narf_lib::sync::shared_arc(Pwm::new(
        Mmio {
            va: region.va() as usize,
        },
        rate_hz,
        clock,
    ));
    narf_pwm::register_controller(node.phandle, dev.clone());
    BOUND.lock().push((node, dev));
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "bcm2835_pwm_tests.rs"]
mod tests;
