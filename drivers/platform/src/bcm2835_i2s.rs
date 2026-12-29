// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - sound/soc/bcm/bcm2835-i2s.c (GPL-2.0-only)
//   Register offsets, CS/MODE/channel-format/DREQ bit
//   definitions, the hw_params frame/channel-position math,
//   DMA threshold programming, and the startup/trigger/
//   shutdown sequences mirror that driver.
// - Documentation/devicetree/bindings/sound/brcm,bcm2835-i2s.yaml
//   (GPL-2.0-only OR BSD-2-Clause) and
//   arch/arm/boot/dts/broadcom/bcm283x.dtsi, bcm2711.dtsi
//   (GPL-2.0): node shape mirrored in the fixture tests
//   (`i2s@7e203000`, PCM clock, TX/RX DMA specifiers).
// Modified for NARF. Attribution updated 2026-12-14.

//! BCM2835/BCM2711 PCM/I2S interface (`brcm,bcm2835-i2s`,
//! Pi 4, tracker #3565) — the next slice of the Pi audio
//! order after the DMA engine (`bcm2835_dma`, whose PCM
//! DREQs exist for this consumer).
//!
//! This is the DAI-equivalent layer Linux splits into
//! `bcm2835-i2s.c`: DT discovery (reg translated through
//! ancestor `ranges`, `0x7e203000` -> `0xfe203000` on Pi 4),
//! clock resolution through the clock framework (the CPRMAN
//! PCM generator, specifier 31), and the register
//! programming a stream needs — [`I2s::configure`] is
//! `hw_params` (frame format, channel positions, DMA
//! thresholds/DREQ levels, BCLK rate when this side is bit
//! clock master), [`I2s::start`]/[`I2s::stop`] are the
//! trigger/startup/shutdown sequences.
//!
//! What this slice does not do, by design / unresolved:
//! - No sound card, codec, or PCM substream. Linux needs a
//!   machine driver + codec (e.g. a HAT codec over I2C)
//!   before ALSA exposes anything; NARF has neither for the
//!   Pi, so nothing is published to the sound registry and
//!   no sample ever moves in this slice. A codec/machine
//!   slice calls [`device`] and drives configure/start.
//! - No DMA streaming. The engine and its cyclic-chain
//!   builder exist (`bcm2835_dma`), and this module records
//!   the node's `dmas` specifiers and the FIFO offset a
//!   chain must target, but there is no coherent-buffer
//!   allocation or period/elapsed machinery yet, so
//!   starting a stream only enables the interface and its
//!   DREQ pacing — it does not claim audio flows. Linux
//!   has no PIO fallback for this block either.
//! - Formats: 2 channels, S16/S24/S32 widths, I2S /
//!   left-justified / right-justified, 8–384 kHz — the
//!   non-TDM subset of the Linux DAI. TDM slot masks,
//!   DSP_A/B, BCLK-ratio overrides, and clock/frame
//!   inversion variants are remainder.
//! - Interrupts are recorded, not bound; error status is
//!   polled through [`I2s::status`].
//! - Hardware validation. No Pi is attached to this lane;
//!   validation is fixture-only (register model + Pi-shaped
//!   DT). The FIFO-clear SYNC wait in [`I2s::start`] is
//!   bounded and best-effort in slave mode, as Linux notes
//!   the SYNC toggle does not work there.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::device_lock::SleepingLock;

/// The devicetree compatible (BCM2835 through BCM2711).
pub const COMPATIBLE: &str = "brcm,bcm2835-i2s";
/// The binding's `reg` size (`<0x7e203000 0x24>`); the probe
/// refuses a smaller window rather than mapping past it.
pub const REG_WINDOW: u64 = 0x24;
/// FIFO register offset inside the window: the DMA target
/// address is the node's bus base plus this (Linux
/// `dma_data.addr = dma_base + BCM2835_I2S_FIFO_A_REG`).
pub const FIFO_OFFSET: u64 = 0x04;

// Register offsets (`bcm2835-i2s.c`).
const REG_CS: usize = 0x00;
const REG_FIFO: usize = 0x04;
const REG_MODE: usize = 0x08;
const REG_RXC: usize = 0x0c;
const REG_TXC: usize = 0x10;
const REG_DREQ: usize = 0x14;
const REG_INTEN: usize = 0x18;
const REG_INTSTC: usize = 0x1c;
#[allow(dead_code)]
const REG_GRAY: usize = 0x20;

// CS_A bits.
const CS_EN: u32 = 1 << 0;
const CS_RXON: u32 = 1 << 1;
const CS_TXON: u32 = 1 << 2;
const CS_TXCLR: u32 = 1 << 3;
const CS_RXCLR: u32 = 1 << 4;
const CS_TXTHR_1: u32 = 1 << 5;
const CS_RXTHR_1: u32 = 1 << 7;
const CS_DMAEN: u32 = 1 << 9;
const CS_TXERR: u32 = 1 << 15;
const CS_RXERR: u32 = 1 << 16;
const CS_TXW: u32 = 1 << 17;
const CS_RXR: u32 = 1 << 18;
const CS_TXD: u32 = 1 << 19;
const CS_RXD: u32 = 1 << 20;
const CS_TXE: u32 = 1 << 21;
const CS_RXF: u32 = 1 << 22;
const CS_SYNC: u32 = 1 << 24;
const CS_STBY: u32 = 1 << 25;

// MODE_A bits (FLEN/FSLEN fields are built in `program`).
const MODE_FSI: u32 = 1 << 20;
const MODE_FSM: u32 = 1 << 21;
const MODE_CLKI: u32 = 1 << 22;
const MODE_CLKM: u32 = 1 << 23;
const MODE_FTXP: u32 = 1 << 24;
const MODE_FRXP: u32 = 1 << 25;

// INTEN_A / INTSTC_A bits.
const INT_TXW: u32 = 1 << 0;
const INT_RXR: u32 = 1 << 1;
const INT_TXERR: u32 = 1 << 2;
const INT_RXERR: u32 = 1 << 3;

/// 32-bit register access to the PCM window (MMIO in
/// production, a register model in the smokes).
pub trait I2sIo: Send + Sync + core::fmt::Debug {
    fn read32(&self, off: usize) -> u32;
    fn write32(&self, off: usize, val: u32);
}

/// The ioremapped window.
#[derive(Debug)]
pub struct Mmio {
    va: usize,
}

impl I2sIo for Mmio {
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: `va` maps the node's whole `reg` window as
        // Device memory for the kernel's lifetime; every
        // offset used is inside the binding's 0x24 window
        // and 4-byte aligned.
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }
    fn write32(&self, off: usize, val: u32) {
        // SAFETY: as in `read32`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) }
    }
}

/// Frame format (the `SND_SOC_DAIFMT_*` subset this slice
/// programs; normal bit/frame clock polarity only).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FrameFormat {
    /// MSB one BCLK after the frame-sync edge, sync high
    /// for the first half-frame.
    I2s,
    /// MSB on the frame-sync edge.
    LeftJustified,
    /// LSB on the last BCLK of each slot; with slot width
    /// equal to sample width this matches left-justified
    /// positions, as in Linux.
    RightJustified,
}

/// One stream configuration: Linux `hw_params` inputs for
/// the non-TDM DAI (2 channels, symmetric TX/RX).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Sample width: 16, 24, or 32 (S16_LE/S24_LE/S32_LE).
    pub sample_bits: u32,
    /// Sample rate, 8_000..=384_000 (the DAI's range).
    pub rate_hz: u32,
    /// Channels; the hardware DAI is exactly 2.
    pub channels: u32,
    pub format: FrameFormat,
    /// This side generates BCLK (Linux CBS): the PCM clock
    /// is set to the BCLK rate in [`I2s::configure`].
    /// Otherwise the codec supplies BCLK (CLKM set) and no
    /// clock rate is touched.
    pub bit_clock_master: bool,
    /// This side generates frame sync (Linux CFS);
    /// otherwise FSM is set.
    pub frame_sync_master: bool,
}

/// Why a configuration or stream operation declined.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum I2sError {
    /// Width/rate/channels outside the DAI's stated range.
    InvalidConfig,
    /// Bit-clock master was requested but no PCM clock
    /// resolved at probe, or setting its rate failed. No
    /// rate is invented.
    NoClock,
    /// A stream is running; reconfiguration waits for stop,
    /// as Linux `hw_params` returns early while TXON/RXON.
    Busy,
    /// Start/stop for a direction that is not configured.
    NotConfigured,
}

/// The register words one [`Config`] programs, plus the
/// BCLK rate it implies. Pure: fixture-pinned without
/// touching hardware.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub mode: u32,
    pub rxc: u32,
    pub txc: u32,
    pub dreq: u32,
    /// CS_A threshold/DMA-enable bits `hw_params` sets.
    pub cs_dma_bits: u32,
    pub bclk_hz: u64,
}

/// Linux `bcm2835_i2s_hw_params` for the non-TDM 2-slot
/// case: frame length is `channels * sample_bits`, channel
/// positions follow the format's data delay, widths of
/// 24+ set CHWEX with CHWID wrapping as Linux encodes it,
/// and widths of 16 or less use frame-packed mode.
pub fn program(config: &Config) -> Result<Program, I2sError> {
    if !matches!(config.sample_bits, 16 | 24 | 32)
        || !(8_000..=384_000).contains(&config.rate_hz)
        || config.channels != 2
    {
        return Err(I2sError::InvalidConfig);
    }
    let bits = config.sample_bits;
    let frame_length = bits * 2;
    let (data_delay, frame_start_falling) = match config.format {
        FrameFormat::I2s => (1, true),
        FrameFormat::LeftJustified | FrameFormat::RightJustified => (0, false),
    };
    // Channel format word, identical for both channels:
    // CHEN, CHWID((bits - 8) & 0xf), CHWEX at 24+.
    let mut chan = (1 << 14) | ((bits - 8) & 0xf);
    if bits >= 24 {
        chan |= 1 << 15;
    }
    let ch1_pos = data_delay;
    let ch2_pos = bits + data_delay;
    let chan_reg = (chan << 16) | chan | (ch1_pos << 20) | (ch2_pos << 4);

    let mut mode = ((frame_length - 1) << 10) | (frame_length / 2);
    if bits <= 16 {
        mode |= MODE_FTXP | MODE_FRXP;
    }
    if !config.bit_clock_master {
        mode |= MODE_CLKM;
    }
    if !config.frame_sync_master {
        mode |= MODE_FSM;
    }
    // Normal polarity (NB_NF): CLKI always, FSI when the
    // format starts the frame on the falling edge.
    mode |= MODE_CLKI;
    if frame_start_falling {
        mode |= MODE_FSI;
    }

    Ok(Program {
        mode,
        rxc: chan_reg,
        txc: chan_reg,
        // Linux DREQ levels: TX_PANIC(0x10) | RX_PANIC(0x30)
        // | TX(0x30) | RX(0x20).
        dreq: (0x10 << 24) | (0x30 << 16) | (0x30 << 8) | 0x20,
        cs_dma_bits: CS_RXTHR_1 | CS_TXTHR_1 | CS_DMAEN,
        bclk_hz: u64::from(config.rate_hz) * u64::from(frame_length),
    })
}

/// Decoded CS_A status, polled (interrupts not bound).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub tx_running: bool,
    pub rx_running: bool,
    pub tx_fifo_empty: bool,
    pub rx_fifo_full: bool,
    pub tx_needs_data: bool,
    pub rx_has_data: bool,
    pub tx_error: bool,
    pub rx_error: bool,
    /// TX FIFO below its write threshold (TXW).
    pub tx_write_request: bool,
    /// RX FIFO above its read threshold (RXR).
    pub rx_read_request: bool,
}

#[derive(Debug, Default)]
struct State {
    config: Option<Config>,
    /// BCLK rate the clock actually achieved, when this
    /// side is bit-clock master. Linux accepts the rounded
    /// `clk_set_rate` result; the achieved rate is recorded
    /// rather than pretending it is exact.
    achieved_bclk_hz: Option<u64>,
    tx_running: bool,
    rx_running: bool,
    clock_enabled: bool,
}

/// The PCM/I2S interface.
#[derive(Debug)]
pub struct I2s<I: I2sIo> {
    io: I,
    /// Resolved PCM clock, when the probe found its
    /// provider. Held unprepared until a master-mode
    /// stream starts.
    clock: Option<narf_clk::Clock>,
    /// Held while the clock is prepared, which may sleep.
    state: SleepingLock<State>,
}

impl<I: I2sIo> I2s<I> {
    pub fn new(io: I, clock: Option<narf_clk::Clock>) -> Self {
        Self {
            io,
            clock,
            state: SleepingLock::new(State::default()),
        }
    }

    fn update_cs(&self, mask: u32, value: u32) {
        let cs = self.io.read32(REG_CS);
        self.io.write32(REG_CS, (cs & !mask) | (value & mask));
    }

    /// `hw_params`: validate, set the BCLK rate when this
    /// side is bit-clock master, program RXC/TXC/MODE/DREQ
    /// and the CS DMA thresholds. Does not enable the
    /// interface or move samples.
    pub fn configure(&self, config: Config) -> Result<Program, I2sError> {
        let prog = program(&config)?;
        let mut state = self.state.lock();
        if state.tx_running || state.rx_running {
            return Err(I2sError::Busy);
        }
        let mut achieved = None;
        if config.bit_clock_master {
            let clock = self.clock.as_ref().ok_or(I2sError::NoClock)?;
            // The CPRMAN generator is CLK_SET_RATE_GATE:
            // rate changes need the gate off, which holding
            // the clock unprepared between streams gives us.
            if state.clock_enabled {
                clock.disable_unprepare();
                state.clock_enabled = false;
            }
            achieved = Some(
                clock
                    .set_rate(prog.bclk_hz)
                    .map_err(|_| I2sError::NoClock)?,
            );
            if achieved == Some(0) {
                return Err(I2sError::NoClock);
            }
        }
        self.io.write32(REG_RXC, prog.rxc);
        self.io.write32(REG_TXC, prog.txc);
        self.io.write32(REG_MODE, prog.mode);
        self.io.write32(REG_DREQ, prog.dreq);
        self.update_cs(prog.cs_dma_bits, prog.cs_dma_bits);
        state.config = Some(config);
        state.achieved_bclk_hz = achieved;
        Ok(prog)
    }

    /// The configured stream and achieved BCLK, if any.
    pub fn config(&self) -> Option<(Config, Option<u64>)> {
        let state = self.state.lock();
        state.config.map(|c| (c, state.achieved_bclk_hz))
    }

    /// Trigger START for one direction: enable the block
    /// (EN, then STBY off — Linux `startup`), start the
    /// PCM clock when master, clear that direction's FIFO,
    /// then TXON/RXON. DREQ pacing is live from here; the
    /// DMA chain that feeds it is the consumer's (module
    /// docs).
    pub fn start(&self, playback: bool) -> Result<(), I2sError> {
        let mut state = self.state.lock();
        let config = state.config.ok_or(I2sError::NotConfigured)?;
        self.update_cs(CS_EN, CS_EN);
        self.update_cs(CS_STBY, CS_STBY);
        if config.bit_clock_master && !state.clock_enabled {
            let clock = self.clock.as_ref().ok_or(I2sError::NoClock)?;
            clock.prepare_enable().map_err(|_| I2sError::NoClock)?;
            state.clock_enabled = true;
        }
        self.clear_fifo(playback);
        if playback {
            self.update_cs(CS_TXON, CS_TXON);
            state.tx_running = true;
        } else {
            self.update_cs(CS_RXON, CS_RXON);
            state.rx_running = true;
        }
        Ok(())
    }

    /// Trigger STOP for one direction; when neither
    /// direction runs, the clock stops and the block is
    /// disabled (Linux `shutdown`).
    pub fn stop(&self, playback: bool) {
        let mut state = self.state.lock();
        if playback {
            self.update_cs(CS_TXON, 0);
            state.tx_running = false;
        } else {
            self.update_cs(CS_RXON, 0);
            state.rx_running = false;
        }
        if !state.tx_running && !state.rx_running {
            if state.clock_enabled {
                if let Some(clock) = &self.clock {
                    clock.disable_unprepare();
                }
                state.clock_enabled = false;
            }
            self.update_cs(CS_EN, 0);
        }
    }

    /// Linux `bcm2835_i2s_clear_fifos` for one direction,
    /// minus its clock bookkeeping (the caller holds the
    /// clock state): stop the direction, set its clear
    /// bit, toggle SYNC and wait bounded for the toggle to
    /// read back (two PCM cycles). In slave mode the
    /// toggle may never read back; the bound expires and
    /// start proceeds, as Linux logs and continues.
    fn clear_fifo(&self, playback: bool) {
        let (on, clr) = if playback {
            (CS_TXON, CS_TXCLR)
        } else {
            (CS_RXON, CS_RXCLR)
        };
        self.update_cs(on, 0);
        self.update_cs(clr, clr);
        let sync = self.io.read32(REG_CS) & CS_SYNC;
        self.update_cs(CS_SYNC, !sync);
        for _ in 0..1000 {
            if self.io.read32(REG_CS) & CS_SYNC != sync {
                break;
            }
            core::hint::spin_loop();
        }
    }

    /// Polled CS_A status.
    pub fn status(&self) -> Status {
        let cs = self.io.read32(REG_CS);
        Status {
            tx_running: cs & CS_TXON != 0,
            rx_running: cs & CS_RXON != 0,
            tx_fifo_empty: cs & CS_TXE != 0,
            rx_fifo_full: cs & CS_RXF != 0,
            tx_needs_data: cs & CS_TXD != 0,
            rx_has_data: cs & CS_RXD != 0,
            tx_error: cs & CS_TXERR != 0,
            rx_error: cs & CS_RXERR != 0,
            tx_write_request: cs & CS_TXW != 0,
            rx_read_request: cs & CS_RXR != 0,
        }
    }

    /// Clear latched TX/RX errors and their interrupt
    /// status (write-1-to-clear on both registers).
    pub fn clear_errors(&self) {
        self.update_cs(CS_TXERR | CS_RXERR, CS_TXERR | CS_RXERR);
        self.io
            .write32(REG_INTSTC, INT_TXERR | INT_RXERR | INT_TXW | INT_RXR);
    }

    /// Interrupt enables (INTEN_A). Recorded for a future
    /// IRQ binding; nothing binds the IRQ in this slice,
    /// so enabling here only arms the status bits.
    pub fn set_interrupt_enables(&self, tx: bool, rx: bool) {
        let mut bits = 0;
        if tx {
            bits |= INT_TXW | INT_TXERR;
        }
        if rx {
            bits |= INT_RXR | INT_RXERR;
        }
        self.io.write32(REG_INTEN, bits);
    }

    /// FIFO word access for fixture/bring-up use. This is
    /// not a PIO streaming path (Linux has none for this
    /// block); it exists so a hardware bring-up can push a
    /// known word and watch the pins.
    pub fn write_fifo_word(&self, word: u32) {
        self.io.write32(REG_FIFO, word);
    }

    /// See [`I2s::write_fifo_word`].
    pub fn read_fifo_word(&self) -> u32 {
        self.io.read32(REG_FIFO)
    }
}

/// One parsed DT node, `reg` already translated to a CPU
/// physical address through ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtI2s {
    pub path: String,
    pub reg: u64,
    pub reg_size: u64,
    /// The node's phandle, when stated (a machine driver
    /// names the DAI by it).
    pub phandle: Option<u32>,
    /// `clocks` provider phandle + specifier (PCM = 31 on
    /// the CPRMAN), when declared.
    pub clock: Option<(u32, u32)>,
    /// `dmas` specifiers as (provider phandle, DREQ id)
    /// pairs, in tree order (TX then RX in the binding).
    /// BCM2711 trees may omit them; then no DMA consumer
    /// can stream and that absence is recorded, not filled.
    pub dmas: Vec<(u32, u32)>,
    /// Interrupt specifier cells, recorded not bound.
    pub interrupts: Vec<u32>,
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

/// Parse the I2S node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtI2s, DtError> {
    let mut found: Option<Result<DtI2s, DtError>> = None;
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
) -> Result<DtI2s, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut ours = false;
    let mut reg = None;
    let mut clocks = None;
    let mut dmas_raw: Vec<u32> = Vec::new();
    let mut interrupts = Vec::new();
    for (name, value) in props {
        match name {
            "compatible" => ours = fdt::compatible_matches(value, COMPATIBLE),
            "reg" => reg = translator.translate_reg(cells, value, 0),
            "clocks" => clocks = Some(value),
            "dmas" => dmas_raw = cells_of(value).collect(),
            "interrupts" => interrupts = cells_of(value).collect(),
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
    // One specifier cell per DMA entry (`#dma-cells = <1>`
    // on the BCM2835 DMA node): (phandle, DREQ) pairs. A
    // trailing odd cell is dropped rather than guessed at.
    let dmas = dmas_raw
        .chunks_exact(2)
        .map(|pair| (pair[0], pair[1]))
        .collect();
    Ok(DtI2s {
        path: String::from(path),
        reg,
        reg_size,
        phandle: fdt::prop_phandle(props),
        clock,
        dmas,
        interrupts,
    })
}

static BOUND: IrqSafeSpinLock<Option<(DtI2s, Arc<I2s<Mmio>>)>> = IrqSafeSpinLock::new(None);

/// Whether an I2S interface is bound.
pub fn bound() -> bool {
    BOUND.lock().is_some()
}

/// The bound node's DT description, once probed.
pub fn dt_info() -> Option<DtI2s> {
    BOUND.lock().as_ref().map(|(node, _)| node.clone())
}

/// The bound interface, once probed: a future codec/
/// machine slice configures and starts streams through
/// this.
pub fn device() -> Option<Arc<I2s<Mmio>>> {
    BOUND.lock().as_ref().map(|(_, dev)| dev.clone())
}

/// Register the DT match. The Stage::Device `probe_all_dt`
/// walk binds the enabled node (the stock Pi tree leaves
/// it disabled until an overlay enables it, as on Linux).
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm2835-i2s",
        compatible: &[COMPATIBLE],
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        DtError::BadReg => narf_bus::ProbeError::BadDevice,
    })?;
    if BOUND.lock().is_some() {
        return Ok(());
    }
    // SAFETY: the DT node is this driver's exclusive claim
    // (the bus DT-match registry binds a node at most once)
    // and `reg` is the firmware-described register window,
    // at least the binding's 0x24 bytes.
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
    // reaches here. An unresolved clock still binds: slave
    // mode needs no rate, and master mode refuses honestly.
    narf_clk::register_dt_fixed_clocks(blob);
    let clock = node
        .clock
        .and_then(|(phandle, specifier)| narf_clk::lookup_recorded(phandle, specifier).ok());
    let _ = writeln!(
        narf_console::Writer,
        "  bcm2835-i2s {}: bound at {:#x}, clock {}, {} dma specifiers (no codec/card yet)",
        node.path,
        node.reg,
        if clock.is_some() {
            "resolved"
        } else {
            "unresolved"
        },
        node.dmas.len(),
    );
    let dev = Arc::new(I2s::new(
        Mmio {
            va: region.va() as usize,
        },
        clock,
    ));
    *BOUND.lock() = Some((node, dev));
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "bcm2835_i2s_tests.rs"]
mod tests;
