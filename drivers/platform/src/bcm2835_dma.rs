// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/dma/bcm2835-dma.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/dma/bcm2835-dma.c
//   Original authors: Broadcom; Gellert Weisz; Stephen Warren
// - include/dt-bindings/dma/bcm2835.h (GPL-2.0)
//   DREQ specifier ids mirrored from the Linux header.
//   Original authors: Broadcom
// - Documentation/devicetree/bindings/dma/brcm,bcm2835-dma.yaml
//   (GPL-2.0-only OR BSD-2-Clause) and arch/arm/boot/dts/broadcom/
//   bcm2711.dtsi (GPL-2.0): node shapes and values mirrored in
//   the fixture tests.
// Modified for NARF. Attribution updated 2026-12-13.

//! BCM2835/BCM2711 DMA engine (`brcm,bcm2835-dma`, Pi 4,
//! tracker #3565).
//!
//! The engine has 15 channels at a `0x100` stride inside a
//! `0xf00` register window, plus the global `INT_STATUS`
//! (`0xfe0`) and `ENABLE` (`0xff0`) registers at the top of
//! the window. Which channels exist, and which of them are
//! "lite" channels, comes from the devicetree
//! (`brcm,dma-channel-mask` / `brcm,dma-lite-channel-mask`:
//! `0x7f35` / `0x07f0` on the BCM2711 tree — the firmware
//! reserves the rest), never from a hardcoded table here.
//! Lite channels have a 16-bit transfer-length field
//! (`0xffff` max per control block) where normal channels
//! take 30 bits (`0x3fff_ffff`); allocation prefers a lite
//! channel only when the caller asks, so long transfers do
//! not squat on the channels that can do them.
//!
//! Transfers are chains of 32-byte control blocks (CBs) in
//! memory: transfer information, source, destination,
//! length, stride, next-CB bus address, two reserved words.
//! [`build_scatter`] links a segment list end to end with
//! the interrupt enabled on the last block only (Linux's
//! scatter-gather shape); [`build_cyclic`] enables the
//! interrupt on every block and loops the last block back
//! to the first (Linux's cyclic shape, the audio ring).
//! [`Engine::start`] follows Linux's start sequence: clear
//! `END|INT`, write `CONBLK_AD`, then `ACTIVE` with
//! wait-for-outstanding-writes and the priority/panic
//! levels Linux programs (8/15). This is the first slice
//! of the Pi audio order (DMA, then I2S): the PCM DREQs
//! ([`dreq::PCM_TX`] / [`dreq::PCM_RX`]) are the consumers
//! that land next.
//!
//! What this slice does not do, by design:
//! - CB memory is consumer-supplied. There is no dmaengine
//!   core or coherent allocation pool yet, so the caller
//!   owns placing the chain in DMA-visible memory, keeping
//!   it alive while the channel runs, and handing
//!   [`Engine::start`] its bus address. The builders here
//!   only produce the words.
//! - Interrupts are recorded from the tree (count only),
//!   not bound: completion is polled through
//!   [`Engine::status`] and acknowledged through
//!   [`Engine::ack_interrupt`]. Binding the per-channel
//!   IRQs waits on an IRQ-domain consumer that needs them.
//! - 2D (stride) transfers, wide-burst tuning beyond the
//!   width bits, and residue reporting. The stride word is
//!   written zero, as Linux does for 1D transfers.
//! - Hardware validation. No Pi is attached to this lane;
//!   validation is fixture-only (register model + Pi-shaped
//!   DT), and the first hardware run should move a known
//!   pattern memory-to-memory and compare before trusting
//!   a peripheral DREQ path.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

/// The devicetree compatible (BCM2835 through BCM2711).
pub const COMPATIBLE: &str = "brcm,bcm2835-dma";
/// Hardware channel count; mask bits at or above this are
/// not channels, whatever the tree says.
pub const MAX_CHANNELS: u32 = 15;
/// Per-channel register stride.
pub const CHANNEL_STRIDE: usize = 0x100;
/// The binding's `reg` size (`<0x7e007000 0xf00>`); the
/// probe refuses a smaller window rather than mapping
/// past it. `INT_STATUS`/`ENABLE` live at its top.
pub const REG_WINDOW: u64 = 0xf00;
/// Control-block size in bytes (eight words).
pub const CB_SIZE: u32 = 32;
/// Longest transfer one normal-channel CB describes
/// (30-bit length field).
pub const MAX_LENGTH: u32 = 0x3fff_ffff;
/// Longest transfer one lite-channel CB describes
/// (16-bit length field).
pub const MAX_LITE_LENGTH: u32 = 0xffff;

/// DREQ ids (`include/dt-bindings/dma/bcm2835.h`), the
/// ones this slice's consumers name; the full table is
/// the header's.
pub mod dreq {
    /// `BCM2835_DMA_DREQ_ALWAYS`: unpaced (memory-to-memory).
    pub const ALWAYS: u32 = 0;
    /// `BCM2835_DMA_DREQ_PCM_TX`: I2S transmit FIFO.
    pub const PCM_TX: u32 = 2;
    /// `BCM2835_DMA_DREQ_PCM_RX`: I2S receive FIFO.
    pub const PCM_RX: u32 = 3;
    /// `BCM2835_DMA_DREQ_PWM`: PWM FIFO.
    pub const PWM: u32 = 5;
}

// Channel registers (offsets within the channel stride).
const REG_CS: usize = 0x00;
const REG_CONBLK_AD: usize = 0x04;
const REG_DEBUG: usize = 0x20;
// Global registers (offsets within the window).
const REG_INT_STATUS: usize = 0xfe0;
const REG_ENABLE: usize = 0xff0;

// `CS` bits.
const CS_ACTIVE: u32 = 1 << 0;
const CS_END: u32 = 1 << 1;
const CS_INT: u32 = 1 << 2;
const CS_DREQ: u32 = 1 << 3;
const CS_PAUSED: u32 = 1 << 4;
const CS_ERROR: u32 = 1 << 8;
const CS_PRIORITY_SHIFT: u32 = 16;
const CS_PANIC_SHIFT: u32 = 20;
const CS_WAIT_OUTSTANDING: u32 = 1 << 28;
const CS_ABORT: u32 = 1 << 30;
const CS_RESET: u32 = 1 << 31;

/// AXI priority Linux programs at start.
const PRIORITY: u32 = 8;
/// Panic priority Linux programs at start.
const PANIC: u32 = 15;

// Transfer-information (`TI`, CB word 0) bits.
const TI_INTEN: u32 = 1 << 0;
// 2D mode and the ignore bits are part of the hardware
// map but unused by this slice's 1D builders.
#[allow(dead_code)]
const TI_TD_MODE: u32 = 1 << 1;
const TI_WAIT_RESP: u32 = 1 << 3;
const TI_DEST_INC: u32 = 1 << 4;
const TI_DEST_WIDTH: u32 = 1 << 5;
const TI_DEST_DREQ: u32 = 1 << 6;
#[allow(dead_code)]
const TI_DEST_IGNORE: u32 = 1 << 7;
const TI_SRC_INC: u32 = 1 << 8;
const TI_SRC_WIDTH: u32 = 1 << 9;
const TI_SRC_DREQ: u32 = 1 << 10;
#[allow(dead_code)]
const TI_SRC_IGNORE: u32 = 1 << 11;
const TI_PERMAP_SHIFT: u32 = 16;
const TI_PERMAP_MASK: u32 = 0x1f << TI_PERMAP_SHIFT;
const TI_NO_WIDE_BURSTS: u32 = 1 << 26;

/// Every real channel bit, for masking tree-supplied masks.
const ALL_CHANNELS: u32 = (1 << MAX_CHANNELS) - 1;

/// 32-bit register access to the DMA window (MMIO in
/// production, a register model in the smokes).
pub trait DmaIo: Send + Sync {
    /// `readl(base + off)`.
    fn read32(&self, off: usize) -> u32;
    /// `writel(val, base + off)`.
    fn write32(&self, off: usize, val: u32);
}

/// The ioremapped window.
#[derive(Debug)]
pub struct Mmio {
    va: usize,
}

impl DmaIo for Mmio {
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: `va` maps the node's whole `reg` window as Device
        // memory for the kernel's lifetime; every offset used is
        // inside the binding's 0xf00 window and 4-byte aligned.
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }

    fn write32(&self, off: usize, val: u32) {
        // SAFETY: as in `read32`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) }
    }
}

/// Transfer direction, which decides the increment and
/// DREQ bits of every CB in the chain.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Memory to memory: both sides increment, no DREQ.
    MemToMem,
    /// Memory to a peripheral FIFO: source increments,
    /// destination is DREQ-paced.
    MemToDev,
    /// A peripheral FIFO to memory: destination
    /// increments, source is DREQ-paced.
    DevToMem,
}

/// One contiguous piece of a transfer. Addresses are bus
/// addresses as the engine sees them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Source bus address (4-byte aligned).
    pub src: u32,
    /// Destination bus address (4-byte aligned).
    pub dst: u32,
    /// Byte count (non-zero, within the channel's limit).
    pub length: u32,
}

/// How a chain paces and widths its transfers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Transfer direction.
    pub direction: Direction,
    /// Peripheral DREQ id ([`dreq`]); ignored for
    /// [`Direction::MemToMem`], masked to the 5-bit
    /// `PERMAP` field otherwise.
    pub dreq: u32,
    /// 128-bit source/destination width (`SRC_WIDTH` /
    /// `DEST_WIDTH`) instead of 32-bit.
    pub wide: bool,
}

/// Why a channel request, chain build, or start declined.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DmaError {
    /// No free channel in the tree's mask (or the channel
    /// named is not a real channel).
    NoChannel,
    /// No segments, or a zero-length segment.
    Empty,
    /// A segment longer than the channel kind allows.
    TooLong,
    /// A segment address not 4-byte aligned.
    Unaligned,
    /// The channel is already `ACTIVE`.
    Busy,
}

/// One 32-byte control block, ready to copy into
/// DMA-visible memory. Word layout: transfer information,
/// source, destination, length, stride, next CB, then two
/// reserved words (written zero).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ControlBlock {
    /// The eight CB words, in hardware order.
    pub words: [u32; 8],
}

/// The transfer-information word for `config`, with the
/// completion interrupt when `interrupt`. Always
/// `WAIT_RESP | NO_WIDE_BURSTS`, as Linux programs 1D
/// transfers; the direction picks increment/DREQ sides.
fn info_word(config: Config, interrupt: bool) -> u32 {
    let mut ti = TI_WAIT_RESP | TI_NO_WIDE_BURSTS;
    if interrupt {
        ti |= TI_INTEN;
    }
    if config.wide {
        ti |= TI_SRC_WIDTH | TI_DEST_WIDTH;
    }
    let permap = (config.dreq << TI_PERMAP_SHIFT) & TI_PERMAP_MASK;
    ti | match config.direction {
        Direction::MemToMem => TI_SRC_INC | TI_DEST_INC,
        Direction::MemToDev => TI_SRC_INC | TI_DEST_DREQ | permap,
        Direction::DevToMem => TI_DEST_INC | TI_SRC_DREQ | permap,
    }
}

fn validate(segments: &[Segment], lite: bool) -> Result<(), DmaError> {
    if segments.is_empty() {
        return Err(DmaError::Empty);
    }
    let max = if lite { MAX_LITE_LENGTH } else { MAX_LENGTH };
    for segment in segments {
        if segment.length == 0 {
            return Err(DmaError::Empty);
        }
        if segment.length > max {
            return Err(DmaError::TooLong);
        }
        if segment.src % 4 != 0 || segment.dst % 4 != 0 {
            return Err(DmaError::Unaligned);
        }
    }
    Ok(())
}

fn build(
    config: Config,
    segments: &[Segment],
    cb_bus: u32,
    lite: bool,
    cyclic: bool,
) -> Result<Vec<ControlBlock>, DmaError> {
    validate(segments, lite)?;
    let last = segments.len() - 1;
    let mut chain = Vec::with_capacity(segments.len());
    for (i, segment) in segments.iter().enumerate() {
        let next = if i == last {
            if cyclic {
                cb_bus
            } else {
                0
            }
        } else {
            cb_bus.wrapping_add(CB_SIZE * (i as u32 + 1))
        };
        chain.push(ControlBlock {
            words: [
                info_word(config, cyclic || i == last),
                segment.src,
                segment.dst,
                segment.length,
                0, // stride: 1D transfer
                next,
                0, // reserved
                0, // reserved
            ],
        });
    }
    Ok(chain)
}

/// Build a scatter chain: segments linked in order, the
/// completion interrupt on the last block only, the last
/// block's next pointer zero (the engine stops there).
/// `cb_bus` is the bus address the chain will sit at, so
/// next pointers can name the following block; `lite` is
/// the channel kind the chain is built for, which sets
/// the per-segment length limit.
pub fn build_scatter(
    config: Config,
    segments: &[Segment],
    cb_bus: u32,
    lite: bool,
) -> Result<Vec<ControlBlock>, DmaError> {
    build(config, segments, cb_bus, lite, false)
}

/// Build a cyclic chain: every block interrupts (one
/// period boundary each) and the last block loops back to
/// `cb_bus`, so the ring runs until terminated.
pub fn build_cyclic(
    config: Config,
    segments: &[Segment],
    cb_bus: u32,
    lite: bool,
) -> Result<Vec<ControlBlock>, DmaError> {
    build(config, segments, cb_bus, lite, true)
}

/// A claimed channel. Release it through
/// [`Engine::release`]; there is no `Drop` that could
/// touch the hardware from an arbitrary context.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    /// Channel index (`0..15`).
    pub index: u8,
    /// Whether this is a lite channel (16-bit lengths).
    pub lite: bool,
}

/// A channel's `CS` state, plus its `DEBUG` register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// `ACTIVE`: a transfer is running (or paused).
    pub active: bool,
    /// `END`: the last CB completed.
    pub end: bool,
    /// `INT`: a completion interrupt is pending.
    pub interrupt: bool,
    /// Paused: `PAUSED` set, or `ACTIVE` with no DREQ
    /// asserted (waiting on the peripheral).
    pub paused: bool,
    /// `ERROR`: the channel faulted (see `debug`).
    pub error: bool,
    /// Raw `DEBUG` register (error detail bits).
    pub debug: u32,
}

/// The DMA engine: channel allocation over the tree's
/// masks, and the per-channel start/stop/status surface.
pub struct Engine<T: DmaIo> {
    io: T,
    channel_mask: u32,
    lite_mask: u32,
    claimed: IrqSafeSpinLock<u32>,
}

impl<T: DmaIo> core::fmt::Debug for Engine<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("channel_mask", &self.channel_mask)
            .field("lite_mask", &self.lite_mask)
            .finish_non_exhaustive()
    }
}

impl<T: DmaIo> Engine<T> {
    /// An engine over `io` with the tree's channel masks.
    /// Bits at or above [`MAX_CHANNELS`] are masked off:
    /// they are not channels on any part.
    pub fn new(io: T, channel_mask: u32, lite_mask: u32) -> Self {
        Self {
            io,
            channel_mask: channel_mask & ALL_CHANNELS,
            lite_mask: lite_mask & ALL_CHANNELS,
            claimed: IrqSafeSpinLock::new(0),
        }
    }

    /// The underlying register access (fixture models read
    /// their logs back through this).
    pub fn io(&self) -> &T {
        &self.io
    }

    /// Channels the tree made available.
    pub fn channel_mask(&self) -> u32 {
        self.channel_mask
    }

    /// Which of those are lite channels.
    pub fn lite_mask(&self) -> u32 {
        self.lite_mask
    }

    /// Channels currently claimed through this engine.
    pub fn claimed_mask(&self) -> u32 {
        *self.claimed.lock()
    }

    fn offset(chan: Channel) -> usize {
        chan.index as usize * CHANNEL_STRIDE
    }

    fn valid(chan: Channel) -> bool {
        u32::from(chan.index) < MAX_CHANNELS
    }

    /// Claim the lowest free channel, preferring lite or
    /// normal channels as `prefer_lite` says and falling
    /// back to the other kind. The channel is enabled in
    /// the global `ENABLE` register and reset, as Linux
    /// does at request time.
    pub fn request_channel(&self, prefer_lite: bool) -> Result<Channel, DmaError> {
        let mut claimed = self.claimed.lock();
        let free = self.channel_mask & !*claimed;
        let lite_free = free & self.lite_mask;
        let normal_free = free & !self.lite_mask;
        let (pool, lite) = if prefer_lite {
            if lite_free != 0 {
                (lite_free, true)
            } else {
                (normal_free, false)
            }
        } else if normal_free != 0 {
            (normal_free, false)
        } else {
            (lite_free, true)
        };
        if pool == 0 {
            return Err(DmaError::NoChannel);
        }
        let index = pool.trailing_zeros() as u8;
        *claimed |= 1 << index;
        let enable = self.io.read32(REG_ENABLE) | (1u32 << index);
        self.io.write32(REG_ENABLE, enable);
        self.io
            .write32(index as usize * CHANNEL_STRIDE + REG_CS, CS_RESET);
        Ok(Channel { index, lite })
    }

    /// Terminate `chan` and return it to the free pool.
    pub fn release(&self, chan: Channel) {
        if !Self::valid(chan) {
            return;
        }
        let mut claimed = self.claimed.lock();
        self.terminate(chan);
        *claimed &= !(1u32 << chan.index);
    }

    /// Start the CB chain at bus address `cb_bus` on
    /// `chan`: clear `END|INT`, load `CONBLK_AD`, then
    /// `ACTIVE` with wait-for-outstanding-writes and
    /// Linux's priority/panic levels. [`DmaError::Busy`]
    /// when the channel is already active — the running
    /// transfer is left alone.
    pub fn start(&self, chan: Channel, cb_bus: u32) -> Result<(), DmaError> {
        if !Self::valid(chan) {
            return Err(DmaError::NoChannel);
        }
        let off = Self::offset(chan);
        if self.io.read32(off + REG_CS) & CS_ACTIVE != 0 {
            return Err(DmaError::Busy);
        }
        self.io.write32(off + REG_CS, CS_END | CS_INT);
        self.io.write32(off + REG_CONBLK_AD, cb_bus);
        self.io.write32(
            off + REG_CS,
            CS_ACTIVE
                | CS_WAIT_OUTSTANDING
                | (PRIORITY << CS_PRIORITY_SHIFT)
                | (PANIC << CS_PANIC_SHIFT),
        );
        Ok(())
    }

    /// Stop `chan`: abort an active transfer, then clear
    /// `CS` outright. The channel stays claimed.
    pub fn terminate(&self, chan: Channel) {
        if !Self::valid(chan) {
            return;
        }
        let off = Self::offset(chan);
        let cs = self.io.read32(off + REG_CS);
        if cs & CS_ACTIVE != 0 {
            self.io.write32(off + REG_CS, cs | CS_ABORT);
        }
        self.io.write32(off + REG_CS, 0);
    }

    /// Read `chan`'s state.
    pub fn status(&self, chan: Channel) -> Status {
        if !Self::valid(chan) {
            return Status {
                active: false,
                end: false,
                interrupt: false,
                paused: false,
                error: false,
                debug: 0,
            };
        }
        let off = Self::offset(chan);
        let cs = self.io.read32(off + REG_CS);
        let active = cs & CS_ACTIVE != 0;
        Status {
            active,
            end: cs & CS_END != 0,
            interrupt: cs & CS_INT != 0,
            paused: cs & CS_PAUSED != 0 || (active && cs & CS_DREQ == 0),
            error: cs & CS_ERROR != 0,
            debug: self.io.read32(off + REG_DEBUG),
        }
    }

    /// Acknowledge `chan`'s completion interrupt: clear
    /// `INT` in `CS` (preserving `ACTIVE`, so a cyclic
    /// ring keeps running) and clear the channel's bit in
    /// the global `INT_STATUS`.
    pub fn ack_interrupt(&self, chan: Channel) {
        if !Self::valid(chan) {
            return;
        }
        let off = Self::offset(chan);
        let cs = self.io.read32(off + REG_CS);
        self.io.write32(off + REG_CS, (cs & CS_ACTIVE) | CS_INT);
        self.io.write32(REG_INT_STATUS, 1u32 << chan.index);
    }
}

// ── Devicetree discovery and probe ────────────────────────────────

/// One parsed DT DMA node, `reg` translated through
/// ancestor `ranges` (Pi 4: `dma@7e007000` under `/soc` →
/// `0xfe007000`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtDma {
    /// Full node path, e.g. `/soc/dma@7e007000`.
    pub path: String,
    /// Translated register base.
    pub reg: u64,
    /// Register window size.
    pub reg_size: u64,
    /// The node's phandle: how consumers' `dmas` entries
    /// name this engine.
    pub phandle: u32,
    /// `brcm,dma-channel-mask`: channels firmware left
    /// for the ARM, masked to the real channel count.
    pub channel_mask: u32,
    /// `brcm,dma-lite-channel-mask`: which of those are
    /// lite channels.
    pub lite_mask: u32,
    /// Interrupt specifiers stated (`interrupts` length
    /// over the 3-cell GIC specifier). Recorded, not
    /// bound — completion is polled in this slice.
    pub interrupts: usize,
}

/// Why DT discovery declined.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    /// No enabled DMA node.
    NotFound,
    /// `reg` missing, untranslatable, or smaller than the
    /// binding's window.
    BadReg,
    /// `#dma-cells` missing or not 1 (the binding's const:
    /// one cell, the DREQ id).
    BadDmaCells,
    /// No `phandle`, or a channel mask with no real
    /// channel in it: consumers could never use this node.
    BadNode,
}

fn first_cell(value: &[u8]) -> Option<u32> {
    value
        .get(..4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

/// Find and parse the enabled DMA node of `blob`. The
/// first enabled node wins, as in Linux (one engine per
/// SoC).
pub fn find_dt(blob: &[u8]) -> Result<DtDma, DtError> {
    let mut found: Option<Result<DtDma, DtError>> = None;
    fdt::walk_with_translation(blob, |path, props, cells, translator| {
        if found.is_some() || fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let mut matched = false;
        let mut reg = None;
        let mut dma_cells = None;
        let mut channel_mask = None;
        let mut lite_mask = None;
        let mut interrupts = 0;
        for (name, value) in props {
            match name {
                "compatible" => matched = fdt::compatible_matches(value, COMPATIBLE),
                "reg" => reg = translator.translate_reg(cells, value, 0),
                "#dma-cells" => dma_cells = first_cell(value),
                "brcm,dma-channel-mask" => channel_mask = first_cell(value),
                "brcm,dma-lite-channel-mask" => lite_mask = first_cell(value),
                // GIC specifiers are 3 cells (12 bytes) each.
                "interrupts" => interrupts = value.len() / 12,
                _ => {}
            }
        }
        if !matched {
            return;
        }
        let mut full = String::new();
        for i in 0..path.depth() as usize {
            full.push('/');
            full.push_str(path.segment(i).unwrap_or(""));
        }
        found = Some(parse_dt_node(
            full,
            reg,
            dma_cells,
            fdt::prop_phandle(props),
            channel_mask,
            lite_mask,
            interrupts,
        ));
    });
    found.ok_or(DtError::NotFound)?
}

fn parse_dt_node(
    path: String,
    reg: Option<(u64, u64)>,
    dma_cells: Option<u32>,
    phandle: Option<u32>,
    channel_mask: Option<u32>,
    lite_mask: Option<u32>,
    interrupts: usize,
) -> Result<DtDma, DtError> {
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= REG_WINDOW)
        .ok_or(DtError::BadReg)?;
    if dma_cells != Some(1) {
        return Err(DtError::BadDmaCells);
    }
    let channel_mask = channel_mask.unwrap_or(0) & ALL_CHANNELS;
    let phandle = phandle
        .filter(|_| channel_mask != 0)
        .ok_or(DtError::BadNode)?;
    Ok(DtDma {
        path,
        reg,
        reg_size,
        phandle,
        channel_mask,
        lite_mask: lite_mask.unwrap_or(0) & ALL_CHANNELS,
        interrupts,
    })
}

static BOUND: IrqSafeSpinLock<Option<(DtDma, Arc<Engine<Mmio>>)>> = IrqSafeSpinLock::new(None);

/// Whether a DMA engine is bound.
pub fn bound() -> bool {
    BOUND.lock().is_some()
}

/// The bound node's DT description, once probed.
pub fn dt_info() -> Option<DtDma> {
    BOUND.lock().as_ref().map(|(node, _)| node.clone())
}

/// The bound engine, once probed: consumers claim
/// channels through this.
pub fn engine() -> Option<Arc<Engine<Mmio>>> {
    BOUND.lock().as_ref().map(|(_, engine)| engine.clone())
}

/// Register the DT match. The Stage::Device `probe_all_dt`
/// walk binds the enabled node in tree order. On a tree
/// without one (every x86_64 boot, QEMU `virt`) nothing
/// binds.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm2835-dma",
        compatible: &[COMPATIBLE],
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = find_dt(blob).map_err(|e| match e {
        DtError::NotFound => narf_bus::ProbeError::NotForThisDriver,
        _ => narf_bus::ProbeError::BadDevice,
    })?;
    if node.path != path {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    if BOUND.lock().is_some() {
        return Ok(());
    }
    // SAFETY: the DT node is this driver's exclusive claim (the bus
    // DT-match registry binds a node at most once) and `reg` is the
    // firmware-described register window, at least the binding's
    // 0xf00 bytes.
    let region = unsafe {
        narf_memory::ioremap::ioremap(
            node.reg,
            node.reg_size,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let engine = Arc::new(Engine::new(
        Mmio {
            va: region.va() as usize,
        },
        node.channel_mask,
        node.lite_mask,
    ));
    let _ = writeln!(
        narf_console::Writer,
        "  bcm2835-dma {}: bound at {:#x}, channels {:#x} lite {:#x}, {} irqs (polled)",
        node.path,
        node.reg,
        node.channel_mask,
        node.lite_mask,
        node.interrupts,
    );
    *BOUND.lock() = Some((node, engine));
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "bcm2835_dma_tests.rs"]
mod tests;
