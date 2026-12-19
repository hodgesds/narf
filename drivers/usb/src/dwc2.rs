// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/usb/dwc2/hw.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/dwc2/hw.h
//   Original authors: Synopsys, Inc.
// - drivers/usb/dwc2/core.c, drivers/usb/dwc2/platform.c (GPL-2.0-or-later)
//   Core identification (`dwc2_get_hwparams`) and the
//   `brcm,bcm2835-usb` platform match.
// - arch/arm/boot/dts/broadcom/bcm283x.dtsi (GPL-2.0)
//   Node shapes and values mirrored in the fixture tests.
// Modified for NARF. Attribution updated 2026-12-14.

//! DesignWare DWC2 USB2 OTG core (`brcm,bcm2835-usb`, Pi 4,
//! tracker #3565) — DT claim, core identification, the FIFO
//! sizing plan, and the host-channel slice: force host mode,
//! program the FIFO partition, halt/mask every channel, and
//! the channel allocator + `HCCHAR`/`HCTSIZ` programming
//! codec a transfer slice drives.
//!
//! The Pi 4's DWC2 is the USB-C OTG port (`usb@7e980000`); the
//! four USB-A ports sit behind the VL805 xHCI on PCIe and are
//! already served. Until now nothing in tree claimed this node
//! at all, so a firmware DT that enables it left the controller
//! unbound and unidentified.
//!
//! This slice binds the enabled node, maps its window, verifies
//! the core is really a DWC2 (`GSNPSID`, as Linux
//! `dwc2_get_hwparams` does), decodes `GHWCFG2`/`GHWCFG3`, and
//! computes the receive / non-periodic-TX / periodic-TX FIFO
//! partition from the tree's `g-rx-fifo-size`,
//! `g-np-tx-fifo-size`, and per-endpoint `g-tx-fifo-size`
//! properties (32-bit words, the Linux dwc2 binding units)
//! checked against the hardware data-FIFO depth. Those are
//! the gadget-side sizes the binding defines; the host FIFO
//! partition is a separate parameter set the host slice
//! derives, and is not read off these properties. Global interrupts are masked
//! (`GAHBCFG.GLBL_INTR_EN` cleared, the state Linux
//! `dwc2_core_init` establishes before programming) and the
//! identified core is recorded for the host-channel slice.
//!
//! What this slice does not do, by design:
//! - Host enumeration and polled control transfers are
//!   implemented ([`enumerate_root_device`],
//!   [`control_transfer`]) but not yet called from probe:
//!   production wiring waits on Pi hardware validation, and
//!   no peripheral/gadget mode: a `dr_mode = "peripheral"` node
//!   is declined rather than claimed and left dark, and
//!   `otg` is forced to its host side. Channels can be
//!   allocated and programmed ([`program_channel`]), the
//!   root port powered/reset (`HPRT` below), and packets
//!   moved through the data FIFOs in slave/PIO mode
//!   ([`write_packet`]/[`read_packet`] with the
//!   `GRXSTSP`/`GNPTXSTS`/`HPTXSTS` decoders), but nothing
//!   calls those in production yet: enumeration (default-
//!   address control transfers, descriptors, address
//!   assignment) is the transfer slice, and claiming a
//!   working host before it would be fabrication. Internal
//!   DMA (`HCDMA`) is deliberately not the data path yet —
//!   PIO first, as Linux slave mode does.
//! - The interrupt is recorded from the tree, not bound:
//!   global, host-channel (`HAINTMSK`), and per-channel
//!   interrupts stay masked, so transfers will poll
//!   `HCINT` until the ARMCTRL cascade (`<2 9>` on the Pi)
//!   is bound through `bcm2835_intc`.
//! - No core soft reset or PHY/clock programming (`HCFG`
//!   clock select included): the firmware leaves the core
//!   clocked on the native-Image route, as it does for the
//!   PL011 and EMMC2, and no clock rate is invented here.
//!   Host init is therefore force-mode + FIFO partition +
//!   channel halt/mask only, and only when the tree stated
//!   a FIFO partition to program.
//! - Hardware validation. No Pi is attached to this lane;
//!   validation is fixture-only (register model + Pi-shaped
//!   DT), and the first hardware run should confirm the logged
//!   `GSNPSID`/channel count before trusting FIFO programming.

extern crate alloc;

use alloc::string::String;
use core::fmt::Write as _;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

/// The devicetree compatible (BCM2835 through BCM2711). Linux
/// also matches the generic `snps,dwc2`; this driver claims
/// only the Broadcom glue until another SoC's clocks/PHY are
/// understood, so it cannot steal a core it cannot drive.
pub const COMPATIBLE: &str = "brcm,bcm2835-usb";

/// Register offsets (Linux `drivers/usb/dwc2/hw.h`).
pub mod regs {
    /// `GOTGCTL`.
    pub const GOTGCTL: usize = 0x000;
    /// `GAHBCFG`.
    pub const GAHBCFG: usize = 0x008;
    /// `GUSBCFG`.
    pub const GUSBCFG: usize = 0x00c;
    /// `GRSTCTL`.
    pub const GRSTCTL: usize = 0x010;
    /// `GINTSTS`.
    pub const GINTSTS: usize = 0x014;
    /// `GINTMSK`.
    pub const GINTMSK: usize = 0x018;
    /// `GRXSTSR` (RX status read, no pop).
    pub const GRXSTSR: usize = 0x01c;
    /// `GRXSTSP` (RX status read + pop).
    pub const GRXSTSP: usize = 0x020;
    /// `GRXFSIZ`.
    pub const GRXFSIZ: usize = 0x024;
    /// `GNPTXFSIZ`.
    pub const GNPTXFSIZ: usize = 0x028;
    /// `GNPTXSTS` (non-periodic TX FIFO/queue space).
    pub const GNPTXSTS: usize = 0x02c;
    /// `GSNPSID`.
    pub const GSNPSID: usize = 0x040;
    /// `GHWCFG2`.
    pub const GHWCFG2: usize = 0x048;
    /// `GHWCFG3`.
    pub const GHWCFG3: usize = 0x04c;
    /// `GHWCFG4`.
    pub const GHWCFG4: usize = 0x050;
    /// `HPTXFSIZ` (host periodic TX FIFO size).
    pub const HPTXFSIZ: usize = 0x100;
    /// `HCFG`.
    pub const HCFG: usize = 0x400;
    /// `HFNUM` (frame number/status).
    pub const HFNUM: usize = 0x408;
    /// `HPTXSTS` (periodic TX FIFO/queue space).
    pub const HPTXSTS: usize = 0x410;
    /// `HAINT` (host all-channels interrupt).
    pub const HAINT: usize = 0x414;
    /// `HAINTMSK`.
    pub const HAINTMSK: usize = 0x418;
    /// `HPRT` (the single root port).
    pub const HPRT: usize = 0x440;
    /// First host channel register block (`HCCHAR0`); channels
    /// stride `0x20` (Linux `HC_BASE`/`HC_OFFSET`).
    pub const HC_BASE: usize = 0x500;
    /// Host channel register stride.
    pub const HC_STRIDE: usize = 0x20;
    /// Channel-relative offsets (Linux `hw.h` `HCCHAR`…).
    pub const HCCHAR: usize = 0x00;
    /// `HCSPLT`.
    pub const HCSPLT: usize = 0x04;
    /// `HCINT` (write-1-to-clear).
    pub const HCINT: usize = 0x08;
    /// `HCINTMSK`.
    pub const HCINTMSK: usize = 0x0c;
    /// `HCTSIZ`.
    pub const HCTSIZ: usize = 0x10;
    /// `HCDMA` (internal-DMA mode only; untouched by the
    /// polled/PIO programming here).
    pub const HCDMA: usize = 0x14;

    /// Absolute offset of channel `ch`'s register at
    /// channel-relative `off`.
    pub const fn hc(ch: u8, off: usize) -> usize {
        HC_BASE + ch as usize * HC_STRIDE + off
    }

    /// Data-FIFO window base (Linux `DWC2_DATA_FIFO_OFFSET`):
    /// channel `ch`'s PIO window is `DFIFO + ch * 0x1000`
    /// (`DWC2_DATA_FIFO_SIZE`). The Pi node maps `0x10000`,
    /// covering every channel window the silicon reports;
    /// packet helpers require the caller's mapping to cover
    /// the window they touch.
    pub const DFIFO: usize = 0x1000;
    /// Per-channel data-FIFO window stride.
    pub const DFIFO_STRIDE: usize = 0x1000;

    /// Absolute offset of channel `ch`'s data-FIFO window.
    pub const fn dfifo(ch: u8) -> usize {
        DFIFO + ch as usize * DFIFO_STRIDE
    }
}

/// `GAHBCFG_GLBL_INTR_EN` (Linux `hw.h`).
const GAHBCFG_GLBL_INTR_EN: u32 = 1 << 0;
/// `GUSBCFG_FORCEHOSTMODE` / `GUSBCFG_FORCEDEVMODE` (Linux `hw.h`).
pub const GUSBCFG_FORCEHOSTMODE: u32 = 1 << 29;
pub const GUSBCFG_FORCEDEVMODE: u32 = 1 << 30;
/// `GINTSTS_CURMODE_HOST` (Linux `hw.h`): set in host mode.
pub const GINTSTS_CURMODE_HOST: u32 = 1 << 0;

/// Smallest `reg` window this driver accepts: through the host
/// channel blocks for the architectural maximum of 16 channels
/// (`HC_BASE + 16 * HC_STRIDE = 0x700`), rounded up. The Pi
/// node describes `0x10000`.
const REG_WINDOW: u64 = 0x1000;

/// 32-bit register access to the core window (MMIO in
/// production, a register model in the smokes).
pub trait Dwc2Io: Send + Sync {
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

impl Dwc2Io for Mmio {
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: `va` maps the node's whole `reg` window as
        // Device memory for the kernel's lifetime; every offset
        // used is inside the accepted `REG_WINDOW` minimum and
        // 4-byte aligned.
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }

    fn write32(&self, off: usize, val: u32) {
        // SAFETY: as in `read32`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) }
    }
}

/// The tree's `dr_mode` (Linux `usb_dr_mode`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DrMode {
    /// `dr_mode = "host"`.
    Host,
    /// `dr_mode = "peripheral"`: declined by this driver.
    Peripheral,
    /// `dr_mode = "otg"`, or absent (the binding default).
    Otg,
}

/// One parsed DT node, `reg` already translated to a CPU
/// physical address through ancestor `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtUsb {
    /// Full node path, for the bus probe contract.
    pub path: String,
    /// CPU physical base of the register window.
    pub reg: u64,
    /// Register window size.
    pub reg_size: u64,
    /// Raw `interrupts` specifier cells (Pi: ARMCTRL `<2 9>`).
    pub interrupts: [u32; 3],
    /// Total `interrupts` cells stated (the first specifier
    /// is in `interrupts`; the Pi 4 tree states two GIC
    /// specifiers, six cells).
    pub interrupt_cells: usize,
    /// The tree's `dr_mode`.
    pub dr_mode: DrMode,
    /// `g-rx-fifo-size`, in 32-bit words, if stated.
    pub rx_fifo_words: Option<u32>,
    /// `g-np-tx-fifo-size`, in 32-bit words, if stated.
    pub np_tx_fifo_words: Option<u32>,
    /// `g-tx-fifo-size`: per-IN-endpoint TX depths in words
    /// (endpoint 1 first), as stated.
    pub tx_fifo_words: [u32; 15],
    /// How many `tx_fifo_words` entries the tree stated.
    pub tx_fifo_count: usize,
    /// `vbus-supply` provider phandle (VBUS power rail, #1053),
    /// when the node declares one.
    pub vbus_supply: Option<u32>,
}

/// Why a DT node or a core was declined.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Dwc2Error {
    /// No enabled `brcm,bcm2835-usb` node in the tree.
    NotFound,
    /// `reg` missing, untranslatable, or smaller than the
    /// host register blocks.
    BadReg,
    /// `dr_mode` is a string the binding does not define.
    BadDrMode,
    /// A FIFO size property is zero or larger than the
    /// 16-bit depth fields can encode.
    BadFifoSize,
    /// `GSNPSID` is not a DWC2 core id.
    NotDwc2,
    /// The stated FIFO partition exceeds the hardware
    /// data-FIFO depth (`GHWCFG3`).
    FifoOverflow,
    /// `dr_mode = "peripheral"`: no gadget driver yet.
    PeripheralOnly,
    /// Silicon operating mode cannot host (see
    /// [`CoreInfo::host_capable`]).
    NotHostCapable,
    /// Host init needs the tree's FIFO partition; none was
    /// stated, and none is invented.
    NoFifoPlan,
    /// A channel/transfer parameter is outside what the
    /// register fields (or USB) can encode.
    BadChannel,
    /// A descriptor failed enumeration validation.
    InvalidDescriptor,
    /// Endpoint stalled a control stage (`HCINT.STALL`).
    TransferStall,
    /// Terminal HCINT error/halt, raw bits preserved; also
    /// used for root-port overcurrent (`HPRT.PRTOVRCURRACT`).
    TransferError(u32),
    /// Poll budget exhausted (device wedged or TX FIFO full).
    TransferTimeout,
    /// No device connected on the root port.
    NoDevice,
    /// IN data stage ended before the descriptor was whole,
    /// or a packet exceeded the caller's sink.
    ShortTransfer,
}

/// A DWC2 core as `GSNPSID` + `GHWCFG2` + `GHWCFG3` describe
/// it (Linux `dwc2_get_hwparams` field derivations).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CoreInfo {
    /// Raw `GSNPSID` (`0x4f542xxx` / `0x4f543xxx`).
    pub snpsid: u32,
    /// Host channels: `GHWCFG2` field 14:17, plus one.
    pub host_channels: u8,
    /// Device endpoints: `GHWCFG2` field 10:13, plus one.
    pub dev_endpoints: u8,
    /// Architecture (`GHWCFG2` bits 3:4): 0 slave-only,
    /// 1 external DMA, 2 internal DMA.
    pub architecture: u8,
    /// Operating mode (`GHWCFG2` bits 0:2, `GHWCFG2_OP_MODE_*`).
    pub op_mode: u8,
    /// `GHWCFG2_DYNAMIC_FIFO`: FIFO sizes are programmable.
    pub dynamic_fifo: bool,
    /// Data FIFO depth in 32-bit words (`GHWCFG3` bits 16:31).
    pub dfifo_depth_words: u32,
}

impl CoreInfo {
    /// Whether the silicon can host at all: a host-capable
    /// operating mode (HNP/SRP, no-HNP/SRP, or the host-only
    /// modes 5/6) with at least one host channel.
    pub fn host_capable(&self) -> bool {
        self.host_channels > 0 && matches!(self.op_mode, 0 | 1 | 2 | 5 | 6)
    }
}

/// Decode `GSNPSID`/`GHWCFG2`/`GHWCFG3`. Linux
/// `dwc2_get_hwparams` accepts only `0x4f542xxx` and
/// `0x4f543xxx` core ids; anything else is not this core
/// (a wrong `reg` translation lands here, not in a hang).
pub fn decode_core(snpsid: u32, hwcfg2: u32, hwcfg3: u32) -> Result<CoreInfo, Dwc2Error> {
    if !matches!(snpsid & 0xffff_f000, 0x4f54_2000 | 0x4f54_3000) {
        return Err(Dwc2Error::NotDwc2);
    }
    Ok(CoreInfo {
        snpsid,
        host_channels: (((hwcfg2 >> 14) & 0xf) as u8).saturating_add(1),
        dev_endpoints: (((hwcfg2 >> 10) & 0xf) as u8).saturating_add(1),
        architecture: ((hwcfg2 >> 3) & 0x3) as u8,
        op_mode: (hwcfg2 & 0x7) as u8,
        dynamic_fifo: hwcfg2 & (1 << 19) != 0,
        dfifo_depth_words: (hwcfg3 >> 16) & 0xffff,
    })
}

/// The gadget FIFO partition the tree states, validated
/// against the hardware DFIFO, with the register encodings
/// precomputed. Start addresses are cumulative from zero in
/// RX, non-periodic TX, then per-endpoint TX order;
/// `GNPTXFSIZ` encodes `depth | start << 16` (Linux
/// `FIFOSIZE_DEPTH`/`FIFOSIZE_STARTADDR`), and each
/// `DPTXFSIZn` the host/gadget slice programs encodes the
/// same way from `tx_start_words`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FifoPlan {
    /// `GRXFSIZ` value (depth only).
    pub grxfsiz: u32,
    /// `GNPTXFSIZ` value.
    pub gnptxfsiz: u32,
    /// `HPTXFSIZ` value: the first stated TX FIFO becomes
    /// the host periodic-TX FIFO (depth | start << 16).
    /// `None` when the tree stated no TX FIFO.
    pub hptxfsiz: Option<u32>,
    /// Cumulative start word of each stated TX FIFO.
    pub tx_start_words: [u32; 15],
    /// Total words claimed, checked against the DFIFO depth.
    pub total_words: u32,
}

/// Build the FIFO plan from the tree's stated sizes. The RX
/// and non-periodic sizes must be stated: this driver invents
/// no partition for a tree that does not describe one (the Pi
/// tree states all of them). Each depth must fit the 16-bit
/// fields and the sum must fit the hardware DFIFO.
pub fn fifo_plan(node: &DtUsb, core: &CoreInfo) -> Result<Option<FifoPlan>, Dwc2Error> {
    let (Some(rx), Some(np_tx)) = (node.rx_fifo_words, node.np_tx_fifo_words) else {
        return Ok(None);
    };
    let tx = &node.tx_fifo_words[..node.tx_fifo_count];
    if rx == 0
        || np_tx == 0
        || rx > 0xffff
        || np_tx > 0xffff
        || tx.iter().any(|&d| d == 0 || d > 0xffff)
    {
        return Err(Dwc2Error::BadFifoSize);
    }
    let total = rx + np_tx + tx.iter().sum::<u32>();
    if total > core.dfifo_depth_words {
        return Err(Dwc2Error::FifoOverflow);
    }
    let mut tx_start_words = [0u32; 15];
    let mut start = rx + np_tx;
    for (slot, &depth) in tx_start_words.iter_mut().zip(tx) {
        *slot = start;
        start += depth;
    }
    Ok(Some(FifoPlan {
        grxfsiz: rx,
        gnptxfsiz: np_tx | (rx << 16),
        hptxfsiz: tx.first().map(|&depth| depth | (tx_start_words[0] << 16)),
        tx_start_words,
        total_words: total,
    }))
}

/// The `GUSBCFG` force-mode bits the host slice will set for
/// `mode`, or the refusal for a peripheral-only tree. `otg`
/// forces host: with no gadget driver, host is the only side
/// this kernel can serve, and leaving the ID pin to decide
/// would make the port's role a cable accident.
pub fn force_mode_bits(mode: DrMode) -> Result<u32, Dwc2Error> {
    match mode {
        DrMode::Host | DrMode::Otg => Ok(GUSBCFG_FORCEHOSTMODE),
        DrMode::Peripheral => Err(Dwc2Error::PeripheralOnly),
    }
}

/// Identify the core behind `io` and mask its global
/// interrupts, returning what the silicon reports. This is the
/// whole hardware touch of this slice: three reads and one
/// read-modify-write that can only silence the core.
pub fn identify<T: Dwc2Io>(io: &T) -> Result<CoreInfo, Dwc2Error> {
    let core = decode_core(
        io.read32(regs::GSNPSID),
        io.read32(regs::GHWCFG2),
        io.read32(regs::GHWCFG3),
    )?;
    let gahbcfg = io.read32(regs::GAHBCFG);
    io.write32(regs::GAHBCFG, gahbcfg & !GAHBCFG_GLBL_INTR_EN);
    Ok(core)
}

/// `HCCHAR` bits (Linux `hw.h`): MPS 0:10, EPNUM 11:14,
/// EPDIR 15, LSPDDEV 17, EPTYPE 18:19, MC 20:21,
/// DEVADDR 22:28, ODDFRM 29, CHDIS 30, CHENA 31.
pub mod hcchar {
    /// Endpoint direction: IN.
    pub const EPDIR_IN: u32 = 1 << 15;
    /// Low-speed device.
    pub const LSPDDEV: u32 = 1 << 17;
    /// Odd frame (periodic transfers).
    pub const ODDFRM: u32 = 1 << 29;
    /// Channel disable (halt request).
    pub const CHDIS: u32 = 1 << 30;
    /// Channel enable.
    pub const CHENA: u32 = 1 << 31;
}

/// `HCINT` bits (Linux `hw.h`), write-1-to-clear.
pub mod hcint {
    /// Transfer complete.
    pub const XFERCOMPL: u32 = 1 << 0;
    /// Channel halted.
    pub const CHHLTD: u32 = 1 << 1;
    /// AHB error.
    pub const AHBERR: u32 = 1 << 2;
    /// STALL received.
    pub const STALL: u32 = 1 << 3;
    /// NAK received.
    pub const NAK: u32 = 1 << 4;
    /// ACK received.
    pub const ACK: u32 = 1 << 5;
    /// NYET received.
    pub const NYET: u32 = 1 << 6;
    /// Transaction error.
    pub const XACTERR: u32 = 1 << 7;
    /// Babble error.
    pub const BBLERR: u32 = 1 << 8;
    /// Frame overrun.
    pub const FRMOVRUN: u32 = 1 << 9;
    /// Data toggle error.
    pub const DATATGLERR: u32 = 1 << 10;
    /// Every defined bit (the clear-all write).
    pub const ALL: u32 = 0x7ff;
}

/// Endpoint type (`HCCHAR.EPTYPE`, Linux `USB_ENDPOINT_XFER_*`
/// order, which the field mirrors).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EpType {
    /// Control.
    Control = 0,
    /// Isochronous.
    Isochronous = 1,
    /// Bulk.
    Bulk = 2,
    /// Interrupt.
    Interrupt = 3,
}

/// One host channel's endpoint binding, as `HCCHAR` encodes
/// it. Split transactions (`HCSPLT`) are not modelled: a
/// full/low-speed device behind a high-speed hub needs
/// them, and that arrives with enumeration.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChannelConfig {
    /// Device address (0..=127; 0 is the enumeration
    /// default address).
    pub dev_addr: u8,
    /// Endpoint number (0..=15).
    pub ep_num: u8,
    /// IN endpoint.
    pub ep_in: bool,
    /// Endpoint type.
    pub ep_type: EpType,
    /// Max packet size (1..=1024).
    pub max_packet: u16,
    /// Transactions per microframe (1..=3, periodic).
    pub multi_count: u8,
    /// Low-speed device.
    pub low_speed: bool,
    /// Odd-frame scheduling (periodic).
    pub odd_frame: bool,
}

impl ChannelConfig {
    /// The `HCCHAR` value for this binding, without
    /// `CHENA`: enabling is [`program_channel`]'s last
    /// write, after `HCTSIZ` is in place.
    pub fn hcchar(&self) -> Result<u32, Dwc2Error> {
        if self.dev_addr > 127
            || self.ep_num > 15
            || self.max_packet == 0
            || self.max_packet > 1024
            || !(1..=3).contains(&self.multi_count)
        {
            return Err(Dwc2Error::BadChannel);
        }
        let mut v = u32::from(self.max_packet)
            | (u32::from(self.ep_num) << 11)
            | ((self.ep_type as u32) << 18)
            | (u32::from(self.multi_count) << 20)
            | (u32::from(self.dev_addr) << 22);
        if self.ep_in {
            v |= hcchar::EPDIR_IN;
        }
        if self.low_speed {
            v |= hcchar::LSPDDEV;
        }
        if self.odd_frame {
            v |= hcchar::ODDFRM;
        }
        Ok(v)
    }
}

/// Split-transaction position (`HCSPLT.XactPos`, Linux
/// `DWUSB_HCSPLT_XACTPOS_*`): which piece of a split
/// transaction this channel carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SplitXactPos {
    /// Whole transaction in one split (`XACTPOS_ALL`).
    All = 0,
    /// First piece (`XACTPOS_BEGIN`).
    Begin = 1,
    /// Middle piece (`XACTPOS_MID`).
    Mid = 2,
    /// Last piece (`XACTPOS_END`).
    End = 3,
}

/// One channel's split-transaction binding, as `HCSPLT`
/// encodes it (Linux `dwc2.h` `DWUSB_HCSPLT_*`): a
/// full/low-speed device behind a high-speed hub is reached
/// by start-split / complete-split transactions addressed
/// to the hub and its port. Fixture codec only (#4176):
/// enumeration wiring and the split scheduler remain the
/// remainder, and nothing here programs hardware.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SplitConfig {
    /// Hub port the device sits on (1..=127; 0 is not a
    /// port and refuses).
    pub port_addr: u8,
    /// Hub device address (1..=127).
    pub hub_addr: u8,
    /// Transaction position.
    pub xact_pos: SplitXactPos,
    /// Complete-split (vs start-split) transaction.
    pub complete_split: bool,
}

impl SplitConfig {
    /// The `HCSPLT` value with `Spltena` set, or refusal
    /// for an address the 7-bit fields cannot encode.
    /// `PrtAddr` 0:6, `HubAddr` 7:13, `XactPos` 14:15,
    /// `ComplSplt` 16, `Spltena` 31.
    pub fn hcsplt(&self) -> Result<u32, Dwc2Error> {
        if self.port_addr == 0 || self.port_addr > 127 || self.hub_addr == 0 || self.hub_addr > 127
        {
            return Err(Dwc2Error::BadChannel);
        }
        let mut v = u32::from(self.port_addr)
            | (u32::from(self.hub_addr) << 7)
            | ((self.xact_pos as u32) << 14)
            | (1u32 << 31);
        if self.complete_split {
            v |= 1u32 << 16;
        }
        Ok(v)
    }

    /// Decode a raw `HCSPLT` read; `None` when `Spltena`
    /// is clear (no split binding on this channel).
    pub fn decode(raw: u32) -> Option<Self> {
        if raw & (1u32 << 31) == 0 {
            return None;
        }
        Some(Self {
            port_addr: (raw & 0x7f) as u8,
            hub_addr: ((raw >> 7) & 0x7f) as u8,
            xact_pos: match (raw >> 14) & 0x3 {
                0 => SplitXactPos::All,
                1 => SplitXactPos::Begin,
                2 => SplitXactPos::Mid,
                _ => SplitXactPos::End,
            },
            complete_split: raw & (1u32 << 16) != 0,
        })
    }
}

/// Data PID (`HCTSIZ.PID`, Linux `DWUSB_HC_PID_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Pid {
    /// DATA0.
    Data0 = 0,
    /// DATA2.
    Data2 = 1,
    /// DATA1.
    Data1 = 2,
    /// SETUP (control) / MDATA (isochronous).
    Setup = 3,
}

/// One transfer's `HCTSIZ` image: XFERSIZE 0:18,
/// PKTCNT 19:28, PID 29:30. `DOPING` (31) is never set:
/// NYET ping is a transfer-slice decision.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TransferSize {
    /// Bytes to move (0..=0x7_ffff).
    pub size: u32,
    /// Packets (1..=0x3ff).
    pub packets: u16,
    /// Starting data PID.
    pub pid: Pid,
}

impl TransferSize {
    /// The `HCTSIZ` value, or refusal for a size/packet
    /// count the fields cannot encode (a zero packet
    /// count would never complete).
    pub fn hctsiz(&self) -> Result<u32, Dwc2Error> {
        if self.size > 0x7_ffff || self.packets == 0 || self.packets > 0x3ff {
            return Err(Dwc2Error::BadChannel);
        }
        Ok(self.size | (u32::from(self.packets) << 19) | ((self.pid as u32) << 29))
    }
}

/// Host-channel allocator: at most the silicon's channel
/// count (architecturally 16), first-fit, no double-free.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChannelPool {
    count: u8,
    used: u16,
}

impl ChannelPool {
    /// A pool of `count` channels, clamped to the
    /// architectural 16 the register blocks cover.
    pub fn new(count: u8) -> Self {
        Self {
            count: count.min(16),
            used: 0,
        }
    }

    /// Allocate the lowest free channel.
    pub fn alloc(&mut self) -> Option<u8> {
        (0..self.count)
            .find(|&ch| self.used & (1 << ch) == 0)
            .inspect(|&ch| {
                self.used |= 1 << ch;
            })
    }

    /// Release a channel; `false` for a channel outside
    /// the pool or not allocated (double-free).
    pub fn free(&mut self, ch: u8) -> bool {
        if ch >= self.count || self.used & (1 << ch) == 0 {
            return false;
        }
        self.used &= !(1 << ch);
        true
    }

    /// Channels currently allocated.
    pub fn in_use(&self) -> u32 {
        self.used.count_ones()
    }
}

/// A host-initialised core: its channel pool, ready for
/// the enumeration/transfer slice. Interrupts remain
/// masked at every level (see module docs).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HostState {
    /// Channel allocator sized from `GHWCFG2`.
    pub channels: ChannelPool,
}

/// Take the core over as a host: force host mode (clearing
/// force-device), program the FIFO partition the tree
/// stated, mask global/host/per-channel interrupts, and
/// request a halt on every channel (Linux `dwc2_hc_halt`:
/// `CHDIS|CHENA`). Refuses a core that cannot host and a
/// tree with no FIFO plan, before any write. No root-port
/// power, reset, or enumeration: that sequencing belongs
/// to the transfer slice and needs hardware validation.
pub fn host_init<T: Dwc2Io>(
    io: &T,
    node: &DtUsb,
    core: &CoreInfo,
    fifo: Option<&FifoPlan>,
) -> Result<HostState, Dwc2Error> {
    if !core.host_capable() {
        return Err(Dwc2Error::NotHostCapable);
    }
    let force = force_mode_bits(node.dr_mode)?;
    let fifo = fifo.ok_or(Dwc2Error::NoFifoPlan)?;
    let gusbcfg = io.read32(regs::GUSBCFG);
    io.write32(regs::GUSBCFG, (gusbcfg & !GUSBCFG_FORCEDEVMODE) | force);
    io.write32(regs::GRXFSIZ, fifo.grxfsiz);
    io.write32(regs::GNPTXFSIZ, fifo.gnptxfsiz);
    if let Some(hptxfsiz) = fifo.hptxfsiz {
        io.write32(regs::HPTXFSIZ, hptxfsiz);
    }
    // Masked at every level until the cascade is bound:
    // global, all-channels, then per-channel in the halt
    // loop below.
    let gahbcfg = io.read32(regs::GAHBCFG);
    io.write32(regs::GAHBCFG, gahbcfg & !GAHBCFG_GLBL_INTR_EN);
    io.write32(regs::GINTMSK, 0);
    io.write32(regs::HAINTMSK, 0);
    let channels = ChannelPool::new(core.host_channels);
    for ch in 0..channels.count {
        halt_channel(io, ch);
    }
    Ok(HostState { channels })
}

/// Request a halt on one channel and mask its interrupts:
/// `HCINTMSK = 0`, pending `HCINT` cleared (W1C), then
/// `HCCHAR = CHDIS|CHENA` (Linux `dwc2_hc_halt`). No poll
/// for `CHHLTD`: at init no transfer is active, and the
/// transfer slice owns completion waiting.
pub fn halt_channel<T: Dwc2Io>(io: &T, ch: u8) {
    io.write32(regs::hc(ch, regs::HCINTMSK), 0);
    io.write32(regs::hc(ch, regs::HCINT), hcint::ALL);
    io.write32(regs::hc(ch, regs::HCCHAR), hcchar::CHDIS | hcchar::CHENA);
}

/// Program one channel for a transfer and enable it:
/// clear pending `HCINT`, mask channel interrupts
/// (polled completion), write `HCTSIZ`, then `HCCHAR`
/// with `CHENA` last so the channel never runs with a
/// stale size. `HCDMA` is untouched — slave/PIO mode;
/// FIFO data movement is the transfer slice's half.
pub fn program_channel<T: Dwc2Io>(
    io: &T,
    ch: u8,
    cfg: &ChannelConfig,
    xfer: &TransferSize,
) -> Result<(), Dwc2Error> {
    if ch >= 16 {
        return Err(Dwc2Error::BadChannel);
    }
    let hcchar = cfg.hcchar()?;
    let hctsiz = xfer.hctsiz()?;
    io.write32(regs::hc(ch, regs::HCINT), hcint::ALL);
    io.write32(regs::hc(ch, regs::HCINTMSK), 0);
    io.write32(regs::hc(ch, regs::HCTSIZ), hctsiz);
    io.write32(regs::hc(ch, regs::HCCHAR), hcchar | hcchar::CHENA);
    Ok(())
}

/// One channel's transfer outcome decoded from `HCINT`
/// (Linux `dwc2_hc_chhltd_interrupt` classification): the
/// polled-completion half `program_channel` leaves to the
/// transfer slice. `NAK`/`NYET`/`ACK` alone are not terminal
/// for a bulk/control transfer (the channel retries or the
/// caller re-arms), so they decode as `Pending` with the raw
/// bits preserved for the caller's policy.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChannelCompletion {
    /// No terminal bit yet; raw `HCINT` for NAK/NYET/ACK policy.
    Pending(u32),
    /// `XFERCOMPL`: transfer finished successfully.
    Complete,
    /// `STALL`: endpoint stalled; caller clears the halt.
    Stall,
    /// A terminal error bit; raw `HCINT` names which
    /// (AHBERR/XACTERR/BBLERR/FRMOVRUN/DATATGLERR).
    Error(u32),
    /// `CHHLTD` without XFERCOMPL/STALL/error: halted for a
    /// reason the bits do not name; never read as success.
    Halted(u32),
}

impl ChannelCompletion {
    /// Classify one raw `HCINT` read. Error bits win over
    /// XFERCOMPL (a babble/transaction error during the final
    /// packet is not a successful transfer), STALL wins over
    /// XFERCOMPL, and CHHLTD alone is `Halted`, not `Complete`.
    /// Pure, for fixture tests.
    pub fn decode(raw: u32) -> Self {
        const ERRORS: u32 =
            hcint::AHBERR | hcint::XACTERR | hcint::BBLERR | hcint::FRMOVRUN | hcint::DATATGLERR;
        if raw & ERRORS != 0 {
            Self::Error(raw)
        } else if raw & hcint::STALL != 0 {
            Self::Stall
        } else if raw & hcint::XFERCOMPL != 0 {
            Self::Complete
        } else if raw & hcint::CHHLTD != 0 {
            Self::Halted(raw)
        } else {
            Self::Pending(raw)
        }
    }

    /// Whether the transfer is over (success, stall, error,
    /// or unexplained halt) and the channel may be reused.
    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Pending(_))
    }
}

/// Poll one channel's completion once: read `HCINT`, decode
/// it, and on a terminal outcome clear the pending bits
/// (W1C) so the channel is clean for reuse. A `Pending`
/// outcome leaves `HCINT` untouched (NAK/NYET state is the
/// caller's to act on). Enumeration and the ARMCTRL IRQ
/// bind remain the #4176 remainder; this is the polled half.
pub fn poll_channel_completion<T: Dwc2Io>(io: &T, ch: u8) -> Result<ChannelCompletion, Dwc2Error> {
    if ch >= 16 {
        return Err(Dwc2Error::BadChannel);
    }
    let outcome = ChannelCompletion::decode(io.read32(regs::hc(ch, regs::HCINT)));
    if outcome.is_terminal() {
        io.write32(regs::hc(ch, regs::HCINT), hcint::ALL);
    }
    Ok(outcome)
}

/// Host RX packet status (`GRXSTS.PKTSTS`, Linux
/// `DWC2_GRXSTS_PKTSTS_*` host values). Reserved encodings
/// are reported, not guessed at.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RxPktStatus {
    /// IN data packet received; `byte_count` bytes sit in
    /// the channel's data FIFO.
    InData,
    /// IN transfer complete (no FIFO data).
    InXferComplete,
    /// Data toggle error.
    DataToggleError,
    /// Channel halted.
    ChannelHalted,
    /// Any other encoding (device-mode values included).
    Reserved(u8),
}

/// One decoded `GRXSTSR`/`GRXSTSP` read (Linux
/// `dwc2_hcd` RX-status handling): CHNUM 0:3, BCNT 4:14,
/// DPID 15:16, PKTSTS 17:20, FRMNUM 21:24.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RxStatus {
    pub channel: u8,
    pub byte_count: u16,
    pub dpid: u8,
    pub pkt_status: RxPktStatus,
    pub frame: u8,
}

impl RxStatus {
    pub fn decode(raw: u32) -> Self {
        Self {
            channel: (raw & 0xf) as u8,
            byte_count: ((raw >> 4) & 0x7ff) as u16,
            dpid: ((raw >> 15) & 0x3) as u8,
            pkt_status: match ((raw >> 17) & 0xf) as u8 {
                2 => RxPktStatus::InData,
                3 => RxPktStatus::InXferComplete,
                5 => RxPktStatus::DataToggleError,
                6 => RxPktStatus::ChannelHalted,
                other => RxPktStatus::Reserved(other),
            },
            frame: ((raw >> 21) & 0xf) as u8,
        }
    }
}

/// Peek the RX status queue head (`GRXSTSR`, no pop).
pub fn rx_status_peek<T: Dwc2Io>(io: &T) -> RxStatus {
    RxStatus::decode(io.read32(regs::GRXSTSR))
}

/// Pop the RX status queue head (`GRXSTSP`): the caller
/// then drains `byte_count` bytes with [`read_packet`] for
/// an [`RxPktStatus::InData`] entry, in that order (Linux
/// `dwc2_hcd_handle_rx_packet`).
pub fn rx_status_pop<T: Dwc2Io>(io: &T) -> RxStatus {
    RxStatus::decode(io.read32(regs::GRXSTSP))
}

/// TX FIFO/queue space (`GNPTXSTS`/`HPTXSTS`, same layout):
/// FIFO space available in words 0:15, queue space
/// available in entries 16:23, queue top 24:30.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TxFifoStatus {
    pub fifo_words_free: u16,
    pub queue_entries_free: u8,
    pub queue_top: u8,
}

impl TxFifoStatus {
    pub fn decode(raw: u32) -> Self {
        Self {
            fifo_words_free: (raw & 0xffff) as u16,
            queue_entries_free: ((raw >> 16) & 0xff) as u8,
            queue_top: ((raw >> 24) & 0x7f) as u8,
        }
    }

    /// Whether a packet of `bytes` plus one queue entry
    /// fits now (Linux checks both before queueing a
    /// non-periodic/periodic transfer in slave mode).
    pub fn fits(&self, bytes: usize) -> bool {
        self.queue_entries_free > 0 && usize::from(self.fifo_words_free) >= bytes.div_ceil(4)
    }
}

/// Non-periodic TX space (`GNPTXSTS`): control/bulk OUT.
pub fn np_tx_status<T: Dwc2Io>(io: &T) -> TxFifoStatus {
    TxFifoStatus::decode(io.read32(regs::GNPTXSTS))
}

/// Periodic TX space (`HPTXSTS`): interrupt/isochronous OUT.
pub fn periodic_tx_status<T: Dwc2Io>(io: &T) -> TxFifoStatus {
    TxFifoStatus::decode(io.read32(regs::HPTXSTS))
}

/// Push one OUT packet into channel `ch`'s data FIFO
/// (slave/PIO mode, Linux `dwc2_hc_write_packet`): whole
/// words little-endian, the tail word zero-padded. The
/// caller checked TX space ([`TxFifoStatus::fits`]) and
/// programmed the channel first; this only moves data.
pub fn write_packet<T: Dwc2Io>(io: &T, ch: u8, data: &[u8]) -> Result<(), Dwc2Error> {
    if ch >= 16 {
        return Err(Dwc2Error::BadChannel);
    }
    for chunk in data.chunks(4) {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        io.write32(regs::dfifo(ch), u32::from_le_bytes(word));
    }
    Ok(())
}

/// Drain `out.len()` bytes of one IN packet from channel
/// `ch`'s data FIFO (Linux `dwc2_hc_read_packet`): whole
/// words little-endian, the tail word's excess bytes
/// discarded. `out` is sized from the popped
/// [`RxStatus::byte_count`].
pub fn read_packet<T: Dwc2Io>(io: &T, ch: u8, out: &mut [u8]) -> Result<(), Dwc2Error> {
    if ch >= 16 {
        return Err(Dwc2Error::BadChannel);
    }
    for chunk in out.chunks_mut(4) {
        let word = io.read32(regs::dfifo(ch)).to_le_bytes();
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
    Ok(())
}

/// `HPRT` bits (Linux `drivers/usb/dwc2/hw.h`). The three
/// change bits are write-1-to-clear: a read-modify-write that
/// writes them back as read would clear a pending connect /
/// enable / overcurrent event nobody handled, so every write
/// helper below masks them out (Linux `dwc2_hprt_clear_*` and
/// the `HPRT` handling in `dwc2_hcd.c` do the same).
pub mod hprt {
    /// Device connected.
    pub const PRTCONNSTS: u32 = 1 << 0;
    /// Connect detected (W1C).
    pub const PRTCONNDET: u32 = 1 << 1;
    /// Port enabled.
    pub const PRTENA: u32 = 1 << 2;
    /// Enable changed (W1C).
    pub const PRTENCHNG: u32 = 1 << 3;
    /// Overcurrent active.
    pub const PRTOVRCURRACT: u32 = 1 << 4;
    /// Overcurrent changed (W1C).
    pub const PRTOVRCURRCHNG: u32 = 1 << 5;
    /// Resume signalling.
    pub const PRTRES: u32 = 1 << 6;
    /// Suspend.
    pub const PRTSUSP: u32 = 1 << 7;
    /// Reset signalling.
    pub const PRTRST: u32 = 1 << 8;
    /// Line status, bits 11:10.
    pub const PRTLNSTS_SHIFT: u32 = 10;
    /// Port power.
    pub const PRTPWR: u32 = 1 << 12;
    /// Test control, bits 16:13.
    pub const PRTTSTCTL_SHIFT: u32 = 13;
    /// Enumerated speed, bits 18:17: 0 high, 1 full, 2 low.
    pub const PRTSPD_SHIFT: u32 = 17;
    /// All W1C change bits; never written back as read.
    pub const W1C: u32 = PRTCONNDET | PRTENCHNG | PRTOVRCURRCHNG;
}

/// Enumerated root-port speed (`HPRT.PRTSPD`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortSpeed {
    High,
    Full,
    Low,
    /// Reserved encoding 3; reported, not guessed at.
    Reserved,
}

/// One decoded `HPRT` read.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RootPort {
    pub connected: bool,
    pub connect_detected: bool,
    pub enabled: bool,
    pub enable_changed: bool,
    pub overcurrent: bool,
    pub overcurrent_changed: bool,
    pub suspended: bool,
    pub resetting: bool,
    pub powered: bool,
    pub speed: PortSpeed,
}

impl RootPort {
    pub fn decode(raw: u32) -> Self {
        Self {
            connected: raw & hprt::PRTCONNSTS != 0,
            connect_detected: raw & hprt::PRTCONNDET != 0,
            enabled: raw & hprt::PRTENA != 0,
            enable_changed: raw & hprt::PRTENCHNG != 0,
            overcurrent: raw & hprt::PRTOVRCURRACT != 0,
            overcurrent_changed: raw & hprt::PRTOVRCURRCHNG != 0,
            suspended: raw & hprt::PRTSUSP != 0,
            resetting: raw & hprt::PRTRST != 0,
            powered: raw & hprt::PRTPWR != 0,
            speed: match (raw >> hprt::PRTSPD_SHIFT) & 3 {
                0 => PortSpeed::High,
                1 => PortSpeed::Full,
                2 => PortSpeed::Low,
                _ => PortSpeed::Reserved,
            },
        }
    }
}

/// Read and decode the root port.
pub fn root_port<T: Dwc2Io>(io: &T) -> RootPort {
    RootPort::decode(io.read32(regs::HPRT))
}

/// Write `HPRT` with `set` bits set and `clear` bits cleared,
/// never writing a W1C change bit back (see [`hprt`]).
fn hprt_modify<T: Dwc2Io>(io: &T, set: u32, clear: u32) {
    let raw = io.read32(regs::HPRT);
    io.write32(regs::HPRT, (raw & !hprt::W1C & !clear) | set);
}

/// Power the root port on or off (`PRTPWR`; Linux
/// `dwc2_hcd` hub-control `USB_PORT_FEAT_POWER` arm). Powering
/// off also drops reset/suspend signalling, which must not
/// outlive the rail.
pub fn root_port_power<T: Dwc2Io>(io: &T, on: bool) {
    if on {
        hprt_modify(io, hprt::PRTPWR, 0);
    } else {
        hprt_modify(
            io,
            0,
            hprt::PRTPWR | hprt::PRTRST | hprt::PRTSUSP | hprt::PRTRES,
        );
    }
}

/// Begin root-port reset signalling (`PRTRST`, port powered).
/// The caller owns the reset duration (USB `tDRST`, 10 ms
/// minimum; Linux holds 50 ms) and then calls
/// [`root_port_reset_end`] — no delay is invented or hidden in
/// this polled slice.
pub fn root_port_reset_begin<T: Dwc2Io>(io: &T) {
    hprt_modify(io, hprt::PRTPWR | hprt::PRTRST, hprt::PRTSUSP);
}

/// End root-port reset signalling. The port enables itself
/// (`PRTENA`) when a device answers; poll [`root_port`] for
/// `enabled` + `speed` before enumerating.
pub fn root_port_reset_end<T: Dwc2Io>(io: &T) {
    hprt_modify(io, 0, hprt::PRTRST);
}

/// Clear exactly the W1C change bits in `bits` (masked to
/// [`hprt::W1C`]), leaving every other bit as read.
pub fn root_port_clear_changes<T: Dwc2Io>(io: &T, bits: u32) {
    let raw = io.read32(regs::HPRT);
    io.write32(regs::HPRT, (raw & !hprt::W1C) | (bits & hprt::W1C));
}

fn first_cell(value: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = value.get(..4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

/// Find and parse the enabled `brcm,bcm2835-usb` node.
pub fn find_dt(blob: &[u8]) -> Result<DtUsb, Dwc2Error> {
    let mut found: Option<Result<DtUsb, Dwc2Error>> = None;
    fdt::walk_with_translation(blob, |path, props, cells, translator| {
        if found.is_some() || fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let mut matched = false;
        let mut reg = None;
        let mut interrupts = [0u32; 3];
        let mut interrupt_cells = 0usize;
        let mut dr_mode = Ok(DrMode::Otg);
        let mut rx_fifo_words = None;
        let mut np_tx_fifo_words = None;
        let mut tx_fifo_words = [0u32; 15];
        let mut tx_fifo_count = 0usize;
        let mut vbus_supply = None;
        for (name, value) in props {
            match name {
                "compatible" => matched = fdt::compatible_matches(value, COMPATIBLE),
                "reg" => reg = translator.translate_reg(cells, value, 0),
                "interrupts" => {
                    interrupt_cells = value.len() / 4;
                    for (i, chunk) in value.chunks_exact(4).take(3).enumerate() {
                        if let Some(cell) = first_cell(chunk) {
                            interrupts[i] = cell;
                        }
                    }
                }
                "dr_mode" => {
                    dr_mode = match value.split(|&b| b == 0).next() {
                        Some(b"host") => Ok(DrMode::Host),
                        Some(b"peripheral") => Ok(DrMode::Peripheral),
                        Some(b"otg") => Ok(DrMode::Otg),
                        _ => Err(Dwc2Error::BadDrMode),
                    };
                }
                "g-rx-fifo-size" => rx_fifo_words = first_cell(value),
                "g-np-tx-fifo-size" => np_tx_fifo_words = first_cell(value),
                "g-tx-fifo-size" => {
                    for (i, chunk) in value.chunks_exact(4).take(15).enumerate() {
                        if let Some(cell) = first_cell(chunk) {
                            tx_fifo_words[i] = cell;
                            tx_fifo_count = i + 1;
                        }
                    }
                }
                "vbus-supply" => {
                    vbus_supply =
                        narf_regulator::dt_supply_phandle([("vbus-supply", value)], "vbus")
                }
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
            interrupts,
            interrupt_cells,
            dr_mode,
            rx_fifo_words,
            np_tx_fifo_words,
            tx_fifo_words,
            tx_fifo_count,
            vbus_supply,
        ));
    });
    found.ok_or(Dwc2Error::NotFound)?
}

#[allow(clippy::too_many_arguments)]
fn parse_dt_node(
    path: String,
    reg: Option<(u64, u64)>,
    interrupts: [u32; 3],
    interrupt_cells: usize,
    dr_mode: Result<DrMode, Dwc2Error>,
    rx_fifo_words: Option<u32>,
    np_tx_fifo_words: Option<u32>,
    tx_fifo_words: [u32; 15],
    tx_fifo_count: usize,
    vbus_supply: Option<u32>,
) -> Result<DtUsb, Dwc2Error> {
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= REG_WINDOW)
        .ok_or(Dwc2Error::BadReg)?;
    Ok(DtUsb {
        path,
        reg,
        reg_size,
        interrupts,
        interrupt_cells,
        dr_mode: dr_mode?,
        rx_fifo_words,
        np_tx_fifo_words,
        tx_fifo_words,
        tx_fifo_count,
        vbus_supply,
    })
}

/// A bound, identified core: its DT description, what the
/// silicon reported, and the FIFO plan if the tree stated one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    /// The DT node that was claimed.
    pub node: DtUsb,
    /// The identified core.
    pub core: CoreInfo,
    /// The FIFO partition, when the tree stated all sizes.
    pub fifo: Option<FifoPlan>,
    /// Host state once [`host_init`] took the core over;
    /// `None` when the silicon cannot host or the tree
    /// stated no FIFO partition to program.
    pub host: Option<HostState>,
}

static BOUND: IrqSafeSpinLock<Option<Bound>> = IrqSafeSpinLock::new(None);

/// The declared `vbus-supply` rail, held enabled for the life
/// of the bound core (#1053); `None` where undeclared.
static VBUS_SUPPLY: IrqSafeSpinLock<Option<narf_regulator::Regulator>> = IrqSafeSpinLock::new(None);

/// The bound core, once probed: the host-channel slice
/// consumes this.
pub fn bound() -> Option<Bound> {
    BOUND.lock().clone()
}

/// Register the DT match. The Stage::Device `probe_all_dt`
/// walk binds the enabled node in tree order. On a tree
/// without one (every x86_64 boot, QEMU `virt`) nothing binds.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "dwc2",
        compatible: &[COMPATIBLE],
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = find_dt(blob).map_err(|e| match e {
        Dwc2Error::NotFound => narf_bus::ProbeError::NotForThisDriver,
        _ => narf_bus::ProbeError::BadDevice,
    })?;
    if node.path != path {
        return Err(narf_bus::ProbeError::NotForThisDriver);
    }
    if BOUND.lock().is_some() {
        return Ok(());
    }
    // Decline a peripheral-only tree before touching hardware:
    // claiming it would leave the port dark with no gadget
    // driver to serve it.
    force_mode_bits(node.dr_mode).map_err(|_| narf_bus::ProbeError::Other("dwc2 peripheral"))?;
    // Regulator framework (#1053): enable the declared VBUS
    // rail before host takeover. Undeclared keeps firmware
    // state (Pi 4); a declared rail that cannot resolve or
    // enable fails the probe rather than enumerating a dark
    // port.
    let vbus_rail = match node.vbus_supply {
        Some(phandle) => {
            narf_regulator::register_dt_fixed_regulators(blob);
            let rail =
                narf_regulator::lookup(phandle).map_err(|_| narf_bus::ProbeError::BadDevice)?;
            rail.enable().map_err(|_| narf_bus::ProbeError::BadDevice)?;
            Some(rail)
        }
        None => None,
    };
    // SAFETY: the DT node is this driver's exclusive claim (the
    // bus DT-match registry binds a node at most once) and `reg`
    // is the firmware-described register window, at least the
    // accepted `REG_WINDOW` bytes.
    let region = unsafe {
        narf_memory::ioremap::ioremap(
            node.reg,
            node.reg_size,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let io = Mmio {
        va: region.va() as usize,
    };
    let core = identify(&io).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let fifo = fifo_plan(&node, &core).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // Host takeover is best-effort at probe: a core that
    // cannot host, or a tree with no FIFO partition, stays
    // bound-and-identified with `host: None` rather than
    // failing the claim outright.
    let host = host_init(&io, &node, &core, fifo.as_ref()).ok();
    let _ = writeln!(
        narf_console::Writer,
        "  dwc2 {}: bound at {:#x}, core {:#010x}, {} host channels, \
         dfifo {} words, mode {:?}, host-capable {}, fifo {:?}, \
         host-init {} (irqs masked; enumeration pending)",
        node.path,
        node.reg,
        core.snpsid,
        core.host_channels,
        core.dfifo_depth_words,
        node.dr_mode,
        core.host_capable(),
        fifo.map(|f| f.total_words),
        host.is_some(),
    );
    *VBUS_SUPPLY.lock() = vbus_rail;
    *BOUND.lock() = Some(Bound {
        node,
        core,
        fifo,
        host,
    });
    Ok(())
}

// ── Enumeration control-transfer codec (USB 2.0 §9) ─────────────
//
// The pure half of root-port enumeration (#4176 item 1): the
// setup packets a default-address control transfer sends and the
// device-descriptor validation that decides whether the attached
// device may be addressed. The transfer engine that moves these
// through the channel/FIFO path above is the next slice; nothing
// here touches hardware, and no enumeration is claimed until it
// runs on a Pi.

/// One USB setup packet (USB 2.0 §9.3), 8 bytes on the wire.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SetupPacket {
    pub request_type: u8,
    pub request: u8,
    pub value: u16,
    pub index: u16,
    pub length: u16,
}

impl SetupPacket {
    pub fn to_bytes(self) -> [u8; 8] {
        let v = self.value.to_le_bytes();
        let i = self.index.to_le_bytes();
        let l = self.length.to_le_bytes();
        [
            self.request_type,
            self.request,
            v[0],
            v[1],
            i[0],
            i[1],
            l[0],
            l[1],
        ]
    }

    /// `GET_DESCRIPTOR` (device, §9.4.3): descriptor type in the
    /// high byte of wValue, index in the low byte.
    pub fn get_descriptor(desc_type: u8, index: u8, length: u16) -> Self {
        Self {
            request_type: 0x80,
            request: 6,
            value: (u16::from(desc_type) << 8) | u16::from(index),
            index: 0,
            length,
        }
    }

    /// `SET_ADDRESS` (§9.4.6): address 1..=127, no data stage.
    /// `None` for the default address or an out-of-range one —
    /// assigning either would strand the device.
    pub fn set_address(address: u8) -> Option<Self> {
        if address == 0 || address > 127 {
            return None;
        }
        Some(Self {
            request_type: 0x00,
            request: 5,
            value: u16::from(address),
            index: 0,
            length: 0,
        })
    }

    /// `SET_CONFIGURATION` (§9.4.7).
    pub fn set_configuration(configuration: u8) -> Self {
        Self {
            request_type: 0x00,
            request: 9,
            value: u16::from(configuration),
            index: 0,
            length: 0,
        }
    }
}

/// Descriptor types enumeration reads (USB 2.0 Table 9-5).
pub const DESC_DEVICE: u8 = 1;
pub const DESC_CONFIGURATION: u8 = 2;

/// A decoded device descriptor (§9.6.1), the fields enumeration
/// acts on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DeviceDescriptor {
    pub usb_version: u16,
    pub device_class: u8,
    pub max_packet_size0: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub num_configurations: u8,
}

/// Decode and validate an 18-byte device descriptor. Rejects a
/// short buffer, wrong bLength/bDescriptorType, a bMaxPacketSize0
/// outside the legal EP0 sizes (8/16/32/64), and zero
/// configurations — each would make the next enumeration step
/// guess.
pub fn decode_device_descriptor(bytes: &[u8]) -> Result<DeviceDescriptor, Dwc2Error> {
    if bytes.len() < 18 || bytes[0] != 18 || bytes[1] != DESC_DEVICE {
        return Err(Dwc2Error::InvalidDescriptor);
    }
    let max_packet_size0 = bytes[7];
    if !matches!(max_packet_size0, 8 | 16 | 32 | 64) {
        return Err(Dwc2Error::InvalidDescriptor);
    }
    let num_configurations = bytes[17];
    if num_configurations == 0 {
        return Err(Dwc2Error::InvalidDescriptor);
    }
    Ok(DeviceDescriptor {
        usb_version: u16::from_le_bytes([bytes[2], bytes[3]]),
        device_class: bytes[4],
        max_packet_size0,
        vendor_id: u16::from_le_bytes([bytes[8], bytes[9]]),
        product_id: u16::from_le_bytes([bytes[10], bytes[11]]),
        num_configurations,
    })
}

/// The enumeration steps for one attached device, in order
/// (Linux `hub_port_init` shape): read the first 8 descriptor
/// bytes at the default address to learn bMaxPacketSize0, reset
/// again, read the full descriptor, assign an address, read the
/// configuration header for wTotalLength, then set the first
/// configuration. Pure plan; the transfer slice executes it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EnumStep {
    GetDeviceDescriptorHead,
    ResetPort,
    GetDeviceDescriptorFull,
    SetAddress(u8),
    GetConfigurationHeader,
    SetConfiguration(u8),
}

pub fn enumeration_plan(address: u8) -> Option<[EnumStep; 6]> {
    SetupPacket::set_address(address)?;
    Some([
        EnumStep::GetDeviceDescriptorHead,
        EnumStep::ResetPort,
        EnumStep::GetDeviceDescriptorFull,
        EnumStep::SetAddress(address),
        EnumStep::GetConfigurationHeader,
        EnumStep::SetConfiguration(1),
    ])
}

// ── Polled enumeration engine (#4176 items 1-3) ─────────────────
//
// The transfer engine the codec/FIFO/HPRT slices above were
// built for: default-address control transfers over slave/PIO
// with polled HCINT completion, and the root-port enumeration
// sequence (Linux `hub_port_init` shape) executed end to end.
// Interrupts stay masked until the ARMCTRL cascade is bound;
// the caller owns every delay through `tick` (reset duration,
// poll cadence) so no timing is invented here and fixtures can
// model a device deterministically. Hardware validation on a
// Pi 4 USB-C port remains owed (#4176 item 5).

/// One control endpoint the engine addresses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ControlTarget {
    /// Device address (0 = enumeration default address).
    pub dev_addr: u8,
    /// EP0 max packet size (8/16/32/64 for control).
    pub max_packet: u16,
    /// Low-speed device (`HCCHAR.LSPDDEV`).
    pub low_speed: bool,
    /// Split binding for FS/LS behind a HS hub; `None` on the
    /// root port. Written to `HCSPLT` before every stage so a
    /// stale split binding never leaks between transfers.
    pub split: Option<SplitConfig>,
}

fn stage_config(target: &ControlTarget, ep_in: bool) -> ChannelConfig {
    ChannelConfig {
        dev_addr: target.dev_addr,
        ep_num: 0,
        ep_in,
        ep_type: EpType::Control,
        max_packet: target.max_packet,
        multi_count: 1,
        low_speed: target.low_speed,
        odd_frame: false,
    }
}

/// Wait for one programmed stage to reach a terminal HCINT,
/// draining RX-FIFO packets for an IN stage into `sink`
/// (returning bytes drained). `tick` runs between polls; the
/// budget bounds total polls so a wedged device cannot spin
/// the caller forever.
fn wait_stage<T: Dwc2Io>(
    io: &T,
    ch: u8,
    sink: Option<&mut [u8]>,
    poll_budget: u32,
    tick: &mut dyn FnMut(),
) -> Result<usize, Dwc2Error> {
    let mut drained = 0usize;
    let mut sink = sink;
    for _ in 0..poll_budget.max(1) {
        if let Some(buf) = sink.as_deref_mut() {
            // Drain every queued IN packet for this channel
            // before judging completion: XFERCOMPL can be
            // visible while the last packet still sits in the
            // RX FIFO (Linux `dwc2_hcd_handle_rx_packet` runs
            // ahead of channel-halt handling).
            loop {
                let peek = rx_status_peek(io);
                if peek.channel != ch || peek.pkt_status != RxPktStatus::InData {
                    break;
                }
                let status = rx_status_pop(io);
                let want = usize::from(status.byte_count);
                if drained + want > buf.len() {
                    return Err(Dwc2Error::ShortTransfer);
                }
                read_packet(io, ch, &mut buf[drained..drained + want])?;
                drained += want;
                if want == 0 {
                    break;
                }
            }
        }
        match poll_channel_completion(io, ch)? {
            ChannelCompletion::Complete => return Ok(drained),
            ChannelCompletion::Stall => return Err(Dwc2Error::TransferStall),
            ChannelCompletion::Error(raw) | ChannelCompletion::Halted(raw) => {
                return Err(Dwc2Error::TransferError(raw))
            }
            ChannelCompletion::Pending(_) => tick(),
        }
    }
    Err(Dwc2Error::TransferTimeout)
}

/// Program and run one stage. OUT stages check non-periodic
/// TX space before enabling the channel and push the packet
/// only after `CHENA` (Linux slave-mode order); IN stages
/// drain through [`wait_stage`].
#[allow(clippy::too_many_arguments)]
fn run_stage<T: Dwc2Io>(
    io: &T,
    ch: u8,
    target: &ControlTarget,
    ep_in: bool,
    pid: Pid,
    out: &[u8],
    sink: Option<&mut [u8]>,
    poll_budget: u32,
    tick: &mut dyn FnMut(),
) -> Result<usize, Dwc2Error> {
    let size = if ep_in {
        sink.as_ref().map_or(0, |b| b.len())
    } else {
        out.len()
    };
    if !ep_in && !out.is_empty() {
        // TX space is a precondition, not a completion: wait
        // for it inside the same budget rather than queueing
        // a packet the FIFO cannot hold.
        let mut waited = 0u32;
        while !np_tx_status(io).fits(out.len()) {
            waited += 1;
            if waited >= poll_budget.max(1) {
                return Err(Dwc2Error::TransferTimeout);
            }
            tick();
        }
    }
    let hcsplt = match target.split {
        Some(split) => split.hcsplt()?,
        None => 0,
    };
    io.write32(regs::hc(ch, regs::HCSPLT), hcsplt);
    program_channel(
        io,
        ch,
        &stage_config(target, ep_in),
        &TransferSize {
            size: size as u32,
            packets: 1,
            pid,
        },
    )?;
    if !ep_in && !out.is_empty() {
        write_packet(io, ch, out)?;
    }
    wait_stage(io, ch, sink, poll_budget, tick)
}

/// One full control transfer: SETUP, optional data stage
/// chunked at EP0 max-packet with DATA1-first toggle, and the
/// opposite-direction zero-length status stage (USB 2.0
/// §8.5.3). Returns data-stage bytes moved; a short IN packet
/// ends the data stage early, as USB allows. `data` is the
/// IN sink or OUT source per `data_in`; its length must cover
/// `setup.length` for IN and equal it for OUT.
#[allow(clippy::too_many_arguments)]
pub fn control_transfer<T: Dwc2Io>(
    io: &T,
    ch: u8,
    target: &ControlTarget,
    setup: SetupPacket,
    data: &mut [u8],
    data_in: bool,
    poll_budget: u32,
    tick: &mut dyn FnMut(),
) -> Result<usize, Dwc2Error> {
    if ch >= 16 || target.max_packet == 0 || target.max_packet > 64 {
        return Err(Dwc2Error::BadChannel);
    }
    let want = usize::from(setup.length);
    if want > data.len() {
        return Err(Dwc2Error::BadChannel);
    }
    run_stage(
        io,
        ch,
        target,
        false,
        Pid::Setup,
        &setup.to_bytes(),
        None,
        poll_budget,
        tick,
    )?;
    let mut moved = 0usize;
    let mut pid = Pid::Data1;
    while moved < want {
        let chunk = (want - moved).min(usize::from(target.max_packet));
        if data_in {
            let got = run_stage(
                io,
                ch,
                target,
                true,
                pid,
                &[],
                Some(&mut data[moved..moved + chunk]),
                poll_budget,
                tick,
            )?;
            moved += got;
            if got < chunk {
                break; // short packet: data stage over
            }
        } else {
            // Copy out of the caller's buffer stage by stage
            // without holding a borrow across the IN/OUT arms.
            let mut packet = [0u8; 64];
            packet[..chunk].copy_from_slice(&data[moved..moved + chunk]);
            run_stage(
                io,
                ch,
                target,
                false,
                pid,
                &packet[..chunk],
                None,
                poll_budget,
                tick,
            )?;
            moved += chunk;
        }
        pid = if pid == Pid::Data1 {
            Pid::Data0
        } else {
            Pid::Data1
        };
    }
    // Status stage: IN when there was no data or OUT data,
    // OUT after IN data; always DATA1, zero length.
    let status_in = want == 0 || !data_in;
    run_stage(
        io,
        ch,
        target,
        status_in,
        Pid::Data1,
        &[],
        if status_in { Some(&mut []) } else { None },
        poll_budget,
        tick,
    )?;
    Ok(moved)
}

/// A device enumeration produced: everything the next layer
/// (configuration walk, class binding) needs, nothing guessed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EnumeratedDevice {
    /// Assigned device address.
    pub address: u8,
    /// Root-port speed after reset.
    pub speed: PortSpeed,
    /// Validated device descriptor.
    pub descriptor: DeviceDescriptor,
    /// `wTotalLength` of the first configuration.
    pub config_total_length: u16,
    /// `bConfigurationValue` that was set.
    pub configuration: u8,
}

fn reset_root_port<T: Dwc2Io>(
    io: &T,
    poll_budget: u32,
    tick: &mut dyn FnMut(),
) -> Result<RootPort, Dwc2Error> {
    root_port_reset_begin(io);
    // Caller-owned reset duration: tick until it ends the
    // signalling by budget exhaustion of a dedicated count is
    // wrong; instead the caller passes a tick that models the
    // delay and we hold reset for a fixed number of ticks the
    // caller sized (see `enumerate_root_device`).
    tick();
    root_port_reset_end(io);
    for _ in 0..poll_budget.max(1) {
        let port = root_port(io);
        if !port.connected {
            return Err(Dwc2Error::NoDevice);
        }
        if port.overcurrent {
            return Err(Dwc2Error::TransferError(hprt::PRTOVRCURRACT));
        }
        if port.enabled && !port.resetting {
            return Ok(port);
        }
        tick();
    }
    Err(Dwc2Error::TransferTimeout)
}

/// Enumerate the root-port device end to end: power, reset,
/// descriptor head at the default address (EP0 assumed 8
/// until `bMaxPacketSize0` is read, Linux `hub_port_init`),
/// reset again, full descriptor, `SET_ADDRESS`, configuration
/// header, `SET_CONFIGURATION`. `tick` is called between
/// polls and once while reset signalling is held — the caller
/// sizes its real delay (USB `tDRST` >= 10 ms; Linux 50 ms).
/// The channel is freed on every exit path.
pub fn enumerate_root_device<T: Dwc2Io>(
    io: &T,
    host: &mut HostState,
    address: u8,
    poll_budget: u32,
    tick: &mut dyn FnMut(),
) -> Result<EnumeratedDevice, Dwc2Error> {
    SetupPacket::set_address(address).ok_or(Dwc2Error::BadChannel)?;
    root_port_power(io, true);
    let mut connected = false;
    for _ in 0..poll_budget.max(1) {
        let port = root_port(io);
        if port.overcurrent {
            return Err(Dwc2Error::TransferError(hprt::PRTOVRCURRACT));
        }
        if port.connected {
            connected = true;
            break;
        }
        tick();
    }
    if !connected {
        return Err(Dwc2Error::NoDevice);
    }
    let port = reset_root_port(io, poll_budget, tick)?;
    let low_speed = port.speed == PortSpeed::Low;
    if port.speed == PortSpeed::Reserved {
        return Err(Dwc2Error::InvalidDescriptor);
    }
    let ch = host.channels.alloc().ok_or(Dwc2Error::BadChannel)?;
    let result = enumerate_on_channel(io, ch, address, low_speed, port.speed, poll_budget, tick);
    host.channels.free(ch);
    result
}

fn enumerate_on_channel<T: Dwc2Io>(
    io: &T,
    ch: u8,
    address: u8,
    low_speed: bool,
    speed: PortSpeed,
    poll_budget: u32,
    tick: &mut dyn FnMut(),
) -> Result<EnumeratedDevice, Dwc2Error> {
    let mut target = ControlTarget {
        dev_addr: 0,
        max_packet: 8,
        low_speed,
        split: None,
    };
    // Head: 8 bytes learn bMaxPacketSize0 (byte 7).
    let mut head = [0u8; 8];
    let got = control_transfer(
        io,
        ch,
        &target,
        SetupPacket::get_descriptor(DESC_DEVICE, 0, 8),
        &mut head,
        true,
        poll_budget,
        tick,
    )?;
    if got < 8 || head[0] != 18 || head[1] != DESC_DEVICE {
        return Err(Dwc2Error::InvalidDescriptor);
    }
    if !matches!(head[7], 8 | 16 | 32 | 64) {
        return Err(Dwc2Error::InvalidDescriptor);
    }
    target.max_packet = u16::from(head[7]);
    // Second reset, as Linux does after the head read, then
    // the full descriptor at the real EP0 size.
    reset_root_port(io, poll_budget, tick)?;
    let mut full = [0u8; 18];
    let got = control_transfer(
        io,
        ch,
        &target,
        SetupPacket::get_descriptor(DESC_DEVICE, 0, 18),
        &mut full,
        true,
        poll_budget,
        tick,
    )?;
    if got < 18 {
        return Err(Dwc2Error::ShortTransfer);
    }
    let descriptor = decode_device_descriptor(&full)?;
    if u16::from(descriptor.max_packet_size0) != target.max_packet {
        return Err(Dwc2Error::InvalidDescriptor);
    }
    // Assign the address; from here the device answers there.
    let mut none: [u8; 0] = [];
    control_transfer(
        io,
        ch,
        &target,
        SetupPacket::set_address(address).ok_or(Dwc2Error::BadChannel)?,
        &mut none,
        false,
        poll_budget,
        tick,
    )?;
    target.dev_addr = address;
    // Configuration header: wTotalLength + bConfigurationValue.
    let mut cfg = [0u8; 9];
    let got = control_transfer(
        io,
        ch,
        &target,
        SetupPacket::get_descriptor(DESC_CONFIGURATION, 0, 9),
        &mut cfg,
        true,
        poll_budget,
        tick,
    )?;
    if got < 9 || cfg[0] != 9 || cfg[1] != DESC_CONFIGURATION {
        return Err(Dwc2Error::InvalidDescriptor);
    }
    let config_total_length = u16::from_le_bytes([cfg[2], cfg[3]]);
    let configuration = cfg[5];
    if config_total_length < 9 || configuration == 0 {
        return Err(Dwc2Error::InvalidDescriptor);
    }
    control_transfer(
        io,
        ch,
        &target,
        SetupPacket::set_configuration(configuration),
        &mut none,
        false,
        poll_budget,
        tick,
    )?;
    root_port_clear_changes(io, hprt::W1C);
    Ok(EnumeratedDevice {
        address,
        speed,
        descriptor,
        config_total_length,
        configuration,
    })
}

/// `HFNUM` decode (Linux `hw.h` `HFNUM_FRNUM_*` /
/// `HFNUM_FRREM_*`): frame number in bits 0:15, time remaining
/// in the current (micro)frame in bits 16:31. The periodic
/// planner below schedules against frame parity; this is the
/// read that tells it which parity is current.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FrameNumber {
    /// Frame number, wrapping at 16 bits as hardware does.
    pub frame: u16,
    /// Time remaining in the current frame (hardware units,
    /// not converted — no clock rate is invented here).
    pub remaining: u16,
}

impl FrameNumber {
    /// Decode a raw `HFNUM` read.
    pub const fn decode(raw: u32) -> Self {
        Self {
            frame: (raw & 0xffff) as u16,
            remaining: (raw >> 16) as u16,
        }
    }

    /// True when the current frame is odd — the parity
    /// `HCCHAR.ODDFRM` scheduling keys on.
    pub const fn odd(self) -> bool {
        self.frame & 1 != 0
    }
}

/// Read and decode `HFNUM`.
pub fn frame_number<T: Dwc2Io>(io: &T) -> FrameNumber {
    FrameNumber::decode(io.read32(regs::HFNUM))
}

/// One periodic (interrupt/isochronous) endpoint asking for a
/// schedule slot (#4176 item 3). Interval is in microframes
/// and must be a power of two, as USB periodic intervals are;
/// `transactions` is the `HCCHAR` multi-count (1..=3).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PeriodicRequest {
    /// Host channel the endpoint is bound to.
    pub channel: u8,
    /// Polling interval in microframes (power of two,
    /// 1..=64 — the planner's hyperperiod).
    pub interval_microframes: u16,
    /// Transactions per scheduled microframe (1..=3).
    pub transactions: u8,
    /// Max packet size in bytes (1..=1024).
    pub max_packet: u16,
}

/// Where one periodic endpoint landed in the schedule.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PeriodicAssignment {
    /// Host channel (echoed from the request).
    pub channel: u8,
    /// Phase within the hyperperiod: the endpoint is due in
    /// microframes `phase, phase + interval, …`.
    pub phase: u16,
    /// `HCCHAR.ODDFRM` value for this phase.
    pub odd_frame: bool,
    /// Bytes charged to each due microframe
    /// (`transactions * max_packet`).
    pub bytes_per_due: u32,
}

/// A balanced periodic schedule over one hyperperiod.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PeriodicPlan {
    /// Assignments in request order; entries past `count`
    /// are zeroed placeholders.
    pub assignments: [PeriodicAssignment; 16],
    /// Number of valid assignments.
    pub count: usize,
    /// Charged periodic bytes per microframe of the
    /// hyperperiod — the load the budget was checked against.
    pub load: [u32; PERIODIC_HYPERPERIOD],
    /// Peak per-microframe load in the plan.
    pub peak_load: u32,
}

/// Planner hyperperiod in microframes. Intervals longer than
/// this are refused rather than aliased into it: a 128-
/// microframe endpoint planned on a 64 hyperperiod would be
/// polled twice as often as it asked.
pub const PERIODIC_HYPERPERIOD: usize = 64;

/// Plan a periodic schedule: assign each request a phase that
/// minimises the resulting peak microframe load (greedy, in
/// request order — callers pass highest-bandwidth first for
/// the classic result), refusing any assignment that would
/// push a microframe over `budget_bytes_per_microframe`
/// (the periodic share of the bus, caller's policy: USB
/// reserves at most 80% of a high-speed microframe for
/// periodic traffic, but the byte budget depends on speed
/// and this driver invents neither).
///
/// Pure and fixture-only: nothing here programs a channel.
/// The enumeration/transfer slice consumes the assignments
/// (`odd_frame` into `HCCHAR`, phase against [`frame_number`])
/// when it arms periodic channels; IRQ bind and hardware
/// validation remain the #4176 remainder.
pub fn plan_periodic(
    requests: &[PeriodicRequest],
    budget_bytes_per_microframe: u32,
) -> Result<PeriodicPlan, Dwc2Error> {
    if requests.len() > 16 || budget_bytes_per_microframe == 0 {
        return Err(Dwc2Error::BadChannel);
    }
    let mut plan = PeriodicPlan {
        assignments: [PeriodicAssignment {
            channel: 0,
            phase: 0,
            odd_frame: false,
            bytes_per_due: 0,
        }; 16],
        count: 0,
        load: [0; PERIODIC_HYPERPERIOD],
        peak_load: 0,
    };
    for (i, req) in requests.iter().enumerate() {
        let interval = usize::from(req.interval_microframes);
        if interval == 0
            || interval > PERIODIC_HYPERPERIOD
            || !interval.is_power_of_two()
            || !(1..=3).contains(&req.transactions)
            || req.max_packet == 0
            || req.max_packet > 1024
            || requests[..i].iter().any(|r| r.channel == req.channel)
        {
            return Err(Dwc2Error::BadChannel);
        }
        let bytes = u32::from(req.transactions) * u32::from(req.max_packet);
        if bytes > budget_bytes_per_microframe {
            return Err(Dwc2Error::BadChannel);
        }
        // Try every phase; keep the one with the lowest peak
        // load over its due microframes (ties: lowest phase,
        // so plans are deterministic for fixtures).
        let mut best: Option<(u16, u32)> = None;
        for phase in 0..interval {
            let mut peak = 0u32;
            let mut due = phase;
            while due < PERIODIC_HYPERPERIOD {
                peak = peak.max(plan.load[due] + bytes);
                due += interval;
            }
            if peak <= budget_bytes_per_microframe
                && best.is_none_or(|(_, best_peak)| peak < best_peak)
            {
                best = Some((phase as u16, peak));
            }
        }
        let Some((phase, _)) = best else {
            return Err(Dwc2Error::BadChannel);
        };
        let mut due = usize::from(phase);
        while due < PERIODIC_HYPERPERIOD {
            plan.load[due] += bytes;
            plan.peak_load = plan.peak_load.max(plan.load[due]);
            due += interval;
        }
        plan.assignments[i] = PeriodicAssignment {
            channel: req.channel,
            phase,
            odd_frame: phase & 1 != 0,
            bytes_per_due: bytes,
        };
        plan.count += 1;
    }
    Ok(plan)
}

#[cfg(feature = "kernel-test")]
#[path = "dwc2_tests.rs"]
mod tests;

// ── Gadget endpoint descriptor codec (#1061) ─────────────────────

/// USB endpoint descriptor (7 bytes) as a DWC2 gadget function
/// publishes it: address+direction, transfer type, max packet,
/// polling interval. Encoding validates the fields a host would
/// reject (endpoint 0 is control-only, packet sizes per type).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EndpointDescriptor {
    /// Endpoint number 1..=15.
    pub number: u8,
    pub direction_in: bool,
    /// 0 control, 1 isochronous, 2 bulk, 3 interrupt.
    pub transfer_type: u8,
    pub max_packet: u16,
    pub interval: u8,
}

pub const DESC_ENDPOINT: u8 = 5;

impl EndpointDescriptor {
    pub fn encode(self) -> Option<[u8; 7]> {
        if !(1..=15).contains(&self.number) || self.transfer_type > 3 {
            return None;
        }
        // Bulk/interrupt packet ceilings at full speed; isochronous
        // may carry up to 1023. Zero never enumerates.
        let ceiling = if self.transfer_type == 1 { 1023 } else { 512 };
        if self.max_packet == 0 || self.max_packet > ceiling {
            return None;
        }
        let addr = self.number | if self.direction_in { 0x80 } else { 0 };
        let mps = self.max_packet.to_le_bytes();
        Some([
            7,
            DESC_ENDPOINT,
            addr,
            self.transfer_type,
            mps[0],
            mps[1],
            self.interval,
        ])
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 7 || buf[0] != 7 || buf[1] != DESC_ENDPOINT {
            return None;
        }
        let desc = Self {
            number: buf[2] & 0x0f,
            direction_in: buf[2] & 0x80 != 0,
            transfer_type: buf[3] & 0x03,
            max_packet: u16::from_le_bytes([buf[4], buf[5]]) & 0x07ff,
            interval: buf[6],
        };
        desc.encode()?;
        Some(desc)
    }
}

#[cfg(test)]
mod dwc2_ep_desc_tests {
    use super::*;

    #[test]
    fn endpoint_descriptor_round_trip() {
        let ep = EndpointDescriptor {
            number: 1,
            direction_in: true,
            transfer_type: 2,
            max_packet: 512,
            interval: 0,
        };
        let encoded = ep.encode().expect("encode");
        assert_eq!(encoded, [7, DESC_ENDPOINT, 0x81, 2, 0x00, 0x02, 0]);
        assert_eq!(EndpointDescriptor::decode(&encoded), Some(ep));
        let ep0 = EndpointDescriptor { number: 0, ..ep };
        assert_eq!(ep0.encode(), None);
        let oversized = EndpointDescriptor {
            max_packet: 1024,
            ..ep
        };
        assert_eq!(oversized.encode(), None);
    }
}

#[cfg(test)]
mod dwc2_periodic_tests {
    use super::*;

    fn req(channel: u8, interval: u16, transactions: u8, max_packet: u16) -> PeriodicRequest {
        PeriodicRequest {
            channel,
            interval_microframes: interval,
            transactions,
            max_packet,
        }
    }

    #[test]
    fn hfnum_decodes_frame_and_parity() {
        let f = FrameNumber::decode((0x1234 << 16) | 0x0007);
        assert_eq!(f.frame, 7);
        assert_eq!(f.remaining, 0x1234);
        assert!(f.odd());
        assert!(!FrameNumber::decode(8).odd());
    }

    #[test]
    fn periodic_plan_balances_phases() {
        // Four identical 8-microframe endpoints spread over
        // four distinct phases instead of stacking on phase 0.
        let requests = [
            req(0, 8, 1, 64),
            req(1, 8, 1, 64),
            req(2, 8, 1, 64),
            req(3, 8, 1, 64),
        ];
        let plan = plan_periodic(&requests, 512).unwrap();
        assert_eq!(plan.count, 4);
        assert_eq!(plan.peak_load, 64);
        let mut phases: [u16; 4] = core::array::from_fn(|i| plan.assignments[i].phase);
        phases.sort_unstable();
        assert_eq!(phases, [0, 1, 2, 3]);
        assert_eq!(
            plan.assignments[1].odd_frame,
            plan.assignments[1].phase & 1 != 0
        );
    }

    #[test]
    fn periodic_plan_refuses_over_budget_and_bad_shapes() {
        // Two every-microframe 400-byte endpoints cannot share
        // a 512-byte budget: no phase escapes the collision.
        assert!(plan_periodic(&[req(0, 1, 1, 400), req(1, 1, 1, 400)], 512).is_err());
        // Non-power-of-two interval, over-hyperperiod interval,
        // bad multi-count, duplicate channel, zero budget.
        assert!(plan_periodic(&[req(0, 3, 1, 64)], 512).is_err());
        assert!(plan_periodic(&[req(0, 128, 1, 64)], 512).is_err());
        assert!(plan_periodic(&[req(0, 8, 4, 64)], 512).is_err());
        assert!(plan_periodic(&[req(0, 8, 1, 64), req(0, 8, 1, 64)], 512).is_err());
        assert!(plan_periodic(&[req(0, 8, 1, 64)], 0).is_err());
        // Multi-count charges transactions * max_packet.
        let plan = plan_periodic(&[req(0, 4, 3, 100)], 512).unwrap();
        assert_eq!(plan.assignments[0].bytes_per_due, 300);
        assert_eq!(plan.peak_load, 300);
    }
}

// ── Core soft reset + IRQ bind decode (#4176 remainder) ──────
//
// Linux `dwc2_core_reset` (drivers/usb/dwc2/core.c): wait
// for AHB master idle, set GRSTCTL.CSftRst, poll until the
// core clears it. GINTSTS host bits (Linux `hw.h`):
// HCIntr (25) is the channel cascade the ARMCTRL bind
// services, HPRTIntr (24) root-port, SOF (3).

/// `GRSTCTL_AHBIDLE` (bit 31).
pub const GRSTCTL_AHBIDLE: u32 = 1 << 31;
/// `GRSTCTL_CSFTRST` (bit 0).
pub const GRSTCTL_CSFTRST: u32 = 1 << 0;
/// `GINTSTS_HCINTR` (bit 25): a host channel interrupted;
/// HAINT names which.
pub const GINTSTS_HCINTR: u32 = 1 << 25;
/// `GINTSTS_HPRTINTR` (bit 24).
pub const GINTSTS_HPRTINTR: u32 = 1 << 24;
/// `GINTSTS_SOF` (bit 3).
pub const GINTSTS_SOF: u32 = 1 << 3;
/// `GINTSTS_DISCONNINT` (bit 29).
pub const GINTSTS_DISCONNINT: u32 = 1 << 29;

/// Decoded host interrupt status for the cascade handler.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct HostIrq {
    /// Channels with pending HCINT (from HAINT).
    pub channels: u16,
    pub port: bool,
    pub sof: bool,
    pub disconnect: bool,
}

pub fn decode_host_irq(gintsts: u32, haint: u32) -> HostIrq {
    HostIrq {
        channels: if gintsts & GINTSTS_HCINTR != 0 {
            haint as u16
        } else {
            0
        },
        port: gintsts & GINTSTS_HPRTINTR != 0,
        sof: gintsts & GINTSTS_SOF != 0,
        disconnect: gintsts & GINTSTS_DISCONNINT != 0,
    }
}

/// GINTMSK value arming the host cascade: channel, port and
/// disconnect interrupts; SOF stays masked (polling cadence
/// owns frame timing, as in Linux with `sof` unmasked only
/// for periodic scheduling debug).
pub const fn host_irq_mask() -> u32 {
    GINTSTS_HCINTR | GINTSTS_HPRTINTR | GINTSTS_DISCONNINT
}

/// Core soft reset with bounded polls (Linux
/// `dwc2_core_reset`): `Err` on timeout at either stage,
/// never a silent proceed on a wedged core.
pub fn core_soft_reset<T: Dwc2Io>(io: &T, max_polls: u32) -> Result<(), Dwc2Error> {
    let mut polls = 0;
    while io.read32(regs::GRSTCTL) & GRSTCTL_AHBIDLE == 0 {
        polls += 1;
        if polls > max_polls {
            return Err(Dwc2Error::TransferTimeout);
        }
    }
    io.write32(regs::GRSTCTL, GRSTCTL_CSFTRST);
    polls = 0;
    while io.read32(regs::GRSTCTL) & GRSTCTL_CSFTRST != 0 {
        polls += 1;
        if polls > max_polls {
            return Err(Dwc2Error::TransferTimeout);
        }
    }
    Ok(())
}

/// HCFG FS/LS PHY clock select (Linux `HCFG_FSLSSUPP` /
/// `HCFG_FSLSPCLKSEL`): 30/48 MHz for FS PHYs. No rate is
/// invented: the caller supplies the PHY clock it knows.
pub fn hcfg_fsls_clock_select(clock_mhz: u32) -> Option<u32> {
    // FSLSPCLKSEL field values (dwc2 hw.h): 0=30/60MHz,
    // 1=48MHz, 2=6MHz.
    match clock_mhz {
        30 | 60 => Some(0),
        48 => Some(1),
        6 => Some(2),
        _ => None,
    }
}

#[cfg(test)]
mod soft_reset_tests {
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};

    struct Model {
        grstctl: AtomicU32,
        gintmsk: AtomicU32,
    }
    impl Dwc2Io for Model {
        fn read32(&self, off: usize) -> u32 {
            match off {
                regs::GRSTCTL => {
                    let v = self.grstctl.load(Ordering::SeqCst);
                    // Core clears CSftRst after one read.
                    if v & GRSTCTL_CSFTRST != 0 {
                        self.grstctl.store(GRSTCTL_AHBIDLE, Ordering::SeqCst);
                    }
                    v
                }
                _ => 0,
            }
        }
        fn write32(&self, off: usize, val: u32) {
            match off {
                regs::GRSTCTL => self.grstctl.store(val, Ordering::SeqCst),
                regs::GINTMSK => self.gintmsk.store(val, Ordering::SeqCst),
                _ => {}
            }
        }
    }

    #[test]
    fn reset_and_irq_decode() {
        let m = Model {
            grstctl: AtomicU32::new(GRSTCTL_AHBIDLE),
            gintmsk: AtomicU32::new(0),
        };
        assert!(core_soft_reset(&m, 10).is_ok());
        let wedged = Model {
            grstctl: AtomicU32::new(0),
            gintmsk: AtomicU32::new(0),
        };
        assert!(core_soft_reset(&wedged, 3).is_err());
        let irq = decode_host_irq(GINTSTS_HCINTR | GINTSTS_HPRTINTR, 0b101);
        assert_eq!(irq.channels, 0b101);
        assert!(irq.port && !irq.sof);
        assert_eq!(host_irq_mask() & GINTSTS_SOF, 0);
        assert_eq!(hcfg_fsls_clock_select(48), Some(1));
        assert_eq!(hcfg_fsls_clock_select(25), None);
    }
}
