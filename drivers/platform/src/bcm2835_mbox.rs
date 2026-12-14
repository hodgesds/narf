// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/mailbox/bcm2835-mailbox.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/mailbox/bcm2835-mailbox.c
//   Original authors: Broadcom; Lubomir Rintel; Craig McGeachie
// - drivers/firmware/raspberrypi.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/firmware/raspberrypi.c
//   Original authors: Broadcom
// - include/soc/bcm2835/raspberrypi-firmware.h (GPL-2.0)
//   Tag and status values mirrored from the Linux header.
//   Original authors: Broadcom
// - drivers/clk/bcm/clk-raspberrypi.c (GPL-2.0-or-later)
//   Firmware clock ids mirrored from `enum rpi_firmware_clk_id`.
//   Original authors: Nicolas Saenz Julienne
// - Documentation/devicetree/bindings/mailbox/brcm,bcm2835-mbox.yaml
//   (GPL-2.0-only OR BSD-2-Clause) and arch/arm/boot/dts/broadcom/
//   bcm283x.dtsi / bcm2711.dtsi (GPL-2.0): node shapes and values
//   mirrored in the fixture tests.
// Modified for NARF. Attribution updated 2026-12-13.

//! VideoCore mailbox + firmware property interface
//! (`brcm,bcm2835-mbox` / `raspberrypi,firmware`, Pi 4, #3571).
//!
//! Linux splits this in two: `bcm2835-mailbox.c` is the transport
//! (one mailbox channel; the ARM writes mailbox 1, the VideoCore
//! replies on mailbox 0), and `raspberrypi.c` is the property
//! client (channel 8, a DMA-coherent buffer of concatenated tags
//! whose bus address rides in the upper 28 bits of the message).
//! This module carries both halves in one place, in the shape the
//! consumers need next: framebuffer allocation/mode-set and
//! firmware clock rate query/set. [`FirmwareClockProvider`] is
//! the clock-framework (#1052) provider over those tags: a
//! consumer clock whose specifier is a [`ClockId`] reads and
//! sets its rate through the firmware. It is not registered
//! live yet — registration needs the DMA-coherent property
//! buffer below — so Pi consumers still defer on the CPRMAN.
//! The SDHCI DT probe deliberately does not depend on this
//! (firmware leaves the EMMC2 clock running; divider from
//! CAPABILITIES), and the PL011 console keeps the firmware's line
//! settings, so nothing at boot blocks on a mailbox transaction.
//!
//! What this slice does not do, by design — each item is a real
//! gap, not a silent assumption:
//! - DMA-coherent buffer allocation and bus-address translation.
//!   Linux allocates with `dma_alloc_coherent` and hands the
//!   firmware the resulting bus address. NARF has no coherent
//!   allocator a driver can call yet, and the VideoCore bus alias
//!   for ARM RAM is not modelled anywhere in tree, so this module
//!   never invents a translation: the caller supplies the bus
//!   address of a buffer it owns (see
//!   [`transact_property_bus`]'s safety contract) and the
//!   framebuffer address the firmware returns is reported raw, as
//!   a bus address, never dereferenced or rebased here.
//! - Interrupts. The DT `interrupts` specifier is parsed and
//!   recorded, not bound; transactions poll with a caller-supplied
//!   budget (no invented timeout). [`Mailbox::set_irq_enable`]
//!   exposes the config bit Linux's startup/shutdown write, but
//!   the probe does not enable it until an IRQ consumer exists.
//! - The UART clock rate. Whether Pi 4 UARTCLK is 48 MHz or
//!   54 MHz stays unresolved: nothing here hardcodes either
//!   value. [`ClockId::Uart`] through [`FirmwareClockProvider`]
//!   (`GET_CLOCK_RATE`) is how the firmware gets asked instead
//!   of guessing, once the provider can register live.
//! - Tags beyond framebuffer + clock rate (board serial/MAC,
//!   power domains, temperature, voltage). The tag buffer
//!   builder/parser is generic, so they are additions, not
//!   redesigns, when a consumer lands.
//! - QEMU `raspi4b` boot. The aarch64 `+lse` baseline stops the
//!   Cortex-A72 (ARMv8.0) before any of this runs; that decision
//!   is the tracker's (#3565 item 13), not this module's, and no
//!   local QEMU run is claimed. Validation here is fixture-only:
//!   tag encode/decode and the mailbox protocol state machine
//!   against a register model.

use alloc::string::String;
use core::fmt::Write as _;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

/// The devicetree compatible of the mailbox node.
pub const COMPATIBLE: &str = "brcm,bcm2835-mbox";
/// The devicetree compatible of the firmware property client node.
pub const FIRMWARE_COMPATIBLE: &str = "raspberrypi,firmware";

/// `ARM_0_MAIL0`: mailbox 0, VideoCore → ARM.
pub const MAIL0_RD: usize = 0x00;
/// `MAIL0_POL`.
pub const MAIL0_POL: usize = 0x10;
/// `MAIL0_STA`.
pub const MAIL0_STA: usize = 0x18;
/// `MAIL0_CNF`.
pub const MAIL0_CNF: usize = 0x1c;
/// `ARM_0_MAIL1` + 0: mailbox 1 write, ARM → VideoCore.
pub const MAIL1_WRT: usize = 0x20;
/// `MAIL1_STA`.
pub const MAIL1_STA: usize = 0x38;
/// The binding's `reg` size (`<0x7e00b880 0x40>`); the probe
/// refuses a smaller window rather than mapping past it.
pub const REG_WINDOW: u64 = 0x40;

/// `ARM_MS_FULL`: the mailbox FIFO is full.
pub const STATUS_FULL: u32 = 1 << 31;
/// `ARM_MS_EMPTY`: the mailbox FIFO is empty.
pub const STATUS_EMPTY: u32 = 1 << 30;
/// `ARM_MC_IHAVEDATAIRQEN`: interrupt on data reception.
pub const CONFIG_IRQ_ENABLE: u32 = 1 << 0;

/// `MBOX_CHAN_PROPERTY`: the firmware property channel. The low
/// four bits of a mailbox message are the channel; the upper 28
/// are the payload (a 16-byte-aligned buffer bus address).
pub const CHANNEL_PROPERTY: u32 = 8;
/// Channel field mask (`MBOX_CHAN`).
pub const CHANNEL_MASK: u32 = 0xf;

/// `RPI_FIRMWARE_STATUS_REQUEST`: buffer code on submit.
pub const STATUS_REQUEST: u32 = 0;
/// `RPI_FIRMWARE_STATUS_SUCCESS`: buffer code on success.
pub const STATUS_SUCCESS: u32 = 0x8000_0000;
/// `RPI_FIRMWARE_STATUS_ERROR`: buffer code on failure.
pub const STATUS_ERROR: u32 = 0x8000_0001;
/// `RPI_FIRMWARE_PROPERTY_END`: the terminating tag id.
pub const TAG_END: u32 = 0;
/// Response bit in a tag's `req_resp_size` on return, with the
/// response length in the remaining bits (U-Boot's
/// `BCM2835_MBOX_TAG_VAL_LEN_RESPONSE` and the firmware wiki).
/// Note the Linux header comment says "the low bit set" for this
/// field; the two sources disagree, the bit-31 form is what the
/// wiki documents and what other clients check, and hardware
/// validation is still owed — the decoder accepts only bit 31.
pub const TAG_RESPONSE_BIT: u32 = 0x8000_0000;

/// Property tag ids (`enum rpi_firmware_property_tag`), only the
/// framebuffer + clock-rate set this slice encodes/decodes.
pub mod tag {
    /// `RPI_FIRMWARE_GET_CLOCK_RATE`.
    pub const GET_CLOCK_RATE: u32 = 0x0003_0002;
    /// `RPI_FIRMWARE_SET_CLOCK_RATE`.
    pub const SET_CLOCK_RATE: u32 = 0x0003_8002;
    /// `RPI_FIRMWARE_FRAMEBUFFER_ALLOCATE`.
    pub const FRAMEBUFFER_ALLOCATE: u32 = 0x0004_0001;
    /// `RPI_FIRMWARE_FRAMEBUFFER_GET_PHYSICAL_WIDTH_HEIGHT`.
    pub const FRAMEBUFFER_GET_PHYSICAL_WIDTH_HEIGHT: u32 = 0x0004_0003;
    /// `RPI_FIRMWARE_FRAMEBUFFER_GET_VIRTUAL_WIDTH_HEIGHT`.
    pub const FRAMEBUFFER_GET_VIRTUAL_WIDTH_HEIGHT: u32 = 0x0004_0004;
    /// `RPI_FIRMWARE_FRAMEBUFFER_GET_DEPTH`.
    pub const FRAMEBUFFER_GET_DEPTH: u32 = 0x0004_0005;
    /// `RPI_FIRMWARE_FRAMEBUFFER_GET_PITCH`.
    pub const FRAMEBUFFER_GET_PITCH: u32 = 0x0004_0008;
    /// `RPI_FIRMWARE_FRAMEBUFFER_RELEASE`.
    pub const FRAMEBUFFER_RELEASE: u32 = 0x0004_8001;
    /// `RPI_FIRMWARE_FRAMEBUFFER_SET_PHYSICAL_WIDTH_HEIGHT`.
    pub const FRAMEBUFFER_SET_PHYSICAL_WIDTH_HEIGHT: u32 = 0x0004_8003;
    /// `RPI_FIRMWARE_FRAMEBUFFER_SET_VIRTUAL_WIDTH_HEIGHT`.
    pub const FRAMEBUFFER_SET_VIRTUAL_WIDTH_HEIGHT: u32 = 0x0004_8004;
    /// `RPI_FIRMWARE_FRAMEBUFFER_SET_DEPTH`.
    pub const FRAMEBUFFER_SET_DEPTH: u32 = 0x0004_8005;
}

/// Firmware clock ids (`enum rpi_firmware_clk_id` in
/// clk-raspberrypi.c, sequential from `EMMC = 1`). Ids past
/// `PixelBvb` are not modelled: newer Linux adds a `VEC` id after
/// it, and this slice does not guess at ids it cannot ground in
/// the enum it mirrored.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ClockId {
    /// `RPI_FIRMWARE_EMMC_CLK_ID`.
    Emmc = 1,
    /// `RPI_FIRMWARE_UART_CLK_ID`. Rate unresolved (48 vs 54 MHz);
    /// query it, never hardcode it.
    Uart = 2,
    /// `RPI_FIRMWARE_ARM_CLK_ID`.
    Arm = 3,
    /// `RPI_FIRMWARE_CORE_CLK_ID`.
    Core = 4,
    /// `RPI_FIRMWARE_V3D_CLK_ID`.
    V3d = 5,
    /// `RPI_FIRMWARE_H264_CLK_ID`.
    H264 = 6,
    /// `RPI_FIRMWARE_ISP_CLK_ID`.
    Isp = 7,
    /// `RPI_FIRMWARE_SDRAM_CLK_ID`.
    Sdram = 8,
    /// `RPI_FIRMWARE_PIXEL_CLK_ID`.
    Pixel = 9,
    /// `RPI_FIRMWARE_PWM_CLK_ID`.
    Pwm = 10,
    /// `RPI_FIRMWARE_HEVC_CLK_ID`.
    Hevc = 11,
    /// `RPI_FIRMWARE_EMMC2_CLK_ID` (the Pi 4 SD-card clock).
    Emmc2 = 12,
    /// `RPI_FIRMWARE_M2MC_CLK_ID`.
    M2mc = 13,
    /// `RPI_FIRMWARE_PIXEL_BVB_CLK_ID`.
    PixelBvb = 14,
}

impl ClockId {
    /// The wire value.
    pub const fn raw(self) -> u32 {
        self as u32
    }

    /// Decode a wire value; `None` outside the modelled set.
    pub fn from_raw(raw: u32) -> Option<Self> {
        Some(match raw {
            1 => Self::Emmc,
            2 => Self::Uart,
            3 => Self::Arm,
            4 => Self::Core,
            5 => Self::V3d,
            6 => Self::H264,
            7 => Self::Isp,
            8 => Self::Sdram,
            9 => Self::Pixel,
            10 => Self::Pwm,
            11 => Self::Hevc,
            12 => Self::Emmc2,
            13 => Self::M2mc,
            14 => Self::PixelBvb,
            _ => return None,
        })
    }
}

/// Why a mailbox or property operation failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// No mailbox bound (no enabled DT node, or probe declined).
    NotBound,
    /// A transaction is already outstanding; drain it first.
    Busy,
    /// The write FIFO stayed full for the whole poll budget.
    TxFull,
    /// No matching reply arrived within the poll budget. The
    /// transaction is still outstanding: the reply may yet land,
    /// so the caller must [`Mailbox::drain`] before reusing.
    Timeout,
    /// The bus address is not 16-byte aligned, so its low bits
    /// would collide with the channel field.
    MisalignedBusAddress(u32),
    /// The caller's word buffer cannot hold the tag list.
    BufferTooSmall,
    /// The buffer's size field disagrees with the slice, is not
    /// word-aligned, or a tag runs past the end of the buffer.
    MalformedBuffer,
    /// The buffer code is still `STATUS_REQUEST`: the firmware
    /// has not processed this buffer (or never saw it).
    NotProcessed,
    /// The firmware answered `STATUS_ERROR`.
    FirmwareError,
    /// A tag's `req_resp_size` lacks the response bit, or its
    /// response length exceeds the value buffer.
    MalformedTag(u32),
    /// The expected tag is absent from the response.
    TagAbsent(u32),
    /// The tag answered with fewer value words than its layout.
    ShortResponse(u32),
    /// The tag answered for a different clock id than requested.
    ClockMismatch {
        /// The id the caller asked about.
        want: u32,
        /// The id the firmware answered for.
        got: u32,
    },
    /// Framebuffer allocate answered a zero base or size.
    FramebufferNotAllocated,
}

/// Encode a mailbox message (`MBOX_MSG`): payload in the upper
/// 28 bits, channel in the low four. The payload must already be
/// 16-byte aligned; masking it here would silently point the
/// firmware at the wrong buffer, so misalignment is an error.
pub fn encode_message(channel: u32, bus_addr: u32) -> Result<u32, Error> {
    if bus_addr & CHANNEL_MASK != 0 {
        return Err(Error::MisalignedBusAddress(bus_addr));
    }
    Ok((bus_addr & !CHANNEL_MASK) | (channel & CHANNEL_MASK))
}

/// Split a mailbox message into `(channel, payload)`.
pub fn decode_message(msg: u32) -> (u32, u32) {
    (msg & CHANNEL_MASK, msg & !CHANNEL_MASK)
}

/// 32-bit register access to the mailbox window (MMIO in
/// production, a register model in the smokes).
pub trait MboxIo: Send + Sync {
    /// `readl(base + off)`.
    fn read32(&self, off: usize) -> u32;
    /// `writel(val, base + off)`.
    fn write32(&self, off: usize, val: u32);
}

/// The ioremapped window.
struct Mmio {
    va: usize,
}

impl MboxIo for Mmio {
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: `va` maps the node's whole `reg` window as Device
        // memory for the kernel's lifetime; every offset used is
        // inside the binding's 0x40 window and 4-byte aligned.
        unsafe { core::ptr::read_volatile((self.va + off) as *const u32) }
    }

    fn write32(&self, off: usize, val: u32) {
        // SAFETY: as in `read32`.
        unsafe { core::ptr::write_volatile((self.va + off) as *mut u32, val) }
    }
}

/// The protocol state: at most one property transaction is
/// outstanding, as in Linux (the firmware client serialises on a
/// transaction lock and waits for the one reply).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// No transaction outstanding.
    Idle,
    /// A message was written and its reply has not been consumed.
    /// `bus_addr` is the payload the reply must echo.
    Awaiting {
        /// The buffer bus address sent, channel bits excluded.
        bus_addr: u32,
    },
}

/// The mailbox transport over one register window.
pub struct Mailbox<T> {
    io: T,
    state: State,
    /// Replies discarded while awaiting (wrong channel or wrong
    /// payload). Linux forwards every reply to its sole client;
    /// here a stray is counted and dropped so it cannot complete
    /// the wrong transaction.
    strays: u32,
}

impl<T> core::fmt::Debug for Mailbox<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mailbox")
            .field("state", &self.state)
            .field("strays", &self.strays)
            .finish_non_exhaustive()
    }
}

impl<T: MboxIo> Mailbox<T> {
    /// A mailbox over `io`, idle. Does not touch the hardware:
    /// enabling the receive interrupt is
    /// [`Mailbox::set_irq_enable`], and the probe leaves it off.
    pub fn new(io: T) -> Self {
        Self {
            io,
            state: State::Idle,
            strays: 0,
        }
    }

    /// The current protocol state.
    pub fn state(&self) -> State {
        self.state
    }

    /// Replies discarded as strays so far.
    pub fn strays(&self) -> u32 {
        self.strays
    }

    /// The underlying register access (fixture models read their
    /// logs back through this).
    pub fn io(&self) -> &T {
        &self.io
    }

    /// `bcm2835_startup` / `bcm2835_shutdown`: write the config
    /// register's data-received interrupt enable.
    pub fn set_irq_enable(&self, enable: bool) {
        self.io
            .write32(MAIL0_CNF, if enable { CONFIG_IRQ_ENABLE } else { 0 });
    }

    /// One send attempt: `Ok(true)` once written, `Ok(false)`
    /// while the write FIFO is full (state stays [`State::Idle`],
    /// retry is safe). Linux's `bcm2835_send_data` writes without
    /// checking fullness and lets the mailbox framework pace it;
    /// a polling caller has no framework, so fullness is reported
    /// instead of dropping the message into a full FIFO.
    pub fn try_send(&mut self, bus_addr: u32) -> Result<bool, Error> {
        if self.state != State::Idle {
            return Err(Error::Busy);
        }
        let msg = encode_message(CHANNEL_PROPERTY, bus_addr)?;
        if self.io.read32(MAIL1_STA) & STATUS_FULL != 0 {
            return Ok(false);
        }
        self.io.write32(MAIL1_WRT, msg);
        self.state = State::Awaiting { bus_addr };
        Ok(true)
    }

    /// One receive attempt: `Ok(Some(payload))` when the matching
    /// reply is consumed (state returns to [`State::Idle`]),
    /// `Ok(None)` while the read FIFO is empty or only strays
    /// arrived. A stray (wrong channel, or a payload that is not
    /// the outstanding buffer) is discarded and counted; the
    /// transaction stays outstanding.
    pub fn try_recv(&mut self) -> Result<Option<u32>, Error> {
        let State::Awaiting { bus_addr } = self.state else {
            return Err(Error::Busy);
        };
        if self.io.read32(MAIL0_STA) & STATUS_EMPTY != 0 {
            return Ok(None);
        }
        let msg = self.io.read32(MAIL0_RD);
        let (channel, payload) = decode_message(msg);
        if channel != CHANNEL_PROPERTY || payload != bus_addr {
            self.strays = self.strays.wrapping_add(1);
            return Ok(None);
        }
        self.state = State::Idle;
        Ok(Some(payload))
    }

    /// Discard replies until the outstanding transaction's reply
    /// is consumed or the poll budget runs out; returns to
    /// [`State::Idle`] only on consumption. This is the recovery
    /// path after [`Error::Timeout`]: the firmware may still
    /// answer, and reusing the mailbox without draining would let
    /// that late reply complete the next transaction.
    pub fn drain(&mut self, max_polls: u32) -> Result<(), Error> {
        if self.state == State::Idle {
            return Ok(());
        }
        for _ in 0..max_polls {
            if self.try_recv()?.is_some() {
                return Ok(());
            }
        }
        Err(Error::Timeout)
    }

    /// Send one property buffer and poll for its reply, at most
    /// `max_polls` status reads per phase. The budget is the
    /// caller's: this module invents no timeout, because the
    /// right bound depends on the caller's context (early boot
    /// spin vs a schedulable consumer) and no in-tree consumer
    /// exists yet to ground one. On [`Error::Timeout`] the
    /// transaction remains outstanding; see [`Mailbox::drain`].
    pub fn transact(&mut self, bus_addr: u32, max_polls: u32) -> Result<u32, Error> {
        let mut sent = false;
        for _ in 0..max_polls {
            if self.try_send(bus_addr)? {
                sent = true;
                break;
            }
        }
        if !sent {
            return Err(Error::TxFull);
        }
        for _ in 0..max_polls {
            if let Some(payload) = self.try_recv()? {
                return Ok(payload);
            }
        }
        Err(Error::Timeout)
    }
}

/// Builder for a property tag buffer over a caller-owned word
/// slice: `[size, code, tags..., end]`, the layout
/// `rpi_firmware_property_list` submits. The slice must be the
/// CPU view of the same memory whose bus address is sent; keeping
/// the two in agreement (and the memory coherent with the
/// VideoCore) is the caller's contract, as no coherent allocator
/// exists yet.
pub struct PropertyBuffer<'a> {
    words: &'a mut [u32],
    /// Next free word; starts past the two header words.
    next: usize,
}

impl<'a> core::fmt::Debug for PropertyBuffer<'a> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PropertyBuffer")
            .field("capacity_words", &self.words.len())
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

impl<'a> PropertyBuffer<'a> {
    /// Start a request buffer: header size is patched in by
    /// [`PropertyBuffer::finish`], code is `STATUS_REQUEST`.
    pub fn new(words: &'a mut [u32]) -> Result<Self, Error> {
        if words.len() < 3 {
            return Err(Error::BufferTooSmall);
        }
        words[0] = 0;
        words[1] = STATUS_REQUEST;
        Ok(Self { words, next: 2 })
    }

    /// Append one tag: header (`tag`, value-buffer size,
    /// request length) plus the value buffer, sized to hold the
    /// larger of request and response as the firmware writes the
    /// response in place. `req_resp_size` carries the request
    /// length on submit (Linux's single-tag helper writes 0; the
    /// header comment documents the request length, and U-Boot
    /// writes it — the firmware is documented not to use it).
    pub fn push_tag(
        &mut self,
        tag_id: u32,
        request: &[u32],
        response_words: usize,
    ) -> Result<(), Error> {
        let value_words = request.len().max(response_words);
        let total = 3usize
            .checked_add(value_words)
            .ok_or(Error::BufferTooSmall)?;
        // Keep room for the end tag.
        if self.next + total + 1 > self.words.len() {
            return Err(Error::BufferTooSmall);
        }
        let at = self.next;
        self.words[at] = tag_id;
        self.words[at + 1] = (value_words * 4) as u32;
        self.words[at + 2] = (request.len() * 4) as u32;
        for i in 0..value_words {
            self.words[at + 3 + i] = request.get(i).copied().unwrap_or(0);
        }
        self.next += total;
        Ok(())
    }

    /// `GET_CLOCK_RATE`: request `[clock id]`, response
    /// `[clock id, rate Hz]`.
    pub fn get_clock_rate(&mut self, clock: ClockId) -> Result<(), Error> {
        self.push_tag(tag::GET_CLOCK_RATE, &[clock.raw()], 2)
    }

    /// `SET_CLOCK_RATE`: request `[clock id, rate Hz, skip
    /// turbo]`, response `[clock id, rate Hz]` — the rate the
    /// firmware actually set, which may differ from the request.
    /// Linux's clock driver always passes skip-turbo set (turbo
    /// would move several clocks at once); the caller chooses
    /// here, nothing is defaulted silently.
    pub fn set_clock_rate(
        &mut self,
        clock: ClockId,
        rate_hz: u32,
        skip_turbo: bool,
    ) -> Result<(), Error> {
        self.push_tag(
            tag::SET_CLOCK_RATE,
            &[clock.raw(), rate_hz, u32::from(skip_turbo)],
            2,
        )
    }

    /// `FRAMEBUFFER_ALLOCATE`: request `[alignment bytes]`,
    /// response `[base bus address, size bytes]`. Mode tags
    /// (physical/virtual size, depth) go in the same buffer
    /// before this one, as bare-metal clients do; the firmware
    /// applies tags in order.
    pub fn framebuffer_allocate(&mut self, alignment: u32) -> Result<(), Error> {
        self.push_tag(tag::FRAMEBUFFER_ALLOCATE, &[alignment], 2)
    }

    /// `FRAMEBUFFER_RELEASE`: no request or response values.
    pub fn framebuffer_release(&mut self) -> Result<(), Error> {
        self.push_tag(tag::FRAMEBUFFER_RELEASE, &[], 0)
    }

    /// `FRAMEBUFFER_SET_PHYSICAL_WIDTH_HEIGHT`: `[width, height]`
    /// in, the size the firmware accepted out.
    pub fn framebuffer_set_physical(&mut self, width: u32, height: u32) -> Result<(), Error> {
        self.push_tag(
            tag::FRAMEBUFFER_SET_PHYSICAL_WIDTH_HEIGHT,
            &[width, height],
            2,
        )
    }

    /// `FRAMEBUFFER_SET_VIRTUAL_WIDTH_HEIGHT`.
    pub fn framebuffer_set_virtual(&mut self, width: u32, height: u32) -> Result<(), Error> {
        self.push_tag(
            tag::FRAMEBUFFER_SET_VIRTUAL_WIDTH_HEIGHT,
            &[width, height],
            2,
        )
    }

    /// `FRAMEBUFFER_SET_DEPTH`: `[bits per pixel]` in and out.
    pub fn framebuffer_set_depth(&mut self, depth: u32) -> Result<(), Error> {
        self.push_tag(tag::FRAMEBUFFER_SET_DEPTH, &[depth], 1)
    }

    /// `FRAMEBUFFER_GET_PITCH`: response `[bytes per line]`.
    pub fn framebuffer_get_pitch(&mut self) -> Result<(), Error> {
        self.push_tag(tag::FRAMEBUFFER_GET_PITCH, &[], 1)
    }

    /// `FRAMEBUFFER_GET_PHYSICAL_WIDTH_HEIGHT`: response
    /// `[width, height]`.
    pub fn framebuffer_get_physical(&mut self) -> Result<(), Error> {
        self.push_tag(tag::FRAMEBUFFER_GET_PHYSICAL_WIDTH_HEIGHT, &[], 2)
    }

    /// Terminate the tag list and patch the header size. Returns
    /// the buffer length in words, end tag included; words past
    /// it in the caller's slice are not part of the message.
    pub fn finish(self) -> usize {
        self.words[self.next] = TAG_END;
        let words = self.next + 1;
        self.words[0] = (words * 4) as u32;
        words
    }
}

/// One decoded response tag.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TagView<'a> {
    /// The tag id.
    pub tag: u32,
    /// The value buffer words (capacity, not response length).
    pub value: &'a [u32],
    /// Response length in bytes, from `req_resp_size` with the
    /// response bit stripped.
    pub response_bytes: u32,
}

/// Validate a completed property buffer and iterate its tags.
/// Checks the header size against the slice, the buffer code,
/// and each tag's bounds and response bit; a buffer the firmware
/// has not processed, errored on, or truncated is an error, not
/// a partial parse.
pub fn parse_response(words: &[u32]) -> Result<TagIter<'_>, Error> {
    if words.len() < 3 {
        return Err(Error::MalformedBuffer);
    }
    let size = words[0] as usize;
    if size % 4 != 0 || size / 4 > words.len() || size / 4 < 3 {
        return Err(Error::MalformedBuffer);
    }
    match words[1] {
        STATUS_SUCCESS => {}
        STATUS_ERROR => return Err(Error::FirmwareError),
        STATUS_REQUEST => return Err(Error::NotProcessed),
        _ => return Err(Error::MalformedBuffer),
    }
    Ok(TagIter {
        words: &words[..size / 4],
        next: 2,
    })
}

/// Iterator over a validated response's tags; yields each tag or
/// the first malformation, then stops.
#[derive(Debug)]
pub struct TagIter<'a> {
    words: &'a [u32],
    next: usize,
}

impl<'a> Iterator for TagIter<'a> {
    type Item = Result<TagView<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let at = self.next;
        if at >= self.words.len() {
            // Ran off the end without an end tag.
            self.next = self.words.len();
            return Some(Err(Error::MalformedBuffer));
        }
        let tag_id = self.words[at];
        if tag_id == TAG_END {
            self.next = self.words.len();
            return None;
        }
        if at + 3 > self.words.len() {
            self.next = self.words.len();
            return Some(Err(Error::MalformedBuffer));
        }
        let buf_size = self.words[at + 1] as usize;
        let req_resp = self.words[at + 2];
        if buf_size % 4 != 0 || at + 3 + buf_size / 4 > self.words.len() {
            self.next = self.words.len();
            return Some(Err(Error::MalformedTag(tag_id)));
        }
        if req_resp & TAG_RESPONSE_BIT == 0 {
            self.next = self.words.len();
            return Some(Err(Error::MalformedTag(tag_id)));
        }
        let response_bytes = req_resp & !TAG_RESPONSE_BIT;
        if response_bytes as usize > buf_size || response_bytes % 4 != 0 {
            self.next = self.words.len();
            return Some(Err(Error::MalformedTag(tag_id)));
        }
        let value = &self.words[at + 3..at + 3 + buf_size / 4];
        self.next = at + 3 + buf_size / 4;
        Some(Ok(TagView {
            tag: tag_id,
            value,
            response_bytes,
        }))
    }
}

/// Find one tag in a completed response buffer.
pub fn find_tag<'a>(words: &'a [u32], tag_id: u32) -> Result<TagView<'a>, Error> {
    for view in parse_response(words)? {
        let view = view?;
        if view.tag == tag_id {
            return Ok(view);
        }
    }
    Err(Error::TagAbsent(tag_id))
}

fn value_words<'a>(view: &TagView<'a>, want: usize) -> Result<&'a [u32], Error> {
    if view.value.len() < want || (view.response_bytes as usize) < want * 4 {
        return Err(Error::ShortResponse(view.tag));
    }
    Ok(&view.value[..want])
}

/// Decode a `GET_CLOCK_RATE` / `SET_CLOCK_RATE` response: the
/// rate in Hz the firmware reports for `clock`. An answer for a
/// different clock id is refused rather than misattributed.
pub fn decode_clock_rate(words: &[u32], tag_id: u32, clock: ClockId) -> Result<u32, Error> {
    let view = find_tag(words, tag_id)?;
    let value = value_words(&view, 2)?;
    if value[0] != clock.raw() {
        return Err(Error::ClockMismatch {
            want: clock.raw(),
            got: value[0],
        });
    }
    Ok(value[1])
}

/// A framebuffer the firmware allocated. `bus_addr` is the
/// VideoCore bus address exactly as returned — converting it to
/// a CPU physical address is the consumer's unresolved problem
/// (see the module notes), so it is never rebased here.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FramebufferAlloc {
    /// Framebuffer base, as a bus address.
    pub bus_addr: u32,
    /// Framebuffer size in bytes.
    pub size: u32,
}

/// Decode a `FRAMEBUFFER_ALLOCATE` response.
pub fn decode_framebuffer_allocate(words: &[u32]) -> Result<FramebufferAlloc, Error> {
    let view = find_tag(words, tag::FRAMEBUFFER_ALLOCATE)?;
    let value = value_words(&view, 2)?;
    if value[0] == 0 || value[1] == 0 {
        return Err(Error::FramebufferNotAllocated);
    }
    Ok(FramebufferAlloc {
        bus_addr: value[0],
        size: value[1],
    })
}

/// Decode a width/height response (`GET`/`SET` physical or
/// virtual; the caller names which tag it sent).
pub fn decode_dimensions(words: &[u32], tag_id: u32) -> Result<(u32, u32), Error> {
    let view = find_tag(words, tag_id)?;
    let value = value_words(&view, 2)?;
    Ok((value[0], value[1]))
}

/// Decode a one-word response (`GET_PITCH`, `GET_DEPTH`,
/// `SET_DEPTH`).
pub fn decode_word(words: &[u32], tag_id: u32) -> Result<u32, Error> {
    let view = find_tag(words, tag_id)?;
    Ok(value_words(&view, 1)?[0])
}

/// One parsed DT mailbox node, `reg` translated to a CPU
/// physical address through ancestor `ranges` (Pi 4:
/// `mailbox@7e00b880` under `/soc` → `0xfe00b880`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtMailbox {
    /// Full node path, e.g. `/soc/mailbox@7e00b880`.
    pub path: String,
    /// Translated register base.
    pub reg: u64,
    /// Register window size.
    pub reg_size: u64,
    /// Raw `interrupts` specifier cells (Pi 4 GIC form
    /// `<0 33 4>`; recorded, not bound — transactions poll).
    pub interrupts: [u32; 3],
    /// How many of `interrupts` are present.
    pub interrupt_cells: usize,
    /// Whether an enabled `raspberrypi,firmware` node links back
    /// to this mailbox via `mboxes`. The mailbox is usable
    /// without it; the link is what makes the property client
    /// the node's owner in Linux.
    pub firmware_linked: bool,
}

/// Why DT discovery declined.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    /// No enabled `brcm,bcm2835-mbox` node.
    NotFound,
    /// `reg` missing, untranslatable, or smaller than the
    /// binding's window.
    BadReg,
    /// `interrupts` missing or not 1–3 cells.
    BadInterrupts,
    /// `#mbox-cells` missing or not 0 (the binding's const: one
    /// channel, no specifier cells).
    BadMboxCells,
}

fn cells_of(value: &[u8]) -> impl Iterator<Item = u32> + '_ {
    value
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

/// Find and parse the enabled mailbox node of `blob`, and whether
/// the firmware node links to it. The first enabled mailbox node
/// wins, as in Linux (one VideoCore mailbox per SoC).
pub fn find_dt(blob: &[u8]) -> Result<DtMailbox, DtError> {
    let mut found: Option<Result<DtMailbox, DtError>> = None;
    let mut mailbox_phandle: Option<u32> = None;
    let mut firmware_mboxes: Option<u32> = None;
    fdt::walk_with_translation(blob, |path, props, cells, translator| {
        if fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let mut is_mailbox = false;
        let mut is_firmware = false;
        let mut reg = None;
        let mut interrupts = None;
        let mut mbox_cells = None;
        let mut phandle = None;
        let mut mboxes = None;
        for (name, value) in props {
            match name {
                "compatible" => {
                    is_mailbox = fdt::compatible_matches(value, COMPATIBLE);
                    is_firmware = fdt::compatible_matches(value, FIRMWARE_COMPATIBLE);
                }
                "reg" => reg = translator.translate_reg(cells, value, 0),
                "interrupts" => interrupts = Some(value),
                "#mbox-cells" => {
                    mbox_cells = value
                        .get(..4)
                        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
                }
                "phandle" | "linux,phandle" => {
                    phandle = value
                        .get(..4)
                        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
                }
                "mboxes" => mboxes = cells_of(value).next(),
                _ => {}
            }
        }
        if is_firmware && firmware_mboxes.is_none() {
            firmware_mboxes = mboxes;
        }
        if !is_mailbox || found.is_some() {
            return;
        }
        mailbox_phandle = phandle;
        let mut full = String::new();
        for i in 0..path.depth() as usize {
            full.push('/');
            full.push_str(path.segment(i).unwrap_or(""));
        }
        found = Some(parse_dt_node(full, reg, interrupts, mbox_cells));
    });
    let mut node = found.ok_or(DtError::NotFound)??;
    node.firmware_linked = match (mailbox_phandle, firmware_mboxes) {
        (Some(phandle), Some(mboxes)) => phandle == mboxes,
        _ => false,
    };
    Ok(node)
}

fn parse_dt_node(
    path: String,
    reg: Option<(u64, u64)>,
    interrupts: Option<&[u8]>,
    mbox_cells: Option<u32>,
) -> Result<DtMailbox, DtError> {
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= REG_WINDOW)
        .ok_or(DtError::BadReg)?;
    let raw = interrupts.ok_or(DtError::BadInterrupts)?;
    if raw.is_empty() || raw.len() % 4 != 0 || raw.len() / 4 > 3 {
        return Err(DtError::BadInterrupts);
    }
    if mbox_cells != Some(0) {
        return Err(DtError::BadMboxCells);
    }
    let mut specifier = [0u32; 3];
    for (slot, cell) in specifier.iter_mut().zip(cells_of(raw)) {
        *slot = cell;
    }
    Ok(DtMailbox {
        path,
        reg,
        reg_size,
        interrupts: specifier,
        interrupt_cells: raw.len() / 4,
        firmware_linked: false,
    })
}

/// The firmware property transaction seam a
/// [`FirmwareClockProvider`] runs over: one clock-rate query or
/// set per call, answered by the VideoCore. The live
/// implementation needs a DMA-coherent property buffer and its
/// bus address (module docs), which do not exist yet, so today
/// this is implemented by fixture transports in tests; the
/// provider logic above it is the production shape.
pub trait FirmwareClockTransport: Send + Sync {
    /// `GET_CLOCK_RATE` for `clock`: the rate in Hz the
    /// firmware reports.
    fn get_clock_rate(&self, clock: ClockId) -> Result<u32, Error>;
    /// `SET_CLOCK_RATE` for `clock`: the rate in Hz the
    /// firmware actually set.
    fn set_clock_rate(&self, clock: ClockId, rate_hz: u32) -> Result<u32, Error>;
}

/// Clock-framework provider over the firmware clock tags
/// (Linux `clk-raspberrypi.c`): the specifier cell is a
/// [`ClockId`], rate query/set are mailbox property
/// transactions, and there is no gate — firmware clocks are
/// always running, so prepare/enable keep the framework
/// defaults. `SET_CLOCK_RATE` always passes skip-turbo, as the
/// Linux driver does (turbo would move several clocks at once).
pub struct FirmwareClockProvider<T: FirmwareClockTransport> {
    transport: T,
}

impl<T: FirmwareClockTransport> FirmwareClockProvider<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    fn clock_id(specifier: &[u32]) -> Result<ClockId, narf_clk::ClockError> {
        specifier
            .first()
            .and_then(|&raw| ClockId::from_raw(raw))
            .ok_or(narf_clk::ClockError::InvalidSpecifier)
    }
}

impl<T: FirmwareClockTransport> core::fmt::Debug for FirmwareClockProvider<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FirmwareClockProvider")
            .finish_non_exhaustive()
    }
}

impl<T: FirmwareClockTransport> narf_clk::ClockProvider for FirmwareClockProvider<T> {
    fn rate(&self, specifier: &[u32]) -> Result<u64, narf_clk::ClockError> {
        let clock = Self::clock_id(specifier)?;
        let rate_hz = self
            .transport
            .get_clock_rate(clock)
            .map_err(|_| narf_clk::ClockError::Hardware)?;
        if rate_hz == 0 {
            return Err(narf_clk::ClockError::RateUnknown);
        }
        Ok(u64::from(rate_hz))
    }

    fn set_rate(&self, specifier: &[u32], rate_hz: u64) -> Result<u64, narf_clk::ClockError> {
        let clock = Self::clock_id(specifier)?;
        let rate_hz = u32::try_from(rate_hz).map_err(|_| narf_clk::ClockError::Unsupported)?;
        let achieved = self
            .transport
            .set_clock_rate(clock, rate_hz)
            .map_err(|_| narf_clk::ClockError::Hardware)?;
        Ok(u64::from(achieved))
    }
}

static BOUND: IrqSafeSpinLock<Option<Mailbox<Mmio>>> = IrqSafeSpinLock::new(None);
static BOUND_DT: IrqSafeSpinLock<Option<DtMailbox>> = IrqSafeSpinLock::new(None);

/// Whether a mailbox is bound.
pub fn bound() -> bool {
    BOUND.lock().is_some()
}

/// The bound node's DT description, once probed.
pub fn dt_info() -> Option<DtMailbox> {
    BOUND_DT.lock().clone()
}

/// Run one property transaction on the bound mailbox.
///
/// # Safety
/// `bus_addr` must be the VideoCore bus address of a live,
/// 16-byte-aligned property buffer (built with
/// [`PropertyBuffer`]) that stays valid and coherent with the
/// VideoCore for the whole call, and no other agent may use that
/// buffer concurrently. This module cannot check any of that:
/// coherent allocation and bus translation do not exist in tree
/// yet (see the module notes), so the caller owns the contract
/// exactly as a DMA caller would.
pub unsafe fn transact_property_bus(bus_addr: u32, max_polls: u32) -> Result<u32, Error> {
    let mut guard = BOUND.lock();
    let mailbox = guard.as_mut().ok_or(Error::NotBound)?;
    mailbox.transact(bus_addr, max_polls)
}

/// Register the DT match. The Stage::Device `probe_all_dt` walk
/// binds the enabled node; on a tree without one (every x86_64
/// boot, QEMU `virt`) nothing binds and [`bound`] stays false.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "bcm2835-mbox",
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
    // 0x40 bytes.
    let region = unsafe {
        narf_memory::ioremap::ioremap(
            node.reg,
            node.reg_size,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    let mailbox = Mailbox::new(Mmio {
        va: region.va() as usize,
    });
    // Polling only: leave the receive interrupt disabled until an
    // IRQ consumer exists, whatever state firmware left it in.
    mailbox.set_irq_enable(false);
    let _ = writeln!(
        narf_console::Writer,
        "  bcm2835-mbox {}: bound at {:#x}, firmware node {}",
        node.path,
        node.reg,
        if node.firmware_linked {
            "linked"
        } else {
            "not linked"
        },
    );
    *BOUND_DT.lock() = Some(node);
    *BOUND.lock() = Some(mailbox);
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "bcm2835_mbox_tests.rs"]
mod tests;
