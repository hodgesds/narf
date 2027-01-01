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
// - drivers/video/fbdev/bcm2708_fb.c (GPL-2.0)
//   Allocation tag sequence mirrored from `bcm2708_fb_set_par`.
//   Original authors: Broadcom
// - drivers/clk/bcm/clk-raspberrypi.c (GPL-2.0-or-later)
//   Firmware clock ids mirrored from `enum rpi_firmware_clk_id`.
//   Original authors: Nicolas Saenz Julienne
// - drivers/pmdomain/bcm/raspberrypi-power.c (GPL-2.0) and
//   include/dt-bindings/power/raspberrypi-power.h (GPL-2.0)
//   Power-domain indices and the old/new interface split.
//   Original authors: Alexander Aring; Eric Anholt
// - drivers/hwmon/raspberrypi-hwmon.c (GPL-2.0+)
//   `GET_THROTTLED` sticky-bit handling.
//   Original authors: Stefan Wahren
// - Documentation/devicetree/bindings/mailbox/brcm,bcm2835-mbox.yaml
//   (GPL-2.0-only OR BSD-2-Clause) and arch/arm/boot/dts/broadcom/
//   bcm283x.dtsi / bcm2711.dtsi (GPL-2.0): node shapes and values
//   mirrored in the fixture tests.
// Modified for NARF. Attribution updated 2026-12-13.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! VideoCore mailbox + firmware property interface
//! (`brcm,bcm2835-mbox` / `raspberrypi,bcm2835-firmware`, Pi 4, #3571).
//!
//! Linux splits this in two: `bcm2835-mailbox.c` is the transport
//! (one mailbox channel; the ARM writes mailbox 1, the VideoCore
//! replies on mailbox 0), and `raspberrypi.c` is the property
//! client (channel 8, a DMA-coherent buffer of concatenated tags
//! whose bus address rides in the upper 28 bits of the message).
//! This module carries both halves in one place, in the shape the
//! consumers need next: framebuffer allocation/mode-set and
//! firmware clock rate query/set. [`allocate_firmware_framebuffer`]
//! is the framebuffer consumer: it asks the firmware for its
//! physical size, then submits Linux `bcm2708_fb.c`'s tag list
//! (set physical/virtual size, set depth 32, set virtual offset
//! 0,0, allocate, get pitch) and translates the returned bus
//! address back to a CPU physical address through `dma-ranges`.
//! The frame crate registers that as the generic (simplefb-shaped)
//! scanout, so the fb console and simpledrm consume it; there is
//! no VC4/HVS/HDMI driver yet (census in the tracker issue). [`FirmwareClockProvider`] is
//! the clock-framework (#1052) provider over those tags: a
//! consumer clock whose specifier is a [`ClockId`] reads and
//! sets its rate through the firmware. The probe registers it
//! live under the `raspberrypi,firmware-clocks` node's phandle
//! when the tree carries that node, the firmware node links to
//! this mailbox, and an ancestor `dma-ranges` describes the
//! VideoCore bus alias for RAM — the three facts the live
//! transport needs, none of them guessed. Without any one of
//! them nothing registers and consumers defer, exactly as
//! before. The same live transport also serves the VL805
//! firmware-load notify (`NOTIFY_XHCI_RESET`, #3565): it is
//! built whenever the firmware node is linked and
//! `dma-ranges` is stated — the clocks node is only needed
//! for the clock provider — and registered as the bus
//! crate's VL805 notifier, so the xHCI probe can trigger
//! the VideoCore firmware reload after the PCIe PERST#
//! pulse dropped it. The property depth also covers firmware
//! clock state and min/max rate, voltage (current/min/max),
//! SoC temperature and its firmware maximum, the throttled /
//! undervoltage word, and power-domain state (new
//! `GET/SET_DOMAIN_STATE` plus the old `GET/SET_POWER_STATE`
//! ids Linux still uses for USB/V3D on old firmware), with
//! live-transport accessors for each. No consumer is wired to
//! the setters yet: there is no genpd/power-domain framework
//! to claim `raspberrypi,bcm2835-power`, and no hwmon device
//! is registered for the voltage/throttled readings — the
//! tags are ready for those consumers, not a substitute.
//! CPRMAN consumers are unaffected either way: the
//! firmware clocks are a second provider (ARM/core/V3D/…),
//! not a substitute for the CPRMAN generators.
//! The SDHCI DT probe deliberately does not depend on this
//! (firmware leaves the EMMC2 clock running; divider from
//! CAPABILITIES), and the PL011 console keeps the firmware's line
//! settings, so nothing at boot blocks on a mailbox transaction.
//!
//! What this slice does not do, by design — each item is a real
//! gap, not a silent assumption:
//! - Bus-address translation beyond `dma-ranges`. The live
//!   transport allocates its property buffer with
//!   `narf_io::alloc_coherent_masked` (masked to the
//!   `dma-ranges` window, so the buffer lands in RAM the
//!   VideoCore can reach — the lower 1 GiB on the Pi 4) and
//!   translates its physical address through the tree's
//!   `dma-ranges` (`<0xc0000000 0x0 0x00000000 0x40000000>` on
//!   BCM2711: bus = phys + 0xc000_0000). No `dma-ranges`, no
//!   live registration: the alias is never invented. The
//!   buddy allocation is write-back, so the transport syncs
//!   for the device before submitting and for the CPU after
//!   the reply (`DmaBuffer::sync_for_device`/`sync_for_cpu`),
//!   where Linux's `dma_alloc_coherent` mapping is
//!   non-cacheable and needs neither. The framebuffer bus
//!   address the firmware returns is translated back through
//!   the same windows ([`DmaRange::to_cpu`]) and geometry-
//!   checked before any consumer maps it; a base or end
//!   outside the alias window is refused.
//! - Interrupts. The DT `interrupts` specifier is parsed and
//!   recorded, not bound; transactions poll with a caller-supplied
//!   budget (no invented timeout). [`Mailbox::set_irq_enable`]
//!   exposes the config bit Linux's startup/shutdown write, but
//!   the probe does not enable it until an IRQ consumer exists.
//! - The UART clock rate. Whether Pi 4 UARTCLK is 48 MHz or
//!   54 MHz stays unresolved: nothing here hardcodes either
//!   value. [`ClockId::Uart`] through the live
//!   [`FirmwareClockProvider`] (`GET_CLOCK_RATE`) asks the
//!   firmware instead of guessing, and the CPRMAN provider
//!   reads the programmed divider back; the first hardware
//!   run should check the two answers agree.
//! - Clock state (`SET_CLOCK_STATE` prepare/unprepare).
//!   Current Linux turns firmware clocks on/off in
//!   prepare/unprepare and marks the ones that must never go
//!   off critical; which ids are critical on the Pi 4 is a
//!   hardware question this lane cannot answer, so prepare
//!   stays a no-op (pre-2025 Linux behaviour, clocks left as
//!   firmware set them) rather than risk gating the core or
//!   UART clock off under a consumer.
//! - Tags beyond the set above (board serial/MAC, turbo,
//!   EDID, OTP, cursor). The tag buffer builder/parser is
//!   generic, so they are additions, not redesigns, when a
//!   consumer lands. `SET_VOLTAGE` is deliberately not
//!   exposed: raising a rail is a cpufreq/regulator policy
//!   decision, and no such consumer exists yet.
//! - QEMU `raspi4b` boot. The aarch64 `+lse` baseline stops the
//!   Cortex-A72 (ARMv8.0) before any of this runs; that decision
//!   is the tracker's (#3565 item 13), not this module's, and no
//!   local QEMU run is claimed. Validation here is fixture-only:
//!   tag encode/decode and the mailbox protocol state machine
//!   against a register model.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::device_lock::DeviceLock;

/// The devicetree compatible of the mailbox node.
pub const COMPATIBLE: &str = "brcm,bcm2835-mbox";
/// The devicetree compatible of the firmware property client
/// node (Linux `rpi_firmware_of_match` in
/// `drivers/firmware/raspberrypi.c`; the Pi 4 tree's
/// `firmware` node in `bcm2835-rpi.dtsi`).
pub const FIRMWARE_COMPATIBLE: &str = "raspberrypi,bcm2835-firmware";
/// The pre-rename spelling some trees still carry; accepted
/// alongside [`FIRMWARE_COMPATIBLE`] so a tree using either
/// links the property client.
pub const FIRMWARE_COMPATIBLE_LEGACY: &str = "raspberrypi,firmware";
/// The devicetree compatible of the firmware-clocks provider
/// node (a child of the firmware node in Linux's
/// `bcm2835-rpi-common.dtsi`): consumers name its phandle in
/// `clocks`, with a [`ClockId`] as the specifier cell.
pub const FIRMWARE_CLOCKS_COMPATIBLE: &str = "raspberrypi,firmware-clocks";
/// The devicetree compatible of the power-domain provider
/// node (Linux `bcm2835-rpi.dtsi`: `power { compatible =
/// "raspberrypi,bcm2835-power"; firmware = <&firmware>;
/// #power-domain-cells = <1>; }`). Named, not claimed: no
/// genpd framework exists to register the domains with, so
/// the probe does not bind this node (module docs).
pub const POWER_COMPATIBLE: &str = "raspberrypi,bcm2835-power";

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
/// set this slice encodes/decodes.
pub mod tag {
    /// `RPI_FIRMWARE_GET_POWER_STATE` (old interface).
    pub const GET_POWER_STATE: u32 = 0x0002_0001;
    /// `RPI_FIRMWARE_SET_POWER_STATE` (old interface).
    pub const SET_POWER_STATE: u32 = 0x0002_8001;
    /// `RPI_FIRMWARE_GET_CLOCK_STATE`.
    pub const GET_CLOCK_STATE: u32 = 0x0003_0001;
    /// `RPI_FIRMWARE_GET_CLOCK_RATE`.
    pub const GET_CLOCK_RATE: u32 = 0x0003_0002;
    /// `RPI_FIRMWARE_GET_VOLTAGE`.
    pub const GET_VOLTAGE: u32 = 0x0003_0003;
    /// `RPI_FIRMWARE_GET_MAX_CLOCK_RATE`.
    pub const GET_MAX_CLOCK_RATE: u32 = 0x0003_0004;
    /// `RPI_FIRMWARE_GET_MAX_VOLTAGE`.
    pub const GET_MAX_VOLTAGE: u32 = 0x0003_0005;
    /// `RPI_FIRMWARE_GET_TEMPERATURE`.
    pub const GET_TEMPERATURE: u32 = 0x0003_0006;
    /// `RPI_FIRMWARE_GET_MIN_CLOCK_RATE`.
    pub const GET_MIN_CLOCK_RATE: u32 = 0x0003_0007;
    /// `RPI_FIRMWARE_GET_MIN_VOLTAGE`.
    pub const GET_MIN_VOLTAGE: u32 = 0x0003_0008;
    /// `RPI_FIRMWARE_GET_MAX_TEMPERATURE`.
    pub const GET_MAX_TEMPERATURE: u32 = 0x0003_000a;
    /// `RPI_FIRMWARE_GET_DOMAIN_STATE` (new interface).
    pub const GET_DOMAIN_STATE: u32 = 0x0003_0030;
    /// `RPI_FIRMWARE_GET_THROTTLED`.
    pub const GET_THROTTLED: u32 = 0x0003_0046;
    /// `RPI_FIRMWARE_SET_CLOCK_STATE`.
    pub const SET_CLOCK_STATE: u32 = 0x0003_8001;
    /// `RPI_FIRMWARE_SET_CLOCK_RATE`.
    pub const SET_CLOCK_RATE: u32 = 0x0003_8002;
    /// `RPI_FIRMWARE_SET_DOMAIN_STATE` (new interface).
    pub const SET_DOMAIN_STATE: u32 = 0x0003_8030;
    /// `RPI_FIRMWARE_NOTIFY_XHCI_RESET`: tell the VideoCore
    /// the VL805 was just reset so it reloads its firmware
    /// (boards without a firmware EEPROM).
    pub const NOTIFY_XHCI_RESET: u32 = 0x0003_0058;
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
    /// `RPI_FIRMWARE_FRAMEBUFFER_SET_VIRTUAL_OFFSET`.
    pub const FRAMEBUFFER_SET_VIRTUAL_OFFSET: u32 = 0x0004_8009;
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

/// Firmware voltage ids (`enum rpi_firmware_volt_id` in
/// raspberrypi-firmware.h). Note the order: SDRAM_P (3)
/// precedes SDRAM_I (4), unlike the hwmon channel order
/// Linux exposes them in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum VoltageId {
    /// `RPI_FIRMWARE_VOLT_ID_CORE`.
    Core = 1,
    /// `RPI_FIRMWARE_VOLT_ID_SDRAM_C` (SDRAM controller).
    SdramC = 2,
    /// `RPI_FIRMWARE_VOLT_ID_SDRAM_P` (SDRAM PHY).
    SdramP = 3,
    /// `RPI_FIRMWARE_VOLT_ID_SDRAM_I` (SDRAM I/O).
    SdramI = 4,
}

impl VoltageId {
    /// The wire value.
    pub const fn raw(self) -> u32 {
        self as u32
    }

    /// Decode a wire value; `None` outside the modelled set.
    pub fn from_raw(raw: u32) -> Option<Self> {
        Some(match raw {
            1 => Self::Core,
            2 => Self::SdramC,
            3 => Self::SdramP,
            4 => Self::SdramI,
            _ => return None,
        })
    }
}

/// Power domains, by their devicetree index
/// (`include/dt-bindings/power/raspberrypi-power.h`:
/// `RPI_POWER_DOMAIN_*`, count 23). The DT index is the
/// firmware's domain index minus one (Linux
/// `rpi_init_power_domain`: `dom->domain = xlate_index + 1`),
/// so a consumer's `power-domains = <&power N>` cell is the
/// discriminant here and [`PowerDomain::firmware_index`] is
/// what rides in a `GET/SET_DOMAIN_STATE` packet.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PowerDomain {
    /// `RPI_POWER_DOMAIN_I2C0`.
    I2c0 = 0,
    /// `RPI_POWER_DOMAIN_I2C1`.
    I2c1 = 1,
    /// `RPI_POWER_DOMAIN_I2C2`.
    I2c2 = 2,
    /// `RPI_POWER_DOMAIN_VIDEO_SCALER`.
    VideoScaler = 3,
    /// `RPI_POWER_DOMAIN_VPU1`.
    Vpu1 = 4,
    /// `RPI_POWER_DOMAIN_HDMI`.
    Hdmi = 5,
    /// `RPI_POWER_DOMAIN_USB`.
    Usb = 6,
    /// `RPI_POWER_DOMAIN_VEC`.
    Vec = 7,
    /// `RPI_POWER_DOMAIN_JPEG`.
    Jpeg = 8,
    /// `RPI_POWER_DOMAIN_H264`.
    H264 = 9,
    /// `RPI_POWER_DOMAIN_V3D`.
    V3d = 10,
    /// `RPI_POWER_DOMAIN_ISP`.
    Isp = 11,
    /// `RPI_POWER_DOMAIN_UNICAM0`.
    Unicam0 = 12,
    /// `RPI_POWER_DOMAIN_UNICAM1`.
    Unicam1 = 13,
    /// `RPI_POWER_DOMAIN_CCP2RX`.
    Ccp2Rx = 14,
    /// `RPI_POWER_DOMAIN_CSI2`.
    Csi2 = 15,
    /// `RPI_POWER_DOMAIN_CPI`.
    Cpi = 16,
    /// `RPI_POWER_DOMAIN_DSI0`.
    Dsi0 = 17,
    /// `RPI_POWER_DOMAIN_DSI1`.
    Dsi1 = 18,
    /// `RPI_POWER_DOMAIN_TRANSPOSER`.
    Transposer = 19,
    /// `RPI_POWER_DOMAIN_CCP2TX`.
    Ccp2Tx = 20,
    /// `RPI_POWER_DOMAIN_CDP`.
    Cdp = 21,
    /// `RPI_POWER_DOMAIN_ARM`. Never a consumer domain;
    /// Linux uses it as the new-interface probe target.
    Arm = 22,
}

/// `RPI_POWER_DOMAIN_COUNT`.
pub const POWER_DOMAIN_COUNT: u32 = 23;
/// Old-interface firmware index for USB
/// (`RPI_OLD_POWER_DOMAIN_USB` in raspberrypi-power.c): the
/// only domains the old `GET/SET_POWER_STATE` interface
/// implemented, per Linux, are USB and V3D.
pub const OLD_POWER_DOMAIN_USB: u32 = 3;
/// Old-interface firmware index for V3D
/// (`RPI_OLD_POWER_DOMAIN_V3D`).
pub const OLD_POWER_DOMAIN_V3D: u32 = 10;

impl PowerDomain {
    /// The devicetree cell value.
    pub const fn dt_index(self) -> u32 {
        self as u32
    }

    /// The firmware packet index (DT index + 1).
    pub const fn firmware_index(self) -> u32 {
        self as u32 + 1
    }

    /// The old-interface firmware index, for the two domains
    /// Linux drives through `GET/SET_POWER_STATE` when the
    /// firmware lacks the new interface; `None` for the rest
    /// (they simply do not exist on old firmware).
    pub const fn old_firmware_index(self) -> Option<u32> {
        match self {
            Self::Usb => Some(OLD_POWER_DOMAIN_USB),
            Self::V3d => Some(OLD_POWER_DOMAIN_V3D),
            _ => None,
        }
    }

    /// Decode a devicetree cell; `None` at or past
    /// [`POWER_DOMAIN_COUNT`].
    pub fn from_dt_index(raw: u32) -> Option<Self> {
        Some(match raw {
            0 => Self::I2c0,
            1 => Self::I2c1,
            2 => Self::I2c2,
            3 => Self::VideoScaler,
            4 => Self::Vpu1,
            5 => Self::Hdmi,
            6 => Self::Usb,
            7 => Self::Vec,
            8 => Self::Jpeg,
            9 => Self::H264,
            10 => Self::V3d,
            11 => Self::Isp,
            12 => Self::Unicam0,
            13 => Self::Unicam1,
            14 => Self::Ccp2Rx,
            15 => Self::Csi2,
            16 => Self::Cpi,
            17 => Self::Dsi0,
            18 => Self::Dsi1,
            19 => Self::Transposer,
            20 => Self::Ccp2Tx,
            21 => Self::Cdp,
            22 => Self::Arm,
            _ => return None,
        })
    }
}

/// The `GET_THROTTLED` word: live conditions in bits 0-3,
/// sticky "has occurred" history in bits 16-19 (Raspberry Pi
/// firmware documentation; Linux's hwmon driver keys its
/// undervoltage alarm off bit 16). Submitting the request
/// with [`Throttled::CLEAR_STICKY_REQUEST`] asks the firmware
/// to clear the sticky bits after answering, as Linux does
/// on every poll.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Throttled(pub u32);

impl Throttled {
    /// Request value that clears the sticky bits
    /// (raspberrypi-hwmon.c: `value = 0xffff`).
    pub const CLEAR_STICKY_REQUEST: u32 = 0xffff;

    /// Bit 0: undervoltage detected now.
    pub const fn undervoltage(self) -> bool {
        self.0 & (1 << 0) != 0
    }
    /// Bit 1: ARM frequency capped now.
    pub const fn arm_freq_capped(self) -> bool {
        self.0 & (1 << 1) != 0
    }
    /// Bit 2: currently throttled.
    pub const fn throttled(self) -> bool {
        self.0 & (1 << 2) != 0
    }
    /// Bit 3: soft temperature limit active now.
    pub const fn soft_temp_limit(self) -> bool {
        self.0 & (1 << 3) != 0
    }
    /// Bit 16: undervoltage has occurred (sticky).
    pub const fn undervoltage_occurred(self) -> bool {
        self.0 & (1 << 16) != 0
    }
    /// Bit 17: ARM frequency capping has occurred (sticky).
    pub const fn arm_freq_capped_occurred(self) -> bool {
        self.0 & (1 << 17) != 0
    }
    /// Bit 18: throttling has occurred (sticky).
    pub const fn throttling_occurred(self) -> bool {
        self.0 & (1 << 18) != 0
    }
    /// Bit 19: soft temperature limit has occurred (sticky).
    pub const fn soft_temp_limit_occurred(self) -> bool {
        self.0 & (1 << 19) != 0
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
    /// A tag answered for a different id (voltage, power
    /// domain, old-interface device) than requested.
    IdMismatch {
        /// The id the caller asked about.
        want: u32,
        /// The id the firmware answered for.
        got: u32,
    },
    /// A clock-state answer carried the error bit
    /// (`RPI_FIRMWARE_CLOCK_STATE_ERROR`, bit 1 in
    /// clk-raspberrypi.c): the firmware refused the state
    /// query/set for that clock.
    ClockStateError(u32),
    /// Framebuffer allocate answered a zero base or size.
    FramebufferNotAllocated,
    /// The firmware reported a zero physical size, so there is
    /// no mode to allocate at (no display, or firmware left the
    /// framebuffer unconfigured). No mode is invented.
    FramebufferNoMode,
    /// The firmware accepted a depth other than the 32 bpp the
    /// generic scanout consumes.
    FramebufferUnsupportedDepth(u32),
    /// Pitch/size/dimensions do not describe a usable linear
    /// framebuffer, or its bus address is outside `dma-ranges`.
    FramebufferBadGeometry,
    /// No ancestor `dma-ranges` describes a bus alias for RAM,
    /// so no bus address can be stated for a property buffer.
    NoDmaRange,
    /// The allocated property buffer's physical address falls
    /// outside every `dma-ranges` window.
    BufferOutsideDmaRange(u64),
    /// A transaction timed out and its reply could not be
    /// drained; the mailbox may still answer into the old
    /// buffer, so the live transport refuses further work
    /// rather than risk completing the wrong transaction.
    Poisoned,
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

    /// `NOTIFY_XHCI_RESET`: request `[dev_addr]`, the PCI
    /// address word `narf_bus::vl805::dev_addr` encodes; the
    /// response echoes the value buffer. Linux submits it as
    /// a single-tag property (`rpi_firmware_property`).
    pub fn notify_xhci_reset(&mut self, dev_addr: u32) -> Result<(), Error> {
        self.push_tag(tag::NOTIFY_XHCI_RESET, &[dev_addr], 1)
    }

    /// `GET_CLOCK_STATE`: request `[clock id, 0]`, response
    /// `[clock id, state]` (bit 0 enabled, bit 1 error;
    /// clk-raspberrypi.c zero-fills the state word).
    pub fn get_clock_state(&mut self, clock: ClockId) -> Result<(), Error> {
        self.push_tag(tag::GET_CLOCK_STATE, &[clock.raw(), 0], 2)
    }

    /// `SET_CLOCK_STATE`: request `[clock id, on]`, response
    /// `[clock id, state]` as above. Encoding only: the clock
    /// provider's prepare/unprepare deliberately does not
    /// call this yet (module docs, critical-clock question).
    pub fn set_clock_state(&mut self, clock: ClockId, on: bool) -> Result<(), Error> {
        self.push_tag(tag::SET_CLOCK_STATE, &[clock.raw(), u32::from(on)], 2)
    }

    /// `GET_MIN_CLOCK_RATE` / `GET_MAX_CLOCK_RATE`: same
    /// packet shape as `GET_CLOCK_RATE`; `max` picks the tag.
    pub fn get_clock_rate_limit(&mut self, clock: ClockId, max: bool) -> Result<(), Error> {
        let tag_id = if max {
            tag::GET_MAX_CLOCK_RATE
        } else {
            tag::GET_MIN_CLOCK_RATE
        };
        self.push_tag(tag_id, &[clock.raw()], 2)
    }

    /// `GET_VOLTAGE` / `GET_MIN_VOLTAGE` / `GET_MAX_VOLTAGE`:
    /// request `[voltage id]`, response `[voltage id,
    /// microvolts]` (Linux `rpi_firmware_get_voltage_request`;
    /// its hwmon divides by 1000 for millivolts).
    pub fn get_voltage(&mut self, id: VoltageId) -> Result<(), Error> {
        self.push_tag(tag::GET_VOLTAGE, &[id.raw()], 2)
    }

    /// Voltage limit query; `max` picks
    /// `GET_MAX_VOLTAGE` over `GET_MIN_VOLTAGE`.
    pub fn get_voltage_limit(&mut self, id: VoltageId, max: bool) -> Result<(), Error> {
        let tag_id = if max {
            tag::GET_MAX_VOLTAGE
        } else {
            tag::GET_MIN_VOLTAGE
        };
        self.push_tag(tag_id, &[id.raw()], 2)
    }

    /// `GET_TEMPERATURE` / `GET_MAX_TEMPERATURE`: request
    /// `[0, 0]` (the id word is 0; Linux's thermal packet is
    /// `{id, val}` with `id = 0`), response `[0,
    /// millidegrees Celsius]`.
    pub fn get_temperature(&mut self, max: bool) -> Result<(), Error> {
        let tag_id = if max {
            tag::GET_MAX_TEMPERATURE
        } else {
            tag::GET_TEMPERATURE
        };
        self.push_tag(tag_id, &[0, 0], 2)
    }

    /// `GET_THROTTLED`: one word in and out. With
    /// `clear_sticky` the request word is
    /// [`Throttled::CLEAR_STICKY_REQUEST`], as Linux's hwmon
    /// poll sends; without it, 0 leaves the sticky history
    /// untouched.
    pub fn get_throttled(&mut self, clear_sticky: bool) -> Result<(), Error> {
        let request = if clear_sticky {
            Throttled::CLEAR_STICKY_REQUEST
        } else {
            0
        };
        self.push_tag(tag::GET_THROTTLED, &[request], 1)
    }

    /// `GET_DOMAIN_STATE`: request `[firmware domain index,
    /// 0]`, response `[firmware domain index, on]`
    /// (raspberrypi-power.c's `rpi_power_domain_packet`).
    pub fn get_domain_state(&mut self, domain: PowerDomain) -> Result<(), Error> {
        self.push_tag(tag::GET_DOMAIN_STATE, &[domain.firmware_index(), 0], 2)
    }

    /// `SET_DOMAIN_STATE`: request `[firmware domain index,
    /// on]`, response echoes the packet.
    pub fn set_domain_state(&mut self, domain: PowerDomain, on: bool) -> Result<(), Error> {
        self.push_tag(
            tag::SET_DOMAIN_STATE,
            &[domain.firmware_index(), u32::from(on)],
            2,
        )
    }

    /// The new-interface probe Linux runs before trusting
    /// `GET/SET_DOMAIN_STATE` (`rpi_has_new_domain_support`):
    /// `GET_DOMAIN_STATE` for the ARM domain with the state
    /// word `~0`. Old firmware silently skips unknown tags,
    /// so an unchanged sentinel in the answer means no new
    /// interface; note Linux sends the ARM *DT* index (22)
    /// here, not the firmware index, and this mirrors that
    /// exactly rather than "fixing" it untested.
    pub fn probe_domain_support(&mut self) -> Result<(), Error> {
        self.push_tag(
            tag::GET_DOMAIN_STATE,
            &[PowerDomain::Arm.dt_index(), u32::MAX],
            2,
        )
    }

    /// `GET_POWER_STATE` (old interface): request
    /// `[firmware device index, 0]`, response `[index,
    /// state]`. The index is the old-interface one
    /// ([`PowerDomain::old_firmware_index`]), not the DT or
    /// new-interface index.
    pub fn get_power_state(&mut self, firmware_index: u32) -> Result<(), Error> {
        self.push_tag(tag::GET_POWER_STATE, &[firmware_index, 0], 2)
    }

    /// `SET_POWER_STATE` (old interface): request
    /// `[firmware device index, on]`, response `[index,
    /// state]`. Linux sends the bare on/off word; the
    /// firmware wiki's wait bit is not set, matching Linux.
    pub fn set_power_state(&mut self, firmware_index: u32, on: bool) -> Result<(), Error> {
        self.push_tag(tag::SET_POWER_STATE, &[firmware_index, u32::from(on)], 2)
    }

    /// `FRAMEBUFFER_ALLOCATE`: request `[alignment bytes]`,"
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

    /// `FRAMEBUFFER_SET_VIRTUAL_OFFSET`: `[x, y]` in and out.
    pub fn framebuffer_set_virtual_offset(&mut self, x: u32, y: u32) -> Result<(), Error> {
        self.push_tag(tag::FRAMEBUFFER_SET_VIRTUAL_OFFSET, &[x, y], 2)
    }

    /// `FRAMEBUFFER_GET_DEPTH`: response `[bits per pixel]`.
    pub fn framebuffer_get_depth(&mut self) -> Result<(), Error> {
        self.push_tag(tag::FRAMEBUFFER_GET_DEPTH, &[], 1)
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

/// Decode a `GET_CLOCK_STATE` / `SET_CLOCK_STATE` response:
/// whether the clock is enabled. The error bit (bit 1) is a
/// refusal, not a state, and an answer for another clock is
/// refused as in [`decode_clock_rate`].
pub fn decode_clock_state(words: &[u32], tag_id: u32, clock: ClockId) -> Result<bool, Error> {
    let view = find_tag(words, tag_id)?;
    let value = value_words(&view, 2)?;
    if value[0] != clock.raw() {
        return Err(Error::ClockMismatch {
            want: clock.raw(),
            got: value[0],
        });
    }
    if value[1] & (1 << 1) != 0 {
        return Err(Error::ClockStateError(value[1]));
    }
    Ok(value[1] & 1 != 0)
}

/// Decode a voltage response (`GET_VOLTAGE` and its min/max
/// forms; the caller names which tag it sent): microvolts,
/// exactly as the firmware reports them.
pub fn decode_voltage(words: &[u32], tag_id: u32, id: VoltageId) -> Result<u32, Error> {
    let view = find_tag(words, tag_id)?;
    let value = value_words(&view, 2)?;
    if value[0] != id.raw() {
        return Err(Error::IdMismatch {
            want: id.raw(),
            got: value[0],
        });
    }
    Ok(value[1])
}

/// Decode a temperature response (`GET_TEMPERATURE` /
/// `GET_MAX_TEMPERATURE`): millidegrees Celsius. The id word
/// must echo 0, as sent.
pub fn decode_temperature(words: &[u32], tag_id: u32) -> Result<i32, Error> {
    let view = find_tag(words, tag_id)?;
    let value = value_words(&view, 2)?;
    if value[0] != 0 {
        return Err(Error::IdMismatch {
            want: 0,
            got: value[0],
        });
    }
    Ok(value[1] as i32)
}

/// Decode a `GET_THROTTLED` response.
pub fn decode_throttled(words: &[u32]) -> Result<Throttled, Error> {
    Ok(Throttled(decode_word(words, tag::GET_THROTTLED)?))
}

/// Decode a `GET_DOMAIN_STATE` / `SET_DOMAIN_STATE`
/// response: whether the domain is on. An answer naming a
/// different firmware index is refused.
pub fn decode_domain_state(words: &[u32], tag_id: u32, domain: PowerDomain) -> Result<bool, Error> {
    let view = find_tag(words, tag_id)?;
    let value = value_words(&view, 2)?;
    if value[0] != domain.firmware_index() {
        return Err(Error::IdMismatch {
            want: domain.firmware_index(),
            got: value[0],
        });
    }
    Ok(value[1] != 0)
}

/// Decode the [`PropertyBuffer::probe_domain_support`]
/// answer: the new interface exists iff the firmware
/// overwrote the `~0` sentinel (Linux's exact test).
pub fn decode_domain_support(words: &[u32]) -> Result<bool, Error> {
    let view = find_tag(words, tag::GET_DOMAIN_STATE)?;
    let value = value_words(&view, 2)?;
    Ok(value[1] != u32::MAX)
}

/// Decode a `GET_POWER_STATE` / `SET_POWER_STATE` (old
/// interface) response: the raw state word (bit 0 is on).
/// Kept raw because the remaining bits are firmware-wiki
/// territory Linux does not interpret; callers test bit 0.
pub fn decode_power_state(words: &[u32], tag_id: u32, firmware_index: u32) -> Result<u32, Error> {
    let view = find_tag(words, tag_id)?;
    let value = value_words(&view, 2)?;
    if value[0] != firmware_index {
        return Err(Error::IdMismatch {
            want: firmware_index,
            got: value[0],
        });
    }
    Ok(value[1])
}

/// A framebuffer the firmware allocated. `bus_addr` is the
/// VideoCore bus address exactly as returned;
/// [`decode_framebuffer`] is the layer that translates it to a
/// CPU physical address through `dma-ranges`.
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

/// A firmware-allocated linear framebuffer, CPU-physical.
/// `phys` is the `dma-ranges` translation of the bus address
/// the firmware returned; the allocation is firmware-owned and
/// lives until a `FRAMEBUFFER_RELEASE` nobody here sends, so a
/// consumer may map it for the boot's lifetime.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FirmwareFramebuffer {
    /// CPU physical base of the pixel buffer.
    pub phys: u64,
    /// Visible width in pixels.
    pub width: u32,
    /// Visible height in pixels.
    pub height: u32,
    /// Bytes per scanline, as the firmware reported it.
    pub pitch: u32,
    /// Bits per pixel (32; other depths are refused).
    pub bpp: u32,
    /// Allocation size in bytes, as the firmware reported it.
    pub size: u32,
}

/// Build the allocation tag list Linux `bcm2708_fb.c`
/// (`bcm2708_fb_set_par`) submits, in its order: set physical
/// size, set virtual size (same: no panning surface), set
/// depth, set virtual offset, allocate, get pitch — plus a
/// trailing get-depth so the accepted depth is read back, not
/// assumed. The allocate request word is 0, as Linux's
/// zero-initialised `base`/`screen_size` pair sends. No pixel
/// -order tag: Linux's driver sends none either, so channel
/// order stays the firmware default (`fbswap` territory) and
/// is a hardware-validation item, not a guessed constant.
pub fn build_framebuffer_request(
    words: &mut [u32],
    width: u32,
    height: u32,
) -> Result<usize, Error> {
    if width == 0 || height == 0 {
        return Err(Error::FramebufferNoMode);
    }
    let mut builder = PropertyBuffer::new(words)?;
    builder.framebuffer_set_physical(width, height)?;
    builder.framebuffer_set_virtual(width, height)?;
    builder.framebuffer_set_depth(32)?;
    builder.framebuffer_set_virtual_offset(0, 0)?;
    builder.framebuffer_allocate(0)?;
    builder.framebuffer_get_pitch()?;
    builder.framebuffer_get_depth()?;
    Ok(builder.finish())
}

/// Decode an allocation response built by
/// [`build_framebuffer_request`], translating the bus address
/// through `dma_ranges`. Every geometry fact is checked
/// against the others: a pitch that cannot hold a row, a size
/// that cannot hold the image, or a base outside the alias
/// window is refused rather than mapped.
pub fn decode_framebuffer(
    words: &[u32],
    dma_ranges: &[DmaRange],
) -> Result<FirmwareFramebuffer, Error> {
    let (width, height) = decode_dimensions(words, tag::FRAMEBUFFER_SET_PHYSICAL_WIDTH_HEIGHT)?;
    if width == 0 || height == 0 {
        return Err(Error::FramebufferNoMode);
    }
    let depth = decode_word(words, tag::FRAMEBUFFER_GET_DEPTH)?;
    if depth != 32 {
        return Err(Error::FramebufferUnsupportedDepth(depth));
    }
    let pitch = decode_word(words, tag::FRAMEBUFFER_GET_PITCH)?;
    let alloc = decode_framebuffer_allocate(words)?;
    let row = width.checked_mul(4).ok_or(Error::FramebufferBadGeometry)?;
    let image = u64::from(pitch)
        .checked_mul(u64::from(height))
        .ok_or(Error::FramebufferBadGeometry)?;
    if pitch < row || pitch % 4 != 0 || u64::from(alloc.size) < image {
        return Err(Error::FramebufferBadGeometry);
    }
    let phys = dma_ranges
        .iter()
        .find_map(|range| range.to_cpu(u64::from(alloc.bus_addr)))
        .ok_or(Error::FramebufferBadGeometry)?;
    // The whole allocation must stay inside the alias window
    // the base translated through.
    let end_bus = u64::from(alloc.bus_addr) + u64::from(alloc.size) - 1;
    if !dma_ranges
        .iter()
        .any(|range| range.to_cpu(end_bus).is_some())
    {
        return Err(Error::FramebufferBadGeometry);
    }
    Ok(FirmwareFramebuffer {
        phys,
        width,
        height,
        pitch,
        bpp: depth,
        size: alloc.size,
    })
}

/// One `dma-ranges` window: CPU physical addresses
/// `cpu..cpu + size` are reachable by the VideoCore at bus
/// addresses `bus..bus + size` (Linux `of_dma_get_range`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DmaRange {
    /// Child (bus) base.
    pub bus: u64,
    /// Parent (CPU physical) base.
    pub cpu: u64,
    /// Window size in bytes.
    pub size: u64,
}

impl DmaRange {
    /// CPU physical → bus, when inside the window.
    pub fn to_bus(&self, cpu: u64) -> Option<u32> {
        let offset = cpu.checked_sub(self.cpu)?;
        if offset >= self.size {
            return None;
        }
        u32::try_from(self.bus.checked_add(offset)?).ok()
    }

    /// Bus → CPU physical, when inside the window.
    pub fn to_cpu(&self, bus: u64) -> Option<u64> {
        let offset = bus.checked_sub(self.bus)?;
        if offset >= self.size {
            return None;
        }
        self.cpu.checked_add(offset)
    }
}

/// Translate a CPU physical address through `ranges`.
pub fn dma_to_bus(ranges: &[DmaRange], cpu: u64) -> Option<u32> {
    ranges.iter().find_map(|range| range.to_bus(cpu))
}

/// Parse a `dma-ranges` property: entries of
/// `<child-bus parent-cpu size>` with the given cell counts
/// (the bus node's `#address-cells`, its parent's, and the
/// bus node's `#size-cells`). A malformed property (partial
/// entry, zero size, cell counts a `u64` cannot hold) yields
/// no ranges at all rather than a partial translation.
pub fn parse_dma_ranges(
    raw: &[u8],
    child_cells: u32,
    parent_cells: u32,
    size_cells: u32,
) -> Vec<DmaRange> {
    let entry_cells = child_cells + parent_cells + size_cells;
    if entry_cells == 0
        || child_cells > 2
        || parent_cells > 2
        || size_cells > 2
        || raw.is_empty()
        || raw.len() % 4 != 0
        || (raw.len() / 4) % entry_cells as usize != 0
    {
        return Vec::new();
    }
    let cells: Vec<u32> = cells_of(raw).collect();
    let read = |at: usize, count: u32| -> u64 {
        cells[at..at + count as usize]
            .iter()
            .fold(0u64, |acc, &cell| (acc << 32) | u64::from(cell))
    };
    let mut ranges = Vec::new();
    let mut at = 0usize;
    while at < cells.len() {
        let bus = read(at, child_cells);
        let cpu = read(at + child_cells as usize, parent_cells);
        let size = read(at + (child_cells + parent_cells) as usize, size_cells);
        if size == 0 {
            return Vec::new();
        }
        ranges.push(DmaRange { bus, cpu, size });
        at += entry_cells as usize;
    }
    ranges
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
    /// Whether an enabled firmware node links back
    /// to this mailbox via `mboxes`. The mailbox is usable
    /// without it; the link is what makes the property client
    /// the node's owner in Linux.
    pub firmware_linked: bool,
    /// Phandle of the enabled `raspberrypi,firmware-clocks`
    /// node (`#clock-cells = <1>`), when the tree carries one:
    /// the registry key the live firmware clock provider
    /// registers under.
    pub firmware_clocks_phandle: Option<u32>,
    /// The nearest ancestor `dma-ranges` windows (the `/soc`
    /// bus alias for RAM). Empty when the tree states none:
    /// no live registration then.
    pub dma_ranges: Vec<DmaRange>,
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
    let mut firmware_clocks_phandle: Option<u32> = None;
    // `dma-ranges` of the mailbox node's nearest ancestor,
    // captured during the walk (see below).
    let mut mailbox_dma_ranges: Vec<DmaRange> = Vec::new();
    // Ancestor stack for `dma-ranges`: entry `d` is the
    // parsed windows of the node at depth `d` on the current
    // path, with the cell counts that govern its entries.
    // A node's own windows govern its children, so the
    // mailbox's translation comes from the deepest entry
    // above it.
    let mut dma_stack: Vec<Vec<DmaRange>> = Vec::new();
    fdt::walk_with_translation(blob, |path, props, cells, translator| {
        let depth = path.depth() as usize;
        // Maintain the ancestor `dma-ranges` stack for every
        // node, enabled or not: a disabled bus node still
        // describes the alias its children would use, and
        // sibling subtrees must not inherit each other's.
        // Entries above this node's depth are its ancestors;
        // anything at or below it is a previous sibling
        // subtree and must not leak into this one.
        dma_stack.truncate(depth.saturating_sub(1));
        let mut own_dma_ranges = Vec::new();
        {
            let mut address_cells = None;
            let mut size_cells = None;
            let mut raw_ranges = None;
            for (name, value) in props {
                match name {
                    "#address-cells" => {
                        address_cells = value
                            .get(..4)
                            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
                    }
                    "#size-cells" => {
                        size_cells = value
                            .get(..4)
                            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
                    }
                    "dma-ranges" => raw_ranges = Some(value),
                    _ => {}
                }
            }
            if let Some(raw) = raw_ranges {
                // Entry layout: child address in this node's
                // `#address-cells`, parent address in the
                // parent's (`cells`, as passed to the walk),
                // size in this node's `#size-cells`. Missing
                // declarations take the DTSpec defaults the
                // fdt crate uses.
                own_dma_ranges = parse_dma_ranges(
                    raw,
                    address_cells.unwrap_or(fdt::Cells::DEFAULT.address),
                    cells.address,
                    size_cells.unwrap_or(fdt::Cells::DEFAULT.size),
                );
            }
        }
        if fdt::node_status(props) != fdt::Status::Okay {
            dma_stack.push(own_dma_ranges);
            return;
        }
        let mut is_mailbox = false;
        let mut is_firmware = false;
        let mut is_firmware_clocks = false;
        let mut clock_cells = None;
        let mut reg = None;
        let mut interrupts = None;
        let mut mbox_cells = None;
        let mut phandle = None;
        let mut mboxes = None;
        for (name, value) in props {
            match name {
                "compatible" => {
                    is_mailbox = fdt::compatible_matches(value, COMPATIBLE);
                    is_firmware = fdt::compatible_matches(value, FIRMWARE_COMPATIBLE)
                        || fdt::compatible_matches(value, FIRMWARE_COMPATIBLE_LEGACY);
                    is_firmware_clocks = fdt::compatible_matches(value, FIRMWARE_CLOCKS_COMPATIBLE);
                }
                "#clock-cells" => {
                    clock_cells = value
                        .get(..4)
                        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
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
        if is_firmware_clocks && clock_cells == Some(1) && firmware_clocks_phandle.is_none() {
            firmware_clocks_phandle = phandle;
        }
        if !is_mailbox || found.is_some() {
            dma_stack.push(own_dma_ranges);
            return;
        }
        mailbox_dma_ranges = dma_stack
            .iter()
            .rev()
            .find(|ranges| !ranges.is_empty())
            .cloned()
            .unwrap_or_default();
        dma_stack.push(own_dma_ranges);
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
    node.firmware_clocks_phandle = firmware_clocks_phandle;
    node.dma_ranges = mailbox_dma_ranges;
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
        firmware_clocks_phandle: None,
        dma_ranges: Vec::new(),
    })
}

/// The firmware property transaction seam a
/// [`FirmwareClockProvider`] runs over: one clock-rate query or
/// set per call, answered by the VideoCore. The live
/// implementation is [`LiveFirmwareTransport`]; fixture
/// transports in tests implement the same seam.
pub trait FirmwareClockTransport: Send + Sync {
    /// `GET_CLOCK_RATE` for `clock`: the rate in Hz the
    /// firmware reports.
    fn get_clock_rate(&self, clock: ClockId) -> Result<u32, Error>;
    /// `SET_CLOCK_RATE` for `clock`: the rate in Hz the
    /// firmware actually set.
    fn set_clock_rate(&self, clock: ClockId, rate_hz: u32) -> Result<u32, Error>;
    /// `GET_MIN_CLOCK_RATE` and `GET_MAX_CLOCK_RATE` for
    /// `clock`, in Hz.
    fn clock_rate_range(&self, clock: ClockId) -> Result<(u32, u32), Error>;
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
    /// Where the clock of the CPUs can go, once somebody asked.
    /// It is fixed at boot (Linux `clk_hw_set_rate_range`).
    arm_range: narf_lib::sync::OnceLock<(u32, u32)>,
}

impl<T: FirmwareClockTransport> FirmwareClockProvider<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            arm_range: narf_lib::sync::OnceLock::new(),
        }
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

    /// `raspberrypi_fw_dumb_determine_rate` for the clock of
    /// the CPUs: any rate in its range, for the firmware does
    /// the rounding and does not say how. The other clocks stay
    /// where the firmware has them.
    fn round_rate(&self, specifier: &[u32], rate_hz: u64) -> Result<u64, narf_clk::ClockError> {
        let clock = Self::clock_id(specifier)?;
        if clock != ClockId::Arm {
            return self.rate(specifier);
        }
        let (min, max) = match self.arm_range.get() {
            Some(range) => *range,
            None => {
                let range = self
                    .transport
                    .clock_rate_range(clock)
                    .map_err(|_| narf_clk::ClockError::Hardware)?;
                *self.arm_range.get_or_init(|| range)
            }
        };
        if min > max {
            return Err(narf_clk::ClockError::Hardware);
        }
        Ok(rate_hz.clamp(u64::from(min), u64::from(max)))
    }
}

/// Property buffer size for the live transport. One clock
/// tag needs 24 bytes; 4 KiB leaves room for the multi-tag
/// lists a framebuffer consumer will submit through the same
/// buffer discipline, and is one page on the Pi's 4 KiB
/// granule. It is a capacity choice, not a hardware constant.
pub const PROPERTY_BUFFER_BYTES: usize = 4096;

/// Poll budget for one live property transaction, in mailbox
/// status reads per phase. The firmware normally answers in
/// microseconds; this bound exists so a wedged VideoCore
/// surfaces as [`Error::Timeout`] (then a drain attempt, then
/// [`Error::Poisoned`]) instead of spinning a consumer's
/// probe forever. It is a bound, not a timing claim — the
/// module's caller-budget rule is preserved by keeping the
/// number here, named, where a hardware run can tune it.
pub const PROPERTY_POLL_BUDGET: u32 = 1_000_000;

struct LiveInner {
    /// The coherent property buffer, allocated on first use
    /// (probe context may run before the buddy allocator can
    /// serve a masked allocation; first consumer use may not).
    buffer: Option<narf_io::DmaBuffer>,
    /// Its VideoCore bus address, translated at allocation.
    bus_addr: u32,
    poisoned: bool,
}

/// The live [`FirmwareClockTransport`]: one coherent property
/// buffer, submitted on the bound mailbox, serialised on a
/// lock as Linux's firmware client serialises on its
/// transaction lock. Constructed by the probe only when the
/// tree states everything it needs (module docs); the buffer
/// itself allocates lazily on the first transaction.
pub struct LiveFirmwareTransport {
    dma_ranges: Vec<DmaRange>,
    inner: DeviceLock<LiveInner>,
}

impl core::fmt::Debug for LiveFirmwareTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LiveFirmwareTransport")
            .field("dma_ranges", &self.dma_ranges)
            .finish_non_exhaustive()
    }
}

impl LiveFirmwareTransport {
    /// `None` without a `dma-ranges` window: no alias is
    /// invented for a tree that does not state one.
    pub fn new(dma_ranges: Vec<DmaRange>) -> Option<Self> {
        if dma_ranges.is_empty() {
            return None;
        }
        Some(Self {
            dma_ranges,
            inner: DeviceLock::new(LiveInner {
                buffer: None,
                bus_addr: 0,
                poisoned: false,
            }),
        })
    }

    fn ensure_buffer(&self, inner: &mut LiveInner) -> Result<(), Error> {
        if inner.buffer.is_some() {
            return Ok(());
        }
        // Mask to the lowest window end so the allocation
        // lands in RAM the VideoCore can reach; the exact
        // window is then verified by translation.
        let mask = self
            .dma_ranges
            .iter()
            .map(|range| range.cpu + range.size - 1)
            .min()
            .ok_or(Error::NoDmaRange)?;
        let buffer = narf_io::alloc_staging_masked(
            PROPERTY_BUFFER_BYTES,
            narf_lib::id::DomainId::DRIVER_0,
            mask,
        )
        .map_err(|_| Error::BufferTooSmall)?;
        let phys = buffer.phys_addr().raw();
        let bus_addr =
            dma_to_bus(&self.dma_ranges, phys).ok_or(Error::BufferOutsideDmaRange(phys))?;
        if bus_addr & CHANNEL_MASK != 0 {
            return Err(Error::MisalignedBusAddress(bus_addr));
        }
        inner.bus_addr = bus_addr;
        inner.buffer = Some(buffer);
        Ok(())
    }

    /// Build a tag list in the buffer, submit it, and decode
    /// the reply — the one transaction path every live consumer
    /// (clocks, framebuffer, VL805 notify) shares, serialised on `inner` as
    /// Linux's firmware client serialises on its lock.
    fn transact<T>(
        &self,
        build: impl FnOnce(&mut [u32]) -> Result<(), Error>,
        decode: impl FnOnce(&[u32]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut inner = self.inner.lock();
        if inner.poisoned {
            return Err(Error::Poisoned);
        }
        self.ensure_buffer(&mut inner)?;
        let bus_addr = inner.bus_addr;
        // The buffer borrow ends with this block so the
        // timeout path can mark the transport poisoned.
        let outcome = {
            let buffer = inner.buffer.as_ref().ok_or(Error::NotBound)?;
            let words_len = buffer.len() / 4;
            // SAFETY: the buffer is this transport's exclusive
            // coherent allocation, held under `inner` for the
            // whole transaction; the firmware writes it only
            // between the mailbox submit and its reply, which
            // this call waits for (or drains/poisons on
            // timeout) before the slice is read. The CPU view
            // is the direct map of the same physical pages
            // whose bus address was translated from
            // `dma-ranges`.
            let words =
                unsafe { core::slice::from_raw_parts_mut(buffer.cpu_mut_ptr::<u32>(), words_len) };
            build(words)?;
            // The buddy allocation is write-back: clean it to
            // the point of coherency before the VideoCore
            // reads it, invalidate after its reply. Linux's
            // non-cacheable coherent mapping needs neither;
            // ours does.
            buffer.sync_for_device(0, buffer.len(), narf_io::DmaDirection::Bidirectional);
            // SAFETY: `bus_addr` is the translated bus address
            // of the live buffer above, 16-byte aligned
            // (checked at allocation), held under `inner` so
            // no other agent uses it concurrently.
            let result = unsafe { transact_property_bus(bus_addr, PROPERTY_POLL_BUDGET) };
            match result {
                Ok(_payload) => {
                    buffer.sync_for_cpu(0, buffer.len(), narf_io::DmaDirection::Bidirectional);
                    decode(words)
                }
                Err(error) => Err(error),
            }
        };
        if matches!(&outcome, Err(Error::Timeout)) {
            // The reply may yet land in this buffer. Drain it
            // before any reuse; if it never comes, poison the
            // transport rather than let a late reply complete
            // the next transaction.
            let drained = {
                let mut guard = BOUND.lock();
                match guard.as_mut() {
                    Some(mailbox) => mailbox.drain(PROPERTY_POLL_BUDGET),
                    None => Err(Error::NotBound),
                }
            };
            if drained.is_err() {
                inner.poisoned = true;
            }
        }
        outcome
    }

    /// Build one clock tag in the buffer, submit it, and
    /// return the decoded rate. `set` carries
    /// `(rate_hz, skip_turbo)` for `SET_CLOCK_RATE`.
    fn transact_clock(&self, clock: ClockId, set: Option<(u32, bool)>) -> Result<u32, Error> {
        let tag_id = if set.is_some() {
            tag::SET_CLOCK_RATE
        } else {
            tag::GET_CLOCK_RATE
        };
        self.transact(
            |words| {
                let mut builder = PropertyBuffer::new(words)?;
                match set {
                    Some((rate_hz, skip_turbo)) => {
                        builder.set_clock_rate(clock, rate_hz, skip_turbo)?
                    }
                    None => builder.get_clock_rate(clock)?,
                }
                let _ = builder.finish();
                Ok(())
            },
            |words| decode_clock_rate(words, tag_id, clock),
        )
    }

    /// `NOTIFY_XHCI_RESET` for `dev_addr`
    /// (`narf_bus::vl805::dev_addr`): success is the property
    /// buffer's success code, as `rpi_firmware_property`
    /// checks it; there is no response value to decode.
    pub fn notify_xhci_reset(&self, dev_addr: u32) -> Result<(), Error> {
        self.transact(
            |words| {
                let mut builder = PropertyBuffer::new(words)?;
                builder.notify_xhci_reset(dev_addr)?;
                let _ = builder.finish();
                Ok(())
            },
            |words| parse_response(words).map(|_| ()),
        )
    }

    /// One single-tag transaction: build with `build`,
    /// decode with `decode`. The shared shape of every
    /// query/set below.
    fn transact_one<T>(
        &self,
        build: impl FnOnce(&mut PropertyBuffer<'_>) -> Result<(), Error>,
        decode: impl FnOnce(&[u32]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.transact(
            |words| {
                let mut builder = PropertyBuffer::new(words)?;
                build(&mut builder)?;
                let _ = builder.finish();
                Ok(())
            },
            decode,
        )
    }

    /// `GET_CLOCK_STATE` for `clock`.
    pub fn clock_state(&self, clock: ClockId) -> Result<bool, Error> {
        self.transact_one(
            |b| b.get_clock_state(clock),
            |w| decode_clock_state(w, tag::GET_CLOCK_STATE, clock),
        )
    }

    /// `GET_MIN/MAX_CLOCK_RATE` for `clock`, in Hz.
    pub fn clock_rate_limit(&self, clock: ClockId, max: bool) -> Result<u32, Error> {
        let tag_id = if max {
            tag::GET_MAX_CLOCK_RATE
        } else {
            tag::GET_MIN_CLOCK_RATE
        };
        self.transact_one(
            |b| b.get_clock_rate_limit(clock, max),
            |w| decode_clock_rate(w, tag_id, clock),
        )
    }

    /// `GET_VOLTAGE` for `id`, in microvolts.
    pub fn voltage(&self, id: VoltageId) -> Result<u32, Error> {
        self.transact_one(
            |b| b.get_voltage(id),
            |w| decode_voltage(w, tag::GET_VOLTAGE, id),
        )
    }

    /// `GET_MIN/MAX_VOLTAGE` for `id`, in microvolts.
    pub fn voltage_limit(&self, id: VoltageId, max: bool) -> Result<u32, Error> {
        let tag_id = if max {
            tag::GET_MAX_VOLTAGE
        } else {
            tag::GET_MIN_VOLTAGE
        };
        self.transact_one(
            |b| b.get_voltage_limit(id, max),
            |w| decode_voltage(w, tag_id, id),
        )
    }

    /// `GET_TEMPERATURE` (or its firmware maximum with
    /// `max`), in millidegrees Celsius. This is the
    /// VideoCore's reading; the BCM2711 AVS sensor the
    /// hwmon driver reads is the same die from the other
    /// side, and the two are not reconciled here.
    pub fn temperature_millic(&self, max: bool) -> Result<i32, Error> {
        let tag_id = if max {
            tag::GET_MAX_TEMPERATURE
        } else {
            tag::GET_TEMPERATURE
        };
        self.transact_one(
            |b| b.get_temperature(max),
            |w| decode_temperature(w, tag_id),
        )
    }

    /// `GET_THROTTLED`; `clear_sticky` as in
    /// [`PropertyBuffer::get_throttled`].
    pub fn throttled(&self, clear_sticky: bool) -> Result<Throttled, Error> {
        self.transact_one(|b| b.get_throttled(clear_sticky), decode_throttled)
    }

    /// Whether the firmware supports the new power-domain
    /// interface (Linux's sentinel probe). Callers must ask
    /// before using [`Self::set_domain_state`]: on old
    /// firmware only USB/V3D exist, through the old
    /// interface, and a new-interface set is silently
    /// skipped by the firmware rather than erroring.
    pub fn domain_support(&self) -> Result<bool, Error> {
        self.transact_one(|b| b.probe_domain_support(), decode_domain_support)
    }

    /// `GET_DOMAIN_STATE` for `domain` (new interface).
    pub fn domain_state(&self, domain: PowerDomain) -> Result<bool, Error> {
        self.transact_one(
            |b| b.get_domain_state(domain),
            |w| decode_domain_state(w, tag::GET_DOMAIN_STATE, domain),
        )
    }

    /// `SET_DOMAIN_STATE` for `domain` (new interface);
    /// returns the state the firmware reports back. No
    /// refcounting: Linux's genpd layer owns that, and
    /// until a power-domain framework exists here the
    /// caller owns the consequences of gating a domain
    /// another driver is using.
    pub fn set_domain_state(&self, domain: PowerDomain, on: bool) -> Result<bool, Error> {
        self.transact_one(
            |b| b.set_domain_state(domain, on),
            |w| decode_domain_state(w, tag::SET_DOMAIN_STATE, domain),
        )
    }

    /// `GET_POWER_STATE` (old interface) raw state word
    /// for an old-interface firmware index
    /// ([`PowerDomain::old_firmware_index`]).
    pub fn power_state(&self, firmware_index: u32) -> Result<u32, Error> {
        self.transact_one(
            |b| b.get_power_state(firmware_index),
            |w| decode_power_state(w, tag::GET_POWER_STATE, firmware_index),
        )
    }

    /// `SET_POWER_STATE` (old interface); returns the raw
    /// state word the firmware reports back.
    pub fn set_power_state(&self, firmware_index: u32, on: bool) -> Result<u32, Error> {
        self.transact_one(
            |b| b.set_power_state(firmware_index, on),
            |w| decode_power_state(w, tag::SET_POWER_STATE, firmware_index),
        )
    }

    /// Allocate the firmware framebuffer at the firmware's own
    /// physical size: a `GET_PHYSICAL_WIDTH_HEIGHT` transaction
    /// first (the mode is the firmware's, never invented), then
    /// the allocation tag list. A zero reported size is
    /// [`Error::FramebufferNoMode`], not a guessed 1080p.
    pub fn allocate_framebuffer(&self) -> Result<FirmwareFramebuffer, Error> {
        let (width, height) = self.transact(
            |words| {
                let mut builder = PropertyBuffer::new(words)?;
                builder.framebuffer_get_physical()?;
                let _ = builder.finish();
                Ok(())
            },
            |words| decode_dimensions(words, tag::FRAMEBUFFER_GET_PHYSICAL_WIDTH_HEIGHT),
        )?;
        if width == 0 || height == 0 {
            return Err(Error::FramebufferNoMode);
        }
        let dma_ranges = self.dma_ranges.clone();
        self.transact(
            |words| build_framebuffer_request(words, width, height).map(|_| ()),
            |words| decode_framebuffer(words, &dma_ranges),
        )
    }
}

/// `Arc` share of the live transport for the clock provider;
/// the framebuffer consumer holds the same `Arc`, so both
/// serialise on the one transaction lock.
#[derive(Debug)]
struct SharedTransport(Arc<LiveFirmwareTransport>);

impl FirmwareClockTransport for SharedTransport {
    fn get_clock_rate(&self, clock: ClockId) -> Result<u32, Error> {
        self.0.get_clock_rate(clock)
    }
    fn set_clock_rate(&self, clock: ClockId, rate_hz: u32) -> Result<u32, Error> {
        self.0.set_clock_rate(clock, rate_hz)
    }
    fn clock_rate_range(&self, clock: ClockId) -> Result<(u32, u32), Error> {
        self.0.clock_rate_range(clock)
    }
}

impl FirmwareClockTransport for LiveFirmwareTransport {
    fn get_clock_rate(&self, clock: ClockId) -> Result<u32, Error> {
        self.transact_clock(clock, None)
    }

    fn set_clock_rate(&self, clock: ClockId, rate_hz: u32) -> Result<u32, Error> {
        // Skip-turbo always, as clk-raspberrypi.c does.
        self.transact_clock(clock, Some((rate_hz, true)))
    }

    fn clock_rate_range(&self, clock: ClockId) -> Result<(u32, u32), Error> {
        Ok((
            self.clock_rate_limit(clock, false)?,
            self.clock_rate_limit(clock, true)?,
        ))
    }
}

impl FirmwareClockTransport for Arc<LiveFirmwareTransport> {
    fn get_clock_rate(&self, clock: ClockId) -> Result<u32, Error> {
        (**self).get_clock_rate(clock)
    }

    fn set_clock_rate(&self, clock: ClockId, rate_hz: u32) -> Result<u32, Error> {
        (**self).set_clock_rate(clock, rate_hz)
    }

    fn clock_rate_range(&self, clock: ClockId) -> Result<(u32, u32), Error> {
        (**self).clock_rate_range(clock)
    }
}

/// Held while a transaction waits for the VideoCore.
static BOUND: DeviceLock<Option<Mailbox<Mmio>>> = DeviceLock::new(None);
/// The live property transport, shared by the clock provider,
/// the framebuffer consumer, and the VL805 notifier (one
/// buffer, one lock, as Linux has one firmware client).
static LIVE: IrqSafeSpinLock<Option<Arc<LiveFirmwareTransport>>> = IrqSafeSpinLock::new(None);
/// The allocated firmware framebuffer, cached: allocating
/// twice would release/replace the surface a console may
/// already draw to, so the first allocation is the boot's.
static FRAMEBUFFER: IrqSafeSpinLock<Option<FirmwareFramebuffer>> = IrqSafeSpinLock::new(None);

/// Allocate (once) and return the firmware framebuffer over
/// the bound mailbox. `Err(NotBound)` where no mailbox/firmware
/// link/`dma-ranges` was stated — every x86_64 boot and QEMU
/// `virt` — so callers treat it as not-present, not failure.
pub fn allocate_firmware_framebuffer() -> Result<FirmwareFramebuffer, Error> {
    if let Some(fb) = *FRAMEBUFFER.lock() {
        return Ok(fb);
    }
    let transport = LIVE.lock().clone().ok_or(Error::NotBound)?;
    let fb = transport.allocate_framebuffer()?;
    *FRAMEBUFFER.lock() = Some(fb);
    Ok(fb)
}

/// `NOTIFY_XHCI_RESET` over the live transport.
/// [`Error::NotBound`] when no live transport was built —
/// the tree did not state the firmware link or the
/// `dma-ranges` alias, so nothing is sent.
pub fn notify_xhci_reset(dev_addr: u32) -> Result<(), Error> {
    let transport = LIVE.lock().clone().ok_or(Error::NotBound)?;
    transport.notify_xhci_reset(dev_addr)
}

/// The live transport, if the probe built one.
fn live() -> Result<Arc<LiveFirmwareTransport>, Error> {
    LIVE.lock().clone().ok_or(Error::NotBound)
}

/// Firmware SoC temperature in millidegrees Celsius over
/// the live transport; [`Error::NotBound`] where no live
/// transport was built.
pub fn firmware_temperature_millic() -> Result<i32, Error> {
    live()?.temperature_millic(false)
}

/// Firmware throttled/undervoltage word over the live
/// transport. `clear_sticky` mirrors Linux's hwmon poll,
/// which clears on every read and tracks transitions
/// itself; a one-shot diagnostic should pass `false` so it
/// does not erase the history it came to read.
pub fn firmware_throttled(clear_sticky: bool) -> Result<Throttled, Error> {
    live()?.throttled(clear_sticky)
}

/// Firmware voltage for `id` in microvolts over the live
/// transport.
pub fn firmware_voltage(id: VoltageId) -> Result<u32, Error> {
    live()?.voltage(id)
}

/// The bus crate's VL805 notifier shape
/// (`narf_bus::vl805::FirmwareNotifier`).
fn vl805_notifier(dev_addr: u32) -> Result<(), ()> {
    notify_xhci_reset(dev_addr).map_err(|_| ())
}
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
/// buffer concurrently. [`LiveFirmwareTransport`] is the caller
/// that discharges this contract (coherent allocation,
/// `dma-ranges` translation, cache sync, serialisation); any
/// other caller owns it exactly as a DMA caller would.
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
    let region = unsafe { narf_bus::claim_mmio(node.reg, node.reg_size, path) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?
        .keep();
    let mailbox = Mailbox::new(Mmio {
        va: region.virt as usize,
    });
    // Polling only: leave the receive interrupt disabled until an
    // IRQ consumer exists, whatever state firmware left it in.
    mailbox.set_irq_enable(false);
    // Live property transport: construct only when the tree
    // states everything it needs — a linked firmware node and
    // a `dma-ranges` bus alias. The clock provider additionally
    // needs a firmware-clocks provider node for consumers to
    // name; the framebuffer consumer and the VL805 firmware
    // notify need no phandle, so the notifier registers
    // whenever the transport exists. Anything missing leaves
    // consumers deferring, as before.
    let live = if node.firmware_linked {
        LiveFirmwareTransport::new(node.dma_ranges.clone()).map(Arc::new)
    } else {
        None
    };
    let live_clocks = match (&live, node.firmware_clocks_phandle) {
        (Some(transport), Some(phandle)) => Some((phandle, Arc::clone(transport))),
        _ => None,
    };
    let _ = writeln!(
        narf_console::Writer,
        "  bcm2835-mbox {}: bound at {:#x}, firmware node {}, firmware clocks {}, vl805 notify {}",
        node.path,
        node.reg,
        if node.firmware_linked {
            "linked"
        } else {
            "not linked"
        },
        if live.is_some() {
            "live"
        } else {
            "not registered (tree does not state node/link/dma-ranges)"
        },
        if live.is_some() {
            "live"
        } else {
            "not registered"
        },
    );
    *BOUND_DT.lock() = Some(node);
    *BOUND.lock() = Some(mailbox);
    if live.is_some() {
        narf_bus::vl805::register_firmware_notifier(vl805_notifier);
    }
    *LIVE.lock() = live;
    if let Some((phandle, transport)) = live_clocks {
        narf_clk::register_provider(
            phandle,
            narf_lib::sync::shared_arc(FirmwareClockProvider::new(SharedTransport(transport))),
        );
    }
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "bcm2835_mbox_tests.rs"]
mod tests;
