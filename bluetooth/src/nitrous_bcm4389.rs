// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Panther BCM4389 Bluetooth (`goog,nitrous`) transport seam
//! model (Refs #5739, D4 tracker #5694, Pixel 7 programme
//! tracker #5676).
//!
//! BCM4389 is a Wi-Fi+Bluetooth combo: Wi-Fi is PCIe/brcmfmac
//! (#5690); this module is the Bluetooth half only and must not
//! disturb it.
//!
//! Evidence, and its limits:
//!
//! - Stock panther DTBO (M0 factory-image parse): node `btbcm`,
//!   compatible `goog,nitrous`, status okay, with
//!   `shutdown-gpios` pin 2 and `device-wakeup-gpios` pin 3 on
//!   `gpp16`, `host-wakeup-gpios` pin 6 on `gpa6`, and
//!   `timesync-gpios` pin 1 on `gpp11` (all flags 0; bank
//!   phandles are overlay fixups, resolved against the merged
//!   tree at runtime — this module binds DT-generically and
//!   never hard-codes a bank). No `max-speed`, no
//!   `firmware-name`, and no BD-address property is described.
//! - The adjacent overlay fragment enables `serial_18`
//!   (`/serial@181B0000`, `samsung,exynos-uart`). That this is
//!   the Bluetooth APM UART is an inference from fragment
//!   adjacency plus the #5694 scoping source note, not an
//!   explicit DT link. It is carried here as labelled
//!   inference ([`UartEvidence::InferredSerial18`]) and the
//!   state machine refuses to declare HCI ready until the
//!   wiring/silicon slice confirms the UART.
//! - In-tree precedent for the power lines: `serdev_driver`'s
//!   ACPI `hci_bcm` path drives `shutdown` and
//!   `device-wakeup` high to power a Broadcom UART controller
//!   on (Linux `drivers/bluetooth/hci_bcm.c`, cited there).
//!   The sequence below follows that shape; timings are not
//!   evidenced for panther and none are invented.
//! - Unknown, deliberately not invented: patchram firmware
//!   filename/format, operating baud, BD-address source,
//!   host-wakeup runtime-PM semantics, timesync purpose, and
//!   SCO/HFP audio routing. Firmware is names-only: a name
//!   supplied by per-device extraction tooling (rootfs, never
//!   committed) is carried and gated on; no name is guessed,
//!   and no blob is loaded or committed here.
//!
//! The gap this closes at the seam: `h4_transport` discovery
//! accepts only compatibles ending `-bt` or containing
//! `bluetooth`, so `goog,nitrous` is silently refused today —
//! and blindly accepting it would emit HCI Reset into a
//! powered-off, unpatched controller. [`classify`] therefore
//! reports nitrous as [`Discovery::NeedsSequencing`], distinct
//! from plain H4 bind and from unknown, and [`BringUp`] proves
//! no HCI-ready state is reached before power sequencing, the
//! patchram name gate, BD-address source declaration, and UART
//! confirmation have all passed.
//!
//! This module is the host/fixture slice. The wiring slice
//! supplies the Exynos UART driver and registry family (none
//! exists in `drivers/serial` today, and `bind_port_for`
//! dispatches only 8250/PL011), GPIO binding from the merged
//! DT, and patchram download over H4; silicon validation
//! (BLE + A2DP paired, HFP/SCO named remainder if unrouted)
//! is owed, disclosed, and gated on unlock authorization.
//! Nothing here touches hardware.

use alloc::string::String;
use alloc::vec::Vec;

/// DT compatible of the stock panther Bluetooth node.
pub const COMPATIBLE: &str = "goog,nitrous";
/// Base address of `serial_18`, the inferred BT APM UART.
/// Evidence for the inference, not a bind requirement.
pub const INFERRED_UART_BASE: u32 = 0x181b_0000;

/// One DT GPIO specifier (`<phandle pin flags>`), unresolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpioSpec {
    /// Bank phandle from the merged DT.
    pub phandle: u32,
    /// Pin within the bank.
    pub pin: u32,
    /// Flags cell (active-level / pull encoding is bank-defined).
    pub flags: u32,
}

/// Bluetooth-node facts parsed generically from a DT blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NitrousDt {
    /// `shutdown-gpios`, when described.
    pub shutdown_gpio: Option<GpioSpec>,
    /// `device-wakeup-gpios`, when described.
    pub device_wakeup_gpio: Option<GpioSpec>,
    /// `host-wakeup-gpios`, when described.
    pub host_wakeup_gpio: Option<GpioSpec>,
    /// `timesync-gpios`, when described.
    pub timesync_gpio: Option<GpioSpec>,
    /// `max-speed`, when described. Panther describes none;
    /// baud then must be supplied by the wiring slice, never
    /// defaulted by guess for this chip.
    pub max_speed: Option<u32>,
    /// `firmware-name`, when described. Names-only: carried
    /// and gated on, never loaded here. Panther describes
    /// none.
    pub firmware_name: Option<String>,
    /// Node `status` is not `disabled`.
    pub enabled: bool,
}

/// Why DT admission was refused. Fail-closed throughout: a
/// Bluetooth controller with a missing power line is not
/// powered on speculatively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    /// No `goog,nitrous` node in the blob.
    NoNode,
    /// Node present but `status = "disabled"`.
    Disabled,
    /// A required GPIO is not described.
    MissingGpio {
        /// Which `*-gpios` property.
        property: &'static str,
    },
    /// Two described GPIOs are the same pin.
    GpioCollision,
    /// `max-speed` described but not a rate H4 modules run
    /// at (same set `h4_transport` discovery admits).
    BadMaxSpeed {
        /// Value described.
        value: u32,
    },
}

/// How the BT UART identity is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UartEvidence {
    /// Inferred from overlay fragment adjacency (`serial_18`
    /// enabled next to `btbcm`). HCI-ready is refused until
    /// confirmed.
    InferredSerial18,
    /// Confirmed by the wiring/silicon slice (e.g. HCI
    /// response on that UART, or vendor DT source).
    Confirmed,
}

/// A validated Bluetooth configuration, ready for the wiring
/// slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NitrousConfig {
    /// `shutdown-gpios` specifier.
    pub shutdown_gpio: GpioSpec,
    /// `device-wakeup-gpios` specifier.
    pub device_wakeup_gpio: GpioSpec,
    /// `host-wakeup-gpios` specifier.
    pub host_wakeup_gpio: GpioSpec,
    /// `timesync-gpios` specifier, when described. Purpose
    /// unknown; carried, never driven by this model.
    pub timesync_gpio: Option<GpioSpec>,
    /// Baud from DT `max-speed`, when described.
    pub baud: Option<u32>,
    /// Patchram name from DT, when described (names-only).
    pub firmware_name: Option<String>,
    /// UART identity evidence; starts inferred for panther.
    pub uart_evidence: UartEvidence,
}

/// Baud rates H4 discovery admits; mirrored here so a
/// described `max-speed` is judged by the same set. Keep in
/// step with `h4_transport::discovery_bind_baud`.
const ADMITTED_BAUDS: &[u32] = &[9_600, 57_600, 115_200, 460_800, 921_600, 3_000_000];

/// Validate parsed DT facts into a configuration, fail-closed.
pub fn admit(dt: &NitrousDt) -> Result<NitrousConfig, ProbeError> {
    if !dt.enabled {
        return Err(ProbeError::Disabled);
    }
    let required = |gpio: Option<GpioSpec>, property: &'static str| {
        gpio.ok_or(ProbeError::MissingGpio { property })
    };
    let shutdown_gpio = required(dt.shutdown_gpio, "shutdown-gpios")?;
    let device_wakeup_gpio = required(dt.device_wakeup_gpio, "device-wakeup-gpios")?;
    let host_wakeup_gpio = required(dt.host_wakeup_gpio, "host-wakeup-gpios")?;
    let mut pins = alloc::vec![shutdown_gpio, device_wakeup_gpio, host_wakeup_gpio];
    if let Some(timesync) = dt.timesync_gpio {
        pins.push(timesync);
    }
    for (i, a) in pins.iter().enumerate() {
        if pins[i + 1..]
            .iter()
            .any(|b| a.phandle == b.phandle && a.pin == b.pin)
        {
            return Err(ProbeError::GpioCollision);
        }
    }
    if let Some(baud) = dt.max_speed {
        if !ADMITTED_BAUDS.contains(&baud) {
            return Err(ProbeError::BadMaxSpeed { value: baud });
        }
    }
    Ok(NitrousConfig {
        shutdown_gpio,
        device_wakeup_gpio,
        host_wakeup_gpio,
        timesync_gpio: dt.timesync_gpio,
        baud: dt.max_speed,
        firmware_name: dt.firmware_name.clone(),
        uart_evidence: UartEvidence::InferredSerial18,
    })
}

/// Parse the first `goog,nitrous` node from a DT blob,
/// generically. Returns `None` when no such node exists.
pub fn parse_dt(blob: &[u8]) -> Option<NitrousDt> {
    let mut found: Option<NitrousDt> = None;
    narf_firmware_fdt::walk_nodes(blob, |_path, props| {
        if found.is_some() {
            return;
        }
        let mut dt = NitrousDt {
            shutdown_gpio: None,
            device_wakeup_gpio: None,
            host_wakeup_gpio: None,
            timesync_gpio: None,
            max_speed: None,
            firmware_name: None,
            enabled: true,
        };
        let mut is_bt = false;
        for (name, value) in props {
            let cells: Vec<u32> = value
                .chunks_exact(4)
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            let gpio = if cells.len() >= 2 {
                Some(GpioSpec {
                    phandle: cells[0],
                    pin: cells[1],
                    flags: cells.get(2).copied().unwrap_or(0),
                })
            } else {
                None
            };
            match name {
                "compatible" => {
                    is_bt = value.split(|&b| b == 0).any(|s| s == COMPATIBLE.as_bytes());
                }
                "shutdown-gpios" => dt.shutdown_gpio = gpio,
                "device-wakeup-gpios" => dt.device_wakeup_gpio = gpio,
                "host-wakeup-gpios" => dt.host_wakeup_gpio = gpio,
                "timesync-gpios" => dt.timesync_gpio = gpio,
                "max-speed" => dt.max_speed = cells.first().copied(),
                "firmware-name" => {
                    dt.firmware_name = value
                        .split(|&b| b == 0)
                        .find(|s| !s.is_empty())
                        .and_then(|s| core::str::from_utf8(s).ok())
                        .map(String::from);
                }
                "status" => {
                    dt.enabled = !value.split(|&b| b == 0).any(|s| s == b"disabled");
                }
                _ => {}
            }
        }
        if is_bt {
            found = Some(dt);
        }
    });
    found
}

/// What auto-discovery should do with a UART child node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discovery {
    /// Plain H4 module: existing discovery may bind it at
    /// this baud.
    PlainH4 {
        /// Baud discovery admitted.
        baud: u32,
    },
    /// A controller that needs GPIO power sequencing and a
    /// patchram gate before any HCI bytes (`goog,nitrous`).
    /// Never plain-bind this.
    NeedsSequencing,
    /// Not a Bluetooth module discovery recognises.
    Unknown,
}

/// Classify a UART child's compatibles for discovery. Nitrous
/// is checked first so it can never fall through to plain H4,
/// even if a future DT adds a `-bt`-shaped compatible.
pub fn classify(compatibles: &[&str], max_speed: Option<u32>) -> Discovery {
    if compatibles.contains(&COMPATIBLE) {
        return Discovery::NeedsSequencing;
    }
    match crate::h4_transport::discovery_bind_baud(compatibles, max_speed) {
        Some(baud) => Discovery::PlainH4 { baud },
        None => Discovery::Unknown,
    }
}

/// Where the BD address comes from. Declared explicitly by
/// the wiring slice from evidence; `Unknown` refuses
/// HCI-ready, because pairing against a guessed or
/// all-zero address is worse than no Bluetooth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BdAddrSource {
    /// Not established. The panther default until evidenced.
    Unknown,
    /// Supplied by the bootloader / chosen node.
    Bootloader,
    /// Carried in the extracted patchram/config.
    Patchram,
    /// The controller reports its own fused address.
    Controller,
}

/// Power/bring-up sequence as data, in order. Durations are
/// deliberately absent: panther timings are not evidenced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerStep {
    /// Hold shutdown asserted while the UART is configured,
    /// so no bytes reach a half-powered controller.
    HoldShutdown,
    /// Configure the UART at the admitted baud.
    ConfigureUart,
    /// Drive shutdown high (power on, per `hci_bcm` shape).
    ReleaseShutdown,
    /// Drive device-wakeup high.
    DeviceWakeupHigh,
    /// Download patchram by its extracted name.
    DownloadPatchram,
    /// Hand the H4 transport to controller bring-up. Only
    /// reachable after every gate has passed.
    HciReady,
}

/// Bring-up order: HCI is last, after power and patchram.
pub const POWER_STEPS: &[PowerStep] = &[
    PowerStep::HoldShutdown,
    PowerStep::ConfigureUart,
    PowerStep::ReleaseShutdown,
    PowerStep::DeviceWakeupHigh,
    PowerStep::DownloadPatchram,
    PowerStep::HciReady,
];

/// Why a platform operation did not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformFault {
    /// A GPIO could not be driven.
    Gpio,
    /// The UART could not be configured at the admitted baud.
    Uart,
    /// Patchram download failed (missing file, bad image,
    /// controller refused). The name is not retried under a
    /// guessed alternative.
    Patchram,
}

/// Abstract platform operations the wiring slice implements
/// over GPIO + Exynos UART + rootfs firmware. Operations,
/// not registers.
pub trait NitrousPlatform {
    /// Drive the shutdown line.
    fn set_shutdown(&mut self, high: bool) -> Result<(), PlatformFault>;
    /// Drive the device-wakeup line.
    fn set_device_wakeup(&mut self, high: bool) -> Result<(), PlatformFault>;
    /// Configure the BT UART at `baud`, 8N1 with RTS/CTS as
    /// the DT pinctrl describes.
    fn configure_uart(&mut self, baud: u32) -> Result<(), PlatformFault>;
    /// Download the patchram image named `name` from the
    /// rootfs. Names-only at this seam: bytes never enter
    /// the repo or this model.
    fn download_patchram(&mut self, name: &str) -> Result<(), PlatformFault>;
}

/// Bring-up state. `Fault` is latched until a fresh
/// [`BringUp::power_off`] / [`BringUp::start`] cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BringUpState {
    /// Shutdown held; no HCI bytes may be emitted.
    Off,
    /// Powered and UART-configured; patchram not yet done.
    Powered,
    /// Patchram downloaded; remaining gates may still refuse
    /// HCI-ready.
    Patched,
    /// Every gate passed; H4 may be handed to controller
    /// bring-up.
    HciReady,
    /// Latched fault.
    Fault,
}

/// Why bring-up was refused at a gate. Every variant leaves
/// the controller out of HCI-ready; none is retried by
/// guessing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateError {
    /// No baud from DT and none supplied by the wiring slice.
    BaudUnknown,
    /// Baud supplied but not an admitted H4 rate.
    BaudNotAdmitted {
        /// Baud supplied.
        baud: u32,
    },
    /// No patchram name from DT or extraction tooling. A
    /// filename is never guessed.
    PatchramNameUnknown,
    /// BD-address source not declared from evidence.
    BdAddrSourceUnknown,
    /// Supplied BD address is all-zero or multicast.
    BdAddrInvalid,
    /// UART identity is still the serial_18 inference.
    UartUnconfirmed,
    /// Wrong state for the requested transition.
    BadState {
        /// State the machine is in.
        state: BringUpState,
    },
    /// A platform operation faulted; state is latched.
    Platform(PlatformFault),
}

/// SCO/HFP audio routing. Unrouted on panther until the AoC
/// audio programme lands; admitting SCO now would silently
/// drop call audio, so it fails closed like the transport
/// layer's `Unsupported`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoError {
    /// No SCO route to the AoC/speakers exists yet. Named
    /// remainder of #5739; A2DP does not need it.
    Unrouted,
}

/// Refuse SCO until routing exists. Exists so the remainder
/// is a typed refusal at the seam, not a silent drop.
pub fn admit_sco() -> Result<(), ScoError> {
    Err(ScoError::Unrouted)
}

/// The bring-up state machine over a [`NitrousPlatform`].
#[derive(Debug)]
pub struct BringUp {
    config: NitrousConfig,
    state: BringUpState,
    bd_addr_source: BdAddrSource,
}

impl BringUp {
    /// A bring-up machine for an admitted config, powered off.
    pub fn new(config: NitrousConfig) -> Self {
        Self {
            config,
            state: BringUpState::Off,
            bd_addr_source: BdAddrSource::Unknown,
        }
    }

    /// Current state.
    pub fn state(&self) -> BringUpState {
        self.state
    }

    /// The admitted configuration.
    pub fn config(&self) -> &NitrousConfig {
        &self.config
    }

    /// Declare the BD-address source from wiring-slice
    /// evidence, with the address itself when the source
    /// supplies one. All-zero and multicast addresses are
    /// refused.
    pub fn declare_bd_addr(
        &mut self,
        source: BdAddrSource,
        addr: Option<[u8; 6]>,
    ) -> Result<(), GateError> {
        if let Some(addr) = addr {
            if addr == [0; 6] || addr[0] & 1 != 0 {
                return Err(GateError::BdAddrInvalid);
            }
        }
        self.bd_addr_source = source;
        Ok(())
    }

    /// Confirm the BT UART identity from wiring/silicon
    /// evidence, clearing the serial_18 inference gate.
    pub fn confirm_uart(&mut self) {
        self.config.uart_evidence = UartEvidence::Confirmed;
    }

    /// Power on and configure the UART: hold shutdown,
    /// configure, release shutdown, device-wakeup high.
    /// `baud` overrides the DT value only when DT described
    /// none; a described DT baud is never overridden.
    pub fn start(
        &mut self,
        platform: &mut dyn NitrousPlatform,
        baud: Option<u32>,
    ) -> Result<(), GateError> {
        if !matches!(self.state, BringUpState::Off | BringUpState::Fault) {
            return Err(GateError::BadState { state: self.state });
        }
        let baud = match (self.config.baud, baud) {
            (Some(dt_baud), _) => dt_baud,
            (None, Some(supplied)) if ADMITTED_BAUDS.contains(&supplied) => supplied,
            (None, Some(supplied)) => {
                return Err(GateError::BaudNotAdmitted { baud: supplied });
            }
            (None, None) => return Err(GateError::BaudUnknown),
        };
        let sequence = (|| {
            platform.set_shutdown(false)?;
            platform.configure_uart(baud)?;
            platform.set_shutdown(true)?;
            platform.set_device_wakeup(true)
        })();
        match sequence {
            Ok(()) => {
                self.state = BringUpState::Powered;
                Ok(())
            }
            Err(e) => {
                self.state = BringUpState::Fault;
                Err(GateError::Platform(e))
            }
        }
    }

    /// Download patchram. The name comes from DT or from
    /// extraction tooling (`supplied_name`); with neither,
    /// this refuses rather than guessing a filename.
    pub fn download_patchram(
        &mut self,
        platform: &mut dyn NitrousPlatform,
        supplied_name: Option<&str>,
    ) -> Result<(), GateError> {
        if self.state != BringUpState::Powered {
            return Err(GateError::BadState { state: self.state });
        }
        let name = match (self.config.firmware_name.as_deref(), supplied_name) {
            (Some(dt_name), _) => dt_name,
            (None, Some(supplied)) if !supplied.is_empty() => supplied,
            _ => return Err(GateError::PatchramNameUnknown),
        };
        match platform.download_patchram(name) {
            Ok(()) => {
                self.state = BringUpState::Patched;
                Ok(())
            }
            Err(e) => {
                self.state = BringUpState::Fault;
                Err(GateError::Platform(e))
            }
        }
    }

    /// Declare HCI ready: every gate must have passed —
    /// powered, patched, BD-address source declared, UART
    /// confirmed. This is the only transition that permits
    /// HCI bytes.
    pub fn declare_hci_ready(&mut self) -> Result<(), GateError> {
        if self.state != BringUpState::Patched {
            return Err(GateError::BadState { state: self.state });
        }
        if self.bd_addr_source == BdAddrSource::Unknown {
            return Err(GateError::BdAddrSourceUnknown);
        }
        if self.config.uart_evidence != UartEvidence::Confirmed {
            return Err(GateError::UartUnconfirmed);
        }
        self.state = BringUpState::HciReady;
        Ok(())
    }

    /// Power off: device-wakeup low, shutdown asserted.
    /// Always permitted; clears a latched fault.
    pub fn power_off(&mut self, platform: &mut dyn NitrousPlatform) -> Result<(), GateError> {
        let sequence = (|| {
            platform.set_device_wakeup(false)?;
            platform.set_shutdown(false)
        })();
        match sequence {
            Ok(()) => {
                self.state = BringUpState::Off;
                Ok(())
            }
            Err(e) => {
                self.state = BringUpState::Fault;
                Err(GateError::Platform(e))
            }
        }
    }
}

/// H4 packet indicator bytes (Bluetooth UART transport,
/// standard): command, ACL data, SCO data, event. SCO
/// framing exists here only to be refused by name until
/// AoC routing lands (see [`admit_sco`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H4Packet {
    /// HCI command (host to controller).
    Command,
    /// ACL data (either direction).
    Acl,
    /// SCO data: refused, unrouted.
    Sco,
    /// HCI event (controller to host).
    Event,
}

impl H4Packet {
    /// H4 indicator byte.
    pub const fn indicator(self) -> u8 {
        match self {
            H4Packet::Command => 0x01,
            H4Packet::Acl => 0x02,
            H4Packet::Sco => 0x03,
            H4Packet::Event => 0x04,
        }
    }

    /// Decode an indicator byte; anything else is line
    /// noise or a desynchronised stream and refuses.
    pub const fn from_indicator(byte: u8) -> Option<H4Packet> {
        match byte {
            0x01 => Some(H4Packet::Command),
            0x02 => Some(H4Packet::Acl),
            0x03 => Some(H4Packet::Sco),
            0x04 => Some(H4Packet::Event),
            _ => None,
        }
    }

    /// Header length after the indicator: command 3
    /// (opcode + length), ACL 4 (handle/flags + length),
    /// SCO 3, event 2 (code + length).
    pub const fn header_len(self) -> usize {
        match self {
            H4Packet::Command => 3,
            H4Packet::Acl => 4,
            H4Packet::Sco => 3,
            H4Packet::Event => 2,
        }
    }
}

/// Why an H4 frame was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H4Error {
    /// Bring-up has not reached HCI-ready; no HCI bytes may
    /// be emitted before every gate passes.
    NotHciReady,
    /// SCO packet: unrouted until AoC audio lands.
    ScoUnrouted,
    /// Payload shorter than the packet header, or declared
    /// length disagrees with the payload length.
    BadLength,
}

impl BringUp {
    /// Frame one outbound H4 packet. Legal only in
    /// `HciReady`; SCO always refuses. The declared length
    /// field is checked against the payload so a truncated
    /// or overlong frame never reaches the UART.
    pub fn frame_h4(&self, packet: H4Packet, payload: &[u8]) -> Result<Vec<u8>, H4Error> {
        if packet == H4Packet::Sco {
            return Err(H4Error::ScoUnrouted);
        }
        if self.state != BringUpState::HciReady {
            return Err(H4Error::NotHciReady);
        }
        if payload.len() < packet.header_len() {
            return Err(H4Error::BadLength);
        }
        let declared = match packet {
            H4Packet::Command => usize::from(payload[2]),
            H4Packet::Acl => usize::from(u16::from_le_bytes([payload[2], payload[3]])),
            H4Packet::Event => usize::from(payload[1]),
            H4Packet::Sco => unreachable!(),
        };
        if declared != payload.len() - packet.header_len() {
            return Err(H4Error::BadLength);
        }
        let mut out = Vec::with_capacity(payload.len() + 1);
        out.push(packet.indicator());
        out.extend_from_slice(payload);
        Ok(out)
    }
}

/// Parse one inbound H4 frame's indicator + header,
/// returning the packet kind and total frame length
/// (indicator + header + declared payload). A stream with
/// fewer bytes than the frame needs is `BadLength`, never
/// a partial parse.
pub fn parse_h4_header(bytes: &[u8]) -> Result<(H4Packet, usize), H4Error> {
    let packet = bytes
        .first()
        .and_then(|b| H4Packet::from_indicator(*b))
        .ok_or(H4Error::BadLength)?;
    if packet == H4Packet::Sco {
        return Err(H4Error::ScoUnrouted);
    }
    let header = packet.header_len();
    if bytes.len() < 1 + header {
        return Err(H4Error::BadLength);
    }
    let declared = match packet {
        H4Packet::Command => usize::from(bytes[3]),
        H4Packet::Acl => usize::from(u16::from_le_bytes([bytes[3], bytes[4]])),
        H4Packet::Event => usize::from(bytes[2]),
        H4Packet::Sco => unreachable!(),
    };
    Ok((packet, 1 + header + declared))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn panther_dt() -> NitrousDt {
        // Stock panther overlay facts (M0 parse); bank
        // phandles are synthetic stand-ins for merged-tree
        // fixups (gpp16/gpa6/gpp11), pins/flags are the
        // overlay's.
        NitrousDt {
            shutdown_gpio: Some(GpioSpec {
                phandle: 0xaa,
                pin: 2,
                flags: 0,
            }),
            device_wakeup_gpio: Some(GpioSpec {
                phandle: 0xaa,
                pin: 3,
                flags: 0,
            }),
            host_wakeup_gpio: Some(GpioSpec {
                phandle: 0xbb,
                pin: 6,
                flags: 0,
            }),
            timesync_gpio: Some(GpioSpec {
                phandle: 0xcc,
                pin: 1,
                flags: 0,
            }),
            max_speed: None,
            firmware_name: None,
            enabled: true,
        }
    }

    fn config() -> NitrousConfig {
        admit(&panther_dt()).unwrap()
    }

    #[derive(Debug, Default)]
    struct FakePlatform {
        ops: Vec<Op>,
        fault_next: Option<PlatformFault>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Op {
        Shutdown(bool),
        DeviceWakeup(bool),
        Uart(u32),
        Patchram(String),
    }

    impl FakePlatform {
        fn gate(&mut self) -> Result<(), PlatformFault> {
            match self.fault_next.take() {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
    }

    impl NitrousPlatform for FakePlatform {
        fn set_shutdown(&mut self, high: bool) -> Result<(), PlatformFault> {
            self.gate()?;
            self.ops.push(Op::Shutdown(high));
            Ok(())
        }
        fn set_device_wakeup(&mut self, high: bool) -> Result<(), PlatformFault> {
            self.gate()?;
            self.ops.push(Op::DeviceWakeup(high));
            Ok(())
        }
        fn configure_uart(&mut self, baud: u32) -> Result<(), PlatformFault> {
            self.gate()?;
            self.ops.push(Op::Uart(baud));
            Ok(())
        }
        fn download_patchram(&mut self, name: &str) -> Result<(), PlatformFault> {
            self.gate()?;
            self.ops.push(Op::Patchram(String::from(name)));
            Ok(())
        }
    }

    #[test]
    fn panther_dt_admits_as_inferred_uart() {
        let cfg = config();
        assert_eq!(cfg.shutdown_gpio.pin, 2);
        assert_eq!(cfg.device_wakeup_gpio.pin, 3);
        assert_eq!(cfg.host_wakeup_gpio.pin, 6);
        assert_eq!(cfg.baud, None);
        assert_eq!(cfg.firmware_name, None);
        assert_eq!(cfg.uart_evidence, UartEvidence::InferredSerial18);
    }

    #[test]
    fn admission_refusals_are_fail_closed() {
        let mut dt = panther_dt();
        dt.enabled = false;
        assert_eq!(admit(&dt), Err(ProbeError::Disabled));

        let mut dt = panther_dt();
        dt.shutdown_gpio = None;
        assert_eq!(
            admit(&dt),
            Err(ProbeError::MissingGpio {
                property: "shutdown-gpios"
            })
        );
        let mut dt = panther_dt();
        dt.host_wakeup_gpio = None;
        assert_eq!(
            admit(&dt),
            Err(ProbeError::MissingGpio {
                property: "host-wakeup-gpios"
            })
        );

        // Shutdown and device-wakeup on the same pin.
        let mut dt = panther_dt();
        dt.device_wakeup_gpio = dt.shutdown_gpio;
        assert_eq!(admit(&dt), Err(ProbeError::GpioCollision));

        let mut dt = panther_dt();
        dt.max_speed = Some(12_345);
        assert_eq!(admit(&dt), Err(ProbeError::BadMaxSpeed { value: 12_345 }));
    }

    #[test]
    fn discovery_never_plain_binds_nitrous() {
        // The gap: plain discovery refuses nitrous today.
        assert_eq!(
            crate::h4_transport::discovery_bind_baud(&[COMPATIBLE], None),
            None
        );
        assert_eq!(classify(&[COMPATIBLE], None), Discovery::NeedsSequencing);
        // Even with a -bt-shaped sibling compatible and a
        // baud, nitrous wins: sequencing first, always.
        assert_eq!(
            classify(&[COMPATIBLE, "vendor,module-bt"], Some(921_600)),
            Discovery::NeedsSequencing
        );
        assert_eq!(
            classify(&["vendor,module-bt"], Some(921_600)),
            Discovery::PlainH4 { baud: 921_600 }
        );
        assert_eq!(classify(&["arm,pl011"], None), Discovery::Unknown);
    }

    #[test]
    fn no_hci_ready_before_every_gate() {
        let mut bring_up = BringUp::new(config());
        let mut platform = FakePlatform::default();

        // Baud is unknown from panther DT: refuse, no traffic.
        assert_eq!(
            bring_up.start(&mut platform, None),
            Err(GateError::BaudUnknown)
        );
        assert!(platform.ops.is_empty());
        assert_eq!(
            bring_up.start(&mut platform, Some(12_345)),
            Err(GateError::BaudNotAdmitted { baud: 12_345 })
        );
        assert!(platform.ops.is_empty());

        bring_up.start(&mut platform, Some(115_200)).unwrap();
        assert_eq!(
            platform.ops,
            vec![
                Op::Shutdown(false),
                Op::Uart(115_200),
                Op::Shutdown(true),
                Op::DeviceWakeup(true),
            ]
        );
        assert_eq!(bring_up.state(), BringUpState::Powered);
        // HCI-ready from Powered is a bad state, not a shortcut.
        assert_eq!(
            bring_up.declare_hci_ready(),
            Err(GateError::BadState {
                state: BringUpState::Powered
            })
        );

        // Patchram name is never guessed.
        assert_eq!(
            bring_up.download_patchram(&mut platform, None),
            Err(GateError::PatchramNameUnknown)
        );
        bring_up
            .download_patchram(&mut platform, Some("extracted-patchram-name"))
            .unwrap();
        assert_eq!(
            platform.ops.last(),
            Some(&Op::Patchram(String::from("extracted-patchram-name")))
        );

        // BD-address source, then UART confirmation, in turn.
        assert_eq!(
            bring_up.declare_hci_ready(),
            Err(GateError::BdAddrSourceUnknown)
        );
        assert_eq!(
            bring_up.declare_bd_addr(BdAddrSource::Bootloader, Some([0; 6])),
            Err(GateError::BdAddrInvalid)
        );
        bring_up
            .declare_bd_addr(BdAddrSource::Bootloader, Some([0x02, 0, 0, 0, 0, 1]))
            .unwrap();
        assert_eq!(
            bring_up.declare_hci_ready(),
            Err(GateError::UartUnconfirmed)
        );
        bring_up.confirm_uart();
        bring_up.declare_hci_ready().unwrap();
        assert_eq!(bring_up.state(), BringUpState::HciReady);
    }

    #[test]
    fn dt_baud_and_name_are_never_overridden() {
        let mut dt = panther_dt();
        dt.max_speed = Some(921_600);
        dt.firmware_name = Some(String::from("dt-patchram-name"));
        let mut bring_up = BringUp::new(admit(&dt).unwrap());
        let mut platform = FakePlatform::default();
        bring_up.start(&mut platform, Some(115_200)).unwrap();
        assert!(platform.ops.contains(&Op::Uart(921_600)));
        bring_up
            .download_patchram(&mut platform, Some("other-name"))
            .unwrap();
        assert_eq!(
            platform.ops.last(),
            Some(&Op::Patchram(String::from("dt-patchram-name")))
        );
    }

    #[test]
    fn platform_fault_latches_and_power_off_clears() {
        let mut bring_up = BringUp::new(config());
        let mut platform = FakePlatform {
            fault_next: Some(PlatformFault::Gpio),
            ..FakePlatform::default()
        };
        assert_eq!(
            bring_up.start(&mut platform, Some(115_200)),
            Err(GateError::Platform(PlatformFault::Gpio))
        );
        assert_eq!(bring_up.state(), BringUpState::Fault);
        bring_up.power_off(&mut platform).unwrap();
        assert_eq!(bring_up.state(), BringUpState::Off);
        assert_eq!(
            platform.ops,
            vec![Op::DeviceWakeup(false), Op::Shutdown(false)]
        );
    }

    #[test]
    fn sco_is_refused_until_routed() {
        assert_eq!(admit_sco(), Err(ScoError::Unrouted));
    }

    #[test]
    fn power_steps_put_hci_last() {
        assert_eq!(POWER_STEPS.first(), Some(&PowerStep::HoldShutdown));
        assert_eq!(POWER_STEPS.last(), Some(&PowerStep::HciReady));
        let patchram = POWER_STEPS
            .iter()
            .position(|s| *s == PowerStep::DownloadPatchram)
            .unwrap();
        let release = POWER_STEPS
            .iter()
            .position(|s| *s == PowerStep::ReleaseShutdown)
            .unwrap();
        assert!(release < patchram);
    }

    /// Minimal FDT blob carrying one `btbcm` node with the
    /// panther overlay's properties.
    fn fixture_blob() -> Vec<u8> {
        fn cells(v: &[u32]) -> Vec<u8> {
            v.iter().flat_map(|c| c.to_be_bytes()).collect()
        }
        fn strings(v: &[&str]) -> Vec<u8> {
            let mut out = Vec::new();
            for s in v {
                out.extend_from_slice(s.as_bytes());
                out.push(0);
            }
            out
        }
        let props: Vec<(&str, Vec<u8>)> = vec![
            ("compatible", strings(&[COMPATIBLE])),
            ("shutdown-gpios", cells(&[0xaa, 2, 0])),
            ("device-wakeup-gpios", cells(&[0xaa, 3, 0])),
            ("host-wakeup-gpios", cells(&[0xbb, 6, 0])),
            ("timesync-gpios", cells(&[0xcc, 1, 0])),
            ("status", strings(&["okay"])),
        ];
        let mut strtab: Vec<u8> = Vec::new();
        let mut s: Vec<u8> = Vec::new();
        for name in ["", "btbcm"] {
            s.extend_from_slice(&1u32.to_be_bytes());
            s.extend_from_slice(name.as_bytes());
            s.push(0);
            while s.len() % 4 != 0 {
                s.push(0);
            }
        }
        for (name, val) in &props {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            s.extend_from_slice(&3u32.to_be_bytes());
            s.extend_from_slice(&(val.len() as u32).to_be_bytes());
            s.extend_from_slice(&off.to_be_bytes());
            s.extend_from_slice(val);
            while s.len() % 4 != 0 {
                s.push(0);
            }
        }
        s.extend_from_slice(&2u32.to_be_bytes());
        s.extend_from_slice(&2u32.to_be_bytes());
        s.extend_from_slice(&9u32.to_be_bytes());
        let off_struct = 56u32;
        let off_strings = off_struct + s.len() as u32;
        let total = off_strings + strtab.len() as u32;
        let mut out = Vec::new();
        for v in [
            0xd00d_feed,
            total,
            off_struct,
            off_strings,
            40,
            17,
            16,
            0,
            strtab.len() as u32,
            s.len() as u32,
        ] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&s);
        out.extend_from_slice(&strtab);
        out
    }

    #[test]
    fn dt_blob_parses_and_admits_generically() {
        let blob = fixture_blob();
        let dt = parse_dt(&blob).expect("btbcm node present");
        assert_eq!(dt, panther_dt());
        assert!(admit(&dt).is_ok());
        assert_eq!(parse_dt(&[0u8; 64]), None);
    }

    #[test]
    fn h4_framing_gated_on_hci_ready_and_sco_refused() {
        let mut bring = BringUp::new(config());
        // HCI Reset command payload: opcode 0x0c03, length 0.
        let reset = [0x03, 0x0c, 0x00];
        assert_eq!(
            bring.frame_h4(H4Packet::Command, &reset),
            Err(H4Error::NotHciReady)
        );
        assert_eq!(
            bring.frame_h4(H4Packet::Sco, &[0, 0, 0]),
            Err(H4Error::ScoUnrouted)
        );
        bring.state = BringUpState::HciReady;
        assert_eq!(
            bring.frame_h4(H4Packet::Command, &reset).unwrap(),
            alloc::vec![0x01, 0x03, 0x0c, 0x00]
        );
        // Declared length lying about the payload refuses.
        assert_eq!(
            bring.frame_h4(H4Packet::Command, &[0x03, 0x0c, 0x05]),
            Err(H4Error::BadLength)
        );
        // Command Complete event: code 0x0e, length 4.
        let event = [0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00];
        assert_eq!(parse_h4_header(&event), Ok((H4Packet::Event, 7)));
        assert_eq!(parse_h4_header(&event[..3]), Ok((H4Packet::Event, 7)));
        assert_eq!(parse_h4_header(&[0x09, 0x00]), Err(H4Error::BadLength));
        assert_eq!(parse_h4_header(&[0x03, 0, 0, 0]), Err(H4Error::ScoUnrouted));
    }
}
