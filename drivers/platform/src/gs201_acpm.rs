// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources consulted for portions of this file:
// - drivers/firmware/samsung/exynos-acpm.c (GPL-2.0-only):
//   ACPM IPC channel model the census mirrors.
// - drivers/firmware/samsung/exynos-acpm-dvfs.c
//   (GPL-2.0-only): DVFS consumer of an ACPM channel.
// - Documentation/devicetree/bindings/firmware/samsung,
//   exynos-acpm.yaml (GPL-2.0-only OR BSD-2-Clause): node
//   shapes. Modified for NARF. Attribution updated
//   2026-12-31.

//! GS201 ACPM transport seam (Pixel 7 programme #5730,
//! tracker #5676): the DT census of the ACPM IPC block and
//! its consumers, plus the mockable transport trait the
//! S2MP regulator provider (#5679) and DVFS (#5691) sit
//! behind.
//!
//! Stock panther shape (bound generically, nothing
//! panther-hardcoded):
//!
//! ```text
//! /acpm_ipc  google,gs-acpm-ipc
//!     reg = <0x18210000 0x1000>, <0x18500000 0x48000>,
//!           <0x1802048c 0x14>; interrupts; acpm-ipc-channel <12>
//!     initdata-base / fvmap_addr / dump-base / dump-size
//! /acpm      google,gs-acpm, acpm-ipc-channel <4>
//! /acpm_mfd_bus@18100000  google,i2c-acpm, status okay
//! /acpm_mfd_bus@18110000  google,i2c-acpm, status okay
//! consumers with acpm-ipc-channel: vendor clock <0>,
//!     DVFS manager <1>, TMU <9>, SLC <10>, ...
//! ```
//!
//! The S2MP PMICs hang off the `google,i2c-acpm` buses:
//! their registers are reached by asking ACPM firmware,
//! not by AP I2C. That makes this seam a hard dependency
//! of the regulator lane, and its failure mode matters:
//! a guessed message encoding sent to always-on firmware
//! can move a rail. So the seam is fail-closed in layers:
//!
//! 1. [`AcpmSeam::send`] refuses with
//!    [`AcpmError::EncodingUnproven`] until the caller
//!    constructs the seam with `encoding_proven` — a flag
//!    only whoever validated an encoding on silicon (or
//!    against firmware documentation) may set. The
//!    transport is not even consulted before that check.
//! 2. With encoding proven but no transport installed,
//!    [`AcpmError::NoTransport`]: the production default.
//!    No MMIO window is claimed and no register is touched
//!    by this module; the mailbox/doorbell programming is
//!    the transport implementation's evidenced work.
//! 3. A channel the census did not find a consumer for is
//!    [`AcpmError::UnknownChannel`], and a census with two
//!    consumers on one channel fails
//!    [`AcpmCensus::validate`] instead of arbitrating by
//!    guesswork.
//!
//! Messages are opaque word slices at this layer: DVFS
//! word layout lives in `narf_power::acpm_cpufreq` behind
//! its own evidence gate, regulator encodings in the
//! regulator lane. This seam owns routing and refusal,
//! never encoding.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

/// ACPM IPC block compatible (stock panther `/acpm_ipc`).
pub const COMPATIBLE_ACPM_IPC: &str = "google,gs-acpm-ipc";
/// ACPM core compatible (stock panther `/acpm`).
pub const COMPATIBLE_ACPM: &str = "google,gs-acpm";
/// ACPM MFD bus compatible: S2MP PMICs sit behind these.
pub const COMPATIBLE_ACPM_I2C_BUS: &str = "google,i2c-acpm";

/// The `/acpm_ipc` node, as stated by the tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpcNode {
    /// Full node path.
    pub path: String,
    /// Translated `reg` windows, in tree order.
    pub regs: Vec<(u64, u64)>,
    /// The IPC block's own `acpm-ipc-channel`, when stated.
    pub channel: Option<u32>,
    /// Raw `interrupts` cells, uninterpreted (the interrupt
    /// parent owns their meaning).
    pub interrupt_cells: Vec<u32>,
    /// `initdata-base`, when stated.
    pub initdata_base: Option<u32>,
    /// `fvmap_addr`, when stated.
    pub fvmap_addr: Option<u32>,
    /// `dump-base` / `dump-size`, when stated.
    pub dump: Option<(u32, u32)>,
}

/// One `google,i2c-acpm` MFD bus node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MfdBusNode {
    /// Full node path.
    pub path: String,
    /// Node phandle: what PMIC children name as parent.
    pub phandle: Option<u32>,
    /// `status` is okay/absent.
    pub enabled: bool,
}

/// One node stating an `acpm-ipc-channel`: a channel
/// consumer (or the IPC/core blocks themselves).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelUse {
    /// Full node path.
    pub path: String,
    /// First compatible string, when stated.
    pub compatible: Option<String>,
    /// The channel number as stated.
    pub channel: u32,
}

/// Everything ACPM-shaped one tree states.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcpmCensus {
    /// The IPC block, when present.
    pub ipc: Option<IpcNode>,
    /// MFD buses, in tree order.
    pub mfd_buses: Vec<MfdBusNode>,
    /// Channel consumers, in tree order.
    pub channels: Vec<ChannelUse>,
}

/// Why a census is not usable as a routing table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CensusError {
    /// Consumers exist but no `google,gs-acpm-ipc` block:
    /// nothing could carry a message.
    NoIpcNode,
    /// Two consumers claim one channel. The firmware
    /// arbitrates by channel, so this is a tree defect to
    /// refuse, not a queue to invent.
    DuplicateChannel {
        /// The contested channel.
        channel: u32,
    },
}

impl AcpmCensus {
    /// Channel numbers with a stated consumer.
    pub fn known_channel(&self, channel: u32) -> bool {
        self.channels.iter().any(|use_| use_.channel == channel)
    }

    /// Structural checks a routing table must pass. An
    /// empty census (no ACPM in the tree) is valid: the
    /// seam then refuses every send as unknown-channel.
    pub fn validate(&self) -> Result<(), CensusError> {
        if self.ipc.is_none() && (!self.channels.is_empty() || !self.mfd_buses.is_empty()) {
            return Err(CensusError::NoIpcNode);
        }
        for (i, a) in self.channels.iter().enumerate() {
            if self.channels[i + 1..]
                .iter()
                .any(|b| b.channel == a.channel)
            {
                return Err(CensusError::DuplicateChannel { channel: a.channel });
            }
        }
        Ok(())
    }
}

fn prop_cells(value: &[u8]) -> Vec<u32> {
    value
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

fn first_cell(value: &[u8]) -> Option<u32> {
    prop_cells(value).into_iter().next()
}

/// Census every ACPM-shaped node in `blob`, in tree order.
/// Disabled MFD buses are recorded as disabled; consumers
/// are recorded regardless of status so a duplicate
/// channel is caught even on a disabled node.
pub fn census_dt(blob: &[u8]) -> AcpmCensus {
    let mut census = AcpmCensus::default();
    fdt::walk_with_translation(blob, |path, props, cells, translator| {
        let mut compatible: Option<String> = None;
        let mut is_ipc = false;
        let mut is_bus = false;
        let mut channel = None;
        let mut regs = Vec::new();
        let mut interrupt_cells = Vec::new();
        let mut initdata_base = None;
        let mut fvmap_addr = None;
        let mut dump_base = None;
        let mut dump_size = None;
        for (name, value) in props {
            match name {
                "compatible" => {
                    fdt::for_each_compatible_string(value, |text| {
                        if compatible.is_none() {
                            compatible = Some(String::from(text));
                        }
                        if text == COMPATIBLE_ACPM_IPC {
                            is_ipc = true;
                        }
                        if text == COMPATIBLE_ACPM_I2C_BUS {
                            is_bus = true;
                        }
                    });
                }
                "acpm-ipc-channel" => channel = first_cell(value),
                "reg" => {
                    let mut index = 0;
                    while let Some(window) = translator.translate_reg(cells, value, index) {
                        regs.push(window);
                        index += 1;
                    }
                }
                "interrupts" => interrupt_cells = prop_cells(value),
                "initdata-base" => initdata_base = first_cell(value),
                "fvmap_addr" => fvmap_addr = first_cell(value),
                "dump-base" => dump_base = first_cell(value),
                "dump-size" => dump_size = first_cell(value),
                _ => {}
            }
        }
        if !is_ipc && !is_bus && channel.is_none() {
            return;
        }
        let mut full = String::new();
        for i in 0..path.depth() as usize {
            full.push('/');
            full.push_str(path.segment(i).unwrap_or(""));
        }
        if is_ipc && census.ipc.is_none() {
            census.ipc = Some(IpcNode {
                path: full.clone(),
                regs,
                channel,
                interrupt_cells,
                initdata_base,
                fvmap_addr,
                dump: match (dump_base, dump_size) {
                    (Some(base), Some(size)) => Some((base, size)),
                    _ => None,
                },
            });
        }
        if is_bus {
            census.mfd_buses.push(MfdBusNode {
                path: full.clone(),
                phandle: fdt::prop_phandle(props),
                enabled: fdt::node_status(props) == fdt::Status::Okay,
            });
        }
        if let Some(channel) = channel {
            census.channels.push(ChannelUse {
                path: full,
                compatible,
                channel,
            });
        }
    });
    census
}

/// Why a send was refused or failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AcpmError {
    /// Message encoding not proven for this firmware; the
    /// transport was not consulted. The production state.
    EncodingUnproven,
    /// Encoding proven but no transport installed.
    NoTransport,
    /// No consumer in the census owns this channel.
    UnknownChannel,
    /// The transport itself failed (timeout, firmware
    /// error, ...). Detail is the transport's to log.
    TransportFailed,
}

/// One ACPM message: opaque words. Encodings belong to
/// the consumer lanes behind their own evidence gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpmMessage {
    /// Message words, consumer-encoded.
    pub words: Vec<u32>,
}

/// One ACPM reply: opaque words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpmResponse {
    /// Reply words, consumer-decoded.
    pub words: Vec<u32>,
}

/// The transport a regulator/DVFS consumer sits behind.
/// Implementations own the mailbox programming and must
/// only be installed once that programming is evidenced;
/// tests install a mock.
pub trait AcpmTransport: Send + Sync + core::fmt::Debug {
    /// Send one message on `channel`, await its reply.
    fn transact(&self, channel: u32, message: &AcpmMessage) -> Result<AcpmResponse, AcpmError>;
}

/// The production transport today: there is none, and it
/// says so instead of touching registers.
#[derive(Debug)]
pub struct NoTransport;

impl AcpmTransport for NoTransport {
    fn transact(&self, _channel: u32, _message: &AcpmMessage) -> Result<AcpmResponse, AcpmError> {
        Err(AcpmError::NoTransport)
    }
}

/// Routing + refusal in front of a transport.
#[derive(Debug)]
pub struct AcpmSeam<T: AcpmTransport> {
    census: AcpmCensus,
    transport: Option<T>,
    encoding_proven: bool,
}

impl<T: AcpmTransport> AcpmSeam<T> {
    /// A seam over `census`. `encoding_proven` may only be
    /// set by whoever validated the message encodings for
    /// this firmware; everyone else passes `false` and
    /// every send refuses before touching the transport.
    pub fn new(census: AcpmCensus, transport: Option<T>, encoding_proven: bool) -> Self {
        Self {
            census,
            transport,
            encoding_proven,
        }
    }

    /// The census this seam routes by.
    pub fn census(&self) -> &AcpmCensus {
        &self.census
    }

    /// Send `message` on `channel`, fail-closed in the
    /// order documented at module level.
    pub fn send(&self, channel: u32, message: &AcpmMessage) -> Result<AcpmResponse, AcpmError> {
        if !self.encoding_proven {
            return Err(AcpmError::EncodingUnproven);
        }
        if !self.census.known_channel(channel) {
            return Err(AcpmError::UnknownChannel);
        }
        match &self.transport {
            None => Err(AcpmError::NoTransport),
            Some(transport) => transport.transact(channel, message),
        }
    }
}

static BOUND: IrqSafeSpinLock<Option<AcpmCensus>> = IrqSafeSpinLock::new(None);

/// The census bound at probe, when an ACPM node probed.
pub fn bound() -> Option<AcpmCensus> {
    BOUND.lock().clone()
}

/// Register the DT matches. Probe records the census and
/// logs it; it claims no MMIO and sends nothing — the
/// transport installation is a later, evidenced step.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "gs201-acpm",
        compatible: &[COMPATIBLE_ACPM_IPC, COMPATIBLE_ACPM_I2C_BUS],
        probe: dt_probe,
    });
}

fn dt_probe(blob: &'static [u8], _path: &str) -> Result<(), narf_bus::ProbeError> {
    if BOUND.lock().is_some() {
        return Ok(());
    }
    let census = census_dt(blob);
    match census.validate() {
        Ok(()) => {
            let _ = writeln!(
                narf_console::Writer,
                "  gs201-acpm: census bound ({} mfd buses, {} channels, \
                 transport unproven, sends refused)",
                census.mfd_buses.len(),
                census.channels.len(),
            );
            *BOUND.lock() = Some(census);
            Ok(())
        }
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "  gs201-acpm: census refused: {error:?}",
            );
            Err(narf_bus::ProbeError::BadDevice)
        }
    }
}

#[cfg(feature = "kernel-test")]
#[path = "gs201_acpm_tests.rs"]
mod tests;
