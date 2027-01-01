// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources consulted for portions of this file:
// - drivers/firmware/samsung/exynos-acpm.c (GPL-2.0-only):
//   ACPM IPC channel model, SRAM initdata/channel-descriptor
//   layout, sequence-number field and queue discipline
//   adapted below.
// - drivers/mailbox/exynos-mailbox.c (GPL-2.0-only): GS101
//   doorbell (INTGR1) and interrupt-mask (INTMR0) registers.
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
//!
//! Below the seam, [`MailboxTransport`] is the evidenced
//! transport implementation: it parses the firmware's SRAM
//! initdata (channel descriptors, TX/RX rings) exactly as
//! upstream `exynos-acpm.c` lays it out, stamps the
//! sequence-number field, advances the TX front, rings the
//! Exynos mailbox doorbell (`exynos-mailbox.c` INTGR1) and
//! polls the RX ring for the matching sequence number.
//! Firmware-supplied geometry is validated against the SRAM
//! window before any offset is dereferenced — upstream
//! learned that lesson the hard way (queue pointers and
//! `qlen` read from SRAM were trusted unchecked), and this
//! implementation refuses malformed descriptors instead.
//!
//! Evidence boundary, stated plainly: the SRAM layout,
//! sequence field and doorbell registers are evidenced for
//! GS101 (`google,gs101-acpm-ipc`, initdata at `0xa000`).
//! The stock panther tree states the same initdata base
//! (`0xa000`) on its vendor `google,gs-acpm-ipc` node, with
//! mailbox/SRAM windows in `reg` instead of the upstream
//! `mboxes`/`shmem` phandles — suggestive, not proof that
//! GS201 firmware speaks the identical queue protocol.
//! So the transport is implemented and fixture-tested, but
//! probe still installs nothing: [`AcpmCensus::mailbox_plan`]
//! only *describes* the windows a future evidenced install
//! would claim, and production sends keep refusing at the
//! seam until GS201 encoding/silicon evidence lands.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::device_lock::DeviceLock;

/// ACPM IPC block compatible (stock panther `/acpm_ipc`).
pub const COMPATIBLE_ACPM_IPC: &str = "google,gs-acpm-ipc";
/// Upstream GS101 ACPM IPC compatible
/// (`google,gs101-acpm-ipc.yaml`): `mboxes` + `shmem`
/// phandles instead of vendor `reg` windows.
pub const COMPATIBLE_GS101_ACPM_IPC: &str = "google,gs101-acpm-ipc";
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
    /// First `mboxes` phandle (upstream GS101 shape).
    pub mbox_phandle: Option<u32>,
    /// First `shmem` phandle (upstream GS101 shape).
    pub shmem_phandle: Option<u32>,
}

/// The windows an evidenced mailbox install would claim,
/// derived from the census. A plan claims nothing: probe
/// does not map these windows and no transport is installed
/// from it today (see module docs for the evidence gate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxPlan {
    /// Mailbox register window `(base, size)`: vendor
    /// `reg[0]`.
    pub mailbox: (u64, u64),
    /// ACPM SRAM window `(base, size)`: vendor `reg[1]`.
    pub sram: (u64, u64),
    /// `initdata-base` offset inside the SRAM window.
    pub initdata_base: u32,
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

    /// The channel the tree states for the consumer at
    /// `path` (exact full path, e.g. `/acpm_tmu`), when it
    /// states one. Consumers bind through this instead of
    /// hardcoding a channel number: mainline GS101 DVFS is
    /// channel 0 while the stock GS201 tree states DVFS on
    /// 1 and TMU on 9, so the number is tree data, not a
    /// constant. A path the tree does not name is `None`.
    pub fn channel_for_path(&self, path: &str) -> Option<u32> {
        self.channels
            .iter()
            .find(|use_| use_.path == path)
            .map(|use_| use_.channel)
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

    /// Describe the mailbox/SRAM windows from the vendor
    /// node shape (`reg = <mailbox>, <sram>, ...` plus
    /// `initdata-base`), refusing trees that do not state
    /// them or state windows too small for the evidenced
    /// registers/initdata. The upstream GS101 shape
    /// (`mboxes`/`shmem` phandles, no `reg`) refuses here:
    /// resolving those phandles to windows is the install
    /// step's work, behind the same evidence gate.
    pub fn mailbox_plan(&self) -> Result<MailboxPlan, AcpmError> {
        let ipc = self.ipc.as_ref().ok_or(AcpmError::InvalidDeviceTree)?;
        let mailbox = *ipc.regs.first().ok_or(AcpmError::InvalidDeviceTree)?;
        let sram = *ipc.regs.get(1).ok_or(AcpmError::InvalidDeviceTree)?;
        let initdata_base = ipc.initdata_base.ok_or(AcpmError::InvalidDeviceTree)?;
        if mailbox.1 < u64::from(MBOX_INTGR1) + 4
            || sram.1 > u64::from(u32::MAX)
            || initdata_base % 4 != 0
            || u64::from(initdata_base) + u64::from(SHMEM_SIZE) > sram.1
        {
            return Err(AcpmError::InvalidDeviceTree);
        }
        Ok(MailboxPlan {
            mailbox,
            sram,
            initdata_base,
        })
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
        let mut mbox_phandle = None;
        let mut shmem_phandle = None;
        for (name, value) in props {
            match name {
                "compatible" => {
                    fdt::for_each_compatible_string(value, |text| {
                        if compatible.is_none() {
                            compatible = Some(String::from(text));
                        }
                        if text == COMPATIBLE_ACPM_IPC || text == COMPATIBLE_GS101_ACPM_IPC {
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
                "mboxes" => mbox_phandle = first_cell(value),
                "shmem" => shmem_phandle = first_cell(value),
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
                mbox_phandle,
                shmem_phandle,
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
    /// The tree does not state usable mailbox/SRAM windows.
    InvalidDeviceTree,
    /// Empty message, or a response length the caller did
    /// not size.
    InvalidMessage,
    /// Message (or expected response) exceeds the channel's
    /// firmware-stated slot length (`mlen`).
    MessageTooLarge,
    /// SRAM initdata/descriptor/queue geometry is malformed
    /// or points outside the SRAM window. Nothing was sent.
    FirmwareDataInvalid,
    /// Channel is interrupt-completion; only polling
    /// channels are implemented (upstream parity).
    InterruptModeUnsupported,
    /// TX ring has no free slot within the poll budget.
    QueueFull,
    /// No matching response within the poll budget. The
    /// sequence number stays reserved; a late response is
    /// drained by a later transfer, never aliased.
    Timeout,
}

/// One ACPM message: opaque words. Encodings belong to
/// the consumer lanes behind their own evidence gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpmMessage {
    /// Message words, consumer-encoded. Word 0's
    /// sequence-number field (bits 21:16) is owned by the
    /// transport and overwritten on send.
    pub words: Vec<u32>,
    /// Response words the consumer expects back (`0` =
    /// completion only, reply discarded). Sized by the
    /// consumer encoding, like upstream's `rxlen`: the
    /// transport never returns stale slot words beyond it.
    pub response_words: usize,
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

/// GS101 initdata offset in SRAM (`ACPM_GS101_INITDATA_BASE`
/// upstream; the stock panther vendor node states the same
/// `initdata-base` value, which is why the plan can carry it
/// from DT instead of assuming it).
pub const GS101_INITDATA_BASE: u32 = 0xa000;
/// Sequence-number field in message word 0
/// (`ACPM_PROTOCOL_SEQNUM` = GENMASK(21, 16) upstream).
pub const SEQNUM_SHIFT: u32 = 16;
/// Mask of the sequence-number field in word 0.
pub const SEQNUM_MASK: u32 = 0x3f << SEQNUM_SHIFT;
/// Sequence numbers cycle 1..63 (`ACPM_SEQNUM_MAX` = 64
/// upstream; 0 is never a valid response sequence).
pub const SEQNUM_MAX: u32 = 64;
/// Mailbox interrupt-mask register (`EXYNOS_MBOX_INTMR0`).
pub const MBOX_INTMR0: u32 = 0x28;
/// Mailbox interrupt-generation register, the AP→APM
/// doorbell (`EXYNOS_MBOX_INTGR1`): write `1 << channel`.
pub const MBOX_INTGR1: u32 = 0x40;
/// All 16 doorbell channels (`GENMASK(15, 0)` upstream).
pub const MBOX_CHANNEL_MASK: u32 = 0xffff;
/// Doorbell channel count.
pub const MBOX_CHANNELS: u32 = 16;
/// `acpm_shmem.chans` offset (descriptor-array offset).
pub const SHMEM_CHANS_OFFSET: u32 = 8;
/// `acpm_shmem.num_chans` offset.
pub const SHMEM_NUM_CHANS_OFFSET: u32 = 24;
/// `acpm_shmem` size in bytes.
pub const SHMEM_SIZE: u32 = 28;
/// `acpm_chan_shmem` descriptor stride in bytes.
pub const CHAN_DESC_SIZE: u32 = 72;
/// NARF safety bound on a channel slot (`mlen`), not a
/// hardware constant: a descriptor claiming more is refused
/// as malformed rather than trusted with allocations.
pub const MAX_MESSAGE_BYTES: u32 = 1024;
/// Upstream poll iteration count (`ACPM_POLL_TIMEOUT`,
/// 5000 × ~20 µs). This transport counts attempts, not
/// time; the installer picks the budget for its context.
pub const DEFAULT_POLL_ATTEMPTS: u32 = 5000;

/// Word-granular register/SRAM access. Offsets are byte
/// offsets inside the window the implementation owns;
/// implementations must refuse out-of-window offsets
/// instead of wrapping.
pub trait WordIo: Send + Sync + core::fmt::Debug {
    /// Read one 32-bit word at byte `offset`.
    fn read32(&self, offset: u32) -> Result<u32, AcpmError>;
    /// Write one 32-bit word at byte `offset`.
    fn write32(&self, offset: u32, value: u32) -> Result<(), AcpmError>;
}

impl<T: WordIo> WordIo for alloc::sync::Arc<T> {
    fn read32(&self, offset: u32) -> Result<u32, AcpmError> {
        (**self).read32(offset)
    }
    fn write32(&self, offset: u32, value: u32) -> Result<(), AcpmError> {
        (**self).write32(offset, value)
    }
}

/// The Exynos mailbox doorbell half: mask AP-side
/// interrupts (polling only, upstream probe parity) and
/// ring `1 << channel` to the APM after the SRAM TX ring
/// has been advanced.
#[derive(Debug)]
pub struct ExynosMailbox<D: WordIo> {
    regs: D,
}

impl<D: WordIo> ExynosMailbox<D> {
    /// Wrap a mailbox register window.
    pub fn new(regs: D) -> Self {
        Self { regs }
    }

    /// Mask all AP-side mailbox interrupts: completion is
    /// polled from SRAM, never taken as an IRQ here.
    pub fn mask_all_interrupts(&self) -> Result<(), AcpmError> {
        self.regs.write32(MBOX_INTMR0, MBOX_CHANNEL_MASK)
    }

    /// Ring the doorbell for `channel` (0..16).
    pub fn doorbell(&self, channel: u32) -> Result<(), AcpmError> {
        if channel >= MBOX_CHANNELS {
            return Err(AcpmError::UnknownChannel);
        }
        self.regs.write32(MBOX_INTGR1, 1u32 << channel)
    }
}

/// One firmware ring, as SRAM offsets. Naming follows the
/// AP's point of view: `tx` is written by the AP and read
/// by firmware (the descriptor's `rx_*` fields), `rx` the
/// reverse (descriptor `tx_*`) — upstream swaps the names
/// the same way in `acpm_chan_shmem_get_params`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwareQueue {
    /// Offset of the rear index word.
    pub rear_offset: u32,
    /// Offset of the front index word.
    pub front_offset: u32,
    /// Offset of slot 0; slots are `mlen` bytes apart.
    pub base_offset: u32,
}

/// One channel descriptor from SRAM initdata, validated
/// against the SRAM window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirmwareChannel {
    /// Channel id (doorbell bit, census channel number).
    pub id: u32,
    /// AP→firmware ring.
    pub tx: FirmwareQueue,
    /// Firmware→AP ring.
    pub rx: FirmwareQueue,
    /// Slots per ring (both directions).
    pub qlen: u32,
    /// Bytes per slot (both directions).
    pub mlen: u32,
    /// Firmware completes by polling, not interrupt.
    pub poll_completion: bool,
}

fn checked_range(offset: u32, len: u32, window: u32) -> Result<(), AcpmError> {
    if offset % 4 != 0 || offset.checked_add(len).is_none() || offset + len > window {
        return Err(AcpmError::FirmwareDataInvalid);
    }
    Ok(())
}

/// Parse and validate the firmware channel table at
/// `initdata_base` inside an SRAM window of `sram_len`
/// bytes. Every firmware-supplied offset, count and length
/// is checked before use: descriptor array inside the
/// window, ids unique and doorbell-addressable, `qlen`/
/// `mlen` sane, both rings fully inside SRAM. A malformed
/// table refuses whole — no partial channel set is ever
/// handed to the transport.
pub fn parse_firmware_channels<S: WordIo>(
    sram: &S,
    sram_len: u32,
    initdata_base: u32,
) -> Result<Vec<FirmwareChannel>, AcpmError> {
    checked_range(initdata_base, SHMEM_SIZE, sram_len)?;
    let chans_offset = sram.read32(initdata_base + SHMEM_CHANS_OFFSET)?;
    let num_chans = sram.read32(initdata_base + SHMEM_NUM_CHANS_OFFSET)?;
    if num_chans == 0 || num_chans > MBOX_CHANNELS {
        return Err(AcpmError::FirmwareDataInvalid);
    }
    let table_len = num_chans
        .checked_mul(CHAN_DESC_SIZE)
        .ok_or(AcpmError::FirmwareDataInvalid)?;
    checked_range(chans_offset, table_len, sram_len)?;
    let mut channels = Vec::new();
    for i in 0..num_chans {
        let desc = chans_offset + i * CHAN_DESC_SIZE;
        let field = |word: u32| sram.read32(desc + word * 4);
        // acpm_chan_shmem word indices (upstream layout):
        // 0 id, 4/5/6 rx_rear/rx_front/rx_base (AP TX),
        // 10/11/12 tx_rear/tx_front/tx_base (AP RX),
        // 13 qlen, 14 mlen, 17 poll_completion.
        let id = field(0)?;
        let qlen = field(13)?;
        let mlen = field(14)?;
        if id >= MBOX_CHANNELS
            || channels.iter().any(|c: &FirmwareChannel| c.id == id)
            || qlen < 2
            || mlen < 4
            || mlen % 4 != 0
            || mlen > MAX_MESSAGE_BYTES
        {
            return Err(AcpmError::FirmwareDataInvalid);
        }
        let ring_bytes = qlen
            .checked_mul(mlen)
            .ok_or(AcpmError::FirmwareDataInvalid)?;
        let queue = |rear: u32, front: u32, base: u32| -> Result<FirmwareQueue, AcpmError> {
            checked_range(rear, 4, sram_len)?;
            checked_range(front, 4, sram_len)?;
            checked_range(base, ring_bytes, sram_len)?;
            Ok(FirmwareQueue {
                rear_offset: rear,
                front_offset: front,
                base_offset: base,
            })
        };
        channels.push(FirmwareChannel {
            id,
            tx: queue(field(4)?, field(5)?, field(6)?)?,
            rx: queue(field(10)?, field(11)?, field(12)?)?,
            qlen,
            mlen,
            poll_completion: field(17)? != 0,
        });
    }
    Ok(channels)
}

#[derive(Debug)]
struct ChannelState {
    desc: FirmwareChannel,
    /// Last sequence number handed out (0 = none yet).
    last_seqnum: u32,
    /// Bit `seq - 1` set while a response is owed. A
    /// timed-out transfer keeps its bit: the sequence is
    /// not reused until its late response is drained.
    in_flight: u64,
}

/// The mailbox transport: SRAM rings + Exynos doorbell,
/// implementing [`AcpmTransport`] with upstream queue
/// discipline and validated firmware geometry.
///
/// Transfers serialize on one device lock (upstream locks
/// per channel and caches cross-thread responses; NARF's
/// consumers do not need that concurrency yet, and one
/// lock makes the RX drain single-owner by construction).
/// Polling is attempt-bounded and never sleeps: the
/// installer owns the budget for its calling context.
#[derive(Debug)]
pub struct MailboxTransport<S: WordIo, D: WordIo> {
    sram: S,
    mailbox: ExynosMailbox<D>,
    poll_attempts: u32,
    channels: DeviceLock<Vec<ChannelState>>,
}

impl<S: WordIo, D: WordIo> MailboxTransport<S, D> {
    /// Parse the firmware channel table from SRAM, mask
    /// mailbox interrupts, and arm the transport. Refuses
    /// (touching no doorbell) on malformed initdata.
    pub fn new(
        sram: S,
        mailbox_regs: D,
        sram_len: u32,
        initdata_base: u32,
        poll_attempts: u32,
    ) -> Result<Self, AcpmError> {
        if poll_attempts == 0 {
            return Err(AcpmError::InvalidMessage);
        }
        let descs = parse_firmware_channels(&sram, sram_len, initdata_base)?;
        let mailbox = ExynosMailbox::new(mailbox_regs);
        mailbox.mask_all_interrupts()?;
        Ok(Self {
            sram,
            mailbox,
            poll_attempts,
            channels: DeviceLock::new(
                descs
                    .into_iter()
                    .map(|desc| ChannelState {
                        desc,
                        last_seqnum: 0,
                        in_flight: 0,
                    })
                    .collect(),
            ),
        })
    }

    /// Firmware channel descriptors, as validated at arm
    /// time.
    pub fn channels(&self) -> Vec<FirmwareChannel> {
        self.channels
            .lock()
            .iter()
            .map(|state| state.desc.clone())
            .collect()
    }

    /// Drain the RX ring once. Returns the response words
    /// when `wanted`'s reply was among the drained slots
    /// (empty vec for a completion-only transfer). All
    /// slots are validated before any is consumed: a bad
    /// queue index or sequence number refuses with the
    /// ring untouched.
    fn drain_rx(
        &self,
        state: &mut ChannelState,
        wanted: Option<u32>,
        response_words: usize,
    ) -> Result<Option<Vec<u32>>, AcpmError> {
        let desc = &state.desc;
        let front = self.sram.read32(desc.rx.front_offset)?;
        let rear = self.sram.read32(desc.rx.rear_offset)?;
        if front >= desc.qlen || rear >= desc.qlen {
            return Err(AcpmError::FirmwareDataInvalid);
        }
        if front == rear {
            return Ok(None);
        }
        // First pass: validate every pending slot's
        // sequence number before consuming any of them.
        let mut pending: Vec<(u32, u32)> = Vec::new(); // (slot, seqnum)
        let mut slot = rear;
        while slot != front {
            if pending.len() as u32 >= desc.qlen {
                return Err(AcpmError::FirmwareDataInvalid);
            }
            let word0 = self.sram.read32(desc.rx.base_offset + slot * desc.mlen)?;
            let seqnum = (word0 & SEQNUM_MASK) >> SEQNUM_SHIFT;
            if seqnum == 0 || seqnum >= SEQNUM_MAX {
                return Err(AcpmError::FirmwareDataInvalid);
            }
            pending.push((slot, seqnum));
            slot = (slot + 1) % desc.qlen;
        }
        let mut response = None;
        for (slot, seqnum) in pending {
            state.in_flight &= !(1u64 << (seqnum - 1));
            if wanted == Some(seqnum) {
                let base = desc.rx.base_offset + slot * desc.mlen;
                let mut words = Vec::new();
                for i in 0..response_words {
                    words.push(self.sram.read32(base + (i as u32) * 4)?);
                }
                response = Some(words);
            }
        }
        // Mark the ring empty only after every slot was
        // read: firmware may reuse slots from `front` on.
        self.sram.write32(desc.rx.rear_offset, front)?;
        Ok(response)
    }
}

impl<S: WordIo, D: WordIo> AcpmTransport for MailboxTransport<S, D> {
    fn transact(&self, channel: u32, message: &AcpmMessage) -> Result<AcpmResponse, AcpmError> {
        if message.words.is_empty() {
            return Err(AcpmError::InvalidMessage);
        }
        let mut channels = self.channels.lock();
        let state = channels
            .iter_mut()
            .find(|state| state.desc.id == channel)
            .ok_or(AcpmError::UnknownChannel)?;
        if !state.desc.poll_completion {
            return Err(AcpmError::InterruptModeUnsupported);
        }
        let slot_words = (state.desc.mlen / 4) as usize;
        if message.words.len() > slot_words || message.response_words > slot_words {
            return Err(AcpmError::MessageTooLarge);
        }
        // Clear any late response from a timed-out transfer
        // before allocating a sequence number, so its bit
        // frees and its slot never aliases this transfer.
        self.drain_rx(state, None, 0)?;
        // Allocate the next sequence number, skipping any
        // still owed a response.
        let mut seqnum = state.last_seqnum;
        let mut allocated = false;
        for _ in 1..SEQNUM_MAX {
            seqnum += 1;
            if seqnum >= SEQNUM_MAX {
                seqnum = 1;
            }
            if state.in_flight & (1u64 << (seqnum - 1)) == 0 {
                allocated = true;
                break;
            }
        }
        if !allocated {
            return Err(AcpmError::QueueFull);
        }
        // Wait for a free TX slot: upstream waits until
        // neither the firmware TX rear nor the RX front
        // equals the next TX front (one slot of headroom
        // between producer and consumer indices).
        let tx_front = self.sram.read32(state.desc.tx.front_offset)?;
        if tx_front >= state.desc.qlen {
            return Err(AcpmError::FirmwareDataInvalid);
        }
        let next_front = (tx_front + 1) % state.desc.qlen;
        let mut attempts = 0;
        loop {
            let tx_rear = self.sram.read32(state.desc.tx.rear_offset)?;
            let rx_front = self.sram.read32(state.desc.rx.front_offset)?;
            if tx_rear >= state.desc.qlen || rx_front >= state.desc.qlen {
                return Err(AcpmError::FirmwareDataInvalid);
            }
            if tx_rear != next_front && rx_front != next_front {
                break;
            }
            attempts += 1;
            if attempts >= self.poll_attempts {
                return Err(AcpmError::QueueFull);
            }
        }
        // Write the slot (zero-filled past the message so
        // no stale words ride along), stamp the sequence
        // number, publish by advancing the TX front, then
        // ring the doorbell — in that order, as upstream.
        let slot_base = state.desc.tx.base_offset + tx_front * state.desc.mlen;
        for i in 0..slot_words {
            let mut word = message.words.get(i).copied().unwrap_or(0);
            if i == 0 {
                word = (word & !SEQNUM_MASK) | (seqnum << SEQNUM_SHIFT);
            }
            self.sram.write32(slot_base + (i as u32) * 4, word)?;
        }
        state.last_seqnum = seqnum;
        state.in_flight |= 1u64 << (seqnum - 1);
        self.sram.write32(state.desc.tx.front_offset, next_front)?;
        self.mailbox.doorbell(channel)?;
        // Poll the RX ring for our sequence number.
        for _ in 0..self.poll_attempts {
            if let Some(words) = self.drain_rx(state, Some(seqnum), message.response_words)? {
                return Ok(AcpmResponse { words });
            }
        }
        // Keep the in-flight bit: a late response must be
        // drained, not aliased by a reused sequence number.
        Err(AcpmError::Timeout)
    }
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

/// The production seam consumers sit behind: the bound
/// census, no transport, encoding unproven. Every send
/// refuses [`AcpmError::EncodingUnproven`] before any
/// transport is consulted, so wiring a consumer through
/// this today cannot move a rail or a clock. Installing
/// [`MailboxTransport`] and constructing a seam with
/// `encoding_proven` is the evidenced silicon step, owned
/// by whoever validates the encoding. `None` until an
/// ACPM node has probed.
pub fn bound_seam() -> Option<AcpmSeam<NoTransport>> {
    bound().map(|census| AcpmSeam::new(census, None, false))
}

/// Register the DT matches. Probe records the census and
/// logs it; it claims no MMIO and sends nothing — the
/// transport installation is a later, evidenced step.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "gs201-acpm",
        compatible: &[
            COMPATIBLE_ACPM_IPC,
            COMPATIBLE_GS101_ACPM_IPC,
            COMPATIBLE_ACPM_I2C_BUS,
        ],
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
            // State whether the tree even shapes a mailbox
            // plan, without claiming the windows: the plan
            // is described for the install step, and sends
            // keep refusing at the seam either way.
            match census.mailbox_plan() {
                Ok(plan) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  gs201-acpm: census bound ({} mfd buses, {} channels, \
                         mailbox plan mailbox {:#x}+{:#x} sram {:#x}+{:#x} \
                         initdata {:#x} described not claimed, \
                         transport unproven, sends refused)",
                        census.mfd_buses.len(),
                        census.channels.len(),
                        plan.mailbox.0,
                        plan.mailbox.1,
                        plan.sram.0,
                        plan.sram.1,
                        plan.initdata_base,
                    );
                }
                Err(_) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  gs201-acpm: census bound ({} mfd buses, {} channels, \
                         no usable mailbox plan in tree, \
                         transport unproven, sends refused)",
                        census.mfd_buses.len(),
                        census.channels.len(),
                    );
                }
            }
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
