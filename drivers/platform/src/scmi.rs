// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux sources for the interface modelled here:
// - drivers/firmware/arm_scmi/shmem.c,
//   transports/mailbox.c, transports/smc.c (GPL-2.0)
//   Shared-memory transport channel discipline: wait for the
//   free bit, frame, ring the mailbox doorbell or call the
//   firmware, poll for completion. Which entries of `mboxes`
//   and `shmem` are for which direction.
// - drivers/firmware/arm_scmi/base.c, clock.c, voltage.c
//   (GPL-2.0) Base discovery gating protocol registration;
//   clock/voltage protocol conversations.
// - drivers/clk/clk-scmi.c (GPL-2.0-or-later) and
//   drivers/regulator/scmi-regulator.c (GPL-2.0) Providers
//   registered from the protocol nodes; regulator children
//   bound to voltage domains by `reg`.
// - Documentation/devicetree/bindings/firmware/arm,scmi.yaml
//   (GPL-2.0) `mboxes`/`shmem`, `protocol@14` `#clock-cells`,
//   `protocol@17` `regulators/regulator@N` node shapes.
// Modified for NARF. Attribution updated 2026-12-28.

//! SCMI over shared memory: transport, clock/voltage providers
//! and the performance domains of the CPUs (#1051).
//!
//! On firmware-managed boards clocks and voltage rails sit
//! behind SCMI: the OS asks the platform firmware over a
//! mailbox channel instead of owning the controllers. The
//! wire codecs and protocol client live in `narf_firmware`
//! (`scmi`, `scmi_voltage`, `scmi_provider`); this module is
//! the execution half the issue sequenced after the clock
//! (#1052) and regulator (#1053) frameworks:
//!
//! - **Transport**: [`SmtMailboxTransport`] runs one
//!   command/response exchange over a shared-memory (SMT)
//!   channel — wait for the channel-free bit, frame the
//!   message, ring the mailbox doorbell, poll for completion
//!   within a bounded budget. The doorbell itself is
//!   mailbox-controller-specific (`arm_mhu`, `arm_mhuv2`,
//!   STM32 IPCC, …), so controllers register theirs by DT
//!   phandle with [`register_mailbox_doorbell`], the seam
//!   Linux's mailbox framework provides; an SCMI node whose
//!   controller has not registered defers its probe instead of
//!   guessing a doorbell register. A node that is reached by a
//!   call into the firmware (`arm,scmi-smc`) has [`smc`] for a
//!   doorbell. A second channel, if the tree has one, brings
//!   what the firmware says by itself ([`notify`]).
//! - **DT discovery**: [`parse_dt`] decodes the `arm,scmi`
//!   node — `mboxes`/`shmem`, the `protocol@13` performance
//!   node with the CPUs that name it, the `protocol@14` clock
//!   node, and the `protocol@17` regulator children —
//!   including dedicated per-protocol channels when the tree
//!   states them.
//! - **Providers**: [`bind`] runs base-protocol discovery,
//!   gates registration on the protocols the firmware
//!   actually lists (never register clocks/rails that would
//!   fail every operation), and registers an SCMI clock
//!   provider into `narf_clk` and one regulator provider per
//!   DT regulator child into `narf_regulator`, in the
//!   provider-registration plan's order (voltage before
//!   clock).
//! - **Performance domains** ([`perf`]): the levels and powers
//!   of the domains that CPUs are in. [`cpufreq`] sets the
//!   frequencies of those CPUs with them, by message or
//!   through the fast channels ([`perf_ops`]).
//!
//! The fixture in `scmi_tests.rs` is a scripted SCP-side
//! mailbox peer: it answers base/performance/clock/voltage conversations
//! in the shared channel when the doorbell rings, so the
//! whole path — DT parse, transport, discovery gating,
//! provider registration, consumer clock/regulator
//! operations — runs end-to-end without hardware.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{fence, AtomicBool, AtomicI32, Ordering};

use narf_firmware::scmi::{
    protocol, smt_frame, BaseInfo, ScmiClient, ScmiError, ScmiTransport, SMT_CHANNEL_ERROR,
    SMT_CHANNEL_FREE, SMT_HEADER_LEN,
};
use narf_firmware::scmi_provider::{protocol_id, Discovery, ProviderRegistry};
use narf_firmware_fdt as fdt;
use narf_lib::sync::SharedRegistryLock;
use narf_scheduler::device_lock::DeviceLock;
use narf_lib::sync::{IrqSafeSpinLock, IrqsEnabled, SpinLock};

#[path = "scmi_cpufreq.rs"]
pub mod cpufreq;
#[path = "scmi_notify.rs"]
pub mod notify;
#[path = "scmi_perf.rs"]
pub mod perf;
#[path = "scmi_perf_ops.rs"]
pub mod perf_ops;
#[path = "scmi_smc.rs"]
pub mod smc;

/// The node whose doorbell is a mailbox.
pub const COMPATIBLE: &str = "arm,scmi";

/// The nodes that are served.
const COMPATIBLES: [&str; 4] = [
    COMPATIBLE,
    smc::COMPATIBLE,
    smc::COMPATIBLE_PARAM,
    smc::COMPATIBLE_QCOM,
];

/// Poll budget for one transport phase (channel-free wait,
/// completion wait), in channel-status reads. Firmware
/// normally answers in microseconds; the bound exists so a
/// wedged SCP surfaces as a transport error instead of
/// spinning a consumer's probe forever. It is a bound, not a
/// timing claim.
pub const POLL_BUDGET: u32 = 1_000_000;

// ── Mailbox doorbell seam ────────────────────────────────────────

/// The doorbell half of a mailbox controller: ringing it
/// tells the SCP a message is waiting in the shared channel.
/// `specifier` is the channel specifier from the SCMI node's
/// `mboxes` entry (the cells after the controller phandle,
/// as many as the controller's `#mbox-cells` declares).
pub trait MailboxDoorbell: Send + Sync + core::fmt::Debug {
    fn ring(&self, specifier: &[u32]) -> Result<(), ScmiError>;

    /// Have the interrupt of the channel call `received` from
    /// now on, each time the other side rings
    /// (`mbox_request_channel` with a `rx_callback`). An error
    /// if the channel has no interrupt, or somebody else has it.
    fn listen(&self, _specifier: &[u32], _received: Received) -> Result<(), ScmiError> {
        Err(ScmiError::Transport)
    }
}

/// What a channel calls in its interrupt.
pub type Received = Arc<dyn Fn() + Send + Sync>;

static DOORBELLS: SharedRegistryLock<Vec<(u32, Arc<dyn MailboxDoorbell>)>> =
    SharedRegistryLock::new(Vec::new());

/// Register a mailbox controller's doorbell under its DT
/// phandle, replacing any previous registration there. An
/// SCMI probe that deferred for want of this doorbell binds
/// on the next DT walk.
pub fn register_mailbox_doorbell(phandle: u32, doorbell: Arc<dyn MailboxDoorbell>) {
    narf_memory::debug_assert_shared(&*doorbell);
    let mut doorbells = DOORBELLS.lock();
    if let Some(slot) = doorbells.iter_mut().find(|(ph, _)| *ph == phandle) {
        slot.1 = doorbell;
    } else {
        doorbells.push((phandle, doorbell));
    }
}

/// Drop the doorbell registered under `phandle`, if any.
pub fn unregister_mailbox_doorbell(phandle: u32) {
    DOORBELLS.lock().retain(|(ph, _)| *ph != phandle);
}

fn doorbell_for(phandle: u32) -> Option<Arc<dyn MailboxDoorbell>> {
    DOORBELLS
        .lock()
        .iter()
        .find(|(ph, _)| *ph == phandle)
        .map(|(_, doorbell)| doorbell.clone())
}

// ── Shared-memory channel ────────────────────────────────────────

/// Byte access to one SMT shared-memory channel. The live
/// implementation is [`MmioSmtChannel`] over the ioremapped
/// `shmem` window; the fixture peer implements the same seam
/// over a scripted SCP.
pub trait SmtChannel: Send + Sync + core::fmt::Debug {
    fn channel_len(&self) -> usize;
    fn read(&self, offset: usize, buf: &mut [u8]);
    fn write(&self, offset: usize, buf: &[u8]);
}

/// The live channel: volatile accesses into the ioremapped
/// shared-memory window (mapped non-cacheable, as Linux maps
/// SCMI shmem). Word accesses where alignment allows, so the
/// channel-status word is never torn against the SCP.
#[derive(Debug)]
pub struct MmioSmtChannel {
    va: usize,
    len: usize,
}

impl MmioSmtChannel {
    /// # Safety
    /// `va` must map `len` bytes of shared memory owned by
    /// this channel for the kernel's lifetime, coherent with
    /// the SCP (non-cacheable mapping), and no other agent
    /// may use the window concurrently — the transport
    /// serialises exchanges on the handle lock.
    pub unsafe fn new(va: usize, len: usize) -> Self {
        Self { va, len }
    }
}

impl SmtChannel for MmioSmtChannel {
    fn channel_len(&self) -> usize {
        self.len
    }

    fn read(&self, offset: usize, buf: &mut [u8]) {
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done;
            if at + 4 <= self.len && (self.va + at) % 4 == 0 && buf.len() - done >= 4 {
                // SAFETY: `va` maps the whole window (see
                // `new`); `at` is inside it and 4-aligned.
                let word = unsafe { core::ptr::read_volatile((self.va + at) as *const u32) };
                buf[done..done + 4].copy_from_slice(&word.to_le_bytes());
                done += 4;
            } else if at < self.len {
                // SAFETY: as above, byte tail.
                buf[done] = unsafe { core::ptr::read_volatile((self.va + at) as *const u8) };
                done += 1;
            } else {
                buf[done] = 0;
                done += 1;
            }
        }
    }

    fn write(&self, offset: usize, buf: &[u8]) {
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done;
            if at + 4 <= self.len && (self.va + at) % 4 == 0 && buf.len() - done >= 4 {
                let word =
                    u32::from_le_bytes([buf[done], buf[done + 1], buf[done + 2], buf[done + 3]]);
                // SAFETY: `va` maps the whole window (see
                // `new`); `at` is inside it and 4-aligned.
                unsafe { core::ptr::write_volatile((self.va + at) as *mut u32, word) };
                done += 4;
            } else if at < self.len {
                // SAFETY: as above, byte tail.
                unsafe { core::ptr::write_volatile((self.va + at) as *mut u8, buf[done]) };
                done += 1;
            } else {
                break;
            }
        }
    }
}

/// The longest message (`SCMI_SHMEM_MAX_PAYLOAD_SIZE` is more
/// than any that is sent).
const MAX_MESSAGE: usize = 64;

/// One SMT mailbox channel as an [`ScmiTransport`]: frame,
/// ring, poll for the free bit, unframe. Polling completion
/// (flags interrupt bit clear) is the mode that needs no IRQ
/// consumer; the budget bounds every wait.
pub struct SmtMailboxTransport {
    channel: Arc<dyn SmtChannel>,
    doorbell: Arc<dyn MailboxDoorbell>,
    specifier: Vec<u32>,
    poll_budget: u32,
}

impl core::fmt::Debug for SmtMailboxTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SmtMailboxTransport")
            .field("channel_len", &self.channel.channel_len())
            .field("specifier", &self.specifier)
            .finish_non_exhaustive()
    }
}

impl SmtMailboxTransport {
    pub fn new(
        channel: Arc<dyn SmtChannel>,
        doorbell: Arc<dyn MailboxDoorbell>,
        specifier: Vec<u32>,
    ) -> Self {
        // Linux clears the channel at setup: mark it free so
        // the first exchange does not wait on whatever state
        // firmware left behind.
        channel.write(4, &SMT_CHANNEL_FREE.to_le_bytes());
        channel.write(20, &0u32.to_le_bytes());
        Self {
            channel,
            doorbell,
            specifier,
            poll_budget: POLL_BUDGET,
        }
    }

    /// Override the poll budget (fixture timeout tests).
    pub fn with_poll_budget(mut self, poll_budget: u32) -> Self {
        self.poll_budget = poll_budget;
        self
    }

    fn channel_status(&self) -> u32 {
        let mut word = [0u8; 4];
        self.channel.read(4, &mut word);
        u32::from_le_bytes(word)
    }

    /// Wait for one of `bits` in the status, which it returns.
    fn wait_status(&self, bits: u32) -> Result<u32, ScmiError> {
        for _ in 0..self.poll_budget {
            let status = self.channel_status();
            if status & bits != 0 {
                return Ok(status);
            }
            core::hint::spin_loop();
        }
        Err(ScmiError::Transport)
    }
}

impl SmtMailboxTransport {
    /// Send the frame and wait until it is answered.
    fn send(&self, frame: &[u8]) -> Result<(), ScmiError> {
        self.channel.write(0, frame);
        // The message must be visible to the SCP before the
        // doorbell rings, and the reply visible to us after
        // completion: fence both sides of the exchange.
        fence(Ordering::SeqCst);
        if let Err(error) = self.doorbell.ring(&self.specifier) {
            // Nobody has seen the message. The next one finds
            // the channel free.
            self.channel.write(4, &SMT_CHANNEL_FREE.to_le_bytes());
            return Err(error);
        }
        // `shmem_poll_done`.
        let status = self.wait_status(SMT_CHANNEL_FREE | SMT_CHANNEL_ERROR)?;
        fence(Ordering::SeqCst);
        match status & SMT_CHANNEL_ERROR {
            0 => Ok(()),
            _ => Err(ScmiError::Transport),
        }
    }
}

impl ScmiTransport for SmtMailboxTransport {
    fn exchange(&mut self, msg: &[u8], reply: &mut [u8]) -> Result<usize, ScmiError> {
        let channel_len = self.channel.channel_len();
        if channel_len < SMT_HEADER_LEN + msg.len() {
            return Err(ScmiError::Transport);
        }
        // The error of an earlier message goes with this one.
        self.wait_status(SMT_CHANNEL_FREE)?;
        let mut frame = [0u8; SMT_HEADER_LEN + MAX_MESSAGE];
        let used = smt_frame(msg, false, &mut frame).ok_or(ScmiError::Transport)?;
        self.send(&frame[..used])?;
        let mut word = [0u8; 4];
        self.channel.read(20, &mut word);
        let len = u32::from_le_bytes(word) as usize;
        if len < 4 || len > channel_len - SMT_HEADER_LEN {
            return Err(ScmiError::MalformedReply);
        }
        let copied = len.min(reply.len());
        self.channel.read(SMT_HEADER_LEN, &mut reply[..copied]);
        Ok(len)
    }
}

/// A bound SCMI instance handle: the protocol client
/// serialised on a lock, as Linux serialises on its
/// transaction lock. An exchange waits for the firmware, with
/// interrupts on.
pub struct ScmiHandle {
    client: DeviceLock<ScmiClient<SmtMailboxTransport>>,
}

impl core::fmt::Debug for ScmiHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScmiHandle").finish_non_exhaustive()
    }
}

impl ScmiHandle {
    pub fn new(transport: SmtMailboxTransport) -> Arc<Self> {
        Arc::new(Self {
            client: DeviceLock::new(ScmiClient::new(transport)),
        })
    }

    fn with_client<R>(&self, f: impl FnOnce(&mut ScmiClient<SmtMailboxTransport>) -> R) -> R {
        f(&mut self.client.lock())
    }
}

// ── Devicetree discovery ─────────────────────────────────────────

/// One mailbox channel specifier: the controller phandle and
/// the channel cells that follow it in `mboxes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MboxSpecifier {
    pub controller_phandle: u32,
    pub specifier: Vec<u32>,
}

/// The shared-memory window for one channel, translated to a
/// CPU physical address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Shmem {
    pub phys: u64,
    pub size: u64,
}

/// How the firmware learns of a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Doorbell {
    Mailbox(MboxSpecifier),
    Smc(smc::Call),
}

/// One transport channel as the tree states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelDesc {
    pub doorbell: Doorbell,
    pub shmem: Shmem,
    pub receive: Option<ReceiveDesc>,
}

/// The channel on which the firmware speaks first (`p2a_chan`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiveDesc {
    pub mbox: MboxSpecifier,
    /// Where to ring once a message is read, if that is another
    /// channel (`p2a_rx_chan`).
    pub answer: Option<MboxSpecifier>,
    pub shmem: Shmem,
}

/// The `protocol@14` clock node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockNode {
    pub phandle: u32,
    /// Dedicated channel, when the protocol node states its
    /// own `mboxes`/`shmem`.
    pub channel: Option<ChannelDesc>,
}

/// One `regulators/regulator@N` child: a rail bound to
/// voltage domain `domain_id` (its `reg`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtRegulator {
    pub phandle: u32,
    pub domain_id: u32,
    pub name: Option<String>,
    pub min_uv: Option<u32>,
    pub max_uv: Option<u32>,
    pub always_on: bool,
    pub boot_on: bool,
}

/// The `protocol@17` voltage node and its regulator children.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoltageNode {
    pub channel: Option<ChannelDesc>,
    pub regulators: Vec<DtRegulator>,
}

/// The parsed `arm,scmi` node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtScmi {
    pub path: String,
    pub channel: ChannelDesc,
    pub performance: Option<perf::PerfNode>,
    pub clock: Option<ClockNode>,
    pub voltage: Option<VoltageNode>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    /// No enabled `arm,scmi` node at the path.
    NotFound,
    /// `mboxes` missing/malformed, or the controller states
    /// no `#mbox-cells`.
    BadMboxes,
    /// `shmem` missing/malformed, or the window is too small
    /// for an SMT channel.
    BadShmem,
    /// Clock node without `#clock-cells = <1>` or a phandle.
    BadClockNode,
    /// Regulator child without `reg`/phandle.
    BadRegulator,
    /// A node that calls the firmware without `arm,smc-id`.
    BadSmcId,
    /// Two nodes for one protocol (`-EEXIST` of
    /// `scmi_chan_setup`).
    ProtocolTwice,
}

/// One walked node with owned properties, for DT parsing.
struct NodeInfo {
    path: String,
    status_ok: bool,
    props: Vec<(String, Vec<u8>)>,
    /// `reg` entry 0: (translated, raw) address + size.
    reg: Option<(Option<u64>, u64, u64)>,
}

impl NodeInfo {
    fn prop(&self, name: &str) -> Option<&[u8]> {
        self.props
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }

    fn u32_prop(&self, name: &str) -> Option<u32> {
        self.prop(name)
            .and_then(|v| v.get(..4))
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn phandle(&self) -> Option<u32> {
        self.u32_prop("phandle")
            .or_else(|| self.u32_prop("linux,phandle"))
    }

    fn compatible(&self, compat: &str) -> bool {
        self.prop("compatible")
            .is_some_and(|v| fdt::compatible_matches(v, compat))
    }

    fn parent_path(&self) -> &str {
        match self.path.rfind('/') {
            Some(0) | None => "/",
            Some(i) => &self.path[..i],
        }
    }
}

fn collect_nodes(blob: &[u8]) -> Vec<NodeInfo> {
    let mut nodes = Vec::new();
    fdt::walk_with_translation(blob, |path, props, cells, translator| {
        let mut full = String::new();
        for i in 0..path.depth() as usize {
            full.push('/');
            full.push_str(path.segment(i).unwrap_or(""));
        }
        if full.is_empty() {
            full.push('/');
        }
        let status_ok = fdt::node_status(props) == fdt::Status::Okay;
        let mut owned = Vec::new();
        let mut reg = None;
        for (name, value) in props {
            if name == "reg" {
                if let Some((raw, size)) = cells.read_one_reg(value, 0) {
                    let translated = translator.translate_reg(cells, value, 0).map(|(a, _)| a);
                    reg = Some((translated, raw, size));
                }
            }
            owned.push((String::from(name), Vec::from(value)));
        }
        nodes.push(NodeInfo {
            path: full,
            status_ok,
            props: owned,
            reg,
        });
    });
    nodes
}

fn cells_of(value: &[u8]) -> Vec<u32> {
    value
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

/// Every entry of `mboxes`.
fn parse_mboxes(nodes: &[NodeInfo], node: &NodeInfo) -> Result<Vec<MboxSpecifier>, DtError> {
    let cells = cells_of(node.prop("mboxes").ok_or(DtError::BadMboxes)?);
    let mut entries = Vec::new();
    let mut rest = &cells[..];
    while let Some((&controller_phandle, after)) = rest.split_first() {
        let count = nodes
            .iter()
            .find(|n| n.phandle() == Some(controller_phandle))
            .and_then(|controller| controller.u32_prop("#mbox-cells"))
            .ok_or(DtError::BadMboxes)? as usize;
        if after.len() < count {
            return Err(DtError::BadMboxes);
        }
        let (specifier, next) = after.split_at(count);
        entries.push(MboxSpecifier {
            controller_phandle,
            specifier: Vec::from(specifier),
        });
        rest = next;
    }
    Ok(entries)
}

/// The window that entry `index` of `shmem` names.
fn parse_shmem(nodes: &[NodeInfo], node: &NodeInfo, index: usize) -> Result<Shmem, DtError> {
    let raw = node.prop("shmem").ok_or(DtError::BadShmem)?;
    let phandle = *cells_of(raw).get(index).ok_or(DtError::BadShmem)?;
    let target = nodes
        .iter()
        .find(|n| n.phandle() == Some(phandle))
        .ok_or(DtError::BadShmem)?;
    let (translated, raw_addr, size) = target.reg.ok_or(DtError::BadShmem)?;
    // An `arm,scmi-shmem` child of an SRAM node states an
    // offset its parent's `ranges` translates; a
    // reserved-memory child states the CPU address directly
    // and no ancestor translates it. Translated wins; the
    // raw address is the fallback, never a guess at an
    // offset.
    let phys = translated.unwrap_or(raw_addr);
    if size < 64 {
        return Err(DtError::BadShmem);
    }
    Ok(Shmem { phys, size })
}

/// The channel of `node`, a protocol node or the `scmi` node
/// itself, which says in `call` whether it is a call into the
/// firmware. `mailbox_chan_validate` says which mailbox is for
/// what.
fn parse_channel(
    nodes: &[NodeInfo],
    node: &NodeInfo,
    call: Option<smc::Call>,
) -> Result<ChannelDesc, DtError> {
    if let Some(call) = call {
        return Ok(ChannelDesc {
            doorbell: Doorbell::Smc(call),
            shmem: parse_shmem(nodes, node, 0)?,
            receive: None,
        });
    }
    let mut mboxes = parse_mboxes(nodes, node)?;
    let windows = cells_of(node.prop("shmem").ok_or(DtError::BadShmem)?);
    let (receive, answer) = match (mboxes.len(), windows.len()) {
        // One that goes both ways, or one for the answers too.
        (1 | 2, 1) => (None, None),
        (2, 2) => (Some(1), None),
        (3, 2) => (Some(2), None),
        (4, 2) => (Some(2), Some(3)),
        _ => return Err(DtError::BadMboxes),
    };
    if windows.len() > 1 && windows[0] == windows[1] {
        return Err(DtError::BadShmem);
    }
    let receive = receive.and_then(|at: usize| {
        Some(ReceiveDesc {
            mbox: mboxes[at].clone(),
            answer: answer.map(|at: usize| mboxes[at].clone()),
            // Without it there is only no such channel.
            shmem: parse_shmem(nodes, node, 1).ok()?,
        })
    });
    Ok(ChannelDesc {
        doorbell: Doorbell::Mailbox(mboxes.swap_remove(0)),
        shmem: parse_shmem(nodes, node, 0)?,
        receive,
    })
}

/// A protocol node's dedicated channel, when it states one:
/// both `mboxes` and `shmem` present, or neither. A call into
/// the firmware needs no more than `shmem`.
fn parse_dedicated_channel(
    nodes: &[NodeInfo],
    node: &NodeInfo,
    call: Option<smc::Call>,
) -> Result<Option<ChannelDesc>, DtError> {
    match (node.prop("mboxes"), node.prop("shmem")) {
        (_, None) if call.is_some() => Ok(None),
        (_, Some(_)) if call.is_some() => parse_channel(nodes, node, call).map(Some),
        (None, None) => Ok(None),
        (Some(_), Some(_)) => parse_channel(nodes, node, None).map(Some),
        _ => Err(DtError::BadMboxes),
    }
}

/// Parse the `arm,scmi` node at `path` and its protocol
/// children.
pub fn parse_dt(blob: &[u8], path: &str) -> Result<DtScmi, DtError> {
    let nodes = collect_nodes(blob);
    let scmi = nodes
        .iter()
        .find(|n| {
            let known = |compatible: &&str| n.compatible(compatible);
            n.path == path && n.status_ok && COMPATIBLES.iter().any(known)
        })
        .ok_or(DtError::NotFound)?;
    let call = match scmi.compatible(COMPATIBLE) {
        true => None,
        false => Some(smc::parse_call(scmi)?),
    };
    let channel = parse_channel(&nodes, scmi, call)?;

    let mut performance = None;
    let mut clock = None;
    let mut voltage = None;
    let mut seen = alloc::vec![u32::from(protocol::BASE)];
    for child in nodes
        .iter()
        .filter(|n| n.status_ok && n.parent_path() == path)
    {
        let Some(reg) = child.prop("reg").map(cells_of) else {
            continue;
        };
        // `scmi_channels_setup`: an ID has eight bits.
        let Some(&protocol_id) = reg.first().filter(|&&id| id <= 0xff) else {
            continue;
        };
        if seen.contains(&protocol_id) {
            return Err(DtError::ProtocolTwice);
        }
        seen.push(protocol_id);
        match protocol_id {
            x if x == u32::from(protocol::PERFORMANCE) => {
                performance = Some(perf::PerfNode {
                    channel: parse_dedicated_channel(&nodes, child, call)?,
                    cpus: perf::parse_cpus(blob, &nodes, child.phandle()),
                });
            }
            x if x == u32::from(protocol::CLOCK) => {
                if child.u32_prop("#clock-cells") != Some(1) {
                    return Err(DtError::BadClockNode);
                }
                let phandle = child.phandle().ok_or(DtError::BadClockNode)?;
                clock = Some(ClockNode {
                    phandle,
                    channel: parse_dedicated_channel(&nodes, child, call)?,
                });
            }
            x if x == u32::from(protocol::VOLTAGE_DOMAIN) => {
                let regulators_path = alloc::format!("{}/regulators", child.path);
                let mut regulators = Vec::new();
                for rail in nodes
                    .iter()
                    .filter(|n| n.status_ok && n.parent_path() == regulators_path)
                {
                    let domain_id = rail
                        .prop("reg")
                        .map(cells_of)
                        .and_then(|cells| cells.first().copied())
                        .ok_or(DtError::BadRegulator)?;
                    let phandle = rail.phandle().ok_or(DtError::BadRegulator)?;
                    regulators.push(DtRegulator {
                        phandle,
                        domain_id,
                        name: rail.prop("regulator-name").and_then(|v| {
                            core::str::from_utf8(v)
                                .ok()
                                .map(|s| String::from(s.trim_end_matches('\0')))
                        }),
                        min_uv: rail.u32_prop("regulator-min-microvolt"),
                        max_uv: rail.u32_prop("regulator-max-microvolt"),
                        always_on: rail.prop("regulator-always-on").is_some(),
                        boot_on: rail.prop("regulator-boot-on").is_some(),
                    });
                }
                voltage = Some(VoltageNode {
                    channel: parse_dedicated_channel(&nodes, child, call)?,
                    regulators,
                });
            }
            _ => {}
        }
    }

    Ok(DtScmi {
        path: String::from(path),
        channel,
        performance,
        clock,
        voltage,
    })
}

// ── Clock provider ───────────────────────────────────────────────

fn clock_error(err: ScmiError) -> narf_clk::ClockError {
    match err {
        ScmiError::Status(narf_firmware::scmi::Status::NotSupported) => {
            narf_clk::ClockError::Unsupported
        }
        _ => narf_clk::ClockError::Hardware,
    }
}

/// Clock-framework provider over the SCMI clock protocol
/// (Linux `clk-scmi.c`): the specifier cell is the SCMI
/// clock ID.
pub struct ScmiClockProvider {
    handle: Arc<ScmiHandle>,
    num_clocks: u32,
}

impl core::fmt::Debug for ScmiClockProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScmiClockProvider")
            .field("num_clocks", &self.num_clocks)
            .finish_non_exhaustive()
    }
}

impl ScmiClockProvider {
    fn clock_id(&self, specifier: &[u32]) -> Result<u32, narf_clk::ClockError> {
        match specifier {
            [id] if *id < self.num_clocks => Ok(*id),
            _ => Err(narf_clk::ClockError::InvalidSpecifier),
        }
    }
}

impl narf_clk::ClockProvider for ScmiClockProvider {
    fn rate(&self, specifier: &[u32]) -> Result<u64, narf_clk::ClockError> {
        let id = self.clock_id(specifier)?;
        let rate = self
            .handle
            .with_client(|c| c.clock_rate(id))
            .map_err(clock_error)?;
        if rate == 0 {
            return Err(narf_clk::ClockError::RateUnknown);
        }
        Ok(rate)
    }

    fn set_rate(&self, specifier: &[u32], rate_hz: u64) -> Result<u64, narf_clk::ClockError> {
        let id = self.clock_id(specifier)?;
        self.handle
            .with_client(|c| c.clock_set_rate(id, rate_hz))
            .map_err(clock_error)
    }

    fn round_rate(&self, specifier: &[u32], rate_hz: u64) -> Result<u64, narf_clk::ClockError> {
        let id = self.clock_id(specifier)?;
        // Page through CLOCK_DESCRIBE_RATES collecting the
        // achievable set (bounded: a clock with more rates
        // than this rounds over the first page set, which
        // still names a real achievable rate).
        let mut rates: Vec<u64> = Vec::new();
        let mut index = 0u32;
        loop {
            let mut page = [0u64; 16];
            let desc = self
                .handle
                .with_client(|c| c.clock_describe_rates(id, index, &mut page))
                .map_err(clock_error)?;
            if desc.segmented {
                if desc.returned < 3 {
                    return Err(narf_clk::ClockError::Hardware);
                }
                let (min, max, step) = (page[0], page[1], page[2]);
                if step == 0 || min > max {
                    return Err(narf_clk::ClockError::Hardware);
                }
                let clamped = rate_hz.clamp(min, max);
                let steps = (clamped - min) / step;
                let below = min + steps * step;
                let above = (below + step).min(max);
                return Ok(if rate_hz.abs_diff(below) <= rate_hz.abs_diff(above) {
                    below
                } else {
                    above
                });
            }
            rates.extend_from_slice(&page[..desc.returned]);
            index += desc.returned as u32;
            if desc.remaining == 0 || desc.returned == 0 || rates.len() >= 256 {
                break;
            }
        }
        rates
            .into_iter()
            .min_by_key(|rate| rate.abs_diff(rate_hz))
            .ok_or(narf_clk::ClockError::Hardware)
    }

    // An exchange waits, which `enable` may not (Linux
    // `scmi_clk_ops_select` for a transport that is not atomic).
    fn prepare(&self, specifier: &[u32]) -> Result<(), narf_clk::ClockError> {
        let id = self.clock_id(specifier)?;
        self.handle
            .with_client(|c| c.clock_set_enabled(id, true))
            .map_err(clock_error)
    }

    fn unprepare(&self, specifier: &[u32]) {
        if let Ok(id) = self.clock_id(specifier) {
            let _ = self.handle.with_client(|c| c.clock_set_enabled(id, false));
        }
    }
}

// ── Regulator provider ───────────────────────────────────────────

/// The levels one voltage domain can take, as
/// VOLTAGE_DESCRIBE_LEVELS stated them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoltageLevels {
    Discrete(Vec<i32>),
    Segmented { low: i32, high: i32, step: i32 },
}

impl VoltageLevels {
    fn bounds(&self) -> Option<(i32, i32)> {
        match self {
            Self::Discrete(levels) => {
                let low = *levels.iter().min()?;
                let high = *levels.iter().max()?;
                Some((low, high))
            }
            Self::Segmented { low, high, .. } => Some((*low, *high)),
        }
    }

    /// The lowest level inside `[min_uv, max_uv]`, the
    /// regulator core's selection rule; `None` when no level
    /// lands in the window — never round outside it.
    fn pick(&self, min_uv: u32, max_uv: u32) -> Option<i32> {
        let (lo, hi) = (i64::from(min_uv), i64::from(max_uv));
        match self {
            Self::Discrete(levels) => levels
                .iter()
                .copied()
                .filter(|level| i64::from(*level) >= lo && i64::from(*level) <= hi)
                .min(),
            Self::Segmented { low, high, step } => {
                if *step <= 0 {
                    return None;
                }
                let constraints = narf_regulator::Constraints {
                    min_uv: u32::try_from(*low).ok()?,
                    max_uv: u32::try_from(*high).ok()?,
                    always_on: false,
                    boot_on: false,
                };
                let chosen = narf_regulator::select_step_voltage(
                    constraints,
                    u32::try_from(*step).ok()?,
                    min_uv,
                    max_uv,
                )?;
                i32::try_from(chosen).ok()
            }
        }
    }
}

/// Regulator-framework provider over one SCMI voltage domain
/// (Linux `scmi-regulator.c`).
pub struct ScmiRegulatorProvider {
    handle: Arc<ScmiHandle>,
    domain_id: u32,
    levels: VoltageLevels,
    enabled: AtomicBool,
    voltage_uv: AtomicI32,
}

impl core::fmt::Debug for ScmiRegulatorProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScmiRegulatorProvider")
            .field("domain_id", &self.domain_id)
            .field("levels", &self.levels)
            .finish_non_exhaustive()
    }
}

impl ScmiRegulatorProvider {
    fn set_enabled(&self, on: bool) -> Result<(), narf_regulator::RegulatorError> {
        self.handle
            .with_client(|c| c.voltage_config_set(self.domain_id, on))
            .map_err(|_| narf_regulator::RegulatorError::Provider)?;
        self.enabled.store(on, Ordering::Release);
        Ok(())
    }
}

impl narf_regulator::RegulatorProvider for ScmiRegulatorProvider {
    fn enable(&self) -> Result<(), narf_regulator::RegulatorError> {
        self.set_enabled(true)
    }

    fn disable(&self) -> Result<(), narf_regulator::RegulatorError> {
        self.set_enabled(false)
    }

    fn set_voltage_uv(
        &self,
        min_uv: u32,
        max_uv: u32,
    ) -> Result<u32, narf_regulator::RegulatorError> {
        let chosen = self
            .levels
            .pick(min_uv, max_uv)
            .ok_or(narf_regulator::RegulatorError::OutOfRange)?;
        self.handle
            .with_client(|c| c.voltage_level_set(self.domain_id, chosen))
            .map_err(|_| narf_regulator::RegulatorError::Provider)?;
        self.voltage_uv.store(chosen, Ordering::Release);
        u32::try_from(chosen).map_err(|_| narf_regulator::RegulatorError::OutOfRange)
    }

    fn voltage_uv(&self) -> u32 {
        // Firmware is authoritative; the cached level stands
        // when the transport refuses (the trait is
        // infallible, as Linux `get_voltage` reporting is).
        if let Ok(level) = self
            .handle
            .with_client(|c| c.voltage_level_get(self.domain_id))
        {
            self.voltage_uv.store(level, Ordering::Release);
        }
        u32::try_from(self.voltage_uv.load(Ordering::Acquire)).unwrap_or(0)
    }

    fn is_enabled(&self) -> bool {
        if let Ok(on) = self
            .handle
            .with_client(|c| c.voltage_config_get(self.domain_id))
        {
            self.enabled.store(on, Ordering::Release);
        }
        self.enabled.load(Ordering::Acquire)
    }
}

// ── Bind: discovery-gated provider registration ──────────────────

/// What [`bind`] established, for the probe log and tests.
#[derive(Clone, Debug)]
pub struct BindReport {
    pub base: BaseInfo,
    pub protocols: Vec<u8>,
    pub clock_registered: bool,
    pub regulators_registered: usize,
    /// The performance domains of the CPUs.
    pub performance: Option<perf::Performance>,
}

/// Build a handle for one channel through the caller's
/// channel/doorbell factory (live: ioremap + doorbell
/// registry; fixture: scripted SCP peer).
fn make_handle(
    desc: &ChannelDesc,
    make_channel: &impl Fn(
        &ChannelDesc,
    ) -> Result<
        (Arc<dyn SmtChannel>, Arc<dyn MailboxDoorbell>),
        narf_bus::ProbeError,
    >,
) -> Result<Arc<ScmiHandle>, narf_bus::ProbeError> {
    let (channel, doorbell) = make_channel(desc)?;
    let specifier = match &desc.doorbell {
        Doorbell::Mailbox(mbox) => mbox.specifier.clone(),
        Doorbell::Smc(_) => Vec::new(),
    };
    Ok(ScmiHandle::new(SmtMailboxTransport::new(
        channel, doorbell, specifier,
    )))
}

/// Bind one parsed SCMI node: base discovery, then register
/// the clock and voltage providers the firmware offers and
/// the tree describes, in registration-plan order, and read
/// the performance domains that CPUs are in. A
/// protocol the firmware does not list, or the tree does
/// not describe, registers nothing — its consumers defer,
/// honestly.
pub fn bind(
    node: &DtScmi,
    make_channel: impl Fn(
        &ChannelDesc,
    ) -> Result<
        (Arc<dyn SmtChannel>, Arc<dyn MailboxDoorbell>),
        narf_bus::ProbeError,
    >,
) -> Result<BindReport, narf_bus::ProbeError> {
    let base_handle = make_handle(&node.channel, &make_channel)?;
    let (base, protocols) = base_handle
        .with_client(|client| {
            let base = client.discover_base()?;
            let mut listed = [0u8; 32];
            let count = client.discover_protocols(&mut listed)?;
            Ok::<_, ScmiError>((base, Vec::from(&listed[..count])))
        })
        .map_err(|_| narf_bus::ProbeError::BadDevice)?;

    let discovery = Discovery::new(&protocols, u32::from(base.num_agents));
    let mut registry = ProviderRegistry::new(discovery.clone());
    let mut plan = [0u8; 6];
    let plan_count = discovery.registration_plan(&mut plan);

    let mut clock_registered = false;
    let mut regulators_registered = 0usize;
    let mut performance = None;
    for &protocol in &plan[..plan_count] {
        match protocol {
            protocol_id::VOLTAGE_DOMAIN => {
                let Some(voltage) = &node.voltage else {
                    continue;
                };
                if registry.register(protocol).is_err() {
                    continue;
                }
                let handle = match &voltage.channel {
                    Some(desc) => make_handle(desc, &make_channel)?,
                    None => base_handle.clone(),
                };
                regulators_registered = register_regulators(&handle, voltage).unwrap_or(0);
            }
            protocol_id::CLOCK => {
                let Some(clock) = &node.clock else {
                    continue;
                };
                if registry.register(protocol).is_err() {
                    continue;
                }
                let handle = match &clock.channel {
                    Some(desc) => make_handle(desc, &make_channel)?,
                    None => base_handle.clone(),
                };
                let num_clocks = handle
                    .with_client(|c| c.clock_count())
                    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
                if num_clocks == 0 {
                    continue;
                }
                narf_clk::register_provider(
                    clock.phandle,
                    narf_lib::sync::shared_arc(ScmiClockProvider { handle, num_clocks }),
                );
                clock_registered = true;
            }
            protocol_id::PERFORMANCE => {
                // Nobody else uses a domain without CPUs.
                let used = |perf: &&perf::PerfNode| !perf.cpus.is_empty();
                let Some(perf) = node.performance.as_ref().filter(used) else {
                    continue;
                };
                if registry.register(protocol).is_err() {
                    continue;
                }
                let handle = match &perf.channel {
                    Some(desc) => match make_handle(desc, &make_channel) {
                        Ok(handle) => handle,
                        // The other protocols work without it.
                        Err(_) => continue,
                    },
                    None => base_handle.clone(),
                };
                let quirk = perf::level_get_quirk(&base_handle, &base);
                performance = perf::discover(&handle, perf, quirk).ok();
            }
            _ => {}
        }
    }

    Ok(BindReport {
        base,
        protocols,
        clock_registered,
        regulators_registered,
        performance,
    })
}

/// Register one regulator provider per DT regulator child
/// whose domain the firmware describes. Children naming a
/// domain beyond the firmware's count, or whose levels
/// cannot intersect the board constraints, are skipped —
/// registering them would publish rails that fail every
/// operation.
fn register_regulators(
    handle: &Arc<ScmiHandle>,
    voltage: &VoltageNode,
) -> Result<usize, ScmiError> {
    let num_domains = handle.with_client(|c| c.voltage_domain_count())?;
    let mut registered = 0usize;
    for rail in &voltage.regulators {
        if rail.domain_id >= num_domains {
            continue;
        }
        let attributes = match handle.with_client(|c| c.voltage_domain_attributes(rail.domain_id)) {
            Ok(attributes) => attributes,
            Err(_) => continue,
        };
        let levels = match describe_levels(handle, rail.domain_id) {
            Ok(levels) => levels,
            Err(_) => continue,
        };
        let Some((low, high)) = levels.bounds() else {
            continue;
        };
        if high <= 0 {
            continue;
        }
        // Board constraints: the DT window intersected with
        // what the domain can actually produce.
        let domain_min = u32::try_from(low.max(1)).unwrap_or(1);
        let domain_max = u32::try_from(high).unwrap_or(u32::MAX);
        let min_uv = rail.min_uv.unwrap_or(domain_min).max(domain_min);
        let max_uv = rail.max_uv.unwrap_or(domain_max).min(domain_max);
        if min_uv == 0 || min_uv > max_uv {
            continue;
        }
        let name = rail
            .name
            .clone()
            .or_else(|| {
                core::str::from_utf8(attributes.name_str())
                    .ok()
                    .filter(|name| !name.is_empty())
                    .map(String::from)
            })
            .unwrap_or_else(|| alloc::format!("scmi-regulator-{}", rail.domain_id));
        let initial_level = handle
            .with_client(|c| c.voltage_level_get(rail.domain_id))
            .unwrap_or(low);
        let initial_on = handle
            .with_client(|c| c.voltage_config_get(rail.domain_id))
            .unwrap_or(false);
        let provider = narf_lib::sync::shared_arc(ScmiRegulatorProvider {
            handle: handle.clone(),
            domain_id: rail.domain_id,
            levels,
            enabled: AtomicBool::new(initial_on),
            voltage_uv: AtomicI32::new(initial_level),
        });
        let constraints = narf_regulator::Constraints {
            min_uv,
            max_uv,
            always_on: rail.always_on,
            boot_on: rail.boot_on,
        };
        if narf_regulator::register_provider(rail.phandle, &name, provider, constraints).is_ok() {
            registered += 1;
        }
    }
    Ok(registered)
}

/// Page through VOLTAGE_DESCRIBE_LEVELS for one domain
/// (bounded at 256 discrete levels).
fn describe_levels(handle: &Arc<ScmiHandle>, domain_id: u32) -> Result<VoltageLevels, ScmiError> {
    let mut levels: Vec<i32> = Vec::new();
    let mut index = 0u32;
    loop {
        let mut page = [0i32; 32];
        let desc =
            handle.with_client(|c| c.voltage_describe_levels(domain_id, index, &mut page))?;
        if desc.segmented {
            if desc.returned < 3 {
                return Err(ScmiError::MalformedReply);
            }
            return Ok(VoltageLevels::Segmented {
                low: page[0],
                high: page[1],
                step: page[2],
            });
        }
        levels.extend_from_slice(&page[..desc.returned]);
        index += desc.returned as u32;
        if desc.remaining == 0 || desc.returned == 0 || levels.len() >= 256 {
            break;
        }
    }
    if levels.is_empty() {
        return Err(ScmiError::MalformedReply);
    }
    Ok(VoltageLevels::Discrete(levels))
}

// ── DT probe ─────────────────────────────────────────────────────

static BOUND_PATHS: SharedRegistryLock<Vec<String>> = SharedRegistryLock::new(Vec::new());

/// Register the DT match. The Stage::Device `probe_all_dt`
/// walk binds the enabled node; on a tree without one
/// nothing binds.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "arm-scmi",
        compatible: &COMPATIBLES,
        probe: dt_probe,
    });
}

/// The shared memory of a channel.
fn map_shmem(shmem: &Shmem) -> Result<Arc<dyn SmtChannel>, narf_bus::ProbeError> {
    // SAFETY: the DT node is this driver's exclusive
    // claim (the bus DT-match registry binds a node at
    // most once) and `shmem` is the firmware-described
    // shared window for this channel.
    let region = unsafe {
        narf_memory::ioremap::ioremap(
            shmem.phys,
            shmem.size,
            narf_memory::ioremap::MmioAttrs::WriteCombining,
        )
    }
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;
    // SAFETY: as above, the mapping covers the whole
    // shared window for the kernel's lifetime and this
    // channel owns it exclusively.
    let channel = unsafe { MmioSmtChannel::new(region.va() as usize, shmem.size as usize) };
    Ok(Arc::new(channel))
}

fn mailbox(phandle: u32) -> Result<Arc<dyn MailboxDoorbell>, narf_bus::ProbeError> {
    doorbell_for(phandle).ok_or(narf_bus::ProbeError::Other(
        "scmi: mailbox doorbell not registered",
    ))
}

/// The channel for what the firmware says by itself. The
/// machine works without it.
fn receiver(desc: &ReceiveDesc) -> Option<notify::Receiver> {
    let end = |mbox: &MboxSpecifier| {
        let doorbell = mailbox(mbox.controller_phandle).ok()?;
        Some((doorbell, mbox.specifier.clone()))
    };
    Some(notify::Receiver {
        channel: map_shmem(&desc.shmem).ok()?,
        answer: end(desc.answer.as_ref().unwrap_or(&desc.mbox))?,
        mailbox: end(&desc.mbox)?,
    })
}

/// `scmi_cpufreq_probe`.
fn start_cpufreq(node: &DtScmi, mut performance: perf::Performance, cpus: &perf::PerfNode) {
    performance.open_fast_channels(&perf_ops::map_registers);
    // The channel of the protocol, or else that of the node.
    let own = cpus.channel.as_ref().and_then(|own| own.receive.as_ref());
    let receive = own.or(node.channel.receive.as_ref());
    cpufreq::register(performance, cpus, receive.and_then(receiver));
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    let node = parse_dt(blob, path).map_err(|err| match err {
        DtError::NotFound => narf_bus::ProbeError::NotForThisDriver,
        _ => narf_bus::ProbeError::BadDevice,
    })?;
    if BOUND_PATHS.lock().iter().any(|bound| bound == path) {
        return Ok(());
    }
    let report = bind(&node, |desc| {
        let channel = map_shmem(&desc.shmem)?;
        let doorbell: Arc<dyn MailboxDoorbell> = match &desc.doorbell {
            Doorbell::Mailbox(mbox) => mailbox(mbox.controller_phandle)?,
            Doorbell::Smc(call) => Arc::new(smc::Firmware::new(*call, &desc.shmem, &*channel)),
        };
        Ok((channel, doorbell))
    })?;
    let _ = writeln!(
        narf_console::Writer,
        "  arm-scmi {}: SCMI {}.{} vendor {:?}, {} protocols, clock {}, {} regulators",
        node.path,
        report.base.version_major,
        report.base.version_minor,
        core::str::from_utf8(report.base.vendor_str()).unwrap_or("?"),
        report.protocols.len(),
        if report.clock_registered {
            "registered"
        } else {
            "not registered"
        },
        report.regulators_registered,
    );
    BOUND_PATHS.lock().push(String::from(path));
    if let (Some(performance), Some(perf)) = (report.performance, &node.performance) {
        start_cpufreq(&node, performance, perf);
    }
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "scmi_cpufreq_tests.rs"]
mod cpufreq_tests;
#[cfg(feature = "kernel-test")]
#[path = "scmi_tests.rs"]
mod tests;
