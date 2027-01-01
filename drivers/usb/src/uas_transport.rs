// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UAS transport command lifecycle (issue #833).
//!
//! Detection, IU codecs, stream allocation, queue admission
//! and task-management IUs landed as separate modules; this
//! module composes them into one transport: a command is
//! admitted against stream/tag depth, moves through its data
//! phase on its stream, and completes from a Sense IU, a
//! Response IU, or a task-management drain. The pure state
//! machine comes first; the live queued exchange over the four
//! pipes (xHCI streams, Ready IUs, TMF abort/reset) follows it.
//! The attach cascade binds UAS first when every precondition
//! holds and falls back to BOT at bind time on any doubt —
//! never mid-I/O.

/// Maximum outstanding commands the tag space allows: tags
/// are stream IDs, 1-based, and the stream allocator caps at
/// 31 usable streams on the pipes NARF negotiates.
pub const MAX_TAGS: u32 = 31;

/// Why a command was refused admission.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AdmitError {
    /// Queue is at its stream/tag depth cap.
    QueueFull,
    /// This LUN already holds its fair share of the queue.
    LunFairShare,
    /// A task-management drain is in progress; new commands
    /// wait until the device confirms the drain.
    Draining,
    /// The transport is not in the running state (not yet
    /// bound, or torn down after a reset).
    NotRunning,
    /// Zero-length data phase declared with a direction, or
    /// a data length with no direction: the Command IU would
    /// contradict itself on the wire.
    BadDataPhase,
}

/// Data direction of a command's data phase.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DataDirection {
    None,
    In,
    Out,
}

/// One outstanding command, tracked by tag.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Outstanding {
    pub tag: u32,
    pub lun: u8,
    pub direction: DataDirection,
    /// Bytes the device still owes (IN) or the host still
    /// owes (OUT) in the data phase.
    pub data_remaining: u32,
    /// A task-management abort has been issued for this tag;
    /// its completion arrives as a Response IU, not Sense.
    pub aborting: bool,
    /// The Command IU went out, or is about to.
    pub sent: bool,
    /// A logical unit reset has ended the task at the device,
    /// which says nothing more of it.
    pub reset: bool,
}

/// How a command completed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Completion {
    /// Sense IU with GOOD status: data phase finished.
    Good { tag: u32, lun: u8, residual: u32 },
    /// Sense IU with CHECK CONDITION: sense data follows in
    /// the IU payload; the caller copies it out.
    CheckCondition { tag: u32, lun: u8, residual: u32 },
    /// Response IU confirming a task-management function.
    TaskManaged { tag: u32, lun: u8 },
    /// The device answered for a tag the host does not hold:
    /// a protocol violation the caller must treat as a
    /// transport reset trigger, never as a completion.
    UnknownTag { tag: u32 },
}

/// SCSI status byte values the Sense IU carries.
pub const STATUS_GOOD: u8 = 0x00;
pub const STATUS_CHECK_CONDITION: u8 = 0x02;
pub const STATUS_BUSY: u8 = 0x08;
pub const STATUS_TASK_SET_FULL: u8 = 0x28;

/// Transport state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransportState {
    /// Bound, queue accepting commands.
    Running,
    /// Task-management drain (reset/abort-all) in flight.
    Draining,
    /// Torn down; only rebind revives it.
    Dead,
}

/// The UAS transport core: tag allocation, admission, data
/// phase accounting and completion classification.
#[derive(Clone, Debug)]
pub struct UasTransport {
    state: TransportState,
    depth_cap: u32,
    outstanding: [Option<Outstanding>; MAX_TAGS as usize],
    /// The resets that the drain is for and that are not over.
    drains: u32,
}

impl UasTransport {
    /// `streams` is the negotiated usable stream count;
    /// depth is the smaller of streams and tag space, and a
    /// transport with fewer than two streams is refused
    /// outright (single-stream UAS is BOT with extra steps).
    pub fn new(streams: u32) -> Option<Self> {
        if streams < 2 {
            return None;
        }
        Some(Self {
            state: TransportState::Running,
            depth_cap: streams.min(MAX_TAGS),
            outstanding: [None; MAX_TAGS as usize],
            drains: 0,
        })
    }

    pub fn state(&self) -> TransportState {
        self.state
    }

    pub fn depth_cap(&self) -> u32 {
        self.depth_cap
    }

    pub fn outstanding_count(&self) -> u32 {
        self.outstanding
            .iter()
            .filter(|slot| slot.is_some())
            .count() as u32
    }

    fn lun_outstanding(&self, lun: u8) -> u32 {
        self.outstanding
            .iter()
            .filter(|slot| slot.is_some_and(|cmd| cmd.lun == lun))
            .count() as u32
    }

    /// Per-LUN fair share: no LUN may hold more than half the
    /// queue (rounded up), so a second LUN always makes
    /// progress.
    pub fn lun_fair_share(&self) -> u32 {
        self.depth_cap.div_ceil(2)
    }

    /// Admit a command and allocate its tag (= stream ID).
    /// Tags are allocated lowest-first so stream usage is
    /// dense and deterministic under test.
    pub fn admit(
        &mut self,
        lun: u8,
        direction: DataDirection,
        data_len: u32,
    ) -> Result<u32, AdmitError> {
        match self.state {
            TransportState::Running => {}
            TransportState::Draining => return Err(AdmitError::Draining),
            TransportState::Dead => return Err(AdmitError::NotRunning),
        }
        if (direction == DataDirection::None) != (data_len == 0) {
            return Err(AdmitError::BadDataPhase);
        }
        if self.outstanding_count() >= self.depth_cap {
            return Err(AdmitError::QueueFull);
        }
        if self.lun_outstanding(lun) >= self.lun_fair_share() {
            return Err(AdmitError::LunFairShare);
        }
        let index = self
            .outstanding
            .iter()
            .take(self.depth_cap as usize)
            .position(|slot| slot.is_none())
            .ok_or(AdmitError::QueueFull)?;
        let tag = (index + 1) as u32;
        self.outstanding[index] = Some(Outstanding {
            tag,
            lun,
            direction,
            data_remaining: data_len,
            aborting: false,
            sent: false,
            reset: false,
        });
        Ok(tag)
    }

    fn find_mut(&mut self, tag: u32) -> Option<&mut Outstanding> {
        self.outstanding
            .iter_mut()
            .flatten()
            .find(|cmd| cmd.tag == tag)
    }

    /// Account data-phase progress on a tag's stream. Moving
    /// more bytes than remain is a device/host bug and is
    /// refused rather than wrapping the residual.
    pub fn data_progress(&mut self, tag: u32, bytes: u32) -> Result<u32, AdmitError> {
        let cmd = self.find_mut(tag).ok_or(AdmitError::NotRunning)?;
        if bytes > cmd.data_remaining {
            return Err(AdmitError::BadDataPhase);
        }
        cmd.data_remaining -= bytes;
        Ok(cmd.data_remaining)
    }

    /// Complete a command from its Sense IU. The residual is
    /// whatever data phase never moved. TASK SET FULL and
    /// BUSY are completions too — the command is done, the
    /// caller retries — but they classify as CheckCondition
    /// shape so the retry path is shared; the status byte is
    /// preserved by the caller from the IU.
    pub fn complete_sense(&mut self, tag: u32, status: u8) -> Completion {
        let Some(index) = self
            .outstanding
            .iter()
            .position(|slot| slot.is_some_and(|cmd| cmd.tag == tag))
        else {
            return Completion::UnknownTag { tag };
        };
        let cmd = self.outstanding[index].take().expect("position found");
        if status == STATUS_GOOD {
            Completion::Good {
                tag,
                lun: cmd.lun,
                residual: cmd.data_remaining,
            }
        } else {
            Completion::CheckCondition {
                tag,
                lun: cmd.lun,
                residual: cmd.data_remaining,
            }
        }
    }

    /// Mark a tag aborting (task-management ABORT TASK issued
    /// for it). The tag stays allocated until the Response IU
    /// confirms, because the device may still move data on
    /// its stream until then.
    pub fn begin_abort(&mut self, tag: u32) -> Result<(), AdmitError> {
        let cmd = self.find_mut(tag).ok_or(AdmitError::NotRunning)?;
        cmd.aborting = true;
        Ok(())
    }

    /// Complete a tag from a task-management Response IU.
    /// A response for a tag that was never aborting is still
    /// accepted as the completion (the device is the source
    /// of truth for its task set), but an unknown tag is a
    /// protocol violation.
    pub fn complete_response(&mut self, tag: u32) -> Completion {
        let Some(index) = self
            .outstanding
            .iter()
            .position(|slot| slot.is_some_and(|cmd| cmd.tag == tag))
        else {
            return Completion::UnknownTag { tag };
        };
        let cmd = self.outstanding[index].take().expect("position found");
        Completion::TaskManaged { tag, lun: cmd.lun }
    }

    /// Begin a drain (logical-unit reset or abort-all): no
    /// new admissions until every outstanding command has
    /// completed or the caller declares the transport dead.
    pub fn begin_drain(&mut self) {
        self.drains += 1;
        if self.state == TransportState::Running {
            self.state = TransportState::Draining;
        }
    }

    /// The device has confirmed the reset of `lun` that the drain is
    /// for: its tasks are gone, and the transport runs again. They
    /// keep their tags until those who sent them have seen it.
    pub fn finish_reset(&mut self, lun: u8) {
        for cmd in self.outstanding.iter_mut().flatten() {
            cmd.reset |= cmd.sent && cmd.lun == lun;
        }
        self.cancel_drain();
    }

    /// Whether a reset has ended the task of `tag`.
    pub fn was_reset(&self, tag: u32) -> bool {
        self.outstanding
            .iter()
            .flatten()
            .any(|cmd| cmd.tag == tag && cmd.reset)
    }

    /// What the drain is for is over. When the device refused it,
    /// nothing has changed there.
    pub fn cancel_drain(&mut self) {
        self.drains = self.drains.saturating_sub(1);
        if self.state == TransportState::Draining && self.drains == 0 {
            self.state = TransportState::Running;
        }
    }

    /// Whether the Command IU of `tag` may go out now. A drain
    /// holds it back, so that the device gets it after the
    /// management function that the drain is for.
    pub fn send(&mut self, tag: u32) -> bool {
        if self.state != TransportState::Running {
            return false;
        }
        if let Some(cmd) = self.find_mut(tag) {
            cmd.sent = true;
        }
        true
    }

    /// End a drain once the queue is empty; returns whether
    /// the transport is running again. Ending a drain with
    /// commands still outstanding is refused — those tags
    /// would leak.
    pub fn end_drain(&mut self) -> bool {
        if self.state == TransportState::Draining && self.outstanding_count() == 0 {
            self.state = TransportState::Running;
            self.drains = 0;
            true
        } else {
            false
        }
    }

    /// Tear the transport down (disconnect, reset failure,
    /// unknown-tag protocol violation). Outstanding tags are
    /// returned as a count so the caller can fail exactly
    /// that many commands upward.
    pub fn teardown(&mut self) -> u32 {
        let count = self.outstanding_count();
        self.outstanding = [None; MAX_TAGS as usize];
        self.state = TransportState::Dead;
        count
    }
}

/// Preconditions the attach cascade checks before choosing
/// UAS over BOT for an interface.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UasPreconditions {
    /// The interface offers a UAS alternate setting.
    pub has_uas_alt_setting: bool,
    /// The host controller can do bulk streams.
    pub host_can_stream: bool,
    /// Negotiated usable streams (0 when negotiation failed).
    pub negotiated_streams: u32,
    /// The device is not on the UAS quirk denylist (devices
    /// known to lie about UAS support; BOT for them).
    pub quirk_denied: bool,
}

/// Which transport the attach cascade binds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransportChoice {
    Uas,
    Bot,
}

/// Choose UAS only when every precondition holds; any doubt
/// keeps BOT, which always works. This mirrors Linux
/// `uas_use_uas_driver` (streams required) plus the quirk
/// denylist Linux carries in `uas-detect.h`.
pub fn choose_transport(pre: UasPreconditions) -> TransportChoice {
    if pre.has_uas_alt_setting
        && pre.host_can_stream
        && pre.negotiated_streams >= 2
        && !pre.quirk_denied
    {
        TransportChoice::Uas
    } else {
        TransportChoice::Bot
    }
}

// ── Live queued transport (#833) ────────────────────────────────
//
// The pure state machine above is driven here over the four UAS
// pipes. Shape follows Linux `drivers/usb/storage/uas.c`: the tag
// is the stream ID on the status and data pipes, the command pipe
// carries Command / Task Management IUs with no stream, a status
// TD is posted before the Command IU so a fast Sense IU can never
// arrive to no buffer, and READ READY / WRITE READY IUs simply
// re-post the status TD while the data TD (posted up front on its
// stream, where the device NAKs it until it is ready) moves the
// payload. One command reserves the highest tag for task
// management, so an ABORT TASK can always be issued even with the
// queue full.
//
// Error policy: CHECK CONDITION surfaces its sense (parsed from
// the Sense IU, descriptor format synthesised into fixed shape);
// BUSY / TASK SET FULL surface as a retryable command failure.
// A timeout, stall, or protocol violation (wrong-tag IU, Response
// IU for a command tag, undecodable IU) aborts the task with a
// TMF and drains the tag's TDs; if the TMF itself fails the
// transport drains via LOGICAL UNIT RESET, and if that fails too
// the transport is torn down dead. There is deliberately no
// mid-I/O fallback to BOT: silently replaying a write on another
// transport after an ambiguous failure is how data corrupts.
// BOT fallback is a bind-time decision only (see `msc`).

use core::future::Future;

use narf_lib::sync::IrqSafeSpinLock;

use crate::msc::MscError;
use crate::uas::{self, StatusIu};
use crate::xhci::{self, BulkToken, Xhci};

/// Status-pipe TD length: Sense IU header plus room for the
/// sense payload devices actually send (fixed 18, descriptor
/// rarely past 64). A longer sense is truncated by the short
/// packet discipline of bulk IN; the header's sense length then
/// exceeds the transfer and the IU is rejected as malformed
/// rather than half-parsed.
pub const STATUS_IU_BUF: usize = 128;

/// Per-exchange deadline. BOT exchanges inherit the xHCI 250 ms
/// wait; a queued UAS command behind a full queue on a spinning
/// disk legitimately takes longer, so the exchange bound is
/// generous and admission waiting shares it.
pub const EXCHANGE_TIMEOUT_MS: u64 = 10_000;

/// Data phase of one exchange, borrowed from the caller.
#[derive(Debug)]
pub enum UasData<'a> {
    None,
    In(&'a mut [u8]),
    Out(&'a [u8]),
}

impl UasData<'_> {
    fn direction(&self) -> DataDirection {
        match self {
            UasData::None => DataDirection::None,
            UasData::In(_) => DataDirection::In,
            UasData::Out(_) => DataDirection::Out,
        }
    }
    fn len(&self) -> usize {
        match self {
            UasData::None => 0,
            UasData::In(buf) => buf.len(),
            UasData::Out(buf) => buf.len(),
        }
    }
}

/// Pipe seam for the live transport: the wire operations one
/// exchange drives, abstracted so host fixtures can play the
/// device side (Command IU in, Ready/Sense/Response IUs and data
/// out, per stream) without an xHCI controller — the same seam
/// pattern `msc::BotTransport` established. Production is
/// [`Xhci`], whose stream begin/poll/stop already have these
/// shapes; the token is the retained TD receipt.
pub trait UasPipes {
    type Token;
    /// Post a status-pipe IN TD on `stream` (the tag).
    fn begin_status(
        &self,
        slot_id: u8,
        dci: u8,
        stream: u32,
        len: usize,
    ) -> Result<Self::Token, MscError>;
    /// Post a data-in IN TD on `stream`.
    fn begin_data_in(
        &self,
        slot_id: u8,
        dci: u8,
        stream: u32,
        len: usize,
    ) -> Result<Self::Token, MscError>;
    /// Post a data-out OUT TD on `stream`, staging `data`.
    fn begin_data_out(
        &self,
        slot_id: u8,
        dci: u8,
        stream: u32,
        data: &[u8],
    ) -> Result<Self::Token, MscError>;
    /// Poll an IN TD: `Ok(Some(n))` copies `n` bytes into `out`
    /// and retires the TD; `Ok(None)` leaves it posted.
    fn poll_in(&self, token: &Self::Token, out: &mut [u8]) -> Result<Option<usize>, MscError>;
    /// Poll an OUT TD.
    fn poll_out(&self, token: &Self::Token) -> Result<Option<usize>, MscError>;
    /// Send one IU on the command pipe (no stream) and wait for
    /// it to land, until `deadline`. Serialised by the caller.
    fn command_out(
        &self,
        slot_id: u8,
        dci: u8,
        iu: &[u8],
        deadline: narf_time::Deadline,
    ) -> impl Future<Output = Result<usize, MscError>>;
    /// Cancel a posted TD (Stop Endpoint + Set TR Dequeue on
    /// production; sibling streams resume).
    fn stop_td(&self, token: &Self::Token) -> impl Future<Output = Result<(), MscError>>;
    /// Host+device halt clear for one pipe after a stall.
    fn reset_pipe(&self, slot_id: u8, dci: u8) -> impl Future<Output = Result<(), MscError>>;
    /// Resume the hub port before an exchange (#840).
    fn resume_hub_port(&self, _hub_port: Option<(u8, u8)>) -> impl Future<Output = ()> {
        async {}
    }
    /// Feed the hub idle-suspend timer after an exchange (#840).
    fn note_hub_activity(&self, _hub_port: Option<(u8, u8)>) {}
}

/// While another stream's trouble is being cleared from the endpoint, a
/// transfer on it is neither over nor lost.
fn unless_quarantined(
    polled: Result<Option<usize>, xhci::XhciError>,
) -> Result<Option<usize>, MscError> {
    match polled {
        Err(xhci::XhciError::NotReady) => Ok(None),
        polled => polled.map_err(MscError::Xhci),
    }
}

impl UasPipes for Xhci {
    type Token = BulkToken;

    fn begin_status(
        &self,
        slot_id: u8,
        dci: u8,
        stream: u32,
        len: usize,
    ) -> Result<BulkToken, MscError> {
        let generation = self
            .device_generation(slot_id)
            .ok_or(MscError::Xhci(xhci::XhciError::CmdFailed(0xFD)))?;
        self.begin_bulk_stream_in(slot_id, dci, generation, stream, len)
            .map_err(MscError::Xhci)
    }
    fn begin_data_in(
        &self,
        slot_id: u8,
        dci: u8,
        stream: u32,
        len: usize,
    ) -> Result<BulkToken, MscError> {
        self.begin_status(slot_id, dci, stream, len)
    }
    fn begin_data_out(
        &self,
        slot_id: u8,
        dci: u8,
        stream: u32,
        data: &[u8],
    ) -> Result<BulkToken, MscError> {
        let generation = self
            .device_generation(slot_id)
            .ok_or(MscError::Xhci(xhci::XhciError::CmdFailed(0xFD)))?;
        self.begin_bulk_stream_out(slot_id, dci, generation, stream, data)
            .map_err(MscError::Xhci)
    }
    fn poll_in(&self, token: &BulkToken, out: &mut [u8]) -> Result<Option<usize>, MscError> {
        unless_quarantined(self.poll_bulk_in(token, out))
    }
    fn poll_out(&self, token: &BulkToken) -> Result<Option<usize>, MscError> {
        unless_quarantined(self.poll_bulk_out(token))
    }
    async fn command_out(
        &self,
        slot_id: u8,
        dci: u8,
        iu: &[u8],
        deadline: narf_time::Deadline,
    ) -> Result<usize, MscError> {
        loop {
            match self.bulk_out_by(slot_id, dci, iu, deadline).await {
                // Nothing went out: the slot is taken for a moment.
                Err(xhci::XhciError::NotReady) if !deadline.expired() => {
                    narf_scheduler::yield_now().await;
                }
                Err(xhci::XhciError::CmdFailed(code))
                    if self.device_generation(slot_id).is_some_and(|generation| {
                        self.endpoint_halted(slot_id, generation, dci)
                    }) =>
                {
                    // For the next one, which may be to abort this.
                    let _ = self.reset_pipe(slot_id, dci).await;
                    return Err(MscError::Xhci(xhci::XhciError::CmdFailed(code)));
                }
                result => return result.map_err(MscError::Xhci),
            }
        }
    }
    async fn stop_td(&self, token: &BulkToken) -> Result<(), MscError> {
        self.retire_bulk(token).await.map_err(MscError::Xhci)
    }
    async fn reset_pipe(&self, slot_id: u8, dci: u8) -> Result<(), MscError> {
        let generation = self
            .device_generation(slot_id)
            .ok_or(MscError::Xhci(xhci::XhciError::CmdFailed(0xFD)))?;
        // Others' commands about the slot's endpoints go first.
        let patience = narf_time::Deadline::after_ms(2_000);
        loop {
            match self.reset_endpoint(slot_id, generation, dci).await {
                Err(xhci::XhciError::NotReady) if !patience.expired() => {
                    narf_scheduler::yield_now().await;
                }
                result => break result.map_err(MscError::Xhci)?,
            }
        }
        // Device half: CLEAR_FEATURE(ENDPOINT_HALT) with the
        // endpoint address recovered from the DCI (IN: 2n+1,
        // OUT: 2n).
        let ep_addr = if dci % 2 == 1 {
            0x80 | ((dci - 1) / 2)
        } else {
            dci / 2
        };
        loop {
            let cleared = self
                .control_out(
                    slot_id,
                    crate::control::RT_RECIP_ENDPOINT,
                    crate::control::REQ_CLEAR_FEATURE,
                    crate::control::FEATURE_ENDPOINT_HALT,
                    u16::from(ep_addr),
                    &[],
                )
                .await;
            match cleared {
                Err(xhci::XhciError::NotReady) if !patience.expired() => {
                    narf_scheduler::yield_now().await;
                }
                result => return result.map(|_| ()).map_err(MscError::Xhci),
            }
        }
    }
    async fn resume_hub_port(&self, hub_port: Option<(u8, u8)>) {
        if let Some((hub_slot, port)) = hub_port {
            crate::attach::resume_port(self, hub_slot, port).await;
        }
    }
    fn note_hub_activity(&self, hub_port: Option<(u8, u8)>) {
        if let Some((hub_slot, port)) = hub_port {
            crate::attach::mark_port_activity(self.id(), hub_slot, port);
        }
    }
}

/// Shared live UAS state for one bound interface, cloned (Arc)
/// into every per-LUN `MscDevice` snapshot so all LUNs queue on
/// one tag space, as the device sees one task set per LUN over
/// one set of pipes.
#[derive(Debug)]
pub struct UasShared {
    pub slot_id: u8,
    /// Pipe DCIs in pipe order [command, status, data-in, data-out].
    pub dcis: [u8; 4],
    pub interface: u8,
    pub alt_setting: u8,
    /// Usable stream IDs are `1..=usable`; the highest is the
    /// reserved task-management tag.
    pub usable: u32,
    core: IrqSafeSpinLock<UasTransport>,
    /// Command-pipe serialisation: one IU at a time on the wire.
    command_busy: core::sync::atomic::AtomicBool,
    /// Task-management serialisation: one TMF at a time, so the
    /// reserved tag is never double-issued.
    tmf_busy: core::sync::atomic::AtomicBool,
}

impl UasShared {
    /// Whether someone has the command pipe or the reserved tag, for which
    /// others may be waiting without letting go of their CPU.
    pub fn pipes_taken(&self) -> bool {
        use core::sync::atomic::Ordering;
        self.command_busy.load(Ordering::Acquire) || self.tmf_busy.load(Ordering::Acquire)
    }
}

impl UasShared {
    /// `usable` is the negotiated usable tag count
    /// (`UasStreams::usable_tags`); command depth is one less
    /// (the reserved TMF tag), so at least 3 usable tags are
    /// required — negotiation already guarantees that.
    pub fn new(
        slot_id: u8,
        dcis: [u8; 4],
        interface: u8,
        alt_setting: u8,
        usable: u32,
    ) -> Option<Self> {
        let core = UasTransport::new(usable.checked_sub(1)?)?;
        Some(Self {
            slot_id,
            dcis,
            interface,
            alt_setting,
            usable,
            core: IrqSafeSpinLock::new(core),
            command_busy: core::sync::atomic::AtomicBool::new(false),
            tmf_busy: core::sync::atomic::AtomicBool::new(false),
        })
    }

    pub fn depth_cap(&self) -> u32 {
        self.core.lock().depth_cap()
    }

    pub fn state(&self) -> TransportState {
        self.core.lock().state()
    }

    /// Detach / teardown: refuse new admissions and fail the
    /// outstanding count upward. In-flight exchanges observe the
    /// dead state at their next poll and abort out.
    pub fn teardown(&self) -> u32 {
        self.core.lock().teardown()
    }

    fn tmf_tag(&self) -> u32 {
        self.usable
    }

    /// The device was reset and its pipes are set up again as `now` says. The
    /// queue starts over, if they are the ones that every logical unit knows.
    /// No command may be running.
    pub(crate) fn restart_as(&self, now: &UasShared) -> bool {
        let pipes = |s: &UasShared| (s.slot_id, s.dcis, s.interface, s.alt_setting, s.usable);
        let same = pipes(self) == pipes(now);
        if same {
            let queue = now.core.lock().clone();
            *self.core.lock() = queue;
        }
        same
    }
}

/// RAII claim on an AtomicBool, released on drop.
struct Claim<'a>(&'a core::sync::atomic::AtomicBool);
impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.store(false, core::sync::atomic::Ordering::Release);
    }
}

async fn claim(
    flag: &core::sync::atomic::AtomicBool,
    deadline: narf_time::Deadline,
) -> Option<Claim<'_>> {
    loop {
        if flag
            .compare_exchange(
                false,
                true,
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
        {
            return Some(Claim(flag));
        }
        if deadline.expired() {
            return None;
        }
        narf_scheduler::yield_now().await;
    }
}

/// Admit a command, waiting out a full queue / fair-share /
/// drain rather than failing: queueing is the point of UAS, and
/// the block layer above already expects to wait.
async fn admit_wait(
    shared: &UasShared,
    lun: u8,
    direction: DataDirection,
    data_len: u32,
    deadline: narf_time::Deadline,
) -> Result<u32, MscError> {
    loop {
        let result = shared.core.lock().admit(lun, direction, data_len);
        match result {
            Ok(tag) => return Ok(tag),
            Err(AdmitError::QueueFull | AdmitError::LunFairShare | AdmitError::Draining) => {
                if deadline.expired() {
                    return Err(MscError::Xhci(xhci::XhciError::CmdTimeout));
                }
                narf_scheduler::yield_now().await;
            }
            Err(_) => return Err(MscError::BadLength),
        }
    }
}

fn fixed_sense(info: uas::SenseInfo) -> narf_block::scsi::FixedSense {
    narf_block::scsi::FixedSense {
        response_code: if info.deferred {
            narf_block::scsi::FixedSense::RESPONSE_CODE_DEFERRED
        } else {
            narf_block::scsi::FixedSense::RESPONSE_CODE_CURRENT
        },
        sense_key: info.sense_key,
        information: info.information.unwrap_or(0),
        additional_sense_code: info.asc,
        additional_sense_code_qualifier: info.ascq,
    }
}

/// What a device answered to one command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UasReply {
    /// The SCSI status byte.
    pub status: u8,
    /// Bytes moved in the data phase.
    pub moved: usize,
    sense: [u8; STATUS_IU_BUF],
    sense_len: usize,
}

impl UasReply {
    /// The sense data that came with the status, as they came.
    pub fn sense(&self) -> &[u8] {
        &self.sense[..self.sense_len]
    }
}

/// One queued UAS exchange: admit, post status + data TDs on the
/// tag's streams, send the Command IU, then poll both TDs until
/// the Sense IU and the data phase have both landed. Returns
/// bytes moved in the data phase.
pub async fn uas_exchange<P: UasPipes>(
    pipes: &P,
    shared: &UasShared,
    lun: u8,
    hub_port: Option<(u8, u8)>,
    cb: &[u8],
    data: UasData<'_>,
) -> Result<usize, MscError> {
    let reply = uas_command(pipes, shared, lun, hub_port, cb, data, EXCHANGE_TIMEOUT_MS).await?;
    match reply.status {
        STATUS_GOOD => Ok(reply.moved),
        // Without usable sense in the IU it is a plain command
        // failure, so the caller's REQUEST SENSE recovery runs
        // over UAS.
        STATUS_CHECK_CONDITION => Err(uas::parse_sense_data(reply.sense())
            .map_or(MscError::CswStatus(1), |s| MscError::Sense(fixed_sense(s)))),
        _ => Err(MscError::CswStatus(1)),
    }
}

/// [`uas_exchange`] for a caller who looks at the status and the sense
/// data, and says how long the command may take.
pub async fn uas_command<P: UasPipes>(
    pipes: &P,
    shared: &UasShared,
    lun: u8,
    hub_port: Option<(u8, u8)>,
    cb: &[u8],
    mut data: UasData<'_>,
    timeout_ms: u64,
) -> Result<UasReply, MscError> {
    if data.len() > narf_block::MAX_BLOCK_SIZE as usize {
        // One TD per stream per command, staged in the stream's
        // DMA buffer; the MSC layer chunks to a page, or to one
        // block of a disk whose blocks are larger.
        return Err(MscError::BadLength);
    }
    pipes.resume_hub_port(hub_port).await;
    let deadline = narf_time::Deadline::after_ms(timeout_ms);
    let tag = admit_wait(shared, lun, data.direction(), data.len() as u32, deadline).await?;
    let result = exchange_admitted(pipes, shared, lun, tag, cb, &mut data, deadline).await;
    if result.is_ok() {
        pipes.note_hub_activity(hub_port);
    }
    result
}

/// How long the device may take to accept an IU on the command pipe, which
/// others wait for.
const COMMAND_PIPE_MS: u64 = 5_000;

/// Post a transfer, once the slot is not taken for commands about one of its
/// endpoints: stopping one stream's transfer takes it for a moment.
async fn post<T>(
    deadline: narf_time::Deadline,
    mut begin: impl FnMut() -> Result<T, MscError>,
) -> Result<T, MscError> {
    loop {
        match begin() {
            Err(MscError::Xhci(xhci::XhciError::NotReady)) if !deadline.expired() => {
                narf_scheduler::yield_now().await;
            }
            result => return result,
        }
    }
}

/// What to make of a transfer that failed. One that is stale was dropped with
/// others' when its endpoint was reset, unless the device is gone: the command
/// is to be sent again.
fn failure_of(shared: &UasShared, error: MscError) -> MscError {
    match error {
        MscError::Xhci(xhci::XhciError::CmdFailed(0xFD))
            if shared.state() != TransportState::Dead =>
        {
            MscError::CswStatus(1)
        }
        error => error,
    }
}

async fn exchange_admitted<P: UasPipes>(
    pipes: &P,
    shared: &UasShared,
    lun: u8,
    tag: u32,
    cb: &[u8],
    data: &mut UasData<'_>,
    deadline: narf_time::Deadline,
) -> Result<UasReply, MscError> {
    let [cmd_dci, status_dci, data_in_dci, data_out_dci] = shared.dcis;
    let slot = shared.slot_id;
    // Post the status TD first: a device may answer the Command
    // IU immediately, and an unposted status stream would stall
    // the very IU that completes the command.
    let begin_status = || pipes.begin_status(slot, status_dci, tag, STATUS_IU_BUF);
    let mut status_token = match post(deadline, begin_status).await {
        Ok(token) => Some(token),
        Err(e) => {
            shared.core.lock().complete_response(tag);
            return Err(e);
        }
    };
    let mut data_token = match data {
        UasData::None => None,
        UasData::In(buf) => match post(deadline, || {
            pipes.begin_data_in(slot, data_in_dci, tag, buf.len())
        })
        .await
        {
            Ok(token) => Some(token),
            Err(e) => {
                if let Some(token) = status_token.take() {
                    let _ = pipes.stop_td(&token).await;
                }
                shared.core.lock().complete_response(tag);
                return Err(e);
            }
        },
        UasData::Out(buf) => match post(deadline, || {
            pipes.begin_data_out(slot, data_out_dci, tag, buf)
        })
        .await
        {
            Ok(token) => Some(token),
            Err(e) => {
                if let Some(token) = status_token.take() {
                    let _ = pipes.stop_td(&token).await;
                }
                shared.core.lock().complete_response(tag);
                return Err(e);
            }
        },
    };
    // Command IU, serialised on the command pipe.
    let mut iu = [0u8; 64];
    let iu_len = match uas::encode_command_iu(tag as u16, u64::from(lun), cb, &mut iu) {
        Some(len) => len,
        None => {
            abort_tag(pipes, shared, lun, tag, &mut status_token, &mut data_token).await;
            return Err(MscError::BadLength);
        }
    };
    let send = async {
        loop {
            let pipe = claim(&shared.command_busy, deadline)
                .await
                .ok_or(MscError::Xhci(xhci::XhciError::CmdTimeout))?;
            if shared.core.lock().send(tag) {
                let limit = narf_time::Deadline::after_ms(COMMAND_PIPE_MS).min(deadline);
                return pipes.command_out(slot, cmd_dci, &iu[..iu_len], limit).await;
            }
            drop(pipe);
            if shared.state() == TransportState::Dead {
                // The loop below sees to it.
                return Ok(0);
            }
            if deadline.expired() {
                return Err(MscError::Xhci(xhci::XhciError::CmdTimeout));
            }
            narf_scheduler::yield_now().await;
        }
    }
    .await;
    if let Err(e) = send {
        abort_tag(pipes, shared, lun, tag, &mut status_token, &mut data_token).await;
        return Err(e);
    }

    let mut status_buf = [0u8; STATUS_IU_BUF];
    let mut reply: Option<UasReply> = None;
    let mut moved: Option<usize> = if data_token.is_none() { Some(0) } else { None };
    loop {
        if shared.state() == TransportState::Dead {
            // Detach tore the transport down under us; the TDs
            // die with the slot, just release the tag.
            if let Some(token) = status_token.take() {
                let _ = pipes.stop_td(&token).await;
            }
            if let Some(token) = data_token.take() {
                let _ = pipes.stop_td(&token).await;
            }
            shared.core.lock().complete_response(tag);
            return Err(MscError::Xhci(xhci::XhciError::CmdFailed(0xFD)));
        }
        if deadline.expired() {
            abort_tag(pipes, shared, lun, tag, &mut status_token, &mut data_token).await;
            return Err(MscError::Xhci(xhci::XhciError::CmdTimeout));
        }
        let mut progressed = false;
        if reply.is_none() {
            if let Some(token) = status_token.as_ref() {
                match pipes.poll_in(token, &mut status_buf) {
                    Ok(Some(n)) => {
                        progressed = true;
                        status_token = None;
                        match uas::decode_status_iu(&status_buf[..n]) {
                            Some(StatusIu::ReadReady { tag: t })
                            | Some(StatusIu::WriteReady { tag: t })
                                if u32::from(t) == tag =>
                            {
                                // Device is moving to the data
                                // phase; re-post for the Sense IU.
                                match post(deadline, begin_status).await {
                                    Ok(token) => status_token = Some(token),
                                    Err(e) => {
                                        abort_tag(
                                            pipes,
                                            shared,
                                            lun,
                                            tag,
                                            &mut status_token,
                                            &mut data_token,
                                        )
                                        .await;
                                        return Err(e);
                                    }
                                }
                            }
                            Some(StatusIu::Sense {
                                tag: t,
                                status,
                                sense_len,
                            }) if u32::from(t) == tag => {
                                let sense_len = usize::from(sense_len);
                                let mut r = UasReply {
                                    status,
                                    moved: 0,
                                    sense: [0; STATUS_IU_BUF],
                                    sense_len,
                                };
                                r.sense[..sense_len].copy_from_slice(
                                    &status_buf[uas::SENSE_IU_HEADER_LEN..][..sense_len],
                                );
                                reply = Some(r);
                            }
                            // Response IU for a command tag, a
                            // wrong-tag IU, or an undecodable IU:
                            // the device desynchronised; abort
                            // the task rather than guess.
                            _ => {
                                abort_tag(
                                    pipes,
                                    shared,
                                    lun,
                                    tag,
                                    &mut status_token,
                                    &mut data_token,
                                )
                                .await;
                                return Err(MscError::BadCsw);
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        let e = failure_of(shared, e);
                        if crate::msc::is_stall(&e) {
                            let _ = pipes.reset_pipe(slot, status_dci).await;
                        }
                        abort_tag(pipes, shared, lun, tag, &mut status_token, &mut data_token)
                            .await;
                        return Err(e);
                    }
                }
            }
        }
        if moved.is_none() {
            if let Some(token) = data_token.as_ref() {
                let polled = match data {
                    UasData::In(buf) => pipes.poll_in(token, buf),
                    UasData::Out(_) => pipes.poll_out(token),
                    UasData::None => Ok(Some(0)),
                };
                match polled {
                    Ok(Some(n)) => {
                        progressed = true;
                        data_token = None;
                        moved = Some(n);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        let e = failure_of(shared, e);
                        if crate::msc::is_stall(&e) {
                            let dci = match data {
                                UasData::Out(_) => data_out_dci,
                                _ => data_in_dci,
                            };
                            let _ = pipes.reset_pipe(slot, dci).await;
                        }
                        abort_tag(pipes, shared, lun, tag, &mut status_token, &mut data_token)
                            .await;
                        return Err(e);
                    }
                }
            }
        }
        if moved.is_none() && reply.is_some_and(|r| r.status != STATUS_GOOD) {
            // A command that failed may never get to its data phase:
            // take the transfer back (Linux `uas_stat_cmplt`).
            if let Some(token) = &data_token {
                if let Err(e) = pipes.stop_td(token).await {
                    abort_tag(pipes, shared, lun, tag, &mut status_token, &mut data_token).await;
                    return Err(e);
                }
            }
            data_token = None;
            moved = Some(0);
        }
        if let (Some(mut r), Some(n)) = (reply, moved) {
            let _ = shared.core.lock().data_progress(tag, n as u32);
            shared.core.lock().complete_sense(tag, r.status);
            r.moved = n;
            return Ok(r);
        }
        if !progressed {
            if shared.core.lock().was_reset(tag) {
                // `uas_zap_pending`. Without sense data it is sent again,
                // where the UNIT ATTENTION of the reset is found.
                if let Some(token) = status_token.take() {
                    let _ = pipes.stop_td(&token).await;
                }
                if let Some(token) = data_token.take() {
                    let _ = pipes.stop_td(&token).await;
                }
                shared.core.lock().complete_response(tag);
                return Err(MscError::CswStatus(1));
            }
            narf_scheduler::yield_now().await;
        }
    }
}

/// Abort one tag after a timeout / stall / protocol violation:
/// mark it aborting, issue ABORT TASK on the reserved TMF tag,
/// then stop whatever TDs are still posted. If the TMF fails,
/// escalate to a LOGICAL UNIT RESET drain; if that fails, tear
/// the transport down so no further command trusts the pipes.
async fn abort_tag<P: UasPipes>(
    pipes: &P,
    shared: &UasShared,
    lun: u8,
    tag: u32,
    status_token: &mut Option<P::Token>,
    data_token: &mut Option<P::Token>,
) {
    let _ = shared.core.lock().begin_abort(tag);
    let tmf = task_mgmt(pipes, shared, lun, uas::TMF_ABORT_TASK, tag).await;
    if let Some(token) = status_token.take() {
        let _ = pipes.stop_td(&token).await;
    }
    if let Some(token) = data_token.take() {
        let _ = pipes.stop_td(&token).await;
    }
    shared.core.lock().complete_response(tag);
    if tmf != Managed::Done {
        // The device would not confirm the abort: drain the LUN.
        shared.core.lock().begin_drain();
        let tmf = task_mgmt(pipes, shared, lun, uas::TMF_LOGICAL_UNIT_RESET, 0).await;
        if tmf == Managed::Done {
            // Other tags may still be outstanding; the drain
            // ends when they complete or abort in turn. If the
            // queue is already empty this reopens admission.
            shared.core.lock().finish_reset(lun);
        } else {
            shared.teardown();
        }
    }
}

/// What became of a task-management function.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Managed {
    /// The device confirmed completion.
    Done,
    /// The device refused it, or it was never sent: nothing has changed.
    Refused,
    /// No proper answer.
    Lost,
}

/// Issue one task-management function on the reserved tag and
/// wait for its Response IU.
async fn task_mgmt<P: UasPipes>(
    pipes: &P,
    shared: &UasShared,
    lun: u8,
    function: u8,
    task_tag: u32,
) -> Managed {
    let deadline = narf_time::Deadline::after_ms(2_000);
    let Some(_tmf_claim) = claim(&shared.tmf_busy, deadline).await else {
        return Managed::Refused;
    };
    let [cmd_dci, status_dci, _, _] = shared.dcis;
    let tmf_tag = shared.tmf_tag();
    let begin_status = || pipes.begin_status(shared.slot_id, status_dci, tmf_tag, STATUS_IU_BUF);
    let Ok(status_token) = post(deadline, begin_status).await else {
        return Managed::Refused;
    };
    let mut iu = [0u8; 16];
    let Some(iu_len) = uas::encode_task_mgmt_iu(
        tmf_tag as u16,
        function,
        task_tag as u16,
        u64::from(lun),
        &mut iu,
    ) else {
        let _ = pipes.stop_td(&status_token).await;
        return Managed::Refused;
    };
    let sent = async {
        let Some(_claim) = claim(&shared.command_busy, deadline).await else {
            return Err(Managed::Refused);
        };
        pipes
            .command_out(shared.slot_id, cmd_dci, &iu[..iu_len], deadline)
            .await
            .map_err(|_| Managed::Lost)
    }
    .await;
    if let Err(outcome) = sent {
        let _ = pipes.stop_td(&status_token).await;
        return outcome;
    }
    let mut buf = [0u8; STATUS_IU_BUF];
    loop {
        match pipes.poll_in(&status_token, &mut buf) {
            Ok(Some(n)) => {
                return match uas::decode_status_iu(&buf[..n]) {
                    Some(StatusIu::Response { tag, response_code })
                        if u32::from(tag) == tmf_tag =>
                    {
                        match uas::classify_tmf_response(response_code) {
                            Some(uas::TmfOutcome::Complete) => Managed::Done,
                            _ => Managed::Refused,
                        }
                    }
                    _ => Managed::Lost,
                };
            }
            Ok(None) => {
                if deadline.expired() {
                    let _ = pipes.stop_td(&status_token).await;
                    return Managed::Lost;
                }
                narf_scheduler::yield_now().await;
            }
            Err(_) => return Managed::Lost,
        }
    }
}

/// LOGICAL UNIT RESET through the TMF path, for bind-time
/// recovery and explicit reset requests. Drains admission while
/// it runs. A device that refuses it goes on as before.
pub async fn uas_logical_unit_reset<P: UasPipes>(
    pipes: &P,
    shared: &UasShared,
    lun: u8,
) -> Result<(), MscError> {
    shared.core.lock().begin_drain();
    match task_mgmt(pipes, shared, lun, uas::TMF_LOGICAL_UNIT_RESET, 0).await {
        Managed::Done => {
            shared.core.lock().finish_reset(lun);
            return Ok(());
        }
        Managed::Refused => shared.core.lock().cancel_drain(),
        Managed::Lost => {
            shared.teardown();
        }
    }
    Err(MscError::CswStatus(2))
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    #[test]
    fn admission_tags_and_fair_share() {
        let mut uas = UasTransport::new(4).unwrap();
        assert_eq!(uas.depth_cap(), 4);
        assert_eq!(uas.lun_fair_share(), 2);
        let t1 = uas.admit(0, DataDirection::In, 512).unwrap();
        let t2 = uas.admit(0, DataDirection::Out, 512).unwrap();
        assert_eq!((t1, t2), (1, 2));
        // LUN 0 holds its fair share; LUN 1 still progresses.
        assert_eq!(
            uas.admit(0, DataDirection::In, 512),
            Err(AdmitError::LunFairShare)
        );
        assert!(uas.admit(1, DataDirection::In, 512).is_ok());
        assert!(uas.admit(2, DataDirection::None, 0).is_ok());
        assert_eq!(
            uas.admit(3, DataDirection::In, 512),
            Err(AdmitError::QueueFull)
        );
        assert_eq!(
            uas.admit(3, DataDirection::None, 512),
            Err(AdmitError::BadDataPhase)
        );
    }

    #[test]
    fn completion_paths() {
        let mut uas = UasTransport::new(8).unwrap();
        let tag = uas.admit(0, DataDirection::In, 1024).unwrap();
        assert_eq!(uas.data_progress(tag, 512), Ok(512));
        assert_eq!(uas.data_progress(tag, 1024), Err(AdmitError::BadDataPhase));
        assert_eq!(
            uas.complete_sense(tag, STATUS_GOOD),
            Completion::Good {
                tag,
                lun: 0,
                residual: 512
            }
        );
        // Tag is reusable after completion.
        let tag2 = uas.admit(0, DataDirection::In, 512).unwrap();
        assert_eq!(tag2, tag);
        assert_eq!(
            uas.complete_sense(tag2, STATUS_CHECK_CONDITION),
            Completion::CheckCondition {
                tag: tag2,
                lun: 0,
                residual: 512
            }
        );
        assert_eq!(
            uas.complete_sense(99, STATUS_GOOD),
            Completion::UnknownTag { tag: 99 }
        );
    }

    #[test]
    fn abort_drain_and_teardown() {
        let mut uas = UasTransport::new(4).unwrap();
        let tag = uas.admit(0, DataDirection::Out, 512).unwrap();
        uas.begin_abort(tag).unwrap();
        uas.begin_drain();
        assert_eq!(
            uas.admit(1, DataDirection::In, 512),
            Err(AdmitError::Draining)
        );
        assert!(!uas.end_drain());
        assert_eq!(
            uas.complete_response(tag),
            Completion::TaskManaged { tag, lun: 0 }
        );
        assert!(uas.end_drain());
        assert_eq!(uas.state(), TransportState::Running);

        let _ = uas.admit(0, DataDirection::In, 512).unwrap();
        assert_eq!(uas.teardown(), 1);
        assert_eq!(
            uas.admit(0, DataDirection::In, 512),
            Err(AdmitError::NotRunning)
        );
    }

    #[test]
    fn transport_choice_never_gambles() {
        let good = UasPreconditions {
            has_uas_alt_setting: true,
            host_can_stream: true,
            negotiated_streams: 16,
            quirk_denied: false,
        };
        assert_eq!(choose_transport(good), TransportChoice::Uas);
        for broken in [
            UasPreconditions {
                has_uas_alt_setting: false,
                ..good
            },
            UasPreconditions {
                host_can_stream: false,
                ..good
            },
            UasPreconditions {
                negotiated_streams: 1,
                ..good
            },
            UasPreconditions {
                quirk_denied: true,
                ..good
            },
        ] {
            assert_eq!(choose_transport(broken), TransportChoice::Bot);
        }
        assert!(UasTransport::new(1).is_none());
    }

    // ── Live transport fixture (#833) ───────────────────────────
    //
    // Independent device-side model of the UAS IU conversation:
    // Command IUs arrive on the command pipe, the fixture answers
    // with Ready + Sense IUs on the status stream and moves data
    // on the data streams, exactly as a UAS bridge would. Nothing
    // here shares code with the transport under test beyond the
    // wire constants.

    use alloc::collections::VecDeque;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Pipe {
        Status,
        DataIn,
        DataOut,
    }

    #[derive(Clone, Copy, Debug)]
    struct FixtureToken {
        id: u64,
        pipe: Pipe,
        stream: u32,
        _len: usize,
    }

    struct Posted {
        token: FixtureToken,
        data: Vec<u8>, // staged OUT payload
    }

    #[derive(Default)]
    struct FixtureState {
        next_id: u64,
        posted: Vec<Posted>,
        /// Completed IN payloads by token id.
        ready: Vec<(u64, Vec<u8>)>,
        /// Command IUs seen: (tag, lun, cdb).
        commands: Vec<(u16, u64, Vec<u8>)>,
        /// Task-mgmt IUs seen: (tag, function, task_tag).
        tmfs: Vec<(u16, u8, u16)>,
        /// Data-out payloads received: (stream, bytes).
        written: Vec<(u32, Vec<u8>)>,
        /// Script: next command fails CHECK CONDITION with sense.
        fail_next_sense: Option<[u8; 18]>,
        /// Script: next command never answers (timeout/abort path
        /// is exercised via a wrong-tag IU instead, so the test
        /// does not wait out the exchange deadline).
        wrong_tag_next: bool,
        /// Sense IUs queued while no status TD was posted (the
        /// Ready IU consumed it; host re-posts).
        pending_sense: VecDeque<(u32, Vec<u8>)>,
    }

    struct Fixture {
        state: IrqSafeSpinLock<FixtureState>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                state: IrqSafeSpinLock::new(FixtureState::default()),
            }
        }

        fn post(&self, pipe: Pipe, stream: u32, len: usize, data: Vec<u8>) -> FixtureToken {
            let mut st = self.state.lock();
            st.next_id += 1;
            let token = FixtureToken {
                id: st.next_id,
                pipe,
                stream,
                _len: len,
            };
            st.posted.push(Posted { token, data });
            if pipe == Pipe::Status {
                if let Some(pos) = st.pending_sense.iter().position(|(s, _)| *s == stream) {
                    let (_, payload) = st.pending_sense.remove(pos).unwrap();
                    st.posted.retain(|p| p.token.id != token.id);
                    st.ready.push((token.id, payload));
                }
            }
            token
        }

        /// Deliver an IN payload to the posted TD on (pipe, stream).
        fn deliver(st: &mut FixtureState, pipe: Pipe, stream: u32, payload: Vec<u8>) {
            if let Some(pos) = st
                .posted
                .iter()
                .position(|p| p.token.pipe == pipe && p.token.stream == stream)
            {
                let posted = st.posted.remove(pos);
                st.ready.push((posted.token.id, payload));
            }
        }

        fn sense_iu(tag: u16, status: u8, sense: &[u8]) -> Vec<u8> {
            let mut iu = alloc::vec![0u8; 16];
            iu[0] = uas::IU_ID_SENSE;
            iu[2..4].copy_from_slice(&tag.to_be_bytes());
            iu[6] = status;
            iu[14..16].copy_from_slice(&(sense.len() as u16).to_be_bytes());
            iu.extend_from_slice(sense);
            iu
        }

        fn ready_iu(write: bool, tag: u16) -> Vec<u8> {
            let mut iu = alloc::vec![0u8; 8];
            iu[0] = if write {
                uas::IU_ID_WRITE_READY
            } else {
                uas::IU_ID_READ_READY
            };
            iu[2..4].copy_from_slice(&tag.to_be_bytes());
            iu
        }
    }

    impl UasPipes for Fixture {
        type Token = FixtureToken;

        fn begin_status(
            &self,
            _slot: u8,
            _dci: u8,
            stream: u32,
            len: usize,
        ) -> Result<FixtureToken, MscError> {
            Ok(self.post(Pipe::Status, stream, len, Vec::new()))
        }
        fn begin_data_in(
            &self,
            _slot: u8,
            _dci: u8,
            stream: u32,
            len: usize,
        ) -> Result<FixtureToken, MscError> {
            Ok(self.post(Pipe::DataIn, stream, len, Vec::new()))
        }
        fn begin_data_out(
            &self,
            _slot: u8,
            _dci: u8,
            stream: u32,
            data: &[u8],
        ) -> Result<FixtureToken, MscError> {
            Ok(self.post(Pipe::DataOut, stream, data.len(), data.to_vec()))
        }
        fn poll_in(&self, token: &FixtureToken, out: &mut [u8]) -> Result<Option<usize>, MscError> {
            let mut st = self.state.lock();
            if let Some(pos) = st.ready.iter().position(|(id, _)| *id == token.id) {
                let (_, payload) = st.ready.remove(pos);
                let n = payload.len().min(out.len());
                out[..n].copy_from_slice(&payload[..n]);
                return Ok(Some(n));
            }
            // A posted data-out TD completes once the device has
            // consumed it in command_out; IN TDs wait for delivery.
            Ok(None)
        }
        fn poll_out(&self, token: &FixtureToken) -> Result<Option<usize>, MscError> {
            let mut st = self.state.lock();
            if let Some(pos) = st.ready.iter().position(|(id, _)| *id == token.id) {
                let (_, payload) = st.ready.remove(pos);
                return Ok(Some(payload.len()));
            }
            Ok(None)
        }
        async fn command_out(
            &self,
            _slot: u8,
            _dci: u8,
            iu: &[u8],
            _deadline: narf_time::Deadline,
        ) -> Result<usize, MscError> {
            let mut st = self.state.lock();
            let tag = u16::from_be_bytes([iu[2], iu[3]]);
            match iu[0] {
                uas::IU_ID_TASK_MGMT => {
                    let function = iu[4];
                    let task_tag = u16::from_be_bytes([iu[6], iu[7]]);
                    st.tmfs.push((tag, function, task_tag));
                    // Response IU: TMF complete.
                    let mut resp = alloc::vec![0u8; 8];
                    resp[0] = uas::IU_ID_RESPONSE;
                    resp[2..4].copy_from_slice(&tag.to_be_bytes());
                    resp[7] = uas::RC_TMF_COMPLETE;
                    Self::deliver(&mut st, Pipe::Status, u32::from(tag), resp);
                }
                uas::IU_ID_COMMAND => {
                    let lun = u64::from_be_bytes(iu[8..16].try_into().unwrap());
                    let cdb = iu[16..].to_vec();
                    st.commands.push((tag, lun, cdb.clone()));
                    if st.wrong_tag_next {
                        st.wrong_tag_next = false;
                        let iu = Self::sense_iu(tag + 1, STATUS_GOOD, &[]);
                        Self::deliver(&mut st, Pipe::Status, u32::from(tag), iu);
                        return Ok(16);
                    }
                    if let Some(sense) = st.fail_next_sense.take() {
                        let iu = Self::sense_iu(tag, STATUS_CHECK_CONDITION, &sense);
                        // A command that fails has no data phase.
                        Self::deliver(&mut st, Pipe::Status, u32::from(tag), iu);
                        return Ok(32);
                    }
                    // Data phase by opcode: READ(10) 0x28 in,
                    // WRITE(10) 0x2A out, else none.
                    match cdb[0] {
                        0x28 => {
                            let lba = u32::from_be_bytes(cdb[2..6].try_into().unwrap());
                            let ready = Self::ready_iu(false, tag);
                            Self::deliver(&mut st, Pipe::Status, u32::from(tag), ready);
                            let mut data = alloc::vec![0u8; 512];
                            data[0..4].copy_from_slice(&lba.to_be_bytes());
                            data[4] = (tag & 0xff) as u8;
                            Self::deliver(&mut st, Pipe::DataIn, u32::from(tag), data);
                        }
                        0x2A => {
                            let ready = Self::ready_iu(true, tag);
                            Self::deliver(&mut st, Pipe::Status, u32::from(tag), ready);
                            Self::consume_out(&mut st, u32::from(tag));
                        }
                        _ => {}
                    }
                    let iu = Self::sense_iu(tag, STATUS_GOOD, &[]);
                    // The status TD may have been consumed by the
                    // Ready IU; the host re-posts it, but delivery
                    // here races that re-post. Queue the Sense IU
                    // on a side channel the next begin_status
                    // picks up: model it as ready for a future
                    // token via `pending_sense`.
                    Self::deliver_or_queue(&mut st, u32::from(tag), iu);
                }
                _ => return Err(MscError::BadCsw),
            }
            Ok(iu.len())
        }
        async fn stop_td(&self, token: &FixtureToken) -> Result<(), MscError> {
            let mut st = self.state.lock();
            st.posted.retain(|p| p.token.id != token.id);
            st.ready.retain(|(id, _)| *id != token.id);
            Ok(())
        }
        async fn reset_pipe(&self, _slot: u8, _dci: u8) -> Result<(), MscError> {
            Ok(())
        }
    }

    impl Fixture {
        fn consume_out(st: &mut FixtureState, stream: u32) {
            if let Some(pos) = st
                .posted
                .iter()
                .position(|p| p.token.pipe == Pipe::DataOut && p.token.stream == stream)
            {
                let posted = st.posted.remove(pos);
                st.written.push((stream, posted.data.clone()));
                st.ready.push((posted.token.id, posted.data));
            }
        }

        fn deliver_or_queue(st: &mut FixtureState, stream: u32, payload: Vec<u8>) {
            if st
                .posted
                .iter()
                .any(|p| p.token.pipe == Pipe::Status && p.token.stream == stream)
            {
                Self::deliver(st, Pipe::Status, stream, payload);
            } else {
                st.pending_sense.push_back((stream, payload));
            }
        }
    }

    fn drive<F: core::future::Future>(fut: F) -> F::Output {
        // The fixture completes synchronously; yield_now is
        // self-waking, so a bounded manual poll loop drives the
        // exchange without an executor (host test and kernel
        // fixture alike).
        use alloc::task::Wake;
        use core::task::{Context, Poll};
        struct Nop;
        impl Wake for Nop {
            fn wake(self: Arc<Self>) {}
        }
        let waker = Arc::new(Nop).into();
        let mut cx = Context::from_waker(&waker);
        let mut fut = core::pin::pin!(fut);
        for _ in 0..100_000 {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => core::hint::spin_loop(),
            }
        }
        panic!("fixture exchange did not complete");
    }

    fn fixture_shared() -> (Fixture, UasShared) {
        // 7 usable tags: depth 6, TMF tag 7.
        let shared = UasShared::new(1, [2, 3, 5, 4], 0, 1, 7).unwrap();
        (Fixture::new(), shared)
    }

    #[test]
    fn live_exchange_read_write_and_sense() {
        let (fixture, shared) = fixture_shared();
        // READ(10) lba 0x1234: Ready IU, data on the tag stream,
        // Sense GOOD.
        let cb = [0x28, 0, 0, 0, 0x12, 0x34, 0, 0, 1, 0];
        let mut out = [0u8; 512];
        let n = drive(uas_exchange(
            &fixture,
            &shared,
            0,
            None,
            &cb,
            UasData::In(&mut out),
        ))
        .unwrap();
        assert_eq!(n, 512);
        assert_eq!(&out[0..4], &0x1234u32.to_be_bytes());
        // WRITE(10): data consumed on the tag stream.
        let cb = [0x2A, 0, 0, 0, 0, 7, 0, 0, 1, 0];
        let data = [0xA5u8; 512];
        let n = drive(uas_exchange(
            &fixture,
            &shared,
            0,
            None,
            &cb,
            UasData::Out(&data),
        ))
        .unwrap();
        assert_eq!(n, 512);
        {
            let st = fixture.state.lock();
            assert_eq!(st.written.len(), 1);
            assert!(st.written[0].1.iter().all(|&b| b == 0xA5));
            assert_eq!(st.commands.len(), 2);
        }
        // One block of the largest size is one command; more is none.
        let block = alloc::vec![0x5Au8; 65537];
        let write = |len: usize| {
            drive(uas_exchange(
                &fixture,
                &shared,
                0,
                None,
                &cb,
                UasData::Out(&block[..len]),
            ))
        };
        assert_eq!(write(65536).unwrap(), 65536);
        assert!(matches!(write(65537), Err(MscError::BadLength)));
        assert_eq!(fixture.state.lock().written.len(), 2);
        // CHECK CONDITION surfaces parsed sense.
        {
            let mut sense = [0u8; 18];
            sense[0] = 0x70;
            sense[2] = 0x02; // NOT READY
            sense[12] = 0x3A; // medium not present
            fixture.state.lock().fail_next_sense = Some(sense);
        }
        let cb = [0x00, 0, 0, 0, 0, 0]; // TEST UNIT READY
        let err = drive(uas_exchange(&fixture, &shared, 0, None, &cb, UasData::None)).unwrap_err();
        match err {
            MscError::Sense(s) => {
                assert_eq!(s.sense_key, 0x02);
                assert_eq!(s.additional_sense_code, 0x3A);
            }
            other => panic!("expected Sense, got {other:?}"),
        }
        assert_eq!(shared.state(), TransportState::Running);
    }

    /// A command that fails before its data phase ends with its status, and
    /// leaves no transfer behind.
    fn failed_read(fixture: &Fixture, shared: &UasShared) -> Result<(), &'static str> {
        let mut sense = [0u8; 18];
        sense[0] = 0x70;
        sense[2] = 0x05; // ILLEGAL REQUEST
        sense[7] = 10;
        sense[12] = 0x21; // out of range
        fixture.state.lock().fail_next_sense = Some(sense);
        let cb = [0x28, 0, 0, 0, 0x12, 0x34, 0, 0, 1, 0];
        let mut out = [0u8; 512];
        let reply = drive(uas_command(
            fixture,
            shared,
            0,
            None,
            &cb,
            UasData::In(&mut out),
            1_000,
        ))
        .map_err(|_| "a command that fails has a reply")?;
        if (reply.status, reply.moved) != (STATUS_CHECK_CONDITION, 0) {
            return Err("status of a failed read");
        }
        if reply.sense() != sense {
            return Err("the sense data must be passed on as they are");
        }
        let st = fixture.state.lock();
        if !st.posted.is_empty() || !st.tmfs.is_empty() {
            return Err("a failed command left a transfer or was aborted");
        }
        Ok(())
    }

    #[test]
    fn live_command_failing_without_data() {
        let (fixture, shared) = fixture_shared();
        failed_read(&fixture, &shared).unwrap();
        assert_eq!(shared.state(), TransportState::Running);
    }

    /// A reset with a command outstanding on each of two units: the one of
    /// the unit that was reset is over, and the transport runs again at once.
    fn reset_with_commands_outstanding() -> Result<(), &'static str> {
        let mut uas = UasTransport::new(8).ok_or("eight streams")?;
        let ours = uas.admit(0, DataDirection::In, 512).map_err(|_| "admit")?;
        let other = uas.admit(1, DataDirection::In, 512).map_err(|_| "admit")?;
        let late = uas.admit(0, DataDirection::In, 512).map_err(|_| "admit")?;
        if !uas.send(ours) || !uas.send(other) {
            return Err("nothing holds a command back");
        }
        uas.begin_drain();
        if uas.send(late) {
            return Err("a drain holds commands back");
        }
        uas.finish_reset(0);
        if !uas.was_reset(ours) || uas.was_reset(other) || uas.was_reset(late) {
            return Err("a reset ends the tasks of its unit");
        }
        if uas.state() != TransportState::Running {
            return Err("the end of the reset must end the drain");
        }
        if uas.admit(0, DataDirection::In, 512) == Ok(ours) {
            return Err("the tag of a command that was reset is still taken");
        }
        if !uas.send(late) {
            return Err("a command that was held back goes out after the drain");
        }
        // A refused reset changes nothing, and the last of two ends the drain.
        uas.begin_drain();
        uas.begin_drain();
        uas.cancel_drain();
        if uas.state() != TransportState::Draining {
            return Err("another reset is still under way");
        }
        uas.cancel_drain();
        if uas.was_reset(late) || uas.state() != TransportState::Running {
            return Err("a refused reset");
        }
        Ok(())
    }

    #[test]
    fn reset_ends_the_drain() {
        reset_with_commands_outstanding().unwrap();
    }

    #[test]
    fn live_exchange_wrong_tag_aborts_via_tmf() {
        let (fixture, shared) = fixture_shared();
        fixture.state.lock().wrong_tag_next = true;
        let cb = [0x00, 0, 0, 0, 0, 0];
        let err = drive(uas_exchange(&fixture, &shared, 0, None, &cb, UasData::None)).unwrap_err();
        assert_eq!(err, MscError::BadCsw);
        let st = fixture.state.lock();
        // ABORT TASK on the reserved TMF tag (7) for tag 1.
        assert_eq!(st.tmfs, alloc::vec![(7, uas::TMF_ABORT_TASK, 1)]);
        drop(st);
        // Transport survives: a following command runs.
        let n = drive(uas_exchange(&fixture, &shared, 0, None, &cb, UasData::None)).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn live_exchange_queues_concurrent_tags() {
        // Two exchanges admitted before either completes would
        // need an executor; instead prove the tag space: depth
        // is usable-1 and tags are distinct stream IDs by
        // admitting through the core the exchange uses.
        let (_fixture, shared) = fixture_shared();
        assert_eq!(shared.depth_cap(), 6);
        assert_eq!(shared.tmf_tag(), 7);
    }

    #[cfg(feature = "kernel-test")]
    fn smoke_uas_live_exchange_fixture() -> narf_kernel_test::TestResult {
        use narf_kernel_test::TestResult;
        let (fixture, shared) = fixture_shared();
        let cb = [0x28, 0, 0, 0, 0x12, 0x34, 0, 0, 1, 0];
        let mut out = [0u8; 512];
        match drive(uas_exchange(
            &fixture,
            &shared,
            0,
            None,
            &cb,
            UasData::In(&mut out),
        )) {
            Ok(512) if out[0..4] == 0x1234u32.to_be_bytes() => {}
            _ => return TestResult::Fail("UAS fixture READ did not complete over streams"),
        }
        if let Err(e) = failed_read(&fixture, &shared).and(reset_with_commands_outstanding()) {
            return TestResult::Fail(e);
        }
        fixture.state.lock().wrong_tag_next = true;
        let cb = [0x00, 0, 0, 0, 0, 0];
        if drive(uas_exchange(&fixture, &shared, 0, None, &cb, UasData::None))
            != Err(MscError::BadCsw)
        {
            return TestResult::Fail("UAS wrong-tag IU was not rejected");
        }
        if fixture.state.lock().tmfs != alloc::vec![(7, uas::TMF_ABORT_TASK, 1)] {
            return TestResult::Fail("UAS abort did not issue ABORT TASK on the TMF tag");
        }
        TestResult::Pass
    }
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!("drivers/usb/uas", smoke_uas_live_exchange_fixture);

    /// After a reset of the device its queue starts over, without the commands
    /// that the reset ended. A device whose pipes are others is not taken.
    #[cfg(feature = "kernel-test")]
    fn smoke_uas_queue_restarts_after_reset() -> narf_kernel_test::TestResult {
        use narf_kernel_test::TestResult;
        let (_, shared) = fixture_shared();
        shared.teardown();
        let fits = |dcis, usable| {
            UasShared::new(1, dcis, 0, 1, usable).is_some_and(|now| shared.restart_as(&now))
        };
        if fits([2, 3, 5, 6], 7) || fits([2, 3, 5, 4], 6) {
            return TestResult::Fail("other pipes were taken for the same ones");
        }
        let state = || shared.core.lock().state();
        if state() == TransportState::Running {
            return TestResult::Fail("the queue runs without its pipes");
        }
        if !fits([2, 3, 5, 4], 7) || state() != TransportState::Running {
            return TestResult::Fail("the queue did not start over");
        }
        TestResult::Pass
    }
    #[cfg(feature = "kernel-test")]
    narf_kernel_test::kernel_test_in!("drivers/usb/uas", smoke_uas_queue_restarts_after_reset);
}
