// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DP MST on the native Navi48 display path: the topology manager over the
//! port's DMUB AUX channel, and each stream's payload added and removed as
//! amdgpu's allocate_mst_payload / deallocate_mst_payload drive DRM's
//! payload helpers and DC's source programming.
use super::modeset::{self, BesideRefusal, Configuration, DpRate, ModesetError, Selection};
use super::*;
use crate::amdgpu_dml::Timing;
use crate::dp_mst;
use crate::dp_mst::{Reply, Request};
use crate::dp_mst_mgr::{self, Manager, MstAux, MstError, Topology};

#[path = "amdgpu_navi48_mst_topology.rs"]
mod topology;
use topology::ProbeState;
pub use topology::{MstOutput, MstOutputId, MST_OUTPUTS};
#[path = "amdgpu_navi48_mst_dsc.rs"]
pub(super) mod dsc;
pub use dsc::pcon::Pcon;
pub use dsc::{DscAux, MstDsc};

/// The port's AUX channel through DMUB, in 16-byte native transactions
/// with the display probe's DEFER retries.
struct DmubAux<'a> {
    dmub: &'a mut dmub::Dmub,
    instance: u8,
}
impl DmubAux<'_> {
    async fn transfer(
        &mut self,
        action: u8,
        address: u32,
        data: &mut [u8],
    ) -> Result<(), dmub::Error> {
        for attempt in 0..7 {
            match self.dmub.aux(self.instance, action, address, data).await {
                Err(dmub::Error::Aux(2 | 8)) if attempt != 6 => {
                    narf_time::SleepUntil::new(narf_time::Deadline::after_ms(1).as_instant()).await
                }
                result => return result,
            }
        }
        unreachable!()
    }
}
impl MstAux for DmubAux<'_> {
    type Error = dmub::Error;
    async fn read(&mut self, address: u32, buf: &mut [u8]) -> Result<(), dmub::Error> {
        for (i, piece) in buf.chunks_mut(16).enumerate() {
            self.transfer(0x90, address + 16 * i as u32, piece).await?;
        }
        Ok(())
    }
    async fn write(&mut self, address: u32, data: &[u8]) -> Result<(), dmub::Error> {
        for (i, piece) in data.chunks(16).enumerate() {
            let mut buf = [0u8; 16];
            buf[..piece.len()].copy_from_slice(piece);
            self.transfer(0x80, address + 16 * i as u32, &mut buf[..piece.len()])
                .await?;
        }
        Ok(())
    }
    async fn delay(&mut self, us: u64) {
        narf_time::SleepUntil::new(narf_time::Deadline::after_us(us).as_instant()).await;
    }
}

/// One stream's VC payload on an MST link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MstPayload {
    pub sink: dp_mst_mgr::Sink,
    /// VCPI (1..=63).
    pub vcpi: u8,
    pub start: u8,
    pub slots: u8,
    pub pbn: u16,
    /// The stream encoder carrying it: DIO on 8b/10b, HPO on 128b/132b.
    pub stream: u8,
    /// How far the add got at the sink side.
    pub allocation: PayloadAllocation,
}

/// drm_dp_mst_atomic_payload's payload_allocation_status: the sink-side
/// steps of an add that succeeded. The source always carries a recorded
/// payload; removal undoes only what was allocated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadAllocation {
    /// Slots accounted only: the payload-table write failed
    /// (DRM_DP_MST_PAYLOAD_ALLOCATION_LOCAL).
    Local,
    /// In the first branch's payload table; ALLOCATE_PAYLOAD failed
    /// (DRM_DP_MST_PAYLOAD_ALLOCATION_DFP).
    Dfp,
    /// Allocated along the path (DRM_DP_MST_PAYLOAD_ALLOCATION_REMOTE).
    Remote,
}

/// What `ColdBoot::service_display_mst` found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MstService {
    /// Every running stream's route survives (any new end device waits for
    /// its CRTC to light beside them).
    Kept,
    /// The end devices of these stream encoders' payloads left
    /// (`Modeset::mst_stream_encoder`); every other route survives. Retire
    /// those streams alone, then service the port again to adopt the tree.
    Lost(Vec<u8>),
    /// The topology changed under the running streams (another primary
    /// branch, a hop's capacity): stop them all and relight.
    Relight,
}

/// A payload transaction started but has not completed its required steps.
/// Retained after errors or cancellation; it is not permission to replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MstPayloadChange {
    Adding(u8),
    Removing(u8),
}

/// A port running MST: its manager, topology and payloads.
#[derive(Debug, Default)]
pub struct MstLink {
    /// The pipe whose display owns the trained link, while one runs.
    pub owner: Option<u8>,
    /// The owner's link codes 128b/132b: HPO encoders carry the streams and
    /// payloads start at slot 0 (drm_dp_mst_update_slots).
    pub uhbr: bool,
    pub manager: Manager,
    pub topology: Topology,
    pub payloads: Vec<MstPayload>,
    /// Stable KMS slots, including reservations for disconnected sinks.
    pub outputs: topology::Outputs,
    /// The root's link caps when the port was last planned: the link its
    /// payloads are sized for, which dark-device admission uses while no
    /// stream runs.
    caps: Option<modeset::DpCaps>,
    payload_change: Option<MstPayloadChange>,
    /// DSC AUX/vendor work without proof of completion. Retain the link
    /// through returned failure or cancellation until whole-device reset.
    dsc_change: Option<bool>,
    /// A downstream status query dropped without terminal AUX completion.
    endpoint_query: Option<dp_mst_mgr::Sink>,
    /// Each payload's stream encoder and the display (head pipe) whose
    /// stream it carries.
    displays: Vec<(u8, u8)>,
    /// Payload end devices a live reprobe found gone (`reprobe_live`): their
    /// streams retire alone. Their ports stay in the topology the payloads
    /// were allocated in, as Linux's drm_dp_mst_port outlives its sink.
    lost: Vec<dp_mst_mgr::Sink>,
    /// A live reprobe found another primary branch: the running payloads'
    /// ports are no longer downstream of the primary (Linux reaches such a
    /// state only through a new mgr->mst_primary).
    primary_replaced: bool,
    /// Branches (old `topology` indices) a live reprobe found gone while
    /// payloads' end devices left: ALLOCATE_PAYLOAD for a payload behind
    /// one goes to its last connected ancestor (`payload_target`).
    departed: Vec<usize>,
    resource_ports: Vec<dp_mst_mgr::Sink>,
    resource_query: bool,
    state: ProbeState,
    dirty: bool,
}

impl MstLink {
    /// End device `sink`'s depth cap on board port `port`: its connector's
    /// "max bpc" (the KMS slot it holds in `outputs`) within
    /// `amdgpu.max_bpc` (`modeset::connector_max_bpc`).
    pub(super) fn max_bpc(&self, port: usize, sink: dp_mst_mgr::Sink) -> u8 {
        self.outputs
            .iter()
            .position(|o| o.as_ref().is_some_and(|o| o.sink == Some(sink)))
            .map_or_else(modeset::max_bpc, |slot| {
                modeset::connector_max_bpc(port, Some(slot as u8))
            })
    }
    /// Started payload work without a completion witness, including returned
    /// errors and dropped futures. No automatic replay/reset is provided.
    pub fn payload_change(&self) -> Option<MstPayloadChange> {
        self.payload_change
    }
    /// DSC work has no completion witness; keep the branch owner for reset.
    pub fn dsc_change_pending(&self) -> bool {
        self.dsc_change.is_some()
    }
    /// A resource query whose sideband completion is unproven. Failed and
    /// cancelled queries retain this marker and refuse other transactions.
    pub fn resource_query_pending(&self) -> bool {
        self.resource_query
    }
    /// Only a completed payload may expose its stream's audio endpoint.
    pub(super) fn audio_slots(&self, stream: u8) -> Result<u8, otg::Error> {
        if self.payload_change.is_some()
            || self.resource_query
            || self.dsc_change.is_some()
            || self.endpoint_query.is_some()
        {
            return Err(otg::Error::Busy);
        }
        let mut owned = self.payloads.iter().filter(|p| p.stream == stream);
        let p = owned.next().ok_or(otg::Error::Invalid)?;
        if owned.next().is_some() || self.owner.is_none() || !(1..=63).contains(&p.slots) {
            return Err(otg::Error::Invalid);
        }
        Ok(p.slots)
    }
    /// A downstream change awaits a reprobe.
    pub fn dirty(&self) -> bool {
        self.dirty
    }
    pub(super) fn require_transaction_idle<E>(&self) -> Result<(), MstFailure<E>> {
        if self.payload_change.is_some()
            || self.resource_query
            || self.dsc_change.is_some()
            || self.endpoint_query.is_some()
        {
            return Err(otg::Error::Busy.into());
        }
        Ok(())
    }
    /// Where drm_dp_payload_send_msg sends ALLOCATE_PAYLOAD for end device
    /// `sink`: its branch while that is in the topology, else
    /// (drm_dp_get_last_connected_port_and_mstb) the nearest ancestor still
    /// connected, addressed at the port the departed branch hung off.
    fn payload_target(&self, sink: dp_mst_mgr::Sink) -> Option<(usize, u8)> {
        let (mut branch, mut port) = (sink.branch, sink.port);
        for _ in 0..self.topology.branches.len() {
            if !self.departed.contains(&branch) {
                return Some((branch, port));
            }
            (branch, port) = self
                .topology
                .branches
                .iter()
                .enumerate()
                .find_map(|(b, x)| {
                    let p = x.ports.iter().find(|p| p.branch == Some(branch))?;
                    Some((b, p.info.port))
                })?;
        }
        None
    }
    /// The display (head pipe) whose stream stream encoder `stream` carries.
    fn display_of(&self, stream: u8) -> Option<u8> {
        self.displays.iter().find(|d| d.0 == stream).map(|d| d.1)
    }
    fn has_stream_resources(&self) -> bool {
        self.owner.is_some()
            || !self.payloads.is_empty()
            || self.payload_change.is_some()
            || self.resource_query
            || self.dsc_change.is_some()
            || self.endpoint_query.is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MstFailure<E = dmub::Error> {
    Mst(MstError<E>),
    Display(otg::Error),
    /// The port runs no MST, or the request names nothing in it.
    Invalid,
}
impl<E> From<MstError<E>> for MstFailure<E> {
    fn from(e: MstError<E>) -> Self {
        Self::Mst(e)
    }
}
impl<E> From<otg::Error> for MstFailure<E> {
    fn from(e: otg::Error) -> Self {
        Self::Display(e)
    }
}

/// DP_PAYLOAD_ACT_HANDLED in DP_PAYLOAD_TABLE_UPDATE_STATUS.
const ACT_HANDLED: u8 = 2;

/// The source half of a payload change: the link's allocation table with
/// ACT, and a stream's VC rate.
pub(crate) trait MstSource {
    fn allocation(
        &mut self,
        table: &[otg::MstAllocation],
    ) -> impl core::future::Future<Output = Result<(), otg::Error>>;
    fn vc_rate(
        &mut self,
        stream: u8,
        rate: (u32, u32),
    ) -> impl core::future::Future<Output = Result<(), otg::Error>>;
}

/// drm_dp_check_act_status: up to 3 s for ACT handled, 200 us apart.
async fn act_handled<A: MstAux>(aux: &mut A) -> Result<(), MstFailure<A::Error>> {
    for _ in 0..15_000 {
        let mut status = [0];
        aux.read(dp_mst_mgr::PAYLOAD_TABLE_UPDATE_STATUS, &mut status)
            .await
            .map_err(MstError::Aux)?;
        if status[0] & ACT_HANDLED != 0 {
            return Ok(());
        }
        aux.delay(200).await;
    }
    Err(MstFailure::Mst(MstError::Timeout))
}

/// The payloads one topology manager sources at most: amdgpu_dm's
/// drm_dp_mst_topology_mgr_init max_payloads (4, the DCN 4.0.1 stream
/// encoders and timing generators one link could ever carry).
pub const MAX_PAYLOADS: usize = 4;

/// Why drm_dp_mst_atomic_check_payload_alloc_limits refuses a payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotRefusal {
    /// -ENOSPC: the link's time slots are exhausted.
    NoSpace,
    /// -EINVAL: more than `MAX_PAYLOADS` payloads.
    TooMany,
}

/// A new payload of `slots` time slots beside the link's `payloads` (in
/// the order they were added): drm_dp_mst_atomic_check_payload_alloc_limits
/// over the state's payload list (the new one at its head, then the
/// newest first, so a refusal is the error Linux reports) against the
/// link's total time slots (drm_dp_mst_update_slots: 63 on 8b/10b, 64 on
/// 128b/132b) and `MAX_PAYLOADS`, the lowest free VCPI (ffz of the payload
/// mask), and drm_dp_add_payload_part1's start slot: the next after every
/// payload, from slot 1 on 8b/10b (the MTP header) and 0 on 128b/132b.
pub fn allocate_slots(
    payloads: &[MstPayload],
    uhbr: bool,
    slots: u32,
) -> Result<(u8, u8), SlotRefusal> {
    let total = if uhbr { 64 } else { 63 };
    let mut avail = i64::from(total);
    let order = core::iter::once(slots).chain(payloads.iter().rev().map(|p| u32::from(p.slots)));
    for (count, s) in order.enumerate() {
        avail -= i64::from(s);
        if avail < 0 {
            return Err(SlotRefusal::NoSpace);
        }
        if count + 1 > MAX_PAYLOADS {
            return Err(SlotRefusal::TooMany);
        }
    }
    let vcpi = (1..=63u8)
        .find(|v| payloads.iter().all(|p| p.vcpi != *v))
        .ok_or(SlotRefusal::TooMany)?;
    let used: u32 = payloads.iter().map(|p| u32::from(p.slots)).sum();
    Ok((vcpi, (u32::from(!uhbr) + used) as u8))
}

/// drm_dp_remove_payload_part2 after `removed` left `payloads`: every
/// later payload's start slot moves down by its time slots.
pub fn release_slots(payloads: &mut [MstPayload], removed: &MstPayload) {
    for p in payloads.iter_mut().filter(|p| p.start > removed.start) {
        p.start -= removed.slots;
    }
}

/// The source's allocation table: every payload by start slot.
fn table(payloads: &[MstPayload]) -> Vec<otg::MstAllocation> {
    let mut p: Vec<&MstPayload> = payloads.iter().collect();
    p.sort_by_key(|x| x.start);
    p.iter()
        .map(|x| otg::MstAllocation {
            stream: x.stream,
            slots: x.slots,
        })
        .collect()
}

/// allocate_mst_payload for stream encoder `stream` to `sink`: the lowest
/// free VCPI at the next start slot in the sink's payload table
/// (drm_dp_add_payload_part1), the source table with ACT, ACT handled,
/// ALLOCATE_PAYLOAD to the sink's branch (drm_dp_add_payload_part2), then
/// the stream's VC rate. The sink-side steps are best effort as Linux's:
/// the payload is recorded and its slots kept whatever they return (the
/// table write "is OK to fail", an ACT that is not handled still sends
/// ALLOCATE_PAYLOAD, part 2 is skipped after a failed part 1, and a part 2
/// failure is only logged); `MstPayload::allocation` records how far it
/// got. Only a source step's error, or cancellation, leaves the
/// transaction marked.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn add_payload<A: MstAux, S: MstSource>(
    link: &mut MstLink,
    aux: &mut A,
    source: &mut S,
    sink: dp_mst_mgr::Sink,
    stream: u8,
    pbn: u16,
    slots: u8,
    rate: (u32, u32),
) -> Result<MstPayload, MstFailure<A::Error>> {
    link.require_transaction_idle()?;
    let info = link.topology.port(sink).ok_or(MstFailure::Invalid)?.info;
    let branch = link.topology.branches[sink.branch].clone();
    let allocated: Vec<_> = link.payloads.iter().map(|p| (p.sink, p.pbn)).collect();
    if link.dirty
        || pbn == 0
        || slots == 0
        || topology::path_budget(&link.topology, sink, &allocated).is_none_or(|free| pbn > free)
    {
        return Err(MstFailure::Invalid);
    }
    if link
        .payloads
        .iter()
        .any(|p| p.stream == stream || p.sink == sink)
    {
        return Err(MstFailure::Invalid);
    }
    let (vcpi, start) = allocate_slots(&link.payloads, link.uhbr, u32::from(slots))
        .map_err(|_| MstFailure::Invalid)?;
    let mut payload = MstPayload {
        sink,
        vcpi,
        start,
        slots,
        pbn,
        stream,
        allocation: PayloadAllocation::Local,
    };
    // Persist before the first remote write, even before payloads.push. A
    // dropped future may leave the receiver ahead of our bookkeeping.
    link.payload_change = Some(MstPayloadChange::Adding(stream));
    // drm_dp_add_payload_part1: the slots are the payload's either way.
    match dp_mst_mgr::write_payload(aux, vcpi, payload.start, slots).await {
        Ok(()) => payload.allocation = PayloadAllocation::Dfp,
        Err(_) => log_payload("payload table write for VCPI", vcpi),
    }
    link.payloads.push(payload);
    source.allocation(&table(&link.payloads)).await?;
    // dm_helpers_dp_mst_poll_for_allocation_change_trigger: ACT_FAILED
    // still sends the payload allocation.
    if act_handled(aux).await.is_err() {
        log_payload("ACT handled wait adding VCPI", vcpi);
    }
    // drm_dp_add_payload_part2, skipped when part 1 failed.
    if payload.allocation == PayloadAllocation::Dfp {
        let request = Request::AllocatePayload {
            port: info.port,
            vcpi,
            pbn,
            sdp_stream_sinks: (0..info.sdp_streams).collect(),
        };
        match link
            .manager
            .transact(aux, branch.lct, &branch.rad, &request)
            .await
        {
            Ok(Reply::AllocatePayload { .. }) => payload.allocation = PayloadAllocation::Remote,
            Ok(_) | Err(_) => log_payload("ALLOCATE_PAYLOAD for VCPI", vcpi),
        }
        if let Some(p) = link.payloads.iter_mut().find(|p| p.stream == stream) {
            p.allocation = payload.allocation;
        }
    }
    source.vc_rate(stream, rate).await?;
    link.payload_change = None;
    Ok(payload)
}

/// A sink-side payload step Linux tolerates (drm_dbg_kms/drm_err only).
fn log_payload(what: &str, vcpi: u8) {
    let _ = core::fmt::Write::write_fmt(
        &mut narf_console::Writer,
        format_args!("amdgpu: navi48 MST {what} {vcpi} failed\n"),
    );
}

/// deallocate_mst_payload for stream encoder `stream`: VC rate zero, the remote and
/// DPCD allocations removed (drm_dp_remove_payload_part1, failures
/// tolerated as Linux does), the source table without it and ACT handled
/// (unchecked), then later payloads' start slots moved down
/// (drm_dp_remove_payload_part2). Part 1 is skipped only when the payload's
/// port is not downstream of the primary branch
/// (drm_dp_mst_port_downstream_of_branch): the root is gone (`connected`
/// false, Linux's dm_helpers_dp_mst_stop_top_mgr cleared mst_primary) or
/// another primary replaced it. An end device that left a still-present
/// branch port (`MstLink::lost`) is still downstream: Linux's port keeps its
/// parent for its whole lifetime, so both writes go out and their errors are
/// ignored, and the branch's payload table compacts with the source's.
/// A payload behind a branch that left goes to its last connected ancestor
/// (`MstLink::payload_target`), as drm_dp_payload_send_msg sends it.
pub(crate) async fn remove_payload<A: MstAux, S: MstSource>(
    link: &mut MstLink,
    aux: &mut A,
    source: &mut S,
    stream: u8,
    connected: bool,
) -> Result<(), MstFailure<A::Error>> {
    link.require_transaction_idle()?;
    let index = link
        .payloads
        .iter()
        .position(|p| p.stream == stream)
        .ok_or(MstFailure::Invalid)?;
    let payload = link.payloads[index];
    link.payload_change = Some(MstPayloadChange::Removing(stream));
    source.vc_rate(stream, (0, 0)).await?;
    let downstream = connected && !link.primary_replaced;
    let target = link
        .payload_target(payload.sink)
        .and_then(|(b, p)| Some((link.topology.branches.get(b)?.clone(), p)));
    // drm_dp_destroy_payload_at_remote_and_dfp: each step undone only if
    // the add made it ("it's okay for these to fail").
    let mut allocation = payload.allocation;
    if let (true, PayloadAllocation::Remote, Some((branch, to)), Some(port)) = (
        downstream,
        allocation,
        target,
        link.topology.port(payload.sink).copied(),
    ) {
        let request = Request::AllocatePayload {
            port: to,
            vcpi: payload.vcpi,
            pbn: 0,
            sdp_stream_sinks: (0..port.info.sdp_streams).collect(),
        };
        let _ = link
            .manager
            .transact(aux, branch.lct, &branch.rad, &request)
            .await;
        allocation = PayloadAllocation::Dfp;
    }
    if downstream && allocation == PayloadAllocation::Dfp {
        let _ = dp_mst_mgr::write_payload(aux, payload.vcpi, payload.start, 0).await;
    }
    let removed = link.payloads.remove(index);
    source.allocation(&table(&link.payloads)).await?;
    if connected {
        let _ = act_handled(aux).await;
    }
    release_slots(&mut link.payloads, &removed);
    link.payload_change = None;
    Ok(())
}

/// The selected display's source programming on the port's MST link: the
/// DIO link and stream encoders on 8b/10b, the HPO ones on 128b/132b.
struct OtgSource<'a> {
    otg: &'a mut otg::Otg,
    transmitter: u8,
    uhbr: bool,
}
impl MstSource for OtgSource<'_> {
    async fn allocation(&mut self, table: &[otg::MstAllocation]) -> Result<(), otg::Error> {
        // SAFETY: the table mirrors the sink's payload table.
        unsafe {
            if self.uhbr {
                self.otg
                    .update_uhbr_mst_allocation(self.transmitter, table)
                    .await
            } else {
                self.otg
                    .update_mst_allocation(self.transmitter, table)
                    .await
            }
        }
    }
    async fn vc_rate(&mut self, stream: u8, rate: (u32, u32)) -> Result<(), otg::Error> {
        // SAFETY: `stream` carries (or carried) a payload on this link.
        unsafe {
            if self.uhbr {
                self.otg
                    .set_uhbr_mst_vc_rate(self.transmitter, stream, rate)
                    .await
            } else {
                self.otg
                    .set_mst_vc_rate(self.transmitter, stream, rate)
                    .await
            }
        }
    }
}

impl ColdBoot {
    fn mst_path(&mut self, port: usize) -> Result<(u8, u8), MstFailure> {
        let path = self.dp_phy_path(port)?;
        Ok((path.aux.ok_or(MstFailure::Invalid)?, path.transmitter))
    }
    /// Start once, or reprobe a dirty session after its streams stop. Clean
    /// sessions retain their topology and connector slots without AUX traffic.
    /// A start that fails before MST is enabled shuts the streamless session
    /// down again (MSTM_CTRL cleared, the session dropped), as Linux leaves
    /// the link SST when dm_helpers_dp_mst_start_top_mgr fails; a failed
    /// probe keeps the started session dirty for the next pass.
    pub async fn start_display_mst(&mut self, port: usize) -> Result<Topology, MstFailure> {
        let (instance, _) = self.mst_path(port)?;
        // Keep the session in its owner across every await, including failure
        // and cancellation. Re-entering an incomplete probe is refused.
        let link = self.mst.entry(port).or_default();
        let mut aux = DmubAux {
            dmub: &mut self.sequence.backend.dmub,
            instance,
        };
        match link.prepare(&mut aux).await {
            Ok(()) => Ok(link.topology.clone()),
            Err(e) => {
                if link.state == ProbeState::New {
                    self.stop_display_mst(port).await;
                }
                Err(e)
            }
        }
    }
    /// Whether DP `port`'s sink is an MST branch (DPCD 1.2 and MSTM_CAP),
    /// which Linux drives in MST mode (dc_connection_mst_branch).
    pub async fn display_mst_capable(&mut self, port: usize) -> bool {
        let Ok((instance, _)) = self.mst_path(port) else {
            return false;
        };
        let mut aux = DmubAux {
            dmub: &mut self.sequence.backend.dmub,
            instance,
        };
        let (mut rev, mut cap) = ([0u8], [0u8]);
        aux.read(0, &mut rev).await.is_ok()
            && rev[0] >= 0x12
            && aux.read(dp_mst_mgr::MSTM_CAP, &mut cap).await.is_ok()
            && cap[0] & 1 != 0
    }
    pub fn display_mst(&self, port: usize) -> Option<&MstLink> {
        self.mst.get(&port)
    }
    /// Service downstream connection/resource changes. A change that leaves
    /// every running stream's route intact (a downstream branch or device
    /// added or removed elsewhere in the tree) is adopted at once, as Linux
    /// keeps unaffected streams (`MstLink::reprobe_live`); a port carrying
    /// no stream simply reprobes (`MstLink::prepare`), as Linux's probe work
    /// does. Dark outputs are then readmitted beside the running streams,
    /// and a new end device waits for its CRTC like any connector: lighting
    /// it is a commit beside the running streams (`modeset_beside`), not a
    /// relight. Otherwise the old topology stays until the platform has
    /// retired its streams. Returns whether the configuration must be
    /// relit: a lit route (or its hops' capacity) was lost. Drain before and
    /// after polling so a full queue cannot block down-transaction progress.
    pub async fn service_display_mst(&mut self, port: usize) -> Result<MstService, MstFailure> {
        self.mst
            .get_mut(&port)
            .ok_or(MstFailure::Invalid)?
            .consume_events();
        // Each AUX step is out of line: inline, they gave the display
        // monitor's MST service an 11 KiB frame.
        let result = crate::out_of_line::boxed!(self.poll_display_mst(port)).await;
        let link = self.mst.get_mut(&port).ok_or(MstFailure::Invalid)?;
        link.consume_events();
        result?;
        let running: Vec<_> = self
            .display_modesets()
            .into_iter()
            .flatten()
            .map(|m| m.selection)
            .filter(|s| s.port == port && s.mst.is_some())
            .collect();
        let (instance, _) = self.mst_path(port)?;
        let link = self.mst.get_mut(&port).ok_or(MstFailure::Invalid)?;
        let mut aux = DmubAux {
            dmub: &mut self.sequence.backend.dmub,
            instance,
        };
        crate::out_of_line::boxed!(link.refresh_resources(&mut aux)).await?;
        let (changed, lost) =
            crate::out_of_line::boxed!(link.refresh_pcon_outputs(&mut aux, &running)).await?;
        if !lost.is_empty() {
            return Ok(MstService::Lost(lost));
        }
        if !link.dirty {
            if changed {
                self.readmit_dark_mst_outputs(port);
            }
            return Ok(MstService::Kept);
        }
        if link.has_stream_resources() {
            if !crate::out_of_line::boxed!(link.reprobe_live(&mut aux)).await? {
                let lost: Vec<u8> = link
                    .payloads
                    .iter()
                    .filter(|p| link.lost.contains(&p.sink))
                    .map(|p| p.stream)
                    .collect();
                return Ok(if lost.is_empty() {
                    MstService::Relight
                } else {
                    MstService::Lost(lost)
                });
            }
        } else {
            crate::out_of_line::boxed!(link.prepare(&mut aux)).await?;
        }
        self.readmit_dark_mst_outputs(port);
        Ok(MstService::Kept)
    }
    /// Admit each dark end device's timings beside the running displays
    /// after a live topology change (as a configuration's last step does).
    fn readmit_dark_mst_outputs(&mut self, port: usize) {
        let running: Vec<Selection> = self
            .display_modesets()
            .into_iter()
            .flatten()
            .map(|m| m.selection)
            .collect();
        // The running link's caps, else those the port was last planned
        // with (a branch whose streams are all off).
        let Some(caps) = running
            .iter()
            .find(|s| s.port == port && s.mst.is_some())
            .map(|s| s.caps)
            .or_else(|| self.mst.get(&port).and_then(|l| l.caps))
        else {
            return;
        };
        let Ok(soc) = self.display_soc() else {
            return;
        };
        let Some(link) = self.mst.get(&port) else {
            return;
        };
        let devices: Vec<_> = link
            .outputs
            .iter()
            .flatten()
            .filter_map(|o| {
                let sink = o.sink?;
                Some((
                    sink,
                    o.edid.clone(),
                    link.topology.port(sink).map_or(0, |p| p.available_pbn),
                ))
            })
            .collect();
        self.admit_dark_mst_outputs(port, &soc, caps, &devices, &running);
    }
    /// Forget a physically removed branch only after its last stream stops.
    /// No AUX access is made to the absent device.
    pub fn forget_unplugged_display_mst(&mut self, port: usize) -> Result<(), MstFailure> {
        if self.display_hpd(port) != Ok(false)
            || self
                .mst
                .get(&port)
                .is_some_and(MstLink::has_stream_resources)
        {
            return Err(MstFailure::Invalid);
        }
        self.mst.remove(&port);
        Ok(())
    }
    /// Service a connected branch's idle up requests over DMUB AUX. Complete
    /// notifications remain in `display_mst(port).manager.events`; the caller
    /// drains them with `take_display_mst_events` before the queue fills.
    /// This does not change the topology or any live payload's sink identity.
    pub async fn poll_display_mst(&mut self, port: usize) -> Result<usize, MstFailure> {
        let (instance, _) = self.mst_path(port)?;
        let link = self.mst.get_mut(&port).ok_or(MstFailure::Invalid)?;
        link.require_transaction_idle()?;
        if link.state != ProbeState::Ready {
            return Err(MstFailure::Invalid);
        }
        let mut aux = DmubAux {
            dmub: &mut self.sequence.backend.dmub,
            instance,
        };
        Ok(link.manager.poll_up_requests(&mut aux).await?)
    }
    /// Take the branch notifications, including any retained before a failed
    /// poll. Consuming them does not acknowledge a topology reconfiguration.
    pub fn take_display_mst_events(&mut self, port: usize) -> Vec<dp_mst::UpRequest> {
        self.mst
            .get_mut(&port)
            .map(|link| core::mem::take(&mut link.manager.events))
            .unwrap_or_default()
    }
    /// The EDID of an end device behind the port: block 0 and its
    /// extensions, through REMOTE_I2C_READ.
    pub async fn read_display_mst_edid(
        &mut self,
        port: usize,
        sink: dp_mst_mgr::Sink,
    ) -> Result<Vec<u8>, MstFailure> {
        let (instance, _) = self.mst_path(port)?;
        let link = self.mst.get_mut(&port).ok_or(MstFailure::Invalid)?;
        link.require_transaction_idle()?;
        let mut aux = DmubAux {
            dmub: &mut self.sequence.backend.dmub,
            instance,
        };
        topology::read_edid(&mut link.manager, &mut aux, &link.topology, sink).await
    }
    /// Add stream encoder `stream`'s payload for `sink` (`add_payload`), the
    /// stream of the display on head pipe `pipe`.
    /// Incomplete transactions retain their marker and refuse further changes.
    /// # Safety
    /// The selected display's frontend (DIO) or blank stream (HPO) on
    /// `stream` runs on the port's MST link, its video not yet started.
    #[allow(clippy::too_many_arguments)]
    pub async unsafe fn add_display_mst_payload(
        &mut self,
        port: usize,
        sink: dp_mst_mgr::Sink,
        stream: u8,
        pipe: u8,
        pbn: u16,
        slots: u8,
        rate: (u32, u32),
    ) -> Result<MstPayload, MstFailure> {
        // dcn401_prepare_bandwidth: pinned before any configuration change.
        self.pin_display_uclk().await.map_err(MstFailure::Display)?;
        let (instance, transmitter) = self.mst_path(port)?;
        let link = self.mst.get_mut(&port).ok_or(MstFailure::Invalid)?;
        let mut aux = DmubAux {
            dmub: &mut self.sequence.backend.dmub,
            instance,
        };
        let mut source = OtgSource {
            otg: self.otg.as_mut().map_err(|e| *e)?,
            transmitter,
            uhbr: link.uhbr,
        };
        // The display is known from the first write on: a returned source
        // error keeps the payload (and its display) for the teardown.
        link.displays.retain(|d| d.0 != stream);
        link.displays.push((stream, pipe));
        add_payload(link, &mut aux, &mut source, sink, stream, pbn, slots, rate).await
    }
    /// Remove stream encoder `stream`'s payload (`remove_payload`).
    /// Failure/cancellation retains the transaction even if its list entry
    /// has already been removed; that does not prove source/sink completion.
    /// # Safety
    /// The selected display's video on `stream` is stopped (DIO) or
    /// blanked (HPO).
    pub async unsafe fn remove_display_mst_payload(
        &mut self,
        port: usize,
        stream: u8,
    ) -> Result<(), MstFailure> {
        // dcn401_prepare_bandwidth: pinned first, best-effort for a teardown.
        self.pin_display_uclk_for_teardown().await;
        let connected = self.display_hpd(port) != Ok(false);
        let (instance, transmitter) = self.mst_path(port)?;
        let link = self.mst.get_mut(&port).ok_or(MstFailure::Invalid)?;
        let mut aux = DmubAux {
            dmub: &mut self.sequence.backend.dmub,
            instance,
        };
        let mut source = OtgSource {
            otg: self.otg.as_mut().map_err(|e| *e)?,
            transmitter,
            uhbr: link.uhbr,
        };
        let result = remove_payload(link, &mut aux, &mut source, stream, connected).await;
        if !link.payloads.iter().any(|p| p.stream == stream) {
            link.displays.retain(|d| d.0 != stream);
        }
        result
    }
    /// dm_helpers_dp_write_dsc_enable for an MST stream decoded by `dsc`:
    /// DP_DSC_ENABLE on its decoder (and passthrough peer) through the
    /// port's manager. Enabling reads the decoder back.
    pub(super) async fn set_display_mst_dsc(
        &mut self,
        port: usize,
        dsc: &MstDsc,
        enable: bool,
    ) -> Result<(), MstFailure> {
        let (instance, _) = self.mst_path(port)?;
        let link = self.mst.get_mut(&port).ok_or(MstFailure::Invalid)?;
        link.require_transaction_idle()?;
        // A decoder the topology lost is not addressed again.
        if !enable && matches!(dsc.aux, DscAux::Port(s) if link.lost.contains(&s)) {
            return Ok(());
        }
        let mut aux = DmubAux {
            dmub: &mut self.sequence.backend.dmub,
            instance,
        };
        set_dsc(link, &mut aux, dsc, enable).await
    }
    /// drm_dp_mst_topology_mgr_set_mst(false), the port's MST state dropped.
    /// A session with a source owner, payloads or an incomplete payload change
    /// is left untouched.
    pub async fn stop_display_mst(&mut self, port: usize) {
        if self
            .mst
            .get(&port)
            .is_some_and(MstLink::has_stream_resources)
        {
            return;
        }
        let Ok((instance, _)) = self.mst_path(port) else {
            return;
        };
        if let Some(mut link) = self.mst.remove(&port) {
            let mut aux = DmubAux {
                dmub: &mut self.sequence.backend.dmub,
                instance,
            };
            link.manager.stop(&mut aux).await;
        }
    }
}

/// A sideband status transaction is retained before polling it. Only a
/// terminal reply (including NAK) permits another user of this AUX route.
async fn query_pcon<A: MstAux>(
    link: &mut MstLink,
    aux: &mut A,
    sink: dp_mst_mgr::Sink,
    old: Pcon,
) -> Result<Pcon, MstFailure<A::Error>> {
    link.require_transaction_idle()?;
    link.endpoint_query = Some(sink);
    let result = dsc::pcon::refresh(&mut link.manager, aux, &link.topology, old).await;
    match result {
        Ok(p) => {
            link.endpoint_query = None;
            Ok(p)
        }
        Err(MstError::Nak(_)) => {
            link.endpoint_query = None;
            Ok(Pcon {
                state: dsc::pcon::State::Unavailable,
                raw_rate: 0,
                dsc_rate: 0,
                ..old
            })
        }
        Err(e) => Err(e.into()),
    }
}
impl MstLink {
    /// Refresh endpoint proposals and report only streams whose own
    /// downstream link no longer carries their retained configuration.
    pub(super) async fn refresh_pcon_outputs<A: MstAux>(
        &mut self,
        aux: &mut A,
        running: &[Selection],
    ) -> Result<(bool, Vec<u8>), MstFailure<A::Error>> {
        self.require_transaction_idle()?;
        let mut changed = false;
        let mut lost = Vec::new();
        for k in 0..self.outputs.len() {
            let endpoint = self.outputs[k]
                .as_ref()
                .and_then(|o| Some((o.sink?, o.dsc?.pcon?)));
            let Some((sink, old)) = endpoint else {
                continue;
            };
            let fresh = query_pcon(self, aux, sink, old).await?;
            changed |= old != fresh;
            if let Some(d) = self.outputs[k].as_mut().and_then(|o| o.dsc.as_mut()) {
                d.pcon = Some(fresh);
            }
            for s in running
                .iter()
                .filter(|s| s.mst.is_some_and(|m| m.sink == sink))
            {
                if !fresh.allows(&s.timing, modeset::depth_bpc(s.depth), s.dsc.as_ref()) {
                    if let Some(payload) = self.payloads.iter().find(|p| p.sink == sink) {
                        lost.push(payload.stream);
                    }
                }
            }
        }
        Ok((changed, lost))
    }
}

/// DSC transaction ownership survives future cancellation, just like the
/// payload journal. A failed AUX/vendor sequence may still be active at the
/// branch, so neither retry nor partial retirement can release its owner.
async fn set_dsc<A: MstAux>(
    link: &mut MstLink,
    aux: &mut A,
    decoder: &MstDsc,
    enable: bool,
) -> Result<(), MstFailure<A::Error>> {
    link.require_transaction_idle()?;
    // owner is set before the first stream enables DSC. Remaining payload
    // ownership instead proves a sibling may still consume this decoder;
    // last-stream teardown removes its payload before reaching this step.
    let link_active = !link.payloads.is_empty() || link.payload_change.is_some();
    link.dsc_change = Some(enable);
    dsc::set_rx(
        &mut link.manager,
        aux,
        &link.topology,
        decoder,
        enable,
        link_active,
    )
    .await?;
    if enable && !dsc::rx_enabled(&mut link.manager, aux, &link.topology, decoder).await? {
        return Err(MstFailure::Mst(MstError::Malformed));
    }
    link.dsc_change = None;
    Ok(())
}

/// The stream encoder an MST stream's payload is sourced from: its DIO
/// stream encoder on 8b/10b, its HPO DP stream encoder on 128b/132b.
pub(super) fn mst_source_encoder(uhbr: bool, e: modeset::StreamEncoders) -> Option<u8> {
    if uhbr {
        e.hpo_dp_stream_enc
    } else {
        Some(e.stream_enc)
    }
}

/// decide_mst_link_settings: an MST link trains at the sink's verified
/// link cap, its best 128b/132b rate where it codes one (Linux's
/// mst_decide_link_encoding_format then picks 128b/132b), else its best
/// 8b/10b link.
pub(super) fn mst_link(caps: modeset::DpCaps) -> (u8, DpRate) {
    match caps.uhbr_rates().last() {
        Some(r) => (caps.lanes, DpRate::Uhbr(r)),
        None => (caps.lanes, DpRate::Legacy(caps.rate)),
    }
}

/// drm_dp_mst_update_slots: the time slots streams may take, 63 after the
/// 8b/10b MTP header slot, all 64 on 128b/132b.
pub(super) fn mst_total_slots(rate: DpRate) -> u8 {
    match rate {
        DpRate::Legacy(_) => 63,
        DpRate::Uhbr(_) => 64,
    }
}

/// The PBN and time slots of `timing` in RGB at `bpc` on an MST link of
/// `lanes` at `rate`
/// (drm_dp_calc_pbn_mode, dm_mst_get_pbn_divider of the link's
/// dc_link_bandwidth_kbps, drm_dp_atomic_find_time_slots); None past the
/// link's slots.
pub(super) fn mst_slots(
    timing: &Timing,
    bpc: u8,
    lanes: u8,
    rate: DpRate,
    fec: bool,
) -> Option<(u16, u8)> {
    let link_kbps = match rate {
        DpRate::Legacy(r) => modeset::legacy_kbps(lanes, r, fec),
        DpRate::Uhbr(r) => modeset::uhbr_kbps(lanes, r),
    };
    mst_slots_on(
        timing,
        bpc,
        u32::try_from(link_kbps).ok()?,
        mst_total_slots(rate),
    )
}

/// `mst_slots` on a link of `link_kbps` with `total` time slots.
pub(super) fn mst_slots_on(
    timing: &Timing,
    bpc: u8,
    link_kbps: u32,
    total: u8,
) -> Option<(u16, u8)> {
    let pbn = dp_mst::calc_pbn_mode(timing.pixel_clock_khz, u32::from(bpc) * 3 * 16);
    let div = dp_mst::pbn_div(link_kbps);
    if div == 0 {
        return None;
    }
    let slots = dp_mst::time_slots(pbn, div);
    (slots <= u32::from(total) && pbn <= u32::from(u16::MAX)).then_some((pbn as u16, slots as u8))
}

/// The source VC rate (X, Y) of an RGB MST stream at `bpc`: Y in 1/2^26 on
/// 8b/10b (`otg::vc_rate`), 1/2^25 on 128b/132b (`otg::uhbr_mst_rate`).
fn mst_vc_rate(timing: &Timing, bpc: u8, lanes: u8, rate: DpRate, fec: bool) -> Option<(u32, u32)> {
    match rate {
        DpRate::Legacy(r) => otg::vc_rate(
            timing.pixel_clock_khz.checked_mul(3 * u32::from(bpc))?,
            modeset::legacy_kbps(lanes, r, fec) as u32,
        ),
        DpRate::Uhbr(rate) => {
            let settings = otg::UhbrSettings {
                lanes,
                rate,
                mst: true,
            };
            otg::uhbr_mst_rate(timing, u32::from(bpc), settings)
                .map(|(v, _)| (v >> 25, v & ((1 << 25) - 1)))
        }
    }
}

/// The streams one MST port lights, as amdgpu_dm's MST atomic check
/// admits them: each end device (in topology order, at most
/// `MAX_PAYLOADS`) at the timing `want(k)` asks of device k where its EDID
/// lists it and its payload fits, else the first of its EDID timings that
/// does, at 8 bpc RGB on the port's MST link (`mst_link`). A payload fits
/// the slots the earlier streams left of the link's and its port's available PBN
/// (ENUM_PATH_RESOURCES). Devices nothing fits stay dark. `devices` are
/// each end device, its EDID and available PBN. Zero PBN is exhausted capacity.
/// The topology modeset additionally enforces every shared upstream hop.
pub fn select_mst(
    port: usize,
    caps: modeset::DpCaps,
    devices: &[(dp_mst_mgr::Sink, Vec<u8>, u16)],
    want: &dyn Fn(usize) -> Option<Timing>,
) -> Vec<Selection> {
    select_mst_with_budget(port, caps, devices, want, &|_, _| u16::MAX, None, &[])
        .unwrap_or_default()
}

/// What MST depth and DSC selection need beyond the selection's inputs:
/// the topology, each decoder/converter endpoint (`MstOutput::dsc`), the board's
/// highest DISPCLK and each end device's requested maximum depth (its
/// connector's max_requested_bpc within `amdgpu.max_bpc`,
/// `modeset::connector_max_bpc`).
pub struct MstDscContext<'a> {
    pub topology: &'a Topology,
    pub dsc_of: &'a dyn Fn(dp_mst_mgr::Sink) -> Option<MstDsc>,
    pub max_dispclk_khz: u32,
    pub max_bpc: &'a dyn Fn(dp_mst_mgr::Sink) -> u8,
}

/// The payloads (end device and PBN) of `selected`.
fn allocations(selected: &[Selection]) -> Vec<(dp_mst_mgr::Sink, u16)> {
    selected
        .iter()
        .filter_map(|s| s.mst.map(|m| (m.sink, m.pbn)))
        .collect()
}

/// The MST link as the DSC fairness search sees it.
pub(super) fn dsc_link(caps: modeset::DpCaps, max_dispclk_khz: u32) -> Option<dsc::DscLink> {
    let (lanes, rate) = mst_link(caps);
    let (encoding, kbps) = match rate {
        DpRate::Legacy(r) => (
            crate::amdgpu_dsc::LinkEncoding::Dp8b10b,
            modeset::legacy_kbps(lanes, r, caps.fec),
        ),
        DpRate::Uhbr(r) => (
            crate::amdgpu_dsc::LinkEncoding::Dp128b132b,
            modeset::uhbr_kbps(lanes, r),
        ),
    };
    Some(dsc::DscLink {
        encoding,
        kbps: u32::try_from(kbps).ok()?,
        slots: mst_total_slots(rate),
        max_dispclk_khz,
    })
}

/// The stream's VC rate for `kbps` (its dc_bandwidth_in_kbps_from_timing):
/// a compressed one's compressed bandwidth.
pub(super) fn mst_vc_rate_dsc(
    timing: &Timing,
    cfg: &crate::amdgpu_dsc::DscConfig,
    lanes: u8,
    rate: DpRate,
    fec: bool,
) -> Option<(u32, u32)> {
    let t = dsc::mst_dsc_timing(timing, cfg.bpc);
    let kbps = crate::amdgpu_dsc::dsc_kbps(&t, cfg.bpp_x16, cfg.slices_h);
    match rate {
        DpRate::Legacy(r) => otg::vc_rate(kbps, modeset::legacy_kbps(lanes, r, fec) as u32),
        DpRate::Uhbr(rate) => {
            let settings = otg::UhbrSettings {
                lanes,
                rate,
                mst: true,
            };
            otg::uhbr_mst_dsc_rate(timing, cfg, settings)
                .map(|(v, _)| (v >> 25, v & ((1 << 25) - 1)))
        }
    }
}

/// The streams an MST link lights once one of its end devices has a DSC
/// decoder, as amdgpu_dm admits them: each device (in topology order, at
/// most `MAX_PAYLOADS`) at the timing `want(k)` asks, else its first EDID
/// timing, at the deepest of its depths (`modeset::dp_depths` up to
/// `ctx.max_bpc(sink)`, create_validate_stream_for_sink's loop) that
/// dm_dp_mst_is_port_support_mode accepts and with which
/// compute_mst_dsc_configs_for_link finds a configuration for every stream
/// so far; a device nothing fits stays dark. Every stream's PBN, slots and
/// DSC are that last search's (it may change earlier streams' bpp); each
/// stream, compressed or not, leaves at its depth. A compressed stream
/// keeps its audio, budgeted at its DSC bits per pixel.
///
/// Beside `lit`, the port's running streams (their devices among
/// `devices`), the search is amdgpu_dm's for a commit that adds streams
/// (is_dsc_need_re_compute) over the link's streams in topology order,
/// each running one at its place with its timing and depth, each new
/// device's through the depth loop. That is the order
/// `affected_mst_streams` searches every stream in, so the streams it
/// finds unchanged run on here as it found them, and the ones it modesets
/// come back with the configuration it found for them. Linux gives every
/// stream whose configuration that changes a full modeset
/// (drm_dp_mst_add_affected_dsc_crtcs, then dc_is_stream_unchanged keeps
/// the others running): `BesideRefusal::DscFairness` when it changes, or no
/// longer fits, a running stream's PBN, slots or DSC, which the caller
/// modesets. With no new device this is the recomputation a removal
/// triggers.
fn select_mst_dsc(
    port: usize,
    caps: modeset::DpCaps,
    devices: &[(dp_mst_mgr::Sink, Vec<u8>, u16)],
    want: &dyn Fn(usize) -> Option<Timing>,
    budget: &Budget<'_>,
    ctx: &MstDscContext<'_>,
    lit: &[Selection],
) -> Result<Vec<Selection>, BesideRefusal> {
    let (lanes, rate) = mst_link(caps);
    let link = dsc_link(caps, ctx.max_dispclk_khz).ok_or(BesideRefusal::Other)?;
    // Each running stream with its device.
    let running: Vec<(usize, &Selection)> = lit
        .iter()
        .map(|s| {
            let sink = s.mst?.sink;
            Some((devices.iter().position(|d| d.0 == sink)?, s))
        })
        .collect::<Option<_>>()
        .ok_or(BesideRefusal::Other)?;
    let fits = |alloc: &[(dp_mst_mgr::Sink, u16)]| {
        alloc.iter().enumerate().all(|(i, &(sink, pbn))| {
            let others: Vec<_> = alloc
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != i)
                .map(|(_, &a)| a)
                .collect();
            let available = devices.iter().find(|d| d.0 == sink).map_or(0, |d| d.2);
            pbn <= available.min(budget(sink, &others))
        })
    };
    // The link's streams in topology order: device, stream, running.
    let mut streams: Vec<(usize, dsc::DscStream, Option<&Selection>)> = Vec::new();
    let mut payloads: Vec<dsc::DscPayload> = Vec::new();
    let mut new_count = 0;
    for (k, (sink, edid, _)) in devices.iter().enumerate() {
        let current: Vec<dsc::DscStream> = streams.iter().map(|s| s.1).collect();
        let decoder = (ctx.dsc_of)(*sink);
        if let Some(&(_, s)) = running.iter().find(|r| r.0 == k) {
            let stream = dsc::DscStream {
                sink: *sink,
                timing: s.timing,
                dsc: decoder.and_then(|d| d.caps),
                bpc: modeset::depth_bpc(s.depth),
            };
            let mut next = current;
            next.push(stream);
            // A running stream the search fits no longer is one it changes.
            payloads = dsc::compute_endpoints(&next, &link, &fits, ctx.dsc_of)
                .ok_or(BesideRefusal::DscFairness)?;
            streams.push((k, stream, Some(s)));
            continue;
        }
        if running.len() + new_count >= MAX_PAYLOADS || edid.len() < 128 {
            continue;
        }
        let timings = modeset::edid_timings(edid);
        let wanted = want(k).filter(|w| timings.contains(w));
        let depths = modeset::dp_depths(edid, (ctx.max_bpc)(*sink));
        let found = wanted
            .into_iter()
            .chain(timings.iter().copied())
            .find_map(|t| {
                depths.iter().find_map(|&depth| {
                    let bpc = modeset::depth_bpc(depth);
                    if !dsc::port_supports_mode(
                        &t,
                        bpc,
                        ctx.topology,
                        *sink,
                        decoder.as_ref(),
                        &link,
                    ) {
                        return None;
                    }
                    let mut next = current.clone();
                    next.push(dsc::DscStream {
                        sink: *sink,
                        timing: t,
                        dsc: decoder.and_then(|d| d.caps),
                        bpc,
                    });
                    let p = dsc::compute_endpoints(&next, &link, &fits, ctx.dsc_of)?;
                    Some((*next.last()?, p))
                })
            });
        if let Some((stream, p)) = found {
            streams.push((k, stream, None));
            payloads = p;
            new_count += 1;
        }
    }
    if payloads.len() != streams.len() {
        return Err(BesideRefusal::Other);
    }
    // A running stream keeps its configuration, or the change modesets it.
    let kept = streams.iter().zip(&payloads).all(|((_, _, s), p)| {
        s.is_none_or(|s| {
            s.mst.is_some_and(|m| {
                (m.pbn, m.slots) == (p.pbn, p.slots)
                    && m.pcon == (ctx.dsc_of)(m.sink).and_then(|d| d.pcon)
            }) && s.dsc == p.dsc
        })
    });
    if !kept {
        return Err(BesideRefusal::DscFairness);
    }
    let mut out = Vec::new();
    for ((k, stream, s), p) in streams.iter().zip(&payloads) {
        if s.is_some() {
            continue;
        }
        let (sink, edid, _) = &devices[*k];
        let Some(base) = edid.get(..128).and_then(|b| b.try_into().ok()) else {
            continue;
        };
        let timing = stream.timing;
        let depth = bpc_depth(stream.bpc);
        let vc = match &p.dsc {
            Some(cfg) => mst_vc_rate_dsc(&timing, cfg, lanes, rate, caps.fec),
            None => mst_vc_rate(&timing, stream.bpc, lanes, rate, caps.fec),
        };
        let Some(vc) = vc else {
            return Ok(Vec::new());
        };
        out.push(Selection {
            color_format: crate::amdgpu_hdr::ColorFormat::Auto,
            port,
            timing,
            lanes,
            rate,
            caps,
            edid: base,
            hdmi: false,
            scdc: false,
            depth,
            audio: mst_audio(edid, &timing, stream.bpc, lanes, rate, caps, p.dsc.as_ref()),
            avi: otg::Avi::default(),
            limited: false,
            encoding: crate::amdgpu_hdr::PixelEncoding::from_420(false),
            frl: None,
            frl_caps: None,
            dsc: p.dsc,
            mst: Some(modeset::MstStream {
                sink: *sink,
                pbn: p.pbn,
                slots: p.slots,
                pbn_bpc: stream.bpc,
                rate: vc,
                dsc: p.dsc.and((ctx.dsc_of)(*sink)),
                pcon: (ctx.dsc_of)(*sink).and_then(|d| d.pcon),
            }),
            vrr: None,
            format: otg::SurfaceFormat::Xrgb8888,
            planes: modeset::PlaneSetup::NONE,
            colorspace: 0,
            hdr: None,
            vsc_colorimetry: false,
        });
    }
    Ok(out)
}

/// LPCM rates an MST stream's blanking carries at `bpc`: on 8b/10b its
/// share of the MTP, on 128b/132b the whole link as for SST. A compressed
/// stream budgets its DSC bits per pixel and slices (build_audio_output's
/// dsc_cfg).
fn mst_audio(
    edid: &[u8],
    timing: &Timing,
    bpc: u8,
    lanes: u8,
    rate: DpRate,
    caps: modeset::DpCaps,
    dsc: Option<&crate::amdgpu_dsc::DscConfig>,
) -> Option<otg::AudioInfo> {
    modeset::sink_audio_info(edid).and_then(|info| match rate {
        DpRate::Legacy(_) => otg::mst_audio_info_with(
            info,
            timing,
            u32::from(bpc),
            otg::DpPhySettings {
                lanes,
                rate: caps.rate,
                mst: true,
            },
            dsc,
        ),
        DpRate::Uhbr(rate) => otg::uhbr_audio_info_with(
            info,
            timing,
            u32::from(bpc),
            otg::UhbrSettings {
                lanes,
                rate,
                mst: true,
            },
            dsc,
        ),
    })
}

/// The port's streams for `devices` (`select_mst`) beside `lit`, the
/// port's running MST streams on the same link, whose devices are among
/// `devices` but are not selected again. Without DSC decoders a running
/// stream keeps its payload as Linux keeps it (drm_dp_atomic_find_time_slots
/// runs only for the connectors that change): new devices take what the
/// running payloads leave of the link's time slots, every hop's PBN and
/// the manager's `MAX_PAYLOADS`. With decoders the link's fairness search
/// runs over every stream (`select_mst_dsc`), `BesideRefusal::DscFairness`
/// when it would change a running one.
fn select_mst_with_budget(
    port: usize,
    caps: modeset::DpCaps,
    devices: &[(dp_mst_mgr::Sink, Vec<u8>, u16)],
    want: &dyn Fn(usize) -> Option<Timing>,
    budget: &Budget<'_>,
    dsc: Option<&MstDscContext<'_>>,
    lit: &[Selection],
) -> Result<Vec<Selection>, BesideRefusal> {
    // compute_mst_dsc_configs_for_state recomputes a link only when one of
    // its streams' sinks has a decoder; otherwise each payload keeps
    // drm_dp_calc_pbn_mode's PBN.
    if let Some(ctx) = dsc.filter(|c| devices.iter().any(|d| (c.dsc_of)(d.0).is_some())) {
        return select_mst_dsc(port, caps, devices, want, budget, ctx, lit);
    }
    let (lanes, rate) = mst_link(caps);
    let mut free = lit
        .iter()
        .try_fold(0u8, |n, s| n.checked_add(s.mst?.slots))
        .and_then(|used| mst_total_slots(rate).checked_sub(used))
        .ok_or(BesideRefusal::Other)?;
    let lit_sinks: Vec<_> = lit.iter().filter_map(|s| s.mst.map(|m| m.sink)).collect();
    let mut out = Vec::new();
    for (k, (sink, edid, available)) in devices.iter().enumerate() {
        if lit.len() + out.len() >= MAX_PAYLOADS {
            break;
        }
        if lit_sinks.contains(sink) {
            continue;
        }
        let Some(base) = edid.get(..128).and_then(|b| b.try_into().ok()) else {
            continue;
        };
        let mut payloads = allocations(lit);
        payloads.extend(allocations(&out));
        let available = (*available).min(budget(*sink, &payloads));
        let fits = |t: &Timing| {
            raw_mst_stream(t, edid, caps, dsc.map(|c| (*sink, c)))
                .filter(|r| r.slots <= free && r.pbn <= available)
        };
        let timings = modeset::edid_timings(edid);
        let chosen = want(k)
            .filter(|w| timings.contains(w))
            .and_then(|w| fits(&w).map(|f| (w, f)))
            .or_else(|| timings.iter().find_map(|t| fits(t).map(|f| (*t, f))));
        let Some((timing, raw)) = chosen else {
            continue;
        };
        // The VC rate and audio budget are the stream's own depth's.
        let Some(vc) = mst_vc_rate(&timing, raw.bpc, lanes, rate, caps.fec) else {
            continue;
        };
        free -= raw.slots;
        let s = Selection {
            color_format: crate::amdgpu_hdr::ColorFormat::Auto,
            port,
            timing,
            lanes,
            rate,
            caps,
            edid: base,
            hdmi: false,
            scdc: false,
            depth: bpc_depth(raw.bpc),
            audio: mst_audio(edid, &timing, raw.bpc, lanes, rate, caps, None),
            avi: otg::Avi::default(),
            limited: false,
            encoding: crate::amdgpu_hdr::PixelEncoding::from_420(false),
            frl: None,
            frl_caps: None,
            dsc: None,
            mst: Some(modeset::MstStream {
                sink: *sink,
                pbn: raw.pbn,
                slots: raw.slots,
                pbn_bpc: raw.pbn_bpc,
                rate: vc,
                dsc: None,
                pcon: dsc.and_then(|c| (c.dsc_of)(*sink)).and_then(|d| d.pcon),
            }),
            // VRR is DP SST only here (no MST stream features).
            vrr: None,
            format: otg::SurfaceFormat::Xrgb8888,
            planes: modeset::PlaneSetup::NONE,
            // The connector's Colorspace and HDR metadata (and the root's
            // VSC colorimetry support) are set when the route is planned.
            colorspace: 0,
            hdr: None,
            vsc_colorimetry: false,
        };
        out.push(s);
    }
    Ok(out)
}

/// The native depth of `bpc` (8, 10 or 12).
fn bpc_depth(bpc: u8) -> otg::ColorDepth {
    match bpc {
        12 => otg::ColorDepth::Bpc12,
        10 => otg::ColorDepth::Bpc10,
        _ => otg::ColorDepth::Bpc8,
    }
}

/// An uncompressed MST stream's depth and payload (`raw_mst_stream`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RawMstStream {
    /// The stream's depth.
    pub bpc: u8,
    /// The depth its PBN was sized for.
    pub pbn_bpc: u8,
    pub pbn: u16,
    pub slots: u8,
}

/// An uncompressed stream of `t` to end device `ctx.0` on a link without
/// DSC decoders, as amdgpu_dm builds it: at the deepest of its depths
/// (`modeset::dp_depths` up to the context's `max_bpc` for it,
/// create_validate_stream_for_sink's loop) that
/// dm_dp_mst_is_port_support_mode carries raw within the root link and the
/// port's full PBN, with the PBN and slots dm_encoder_helper_atomic_check
/// reserves: drm_dp_calc_pbn_mode at `modeset::requested_depth_bpc` (the
/// EDID depth within the same cap), however far the stream stepped down
/// (8 bpc at least: the encoders send no 6 bpc). None when no depth is
/// carried or the PBN exceeds the link's slots. Without a context (the
/// DSC-less model forms) the stream is 8 bpc and unchecked against the
/// topology, as before deep color.
pub(super) fn raw_mst_stream(
    t: &Timing,
    edid: &[u8],
    caps: modeset::DpCaps,
    ctx: Option<(dp_mst_mgr::Sink, &MstDscContext<'_>)>,
) -> Option<RawMstStream> {
    let Some((sink, c)) = ctx else {
        let (lanes, rate) = mst_link(caps);
        let (pbn, slots) = mst_slots(t, 8, lanes, rate, caps.fec)?;
        return Some(RawMstStream {
            bpc: 8,
            pbn_bpc: 8,
            pbn,
            slots,
        });
    };
    let full_pbn = c.topology.port(sink)?.full_pbn;
    let link = dsc_link(caps, c.max_dispclk_khz)?;
    raw_mst_choice_with(t, edid, (c.max_bpc)(sink), full_pbn, &link, &|bpc| {
        (c.dsc_of)(sink)
            .and_then(|d| d.pcon)
            .is_none_or(|p| p.raw_allowed(t, bpc))
    })
}

/// `raw_mst_stream` for an end device whose port has `full_pbn`, capped
/// at `max_bpc`, on `link`.
#[cfg(feature = "kernel-test")]
pub(super) fn raw_mst_choice(
    t: &Timing,
    edid: &[u8],
    max_bpc: u8,
    full_pbn: u16,
    link: &dsc::DscLink,
) -> Option<RawMstStream> {
    raw_mst_choice_with(t, edid, max_bpc, full_pbn, link, &|_| true)
}
fn raw_mst_choice_with(
    t: &Timing,
    edid: &[u8],
    max_bpc: u8,
    full_pbn: u16,
    link: &dsc::DscLink,
    allowed: &dyn Fn(u8) -> bool,
) -> Option<RawMstStream> {
    let bpc = modeset::dp_depths(edid, max_bpc)
        .into_iter()
        .map(modeset::depth_bpc)
        .find(|&bpc| allowed(bpc) && dsc::raw_supported(t, bpc, full_pbn, link))?;
    let pbn_bpc = modeset::requested_depth_bpc(edid, max_bpc).max(8);
    let (pbn, slots) = mst_slots_on(t, pbn_bpc, link.kbps, link.slots)?;
    Some(RawMstStream {
        bpc,
        pbn_bpc,
        pbn,
        slots,
    })
}

/// An end device's available PBN beside the given allocations.
pub(super) type Budget<'a> = dyn Fn(dp_mst_mgr::Sink, &[(dp_mst_mgr::Sink, u16)]) -> u16 + 'a;

/// Keep a sink's output assignment even when an earlier sink is disabled,
/// has an unreadable EDID, or cannot fit. `crtcs[k]` (its CRTC) belongs to device k.
/// (The DSC-less form the model tests drive.)
#[cfg(feature = "kernel-test")]
pub(super) fn select_mst_outputs(
    port: usize,
    caps: modeset::DpCaps,
    devices: &[(dp_mst_mgr::Sink, Vec<u8>, u16)],
    want: &dyn Fn(usize) -> Option<Timing>,
    crtcs: &[Option<u8>],
    budget: &Budget<'_>,
) -> Vec<(Selection, u8)> {
    select_mst_outputs_with(port, caps, devices, want, crtcs, budget, None)
}

/// `select_mst_outputs` with the link's DSC context (`select_mst_dsc`).
#[cfg(feature = "kernel-test")]
pub(super) fn select_mst_outputs_with(
    port: usize,
    caps: modeset::DpCaps,
    devices: &[(dp_mst_mgr::Sink, Vec<u8>, u16)],
    want: &dyn Fn(usize) -> Option<Timing>,
    crtcs: &[Option<u8>],
    budget: &Budget<'_>,
    dsc: Option<&MstDscContext<'_>>,
) -> Vec<(Selection, u8)> {
    select_mst_outputs_beside(port, caps, devices, want, crtcs, budget, dsc, &[])
        .unwrap_or_default()
}

/// `select_mst_outputs_with` beside `lit`, the port's running MST streams
/// (`select_mst_with_budget`): the new streams with their CRTCs, or
/// `BesideRefusal::DscFairness` when the link's DSC fairness would change a
/// running stream.
#[allow(clippy::too_many_arguments)]
pub(super) fn select_mst_outputs_beside(
    port: usize,
    caps: modeset::DpCaps,
    devices: &[(dp_mst_mgr::Sink, Vec<u8>, u16)],
    want: &dyn Fn(usize) -> Option<Timing>,
    crtcs: &[Option<u8>],
    budget: &Budget<'_>,
    dsc: Option<&MstDscContext<'_>>,
    lit: &[Selection],
) -> Result<Vec<(Selection, u8)>, BesideRefusal> {
    let lit_sinks: Vec<_> = lit.iter().filter_map(|s| s.mst.map(|m| m.sink)).collect();
    let enabled: Vec<usize> = (0..devices.len())
        .filter(|&k| crtcs.get(k).is_some_and(Option::is_some) || lit_sinks.contains(&devices[k].0))
        .collect();
    let selected: Vec<_> = enabled.iter().map(|&k| devices[k].clone()).collect();
    let streams = select_mst_with_budget(
        port,
        caps,
        &selected,
        &|k| want(enabled[k]),
        budget,
        dsc,
        lit,
    )?;
    Ok(streams
        .into_iter()
        .filter_map(|s| {
            let k = devices
                .iter()
                .position(|d| Some(d.0) == s.mst.map(|m| m.sink))?;
            Some((s, crtcs[k]?))
        })
        .collect())
}

/// The running streams `running` (each with its CRTC) of a port whose
/// configuration the link's fairness search changes once the devices on
/// `joining` (device k's new CRTC) join and the others leave, as
/// amdgpu_dm finds the streams it modesets: drm_dp_mst_add_affected_dsc_crtcs
/// puts every stream of the topology in the commit, pre_validate_dsc
/// recomputes them all (compute_mst_dsc_configs_for_link over the link's
/// streams, each running one at its timing through
/// create_validate_stream_for_sink's depth loop) and keeps running
/// (mode_changed cleared) each whose timing, depth and DSC
/// (dc_is_timing_changed) and payload stay. By bit of CRTC; none on a link
/// without DSC decoders, whose running payloads stay as they are
/// (drm_dp_atomic_find_time_slots runs only for the changed connectors);
/// None when the search runs on no link.
#[allow(clippy::too_many_arguments)]
pub(super) fn affected_mst_streams(
    port: usize,
    caps: modeset::DpCaps,
    devices: &[(dp_mst_mgr::Sink, Vec<u8>, u16)],
    running: &[(Selection, u8)],
    joining: &[Option<u8>],
    want: &dyn Fn(usize) -> Option<Timing>,
    budget: &Budget<'_>,
    dsc: Option<&MstDscContext<'_>>,
) -> Option<u8> {
    if dsc.is_none_or(|c| !devices.iter().any(|d| (c.dsc_of)(d.0).is_some())) {
        return Some(0);
    }
    let stream_of = |k: usize| {
        running
            .iter()
            .find(|(s, _)| s.mst.map(|m| m.sink) == Some(devices[k].0))
    };
    let crtcs: Vec<Option<u8>> = (0..devices.len())
        .map(|k| {
            stream_of(k)
                .map(|&(_, c)| c)
                .or_else(|| joining.get(k).copied().flatten())
        })
        .collect();
    let at = |k: usize| stream_of(k).map(|(s, _)| s.timing).or_else(|| want(k));
    // Every stream in topology order, as `select_mst_dsc` lights them
    // again beside the ones this keeps.
    let all = select_mst_outputs_beside(port, caps, devices, &at, &crtcs, budget, dsc, &[]).ok()?;
    let mut affected = 0u8;
    for (s, crtc) in running {
        let kept = all.iter().any(|(n, _)| {
            n.mst.map(|m| (m.sink, m.pbn, m.slots)) == s.mst.map(|m| (m.sink, m.pbn, m.slots))
                && (n.timing, n.depth, n.dsc) == (s.timing, s.depth, s.dsc)
        });
        if !kept {
            affected |= 1 << crtc;
        }
    }
    Some(affected)
}

/// Timings a dark connector could add beside the running streams. Each
/// candidate is independent: advertising a mode reserves neither a payload
/// nor a pipe, and enabling multiple connectors still needs joint admission.
/// (The DSC-less form the model tests drive.)
#[cfg(feature = "kernel-test")]
pub(super) fn dark_mst_modes(
    soc: &crate::amdgpu_dcn401_dml::Soc,
    caps: modeset::DpCaps,
    edid: &[u8],
    available: u16,
    lit: &[Selection],
) -> Vec<Timing> {
    dark_mst_modes_with(soc, 0, caps, edid, available, lit, None)
}

/// `dark_mst_modes` for end device `sink` behind DP `port` (only that
/// port's streams share its time slots and DSC fairness; every running
/// stream shares DML admission) of a link with a DSC context:
/// on such a link amdgpu_dm validates a mode with
/// dm_dp_mst_is_port_support_mode and recomputes every stream's DSC
/// (compute_mst_dsc_configs_for_link) beside the running ones, so a mode
/// that fits only compressed is offered when that search, the device's
/// available PBN and DML admission of the compressed mode allow it.
#[cfg(feature = "kernel-test")]
pub(super) fn dark_mst_modes_with(
    soc: &crate::amdgpu_dcn401_dml::Soc,
    port: usize,
    caps: modeset::DpCaps,
    edid: &[u8],
    available: u16,
    lit: &[Selection],
    dsc: Option<(dp_mst_mgr::Sink, &MstDscContext<'_>)>,
) -> Vec<Timing> {
    let order = dsc.map_or_else(Vec::new, |(_, ctx)| ctx.topology.sinks());
    dark_mst_modes_in_order(soc, port, caps, edid, available, lit, dsc, &order)
}

/// Production ordering is the stable device-slot order used by selection
/// and final link normalization, which may differ from a reordered topology.
#[allow(clippy::too_many_arguments)]
fn dark_mst_modes_in_order(
    soc: &crate::amdgpu_dcn401_dml::Soc,
    port: usize,
    caps: modeset::DpCaps,
    edid: &[u8],
    available: u16,
    lit: &[Selection],
    dsc: Option<(dp_mst_mgr::Sink, &MstDscContext<'_>)>,
    order: &[dp_mst_mgr::Sink],
) -> Vec<Timing> {
    let compressed = |t: &Timing| -> bool {
        let Some((sink, ctx)) = dsc else { return false };
        modeset::dp_depths(edid, (ctx.max_bpc)(sink))
            .into_iter()
            .any(|depth| {
                compressed_mst_joint_modes(
                    soc,
                    port,
                    caps,
                    t,
                    lit,
                    sink,
                    ctx,
                    order,
                    modeset::depth_bpc(depth),
                )
                .is_some_and(|joint| modeset::admit_native_modes(soc, &joint).is_ok())
            })
    };
    // Slots are the port's MST streams'; DML admission is every running
    // display's.
    let used = lit
        .iter()
        .filter(|s| s.port == port)
        .filter_map(|s| s.mst)
        .try_fold(0u8, |n, m| n.checked_add(m.slots));
    let (_, rate) = mst_link(caps);
    let Some(free) = used.and_then(|n| mst_total_slots(rate).checked_sub(n)) else {
        return Vec::new();
    };
    let mut joint: Vec<_> = lit.iter().map(modeset::selection_mode).collect();
    let mut offered = Vec::new();
    for t in modeset::edid_timings(edid) {
        if offered.len() == modeset::MAX_MODES {
            break;
        }
        let raw = raw_mst_stream(&t, edid, caps, dsc)
            .is_some_and(|r| r.slots <= free && r.pbn <= available);
        joint.push(modeset::mode(t));
        let raw_admitted = raw && modeset::admit_native_modes(soc, &joint).is_ok();
        joint.pop();
        if raw_admitted || compressed(&t) {
            offered.push(t);
        }
    }
    offered
}

/// Recompute every payload in the native device order before joint DML.
/// `available` after subtracting old allocations belongs only to additive
/// raw admission: compressed fairness may release some of that old PBN.
#[allow(clippy::too_many_arguments)]
fn compressed_mst_joint_modes(
    soc: &crate::amdgpu_dcn401_dml::Soc,
    port: usize,
    caps: modeset::DpCaps,
    timing: &Timing,
    lit: &[Selection],
    sink: dp_mst_mgr::Sink,
    ctx: &MstDscContext<'_>,
    order: &[dp_mst_mgr::Sink],
    bpc: u8,
) -> Option<Vec<crate::amdgpu_dcn401_dml::Mode>> {
    let decoder = (ctx.dsc_of)(sink);
    let link = dsc_link(caps, soc.dispclk_max_khz)?;
    if !dsc::port_supports_mode(timing, bpc, ctx.topology, sink, decoder.as_ref(), &link) {
        return None;
    }
    let fits = |alloc: &[(dp_mst_mgr::Sink, u16)]| {
        alloc.iter().enumerate().all(|(i, &(target, pbn))| {
            let others: Vec<_> = alloc
                .iter()
                .enumerate()
                .filter(|&(j, _)| i != j)
                .map(|(_, &a)| a)
                .collect();
            let limit = ctx.topology.port(target).map_or(0, |p| p.available_pbn);
            pbn <= limit.min(topology::path_budget(ctx.topology, target, &others).unwrap_or(0))
        })
    };
    let mut streams: Vec<_> = lit
        .iter()
        .enumerate()
        .filter(|(_, s)| s.port == port)
        .filter_map(|(k, s)| {
            Some((
                Some(k),
                dsc::DscStream {
                    sink: s.mst?.sink,
                    timing: s.timing,
                    dsc: (ctx.dsc_of)(s.mst?.sink).and_then(|d| d.caps),
                    bpc: modeset::depth_bpc(s.depth),
                },
            ))
        })
        .collect();
    streams.push((
        None,
        dsc::DscStream {
            sink,
            timing: *timing,
            dsc: decoder.and_then(|d| d.caps),
            bpc,
        },
    ));
    if streams.iter().any(|(_, s)| !order.contains(&s.sink)) {
        return None;
    }
    streams.sort_by_key(|(_, s)| order.iter().position(|&x| x == s.sink));
    let input: Vec<_> = streams.iter().map(|(_, s)| *s).collect();
    let payloads = dsc::compute_endpoints(&input, &link, &fits, ctx.dsc_of)?;
    let mut joint: Vec<_> = lit.iter().map(modeset::selection_mode).collect();
    joint.push(modeset::mode(*timing));
    for ((k, _), p) in streams.iter().zip(payloads) {
        joint[k.unwrap_or(lit.len())].dsc = p.dsc.map(|c| crate::amdgpu_dcn401_dml::Dsc {
            slices: c.slices_h,
            bpp_x16: c.bpp_x16,
        });
    }
    Some(joint)
}

/// Linux's complete topology-ordered link fairness for one depth combination.
/// Native admission follows this normalization; an old reserved PBN is not a
/// bound on a newly computed payload. Running beside streams retain ownership.
#[allow(clippy::too_many_arguments)]
pub(super) fn refine_mst_link_payloads(
    soc: &crate::amdgpu_dcn401_dml::Soc,
    port: usize,
    caps: modeset::DpCaps,
    devices: &[(dp_mst_mgr::Sink, Vec<u8>, u16)],
    ctx: &MstDscContext<'_>,
    selections: &mut [Selection],
    fixed: &[bool],
) -> Result<(), BesideRefusal> {
    let mut indices: Vec<_> = selections
        .iter()
        .enumerate()
        .filter_map(|(k, s)| (s.port == port && s.mst.is_some()).then_some(k))
        .collect();
    if indices.is_empty() {
        return Ok(());
    }
    if indices.iter().any(|&k| {
        !devices
            .iter()
            .any(|d| Some(d.0) == selections[k].mst.map(|m| m.sink))
    }) {
        return Err(BesideRefusal::Other);
    }
    // Without a selected decoder Linux uses the raw MST allocation path:
    // PBN stays sized for requested bpc even when the stream steps down.
    if !indices
        .iter()
        .any(|&k| (ctx.dsc_of)(selections[k].mst.unwrap().sink).is_some())
    {
        return Ok(());
    }
    indices.sort_by_key(|&k| {
        devices
            .iter()
            .position(|d| Some(d.0) == selections[k].mst.map(|m| m.sink))
    });
    let link = dsc_link(caps, soc.dispclk_max_khz).ok_or(BesideRefusal::Other)?;
    let mut streams = Vec::new();
    for &k in &indices {
        let s = selections[k];
        let m = s.mst.unwrap();
        let dec = (ctx.dsc_of)(m.sink);
        let bpc = modeset::depth_bpc(s.depth);
        if !dsc::port_supports_mode(&s.timing, bpc, ctx.topology, m.sink, dec.as_ref(), &link) {
            return Err(BesideRefusal::Other);
        }
        streams.push(dsc::DscStream {
            sink: m.sink,
            timing: s.timing,
            dsc: dec.and_then(|d| d.caps),
            bpc,
        });
    }
    let fits = |alloc: &[(dp_mst_mgr::Sink, u16)]| {
        alloc.iter().enumerate().all(|(i, &(sink, pbn))| {
            let others: Vec<_> = alloc
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != i)
                .map(|(_, &a)| a)
                .collect();
            let available = devices.iter().find(|d| d.0 == sink).map_or(0, |d| d.2);
            pbn <= available.min(topology::path_budget(ctx.topology, sink, &others).unwrap_or(0))
        })
    };
    let payloads =
        dsc::compute_endpoints(&streams, &link, &fits, ctx.dsc_of).ok_or(BesideRefusal::Other)?;
    // Check all fixed owners before changing any provisional selection.
    if indices.iter().zip(&payloads).any(|(&k, p)| {
        fixed.get(k) == Some(&true)
            && (selections[k]
                .mst
                .is_none_or(|m| (m.pbn, m.slots) != (p.pbn, p.slots))
                || selections[k].dsc != p.dsc
                || selections[k]
                    .mst
                    .is_some_and(|m| m.pcon != (ctx.dsc_of)(m.sink).and_then(|d| d.pcon)))
    }) {
        return Err(BesideRefusal::DscFairness);
    }
    for ((&k, stream), p) in indices.iter().zip(&streams).zip(payloads) {
        if fixed.get(k) == Some(&true) {
            continue;
        }
        let s = &mut selections[k];
        let old = s.mst.unwrap();
        let vc = match p.dsc {
            Some(cfg) => mst_vc_rate_dsc(&s.timing, &cfg, s.lanes, s.rate, caps.fec),
            None => mst_vc_rate(&s.timing, stream.bpc, s.lanes, s.rate, caps.fec),
        }
        .ok_or(BesideRefusal::Other)?;
        s.dsc = p.dsc;
        s.mst = Some(modeset::MstStream {
            pbn: p.pbn,
            slots: p.slots,
            pbn_bpc: stream.bpc,
            rate: vc,
            dsc: p.dsc.and((ctx.dsc_of)(old.sink)),
            pcon: (ctx.dsc_of)(old.sink).and_then(|d| d.pcon),
            ..old
        });
        s.audio = mst_audio(
            &s.edid,
            &s.timing,
            stream.bpc,
            s.lanes,
            s.rate,
            caps,
            p.dsc.as_ref(),
        );
    }
    Ok(())
}

/// A port's present end devices (sink, EDID, available PBN) and the
/// `MstLink::outputs` slot of each.
type MstDevices = (Vec<(dp_mst_mgr::Sink, Vec<u8>, u16)>, Vec<usize>);

/// An MST route's planned streams for one configuration.
#[derive(Debug)]
pub(super) struct MstPlan {
    pub port: usize,
    /// The root's link caps; None when the branch has no end device.
    pub caps: Option<modeset::DpCaps>,
    pub devices: Vec<(dp_mst_mgr::Sink, Vec<u8>, u16)>,
    pub selections: Vec<(Selection, u8)>,
}

impl ColdBoot {
    /// Light the end devices behind DP `port`'s MST branch (`select_mst`),
    /// stable output k as CRTC `crtcs[k]`'s stream, skipping None, as one
    /// configuration like `modeset_displays`: MST started and the topology
    /// probed, each device's EDID read, the admitted streams' clocks
    /// programmed, then each stream lit: the first trains the port's MST
    /// link, the others attach to it, and each adds its payload before its
    /// video starts. `want(k)` is the timing asked of output k. An empty
    /// configuration keeps the manager enabled for downstream hotplug.
    /// On success, dark outputs carry independently admitted `MstOutput::modes`
    /// beside the lit streams, including when every requested CRTC is None.
    /// # Safety
    /// As for `modeset_displays`.
    pub async unsafe fn modeset_mst_displays(
        &mut self,
        port: usize,
        fill: impl FnMut(u8, u32, &mut [u32]) + Send,
        want: impl Fn(usize) -> Option<Timing> + Sync,
        crtcs: &[Option<u8>],
    ) -> Result<Configuration, ModesetError> {
        // dcn401_prepare_bandwidth: pinned before any configuration change.
        self.pin_display_uclk().await?;
        let route = modeset::MstRoute {
            port,
            crtcs,
            want: &want,
        };
        let current =
            crate::amdgpu_dcn401_resource::DcState::new(crate::amdgpu_rdna4::pipe_pool().count());
        // SAFETY: the caller's obligations.
        unsafe { self.modeset_routed(fill, |_| None, |_| None, &[route], &current) }.await
    }
    /// Validate an MST route and start its branch: MST enabled and the
    /// topology probed, before the configuration scans the board.
    pub(super) async fn start_mst_route(
        &mut self,
        route: &modeset::MstRoute<'_>,
    ) -> Result<bool, ModesetError> {
        if self.mst.get(&route.port).is_some_and(|l| l.owner.is_some()) {
            return Err(ModesetError::Display(otg::Error::Invalid));
        }
        self.start_mst_route_beside(route).await
    }
    /// `start_mst_route` for a branch whose link may already carry
    /// streams: a clean running session is used as it is. Whether the
    /// branch started: a start or probe that fails (`start_display_mst`) is
    /// logged and its route lights nothing, as Linux only logs a failed
    /// dm_helpers_dp_mst_start_top_mgr or probe.
    pub(super) async fn start_mst_route_beside(
        &mut self,
        route: &modeset::MstRoute<'_>,
    ) -> Result<bool, ModesetError> {
        let crtcs = route.crtcs;
        if crtcs.is_empty()
            || crtcs.len() > MST_OUTPUTS
            || crtcs
                .iter()
                .flatten()
                .any(|&c| c >= crate::amdgpu_rdna4::pipe_pool().count())
            || crtcs
                .iter()
                .enumerate()
                .any(|(k, c)| c.is_some() && crtcs[..k].contains(c))
        {
            return Err(ModesetError::Display(otg::Error::Invalid));
        }
        if let Err(e) = self.start_display_mst(route.port).await {
            let _ = core::fmt::Write::write_fmt(
                &mut narf_console::Writer,
                format_args!(
                    "amdgpu: navi48 DP port {} MST not started: {e:?}\n",
                    route.port
                ),
            );
            return Ok(false);
        }
        Ok(true)
    }
    /// End device `sink`'s EDID behind `port`, from its connector slot.
    pub(super) fn mst_edid(&self, port: usize, sink: dp_mst_mgr::Sink) -> Vec<u8> {
        self.mst
            .get(&port)
            .and_then(|l| {
                l.outputs
                    .iter()
                    .flatten()
                    .find(|o| o.sink == Some(sink))
                    .map(|o| o.edid.clone())
            })
            .unwrap_or_default()
    }
    /// The port's present end devices (sink, EDID, available PBN) in
    /// topology order, and the `MstLink::outputs` slot of each.
    fn mst_devices(&self, port: usize) -> MstDevices {
        let mut devices = Vec::new();
        let mut slots = Vec::new();
        if let Some(link) = self.mst.get(&port) {
            for (k, output) in link.outputs.iter().enumerate() {
                if let Some(sink) = output.as_ref().and_then(|o| o.sink) {
                    let edid = output.as_ref().map_or_else(Vec::new, |o| o.edid.clone());
                    let available = link.topology.port(sink).map_or(0, |p| p.available_pbn);
                    devices.push((sink, edid, available));
                    slots.push(k);
                }
            }
        }
        (devices, slots)
    }
    /// A timing switch may recompute the whole MST link, then needs native
    /// admission of all resulting payloads beside the other ports' streams.
    pub(super) fn admits_mst_offered(
        &self,
        soc: &crate::amdgpu_dcn401_dml::Soc,
        lit: &[modeset::Modeset],
        k: usize,
        timing: Timing,
    ) -> bool {
        let mut joint: Vec<_> = lit.iter().map(|m| m.selection).collect();
        joint[k].timing = timing;
        let fixed: Vec<_> = (0..joint.len()).map(|n| n != k).collect();
        modeset::admit_selection_candidates_with(soc, &joint, &fixed, true, &mut |s| {
            // A future modeset can relight affected streams at the same depth;
            // final admission must use their recomputed DSC, not the old PPS.
            self.refine_mst_payloads(soc, s, &[]).is_ok()
        })
        .is_some()
    }

    /// Normalize each port's full link before global native admission.
    pub(super) fn refine_mst_payloads(
        &self,
        soc: &crate::amdgpu_dcn401_dml::Soc,
        selections: &mut [Selection],
        fixed: &[bool],
    ) -> Result<(), BesideRefusal> {
        let mut ports = Vec::new();
        for s in selections.iter().filter(|s| s.mst.is_some()) {
            if !ports.contains(&s.port) {
                ports.push(s.port);
            }
        }
        for port in ports {
            let owner = self.mst.get(&port).ok_or(BesideRefusal::Other)?;
            let (devices, _) = self.mst_devices(port);
            let decoder = |sink| {
                owner
                    .outputs
                    .iter()
                    .flatten()
                    .find(|o| o.sink == Some(sink))
                    .and_then(|o| o.dsc)
            };
            let ctx = MstDscContext {
                topology: &owner.topology,
                dsc_of: &decoder,
                max_dispclk_khz: soc.dispclk_max_khz,
                max_bpc: &|_| 12,
            };
            let caps = selections
                .iter()
                .find(|s| s.port == port && s.mst.is_some())
                .ok_or(BesideRefusal::Other)?
                .caps;
            refine_mst_link_payloads(soc, port, caps, &devices, &ctx, selections, fixed)?;
        }
        Ok(())
    }

    /// The streams `select_mst_outputs_beside` gives port `port`'s end
    /// devices (`devices`, at `slots`) as CRTCs `crtc(slot)`'s at `want(slot)`
    /// over the root's `caps`, beside `lit`, the port's running streams.
    #[allow(clippy::too_many_arguments)]
    fn select_on_link(
        &self,
        port: usize,
        caps: modeset::DpCaps,
        devices: &[(dp_mst_mgr::Sink, Vec<u8>, u16)],
        slots: &[usize],
        crtc: &dyn Fn(usize) -> Option<u8>,
        want: &dyn Fn(usize) -> Option<Timing>,
        lit: &[Selection],
    ) -> Result<Vec<(Selection, u8)>, BesideRefusal> {
        let link = self.mst.get(&port).ok_or(BesideRefusal::Other)?;
        let assigned: Vec<_> = slots.iter().map(|&k| crtc(k)).collect();
        let budget = |sink, allocated: &[(dp_mst_mgr::Sink, u16)]| {
            topology::path_budget(&link.topology, sink, allocated).unwrap_or(0)
        };
        let decoders: Vec<_> = link
            .outputs
            .iter()
            .flatten()
            .filter_map(|o| Some((o.sink?, o.dsc?)))
            .collect();
        let dsc_of = |sink| decoders.iter().find(|d| d.0 == sink).map(|d| d.1);
        let max_bpc = |sink| link.max_bpc(port, sink);
        let ctx = MstDscContext {
            topology: &link.topology,
            dsc_of: &dsc_of,
            // As for SST DSC, before the board's levels are read;
            // `refine_dsc` checks the shapes against them.
            max_dispclk_khz: modeset::NOMINAL_DISPCLK_KHZ,
            max_bpc: &max_bpc,
        };
        select_mst_outputs_beside(
            port,
            caps,
            devices,
            &|k| want(slots[k]),
            &assigned,
            &budget,
            Some(&ctx),
            lit,
        )
    }
    /// The route's end devices (EDID, available PBN) and the streams
    /// selected for them with their CRTCs, against the scanned root caps,
    /// beside `lit`, the port's running streams (none for a configuration
    /// of stopped displays). A `BesideRefusal` when the new streams cannot
    /// ride the running link as it is: `DscFairness` when the link's DSC
    /// fairness would change a running stream (`select_mst_with_budget`),
    /// `Other` when its root's caps (and so the link a payload is sized
    /// for) changed. Old dark-output admission is discarded before any
    /// async startup.
    pub(super) fn plan_mst_route(
        &mut self,
        route: &modeset::MstRoute<'_>,
        ports: &[display::Port],
        lit: &[Selection],
    ) -> Result<Result<MstPlan, BesideRefusal>, ModesetError> {
        let port = route.port;
        self.mst.get(&port).ok_or(MstFailure::Invalid)?;
        let (devices, slots) = self.mst_devices(port);
        if devices.is_empty() {
            return Ok(if lit.is_empty() {
                Ok(MstPlan {
                    port,
                    caps: None,
                    devices,
                    selections: Vec::new(),
                })
            } else {
                Err(BesideRefusal::Other)
            });
        }
        let path = *self
            .display_paths()
            .map_err(|_| ModesetError::NoSink)?
            .get(port)
            .ok_or(ModesetError::NoSink)?;
        let root = ports
            .iter()
            .find(|p| p.path == path)
            .and_then(|p| p.sink.as_ref().ok());
        let caps = root
            .and_then(|sink| modeset::dp_caps(&path, sink))
            .ok_or(ModesetError::NoSink)?;
        if lit
            .iter()
            .any(|s| s.caps != caps || (s.lanes, s.rate) != mst_link(caps))
        {
            return Ok(Err(BesideRefusal::Other));
        }
        // create_stream_for_sink's use_vsc_sdp_for_colorimetry reads the
        // stream's link (the root branch's DPCD), MST or not.
        let vsc_colorimetry = root.is_some_and(|sink| {
            sink.dpcd.as_ref().is_some_and(|d| {
                crate::amdgpu_hdr::use_vsc_sdp_for_colorimetry(d[0], sink.dprx_feature)
            })
        });
        let crtc = |k: usize| route.crtcs.get(k).copied().flatten();
        // A link no new stream joins is not searched again (Linux's
        // is_dsc_need_re_compute finds no change on it).
        let joins = slots.iter().any(|&k| crtc(k).is_some());
        let selected = if joins || lit.is_empty() {
            self.select_on_link(port, caps, &devices, &slots, &crtc, route.want, lit)
        } else {
            Ok(Vec::new())
        };
        let mut selections = match selected {
            Ok(selections) => selections,
            Err(refusal) => return Ok(Err(refusal)),
        };
        for (s, _) in selections.iter_mut() {
            s.vsc_colorimetry = vsc_colorimetry;
        }
        if let Some(link) = self.mst.get_mut(&port) {
            link.caps = Some(caps);
            for output in link.outputs.iter_mut().flatten() {
                output.modes.clear();
            }
        }
        Ok(Ok(MstPlan {
            port,
            caps: Some(caps),
            devices,
            selections,
        }))
    }
    /// The running streams on DP `port` (by bit of CRTC) that a commit
    /// lighting the end devices on `joining` (slot k's new CRTC) at
    /// `want(slot)` beside them must modeset because the link's DSC
    /// fairness search changes them (`affected_mst_streams`); with nothing
    /// joining, those a stream that just left changes. Linux modesets only
    /// those and keeps every other stream running. Some(0) for a port
    /// without running streams; None when the search fits them no longer.
    pub fn mst_affected_streams(
        &self,
        port: usize,
        joining: &[Option<u8>],
        want: &dyn Fn(usize) -> Option<Timing>,
    ) -> Option<u8> {
        let running: Vec<(Selection, u8)> = self
            .display_modesets()
            .into_iter()
            .flatten()
            .filter(|m| m.selection.port == port && m.selection.mst.is_some())
            .map(|m| (m.selection, m.crtc))
            .collect();
        let Some(caps) = running.first().map(|r| r.0.caps) else {
            return Some(0);
        };
        let link = self.mst.get(&port)?;
        let (devices, slots) = self.mst_devices(port);
        let budget = |sink, allocated: &[(dp_mst_mgr::Sink, u16)]| {
            topology::path_budget(&link.topology, sink, allocated).unwrap_or(0)
        };
        let decoders: Vec<_> = link
            .outputs
            .iter()
            .flatten()
            .filter_map(|o| Some((o.sink?, o.dsc?)))
            .collect();
        let dsc_of = |sink| decoders.iter().find(|d| d.0 == sink).map(|d| d.1);
        let max_bpc = |sink| link.max_bpc(port, sink);
        let ctx = MstDscContext {
            topology: &link.topology,
            dsc_of: &dsc_of,
            max_dispclk_khz: modeset::NOMINAL_DISPCLK_KHZ,
            max_bpc: &max_bpc,
        };
        let joining: Vec<Option<u8>> = slots
            .iter()
            .map(|&k| joining.get(k).copied().flatten())
            .collect();
        affected_mst_streams(
            port,
            caps,
            &devices,
            &running,
            &joining,
            &|k| want(slots[k]),
            &budget,
            Some(&ctx),
        )
    }
    /// Admit each dark end device's timings beside every running display.
    pub(super) fn finish_mst_plan(
        &mut self,
        plan: &MstPlan,
        soc: &crate::amdgpu_dcn401_dml::Soc,
        running: &[Selection],
    ) {
        if let Some(caps) = plan.caps {
            self.admit_dark_mst_outputs(plan.port, soc, caps, &plan.devices, running);
        }
    }
    /// An MST display's EDID, from the plan's devices.
    pub(super) fn mst_plan_edid(plan: &MstPlan, s: &Selection) -> Option<Vec<u8>> {
        plan.devices
            .iter()
            .find(|d| Some(d.0) == s.mst.map(|m| m.sink))
            .map(|d| d.1.clone())
    }
    fn admit_dark_mst_outputs(
        &mut self,
        port: usize,
        soc: &crate::amdgpu_dcn401_dml::Soc,
        caps: modeset::DpCaps,
        devices: &[(dp_mst_mgr::Sink, Vec<u8>, u16)],
        lit: &[Selection],
    ) {
        if let Some(link) = self.mst.get_mut(&port) {
            // Only this port's payloads cross its topology's hops.
            let own: Vec<Selection> = lit.iter().filter(|s| s.port == port).copied().collect();
            let allocated = allocations(&own);
            let decoders: Vec<_> = link
                .outputs
                .iter()
                .flatten()
                .filter_map(|o| Some((o.sink?, o.dsc?)))
                .collect();
            let dsc_of = |sink| decoders.iter().find(|d| d.0 == sink).map(|d| d.1);
            let caps_of: Vec<_> = link
                .outputs
                .iter()
                .flatten()
                .filter_map(|o| Some((o.sink?, link.max_bpc(port, o.sink?))))
                .collect();
            let max_bpc = |sink| {
                caps_of
                    .iter()
                    .find(|c| c.0 == sink)
                    .map_or_else(modeset::max_bpc, |c| c.1)
            };
            let ctx = MstDscContext {
                topology: &link.topology,
                dsc_of: &dsc_of,
                max_dispclk_khz: soc.dispclk_max_khz,
                max_bpc: &max_bpc,
            };
            let order: Vec<_> = devices.iter().map(|d| d.0).collect();
            let mut modes = Vec::new();
            for output in link.outputs.iter().flatten() {
                if own.iter().any(|s| s.mst.map(|m| m.sink) == output.sink) {
                    modes.push(Vec::new());
                    continue;
                }
                let found = devices.iter().find(|d| Some(d.0) == output.sink);
                modes.push(found.map_or_else(Vec::new, |(sink, edid, _)| {
                    let available =
                        topology::path_budget(&link.topology, *sink, &allocated).unwrap_or(0);
                    dark_mst_modes_in_order(
                        soc,
                        port,
                        caps,
                        edid,
                        available,
                        lit,
                        Some((*sink, &ctx)),
                        &order,
                    )
                }));
            }
            for (output, m) in link.outputs.iter_mut().flatten().zip(modes) {
                output.modes = m;
            }
        }
    }
    /// Start `selection`'s MST stream on staged `pipe` with the encoders it
    /// acquired (`encoders`: its DIO stream encoder on 8b/10b; its HPO DP
    /// stream encoder and its link's HPO DP link encoder, shared by every
    /// stream on the link, on 128b/132b): the first stream trains the
    /// port's MST link at the selected setting (no fallback: every payload
    /// was sized for it), later ones attach to it; then the frontend,
    /// payload, video, scanout and LPCM audio. On a 128b/132b link the HPO
    /// stream is prepared blank in place of the frontend, and unblanked as
    /// its video.
    /// # Safety
    /// As for `start_link`.
    pub(super) async unsafe fn start_mst_stream(
        &mut self,
        port: usize,
        stream: modeset::MstStream,
        selection: &mut Selection,
        pipe: u8,
        encoders: modeset::StreamEncoders,
    ) -> Result<alloc::boxed::Box<otg::ScanoutRunning>, ModesetError> {
        let link = self.mst.get(&port).ok_or(MstFailure::Invalid)?;
        link.require_transaction_idle()?;
        let uhbr = matches!(selection.rate, DpRate::Uhbr(_));
        if link.owner.is_some() && link.uhbr != uhbr {
            return Err(ModesetError::Link);
        }
        let first = link.owner.is_none();
        if let Some(pcon) = stream.pcon {
            let (instance, _) = self.mst_path(port)?;
            let link = self.mst.get_mut(&port).ok_or(MstFailure::Invalid)?;
            if link.dirty {
                return Err(ModesetError::Link);
            }
            let mut aux = DmubAux {
                dmub: &mut self.sequence.backend.dmub,
                instance,
            };
            let fresh = query_pcon(link, &mut aux, stream.sink, pcon).await?;
            if !fresh.allows(
                &selection.timing,
                modeset::depth_bpc(selection.depth),
                selection.dsc.as_ref(),
            ) {
                return Err(ModesetError::Link);
            }
        }
        // The payload's stream encoder: DIO on 8b/10b, HPO on 128b/132b.
        let source = mst_source_encoder(uhbr, encoders).ok_or(otg::Error::Invalid)?;
        // SAFETY: the caller's obligations; each step checks its predecessor.
        unsafe {
            if first {
                self.train_mst_link(port, selection, encoders).await?;
                if let Some(link) = self.mst.get_mut(&port) {
                    link.owner = Some(pipe);
                    link.uhbr = uhbr;
                }
            } else {
                self.attach_display_mst_link(port)?;
            }
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Link);
            // Construct and poll the encoder setup futures off this frame.
            // Both carry packet programming state across hardware waits.
            if uhbr {
                crate::out_of_line::boxed!(self.prepare_display_uhbr_mst_stream(
                    port,
                    source,
                    pipe,
                    stream.slots,
                    selection.uhbr_sdp(),
                ))
                .await?;
            } else {
                // The stream's VSC/HDR SDPs, as for SST (enc401's
                // update_dp_info_packets serves DIO MST streams too).
                crate::out_of_line::boxed!(self.prepare_display_dp_frontend(
                    port,
                    otg::DpFrontendRequest {
                        vsc_colorimetry: selection.vsc_colorimetry,
                        hdr: selection.hdr_packet(),
                        ..otg::DpFrontendRequest::new(source, pipe)
                    },
                ))
                .await?;
            }
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Frontend);
            // A compressed stream's decoder after enable_stream and before
            // its payload (dp_set_dsc_on_rx); the PPS follows with the
            // video, after the payload. An uncertain native AUX/vendor
            // sequence retains the transaction and refuses publication.
            if let Some(d) = stream.dsc {
                self.set_display_mst_dsc(port, &d, true).await?;
            }
            self.add_display_mst_payload(
                port,
                stream.sink,
                source,
                pipe,
                stream.pbn,
                stream.slots,
                stream.rate,
            )
            .await?;
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Payload);
            if uhbr {
                self.start_display_uhbr_mst_video(port).await?;
            } else {
                self.start_display_dp_video(port).await?;
            }
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Video);
            let scanout = crate::out_of_line::boxed!(self.start_display_scanout(pipe)).await?;
            self.teardowns
                .checkpoint_activation(pipe, super::TeardownStep::Scanout);
            self.start_stream_audio(selection, false, encoders).await?;
            Ok(scanout)
        }
    }
    /// Train the port's MST link at `selection`'s setting for the selected
    /// display: 8b/10b on the DIO, 128b/132b on the HPO DP link encoder the
    /// link acquired (`encoders`, add_hpo_dp_link_enc_to_ctx: one per link,
    /// whichever stream trains it). A refused link is stopped again.
    /// # Safety
    /// As for `start_link`.
    async unsafe fn train_mst_link(
        &mut self,
        port: usize,
        selection: &Selection,
        encoders: modeset::StreamEncoders,
    ) -> Result<(), ModesetError> {
        let lanes = selection.lanes;
        // SAFETY: the caller's obligations.
        unsafe {
            match selection.rate {
                DpRate::Legacy(rate) => {
                    let settings = otg::DpPhySettings {
                        lanes,
                        rate,
                        mst: true,
                    };
                    self.enable_display_dp_phy(port, settings).await?;
                    if let Err(e) = self.train_display_dp_link(port, false).await {
                        let _ = self.stop_display_dp_link(port).await;
                        return Err(e.into());
                    }
                }
                DpRate::Uhbr(rate) => {
                    let settings = otg::UhbrSettings {
                        lanes,
                        rate,
                        mst: true,
                    };
                    let transmitter = self.dp_phy_path(port)?.transmitter;
                    let hpo_link = encoders.hpo_dp_link_enc.ok_or(otg::Error::Invalid)?;
                    if let Err(e) = self.train_display_uhbr_link(port, settings, hpo_link).await {
                        if self
                            .display_timing_status()
                            .is_ok_and(|s| s.state == otg::State::UhbrLinkRefused(transmitter))
                        {
                            self.stop_display_uhbr_link(port, false).await?;
                        }
                        return Err(e.into());
                    }
                }
            }
        }
        Ok(())
    }
    /// Finish teardown after video, payload and frontend (or HPO stream)
    /// have stopped:
    /// an attached display detaches, while the link's owner hands the link to a
    /// remaining stream's display or, the last, stops the link (without
    /// addressing an `unplugged` sink). A connected root keeps its manager
    /// and connector reservations even after the last stream stops.
    /// # Safety
    /// As for `stop_modeset`.
    pub(super) async unsafe fn finish_mst_stream(
        &mut self,
        port: usize,
        pipe: u8,
        unplugged: bool,
    ) -> Result<(), ModesetError> {
        let link = self.mst.get(&port).ok_or(MstFailure::Invalid)?;
        link.require_transaction_idle()?;
        let owner = link.owner == Some(pipe);
        // SAFETY: the caller's obligations; each step checks its predecessor.
        unsafe {
            if !owner {
                return Ok(self.detach_display_mst_link(port)?);
            }
            // The next owner is a remaining stream's display (its head
            // pipe, not its stream encoder); the link keeps its HPO DP link
            // encoder, which the link and not any one stream holds.
            let next = match self.mst.get(&port).and_then(|l| l.payloads.first()) {
                Some(p) => Some(
                    self.mst
                        .get(&port)
                        .and_then(|l| l.display_of(p.stream))
                        .ok_or(otg::Error::Invalid)?,
                ),
                None => None,
            };
            if let Some(to) = next {
                let transmitter = self.dp_phy_path(port)?.transmitter;
                self.otg
                    .as_mut()
                    .map_err(|e| *e)?
                    .hand_over_mst_link(transmitter, to)?;
                if let Some(link) = self.mst.get_mut(&port) {
                    link.owner = Some(to);
                }
                return Ok(());
            }
            let uhbr = self.mst.get(&port).is_some_and(|l| l.uhbr);
            if uhbr {
                self.stop_display_uhbr_link(port, unplugged).await?;
            } else if unplugged {
                self.stop_unplugged_display_dp_link(port).await?;
            } else {
                self.stop_display_dp_link(port).await?;
            }
        }
        if let Some(link) = self.mst.get_mut(&port) {
            link.owner = None;
            link.uhbr = false;
        }
        if unplugged {
            self.forget_unplugged_display_mst(port)?;
        }
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi48_mst_tests.rs"]
mod tests;
