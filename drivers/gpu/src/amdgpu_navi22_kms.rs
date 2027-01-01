// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The native Navi22 display as DRM KMS state on the amdgpu card, after
//! `amdgpu_navi48_kms` (whose CRTC/encoder/connector id scheme and DRM wire
//! forms this reuses): one CRTC per lit pipe (the single-pipe owner lights
//! pipe 0, CRTC id 1; CRTCs 1..3 light with it as one multi-stream context,
//! `amdgpu_navi22_modeset::Group`), and one connector per board port in VBIOS
//! route order (DP-1..3 and HDMI-A-1 on the RX 6750 XT), each with its own
//! TMDS-type encoder. A connected sink carries its EDID; its modes are the
//! EDID timings the DCN30 admission accepts (`amdgpu_navi22_modeset::offered`
//! against the board's SoC inputs), so SETCRTC, atomic commits and TEST_ONLY
//! checks only ever accept what DML30 admitted. A DP sink's modes are also
//! bounded by its link (`dp_validate_mode_timing`): the link its last
//! lighting verified (`amdgpu_dcn30_dp_link::verify_link_cap`), or before
//! that what its receiver caps allow.
//!
//! This module holds what DRM asked for (CRTC on/off, mode, connector) and
//! what the hardware shows; `amdgpu_navi22_platform`'s display monitor
//! converges the hardware to it. All state changes here are short and
//! synchronous: DRM ioctls never wait for the display owner.
use crate::amdgpu_dcn30_color::ColorProgram;
use crate::amdgpu_dcn30_hdmi::{Limits, OutputSettings};
use crate::amdgpu_dml::Timing;
use crate::amdgpu_navi22_display::{Connector as Port, Detection, Report, Signal};
use crate::amdgpu_navi22_power_policy::DisplayAdmission;
use crate::drm::card::{Card, ConnectorType};
use crate::drm::ioctl::DrmModeModeInfo;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

/// CRTCs published: CRTC 0 is the single-pipe owner's
/// (`amdgpu_navi22_modeset`, pipe 0, presentation); CRTCs 1.. light only
/// as one multi-stream context with CRTC 0 (`amdgpu_navi22_modeset::Group`,
/// one pipe per stream), at most the shared KMS id scheme's four outputs.
pub const MAX_CRTCS: usize = 4; // linux: n/a (amdgpu_navi48_kms MAX_OUTPUTS id scheme)
/// Automatic routing gives the secondary CRTCs the remaining sinks (the
/// `amdgpu.navi22_multi` opt-in); without it only DRM routes them.
static AUTO_MULTI: AtomicBool = AtomicBool::new(false);
pub fn set_auto_multi(on: bool) {
    AUTO_MULTI.store(on, Ordering::Release);
}

/// DRM_FORMAT_XRGB8888 and ARGB8888: what the native scanout presents.
// linux: n/a (DRM_FORMAT_XRGB8888, DRM_FORMAT_ARGB8888: fourcc_code() in drm_fourcc.h)
const PLANE_FORMATS: [u32; 2] = [0x3432_5258, 0x3432_5241];

/// One board connector and its sink as last detected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorState {
    pub port: Port,
    pub kind: ConnectorType,
    pub present: bool,
    pub edid: Vec<u8>,
    /// DCN30-admitted timings (empty for a sink this owner cannot light).
    pub modes: Vec<Timing>,
    /// No admission inputs existed at detection (nothing lit yet): the
    /// sink may still be lit at its preferred mode, which admits it.
    pub unadmitted: bool,
    pub output: OutputSettings,
    pub shown_output: OutputSettings,
    pub hdmi_limits: Limits,
    pub color_relight: bool,
    pub vrr: Option<crate::amdgpu_freesync::AmdVsdb>,
    /// A DP sink's FreeSync range from `dp_sst_caps` (EDID range + the
    /// DPCD MSA-ignore bit), or None when the sink is not DP FreeSync
    /// capable. HDMI sinks use `vrr` above instead.
    pub dp_vrr: Option<crate::amdgpu_freesync::VrrRange>,
}
impl ConnectorState {
    /// Whether the single-pipe owner can drive this connector (HDMI, or
    /// DP SST through `amdgpu_dcn30_dp_link`).
    pub fn lightable(&self) -> bool {
        self.present && (self.unadmitted || !self.modes.is_empty())
    }
}

/// What DRM asked of the CRTC, and what it shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrtcState {
    /// DRM wants it on (SETCRTC with a framebuffer, atomic ACTIVE=1).
    pub active: bool,
    /// The mode DRM last set, or None for the sink's preferred mode.
    pub requested: Option<Timing>,
    /// The lit sink: EDID block 0, the running timing, every offered one.
    pub shown: Option<([u8; 128], Timing, Vec<Timing>)>,
    /// The connector (index) it drives.
    pub route: Option<usize>,
    /// DRM chose the route; automatic routing leaves it.
    pub explicit: bool,
    pub vrr_enabled: bool,
    /// The CRTC color program DRM last committed (None: bypass).
    pub color: Option<Arc<ColorProgram>>,
}
impl CrtcState {
    pub const fn new() -> Self {
        Self {
            active: true,
            requested: None,
            shown: None,
            route: None,
            explicit: false,
            vrr_enabled: false,
            color: None,
        }
    }
}
impl Default for CrtcState {
    fn default() -> Self {
        Self::new()
    }
}

/// What the display monitor should do next, from requested vs shown state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Nothing,
    /// Tear down the running pipe (CRTC off, rerouted or another mode).
    Unlight,
    /// Light connector `route` at `want`.
    Light {
        route: usize,
        want: Option<Timing>,
    },
}

/// The multi-stream context's next step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupAction {
    Nothing,
    /// Tear the lit context down (a CRTC changed, or none but CRTC 0 is
    /// wanted any more).
    Unlight,
    /// Light every (CRTC, connector, requested mode) together.
    Light(Vec<(usize, usize, Option<Timing>)>),
}

/// Connectors and the CRTCs, under one lock.
#[derive(Debug)]
pub struct Kms {
    pub connectors: Vec<ConnectorState>,
    pub crtc: CrtcState,
    /// The (route, want) the monitor last tried to light, so a sink that
    /// failed is not relit every pass; cleared by any new request.
    pub attempted: Option<(usize, Option<Timing>)>,
    /// CRTCs 1.. (lit only with CRTC 0, as one multi-stream context).
    pub secondary: [CrtcState; MAX_CRTCS - 1],
    /// The multi-stream context the monitor last tried, as `attempted`.
    pub attempted_group: Option<Vec<(usize, Option<Timing>)>>,
}
impl Kms {
    pub const fn new() -> Self {
        Self {
            connectors: Vec::new(),
            crtc: CrtcState::new(),
            attempted: None,
            secondary: [const { CrtcState::new() }; MAX_CRTCS - 1],
            attempted_group: None,
        }
    }
    /// Replace the inventory with a detection. `offered` computes a sink's
    /// admitted timings (None when no admission inputs exist yet). A sink
    /// whose EDID changed voids the CRTC's requested mode.
    pub fn reconcile(
        &mut self,
        reports: &[Report],
        offered: impl Fn(&Port, &[u8]) -> Option<Vec<Timing>>,
    ) {
        self.reconcile_sinks(reports, |port, sink| offered(port, &sink.edid));
    }
    /// `reconcile` with the whole detected sink, which a DP connector's
    /// offers need (its receiver caps and verified link).
    pub fn reconcile_sinks(
        &mut self,
        reports: &[Report],
        offered: impl Fn(&Port, &crate::amdgpu_navi22_display::Sink) -> Option<Vec<Timing>>,
    ) {
        let old = core::mem::take(&mut self.connectors);
        for report in reports {
            let kind = match report.connector.signal {
                Signal::Hdmi => ConnectorType::HdmiA,
                Signal::DisplayPort => ConnectorType::DisplayPort,
            };
            let (present, edid) = match &report.detection {
                Detection::Connected(sink) => (true, sink.edid.clone()),
                _ => (false, Vec::new()),
            };
            let (modes, unadmitted) = match &report.detection {
                Detection::Connected(sink) => match offered(&report.connector, sink) {
                    Some(modes) => (modes, false),
                    None => (Vec::new(), true),
                },
                _ => (Vec::new(), false),
            };
            let n = self.connectors.len();
            if old
                .get(n)
                .is_some_and(|o| o.port == report.connector && o.edid != edid)
                && self.crtc.route == Some(n)
            {
                self.crtc.requested = None;
            }
            self.connectors.push(ConnectorState {
                port: report.connector,
                kind,
                present,
                edid: edid.clone(),
                modes,
                unadmitted,
                output: old
                    .iter()
                    .find(|o| o.port == report.connector)
                    .map_or_else(OutputSettings::default, |o| o.output),
                shown_output: old
                    .iter()
                    .find(|o| o.port == report.connector && o.edid == edid)
                    .map_or_else(OutputSettings::default, |o| o.shown_output),
                vrr: None,
                dp_vrr: None,
                color_relight: old
                    .iter()
                    .find(|o| o.port == report.connector && o.edid == edid)
                    .is_some_and(|o| o.color_relight),
                hdmi_limits: old
                    .iter()
                    .find(|o| o.port == report.connector)
                    .map_or(Limits::DEFAULT, |o| o.hdmi_limits),
            });
        }
        if self.crtc.route.is_some_and(|r| r >= self.connectors.len()) {
            self.crtc.route = None;
            self.crtc.explicit = false;
        }
        self.reconcile_secondary(&old);
    }
    /// Automatic routing: an unrouted CRTC takes the first lightable sink.
    pub fn assign_route(&mut self) {
        if self.crtc.explicit {
            return;
        }
        if self
            .crtc
            .route
            .is_some_and(|r| !self.connectors[r].lightable())
        {
            self.crtc.route = None;
        }
        // As `amdgpu_navi22_modeset::choose`: an HDMI sink first, else the
        // first DisplayPort one.
        if self.crtc.route.is_none() {
            let held = |n: usize| self.secondary.iter().any(|c| c.route == Some(n));
            let first = |signal| {
                (0..self.connectors.len()).find(|&n| {
                    let c = &self.connectors[n];
                    c.port.signal == signal && c.lightable() && !held(n)
                })
            };
            self.crtc.route = first(Signal::Hdmi).or_else(|| first(Signal::DisplayPort));
        }
        self.assign_secondary();
    }
    /// Timings the CRTC can switch `connector` (default: its route) to.
    pub fn offered(&self, connector: Option<usize>) -> &[Timing] {
        self.offered_at(0, connector)
    }
    /// Timings CRTC `d` can switch `connector` (default: its route) to.
    pub fn offered_at(&self, d: usize, connector: Option<usize>) -> &[Timing] {
        let Some(c) = connector.or(self.crtc_at(d).and_then(|c| c.route)) else {
            return &[];
        };
        match self.connectors.get(c) {
            Some(x) if x.lightable() => &x.modes,
            _ => &[],
        }
    }
    pub fn find_mode(&self, connector: Option<usize>, mode: &DrmModeModeInfo) -> Option<Timing> {
        self.find_mode_at(0, connector, mode)
    }
    pub fn find_mode_at(
        &self,
        d: usize,
        connector: Option<usize>,
        mode: &DrmModeModeInfo,
    ) -> Option<Timing> {
        let geometry = |w: &DrmModeModeInfo| {
            (
                w.clock,
                [w.hdisplay, w.hsync_start, w.hsync_end, w.htotal],
                [w.vdisplay, w.vsync_start, w.vsync_end, w.vtotal],
            )
        };
        self.offered_at(d, connector)
            .iter()
            .copied()
            .find(|t| geometry(&crate::amdgpu_navi48_kms::timing_wire(t)) == geometry(mode))
    }
    /// The next convergence step given whether a pipe runs and at what.
    pub fn next(&self, running: Option<(usize, Timing)>) -> Action {
        let c = &self.crtc;
        let target = c.route.filter(|&r| {
            c.active
                && self
                    .connectors
                    .get(r)
                    .is_some_and(ConnectorState::lightable)
        });
        match (running, target) {
            (Some(_), None) => Action::Unlight,
            (Some((route, shown)), Some(t)) => {
                if route != t
                    || c.requested.is_some_and(|w| w != shown)
                    || (self.connectors[t]
                        .output
                        .needs_modeset(self.connectors[t].shown_output)
                        || self.connectors[t].color_relight)
                {
                    Action::Unlight
                } else {
                    Action::Nothing
                }
            }
            (None, Some(route)) if self.attempted != Some((route, c.requested)) => Action::Light {
                route,
                want: c.requested,
            },
            _ => Action::Nothing,
        }
    }
    /// The sink the CRTC shows to DRM: while on and routed to a sink.
    pub fn published(&self) -> Option<&([u8; 128], Timing, Vec<Timing>)> {
        let c = &self.crtc;
        (c.active
            && c.route
                .is_some_and(|r| self.connectors.get(r).is_some_and(|x| x.present)))
        .then_some(c.shown.as_ref())
        .flatten()
    }
    /// CRTC `d` (0: the single-pipe owner's).
    pub fn crtc_at(&self, d: usize) -> Option<&CrtcState> {
        match d {
            0 => Some(&self.crtc),
            _ => self.secondary.get(d - 1),
        }
    }
    pub fn crtc_at_mut(&mut self, d: usize) -> Option<&mut CrtcState> {
        match d {
            0 => Some(&mut self.crtc),
            _ => self.secondary.get_mut(d - 1),
        }
    }
    /// The CRTC routed to connector `n`.
    pub fn crtc_of(&self, n: usize) -> Option<usize> {
        (0..MAX_CRTCS).find(|&d| self.crtc_at(d).is_some_and(|c| c.route == Some(n)))
    }
    /// `reconcile_sinks` for CRTCs 1..: routes to vanished connectors drop,
    /// and a changed EDID voids the requested mode.
    fn reconcile_secondary(&mut self, old: &[ConnectorState]) {
        let connectors = &self.connectors;
        for c in &mut self.secondary {
            match c.route {
                Some(r) if r >= connectors.len() => {
                    c.route = None;
                    c.explicit = false;
                    c.requested = None;
                    c.shown = None;
                }
                Some(r)
                    if old.get(r).is_some_and(|o| {
                        o.port == connectors[r].port && o.edid != connectors[r].edid
                    }) =>
                {
                    c.requested = None;
                }
                _ => {}
            }
        }
    }
    /// Automatic routing for CRTCs 1.. (as `amdgpu_navi48`'s): an
    /// automatically routed CRTC drops a sink it can no longer light, or
    /// one CRTC 0 took; with the opt-in, each lightable connector without a
    /// CRTC takes the first free one. DRM's routes stay.
    fn assign_secondary(&mut self) {
        let lead = self.crtc.route;
        for c in &mut self.secondary {
            if !c.explicit
                && c.route.is_some_and(|r| {
                    lead == Some(r)
                        || !self
                            .connectors
                            .get(r)
                            .is_some_and(ConnectorState::lightable)
                })
            {
                c.route = None;
            }
        }
        if !AUTO_MULTI.load(Ordering::Acquire) {
            return;
        }
        for n in 0..self.connectors.len() {
            if !self.connectors[n].lightable() || self.crtc_of(n).is_some() {
                continue;
            }
            if let Some(c) = self
                .secondary
                .iter_mut()
                .find(|c| c.route.is_none() && !c.explicit)
            {
                c.route = Some(n);
            }
        }
    }
    /// Every CRTC that should show a sink: (CRTC, connector, requested mode).
    pub fn targets(&self) -> Vec<(usize, usize, Option<Timing>)> {
        self.target_iter().collect()
    }

    fn target_iter(&self) -> impl Iterator<Item = (usize, usize, Option<Timing>)> + '_ {
        (0..MAX_CRTCS).filter_map(move |d| {
            let c = self.crtc_at(d)?;
            let r = c.route?;
            (c.active
                && self
                    .connectors
                    .get(r)
                    .is_some_and(ConnectorState::lightable))
            .then_some((d, r, c.requested))
        })
    }
    /// The next multi-stream step given the lit context's (CRTC, connector,
    /// timing) per stream. A context is wanted while a CRTC other than 0
    /// should show a sink; it relights whole on any change, as the group
    /// has no incremental add.
    pub fn next_group(&self, running: Option<&[(usize, usize, Timing)]>) -> GroupAction {
        self.next_group_into(running, Vec::with_capacity(MAX_CRTCS))
    }

    pub(crate) fn next_group_into(
        &self,
        running: Option<&[(usize, usize, Timing)]>,
        mut targets: Vec<(usize, usize, Option<Timing>)>,
    ) -> GroupAction {
        targets.extend(self.target_iter());
        let wanted = targets.iter().any(|t| t.0 != 0);
        match (running, wanted) {
            (Some(_), false) => GroupAction::Unlight,
            (Some(lit), true) => {
                let same = lit.len() == targets.len()
                    && lit.iter().zip(&targets).all(|(l, t)| {
                        l.0 == t.0
                            && l.1 == t.1
                            && t.2.is_none_or(|w| w == l.2)
                            && !self.connectors[t.1]
                                .output
                                .needs_modeset(self.connectors[t.1].shown_output)
                            && !self.connectors[t.1].color_relight
                    });
                if same {
                    GroupAction::Nothing
                } else {
                    GroupAction::Unlight
                }
            }
            (None, true) => {
                if self
                    .attempted_group
                    .as_ref()
                    .is_some_and(|last| last.iter().copied().eq(targets.iter().map(|t| (t.1, t.2))))
                {
                    GroupAction::Nothing
                } else {
                    GroupAction::Light(targets)
                }
            }
            (None, false) => GroupAction::Nothing,
        }
    }
    /// The sink CRTC `d` shows to DRM: while on and routed to a sink.
    pub fn published_at(&self, d: usize) -> Option<&([u8; 128], Timing, Vec<Timing>)> {
        let c = self.crtc_at(d)?;
        (c.active
            && c.route
                .is_some_and(|r| self.connectors.get(r).is_some_and(|x| x.present)))
        .then_some(c.shown.as_ref())
        .flatten()
    }
}
impl Default for Kms {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) static KMS: narf_lib::sync::IrqSafeSpinLock<Kms> =
    narf_lib::sync::IrqSafeSpinLock::new(Kms::new());
/// The Navi22 card is published: DRM's native-display calls route here.
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// A DRM request (or a recovery) is waiting for the display monitor.
static PENDING: AtomicBool = AtomicBool::new(false);
/// The display monitor while it waits for a request.
static MONITOR_WAKER: narf_lib::sync::IrqSafeSpinLock<Option<core::task::Waker>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}
/// Ask the display monitor to run a pass now (a DRM request, an HPD vector,
/// a recovery): Linux's hotplug work and atomic commit, never a timer.
pub fn wake() {
    PENDING.store(true, Ordering::Release);
    let waker = MONITOR_WAKER.lock().take();
    if let Some(w) = waker {
        w.wake();
    }
}
pub(crate) fn take_pending() -> bool {
    PENDING.swap(false, Ordering::AcqRel)
}
/// Wake `waker` at the next [`wake`].
pub(crate) fn set_monitor_waker(waker: &core::task::Waker) {
    let mut slot = MONITOR_WAKER.lock();
    if !slot.as_ref().is_some_and(|w| w.will_wake(waker)) {
        *slot = Some(waker.clone());
    }
}

/// The pipe behind a native CRTC id (CRTC k is pipe k).
pub fn crtc_display(crtc_id: u32) -> Option<u8> {
    crate::amdgpu_navi48_kms::crtc_display(crtc_id).filter(|&d| usize::from(d) < MAX_CRTCS)
}

/// Whether a connector's sink is VRR-capable for at least one offered
/// mode: an HDMI sink through its AMD VSDB range (a FreeSync SPD builds
/// for the mode), a DP sink through its `dp_sst_caps` range (DRR bounds
/// build for the mode). Absent sinks and sinks with no usable range are
/// fixed refresh.
pub fn vrr_capable(c: &ConnectorState) -> bool {
    if !c.present {
        return false;
    }
    if c.vrr.is_some_and(|caps| {
        caps.range().is_some_and(|range| {
            c.modes.iter().any(|t| {
                crate::amdgpu_freesync::hdmi_info_packet(
                    t,
                    range,
                    caps.version,
                    crate::amdgpu_freesync::HdmiState::Disabled,
                )
                .is_some()
            })
        })
    }) {
        return true;
    }
    c.dp_vrr.is_some_and(|range| {
        c.modes
            .iter()
            .any(|t| crate::amdgpu_freesync::drr(t, range).is_some())
    })
}

/// Publish the connectors and CRTCs on the registered amdgpu card: every
/// connector may drive every CRTC (one DIG per stream, any pipe), as DC's
/// `possible_crtcs`.
pub fn publish() {
    if publish_snapshot().is_err() {
        use core::fmt::Write;
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: no memory for connector snapshot, keeping previous KMS publication"
        );
    }
}

fn publish_snapshot() -> Result<(), alloc::collections::TryReserveError> {
    // Keep every variable-length part in flat pre-reserved storage.
    // After any unlocked growth recheck the whole inventory together.
    // Card -> KMS is the atomic check order, so release KMS before
    // taking the card lock.
    let mut modes = Vec::new();
    let mut edids = Vec::new();
    let mut inventory = Vec::new();
    let mut vrr = Vec::new();
    let mut connectors = Vec::new();
    let mut off = [false; MAX_CRTCS];
    let published: [_; MAX_CRTCS] = loop {
        let kms = KMS.lock();
        let count = kms.connectors.len();
        let bytes = kms.connectors.iter().map(|c| c.edid.len()).sum::<usize>();
        let timings = kms.connectors.iter().map(|c| c.modes.len()).sum::<usize>()
            + (0..MAX_CRTCS)
                .filter_map(|d| kms.published_at(d))
                .map(|p| p.2.len())
                .sum::<usize>();
        if modes.capacity() < timings
            || edids.capacity() < bytes
            || inventory.capacity() < count
            || vrr.capacity() < count
            || connectors.capacity() < count
        {
            drop(kms);
            modes.try_reserve_exact(timings)?;
            edids.try_reserve_exact(bytes)?;
            inventory.try_reserve_exact(count)?;
            vrr.try_reserve_exact(count)?;
            connectors.try_reserve_exact(count)?;
            continue;
        }
        for (n, c) in kms.connectors.iter().enumerate() {
            let edid = edids.len();
            if c.present && c.edid.len() >= 128 {
                edids.extend_from_slice(&c.edid);
            }
            let start = modes.len();
            if c.lightable() {
                modes.extend_from_slice(&c.modes);
            }
            inventory.push((
                c.kind,
                kms.crtc_of(n),
                edid..edids.len(),
                start..modes.len(),
            ));
            vrr.push(vrr_capable(c));
        }
        break core::array::from_fn(|d| {
            off[d] = kms
                .crtc_at(d)
                .is_some_and(|c| c.shown.is_some() && !c.active);
            kms.published_at(d).map(|(edid, timing, offered)| {
                let start = modes.len();
                modes.extend_from_slice(offered);
                (*edid, *timing, start..modes.len())
            })
        });
    };
    let crtcs = published.each_ref().map(|p| {
        p.as_ref()
            .map(|(edid, timing, offered)| crate::amdgpu_navi48_kms::Sink {
                edid,
                timing,
                offered: &modes[offered.clone()],
            })
    });
    for (index, (kind, crtc, edid, offered)) in inventory.into_iter().enumerate() {
        connectors.push(crate::amdgpu_navi48_kms::RoutedConnector {
            index,
            kind,
            crtc,
            edid: (!edid.is_empty()).then(|| &edids[edid]),
            offered: &modes[offered],
            possible_crtcs: (1 << MAX_CRTCS) - 1,
        });
    }
    if let Some(index) = crate::amdgpu_navi22_cs::drm_card() {
        publish_card(index, &crtcs, &connectors, &vrr, off);
    }
    ACTIVE.store(true, Ordering::Release);
    Ok(())
}

#[cfg(feature = "kernel-test")]
fn apply_card(
    card: &mut Card,
    crtcs: &[Option<crate::amdgpu_navi48_kms::Sink<'_>>],
    connectors: &[crate::amdgpu_navi48_kms::RoutedConnector<'_>],
) {
    apply_card_vrr(card, crtcs, connectors, None)
}
fn apply_card_vrr(
    card: &mut Card,
    crtcs: &[Option<crate::amdgpu_navi48_kms::Sink<'_>>],
    connectors: &[crate::amdgpu_navi48_kms::RoutedConnector<'_>],
    vrr: Option<&[bool]>,
) {
    // Preserve committed blob ids through hotplug/republication. Attaching
    // connector controls must not import DCN401 CRTC/plane capabilities.
    let previous = card.native.clone();
    let previous_planes = card.native_planes.clone();
    crate::amdgpu_navi48_kms::apply_routed_vrr(card, crtcs, connectors, vrr);
    // amdgpu_dm_connector_init_helper: "max bpc" on every non-MST
    // connector (Navi22 publishes no MST ones), Colorspace and
    // HDR_OUTPUT_METADATA on HDMI and DP.
    for (native, connector) in card.native.iter_mut().zip(connectors) {
        let kept = previous.iter().find(|n| n.connector == native.connector);
        if matches!(
            connector.kind,
            ConnectorType::HdmiA | ConnectorType::DisplayPort
        ) {
            native.colorspace = Some(kept.and_then(|n| n.colorspace).unwrap_or(0));
            native.hdr_output_metadata =
                Some(kept.and_then(|n| n.hdr_output_metadata).unwrap_or(0));
        }
        if connector.kind == ConnectorType::HdmiA {
            native.color_format = Some(kept.and_then(|n| n.color_format).unwrap_or_default());
        }
        native.max_bpc = Some(
            kept.and_then(|n| n.max_bpc)
                .unwrap_or_else(crate::amdgpu_navi48_boot::max_bpc),
        );
    }
    // DCN 3.0 publishes CTM, GAMMA_LUT and GAMMA_LUT_SIZE with a
    // 4096-entry DEGAMMA_LUT (`drm_crtc_enable_color_mgmt(crtc, 4096,
    // true, 4096)`), the legacy 256-entry gamma included. Committed
    // values survive republication.
    let crtcs = &crtcs[..crtcs.len().min(crate::amdgpu_navi48_kms::crtc_count())];
    card.crtc_color = (0..crtcs.len())
        .map(|k| {
            let id = crate::amdgpu_navi48_kms::crtc_id(k);
            let mut color = card
                .crtc_color(id)
                .cloned()
                .unwrap_or_else(|| crate::drm::card::CrtcColor::new(id));
            color.degamma_size = 4096;
            color
        })
        .collect();
    card.collect_blobs();
    card.vblank_source = Some(crate::amdgpu_navi22_platform::crtc_vblank);
    card.plane_formats = Some(&PLANE_FORMATS);
    // Share connector/CRTC bookkeeping, not DCN401's plane capabilities:
    // DCN 3.0's planes are built from what this card published before
    // (`previous_planes`), never from the DCN401 set the shared helper
    // just left, whose overlays default to another zpos and whose third
    // overlay sits on the first cursor's id. amdgpu_dm_initialize_drm_device
    // on DCN 3.0: a primary per CRTC (linear 8888 here; GFX12 tiling has
    // no implementation), dc caps' max_slave_planes = 2 shared overlays
    // with the DCN-universal format list, and a cursor plane per CRTC
    // after them. What the display lights of them is its own admission
    // (`amdgpu_native_kms::display_admits_planes`).
    let mut ids = [0; MAX_CRTCS];
    let crtc_ids = &mut ids[..card.crtcs.len()];
    for (id, crtc) in crtc_ids.iter_mut().zip(card.crtcs.iter()) {
        *id = crtc.id;
    }
    card.native_planes = crate::drm_native_planes::dcn30_planes_for(&previous_planes, crtc_ids);
    card.overlay_formats = Some(&crate::amdgpu_navi48_kms::PLANE_FORMATS);
    card.gfx12_modifiers = false;
}

/// Publish one complete RDNA2 display snapshot on the registered card.
pub(crate) fn publish_card(
    index: u32,
    crtcs: &[Option<crate::amdgpu_navi48_kms::Sink<'_>>],
    connectors: &[crate::amdgpu_navi48_kms::RoutedConnector<'_>],
    vrr: &[bool],
    off: [bool; MAX_CRTCS],
) {
    let update = |card: &mut Card| {
        apply_card_vrr(card, crtcs, connectors, Some(vrr));
        for (d, dark) in off.into_iter().enumerate() {
            if dark {
                crate::amdgpu_navi48_kms::set_crtc_active(card, d, false);
            }
        }
    };
    match crate::drm_registry::mode_state(index) {
        Some(state) => update(&mut state.lock()),
        None => {
            // The base amdgpu KMS ABI, as amdgpu_navi48_kms publishes it.
            let mut card = Card::new(
                "amdgpu",
                "AMD GPU",
                crate::amdgpu_info_navi22::drm_version(),
            );
            update(&mut card);
            if !crate::drm_registry::attach_mode_state(index, card) {
                return;
            }
        }
    }
    // As in NARF drivers/gpu/src/amdgpu_navi48_kms.rs::with_card (6d7d1c5d63),
    // notify after unlocking. The DRM helper takes the card lock to compare
    // connector status and EDID and only reports changes to userspace.
    crate::drm_connector_sysfs::hpd_irq_event(index);
}

// ── DRM requests (level-triggered; the monitor converges) ───────────────

fn requested(update: impl FnOnce(&mut Kms) -> bool) -> bool {
    let changed = {
        let mut kms = KMS.lock();
        let ok = update(&mut kms);
        if ok {
            kms.attempted = None;
            kms.attempted_group = None;
        }
        ok
    };
    if changed {
        wake();
    }
    changed
}
/// Record DRM's CRTC on/off request.
pub fn request_display_active(display: u8, active: bool) {
    requested(|k| match k.crtc_at_mut(usize::from(display)) {
        Some(c) => {
            c.active = active;
            true
        }
        None => false,
    });
}
/// The connector index behind a KMS connector id, if it exists.
fn connector_of(kms: &Kms, id: u32) -> Option<usize> {
    crate::amdgpu_navi48_kms::connector_index(id).filter(|&n| n < kms.connectors.len())
}
/// Route the CRTC to connector `connector` (KMS id; None: none). Every
/// board HDMI and DP port can be driven by every CRTC; another CRTC
/// driving that connector loses it. False for an unknown one.
pub fn request_display_route(display: u8, connector: Option<u32>) -> bool {
    let d = usize::from(display);
    if d >= MAX_CRTCS {
        return false;
    }
    requested(|k| {
        let target = match connector {
            Some(id) => match connector_of(k, id) {
                Some(n) => Some(n),
                None => return false,
            },
            None => None,
        };
        if let Some(n) = target {
            for other in (0..MAX_CRTCS).filter(|&o| o != d) {
                if let Some(c) = k.crtc_at_mut(other).filter(|c| c.route == Some(n)) {
                    c.route = None;
                    c.explicit = true;
                    c.requested = None;
                    c.shown = None;
                }
            }
        }
        let Some(c) = k.crtc_at_mut(d) else {
            return false;
        };
        if c.route != target {
            c.requested = None;
            c.shown = None;
        }
        c.route = target;
        c.explicit = true;
        true
    })
}
/// Route connector `connector` to CRTC `display`, or detach it.
pub fn request_connector_crtc(connector: u32, display: Option<u8>) -> bool {
    match display {
        Some(d) => request_display_route(d, Some(connector)),
        None => requested(|k| {
            let Some(n) = connector_of(k, connector) else {
                return false;
            };
            if let Some(c) = k.crtc_of(n).and_then(|d| k.crtc_at_mut(d)) {
                c.route = None;
                c.explicit = true;
            }
            true
        }),
    }
}
/// Whether `mode` is a DCN30-admitted timing of the CRTC's connector (or of
/// `connector`, a KMS id, when the same request routes it there). This is
/// the TEST_ONLY / SETCRTC validation.
pub fn display_offers(display: u8, connector: Option<u32>, mode: &DrmModeModeInfo) -> bool {
    let d = usize::from(display);
    if d >= MAX_CRTCS {
        return false;
    }
    let kms = KMS.lock();
    let target = match connector {
        Some(id) => match connector_of(&kms, id) {
            Some(n) => Some(n),
            None => return false,
        },
        None => None,
    };
    kms.find_mode_at(d, target, mode).is_some()
}
/// Record the mode DRM set (one of the offered timings; None: preferred).
pub fn request_display_mode(display: u8, mode: Option<&DrmModeModeInfo>) -> bool {
    let d = usize::from(display);
    if d >= MAX_CRTCS {
        return false;
    }
    requested(|k| {
        let want = match mode {
            None => None,
            Some(m) => match k.find_mode_at(d, None, m) {
                Some(t) => Some(t),
                None => return false,
            },
        };
        match k.crtc_at_mut(d) {
            Some(c) => {
                c.requested = want;
                true
            }
            None => false,
        }
    })
}
/// Console defaults (on, preferred mode, automatic routing), as
/// drm_fb_helper restores the console on lastclose.
pub fn restore_displays() {
    requested(|k| {
        for d in 0..MAX_CRTCS {
            if let Some(c) = k.crtc_at_mut(d) {
                c.active = true;
                c.requested = None;
                c.explicit = false;
            }
        }
        true
    });
}

/// `DisplayAdmission` of an admitted DML30 plan on `streams` lit pipes, for
/// `amdgpu_navi22_power_policy`. DML30 answers DRAM clock change support;
/// `watermarks` is the HUBBUB half (sets A-D programmed from the plan:
/// `hubbub3_program_watermarks`), which the power-saving path ANDs with its
/// PMFW `TABLE_WATERMARKS` upload. The UCLK floor is what
/// `dcn3_update_clocks` sets for the plan: its state's `dramclk` (the lowest
/// state `dcn30_internal_validate_bw` accepts, `dml30::plan_joint_lowest`)
/// while it supports the DRAM clock change, the top UCLK level while it
/// does not. As in `dcn3_update_clocks`, nothing here bounds FCLK, deep
/// sleep or hub power gating.
pub fn display_admission(
    admitted: &crate::amdgpu_navi22_modeset::Admitted,
    streams: u8,
) -> DisplayAdmission {
    use crate::amdgpu_dml30::DramClockChange;
    let supported = admitted.plan.dram_clock_change != DramClockChange::Unsupported;
    let khz = if supported {
        admitted.plan.dramclk_khz
    } else {
        admitted.states.max_memclk_khz()
    };
    DisplayAdmission {
        active_streams: streams,
        dram_clock_change: streams != 0 && supported,
        watermarks: streams != 0,
        // khz_to_mhz_ceil, as dcn3_update_clocks sends it.
        min_uclk_mhz: u16::try_from(khz.div_ceil(1000)).unwrap_or(u16::MAX),
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi22_kms_tests.rs"]
mod tests;

#[path = "amdgpu_navi22_output.rs"]
mod output;
pub use output::{
    connector_color_supported, output_formats_supported, request_connector_color,
    request_connector_max_bpc,
};

/// Retain the CRTC's VRR request; unsupported modes/sinks stay fixed-rate.
pub fn request_vrr_enabled(display: u8, enabled: bool) {
    requested(|kms| {
        let Some(c) = kms.crtc_at_mut(usize::from(display)) else {
            return false;
        };
        if c.vrr_enabled == enabled {
            return false;
        }
        c.vrr_enabled = enabled;
        true
    });
}

/// Record DRM's CRTC color commit for `display`: the committed blobs as
/// the DCN30 program (None for bypass), for the display monitor to
/// converge onto the running stream.
pub fn request_crtc_color(display: u8, request: crate::amdgpu_native_kms::CrtcColorRequest) {
    let program = color_program(&request).map(Arc::new);
    requested(|kms| {
        let Some(c) = kms.crtc_at_mut(usize::from(display)) else {
            return false;
        };
        if crate::amdgpu_dcn30_color::same_program(&c.color, &program) {
            return false;
        }
        c.color = program;
        true
    });
}

/// amdgpu_dm_update_crtc_color_mgmt and amdgpu_dm_update_plane_color_mgmt
/// for a CRTC whose plane has no color of its own, on DCN 3.0:
/// - a non-linear 4096-entry DEGAMMA_LUT is the plane's in_transfer_func
///   (map_crtc_degamma_to_dc_plane's cm_has_degamma), a linear one like
///   none bypasses the GAMCOR;
/// - a 256-entry GAMMA_LUT is legacy gamma (__set_legacy_tf: sRGB-based
///   regamma) whose input the PRE_DEGAM sRGB ROM linearizes
///   (cm_is_degamma_srgb) when no explicit degamma replaces it;
/// - a 4096-entry one that is not linear (__is_lut_linear) becomes the
///   distributed-points regamma of amdgpu_dm_set_atomic_regamma; a linear
///   one, like none, bypasses the OGAM;
/// - a CTM is the stream's gamut remap (__drm_ctm_to_dc_matrix).
///
/// None when everything is bypass.
fn color_program(request: &crate::amdgpu_native_kms::CrtcColorRequest) -> Option<ColorProgram> {
    let program = ColorProgram::from_crtc(
        request.ctm.as_deref(),
        request.degamma_lut.as_deref(),
        request.gamma_lut.as_deref(),
    )?;
    (program != ColorProgram::default()).then_some(program)
}
