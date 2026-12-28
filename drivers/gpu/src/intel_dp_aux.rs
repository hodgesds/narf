// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! i915's DP AUX channels as DRM DP AUX channels, display 14 and later:
//! one per DDI with an AUX channel, named as `intel_dp_aux_init` names it
//! ("AUX <ch>/<encoder>": "AUX A/DDI A/PHY A", "AUX B/DDI B/PHY B",
//! "AUX USBC<n>/DDI TC<n>/PHY TC<n>"), with its I2C-over-AUX adapter (what
//! ddcutil reaches DP, eDP and USB-C monitors through) and its
//! `/dev/drm_dp_aux<N>` node ([`crate::drm_dp_helper::register`]). The eDP
//! connector's `ddc` is AUX A's adapter, as `intel_dp_init_connector`
//! passes `&intel_dp->aux.ddc` to `drm_connector_init_with_ddc`.
//!
//! The transfer is `intel_dp_aux_transfer` / `intel_dp_aux_xfer`
//! ([`IntelAux::transfer_msg`]): the reply nibble comes back as
//! `msg->reply`, so [`crate::drm_dp_helper`] applies the DP retry rules.
//! Around it, as `intel_dp_aux_xfer` does:
//! - The KMS owner's mutex ([`Display::aux_conversation`]) for each AUX
//!   transaction, never across a sleep longer than one transaction (at most
//!   tens of ms with the hardware's retries): the panel's link training, PSR
//!   and PPS sequencing and every external route change (TC connect, PHY
//!   ownership, AUX power) run under it, as `intel_pps_lock` and
//!   `intel_digital_port_lock` (`intel_tc_port_lock` on Type-C) keep them
//!   apart from a transfer. The function is resumed and in D0, and
//!   `DC_off` (the AUX power domain) is held. A route that goes or changes
//!   between the transactions of one I2C transfer or DPCD access ends it.
//! - The AUX exclusion every other NARF AUX user try-locks (the eDP
//!   backlight owner, PSR, link training, HDCP), taken with a sleeping wait
//!   for each AUX transaction ([`AuxExclusion`]).
//! - eDP: VDD (`intel_pps_vdd_on_unlocked`) when the panel has no power.
//!   Each step runs under the owner without sleeping; every wait (the rest
//!   of the power-cycle delay since `panel_power_off_time`, the
//!   sequencer's idle cycle in 10 ms polls for at most 5 s, the power-up
//!   delay after `EDP_FORCE_VDD`) releases it, and the next step re-checks
//!   the panel. The force drops `5 * panel_power_cycle_delay` after the
//!   last transfer (`edp_panel_vdd_schedule_off`), under the owner for the
//!   drop only, which stamps `panel_power_off_time`; system suspend drops
//!   it at once (`intel_pps_vdd_off_sync`). A KMS session on the dark panel
//!   waits out the power-up delay and the power-cycle delay a drop started
//!   before it keeps the owner ([`panel_settle_ns`]). AUX A's power request
//!   is raised first when it is down (`xelpdp_aux_power_well_enable`).
//! - External ports (DDI B and Type-C): the live DP SST or MST route NARF
//!   holds on the port, which owns its TC connection, PHY and AUX power. A
//!   port without one is disconnected for this channel: `-ENXIO`, as
//!   `intel_dp_aux_xfer` aborts on a disconnected port (DP 1.4a link CTS
//!   4.2.1.5).
//!
//! The DPCD probe read is off: `intel_dp_needs_dpcd_probe` is false for
//! eDP, and for a detected external sink without the EDID quirk.
//!
//! LINUX-GAP:
//! - Display 9, 11 and 12 (ADL-P and RPL included) and the discrete Arc
//!   displays (DG2, BMG) get no channel. Their AUX users run synchronously
//!   under the controller spinlock or the Gen12 DP session spinlock, and no
//!   sleeping owner covers their PPS, port and TC state; a channel there
//!   would race them.
//! - A display without a KMS owner (no console scanout) gets no channel.
//! - A connected external sink NARF declined to drive gets `-ENXIO`: NARF
//!   holds no TC connection or AUX power for it.
//! - The KMS owner and the AUX exclusion are held per AUX transaction, not
//!   across a whole I2C transfer or DPCD access: link training, PSR, the
//!   eDP backlight owner and HDCP may put a native transaction between two
//!   I2C-over-AUX messages, which `hw_mutex` keeps out in Linux.
//! - VDD is forced only while the panel has no power; Linux forces it for
//!   every eDP transfer.
//! - AUX A's power request stays raised once raised, as the KMS panel path
//!   leaves it; Linux drops the power well with its last reference.
//! - KMS's own panel power-off stamps no `panel_power_off_time`: the
//!   sequencer times that cycle (`PP_CYCLE_DELAY_ACTIVE`), which the VDD
//!   path polls. The system-resume relight runs outside KMS sessions and
//!   does not wait for the power-cycle delay a suspend-time VDD drop
//!   started.
//! - No `cpu_latency_qos` request around a transfer.
//! - The `DRM_EDID_QUIRK_DP_DPCD_PROBE` quirk and the TBT long-HPD DPCD
//!   probe are not applied.
//! - The VBT's AUX channel override (`intel_bios_dp_aux_ch`) is not read:
//!   each port takes its default channel.
//! - The adapters and devices are parented to the GPU's PCI function, not
//!   to the connector device (`aux->dev = connector->kdev`); external DP
//!   ports have no DRM connector on these cards, so only the eDP
//!   connector gets a `ddc` link.
//!
//! Ref: drivers/gpu/drm/i915/display/intel_dp_aux.c (`aux_ch_name`,
//! `intel_dp_aux_xfer`, `intel_dp_aux_transfer`, `intel_dp_aux_init`),
//! intel_ddi.c (`intel_ddi_encoder_name`), intel_pps.c
//! (`intel_pps_vdd_on_unlocked`, `wait_panel_power_cycle`,
//! `wait_panel_status`, `intel_pps_vdd_off_sync_unlocked`,
//! `edp_panel_vdd_schedule_off`), intel_display_power_well.c
//! (`xelpdp_aux_power_well_enable`), intel_dp.c
//! (`intel_dp_init_connector`, `intel_dp_needs_dpcd_probe`).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{compiler_fence, AtomicBool, AtomicU64, Ordering};

use async_trait::async_trait;
use narf_drivers_i2c::xfer::errno::{EBUSY, EIO, ENODEV, ENXIO};
use narf_filesystem::FsError;
use narf_lib::sync::SharedRegistryLock;

use crate::drm_dp_helper::{AuxMsg, DpAux, DpAuxBus, DpAuxTransfer};
use crate::intel_gpu_aux::{
    AuxExclusion, IntelAux, MmioWindow, XELPDP_AUX_CH_CTL_POWER_REQUEST,
    XELPDP_AUX_CH_CTL_POWER_STATUS,
};
use crate::intel_gpu_edp::{PanelDelays, PP_CONTROL, PP_CONTROL_LOCK, PP_STATUS};
use crate::intel_gpu_kms::{AuxConversation, Display, Physical};
use crate::intel_gpu_xe2lpd::DisplayIp;
use crate::intel_gpu_xelpg::XeLpgPort;
use crate::intel_gpu_xelpg_external::{ExternalDisplayProfile, MtlPortPolicy};

/// The eDP connector of an integrated Intel card (`intel_gpu` probe).
const EDP_CONNECTOR: u32 = 3;

// PP_STATUS / PP_CONTROL bits (intel_pps_regs.h).
const PP_ON: u32 = 1 << 31;
const PP_SEQUENCE_MASK: u32 = 0x3 << 28;
const PP_CYCLE_DELAY_ACTIVE: u32 = 1 << 27;
const PP_SEQUENCE_STATE_MASK: u32 = 0xf;
const EDP_FORCE_VDD: u32 = 1 << 3;
const PANEL_POWER_ON: u32 = 1 << 0;
/// intel_pps.c `IDLE_CYCLE_MASK` / `IDLE_CYCLE_VALUE`: off-idle, no
/// sequence, the cycle delay over.
const IDLE_CYCLE_MASK: u32 =
    PP_ON | PP_SEQUENCE_MASK | PP_CYCLE_DELAY_ACTIVE | PP_SEQUENCE_STATE_MASK;
const IDLE_CYCLE_VALUE: u32 = 0;
/// `wait_panel_status`: `poll_timeout_us(.., 10 * 1000, 5000 * 1000, true)`.
const PANEL_STATUS_POLL_MS: u64 = 10;
const PANEL_STATUS_TIMEOUT_MS: u64 = 5000;
const AUX_CTL_SEND_BUSY: u32 = 1 << 31;

/// The display's register view for AUX and PPS
/// ([`crate::intel_gpu_kms::AuxConversation::view`]).
pub(crate) enum AuxView<'a> {
    /// Display 14: the raw window.
    Xelpdp(&'a Physical),
    /// Display 20: DDI A/B's PHY and AUX in PICA, Wa_15015404425.
    Xe2Lpd(crate::intel_gpu_xe2lpd::PicaFlushed<'a, Physical>),
    /// Display 30 (Panther and Wildcat Lake).
    Xe3Lpd(crate::intel_gpu_xe3lpd::View<'a, Physical>),
    /// Display 35 (Nova Lake-S): the LT-PHY view.
    Xe3pLpd(crate::intel_gpu_xe3plpd::View<'a, Physical>),
}

impl AuxView<'_> {
    /// The view as a register window.
    pub(crate) fn window(&self) -> &(dyn MmioWindow + Sync + '_) {
        match self {
            Self::Xelpdp(io) => *io,
            Self::Xe2Lpd(view) => view,
            Self::Xe3Lpd(view) => view,
            Self::Xe3pLpd(view) => view,
        }
    }
}

/// `"AUX " aux_ch_name "/" intel_ddi_encoder_name` on display 14+ for
/// `port`'s default AUX channel (`default_aux_ch`: the port's own; PORT_TC1
/// is AUX_CH_USBC1).
pub(crate) const fn aux_name(port: XeLpgPort) -> &'static str {
    match port {
        XeLpgPort::A => "AUX A/DDI A/PHY A",
        XeLpgPort::B => "AUX B/DDI B/PHY B",
        XeLpgPort::Tc1 => "AUX USBC1/DDI TC1/PHY TC1",
        XeLpgPort::Tc2 => "AUX USBC2/DDI TC2/PHY TC2",
        XeLpgPort::Tc3 => "AUX USBC3/DDI TC3/PHY TC3",
        XeLpgPort::Tc4 => "AUX USBC4/DDI TC4/PHY TC4",
    }
}

const fn key_suffix(port: XeLpgPort) -> &'static str {
    match port {
        XeLpgPort::A => "a",
        XeLpgPort::B => "b",
        XeLpgPort::Tc1 => "tc1",
        XeLpgPort::Tc2 => "tc2",
        XeLpgPort::Tc3 => "tc3",
        XeLpgPort::Tc4 => "tc4",
    }
}

/// The ports that get a channel on display `ip`, in port order: DDI A when
/// it drives the internal panel, then every external port the display
/// drives (`ExternalDisplayProfile::admits_port`) that `policy` declares
/// DisplayPort (Linux creates a DP encoder, and so its AUX channel, only
/// for a port the VBT declares DP).
pub(crate) fn channel_ports(
    ip: DisplayIp,
    internal_panel: bool,
    policy: Option<MtlPortPolicy>,
) -> Vec<XeLpgPort> {
    let profile = ExternalDisplayProfile::for_ip(ip);
    let mut ports = Vec::new();
    if internal_panel {
        ports.push(XeLpgPort::A);
    }
    for port in [
        XeLpgPort::B,
        XeLpgPort::Tc1,
        XeLpgPort::Tc2,
        XeLpgPort::Tc3,
        XeLpgPort::Tc4,
    ] {
        if profile.admits_port(port) && policy.is_some_and(|p| p.decl(port).dp) {
            ports.push(port);
        }
    }
    ports
}

// ── Owner ────────────────────────────────────────────────────────────

/// What a channel's conversations go through.
#[async_trait]
pub(crate) trait AuxOwner: Send + Sync + core::fmt::Debug + 'static {
    /// Open one conversation on `port`'s channel (an I2C transfer or a
    /// DPCD access, as Linux holds `hw_mutex`).
    async fn open(&self, port: XeLpgPort) -> Result<Box<dyn DpAuxTransfer + '_>, i32>;
}

/// One DDI's AUX channel (`intel_dp->aux`).
#[derive(Debug)]
pub(crate) struct IntelAuxBus<O: AuxOwner> {
    owner: Arc<O>,
    port: XeLpgPort,
}

impl<O: AuxOwner> IntelAuxBus<O> {
    pub(crate) fn new(owner: Arc<O>, port: XeLpgPort) -> Self {
        Self { owner, port }
    }
}

#[async_trait]
impl<O: AuxOwner> DpAuxBus for IntelAuxBus<O> {
    async fn lock(&self) -> Result<Box<dyn DpAuxTransfer + '_>, i32> {
        self.owner.open(self.port).await
    }
}

/// The production owner: the display's KMS owner.
#[derive(Debug)]
struct KmsOwner {
    display: narf_lib::tcb_arena::TcbArc<Display>,
}

fn owner_errno(e: FsError) -> i32 {
    match e {
        FsError::NoDevice => ENODEV,
        FsError::Busy => EBUSY,
        _ => EIO,
    }
}

#[async_trait]
impl AuxOwner for KmsOwner {
    async fn open(&self, port: XeLpgPort) -> Result<Box<dyn DpAuxTransfer + '_>, i32> {
        Ok(Box::new(Conversation {
            display: &self.display,
            port,
            route: None,
            vdd_poll: None,
        }))
    }
}

/// A conversation on one channel. It holds no lock between transactions:
/// each AUX transaction takes the KMS owner for itself.
struct Conversation<'a> {
    display: &'a narf_lib::tcb_arena::TcbArc<Display>,
    port: XeLpgPort,
    /// The route the first transaction found: the channel's AUX block base
    /// and Thunderbolt IO selection, `None` for an external port without a
    /// live DP route.
    route: Option<Option<(u64, bool)>>,
    /// When this conversation began waiting for the sequencer's idle cycle.
    vdd_poll: Option<u64>,
}

impl Conversation<'_> {
    /// The channel's AUX block for this transaction. A route that went or
    /// changed since the conversation's first transaction ends it.
    fn route(&mut self) -> Result<(u64, bool), i32> {
        let now = if self.port == XeLpgPort::A {
            Some((XeLpgPort::A.aux_base(), false))
        } else {
            crate::intel_gpu_xelpg_external::dp_route_aux(self.port).map_err(|()| EBUSY)?
        };
        if *self.route.get_or_insert(now) != now {
            return Err(ENXIO);
        }
        // DP 1.4a link CTS 4.2.1.5: abort on a disconnected port.
        now.ok_or(ENXIO)
    }

    /// One step of `intel_pps_vdd_on_unlocked`, under the owner and never
    /// sleeping: `Ok(None)` when the transfer may run, `Ok(Some(t))` when
    /// the owner must be released until monotonic time `t` and the step
    /// taken again.
    fn edp_vdd_step(&mut self, owner: &AuxConversation<'_>) -> Result<Option<u64>, i32> {
        let view = owner.view();
        let io = view.window();
        let delays = crate::intel_gpu_edp::panel_delays();
        let now = narf_time::monotonic_ns();
        match vdd_step(io, delays, now, PpsTimes::load(), &mut self.vdd_poll)? {
            VddStep::Ready => return Ok(None),
            VddStep::Wait(until) => return Ok(Some(until)),
            VddStep::Force => {}
        }
        // pps.vdd_wakeref: the AUX power domain and the display wakeref.
        let power = if VDD.lock().is_some() {
            None
        } else {
            Some(
                crate::intel_gpu_dc_states::acquire_for_bar(
                    &self.display.bar(),
                    crate::intel_gpu_dc_states::DcUser::Aux,
                )
                .map_err(|_| EBUSY)?,
            )
        };
        let dark = vdd_force(io)?;
        self.vdd_poll = None;
        let now = narf_time::monotonic_ns();
        // "If the panel wasn't on, delay before accessing aux channel": the
        // power-up delay, which KMS sessions on the dark panel wait out too.
        let settle = dark.then(|| now.saturating_add(pps_ms(delays.t1_t3) * 1_000_000));
        VDD_SETTLE_UNTIL.store(settle.unwrap_or(0), Ordering::Release);
        let spawn = {
            let mut vdd = VDD.lock();
            if vdd.is_none() {
                *vdd = power.map(|power| Vdd {
                    _power: power,
                    off_at: now.saturating_add(vdd_off_delay_ns()),
                });
            }
            vdd.is_some() && !VDD_WORKER.swap(true, Ordering::AcqRel)
        };
        if spawn {
            // DRIVER_2: eDP VDD-off timing on this display's AUX
            // owner; scalar deadline state only.
            narf_scheduler::spawn_in_domain(
                vdd_off_worker(self.display.clone()),
                narf_lib::id::DomainId::DRIVER_2,
            );
        }
        Ok(settle)
    }
}

async fn sleep_until(until: u64) {
    let now = narf_time::monotonic_ns();
    if until > now {
        narf_time::sleep(core::time::Duration::from_nanos(until - now)).await;
    }
}

#[async_trait]
impl DpAuxTransfer for Conversation<'_> {
    /// `intel_dp_aux_transfer` over `intel_dp_aux_xfer`, the KMS owner held
    /// for this one transaction.
    async fn transfer(&mut self, msg: &mut AuxMsg<'_>) -> Result<usize, i32> {
        let display = self.display;
        let edp = self.port == XeLpgPort::A;
        loop {
            let owner = display.aux_conversation().await.map_err(owner_errno)?;
            let (base, tbt_io) = self.route()?;
            if edp {
                if let Some(until) = self.edp_vdd_step(&owner)? {
                    drop(owner);
                    sleep_until(until).await;
                    continue;
                }
            }
            let held = AuxExclusion::lock().await;
            let view = owner.view();
            let io = view.window();
            let result = if edp {
                aux_power_on(io, XeLpgPort::A).await
            } else {
                Ok(())
            };
            let result = match result {
                Ok(()) => {
                    IntelAux::xelpdp(io, base, tbt_io)
                        .transfer_msg(&held, msg)
                        .await
                }
                Err(e) => Err(e),
            };
            drop(held);
            if edp {
                // intel_pps_vdd_off_unlocked(false): the delayed VDD off.
                vdd_rearm();
            }
            return result;
        }
    }
}

// ── eDP VDD ──────────────────────────────────────────────────────────

/// A VDD force this module holds on the panel (`pps.vdd_wakeref`).
struct Vdd {
    /// The AUX power domain (`DC_off`) and the display wakeref.
    _power: crate::intel_gpu_dc_states::DcRef,
    /// When the delayed off may run (`panel_vdd_work`'s expiry).
    off_at: u64,
}

static VDD: SharedRegistryLock<Option<Vdd>> = SharedRegistryLock::new(None);
/// The delayed-off worker is running.
static VDD_WORKER: AtomicBool = AtomicBool::new(false);
/// `pps.panel_power_off_time`: the last VDD drop that left the panel
/// without power, in monotonic ns (0: none).
static PANEL_POWER_OFF_AT: AtomicU64 = AtomicU64::new(0);
/// The end of the power-up delay after a VDD force on a panel without
/// power, in monotonic ns (0: none).
static VDD_SETTLE_UNTIL: AtomicU64 = AtomicU64::new(0);

/// The panel's PPS timing this module keeps (the `struct intel_pps` times
/// its VDD path reads; `last_power_on` and `last_backlight_off` time T8 and
/// T9, which only the KMS backlight paths sequence).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PpsTimes {
    /// `panel_power_off_time` (0: none).
    panel_power_off: u64,
    /// The VDD power-up delay's end (0: none).
    vdd_settle: u64,
}

impl PpsTimes {
    fn load() -> Self {
        Self {
            panel_power_off: PANEL_POWER_OFF_AT.load(Ordering::Acquire),
            vdd_settle: VDD_SETTLE_UNTIL.load(Ordering::Acquire),
        }
    }

    /// `wait_panel_power_cycle`'s software half: when the power-cycle delay
    /// since `panel_power_off_time` ends.
    fn power_cycle_ready(self, delays: PanelDelays) -> u64 {
        if self.panel_power_off == 0 {
            return 0;
        }
        self.panel_power_off
            .saturating_add(pps_ms(delays.t11_t12) * 1_000_000)
    }

    /// When a power sequence or AUX access on the dark panel may start.
    fn settled_at(self, delays: PanelDelays) -> u64 {
        self.vdd_settle.max(self.power_cycle_ready(delays))
    }
}

/// How long a KMS session on the dark panel must wait, owner released,
/// before it may power the panel or reach its AUX: inside this module's VDD
/// power-up delay, or inside the power-cycle delay its VDD drop started
/// (`wait_panel_power_cycle`, whoever powers the panel next).
pub(crate) fn panel_settle_ns() -> Option<u64> {
    let until = PpsTimes::load().settled_at(crate::intel_gpu_edp::panel_delays());
    let now = narf_time::monotonic_ns();
    (until > now).then(|| until - now)
}

/// `pps_units_to_msecs`: 100 µs units to ms, rounded up.
const fn pps_ms(units: u16) -> u64 {
    (units as u64).div_ceil(10)
}

/// `edp_panel_vdd_schedule_off`'s delay: `5 * panel_power_cycle_delay`.
fn vdd_off_delay_ns() -> u64 {
    5 * pps_ms(crate::intel_gpu_edp::panel_delays().t11_t12) * 1_000_000
}

fn vdd_rearm() {
    if let Some(vdd) = VDD.lock().as_mut() {
        vdd.off_at = narf_time::monotonic_ns().saturating_add(vdd_off_delay_ns());
    }
}

/// The next step of the VDD sequence for an eDP transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VddStep {
    /// The panel has power or VDD is forced and settled: transfer.
    Ready,
    /// Release the owner and sleep until this monotonic time.
    Wait(u64),
    /// Force VDD now.
    Force,
}

/// `intel_pps_vdd_on_unlocked` up to the force, as one non-sleeping step
/// at `now`. A forced VDD inside its power-up delay waits for its end; a
/// panel with power or a settled force is ready; otherwise
/// `wait_panel_power_cycle` runs as waits: the rest of the power-cycle
/// delay since `panel_power_off_time`, then the sequencer's idle cycle
/// (`wait_panel_status`: 10 ms polls from `poll`'s start; after 5 s Linux
/// logs the timeout and forces anyway, and so does this).
fn vdd_step<M: MmioWindow + ?Sized>(
    io: &M,
    delays: PanelDelays,
    now: u64,
    times: PpsTimes,
    poll: &mut Option<u64>,
) -> Result<VddStep, i32> {
    if times.vdd_settle > now {
        return Ok(VddStep::Wait(times.vdd_settle));
    }
    let status = io.read32(PP_STATUS);
    let control = io.read32(PP_CONTROL);
    if status == u32::MAX || control == u32::MAX {
        return Err(EIO);
    }
    if status & PP_ON != 0 || control & EDP_FORCE_VDD != 0 {
        return Ok(VddStep::Ready);
    }
    let ready = times.power_cycle_ready(delays);
    if ready > now {
        return Ok(VddStep::Wait(ready));
    }
    if status & IDLE_CYCLE_MASK != IDLE_CYCLE_VALUE {
        let start = *poll.get_or_insert(now);
        if now.saturating_sub(start) < PANEL_STATUS_TIMEOUT_MS * 1_000_000 {
            return Ok(VddStep::Wait(
                now.saturating_add(PANEL_STATUS_POLL_MS * 1_000_000),
            ));
        }
    }
    Ok(VddStep::Force)
}

/// `intel_pps_vdd_on_unlocked`'s write: `EDP_FORCE_VDD` on, posted.
/// `Ok(true)` while the panel still has no power (the power-up delay is
/// owed before the AUX channel).
fn vdd_force<M: MmioWindow + ?Sized>(io: &M) -> Result<bool, i32> {
    let _pps = PP_CONTROL_LOCK.lock();
    let control = io.read32(PP_CONTROL);
    if control == u32::MAX {
        return Err(EIO);
    }
    io.write32(PP_CONTROL, control | EDP_FORCE_VDD);
    compiler_fence(Ordering::SeqCst);
    let _ = io.read32(PP_CONTROL);
    let status = io.read32(PP_STATUS);
    if status == u32::MAX {
        return Err(EIO);
    }
    Ok(status & PP_ON == 0)
}

/// `intel_pps_vdd_off_sync_unlocked`'s register half: clear
/// `EDP_FORCE_VDD`. `Some(true)` when it went with the panel off (the
/// power-cycle delay starts), `None` when VDD was not forced.
fn vdd_unforce<M: MmioWindow + ?Sized>(io: &M) -> Option<bool> {
    let _pps = PP_CONTROL_LOCK.lock();
    let control = io.read32(PP_CONTROL);
    if control == u32::MAX || control & EDP_FORCE_VDD == 0 {
        return None;
    }
    let control = control & !EDP_FORCE_VDD;
    io.write32(PP_CONTROL, control);
    compiler_fence(Ordering::SeqCst);
    let _ = io.read32(PP_CONTROL);
    Some(control & PANEL_POWER_ON == 0)
}

/// `intel_pps_vdd_off_sync`: drop a VDD force this module holds, under
/// the KMS owner, stamping `panel_power_off_time` when the panel is left
/// without power. Never sleeps: whoever powers the panel next waits out the
/// power-cycle delay ([`panel_settle_ns`]).
pub(crate) fn edp_vdd_off_sync(view: &AuxView<'_>) {
    let Some(vdd) = VDD.lock().take() else {
        return;
    };
    VDD_SETTLE_UNTIL.store(0, Ordering::Release);
    if vdd_unforce(view.window()) == Some(true) {
        PANEL_POWER_OFF_AT.store(narf_time::monotonic_ns().max(1), Ordering::Release);
    }
    drop(vdd);
}

/// Forget a force whose delayed off is due at `now`, without a register
/// access: the owner was refused. A force that is not due is a newer one, of
/// a transfer on another CPU that found the owner back (a resume); its own
/// delay runs.
fn vdd_forget_due(now: u64) {
    let gone = VDD.lock().take_if(|vdd| vdd.off_at <= now);
    drop(gone);
}

/// `edp_panel_vdd_work`: once no transfer has re-armed it for
/// `5 * panel_power_cycle_delay`, drop the VDD force under the KMS owner,
/// taken only for the drop.
async fn vdd_off_worker(display: narf_lib::tcb_arena::TcbArc<Display>) {
    loop {
        let off_at = {
            let vdd = VDD.lock();
            match vdd.as_ref() {
                Some(vdd) => vdd.off_at,
                None => {
                    VDD_WORKER.store(false, Ordering::Release);
                    return;
                }
            }
        };
        if off_at > narf_time::monotonic_ns() {
            sleep_until(off_at).await;
            continue;
        }
        let owner = match display.aux_conversation().await {
            Ok(owner) => owner,
            Err(FsError::Busy) => {
                vdd_rearm();
                continue;
            }
            Err(_) => {
                // Suspended (the quiesce dropped it), failed or lost to a
                // GT reset: nothing left to drive.
                vdd_forget_due(narf_time::monotonic_ns());
                continue;
            }
        };
        // A transfer may have re-armed it while the owner was awaited.
        if VDD
            .lock()
            .as_ref()
            .is_some_and(|vdd| vdd.off_at > narf_time::monotonic_ns())
        {
            continue;
        }
        edp_vdd_off_sync(&owner.view());
    }
}

/// `xelpdp_aux_power_well_enable` for `port` when its request is down:
/// raise it, then wait for the channel (`POWER_STATUS` for up to 2 ms on
/// the LT PHY, where a timeout is only warned about; otherwise a fixed
/// 600 µs).
async fn aux_power_on<M: MmioWindow + ?Sized>(io: &M, port: XeLpgPort) -> Result<(), i32> {
    let reg = port.aux_ctl();
    let control = io.read32(reg);
    if control == u32::MAX {
        return Err(EIO);
    }
    if control & XELPDP_AUX_CH_CTL_POWER_REQUEST != 0 {
        return Ok(());
    }
    if control & AUX_CTL_SEND_BUSY != 0 {
        return Err(EBUSY);
    }
    io.write32(reg, control | XELPDP_AUX_CH_CTL_POWER_REQUEST);
    compiler_fence(Ordering::SeqCst);
    if io.has_lt_phy() {
        let end = narf_time::monotonic_ns().saturating_add(2_000_000);
        loop {
            let expired = narf_time::monotonic_ns() > end;
            let status = io.read32(reg);
            if status == u32::MAX {
                return Err(EIO);
            }
            if status & XELPDP_AUX_CH_CTL_POWER_STATUS != 0 || expired {
                break;
            }
            narf_time::usleep_range(10, 20).await;
        }
    } else {
        narf_time::usleep_range(600, 1200).await;
    }
    Ok(())
}

// ── Registration ─────────────────────────────────────────────────────

/// The card's eDP connector is the integrated panel's.
fn edp_connector(card_index: u32) -> bool {
    crate::drm_registry::mode_state(card_index).is_some_and(|card| {
        card.lock().connectors.iter().any(|c| {
            c.id == EDP_CONNECTOR && c.connector_type == crate::drm::card::ConnectorType::Edp
        })
    })
}

/// `intel_dp_aux_init` + `drm_dp_aux_register` for `ports` through
/// `owner`, as card `card`'s channels below `parent`, and the eDP
/// connector of DRM card `card_index` linked to AUX A's adapter when
/// `edp`. Returns how many registered.
pub(crate) fn install_with<O: AuxOwner>(
    card: u64,
    card_index: u32,
    ports: &[XeLpgPort],
    owner: Arc<O>,
    parent: Option<String>,
    edp: bool,
) -> usize {
    let mut registered = 0;
    for &port in ports {
        let bus = Arc::new(IntelAuxBus::new(owner.clone(), port));
        let aux = Arc::new(DpAux::new(String::from(aux_name(port)), bus, false));
        let key = format!("i915-aux-{card:x}-{}", key_suffix(port));
        let Some(adapter) = crate::drm_dp_helper::register(card, key, aux, parent.clone()) else {
            continue;
        };
        registered += 1;
        if port == XeLpgPort::A && edp {
            crate::drm_i2c::set_connector_ddc(card_index, EDP_CONNECTOR, adapter);
        }
    }
    registered
}

/// The AUX channels of DRM card `card_index`'s display-14+ KMS owner
/// (the `intel_gpu` probe, after the owner is installed). Reads only
/// recorded state.
pub(crate) fn install(card_index: u32, device: &narf_bus::BusDevice) -> usize {
    let Some(display) = crate::intel_gpu_kms::display(card_index) else {
        return 0;
    };
    let Some(ip) = display.integrated_display_ip() else {
        return 0;
    };
    let ports = channel_ports(
        ip,
        display.internal_panel(),
        crate::intel_gpu_xelpg_external::installed_mtl_port_policy(),
    );
    let card = display.bar().phys.raw();
    install_with(
        card,
        card_index,
        &ports,
        Arc::new(KmsOwner { display }),
        crate::drm_i2c::pci_parent(device),
        edp_connector(card_index),
    )
}

#[cfg(feature = "kernel-test")]
#[path = "intel_dp_aux_tests.rs"]
mod tests;
