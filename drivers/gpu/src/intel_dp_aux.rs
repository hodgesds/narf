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
//! - The KMS owner's mutex ([`Display::aux_conversation`]) for the whole
//!   I2C transfer or DPCD access: the panel's link training, PSR and PPS
//!   sequencing and every external route change (TC connect, PHY
//!   ownership, AUX power) run under it, as `intel_pps_lock` and
//!   `intel_digital_port_lock` (`intel_tc_port_lock` on Type-C) keep them
//!   apart from a transfer. The function is resumed and in D0, and
//!   `DC_off` (the AUX power domain) is held.
//! - The AUX exclusion every other NARF AUX user try-locks (the eDP
//!   backlight owner, PSR, link training, HDCP), taken with a sleeping wait
//!   for each AUX transaction ([`AuxExclusion`]).
//! - eDP: VDD (`intel_pps_vdd_on_unlocked`) when the panel has no power:
//!   the power-cycle delay, `EDP_FORCE_VDD`, then the power-up delay, all
//!   sleeping. The force drops `5 * panel_power_cycle_delay` after the last
//!   transfer (`edp_panel_vdd_schedule_off`) under the same owner, which
//!   then keeps the panel's power-cycle delay before anything may power it
//!   again; system suspend drops it at once (`intel_pps_vdd_off_sync`).
//!   AUX A's power request is raised first when it is down
//!   (`xelpdp_aux_power_well_enable`).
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
//! - The AUX exclusion is held per AUX transaction, not across a whole I2C
//!   transfer: the eDP backlight owner and HDCP may put a native
//!   transaction between two I2C-over-AUX messages, which `hw_mutex` keeps
//!   out in Linux (KMS's own users cannot: they need the owner's mutex).
//! - VDD is forced only while the panel has no power; Linux forces it for
//!   every eDP transfer.
//! - AUX A's power request stays raised once raised, as the KMS panel path
//!   leaves it; Linux drops the power well with its last reference.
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
use narf_lib::sync::IrqSafeSpinLock;

use crate::drm_dp_helper::{AuxMsg, DpAux, DpAuxBus, DpAuxTransfer};
use crate::intel_gpu_aux::{
    AuxExclusion, IntelAux, MmioWindow, XELPDP_AUX_CH_CTL_POWER_REQUEST,
    XELPDP_AUX_CH_CTL_POWER_STATUS,
};
use crate::intel_gpu_edp::{PanelDelays, PP_CONTROL, PP_STATUS};
use crate::intel_gpu_kms::{Display, Physical};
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
    display: Arc<Display>,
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
        let conversation = self.display.aux_conversation().await.map_err(owner_errno)?;
        let route = if port == XeLpgPort::A {
            Some((XeLpgPort::A.aux_base(), false))
        } else {
            crate::intel_gpu_xelpg_external::dp_route_aux(port).map_err(|()| EBUSY)?
        };
        Ok(Box::new(Conversation {
            display: &self.display,
            conversation,
            port,
            route,
        }))
    }
}

/// A conversation on one channel, the KMS owner held.
struct Conversation<'a> {
    display: &'a Arc<Display>,
    conversation: crate::intel_gpu_kms::AuxConversation<'a>,
    port: XeLpgPort,
    /// The channel's AUX block base and Thunderbolt IO selection; `None`
    /// for an external port without a live DP route.
    route: Option<(u64, bool)>,
}

impl Conversation<'_> {
    /// `intel_pps_vdd_on_unlocked` for the panel, taking the VDD reference
    /// (`pps.vdd_wakeref`) when it forces VDD.
    async fn edp_vdd_on(&self) -> Result<(), i32> {
        let view = self.conversation.view();
        let io = view.window();
        if !vdd_needed(io)? {
            return Ok(());
        }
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
        let off_at = VDD_OFF_AT.load(Ordering::Acquire);
        let forced = vdd_force(
            io,
            crate::intel_gpu_edp::panel_delays(),
            (off_at != 0).then_some(off_at),
        )
        .await?;
        if !forced {
            return Ok(());
        }
        let spawn = {
            let mut vdd = VDD.lock();
            if vdd.is_none() {
                *vdd = power.map(|power| Vdd {
                    _power: power,
                    off_at: u64::MAX,
                });
            }
            vdd.is_some() && !VDD_WORKER.swap(true, Ordering::AcqRel)
        };
        if spawn {
            narf_scheduler::spawn(vdd_off_worker(self.display.clone()));
        }
        Ok(())
    }
}

#[async_trait]
impl DpAuxTransfer for Conversation<'_> {
    /// `intel_dp_aux_transfer` over `intel_dp_aux_xfer`.
    async fn transfer(&mut self, msg: &mut AuxMsg<'_>) -> Result<usize, i32> {
        // DP 1.4a link CTS 4.2.1.5: abort on a disconnected port.
        let (base, tbt_io) = self.route.ok_or(ENXIO)?;
        let edp = self.port == XeLpgPort::A;
        if edp {
            self.edp_vdd_on().await?;
        }
        let held = AuxExclusion::lock().await;
        let view = self.conversation.view();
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
        result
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

static VDD: IrqSafeSpinLock<Option<Vdd>> = IrqSafeSpinLock::new(None);
/// The delayed-off worker is running.
static VDD_WORKER: AtomicBool = AtomicBool::new(false);
/// `pps.panel_power_off_time` of the last VDD drop with the panel off, in
/// monotonic ns (0: none).
static VDD_OFF_AT: AtomicU64 = AtomicU64::new(0);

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

/// The panel has neither power nor a VDD force.
fn vdd_needed<M: MmioWindow + ?Sized>(io: &M) -> Result<bool, i32> {
    let status = io.read32(PP_STATUS);
    let control = io.read32(PP_CONTROL);
    if status == u32::MAX || control == u32::MAX {
        return Err(EIO);
    }
    Ok(status & PP_ON == 0 && control & EDP_FORCE_VDD == 0)
}

/// `wait_panel_status`: sleep 10 ms, then sample, for up to 5 s. A
/// timeout is logged by Linux and the sequence goes on; so it does here.
async fn wait_panel_status<M: MmioWindow + ?Sized>(io: &M, mask: u32, value: u32) -> bool {
    let end = narf_time::monotonic_ns().saturating_add(PANEL_STATUS_TIMEOUT_MS * 1_000_000);
    loop {
        narf_time::msleep(PANEL_STATUS_POLL_MS).await;
        let expired = narf_time::monotonic_ns() > end;
        let status = io.read32(PP_STATUS);
        if status != u32::MAX && status & mask == value {
            return true;
        }
        if expired || status == u32::MAX {
            return false;
        }
    }
}

/// `intel_pps_vdd_on_unlocked` for a panel without power or a VDD force:
/// `wait_panel_power_cycle` (the rest of the power-cycle delay since
/// `off_at`, then the sequencer's own), `EDP_FORCE_VDD`, then the
/// power-up delay while the panel still has no power. `Ok(false)` when the
/// panel has power or VDD is already forced (nothing is written).
async fn vdd_force<M: MmioWindow + ?Sized>(
    io: &M,
    delays: PanelDelays,
    off_at: Option<u64>,
) -> Result<bool, i32> {
    if !vdd_needed(io)? {
        return Ok(false);
    }
    if let Some(off_at) = off_at {
        let cycle = pps_ms(delays.t11_t12) * 1_000_000;
        let since = narf_time::monotonic_ns().saturating_sub(off_at);
        if since < cycle {
            narf_time::sleep(core::time::Duration::from_nanos(cycle - since)).await;
        }
    }
    let _ = wait_panel_status(io, IDLE_CYCLE_MASK, IDLE_CYCLE_VALUE).await;
    let control = io.read32(PP_CONTROL);
    if control == u32::MAX {
        return Err(EIO);
    }
    io.write32(PP_CONTROL, control | EDP_FORCE_VDD);
    compiler_fence(Ordering::SeqCst);
    let _ = io.read32(PP_CONTROL);
    // "If the panel wasn't on, delay before accessing aux channel".
    if io.read32(PP_STATUS) & PP_ON == 0 {
        narf_time::msleep(pps_ms(delays.t1_t3)).await;
    }
    Ok(true)
}

/// `intel_pps_vdd_off_sync_unlocked`'s register half: clear
/// `EDP_FORCE_VDD`. `Some(true)` when it went with the panel off (the
/// power-cycle delay starts), `None` when VDD was not forced.
fn vdd_unforce<M: MmioWindow + ?Sized>(io: &M) -> Option<bool> {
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
/// the KMS owner. `true` when the panel was left without power.
pub(crate) fn edp_vdd_off_sync(view: &AuxView<'_>) -> bool {
    let Some(vdd) = VDD.lock().take() else {
        return false;
    };
    let off = vdd_unforce(view.window()) == Some(true);
    if off {
        VDD_OFF_AT.store(narf_time::monotonic_ns().max(1), Ordering::Release);
    }
    drop(vdd);
    off
}

/// `edp_panel_vdd_work`: once no transfer has re-armed it for
/// `5 * panel_power_cycle_delay`, drop the VDD force under the KMS owner,
/// then keep the owner for the panel's power-cycle delay so no panel power
/// sequence starts inside it.
async fn vdd_off_worker(display: Arc<Display>) {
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
        let now = narf_time::monotonic_ns();
        if off_at > now {
            narf_time::sleep(core::time::Duration::from_nanos(off_at - now)).await;
            continue;
        }
        let conversation = match display.aux_conversation().await {
            Ok(conversation) => conversation,
            Err(FsError::Busy) => {
                vdd_rearm();
                continue;
            }
            Err(_) => {
                // Suspended (the quiesce dropped it), failed or lost to a
                // GT reset: nothing left to drive.
                let gone = VDD.lock().take();
                drop(gone);
                continue;
            }
        };
        if VDD
            .lock()
            .as_ref()
            .is_some_and(|vdd| vdd.off_at > narf_time::monotonic_ns())
        {
            continue;
        }
        if edp_vdd_off_sync(&conversation.view()) {
            let cycle = pps_ms(crate::intel_gpu_edp::panel_delays().t11_t12);
            narf_time::msleep(cycle).await;
        }
        drop(conversation);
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
