// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The USB Type-C DisplayPort Alternate Mode driver (`typec_displayport`).
//!
//! It binds a partner's DisplayPort mode (SVID 0xff01) on the `typec` bus
//! when the port is the data host and the pin assignments of the two
//! sides meet. It then runs DisplayPort Alt Mode over the bus: Enter Mode,
//! Status Update, then Configure with a pin assignment it picks. The other
//! side of each request is the port driver: TCPM sends the VDMs, and UCSI
//! answers them itself ([`crate::ucsi_displayport`]).
//!
//! Each step reaches the port's mux:
//! - the safe state before Enter and Configure;
//! - `TYPEC_DP_STATE_<pin>` with the Status and Configure VDOs once
//!   configured;
//! - USB when configuration is dropped.
//!
//! HPD from a Status Update or Attention goes to the display connector
//! named by the port's firmware node (its `displayport` reference, or the
//! node itself) through [`crate::dp_gpu_bridge::drm_connector_oob_hotplug_event`].
//!
//! The bound mode's `displayport/` group has `configuration`,
//! `pin_assignment`, `hpd` and `irq_hpd`.
//!
//! A step runs as class work (`dp->work`), one at a time
//! (`dp->lock`, an async mutex). The VDM and Attention callbacks take the
//! same lock. Answers to the driver's requests come back as separate class
//! work, so a step never waits on its own answer. The state shown in sysfs
//! is a snapshot behind a spinlock that is never held across a call out.
//!
//! Linux ref: `drivers/usb/typec/altmodes/displayport.c`
//! (`dp_altmode_notify`, `_configure`, `_status_update`, `_configured`,
//! `_configure_vdm`, `_work`, `_attention`, `_vdm`, `_activate`,
//! `configuration_store` / `_show`, `pin_assignment_store` / `_show`,
//! `hpd_show`, `irq_hpd_show`, `dp_altmode_probe`, `dp_altmode_remove`).
//!
//! A plug's DisplayPort mode is entered and configured over SOP'
//! through the class's cable ops (`typec_cable_altmode_enter` /
//! `_vdm`); when that request fails the driver drops the plug and
//! goes on without it, as Linux does. A step already running when
//! the mode is removed runs to its end (Linux's `cancel_work_sync`
//! waits for it); queued steps are dropped.

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_drivers_extcon::fwnode::{fwnode_find_reference, fwnode_property_present, Fwnode};
use narf_drivers_extcon::typec::altmodes::{
    typec_altmode_get_data_role, typec_altmode_get_svdm_version, typec_altmode_update_active,
    typec_cable_altmode_unsupported, TypecAltmode,
};
use narf_drivers_extcon::typec::bus::{
    typec_altmode_enter, typec_altmode_exit, typec_altmode_notify, typec_altmode_register_driver,
    typec_altmode_schedule_work, typec_altmode_sysfs_notify, typec_altmode_vdm,
    typec_cable_altmode_enter, typec_cable_altmode_exit, typec_cable_altmode_vdm, AltmodeAttribute,
    AltmodeAttributeGroup, AltmodeFuture, TypecAltmodeDriver, TypecAltmodeOps,
};
use narf_drivers_extcon::typec::TypecDataRole;
use narf_drivers_extcon::typec_mux::{
    typec_modal_state, TypecDisplayportData, TypecMuxData, TYPEC_STATE_SAFE, TYPEC_STATE_USB,
};
use narf_drivers_extcon::usb_role::sysfs_streq;
use narf_lib::errno::{EBUSY, EINVAL, ENODEV, EPROTO};
use narf_lib::mutex::Mutex;
use narf_lib::sync::IrqSafeSpinLock;

use crate::typec_dp::*;

/// `dp_altmode_driver.driver.name`.
pub const DRIVER_NAME: &str = "typec_displayport";

/// `DP_CONF_USB` .. `DP_CONF_DUAL_D`: the `configuration` choices.
const DP_CONF_USB: u32 = 0;
const DP_CONF_DFP_D: u32 = 1;
const DP_CONF_UFP_D: u32 = 2;
const DP_CONF_DUAL_D: u32 = 3;

/// `DP_PIN_ASSIGN_MULTI_FUNC_MASK` / `DP_PIN_ASSIGN_DP_ONLY_MASK`.
const DP_PIN_ASSIGN_MULTI_FUNC_MASK: u8 =
    (1 << DP_PIN_ASSIGN_B) | (1 << DP_PIN_ASSIGN_D) | (1 << DP_PIN_ASSIGN_F);
const DP_PIN_ASSIGN_DP_ONLY_MASK: u8 =
    (1 << DP_PIN_ASSIGN_A) | (1 << DP_PIN_ASSIGN_C) | (1 << DP_PIN_ASSIGN_E);

/// `configurations[]`.
const CONFIGURATIONS: [&str; 3] = ["USB", "source", "sink"];
/// `pin_assignments[]`.
const PIN_ASSIGNMENTS: [&str; 6] = ["A", "B", "C", "D", "E", "F"];

/// `enum dp_state`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DpState {
    Idle,
    Enter,
    EnterPrime,
    Update,
    Configure,
    ConfigurePrime,
    Exit,
    ExitPrime,
}

#[derive(Clone, Debug)]
struct DpInner {
    data: TypecDisplayportData,
    data_prime: TypecDisplayportData,
    state: DpState,
    hpd: bool,
    pending_hpd: bool,
    irq_hpd_count: u32,
    pending_irq_hpd: bool,
    plug_prime: Option<Arc<TypecAltmode>>,
}

/// What a state change asks for once no lock is held.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Effect {
    /// `drm_connector_oob_hotplug_event`: connected or not.
    Hotplug(bool),
    /// `sysfs_notify(&alt->dev.kobj, "displayport", attr)`.
    Notify(&'static str),
}

/// `struct dp_altmode`.
pub struct DpAltmode {
    me: Weak<DpAltmode>,
    /// The partner mode (`dp->alt`).
    alt: Weak<TypecAltmode>,
    /// `dp->port->vdo` / `dp->alt->vdo`.
    port_vdo: u32,
    alt_vdo: u32,
    connector_fwnode: Option<Fwnode>,
    /// `dp->lock`.
    lock: Mutex<()>,
    st: IrqSafeSpinLock<DpInner>,
    work_pending: AtomicBool,
    removed: AtomicBool,
}

impl core::fmt::Debug for DpAltmode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DpAltmode")
            .field("state", &self.st.lock().state)
            .finish_non_exhaustive()
    }
}

fn warn(alt: &TypecAltmode, what: &str, errno: i64) {
    let _ = writeln!(
        narf_console::Writer,
        "typec_displayport: {}: {what} ({errno})",
        alt.name().unwrap_or_default()
    );
}

impl DpAltmode {
    /// The Status Update and Configure VDOs in force.
    pub fn data(&self) -> TypecDisplayportData {
        self.st.lock().data
    }
    pub fn state(&self) -> DpState {
        self.st.lock().state
    }
    pub fn hpd(&self) -> bool {
        self.st.lock().hpd
    }
    pub fn irq_hpd_count(&self) -> u32 {
        self.st.lock().irq_hpd_count
    }

    /// `schedule_work(&dp->work)`: queued once until it starts.
    fn schedule(&self) {
        if self.removed.load(Ordering::Acquire) || self.work_pending.swap(true, Ordering::AcqRel) {
            return;
        }
        let Some(me) = self.me.upgrade() else {
            self.work_pending.store(false, Ordering::Release);
            return;
        };
        typec_altmode_schedule_work(Box::pin(async move { me.work().await }));
    }

    fn apply(&self, alt: &TypecAltmode, effects: &[Effect]) {
        for e in effects {
            match *e {
                Effect::Hotplug(connected) => {
                    if let Some(fw) = &self.connector_fwnode {
                        let _ =
                            crate::dp_gpu_bridge::drm_connector_oob_hotplug_event(fw, connected);
                    }
                }
                Effect::Notify(attr) => typec_altmode_sysfs_notify(alt, Some("displayport"), attr),
            }
        }
    }

    /// `dp_altmode_notify`: `TYPEC_DP_STATE_<pin>` once configured, else
    /// USB, with the VDOs.
    async fn notify(&self, alt: &Arc<TypecAltmode>) -> Result<(), i64> {
        let data = self.st.lock().data;
        let conf = if data.conf != 0 {
            let order = get_count_order(u32::from(dp_conf_get_pin_assign(data.conf)));
            typec_modal_state(order as u8 as u64)
        } else {
            TYPEC_STATE_USB
        };
        typec_altmode_notify(alt, conf, TypecMuxData::DisplayPort(data)).await
    }

    /// `dp_altmode_configure`: the Configure VDO for connection `con`.
    fn configure(&self, s: &mut DpInner, con: u32) -> Result<(), i64> {
        let plug_vdo = s.plug_prime.as_ref().map(|p| p.vdo());
        let mut signal = dp_cap_dp_signalling(self.port_vdo) & dp_cap_dp_signalling(self.alt_vdo);
        if let Some(pv) = plug_vdo {
            signal &= dp_cap_dp_signalling(pv);
        }
        let mut conf = signal << DP_CONF_SIGNALLING_SHIFT;
        let mut pin_assign: u8 = 0;
        match con {
            DP_STATUS_CON_DISABLED => return Ok(()),
            DP_STATUS_CON_DFP_D => {
                conf |= DP_CONF_UFP_U_AS_DFP_D;
                pin_assign =
                    dp_cap_ufp_d_pin_assign(self.alt_vdo) & dp_cap_dfp_d_pin_assign(self.port_vdo);
                if let Some(pv) = plug_vdo {
                    // Plug-aware: a plug's pin sets live in the
                    // opposite fields (DP_CAP_PIN_ASSIGN_*).
                    pin_assign &= dp_cap_pin_assign_dfp_d(pv);
                }
            }
            DP_STATUS_CON_UFP_D | DP_STATUS_CON_BOTH => {
                // First acting as DP source.
                conf |= DP_CONF_UFP_U_AS_UFP_D;
                pin_assign =
                    dp_cap_pin_assign_ufp_d(self.alt_vdo) & dp_cap_pin_assign_dfp_d(self.port_vdo);
                if let Some(pv) = plug_vdo {
                    // Plug-aware, as above: the raw UFP_D field of a
                    // plug VDO is empty, which zeroed every pin and
                    // refused the Status Update with EINVAL.
                    pin_assign &= dp_cap_pin_assign_ufp_d(pv);
                }
            }
            _ => {}
        }
        // The initial pin assignment.
        if dp_conf_get_pin_assign(s.data.conf) == 0 {
            if s.data.status & DP_STATUS_PREFER_MULTI_FUNC != 0
                && pin_assign & DP_PIN_ASSIGN_MULTI_FUNC_MASK != 0
            {
                pin_assign &= DP_PIN_ASSIGN_MULTI_FUNC_MASK;
            } else if pin_assign & DP_PIN_ASSIGN_DP_ONLY_MASK != 0 {
                pin_assign &= DP_PIN_ASSIGN_DP_ONLY_MASK;
                // Pin assignment C when available.
                if pin_assign & (1 << DP_PIN_ASSIGN_C) != 0 {
                    pin_assign = 1 << DP_PIN_ASSIGN_C;
                }
            }
            if pin_assign == 0 {
                return Err(EINVAL);
            }
            conf |= dp_conf_set_pin_assign(pin_assign);
        }
        s.data.conf = conf;
        if s.plug_prime.is_some() {
            s.data_prime.conf = conf;
        }
        Ok(())
    }

    /// `dp_altmode_status_update`, on the partner's Status VDO in
    /// `s.data.status`.
    fn status_update(&self, s: &mut DpInner, effects: &mut Vec<Effect>) -> Result<(), i64> {
        let configured = dp_conf_get_pin_assign(s.data.conf) != 0;
        let hpd = s.data.status & DP_STATUS_HPD_STATE != 0;
        let irq_hpd = s.data.status & DP_STATUS_IRQ_HPD != 0;
        let con = dp_status_connection(s.data.status);
        let configure_state = if s.plug_prime.is_some() {
            DpState::ConfigurePrime
        } else {
            DpState::Configure
        };
        if configured && s.data.status & DP_STATUS_SWITCH_TO_USB != 0 {
            s.data.conf = 0;
            s.data_prime.conf = 0;
            s.state = configure_state;
        } else if s.data.status & DP_STATUS_EXIT_DP_MODE != 0 {
            s.state = DpState::Exit;
        } else if con & dp_conf_currently(s.data.conf) == 0 {
            self.configure(s, con)?;
            s.state = configure_state;
            if s.hpd != hpd {
                s.hpd = hpd;
                s.pending_hpd = true;
            }
            if s.hpd && s.pending_hpd && irq_hpd {
                s.pending_irq_hpd = true;
            }
        } else {
            effects.push(Effect::Hotplug(hpd));
            s.hpd = hpd;
            effects.push(Effect::Notify("hpd"));
            if hpd && irq_hpd {
                s.irq_hpd_count += 1;
                effects.push(Effect::Notify("irq_hpd"));
            }
        }
        Ok(())
    }

    /// `dp_altmode_configured`: announce the configuration, deliver an HPD
    /// held back until now, then the mux.
    async fn configured(&self, alt: &Arc<TypecAltmode>) -> Result<(), i64> {
        let mut effects = alloc::vec![
            Effect::Notify("configuration"),
            Effect::Notify("pin_assignment")
        ];
        {
            let mut s = self.st.lock();
            if s.pending_hpd {
                effects.push(Effect::Hotplug(true));
                effects.push(Effect::Notify("hpd"));
                s.pending_hpd = false;
                if s.pending_irq_hpd {
                    s.irq_hpd_count += 1;
                    effects.push(Effect::Notify("irq_hpd"));
                    s.pending_irq_hpd = false;
                }
            }
        }
        self.apply(alt, &effects);
        self.notify(alt).await
    }

    /// `dp_altmode_configure_vdm`: the safe state, then Configure; the mux
    /// back to the current state if the request fails.
    async fn configure_vdm(&self, alt: &Arc<TypecAltmode>, conf: u32) -> Result<(), i64> {
        let svdm = typec_altmode_get_svdm_version(alt)?;
        let header = dp_header(alt, svdm, DP_CMD_CONFIGURE);
        let data = self.st.lock().data;
        if let Err(e) =
            typec_altmode_notify(alt, TYPEC_STATE_SAFE, TypecMuxData::DisplayPort(data)).await
        {
            warn(alt, "unable to put the connector to safe mode", e);
            return Err(e);
        }
        let ret = typec_altmode_vdm(alt, header, &[conf]).await;
        if ret.is_err() {
            let _ = self.notify(alt).await;
        }
        ret
    }

    /// Drop the cable plug (`typec_altmode_put_plug`; `disable_prime`).
    fn drop_plug(&self) {
        self.st.lock().plug_prime = None;
    }

    /// `dp_altmode_work`: one step of the state machine.
    async fn work(self: Arc<Self>) {
        self.work_pending.store(false, Ordering::Release);
        let _guard = self.lock.lock().await;
        if self.removed.load(Ordering::Acquire) {
            return;
        }
        let Some(alt) = self.alt.upgrade() else {
            return;
        };
        let state = self.st.lock().state;
        match state {
            DpState::Enter => {
                if let Err(e) = typec_altmode_enter(&alt, None).await {
                    if e != EBUSY {
                        warn(&alt, "failed to enter mode", e);
                    }
                }
            }
            DpState::EnterPrime => {
                // typec_cable_altmode_enter on the plug; on failure
                // drop the plug and enter the partner mode without it.
                let plug = self.st.lock().plug_prime.clone();
                let ret = match &plug {
                    Some(_) => typec_cable_altmode_enter(&alt, 0, None).await,
                    None => Ok(()),
                };
                if let Err(e) = ret {
                    warn(&alt, "plug failed to enter mode", e);
                    self.drop_plug();
                }
                self.st.lock().state = DpState::Enter;
                self.schedule();
                return;
            }
            DpState::Update => {
                if let Ok(svdm) = typec_altmode_get_svdm_version(&alt) {
                    let header = dp_header(&alt, svdm, DP_CMD_STATUS_UPDATE);
                    if let Err(e) = typec_altmode_vdm(&alt, header, &[1]).await {
                        warn(&alt, "unable to send Status Update command", e);
                    }
                }
            }
            DpState::Configure => {
                let conf = self.st.lock().data.conf;
                if let Err(e) = self.configure_vdm(&alt, conf).await {
                    warn(&alt, "unable to send Configure command", e);
                }
            }
            DpState::ConfigurePrime => {
                // typec_cable_altmode_vdm: Configure to the plug
                // first, then the partner; on failure drop the plug
                // and configure the partner without it.
                let (plug, conf) = {
                    let s = self.st.lock();
                    (s.plug_prime.clone(), s.data_prime.conf)
                };
                let ret = match &plug {
                    Some(plug) => match typec_altmode_get_svdm_version(&alt) {
                        Ok(svdm) => {
                            let header = dp_header(plug, svdm, DP_CMD_CONFIGURE);
                            typec_cable_altmode_vdm(&alt, 0, header, &[conf]).await
                        }
                        Err(e) => Err(e),
                    },
                    None => Ok(()),
                };
                if let Err(e) = ret {
                    warn(&alt, "unable to send Configure command", e);
                    self.drop_plug();
                }
                self.st.lock().state = DpState::Configure;
                self.schedule();
                return;
            }
            DpState::Exit => {
                if let Err(e) = typec_altmode_exit(&alt).await {
                    warn(&alt, "Exit Mode Failed!", e);
                }
            }
            DpState::ExitPrime => {
                let plug = self.st.lock().plug_prime.clone();
                if plug.is_some() {
                    if let Err(e) = typec_cable_altmode_exit(&alt, 0).await {
                        warn(&alt, "plug failed to exit mode", e);
                    }
                }
            }
            DpState::Idle => {}
        }
        self.st.lock().state = DpState::Idle;
    }

    /// `get_current_pin_assignments`.
    fn current_pin_assignments(&self, conf: u32) -> u8 {
        if dp_conf_currently(conf) == DP_CONF_UFP_U_AS_DFP_D {
            dp_cap_pin_assign_dfp_d(self.alt_vdo)
        } else {
            dp_cap_pin_assign_ufp_d(self.alt_vdo)
        }
    }

    /// `configuration_show`.
    pub fn configuration_show(&self) -> String {
        let cap = dp_cap_capability(self.alt_vdo);
        let cur = dp_conf_currently(self.st.lock().data.conf);
        let mut out = String::from(if cur != DP_CONF_USB { "USB " } else { "[USB] " });
        for (i, name) in CONFIGURATIONS.iter().enumerate().skip(1) {
            let i = i as u32;
            if i == cur {
                let _ = write!(out, "[{name}] ");
            } else if (i == DP_CONF_DFP_D && cap & DP_CAP_DFP_D != 0)
                || (i == DP_CONF_UFP_D && cap & DP_CAP_UFP_D != 0)
            {
                let _ = write!(out, "{name} ");
            }
        }
        out.pop();
        out.push('\n');
        out
    }

    /// `pin_assignment_show`.
    pub fn pin_assignment_show(&self) -> String {
        let conf = self.st.lock().data.conf;
        let cur = get_count_order(u32::from(dp_conf_get_pin_assign(conf)));
        let mut assignments = self.current_pin_assignments(conf);
        let mut out = String::new();
        let mut i = 0;
        while assignments != 0 && i < DP_PIN_ASSIGN_MAX {
            if assignments & 1 != 0 {
                if i32::from(i) == cur {
                    let _ = write!(out, "[{}] ", PIN_ASSIGNMENTS[usize::from(i)]);
                } else {
                    let _ = write!(out, "{} ", PIN_ASSIGNMENTS[usize::from(i)]);
                }
            }
            assignments >>= 1;
            i += 1;
        }
        out.pop();
        out.push('\n');
        out
    }

    /// `configuration_store`.
    pub async fn configuration_store(&self, con: u32) -> Result<(), i64> {
        let _guard = self.lock.lock().await;
        let alt = self.alt.upgrade().ok_or(ENODEV)?;
        if self.st.lock().state != DpState::Idle {
            return Err(EBUSY);
        }
        let cap = dp_cap_capability(self.alt_vdo);
        if (con == DP_CONF_DFP_D && cap & DP_CAP_DFP_D == 0)
            || (con == DP_CONF_UFP_D && cap & DP_CAP_UFP_D == 0)
        {
            return Err(EINVAL);
        }
        let conf = (self.st.lock().data.conf & !DP_CONF_DUAL_D) | con;
        if alt.is_active() {
            self.configure_vdm(&alt, conf).await?;
        }
        self.st.lock().data.conf = conf;
        Ok(())
    }

    /// `pin_assignment_store`, for pin assignment `pin` (`DP_PIN_ASSIGN_*`).
    pub async fn pin_assignment_store(&self, pin: u8) -> Result<(), i64> {
        let mut conf = dp_conf_set_pin_assign(1 << pin);
        let _guard = self.lock.lock().await;
        let alt = self.alt.upgrade().ok_or(ENODEV)?;
        let (current, state) = {
            let s = self.st.lock();
            (s.data.conf, s.state)
        };
        if conf & current != 0 {
            return Ok(());
        }
        if state != DpState::Idle {
            return Err(EBUSY);
        }
        if dp_conf_get_pin_assign(conf) & self.current_pin_assignments(current) == 0 {
            return Err(EINVAL);
        }
        conf |= current & !DP_CONF_PIN_ASSIGNEMENT_MASK;
        // Only send Configure if a configuration has been set.
        if alt.is_active() && dp_conf_currently(current) != 0 {
            self.configure_vdm(&alt, conf).await?;
        }
        self.st.lock().data.conf = conf;
        Ok(())
    }
}

/// `DP_HEADER(dp, ver, cmd)`.
fn dp_header(alt: &TypecAltmode, svdm: u8, cmd: u32) -> u32 {
    vdo(alt.svid(), true, svdm, cmd) | vdo_opos(USB_TYPEC_DP_MODE)
}

impl TypecAltmodeOps for DpAltmode {
    /// `dp_altmode_attention`.
    fn attention<'a>(
        &'a self,
        alt: &'a Arc<TypecAltmode>,
        vdo_in: u32,
    ) -> Option<AltmodeFuture<'a, ()>> {
        Some(Box::pin(async move {
            let _guard = self.lock.lock().await;
            let mut s = self.st.lock().clone();
            let old_state = s.state;
            s.data.status = vdo_in;
            let mut effects = Vec::new();
            let r = self.status_update(&mut s, &mut effects);
            let new_state = s.state;
            *self.st.lock() = s;
            if let Err(e) = r {
                warn(alt, "status update failed", e);
            }
            self.apply(alt, &effects);
            if let Err(e) = self.notify(alt).await {
                warn(alt, "notification failed", e);
            }
            if old_state == DpState::Idle && new_state != DpState::Idle {
                self.schedule();
            }
        }))
    }

    /// `dp_altmode_vdm`: the answer to a request. `vdo` holds the data
    /// objects after the header.
    fn vdm<'a>(
        &'a self,
        alt: &'a Arc<TypecAltmode>,
        hdr: u32,
        vdo_in: &'a [u32],
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        Some(Box::pin(async move {
            let _guard = self.lock.lock().await;
            let mut s = self.st.lock().clone();
            if s.state != DpState::Idle {
                return Err(EBUSY);
            }
            let mut effects = Vec::new();
            let mut ret = Ok(());
            let mut configured = false;
            let cmd = pd_vdo_cmd(hdr);
            match pd_vdo_cmdt(hdr) {
                CMDT_RSP_ACK => match cmd {
                    CMD_ENTER_MODE => {
                        typec_altmode_update_active(alt, true);
                        s.state = DpState::Update;
                    }
                    CMD_EXIT_MODE => {
                        typec_altmode_update_active(alt, false);
                        s.data.status = 0;
                        s.data.conf = 0;
                        if s.hpd {
                            effects.push(Effect::Hotplug(false));
                            s.hpd = false;
                            effects.push(Effect::Notify("hpd"));
                        }
                        if s.plug_prime.is_some() {
                            s.state = DpState::ExitPrime;
                        }
                    }
                    DP_CMD_STATUS_UPDATE => {
                        if let Some(&status) = vdo_in.first() {
                            s.data.status = status;
                            ret = self.status_update(&mut s, &mut effects);
                        }
                    }
                    DP_CMD_CONFIGURE => configured = true,
                    _ => {}
                },
                CMDT_RSP_NAK => match cmd {
                    DP_CMD_STATUS_UPDATE => s.state = DpState::Exit,
                    DP_CMD_CONFIGURE => {
                        s.data.conf = 0;
                        configured = true;
                    }
                    _ => {}
                },
                _ => {}
            }
            *self.st.lock() = s;
            self.apply(alt, &effects);
            if configured {
                ret = self.configured(alt).await;
            }
            if self.st.lock().state != DpState::Idle {
                self.schedule();
            }
            ret
        }))
    }

    /// `dp_altmode_activate`.
    fn activate<'a>(
        &'a self,
        alt: &'a Arc<TypecAltmode>,
        activate: bool,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        Some(Box::pin(async move {
            if !activate {
                return typec_altmode_exit(alt).await;
            }
            if alt.is_active() {
                return Ok(());
            }
            let plug = self.st.lock().plug_prime.clone();
            if plug.is_some() {
                // Enter the plug first; a failure drops it and the
                // partner mode is entered without it.
                if typec_cable_altmode_enter(alt, 0, None).await.is_err() {
                    self.drop_plug();
                }
            }
            typec_altmode_enter(alt, None).await
        }))
    }
}

/// The driver data of a mode `typec_displayport` is bound to.
pub fn dp_altmode(alt: &TypecAltmode) -> Option<Arc<DpAltmode>> {
    let data: Arc<dyn Any + Send + Sync> = alt.drvdata()?;
    data.downcast::<DpAltmode>().ok()
}

/// `sysfs_match_string`.
fn match_string(list: &[&str], buf: &[u8]) -> Result<usize, i64> {
    list.iter().position(|s| sysfs_streq(buf, s)).ok_or(EINVAL)
}

fn show_with(alt: &Arc<TypecAltmode>, show: fn(&DpAltmode) -> String) -> String {
    dp_altmode(alt).map(|dp| show(&dp)).unwrap_or_default()
}

/// `displayport_groups`: `displayport/{configuration,pin_assignment,hpd,irq_hpd}`.
static DISPLAYPORT_GROUPS: [AltmodeAttributeGroup; 1] = [AltmodeAttributeGroup {
    name: "displayport",
    attrs: &[
        AltmodeAttribute {
            name: "configuration",
            show: |a| show_with(a, DpAltmode::configuration_show),
            store: Some(|a, buf| {
                Box::pin(async move {
                    let con = match_string(&CONFIGURATIONS, &buf)? as u32;
                    let dp = dp_altmode(&a).ok_or(ENODEV)?;
                    dp.configuration_store(con).await
                })
            }),
        },
        AltmodeAttribute {
            name: "pin_assignment",
            show: |a| show_with(a, DpAltmode::pin_assignment_show),
            store: Some(|a, buf| {
                Box::pin(async move {
                    let pin = match_string(&PIN_ASSIGNMENTS, &buf)? as u8;
                    let dp = dp_altmode(&a).ok_or(ENODEV)?;
                    dp.pin_assignment_store(pin).await
                })
            }),
        },
        AltmodeAttribute {
            name: "hpd",
            show: |a| show_with(a, |dp| format!("{}\n", u8::from(dp.hpd()))),
            store: None,
        },
        AltmodeAttribute {
            name: "irq_hpd",
            show: |a| show_with(a, |dp| format!("{}\n", dp.irq_hpd_count())),
            store: None,
        },
    ],
}];

/// The `typec_displayport` driver.
#[derive(Debug)]
pub struct DpDriver;

impl TypecAltmodeDriver for DpDriver {
    fn name(&self) -> &'static str {
        DRIVER_NAME
    }

    fn svids(&self) -> &'static [u16] {
        &[USB_TYPEC_DP_SID]
    }

    /// `dp_altmode_probe`.
    fn probe(&self, alt: &Arc<TypecAltmode>) -> Result<(), i64> {
        let port = alt.partner().ok_or(ENODEV)?;
        let plug = alt.plug(0);
        let cap = dp_cap_capability(alt.vdo());
        // The port can only be DFP_U.
        if typec_altmode_get_data_role(alt) != Some(TypecDataRole::Host) {
            return Err(EPROTO);
        }
        // Compatible pin configurations.
        if dp_cap_pin_assign_dfp_d(port.vdo()) & dp_cap_pin_assign_ufp_d(alt.vdo()) == 0
            && dp_cap_pin_assign_ufp_d(port.vdo()) & dp_cap_pin_assign_dfp_d(alt.vdo()) == 0
        {
            return Err(ENODEV);
        }
        // A valid DisplayPort Capabilities VDO (VESA DPAM v2.1a 5.4.1):
        // a pin assignment for the capability claimed.
        if (cap == DP_CAP_DFP_D && dp_cap_pin_assign_dfp_d(alt.vdo()) == 0)
            || (cap == DP_CAP_UFP_D && dp_cap_pin_assign_ufp_d(alt.vdo()) == 0)
        {
            return Err(ENODEV);
        }
        alt.set_description(Some("DisplayPort"));
        if let Some(plug) = &plug {
            plug.set_description(Some("Displayport"));
        }
        // The port's firmware node, or the connector its "displayport"
        // property references.
        let connector_fwnode = alt.connector().and_then(|c| c.fwnode()).and_then(|fw| {
            if fwnode_property_present(&fw, "displayport") {
                fwnode_find_reference(&fw, "displayport", 0)
            } else {
                Some(fw)
            }
        });
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        let dp = Arc::new_cyclic(|me| DpAltmode {
            me: me.clone(),
            alt: Arc::downgrade(alt),
            port_vdo: port.vdo(),
            alt_vdo: alt.vdo(),
            connector_fwnode,
            lock: Mutex::new(()),
            st: IrqSafeSpinLock::new(DpInner {
                data: TypecDisplayportData::default(),
                data_prime: TypecDisplayportData::default(),
                state: DpState::Idle,
                hpd: false,
                pending_hpd: false,
                irq_hpd_count: 0,
                pending_irq_hpd: false,
                plug_prime: plug.clone(),
            }),
            work_pending: AtomicBool::new(false),
            removed: AtomicBool::new(false),
        });
        alt.set_drvdata(Some(dp.clone()));
        if alt.vdo() & DP_CAP_RECEPTACLE != 0 && typec_cable_altmode_unsupported(alt) {
            return Ok(());
        }
        alt.set_ops(Some(dp.clone()));
        if !alt.mode_selection() {
            dp.st.lock().state = if plug.is_some() {
                DpState::EnterPrime
            } else {
                DpState::Enter
            };
            dp.schedule();
        }
        Ok(())
    }

    /// `dp_altmode_remove`.
    fn remove(&self, alt: &Arc<TypecAltmode>) {
        let Some(dp) = dp_altmode(alt) else {
            return;
        };
        dp.removed.store(true, Ordering::Release);
        dp.drop_plug();
        if let Some(fw) = &dp.connector_fwnode {
            let _ = crate::dp_gpu_bridge::drm_connector_oob_hotplug_event(fw, false);
        }
    }

    /// `displayport_groups`.
    fn dev_groups(&self) -> &'static [AltmodeAttributeGroup] {
        &DISPLAYPORT_GROUPS
    }
}

/// `module_typec_altmode_driver(dp_altmode_driver)`.
pub fn typec_displayport_init() {
    typec_altmode_register_driver(narf_lib::sync::shared_arc(DpDriver));
}

#[cfg(feature = "kernel-test")]
#[path = "typec_displayport_tests.rs"]
mod tests;
