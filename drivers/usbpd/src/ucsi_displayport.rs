// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UCSI DisplayPort Alt Mode: the connector's DisplayPort mode answers
//! the DisplayPort driver's Enter / Exit / Status Update / Configure as
//! the partner would. The PPM owns the PD exchange.
//!
//! UCSI separates mode details from mode override. Without
//! `UCSI_CAP_ALT_MODE_OVERRIDE`:
//! - the first Enter and Configure are answered, so the driver still sets
//!   the mux from its configuration;
//! - nothing is sent to the PPM;
//! - later requests are refused (`-EOPNOTSUPP`).
//!
//! An Enter while the PPM reports a current CAM stops without an answer:
//! for this mode it reports success, for another `-EBUSY`. So when firmware
//! has entered the mode itself, the driver goes no further and leaves the
//! mux alone.
//!
//! With override, Configure sends SET_NEW_CAM with the Configure VDO and
//! Exit sends SET_NEW_CAM to leave. The Status Update answer is guessed
//! from the connector's capabilities, because the partner's Status VDO is
//! not available.
//!
//! Answers go to the partner mode from class work, never from inside the
//! request (Linux's `schedule_work`). An answer still pending when the
//! partner goes is dropped (`cancel_work_sync`).
//!
//! Linux ref: `drivers/usb/typec/ucsi/displayport.c`
//! (`ucsi_displayport_enter`, `_exit`, `_status_update`, `_configure`,
//! `_vdm`, `_work`, `ucsi_displayport_remove_partner`,
//! `ucsi_register_displayport`).

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;

use narf_drivers_extcon::typec::altmodes::{
    typec_altmode_get_svdm_version, typec_partner_set_svdm_version, typec_port_register_altmode,
    TypecAltmode, TypecAltmodeDesc,
};
use narf_drivers_extcon::typec::bus::{
    typec_altmode_schedule_work, typec_altmode_vdm, AltmodeFuture, TypecAltmodeOps,
};
use narf_drivers_extcon::typec::TypecConnector;
use narf_drivers_extcon::typec_mux::TypecDisplayportData;
use narf_lib::errno::{EBUSY, EINVAL, EOPNOTSUPP};
use narf_lib::sync::IrqSafeSpinLock;

use crate::typec_dp::*;
use crate::ucsi::Connector;
use crate::ucsi_altmodes::{
    ucsi_altmode_apply_cam, ucsi_connector_number, ucsi_send_command, UCSI_GET_CURRENT_CAM,
    UCSI_MAX_ALTMODES, UCSI_SET_NEW_CAM,
};

/// `UCSI_CMD_SET_NEW_CAM(con, enter, cam, am)`.
pub const fn ucsi_cmd_set_new_cam(con: u8, enter: bool, cam: u8, am: u32) -> u64 {
    UCSI_SET_NEW_CAM
        | ucsi_connector_number(con)
        | ((enter as u64) << 23)
        | ((cam as u64) << 24)
        | ((am as u64) << 32)
}

#[derive(Debug, Default)]
struct UcsiDpState {
    data: TypecDisplayportData,
    initialized: bool,
    /// Bumped when the partner goes: a pending answer of an older
    /// generation is dropped.
    generation: u32,
}

/// `struct ucsi_dp`, the connector DisplayPort mode's ops and data.
pub struct UcsiDp {
    path: String,
    number: u8,
    version: u16,
    override_: bool,
    /// The CAM number of the mode (`dp->offset`).
    offset: u8,
    alt: Weak<TypecAltmode>,
    st: IrqSafeSpinLock<UcsiDpState>,
}

impl core::fmt::Debug for UcsiDp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UcsiDp")
            .field("number", &self.number)
            .field("offset", &self.offset)
            .field("override", &self.override_)
            .finish_non_exhaustive()
    }
}

impl UcsiDp {
    /// The emulated Status Update and Configure VDOs.
    pub fn data(&self) -> TypecDisplayportData {
        self.st.lock().data
    }

    pub fn initialized(&self) -> bool {
        self.st.lock().initialized
    }

    /// `schedule_work(&dp->work)`: answer with `header` and `vdo` from
    /// class work, unless the partner goes first.
    fn respond(&self, header: u32, vdo: Vec<u32>) {
        let Some(alt) = self.alt.upgrade() else {
            return;
        };
        let generation = self.st.lock().generation;
        let Some(me) = ucsi_dp(&alt) else {
            return;
        };
        typec_altmode_schedule_work(Box::pin(async move {
            if me.st.lock().generation != generation {
                return;
            }
            // ucsi_displayport_work: typec_altmode_vdm(dp->alt, ...).
            let _ = typec_altmode_vdm(&alt, header, &vdo).await;
        }));
    }

    /// `ucsi_displayport_status_update`: the guessed Status VDO.
    fn status_update(&self, alt: &TypecAltmode) -> u32 {
        let cap = alt.vdo();
        let mut status = DP_STATUS_ENABLED;
        // If pin assignment D is supported, claim that multi-function is
        // preferred.
        if dp_cap_capability(cap) & DP_CAP_UFP_D != 0 {
            status |= DP_STATUS_CON_DFP_D;
            if dp_cap_ufp_d_pin_assign(cap) & (1 << DP_PIN_ASSIGN_D) != 0 {
                status |= DP_STATUS_PREFER_MULTI_FUNC;
            }
        } else {
            status |= DP_STATUS_CON_UFP_D;
            if dp_cap_dfp_d_pin_assign(cap) & (1 << DP_PIN_ASSIGN_D) != 0 {
                status |= DP_STATUS_PREFER_MULTI_FUNC;
            }
        }
        self.st.lock().data.status = status;
        status
    }

    /// `ucsi_displayport_configure`: SET_NEW_CAM with the Configure VDO,
    /// only with override.
    async fn configure(&self, conf: u32) -> Result<(), i64> {
        if !self.override_ {
            return Ok(());
        }
        let command = ucsi_cmd_set_new_cam(self.number, true, self.offset, conf);
        ucsi_send_command(&self.path, command, &mut [])
            .await
            .map(|_| ())
    }

    /// GET_CURRENT_CAM. A failure on UCSI 1.0 reads as CAM 0, as Linux's
    /// zero-initialized `cur` does; later versions report the error.
    async fn current_cam(&self, failed: u8) -> Result<u8, i64> {
        let mut cur = [failed];
        let command = UCSI_GET_CURRENT_CAM | ucsi_connector_number(self.number);
        match ucsi_send_command(&self.path, command, &mut cur).await {
            Ok(_) => Ok(cur[0]),
            Err(e) if self.version > 0x0100 => Err(e),
            Err(_) => Ok(failed),
        }
    }

    fn refuse_without_override(&self) -> bool {
        !self.override_ && self.st.lock().initialized
    }
}

fn header(svdm: u8, cmd: u32) -> u32 {
    vdo(USB_TYPEC_DP_SID, true, svdm, cmd) | vdo_opos(USB_TYPEC_DP_MODE)
}

impl TypecAltmodeOps for UcsiDp {
    /// `ucsi_displayport_enter`.
    fn enter<'a>(
        &'a self,
        alt: &'a Arc<TypecAltmode>,
        _vdo: Option<u32>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        Some(Box::pin(async move {
            if self.refuse_without_override() {
                return Err(EOPNOTSUPP);
            }
            let cur = self.current_cam(0).await?;
            if cur != 0xff {
                if cur >= UCSI_MAX_ALTMODES {
                    return Err(EINVAL);
                }
                let current = alt
                    .connector()
                    .and_then(|c| c.port_altmodes().get(usize::from(cur)).cloned());
                return match current {
                    Some(c) if Arc::ptr_eq(&c, alt) => Ok(()),
                    _ => Err(EBUSY),
                };
            }
            // The New CAM command needs the configuration: report the mode
            // entered and let the alternate-mode driver go on.
            let svdm = typec_altmode_get_svdm_version(alt)?;
            self.respond(
                header(svdm, CMD_ENTER_MODE) | vdo_cmdt(CMDT_RSP_ACK),
                Vec::new(),
            );
            Ok(())
        }))
    }

    /// `ucsi_displayport_exit`.
    fn exit<'a>(
        &'a self,
        alt: &'a Arc<TypecAltmode>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        Some(Box::pin(async move {
            if !self.override_ {
                return Err(EOPNOTSUPP);
            }
            let command = ucsi_cmd_set_new_cam(self.number, false, self.offset, 0);
            ucsi_send_command(&self.path, command, &mut []).await?;
            let svdm = typec_altmode_get_svdm_version(alt)?;
            self.respond(
                header(svdm, CMD_EXIT_MODE) | vdo_cmdt(CMDT_RSP_ACK),
                Vec::new(),
            );
            Ok(())
        }))
    }

    /// `ucsi_displayport_vdm`: a request from the DisplayPort driver.
    /// `vdo` holds the data objects after the header.
    fn vdm<'a>(
        &'a self,
        alt: &'a Arc<TypecAltmode>,
        hdr: u32,
        vdo_in: &'a [u32],
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        Some(Box::pin(async move {
            if self.refuse_without_override() {
                return Err(EOPNOTSUPP);
            }
            let mut svdm = typec_altmode_get_svdm_version(alt)?;
            if pd_vdo_cmdt(hdr) != CMDT_INIT {
                return Ok(());
            }
            let Some(conn) = alt.connector() else {
                return Ok(());
            };
            if pd_vdo_svdm_ver(hdr) < svdm {
                typec_partner_set_svdm_version(&conn, pd_vdo_svdm_ver(hdr));
                svdm = pd_vdo_svdm_ver(hdr);
            }
            let cmd = pd_vdo_cmd(hdr);
            let mut answer = header(svdm, cmd);
            let mut data = Vec::new();
            match cmd {
                DP_CMD_STATUS_UPDATE => {
                    data.push(self.status_update(alt));
                    answer |= vdo_cmdt(CMDT_RSP_ACK);
                }
                DP_CMD_CONFIGURE => match vdo_in.first() {
                    None => answer |= vdo_cmdt(CMDT_RSP_NAK),
                    Some(&conf) => {
                        self.st.lock().data.conf = conf;
                        if self.configure(conf).await.is_err() {
                            answer |= vdo_cmdt(CMDT_RSP_NAK);
                        } else {
                            answer |= vdo_cmdt(CMDT_RSP_ACK);
                            let was = core::mem::replace(&mut self.st.lock().initialized, true);
                            if was {
                                // ucsi_altmode_update_active(dp->con).
                                if let Ok(cur) = self.current_cam(0xff).await {
                                    ucsi_altmode_apply_cam(&conn, cur);
                                }
                            }
                        }
                    }
                },
                _ => answer |= vdo_cmdt(CMDT_RSP_ACK),
            }
            self.respond(answer, data);
            Ok(())
        }))
    }
}

/// `ucsi_displayport_remove_partner`: drop pending answers and forget the
/// configuration (`port` is the connector's DisplayPort mode).
pub fn ucsi_displayport_remove_partner(port: &TypecAltmode) {
    let Some(dp) = ucsi_dp(port) else {
        return;
    };
    let mut st = dp.st.lock();
    st.generation = st.generation.wrapping_add(1);
    st.data = TypecDisplayportData::default();
    st.initialized = false;
}

/// `ucsi_register_displayport`: the connector's DisplayPort mode, its VDO
/// completed as Linux completes it (DP signalling, receptacle, every pin
/// assignment C / D / E both ways: the firmware's capabilities are not
/// relied on), with the emulation as its ops.
pub(crate) fn ucsi_register_displayport(
    typec: &Arc<TypecConnector>,
    c: &Connector,
    override_: bool,
    offset: u8,
    mut desc: TypecAltmodeDesc,
) -> Result<Arc<TypecAltmode>, i64> {
    let all_assignments =
        (1u32 << DP_PIN_ASSIGN_C) | (1u32 << DP_PIN_ASSIGN_D) | (1u32 << DP_PIN_ASSIGN_E);
    // DP_CAP_DP_SIGNALLING(0) | DP_CAP_RECEPTACLE.
    desc.vdo |= DP_CAP_RECEPTACLE;
    desc.vdo |= all_assignments << 8;
    desc.vdo |= all_assignments << 16;
    let alt = typec_port_register_altmode(typec, &desc)?;
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    let dp = Arc::new(UcsiDp {
        path: c.ppm.clone(),
        number: c.number,
        version: c.ppm_version,
        override_,
        offset,
        alt: Arc::downgrade(&alt),
        st: IrqSafeSpinLock::new(UcsiDpState::default()),
    });
    alt.set_ops(Some(dp.clone()));
    alt.set_drvdata(Some(dp));
    Ok(alt)
}

/// The emulation of a connector DisplayPort mode, if it has one.
pub fn ucsi_dp(port: &TypecAltmode) -> Option<Arc<UcsiDp>> {
    let data: Arc<dyn Any + Send + Sync> = port.drvdata()?;
    data.downcast::<UcsiDp>().ok()
}
