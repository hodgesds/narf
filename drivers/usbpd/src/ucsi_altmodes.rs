// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UCSI connectors' alternate modes in the Type-C class.
//!
//! The PPM's GET_ALTERNATE_MODES answers (read by [`crate::ucsi::Ppm`] for
//! the connector at init, and for the partner (SOP) and cable plug (SOP')
//! on each connection) become class alternate-mode devices, as
//! `ucsi_register_altmodes` registers them:
//! - the connector's modes when the port is first seen, the DisplayPort
//!   one through [`crate::ucsi_displayport`];
//! - the partner's once it is registered with a PD contract, followed by
//!   the active state from the current CAM (`ucsi_check_altmodes`);
//! - the plug's once the plug is registered.
//!
//! A partner's modes go before the cable and the partner on disconnect,
//! with the DisplayPort emulation reset (`ucsi_unregister_partner`).
//!
//! Object positions count the recipient's earlier modes of the same SVID
//! (`ucsi_altmode_next_mode`). The partner modes' active state follows
//! the CAM (`ucsi_altmode_update_active`) when the modes register, when
//! the CAM changes, and on a partner change.
//!
//! The class's alternate-mode operations reach the PPM through
//! [`PpmCommands`]: the PPM's owner registers a handle per PPM path, and
//! the operations, which run as class work (a task of their own), issue
//! their commands through it between the owner's polls.
//!
//! Linux ref: `drivers/usb/typec/ucsi/ucsi.c` (`ucsi_register_altmode`,
//! `ucsi_register_altmodes`, `ucsi_unregister_altmodes`,
//! `ucsi_altmode_next_mode`, `ucsi_altmode_update_active`,
//! `ucsi_check_altmodes`, `ucsi_register_port`, `ucsi_unregister_partner`,
//! `ucsi_handle_connector_change`).
//!
//! LINUX-GAP: modes are taken as read: there is no `update_altmodes`
//! hook (the NVIDIA multi-DP table rewrite). There is also no partner mode
//! selection (`add_partner_altmodes`, which ACPI UCSI does not have).
//! Thunderbolt connector modes register as plain modes, without
//! `thunderbolt.c`'s Enter / Exit emulation.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::future::Future;
use core::pin::Pin;

use narf_drivers_extcon::typec::altmodes::{
    typec_altmode_update_active, typec_partner_register_altmode, typec_plug_register_altmode,
    typec_port_register_altmode, typec_unregister_altmode, TypecAltmode, TypecAltmodeDesc,
    MODE_DISCOVERY_MAX, SVDM_VER_2_0,
};
use narf_drivers_extcon::typec::{PortType, TypecConnector};
use narf_drivers_extcon::typec_mux::USB_TYPEC_DP_SID;
use narf_lib::errno::{EIO, ENOTCONN, EOPNOTSUPP, EPROTO, ERANGE, ETIMEDOUT};
use narf_lib::sync::IrqSafeSpinLock;

use crate::ucsi::{AltMode, Connector, Error};

/// `UCSI_CAP_ALT_MODE_OVERRIDE`: the OS may enter and leave modes.
pub const UCSI_CAP_ALT_MODE_OVERRIDE: u16 = 1 << 3;
/// `UCSI_MAX_ALTMODES`.
pub const UCSI_MAX_ALTMODES: u8 = 30;
/// `UCSI_GET_CURRENT_CAM` / `UCSI_SET_NEW_CAM`.
pub const UCSI_GET_CURRENT_CAM: u64 = 0x0e;
pub const UCSI_SET_NEW_CAM: u64 = 0x0f;
/// `USB_TYPEC_NVIDIA_VLINK_SID` / `USB_TYPEC_NVIDIA_VLINK_DBG_VDO`.
pub const USB_TYPEC_NVIDIA_VLINK_SID: u16 = 0x955;
pub const USB_TYPEC_NVIDIA_VLINK_DBG_VDO: u32 = 0x3;

/// A command in progress.
pub type PpmFuture<'a> = Pin<Box<dyn Future<Output = Result<usize, i64>> + Send + 'a>>;

/// A PPM's command path for the alternate-mode operations: run `command`
/// with its response in `data` (the bytes the PPM returned), serialized
/// with the owner's own commands. Errors are positive errnos (`EBUSY`
/// while the PPM is suspended, [`ucsi_errno`] for a failed command).
pub trait PpmCommands: Send + Sync {
    fn command<'a>(&'a self, command: u64, data: &'a mut [u8]) -> PpmFuture<'a>;
}

static PPMS: IrqSafeSpinLock<Vec<(String, Arc<dyn PpmCommands>)>> =
    IrqSafeSpinLock::new(Vec::new());

/// Register the command path of the PPM at `path`, replacing an earlier one.
pub fn register_ppm(path: &str, ppm: Arc<dyn PpmCommands>) {
    let mut ppms = PPMS.lock();
    ppms.retain(|(p, _)| p != path);
    ppms.push((String::from(path), ppm));
}

/// Forget the command path of the PPM at `path`.
pub fn unregister_ppm(path: &str) {
    PPMS.lock().retain(|(p, _)| p != path);
}

/// The command path of the PPM at `path`.
pub fn ppm_commands(path: &str) -> Option<Arc<dyn PpmCommands>> {
    PPMS.lock()
        .iter()
        .find(|(p, _)| p == path)
        .map(|(_, c)| c.clone())
}

/// A PPM failure as an errno: `-EOPNOTSUPP` for an unsupported command,
/// `-ETIMEDOUT`, `-EPROTO` for a malformed answer, `-EIO` otherwise.
pub fn ucsi_errno(e: Error) -> i64 {
    match e {
        Error::Unsupported => EOPNOTSUPP,
        Error::Timeout => ETIMEDOUT,
        Error::Protocol => EPROTO,
        Error::Io | Error::Ppm | Error::NeedsReset => EIO,
    }
}

/// `UCSI_CONNECTOR_NUMBER(num)`.
pub const fn ucsi_connector_number(num: u8) -> u64 {
    (num as u64) << 16
}

fn log(typec: &TypecConnector, what: &str, svid: u16, mode: u8, errno: i64) {
    let _ = writeln!(
        narf_console::Writer,
        "ucsi: {}: failed to register {what} svid 0x{svid:04x} mode {mode} (errno {errno})",
        typec.port_name().unwrap_or_default(),
    );
}

/// `ucsi_altmode_next_mode`: one more than the modes of `svid` already
/// registered; `-ERANGE` past `MODE_DISCOVERY_MAX` registered modes.
fn next_mode(registered: &[Arc<TypecAltmode>], svid: u16) -> Result<u8, i64> {
    let mut mode = 1u8;
    for (i, alt) in registered.iter().enumerate() {
        if i > MODE_DISCOVERY_MAX {
            return Err(ERANGE);
        }
        if alt.svid() == svid {
            mode += 1;
        }
    }
    Ok(mode)
}

fn desc_for(m: &AltMode, mode: u8) -> TypecAltmodeDesc {
    let mut desc = TypecAltmodeDesc::new(m.svid, mode, m.vdo);
    // desc.roles = TYPEC_PORT_DRD.
    desc.roles = PortType::Drp;
    desc
}

/// Whether a connector mode is DisplayPort to UCSI (`ucsi_register_altmode`:
/// the DP SVID, and NVIDIA VirtualLink other than its debug mode).
pub fn is_displayport(svid: u16, vdo: u32) -> bool {
    svid == USB_TYPEC_DP_SID
        || (svid == USB_TYPEC_NVIDIA_VLINK_SID && vdo != USB_TYPEC_NVIDIA_VLINK_DBG_VDO)
}

/// `ucsi_register_port`'s capability facts and
/// `ucsi_register_altmodes(con, UCSI_RECIPIENT_CON)`: once, when the port
/// has none yet. A failed registration stops the rest, as in Linux.
pub(crate) fn ucsi_register_port_altmodes(typec: &Arc<TypecConnector>, c: &Connector) {
    // cap->svdm_version = SVDM_VER_2_0;
    // cap->no_mode_control = !(features & UCSI_CAP_ALT_MODE_OVERRIDE).
    let override_ = c.ppm_features & UCSI_CAP_ALT_MODE_OVERRIDE != 0;
    typec.set_svdm_version(SVDM_VER_2_0);
    typec.set_mode_control(override_);
    if c.modes.is_empty() || !typec.port_altmodes().is_empty() {
        return;
    }
    let mut registered: Vec<Arc<TypecAltmode>> = Vec::new();
    for m in &c.modes {
        let mode = match next_mode(&registered, m.svid) {
            Ok(mode) => mode,
            Err(e) => return log(typec, "port altmode", m.svid, 0, e),
        };
        let desc = desc_for(m, mode);
        let alt = if is_displayport(m.svid, m.vdo) {
            crate::ucsi_displayport::ucsi_register_displayport(typec, c, override_, m.index, desc)
        } else {
            typec_port_register_altmode(typec, &desc)
        };
        match alt {
            Ok(alt) => registered.push(alt),
            Err(e) => return log(typec, "port altmode", m.svid, mode, e),
        }
    }
}

/// `ucsi_register_altmodes(con, UCSI_RECIPIENT_SOP)`: the partner's modes,
/// once per partner. True when this call registered them (the caller then
/// sets `number_of_alternate_modes` and the active state, as
/// `ucsi_check_altmodes` does).
pub(crate) fn ucsi_register_partner_altmodes(typec: &Arc<TypecConnector>, c: &Connector) -> bool {
    if !typec.has_partner() || c.partner_modes.is_empty() || !typec.partner_altmodes().is_empty() {
        return false;
    }
    let mut registered: Vec<Arc<TypecAltmode>> = Vec::new();
    for m in &c.partner_modes {
        let mode = match next_mode(&registered, m.svid) {
            Ok(mode) => mode,
            Err(e) => {
                log(typec, "partner altmode", m.svid, 0, e);
                break;
            }
        };
        match typec_partner_register_altmode(typec, &desc_for(m, mode)) {
            Ok(alt) => registered.push(alt),
            Err(e) => {
                log(typec, "partner altmode", m.svid, mode, e);
                break;
            }
        }
    }
    !registered.is_empty()
}

/// `ucsi_register_altmodes(con, UCSI_RECIPIENT_SOP_P)`: the SOP' plug's
/// modes, once the plug is registered.
pub(crate) fn ucsi_register_plug_altmodes(typec: &Arc<TypecConnector>, c: &Connector) {
    if c.plug_modes.is_empty()
        || !typec.plugs().iter().any(|p| p.0 == 0)
        || !typec.plug_altmodes(0).is_empty()
    {
        return;
    }
    let mut registered: Vec<Arc<TypecAltmode>> = Vec::new();
    for m in &c.plug_modes {
        let mode = match next_mode(&registered, m.svid) {
            Ok(mode) => mode,
            Err(e) => return log(typec, "plug altmode", m.svid, 0, e),
        };
        match typec_plug_register_altmode(typec, 0, &desc_for(m, mode)) {
            Ok(alt) => registered.push(alt),
            Err(e) => return log(typec, "plug altmode", m.svid, mode, e),
        }
    }
}

/// `ucsi_unregister_altmodes(con, UCSI_RECIPIENT_SOP)`: the DisplayPort
/// emulation forgets the partner (`ucsi_displayport_remove_partner`), then
/// each partner mode goes.
pub(crate) fn ucsi_unregister_partner_altmodes(typec: &TypecConnector) {
    for alt in typec.partner_altmodes() {
        if is_displayport(alt.svid(), alt.vdo()) {
            if let Some(port) = alt.partner() {
                crate::ucsi_displayport::ucsi_displayport_remove_partner(&port);
            }
        }
        typec_unregister_altmode(&alt);
    }
}

/// `ucsi_altmode_update_active` with the CAM `cur` (0xff: none): the
/// partner mode paired with connector mode `cur` is active, every other
/// one is not.
pub fn ucsi_altmode_apply_cam(typec: &TypecConnector, cur: u8) {
    let active = (cur < UCSI_MAX_ALTMODES)
        .then(|| typec.port_altmodes().get(usize::from(cur)).cloned())
        .flatten()
        .and_then(|port| port.partner());
    for alt in typec.partner_altmodes() {
        let is_active = active.as_ref().is_some_and(|a| Arc::ptr_eq(a, &alt));
        typec_altmode_update_active(&alt, is_active);
    }
}

/// `ucsi_altmode_update_active` from the CAM the last status read found.
pub(crate) fn ucsi_altmode_update_active(typec: &TypecConnector, c: &Connector) {
    if typec.partner_altmodes().is_empty() {
        return;
    }
    ucsi_altmode_apply_cam(typec, c.active_mode.map_or(0xff, |m| m.index));
}

/// After a published change: the partner modes' active state follows a
/// CAM change (`UCSI_CONSTAT_CAM_CHANGE` → `ucsi_check_altmodes`) and a
/// partner change (`UCSI_CONSTAT_PARTNER_CHANGE`, seen as a change of the
/// partner type or its USB / USB4 flags).
pub(crate) fn ucsi_altmodes_changed(
    typec: &TypecConnector,
    previous: Option<&Connector>,
    c: &Connector,
) {
    let Some(p) = previous else {
        return;
    };
    if !c.available || !c.connected || !p.connected {
        return;
    }
    let cam_change = p.active_mode != c.active_mode;
    let partner_change = p.partner_type != c.partner_type || p.usb != c.usb || p.usb4 != c.usb4;
    if cam_change || partner_change {
        ucsi_altmode_update_active(typec, c);
    }
}

/// `ucsi_send_command` through the registered path of the PPM at `path`;
/// `-ENOTCONN` without one (`ucsi_con_mutex_lock` failing).
pub(crate) async fn ucsi_send_command(
    path: &str,
    command: u64,
    data: &mut [u8],
) -> Result<usize, i64> {
    let Some(ppm) = ppm_commands(path) else {
        return Err(ENOTCONN);
    };
    ppm.command(command, data).await
}
