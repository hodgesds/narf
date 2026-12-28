// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB Type-C connector class.
//!
//! Linux ref: `drivers/usb/typec/class.c` + `include/linux/usb/typec.h`.
//!
//! A `TypecConnector` is a software representation of one USB-C
//! receptacle.  It tracks:
//!
//! - **Orientation** — which CC line is active (CC1 = normal, CC2 =
//!   flipped).  Decoded from the CC pull-up the TCPC reports
//!   (`CcStatus`).  Linux ref: `include/linux/usb/typec.h::
//!   typec_orientation`.
//!
//! - **Power Role** — Source / Sink / Dual-Role.  Negotiated via
//!   USB-PD or inferred from CC resistors for legacy cables.  Linux
//!   ref: `include/linux/usb/typec.h::typec_role`.
//!
//! - **Data Role** — Host (DFP) / Device (UFP) / Dual (DRP).  Linux
//!   ref: `include/linux/usb/typec.h::typec_data_role`.
//!
//! - **Entered Alt Modes** — list of currently active Alt Modes (DP,
//!   Thunderbolt, …).  Populated by `altmode.rs`.
//!
//! ## Relation to the lower layers
//!
//! ```text
//! TypecConnector          (this file)
//!   +- AltMode engine     (altmode.rs)  -- DP Alt Mode, TBT Alt Mode
//!   +- TypecMux trait     (mux.rs)      -- lane orientation + routing
//!   +- narf_usbpd::tcpc   (lower layer) -- raw CC state, PD frames
//! ```
//!
//! The connector holds an `Arc<dyn Tcpc>` so it can query CC state
//! for orientation detection without re-reading from the TCPM.

pub mod altmode;
pub mod altmodes;
pub mod bus;
pub mod data_role;
pub mod devices;
pub mod mux;
pub mod pd;
mod port_mux;
pub mod usb_power_delivery;

pub use port_mux::{apply_deferred_typec_muxes, retry_deferred_typec_muxes};

extern crate alloc;

use narf_lib::tcb_arena::TcbWeak;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;

use narf_lib::sync::IrqSafeSpinLock;
use narf_usbpd::tcpc::{CcState, CcStatus};

use crate::cable::Cable;
use crate::class::{ExtconDevice, ExtconEventSink};
use crate::fwnode::Fwnode;
use crate::usb_role::{fwnode_usb_role_switch_get, UsbRole, UsbRoleSwitch};
use narf_lib::tcb_arena::TcbArc;

pub use altmode::AltMode;
pub use altmodes::{AltmodeParent, TypecAltmode, TypecAltmodeDesc};
pub use bus::{TypecAltmodeDriver, TypecAltmodeOps, TypecCableOps};
pub use devices::{
    Accessory, PdIdentity, PlugType, PortType, PortTypeSetFn, PowerRoleSetFn, PwrOpMode,
    RoleOpFuture, TryRoleFn, TypecCableDesc, TypecCapability, TypecPartnerDesc, TypecRole,
    VconnSetFn,
};
pub use mux::{MuxSetting, TypecMux};

// ── Orientation ────────────────────────────────────────────────────

/// Cable plug orientation, derived from which CC line carries the
/// pull-up.
///
/// Linux ref: `include/linux/usb/typec.h::typec_orientation`
/// (TYPEC_ORIENTATION_NONE, TYPEC_ORIENTATION_NORMAL,
/// TYPEC_ORIENTATION_REVERSE).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Orientation {
    /// Not yet determined (no cable attached).
    Unknown,
    /// CC1 is active — plug is in the "normal" orientation.
    Normal,
    /// CC2 is active — plug is flipped 180°.
    Reversed,
}

/// Determine cable orientation from a TCPC CC snapshot.
///
/// USB Type-C Spec 2.2 §4.5.1.3: the CC line that sees the partner
/// pull-up (or Rd) is the active lane. CC1 active → Normal; CC2
/// active → Reversed.
///
/// Logic mirrors `tcpm_set_cc_reflect()` in Linux's
/// `drivers/usb/typec/tcpm/tcpm.c`.
pub fn orientation_from_cc(cc: CcStatus) -> Orientation {
    let cc1_active = !matches!(cc.cc1, CcState::Open);
    let cc2_active = !matches!(cc.cc2, CcState::Open);
    match (cc1_active, cc2_active) {
        (true, false) => Orientation::Normal,
        (false, true) => Orientation::Reversed,
        // Both open (not attached) or both active (DRP toggling).
        _ => Orientation::Unknown,
    }
}

// ── Power / Data Role ──────────────────────────────────────────────

/// USB-C power role.
///
/// Linux ref: `include/linux/usb/typec.h::typec_role`
/// (TYPEC_SINK = 0, TYPEC_SOURCE = 1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PowerRole {
    Sink,
    Source,
    /// Dual-Role Power — not yet resolved.
    Dual,
}

/// USB-C data role.
///
/// Linux ref: `include/linux/usb/typec.h::typec_data_role`
/// (TYPEC_DEVICE = 0, TYPEC_HOST = 1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DataRole {
    /// UFP — USB peripheral / device.
    Device,
    /// DFP — USB host.
    Host,
    /// Not yet resolved (DRP before attachment).
    Dual,
}

/// The data roles a port supports (`enum typec_port_data`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortDataCaps {
    /// `TYPEC_PORT_DFP`: host only.
    Dfp,
    /// `TYPEC_PORT_UFP`: device only.
    Ufp,
    /// `TYPEC_PORT_DRD`: dual-role data.
    Drd,
}

/// The port's data role as the Type-C class reports it
/// (`enum typec_data_role`: `TYPEC_DEVICE`, `TYPEC_HOST`). Unlike
/// [`DataRole`] it has no "unresolved" value: a port always has one, from
/// its capability at registration until a port driver reports another
/// (`typec_register_port`, `typec_set_data_role`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TypecDataRole {
    Device,
    Host,
}

impl TypecDataRole {
    /// `typec_register_port`'s initial role: DFP → host, UFP → device, and
    /// a DRD port with no preferred role (NARF ports have none) → device.
    pub fn initial(caps: PortDataCaps) -> Self {
        match caps {
            PortDataCaps::Dfp => TypecDataRole::Host,
            PortDataCaps::Ufp | PortDataCaps::Drd => TypecDataRole::Device,
        }
    }
}

/// A port driver's data-role swap in progress.
pub type DrSetFuture = Pin<Box<dyn Future<Output = Result<(), i64>> + Send + 'static>>;

/// A port driver's data-role swap request (`typec_operations.dr_set`).
/// Errors are positive Linux errnos. The swap may sleep (Linux's
/// `tcpm_dr_set` waits for the partner): the class awaits the returned
/// future from task context with none of its locks held.
pub type DrSetFn = Arc<dyn Fn(TypecDataRole) -> DrSetFuture + Send + Sync>;

/// Connector state reported by an ACPI UCSI PPM. Pin assignment can be
/// unavailable; publishing DP presence must not invent a mux configuration.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FirmwareState {
    pub orientation: Orientation,
    pub power_role: PowerRole,
    pub data_role: DataRole,
    pub connected: bool,
    pub usb: bool,
    pub displayport: bool,
    pub usb4: bool,
    pub audio: bool,
}

// ── TypecConnector ─────────────────────────────────────────────────

/// One USB Type-C receptacle.
///
/// Tracks orientation, power + data roles, and entered Alt Modes.
/// Exposes cable state as an `ExtconDevice` so subscribers see
/// `Cable::Usb`, `Cable::UsbHost`, `Cable::Dp`, etc. change with
/// the port state.
///
/// Linux analogue: `struct typec_port` in `drivers/usb/typec/class.c`.
#[derive(Debug)]
pub struct TypecConnector {
    name: &'static str,
    inner: IrqSafeSpinLock<ConnectorState>,
}

struct ConnectorState {
    orientation: Orientation,
    power_role: PowerRole,
    data_role: DataRole,
    alt_modes: Vec<AltMode>,
    cable_states: [(Cable, bool); CABLE_COUNT],
    subscribers: Vec<Arc<dyn ExtconEventSink>>,
    mux: Option<Arc<dyn TypecMux>>,
    /// The port's firmware node (`typec_capability.fwnode`).
    fwnode: Option<Fwnode>,
    /// `typec_capability`, as the port driver registers the port with it.
    cap: TypecCapability,
    /// `typec_port.data_role`.
    typec_data_role: TypecDataRole,
    /// `typec_port.pwr_role`, `typec_port.vconn_role` and
    /// `typec_port.pwr_opmode`.
    pwr_role: TypecRole,
    vconn_role: TypecRole,
    pwr_opmode: PwrOpMode,
    /// The port's class devices (`port<N>` and its partner, cable, plugs).
    class: devices::PortClass,
    /// `typec_operations.dr_set`; `None` when the port driver cannot swap.
    dr_set: Option<DrSetFn>,
    /// `typec_port.port_type` (mutable) and `prefer_role`
    /// (`TYPEC_NO_PREFERRED_ROLE` when `None`).
    port_type: PortType,
    prefer_role: Option<TypecRole>,
    /// `typec_operations.pr_set` / `vconn_set` / `port_type_set` /
    /// `try_role`; `None` when the port driver does not offer them.
    pr_set: Option<devices::PowerRoleSetFn>,
    vconn_set: Option<devices::VconnSetFn>,
    port_type_set: Option<devices::PortTypeSetFn>,
    try_role: Option<devices::TryRoleFn>,
    /// The USB role switch behind the connector, once found
    /// (`ucsi_connector.usb_role_sw`, `tcpm_port.role_sw`).
    role_sw: Option<Arc<UsbRoleSwitch>>,
    /// The USB role the port driver last asked for, kept so a switch that
    /// registers after a deferred lookup can be brought in line.
    usb_role: Option<UsbRole>,
    /// The last switch lookup deferred (`-EPROBE_DEFER`): the role is
    /// applied when a switch registers.
    usb_role_deferred: bool,
    /// The port's sysfs node, for `data_role` change notification.
    kobj: Option<narf_lib::tcb_arena::TcbWeak<narf_filesystem::sysfs::Kobject>>,
    /// The orientation switch and mode mux (`typec_port.sw` / `.mux`).
    port_mux: port_mux::PortMux,
    /// The port's, partner's and plugs' alternate-mode devices.
    altmodes: altmodes::AltmodeSet,
    /// The PD objects the port and partner link to.
    pd: usb_power_delivery::PdLinks,
}

impl core::fmt::Debug for ConnectorState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnectorState")
            .field("orientation", &self.orientation)
            .field("power_role", &self.power_role)
            .field("data_role", &self.data_role)
            .field("alt_modes", &self.alt_modes)
            .field("cable_states", &self.cable_states)
            .field("subscribers_count", &self.subscribers.len())
            .field("fwnode", &self.fwnode)
            .field("cap", &self.cap)
            .field("typec_data_role", &self.typec_data_role)
            .field("pwr_role", &self.pwr_role)
            .field("vconn_role", &self.vconn_role)
            .field("pwr_opmode", &self.pwr_opmode)
            .field("role_sw", &self.role_sw)
            .finish_non_exhaustive()
    }
}

// Cables a Type-C connector reports — the ones its state drives, as a
// Type-C extcon provider's `supported_cable[]` lists them (Linux
// `extcon-usbc-cros-ec.c`: USB, USB-HOST, DP). USB and USB-HOST follow the
// data role, DP the DisplayPort mode, the Thunderbolt dock the
// Thunderbolt / USB4 mode, and HEADPHONE a USB-C audio adapter (audio
// accessory). Chargers, HDMI and generic docks are not listed: nothing
// sets them.
const SUPPORTED: [Cable; CABLE_COUNT] = [
    Cable::Usb,
    Cable::UsbHost,
    Cable::Dp,
    Cable::Headphone,
    Cable::ThunderboltDock,
];
const CABLE_COUNT: usize = 5;

impl TypecConnector {
    /// Publish firmware-owned state without programming a host-controlled mux.
    /// All subscriber callbacks run after releasing the connector lock.
    pub fn update_firmware(&self, state: FirmwareState) {
        let turned = {
            let mut g = self.inner.lock();
            let turned = g.orientation != state.orientation;
            g.orientation = state.orientation;
            g.power_role = state.power_role;
            g.data_role = state.data_role;
            if !state.connected {
                g.alt_modes.clear();
            }
            turned
        };
        if turned {
            self.notify_port("orientation");
        }
        self.report_typec_pwr_role(state.power_role);
        self.report_typec_data_role(state.data_role);
        self.update_cable_state(
            Cable::UsbHost,
            state.connected && state.usb && state.data_role == DataRole::Host,
        );
        self.update_cable_state(
            Cable::Usb,
            state.connected && state.usb && state.data_role == DataRole::Device,
        );
        self.update_cable_state(Cable::Dp, state.connected && state.displayport);
        self.update_cable_state(Cable::ThunderboltDock, state.connected && state.usb4);
        self.update_cable_state(Cable::Headphone, state.connected && state.audio);
    }
    /// Create a new Type-C connector with `name` as its stable
    /// identifier.
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            inner: IrqSafeSpinLock::new(ConnectorState {
                orientation: Orientation::Unknown,
                power_role: PowerRole::Dual,
                data_role: DataRole::Dual,
                alt_modes: Vec::new(),
                cable_states: SUPPORTED.map(|c| (c, false)),
                subscribers: Vec::new(),
                mux: None,
                fwnode: None,
                cap: TypecCapability::default(),
                typec_data_role: TypecDataRole::initial(PortDataCaps::Drd),
                pwr_role: TypecCapability::default().initial_pwr_role(),
                vconn_role: TypecCapability::default().initial_vconn_role(),
                pwr_opmode: PwrOpMode::Usb,
                class: devices::PortClass::default(),
                dr_set: None,
                port_type: PortType::Drp,
                prefer_role: None,
                pr_set: None,
                vconn_set: None,
                port_type_set: None,
                try_role: None,
                role_sw: None,
                usb_role: None,
                usb_role_deferred: false,
                kobj: None,
                port_mux: port_mux::PortMux::default(),
                altmodes: altmodes::AltmodeSet::default(),
                pd: usb_power_delivery::PdLinks::default(),
            }),
        }
    }

    /// Attach a `TypecMux` to this connector.  The mux is programmed
    /// whenever orientation or Alt Mode changes.
    pub fn set_mux(&self, mux: Arc<dyn TypecMux>) {
        self.inner.lock().mux = Some(mux);
    }

    /// Update orientation from a live CC reading and propagate to
    /// the mux if one is attached.
    pub fn update_cc(&self, cc: CcStatus) {
        let orient = orientation_from_cc(cc);
        let (turned, mux) = {
            let mut g = self.inner.lock();
            let turned = g.orientation != orient;
            g.orientation = orient;
            (turned, g.mux.clone())
        };
        // Propagate to the mux, if present, outside the connector lock: the
        // mux is a driver (Linux's typec_switch_set runs under no class
        // lock); the port driver serializes its own calls.
        if let Some(mux) = mux {
            mux.configure(MuxSetting::from_orientation(orient));
        }
        if turned {
            // typec_set_orientation: notify `orientation`, KOBJ_CHANGE.
            self.notify_port("orientation");
        }
    }

    /// Update the power role (called by the TCPM when a PD contract
    /// is established).
    pub fn set_power_role(&self, role: PowerRole) {
        self.inner.lock().power_role = role;
        self.report_typec_pwr_role(role);
    }

    /// `typec_set_pwr_role` from a resolved power role; `Dual`
    /// (unresolved, detached) keeps the class role, as the data role does.
    fn report_typec_pwr_role(&self, role: PowerRole) {
        match role {
            PowerRole::Source => self.typec_set_pwr_role(TypecRole::Source),
            PowerRole::Sink => self.typec_set_pwr_role(TypecRole::Sink),
            PowerRole::Dual => {}
        }
    }

    /// Update the data role.
    pub fn set_data_role(&self, role: DataRole) {
        self.inner.lock().data_role = role;
        self.report_typec_data_role(role);
        let is_host = matches!(role, DataRole::Host);
        self.update_cable_state(Cable::UsbHost, is_host);
        self.update_cable_state(Cable::Usb, !is_host && !matches!(role, DataRole::Dual));
    }

    /// `typec_set_data_role`: a resolved role becomes the port's class data
    /// role; a change notifies `data_role` pollers and sends `KOBJ_CHANGE`.
    /// `Dual` (unresolved, detached) keeps the previous role, as Linux's
    /// UCSI driver does for partners that are neither UFP nor DFP.
    fn report_typec_data_role(&self, role: DataRole) {
        match role {
            DataRole::Host => self.set_typec_data_role(TypecDataRole::Host),
            DataRole::Device => self.set_typec_data_role(TypecDataRole::Device),
            DataRole::Dual => {}
        }
    }

    /// `typec_set_data_role`: set the class data role directly, for port
    /// drivers whose class role differs from the cable-state role (UCSI
    /// reports a powered cable without a UFP as host).
    pub fn set_typec_data_role(&self, next: TypecDataRole) {
        let kobj = {
            let mut g = self.inner.lock();
            if g.typec_data_role == next {
                return;
            }
            g.typec_data_role = next;
            g.kobj.as_ref().and_then(|k| k.upgrade())
        };
        if let Some(kobj) = kobj {
            narf_filesystem::sysfs::kobject_notify(&kobj, "data_role");
            narf_filesystem::sysfs::kobject_emit_uevent(
                &kobj,
                narf_filesystem::uevent::UeventAction::Change,
            );
        }
    }

    /// The port's class data role (`typec_get_data_role`).
    pub fn typec_data_role(&self) -> TypecDataRole {
        self.inner.lock().typec_data_role
    }

    /// Record the port's data capability (`typec_capability.data`); the
    /// class data role restarts from that capability's initial role, as
    /// at `typec_register_port`. Producers call this before publication.
    pub fn set_data_caps(&self, caps: PortDataCaps) {
        let mut g = self.inner.lock();
        g.cap.data = caps;
        g.typec_data_role = TypecDataRole::initial(caps);
    }

    /// `typec_capability.data`.
    pub fn data_caps(&self) -> PortDataCaps {
        self.inner.lock().cap.data
    }

    /// Record the port's firmware node (`typec_capability.fwnode`), through
    /// which its USB role switch is found. Clears a cached switch.
    pub fn set_fwnode(&self, fwnode: Option<Fwnode>) {
        let mut g = self.inner.lock();
        g.fwnode = fwnode;
        g.role_sw = None;
        g.port_mux = port_mux::PortMux::default();
    }

    pub fn fwnode(&self) -> Option<Fwnode> {
        self.inner.lock().fwnode.clone()
    }

    /// Install the port driver's data-role swap (`typec_operations.dr_set`).
    pub fn set_dr_set(&self, op: Option<DrSetFn>) {
        self.inner.lock().dr_set = op;
    }

    /// Whether the port driver installed a `dr_set`.
    pub fn has_dr_set(&self) -> bool {
        self.inner.lock().dr_set.is_some()
    }

    /// `data_role_store` past its parse: `-EOPNOTSUPP` without a `dr_set`
    /// or on a port that is not DRD, else the port driver's answer, awaited
    /// with no connector lock held (the swap may sleep).
    pub async fn request_data_role(&self, role: TypecDataRole) -> Result<(), i64> {
        let (op, caps) = {
            let g = self.inner.lock();
            (g.dr_set.clone(), g.cap.data)
        };
        let op = op.ok_or(narf_lib::errno::EOPNOTSUPP)?;
        if caps != PortDataCaps::Drd {
            return Err(narf_lib::errno::EOPNOTSUPP);
        }
        op(role).await
    }

    /// Record the sysfs node `data_role` changes are announced on.
    pub fn set_kobject(&self, kobj: &TcbArc<narf_filesystem::sysfs::Kobject>) {
        self.inner.lock().kobj = Some(TcbArc::downgrade(kobj));
    }

    /// Bind a USB role switch found by other means than the port's firmware
    /// node (`usb_role_switch_get(dev)` done by the caller).
    pub fn bind_usb_role_switch(&self, sw: Option<Arc<UsbRoleSwitch>>) {
        self.inner.lock().role_sw = sw;
    }

    /// The bound USB role switch, if one was found.
    pub fn usb_role_switch(&self) -> Option<Arc<UsbRoleSwitch>> {
        self.inner.lock().role_sw.clone()
    }

    /// The port driver's `usb_role_switch_set_role(port->role_sw, role)`.
    ///
    /// The switch is found through the port's firmware node on first use
    /// and kept. No described switch is a successful no-op (Linux's NULL
    /// switch). A described switch that has not registered yet returns
    /// `-EPROBE_DEFER`; the role is remembered and applied when it
    /// registers ([`crate::typec_class::retry_deferred_role_switches`]) —
    /// where Linux defers the whole port driver probe instead.
    ///
    /// The switch's provider may sleep: this awaits it with no connector
    /// lock held, so call it from task context.
    pub async fn set_usb_role(&self, role: UsbRole) -> Result<(), i64> {
        let (cached, fwnode) = {
            let mut g = self.inner.lock();
            g.usb_role = Some(role);
            (g.role_sw.clone(), g.fwnode.clone())
        };
        let sw = match cached {
            Some(sw) => sw,
            None => {
                let found = fwnode_usb_role_switch_get(fwnode.as_ref());
                let mut g = self.inner.lock();
                g.usb_role_deferred = matches!(found, Err(narf_lib::errno::EPROBE_DEFER));
                match found? {
                    Some(sw) => {
                        g.role_sw = Some(sw.clone());
                        sw
                    }
                    None => return Ok(()),
                }
            }
        };
        sw.set_role(role).await
    }

    /// The USB role last requested through [`Self::set_usb_role`].
    pub fn requested_usb_role(&self) -> Option<UsbRole> {
        self.inner.lock().usb_role
    }

    /// Whether the last switch lookup deferred.
    pub fn usb_role_deferred(&self) -> bool {
        self.inner.lock().usb_role_deferred
    }

    /// Claim a deferred role, once: the requested role if the last lookup
    /// deferred, clearing the mark.
    pub(crate) fn take_deferred_usb_role(&self) -> Option<UsbRole> {
        let mut g = self.inner.lock();
        if !core::mem::take(&mut g.usb_role_deferred) {
            return None;
        }
        g.usb_role
    }

    /// Mark an Alt Mode as entered (or exited) and update cable
    /// states + mux accordingly.
    pub fn set_alt_mode(&self, mode: AltMode, entered: bool) {
        let mut g = self.inner.lock();
        if entered {
            if !g.alt_modes.contains(&mode) {
                g.alt_modes.push(mode);
            }
        } else {
            g.alt_modes.retain(|m| *m != mode);
        }
        // Program the mux for the highest-priority active mode, outside the
        // connector lock (see `update_cc`).
        let programmed = g.mux.clone().map(|mux| {
            let orient = g.orientation;
            let setting = if g
                .alt_modes
                .iter()
                .any(|m| matches!(m, AltMode::DisplayPort(_)))
            {
                // DP takes 4 or 2 lanes depending on pin assignment.
                let dp_mode = g.alt_modes.iter().find_map(|m| {
                    if let AltMode::DisplayPort(p) = m {
                        Some(*p)
                    } else {
                        None
                    }
                });
                MuxSetting::dp(orient, dp_mode.unwrap_or(altmode::DpPinAssign::C))
            } else {
                MuxSetting::from_orientation(orient)
            };
            (mux, setting)
        });
        drop(g);
        if let Some((mux, setting)) = programmed {
            mux.configure(setting);
        }
        // Update extcon cable bits.
        match mode {
            AltMode::DisplayPort(_) => self.update_cable_state(Cable::Dp, entered),
            AltMode::Thunderbolt(_) => self.update_cable_state(Cable::ThunderboltDock, entered),
        }
    }

    /// Snapshot of entered Alt Modes.
    pub fn entered_alt_modes(&self) -> Vec<AltMode> {
        self.inner.lock().alt_modes.clone()
    }

    /// Current orientation.
    pub fn orientation(&self) -> Orientation {
        self.inner.lock().orientation
    }

    /// Current power role.
    pub fn power_role(&self) -> PowerRole {
        self.inner.lock().power_role
    }

    /// Current data role.
    pub fn data_role(&self) -> DataRole {
        self.inner.lock().data_role
    }

    // ── Internal helpers ───────────────────────────────────────────

    /// Update one cable's attached state and notify subscribers if
    /// it changed.
    pub fn update_cable_state(&self, cable: Cable, attached: bool) {
        let mut g = self.inner.lock();
        let prev = g.cable_states.iter_mut().find(|(c, _)| *c == cable);
        let changed = if let Some(slot) = prev {
            let old = slot.1;
            slot.1 = attached;
            old != attached
        } else {
            false
        };
        if !changed {
            return;
        }
        let name = self.name;
        let subs: Vec<_> = g.subscribers.clone();
        drop(g);
        for s in subs {
            s.on_cable_change(name, cable, attached);
        }
        // extcon_set_state_sync → extcon_sync: KOBJ_CHANGE with the new
        // state on the class device.
        crate::class::sync(self, cable);
    }
}

impl ExtconDevice for TypecConnector {
    fn name(&self) -> &str {
        self.name
    }

    fn supported_cables(&self) -> &[Cable] {
        &SUPPORTED
    }

    fn cable_state(&self, cable: Cable) -> bool {
        self.inner
            .lock()
            .cable_states
            .iter()
            .find(|(c, _)| *c == cable)
            .map(|(_, s)| *s)
            .unwrap_or(false)
    }

    fn subscribe(&self, sink: Arc<dyn ExtconEventSink>) {
        self.inner.lock().subscribers.push(sink);
    }
}
