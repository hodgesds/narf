// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The port's orientation switch and mode mux (`typec_port.sw` /
//! `typec_port.mux`) and the class calls that drive them.
//!
//! Linux ref: `drivers/usb/typec/class.c` (`typec_register_port` takes
//! `typec_switch_get` / `typec_mux_get` / `typec_retimer_get` of the port
//! device; `typec_set_orientation`, `typec_set_mode`) and
//! `drivers/usb/typec/bus.c` (`typec_altmode_set_mux` /
//! `typec_altmode_set_retimer`: a port alternate mode's mux and retimer
//! are the port's, looked up through the same firmware node).
//!
//! Linux looks both up once, when the port registers, and defers the
//! whole port driver while a described provider is missing. NARF looks
//! them up through the port's firmware node on first use and keeps the
//! answer; a described provider that has not registered answers
//! `-EPROBE_DEFER`, the request is remembered, and it is applied when a
//! switch or mux registers ([`retry_deferred_typec_muxes`]).
//!
//! The calls may sleep (the provider may wait on its hardware): they are
//! futures, awaited from task context with no spinlock held. The deferred
//! requests are applied as class work started through the role-switch
//! class's work spawner, never inline under a registry lock.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::errno::EPROBE_DEFER;

use super::{Orientation, TypecConnector};
use crate::typec_class::TYPEC_REGISTRY;
use crate::typec_mux::{
    fwnode_typec_mux_get, fwnode_typec_switch_get, typec_mux_set, typec_switch_set, TypecMux,
    TypecMuxState, TypecSwitch,
};
use crate::typec_retimer::{fwnode_typec_retimer_get, typec_retimer_set, TypecRetimer};

/// A connector's switch and mux lookups and its deferred requests.
#[derive(Clone, Debug, Default)]
pub(super) struct PortMux {
    /// `None`: not looked up yet; `Some(None)`: no switch described.
    sw: Option<Option<TypecSwitch>>,
    mux: Option<Option<TypecMux>>,
    retimer: Option<Option<TypecRetimer>>,
    /// The last orientation asked for while the switch was deferred.
    pending_orientation: Option<Orientation>,
    /// The last mux state asked for while the mux was deferred.
    pending_state: Option<TypecMuxState>,
    /// The last retimer state asked for while the retimer was deferred.
    pending_retimer_state: Option<TypecMuxState>,
}

impl PortMux {
    fn pending(&self) -> bool {
        self.pending_orientation.is_some()
            || self.pending_state.is_some()
            || self.pending_retimer_state.is_some()
    }
}

impl TypecConnector {
    fn port_switch(&self) -> Result<Option<TypecSwitch>, i64> {
        let (cached, fwnode) = {
            let g = self.inner.lock();
            (g.port_mux.sw.clone(), g.fwnode.clone())
        };
        if let Some(sw) = cached {
            return Ok(sw);
        }
        // The lookup walks firmware nodes (AML on ACPI): outside the lock.
        let sw = fwnode_typec_switch_get(fwnode.as_ref())?;
        self.inner.lock().port_mux.sw = Some(sw.clone());
        Ok(sw)
    }

    fn port_mux(&self) -> Result<Option<TypecMux>, i64> {
        let (cached, fwnode) = {
            let g = self.inner.lock();
            (g.port_mux.mux.clone(), g.fwnode.clone())
        };
        if let Some(mux) = cached {
            return Ok(mux);
        }
        let mux = fwnode_typec_mux_get(fwnode.as_ref())?;
        self.inner.lock().port_mux.mux = Some(mux.clone());
        Ok(mux)
    }

    fn port_retimer(&self) -> Result<Option<TypecRetimer>, i64> {
        let (cached, fwnode) = {
            let g = self.inner.lock();
            (g.port_mux.retimer.clone(), g.fwnode.clone())
        };
        if let Some(retimer) = cached {
            return Ok(retimer);
        }
        let retimer = fwnode_typec_retimer_get(fwnode.as_ref())?;
        self.inner.lock().port_mux.retimer = Some(retimer.clone());
        Ok(retimer)
    }

    /// `typec_set_orientation`: program the port's orientation switches,
    /// then record the orientation. No switch is a successful no-op;
    /// `-EPROBE_DEFER` remembers the request for the switch's registration.
    pub async fn typec_set_orientation(&self, orientation: Orientation) -> Result<(), i64> {
        let sw = match self.port_switch() {
            Ok(sw) => sw,
            Err(e) => {
                if e == EPROBE_DEFER {
                    self.inner.lock().port_mux.pending_orientation = Some(orientation);
                }
                return Err(e);
            }
        };
        self.inner.lock().port_mux.pending_orientation = None;
        typec_switch_set(sw.as_ref(), orientation).await?;
        let turned = {
            let mut g = self.inner.lock();
            let turned = g.orientation != orientation;
            g.orientation = orientation;
            turned
        };
        // Linux notifies `orientation` and sends KOBJ_CHANGE on every call;
        // here only on a change, as `update_firmware` / `update_cc` (which
        // may have recorded it already) do, so one change is one event.
        if turned {
            self.notify_port("orientation");
        }
        Ok(())
    }

    /// `typec_set_mode`: a mux state with only `mode` set (USB, safe, an
    /// accessory mode).
    pub async fn typec_set_mode(&self, mode: u64) -> Result<(), i64> {
        self.typec_mux_set_state(TypecMuxState::mode(mode)).await
    }

    /// `typec_altmode_set_mux` / `typec_altmode_notify` on one of the
    /// port's alternate modes: program the port's muxes with `state`.
    pub async fn typec_altmode_set_mux(&self, state: TypecMuxState) -> Result<(), i64> {
        self.typec_mux_set_state(state).await
    }

    /// `typec_altmode_set_retimer` on one of the port's alternate
    /// modes: program the port's retimers with `state`.
    pub async fn typec_altmode_set_retimer(&self, state: TypecMuxState) -> Result<(), i64> {
        let retimer = match self.port_retimer() {
            Ok(retimer) => retimer,
            Err(e) => {
                if e == EPROBE_DEFER {
                    self.inner.lock().port_mux.pending_retimer_state = Some(state);
                }
                return Err(e);
            }
        };
        self.inner.lock().port_mux.pending_retimer_state = None;
        typec_retimer_set(retimer.as_ref(), &state).await
    }

    async fn typec_mux_set_state(&self, state: TypecMuxState) -> Result<(), i64> {
        let mux = match self.port_mux() {
            Ok(mux) => mux,
            Err(e) => {
                if e == EPROBE_DEFER {
                    self.inner.lock().port_mux.pending_state = Some(state);
                }
                return Err(e);
            }
        };
        self.inner.lock().port_mux.pending_state = None;
        typec_mux_set(mux.as_ref(), &state).await
    }

    /// Claim the deferred requests, once: a concurrent retry finds them
    /// gone and repeats nothing. A request that defers again is recorded
    /// again by the set it is retried through.
    fn take_deferred_typec_mux(
        &self,
    ) -> (
        Option<Orientation>,
        Option<TypecMuxState>,
        Option<TypecMuxState>,
    ) {
        let mut g = self.inner.lock();
        (
            g.port_mux.pending_orientation.take(),
            g.port_mux.pending_state.take(),
            g.port_mux.pending_retimer_state.take(),
        )
    }

    fn typec_mux_deferred(&self) -> bool {
        self.inner.lock().port_mux.pending()
    }

    /// The orientation switches found for the port, if looked up.
    pub fn typec_switch(&self) -> Option<TypecSwitch> {
        self.inner.lock().port_mux.sw.clone().flatten()
    }

    /// The mode muxes found for the port, if looked up.
    pub fn typec_mux(&self) -> Option<TypecMux> {
        self.inner.lock().port_mux.mux.clone().flatten()
    }

    /// The retimers found for the port, if looked up.
    pub fn typec_retimer(&self) -> Option<TypecRetimer> {
        self.inner.lock().port_mux.retimer.clone().flatten()
    }
}

/// Start applying the requests of connectors whose switch or mux lookup
/// was deferred, now that a provider has registered. The work runs through
/// the role-switch class's work spawner (a task of its own once the port
/// drivers install the executor's spawn), outside the registering caller
/// and every class lock.
pub fn retry_deferred_typec_muxes() {
    let ports: Vec<Arc<TypecConnector>> = TYPEC_REGISTRY.lock().clone();
    if ports.iter().any(|c| c.typec_mux_deferred()) {
        crate::usb_role::run_work(Box::pin(apply_deferred_typec_muxes()));
    }
}

/// The work [`retry_deferred_typec_muxes`] starts: each claimed request,
/// the orientation first and then the mux state, as a port driver orders
/// them.
pub async fn apply_deferred_typec_muxes() {
    let ports: Vec<Arc<TypecConnector>> = TYPEC_REGISTRY.lock().clone();
    for conn in ports {
        let (orientation, state, retimer_state) = conn.take_deferred_typec_mux();
        if let Some(orientation) = orientation {
            let _ = conn.typec_set_orientation(orientation).await;
        }
        if let Some(state) = state {
            let _ = conn.typec_mux_set_state(state).await;
        }
        if let Some(state) = retimer_state {
            let _ = conn.typec_altmode_set_retimer(state).await;
        }
    }
}
