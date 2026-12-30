// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Type-C retimers (`/sys/class/typec_retimer`).
//!
//! Linux ref: `drivers/usb/typec/retimer.c` and
//! `include/linux/usb/typec_retimer.h` (Prashant Malani, 2022: "usb:
//! typec: Add support for retimers"). Semantics copied from that
//! implementation, adapted to NARF's async provider sets: a provider
//! registers a [`TypecRetimerDev`] under the firmware node describing
//! the connector it serves, a consumer finds it through the port's
//! `retimer-switch` connections ([`fwnode_typec_retimer_get`], up to
//! [`TYPEC_MUX_MAX_DEVS`]) and drives it with [`typec_retimer_set`].
//! A connection described but whose provider has not registered is
//! `-EPROBE_DEFER`; none described is no handle, a successful no-op.
//!
//! A retimer sits between the connector and the host controller(s)
//! and must be told the same mode state as the mux
//! (`typec_altmode_set_retimer`, wired in `typec::bus`). The state
//! vocabulary is the mux's: Linux's `struct typec_retimer_state`
//! carries the same `alt` / `mode` / `data` as `struct
//! typec_mux_state`, so NARF reuses [`TypecMuxState`].
//!
//! Providers may sleep, so a set is a future awaited from task
//! context with no spinlock held; the class takes no lock of its
//! own around a provider, as Linux's does not.

extern crate alloc;

pub mod sysfs;
mod tests;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::errno::{EEXIST, ENODEV, EOPNOTSUPP};
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::SharedRegistryLock;

use crate::fwnode::{fwnode_connection_find_matches, Fwnode};
use crate::typec_mux::{
    class_match, collect, publish, ClassDevice, TypecMuxFuture, TypecMuxState, TYPEC_MUX_MAX_DEVS,
};
use crate::usb_role::SysfsParent;
use narf_lib::tcb_arena::TcbArc;

/// `typec_retimer_set_fn_t`. Errors are positive Linux errnos. May
/// sleep: the class calls it from task context with no spinlock held.
pub trait TypecRetimerOps: Send + Sync {
    fn set(&self, state: TypecMuxState) -> TypecMuxFuture<'_>;
}

/// `struct typec_retimer_desc`.
pub struct TypecRetimerDesc {
    pub fwnode: Option<Fwnode>,
    /// `desc->name`; `None` names the retimer after its parent.
    pub name: Option<String>,
    /// `dev_name(parent)`.
    pub parent_name: String,
    pub parent: SysfsParent,
    pub ops: Arc<dyn TypecRetimerOps>,
}

impl core::fmt::Debug for TypecRetimerDesc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TypecRetimerDesc")
            .field("fwnode", &self.fwnode)
            .field("name", &self.name)
            .field("parent_name", &self.parent_name)
            .finish_non_exhaustive()
    }
}

/// `struct typec_retimer_dev` (Linux's `struct typec_retimer` device
/// half; the consumer handle is [`TypecRetimer`]).
pub struct TypecRetimerDev {
    dev: ClassDevice,
    ops: Arc<dyn TypecRetimerOps>,
}

impl core::fmt::Debug for TypecRetimerDev {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TypecRetimerDev")
            .field("dev", &self.dev)
            .finish_non_exhaustive()
    }
}

impl TypecRetimerDev {
    pub fn device(&self) -> &ClassDevice {
        &self.dev
    }
    pub fn name(&self) -> &str {
        self.dev.name()
    }
    /// `retimer->set(retimer, state)`; `-ENODEV` once unregistered (a
    /// stale consumer handle never reaches a provider that has gone).
    /// May sleep.
    pub async fn set(&self, state: &TypecMuxState) -> Result<(), i64> {
        if !self.dev.is_registered() {
            return Err(ENODEV);
        }
        self.ops.set(*state).await
    }
}

/// The class's device list (`retimer_class`).
static CLASS: SharedRegistryLock<Vec<Arc<TypecRetimerDev>>> = SharedRegistryLock::new(Vec::new());

/// `typec_retimer_register`: name the retimer `<desc.name or
/// parent>-retimer`, add it to the class and publish it as
/// `desc.parent` says. `-EEXIST` for a name the class already has.
/// Connectors whose retimer lookup was deferred retry their last
/// state, as class work started outside the caller
/// ([`crate::typec::retry_deferred_typec_muxes`]).
pub fn typec_retimer_register(desc: TypecRetimerDesc) -> Result<Arc<TypecRetimerDev>, i64> {
    let _shared = SharedAllocScope::enter();
    narf_memory::debug_assert_shared(&*desc.ops);
    let name = format!(
        "{}-retimer",
        desc.name.as_deref().unwrap_or(desc.parent_name.as_str())
    );
    let retimer = Arc::new(TypecRetimerDev {
        dev: ClassDevice::new(name, desc.fwnode, "typec_retimer", "typec_retimer"),
        ops: desc.ops,
    });
    {
        let mut class = CLASS.lock();
        if class.iter().any(|m| m.dev.name() == retimer.dev.name()) {
            // device_add of a duplicate name.
            return Err(EEXIST);
        }
        class.push(retimer.clone());
    }
    publish(&retimer.dev, &desc.parent);
    crate::typec::retry_deferred_typec_muxes();
    Ok(retimer)
}

/// `typec_retimer_unregister`: lookups no longer find it, sets
/// through a handle still held answer `-ENODEV`, and its node goes
/// with `KOBJ_REMOVE`.
pub fn typec_retimer_unregister(retimer: &Arc<TypecRetimerDev>) {
    retimer.dev.mark_unregistered();
    CLASS.lock().retain(|m| !Arc::ptr_eq(m, retimer));
    crate::typec_mux::sysfs::unpublish(&retimer.dev);
}

/// Publish a [`SysfsParent::Deferred`] retimer under its parent node.
pub fn typec_retimer_publish_under(
    retimer: &Arc<TypecRetimerDev>,
    parent: &TcbArc<narf_filesystem::sysfs::Kobject>,
) {
    if retimer.dev.is_registered() {
        crate::typec_mux::sysfs::publish(&retimer.dev, Some(parent));
    }
}

/// The class members' names, in registration order.
pub fn typec_retimer_class_names() -> Vec<String> {
    CLASS.lock().iter().map(|m| m.dev.name().into()).collect()
}

// ── Consumers ────────────────────────────────────────────────────

/// `struct typec_retimer`: the retimers one connector drives.
#[derive(Clone, Debug)]
pub struct TypecRetimer {
    devs: Vec<Arc<TypecRetimerDev>>,
}

impl TypecRetimer {
    pub fn devices(&self) -> &[Arc<TypecRetimerDev>] {
        &self.devs
    }
}

fn find_retimer(fwnode: &Fwnode) -> Option<Arc<TypecRetimerDev>> {
    CLASS
        .lock()
        .iter()
        .find(|m| m.dev.fwnode() == Some(fwnode))
        .cloned()
}

/// `fwnode_typec_retimer_get`: the retimers behind `fwnode`'s
/// `retimer-switch` connections. `Ok(None)` when none is described;
/// `Err(EPROBE_DEFER)` when one is but has not registered.
pub fn fwnode_typec_retimer_get(fwnode: Option<&Fwnode>) -> Result<Option<TypecRetimer>, i64> {
    let Some(fwnode) = fwnode else {
        return Ok(None);
    };
    let hits = fwnode_connection_find_matches(
        fwnode,
        "retimer-switch",
        TYPEC_MUX_MAX_DEVS,
        |node, id, found| class_match(node, id, found, find_retimer),
    );
    Ok(collect(hits)?.map(|devs| TypecRetimer { devs }))
}

/// `typec_retimer_set`: every retimer in turn; a retimer answering
/// `-EOPNOTSUPP` is passed over, any other error stops. No handle is
/// a successful no-op. May sleep.
pub async fn typec_retimer_set(
    retimer: Option<&TypecRetimer>,
    state: &TypecMuxState,
) -> Result<(), i64> {
    let Some(retimer) = retimer else {
        return Ok(());
    };
    for dev in &retimer.devs {
        match dev.set(state).await {
            Ok(()) => {}
            Err(e) if e == EOPNOTSUPP => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[doc(hidden)]
pub fn __reset_for_test() {
    let members = core::mem::take(&mut *CLASS.lock());
    for m in members {
        m.dev.mark_unregistered();
        crate::typec_mux::sysfs::unpublish(&m.dev);
    }
}
