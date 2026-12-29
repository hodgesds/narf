// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `typec` bus: alternate-mode drivers, and the calls through which an
//! alternate-mode driver and a port driver talk about one mode.
//!
//! A partner mode is offered to the registered drivers whose SVID table
//! names it (`typec_match`); binding needs a port mode of the same SVID
//! (`typec_probe`), links the pair (`port` / `partner`) and adds the
//! driver's groups. The mode driver drives Enter / Exit / VDMs through the
//! port mode's ops ([`typec_altmode_enter`], [`typec_altmode_exit`],
//! [`typec_altmode_vdm`]); the port driver answers through the partner
//! mode's ops ([`typec_altmode_vdm`], [`typec_altmode_attention`]). Mode
//! states reach the port's mux with the port mode as `state.alt`
//! ([`typec_altmode_notify`], and the safe state around Enter / Exit).
//!
//! Ops and driver callbacks run with no class lock held. Ops may sleep:
//! they are futures, awaited from task context. Work a driver defers (a
//! response VDM, its state machine) is started with
//! [`typec_altmode_schedule_work`], the class's work spawner.
//!
//! Linux ref: `drivers/usb/typec/bus.c` (`typec_altmode_set_mux`,
//! `typec_altmode_set_state`, `typec_altmode_notify`, `typec_altmode_enter`,
//! `typec_altmode_exit`, `typec_altmode_attention`, `typec_altmode_vdm`,
//! `__typec_altmode_register_driver`, `typec_match`, `typec_probe`,
//! `typec_remove`, `typec_altmode_create_links`) and `drivers/base/dd.c`
//! (`really_probe`, `driver_sysfs_add`, `driver_bound`).
//!
//! LINUX-GAP: the bus has no `drivers_probe` / `drivers_autoprobe` and its drivers no
//! `bind` / `unbind` files. The safe state a removed active mode returns to
//! is set as class work, after the removal, where Linux sets it inline.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;

use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_writable_attr, kobject_emit_uevent,
    kobject_notify, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;
use narf_lib::errno::{ENODEV, EOPNOTSUPP, EPERM, EPROBE_DEFER};
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::SharedRegistryLock;

use super::altmodes::{
    all_partner_modes, bus_dir, refresh_uevent, typec_altmode_update_active, AltmodeParent,
    TypecAltmode,
};
use crate::fwnode::relative_link;
use crate::typec_mux::{TypecAltmodeRef, TypecMuxData, TypecMuxState, TYPEC_STATE_SAFE};
use crate::usb_role::sysfs::store_error;
use crate::usb_role::UsbRoleWork;
use narf_lib::tcb_arena::TcbArc;

/// An op in progress. Ops may sleep.
pub type AltmodeFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// `struct typec_altmode_ops`. A port driver installs them on its port
/// modes, an alternate-mode driver on the partner mode it binds. An op the
/// implementation does not have returns `None` (Linux's NULL op); returning
/// the future must have no effect until it is awaited. Errors are positive
/// Linux errnos.
pub trait TypecAltmodeOps: Send + Sync {
    /// `enter`: Enter Mode with an optional VDO.
    fn enter<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        _vdo: Option<u32>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        None
    }
    /// `exit`: Exit Mode.
    fn exit<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        None
    }
    /// `attention`: the partner's Attention VDO.
    fn attention<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        _vdo: u32,
    ) -> Option<AltmodeFuture<'a, ()>> {
        None
    }
    /// `vdm`: a Structured VDM (header and data objects).
    fn vdm<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        _header: u32,
        _vdo: &'a [u32],
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        None
    }
    /// `notify`: the other side's mode state.
    fn notify<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        _conf: u64,
        _data: &'a TypecMuxData,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        None
    }
    /// `activate`: enter (`true`) or leave the mode on user request.
    fn activate<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        _activate: bool,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        None
    }
}

/// `struct typec_cable_ops`: a port driver's SOP' operations,
/// installed on its port modes with
/// [`typec_port_register_cable_ops`]; the ops are called with the
/// cable plug mode they act on.
/// An op the implementation does not have returns `None` (Linux's
/// NULL op); returning the future must have no effect until it is
/// awaited. Errors are positive Linux errnos.
pub trait TypecCableOps: Send + Sync {
    /// `enter`: Enter Mode on the plug, with an optional VDO.
    fn enter<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        _vdo: Option<u32>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        None
    }
    /// `exit`: Exit Mode on the plug.
    fn exit<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        None
    }
    /// `vdm`: a Structured VDM to the plug (header and data objects).
    fn vdm<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        _header: u32,
        _vdo: &'a [u32],
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        None
    }
}

/// `struct typec_altmode_driver`.
pub trait TypecAltmodeDriver: Send + Sync {
    /// `driver.name`: the `/sys/bus/typec/drivers/<name>` directory.
    fn name(&self) -> &'static str;
    /// `id_table`: the SVIDs the driver binds.
    fn svids(&self) -> &'static [u16];
    /// `probe`. Runs with no class lock held; may start work, not wait.
    fn probe(&self, alt: &Arc<TypecAltmode>) -> Result<(), i64>;
    /// `remove`.
    fn remove(&self, alt: &Arc<TypecAltmode>);
    /// `driver.dev_groups`: attribute groups the bound mode's node gets
    /// after a successful probe (or when the node is published later),
    /// removed at unbind.
    fn dev_groups(&self) -> &'static [AltmodeAttributeGroup] {
        &[]
    }
}

/// A driver's attribute (`struct device_attribute`). `show` renders it
/// from the bound mode; with `store` it is writable, and the writer waits
/// for the store's future. Errors are positive errnos.
#[derive(Debug)]
pub struct AltmodeAttribute {
    pub name: &'static str,
    pub show: fn(&Arc<TypecAltmode>) -> String,
    pub store: Option<AltmodeStore>,
}

/// An attribute's store: the bound mode and the bytes written.
pub type AltmodeStore = fn(Arc<TypecAltmode>, Vec<u8>) -> AltmodeFuture<'static, Result<(), i64>>;

/// A named attribute group (`struct attribute_group` with `.name`): a
/// directory of attributes in the bound mode's node.
#[derive(Debug)]
pub struct AltmodeAttributeGroup {
    pub name: &'static str,
    pub attrs: &'static [AltmodeAttribute],
}

/// `sysfs_notify(&adev->dev.kobj, group, attr)`: wake pollers of `attr`
/// in the mode's node, or in its directory `group`.
pub fn typec_altmode_sysfs_notify(alt: &TypecAltmode, group: Option<&str>, attr: &str) {
    let Some(node) = alt.kobject() else {
        return;
    };
    let dir = match group {
        Some(g) => node.get_child(g),
        None => Some(node),
    };
    if let Some(dir) = dir {
        kobject_notify(&dir, attr);
    }
}

/// `device_add_groups(dev, drv->dev_groups)`.
fn add_groups(alt: &Arc<TypecAltmode>, node: &TcbArc<Kobject>, groups: &[AltmodeAttributeGroup]) {
    for group in groups {
        node.remove_child(group.name);
        let dir = Kobject::new_child(node.clone(), group.name);
        for attr in group.attrs {
            let weak = Arc::downgrade(alt);
            let show = attr.show;
            let show = move || weak.upgrade().map(|a| show(&a)).unwrap_or_default();
            match attr.store {
                Some(store) => {
                    let weak = Arc::downgrade(alt);
                    kobject_add_writable_attr(&dir, attr.name, show, move |buf| {
                        let a = weak.upgrade().ok_or(FsError::NoDevice)?;
                        narf_filesystem::wait_sync(store(a, buf.to_vec())).map_err(store_error)
                    });
                }
                None => kobject_add_attr(&dir, attr.name, show),
            }
        }
    }
}

static DRIVERS: SharedRegistryLock<Vec<Arc<dyn TypecAltmodeDriver>>> =
    SharedRegistryLock::new(Vec::new());

/// `/sys/bus/typec`: created by the class init (`typec_init` registers the
/// bus with the class).
pub fn typec_bus_init() {
    let _ = bus_dir();
}

/// Start deferred alternate-mode work (`schedule_work`): as a task once
/// the port drivers installed the executor's spawn as the class's work
/// spawner, else in the caller.
pub fn typec_altmode_schedule_work(work: UsbRoleWork) {
    crate::usb_role::run_work(work);
}

fn driver_dir(name: &str) -> TcbArc<Kobject> {
    get_or_create_child(&get_or_create_child(&bus_dir(), "drivers"), name)
}

/// `__typec_altmode_register_driver`: add the driver (replacing one of the
/// same name) and bind it to the matching partner modes already
/// registered (`driver_attach`).
pub fn typec_altmode_register_driver(drv: Arc<dyn TypecAltmodeDriver>) {
    let _shared = SharedAllocScope::enter();
    narf_memory::debug_assert_shared(&*drv);
    {
        let mut drivers = DRIVERS.lock();
        drivers.retain(|d| d.name() != drv.name());
        drivers.push(drv.clone());
    }
    let _ = driver_dir(drv.name());
    for alt in all_partner_modes() {
        if alt.driver().is_none() && matches(&*drv, &alt) {
            let _ = really_probe(&alt, &drv);
        }
    }
}

/// `typec_altmode_unregister_driver`: unbind the driver from its modes and
/// drop it.
pub fn typec_altmode_unregister_driver(name: &str) {
    let drv = {
        let mut drivers = DRIVERS.lock();
        let Some(pos) = drivers.iter().position(|d| d.name() == name) else {
            return;
        };
        drivers.remove(pos)
    };
    for alt in all_partner_modes() {
        if alt.driver().is_some_and(|d| Arc::ptr_eq(&d, &drv)) {
            bus_remove_device(&alt);
        }
    }
    if let Some(drivers) = bus_dir().get_child("drivers") {
        drivers.remove_child(name);
    }
}

/// The registered drivers' names.
pub fn typec_altmode_driver_names() -> Vec<&'static str> {
    DRIVERS.lock().iter().map(|d| d.name()).collect()
}

/// `typec_match`: only partner modes, by SVID.
fn matches(drv: &dyn TypecAltmodeDriver, alt: &TypecAltmode) -> bool {
    alt.parent() == AltmodeParent::Partner && drv.svids().contains(&alt.svid())
}

/// `bus_probe_device`: the first matching driver that binds.
pub(crate) fn bus_probe_device(alt: &Arc<TypecAltmode>) {
    if alt.parent() != AltmodeParent::Partner {
        return;
    }
    let drivers: Vec<Arc<dyn TypecAltmodeDriver>> = DRIVERS.lock().clone();
    for drv in drivers {
        if matches(&*drv, alt) && really_probe(alt, &drv).is_ok() {
            return;
        }
    }
}

/// `really_probe` + `typec_probe`: `-ENODEV` when the port has no mode of
/// the SVID; the `port` / `partner` links, the driver's probe, its groups,
/// `KOBJ_BIND`.
fn really_probe(alt: &Arc<TypecAltmode>, drv: &Arc<dyn TypecAltmodeDriver>) -> Result<(), i64> {
    if !alt.is_registered() {
        return Err(ENODEV);
    }
    // Fail if the port does not support the alternate mode.
    let port = alt.partner().ok_or(ENODEV)?;
    alt.set_driver(Some(drv.clone()));
    create_links(alt, &port);
    if let Err(e) = drv.probe(alt) {
        remove_links(alt, &port);
        alt.set_driver(None);
        return Err(e);
    }
    driver_sysfs_add(alt);
    Ok(())
}

/// `driver_sysfs_add` + the driver's groups + `driver_bound`'s
/// `KOBJ_BIND`, once the bound mode has a node.
pub(crate) fn driver_sysfs_add(alt: &Arc<TypecAltmode>) {
    let (Some(drv), Some(node)) = (alt.driver(), alt.kobject()) else {
        return;
    };
    if node.get_symlink("driver").is_some() {
        return;
    }
    if let Some(port) = alt.partner() {
        create_links(alt, &port);
    }
    let dir = driver_dir(drv.name());
    if let Some(name) = alt.name() {
        dir.add_symlink(name, relative_link(&dir, &node));
    }
    node.add_symlink("driver", relative_link(&node, &dir));
    refresh_uevent(alt);
    add_groups(alt, &node, drv.dev_groups());
    kobject_emit_uevent(&node, UeventAction::Bind);
}

/// `typec_altmode_create_links`.
fn create_links(alt: &TypecAltmode, port: &TypecAltmode) {
    let (Some(node), Some(port_node)) = (alt.kobject(), port.kobject()) else {
        return;
    };
    node.add_symlink("port", relative_link(&node, &port_node));
    port_node.add_symlink("partner", relative_link(&port_node, &node));
}

/// `typec_altmode_remove_links`.
fn remove_links(alt: &TypecAltmode, port: &TypecAltmode) {
    if let Some(port_node) = port.kobject() {
        port_node.remove_symlink("partner");
    }
    if let Some(node) = alt.kobject() {
        node.remove_symlink("port");
    }
}

/// `device_release_driver` + `typec_remove`: the links, the driver's
/// remove, an active mode back to the safe state and inactive, the
/// driver's `desc` and ops dropped, `KOBJ_UNBIND`.
pub(crate) fn bus_remove_device(alt: &Arc<TypecAltmode>) {
    let Some(drv) = alt.driver() else {
        return;
    };
    if let Some(port) = alt.partner() {
        remove_links(alt, &port);
    }
    drv.remove(alt);
    if alt.is_active() {
        // typec_altmode_set_state(adev, TYPEC_STATE_SAFE, NULL), as class
        // work: the mux provider may sleep.
        if let Some(port) = alt.partner() {
            typec_altmode_schedule_work(Box::pin(async move {
                let _ = set_switches(&port, TYPEC_STATE_SAFE, TypecMuxData::None).await;
            }));
        }
        typec_altmode_update_active(alt, false);
    }
    alt.set_description(None);
    alt.set_ops(None);
    alt.set_drvdata(None);
    alt.set_driver(None);
    if let Some(node) = alt.kobject() {
        for group in drv.dev_groups() {
            node.remove_child(group.name);
        }
        node.remove_symlink("driver");
        if let (Some(dir), Some(name)) = (
            bus_dir()
                .get_child("drivers")
                .and_then(|d| d.get_child(drv.name())),
            alt.name(),
        ) {
            dir.remove_symlink(&name);
        }
        refresh_uevent(alt);
        kobject_emit_uevent(&node, UeventAction::Unbind);
    }
}

// ── The mode calls ────────────────────────────────────────────────────

/// `typec_altmode_set_switches`: the port mode's mux and retimer — the
/// port's — get `conf` with the port mode as `alt`, mux first
/// (`typec_altmode_set_mux`, then `typec_altmode_set_retimer`).
///
/// A described mux or retimer that has not registered yet answers
/// `-EPROBE_DEFER`; the port keeps the state and applies it when the
/// provider registers, so the mode goes on. (Linux defers registering
/// the port mode itself until both exist, so the mode never runs
/// without them.)
async fn set_switches(port_mode: &TypecAltmode, conf: u64, data: TypecMuxData) -> Result<(), i64> {
    let Some(conn) = port_mode.connector() else {
        return Ok(());
    };
    let state = TypecMuxState {
        alt: Some(TypecAltmodeRef {
            svid: port_mode.svid(),
            mode: port_mode.mode(),
        }),
        mode: conf,
        data,
    };
    match conn.typec_altmode_set_mux(state).await {
        Err(EPROBE_DEFER) => {}
        Err(e) => return Err(e),
        Ok(()) => {}
    }
    match conn.typec_altmode_set_retimer(state).await {
        Err(EPROBE_DEFER) => Ok(()),
        r => r,
    }
}

/// `typec_altmode_set_state`: the switches of `adev`'s port mode.
async fn set_state(adev: &Arc<TypecAltmode>, conf: u64, data: TypecMuxData) -> Result<(), i64> {
    if adev.is_port() {
        set_switches(adev, conf, data).await
    } else {
        match adev.partner() {
            Some(port) => set_switches(&port, conf, data).await,
            None => Ok(()),
        }
    }
}

/// `typec_altmode_notify`: the mux of the pair's port mode gets `conf` and
/// `data`, then the other side's `notify`. `-ENODEV` for an unpaired mode.
pub async fn typec_altmode_notify(
    adev: &Arc<TypecAltmode>,
    conf: u64,
    data: TypecMuxData,
) -> Result<(), i64> {
    let partner = adev.partner().ok_or(ENODEV)?;
    if adev.is_port() {
        set_switches(adev, conf, data).await?;
    } else {
        set_switches(&partner, conf, data).await?;
    }
    if let Some(ops) = partner.ops() {
        if let Some(fut) = ops.notify(&partner, conf, &data) {
            return fut.await;
        }
    }
    Ok(())
}

/// `typec_altmode_enter`: nothing for an active mode; `-EOPNOTSUPP` when
/// the other side has no `enter`, `-EPERM` while the port mode is
/// disabled; else the safe state, then the other side's `enter`.
pub async fn typec_altmode_enter(adev: &Arc<TypecAltmode>, vdo: Option<u32>) -> Result<(), i64> {
    if adev.is_active() {
        return Ok(());
    }
    let pdev = adev.partner().ok_or(ENODEV)?;
    let ops = pdev.ops().ok_or(EOPNOTSUPP)?;
    let fut = ops.enter(&pdev, vdo).ok_or(EOPNOTSUPP)?;
    if pdev.is_port() && !pdev.is_active() {
        return Err(EPERM);
    }
    // Moving to USB Safe State.
    set_state(adev, TYPEC_STATE_SAFE, TypecMuxData::None).await?;
    fut.await
}

/// `typec_altmode_exit`: nothing for an inactive mode; `-EOPNOTSUPP`
/// without the other side's `exit`; else the safe state, then `exit`.
pub async fn typec_altmode_exit(adev: &Arc<TypecAltmode>) -> Result<(), i64> {
    if !adev.is_active() {
        return Ok(());
    }
    let pdev = adev.partner().ok_or(ENODEV)?;
    let ops = pdev.ops().ok_or(EOPNOTSUPP)?;
    let fut = ops.exit(&pdev).ok_or(EOPNOTSUPP)?;
    set_state(adev, TYPEC_STATE_SAFE, TypecMuxData::None).await?;
    fut.await
}

/// `typec_altmode_attention`: hand the Attention VDO to the other side;
/// `-ENODEV` for an unpaired mode.
pub async fn typec_altmode_attention(adev: &Arc<TypecAltmode>, vdo: u32) -> Result<(), i64> {
    let pdev = adev.partner().ok_or(ENODEV)?;
    if let Some(ops) = pdev.ops() {
        if let Some(fut) = ops.attention(&pdev, vdo) {
            fut.await;
        }
    }
    Ok(())
}

/// `typec_altmode_vdm`: hand a Structured VDM to the other side;
/// `-ENODEV` unpaired, `-EOPNOTSUPP` without its `vdm`.
pub async fn typec_altmode_vdm(
    adev: &Arc<TypecAltmode>,
    header: u32,
    vdo: &[u32],
) -> Result<(), i64> {
    let pdev = adev.partner().ok_or(ENODEV)?;
    let ops = pdev.ops().ok_or(EOPNOTSUPP)?;
    let fut = ops.vdm(&pdev, header, vdo).ok_or(EOPNOTSUPP)?;
    fut.await
}

/// `typec_port_register_cable_ops`: install `ops` on every port
/// mode in `altmodes`.
pub fn typec_port_register_cable_ops(altmodes: &[Arc<TypecAltmode>], ops: Arc<dyn TypecCableOps>) {
    for alt in altmodes {
        alt.set_cable_ops(Some(ops.clone()));
    }
}

/// The plug mode and cable ops a cable call on partner mode `adev`
/// resolves to: the plug at `sop` (0 = SOP', 1 = SOP'') and the ops
/// on the paired port mode. `-ENODEV` without the plug or the port
/// mode, `-EOPNOTSUPP` without ops.
fn cable_target(
    adev: &Arc<TypecAltmode>,
    sop: u8,
) -> Result<(Arc<TypecAltmode>, Arc<dyn TypecCableOps>), i64> {
    let plug = adev.plug(sop).ok_or(ENODEV)?;
    let port = adev.partner().ok_or(ENODEV)?;
    let ops = port.cable_ops().ok_or(EOPNOTSUPP)?;
    Ok((plug, ops))
}

/// `typec_cable_altmode_enter`: Enter Mode on the cable plug at
/// `sop` of partner mode `adev`. Nothing for an active plug mode;
/// `-EOPNOTSUPP` when the port driver registered no cable ops (as
/// UCSI does not: its PPM owns SOP').
pub async fn typec_cable_altmode_enter(
    adev: &Arc<TypecAltmode>,
    sop: u8,
    vdo: Option<u32>,
) -> Result<(), i64> {
    if let Some(plug) = adev.plug(sop) {
        if plug.is_active() {
            return Ok(());
        }
    }
    let (plug, ops) = cable_target(adev, sop)?;
    let fut = ops.enter(&plug, vdo).ok_or(EOPNOTSUPP)?;
    fut.await
}

/// `typec_cable_altmode_exit`: nothing for an inactive plug mode;
/// `-EOPNOTSUPP` without cable ops.
pub async fn typec_cable_altmode_exit(adev: &Arc<TypecAltmode>, sop: u8) -> Result<(), i64> {
    if let Some(plug) = adev.plug(sop) {
        if !plug.is_active() {
            return Ok(());
        }
    }
    let (plug, ops) = cable_target(adev, sop)?;
    let fut = ops.exit(&plug).ok_or(EOPNOTSUPP)?;
    fut.await
}

/// `typec_cable_altmode_vdm`: a Structured VDM to the cable plug at
/// `sop`; `-EOPNOTSUPP` without cable ops.
pub async fn typec_cable_altmode_vdm(
    adev: &Arc<TypecAltmode>,
    sop: u8,
    header: u32,
    vdo: &[u32],
) -> Result<(), i64> {
    let (plug, ops) = cable_target(adev, sop)?;
    let fut = ops.vdm(&plug, header, vdo).ok_or(EOPNOTSUPP)?;
    fut.await
}

/// The `drivers/<name>` entries' names, for tests.
#[doc(hidden)]
pub fn __driver_dir_entries(name: &str) -> Vec<String> {
    driver_dir(name).symlink_names()
}
