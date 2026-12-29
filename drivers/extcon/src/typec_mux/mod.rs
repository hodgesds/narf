// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Type-C orientation switches and mode muxes (`/sys/class/typec_mux`).
//!
//! Linux ref: `drivers/usb/typec/mux.c`, `include/linux/usb/typec_mux.h`,
//! and the mux-state vocabulary of `include/linux/usb/typec_altmode.h`,
//! `typec_dp.h`, `typec_tbt.h`, `typec.h` (`struct enter_usb_data`) and
//! `pd.h` (Enter_USB data object).
//!
//! A provider — the hardware that steers a connector's lanes, such as the
//! Intel PMC mux — registers a [`TypecSwitchDev`] (cable orientation) and a
//! [`TypecMuxDev`] (USB / safe / alternate-mode routing) under the firmware
//! node that describes the connector it serves. A consumer — the Type-C
//! port — finds them through its own firmware node's `orientation-switch`
//! and `mode-switch` connections ([`fwnode_typec_switch_get`],
//! [`fwnode_typec_mux_get`]; up to [`TYPEC_MUX_MAX_DEVS`] each) and drives
//! them with [`typec_switch_set`] / [`typec_mux_set`]. A connection that is
//! described but whose provider has not registered is `-EPROBE_DEFER`.
//!
//! Providers may sleep (the Intel PMC mux waits for the PMC's IPC), so a
//! set is a future: consumers await it from task context holding no
//! spinlock. Like Linux's `typec_switch_set` / `typec_mux_set`, the class
//! takes no lock of its own around a provider; a provider serializes its
//! own hardware access.
//!
//! This is the Linux class. [`crate::typec::mux::TypecMux`] is a different
//! thing: the board mux trait TCPC-managed connectors bind by connector name.

extern crate alloc;

pub mod sysfs;
mod tests;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_filesystem::sysfs::Kobject;
use narf_lib::errno::{EEXIST, ENODEV, EOPNOTSUPP, EPROBE_DEFER};
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::fwnode::{fwnode_connection_find_matches, fwnode_property_present, DevconMatch, Fwnode};
use crate::typec::Orientation;
use crate::usb_role::SysfsParent;
use narf_lib::tcb_arena::TcbArc;

/// `TYPEC_MUX_MAX_DEVS`: switches (or muxes) one connector may drive.
pub const TYPEC_MUX_MAX_DEVS: usize = 3;

// ── Mux states (typec_altmode.h, typec_dp.h, typec_tbt.h) ──────────

/// `TYPEC_STATE_SAFE`: USB Safe State.
pub const TYPEC_STATE_SAFE: u64 = 0;
/// `TYPEC_STATE_USB`: USB operation.
pub const TYPEC_STATE_USB: u64 = 1;
/// `TYPEC_STATE_MODAL`: the first alternate-mode specific state.
pub const TYPEC_STATE_MODAL: u64 = 2;
/// `TYPEC_MODE_USB2` .. `TYPEC_MODE_DEBUG` (`enum typec_mode`).
pub const TYPEC_MODE_USB2: u64 = TYPEC_STATE_MODAL;
pub const TYPEC_MODE_USB3: u64 = TYPEC_STATE_MODAL + 1;
pub const TYPEC_MODE_USB4: u64 = TYPEC_STATE_MODAL + 2;
pub const TYPEC_MODE_AUDIO: u64 = TYPEC_STATE_MODAL + 3;
pub const TYPEC_MODE_DEBUG: u64 = TYPEC_STATE_MODAL + 4;

/// `TYPEC_MODAL_STATE(state)`.
pub const fn typec_modal_state(state: u64) -> u64 {
    state + TYPEC_STATE_MODAL
}

/// `USB_TYPEC_DP_SID` / `USB_TYPEC_DP_MODE`.
pub const USB_TYPEC_DP_SID: u16 = 0xff01;
pub const USB_TYPEC_DP_MODE: u8 = 1;
/// `TYPEC_DP_STATE_A` .. `TYPEC_DP_STATE_F`: the DP pin assignment states.
pub const TYPEC_DP_STATE_A: u64 = TYPEC_STATE_MODAL;
pub const TYPEC_DP_STATE_B: u64 = TYPEC_STATE_MODAL + 1;
pub const TYPEC_DP_STATE_C: u64 = TYPEC_STATE_MODAL + 2;
pub const TYPEC_DP_STATE_D: u64 = TYPEC_STATE_MODAL + 3;
pub const TYPEC_DP_STATE_E: u64 = TYPEC_STATE_MODAL + 4;
pub const TYPEC_DP_STATE_F: u64 = TYPEC_STATE_MODAL + 5;

/// DisplayPort Status Update VDO bits (`DP_STATUS_*`).
pub const DP_STATUS_ENABLED: u32 = 1 << 3;
pub const DP_STATUS_PREFER_MULTI_FUNC: u32 = 1 << 4;
pub const DP_STATUS_SWITCH_TO_USB: u32 = 1 << 5;
pub const DP_STATUS_EXIT_DP_MODE: u32 = 1 << 6;
pub const DP_STATUS_HPD_STATE: u32 = 1 << 7;
pub const DP_STATUS_IRQ_HPD: u32 = 1 << 8;
/// DisplayPort Configurations VDO fields (`DP_CONF_*`).
pub const DP_CONF_SIGNALLING_MASK: u32 = 0xf << 2;
pub const DP_CONF_SIGNALLING_SHIFT: u32 = 2;
pub const DP_CONF_CABLE_TYPE_MASK: u32 = 0x3 << 28;
pub const DP_CONF_CABLE_TYPE_SHIFT: u32 = 28;
pub const DP_CONF_CABLE_TYPE_PASSIVE: u32 = 0;
pub const DP_CONF_CABLE_TYPE_RE_TIMER: u32 = 1;
pub const DP_CONF_CABLE_TYPE_RE_DRIVER: u32 = 2;
pub const DP_CONF_CABLE_TYPE_OPTICAL: u32 = 3;

/// `USB_TYPEC_TBT_SID` (`USB_TYPEC_VENDOR_INTEL`) / `TYPEC_TBT_MODE`.
pub const USB_TYPEC_TBT_SID: u16 = 0x8087;
pub const TYPEC_TBT_MODE: u64 = TYPEC_STATE_MODAL;
/// `TBT_ADAPTER(vdo)`: bit 16 of the TBT3 device Discover Mode VDO.
pub const fn tbt_adapter(vdo: u32) -> u32 {
    (vdo >> 16) & 1
}
pub const TBT_ADAPTER_TBT3: u32 = 1;
/// `TBT_CABLE_SPEED(vdo)` / `TBT_CABLE_ROUNDED_SUPPORT(vdo)`.
pub const fn tbt_cable_speed(vdo: u32) -> u32 {
    (vdo >> 16) & 0x7
}
pub const fn tbt_cable_rounded_support(vdo: u32) -> u32 {
    (vdo >> 19) & 0x3
}
pub const TBT_CABLE_OPTICAL: u32 = 1 << 21;
pub const TBT_CABLE_RETIMER: u32 = 1 << 22;
pub const TBT_CABLE_LINK_TRAINING: u32 = 1 << 23;
pub const TBT_ENTER_MODE_ACTIVE_CABLE: u32 = 1 << 24;

/// Enter_USB data object fields (`pd.h` `EUDO_*`).
pub const EUDO_CABLE_SPEED_MASK: u32 = 0x7 << 21;
pub const EUDO_CABLE_SPEED_SHIFT: u32 = 21;
pub const EUDO_CABLE_TYPE_MASK: u32 = 0x3 << 19;
pub const EUDO_CABLE_TYPE_SHIFT: u32 = 19;
pub const EUDO_CABLE_TYPE_PASSIVE: u32 = 0;
pub const EUDO_CABLE_TYPE_RE_TIMER: u32 = 1;
pub const EUDO_CABLE_TYPE_RE_DRIVER: u32 = 2;
pub const EUDO_CABLE_TYPE_OPTICAL: u32 = 3;

/// `struct typec_displayport_data`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TypecDisplayportData {
    /// The partner's last DP Status VDO.
    pub status: u32,
    /// The DP Configure VDO in force.
    pub conf: u32,
}

/// `struct typec_thunderbolt_data`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TypecThunderboltData {
    pub device_mode: u32,
    pub cable_mode: u32,
    pub enter_vdo: u32,
}

/// `struct enter_usb_data`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EnterUsbData {
    pub eudo: u32,
    pub active_link_training: bool,
}

/// The alternate mode a state belongs to (`typec_mux_state.alt`): what
/// providers read of `struct typec_altmode`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TypecAltmodeRef {
    pub svid: u16,
    /// Object position (`typec_altmode.mode`).
    pub mode: u8,
}

/// `typec_mux_state.data`: the mode-specific payload, typed.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum TypecMuxData {
    #[default]
    None,
    DisplayPort(TypecDisplayportData),
    Thunderbolt(TypecThunderboltData),
    EnterUsb(EnterUsbData),
}

/// `struct typec_mux_state`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TypecMuxState {
    pub alt: Option<TypecAltmodeRef>,
    /// `TYPEC_STATE_*`, `TYPEC_MODE_*` or a mode-specific modal state.
    pub mode: u64,
    pub data: TypecMuxData,
}

impl TypecMuxState {
    /// The state `typec_set_mode(port, mode)` sends: no alternate mode, no
    /// data.
    pub const fn mode(mode: u64) -> Self {
        Self {
            alt: None,
            mode,
            data: TypecMuxData::None,
        }
    }
}

/// `enum typec_orientation` values: `TYPEC_ORIENTATION_NONE` = 0,
/// `_NORMAL` = 1, `_REVERSE` = 2.
pub const fn typec_orientation_value(o: Orientation) -> u8 {
    match o {
        Orientation::Unknown => 0,
        Orientation::Normal => 1,
        Orientation::Reversed => 2,
    }
}

/// `typec_orientations[]`, indexed by [`typec_orientation_value`].
pub const TYPEC_ORIENTATIONS: [&str; 3] = ["unknown", "normal", "reverse"];

/// `typec_find_orientation`: the orientation a firmware string names.
pub fn typec_find_orientation(name: &str) -> Option<Orientation> {
    match TYPEC_ORIENTATIONS.iter().position(|s| *s == name)? {
        0 => Some(Orientation::Unknown),
        1 => Some(Orientation::Normal),
        _ => Some(Orientation::Reversed),
    }
}

// ── Providers ────────────────────────────────────────────────────

/// A provider's set in progress. Providers may sleep in it.
pub type TypecMuxFuture<'a> =
    Pin<alloc::boxed::Box<dyn Future<Output = Result<(), i64>> + Send + 'a>>;

/// `typec_switch_set_fn_t`. Errors are positive Linux errnos. May sleep:
/// the class calls it from task context with no spinlock held.
pub trait TypecSwitchOps: Send + Sync {
    fn set(&self, orientation: Orientation) -> TypecMuxFuture<'_>;
}

/// `typec_mux_set_fn_t`, as [`TypecSwitchOps`].
pub trait TypecMuxOps: Send + Sync {
    fn set(&self, state: TypecMuxState) -> TypecMuxFuture<'_>;
}

/// `struct typec_switch_desc`.
pub struct TypecSwitchDesc {
    pub fwnode: Option<Fwnode>,
    /// `desc->name`; `None` names the switch after its parent.
    pub name: Option<String>,
    /// `dev_name(parent)`.
    pub parent_name: String,
    pub parent: SysfsParent,
    pub ops: Arc<dyn TypecSwitchOps>,
}

/// `struct typec_mux_desc`.
pub struct TypecMuxDesc {
    pub fwnode: Option<Fwnode>,
    pub name: Option<String>,
    pub parent_name: String,
    pub parent: SysfsParent,
    pub ops: Arc<dyn TypecMuxOps>,
}

impl core::fmt::Debug for TypecSwitchDesc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TypecSwitchDesc")
            .field("fwnode", &self.fwnode)
            .field("name", &self.name)
            .field("parent_name", &self.parent_name)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for TypecMuxDesc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TypecMuxDesc")
            .field("fwnode", &self.fwnode)
            .field("name", &self.name)
            .field("parent_name", &self.parent_name)
            .finish_non_exhaustive()
    }
}

/// The device half both class members share.
#[derive(Debug)]
pub struct ClassDevice {
    name: String,
    fwnode: Option<Fwnode>,
    /// The class the device sits in (`typec_mux`, `typec_retimer`).
    class: &'static str,
    /// `typec_switch_dev_type.name` / `typec_mux_dev_type.name`.
    devtype: &'static str,
    registered: AtomicBool,
    kobj: IrqSafeSpinLock<Option<TcbArc<Kobject>>>,
    parent: IrqSafeSpinLock<Option<TcbArc<Kobject>>>,
}

impl ClassDevice {
    pub(crate) fn new(
        name: String,
        fwnode: Option<Fwnode>,
        class: &'static str,
        devtype: &'static str,
    ) -> Self {
        Self {
            name,
            fwnode,
            class,
            devtype,
            registered: AtomicBool::new(true),
            kobj: IrqSafeSpinLock::new(None),
            parent: IrqSafeSpinLock::new(None),
        }
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn fwnode(&self) -> Option<&Fwnode> {
        self.fwnode.as_ref()
    }
    pub fn devtype(&self) -> &'static str {
        self.devtype
    }
    pub fn class_name(&self) -> &'static str {
        self.class
    }
    pub fn is_registered(&self) -> bool {
        self.registered.load(Ordering::Acquire)
    }
    pub(crate) fn mark_unregistered(&self) {
        self.registered.store(false, Ordering::Release);
    }
    /// The device's sysfs node, once published.
    pub fn kobject(&self) -> Option<TcbArc<Kobject>> {
        self.kobj.lock().clone()
    }
}

/// `struct typec_switch_dev`.
pub struct TypecSwitchDev {
    dev: ClassDevice,
    ops: Arc<dyn TypecSwitchOps>,
}

/// `struct typec_mux_dev`.
pub struct TypecMuxDev {
    dev: ClassDevice,
    ops: Arc<dyn TypecMuxOps>,
}

impl core::fmt::Debug for TypecSwitchDev {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TypecSwitchDev")
            .field("dev", &self.dev)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for TypecMuxDev {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TypecMuxDev")
            .field("dev", &self.dev)
            .finish_non_exhaustive()
    }
}

impl TypecSwitchDev {
    pub fn device(&self) -> &ClassDevice {
        &self.dev
    }
    pub fn name(&self) -> &str {
        self.dev.name()
    }
    /// `sw_dev->set(sw_dev, orientation)`; `-ENODEV` once unregistered (a
    /// stale consumer handle never reaches a provider that has gone). May
    /// sleep.
    pub async fn set(&self, orientation: Orientation) -> Result<(), i64> {
        if !self.dev.is_registered() {
            return Err(ENODEV);
        }
        self.ops.set(orientation).await
    }
}

impl TypecMuxDev {
    pub fn device(&self) -> &ClassDevice {
        &self.dev
    }
    pub fn name(&self) -> &str {
        self.dev.name()
    }
    /// `mux_dev->set(mux_dev, state)`; `-ENODEV` once unregistered. May
    /// sleep.
    pub async fn set(&self, state: &TypecMuxState) -> Result<(), i64> {
        if !self.dev.is_registered() {
            return Err(ENODEV);
        }
        self.ops.set(*state).await
    }
}

#[derive(Clone)]
enum Member {
    Switch(Arc<TypecSwitchDev>),
    Mux(Arc<TypecMuxDev>),
}

impl Member {
    fn dev(&self) -> &ClassDevice {
        match self {
            Member::Switch(s) => &s.dev,
            Member::Mux(m) => &m.dev,
        }
    }
}

/// The class's device list (`typec_mux_class`): switches and muxes share
/// one namespace, as they share one class.
static CLASS: SharedRegistryLock<Vec<Member>> = SharedRegistryLock::new(Vec::new());

fn class_add(member: Member) -> Result<(), i64> {
    let mut class = CLASS.lock();
    if class.iter().any(|m| m.dev().name == member.dev().name) {
        // device_add of a duplicate name.
        return Err(EEXIST);
    }
    class.push(member);
    Ok(())
}

pub(crate) fn publish(dev: &ClassDevice, parent: &SysfsParent) {
    match parent {
        SysfsParent::Virtual => sysfs::publish(dev, None),
        SysfsParent::Device(p) => sysfs::publish(dev, Some(p)),
        SysfsParent::Deferred => {}
    }
}

/// `typec_switch_register`: name the switch `<desc.name or parent>-switch`,
/// add it to the class and publish it as `desc.parent` says. `-EEXIST` for
/// a name the class already has. Connectors whose switch lookup was
/// deferred retry their last orientation, as class work started outside
/// the caller ([`crate::typec::retry_deferred_typec_muxes`]).
pub fn typec_switch_register(desc: TypecSwitchDesc) -> Result<Arc<TypecSwitchDev>, i64> {
    let _shared = SharedAllocScope::enter();
    narf_memory::debug_assert_shared(&*desc.ops);
    let name = format!(
        "{}-switch",
        desc.name.as_deref().unwrap_or(desc.parent_name.as_str())
    );
    let sw = Arc::new(TypecSwitchDev {
        dev: ClassDevice::new(name, desc.fwnode, "typec_mux", "orientation_switch"),
        ops: desc.ops,
    });
    class_add(Member::Switch(sw.clone()))?;
    publish(&sw.dev, &desc.parent);
    crate::typec::retry_deferred_typec_muxes();
    Ok(sw)
}

/// `typec_mux_register`: as [`typec_switch_register`], named `<name>-mux`.
pub fn typec_mux_register(desc: TypecMuxDesc) -> Result<Arc<TypecMuxDev>, i64> {
    let _shared = SharedAllocScope::enter();
    narf_memory::debug_assert_shared(&*desc.ops);
    let name = format!(
        "{}-mux",
        desc.name.as_deref().unwrap_or(desc.parent_name.as_str())
    );
    let mux = Arc::new(TypecMuxDev {
        dev: ClassDevice::new(name, desc.fwnode, "typec_mux", "mode_switch"),
        ops: desc.ops,
    });
    class_add(Member::Mux(mux.clone()))?;
    publish(&mux.dev, &desc.parent);
    crate::typec::retry_deferred_typec_muxes();
    Ok(mux)
}

fn class_remove(dev: &ClassDevice) {
    dev.registered.store(false, Ordering::Release);
    CLASS
        .lock()
        .retain(|m| !core::ptr::eq(m.dev() as *const _, dev as *const _));
    sysfs::unpublish(dev);
}

/// `typec_switch_unregister`: lookups no longer find it, sets through a
/// handle still held answer `-ENODEV`, and its node goes with `KOBJ_REMOVE`.
pub fn typec_switch_unregister(sw: &Arc<TypecSwitchDev>) {
    class_remove(&sw.dev);
}

/// `typec_mux_unregister`.
pub fn typec_mux_unregister(mux: &Arc<TypecMuxDev>) {
    class_remove(&mux.dev);
}

/// Publish a [`SysfsParent::Deferred`] switch under its parent node.
pub fn typec_switch_publish_under(sw: &Arc<TypecSwitchDev>, parent: &TcbArc<Kobject>) {
    if sw.dev.is_registered() {
        sysfs::publish(&sw.dev, Some(parent));
    }
}

/// Publish a [`SysfsParent::Deferred`] mux under its parent node.
pub fn typec_mux_publish_under(mux: &Arc<TypecMuxDev>, parent: &TcbArc<Kobject>) {
    if mux.dev.is_registered() {
        sysfs::publish(&mux.dev, Some(parent));
    }
}

/// The class members' names, in registration order.
pub fn typec_mux_class_names() -> Vec<String> {
    CLASS.lock().iter().map(|m| m.dev().name.clone()).collect()
}

// ── Consumers ────────────────────────────────────────────────────

/// `struct typec_switch`: the switches one connector drives.
#[derive(Clone, Debug)]
pub struct TypecSwitch {
    devs: Vec<Arc<TypecSwitchDev>>,
}

/// `struct typec_mux`: the muxes one connector drives.
#[derive(Clone, Debug)]
pub struct TypecMux {
    devs: Vec<Arc<TypecMuxDev>>,
}

impl TypecSwitch {
    pub fn devices(&self) -> &[Arc<TypecSwitchDev>] {
        &self.devs
    }
}

impl TypecMux {
    pub fn devices(&self) -> &[Arc<TypecMuxDev>] {
        &self.devs
    }
}

fn find_switch(fwnode: &Fwnode) -> Option<Arc<TypecSwitchDev>> {
    CLASS.lock().iter().find_map(|m| match m {
        Member::Switch(s) if s.dev.fwnode.as_ref() == Some(fwnode) => Some(s.clone()),
        _ => None,
    })
}

fn find_mux(fwnode: &Fwnode) -> Option<Arc<TypecMuxDev>> {
    CLASS.lock().iter().find_map(|m| match m {
        Member::Mux(x) if x.dev.fwnode.as_ref() == Some(fwnode) => Some(x.clone()),
        _ => None,
    })
}

/// The class matchers (`typec_switch_match` / `typec_mux_match`): a graph
/// remote must carry the connection property; a described device that has
/// not registered defers; one already found is skipped.
pub(crate) fn class_match<T>(
    fwnode: &Fwnode,
    id: Option<&str>,
    found: &[Result<Arc<T>, i64>],
    find: impl Fn(&Fwnode) -> Option<Arc<T>>,
) -> DevconMatch<Arc<T>> {
    if let Some(id) = id {
        if !fwnode_property_present(fwnode, id) {
            return None;
        }
    }
    let Some(dev) = find(fwnode) else {
        return Some(Err(EPROBE_DEFER));
    };
    if found
        .iter()
        .any(|f| matches!(f, Ok(d) if Arc::ptr_eq(d, &dev)))
    {
        return None;
    }
    Some(Ok(dev))
}

/// Collect a lookup's answers as `fwnode_typec_*_get` does: none is no
/// handle (`NULL`), any error is that error.
pub(crate) fn collect<T>(hits: Vec<Result<Arc<T>, i64>>) -> Result<Option<Vec<Arc<T>>>, i64> {
    if hits.is_empty() {
        return Ok(None);
    }
    let mut devs = Vec::with_capacity(hits.len());
    for hit in hits {
        devs.push(hit?);
    }
    Ok(Some(devs))
}

/// `fwnode_typec_switch_get`: the switches behind `fwnode`'s
/// `orientation-switch` connections. `Ok(None)` when none is described;
/// `Err(EPROBE_DEFER)` when one is but has not registered.
pub fn fwnode_typec_switch_get(fwnode: Option<&Fwnode>) -> Result<Option<TypecSwitch>, i64> {
    let Some(fwnode) = fwnode else {
        return Ok(None);
    };
    let hits = fwnode_connection_find_matches(
        fwnode,
        "orientation-switch",
        TYPEC_MUX_MAX_DEVS,
        |node, id, found| class_match(node, id, found, find_switch),
    );
    Ok(collect(hits)?.map(|devs| TypecSwitch { devs }))
}

/// `fwnode_typec_mux_get`: the muxes behind `fwnode`'s `mode-switch`
/// connections.
pub fn fwnode_typec_mux_get(fwnode: Option<&Fwnode>) -> Result<Option<TypecMux>, i64> {
    let Some(fwnode) = fwnode else {
        return Ok(None);
    };
    let hits = fwnode_connection_find_matches(
        fwnode,
        "mode-switch",
        TYPEC_MUX_MAX_DEVS,
        |node, id, found| class_match(node, id, found, find_mux),
    );
    Ok(collect(hits)?.map(|devs| TypecMux { devs }))
}

/// `typec_switch_set`: every switch in turn; a switch answering
/// `-EOPNOTSUPP` is passed over, any other error stops. No handle is a
/// successful no-op. May sleep.
pub async fn typec_switch_set(
    sw: Option<&TypecSwitch>,
    orientation: Orientation,
) -> Result<(), i64> {
    let Some(sw) = sw else {
        return Ok(());
    };
    for dev in &sw.devs {
        match dev.set(orientation).await {
            Ok(()) => {}
            Err(e) if e == EOPNOTSUPP => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// `typec_mux_set`, with [`typec_switch_set`]'s error rule. May sleep.
pub async fn typec_mux_set(mux: Option<&TypecMux>, state: &TypecMuxState) -> Result<(), i64> {
    let Some(mux) = mux else {
        return Ok(());
    };
    for dev in &mux.devs {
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
        m.dev().registered.store(false, Ordering::Release);
        sysfs::unpublish(m.dev());
    }
}
