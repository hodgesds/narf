// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB role switch class (`/sys/class/usb_role`).
//!
//! Linux ref: `drivers/usb/roles/class.c` + `include/linux/usb/role.h`.
//!
//! A USB role switch selects the data role — host, device or none — of the
//! USB controller (or the mux in front of separate host and device
//! controllers) behind one connector. The provider that owns that hardware
//! (a dual-role controller, a platform mux, the Intel xHCI DRD block)
//! registers a [`UsbRoleSwitch`] with a [`UsbRoleSwitchOps::set`] callback;
//! a consumer that knows which role the connector should have — a Type-C
//! port driver (TCPM, UCSI) on attach and data-role swap, or userspace
//! through `role` when the provider allows it — finds the switch through
//! its firmware node ([`fwnode_usb_role_switch_get`]) and calls
//! [`usb_role_switch_set_role`].
//!
//! Every successful set caches the role and emits a `KOBJ_CHANGE` uevent
//! carrying `USB_ROLE_SWITCH=<name>`; [`usb_role_switch_get_role`] reads
//! the hardware through the provider's `get` when it has one, the cached
//! role otherwise.
//!
//! **Sleeping.** A provider may sleep in `set` and `get` (the Intel xHCI
//! switch waits up to a second for its mux), so both return futures and
//! the class serializes them with `sw->lock`, an async
//! [`narf_lib::mutex::Mutex`] held across the provider's await, as Linux
//! holds its mutex. Consumers await [`usb_role_switch_set_role`] from task
//! context; the `role` attribute waits through
//! [`narf_filesystem::wait_sync`]. The class's spinlocks (the registry,
//! the published node) cover snapshots only, never a provider call.

extern crate alloc;

pub mod sysfs;
mod tests;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use narf_filesystem::sysfs::Kobject;
use narf_lib::errno::{EEXIST, EOPNOTSUPP, EPROBE_DEFER};
use narf_lib::mutex::Mutex;
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_arena::TcbArc;

use crate::fwnode::{
    fwnode_connection_find_match, fwnode_device_is_compatible, fwnode_get_parent,
    fwnode_property_present, DevconMatch, Fwnode,
};

/// `enum usb_role`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UsbRole {
    None = 0,
    Host = 1,
    Device = 2,
}

/// `usb_roles[]`, indexed by `enum usb_role`.
pub const USB_ROLES: [&str; 3] = ["none", "host", "device"];

impl UsbRole {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => UsbRole::Host,
            2 => UsbRole::Device,
            _ => UsbRole::None,
        }
    }
    fn from_index(i: usize) -> Option<Self> {
        match i {
            0 => Some(UsbRole::None),
            1 => Some(UsbRole::Host),
            2 => Some(UsbRole::Device),
            _ => None,
        }
    }
}

/// `usb_role_string`.
pub fn usb_role_string(role: UsbRole) -> &'static str {
    USB_ROLES[role as usize]
}

/// A provider operation in progress. Providers may sleep in it; the class
/// awaits it holding `sw->lock`.
pub type UsbRoleFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The provider half of a switch (`usb_role_switch_set_t` /
/// `usb_role_switch_get_t`). Errors are positive Linux errnos. Both may
/// sleep (wait on timers, runtime PM, other locks): the class calls them
/// from task context with `sw->lock`, a sleeping lock, held, and never
/// with a spinlock held.
pub trait UsbRoleSwitchOps: Send + Sync {
    /// Program the hardware for `role`.
    fn set(&self, role: UsbRole) -> UsbRoleFuture<'_, Result<(), i64>>;
    /// Read the role back from hardware. `None` means the provider has no
    /// `get` (`desc->get == NULL`): the class reports the last role set.
    fn get(&self) -> UsbRoleFuture<'_, Option<UsbRole>> {
        Box::pin(core::future::ready(None))
    }
}

/// Class work that runs outside its caller: the role a Type-C port asked
/// for before its switch registered, applied once it has
/// ([`crate::typec_class::retry_deferred_role_switches`]).
pub type UsbRoleWork = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// How [`run_work`] starts class work.
static WORK_SPAWNER: IrqSafeSpinLock<Option<fn(UsbRoleWork)>> = IrqSafeSpinLock::new(None);

/// Install the function that starts class work as a task of its own (the
/// executor's `spawn`, which the Type-C port drivers install with the
/// class), returning the previous one. `None` runs the work to completion
/// in its caller.
pub fn install_work_spawner(spawn: Option<fn(UsbRoleWork)>) -> Option<fn(UsbRoleWork)> {
    core::mem::replace(&mut *WORK_SPAWNER.lock(), spawn)
}

/// Start `work`: as a task when a spawner is installed, else in the
/// caller through [`narf_filesystem::wait_sync`] (parked on a user task,
/// spun where there is no task, as the boot and test harness are).
pub(crate) fn run_work(work: UsbRoleWork) {
    let spawner = *WORK_SPAWNER.lock();
    match spawner {
        Some(spawn) => spawn(work),
        None => narf_filesystem::wait_sync(work),
    }
}

/// Where the switch's device node goes in sysfs.
#[derive(Clone, Debug)]
pub enum SysfsParent {
    /// No parent device: `/sys/devices/virtual/usb_role/<name>`.
    Virtual,
    /// Under this parent device node, in its `usb_role/` class directory.
    Device(TcbArc<Kobject>),
    /// The parent device node does not exist yet; the provider calls
    /// [`UsbRoleSwitch::publish_under`] once it does.
    Deferred,
}

/// `struct usb_role_switch_desc`.
///
/// `usb2_port` / `usb3_port` / `udc` are not carried: Linux stores them but
/// does nothing with them yet (`/* TODO: Symlinks for the host port and the
/// device controller. */` in `usb_role_switch_register`).
pub struct UsbRoleSwitchDesc {
    /// The firmware node the switch is found by.
    pub fwnode: Option<Fwnode>,
    /// Whether userspace may change the role through `role`.
    pub allow_userspace_control: bool,
    /// `desc->name`; `None` names the switch after its parent.
    pub name: Option<String>,
    /// `dev_name(parent)`.
    pub parent_name: String,
    pub parent: SysfsParent,
    pub ops: Arc<dyn UsbRoleSwitchOps>,
}

impl core::fmt::Debug for UsbRoleSwitchDesc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UsbRoleSwitchDesc")
            .field("fwnode", &self.fwnode)
            .field("allow_userspace_control", &self.allow_userspace_control)
            .field("name", &self.name)
            .field("parent_name", &self.parent_name)
            .finish_non_exhaustive()
    }
}

/// `struct usb_role_switch`.
pub struct UsbRoleSwitch {
    name: String,
    fwnode: Option<Fwnode>,
    allow_userspace_control: bool,
    ops: Arc<dyn UsbRoleSwitchOps>,
    registered: AtomicBool,
    /// The last role set successfully (`sw->role`).
    role: AtomicU8,
    /// `sw->lock` (a mutex in Linux too): serializes the provider
    /// callbacks and is held across their awaits, so a provider that sleeps
    /// (the Intel xHCI switch waits up to a second for its mux) does so
    /// with no CPU spinning or masked for the lock's sake.
    lock: Mutex<()>,
    /// The device node, once published.
    kobj: IrqSafeSpinLock<Option<TcbArc<Kobject>>>,
    /// The parent device node, once published under one.
    parent: IrqSafeSpinLock<Option<TcbArc<Kobject>>>,
}

impl core::fmt::Debug for UsbRoleSwitch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UsbRoleSwitch")
            .field("name", &self.name)
            .field("fwnode", &self.fwnode)
            .field("role", &UsbRole::from_u8(self.role.load(Ordering::Relaxed)))
            .finish_non_exhaustive()
    }
}

static SWITCHES: SharedRegistryLock<Vec<Arc<UsbRoleSwitch>>> = SharedRegistryLock::new(Vec::new());

impl UsbRoleSwitch {
    /// The device name, `<desc->name or dev_name(parent)>-role-switch`.
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn fwnode(&self) -> Option<&Fwnode> {
        self.fwnode.as_ref()
    }
    pub fn allow_userspace_control(&self) -> bool {
        self.allow_userspace_control
    }
    pub fn is_registered(&self) -> bool {
        self.registered.load(Ordering::Acquire)
    }
    /// The switch's sysfs node, once published.
    pub fn kobject(&self) -> Option<TcbArc<Kobject>> {
        self.kobj.lock().clone()
    }

    /// `usb_role_switch_set_role`: `-EOPNOTSUPP` once unregistered; else
    /// the provider's `set` under `sw->lock`, and on success the role is
    /// cached and a `KOBJ_CHANGE` uevent sent before the lock is released.
    /// May sleep: call it from task context, holding no spinlock.
    pub async fn set_role(&self, role: UsbRole) -> Result<(), i64> {
        if !self.is_registered() {
            return Err(EOPNOTSUPP);
        }
        let _guard = self.lock.lock().await;
        let result = self.ops.set(role).await;
        if result.is_ok() {
            self.role.store(role as u8, Ordering::Release);
            if let Some(kobj) = self.kobject() {
                narf_filesystem::sysfs::kobject_emit_uevent(
                    &kobj,
                    narf_filesystem::uevent::UeventAction::Change,
                );
            }
        }
        result
    }

    /// `usb_role_switch_get_role`: `none` once unregistered; else, under
    /// `sw->lock`, the provider's hardware read when it has one, the cached
    /// role otherwise. May sleep, as [`Self::set_role`].
    pub async fn get_role(&self) -> UsbRole {
        if !self.is_registered() {
            return UsbRole::None;
        }
        let _guard = self.lock.lock().await;
        match self.ops.get().await {
            Some(role) => role,
            None => UsbRole::from_u8(self.role.load(Ordering::Acquire)),
        }
    }

    /// Publish a [`SysfsParent::Deferred`] switch under its parent device
    /// node. Idempotent.
    pub fn publish_under(self: &Arc<Self>, parent: &TcbArc<Kobject>) {
        if self.is_registered() {
            sysfs::publish(self, Some(parent));
        }
    }
}

/// `usb_role_switch_register`: name the switch, add it to the class and
/// publish it as `desc.parent` says. `-EEXIST` when a registered switch
/// already has the name (`device_register` of a duplicate class device).
pub fn usb_role_switch_register(desc: UsbRoleSwitchDesc) -> Result<Arc<UsbRoleSwitch>, i64> {
    let _shared = SharedAllocScope::enter();
    narf_memory::debug_assert_shared(&*desc.ops);
    let name = format!(
        "{}-role-switch",
        desc.name.as_deref().unwrap_or(desc.parent_name.as_str())
    );
    let sw = Arc::new(UsbRoleSwitch {
        name,
        fwnode: desc.fwnode,
        allow_userspace_control: desc.allow_userspace_control,
        ops: desc.ops,
        registered: AtomicBool::new(true),
        role: AtomicU8::new(UsbRole::None as u8),
        lock: Mutex::new(()),
        kobj: IrqSafeSpinLock::new(None),
        parent: IrqSafeSpinLock::new(None),
    });
    {
        let mut switches = SWITCHES.lock();
        if switches.iter().any(|s| s.name == sw.name) {
            return Err(EEXIST);
        }
        switches.push(sw.clone());
    }
    match &desc.parent {
        SysfsParent::Virtual => sysfs::publish(&sw, None),
        SysfsParent::Device(parent) => sysfs::publish(&sw, Some(parent)),
        SysfsParent::Deferred => {}
    }
    crate::typec_class::retry_deferred_role_switches();
    Ok(sw)
}

/// `usb_role_switch_unregister`: further sets fail with `-EOPNOTSUPP`, gets
/// read `none`, lookups no longer find it and its node goes away with a
/// `KOBJ_REMOVE` uevent.
pub fn usb_role_switch_unregister(sw: &Arc<UsbRoleSwitch>) {
    sw.registered.store(false, Ordering::Release);
    SWITCHES.lock().retain(|s| !Arc::ptr_eq(s, sw));
    sysfs::unpublish(sw);
}

/// `usb_role_switch_set_role` on an optional switch: no switch is a
/// successful no-op, as `IS_ERR_OR_NULL(sw)` is in Linux.
pub async fn usb_role_switch_set_role(
    sw: Option<&Arc<UsbRoleSwitch>>,
    role: UsbRole,
) -> Result<(), i64> {
    match sw {
        Some(sw) => sw.set_role(role).await,
        None => Ok(()),
    }
}

/// `usb_role_switch_get_role` on an optional switch.
pub async fn usb_role_switch_get_role(sw: Option<&Arc<UsbRoleSwitch>>) -> UsbRole {
    match sw {
        Some(sw) => sw.get_role().await,
        None => UsbRole::None,
    }
}

/// `usb_role_switch_find_by_fwnode` (`class_find_device_by_fwnode`).
pub fn usb_role_switch_find_by_fwnode(fwnode: &Fwnode) -> Option<Arc<UsbRoleSwitch>> {
    SWITCHES
        .lock()
        .iter()
        .find(|s| s.fwnode.as_ref() == Some(fwnode))
        .cloned()
}

/// Every registered switch, in registration order.
pub fn usb_role_switches() -> Vec<Arc<UsbRoleSwitch>> {
    SWITCHES.lock().clone()
}

/// `usb_role_switch_match`: with a connection id the node must carry that
/// property; a described switch that is not registered is a deferral.
fn usb_role_switch_match(fwnode: &Fwnode, id: Option<&str>) -> DevconMatch<Arc<UsbRoleSwitch>> {
    if let Some(id) = id {
        if !fwnode_property_present(fwnode, id) {
            return None;
        }
    }
    Some(usb_role_switch_find_by_fwnode(fwnode).ok_or(EPROBE_DEFER))
}

/// `usb_role_switch_is_parent`: a `usb-b-connector` whose parent is the
/// switch (`usb-role-switch` property on the controller node).
fn usb_role_switch_is_parent(fwnode: &Fwnode) -> DevconMatch<Arc<UsbRoleSwitch>> {
    if !fwnode_device_is_compatible(fwnode, "usb-b-connector") {
        return None;
    }
    let parent = fwnode_get_parent(fwnode)?;
    if !fwnode_property_present(&parent, "usb-role-switch") {
        return None;
    }
    Some(usb_role_switch_find_by_fwnode(&parent).ok_or(EPROBE_DEFER))
}

/// `fwnode_usb_role_switch_get`: the switch `fwnode` is connected to —
/// its parent for a USB-B connector, else the `usb-role-switch` graph or
/// reference connection. `Ok(None)` when no connection is described;
/// `Err(EPROBE_DEFER)` when one is but its switch is not registered yet.
pub fn fwnode_usb_role_switch_get(
    fwnode: Option<&Fwnode>,
) -> Result<Option<Arc<UsbRoleSwitch>>, i64> {
    let Some(fwnode) = fwnode else {
        return Ok(None);
    };
    let hit = usb_role_switch_is_parent(fwnode)
        .or_else(|| fwnode_connection_find_match(fwnode, "usb-role-switch", usb_role_switch_match));
    match hit {
        None => Ok(None),
        Some(Ok(sw)) => Ok(Some(sw)),
        Some(Err(e)) => Err(e),
    }
}

/// `usb_role_switch_get(dev)`: [`fwnode_usb_role_switch_get`] on the
/// device's firmware node (`dev_fwnode(dev)`); Linux's device-connection
/// lookup reduces to the fwnode one.
pub fn usb_role_switch_get(dev_fwnode: Option<&Fwnode>) -> Result<Option<Arc<UsbRoleSwitch>>, i64> {
    fwnode_usb_role_switch_get(dev_fwnode)
}

/// `role_store`'s parse: a role name (`sysfs_match_string(usb_roles, buf)`),
/// or a false boolean (`kstrtobool`) meaning `none`; anything else is
/// `-EINVAL`.
pub fn parse_role(buf: &[u8]) -> Result<UsbRole, i64> {
    // A sysfs write is a C string: it ends at the first NUL.
    let buf = buf.split(|b| *b == 0).next().unwrap_or(&[]);
    if let Some(i) = USB_ROLES.iter().position(|r| sysfs_streq(buf, r)) {
        return UsbRole::from_index(i).ok_or(narf_lib::errno::EINVAL);
    }
    match kstrtobool(buf) {
        Some(false) => Ok(UsbRole::None),
        _ => Err(narf_lib::errno::EINVAL),
    }
}

/// `lib/string.c::sysfs_streq`: equal, allowing one trailing newline on
/// either side.
pub fn sysfs_streq(s1: &[u8], s2: &str) -> bool {
    let s2 = s2.as_bytes();
    let strip = |s: &'_ [u8]| -> usize {
        if s.last() == Some(&b'\n') {
            s.len() - 1
        } else {
            s.len()
        }
    };
    s1[..strip(s1)] == s2[..strip(s2)]
}

/// `lib/kstrtox.c::kstrtobool`: `Some(true)` for `[EeYyTt1]` or `o[Nn]`,
/// `Some(false)` for `[DdNnFf0]` or `o[Ff]`, `None` (-EINVAL) otherwise.
pub fn kstrtobool(s: &[u8]) -> Option<bool> {
    match s.first()? {
        b'e' | b'E' | b'y' | b'Y' | b't' | b'T' | b'1' => Some(true),
        b'd' | b'D' | b'n' | b'N' | b'f' | b'F' | b'0' => Some(false),
        b'o' | b'O' => match s.get(1)? {
            b'n' | b'N' => Some(true),
            b'f' | b'F' => Some(false),
            _ => None,
        },
        _ => None,
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    let switches = core::mem::take(&mut *SWITCHES.lock());
    for sw in switches {
        sw.registered.store(false, Ordering::Release);
        sysfs::unpublish(&sw);
    }
}
