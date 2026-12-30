// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the Type-C switch / mux class, its firmware-node lookup and
//! the port calls that drive it, against fake providers.
//!
//! Expected values follow `drivers/usb/typec/mux.c` and
//! `drivers/usb/typec/class.c` (`typec_set_orientation`, `typec_set_mode`).

#![cfg(any(test, feature = "kernel-test"))]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use core::task::{Context, Poll};

use narf_filesystem::sysfs::{class_register, get_or_create_child, get_root, Kobject};
use narf_filesystem::uevent::{UeventAction, UeventReader};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{EEXIST, EIO, ENODEV, EOPNOTSUPP, EPROBE_DEFER};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use crate::fwnode::{software_node_register, Fwnode, PropertyEntry, PropertyValue};
use crate::typec::{Orientation, TypecConnector};
use crate::typec_class;
use crate::usb_role::{install_work_spawner, UsbRoleWork};
use narf_lib::tcb_arena::TcbArc;

/// A provider recording every orientation and state it is given. Each set
/// sleeps once (answers `Pending`) before it records, as a provider waiting
/// on its hardware does.
struct Fake {
    orientations: IrqSafeSpinLock<Vec<Orientation>>,
    states: IrqSafeSpinLock<Vec<TypecMuxState>>,
    /// Errno the sets fail with; 0 = succeed.
    fail: AtomicI64,
    /// Sets that answered `Pending` before completing.
    slept: AtomicU32,
}

/// Pending once, then ready: a provider that yields while it waits.
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            return Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// Run a class future to completion from the test harness.
fn wait<F: Future>(f: F) -> F::Output {
    narf_filesystem::wait_sync(f)
}

/// Class work handed to the spawner, for the smokes to run when they say.
static QUEUED: IrqSafeSpinLock<Vec<UsbRoleWork>> = IrqSafeSpinLock::new(Vec::new());

fn queue_work(work: UsbRoleWork) {
    QUEUED.lock().push(work);
}

/// Run the queued class work; how many there were.
fn run_queued() -> usize {
    let work = core::mem::take(&mut *QUEUED.lock());
    let n = work.len();
    for w in work {
        wait(w);
    }
    n
}

impl Fake {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            orientations: IrqSafeSpinLock::new(Vec::new()),
            states: IrqSafeSpinLock::new(Vec::new()),
            fail: AtomicI64::new(0),
            slept: AtomicU32::new(0),
        })
    }
    fn result(&self) -> Result<(), i64> {
        match self.fail.load(Ordering::Relaxed) {
            0 => Ok(()),
            e => Err(e),
        }
    }
    fn orientations(&self) -> Vec<Orientation> {
        self.orientations.lock().clone()
    }
    fn states(&self) -> Vec<TypecMuxState> {
        self.states.lock().clone()
    }
}

impl TypecSwitchOps for Fake {
    fn set(&self, orientation: Orientation) -> TypecMuxFuture<'_> {
        Box::pin(async move {
            YieldOnce(false).await;
            self.slept.fetch_add(1, Ordering::Relaxed);
            self.orientations.lock().push(orientation);
            self.result()
        })
    }
}

impl TypecMuxOps for Fake {
    fn set(&self, state: TypecMuxState) -> TypecMuxFuture<'_> {
        Box::pin(async move {
            YieldOnce(false).await;
            self.slept.fetch_add(1, Ordering::Relaxed);
            self.states.lock().push(state);
            self.result()
        })
    }
}

fn reset() {
    QUEUED.lock().clear();
    super::__reset_for_test();
    typec_class::__reset_for_test();
    crate::fwnode::__reset_software_nodes_for_test();
    narf_filesystem::sysfs::__reset_for_test();
}

fn finish(r: Result<(), &'static str>) -> TestResult {
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn path(parts: &[&str]) -> Option<TcbArc<Kobject>> {
    let mut cur = get_root();
    for p in parts {
        cur = cur.get_child(p)?;
    }
    Some(cur)
}

fn switch_desc(
    name: &str,
    fwnode: Option<Fwnode>,
    parent: SysfsParent,
    ops: Arc<Fake>,
) -> TypecSwitchDesc {
    TypecSwitchDesc {
        fwnode,
        name: Some(name.to_string()),
        parent_name: "parent".to_string(),
        parent,
        ops,
    }
}

fn mux_desc(
    name: &str,
    fwnode: Option<Fwnode>,
    parent: SysfsParent,
    ops: Arc<Fake>,
) -> TypecMuxDesc {
    TypecMuxDesc {
        fwnode,
        name: Some(name.to_string()),
        parent_name: "parent".to_string(),
        parent,
        ops,
    }
}

/// Switches and muxes are named `<name>-switch` / `<name>-mux`, share one
/// class namespace, sit in the parent's `typec_mux/` glue directory (or
/// the virtual tree), carry their device type in `uevent`, and come and go
/// with `KOBJ_ADD` / `KOBJ_REMOVE`.
fn smoke_typec_mux_class_layout() -> TestResult {
    reset();
    let r = (|| {
        let mut events = UeventReader::new();
        sysfs::typec_mux_class_init();
        if path(&["class", "typec_mux"]).is_none() {
            return Err("/sys/class/typec_mux missing after class init");
        }
        let platform =
            get_or_create_child(&get_or_create_child(&get_root(), "devices"), "platform");
        let pmc = get_or_create_child(&platform, "INTC105C:00");
        let fake = Fake::new();
        let sw = typec_switch_register(switch_desc(
            "CON0",
            None,
            SysfsParent::Device(pmc.clone()),
            fake.clone(),
        ))
        .map_err(|_| "switch registration failed")?;
        let mux = typec_mux_register(mux_desc(
            "CON0",
            None,
            SysfsParent::Device(pmc.clone()),
            fake.clone(),
        ))
        .map_err(|_| "mux registration failed")?;
        if sw.name() != "CON0-switch" || mux.name() != "CON0-mux" {
            return Err("switch / mux not named <name>-switch / <name>-mux");
        }
        let swnode = path(&[
            "devices",
            "platform",
            "INTC105C:00",
            "typec_mux",
            "CON0-switch",
        ])
        .ok_or("switch node not in the parent's typec_mux directory")?;
        let muxnode = path(&[
            "devices",
            "platform",
            "INTC105C:00",
            "typec_mux",
            "CON0-mux",
        ])
        .ok_or("mux node missing")?;
        if swnode.attr_show("uevent").as_deref() != Some("DEVTYPE=orientation_switch\n")
            || muxnode.attr_show("uevent").as_deref() != Some("DEVTYPE=mode_switch\n")
        {
            return Err("uevent DEVTYPE wrong");
        }
        let class = class_register("typec_mux");
        if class.get_symlink("CON0-switch").as_deref()
            != Some("../../devices/platform/INTC105C:00/typec_mux/CON0-switch")
            || class.get_symlink("CON0-mux").as_deref()
                != Some("../../devices/platform/INTC105C:00/typec_mux/CON0-mux")
        {
            return Err("class links wrong");
        }
        if swnode.get_symlink("subsystem").as_deref() != Some("../../../../../class/typec_mux")
            || swnode.get_symlink("device").as_deref() != Some("../../../INTC105C:00")
        {
            return Err("subsystem / device links wrong");
        }
        let added = events.drain(8);
        if added.len() != 2
            || added
                .iter()
                .any(|e| e.action != UeventAction::Add || e.subsystem != "typec_mux")
            || added[0].devpath != "/devices/platform/INTC105C:00/typec_mux/CON0-switch"
        {
            return Err("KOBJ_ADD missing or wrong");
        }
        // One namespace: a second CON0 switch is -EEXIST.
        if typec_switch_register(switch_desc(
            "CON0",
            None,
            SysfsParent::Virtual,
            fake.clone(),
        ))
        .err()
            != Some(EEXIST)
        {
            return Err("duplicate name not -EEXIST");
        }
        // Parentless: the virtual tree.
        let v = typec_mux_register(mux_desc("virt", None, SysfsParent::Virtual, fake.clone()))
            .map_err(|_| "virtual mux registration failed")?;
        if path(&["devices", "virtual", "typec_mux", "virt-mux"]).is_none() {
            return Err("virtual mux not under /sys/devices/virtual/typec_mux");
        }
        typec_mux_unregister(&v);
        typec_switch_unregister(&sw);
        typec_mux_unregister(&mux);
        if path(&["devices", "platform", "INTC105C:00", "typec_mux"]).is_some()
            || class.get_symlink("CON0-switch").is_some()
            || !typec_mux_class_names().is_empty()
        {
            return Err("unregister left the node, glue directory or class entry");
        }
        let removed = events.drain(8);
        if removed
            .iter()
            .filter(|e| e.action == UeventAction::Remove)
            .count()
            != 3
        {
            return Err("KOBJ_REMOVE missing");
        }
        // A stale handle's set never reaches the provider.
        if wait(sw.set(Orientation::Normal)) != Err(ENODEV) || !fake.orientations().is_empty() {
            return Err("unregistered switch reached its provider");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/extcon/typec_mux", smoke_typec_mux_class_layout);

/// `fwnode_typec_switch_get` / `fwnode_typec_mux_get`: no connection is no
/// handle, a described but unregistered provider defers, references
/// resolve up to three devices with duplicates skipped; `typec_*_set` pass
/// over `-EOPNOTSUPP` and stop at any other error.
fn smoke_typec_mux_fwnode_lookup() -> TestResult {
    reset();
    let r = (|| {
        let pmc = software_node_register("pmc-con0", None, Vec::new()).map_err(|_| "swnode")?;
        let retimer = software_node_register("retimer0", None, Vec::new()).map_err(|_| "swnode")?;
        let port = software_node_register(
            "port0",
            None,
            vec![
                PropertyEntry {
                    name: "orientation-switch".to_string(),
                    value: PropertyValue::Reference(vec![
                        pmc.clone(),
                        retimer.clone(),
                        pmc.clone(),
                    ]),
                },
                PropertyEntry::reference("mode-switch", pmc.clone()),
            ],
        )
        .map_err(|_| "swnode")?;
        let bare = software_node_register("port1", None, Vec::new()).map_err(|_| "swnode")?;
        if !matches!(fwnode_typec_switch_get(Some(&bare)), Ok(None))
            || !matches!(fwnode_typec_mux_get(None), Ok(None))
        {
            return Err("no connection must be no handle");
        }
        if fwnode_typec_switch_get(Some(&port)).err() != Some(EPROBE_DEFER)
            || fwnode_typec_mux_get(Some(&port)).err() != Some(EPROBE_DEFER)
        {
            return Err("unregistered provider must defer");
        }
        let a = Fake::new();
        let b = Fake::new();
        typec_switch_register(switch_desc(
            "pmc",
            Some(pmc.clone()),
            SysfsParent::Virtual,
            a.clone(),
        ))
        .map_err(|_| "register")?;
        // The retimer's switch is still missing: the whole lookup defers.
        if fwnode_typec_switch_get(Some(&port)).err() != Some(EPROBE_DEFER) {
            return Err("one missing switch of several must defer");
        }
        typec_switch_register(switch_desc(
            "rt",
            Some(retimer.clone()),
            SysfsParent::Virtual,
            b.clone(),
        ))
        .map_err(|_| "register")?;
        let sw = fwnode_typec_switch_get(Some(&port))
            .map_err(|_| "lookup failed")?
            .ok_or("no switch handle")?;
        if sw.devices().len() != 2 {
            return Err("duplicate reference not skipped");
        }
        // A mux registered under the same node is not a switch, and vice versa.
        let m = Fake::new();
        typec_mux_register(mux_desc(
            "pmc",
            Some(pmc.clone()),
            SysfsParent::Virtual,
            m.clone(),
        ))
        .map_err(|_| "register")?;
        let mux = fwnode_typec_mux_get(Some(&port))
            .map_err(|_| "mux lookup failed")?
            .ok_or("no mux handle")?;
        if mux.devices().len() != 1 {
            return Err("mux lookup matched a switch");
        }
        wait(typec_switch_set(Some(&sw), Orientation::Reversed)).map_err(|_| "set failed")?;
        if a.orientations() != vec![Orientation::Reversed]
            || b.orientations() != vec![Orientation::Reversed]
        {
            return Err("every switch must be set in turn");
        }
        a.fail.store(EOPNOTSUPP, Ordering::Relaxed);
        if wait(typec_switch_set(Some(&sw), Orientation::Normal)).is_err()
            || b.orientations().len() != 2
        {
            return Err("-EOPNOTSUPP must be passed over");
        }
        a.fail.store(EIO, Ordering::Relaxed);
        if wait(typec_switch_set(Some(&sw), Orientation::Normal)) != Err(EIO)
            || b.orientations().len() != 2
        {
            return Err("another error must stop the walk");
        }
        let state = TypecMuxState::mode(TYPEC_STATE_USB);
        if wait(typec_mux_set(Some(&mux), &state)).is_err() || m.states() != vec![state] {
            return Err("mux set wrong");
        }
        if wait(typec_mux_set(None, &state)).is_err()
            || wait(typec_switch_set(None, Orientation::Normal)).is_err()
        {
            return Err("no handle must be a no-op");
        }
        if typec_find_orientation("reverse") != Some(Orientation::Reversed)
            || typec_find_orientation("unknown") != Some(Orientation::Unknown)
            || typec_find_orientation("flipped").is_some()
            || typec_orientation_value(Orientation::Normal) != 1
        {
            return Err("orientation names wrong");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/extcon/typec_mux", smoke_typec_mux_fwnode_lookup);

/// The port calls: a deferred switch / mux keeps the last request and gets
/// it, orientation first, when the provider registers — as class work
/// handed to the spawner, not run inside the registration; a port without
/// connections succeeds without a provider; the recorded orientation
/// follows only a successful set; the provider may sleep in every call.
fn smoke_typec_port_set_orientation_and_mode() -> TestResult {
    reset();
    let previous = install_work_spawner(Some(queue_work));
    let r = (|| {
        let con = software_node_register("mux-con", None, Vec::new()).map_err(|_| "swnode")?;
        let port_node = software_node_register(
            "typec-port0",
            None,
            vec![
                PropertyEntry::reference("orientation-switch", con.clone()),
                PropertyEntry::reference("mode-switch", con.clone()),
            ],
        )
        .map_err(|_| "swnode")?;
        let port = Arc::new(TypecConnector::new("port0"));
        port.set_fwnode(Some(port_node));
        typec_class::typec_register(port.clone());
        if wait(port.typec_set_orientation(Orientation::Normal)) != Err(EPROBE_DEFER)
            || wait(port.typec_set_mode(TYPEC_STATE_USB)) != Err(EPROBE_DEFER)
        {
            return Err("missing providers must defer");
        }
        if wait(port.typec_set_orientation(Orientation::Reversed)) != Err(EPROBE_DEFER) {
            return Err("second request must defer too");
        }
        let fake = Fake::new();
        typec_switch_register(switch_desc(
            "mux",
            Some(con.clone()),
            SysfsParent::Virtual,
            fake.clone(),
        ))
        .map_err(|_| "register")?;
        if !fake.orientations().is_empty() {
            return Err("deferred orientation applied inside the registration");
        }
        if run_queued() != 1 {
            return Err("deferred requests not handed to the spawner once");
        }
        if fake.orientations() != vec![Orientation::Reversed]
            || port.orientation() != Orientation::Reversed
        {
            return Err("latest deferred orientation not applied at registration");
        }
        typec_mux_register(mux_desc(
            "mux",
            Some(con.clone()),
            SysfsParent::Virtual,
            fake.clone(),
        ))
        .map_err(|_| "register")?;
        if run_queued() != 1 || fake.states() != vec![TypecMuxState::mode(TYPEC_STATE_USB)] {
            return Err("deferred mode not applied at registration");
        }
        // Applied once only: nothing is pending, so no work at all.
        typec_mux_register(mux_desc("other", None, SysfsParent::Virtual, Fake::new()))
            .map_err(|_| "register")?;
        if run_queued() != 0 || fake.states().len() != 1 || fake.orientations().len() != 1 {
            return Err("a deferred request was applied twice");
        }
        let dp = TypecMuxState {
            alt: Some(TypecAltmodeRef {
                svid: USB_TYPEC_DP_SID,
                mode: USB_TYPEC_DP_MODE,
            }),
            mode: TYPEC_DP_STATE_C,
            data: TypecMuxData::DisplayPort(TypecDisplayportData {
                status: DP_STATUS_HPD_STATE,
                conf: 0,
            }),
        };
        wait(port.typec_altmode_set_mux(dp)).map_err(|_| "altmode set failed")?;
        if fake.states().last() != Some(&dp) {
            return Err("alternate-mode state not passed through");
        }
        fake.fail.store(EIO, Ordering::Relaxed);
        if wait(port.typec_set_orientation(Orientation::Normal)) != Err(EIO)
            || port.orientation() != Orientation::Reversed
        {
            return Err("a failed switch must leave the orientation");
        }
        if fake.slept.load(Ordering::Relaxed) != 4 {
            return Err("a provider's sleep was not awaited");
        }
        // No connections: no provider, success.
        let plain = TypecConnector::new("port1");
        if wait(plain.typec_set_orientation(Orientation::Normal)).is_err()
            || wait(plain.typec_set_mode(TYPEC_STATE_SAFE)).is_err()
            || plain.typec_switch().is_some()
        {
            return Err("a port without connections must succeed without a provider");
        }
        Ok(())
    })();
    install_work_spawner(previous);
    finish(r)
}
kernel_test_in!(
    "drivers/extcon/typec_mux",
    smoke_typec_port_set_orientation_and_mode
);
