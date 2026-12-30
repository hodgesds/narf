// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the Type-C retimer class, its firmware-node lookup and
//! the port call that drives it, against a fake provider.
//!
//! Expected values follow `drivers/usb/typec/retimer.c` and
//! `drivers/usb/typec/bus.c` (`typec_altmode_set_retimer`).

#![cfg(any(test, feature = "kernel-test"))]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicI64, Ordering};

use narf_filesystem::sysfs::{class_register, get_or_create_child, get_root, Kobject};
use narf_filesystem::uevent::{UeventAction, UeventReader};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{EEXIST, EIO, ENODEV, EOPNOTSUPP, EPROBE_DEFER};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use crate::fwnode::{software_node_register, Fwnode, PropertyEntry, PropertyValue};
use crate::typec::TypecConnector;
use crate::typec_class;
use crate::typec_mux::{
    TypecAltmodeRef, TypecDisplayportData, TypecMuxData, TYPEC_DP_STATE_C, TYPEC_STATE_USB,
    USB_TYPEC_DP_MODE, USB_TYPEC_DP_SID,
};
use crate::usb_role::{install_work_spawner, UsbRoleWork};
use narf_lib::tcb_arena::TcbArc;

/// A provider recording every state it is given.
struct Fake {
    states: IrqSafeSpinLock<Vec<TypecMuxState>>,
    /// Errno the sets fail with; 0 = succeed.
    fail: AtomicI64,
}

impl Fake {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            states: IrqSafeSpinLock::new(Vec::new()),
            fail: AtomicI64::new(0),
        })
    }
    fn states(&self) -> Vec<TypecMuxState> {
        self.states.lock().clone()
    }
}

impl TypecRetimerOps for Fake {
    fn set(&self, state: TypecMuxState) -> TypecMuxFuture<'_> {
        Box::pin(async move {
            self.states.lock().push(state);
            match self.fail.load(Ordering::Relaxed) {
                0 => Ok(()),
                e => Err(e),
            }
        })
    }
}

fn wait<F: Future>(f: F) -> F::Output {
    narf_filesystem::wait_sync(f)
}

/// Class work handed to the spawner, for the smokes to run when they say.
static QUEUED: IrqSafeSpinLock<Vec<UsbRoleWork>> = IrqSafeSpinLock::new(Vec::new());

fn queue_work(work: UsbRoleWork) {
    QUEUED.lock().push(work);
}

fn run_queued() -> usize {
    let work = core::mem::take(&mut *QUEUED.lock());
    let n = work.len();
    for w in work {
        wait(w);
    }
    n
}

fn reset() {
    QUEUED.lock().clear();
    super::__reset_for_test();
    crate::typec_mux::__reset_for_test();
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

fn desc(
    name: &str,
    fwnode: Option<Fwnode>,
    parent: SysfsParent,
    ops: Arc<Fake>,
) -> TypecRetimerDesc {
    TypecRetimerDesc {
        fwnode,
        name: Some(name.to_string()),
        parent_name: "parent".to_string(),
        parent,
        ops,
    }
}

/// A retimer is named `<name>-retimer`, sits in its own class (not
/// `typec_mux`), in the parent's `typec_retimer/` glue directory (or
/// the virtual tree), and comes and goes with `KOBJ_ADD` /
/// `KOBJ_REMOVE`; a duplicate name is `-EEXIST` and a stale handle's
/// set is `-ENODEV`.
fn smoke_typec_retimer_class_layout() -> TestResult {
    reset();
    let r = (|| {
        let mut events = UeventReader::new();
        sysfs::typec_retimer_class_init();
        if path(&["class", "typec_retimer"]).is_none() {
            return Err("/sys/class/typec_retimer missing after class init");
        }
        let platform =
            get_or_create_child(&get_or_create_child(&get_root(), "devices"), "platform");
        let chip = get_or_create_child(&platform, "retimer-chip");
        let fake = Fake::new();
        let rt = typec_retimer_register(desc(
            "CON0",
            None,
            SysfsParent::Device(chip.clone()),
            fake.clone(),
        ))
        .map_err(|_| "retimer registration failed")?;
        if rt.name() != "CON0-retimer" {
            return Err("retimer not named <name>-retimer");
        }
        let node = path(&[
            "devices",
            "platform",
            "retimer-chip",
            "typec_retimer",
            "CON0-retimer",
        ])
        .ok_or("retimer node not in the parent's typec_retimer directory")?;
        if node.attr_show("uevent").as_deref() != Some("DEVTYPE=typec_retimer\n") {
            return Err("uevent DEVTYPE wrong");
        }
        let class = class_register("typec_retimer");
        if class.get_symlink("CON0-retimer").as_deref()
            != Some("../../devices/platform/retimer-chip/typec_retimer/CON0-retimer")
        {
            return Err("class link wrong");
        }
        if node.get_symlink("subsystem").as_deref() != Some("../../../../../class/typec_retimer")
            || node.get_symlink("device").as_deref() != Some("../../../retimer-chip")
        {
            return Err("subsystem / device links wrong");
        }
        let added = events.drain(8);
        if added.len() != 1
            || added[0].action != UeventAction::Add
            || added[0].subsystem != "typec_retimer"
        {
            return Err("KOBJ_ADD missing or wrong");
        }
        if typec_retimer_register(desc("CON0", None, SysfsParent::Virtual, fake.clone())).err()
            != Some(EEXIST)
        {
            return Err("duplicate name not -EEXIST");
        }
        let v = typec_retimer_register(desc("virt", None, SysfsParent::Virtual, fake.clone()))
            .map_err(|_| "virtual retimer registration failed")?;
        if path(&["devices", "virtual", "typec_retimer", "virt-retimer"]).is_none() {
            return Err("virtual retimer not under /sys/devices/virtual/typec_retimer");
        }
        typec_retimer_unregister(&v);
        typec_retimer_unregister(&rt);
        if path(&["devices", "platform", "retimer-chip", "typec_retimer"]).is_some()
            || class.get_symlink("CON0-retimer").is_some()
            || !typec_retimer_class_names().is_empty()
        {
            return Err("unregister left the node, glue directory or class entry");
        }
        if events
            .drain(8)
            .iter()
            .filter(|e| e.action == UeventAction::Remove)
            .count()
            != 2
        {
            return Err("KOBJ_REMOVE missing");
        }
        if wait(rt.set(&TypecMuxState::mode(TYPEC_STATE_USB))) != Err(ENODEV)
            || !fake.states().is_empty()
        {
            return Err("unregistered retimer reached its provider");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!(
    "drivers/extcon/typec_retimer",
    smoke_typec_retimer_class_layout
);

/// `fwnode_typec_retimer_get`: no connection is no handle, a
/// described but unregistered provider defers, references resolve
/// with duplicates skipped; `typec_retimer_set` passes over
/// `-EOPNOTSUPP` and stops at any other error. The port call keeps
/// a deferred state and applies it, once, when the provider
/// registers — as class work, not inside the registration.
fn smoke_typec_retimer_lookup_and_port_set() -> TestResult {
    reset();
    let previous = install_work_spawner(Some(queue_work));
    let r = (|| {
        let con = software_node_register("rt-con", None, Vec::new()).map_err(|_| "swnode")?;
        let port_node = software_node_register(
            "typec-port0",
            None,
            vec![PropertyEntry {
                name: "retimer-switch".to_string(),
                value: PropertyValue::Reference(vec![con.clone(), con.clone()]),
            }],
        )
        .map_err(|_| "swnode")?;
        let bare = software_node_register("port1", None, Vec::new()).map_err(|_| "swnode")?;
        if !matches!(fwnode_typec_retimer_get(Some(&bare)), Ok(None))
            || !matches!(fwnode_typec_retimer_get(None), Ok(None))
        {
            return Err("no connection must be no handle");
        }
        if fwnode_typec_retimer_get(Some(&port_node)).err() != Some(EPROBE_DEFER) {
            return Err("unregistered provider must defer");
        }
        // The port call defers and remembers the latest state.
        let port = Arc::new(TypecConnector::new("port0"));
        port.set_fwnode(Some(port_node.clone()));
        typec_class::typec_register(port.clone());
        let dp = TypecMuxState {
            alt: Some(TypecAltmodeRef {
                svid: USB_TYPEC_DP_SID,
                mode: USB_TYPEC_DP_MODE,
            }),
            mode: TYPEC_DP_STATE_C,
            data: TypecMuxData::DisplayPort(TypecDisplayportData { status: 0, conf: 0 }),
        };
        if wait(port.typec_altmode_set_retimer(TypecMuxState::mode(TYPEC_STATE_USB)))
            != Err(EPROBE_DEFER)
            || wait(port.typec_altmode_set_retimer(dp)) != Err(EPROBE_DEFER)
        {
            return Err("missing retimer must defer");
        }
        let fake = Fake::new();
        typec_retimer_register(desc(
            "rt",
            Some(con.clone()),
            SysfsParent::Virtual,
            fake.clone(),
        ))
        .map_err(|_| "register")?;
        if !fake.states().is_empty() {
            return Err("deferred state applied inside the registration");
        }
        if run_queued() != 1 || fake.states() != vec![dp] {
            return Err("latest deferred retimer state not applied at registration");
        }
        // Applied once only.
        typec_retimer_register(desc("other", None, SysfsParent::Virtual, Fake::new()))
            .map_err(|_| "register")?;
        if run_queued() != 0 || fake.states().len() != 1 {
            return Err("a deferred request was applied twice");
        }
        let handle = fwnode_typec_retimer_get(Some(&port_node))
            .map_err(|_| "lookup failed")?
            .ok_or("no retimer handle")?;
        if handle.devices().len() != 1 {
            return Err("duplicate reference not skipped");
        }
        if port.typec_retimer().map(|h| h.devices().len()) != Some(1) {
            return Err("port did not cache its retimer");
        }
        fake.fail.store(EOPNOTSUPP, Ordering::Relaxed);
        if wait(typec_retimer_set(
            Some(&handle),
            &TypecMuxState::mode(TYPEC_STATE_USB),
        ))
        .is_err()
        {
            return Err("-EOPNOTSUPP must be passed over");
        }
        fake.fail.store(EIO, Ordering::Relaxed);
        if wait(typec_retimer_set(
            Some(&handle),
            &TypecMuxState::mode(TYPEC_STATE_USB),
        )) != Err(EIO)
        {
            return Err("another error must surface");
        }
        if wait(typec_retimer_set(None, &dp)).is_err() {
            return Err("no handle must be a no-op");
        }
        // No connections: no provider, success.
        let plain = TypecConnector::new("port1");
        if wait(plain.typec_altmode_set_retimer(dp)).is_err() || plain.typec_retimer().is_some() {
            return Err("a port without connections must succeed without a provider");
        }
        Ok(())
    })();
    install_work_spawner(previous);
    finish(r)
}
kernel_test_in!(
    "drivers/extcon/typec_retimer",
    smoke_typec_retimer_lookup_and_port_set
);
