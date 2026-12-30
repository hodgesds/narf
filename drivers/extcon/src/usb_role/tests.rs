// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the USB role switch class, firmware-node lookup and the
//! Type-C port `data_role` attribute, against a fake switch provider.
//!
//! Expected values follow `drivers/usb/roles/class.c`,
//! `drivers/base/{property,swnode}.c` and `drivers/usb/typec/class.c`.

#![cfg(any(test, feature = "kernel-test"))]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU8, Ordering};
use core::task::{Context, Poll, Waker};

use narf_filesystem::sysfs::{class_register, get_or_create_child, get_root, Kobject};
use narf_filesystem::uevent::{UeventAction, UeventEnv, UeventReader};
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{EBUSY, EEXIST, EOPNOTSUPP, EPROBE_DEFER};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use crate::fwnode::{software_node_register, Fwnode, PropertyEntry};
use crate::typec::{DataRole, PortDataCaps, TypecConnector, TypecDataRole};
use crate::typec_class;
use narf_lib::tcb_arena::TcbArc;

/// A provider that records every set, optionally fails, and optionally
/// reports a hardware role of its own.
struct FakeSwitch {
    sets: IrqSafeSpinLock<Vec<UsbRole>>,
    /// Errno the next sets fail with; 0 = succeed.
    fail: AtomicI64,
    /// `Some` → the provider has a `get` returning `hw`.
    hw: Option<AtomicU8>,
}

impl FakeSwitch {
    fn new(with_get: bool) -> Arc<Self> {
        Arc::new(Self {
            sets: IrqSafeSpinLock::new(Vec::new()),
            fail: AtomicI64::new(0),
            hw: with_get.then(|| AtomicU8::new(UsbRole::None as u8)),
        })
    }
    fn sets(&self) -> Vec<UsbRole> {
        self.sets.lock().clone()
    }
}

impl UsbRoleSwitchOps for FakeSwitch {
    fn set(&self, role: UsbRole) -> UsbRoleFuture<'_, Result<(), i64>> {
        self.sets.lock().push(role);
        let result = match self.fail.load(Ordering::Relaxed) {
            0 => {
                if let Some(hw) = &self.hw {
                    hw.store(role as u8, Ordering::Relaxed);
                }
                Ok(())
            }
            e => Err(e),
        };
        Box::pin(core::future::ready(result))
    }
    fn get(&self) -> UsbRoleFuture<'_, Option<UsbRole>> {
        let role = self
            .hw
            .as_ref()
            .map(|hw| UsbRole::from_u8(hw.load(Ordering::Relaxed)));
        Box::pin(core::future::ready(role))
    }
}

/// A provider whose `set` sleeps until the test opens its gate, as a
/// provider waiting on hardware does.
struct GateSwitch {
    open: AtomicBool,
    /// Sets that reached the provider.
    entered: AtomicU32,
    sets: IrqSafeSpinLock<Vec<UsbRole>>,
}

impl UsbRoleSwitchOps for GateSwitch {
    fn set(&self, role: UsbRole) -> UsbRoleFuture<'_, Result<(), i64>> {
        Box::pin(async move {
            self.entered.fetch_add(1, Ordering::AcqRel);
            core::future::poll_fn(|_| {
                if self.open.load(Ordering::Acquire) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            self.sets.lock().push(role);
            Ok(())
        })
    }
}

/// Run a class future to completion from the test harness, as the sysfs
/// attributes do.
fn wait<F: Future>(f: F) -> F::Output {
    narf_filesystem::wait_sync(f)
}

/// The uevents for `devpath` since the reader's last drain. The uevent ring
/// is global: other subsystems (a deferred PCI bind, a task another CPU
/// runs) can send events in the same window, so a smoke looks only at its
/// own device's.
fn drain_for(events: &mut UeventReader, devpath: &str) -> Vec<UeventEnv> {
    let mut mine = Vec::new();
    loop {
        let batch = events.drain(64);
        if batch.is_empty() {
            return mine;
        }
        mine.extend(batch.into_iter().filter(|e| e.devpath == devpath));
    }
}

/// `DEVPATH` of a sysfs node: its path below `/sys`.
fn devpath_of(kobj: &Kobject) -> String {
    let path = kobj.path();
    path.strip_prefix("/sys").unwrap_or(&path).to_string()
}

/// Poll `f` once with a waker that does nothing.
fn poll_once<F: Future>(f: core::pin::Pin<&mut F>) -> Poll<F::Output> {
    f.poll(&mut Context::from_waker(Waker::noop()))
}

/// Work the class handed to its spawner during a smoke.
static QUEUED: IrqSafeSpinLock<Vec<UsbRoleWork>> = IrqSafeSpinLock::new(Vec::new());

fn queue_work(work: UsbRoleWork) {
    QUEUED.lock().push(work);
}

fn reset() {
    super::__reset_for_test();
    typec_class::__reset_for_test();
    crate::fwnode::__reset_software_nodes_for_test();
    narf_filesystem::sysfs::__reset_for_test();
}

fn desc(
    name: Option<&str>,
    parent_name: &str,
    parent: SysfsParent,
    fwnode: Option<Fwnode>,
    allow: bool,
    ops: Arc<FakeSwitch>,
) -> UsbRoleSwitchDesc {
    UsbRoleSwitchDesc {
        fwnode,
        allow_userspace_control: allow,
        name: name.map(ToString::to_string),
        parent_name: parent_name.to_string(),
        parent,
        ops,
    }
}

fn path(parts: &[&str]) -> Option<TcbArc<Kobject>> {
    let mut cur = get_root();
    for p in parts {
        cur = cur.get_child(p)?;
    }
    Some(cur)
}

fn extra<'a>(ev: &'a UeventEnv, key: &str) -> Option<&'a str> {
    ev.extras
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn finish(r: Result<(), &'static str>) -> TestResult {
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

// ── class layout ─────────────────────────────────────────────────────

/// A parentless switch lands under `/sys/devices/virtual/usb_role`, a
/// parented one in its parent's `usb_role/` glue directory; both are linked
/// from `/sys/class/usb_role`, carry the `usb_role_switch` uevent and the
/// software-node links, and are announced with `KOBJ_ADD`.
const FAKE_SW_DEVPATH: &str = "/devices/virtual/usb_role/fake_sw-role-switch";

fn smoke_usb_role_class_layout() -> TestResult {
    reset();
    let r = (|| {
        let mut events = UeventReader::new();
        let node = software_node_register("fake-usb-sw", None, Vec::new())
            .map_err(|_| "software node registration failed")?;
        let fake = FakeSwitch::new(false);
        let sw = usb_role_switch_register(desc(
            None,
            "fake_sw",
            SysfsParent::Virtual,
            Some(node),
            true,
            fake,
        ))
        .map_err(|_| "register failed")?;
        if sw.name() != "fake_sw-role-switch" {
            return Err("switch not named <parent>-role-switch");
        }
        // device_register: KOBJ_ADD, with the type's DEVTYPE and
        // usb_role_switch_uevent's variable.
        let added = drain_for(&mut events, FAKE_SW_DEVPATH);
        if added.len() != 1
            || added[0].action != UeventAction::Add
            || added[0].subsystem != "usb_role"
            || extra(&added[0], "DEVTYPE") != Some("usb_role_switch")
            || extra(&added[0], "USB_ROLE_SWITCH") != Some("fake_sw-role-switch")
        {
            return Err("KOBJ_ADD missing or wrong");
        }
        let class = class_register("usb_role");
        if class.get_symlink("fake_sw-role-switch").as_deref()
            != Some("../../devices/virtual/usb_role/fake_sw-role-switch")
        {
            return Err("class link wrong");
        }
        let dev = path(&["devices", "virtual", "usb_role", "fake_sw-role-switch"])
            .ok_or("virtual device node missing")?;
        if !dev.has_attr("role") || dev.attr_store("role", b"none") != Some(Ok(())) {
            return Err("role not writable with allow_userspace_control");
        }
        // role_store → usb_role_switch_set_role: KOBJ_CHANGE, even when the
        // role does not change.
        let changed = drain_for(&mut events, FAKE_SW_DEVPATH);
        if changed.len() != 1 || changed[0].action != UeventAction::Change {
            return Err("role write did not send KOBJ_CHANGE");
        }
        if dev.attr_show("uevent").as_deref()
            != Some("DEVTYPE=usb_role_switch\nUSB_ROLE_SWITCH=fake_sw-role-switch\n")
        {
            return Err("uevent body wrong");
        }
        if dev.get_symlink("subsystem").as_deref() != Some("../../../../class/usb_role") {
            return Err("subsystem link wrong");
        }
        if dev.get_symlink("device").is_some() {
            return Err("virtual switch has a device link");
        }
        if dev.get_symlink("software_node").as_deref()
            != Some("../../../../kernel/software_nodes/fake-usb-sw")
        {
            return Err("software_node link wrong");
        }
        let swdir =
            path(&["kernel", "software_nodes", "fake-usb-sw"]).ok_or("swnode dir missing")?;
        if swdir.get_symlink("fake_sw-role-switch").as_deref()
            != Some("../../../devices/virtual/usb_role/fake_sw-role-switch")
        {
            return Err("swnode back-link wrong");
        }

        // Parented, named, no userspace control.
        let pci = get_or_create_child(&get_or_create_child(&get_root(), "devices"), "pci0000:00");
        let xhci = get_or_create_child(&pci, "0000:00:14.0");
        let sw2 = usb_role_switch_register(desc(
            Some("intel_xhci_usb_sw"),
            "intel_xhci_usb_sw",
            SysfsParent::Device(xhci.clone()),
            None,
            false,
            FakeSwitch::new(false),
        ))
        .map_err(|_| "parented register failed")?;
        let dev2 = path(&[
            "devices",
            "pci0000:00",
            "0000:00:14.0",
            "usb_role",
            "intel_xhci_usb_sw-role-switch",
        ])
        .ok_or("parented node not in the parent's usb_role dir")?;
        if dev2.has_attr("role") {
            return Err("role visible without allow_userspace_control");
        }
        if dev2.get_symlink("device").as_deref() != Some("../../../0000:00:14.0") {
            return Err("device link wrong");
        }
        if class
            .get_symlink("intel_xhci_usb_sw-role-switch")
            .as_deref()
            != Some("../../devices/pci0000:00/0000:00:14.0/usb_role/intel_xhci_usb_sw-role-switch")
        {
            return Err("parented class link wrong");
        }
        let dup = usb_role_switch_register(desc(
            Some("intel_xhci_usb_sw"),
            "x",
            SysfsParent::Virtual,
            None,
            false,
            FakeSwitch::new(false),
        ));
        if dup.err() != Some(EEXIST) {
            return Err("duplicate name not refused with EEXIST");
        }
        let sw2_devpath = "/devices/pci0000:00/0000:00:14.0/usb_role/intel_xhci_usb_sw-role-switch";
        let _ = drain_for(&mut events, sw2_devpath);
        usb_role_switch_unregister(&sw2);
        let removed = drain_for(&mut events, sw2_devpath);
        if removed.len() != 1 || removed[0].action != UeventAction::Remove {
            return Err("KOBJ_REMOVE missing on unregister");
        }
        if xhci.get_child("usb_role").is_some()
            || class.get_symlink("intel_xhci_usb_sw-role-switch").is_some()
        {
            return Err("unregister left the node or class link");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/extcon/usb_role", smoke_usb_role_class_layout);

// ── role attribute ───────────────────────────────────────────────────

/// `role` reads `%s\n` of the role and accepts role names or a false
/// `kstrtobool` (meaning none); anything else is EINVAL, and a provider
/// error leaves the cached role alone.
fn smoke_usb_role_attr_rules() -> TestResult {
    reset();
    let r = (|| {
        let fake = FakeSwitch::new(false);
        let _sw = usb_role_switch_register(desc(
            Some("fake"),
            "fake",
            SysfsParent::Virtual,
            None,
            true,
            fake.clone(),
        ))
        .map_err(|_| "register failed")?;
        let dev =
            path(&["devices", "virtual", "usb_role", "fake-role-switch"]).ok_or("node missing")?;
        let show = || dev.attr_show("role").unwrap_or_default();
        let store = |b: &[u8]| dev.attr_store("role", b).unwrap_or(Err(FsError::NotFound));
        if show() != "none\n" {
            return Err("initial role not none");
        }
        for (input, want) in [
            (&b"host\n"[..], "host\n"),
            (b"device", "device\n"),
            (b"none\n", "none\n"),
            (b"host", "host\n"),
            (b"0", "none\n"),
            (b"device", "device\n"),
            (b"off\n", "none\n"),
            (b"host", "host\n"),
            (b"N", "none\n"),
        ] {
            if store(input).is_err() {
                return Err("valid role write refused");
            }
            if show() != want {
                return Err("role does not read back what was written");
            }
        }
        for bad in [
            &b"1"[..],
            b"on",
            b"yes",
            b"HOST",
            b"hostile",
            b"",
            b"host\n\n",
        ] {
            if store(bad) != Err(FsError::InvalidData) {
                return Err("invalid role write not EINVAL");
            }
        }
        let before = fake.sets().len();
        fake.fail.store(EBUSY, Ordering::Relaxed);
        if store(b"device") != Err(FsError::Busy) {
            return Err("provider EBUSY not propagated");
        }
        fake.fail.store(0, Ordering::Relaxed);
        if show() != "none\n" || fake.sets().len() != before + 1 {
            return Err("failed set changed the cached role");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/extcon/usb_role", smoke_usb_role_attr_rules);

/// The in-kernel API: get reads the provider's hardware when it has a
/// `get`, sets emit `KOBJ_CHANGE` only on success, a NULL switch is a no-op,
/// and an unregistered switch refuses sets with EOPNOTSUPP and reads none.
fn smoke_usb_role_api_and_change_uevent() -> TestResult {
    reset();
    let r = (|| {
        let fake = FakeSwitch::new(true);
        let sw = usb_role_switch_register(desc(
            None,
            "dwc3.0.auto",
            SysfsParent::Virtual,
            None,
            false,
            fake.clone(),
        ))
        .map_err(|_| "register failed")?;
        let mut events = UeventReader::new();
        wait(usb_role_switch_set_role(Some(&sw), UsbRole::Host)).map_err(|_| "set host failed")?;
        let dwc3 = "/devices/virtual/usb_role/dwc3.0.auto-role-switch";
        let ev = drain_for(&mut events, dwc3);
        if ev.len() != 1
            || ev[0].action != UeventAction::Change
            || extra(&ev[0], "USB_ROLE_SWITCH") != Some("dwc3.0.auto-role-switch")
        {
            return Err("set_role did not send KOBJ_CHANGE");
        }
        // The hardware moved on its own: get reads it, not the cache.
        if let Some(hw) = &fake.hw {
            hw.store(UsbRole::Device as u8, Ordering::Relaxed);
        }
        if wait(usb_role_switch_get_role(Some(&sw))) != UsbRole::Device {
            return Err("get did not read the provider");
        }
        fake.fail.store(EBUSY, Ordering::Relaxed);
        if wait(sw.set_role(UsbRole::None)) != Err(EBUSY)
            || !drain_for(&mut events, dwc3).is_empty()
        {
            return Err("failed set sent a uevent or lost the errno");
        }
        fake.fail.store(0, Ordering::Relaxed);
        if wait(usb_role_switch_set_role(None, UsbRole::Host)).is_err()
            || wait(usb_role_switch_get_role(None)) != UsbRole::None
        {
            return Err("NULL switch not a no-op");
        }
        usb_role_switch_unregister(&sw);
        if wait(sw.set_role(UsbRole::Host)) != Err(EOPNOTSUPP)
            || wait(sw.get_role()) != UsbRole::None
        {
            return Err("unregistered switch still answers");
        }
        if usb_role_switches().iter().any(|s| Arc::ptr_eq(s, &sw)) {
            return Err("unregistered switch still listed");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!(
    "drivers/extcon/usb_role",
    smoke_usb_role_api_and_change_uevent
);

/// `sw->lock` is a sleeping lock held across the provider's `set`: while
/// one set sleeps in the provider, a second set and a get wait for the lock
/// (pending, not spinning) and reach the provider only after the first
/// set's uevent.
fn smoke_usb_role_set_sleeps_under_lock() -> TestResult {
    reset();
    let r = (|| {
        let gate = Arc::new(GateSwitch {
            open: AtomicBool::new(false),
            entered: AtomicU32::new(0),
            sets: IrqSafeSpinLock::new(Vec::new()),
        });
        let sw = usb_role_switch_register(UsbRoleSwitchDesc {
            fwnode: None,
            allow_userspace_control: false,
            name: None,
            parent_name: "gate".to_string(),
            parent: SysfsParent::Virtual,
            ops: gate.clone(),
        })
        .map_err(|_| "register failed")?;
        let mut events = UeventReader::new();
        let mut first = core::pin::pin!(sw.set_role(UsbRole::Host));
        let mut second = core::pin::pin!(sw.set_role(UsbRole::Device));
        let mut read = core::pin::pin!(sw.get_role());
        if poll_once(first.as_mut()).is_ready() || gate.entered.load(Ordering::Acquire) != 1 {
            return Err("first set did not sleep in the provider");
        }
        if poll_once(second.as_mut()).is_ready()
            || poll_once(read.as_mut()).is_ready()
            || gate.entered.load(Ordering::Acquire) != 1
        {
            return Err("second set or get did not wait for sw->lock");
        }
        gate.open.store(true, Ordering::Release);
        if poll_once(first.as_mut()) != Poll::Ready(Ok(())) {
            return Err("first set did not finish once the provider woke");
        }
        if drain_for(&mut events, "/devices/virtual/usb_role/gate-role-switch").len() != 1 {
            return Err("first set's uevent missing");
        }
        if poll_once(second.as_mut()) != Poll::Ready(Ok(())) {
            return Err("second set did not run after the first");
        }
        if poll_once(read.as_mut()) != Poll::Ready(UsbRole::Device) {
            return Err("get did not run last with the cached role");
        }
        if *gate.sets.lock() != vec![UsbRole::Host, UsbRole::Device] {
            return Err("provider sets out of order");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!(
    "drivers/extcon/usb_role",
    smoke_usb_role_set_sleeps_under_lock
);

// ── firmware-node lookup ─────────────────────────────────────────────

/// `fwnode_usb_role_switch_get` through a reference, a graph endpoint
/// and a USB-B connector's parent; a described but unregistered switch
/// defers, an undescribed one is none.
fn smoke_usb_role_fwnode_lookup() -> TestResult {
    reset();
    let r = (|| {
        let reg = |n: &str, p: Option<&Fwnode>, props: Vec<PropertyEntry>| {
            software_node_register(n, p, props).map_err(|_| "swnode register failed")
        };
        // Reference: consumer.usb-role-switch = <&ref-sw>.
        let ref_sw = reg("ref-sw", None, Vec::new())?;
        let consumer = reg(
            "consumer",
            None,
            vec![PropertyEntry::reference("usb-role-switch", ref_sw.clone())],
        )?;
        if fwnode_usb_role_switch_get(Some(&consumer)).err() != Some(EPROBE_DEFER) {
            return Err("described, unregistered switch did not defer");
        }
        let s1 = usb_role_switch_register(desc(
            Some("ref"),
            "ref",
            SysfsParent::Virtual,
            Some(ref_sw),
            false,
            FakeSwitch::new(false),
        ))
        .map_err(|_| "register failed")?;
        match fwnode_usb_role_switch_get(Some(&consumer)) {
            Ok(Some(s)) if Arc::ptr_eq(&s, &s1) => {}
            _ => return Err("reference lookup did not find the switch"),
        }

        // Graph: port@0/endpoint0 ↔ remote port@1/endpoint0 under `ports`.
        let graph_sw = reg(
            "graph-sw",
            None,
            vec![PropertyEntry::bool("usb-role-switch")],
        )?;
        let ports = reg("ports", Some(&graph_sw), Vec::new())?;
        let rport = reg("port@1", Some(&ports), Vec::new())?;
        let rep = reg("endpoint0", Some(&rport), Vec::new())?;
        let conn = reg("connector", None, Vec::new())?;
        let lport = reg("port@0", Some(&conn), Vec::new())?;
        let _lep = reg(
            "endpoint0",
            Some(&lport),
            vec![PropertyEntry::reference("remote-endpoint", rep)],
        )?;
        let s2 = usb_role_switch_register(desc(
            Some("graph"),
            "graph",
            SysfsParent::Virtual,
            Some(graph_sw.clone()),
            false,
            FakeSwitch::new(false),
        ))
        .map_err(|_| "register failed")?;
        match fwnode_usb_role_switch_get(Some(&conn)) {
            Ok(Some(s)) if Arc::ptr_eq(&s, &s2) => {}
            _ => return Err("graph lookup did not find the switch"),
        }
        // A remote without the usb-role-switch property is not a match.
        let plain = reg("plain", None, Vec::new())?;
        let pport = reg("port@0", Some(&plain), Vec::new())?;
        let pep = reg("endpoint0", Some(&pport), Vec::new())?;
        let conn2 = reg("connector2", None, Vec::new())?;
        let c2port = reg("port@0", Some(&conn2), Vec::new())?;
        reg(
            "endpoint0",
            Some(&c2port),
            vec![PropertyEntry::reference("remote-endpoint", pep)],
        )?;
        if !matches!(fwnode_usb_role_switch_get(Some(&conn2)), Ok(None)) {
            return Err("graph remote without usb-role-switch matched");
        }

        // USB-B connector whose parent is the switch.
        let ctrl = reg("ctrl", None, vec![PropertyEntry::bool("usb-role-switch")])?;
        let bconn = reg(
            "connector",
            Some(&ctrl),
            vec![PropertyEntry::string("compatible", "usb-b-connector")],
        )?;
        let s3 = usb_role_switch_register(desc(
            Some("ctrl"),
            "ctrl",
            SysfsParent::Virtual,
            Some(ctrl),
            false,
            FakeSwitch::new(false),
        ))
        .map_err(|_| "register failed")?;
        match fwnode_usb_role_switch_get(Some(&bconn)) {
            Ok(Some(s)) if Arc::ptr_eq(&s, &s3) => {}
            _ => return Err("usb-b-connector parent lookup failed"),
        }
        if !matches!(fwnode_usb_role_switch_get(None), Ok(None)) {
            return Err("no fwnode did not answer none");
        }
        // ACPI nodes without a backend have no connections.
        if !matches!(
            fwnode_usb_role_switch_get(Some(&Fwnode::Acpi(String::from("\\_SB.UBTC.CR01")))),
            Ok(None)
        ) {
            return Err("backend-less ACPI node found a connection");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/extcon/usb_role", smoke_usb_role_fwnode_lookup);

// ── Type-C consumer side ─────────────────────────────────────────────

/// A connector's `set_usb_role` finds its switch through its firmware
/// node; a lookup deferred because the switch is not registered yet is
/// completed when the switch registers — as class work handed to the work
/// spawner, not inside the provider's registration, and once.
fn smoke_typec_connector_drives_switch() -> TestResult {
    reset();
    let previous = install_work_spawner(Some(queue_work));
    let r = (|| {
        let sw_node =
            software_node_register("port-sw", None, Vec::new()).map_err(|_| "swnode failed")?;
        let port_node = software_node_register(
            "port0",
            None,
            vec![PropertyEntry::reference("usb-role-switch", sw_node.clone())],
        )
        .map_err(|_| "swnode failed")?;
        let conn = Arc::new(TypecConnector::new("typec-test"));
        conn.set_fwnode(Some(port_node));
        typec_class::typec_register(conn.clone());
        if wait(conn.set_usb_role(UsbRole::Host)) != Err(EPROBE_DEFER) || !conn.usb_role_deferred()
        {
            return Err("missing switch did not defer");
        }
        let fake = FakeSwitch::new(false);
        let sw = usb_role_switch_register(desc(
            Some("port"),
            "port",
            SysfsParent::Virtual,
            Some(sw_node),
            false,
            fake.clone(),
        ))
        .map_err(|_| "register failed")?;
        if !fake.sets().is_empty() {
            return Err("deferred role set inside the switch registration");
        }
        let queued = core::mem::take(&mut *QUEUED.lock());
        if queued.len() != 1 {
            return Err("deferred role not handed to the work spawner");
        }
        for work in queued {
            wait(work);
        }
        if fake.sets() != vec![UsbRole::Host]
            || wait(sw.get_role()) != UsbRole::Host
            || conn.usb_role_deferred()
        {
            return Err("deferred role not applied by the class work");
        }
        // Claimed once: another run repeats nothing.
        wait(typec_class::apply_deferred_role_switches());
        if fake.sets().len() != 1 {
            return Err("deferred role applied twice");
        }
        wait(conn.set_usb_role(UsbRole::Device)).map_err(|_| "set device failed")?;
        wait(conn.set_usb_role(UsbRole::None)).map_err(|_| "set none failed")?;
        if fake.sets() != vec![UsbRole::Host, UsbRole::Device, UsbRole::None] {
            return Err("connector roles did not reach the switch");
        }
        // A connector without a firmware node has no switch: no-op.
        let bare = TypecConnector::new("bare");
        if wait(bare.set_usb_role(UsbRole::Host)).is_err() || bare.usb_role_deferred() {
            return Err("connector without fwnode not a no-op");
        }
        // Without a spawner the work runs in the registering caller.
        install_work_spawner(None);
        let late_node =
            software_node_register("late-sw", None, Vec::new()).map_err(|_| "swnode failed")?;
        let late_port = software_node_register(
            "port1",
            None,
            vec![PropertyEntry::reference(
                "usb-role-switch",
                late_node.clone(),
            )],
        )
        .map_err(|_| "swnode failed")?;
        let late = Arc::new(TypecConnector::new("typec-late"));
        late.set_fwnode(Some(late_port));
        typec_class::typec_register(late.clone());
        if wait(late.set_usb_role(UsbRole::Device)) != Err(EPROBE_DEFER) {
            return Err("second missing switch did not defer");
        }
        let late_fake = FakeSwitch::new(false);
        usb_role_switch_register(desc(
            Some("late"),
            "late",
            SysfsParent::Virtual,
            Some(late_node),
            false,
            late_fake.clone(),
        ))
        .map_err(|_| "register failed")?;
        if late_fake.sets() != vec![UsbRole::Device] || !QUEUED.lock().is_empty() {
            return Err("deferred role not applied in the caller without a spawner");
        }
        Ok(())
    })();
    install_work_spawner(previous);
    QUEUED.lock().clear();
    finish(r)
}
kernel_test_in!(
    "drivers/extcon/usb_role",
    smoke_typec_connector_drives_switch
);

/// `data_role` shows Linux's bracketed format, follows role changes with a
/// poll notification and `KOBJ_CHANGE`, and its store follows
/// `data_role_store`'s order of checks.
fn smoke_typec_data_role_attr() -> TestResult {
    reset();
    let r = (|| {
        let conn = Arc::new(TypecConnector::new("port0"));
        conn.set_data_caps(PortDataCaps::Drd);
        let class = class_register("typec");
        let port = narf_filesystem::sysfs::class_device_register(class, "port0");
        crate::typec::data_role::add_data_role_attr(&port, &conn, true);
        let show = || port.attr_show("data_role").unwrap_or_default();
        let store = |b: &[u8]| {
            port.attr_store("data_role", b)
                .unwrap_or(Err(FsError::NotFound))
        };
        if show() != "host [device]\n" {
            return Err("DRD port without preference does not start as device");
        }
        let port_devpath = devpath_of(&port);
        let mut events = UeventReader::new();
        conn.set_data_role(DataRole::Host);
        if show() != "[host] device\n" {
            return Err("host role not shown bracketed");
        }
        let ev = drain_for(&mut events, &port_devpath);
        if ev.len() != 1 || ev[0].action != UeventAction::Change {
            return Err("data role change did not send KOBJ_CHANGE");
        }
        conn.set_data_role(DataRole::Host);
        conn.set_data_role(DataRole::Dual);
        if !drain_for(&mut events, &port_devpath).is_empty() || show() != "[host] device\n" {
            return Err("unchanged or unresolved role was announced");
        }
        // No dr_set: EOPNOTSUPP before the parse.
        if store(b"bogus") != Err(FsError::OperationNotSupported) {
            return Err("store without dr_set not EOPNOTSUPP");
        }
        let asked: Arc<IrqSafeSpinLock<Vec<TypecDataRole>>> =
            Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let a = asked.clone();
        conn.set_dr_set(Some(Arc::new(move |role: TypecDataRole| {
            a.lock().push(role);
            let ok: crate::typec::DrSetFuture = Box::pin(core::future::ready(Ok(())));
            ok
        })));
        if store(b"bogus") != Err(FsError::InvalidData) {
            return Err("bad data role not EINVAL");
        }
        if store(b"device\n").is_err() || *asked.lock() != vec![TypecDataRole::Device] {
            return Err("dr_set not called with device");
        }
        conn.set_data_caps(PortDataCaps::Dfp);
        if show() != "[host]\n" {
            return Err("single-role port format wrong");
        }
        if store(b"device") != Err(FsError::OperationNotSupported) {
            return Err("swap on a non-DRD port not EOPNOTSUPP");
        }
        conn.set_data_caps(PortDataCaps::Ufp);
        if show() != "[device]\n" {
            return Err("UFP port format wrong");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/extcon/usb_role", smoke_typec_data_role_attr);

/// `kstrtobool` and `sysfs_streq` as `lib/` implements them.
fn smoke_usb_role_parse_helpers() -> TestResult {
    let ok = kstrtobool(b"Yes") == Some(true)
        && kstrtobool(b"oN") == Some(true)
        && kstrtobool(b"oFf") == Some(false)
        && kstrtobool(b"o").is_none()
        && kstrtobool(b"").is_none()
        && kstrtobool(b"2").is_none()
        && sysfs_streq(b"host\n", "host")
        && !sysfs_streq(b"host\n\n", "host")
        && !sysfs_streq(b"hos", "host")
        && parse_role(b"device\0junk") == Ok(UsbRole::Device);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("kstrtobool / sysfs_streq / parse_role mismatch")
    }
}
kernel_test_in!("drivers/extcon/usb_role", smoke_usb_role_parse_helpers);
