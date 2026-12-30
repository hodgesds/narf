// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the Type-C alternate-mode devices and the `typec` bus: node
//! names and attributes, the port/partner pairing, uevents, driver binding,
//! and the mode calls with the mux states they send, against a fake mux.
//!
//! Expected values follow `drivers/usb/typec/class.c` and
//! `drivers/usb/typec/bus.c`. The SVID is a test value no in-tree
//! alternate-mode driver binds, so only the smokes' own driver does.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_filesystem::sysfs::{get_root, Kobject};
use narf_filesystem::uevent::{UeventAction, UeventEnv, UeventReader};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{ENODEV, EOPNOTSUPP, EPERM};
use narf_lib::sync::IrqSafeSpinLock;

use super::super::bus::{
    typec_altmode_attention, typec_altmode_enter, typec_altmode_exit, typec_altmode_notify,
    typec_altmode_register_driver, typec_altmode_unregister_driver, typec_altmode_vdm,
    AltmodeAttribute, AltmodeAttributeGroup, AltmodeFuture, TypecAltmodeDriver, TypecAltmodeOps,
};
use super::*;
use crate::fwnode::{software_node_register, PropertyEntry};
use crate::typec::devices::{
    typec_register_cable, typec_register_partner, typec_register_plug, typec_unregister_partner,
    Accessory, PlugType, TypecCableDesc, TypecPartnerDesc,
};
use crate::typec_class::{typec_register, typec_unregister};
use crate::typec_mux::{
    typec_mux_register, TypecAltmodeRef, TypecMuxData, TypecMuxDesc, TypecMuxFuture, TypecMuxOps,
    TypecMuxState, TYPEC_STATE_MODAL, TYPEC_STATE_SAFE,
};
use crate::usb_role::{install_work_spawner, SysfsParent, UsbRoleWork};
use narf_lib::tcb_arena::TcbArc;

/// A test SVID (no in-tree driver binds it).
const SVID: u16 = 0x1234;
/// A second test SVID the port does not have.
const OTHER: u16 = 0x4321;
const DRIVER: &str = "test-altmode";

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

fn wait<F: Future>(f: F) -> F::Output {
    narf_filesystem::wait_sync(f)
}

fn reset() {
    QUEUED.lock().clear();
    typec_altmode_unregister_driver(DRIVER);
    crate::typec_class::__reset_for_test();
    crate::typec_mux::__reset_for_test();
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

fn node(parts: &[&str]) -> Option<TcbArc<Kobject>> {
    let mut cur = get_root();
    for p in parts {
        cur = cur.get_child(p)?;
    }
    Some(cur)
}

fn port_node(extra: &[&str]) -> Option<TcbArc<Kobject>> {
    let mut v = vec!["devices", "virtual", "typec", "port0"];
    v.extend_from_slice(extra);
    node(&v)
}

fn extra<'a>(ev: &'a UeventEnv, key: &str) -> Option<&'a str> {
    ev.extras
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn show(n: &Kobject, attr: &str) -> Option<String> {
    n.attr_show(attr)
}

fn partner_desc() -> TypecPartnerDesc {
    TypecPartnerDesc {
        usb_pd: true,
        accessory: Accessory::None,
        pd_revision: 0x0300,
    }
}

/// Port modes `port0.<M>`, partner modes `port0-partner.<M>` and plug modes
/// `port0-plug0.<M>`: names from the lowest free id, the attribute set and
/// formats per device type, `priority` ordering, the bus links, uevents,
/// the pairing with the port mode, `update_active`, and removal.
fn smoke_typec_altmode_sysfs() -> TestResult {
    reset();
    let r = (|| {
        let conn = Arc::new(TypecConnector::new("typec-am0"));
        let stray = Arc::new(TypecConnector::new("typec-am-stray"));
        if typec_port_register_altmode(&stray, &TypecAltmodeDesc::new(SVID, 1, 0)).err()
            != Some(ENODEV)
        {
            return Err("altmode on an unregistered port not ENODEV");
        }
        typec_register(conn.clone());
        if typec_partner_register_altmode(&conn, &TypecAltmodeDesc::new(SVID, 1, 0)).err()
            != Some(ENODEV)
        {
            return Err("partner altmode without a partner not ENODEV");
        }
        let mut events = UeventReader::new();
        let a = typec_port_register_altmode(&conn, &TypecAltmodeDesc::new(SVID, 1, 0x0000_0c45))
            .map_err(|_| "port altmode registration failed")?;
        let mut snk = TypecAltmodeDesc::new(OTHER, 2, 0x8000_0001);
        snk.roles = PortType::Snk;
        let b = typec_port_register_altmode(&conn, &snk).map_err(|_| "second port altmode")?;
        let n0 = port_node(&["port0.0"]).ok_or("port0.0 missing")?;
        let n1 = port_node(&["port0.1"]).ok_or("port0.1 missing")?;
        let added = events.drain(8);
        if added.len() != 2
            || added[0].action != UeventAction::Add
            || added[0].devpath != "/devices/virtual/typec/port0/port0.0"
            || added[0].subsystem != "typec"
            || extra(&added[0], "DEVTYPE") != Some("typec_port_alternate_mode")
            || extra(&added[0], "SVID").is_some()
        {
            return Err("port altmode KOBJ_ADD missing or wrong");
        }
        if show(&n0, "uevent").as_deref() != Some("DEVTYPE=typec_port_alternate_mode\n") {
            return Err("port altmode uevent body wrong");
        }
        if n0.get_symlink("subsystem").as_deref() != Some("../../../../../bus/typec") {
            return Err("altmode subsystem link wrong");
        }
        let devices = node(&["bus", "typec", "devices"]).ok_or("/sys/bus/typec/devices missing")?;
        if devices.get_symlink("port0.1").as_deref()
            != Some("../../../devices/virtual/typec/port0/port0.1")
        {
            return Err("bus device link wrong");
        }
        let expect: [(&str, &str); 5] = [
            ("active", "yes\n"),
            ("mode", "1\n"),
            ("svid", "1234\n"),
            ("vdo", "0x00000c45\n"),
            // The later registration takes 0 and moves the earlier one up.
            ("priority", "1\n"),
        ];
        for (attr, value) in expect {
            if show(&n0, attr).as_deref() != Some(value) {
                return Err("a port altmode attribute is wrong");
            }
        }
        if show(&n1, "priority").as_deref() != Some("0\n")
            || show(&n1, "svid").as_deref() != Some("4321\n")
            || show(&n1, "vdo").as_deref() != Some("0x80000001\n")
            || !n0.attr_is_writable("active")
            || !n0.attr_is_writable("priority")
            || n0.has_attr("description")
        {
            return Err("port altmode attributes or modes wrong");
        }
        let m1 = n0.get_child("mode1").ok_or("mode1 group missing")?;
        let m2 = n1.get_child("mode2").ok_or("mode2 group missing")?;
        if show(&m1, "vdo").as_deref() != Some("0x00000c45\n")
            || show(&m1, "description").as_deref() != Some("\n")
            || show(&m1, "active").as_deref() != Some("yes\n")
            || !m1.attr_is_writable("active")
            || show(&m1, "supported_roles").as_deref() != Some("source sink\n")
            || show(&m2, "supported_roles").as_deref() != Some("sink\n")
        {
            return Err("mode<K> group wrong");
        }
        // priority_store reorders: asking for b's 0 moves b up.
        n0.attr_store("priority", b"0\n")
            .ok_or("priority not writable")?
            .map_err(|_| "priority store failed")?;
        if a.priority() != 0 || b.priority() != 1 {
            return Err("priority store did not move the duplicate up");
        }
        if n0
            .attr_store("priority", b"256")
            .and_then(Result::err)
            .is_none()
        {
            return Err("priority beyond u8 accepted");
        }

        // The partner and its mode, bound to the port mode of its SVID.
        typec_register_partner(&conn, partner_desc()).map_err(|_| "partner")?;
        let _ = events.drain(8);
        let p = typec_partner_register_altmode(&conn, &TypecAltmodeDesc::new(SVID, 1, 0x0000_0405))
            .map_err(|_| "partner altmode registration failed")?;
        let pn = port_node(&["port0-partner", "port0-partner.0"]).ok_or("partner mode missing")?;
        let ev = events.drain(8);
        if ev.len() != 1
            || ev[0].devpath != "/devices/virtual/typec/port0/port0-partner/port0-partner.0"
            || extra(&ev[0], "DEVTYPE") != Some("typec_partner_alternate_mode")
            || extra(&ev[0], "SVID") != Some("1234")
            || extra(&ev[0], "MODE") != Some("1")
            || extra(&ev[0], "MODALIAS") != Some("typec:id1234")
        {
            return Err("partner altmode KOBJ_ADD wrong");
        }
        if show(&pn, "active").as_deref() != Some("no\n")
            || pn.attr_is_writable("active")
            || pn.has_attr("priority")
            || show(&pn, "description").as_deref() != Some("\n")
            || pn
                .get_child("mode1")
                .is_some_and(|m| m.has_attr("supported_roles"))
        {
            return Err("partner altmode attributes wrong");
        }
        if !p.partner().is_some_and(|x| Arc::ptr_eq(&x, &a))
            || !a.partner().is_some_and(|x| Arc::ptr_eq(&x, &p))
        {
            return Err("partner mode not paired with the port mode of its SVID");
        }
        if typec_altmode_get_svdm_version(&p) != Ok(SVDM_VER_1_0) {
            return Err("partner SVDM version not the port's");
        }
        typec_partner_set_svdm_version(&conn, SVDM_VER_2_0);
        if typec_altmode_get_svdm_version(&p) != Ok(SVDM_VER_2_0) {
            return Err("negotiated SVDM version not the partner's");
        }
        typec_altmode_update_active(&p, true);
        let ev = events.drain(8);
        if show(&pn, "active").as_deref() != Some("yes\n")
            || show(&*pn.get_child("mode1").ok_or("partner mode1")?, "active").as_deref()
                != Some("yes\n")
            || ev.len() != 1
            || ev[0].action != UeventAction::Change
        {
            return Err("update_active not shown or announced");
        }
        typec_altmode_update_active(&p, true);
        if !events.drain(8).is_empty() {
            return Err("an unchanged state was announced");
        }

        // A cable plug's mode.
        typec_register_cable(
            &conn,
            TypecCableDesc {
                plug_type: PlugType::TypeC,
                active: false,
                pd_revision: 0,
                identity: None,
            },
        )
        .map_err(|_| "cable")?;
        typec_register_plug(&conn, 0).map_err(|_| "plug")?;
        let _ = events.drain(16);
        let c = typec_plug_register_altmode(&conn, 0, &TypecAltmodeDesc::new(SVID, 1, 0))
            .map_err(|_| "plug altmode registration failed")?;
        let cn = port_node(&["port0-cable", "port0-plug0", "port0-plug0.0"])
            .ok_or("plug mode missing")?;
        if show(&cn, "uevent").as_deref() != Some("DEVTYPE=typec_plug_alternate_mode\n")
            || cn.has_attr("description")
            || !p.plug(0).is_some_and(|x| Arc::ptr_eq(&x, &c))
        {
            return Err("plug altmode wrong");
        }

        // Partner removal takes its modes, KOBJ_REMOVE first.
        let _ = events.drain(16);
        typec_unregister_partner(&conn).map_err(|_| "unregister partner")?;
        let ev = events.drain(8);
        if ev.first().map(|e| (e.action, e.devpath.as_str()))
            != Some((
                UeventAction::Remove,
                "/devices/virtual/typec/port0/port0-partner/port0-partner.0",
            ))
            || devices.get_symlink("port0-partner.0").is_some()
            || a.partner().is_some()
            || p.is_registered()
            || !conn.partner_altmodes().is_empty()
        {
            return Err("partner removal left its mode");
        }
        typec_register_partner(&conn, partner_desc()).map_err(|_| "partner again")?;
        let p2 = typec_partner_register_altmode(&conn, &TypecAltmodeDesc::new(OTHER, 2, 0))
            .map_err(|_| "partner altmode again")?;
        if p2.name().as_deref() != Some("port0-partner.0")
            || !p2.partner().is_some_and(|x| Arc::ptr_eq(&x, &b))
            || typec_altmode_get_svdm_version(&p2) != Ok(SVDM_VER_1_0)
        {
            return Err("id not reused, pairing or SVDM version wrong");
        }

        // A re-populated sysfs tree gets the modes back.
        narf_filesystem::sysfs::__reset_for_test();
        crate::typec_class::republish_all();
        if port_node(&["port0.1", "mode2"]).is_none()
            || port_node(&["port0-partner", "port0-partner.0"]).is_none()
            || port_node(&["port0-cable", "port0-plug0", "port0-plug0.0"]).is_none()
            || node(&["bus", "typec", "devices"])
                .and_then(|d| d.get_symlink("port0.0"))
                .is_none()
        {
            return Err("republish lost an altmode");
        }

        typec_unregister(&conn);
        if a.is_registered()
            || c.is_registered()
            || !conn.port_altmodes().is_empty()
            || node(&["bus", "typec", "devices"]).is_some_and(|d| !d.symlink_names().is_empty())
        {
            return Err("port removal left altmodes");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/extcon/typec-altmode", smoke_typec_altmode_sysfs);

// ── The bus ───────────────────────────────────────────────────────────

/// A mux recording every state.
struct FakeMux(IrqSafeSpinLock<Vec<TypecMuxState>>);

impl TypecMuxOps for FakeMux {
    fn set(&self, state: TypecMuxState) -> TypecMuxFuture<'_> {
        self.0.lock().push(state);
        Box::pin(core::future::ready(Ok(())))
    }
}

/// What the ops saw.
#[derive(Debug, PartialEq, Eq, Clone)]
enum Call {
    Enter(Option<u32>),
    Exit,
    Attention(u32),
    Vdm(u32, Vec<u32>),
    Notify(u64),
    Activate(bool),
}

struct Ops {
    calls: IrqSafeSpinLock<Vec<Call>>,
    activate: bool,
}

impl Ops {
    fn new(activate: bool) -> Arc<Self> {
        Arc::new(Self {
            calls: IrqSafeSpinLock::new(Vec::new()),
            activate,
        })
    }
    fn take(&self) -> Vec<Call> {
        core::mem::take(&mut *self.calls.lock())
    }
}

impl TypecAltmodeOps for Ops {
    fn enter<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        vdo: Option<u32>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        Some(Box::pin(async move {
            self.calls.lock().push(Call::Enter(vdo));
            Ok(())
        }))
    }
    fn exit<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        Some(Box::pin(async move {
            self.calls.lock().push(Call::Exit);
            Ok(())
        }))
    }
    fn attention<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        vdo: u32,
    ) -> Option<AltmodeFuture<'a, ()>> {
        Some(Box::pin(async move {
            self.calls.lock().push(Call::Attention(vdo));
        }))
    }
    fn vdm<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        header: u32,
        vdo: &'a [u32],
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        Some(Box::pin(async move {
            self.calls.lock().push(Call::Vdm(header, vdo.to_vec()));
            Ok(())
        }))
    }
    fn notify<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        conf: u64,
        _data: &'a TypecMuxData,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        Some(Box::pin(async move {
            self.calls.lock().push(Call::Notify(conf));
            Ok(())
        }))
    }
    fn activate<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        activate: bool,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        if !self.activate {
            return None;
        }
        Some(Box::pin(async move {
            self.calls.lock().push(Call::Activate(activate));
            Ok(())
        }))
    }
}

struct TestDriver {
    probes: AtomicU32,
    removes: AtomicU32,
    ops: Arc<Ops>,
}

impl TypecAltmodeDriver for TestDriver {
    fn name(&self) -> &'static str {
        DRIVER
    }
    fn svids(&self) -> &'static [u16] {
        &[SVID, OTHER]
    }
    fn probe(&self, alt: &Arc<TypecAltmode>) -> Result<(), i64> {
        self.probes.fetch_add(1, Ordering::Relaxed);
        alt.set_description(Some("Test"));
        alt.set_ops(Some(self.ops.clone()));
        Ok(())
    }
    fn remove(&self, _alt: &Arc<TypecAltmode>) {
        self.removes.fetch_add(1, Ordering::Relaxed);
    }
    fn dev_groups(&self) -> &'static [AltmodeAttributeGroup] {
        &TEST_GROUPS
    }
}

static TEST_GROUPS: [AltmodeAttributeGroup; 1] = [AltmodeAttributeGroup {
    name: "testgroup",
    attrs: &[
        AltmodeAttribute {
            name: "value",
            show: |a| alloc::format!("{:04x}\n", a.svid()),
            store: None,
        },
        AltmodeAttribute {
            name: "store",
            show: |_| "\n".to_string(),
            store: Some(|a, buf| {
                Box::pin(async move {
                    if buf == b"ok" && a.svid() == SVID {
                        Ok(())
                    } else {
                        Err(narf_lib::errno::EINVAL)
                    }
                })
            }),
        },
    ],
}];

fn mode_state(mode: u64) -> TypecMuxState {
    TypecMuxState {
        alt: Some(TypecAltmodeRef {
            svid: SVID,
            mode: 1,
        }),
        mode,
        data: TypecMuxData::None,
    }
}

/// Binding by SVID when the driver or the mode comes second, the `port` /
/// `partner` / `driver` links, `DRIVER=` and the driver's group, `KOBJ_BIND`
/// / `KOBJ_UNBIND`; enter / exit / notify / VDM / attention reaching the
/// other side's ops with the safe and modal states at the port's mux;
/// `active` stores; unbinding an active mode returning the mux to safe.
fn smoke_typec_altmode_bus() -> TestResult {
    reset();
    let previous = install_work_spawner(Some(queue_work));
    let r = (|| {
        let con = software_node_register("am-mux", None, Vec::new()).map_err(|_| "swnode")?;
        let port_fw = software_node_register(
            "am-port",
            None,
            vec![PropertyEntry::reference("mode-switch", con.clone())],
        )
        .map_err(|_| "swnode")?;
        let mux = Arc::new(FakeMux(IrqSafeSpinLock::new(Vec::new())));
        typec_mux_register(TypecMuxDesc {
            fwnode: Some(con),
            name: Some("am".to_string()),
            parent_name: "parent".to_string(),
            parent: SysfsParent::Virtual,
            ops: mux.clone(),
        })
        .map_err(|_| "mux")?;
        let conn = Arc::new(TypecConnector::new("typec-am1"));
        conn.set_fwnode(Some(port_fw));
        typec_register(conn.clone());
        let port_ops = Ops::new(false);
        let a = typec_port_register_altmode(&conn, &TypecAltmodeDesc::new(SVID, 1, 0))
            .map_err(|_| "port altmode")?;
        a.set_ops(Some(port_ops.clone()));
        typec_register_partner(&conn, partner_desc()).map_err(|_| "partner")?;
        let p = typec_partner_register_altmode(&conn, &TypecAltmodeDesc::new(SVID, 1, 0))
            .map_err(|_| "partner altmode")?;
        // No port mode of this SVID: the driver may not bind it.
        let lone = typec_partner_register_altmode(&conn, &TypecAltmodeDesc::new(OTHER, 1, 0))
            .map_err(|_| "lone partner altmode")?;
        let pn = port_node(&["port0-partner", "port0-partner.0"]).ok_or("partner mode node")?;
        let an = port_node(&["port0.0"]).ok_or("port mode node")?;

        let mut events = UeventReader::new();
        let drv = Arc::new(TestDriver {
            probes: AtomicU32::new(0),
            removes: AtomicU32::new(0),
            ops: Ops::new(true),
        });
        typec_altmode_register_driver(drv.clone());
        if drv.probes.load(Ordering::Relaxed) != 1
            || p.driver_name() != Some(DRIVER)
            || lone.driver_name().is_some()
        {
            return Err("driver attach bound the wrong modes");
        }
        let ev = events.drain(8);
        if ev.len() != 1
            || ev[0].action != UeventAction::Bind
            || extra(&ev[0], "DRIVER") != Some(DRIVER)
        {
            return Err("KOBJ_BIND missing or without DRIVER=");
        }
        if pn.get_symlink("driver").as_deref()
            != Some("../../../../../../bus/typec/drivers/test-altmode")
            || pn.get_symlink("port").as_deref() != Some("../../port0.0")
            || an.get_symlink("partner").as_deref() != Some("../port0-partner/port0-partner.0")
            || node(&["bus", "typec", "drivers", DRIVER])
                .and_then(|d| d.get_symlink("port0-partner.0"))
                .as_deref()
                != Some("../../../../devices/virtual/typec/port0/port0-partner/port0-partner.0")
            || show(&pn, "description").as_deref() != Some("Test\n")
            || pn
                .get_child("testgroup")
                .and_then(|g| g.attr_show("value"))
                .as_deref()
                != Some("1234\n")
            || pn
                .get_child("testgroup")
                .and_then(|g| g.attr_store("store", b"ok"))
                .is_none_or(|r| r.is_err())
            || pn
                .get_child("testgroup")
                .and_then(|g| g.attr_store("store", b"no"))
                .is_none_or(|r| r.is_ok())
            || !pn.attr_is_writable("active")
            || !show(&pn, "uevent").is_some_and(|b| b.contains("DRIVER=test-altmode\n"))
        {
            return Err("bound mode's links, group, description or active wrong");
        }

        // Enter: the safe state with the port mode, then the port's enter.
        wait(typec_altmode_enter(&p, Some(0x0000_0405))).map_err(|_| "enter failed")?;
        if port_ops.take() != vec![Call::Enter(Some(0x0000_0405))]
            || mux.0.lock().last() != Some(&mode_state(TYPEC_STATE_SAFE))
        {
            return Err("enter: safe state or port enter missing");
        }
        // The port driver reports the mode entered and answers a VDM.
        typec_altmode_update_active(&p, true);
        wait(typec_altmode_enter(&p, None)).map_err(|_| "enter while active")?;
        if !port_ops.take().is_empty() {
            return Err("enter of an active mode reached the port");
        }
        wait(typec_altmode_vdm(&a, 0x1234_8041, &[7, 8])).map_err(|_| "vdm to partner")?;
        wait(typec_altmode_attention(&a, 0x55)).map_err(|_| "attention")?;
        wait(typec_altmode_vdm(&p, 0x1234_8010, &[1])).map_err(|_| "vdm to port")?;
        if drv.ops.take() != vec![Call::Vdm(0x1234_8041, vec![7, 8]), Call::Attention(0x55)]
            || port_ops.take() != vec![Call::Vdm(0x1234_8010, vec![1])]
        {
            return Err("VDM or attention not delivered to the other side");
        }
        // notify: the modal state at the mux, then the port's notify.
        wait(typec_altmode_notify(
            &p,
            TYPEC_STATE_MODAL + 1,
            TypecMuxData::None,
        ))
        .map_err(|_| "notify")?;
        if mux.0.lock().last() != Some(&mode_state(TYPEC_STATE_MODAL + 1))
            || port_ops.take() != vec![Call::Notify(TYPEC_STATE_MODAL + 1)]
        {
            return Err("notify: mux state or port notify wrong");
        }
        if wait(typec_altmode_notify(
            &lone,
            TYPEC_STATE_MODAL,
            TypecMuxData::None,
        )) != Err(ENODEV)
        {
            return Err("notify of an unpaired mode not ENODEV");
        }

        // active stores: the partner's through activate; disabling the port
        // mode makes the partner exit first.
        pn.attr_store("active", b"no")
            .ok_or("active")?
            .map_err(|_| "active store")?;
        if drv.ops.take() != vec![Call::Activate(false)] {
            return Err("partner active store did not reach activate");
        }
        an.attr_store("active", b"0")
            .ok_or("port active")?
            .map_err(|_| "port active store")?;
        if a.is_active() || port_ops.take() != vec![Call::Exit] {
            return Err("disabling the port mode did not exit the partner");
        }
        typec_altmode_update_active(&p, false);
        if pn
            .attr_store("active", b"1")
            .and_then(Result::err)
            .is_none()
        {
            return Err("entering under a disabled port mode accepted");
        }
        if wait(typec_altmode_enter(&p, None)) != Err(EPERM) {
            return Err("enter under a disabled port mode not EPERM");
        }
        typec_altmode_update_active(&a, true);
        if wait(typec_altmode_exit(&p)) != Ok(()) || !port_ops.take().is_empty() {
            return Err("exit of an inactive mode reached the port");
        }
        a.set_ops(None);
        if wait(typec_altmode_enter(&p, None)) != Err(EOPNOTSUPP) {
            return Err("enter without port ops not EOPNOTSUPP");
        }
        a.set_ops(Some(port_ops.clone()));

        // Unbinding an active mode: remove, then the safe state as work.
        typec_altmode_update_active(&p, true);
        let _ = events.drain(16);
        let _ = run_queued();
        mux.0.lock().clear();
        typec_unregister_partner(&conn).map_err(|_| "unregister partner")?;
        if drv.removes.load(Ordering::Relaxed) != 1 || an.get_symlink("partner").is_some() {
            return Err("driver remove or links on unbind wrong");
        }
        let ev = events.drain(16);
        if ev.first().map(|e| e.action) != Some(UeventAction::Change)
            || !ev.iter().any(|e| e.action == UeventAction::Unbind)
            || ev.iter().position(|e| e.action == UeventAction::Unbind)
                > ev.iter().position(|e| e.action == UeventAction::Remove)
        {
            return Err("unbind events missing or out of order");
        }
        if run_queued() != 1 || *mux.0.lock() != vec![mode_state(TYPEC_STATE_SAFE)] {
            return Err("unbinding an active mode did not return the mux to safe");
        }

        // A mode registered after the driver binds at registration.
        typec_register_partner(&conn, partner_desc()).map_err(|_| "partner again")?;
        let p2 = typec_partner_register_altmode(&conn, &TypecAltmodeDesc::new(SVID, 1, 0))
            .map_err(|_| "partner altmode again")?;
        if p2.driver_name() != Some(DRIVER) || drv.probes.load(Ordering::Relaxed) != 2 {
            return Err("a later partner mode was not bound");
        }
        typec_altmode_unregister_driver(DRIVER);
        if p2.driver_name().is_some()
            || drv.removes.load(Ordering::Relaxed) != 2
            || node(&["bus", "typec", "drivers", DRIVER]).is_some()
            || port_node(&["port0-partner", "port0-partner.0"]).is_some_and(|n| {
                n.get_child("testgroup").is_some() || n.get_symlink("driver").is_some()
            })
        {
            return Err("unregistering the driver left a binding");
        }
        Ok(())
    })();
    install_work_spawner(previous);
    finish(r)
}
kernel_test_in!("drivers/extcon/typec-altmode", smoke_typec_altmode_bus);
