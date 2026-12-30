// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the Type-C class devices: port numbering and layout, the
//! port, partner, cable and plug attributes, and the uevents that follow
//! registration, state changes and removal.
//!
//! Expected values follow `drivers/usb/typec/class.c`.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_filesystem::sysfs::{class_register, get_root, Kobject};
use narf_filesystem::uevent::{UeventAction, UeventEnv, UeventReader};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{EEXIST, EINVAL, ENODEV, EOPNOTSUPP};
use narf_usbpd::tcpc::{CcState, CcStatus};

use super::*;
use crate::typec::{DataRole, FirmwareState, PowerRole, TypecDataRole};
use crate::typec_class::{typec_register, typec_unregister};
use narf_lib::tcb_arena::TcbArc;

/// Where the class devices these smokes create live.
const TYPEC_DEVICES: &str = "/devices/virtual/typec/";

/// The uevents under `prefix` since the reader's last drain. The uevent
/// ring is global: other subsystems (a deferred PCI bind, a task another
/// CPU runs) can send events in the same window, so a smoke looks only at
/// its own devices'.
fn drain_under(events: &mut UeventReader, prefix: &str) -> Vec<UeventEnv> {
    let mut mine = Vec::new();
    loop {
        let batch = events.drain(64);
        if batch.is_empty() {
            return mine;
        }
        mine.extend(batch.into_iter().filter(|e| e.devpath.starts_with(prefix)));
    }
}

fn reset() {
    crate::typec_class::__reset_for_test();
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

fn port_path(extra: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ["devices", "virtual", "typec", "port0"]
        .iter()
        .map(|s| String::from(*s))
        .collect();
    v.extend(extra.iter().map(|s| String::from(*s)));
    v
}

fn node_at(parts: &[String]) -> Option<TcbArc<Kobject>> {
    let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
    node(&refs)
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

fn full_caps() -> TypecCapability {
    TypecCapability {
        port_type: PortType::Drp,
        data: PortDataCaps::Drd,
        revision: 0x0120,
        pd_revision: 0x0300,
        accessory: vec![Accessory::Audio, Accessory::Debug],
        orientation_aware: true,
        usb_capability: USB_CAPABILITY_USB2 | USB_CAPABILITY_USB3,
    }
}

/// `typec_register_port`: the lowest free number, the virtual-device
/// layout and class links, the `typec_port` uevent, and every visible
/// attribute in Linux's format; `typec_unregister_port` frees the number.
fn smoke_typec_port_layout_and_attrs() -> TestResult {
    reset();
    let r = (|| {
        let mut events = UeventReader::new();
        let conn = Arc::new(TypecConnector::new("typec-t0"));
        conn.set_capability(full_caps());
        typec_register(conn.clone());
        if conn.port_name().as_deref() != Some("port0") {
            return Err("first port not port0");
        }
        let port = node(&["devices", "virtual", "typec", "port0"]).ok_or("port0 node missing")?;
        let class = class_register("typec");
        if class.get_symlink("port0").as_deref() != Some("../../devices/virtual/typec/port0") {
            return Err("class link wrong");
        }
        if port.get_symlink("subsystem").as_deref() != Some("../../../../class/typec")
            || port.get_symlink("device").is_some()
        {
            return Err("subsystem/device links wrong");
        }
        if show(&port, "uevent").as_deref() != Some("DEVTYPE=typec_port\nTYPEC_PORT=port0\n") {
            return Err("uevent body wrong");
        }
        let added = drain_under(&mut events, TYPEC_DEVICES);
        if added.len() != 1
            || added[0].action != UeventAction::Add
            || added[0].devpath != "/devices/virtual/typec/port0"
            || added[0].subsystem != "typec"
            || extra(&added[0], "DEVTYPE") != Some("typec_port")
            || extra(&added[0], "TYPEC_PORT") != Some("port0")
        {
            return Err("KOBJ_ADD missing or wrong");
        }
        let expect: [(&str, &str); 10] = [
            ("data_role", "host [device]\n"),
            ("power_role", "source [sink]\n"),
            ("power_operation_mode", "default\n"),
            ("preferred_role", ""),
            ("supported_accessory_modes", "analog_audio debug\n"),
            ("usb_power_delivery_revision", "3.0\n"),
            ("usb_typec_revision", "1.2\n"),
            ("vconn_source", "no\n"),
            ("orientation", "unknown\n"),
            ("usb_capability", "usb2 [usb3]\n"),
        ];
        for (attr, value) in expect {
            if show(&port, attr).as_deref() != Some(value) {
                return Err("a port attribute is missing or in the wrong format");
            }
        }
        if port.has_attr("port_type") || port.attr_is_writable("data_role") {
            return Err("port_type shown or data_role writable without the operations");
        }

        // A source-only DFP with nothing else declared.
        let c1 = Arc::new(TypecConnector::new("typec-t1"));
        c1.set_capability(TypecCapability {
            port_type: PortType::Src,
            data: PortDataCaps::Dfp,
            ..TypecCapability::default()
        });
        typec_register(c1.clone());
        let p1 = node(&["devices", "virtual", "typec", "port1"]).ok_or("port1 node missing")?;
        if show(&p1, "power_role").as_deref() != Some("[source]\n")
            || show(&p1, "vconn_source").as_deref() != Some("yes\n")
            || show(&p1, "data_role").as_deref() != Some("[host]\n")
            || show(&p1, "supported_accessory_modes").as_deref() != Some("none\n")
            || show(&p1, "usb_typec_revision").as_deref() != Some("0.0\n")
            || p1.has_attr("orientation")
            || p1.has_attr("usb_capability")
        {
            return Err("single-role port attributes wrong");
        }

        // A DRD port whose driver can swap gets a writable data_role.
        let c2 = Arc::new(TypecConnector::new("typec-t2"));
        c2.set_dr_set(Some(Arc::new(|_: TypecDataRole| {
            let ok: crate::typec::DrSetFuture = alloc::boxed::Box::pin(core::future::ready(Ok(())));
            ok
        })));
        typec_register(c2.clone());
        let p2 = node(&["devices", "virtual", "typec", "port2"]).ok_or("port2 node missing")?;
        if !p2.attr_is_writable("data_role") {
            return Err("data_role not writable on a DRD port with dr_set");
        }

        let _ = drain_under(&mut events, TYPEC_DEVICES);
        typec_unregister(&c1);
        let removed = drain_under(&mut events, TYPEC_DEVICES);
        if removed.len() != 1
            || removed[0].action != UeventAction::Remove
            || removed[0].devpath != "/devices/virtual/typec/port1"
        {
            return Err("KOBJ_REMOVE missing on unregister");
        }
        if node(&["devices", "virtual", "typec", "port1"]).is_some()
            || class.get_symlink("port1").is_some()
        {
            return Err("unregister left the node or class link");
        }
        let c3 = Arc::new(TypecConnector::new("typec-t3"));
        typec_register(c3.clone());
        if c3.port_name().as_deref() != Some("port1") {
            return Err("freed port number not reused");
        }
        typec_register(conn.clone());
        if crate::typec_class::typec_count() != 3 {
            return Err("registering a port twice added it twice");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!(
    "drivers/extcon/typec-class",
    smoke_typec_port_layout_and_attrs
);

/// Partner, cable and plug devices: layout, attributes, the setters that
/// reveal or change them, and removal order.
fn smoke_typec_partner_cable_plug() -> TestResult {
    reset();
    let r = (|| {
        let conn = Arc::new(TypecConnector::new("typec-p0"));
        let stray = Arc::new(TypecConnector::new("typec-stray"));
        let audio = TypecPartnerDesc {
            usb_pd: false,
            accessory: Accessory::Audio,
            pd_revision: 0,
        };
        if typec_register_partner(&stray, audio) != Err(ENODEV) {
            return Err("partner on an unregistered port not ENODEV");
        }
        typec_register(conn.clone());
        let mut events = UeventReader::new();
        typec_register_partner(&conn, audio).map_err(|_| "partner registration failed")?;
        if typec_register_partner(&conn, audio) != Err(EEXIST) {
            return Err("second partner not EEXIST");
        }
        let partner = node_at(&port_path(&["port0-partner"])).ok_or("partner node missing")?;
        let class = class_register("typec");
        if class.get_symlink("port0-partner").as_deref()
            != Some("../../devices/virtual/typec/port0/port0-partner")
            || partner.get_symlink("device").as_deref() != Some("../../port0")
            || partner.get_symlink("subsystem").as_deref() != Some("../../../../../class/typec")
            || show(&partner, "uevent").as_deref() != Some("DEVTYPE=typec_partner\n")
        {
            return Err("partner links or uevent wrong");
        }
        if show(&partner, "accessory_mode").as_deref() != Some("analog_audio\n")
            || show(&partner, "supports_usb_power_delivery").as_deref() != Some("no\n")
            || show(&partner, "usb_power_delivery_revision").as_deref() != Some("0.0\n")
            || partner.has_attr("number_of_alternate_modes")
            || partner.has_attr("type")
            || partner.has_attr("usb_mode")
        {
            return Err("partner attributes wrong");
        }
        let added = drain_under(&mut events, TYPEC_DEVICES);
        if added.len() != 1
            || added[0].action != UeventAction::Add
            || added[0].devpath != "/devices/virtual/typec/port0/port0-partner"
            || extra(&added[0], "DEVTYPE") != Some("typec_partner")
        {
            return Err("partner KOBJ_ADD wrong");
        }

        // A PD contract on the port marks the partner PD capable.
        conn.typec_set_pwr_opmode(PwrOpMode::Pd);
        let port = node_at(&port_path(&[])).ok_or("port node missing")?;
        if show(&port, "power_operation_mode").as_deref() != Some("usb_power_delivery\n")
            || show(&partner, "supports_usb_power_delivery").as_deref() != Some("yes\n")
        {
            return Err("PD opmode not reflected on port and partner");
        }
        let changed = drain_under(&mut events, TYPEC_DEVICES);
        if changed.len() != 2
            || changed.iter().any(|e| e.action != UeventAction::Change)
            || changed[0].devpath != "/devices/virtual/typec/port0"
            || changed[1].devpath != "/devices/virtual/typec/port0/port0-partner"
        {
            return Err("opmode change events wrong");
        }
        if typec_partner_set_num_altmodes(&conn, -1) != Err(EINVAL) {
            return Err("negative altmode count not EINVAL");
        }
        typec_partner_set_num_altmodes(&conn, 2).map_err(|_| "set num altmodes failed")?;
        typec_partner_set_pd_revision(&conn, 0x0300);
        if show(&partner, "number_of_alternate_modes").as_deref() != Some("2\n")
            || show(&partner, "usb_power_delivery_revision").as_deref() != Some("3.0\n")
            || drain_under(&mut events, TYPEC_DEVICES).len() != 2
        {
            return Err("partner altmode count or PD revision not shown/announced");
        }

        // Cable with identity, and its SOP' plug.
        let identity = PdIdentity {
            id_header: (4 << 27) | 0x1234,
            cert_stat: 1,
            product: 0x5678_0000,
            vdo: [0x11, 0x22, 0],
        };
        typec_register_cable(
            &conn,
            TypecCableDesc {
                plug_type: PlugType::TypeC,
                active: true,
                pd_revision: 0x0300,
                identity: Some(identity),
            },
        )
        .map_err(|_| "cable registration failed")?;
        let cable = node_at(&port_path(&["port0-cable"])).ok_or("cable node missing")?;
        if show(&cable, "type").as_deref() != Some("active\n")
            || show(&cable, "plug_type").as_deref() != Some("type-c\n")
            || show(&cable, "usb_power_delivery_revision").as_deref() != Some("3.0\n")
            || show(&cable, "uevent").as_deref() != Some("DEVTYPE=typec_cable\n")
            || class.get_symlink("port0-cable").as_deref()
                != Some("../../devices/virtual/typec/port0/port0-cable")
        {
            return Err("cable attributes or link wrong");
        }
        let id = cable
            .get_child("identity")
            .ok_or("cable identity dir missing")?;
        if show(&id, "id_header").as_deref() != Some("0x20001234\n")
            || show(&id, "product").as_deref() != Some("0x56780000\n")
            || show(&id, "product_type_vdo2").as_deref() != Some("0x00000022\n")
        {
            return Err("cable identity wrong");
        }
        typec_register_plug(&conn, 0).map_err(|_| "plug registration failed")?;
        let plug =
            node_at(&port_path(&["port0-cable", "port0-plug0"])).ok_or("plug node missing")?;
        if plug.get_symlink("device").as_deref() != Some("../../port0-cable")
            || class.get_symlink("port0-plug0").as_deref()
                != Some("../../devices/virtual/typec/port0/port0-cable/port0-plug0")
            || show(&plug, "uevent").as_deref() != Some("DEVTYPE=typec_plug\n")
            || plug.has_attr("number_of_alternate_modes")
        {
            return Err("plug layout wrong");
        }
        typec_plug_set_num_altmodes(&conn, 0, 0).map_err(|_| "plug altmodes failed")?;
        if show(&plug, "number_of_alternate_modes").as_deref() != Some("0\n") {
            return Err("plug altmode count not shown");
        }
        if cable_type_show(&TypecCableDesc {
            plug_type: PlugType::None,
            active: false,
            pd_revision: 0,
            identity: None,
        }) != "passive\n"
        {
            return Err("cable without identity not passive");
        }

        let _ = drain_under(&mut events, TYPEC_DEVICES);
        typec_unregister_cable(&conn).map_err(|_| "cable unregister failed")?;
        let removed = drain_under(&mut events, TYPEC_DEVICES);
        if removed.len() != 2
            || removed.iter().any(|e| e.action != UeventAction::Remove)
            || removed[0].devpath != "/devices/virtual/typec/port0/port0-cable/port0-plug0"
            || removed[1].devpath != "/devices/virtual/typec/port0/port0-cable"
            || class.get_symlink("port0-plug0").is_some()
            || node_at(&port_path(&["port0-cable"])).is_some()
        {
            return Err("cable removal: plug first, then cable");
        }
        typec_unregister_partner(&conn).map_err(|_| "partner unregister failed")?;
        if typec_unregister_partner(&conn) != Err(ENODEV)
            || node_at(&port_path(&["port0-partner"])).is_some()
        {
            return Err("partner unregister wrong");
        }
        typec_register_partner(&conn, audio).map_err(|_| "re-registration failed")?;
        let _ = drain_under(&mut events, TYPEC_DEVICES);
        typec_unregister(&conn);
        let gone = drain_under(&mut events, TYPEC_DEVICES);
        if gone.len() != 2
            || gone[0].devpath != "/devices/virtual/typec/port0/port0-partner"
            || gone[1].devpath != "/devices/virtual/typec/port0"
        {
            return Err("port removal did not take the partner first");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/extcon/typec-class", smoke_typec_partner_cable_plug);

/// Role, VCONN and orientation changes notify their attribute and send
/// one `KOBJ_CHANGE` each; unchanged or unresolved values send nothing.
fn smoke_typec_port_state_changes() -> TestResult {
    reset();
    let r = (|| {
        let conn = Arc::new(TypecConnector::new("typec-s0"));
        conn.set_capability(full_caps());
        typec_register(conn.clone());
        let port = node_at(&port_path(&[])).ok_or("port node missing")?;
        let mut events = UeventReader::new();
        let one_change = |events: &mut UeventReader| {
            let ev = drain_under(events, TYPEC_DEVICES);
            ev.len() == 1 && ev[0].action == UeventAction::Change
        };
        conn.set_power_role(PowerRole::Source);
        if show(&port, "power_role").as_deref() != Some("[source] sink\n")
            || !one_change(&mut events)
        {
            return Err("power role change not shown or announced");
        }
        conn.set_power_role(PowerRole::Dual);
        conn.set_power_role(PowerRole::Source);
        if !drain_under(&mut events, TYPEC_DEVICES).is_empty()
            || conn.typec_pwr_role() != TypecRole::Source
        {
            return Err("unresolved or unchanged power role announced");
        }
        conn.typec_set_vconn_role(TypecRole::Source);
        if show(&port, "vconn_source").as_deref() != Some("yes\n") || !one_change(&mut events) {
            return Err("VCONN change not shown or announced");
        }
        conn.typec_set_vconn_role(TypecRole::Source);
        conn.update_cc(CcStatus {
            cc1: CcState::Rp3A0,
            cc2: CcState::Open,
        });
        if show(&port, "orientation").as_deref() != Some("normal\n") || !one_change(&mut events) {
            return Err("orientation change not shown or announced once");
        }
        conn.update_cc(CcStatus {
            cc1: CcState::Rp3A0,
            cc2: CcState::Open,
        });
        if !drain_under(&mut events, TYPEC_DEVICES).is_empty() {
            return Err("unchanged orientation announced");
        }
        conn.update_firmware(FirmwareState {
            orientation: Orientation::Reversed,
            power_role: PowerRole::Source,
            data_role: DataRole::Host,
            connected: true,
            usb: true,
            displayport: false,
            usb4: false,
            audio: false,
        });
        // Orientation and data role changed; the power role did not.
        if show(&port, "orientation").as_deref() != Some("reverse\n")
            || show(&port, "data_role").as_deref() != Some("[host] device\n")
            || drain_under(&mut events, TYPEC_DEVICES).len() != 2
        {
            return Err("firmware state changes not shown or announced");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/extcon/typec-class", smoke_typec_port_state_changes);

/// The writable role attributes (`typec_attr_is_visible`, the
/// `power_role` / `vconn_source` / `preferred_role` / `port_type`
/// stores): writable only with the port driver's operation, Linux's
/// error order, and the recorded state following only accepted writes.
fn smoke_typec_role_ops() -> TestResult {
    reset();
    let r = (|| {
        use core::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let op = |calls: &Arc<AtomicUsize>| {
            let calls = calls.clone();
            move |_: TypecRole| {
                calls.fetch_add(1, Ordering::SeqCst);
                let ok: RoleOpFuture = alloc::boxed::Box::pin(core::future::ready(Ok(())));
                ok
            }
        };
        let conn = Arc::new(TypecConnector::new("typec-r0"));
        conn.set_capability(full_caps());
        conn.set_pr_set(Some(Arc::new(op(&calls))));
        conn.set_vconn_set(Some(Arc::new(op(&calls))));
        let try_calls = calls.clone();
        conn.set_try_role(Some(Arc::new(move |_: Option<TypecRole>| {
            try_calls.fetch_add(1, Ordering::SeqCst);
            let ok: RoleOpFuture = alloc::boxed::Box::pin(core::future::ready(Ok(())));
            ok
        })));
        let pt_calls = calls.clone();
        conn.set_port_type_set(Some(Arc::new(move |_: PortType| {
            pt_calls.fetch_add(1, Ordering::SeqCst);
            let ok: RoleOpFuture = alloc::boxed::Box::pin(core::future::ready(Ok(())));
            ok
        })));
        typec_register(conn.clone());
        let port = node_at(&port_path(&[])).ok_or("port node missing")?;
        for attr in ["power_role", "vconn_source", "preferred_role", "port_type"] {
            if !port.attr_is_writable(attr) {
                return Err("role attribute not writable with its operation");
            }
        }
        if show(&port, "port_type").as_deref() != Some("source sink [dual]\n")
            || show(&port, "preferred_role").as_deref() != Some("")
        {
            return Err("port_type/preferred_role initial show wrong");
        }
        // power_role: -EIO before a PD contract, then the driver's answer.
        if port
            .attr_store("power_role", b"source\n")
            .and_then(Result::err)
            .is_none()
            || calls.load(Ordering::SeqCst) != 0
        {
            return Err("power_role accepted without a PD contract");
        }
        conn.typec_set_pwr_opmode(PwrOpMode::Pd);
        port.attr_store("power_role", b"source\n")
            .ok_or("power_role not writable")?
            .map_err(|_| "power_role store failed")?;
        if port
            .attr_store("power_role", b"bogus\n")
            .and_then(Result::err)
            .is_none()
        {
            return Err("bogus power_role accepted");
        }
        // vconn_source takes kstrtobool values only.
        port.attr_store("vconn_source", b"yes\n")
            .ok_or("vconn_source not writable")?
            .map_err(|_| "vconn_source store failed")?;
        if port
            .attr_store("vconn_source", b"maybe\n")
            .and_then(Result::err)
            .is_none()
        {
            return Err("non-boolean vconn_source accepted");
        }
        // preferred_role records only accepted writes; "none" clears it.
        port.attr_store("preferred_role", b"source\n")
            .ok_or("preferred_role not writable")?
            .map_err(|_| "preferred_role store failed")?;
        if show(&port, "preferred_role").as_deref() != Some("source\n")
            || conn.preferred_role() != Some(TypecRole::Source)
        {
            return Err("preferred_role not recorded");
        }
        port.attr_store("preferred_role", b"none\n")
            .ok_or("preferred_role not writable")?
            .map_err(|_| "preferred_role clear failed")?;
        if conn.preferred_role().is_some()
            || port
                .attr_store("preferred_role", b"host\n")
                .and_then(Result::err)
                .is_none()
        {
            return Err("preferred_role clear/parse wrong");
        }
        // port_type moves the current type and the power_role format; an
        // unchanged write does not call the driver again.
        let before = calls.load(Ordering::SeqCst);
        port.attr_store("port_type", b"source\n")
            .ok_or("port_type not writable")?
            .map_err(|_| "port_type store failed")?;
        port.attr_store("port_type", b"source\n")
            .ok_or("port_type not writable")?
            .map_err(|_| "unchanged port_type store failed")?;
        if show(&port, "port_type").as_deref() != Some("[source] sink dual\n")
            || show(&port, "power_role").as_deref() != Some("[sink]\n")
            || conn.port_type() != PortType::Src
            || calls.load(Ordering::SeqCst) != before + 1
        {
            return Err("port_type change not recorded once");
        }
        // Without the operations the stores answer -EOPNOTSUPP.
        let bare = TypecConnector::new("typec-r1");
        bare.set_capability(full_caps());
        bare.typec_set_pwr_opmode(PwrOpMode::Pd);
        if power_role_store(&bare, b"source") != Err(EOPNOTSUPP)
            || vconn_source_store(&bare, b"yes") != Err(EOPNOTSUPP)
            || preferred_role_store(&bare, b"source") != Err(EOPNOTSUPP)
            || port_type_store(&bare, b"dual") != Err(EOPNOTSUPP)
        {
            return Err("role store without operation not -EOPNOTSUPP");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/extcon/typec-class", smoke_typec_role_ops);
