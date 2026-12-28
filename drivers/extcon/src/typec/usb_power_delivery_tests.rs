// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the USB Power Delivery class: object numbering, layout,
//! links and uevents; the capability directories and every PDO type's
//! attributes; the Type-C port and partner links.
//!
//! Expected values follow `drivers/usb/typec/pd.c`, the PDO fields of
//! `include/linux/usb/pd.h` and `drivers/usb/typec/class.c`.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::sysfs::{class_register, get_root, Kobject};
use narf_filesystem::uevent::{UeventAction, UeventReader};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{EEXIST, ENODEV};

use super::*;
use crate::typec::devices::{
    typec_register_partner, typec_unregister_partner, Accessory, PortType, TypecCapability,
    TypecPartnerDesc,
};
use crate::typec::PortDataCaps;
use crate::typec_class::{typec_register, typec_unregister};
use narf_lib::tcb_arena::TcbArc;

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

fn show(n: &Kobject, attr: &str) -> Option<String> {
    n.attr_show(attr)
}

/// Every attribute of `n` and its value, sorted by name.
fn attrs(n: &TcbArc<Kobject>) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = n
        .attr_names()
        .into_iter()
        .filter(|a| *a != "uevent")
        .map(|a| (String::from(a), n.attr_show(a).unwrap_or_default()))
        .collect();
    v.sort();
    v
}

fn want(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = pairs
        .iter()
        .map(|(a, b)| (String::from(*a), String::from(*b)))
        .collect();
    v.sort();
    v
}

/// `usb_power_delivery_register` without a parent: the lowest free
/// number, the virtual layout, class and subsystem links, the uevent,
/// `revision`, `version` only when set; unregistering frees the number.
fn smoke_pd_object_layout() -> TestResult {
    reset();
    let r = (|| {
        usb_power_delivery_init();
        let mut events = UeventReader::new();
        let pd0 = usb_power_delivery_register(
            None,
            UsbPowerDeliveryDesc {
                revision: 0x0300,
                version: 0,
            },
        );
        if pd0.name() != "pd0" {
            return Err("first object not pd0");
        }
        let n = node(&["devices", "virtual", "usb_power_delivery", "pd0"]).ok_or("pd0 missing")?;
        let class = class_register("usb_power_delivery");
        if class.get_symlink("pd0").as_deref()
            != Some("../../devices/virtual/usb_power_delivery/pd0")
            || n.get_symlink("subsystem").as_deref() != Some("../../../../class/usb_power_delivery")
            || n.get_symlink("device").is_some()
        {
            return Err("class / subsystem links wrong");
        }
        if show(&n, "uevent").as_deref() != Some("DEVTYPE=usb_power_delivery\n")
            || show(&n, "revision").as_deref() != Some("3.0\n")
            || show(&n, "version").is_some()
        {
            return Err("uevent, revision or hidden version wrong");
        }
        let added = events.drain(8);
        if added.len() != 1
            || added[0].action != UeventAction::Add
            || added[0].devpath != "/devices/virtual/usb_power_delivery/pd0"
            || added[0].subsystem != "usb_power_delivery"
        {
            return Err("KOBJ_ADD missing or wrong");
        }
        let pd1 = usb_power_delivery_register(
            None,
            UsbPowerDeliveryDesc {
                revision: 0x0320,
                version: 0x0110,
            },
        );
        let n1 = pd1.kobject().clone();
        if pd1.name() != "pd1"
            || show(&n1, "revision").as_deref() != Some("3.2\n")
            || show(&n1, "version").as_deref() != Some("1.1\n")
        {
            return Err("second object or its version wrong");
        }
        let _ = events.drain(8);
        usb_power_delivery_unregister(&pd0);
        let removed = events.drain(8);
        if removed.len() != 1
            || removed[0].action != UeventAction::Remove
            || class.get_symlink("pd0").is_some()
            || node(&["devices", "virtual", "usb_power_delivery", "pd0"]).is_some()
        {
            return Err("unregister left the object or sent no KOBJ_REMOVE");
        }
        // A second unregister does nothing.
        usb_power_delivery_unregister(&pd0);
        if !events.drain(8).is_empty() {
            return Err("double unregister sent an event");
        }
        let again = usb_power_delivery_register(None, UsbPowerDeliveryDesc::default());
        if again.name() != "pd0" {
            return Err("freed number not reused");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/extcon/usb-power-delivery", smoke_pd_object_layout);

// PDOs built as `include/linux/usb/pd.h` builds them.
/// `PDO_FIXED(5000, 3000, DUAL_ROLE | USB_COMM | DATA_SWAP)`.
const SRC_FIXED_5V: u32 = 0x2601_912c;
/// `PDO_FIXED(9000, 3000, 0)`.
const SRC_FIXED_9V: u32 = 0x0002_d12c;
/// `PDO_VAR(5000, 20000, 3000)`.
const SRC_VAR: u32 = 0x9901_912c;
/// `PDO_BATT(5000, 20000, 60000)`.
const SRC_BATT: u32 = 0x5901_90f0;
/// `PDO_PPS_APDO(3300, 21000, 3000)`.
const SRC_PPS: u32 = 0xc1a4_213c;
/// SPR AVS: peak current 1, 3000 mA at 9-15 V, 2250 mA at 15-20 V.
const SRC_SPR_AVS: u32 = 0xe404_b0e1;
/// An EPR AVS APDO: not registered.
const SRC_EPR_AVS: u32 = 0xd000_0000;
/// `PDO_FIXED(5000, 900, HIGHER_CAP)` with FR_Swap current 1.
const SNK_FIXED_5V: u32 = 0x1081_905a;

/// `usb_power_delivery_register_capabilities`: the role's directory, a
/// `<n>:<type>` directory per PDO with that type's attributes in Linux's
/// formats, the fixed-supply visibility rule, unknown APDOs skipped, at
/// most seven PDOs, a 0 PDO ending the list, empty uevents and no events.
fn smoke_pd_capabilities_and_pdos() -> TestResult {
    reset();
    let r = (|| {
        usb_power_delivery_init();
        let pd = usb_power_delivery_register(None, UsbPowerDeliveryDesc::default());
        let mut events = UeventReader::new();
        let pdos = [
            SRC_FIXED_5V,
            SRC_FIXED_9V,
            SRC_VAR,
            SRC_BATT,
            SRC_PPS,
            SRC_SPR_AVS,
            SRC_EPR_AVS,
            SRC_FIXED_9V,
        ];
        let src = usb_power_delivery_register_capabilities(&pd, TypecRole::Source, &pdos)
            .map_err(|_| "source capabilities refused")?;
        let caps = pd
            .kobject()
            .get_child("source-capabilities")
            .ok_or("source-capabilities missing")?;
        if !TcbArc::ptr_eq(&caps, src.kobject())
            || show(&caps, "uevent").as_deref() != Some("")
            || !events.drain(8).is_empty()
        {
            return Err("capabilities directory wrong or announced");
        }
        let mut names = caps.child_names();
        names.sort();
        if names
            != [
                "1:fixed_supply",
                "2:fixed_supply",
                "3:variable_supply",
                "4:battery",
                "5:programmable_supply",
                "6:spr_adjustable_voltage_supply",
            ]
        {
            return Err("PDO directories wrong");
        }
        let pdo = |name: &str| -> Result<TcbArc<Kobject>, &'static str> {
            caps.get_child(name).ok_or("PDO missing")
        };
        let first = pdo("1:fixed_supply")?;
        if show(&first, "uevent").as_deref() != Some("")
            || attrs(&first)
                != want(&[
                    ("dual_role_power", "1\n"),
                    ("usb_suspend_supported", "0\n"),
                    ("unconstrained_power", "0\n"),
                    ("usb_communication_capable", "1\n"),
                    ("dual_role_data", "1\n"),
                    ("unchunked_extended_messages_supported", "0\n"),
                    ("peak_current", "0\n"),
                    ("voltage", "5000mV\n"),
                    ("maximum_current", "3000mA\n"),
                ])
        {
            return Err("first source fixed supply wrong");
        }
        if attrs(&pdo("2:fixed_supply")?)
            != want(&[
                ("peak_current", "0\n"),
                ("voltage", "9000mV\n"),
                ("maximum_current", "3000mA\n"),
            ])
        {
            return Err("a later fixed supply must show only current and voltage");
        }
        if attrs(&pdo("3:variable_supply")?)
            != want(&[
                ("maximum_voltage", "20000mV\n"),
                ("minimum_voltage", "5000mV\n"),
                ("maximum_current", "3000mA\n"),
            ])
        {
            return Err("source variable supply wrong");
        }
        if attrs(&pdo("4:battery")?)
            != want(&[
                ("maximum_voltage", "20000mV\n"),
                ("minimum_voltage", "5000mV\n"),
                ("maximum_power", "60000mW\n"),
            ])
        {
            return Err("source battery wrong");
        }
        if attrs(&pdo("5:programmable_supply")?)
            != want(&[
                ("pps_power_limited", "0\n"),
                ("maximum_voltage", "21000mV\n"),
                ("minimum_voltage", "3300mV\n"),
                ("maximum_current", "3000mA\n"),
            ])
        {
            return Err("source PPS wrong");
        }
        if attrs(&pdo("6:spr_adjustable_voltage_supply")?)
            != want(&[
                ("maximum_current_9V_to_15V", "3000mA\n"),
                ("maximum_current_15V_to_20V", "2250mA\n"),
                ("peak_current", "1\n"),
            ])
        {
            return Err("source SPR AVS wrong");
        }
        if usb_power_delivery_register_capabilities(&pd, TypecRole::Source, &[SRC_FIXED_5V]).err()
            != Some(EEXIST)
        {
            return Err("a second source capabilities must be refused");
        }

        // Sink: the sink attribute set; a 0 PDO ends the list.
        let snk = usb_power_delivery_register_capabilities(
            &pd,
            TypecRole::Sink,
            &[SNK_FIXED_5V, SRC_VAR, 0, SRC_BATT],
        )
        .map_err(|_| "sink capabilities refused")?;
        let mut names = snk.kobject().child_names();
        names.sort();
        if names != ["1:fixed_supply", "2:variable_supply"] {
            return Err("a 0 PDO must end the sink list");
        }
        let sink = |name: &str| -> Result<TcbArc<Kobject>, &'static str> {
            snk.kobject().get_child(name).ok_or("sink PDO missing")
        };
        if attrs(&sink("1:fixed_supply")?)
            != want(&[
                ("dual_role_power", "0\n"),
                ("higher_capability", "1\n"),
                ("unconstrained_power", "0\n"),
                ("usb_communication_capable", "0\n"),
                ("dual_role_data", "0\n"),
                ("unchunked_extended_messages_supported", "0\n"),
                ("fast_role_swap_current", "1\n"),
                ("voltage", "5000mV\n"),
                ("operational_current", "900mA\n"),
            ])
        {
            return Err("sink fixed supply wrong");
        }
        if attrs(&sink("2:variable_supply")?)
            != want(&[
                ("maximum_voltage", "20000mV\n"),
                ("minimum_voltage", "5000mV\n"),
                ("operational_current", "3000mA\n"),
            ])
        {
            return Err("sink variable supply wrong");
        }
        usb_power_delivery_unregister_capabilities(&snk);
        if pd.kobject().get_child("sink-capabilities").is_some() {
            return Err("unregistered capabilities left their directory");
        }
        usb_power_delivery_unregister(&pd);
        if usb_power_delivery_register_capabilities(&pd, TypecRole::Sink, &[SNK_FIXED_5V]).err()
            != Some(ENODEV)
        {
            return Err("capabilities of an unregistered object must be refused");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!(
    "drivers/extcon/usb-power-delivery",
    smoke_pd_capabilities_and_pdos
);

fn caps() -> TypecCapability {
    TypecCapability {
        port_type: PortType::Drp,
        data: PortDataCaps::Drd,
        revision: 0x0120,
        pd_revision: 0x0300,
        accessory: Vec::new(),
        orientation_aware: true,
        usb_capability: 0,
    }
}

/// The port's and partner's `usb_power_delivery` links
/// (`typec_port_set_usb_power_delivery`,
/// `typec_partner_set_usb_power_delivery`), a partner's object under the
/// partner (`typec_partner_usb_power_delivery_register`), and the links
/// going with the partner and the port.
fn smoke_typec_pd_links() -> TestResult {
    reset();
    let r = (|| {
        crate::typec_class::typec_init();
        let conn = Arc::new(TypecConnector::new("typec-pd-t0"));
        conn.set_capability(caps());
        if typec_partner_usb_power_delivery_register(&conn, UsbPowerDeliveryDesc::default()).err()
            != Some(ENODEV)
        {
            return Err("a partner object needs a partner");
        }
        typec_register(conn.clone());
        let port = node(&["devices", "virtual", "typec", "port0"]).ok_or("port0 missing")?;
        let desc = UsbPowerDeliveryDesc {
            revision: 0x0300,
            version: 0,
        };
        let pd = usb_power_delivery_register(None, desc);
        typec_port_set_usb_power_delivery(&conn, Some(&pd)).map_err(|_| "port link failed")?;
        if port.get_symlink("usb_power_delivery").as_deref() != Some("../../usb_power_delivery/pd0")
        {
            return Err("port link wrong");
        }
        let partner_desc = TypecPartnerDesc {
            usb_pd: true,
            accessory: Accessory::None,
            pd_revision: 0x0300,
        };
        typec_register_partner(&conn, partner_desc).map_err(|_| "partner refused")?;
        let partner = port.get_child("port0-partner").ok_or("partner missing")?;
        let mut events = UeventReader::new();
        let ppd = typec_partner_usb_power_delivery_register(&conn, desc)
            .map_err(|_| "partner object refused")?;
        if ppd.name() != "pd1"
            || !partner
                .get_child("pd1")
                .is_some_and(|n| TcbArc::ptr_eq(&n, ppd.kobject()))
        {
            return Err("partner object not pd1 under the partner");
        }
        let n = ppd.kobject();
        if n.get_symlink("device").as_deref() != Some("../../port0-partner")
            || n.get_symlink("subsystem").as_deref()
                != Some("../../../../../../class/usb_power_delivery")
            || class_register("usb_power_delivery")
                .get_symlink("pd1")
                .as_deref()
                != Some("../../devices/virtual/typec/port0/port0-partner/pd1")
        {
            return Err("partner object links wrong");
        }
        let added = events.drain(8);
        if added.len() != 1
            || added[0].devpath != "/devices/virtual/typec/port0/port0-partner/pd1"
            || added[0].subsystem != "usb_power_delivery"
        {
            return Err("partner object KOBJ_ADD wrong");
        }
        typec_partner_set_usb_power_delivery(&conn, Some(&ppd)).map_err(|_| "link failed")?;
        if partner.get_symlink("usb_power_delivery").as_deref() != Some("pd1")
            || !typec_partner_usb_power_delivery(&conn).is_some_and(|p| Arc::ptr_eq(&p, &ppd))
        {
            return Err("partner link wrong");
        }
        typec_partner_set_usb_power_delivery(&conn, None).map_err(|_| "unlink failed")?;
        if partner.get_symlink("usb_power_delivery").is_some() {
            return Err("partner link not removed");
        }
        usb_power_delivery_unregister(&ppd);
        typec_unregister_partner(&conn).map_err(|_| "partner unregister failed")?;
        if typec_partner_set_usb_power_delivery(&conn, Some(&pd)) != Ok(())
            || typec_partner_usb_power_delivery(&conn).is_some()
        {
            return Err("a link without a partner must do nothing");
        }
        typec_unregister(&conn);
        if port.get_symlink("usb_power_delivery").is_some()
            || typec_port_usb_power_delivery(&conn).is_some()
        {
            return Err("port unregistration must unlink the port");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/extcon/usb-power-delivery", smoke_typec_pd_links);
