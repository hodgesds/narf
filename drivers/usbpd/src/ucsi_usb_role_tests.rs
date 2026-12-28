// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the Type-C port drivers as USB role switch consumers: a fake
//! UCSI PPM's connector-status events and a fake TCPC's attach states
//! driving a fake role switch, found through firmware nodes.
//!
//! Expected roles follow `drivers/usb/typec/ucsi/ucsi.c`
//! (`ucsi_register_port`, `ucsi_partner_change`, `ucsi_find_fwnode`) and
//! `drivers/usb/typec/tcpm/tcpm.c` (`tcpm_set_roles`, `tcpm_dr_set`).

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::policy::{SinkPolicy, SourcePolicy};
use narf_aml::Value;
use narf_drivers_extcon::fwnode::{
    install_backend, software_node_register, Fwnode, FwnodeBackend, FwnodeKind, PropertyEntry,
};
use narf_drivers_extcon::typec::{PortDataCaps, TypecConnector, TypecDataRole};
use narf_drivers_extcon::usb_role::{
    install_work_spawner, usb_role_switch_register, SysfsParent, UsbRole, UsbRoleFuture,
    UsbRoleSwitchDesc, UsbRoleSwitchOps,
};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::EAGAIN;
use narf_lib::sync::IrqSafeSpinLock;
use narf_usbpd::tcpc::{CcState, CcStatus, PortRole, Tcpc, TcpcError};

use super::{publish, Connector, CONNECTORS, TYPEC};
use crate::fwnode_acpi::{acpi_parent, dsd_device_properties, DEVICE_PROPERTIES_UUID};
use crate::tcpm::{PortState, TcpmPort};
use crate::usb_role::{tcpm_dr_set, ucsi_find_fwnode, ucsi_port_data_caps};

const PPM: &str = "\\_SB.UBTC";
const CR01: &str = "\\_SB.UBTC.CR01";
const CR02: &str = "\\_SB.UBTC.CR02";
const PRT9: &str = "\\_SB.UBTC.PRT9";
const XHC: &str = "\\_SB.PCI0.XHC";

/// An ACPI namespace with a PPM whose second connector references the
/// xHCI as its role switch, and a third child that carries `reg`.
#[derive(Debug)]
struct FakeAcpi;
static FAKE_ACPI: FakeAcpi = FakeAcpi;

impl FwnodeBackend for FakeAcpi {
    fn property_present(&self, node: &Fwnode, name: &str) -> bool {
        self.find_reference(node, name, 0).is_some() || self.property_read_u32(node, name).is_some()
    }
    fn property_read_u32(&self, node: &Fwnode, name: &str) -> Option<u32> {
        (node.id() == PRT9 && name == "reg").then_some(2)
    }
    fn property_match_string(&self, _: &Fwnode, _: &str, _: &str) -> bool {
        false
    }
    fn find_reference(&self, node: &Fwnode, name: &str, index: usize) -> Option<Fwnode> {
        (node.id() == CR02 && name == "usb-role-switch" && index == 0)
            .then(|| Fwnode::Acpi(XHC.to_string()))
    }
    fn parent(&self, node: &Fwnode) -> Option<Fwnode> {
        acpi_parent(node.id()).map(Fwnode::Acpi)
    }
    fn children(&self, node: &Fwnode) -> Vec<Fwnode> {
        if node.id() == PPM {
            [CR01, CR02, PRT9]
                .iter()
                .map(|p| Fwnode::Acpi(p.to_string()))
                .collect()
        } else {
            Vec::new()
        }
    }
    fn name(&self, node: &Fwnode) -> String {
        node.id().rsplit('.').next().unwrap_or("").to_string()
    }
}

/// A role switch provider that records what it was asked for.
struct Recorder(IrqSafeSpinLock<Vec<UsbRole>>);

impl UsbRoleSwitchOps for Recorder {
    fn set(&self, role: UsbRole) -> UsbRoleFuture<'_, Result<(), i64>> {
        self.0.lock().push(role);
        alloc::boxed::Box::pin(core::future::ready(Ok(())))
    }
}

/// Run a port driver future to completion from the test harness, which
/// runs outside any task.
fn wait<F: core::future::Future>(f: F) -> F::Output {
    narf_scheduler::block_on_spin(f)
}

impl Recorder {
    fn sets(&self) -> Vec<UsbRole> {
        self.0.lock().clone()
    }
}

fn register_switch(name: &str, fwnode: Fwnode) -> Result<Arc<Recorder>, &'static str> {
    let rec = Arc::new(Recorder(IrqSafeSpinLock::new(Vec::new())));
    usb_role_switch_register(UsbRoleSwitchDesc {
        fwnode: Some(fwnode),
        allow_userspace_control: false,
        name: Some(name.to_string()),
        parent_name: name.to_string(),
        parent: SysfsParent::Virtual,
        ops: rec.clone(),
    })
    .map_err(|_| "switch registration failed")?;
    Ok(rec)
}

fn reset() {
    CONNECTORS.lock().clear();
    TYPEC.lock().clear();
    narf_drivers_extcon::class::__reset_for_test();
    narf_drivers_extcon::typec_class::__reset_for_test();
    narf_drivers_extcon::usb_role::__reset_for_test();
    narf_drivers_extcon::fwnode::__reset_software_nodes_for_test();
}

fn typec_of(number: u8) -> Option<Arc<TypecConnector>> {
    TYPEC
        .lock()
        .iter()
        .find(|(p, n, _)| p == PPM && *n == number)
        .map(|(_, _, c)| c.clone())
}

/// A UCSI connector's state changes drive the role switch its firmware
/// node references: the register-port role (deferred until the switch
/// registers), partner changes to host / device, detach and a cable-only
/// partner to none, with the class data role following; no set for a
/// change that is not a connect or partner change, nor for an unavailable
/// PPM.
fn smoke_ucsi_partner_drives_role_switch() -> TestResult {
    reset();
    let previous = install_backend(FwnodeKind::Acpi, Some(&FAKE_ACPI));
    // The deferred role is applied in the registering caller, not by a task
    // the harness does not run.
    let spawner = install_work_spawner(None);
    let r = (|| {
        let mut c = Connector::new(PPM, 2);
        c.available = true;
        c.connected = true;
        c.partner_type = 2;
        c.usb = true;
        c.capability = 1 << 2;
        // Published before the switch exists: deferred, then applied.
        wait(publish(&c));
        let typec = typec_of(2).ok_or("UCSI connector not created")?;
        if typec.fwnode() != Some(Fwnode::Acpi(CR02.to_string()))
            || typec.data_caps() != PortDataCaps::Drd
            || typec.typec_data_role() != TypecDataRole::Host
        {
            return Err("connector fwnode, data caps or class role wrong");
        }
        let rec = register_switch("xhci", Fwnode::Acpi(XHC.to_string()))?;
        if rec.sets() != vec![UsbRole::Host] {
            return Err("deferred UFP-partner host role not applied at registration");
        }
        c.partner_type = 1;
        wait(publish(&c));
        if rec.sets() != vec![UsbRole::Host, UsbRole::Device]
            || typec.typec_data_role() != TypecDataRole::Device
        {
            return Err("DFP partner did not switch to device");
        }
        c.power_mode = 3;
        wait(publish(&c));
        if rec.sets().len() != 2 {
            return Err("a power-mode change set the role");
        }
        c.connected = false;
        c.partner_type = 0;
        c.usb = false;
        c.power_mode = 0;
        wait(publish(&c));
        if rec.sets().last() != Some(&UsbRole::None)
            || typec.typec_data_role() != TypecDataRole::Device
        {
            return Err("detach did not set none, or changed the class role");
        }
        c.connected = true;
        c.partner_type = 3;
        wait(publish(&c));
        if rec.sets().last() != Some(&UsbRole::None)
            || rec.sets().len() != 4
            || typec.typec_data_role() != TypecDataRole::Host
        {
            return Err("powered cable not none with class role host");
        }
        let mut gone = c.clone();
        gone.available = false;
        gone.connected = false;
        wait(publish(&gone));
        if rec.sets().len() != 4 {
            return Err("an unavailable PPM changed the role");
        }
        // A connector with no usb-role-switch connection has no switch.
        let mut c1 = Connector::new(PPM, 1);
        c1.available = true;
        c1.connected = true;
        c1.partner_type = 2;
        c1.usb = true;
        wait(publish(&c1));
        let t1 = typec_of(1).ok_or("connector 1 not created")?;
        if t1.usb_role_switch().is_some()
            || t1.fwnode() != Some(Fwnode::Acpi(CR01.to_string()))
            || rec.sets().len() != 4
        {
            return Err("unconnected connector reached a switch");
        }
        // Register-port without USB data: none, though the partner is a UFP.
        let mut c3 = Connector::new(PPM, 3);
        c3.available = true;
        c3.connected = true;
        c3.partner_type = 2;
        wait(publish(&c3));
        if typec_of(3).and_then(|t| t.fwnode()) != Some(Fwnode::Acpi(PRT9.to_string()))
            || typec_of(3).and_then(|t| t.requested_usb_role()) != Some(UsbRole::None)
        {
            return Err("reg-matched connector or no-USB-data role wrong");
        }
        Ok(())
    })();
    install_work_spawner(spawner);
    install_backend(FwnodeKind::Acpi, previous);
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/usbpd/ucsi-usb-role",
    smoke_ucsi_partner_drives_role_switch
);

/// `ucsi_find_fwnode` (index, then `reg`), the GET_CONNECTOR_CAPABILITY
/// data capability, and the `_DSD` device-properties parse.
fn smoke_ucsi_fwnode_caps_and_dsd() -> TestResult {
    let previous = install_backend(FwnodeKind::Acpi, Some(&FAKE_ACPI));
    let ppm = Fwnode::Acpi(PPM.to_string());
    let fw_ok = ucsi_find_fwnode(&ppm, 1) == Some(Fwnode::Acpi(CR01.to_string()))
        && ucsi_find_fwnode(&ppm, 2) == Some(Fwnode::Acpi(CR02.to_string()))
        && ucsi_find_fwnode(&ppm, 3) == Some(Fwnode::Acpi(PRT9.to_string()))
        && ucsi_find_fwnode(&ppm, 4).is_none();
    install_backend(FwnodeKind::Acpi, previous);
    if !fw_ok {
        return TestResult::Fail("ucsi_find_fwnode index/reg matching wrong");
    }
    let caps_ok = ucsi_port_data_caps(1) == PortDataCaps::Dfp
        && ucsi_port_data_caps(2) == PortDataCaps::Ufp
        && ucsi_port_data_caps(7) == PortDataCaps::Drd
        && ucsi_port_data_caps(0) == PortDataCaps::Dfp;
    if !caps_ok {
        return TestResult::Fail("connector data capability decode wrong");
    }
    let prop = |k: &str, v: Value| {
        Value::Package(narf_aml::shared_vec_of([
            Value::String(narf_aml::SharedString::from(k)),
            v,
        ]))
    };
    let dsd = Value::Package(narf_aml::shared_vec_of([
        Value::Buffer(narf_aml::shared_vec_of([0; 16])),
        Value::Package(narf_aml::shared_vec_of([prop(
            "foreign",
            Value::Integer(1),
        )])),
        Value::Buffer(narf_aml::shared_bytes(&DEVICE_PROPERTIES_UUID)),
        Value::Package(narf_aml::shared_vec_of([
            prop(
                "usb-role-switch",
                Value::String(narf_aml::SharedString::from(XHC)),
            ),
            prop("reg", Value::Integer(1)),
            Value::Integer(7),
        ])),
    ]));
    let props = dsd_device_properties(&dsd);
    if props.len() != 2
        || props[0]
            != (
                "usb-role-switch".to_string(),
                Value::String(narf_aml::SharedString::from(XHC)),
            )
        || props[1] != ("reg".to_string(), Value::Integer(1))
        || !dsd_device_properties(&Value::Integer(0)).is_empty()
    {
        return TestResult::Fail("_DSD device-properties parse wrong");
    }
    if acpi_parent(CR01).as_deref() != Some(PPM)
        || acpi_parent("\\_SB").as_deref() != Some("\\")
        || acpi_parent("\\").is_some()
    {
        return TestResult::Fail("ACPI parent path wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usbpd/ucsi-usb-role",
    smoke_ucsi_fwnode_caps_and_dsd
);

/// A TCPC with a settable CC and no PD traffic.
#[derive(Debug)]
struct Chip(IrqSafeSpinLock<CcStatus>);

impl Tcpc for Chip {
    fn name(&self) -> &'static str {
        "usb-role-fake"
    }
    fn set_role(&self, _: PortRole) -> Result<(), TcpcError> {
        Ok(())
    }
    fn cc_status(&self) -> Result<CcStatus, TcpcError> {
        Ok(*self.0.lock())
    }
    fn transmit(&self, _: &[u8]) -> Result<(), TcpcError> {
        Ok(())
    }
    fn receive(&self) -> Result<Vec<u8>, TcpcError> {
        Err(TcpcError::NoMessage)
    }
}

/// TCPM attach states drive the switch as `tcpm_set_roles` does — source
/// attach host, detach none, sink attach device — and `dr_set` refuses
/// with EAGAIN before a contract.
fn smoke_tcpm_attach_drives_role_switch() -> TestResult {
    reset();
    let r = (|| {
        let sw_node =
            software_node_register("tcpc-sw", None, Vec::new()).map_err(|_| "swnode failed")?;
        let port_node = software_node_register(
            "tcpc-port",
            None,
            vec![PropertyEntry::reference("usb-role-switch", sw_node.clone())],
        )
        .map_err(|_| "swnode failed")?;
        let rec = register_switch("tcpc", sw_node)?;
        let conn = Arc::new(TypecConnector::new("usb-role-tcpm"));
        conn.set_fwnode(Some(port_node));
        conn.set_data_caps(PortDataCaps::Drd);
        let chip = Arc::new(Chip(IrqSafeSpinLock::new(CcStatus {
            cc1: CcState::Rd,
            cc2: CcState::Open,
        })));
        let port = Arc::new(TcpmPort::new(
            chip.clone(),
            SinkPolicy::default(),
            SourcePolicy::default(),
            String::from("usb-role-tcpm"),
        ));
        let cap = narf_usbpd::bootstrap_usbpd_authority();
        let _ = port.step(&cap);
        if port.state() != PortState::AttachedSrc {
            return Err("Rd did not attach as source");
        }
        wait(crate::sync_typec_connector(&conn, &port));
        if rec.sets() != vec![UsbRole::Host] || conn.typec_data_role() != TypecDataRole::Host {
            return Err("source attach not host");
        }
        let dr_set = tcpm_dr_set(port.clone());
        if wait(dr_set(TypecDataRole::Device)) != Err(EAGAIN) {
            return Err("dr_set before a contract not EAGAIN");
        }
        *chip.0.lock() = CcStatus {
            cc1: CcState::Open,
            cc2: CcState::Open,
        };
        let _ = port.step(&cap);
        wait(crate::sync_typec_connector(&conn, &port));
        if rec.sets() != vec![UsbRole::Host, UsbRole::None] {
            return Err("detach not none");
        }
        *chip.0.lock() = CcStatus {
            cc1: CcState::RpDefault,
            cc2: CcState::Open,
        };
        let _ = port.step(&cap);
        if port.state() != PortState::AttachedSnk {
            return Err("Rp did not attach as sink");
        }
        wait(crate::sync_typec_connector(&conn, &port));
        if rec.sets() != vec![UsbRole::Host, UsbRole::None, UsbRole::Device]
            || conn.typec_data_role() != TypecDataRole::Device
        {
            return Err("sink attach not device");
        }
        Ok(())
    })();
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/usbpd/tcpm-usb-role",
    smoke_tcpm_attach_drives_role_switch
);

/// `ucsi_dr_swap`: SET_UOR through the PPM's command path, a no-op when
/// the partner type already implies the role, `-ENOTCONN` detached.
fn smoke_ucsi_dr_swap() -> TestResult {
    use crate::ucsi_altmodes::{register_ppm, unregister_ppm, PpmCommands, PpmFuture};
    use crate::usb_role::{ucsi_cmd_set_uor, ucsi_dr_set, PARTNER_TYPE_UFP};
    use narf_lib::errno::ENOTCONN;
    struct FakePpm(IrqSafeSpinLock<Vec<u64>>);
    impl PpmCommands for FakePpm {
        fn command<'a>(&'a self, command: u64, _data: &'a mut [u8]) -> PpmFuture<'a> {
            self.0.lock().push(command);
            alloc::boxed::Box::pin(core::future::ready(Ok(0)))
        }
    }
    reset();
    let r = (|| {
        // UCSI_SET_UOR | connector 2 | host (1 << 23) | accept swaps.
        if ucsi_cmd_set_uor(2, TypecDataRole::Host) != 0x09 | (2 << 16) | (1 << 23) | (1 << 25)
            || ucsi_cmd_set_uor(1, TypecDataRole::Device)
                != 0x09 | (1 << 16) | (2 << 23) | (1 << 25)
        {
            return Err("SET_UOR encoding wrong");
        }
        let ppm = Arc::new(FakePpm(IrqSafeSpinLock::new(Vec::new())));
        register_ppm(PPM, ppm.clone());
        let dr_set = ucsi_dr_set(PPM.to_string(), 2);
        // No published connector: -ENOTCONN, nothing sent.
        if wait(dr_set(TypecDataRole::Device)) != Err(ENOTCONN) || !ppm.0.lock().is_empty() {
            return Err("dr_swap without a partner not -ENOTCONN");
        }
        let mut c = Connector::new(PPM, 2);
        c.available = true;
        c.connected = true;
        c.partner_type = PARTNER_TYPE_UFP;
        wait(publish(&c));
        // Partner is UFP, so the port is already host: no command.
        if wait(dr_set(TypecDataRole::Host)) != Ok(()) || !ppm.0.lock().is_empty() {
            return Err("dr_swap to the current role sent a command");
        }
        if wait(dr_set(TypecDataRole::Device)) != Ok(())
            || ppm.0.lock().as_slice() != [ucsi_cmd_set_uor(2, TypecDataRole::Device)]
        {
            return Err("dr_swap did not send SET_UOR for device");
        }
        // The created class connector carries the dr_set.
        let typec = typec_of(2).ok_or("class connector missing")?;
        if !typec.has_dr_set() {
            return Err("UCSI port has no dr_set");
        }
        unregister_ppm(PPM);
        Ok(())
    })();
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/usbpd/ucsi", smoke_ucsi_dr_swap);

/// `ucsi_pr_swap`: SET_PDR through the PPM's command path, a no-op
/// when the connector already holds the role, `-ENOTCONN` detached.
fn smoke_ucsi_pr_swap() -> TestResult {
    use crate::ucsi_altmodes::{register_ppm, unregister_ppm, PpmCommands, PpmFuture};
    use crate::usb_role::{ucsi_cmd_set_pdr, ucsi_pr_set};
    use narf_drivers_extcon::typec::TypecRole;
    use narf_lib::errno::ENOTCONN;
    struct FakePpm(IrqSafeSpinLock<Vec<u64>>);
    impl PpmCommands for FakePpm {
        fn command<'a>(&'a self, command: u64, _data: &'a mut [u8]) -> PpmFuture<'a> {
            self.0.lock().push(command);
            alloc::boxed::Box::pin(core::future::ready(Ok(0)))
        }
    }
    reset();
    let r = (|| {
        // UCSI_SET_PDR | connector 2 | source (1 << 23) | accept swaps;
        // sink is role field 0.
        if ucsi_cmd_set_pdr(2, TypecRole::Source) != 0x0b | (2 << 16) | (1 << 23) | (1 << 25)
            || ucsi_cmd_set_pdr(1, TypecRole::Sink) != 0x0b | (1 << 16) | (1 << 25)
        {
            return Err("SET_PDR encoding wrong");
        }
        let ppm = Arc::new(FakePpm(IrqSafeSpinLock::new(Vec::new())));
        register_ppm(PPM, ppm.clone());
        let pr_set = ucsi_pr_set(PPM.to_string(), 2);
        // No published connector: -ENOTCONN, nothing sent.
        if wait(pr_set(TypecRole::Source)) != Err(ENOTCONN) || !ppm.0.lock().is_empty() {
            return Err("pr_swap without a partner not -ENOTCONN");
        }
        let mut c = Connector::new(PPM, 2);
        c.available = true;
        c.connected = true;
        c.source = false;
        wait(publish(&c));
        // Already sink: no command.
        if wait(pr_set(TypecRole::Sink)) != Ok(()) || !ppm.0.lock().is_empty() {
            return Err("pr_swap to the current role sent a command");
        }
        if wait(pr_set(TypecRole::Source)) != Ok(())
            || ppm.0.lock().as_slice() != [ucsi_cmd_set_pdr(2, TypecRole::Source)]
        {
            return Err("pr_swap did not send SET_PDR for source");
        }
        // The created class connector carries the pr_set.
        let typec = typec_of(2).ok_or("class connector missing")?;
        if !typec.has_pr_set() {
            return Err("UCSI port has no pr_set");
        }
        unregister_ppm(PPM);
        Ok(())
    })();
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/usbpd/ucsi", smoke_ucsi_pr_swap);
