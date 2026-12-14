// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the `typec_displayport` alternate-mode driver against a fake
//! port driver, a fake mux and a stub GPU bridge. They cover:
//! - probe refusals;
//! - Enter / Status Update / Configure with the pin assignment picked;
//! - the safe and `TYPEC_DP_STATE_<pin>` mux states with their VDOs;
//! - HPD held back until configured, then sent out of band;
//! - Attention, the `displayport/` files and their stores;
//! - Exit and removal.
//!
//! Expected values follow `drivers/usb/typec/altmodes/displayport.c`.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_drivers_extcon::fwnode::{
    software_node_register_unnamed, software_node_unregister, Fwnode, PropertyEntry,
};
use narf_drivers_extcon::typec::altmodes::{
    typec_altmode_update_active, typec_partner_register_altmode, typec_plug_register_altmode,
    typec_port_register_altmode, TypecAltmode, TypecAltmodeDesc, SVDM_VER_2_0,
};
use narf_drivers_extcon::typec::bus::{
    typec_altmode_attention, typec_altmode_vdm, typec_port_register_cable_ops, AltmodeFuture,
    TypecAltmodeOps, TypecCableOps,
};
use narf_drivers_extcon::typec::devices::{
    typec_register_cable, typec_register_partner, typec_register_plug, typec_unregister_partner,
    Accessory, TypecCableDesc, TypecPartnerDesc,
};
use narf_drivers_extcon::typec::{TypecConnector, TypecDataRole};
use narf_drivers_extcon::typec_class::typec_register;
use narf_drivers_extcon::typec_mux::{
    typec_mux_register, TypecAltmodeRef, TypecDisplayportData, TypecMuxData, TypecMuxDesc,
    TypecMuxFuture, TypecMuxOps, TypecMuxState, TYPEC_DP_STATE_C, TYPEC_DP_STATE_D,
    TYPEC_STATE_SAFE,
};
use narf_drivers_extcon::usb_role::{install_work_spawner, SysfsParent, UsbRoleWork};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use crate::dp_gpu_bridge::{
    __test_reset_bridges, register_bridge, registered_bridges, DpAltModeGpuBridge, DpBridgeError,
    DpLinkConfig,
};

/// The port's mode: DFP_D, DP signalling, receptacle, pin assignments
/// C / D / E both ways.
const PORT_VDO: u32 = 0x001c_1c46;
/// A plug's mode (a USB-C to DP cable): UFP_D, DP signalling, C / D / E.
const PARTNER_VDO: u32 = 0x0000_1c05;
/// A plug with pin assignments A / B only, none the port has.
const NO_COMMON_PINS_VDO: u32 = 0x0000_0305;

static QUEUED: IrqSafeSpinLock<Vec<UsbRoleWork>> = IrqSafeSpinLock::new(Vec::new());

fn queue_work(work: UsbRoleWork) {
    QUEUED.lock().push(work);
}

/// Run the queued class work, and the work it queues, in order.
fn run_queued() -> usize {
    let mut n = 0;
    while n < 64 {
        let work = core::mem::take(&mut *QUEUED.lock());
        if work.is_empty() {
            break;
        }
        for w in work {
            n += 1;
            wait(w);
        }
    }
    n
}

fn wait<F: core::future::Future>(f: F) -> F::Output {
    narf_scheduler::block_on_spin(f)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Call {
    Enter,
    Exit,
    Vdm(u32, Vec<u32>),
}

/// The port driver side: records the requests, answers nothing itself.
struct PortOps(IrqSafeSpinLock<Vec<Call>>);

impl PortOps {
    fn take(&self) -> Vec<Call> {
        core::mem::take(&mut *self.0.lock())
    }
}

impl TypecAltmodeOps for PortOps {
    fn enter<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        _vdo: Option<u32>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        self.0.lock().push(Call::Enter);
        Some(Box::pin(core::future::ready(Ok(()))))
    }
    fn exit<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        self.0.lock().push(Call::Exit);
        Some(Box::pin(core::future::ready(Ok(()))))
    }
    fn vdm<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        header: u32,
        vdo: &'a [u32],
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        self.0.lock().push(Call::Vdm(header, vdo.to_vec()));
        Some(Box::pin(core::future::ready(Ok(()))))
    }
}

struct Mux(IrqSafeSpinLock<Vec<TypecMuxState>>);

impl Mux {
    fn take(&self) -> Vec<TypecMuxState> {
        core::mem::take(&mut *self.0.lock())
    }
}

impl TypecMuxOps for Mux {
    fn set(&self, state: TypecMuxState) -> TypecMuxFuture<'_> {
        self.0.lock().push(state);
        Box::pin(core::future::ready(Ok(())))
    }
}

/// A GPU whose one display connector has the firmware node `fw`.
#[derive(Debug)]
struct Bridge {
    fw: Fwnode,
    seen: IrqSafeSpinLock<Vec<bool>>,
}

impl Bridge {
    fn take(&self) -> Vec<bool> {
        core::mem::take(&mut *self.seen.lock())
    }
}

impl DpAltModeGpuBridge for Bridge {
    fn name(&self) -> &'static str {
        "typec-dp-test"
    }
    fn enter_dp_mode(&self, _cfg: &DpLinkConfig) -> Result<(), DpBridgeError> {
        Err(DpBridgeError::NoSuchConnector)
    }
    fn oob_hotplug_event(&self, fw: &Fwnode, connected: bool) -> Result<(), DpBridgeError> {
        if *fw != self.fw {
            return Err(DpBridgeError::NoSuchConnector);
        }
        self.seen.lock().push(connected);
        Ok(())
    }
}

fn reset() {
    narf_drivers_extcon::typec_class::__reset_for_test();
    narf_drivers_extcon::typec_mux::__reset_for_test();
    // Work queued by the teardown is dropped unrun, outside the lock.
    let queued = core::mem::take(&mut *QUEUED.lock());
    drop(queued);
}

fn partner_desc() -> TypecPartnerDesc {
    TypecPartnerDesc {
        usb_pd: true,
        accessory: Accessory::None,
        pd_revision: 0x0300,
    }
}

fn dp_state(mode: u64, data: TypecMuxData) -> TypecMuxState {
    TypecMuxState {
        alt: Some(TypecAltmodeRef {
            svid: USB_TYPEC_DP_SID,
            mode: USB_TYPEC_DP_MODE,
        }),
        mode,
        data,
    }
}

fn dp_data(status: u32, conf: u32) -> TypecMuxData {
    TypecMuxData::DisplayPort(TypecDisplayportData { status, conf })
}

/// A request header from the driver (`DP_HEADER`, initiator).
fn request(cmd: u32) -> u32 {
    vdo(USB_TYPEC_DP_SID, true, SVDM_VER_2_0, cmd) | vdo_opos(USB_TYPEC_DP_MODE)
}

/// The partner's ACK of `cmd`.
fn ack(cmd: u32) -> u32 {
    request(cmd) | vdo_cmdt(CMDT_RSP_ACK)
}

fn show(alt: &TypecAltmode, group: Option<&str>, attr: &str) -> Option<String> {
    let node = alt.kobject()?;
    match group {
        Some(g) => node.get_child(g)?.attr_show(attr),
        None => node.attr_show(attr),
    }
}

fn store(alt: &TypecAltmode, attr: &str, buf: &[u8]) -> Option<bool> {
    let group = alt.kobject()?.get_child("displayport")?;
    group.attr_store(attr, buf).map(|r| r.is_ok())
}

fn run(mux_fw: &Fwnode, dp_fw: &Fwnode, port_fw: &Fwnode) -> Result<(), &'static str> {
    let mux = Arc::new(Mux(IrqSafeSpinLock::new(Vec::new())));
    typec_mux_register(TypecMuxDesc {
        fwnode: Some(mux_fw.clone()),
        name: Some("dp-test".to_string()),
        parent_name: "parent".to_string(),
        parent: SysfsParent::Virtual,
        ops: mux.clone(),
    })
    .map_err(|_| "mux registration failed")?;
    let bridge = Arc::new(Bridge {
        fw: dp_fw.clone(),
        seen: IrqSafeSpinLock::new(Vec::new()),
    });
    register_bridge(bridge.clone());
    typec_displayport_init();

    let conn = Arc::new(TypecConnector::new("typec-dp0"));
    conn.set_fwnode(Some(port_fw.clone()));
    typec_register(conn.clone());
    conn.set_svdm_version(SVDM_VER_2_0);
    let port_ops = Arc::new(PortOps(IrqSafeSpinLock::new(Vec::new())));
    let a =
        typec_port_register_altmode(&conn, &TypecAltmodeDesc::new(USB_TYPEC_DP_SID, 1, PORT_VDO))
            .map_err(|_| "port altmode")?;
    a.set_ops(Some(port_ops.clone()));

    // dp_altmode_probe: the port must be the data host (-EPROTO), and the
    // two sides need a pin assignment in common (-ENODEV).
    conn.set_typec_data_role(TypecDataRole::Device);
    typec_register_partner(&conn, partner_desc()).map_err(|_| "partner")?;
    let p = typec_partner_register_altmode(
        &conn,
        &TypecAltmodeDesc::new(USB_TYPEC_DP_SID, 1, PARTNER_VDO),
    )
    .map_err(|_| "partner altmode")?;
    if p.driver_name().is_some() {
        return Err("bound with the port as UFP");
    }
    typec_unregister_partner(&conn).map_err(|_| "partner unregister")?;
    conn.set_typec_data_role(TypecDataRole::Host);
    typec_register_partner(&conn, partner_desc()).map_err(|_| "partner")?;
    let p = typec_partner_register_altmode(
        &conn,
        &TypecAltmodeDesc::new(USB_TYPEC_DP_SID, 1, NO_COMMON_PINS_VDO),
    )
    .map_err(|_| "partner altmode")?;
    if p.driver_name().is_some() {
        return Err("bound without a common pin assignment");
    }
    typec_unregister_partner(&conn).map_err(|_| "partner unregister")?;
    let _ = run_queued();
    let _ = mux.take();

    // Probe: bound, described, the group present, Enter scheduled.
    typec_register_partner(&conn, partner_desc()).map_err(|_| "partner")?;
    let p = typec_partner_register_altmode(
        &conn,
        &TypecAltmodeDesc::new(USB_TYPEC_DP_SID, 1, PARTNER_VDO),
    )
    .map_err(|_| "partner altmode")?;
    let dp = dp_altmode(&p).ok_or("typec_displayport did not bind")?;
    if p.driver_name() != Some(DRIVER_NAME)
        || p.description() != Some("DisplayPort")
        || dp.state() != DpState::Enter
        || show(&p, Some("displayport"), "hpd").as_deref() != Some("0\n")
    {
        return Err("probe: binding, description, group or state wrong");
    }

    // Enter: the safe state, then the port's Enter.
    run_queued();
    if port_ops.take() != vec![Call::Enter]
        || mux.take() != vec![dp_state(TYPEC_STATE_SAFE, TypecMuxData::None)]
        || dp.state() != DpState::Idle
    {
        return Err("enter: safe state or Enter missing");
    }
    wait(typec_altmode_vdm(&a, ack(CMD_ENTER_MODE), &[])).map_err(|_| "Enter ACK refused")?;
    if !p.is_active() || show(&p, None, "active").as_deref() != Some("yes\n") {
        return Err("Enter ACK did not activate the mode");
    }

    // Status Update, then a Status naming a UFP_D sink with HPD high.
    run_queued();
    if port_ops.take() != vec![Call::Vdm(request(DP_CMD_STATUS_UPDATE), vec![1])] {
        return Err("Status Update request wrong");
    }
    let status = DP_STATUS_ENABLED | DP_STATUS_CON_UFP_D | DP_STATUS_HPD_STATE;
    wait(typec_altmode_vdm(&a, ack(DP_CMD_STATUS_UPDATE), &[status]))
        .map_err(|_| "Status ACK refused")?;
    // UFP_U as UFP_D, DP signalling, pin assignment C (DP only preferred
    // when multi-function is not).
    let conf_c = DP_CONF_UFP_U_AS_UFP_D | (1 << 2) | dp_conf_set_pin_assign(1 << DP_PIN_ASSIGN_C);
    if dp.state() != DpState::Configure || dp.data().conf != conf_c || !bridge.take().is_empty() {
        return Err("Status: configuration or held-back HPD wrong");
    }

    // Configure: safe with the VDOs, the request, then on ACK the HPD and
    // the pin-assignment state.
    run_queued();
    if port_ops.take() != vec![Call::Vdm(request(DP_CMD_CONFIGURE), vec![conf_c])]
        || mux.take() != vec![dp_state(TYPEC_STATE_SAFE, dp_data(status, conf_c))]
    {
        return Err("Configure: safe state or request wrong");
    }
    wait(typec_altmode_vdm(&a, ack(DP_CMD_CONFIGURE), &[])).map_err(|_| "Configure ACK")?;
    if bridge.take() != vec![true]
        || mux.take() != vec![dp_state(TYPEC_DP_STATE_C, dp_data(status, conf_c))]
        || run_queued() != 0
    {
        return Err("configured: HPD or DP state C missing");
    }
    if show(&p, Some("displayport"), "configuration").as_deref() != Some("USB [sink]\n")
        || show(&p, Some("displayport"), "pin_assignment").as_deref() != Some("[C] D E\n")
        || show(&p, Some("displayport"), "hpd").as_deref() != Some("1\n")
        || show(&p, Some("displayport"), "irq_hpd").as_deref() != Some("0\n")
    {
        return Err("displayport files wrong once configured");
    }

    // Attention: HPD low, then high with IRQ_HPD, each sent out of band.
    let low = DP_STATUS_ENABLED | DP_STATUS_CON_UFP_D;
    wait(typec_altmode_attention(&a, low)).map_err(|_| "attention")?;
    if bridge.take() != vec![false]
        || show(&p, Some("displayport"), "hpd").as_deref() != Some("0\n")
        || mux.take() != vec![dp_state(TYPEC_DP_STATE_C, dp_data(low, conf_c))]
        || run_queued() != 0
    {
        return Err("Attention HPD low wrong");
    }
    let irq = low | DP_STATUS_HPD_STATE | DP_STATUS_IRQ_HPD;
    wait(typec_altmode_attention(&a, irq)).map_err(|_| "attention")?;
    if bridge.take() != vec![true]
        || show(&p, Some("displayport"), "irq_hpd").as_deref() != Some("1\n")
    {
        return Err("Attention IRQ_HPD wrong");
    }
    let _ = mux.take();

    // pin_assignment store: Configure with D, safe first; the ACK moves the
    // mux to state D.
    if store(&p, "pin_assignment", b"D\n") != Some(true) {
        return Err("pin_assignment store D failed");
    }
    let conf_d =
        (conf_c & !DP_CONF_PIN_ASSIGNEMENT_MASK) | dp_conf_set_pin_assign(1 << DP_PIN_ASSIGN_D);
    if port_ops.take() != vec![Call::Vdm(request(DP_CMD_CONFIGURE), vec![conf_d])]
        || mux.take() != vec![dp_state(TYPEC_STATE_SAFE, dp_data(irq, conf_c))]
        || dp.data().conf != conf_d
    {
        return Err("pin_assignment store: request or safe state wrong");
    }
    wait(typec_altmode_vdm(&a, ack(DP_CMD_CONFIGURE), &[])).map_err(|_| "Configure ACK")?;
    if mux.take() != vec![dp_state(TYPEC_DP_STATE_D, dp_data(irq, conf_d))]
        || show(&p, Some("displayport"), "pin_assignment").as_deref() != Some("C [D] E\n")
    {
        return Err("pin assignment D not applied");
    }
    // A plug that is no source; an unknown pin assignment.
    if store(&p, "configuration", b"source") != Some(false)
        || store(&p, "pin_assignment", b"G") != Some(false)
        || !port_ops.take().is_empty()
    {
        return Err("bad stores accepted");
    }

    // Exit asked in a Status: safe, Exit; the ACK drops the mode and HPD.
    wait(typec_altmode_attention(&a, irq | DP_STATUS_EXIT_DP_MODE)).map_err(|_| "attention")?;
    let _ = mux.take();
    let _ = bridge.take();
    run_queued();
    if port_ops.take() != vec![Call::Exit]
        || mux.take() != vec![dp_state(TYPEC_STATE_SAFE, TypecMuxData::None)]
    {
        return Err("Exit: safe state or Exit missing");
    }
    wait(typec_altmode_vdm(&a, ack(CMD_EXIT_MODE), &[])).map_err(|_| "Exit ACK")?;
    if p.is_active()
        || bridge.take() != vec![false]
        || dp.data() != TypecDisplayportData::default()
        || show(&p, Some("displayport"), "configuration").as_deref() != Some("[USB] sink\n")
    {
        return Err("Exit ACK: active, HPD or configuration wrong");
    }

    // Removal: unbound, HPD low out of band, no mux change (inactive).
    typec_unregister_partner(&conn).map_err(|_| "partner unregister")?;
    run_queued();
    if bridge.take() != vec![false]
        || mux.take().iter().any(|s| s.alt.is_some())
        || dp_altmode(&p).is_some()
    {
        return Err("remove: HPD or unbinding wrong");
    }
    Ok(())
}

/// The DisplayPort driver from probe to removal against a fake port
/// driver, mux and GPU.
fn smoke_typec_displayport_state_machine() -> TestResult {
    reset();
    let spawner = install_work_spawner(Some(queue_work));
    let bridges = registered_bridges();
    __test_reset_bridges();
    let mux_fw = software_node_register_unnamed(Vec::new());
    let dp_fw = software_node_register_unnamed(Vec::new());
    let port_fw = software_node_register_unnamed(vec![
        PropertyEntry::reference("mode-switch", mux_fw.clone()),
        PropertyEntry::reference("displayport", dp_fw.clone()),
    ]);
    let r = run(&mux_fw, &dp_fw, &port_fw);
    reset();
    for n in [&port_fw, &dp_fw, &mux_fw] {
        software_node_unregister(n);
    }
    __test_reset_bridges();
    for b in bridges {
        register_bridge(b);
    }
    install_work_spawner(spawner);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/usbpd/typec-displayport",
    smoke_typec_displayport_state_machine
);

/// The port driver's SOP' side: records the cable requests and
/// moves the plug mode's active state, as `tcpm_cable_ops` does on
/// the plug's ACK.
struct CableOps(IrqSafeSpinLock<Vec<Call>>);

impl CableOps {
    fn take(&self) -> Vec<Call> {
        core::mem::take(&mut *self.0.lock())
    }
}

impl TypecCableOps for CableOps {
    fn enter<'a>(
        &'a self,
        alt: &'a Arc<TypecAltmode>,
        _vdo: Option<u32>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        self.0.lock().push(Call::Enter);
        typec_altmode_update_active(alt, true);
        Some(Box::pin(core::future::ready(Ok(()))))
    }
    fn exit<'a>(
        &'a self,
        alt: &'a Arc<TypecAltmode>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        self.0.lock().push(Call::Exit);
        typec_altmode_update_active(alt, false);
        Some(Box::pin(core::future::ready(Ok(()))))
    }
    fn vdm<'a>(
        &'a self,
        _alt: &'a Arc<TypecAltmode>,
        header: u32,
        vdo: &'a [u32],
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        self.0.lock().push(Call::Vdm(header, vdo.to_vec()));
        Some(Box::pin(core::future::ready(Ok(()))))
    }
}

/// With an SOP' plug and cable ops, the driver enters and
/// configures the plug before the partner (EnterPrime /
/// ConfigurePrime), instead of dropping the plug.
fn smoke_typec_displayport_plug_prime() -> TestResult {
    reset();
    let spawner = install_work_spawner(Some(queue_work));
    let r = (|| {
        typec_displayport_init();
        let conn = Arc::new(TypecConnector::new("typec-dp-plug0"));
        typec_register(conn.clone());
        conn.set_svdm_version(SVDM_VER_2_0);
        conn.set_typec_data_role(TypecDataRole::Host);
        let port_ops = Arc::new(PortOps(IrqSafeSpinLock::new(Vec::new())));
        let a = typec_port_register_altmode(
            &conn,
            &TypecAltmodeDesc::new(USB_TYPEC_DP_SID, 1, PORT_VDO),
        )
        .map_err(|_| "port altmode")?;
        a.set_ops(Some(port_ops.clone()));
        let cable_ops = Arc::new(CableOps(IrqSafeSpinLock::new(Vec::new())));
        typec_port_register_cable_ops(core::slice::from_ref(&a), cable_ops.clone());
        typec_register_partner(&conn, partner_desc()).map_err(|_| "partner")?;
        typec_register_cable(
            &conn,
            TypecCableDesc {
                plug_type: narf_drivers_extcon::typec::PlugType::TypeC,
                active: true,
                pd_revision: 0x0300,
                identity: None,
            },
        )
        .map_err(|_| "cable")?;
        typec_register_plug(&conn, 0).map_err(|_| "plug")?;
        let plug = typec_plug_register_altmode(
            &conn,
            0,
            &TypecAltmodeDesc::new(USB_TYPEC_DP_SID, 1, PARTNER_VDO),
        )
        .map_err(|_| "plug altmode")?;
        let p = typec_partner_register_altmode(
            &conn,
            &TypecAltmodeDesc::new(USB_TYPEC_DP_SID, 1, PARTNER_VDO),
        )
        .map_err(|_| "partner altmode")?;
        let dp = dp_altmode(&p).ok_or("typec_displayport did not bind")?;
        if dp.state() != DpState::EnterPrime {
            return Err("probe with a plug must start at EnterPrime");
        }
        // EnterPrime enters the plug, then Enter the partner.
        run_queued();
        if cable_ops.take() != vec![Call::Enter]
            || !plug.is_active()
            || port_ops.take() != vec![Call::Enter]
            || dp.state() != DpState::Idle
        {
            return Err("EnterPrime did not enter plug then partner");
        }
        wait(typec_altmode_vdm(&a, ack(CMD_ENTER_MODE), &[])).map_err(|_| "Enter ACK refused")?;
        run_queued();
        if port_ops.take() != vec![Call::Vdm(request(DP_CMD_STATUS_UPDATE), vec![1])] {
            return Err("Status Update request wrong");
        }
        let status = DP_STATUS_ENABLED | DP_STATUS_CON_UFP_D | DP_STATUS_HPD_STATE;
        wait(typec_altmode_vdm(&a, ack(DP_CMD_STATUS_UPDATE), &[status]))
            .map_err(|_| "Status ACK refused")?;
        if dp.state() != DpState::ConfigurePrime {
            return Err("Status with a plug must configure the plug first");
        }
        // ConfigurePrime sends Configure to the plug, then Configure
        // to the partner, with the same configuration VDO.
        run_queued();
        let conf_c =
            DP_CONF_UFP_U_AS_UFP_D | (1 << 2) | dp_conf_set_pin_assign(1 << DP_PIN_ASSIGN_C);
        if cable_ops.take() != vec![Call::Vdm(request(DP_CMD_CONFIGURE), vec![conf_c])]
            || port_ops.take() != vec![Call::Vdm(request(DP_CMD_CONFIGURE), vec![conf_c])]
        {
            return Err("ConfigurePrime did not configure plug then partner");
        }
        Ok(())
    })();
    reset();
    install_work_spawner(spawner);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/usbpd/typec-displayport",
    smoke_typec_displayport_plug_prime
);
