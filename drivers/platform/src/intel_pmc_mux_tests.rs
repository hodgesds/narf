// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the Intel PMC mux: connector nodes read through the firmware
//! node layer (a fake ACPI backend), the switch / mux / role switch each
//! connector registers, the exact PMC_USB messages the fake IPC captures
//! for every request, the response checks of `pmc_usb_send_command` and
//! `pmc_usb_command`, and the IOM status decode.
//!
//! Expected bytes are worked from Linux 7.4-rc6
//! `drivers/usb/typec/mux/intel_pmc_mux.c`.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_drivers_extcon::fwnode::{install_backend, Fwnode, FwnodeBackend, FwnodeKind};
use narf_drivers_extcon::typec::Orientation;
use narf_drivers_extcon::typec_mux::{
    typec_mux_class_names, EnterUsbData, TypecAltmodeRef, TypecDisplayportData, TypecMuxData,
    TypecMuxState, TypecThunderboltData, DP_STATUS_HPD_STATE, DP_STATUS_IRQ_HPD, TYPEC_DP_STATE_C,
    TYPEC_MODE_USB2, TYPEC_MODE_USB3, TYPEC_MODE_USB4, TYPEC_STATE_SAFE, TYPEC_STATE_USB,
    TYPEC_TBT_MODE, USB_TYPEC_DP_MODE, USB_TYPEC_DP_SID, USB_TYPEC_TBT_SID,
};
use narf_drivers_extcon::usb_role::{usb_role_switches, UsbRole};
use narf_filesystem::debugfs::DebugDir;
use narf_filesystem::sysfs::{get_or_create_child, get_root, Kobject};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{EBUSY, EINVAL, EIO, ENODEV, EOPNOTSUPP, EPROBE_DEFER, ERANGE};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use crate::intel_scu_ipc::tests::{register_fake, FakeIpc};
use narf_lib::tcb_arena::TcbArc;

const PMC: &str = "\\_SB.PCI0.PMC.MUX";

/// One connector node under the PMC mux device.
#[derive(Clone, Debug)]
struct Con {
    path: String,
    usb2: Option<u32>,
    usb3: Option<u32>,
    sbu: Option<&'static str>,
    hsl: Option<&'static str>,
}

fn con(name: &str, usb2: u32, usb3: u32) -> Con {
    Con {
        path: alloc::format!("{PMC}.{name}"),
        usb2: Some(usb2),
        usb3: Some(usb3),
        sbu: None,
        hsl: None,
    }
}

/// An ACPI namespace holding the PMC mux and its connector nodes.
#[derive(Debug)]
struct FakeAcpi(IrqSafeSpinLock<Vec<Con>>);
static FAKE_ACPI: FakeAcpi = FakeAcpi(IrqSafeSpinLock::new(Vec::new()));

impl FakeAcpi {
    fn with<R>(&self, node: &Fwnode, f: impl FnOnce(&Con) -> R) -> Option<R> {
        self.0.lock().iter().find(|c| c.path == node.id()).map(f)
    }
}

impl FwnodeBackend for FakeAcpi {
    fn property_present(&self, node: &Fwnode, name: &str) -> bool {
        self.with(node, |c| match name {
            "usb2-port-number" => c.usb2.is_some(),
            "usb3-port-number" => c.usb3.is_some(),
            "sbu-orientation" => c.sbu.is_some(),
            "hsl-orientation" => c.hsl.is_some(),
            _ => false,
        })
        .unwrap_or(false)
    }
    fn property_read_u32(&self, node: &Fwnode, name: &str) -> Option<u32> {
        self.with(node, |c| match name {
            "usb2-port-number" => c.usb2,
            "usb3-port-number" => c.usb3,
            _ => None,
        })
        .flatten()
    }
    fn property_match_string(&self, node: &Fwnode, name: &str, value: &str) -> bool {
        self.with(node, |c| match name {
            "sbu-orientation" => c.sbu == Some(value),
            "hsl-orientation" => c.hsl == Some(value),
            _ => false,
        })
        .unwrap_or(false)
    }
    fn find_reference(&self, _: &Fwnode, _: &str, _: usize) -> Option<Fwnode> {
        None
    }
    fn parent(&self, node: &Fwnode) -> Option<Fwnode> {
        self.with(node, |_| Fwnode::Acpi(PMC.to_string()))
    }
    fn children(&self, node: &Fwnode) -> Vec<Fwnode> {
        if node.id() != PMC {
            return Vec::new();
        }
        self.0
            .lock()
            .iter()
            .map(|c| Fwnode::Acpi(c.path.clone()))
            .collect()
    }
    fn name(&self, node: &Fwnode) -> String {
        node.id().rsplit('.').next().unwrap_or("").to_string()
    }
}

/// The IOM's status registers.
#[derive(Debug)]
struct FakeIom(IrqSafeSpinLock<Vec<(u32, u32)>>);

impl FakeIom {
    fn set(&self, offset: u32, value: u32) {
        let mut regs = self.0.lock();
        regs.retain(|(o, _)| *o != offset);
        regs.push((offset, value));
    }
}

impl IomIo for FakeIom {
    fn read32(&self, offset: u32) -> u32 {
        self.0
            .lock()
            .iter()
            .find(|(o, _)| *o == offset)
            .map_or(0, |(_, v)| *v)
    }
    fn size(&self) -> u64 {
        0x1000
    }
}

fn iom(hid: &str, fake: &Arc<FakeIom>) -> PmcUsbIom {
    let regs = IOM_ACPI_IDS
        .iter()
        .find(|(h, _)| *h == hid)
        .map_or(0, |(_, r)| *r);
    PmcUsbIom {
        hid: hid.to_string(),
        io: fake.clone(),
        port_status_offset: iom_port_status_regs_offset(regs),
        port_status_size: iom_port_status_regs_size(regs),
    }
}

/// Run a provider future to completion from the test harness.
fn wait<F: core::future::Future>(f: F) -> F::Output {
    narf_scheduler::block_on_spin(f)
}

fn reset() {
    super::__reset_for_test();
    crate::intel_scu_ipc::__reset_for_test();
    narf_drivers_extcon::usb_role::__reset_for_test();
    narf_drivers_extcon::typec_mux::__reset_for_test();
    narf_filesystem::sysfs::__reset_for_test();
    FAKE_ACPI.0.lock().clear();
}

struct Rig {
    ipc: Arc<FakeIpc>,
    iom: Arc<FakeIom>,
    pmc: Arc<PmcUsb>,
    pdev: TcbArc<Kobject>,
}

/// The PMC mux bound over `cons`, a fake IPC and a fake `hid` IOM.
fn rig(cons: Vec<Con>, hid: &str) -> Result<Rig, &'static str> {
    *FAKE_ACPI.0.lock() = cons;
    let (ipc, _) = register_fake(None)?;
    let fake_iom = Arc::new(FakeIom(IrqSafeSpinLock::new(Vec::new())));
    let pdev = get_or_create_child(
        &get_or_create_child(&get_or_create_child(&get_root(), "devices"), "platform"),
        "INTC105C:00",
    );
    let pmc = pmc_usb_probe(
        PmcUsbDesc {
            name: "INTC105C:00".to_string(),
            fwnode: Fwnode::Acpi(PMC.to_string()),
            parent: Some(pdev.clone()),
        },
        || Ok(iom(hid, &fake_iom)),
    )
    .map_err(|_| "probe failed")?;
    Ok(Rig {
        ipc,
        iom: fake_iom,
        pmc,
        pdev,
    })
}

fn run(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    reset();
    let previous = install_backend(FwnodeKind::Acpi, Some(&FAKE_ACPI));
    let r = body();
    install_backend(FwnodeKind::Acpi, previous);
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

const CONNECTED: u32 = IOM_PORT_STATUS_CONNECTED;

fn activity(a: u32) -> u32 {
    CONNECTED | a << IOM_PORT_STATUS_ACTIVITY_TYPE_SHIFT
}

const HPD_ASSERTED: u32 = IOM_PORT_STATUS_DHPD_HPD_STATUS_ASSERT << 12;

/// Each connector node gives `<node>-switch`, `<node>-mux` and a
/// userspace-controllable `<node>-role-switch` under the platform device,
/// and a debugfs `port<usb3 - 1>/iom_status`; removal takes them away.
fn smoke_pmc_mux_registers_ports() -> TestResult {
    run(|| {
        let r = rig(vec![con("CON0", 1, 1), con("CON2", 3, 3)], "INTC1079")?;
        if r.pmc.ports().len() != 2 {
            return Err("not one port per connector node");
        }
        let mut names = typec_mux_class_names();
        names.sort();
        if names != ["CON0-mux", "CON0-switch", "CON2-mux", "CON2-switch"] {
            return Err("switch / mux names wrong");
        }
        let roles: Vec<String> = usb_role_switches()
            .iter()
            .map(|s| s.name().to_string())
            .collect();
        if roles != ["CON0-role-switch", "CON2-role-switch"] {
            return Err("role switch names wrong");
        }
        let role_dir = r
            .pdev
            .get_child("usb_role")
            .and_then(|d| d.get_child("CON0-role-switch"))
            .ok_or("role switch not under the PMC device")?;
        if role_dir.attr_show("role").is_none() {
            return Err("role attribute missing (allow_userspace_control)");
        }
        if r.pdev
            .get_child("typec_mux")
            .and_then(|d| d.get_child("CON2-mux"))
            .is_none()
        {
            return Err("mux not under the PMC device");
        }
        let dbg = DebugDir::root()
            .child("usb")
            .and_then(|u| u.child("intel_pmc_mux"))
            .and_then(|m| m.child("INTC105C:00"))
            .ok_or("debugfs device directory missing")?;
        if dbg.names() != ["port0", "port2"]
            || !dbg.child("port2").is_some_and(|p| p.contains("iom_status"))
        {
            return Err("debugfs port directories wrong");
        }
        pmc_usb_remove(&r.pmc);
        if !typec_mux_class_names().is_empty()
            || !usb_role_switches().is_empty()
            || !pmc_usb_devices().is_empty()
            || DebugDir::root()
                .child("usb")
                .and_then(|u| u.child("intel_pmc_mux"))
                .is_some_and(|m| m.contains("INTC105C:00"))
        {
            return Err("remove left class devices or debugfs behind");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/platform/intel_pmc_mux",
    smoke_pmc_mux_registers_ports
);

/// `pmc_usb_probe`'s refusals: more than four connectors `-ERANGE`, no IPC
/// `-EPROBE_DEFER`, the IOM's error, and a connector without
/// `usb3-port-number` `-EINVAL` with the ports before it unregistered.
fn smoke_pmc_mux_probe_errors() -> TestResult {
    run(|| {
        let probe = |iom_result: Result<(), i64>| {
            let fake = Arc::new(FakeIom(IrqSafeSpinLock::new(Vec::new())));
            pmc_usb_probe(
                PmcUsbDesc {
                    name: "INTC105C:00".to_string(),
                    fwnode: Fwnode::Acpi(PMC.to_string()),
                    parent: None,
                },
                move || iom_result.map(|()| iom("INTC1079", &fake)),
            )
            .map(|_| ())
        };
        *FAKE_ACPI.0.lock() = (0..5)
            .map(|i| con(&alloc::format!("CON{i}"), i + 1, i + 1))
            .collect();
        if probe(Ok(())) != Err(ERANGE) {
            return Err("five connectors not -ERANGE");
        }
        *FAKE_ACPI.0.lock() = vec![con("CON0", 1, 1)];
        if probe(Ok(())) != Err(EPROBE_DEFER) {
            return Err("no IPC not -EPROBE_DEFER");
        }
        let _ipc = register_fake(None)?;
        if probe(Err(ENODEV)) != Err(ENODEV) {
            return Err("IOM error not returned");
        }
        let mut bad = con("CON1", 2, 2);
        bad.usb3 = None;
        *FAKE_ACPI.0.lock() = vec![con("CON0", 1, 1), bad];
        if probe(Ok(())) != Err(EINVAL)
            || !typec_mux_class_names().is_empty()
            || !usb_role_switches().is_empty()
        {
            return Err("missing usb3-port-number not -EINVAL, or ports left");
        }
        Ok(())
    })
}
kernel_test_in!("drivers/platform/intel_pmc_mux", smoke_pmc_mux_probe_errors);

/// Connect / disconnect messages: orientation first (the switch only
/// records it), then the role: `[CONNECT | usb3 << 4, usb2 | ufp << 4 |
/// hsl << 5 | sbu << 6]`; a role swap disconnects first; a role of none on
/// a connected port is `[DISCONNECT | usb3 << 4, usb2]`, preceded by an HPD
/// clear while HPD is asserted; a described `sbu-orientation` overrides
/// the plug's; no orientation is `-EINVAL` with nothing sent.
fn smoke_pmc_mux_connect_disconnect_bytes() -> TestResult {
    run(|| {
        let mut c1 = con("CON1", 2, 3);
        c1.sbu = Some("normal");
        let r = rig(vec![con("CON0", 1, 1), c1], "INTC1079")?;
        let p0 = &r.pmc.ports()[0];
        let p1 = &r.pmc.ports()[1];
        // A role before any orientation: -EINVAL, nothing sent, role kept.
        if wait(p0.usb_sw.set_role(UsbRole::Host)) != Err(EINVAL) || !r.ipc.take().is_empty() {
            return Err("connect without orientation not -EINVAL");
        }
        wait(p0.typec_sw.set(Orientation::Normal)).map_err(|_| "orientation failed")?;
        if !r.ipc.take().is_empty() {
            return Err("orientation sent a message");
        }
        wait(p0.usb_sw.set_role(UsbRole::Host)).map_err(|_| "host failed")?;
        if r.ipc.take_pmc() != Some(vec![vec![0x10, 0x01]]) {
            return Err("host connect bytes wrong");
        }
        // Connected as host; device is a role swap.
        r.iom
            .set(0x160, activity(IOM_PORT_STATUS_ACTIVITY_TYPE_USB));
        wait(p0.usb_sw.set_role(UsbRole::Device)).map_err(|_| "swap failed")?;
        if r.ipc.take_pmc() != Some(vec![vec![0x11, 0x01], vec![0x10, 0x11]]) {
            return Err("role swap not disconnect then UFP connect");
        }
        // The same role again on a connected port sends nothing.
        wait(p0.usb_sw.set_role(UsbRole::Device)).map_err(|_| "repeat failed")?;
        if !r.ipc.take().is_empty() {
            return Err("repeated role sent a message");
        }
        // Disconnect with HPD still asserted: HPD clear, then disconnect.
        r.iom.set(0x160, CONNECTED | HPD_ASSERTED);
        wait(p0.usb_sw.set_role(UsbRole::None)).map_err(|_| "disconnect failed")?;
        if r.ipc.take_pmc() != Some(vec![vec![0x14, 0x00], vec![0x11, 0x01]]) {
            return Err("disconnect bytes wrong");
        }
        // Not connected: a disconnect sends nothing.
        r.iom.set(0x160, 0);
        wait(p0.usb_sw.set_role(UsbRole::None)).map_err(|_| "idle disconnect failed")?;
        if !r.ipc.take().is_empty() {
            return Err("disconnect of an idle port sent a message");
        }
        // Reversed plug on CON1 (usb2 2, usb3 3, SBU fixed normal): HSL
        // follows the plug, SBU the property.
        wait(p1.typec_sw.set(Orientation::Reversed)).map_err(|_| "orientation failed")?;
        wait(p1.usb_sw.set_role(UsbRole::Host)).map_err(|_| "host failed")?;
        if r.ipc.take_pmc() != Some(vec![vec![0x30, 0x02 | 1 << 5]]) {
            return Err("reversed connect with fixed SBU wrong");
        }
        // CON1's status register is usb3 - 1 = 2 words in.
        if p1.port.status_offset() != 0x160 + 2 * 4 {
            return Err("status register offset wrong");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/platform/intel_pmc_mux",
    smoke_pmc_mux_connect_disconnect_bytes
);

fn dp_state(status: u32, conf: u32) -> TypecMuxState {
    TypecMuxState {
        alt: Some(TypecAltmodeRef {
            svid: USB_TYPEC_DP_SID,
            mode: USB_TYPEC_DP_MODE,
        }),
        mode: TYPEC_DP_STATE_C,
        data: TypecMuxData::DisplayPort(TypecDisplayportData { status, conf }),
    }
}

fn altmode_bytes(usage: u8, mode_type: u8, data: u32) -> Vec<u8> {
    AltmodeReq {
        usage,
        mode_type: mode_type << 4,
        mode_id: 0,
        mode_data: data,
    }
    .to_bytes()
    .to_vec()
}

/// Mux states: nothing before orientation and role; safe is `[SAFE |
/// usb3 << 4]` unless the IOM is already there or in the state's
/// alternate mode; USB / USB3 connect; USB2 and unknown states
/// `-EOPNOTSUPP`; DP is the 8-byte alternate-mode request (cable bits only
/// on IOMs without TBT) followed by the HPD message; HPD on a port already
/// in DP is the HPD message alone, level first when IRQ and level arrive
/// together; TBT and USB4 requests follow `pmc_usb_mux_tbt` /
/// `pmc_usb_mux_usb4`.
fn smoke_pmc_mux_mode_bytes() -> TestResult {
    run(|| {
        let r = rig(vec![con("CON0", 1, 1)], "INTC107A")?;
        let p = &r.pmc.ports()[0];
        let safe = TypecMuxState::mode(TYPEC_STATE_SAFE);
        wait(p.typec_mux.set(&safe)).map_err(|_| "unattached safe failed")?;
        if !r.ipc.take().is_empty() {
            return Err("a state before orientation / role sent a message");
        }
        wait(p.typec_sw.set(Orientation::Normal)).map_err(|_| "ori")?;
        wait(p.usb_sw.set_role(UsbRole::Host)).map_err(|_| "role")?;
        r.ipc.take();
        r.iom
            .set(0x160, activity(IOM_PORT_STATUS_ACTIVITY_TYPE_USB));
        wait(p.typec_mux.set(&safe)).map_err(|_| "safe failed")?;
        if r.ipc.take_pmc() != Some(vec![vec![0x12]]) {
            return Err("safe-mode bytes wrong");
        }
        r.iom
            .set(0x160, activity(IOM_PORT_STATUS_ACTIVITY_TYPE_SAFE_MODE));
        wait(p.typec_mux.set(&safe)).map_err(|_| "safe failed")?;
        r.iom.set(0x160, activity(IOM_PORT_STATUS_ACTIVITY_TYPE_DP));
        wait(p.typec_mux.set(&TypecMuxState {
            mode: TYPEC_STATE_SAFE,
            ..dp_state(0, 0)
        }))
        .map_err(|_| "safe failed")?;
        if !r.ipc.take().is_empty() {
            return Err("safe state already in effect sent a message");
        }
        if wait(p.typec_mux.set(&TypecMuxState::mode(TYPEC_MODE_USB2))) != Err(EOPNOTSUPP)
            || wait(p.typec_mux.set(&TypecMuxState::mode(99))) != Err(EOPNOTSUPP)
        {
            return Err("USB2 / unknown state not -EOPNOTSUPP");
        }
        // USB and USB3 connect (not connected: a message each).
        r.iom.set(0x160, 0);
        wait(p.typec_mux.set(&TypecMuxState::mode(TYPEC_STATE_USB))).map_err(|_| "usb")?;
        wait(p.typec_mux.set(&TypecMuxState::mode(TYPEC_MODE_USB3))).map_err(|_| "usb3")?;
        if r.ipc.take_pmc() != Some(vec![vec![0x10, 0x01], vec![0x10, 0x01]]) {
            return Err("USB / USB3 connect bytes wrong");
        }
        // DP pin C, HPD high, re-timer cable at signalling 1 (INTC107A has
        // no TBT: cable bits sent).
        let conf = (1 << 2) | (1 << 28);
        wait(p.typec_mux.set(&dp_state(DP_STATUS_HPD_STATE, conf))).map_err(|_| "dp failed")?;
        let dp_data = (2 << PMC_USB_ALTMODE_DP_MODE_SHIFT)
            | pmc_usb_altmode_cable_spd(1)
            | PMC_USB_ALTMODE_ACTIVE_CABLE
            | PMC_USB_ALTMODE_RETIMER_CABLE;
        if r.ipc.take_pmc()
            != Some(vec![
                altmode_bytes(0x13, PMC_USB_MODE_TYPE_DP, dp_data),
                vec![0x14, 0x10],
            ])
        {
            return Err("DP request + HPD bytes wrong");
        }
        // Already in DP with HPD asserted: level alone is no message, an
        // IRQ is IRQ | level.
        r.iom.set(
            0x160,
            activity(IOM_PORT_STATUS_ACTIVITY_TYPE_DP) | HPD_ASSERTED,
        );
        wait(p.typec_mux.set(&dp_state(DP_STATUS_HPD_STATE, conf))).map_err(|_| "hpd")?;
        if !r.ipc.take().is_empty() {
            return Err("unchanged HPD sent a message");
        }
        wait(
            p.typec_mux
                .set(&dp_state(DP_STATUS_HPD_STATE | DP_STATUS_IRQ_HPD, conf)),
        )
        .map_err(|_| "irq")?;
        if r.ipc.take_pmc() != Some(vec![vec![0x14, 0x30]]) {
            return Err("IRQ_HPD bytes wrong");
        }
        // In DP, HPD not yet asserted, IRQ and level together: level first.
        r.iom
            .set(0x160, activity(IOM_PORT_STATUS_ACTIVITY_TYPE_DP_MFD));
        wait(
            p.typec_mux
                .set(&dp_state(DP_STATUS_HPD_STATE | DP_STATUS_IRQ_HPD, conf)),
        )
        .map_err(|_| "irq")?;
        if r.ipc.take_pmc() != Some(vec![vec![0x14, 0x10], vec![0x14, 0x30]]) {
            return Err("HPD level-then-IRQ bytes wrong");
        }
        // TBT3 device, re-timer cable, speed 3, rounded 1, entered with an
        // active cable (INTC107A: active and re-timer bits separate).
        r.iom
            .set(0x160, activity(IOM_PORT_STATUS_ACTIVITY_TYPE_USB));
        let tbt = TypecMuxState {
            alt: Some(TypecAltmodeRef {
                svid: USB_TYPEC_TBT_SID,
                mode: 1,
            }),
            mode: TYPEC_TBT_MODE,
            data: TypecMuxData::Thunderbolt(TypecThunderboltData {
                device_mode: 1 << 16,
                cable_mode: (3 << 16) | (1 << 19) | (1 << 22),
                enter_vdo: 1 << 24,
            }),
        };
        wait(p.typec_mux.set(&tbt)).map_err(|_| "tbt failed")?;
        let tbt_data = PMC_USB_ALTMODE_TBT_TYPE
            | PMC_USB_ALTMODE_ACTIVE_CABLE
            | PMC_USB_ALTMODE_RETIMER_CABLE
            | pmc_usb_altmode_cable_spd(3)
            | pmc_usb_altmode_tbt_gen(1);
        if r.ipc.take_pmc() != Some(vec![altmode_bytes(0x13, PMC_USB_MODE_TYPE_TBT, tbt_data)]) {
            return Err("TBT request bytes wrong");
        }
        // USB4 over an optical cable at speed 2 with active link training.
        let usb4 = TypecMuxState {
            alt: None,
            mode: TYPEC_MODE_USB4,
            data: TypecMuxData::EnterUsb(EnterUsbData {
                eudo: (3 << 19) | (2 << 21),
                active_link_training: true,
            }),
        };
        wait(p.typec_mux.set(&usb4)).map_err(|_| "usb4 failed")?;
        let usb4_data = PMC_USB_ALTMODE_FORCE_LSR
            | PMC_USB_ALTMODE_ACTIVE_LINK
            | PMC_USB_ALTMODE_CABLE_TYPE
            | PMC_USB_ALTMODE_RETIMER_CABLE
            | PMC_USB_ALTMODE_ACTIVE_CABLE
            | pmc_usb_altmode_tbt_gen(1)
            | pmc_usb_altmode_cable_spd(2);
        if r.ipc.take_pmc() != Some(vec![altmode_bytes(0x13, PMC_USB_MODE_TYPE_TBT, usb4_data)]) {
            return Err("USB4 request bytes wrong");
        }
        // Already in TBT: neither request is sent.
        r.iom.set(
            0x160,
            activity(IOM_PORT_STATUS_ACTIVITY_TYPE_ALT_MODE_TBT_USB),
        );
        wait(p.typec_mux.set(&tbt)).map_err(|_| "tbt")?;
        wait(p.typec_mux.set(&usb4)).map_err(|_| "usb4")?;
        if !r.ipc.take().is_empty() {
            return Err("TBT / USB4 re-sent while active");
        }
        Ok(())
    })
}
kernel_test_in!("drivers/platform/intel_pmc_mux", smoke_pmc_mux_mode_bytes);

/// On the TBT-capable IOMs (`INTC1072`, `INTC1079`) DP carries no cable
/// bits, a TBT active or re-timer cable is RETIMER_CABLE alone, and a
/// passive USB4 cable has no cable bits at all.
fn smoke_pmc_mux_tbt_iom_variants() -> TestResult {
    run(|| {
        let r = rig(vec![con("CON0", 1, 1)], "INTC1079")?;
        let p = &r.pmc.ports()[0];
        wait(p.typec_sw.set(Orientation::Reversed)).map_err(|_| "ori")?;
        wait(p.usb_sw.set_role(UsbRole::Device)).map_err(|_| "role")?;
        r.ipc.take();
        r.iom
            .set(0x160, activity(IOM_PORT_STATUS_ACTIVITY_TYPE_USB));
        wait(p.typec_mux.set(&dp_state(0, (1 << 2) | (3 << 28)))).map_err(|_| "dp")?;
        // Reverse (1 << 1), UFP (1 << 3), pin C (2 << 8); no HPD message.
        let dp_data = (1 << 1) | (1 << 3) | (2 << 8);
        if r.ipc.take_pmc() != Some(vec![altmode_bytes(0x13, PMC_USB_MODE_TYPE_DP, dp_data)]) {
            return Err("TBT-IOM DP request wrong");
        }
        let tbt = TypecMuxState {
            alt: Some(TypecAltmodeRef {
                svid: USB_TYPEC_TBT_SID,
                mode: 1,
            }),
            mode: TYPEC_TBT_MODE,
            data: TypecMuxData::Thunderbolt(TypecThunderboltData {
                device_mode: 0,
                cable_mode: (1 << 21) | (1 << 23),
                enter_vdo: 1 << 24,
            }),
        };
        wait(p.typec_mux.set(&tbt)).map_err(|_| "tbt")?;
        let tbt_data = (1 << 1)
            | (1 << 3)
            | PMC_USB_ALTMODE_CABLE_TYPE
            | PMC_USB_ALTMODE_ACTIVE_LINK
            | PMC_USB_ALTMODE_RETIMER_CABLE;
        if r.ipc.take_pmc() != Some(vec![altmode_bytes(0x13, PMC_USB_MODE_TYPE_TBT, tbt_data)]) {
            return Err("TBT-IOM TBT request wrong");
        }
        let usb4 = TypecMuxState {
            alt: None,
            mode: TYPEC_MODE_USB4,
            data: TypecMuxData::EnterUsb(EnterUsbData {
                eudo: 1 << 21,
                active_link_training: false,
            }),
        };
        wait(p.typec_mux.set(&usb4)).map_err(|_| "usb4")?;
        let usb4_data =
            PMC_USB_ALTMODE_FORCE_LSR | (1 << 1) | (1 << 3) | pmc_usb_altmode_cable_spd(1);
        if r.ipc.take_pmc() != Some(vec![altmode_bytes(0x13, PMC_USB_MODE_TYPE_TBT, usb4_data)]) {
            return Err("passive USB4 request wrong");
        }
        // A DP state without DP data is refused, not read.
        let mut bad = dp_state(0, 0);
        bad.data = TypecMuxData::None;
        if wait(p.typec_mux.set(&bad)) != Err(EINVAL) || !r.ipc.take().is_empty() {
            return Err("DP state without data not refused");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/platform/intel_pmc_mux",
    smoke_pmc_mux_tbt_iom_variants
);

/// `pmc_usb_send_command`'s status byte is response[2] for connect /
/// disconnect and response[1] for the rest: FAILURE is `-EBUSY` (tried
/// three times), FAILURE | FATAL `-EIO` (once); a slow answer is slept
/// for; an IPC failure is returned as is, untried again.
fn smoke_pmc_mux_response_errors() -> TestResult {
    run(|| {
        let r = rig(vec![con("CON0", 1, 1)], "INTC1079")?;
        let p = &r.pmc.ports()[0];
        wait(p.typec_sw.set(Orientation::Normal)).map_err(|_| "ori")?;
        let push = |resp: [u8; 4]| r.ipc.0.lock().responses.push_back(resp);
        for _ in 0..3 {
            push([0, 0, 1, 0]);
        }
        if wait(p.usb_sw.set_role(UsbRole::Host)) != Err(EBUSY) || r.ipc.take().len() != 3 {
            return Err("busy connect not -EBUSY after three tries");
        }
        push([0, 0, 1, 0]);
        if wait(p.usb_sw.set_role(UsbRole::Host)).is_err() || r.ipc.take().len() != 2 {
            return Err("busy then success not retried");
        }
        push([0, 0, 3, 0]);
        if wait(p.usb_sw.set_role(UsbRole::Host)) != Err(EIO) || r.ipc.take().len() != 1 {
            return Err("fatal not -EIO at once");
        }
        // A PMC slow to answer: the role switch, holding its class lock,
        // sleeps on the IPC between status reads until the command ends.
        r.ipc.0.lock().busy_polls = 4;
        if wait(p.usb_sw.set_role(UsbRole::Host)).is_err() || r.ipc.take().len() != 1 {
            return Err("a slow PMC answer not awaited");
        }
        r.ipc.0.lock().busy_polls = 0;
        // Safe mode reads response[1]; byte 2 is ignored.
        r.iom
            .set(0x160, activity(IOM_PORT_STATUS_ACTIVITY_TYPE_USB));
        push([0, 0, 3, 0]);
        let safe = TypecMuxState::mode(TYPEC_STATE_SAFE);
        if wait(p.typec_mux.set(&safe)).is_err() || r.ipc.take().len() != 1 {
            return Err("safe mode read the wrong status byte");
        }
        push([0, 3, 0, 0]);
        if wait(p.typec_mux.set(&safe)) != Err(EIO) {
            return Err("safe-mode fatal not -EIO");
        }
        r.ipc.take();
        r.ipc.0.lock().error = true;
        if wait(p.typec_mux.set(&safe)) != Err(EIO) || r.ipc.take().len() != 1 {
            return Err("IPC error retried or lost");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/platform/intel_pmc_mux",
    smoke_pmc_mux_response_errors
);

/// The IOM status decode and register layout: activity in bits 9:6, HPD
/// in 13:12, `IOM_PORT_STATUS_REGS` offset / size per IOM, debugfs text.
fn smoke_pmc_mux_iom_status_decode() -> TestResult {
    let s = CONNECTED | (IOM_PORT_STATUS_ACTIVITY_TYPE_DP << 6) | (1 << 12);
    if iom_port_activity(s) != IOM_PORT_STATUS_ACTIVITY_TYPE_DP
        || !iom_port_hpd_asserted(s)
        || iom_port_hpd_asserted(2 << 12)
        || !iom_port_hpd_asserted(3 << 12)
        || iom_port_activity(0xd << 6) != IOM_PORT_STATUS_ACTIVITY_TYPE_ALT_MODE_TBT_USB
    {
        return TestResult::Fail("activity / HPD decode");
    }
    let layout: Vec<(u32, u32)> = IOM_ACPI_IDS
        .iter()
        .map(|(_, r)| {
            (
                iom_port_status_regs_offset(*r),
                iom_port_status_regs_size(*r),
            )
        })
        .collect();
    if layout != [(0x560, 4), (0x160, 4), (0x160, 4), (0x150, 8)] {
        return TestResult::Fail("IOM register layout");
    }
    if iom_status_text(s) != "0x80001140\n" || iom_status_text(0) != "0x00000000\n" {
        return TestResult::Fail("iom_status text");
    }
    run(|| {
        let mut cons = vec![con("CON0", 1, 1), con("CON1", 2, 2)];
        cons[1].hsl = Some("reverse");
        let r = rig(cons, "INTC1079")?;
        r.iom.set(0x164, s);
        let p1 = &r.pmc.ports()[1].port;
        if p1.iom_status() != s || r.pmc.ports()[0].port.iom_status() != 0 {
            return Err("port status read from the wrong register");
        }
        if p1.hsl_orientation != 2 || p1.sbu_orientation != 0 {
            return Err("orientation properties not read");
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/platform/intel_pmc_mux",
    smoke_pmc_mux_iom_status_decode
);
