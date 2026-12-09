// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for UCSI connectors driving the orientation switch, mode mux and
//! USB role switch their firmware node references (one provider node, as
//! the Intel PMC mux's port nodes are), in Linux's order.
//!
//! Expected sequences follow `drivers/usb/typec/ucsi/ucsi.c`
//! (`ucsi_register_port`, `ucsi_handle_connector_change`,
//! `ucsi_partner_change`, `ucsi_orientation`, `ucsi_unregister_partner`).

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_drivers_extcon::fwnode::{install_backend, Fwnode, FwnodeBackend, FwnodeKind};
use narf_drivers_extcon::typec::Orientation;
use narf_drivers_extcon::typec_mux::{
    typec_mux_register, typec_switch_register, TypecMuxDesc, TypecMuxFuture, TypecMuxOps,
    TypecMuxState, TypecSwitchDesc, TypecSwitchOps, TYPEC_MODE_AUDIO, TYPEC_STATE_SAFE,
    TYPEC_STATE_USB,
};
use narf_drivers_extcon::usb_role::{
    install_work_spawner, usb_role_switch_register, SysfsParent, UsbRole, UsbRoleFuture,
    UsbRoleSwitchDesc, UsbRoleSwitchOps,
};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{publish, Connector, CONNECTORS, TYPEC};
use crate::fwnode_acpi::acpi_parent;

const PPM: &str = "\\_SB.UBTC";
const CR01: &str = "\\_SB.UBTC.CR01";
const CON0: &str = "\\_SB.PCI0.PMC.MUX.CON0";

/// A PPM whose connector references one provider node as its
/// orientation switch, mode switch and USB role switch.
#[derive(Debug)]
struct FakeAcpi;
static FAKE_ACPI: FakeAcpi = FakeAcpi;

impl FwnodeBackend for FakeAcpi {
    fn property_present(&self, node: &Fwnode, name: &str) -> bool {
        self.find_reference(node, name, 0).is_some()
    }
    fn property_read_u32(&self, _: &Fwnode, _: &str) -> Option<u32> {
        None
    }
    fn property_match_string(&self, _: &Fwnode, _: &str, _: &str) -> bool {
        false
    }
    fn find_reference(&self, node: &Fwnode, name: &str, index: usize) -> Option<Fwnode> {
        let described = matches!(
            name,
            "orientation-switch" | "mode-switch" | "usb-role-switch"
        );
        (node.id() == CR01 && described && index == 0).then(|| Fwnode::Acpi(CON0.to_string()))
    }
    fn parent(&self, node: &Fwnode) -> Option<Fwnode> {
        acpi_parent(node.id()).map(Fwnode::Acpi)
    }
    fn children(&self, node: &Fwnode) -> Vec<Fwnode> {
        if node.id() == PPM {
            vec![Fwnode::Acpi(CR01.to_string())]
        } else {
            Vec::new()
        }
    }
    fn name(&self, node: &Fwnode) -> String {
        node.id().rsplit('.').next().unwrap_or("").to_string()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Ev {
    Orientation(Orientation),
    Mode(u64),
    Role(UsbRole),
}

/// One provider for all three, logging the calls in order.
struct Log(IrqSafeSpinLock<Vec<Ev>>);

impl Log {
    fn take(&self) -> Vec<Ev> {
        core::mem::take(&mut *self.0.lock())
    }
}
impl Log {
    fn log(&self, ev: Ev) -> Result<(), i64> {
        self.0.lock().push(ev);
        Ok(())
    }
}
impl TypecSwitchOps for Log {
    fn set(&self, orientation: Orientation) -> TypecMuxFuture<'_> {
        Box::pin(core::future::ready(self.log(Ev::Orientation(orientation))))
    }
}
impl TypecMuxOps for Log {
    fn set(&self, state: TypecMuxState) -> TypecMuxFuture<'_> {
        Box::pin(core::future::ready(self.log(Ev::Mode(state.mode))))
    }
}
impl UsbRoleSwitchOps for Log {
    fn set(&self, role: UsbRole) -> UsbRoleFuture<'_, Result<(), i64>> {
        Box::pin(core::future::ready(self.log(Ev::Role(role))))
    }
}

/// Run a UCSI future to completion from the test harness, which runs
/// outside any task.
fn wait<F: core::future::Future>(f: F) -> F::Output {
    narf_scheduler::block_on_spin(f)
}

fn reset() {
    CONNECTORS.lock().clear();
    TYPEC.lock().clear();
    narf_drivers_extcon::class::__reset_for_test();
    narf_drivers_extcon::typec_class::__reset_for_test();
    narf_drivers_extcon::usb_role::__reset_for_test();
    narf_drivers_extcon::typec_mux::__reset_for_test();
}

fn register(log: &Arc<Log>) -> Result<(), &'static str> {
    let fwnode = Some(Fwnode::Acpi(CON0.to_string()));
    typec_switch_register(TypecSwitchDesc {
        fwnode: fwnode.clone(),
        name: Some("CON0".to_string()),
        parent_name: "INTC105C:00".to_string(),
        parent: SysfsParent::Virtual,
        ops: log.clone(),
    })
    .map_err(|_| "switch registration failed")?;
    typec_mux_register(TypecMuxDesc {
        fwnode: fwnode.clone(),
        name: Some("CON0".to_string()),
        parent_name: "INTC105C:00".to_string(),
        parent: SysfsParent::Virtual,
        ops: log.clone(),
    })
    .map_err(|_| "mux registration failed")?;
    usb_role_switch_register(UsbRoleSwitchDesc {
        fwnode,
        allow_userspace_control: true,
        name: Some("CON0".to_string()),
        parent_name: "INTC105C:00".to_string(),
        parent: SysfsParent::Virtual,
        ops: log.clone(),
    })
    .map_err(|_| "role switch registration failed")?;
    Ok(())
}

fn connected(partner_type: u8, reversed: Option<bool>, usb: bool) -> Connector {
    let mut c = Connector::new(PPM, 1);
    c.available = true;
    c.connected = true;
    c.partner_type = partner_type;
    c.reversed = reversed;
    c.usb = usb;
    c.capability = 1 << 2;
    c
}

/// Registration, connect, partner change and disconnect reach the switch,
/// mux and role switch in `ucsi.c`'s order; a pre-2.0 status (no
/// orientation) leaves the switch alone; an accessory partner selects its
/// accessory mode.
fn smoke_ucsi_drives_switch_mux_and_role() -> TestResult {
    reset();
    let previous = install_backend(FwnodeKind::Acpi, Some(&FAKE_ACPI));
    // Deferred class work runs in the registering caller, not in a task
    // the harness does not run.
    let spawner = install_work_spawner(None);
    let r = (|| {
        let log = Arc::new(Log(IrqSafeSpinLock::new(Vec::new())));
        register(&log)?;
        // ucsi_register_port with a UFP partner attached: orientation, role.
        let mut c = connected(2, Some(false), true);
        wait(publish(&c));
        if log.take()
            != vec![
                Ev::Orientation(Orientation::Normal),
                Ev::Role(UsbRole::Host),
            ]
        {
            return Err("registration not orientation then role");
        }
        // Partner change (cable + UFP): mode, role.
        c.partner_type = 4;
        wait(publish(&c));
        if log.take() != vec![Ev::Mode(TYPEC_STATE_USB), Ev::Role(UsbRole::Host)] {
            return Err("partner change not USB mode then role");
        }
        // A power-mode change is no mux event.
        c.power_mode = 3;
        wait(publish(&c));
        if !log.take().is_empty() {
            return Err("power-mode change reached the mux");
        }
        // Disconnect: role none, orientation none, safe state.
        let mut off = Connector::new(PPM, 1);
        off.available = true;
        off.capability = c.capability;
        wait(publish(&off));
        if log.take()
            != vec![
                Ev::Role(UsbRole::None),
                Ev::Orientation(Orientation::Unknown),
                Ev::Mode(TYPEC_STATE_SAFE),
            ]
        {
            return Err("disconnect not role, orientation, safe");
        }
        // Connect a DFP, reversed: mode, role, orientation.
        let c = connected(1, Some(true), true);
        wait(publish(&c));
        if log.take()
            != vec![
                Ev::Mode(TYPEC_STATE_USB),
                Ev::Role(UsbRole::Device),
                Ev::Orientation(Orientation::Reversed),
            ]
        {
            return Err("connect not mode, role, orientation");
        }
        wait(publish(&off));
        let _ = log.take();
        // UCSI 1.x (no orientation): no switch call either way.
        let c = connected(6, None, false);
        wait(publish(&c));
        if log.take() != vec![Ev::Mode(TYPEC_MODE_AUDIO), Ev::Role(UsbRole::None)] {
            return Err("audio accessory without orientation wrong");
        }
        wait(publish(&off));
        if log.take() != vec![Ev::Role(UsbRole::None), Ev::Mode(TYPEC_STATE_SAFE)] {
            return Err("pre-2.0 disconnect touched the switch");
        }
        // An unavailable PPM is not a detach.
        let mut gone = c.clone();
        gone.available = false;
        gone.connected = false;
        wait(publish(&gone));
        if !log.take().is_empty() {
            return Err("an unavailable PPM reached the mux");
        }
        Ok(())
    })();
    install_backend(FwnodeKind::Acpi, previous);
    install_work_spawner(spawner);
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/usbpd/ucsi-mux",
    smoke_ucsi_drives_switch_mux_and_role
);

/// A connector published before its provider registers: the orientation,
/// mode and role requests wait, then land orientation first.
fn smoke_ucsi_mux_deferred_until_provider() -> TestResult {
    reset();
    let previous = install_backend(FwnodeKind::Acpi, Some(&FAKE_ACPI));
    // Deferred class work runs in the registering caller, not in a task
    // the harness does not run.
    let spawner = install_work_spawner(None);
    let r = (|| {
        let log = Arc::new(Log(IrqSafeSpinLock::new(Vec::new())));
        let mut c = connected(2, Some(true), true);
        wait(publish(&c));
        c.partner_type = 4;
        wait(publish(&c));
        if !log.take().is_empty() {
            return Err("no provider yet, yet something was set");
        }
        register(&log)?;
        if log.take()
            != vec![
                Ev::Orientation(Orientation::Reversed),
                Ev::Mode(TYPEC_STATE_USB),
                Ev::Role(UsbRole::Host),
            ]
        {
            return Err("deferred requests not applied orientation, mode, role");
        }
        Ok(())
    })();
    install_backend(FwnodeKind::Acpi, previous);
    install_work_spawner(spawner);
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/usbpd/ucsi-mux",
    smoke_ucsi_mux_deferred_until_provider
);
