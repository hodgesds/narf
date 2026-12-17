// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the Type-C class devices the port drivers register: a fake
//! UCSI connector's capability and connection state, and a fake TCPC's
//! attach states, against the port, partner, cable and plug they produce.
//!
//! Expected values follow `drivers/usb/typec/ucsi/ucsi.c`
//! (`ucsi_register_port`, `ucsi_register_partner`, `ucsi_register_cable`,
//! `ucsi_check_cable`) and `drivers/usb/typec/tcpm/tcpm.c`
//! (`tcpm_register_port`, `tcpm_typec_connect`,
//! `svdm_consume_identity_sop_prime`).

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_drivers_extcon::typec::{
    Accessory, PlugType, PortDataCaps, PortType, PwrOpMode, TypecRole,
};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_usbpd::sop_prime::{
    ActiveCableVdo1, IdHeaderVdo, PassiveCableVdo, CABLE_PLUG_TYPE_ACTIVE_CABLE,
    CABLE_PLUG_TYPE_PASSIVE_CABLE,
};
use narf_usbpd::tcpc::{CcState, CcStatus, PortRole, Tcpc, TcpcError};

use super::*;
use crate::cable_discovery::{CableDiscoveryPort, CableIdentity};
use crate::policy::{SinkPolicy, SourcePolicy};
use crate::tcpm::TcpmPort;
use crate::ucsi::Connector;

const PPM: &str = "\\_SB.TCLS";

fn reset() {
    crate::ucsi::__reset_for_test();
    narf_drivers_extcon::class::__reset_for_test();
    narf_drivers_extcon::typec_class::__reset_for_test();
}

fn finish(r: Result<(), &'static str>) -> TestResult {
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// A UCSI 2.1 connector: DRP/DRD with audio accessory, USB 2 and 3, a
/// PD 3.0 partner revision field, and a PPM with alternate-mode and cable
/// details.
fn ucsi_connector() -> Connector {
    let mut c = Connector::new(PPM, 1);
    c.available = true;
    c.ppm_version = 0x0210;
    c.ppm_features = UCSI_CAP_ALT_MODE_DETAILS | UCSI_CAP_CABLE_DETAILS;
    c.typec_version = 0x0200;
    c.pd_version = 0x0310;
    c.capability = (1 << 2) | (1 << 3) | (1 << 5) | (1 << 6) | (1 << 8) | (1 << 9) | (2 << 27);
    c
}

/// Capability at registration, then a PD partner with its cable and SOP'
/// plug on connect, all removed on disconnect; an audio accessory without
/// cable details; an unavailable PPM leaves the devices alone.
fn smoke_ucsi_typec_class_devices() -> TestResult {
    reset();
    let r = (|| {
        let mut c = ucsi_connector();
        crate::ucsi::publish_for_test(&c);
        let typec = crate::ucsi::typec_for_test(PPM, 1).ok_or("UCSI connector not created")?;
        let cap = typec.capability();
        if typec.port_name().as_deref() != Some("port0")
            || cap.port_type != PortType::Drp
            || cap.data != PortDataCaps::Drd
            || cap.revision != 0x0200
            || cap.pd_revision != 0x0310
            || cap.accessory != vec![Accessory::Audio]
            || !cap.orientation_aware
            || cap.usb_capability != 0b011
        {
            return Err("UCSI port capability wrong");
        }
        if typec.has_partner() || typec.has_cable() {
            return Err("disconnected port has a partner or cable");
        }

        c.connected = true;
        c.partner_type = 2;
        c.power_mode = 3;
        // Type-C plug, active, PD 3.0.
        c.cable_flags = Some((2 << 3) | (1 << 1) | (2 << 6));
        c.partner_altmodes = Some(2);
        c.plug_altmodes = Some(1);
        crate::ucsi::publish_for_test(&c);
        let partner = typec
            .partner_desc()
            .ok_or("partner not registered on connect")?;
        if !partner.usb_pd
            || partner.accessory != Accessory::None
            || partner.pd_revision != 0x0300
            || typec.partner_num_altmodes() != Some(2)
            || typec.typec_pwr_opmode() != PwrOpMode::Pd
        {
            return Err("partner description, altmodes or opmode wrong");
        }
        let cable = typec.cable_desc().ok_or("cable not registered")?;
        if cable.plug_type != PlugType::TypeC
            || !cable.active
            || cable.pd_revision != 0x0300
            || cable.identity.is_some()
            || typec.plugs() != vec![(0, 1)]
        {
            return Err("cable or plug wrong");
        }

        c.connected = false;
        c.partner_type = 0;
        c.power_mode = 0;
        c.cable_flags = None;
        c.partner_altmodes = None;
        c.plug_altmodes = None;
        crate::ucsi::publish_for_test(&c);
        if typec.has_partner() || typec.has_cable() || typec.typec_pwr_opmode() != PwrOpMode::Usb {
            return Err("disconnect left the partner or cable, or the PD opmode");
        }

        c.connected = true;
        c.partner_type = 6;
        c.power_mode = 1;
        crate::ucsi::publish_for_test(&c);
        let partner = typec
            .partner_desc()
            .ok_or("accessory partner not registered")?;
        if partner.usb_pd || partner.accessory != Accessory::Audio || typec.has_cable() {
            return Err("audio accessory partner wrong");
        }
        let mut gone = c.clone();
        gone.available = false;
        gone.connected = false;
        crate::ucsi::publish_for_test(&gone);
        if !typec.has_partner() {
            return Err("an unavailable PPM removed the partner");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/usbpd/typec-class", smoke_ucsi_typec_class_devices);

/// `ucsi_register_port`'s port type and version gates, the cable property
/// decode and the opmode mapping.
fn smoke_ucsi_typec_capability_decode() -> TestResult {
    let mut c = ucsi_connector();
    c.capability = 1 << 8;
    if ucsi_port_capability(&c).port_type != PortType::Src {
        return TestResult::Fail("provider-only port not a source");
    }
    c.capability = 1 << 9;
    if ucsi_port_capability(&c).port_type != PortType::Snk {
        return TestResult::Fail("consumer-only port not a sink");
    }
    c.capability = 1 << 17;
    if ucsi_port_capability(&c).usb_capability != 0b100 {
        return TestResult::Fail("UCSI 2.x USB4 Gen3 not USB4 capable");
    }
    c.ppm_version = 0x0120;
    let v1 = ucsi_port_capability(&c);
    if v1.usb_capability != 0 || v1.orientation_aware {
        return TestResult::Fail("UCSI 1.2 read version-2 fields");
    }
    let cable = ucsi_cable_desc(&c, 3 << 3);
    if cable.plug_type != PlugType::None || cable.active || cable.pd_revision != 0 {
        return TestResult::Fail("UCSI 1.2 cable decode wrong");
    }
    if ucsi_cable_desc(&c, 0).plug_type != PlugType::TypeA
        || ucsi_pwr_opmode(4) != PwrOpMode::Current1A5
        || ucsi_pwr_opmode(5) != PwrOpMode::Current3A0
        || ucsi_pwr_opmode(2) != PwrOpMode::Usb
        || ucsi_spec_revision_to_bcd(2) != 0x0300
    {
        return TestResult::Fail("plug type, opmode or revision mapping wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usbpd/typec-class",
    smoke_ucsi_typec_capability_decode
);

/// A TCPC with a settable CC and no PD traffic.
#[derive(Debug)]
struct Chip(IrqSafeSpinLock<CcStatus>);

impl Tcpc for Chip {
    fn name(&self) -> &'static str {
        "typec-class-fake"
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

/// The TCPM port registers with its capability; attach registers a
/// non-PD partner with the Rp opmode, a discovered cable registers with its
/// SOP' plug, and detach removes them (the opmode stays, as in Linux).
fn smoke_tcpm_typec_class_sync() -> TestResult {
    reset();
    let r = (|| {
        let conn = crate::publish_tcpc_connector("typec-class@0x22", None);
        let cap = conn.capability();
        if conn.port_name().as_deref() != Some("port0")
            || cap != tcpm_port_capability()
            || cap.revision != 0x0120
            || cap.pd_revision != 0x0300
        {
            return Err("TCPM port capability wrong");
        }
        let chip = Arc::new(Chip(IrqSafeSpinLock::new(CcStatus {
            cc1: CcState::Rp3A0,
            cc2: CcState::Open,
        })));
        let port = Arc::new(TcpmPort::new(
            chip.clone(),
            SinkPolicy::default(),
            SourcePolicy::default(),
            String::from("typec-class@0x22"),
        ));
        let auth = narf_usbpd::bootstrap_usbpd_authority();
        let _ = port.step(&auth);
        if port.state() != crate::tcpm::PortState::AttachedSnk {
            return Err("Rp did not attach as sink");
        }
        narf_scheduler::block_on_spin(crate::sync_typec_connector(&conn, &port));
        let partner = conn
            .partner_desc()
            .ok_or("partner not registered at attach")?;
        if partner.usb_pd
            || partner.accessory != Accessory::None
            || conn.typec_pwr_opmode() != PwrOpMode::Current3A0
            || conn.typec_vconn_role() != TypecRole::Sink
            || conn.typec_pwr_role() != TypecRole::Sink
        {
            return Err("sink attach partner, opmode or roles wrong");
        }
        let identity = active_cable_identity();
        tcpm_register_cable(&conn, &identity);
        let cable = conn.cable_desc().ok_or("cable not registered")?;
        let id = cable.identity.ok_or("cable identity missing")?;
        if cable.plug_type != PlugType::TypeC
            || !cable.active
            || cable.pd_revision != 0x0300
            || id.cert_stat != 0xCE
            || id.product != 0x9D00_0000
            || id.vdo != [identity.near.vdos[3], 0x55, 0]
            || conn.plugs() != vec![(0, -1)]
        {
            return Err("TCPM cable description wrong");
        }
        *chip.0.lock() = CcStatus {
            cc1: CcState::Open,
            cc2: CcState::Open,
        };
        let _ = port.step(&auth);
        narf_scheduler::block_on_spin(crate::sync_typec_connector(&conn, &port));
        // tcpm_reset_port leaves the power operation mode as it was.
        if conn.has_partner()
            || conn.has_cable()
            || conn.typec_pwr_opmode() != PwrOpMode::Current3A0
        {
            return Err("detach left the partner or cable, or changed the opmode");
        }
        if tcpm_cc_accessory(CcStatus {
            cc1: CcState::Ra,
            cc2: CcState::Ra,
        }) != Accessory::Audio
            || tcpm_cc_accessory(CcStatus {
                cc1: CcState::Rd,
                cc2: CcState::Rd,
            }) != Accessory::Debug
            || tcpm_rp_opmode(CcStatus {
                cc1: CcState::Open,
                cc2: CcState::Rp1A5,
            }) != PwrOpMode::Current1A5
        {
            return Err("CC accessory or Rp opmode mapping wrong");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/usbpd/typec-class", smoke_tcpm_typec_class_sync);

/// An active Type-C cable's SOP' identity as the discovery decodes it.
fn active_cable_identity() -> CableIdentity {
    let idh = IdHeaderVdo {
        usb_host_capable: false,
        usb_device_capable: false,
        ufp_product_type: CABLE_PLUG_TYPE_ACTIVE_CABLE,
        modal_operation: false,
        dfp_product_type: 0,
        connector_type: 3,
        vendor_id: 0x1234,
    };
    let vdo1 = ActiveCableVdo1 {
        plug_type: 2,
        ..ActiveCableVdo1::default()
    };
    let objs = [idh.encode(), 0xCE, 0x9D00_0000, vdo1.encode(), 0x55];
    let near = CableDiscoveryPort::decode_plug(&objs, 0x0300).unwrap_or_default();
    CableIdentity { near, far: None }
}

/// The Discover Identity ACK puts the cable VDO after Cert Stat and
/// Product (USB-PD §6.4.4.3.1): the decode reads it from the fourth
/// object and refuses a response without one.
fn smoke_sop_prime_identity_layout() -> TestResult {
    let idh = IdHeaderVdo {
        usb_host_capable: false,
        usb_device_capable: false,
        ufp_product_type: CABLE_PLUG_TYPE_PASSIVE_CABLE,
        modal_operation: false,
        dfp_product_type: 0,
        connector_type: 3,
        vendor_id: 0x1234,
    };
    let vdo = PassiveCableVdo {
        plug_type: 2,
        epr_mode_capable: true,
        ..PassiveCableVdo::default()
    };
    let objs = [idh.encode(), 0xFFFF_FFFF, 0, vdo.encode()];
    let Some(plug) = CableDiscoveryPort::decode_plug(&objs, 0x0200) else {
        return TestResult::Fail("passive identity not decoded");
    };
    let passive = plug.passive.unwrap_or_default();
    if passive.plug_type != 2
        || !passive.epr_mode_capable
        || plug.vdos != [objs[0], 0xFFFF_FFFF, 0, objs[3], 0]
        || plug.pd_revision != 0x0200
    {
        return TestResult::Fail("cable VDO not read from the fourth object");
    }
    if CableDiscoveryPort::decode_plug(&objs[..2], 0x0300).is_some() {
        return TestResult::Fail("identity without a cable VDO accepted");
    }
    let desc = tcpm_cable_desc(&CableIdentity {
        near: plug,
        far: None,
    });
    if desc.plug_type != PlugType::TypeC || desc.active || desc.pd_revision != 0x0200 {
        return TestResult::Fail("passive cable description wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usbpd/typec-class", smoke_sop_prime_identity_layout);

fn smoke_tcpm_source_rp_opmode() -> TestResult {
    use narf_usbpd::message::SourcePdo;
    // Default policy (5 V / 3 A) presents 3.0 A Rp; a 1.5 A PDO #1
    // presents 1.5 A; below that, USB default — never more than
    // the policy offers a non-PD sink.
    let cases = [
        (3000, CurrentLimit::A3_0, PwrOpMode::Current3A0),
        (1500, CurrentLimit::A1_5, PwrOpMode::Current1A5),
        (900, CurrentLimit::Default, PwrOpMode::Usb),
    ];
    for (ma, limit, opmode) in cases {
        let policy = SourcePolicy::from_pdos(alloc::vec![SourcePdo::Fixed {
            voltage_mv: 5000,
            max_current_ma: ma,
            epr_mode_capable: false,
        }]);
        if policy.rp_current_limit() != limit || tcpm_source_rp_opmode(limit) != opmode {
            return TestResult::Fail("source Rp derivation");
        }
    }
    if SourcePolicy::default().rp_current_limit() != CurrentLimit::A3_0 {
        return TestResult::Fail("default policy Rp");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usbpd/typec-class", smoke_tcpm_source_rp_opmode);
