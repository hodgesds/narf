// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for `tcpm_cable_ops` against a fake TCPC that ACKs (or
//! NAKs) SOP' VDMs, through the class cable calls.
//!
//! Expected values follow `drivers/usb/typec/tcpm/tcpm.c`
//! (`tcpm_cable_enter` / `_exit` / `_vdm`) and
//! `drivers/usb/typec/bus.c` (`typec_cable_altmode_*`).

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_drivers_extcon::typec::altmodes::{
    typec_partner_register_altmode, typec_plug_register_altmode, typec_port_register_altmode,
    TypecAltmodeDesc,
};
use narf_drivers_extcon::typec::bus::{
    typec_cable_altmode_enter, typec_cable_altmode_exit, typec_cable_altmode_vdm,
};
use narf_drivers_extcon::typec::devices::{
    typec_register_cable, typec_register_partner, typec_register_plug, Accessory, TypecCableDesc,
    TypecPartnerDesc,
};
use narf_drivers_extcon::typec::TypecConnector;
use narf_drivers_extcon::typec_class::typec_register;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{EIO, EOPNOTSUPP};
use narf_lib::sync::IrqSafeSpinLock;
use narf_usbpd::message::{decode_message, encode_message, DataMsg, Header, SpecRev};
use narf_usbpd::tcpc::{CcState, CcStatus, PortRole, SopTarget, Tcpc, TcpcError};
use narf_usbpd::vdm::{CommandType, VdmHeader};

use super::*;
use crate::policy::{SinkPolicy, SourcePolicy};

const DP_SID: u16 = 0xff01;

/// A TCPC recording SOP* transmits and answering each with an ACK
/// (or one NAK, when armed) of the same SVID and command.
#[derive(Debug)]
struct FakeChip {
    sent: IrqSafeSpinLock<Vec<(SopTarget, Vec<u8>)>>,
    rx: IrqSafeSpinLock<Vec<(SopTarget, Vec<u8>)>>,
    nak_next: AtomicBool,
    unsupported: AtomicBool,
}

impl FakeChip {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sent: IrqSafeSpinLock::new(Vec::new()),
            rx: IrqSafeSpinLock::new(Vec::new()),
            nak_next: AtomicBool::new(false),
            unsupported: AtomicBool::new(false),
        })
    }
    fn sent_vdms(&self) -> Vec<(SopTarget, VdmHeader, Vec<u32>)> {
        self.sent
            .lock()
            .iter()
            .filter_map(|(t, frame)| {
                let (_, objs) = decode_message(frame)?;
                Some((*t, VdmHeader::decode(*objs.first()?), objs[1..].to_vec()))
            })
            .collect()
    }
}

impl Tcpc for FakeChip {
    fn name(&self) -> &'static str {
        "fake-cable"
    }
    fn set_role(&self, _role: PortRole) -> Result<(), TcpcError> {
        Ok(())
    }
    fn cc_status(&self) -> Result<CcStatus, TcpcError> {
        Ok(CcStatus {
            cc1: CcState::Rd,
            cc2: CcState::Ra,
        })
    }
    fn transmit(&self, _msg: &[u8]) -> Result<(), TcpcError> {
        Err(TcpcError::Unsupported)
    }
    fn transmit_sop(&self, target: SopTarget, msg: &[u8]) -> Result<(), TcpcError> {
        if self.unsupported.load(Ordering::Relaxed) {
            return Err(TcpcError::Unsupported);
        }
        self.sent.lock().push((target, msg.to_vec()));
        if let Some((_, objs)) = decode_message(msg) {
            if let Some(&raw) = objs.first() {
                let mut vh = VdmHeader::decode(raw);
                vh.command_type = if self.nak_next.swap(false, Ordering::Relaxed) {
                    CommandType::Nak
                } else {
                    CommandType::Ack
                };
                let h = Header::data(
                    DataMsg::VendorDefined,
                    narf_usbpd::message::DataRole::Ufp,
                    narf_usbpd::message::PowerRole::Sink,
                    SpecRev::R3_0,
                    0,
                    1,
                );
                self.rx
                    .lock()
                    .push((target, encode_message(h, &[vh.encode()])));
            }
        }
        Ok(())
    }
    fn receive(&self) -> Result<Vec<u8>, TcpcError> {
        Err(TcpcError::NoMessage)
    }
    fn receive_sop(&self) -> Result<(SopTarget, Vec<u8>), TcpcError> {
        let mut rx = self.rx.lock();
        if rx.is_empty() {
            return Err(TcpcError::NoMessage);
        }
        Ok(rx.remove(0))
    }
}

fn wait<F: core::future::Future>(f: F) -> F::Output {
    narf_scheduler::block_on_spin(f)
}

/// Enter / Configure / Exit reach the plug over SOP' and move its
/// active state; without cable ops the class answers
/// `-EOPNOTSUPP` (the UCSI case); a NAK is `-EIO` and a TCPC with
/// no SOP* path is `-EOPNOTSUPP`.
fn smoke_tcpm_cable_ops_sop_prime() -> TestResult {
    narf_drivers_extcon::typec_class::__reset_for_test();
    let r = (|| {
        let conn = Arc::new(TypecConnector::new("cable-ops0"));
        typec_register(conn.clone());
        let port_mode = typec_port_register_altmode(&conn, &TypecAltmodeDesc::new(DP_SID, 1, 0x46))
            .map_err(|_| "port mode")?;
        typec_register_partner(
            &conn,
            TypecPartnerDesc {
                usb_pd: true,
                accessory: Accessory::None,
                pd_revision: 0x0300,
            },
        )
        .map_err(|_| "partner")?;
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
        let partner =
            typec_partner_register_altmode(&conn, &TypecAltmodeDesc::new(DP_SID, 1, 0x05))
                .map_err(|_| "partner mode")?;
        let plug = typec_plug_register_altmode(&conn, 0, &TypecAltmodeDesc::new(DP_SID, 1, 0x05))
            .map_err(|_| "plug mode")?;

        // No cable ops registered (UCSI): -EOPNOTSUPP, plug dropped
        // by the altmode driver, nothing sent.
        if wait(typec_cable_altmode_enter(&partner, 0, None)) != Err(EOPNOTSUPP) {
            return Err("enter without cable ops must be -EOPNOTSUPP");
        }

        let chip = FakeChip::new();
        let port = Arc::new(TcpmPort::new(
            chip.clone(),
            SinkPolicy::default(),
            SourcePolicy::default(),
            String::from("cable-ops-test"),
        ));
        TcpmCableOps::new(port).install(&[port_mode]);

        // EnterPrime: SOP' Enter Mode, object position 1, ACK
        // activates the plug mode; a second enter sends nothing.
        wait(typec_cable_altmode_enter(&partner, 0, None)).map_err(|_| "cable enter failed")?;
        if !plug.is_active() {
            return Err("Enter ACK did not activate the plug mode");
        }
        wait(typec_cable_altmode_enter(&partner, 0, None)).map_err(|_| "re-enter failed")?;
        let sent = chip.sent_vdms();
        if sent.len() != 1
            || sent[0].0 != SopTarget::SopPrime
            || sent[0].1.svid != DP_SID
            || sent[0].1.command != VdmCommand::EnterMode as u8
            || sent[0].1.object_position != 1
            || sent[0].1.command_type != CommandType::Req
        {
            return Err("Enter Mode VDM wrong");
        }

        // ConfigurePrime: the DP Configure VDM goes to the plug.
        let mut vh = VdmHeader::structured(DP_SID, VdmCommand::DpConfigure, CommandType::Req);
        vh.object_position = 1;
        wait(typec_cable_altmode_vdm(&partner, 0, vh.encode(), &[0x1234]))
            .map_err(|_| "cable Configure failed")?;
        let sent = chip.sent_vdms();
        if sent.len() != 2
            || sent[1].1.command != VdmCommand::DpConfigure as u8
            || sent[1].2 != alloc::vec![0x1234]
        {
            return Err("Configure VDM wrong");
        }

        // A NAK is -EIO and leaves the plug active.
        chip.nak_next.store(true, Ordering::Relaxed);
        if wait(typec_cable_altmode_vdm(&partner, 0, vh.encode(), &[0])) != Err(EIO)
            || !plug.is_active()
        {
            return Err("NAK must be -EIO");
        }

        // ExitPrime deactivates; a second exit sends nothing.
        wait(typec_cable_altmode_exit(&partner, 0)).map_err(|_| "cable exit failed")?;
        if plug.is_active() {
            return Err("Exit ACK did not deactivate the plug mode");
        }
        let n = chip.sent_vdms().len();
        wait(typec_cable_altmode_exit(&partner, 0)).map_err(|_| "re-exit failed")?;
        if chip.sent_vdms().len() != n {
            return Err("exit of an inactive plug sent a VDM");
        }

        // A TCPC without an SOP* path: -EOPNOTSUPP.
        chip.unsupported.store(true, Ordering::Relaxed);
        if wait(typec_cable_altmode_enter(&partner, 0, None)) != Err(EOPNOTSUPP) {
            return Err("unsupported SOP* must be -EOPNOTSUPP");
        }
        Ok(())
    })();
    narf_drivers_extcon::typec_class::__reset_for_test();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/usbpd/cable-ops", smoke_tcpm_cable_ops_sop_prime);
