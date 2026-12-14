// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! TCPM cable-plug operations (`tcpm_cable_ops`).
//!
//! The port driver's SOP' / SOP'' side of the Type-C class: Enter
//! Mode, Exit Mode and Structured VDMs to a cable plug, sent with
//! the TCPC's `transmit_sop` and completed by the plug's ACK.
//! Installed on the port modes with `typec_port_register_cable_ops`
//! (see [`TcpmCableOps::install`]); alternate-mode drivers reach
//! them through `typec_cable_altmode_enter` / `_exit` / `_vdm`.
//!
//! Linux ref: `drivers/usb/typec/tcpm/tcpm.c` (`tcpm_cable_enter`,
//! `tcpm_cable_exit`, `tcpm_cable_vdm`, `tcpm_pd_transmit` with
//! `TCPC_TX_SOP_PRIME`) and `drivers/usb/typec/bus.c`
//! (`typec_cable_altmode_*`, `typec_port_register_cable_ops`).
//! UCSI registers no cable ops in Linux — its PPM owns SOP' — and
//! neither does NARF's UCSI: a DisplayPort plug on a UCSI port
//! still fails EnterPrime with `-EOPNOTSUPP` and is dropped, as
//! upstream.
//!
//! The ACK wait polls `receive_sop`, yielding between polls, for a
//! bounded number of polls (the cable-discovery bound). Traffic
//! for another SOP target or command is not the answer and is
//! dropped, as in cable discovery; the alternate-mode drivers
//! only run cable requests while no partner response is expected
//! on the same FIFO. A NAK/BUSY answer is `-EIO`, a timeout
//! `-ETIMEDOUT`, a TCPC without an SOP* path `-EOPNOTSUPP`.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};

use narf_drivers_extcon::typec::altmodes::{
    typec_altmode_get_svdm_version, typec_altmode_update_active, AltmodeParent, TypecAltmode,
};
use narf_drivers_extcon::typec::bus::{
    typec_port_register_cable_ops, AltmodeFuture, TypecCableOps,
};
use narf_lib::errno::{EIO, EOPNOTSUPP, ETIMEDOUT};
use narf_usbpd::message::{decode_message, encode_message, DataMsg, Header, SpecRev};
use narf_usbpd::tcpc::{SopTarget, TcpcError};
use narf_usbpd::vdm::{CommandType, VdmCommand, VdmHeader};

use crate::tcpm::{PortState, TcpmPort};

/// Polls for a plug ACK before `-ETIMEDOUT` (cable discovery's bound).
const MAX_RESPONSE_POLLS: u32 = 40;

/// `tcpm_cable_ops` for one TCPM port.
#[derive(Debug)]
pub struct TcpmCableOps {
    port: Arc<TcpmPort>,
    next_msg_id: AtomicU8,
}

impl TcpmCableOps {
    pub fn new(port: Arc<TcpmPort>) -> Arc<Self> {
        Arc::new(Self {
            port,
            next_msg_id: AtomicU8::new(0),
        })
    }

    /// `typec_port_register_cable_ops` for this port's modes.
    pub fn install(self: &Arc<Self>, port_modes: &[Arc<TypecAltmode>]) {
        typec_port_register_cable_ops(port_modes, self.clone());
    }

    fn next_msg_id(&self) -> u8 {
        self.next_msg_id.fetch_add(1, Ordering::Relaxed) & 0x7
    }

    /// The SOP* target a plug mode sits on: plug 0 is SOP', plug 1
    /// SOP''.
    fn target(alt: &TypecAltmode) -> SopTarget {
        match alt.parent() {
            AltmodeParent::Plug(1) => SopTarget::SopDoublePrime,
            _ => SopTarget::SopPrime,
        }
    }

    /// Send one Structured VDM (header + objects) to the plug and
    /// wait for its ACK. On ACK the plug mode's active state
    /// follows Enter/Exit, as `tcpm_cable_enter` / `_exit` update
    /// it through the class.
    async fn send_vdm(&self, alt: &Arc<TypecAltmode>, header: u32, vdo: &[u32]) -> Result<(), i64> {
        let target = Self::target(alt);
        let mut objects = Vec::with_capacity(1 + vdo.len());
        objects.push(header);
        objects.extend_from_slice(vdo);
        // Header roles from the port's live state, as cable
        // discovery sends its SOP' frames.
        let (data_role, power_role) = match self.port.state() {
            PortState::AttachedSrc => (
                if self.port.source().is_dfp() {
                    narf_usbpd::message::DataRole::Dfp
                } else {
                    narf_usbpd::message::DataRole::Ufp
                },
                narf_usbpd::message::PowerRole::Source,
            ),
            _ => (
                narf_usbpd::message::DataRole::Ufp,
                narf_usbpd::message::PowerRole::Sink,
            ),
        };
        let h = Header::data(
            DataMsg::VendorDefined,
            data_role,
            power_role,
            SpecRev::R3_0,
            self.next_msg_id(),
            objects.len() as u8,
        );
        let frame = encode_message(h, &objects);
        self.port
            .tcpc()
            .transmit_sop(target, &frame)
            .map_err(|e| match e {
                TcpcError::Unsupported => EOPNOTSUPP,
                _ => EIO,
            })?;
        let want = VdmHeader::decode(header);
        let mut polls = 0u32;
        loop {
            match self.port.tcpc().receive_sop() {
                Ok((got, bytes)) => {
                    if got != target {
                        continue;
                    }
                    let Some((hdr, objs)) = decode_message(&bytes) else {
                        continue;
                    };
                    if hdr.msg_type != DataMsg::VendorDefined as u8 || objs.is_empty() {
                        continue;
                    }
                    let vh = VdmHeader::decode(objs[0]);
                    if vh.svid != want.svid || vh.command != want.command {
                        continue;
                    }
                    return match vh.command_type {
                        CommandType::Ack => {
                            match want.command {
                                c if c == VdmCommand::EnterMode as u8 => {
                                    typec_altmode_update_active(alt, true)
                                }
                                c if c == VdmCommand::ExitMode as u8 => {
                                    typec_altmode_update_active(alt, false)
                                }
                                _ => {}
                            }
                            Ok(())
                        }
                        _ => Err(EIO),
                    };
                }
                Err(TcpcError::NoMessage) => {
                    polls += 1;
                    if polls > MAX_RESPONSE_POLLS {
                        return Err(ETIMEDOUT);
                    }
                    narf_scheduler::yield_now().await;
                }
                Err(_) => return Err(EIO),
            }
        }
    }

    /// An Enter/Exit Mode header for the plug mode, at the
    /// negotiated SVDM version.
    fn mode_header(alt: &TypecAltmode, cmd: VdmCommand) -> Result<u32, i64> {
        let svdm = typec_altmode_get_svdm_version(alt).unwrap_or(0);
        let mut vh = VdmHeader::structured(alt.svid(), cmd, CommandType::Req);
        vh.version = if svdm == 0 {
            narf_usbpd::vdm::StructuredVdmVersion::V1_0
        } else {
            narf_usbpd::vdm::StructuredVdmVersion::V2_0
        };
        vh.object_position = alt.mode();
        Ok(vh.encode())
    }
}

impl TypecCableOps for TcpmCableOps {
    fn enter<'a>(
        &'a self,
        alt: &'a Arc<TypecAltmode>,
        vdo: Option<u32>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        Some(Box::pin(async move {
            let header = Self::mode_header(alt, VdmCommand::EnterMode)?;
            let objects: &[u32] = match &vdo {
                Some(v) => core::slice::from_ref(v),
                None => &[],
            };
            self.send_vdm(alt, header, objects).await
        }))
    }

    fn exit<'a>(
        &'a self,
        alt: &'a Arc<TypecAltmode>,
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        Some(Box::pin(async move {
            let header = Self::mode_header(alt, VdmCommand::ExitMode)?;
            self.send_vdm(alt, header, &[]).await
        }))
    }

    fn vdm<'a>(
        &'a self,
        alt: &'a Arc<TypecAltmode>,
        header: u32,
        vdo: &'a [u32],
    ) -> Option<AltmodeFuture<'a, Result<(), i64>>> {
        Some(Box::pin(
            async move { self.send_vdm(alt, header, vdo).await },
        ))
    }
}

#[cfg(feature = "kernel-test")]
#[path = "cable_ops_tests.rs"]
mod tests;
