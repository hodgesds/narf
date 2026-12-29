// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The pump on LE links, with a controller that carries out each command at
//! once.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::bluetooth::BtConnectStatus;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::tests::run_fixture;
use super::{connect, pump_once, with_core};
use crate::controller::{self, ControllerInfo};
use crate::event::EventCode;
use crate::gap::CentralPhase;
use crate::hci::{Command, Event};
use crate::opcode as op;
use crate::transport::{HciTransport, TransportError};

/// mgmt commands (mgmt.h `MGMT_OP_*`).
const SET_POWERED: u16 = 0x0005;
const SET_LE: u16 = 0x000d;

/// This side's address, and two peers.
const OWN: [u8; 6] = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
const PEER: [u8; 6] = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];

/// A controller that completes every command, but for those it is told to
/// refuse.
#[derive(Debug)]
struct Obedient {
    events: IrqSafeSpinLock<VecDeque<Event>>,
    sent: IrqSafeSpinLock<Vec<Command>>,
    refuses: IrqSafeSpinLock<Option<u16>>,
}

impl HciTransport for Obedient {
    fn send_command(&self, cmd: &Command) -> Result<(), TransportError> {
        self.sent.lock().push(cmd.clone());
        let refused = *self.refuses.lock() == Some(cmd.opcode);
        // Command Disallowed.
        let status = if refused { 0x0C } else { 0x00 };
        let [low, high] = cmd.opcode.to_le_bytes();
        let ends_later = matches!(
            cmd.opcode,
            op::HCI_LE_CREATE_CONNECTION
                | op::HCI_LE_EXTENDED_CREATE_CONNECTION
                | op::HCI_DISCONNECT
                | op::HCI_INQUIRY
        );
        let event = if ends_later {
            Event {
                code: EventCode::CommandStatus as u8,
                params: alloc::vec![status, 1, low, high],
            }
        } else {
            let mut params = alloc::vec![1, low, high, status];
            params.resize(
                match cmd.opcode {
                    op::HCI_READ_LOCAL_NAME => 4 + 248,
                    op::HCI_READ_CLASS_OF_DEVICE => 4 + 3,
                    op::HCI_LE_RAND => 4 + 8,
                    _ => 4,
                },
                0x11,
            );
            Event {
                code: EventCode::CommandComplete as u8,
                params,
            }
        };
        self.events.lock().push_back(event);
        Ok(())
    }

    fn recv_event(&self) -> Result<Option<Event>, TransportError> {
        Ok(self.events.lock().pop_front())
    }

    fn send_acl(&self, _data: &[u8]) -> Result<(), TransportError> {
        Ok(())
    }

    fn recv_acl(&self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(None)
    }

    fn name(&self) -> &'static str {
        "obedient"
    }
}

impl Obedient {
    /// Controller 0 with the LE features `features`, powered on.
    fn powered(features: [u8; 8]) -> Result<Arc<Self>, &'static str> {
        let radio = Arc::new(Self {
            events: IrqSafeSpinLock::new(VecDeque::new()),
            sent: IrqSafeSpinLock::new(Vec::new()),
            refuses: IrqSafeSpinLock::new(None),
        });
        let transport: Arc<dyn HciTransport> = radio.clone();
        crate::transport::register(transport.clone());
        let info = ControllerInfo {
            bd_addr: OWN,
            le_features: features,
            ..ControllerInfo::default()
        };
        if controller::register_ready_transport(transport, info) != 0 {
            return Err("another controller is there");
        }
        radio.set(SET_POWERED, &[1])?;
        Ok(radio)
    }

    /// Run the pump until nothing is left to do.
    fn settle(&self) {
        for _ in 0..32 {
            let _ = pump_once(0);
            if self.events.lock().is_empty() {
                return;
            }
        }
    }

    /// Give the mgmt command `opcode`, and let the pump follow it.
    fn set(&self, opcode: u16, params: &[u8]) -> Result<(), &'static str> {
        self.settle();
        let mut frame = opcode.to_le_bytes().to_vec();
        frame.extend_from_slice(&[0, 0, params.len() as u8, 0]);
        frame.extend_from_slice(params);
        let replies = crate::mgmt::handle(&frame);
        self.settle();
        // Command Complete, SUCCESS.
        match replies.first() {
            Some(reply) if reply[0] == 0x01 && reply.get(8) == Some(&0) => Ok(()),
            _ => Err("a mgmt command failed"),
        }
    }

    fn event(&self, code: EventCode, params: &[u8]) {
        self.events.lock().push_back(Event {
            code: code as u8,
            params: params.to_vec(),
        });
        self.settle();
    }

    /// A public address is heard with a connectable advertisement.
    fn hears(&self, address: [u8; 6]) {
        let mut params = alloc::vec![0x02, 0x01, 0x00, 0x00];
        params.extend_from_slice(&address);
        params.extend_from_slice(&[0x00, 0xC4]);
        self.event(EventCode::LeMeta, &params);
    }

    /// What was sent since the last call.
    fn sent(&self) -> Vec<Command> {
        core::mem::take(&mut *self.sent.lock())
    }
}

/// Socket address of [`PEER`]: LE public.
fn peer_socket() -> [u8; 7] {
    let mut peer = [1u8; 7];
    peer[1..].copy_from_slice(&PEER);
    peer
}

/// While LE is off nobody is called. A socket that waits for its peer goes
/// on with that when LE is back, and one that comes meanwhile is refused.
fn smoke_pump_le_off_holds_a_call() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        if connect(0, peer_socket(), 0x0080, true, false) != BtConnectStatus::Pending {
            return Err("the connect does not wait for the peer");
        }
        radio.set(SET_LE, &[0])?;
        let calls = |sent: &[Command]| {
            sent.iter()
                .filter(|c| c.opcode == op::HCI_LE_CREATE_CONNECTION)
                .count()
        };
        let _ = radio.sent();
        radio.hears(PEER);
        if calls(&radio.sent()) != 0 {
            return Err("a peer was called with LE off");
        }
        if connect(0, peer_socket(), 0x0081, true, false) != BtConnectStatus::Failed {
            return Err("a connect was started with LE off");
        }
        if connect(0, peer_socket(), 0x0080, true, false) != BtConnectStatus::Pending {
            return Err("the connect from before did not go on waiting");
        }
        radio.set(SET_LE, &[1])?;
        radio.hears(PEER);
        if calls(&radio.sent()) != 1
            || with_core(0, |core| core.central.phase) != Some(CentralPhase::Connecting)
        {
            return Err("the peer was not called with LE back on");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_le_off_holds_a_call);
