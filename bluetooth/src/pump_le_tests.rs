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
use super::{cancel_connect, connect, pump_once, with_core};
use crate::controller::{self, ControllerInfo};
use crate::event::EventCode;
use crate::gap::CentralPhase;
use crate::hci::{Command, Event};
use crate::identity;
use crate::mgmt::advertise::{allowed, OnAir};
use crate::opcode as op;
use crate::transport::{HciTransport, TransportError};

/// mgmt commands (mgmt.h `MGMT_OP_*`).
const SET_POWERED: u16 = 0x0005;
const SET_CONNECTABLE: u16 = 0x0007;
const SET_LE: u16 = 0x000d;
const SET_ADVERTISING: u16 = 0x0029;
const ADD_ADVERTISING: u16 = 0x003e;

/// LE states: all, and all but a link in either role at once with a call
/// (bits 28 and up of §7.8.27).
const STATES: [u8; 8] = [0xFF, 0xFF, 0xFF, 0x1F, 0xFF, 0x03, 0, 0];
const STATES_ONE_ROLE: [u8; 8] = [0xFF, 0xFF, 0xFF, 0x0F, 0xFF, 0x03, 0, 0];

/// This side's address, and two peers.
const OWN: [u8; 6] = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
const PEER: [u8; 6] = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
const OTHER: [u8; 6] = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];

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
    /// Controller 0 with the LE features `features` and all states, powered
    /// on.
    fn powered(features: [u8; 8]) -> Result<Arc<Self>, &'static str> {
        Self::with_states(features, STATES)
    }

    fn with_states(features: [u8; 8], states: [u8; 8]) -> Result<Arc<Self>, &'static str> {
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
            le_states: states,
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

    /// An LE link to `peer` is up. Role 0 is Central, 1 is Peripheral.
    fn links(&self, handle: u8, role: u8, peer: [u8; 6]) {
        let mut params = alloc::vec![0x01, 0x00, handle, 0x00, role, 0x00];
        params.extend_from_slice(&peer);
        // Interval, latency, timeout, accuracy.
        params.extend_from_slice(&[0x28, 0x00, 0x00, 0x00, 0xF4, 0x01, 0x00]);
        self.event(EventCode::LeMeta, &params);
    }

    /// The link has ended: Remote User Terminated Connection.
    fn unlinks(&self, handle: u8) {
        let params = [0x00, handle, 0x00, 0x13];
        self.event(EventCode::DisconnectionComplete, &params);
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

/// The opcodes of `sent`, with whether it is a 1 for those that switch.
fn steps(sent: &[Command]) -> Vec<(u16, Option<u8>)> {
    let switches = |c: &Command| match c.opcode {
        op::HCI_LE_SET_ADVERTISING_ENABLE => c.params.first().copied(),
        _ => None,
    };
    sent.iter().map(|c| (c.opcode, switches(c))).collect()
}

/// The commands of [`steps`] that put an advertisement on the air.
const ADVERTISES: [(u16, Option<u8>); 4] = [
    (op::HCI_LE_SET_ADVERTISING_PARAMETERS, None),
    (op::HCI_LE_SET_ADVERTISING_DATA, None),
    (op::HCI_LE_SET_SCAN_RESPONSE_DATA, None),
    (op::HCI_LE_SET_ADVERTISING_ENABLE, Some(1)),
];

/// The advertisement that a peer has connected to goes on when the link has
/// ended, one command after the other, and stops where the controller refuses
/// one. The link of a blocked peer is no exception.
fn smoke_pump_advertises_again_after_a_link() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        radio.set(SET_CONNECTABLE, &[1])?;
        radio.set(SET_ADVERTISING, &[1])?;
        radio.links(0x40, 1, PEER);
        if identity::advertised(0).is_some() {
            return Err("the link did not end the advertisement");
        }
        let _ = radio.sent();
        radio.unlinks(0x40);
        if steps(&radio.sent()) != ADVERTISES || identity::advertised(0).is_none() {
            return Err("the advertisement did not go on after the link");
        }

        let mut block = PEER.to_vec();
        block.push(0x01);
        radio.set(0x0026, &block)?;
        radio.links(0x41, 1, PEER);
        let _ = radio.sent();
        radio.unlinks(0x41);
        if steps(&radio.sent()) != ADVERTISES {
            return Err("the advertisement did not go on after a blocked peer");
        }

        radio.links(0x42, 1, OTHER);
        let _ = radio.sent();
        *radio.refuses.lock() = Some(op::HCI_LE_SET_ADVERTISING_DATA);
        radio.unlinks(0x42);
        if steps(&radio.sent()) != ADVERTISES[..2] || identity::advertised(0).is_some() {
            return Err("the sequence went on after a command was refused");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_advertises_again_after_a_link);

/// An advertisement makes way for a call and goes on when that has ended.
/// The link that came of it stays, for a controller that does both.
fn smoke_pump_call_pauses_the_advertisement() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        // Instance 1, connectable, without a duration, timeout or data.
        radio.set(ADD_ADVERTISING, &[1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
        if connect(0, peer_socket(), 0x0080, true, false) != BtConnectStatus::Pending {
            return Err("the connect does not wait for the peer");
        }
        radio.settle();
        let _ = radio.sent();
        radio.hears(PEER);
        let called = [
            (op::HCI_LE_SET_SCAN_ENABLE, None),
            (op::HCI_LE_SET_ADVERTISING_ENABLE, Some(0)),
            (op::HCI_LE_CREATE_CONNECTION, None),
        ];
        if steps(&radio.sent()) != called || identity::advertised(0).is_some() {
            return Err("the advertisement did not make way for the call");
        }
        radio.links(0x40, 0, PEER);
        if steps(&radio.sent()) != ADVERTISES || identity::advertised(0).is_none() {
            return Err("the advertisement did not go on after the call");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_call_pauses_the_advertisement);

/// What the controller combines decides whether it advertises next to a link,
/// and whether it calls a peer while it is the peripheral of another.
fn smoke_pump_le_states_are_followed() -> TestResult {
    let peripheral = OnAir {
        peripheral: true,
        ..OnAir::default()
    };
    let central = OnAir {
        central: true,
        ..OnAir::default()
    };
    // Bits 38 and 21, 20, 35 and 19, 17.
    let cases = [
        (peripheral, true, [0, 0, 0x20, 0, 0x40, 0, 0, 0]),
        (peripheral, false, [0, 0, 0x10, 0, 0, 0, 0, 0]),
        (central, true, [0, 0, 0x08, 0, 0x08, 0, 0, 0]),
        (central, false, [0, 0, 0x02, 0, 0, 0, 0, 0]),
    ];
    for (air, connectable, states) in cases {
        let others = states.map(|byte| !byte);
        if !allowed(&states, air, connectable) || allowed(&others, air, connectable) {
            return TestResult::Fail("an advertisement next to a link does not follow the states");
        }
    }
    if !allowed(&[0; 8], OnAir::default(), true) {
        return TestResult::Fail("an advertisement alone needs no state");
    }
    run_fixture(|| {
        let radio = Obedient::with_states([0; 8], STATES_ONE_ROLE)?;
        radio.links(0x40, 1, OTHER);
        if connect(0, peer_socket(), 0x0080, true, false) != BtConnectStatus::Pending {
            return Err("the connect does not wait for the peer");
        }
        radio.settle();
        let calls = || {
            let sent = radio.sent();
            sent.iter()
                .any(|c| c.opcode == op::HCI_LE_CREATE_CONNECTION)
        };
        radio.hears(PEER);
        if calls() {
            return Err("a peer was called next to a link that leaves no room for it");
        }
        radio.unlinks(0x40);
        radio.hears(PEER);
        if !calls() {
            return Err("the peer was not called when the link was gone");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_le_states_are_followed);

/// With SET_ADVERTISING on, a socket that connects has its peer come by a
/// directed advertisement. The one to everybody goes on when the socket
/// gives up or the time is over.
fn smoke_pump_connect_by_directed_advertising() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        radio.set(SET_CONNECTABLE, &[1])?;
        radio.set(SET_ADVERTISING, &[1])?;
        let _ = radio.sent();
        let mut parameters = alloc::vec![0x20, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00];
        parameters.extend_from_slice(&PEER);
        parameters.extend_from_slice(&[0x07, 0x00]);
        let directed = [
            (op::HCI_LE_SET_ADVERTISING_ENABLE, Some(0)),
            (op::HCI_LE_SET_ADVERTISING_PARAMETERS, None),
            (op::HCI_LE_SET_ADVERTISING_ENABLE, Some(1)),
        ];
        let mut again = alloc::vec![(op::HCI_LE_SET_ADVERTISING_ENABLE, Some(0))];
        again.extend_from_slice(&ADVERTISES);
        for given_up in [true, false] {
            if connect(0, peer_socket(), 0x0080, true, false) != BtConnectStatus::Pending {
                return Err("the connect does not wait for the peer");
            }
            radio.settle();
            let sent = radio.sent();
            if steps(&sent) != directed || sent[1].params != parameters {
                return Err("the peer was not asked to connect");
            }
            if given_up {
                let _ = cancel_connect(0, peer_socket(), 0x0080, true, false);
            } else {
                let _ = with_core(0, |core| core.advertising.__test_expire());
            }
            radio.settle();
            if steps(&radio.sent()) != again {
                return Err("the advertisement to everybody did not go on");
            }
            let waits = with_core(0, |core| core.advertising.is_directed());
            let failed = connect(0, peer_socket(), 0x0080, true, false);
            match (waits, given_up, failed) {
                (Some(false), false, BtConnectStatus::Failed) => {}
                (Some(false), true, BtConnectStatus::Pending) => {
                    let _ = cancel_connect(0, peer_socket(), 0x0080, true, false);
                    radio.settle();
                    let _ = radio.sent();
                }
                _ => return Err("the socket was not told of the end"),
            }
        }
        let _ = connect(0, peer_socket(), 0x0080, true, false);
        radio.settle();
        radio.links(0x40, 1, PEER);
        let taken = with_core(0, |core| {
            !core.advertising.is_directed()
                && core.outbound.first().is_some_and(|o| o.handle == 0x40)
        });
        if taken != Some(true) {
            return Err("the peer's link was not taken for the socket");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_connect_by_directed_advertising);
