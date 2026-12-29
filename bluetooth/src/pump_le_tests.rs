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
use super::{
    cancel_connect, classic_connect, classic_phase, connect, pump_once, test_entropy, with_core,
};
use crate::classic::ClassicPhase;
use crate::controller::{self, ControllerInfo};
use crate::event::EventCode;
use crate::gap::CentralPhase;
use crate::hci::{Command, Event};
use crate::identity::{self, Irk};
use crate::mgmt::advertise::{allowed, OnAir};
use crate::opcode as op;
use crate::transport::{HciTransport, TransportError};

#[path = "pump_sets_tests.rs"]
mod sets_tests;

/// mgmt commands (mgmt.h `MGMT_OP_*`).
const SET_POWERED: u16 = 0x0005;
const SET_DISCOVERABLE: u16 = 0x0006;
const SET_CONNECTABLE: u16 = 0x0007;
const SET_BONDABLE: u16 = 0x0009;
const SET_LE: u16 = 0x000d;
const SET_LOCAL_NAME: u16 = 0x000f;
const START_DISCOVERY: u16 = 0x0023;
const BLOCK_DEVICE: u16 = 0x0026;
const SET_ADVERTISING: u16 = 0x0029;
const SET_PRIVACY: u16 = 0x002f;
const ADD_DEVICE: u16 = 0x0033;
const REMOVE_DEVICE: u16 = 0x0034;
const ADD_ADVERTISING: u16 = 0x003e;
const SET_APPEARANCE: u16 = 0x0043;
const SET_DEVICE_FLAGS: u16 = 0x0050;
const ADD_EXT_ADV_PARAMS: u16 = 0x0054;
const ADD_EXT_ADV_DATA: u16 = 0x0055;
const READ_ADV_FEATURES: u16 = 0x003d;

/// `MGMT_SETTING_DISCOVERABLE` and `MGMT_SETTING_ADVERTISING`.
const SETTING_DISCOVERABLE: u32 = 1 << 3;
const SETTING_ADVERTISING: u32 = 1 << 10;

/// The advertising sets of a controller with LE Extended Advertising.
const SETS: u8 = 4;

/// LE features: LL Privacy, and LE Extended Advertising.
const LL_PRIVACY: [u8; 8] = [0x40, 0, 0, 0, 0, 0, 0, 0];
const EXTENDED: [u8; 8] = [0, 0x10, 0, 0, 0, 0, 0, 0];

/// This side's identity key, and that of [`PEER`].
const OWN_IRK: [u8; 16] = [0x5E; 16];
const PEER_IRK: [u8; 16] = [0x3A; 16];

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
                    op::HCI_LE_SET_EXTENDED_ADVERTISING_PARAMETERS
                    | op::HCI_READ_NUMBER_OF_SUPPORTED_IAC
                    | op::HCI_LE_READ_NUMBER_OF_SUPPORTED_ADVERTISING_SETS => 4 + 1,
                    _ => 4,
                },
                if cmd.opcode == op::HCI_LE_READ_NUMBER_OF_SUPPORTED_ADVERTISING_SETS {
                    SETS
                } else {
                    0x11
                },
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
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&(params.len() as u16).to_le_bytes());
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
        self.hears_as(0x00, address);
    }

    /// [`Self::hears`] with the address type `kind`.
    fn hears_as(&self, kind: u8, address: [u8; 6]) {
        let mut params = alloc::vec![0x02, 0x01, 0x00, kind];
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
        if connect(0, peer_socket(), 0x0081, true, false) != BtConnectStatus::Refused(0) {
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
        radio.set(BLOCK_DEVICE, &block)?;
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

/// A call that takes the advertisement of SET_ADVERTISING off the air ends
/// SET_DISCOVERABLE; one that takes an instance off does not (Linux
/// `hci_pause_advertising_sync`). Until it has ended both settings are BUSY.
fn smoke_pump_call_ends_discoverable() -> TestResult {
    for global in [true, false] {
        let result = run_fixture(|| {
            let radio = Obedient::powered([0; 8])?;
            radio.set(SET_CONNECTABLE, &[1])?;
            // On, without a timeout.
            radio.set(SET_DISCOVERABLE, &[1, 0, 0])?;
            // The peer is called whenever it is heard.
            radio.set(ADD_DEVICE, &info_then(PEER, &[0x02]))?;
            if global {
                radio.set(SET_ADVERTISING, &[1])?;
            } else {
                radio.set(ADD_ADVERTISING, &[1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
            }
            let discoverable = || crate::mgmt::current_settings(0) & SETTING_DISCOVERABLE != 0;
            if !discoverable() {
                return Err("SET_DISCOVERABLE did not last until the call");
            }
            radio.hears(PEER);
            if with_core(0, |core| core.central.phase) != Some(CentralPhase::Connecting) {
                return Err("the peer was not called");
            }
            if discoverable() == global {
                return Err("the call did not leave SET_DISCOVERABLE as Linux does");
            }
            if radio.set(SET_ADVERTISING, &[2]).is_ok()
                || radio.set(SET_DISCOVERABLE, &[1, 0, 0]).is_ok()
            {
                return Err("what makes way for a call was changed during it");
            }
            Ok(())
        });
        if !matches!(result, TestResult::Pass) {
            return result;
        }
    }
    TestResult::Pass
}
kernel_test_in!("bluetooth/pump", smoke_pump_call_ends_discoverable);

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

/// Next to a link that leaves no room for an advertisement, SET_CONNECTABLE
/// fails, as it would change that, and SET_DISCOVERABLE does not (Linux
/// `hci_update_connectable_sync`, `hci_update_discoverable_sync`).
fn smoke_pump_settings_next_to_a_link() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::with_states([0; 8], [0; 8])?;
        radio.set(SET_CONNECTABLE, &[1])?;
        radio.set(SET_ADVERTISING, &[1])?;
        radio.links(0x40, 1, PEER);
        let _ = radio.sent();
        // On, without a timeout.
        radio.set(SET_DISCOVERABLE, &[1, 0, 0])?;
        if radio.set(SET_CONNECTABLE, &[0]).is_ok() {
            return Err("SET_CONNECTABLE did not say that it could not change all");
        }
        let advertises = |sent: &[Command]| {
            sent.iter()
                .any(|c| c.opcode == op::HCI_LE_SET_ADVERTISING_ENABLE)
        };
        if advertises(&radio.sent()) {
            return Err("an advertisement was put next to the link");
        }
        radio.unlinks(0x40);
        if !advertises(&radio.sent()) {
            return Err("the advertisement did not go on after the link");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_settings_next_to_a_link);

/// ADD_ADVERTISING next to a link puts the instance on the air at once, or is
/// refused where the controller does not do both (Linux
/// `add_advertising_complete`).
fn smoke_pump_instance_next_to_a_link() -> TestResult {
    // Instance 1, connectable, without a duration, timeout or data.
    let instance = [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for (states, fits) in [(STATES, true), ([0; 8], false)] {
        let result = run_fixture(|| {
            let radio = Obedient::with_states([0; 8], states)?;
            radio.links(0x40, 1, PEER);
            let _ = radio.sent();
            if radio.set(ADD_ADVERTISING, &instance).is_ok() != fits
                || identity::advertised(0).is_some() != fits
            {
                return Err("ADD_ADVERTISING did not go by what the controller does");
            }
            if (steps(&radio.sent()) == ADVERTISES) != fits {
                return Err("the commands for the instance were wrong");
            }
            Ok(())
        });
        if !matches!(result, TestResult::Pass) {
            return result;
        }
    }
    TestResult::Pass
}
kernel_test_in!("bluetooth/pump", smoke_pump_instance_next_to_a_link);

/// SET_ADVERTISING takes the place of an instance, which comes back when it
/// is off again (Linux `set_adv_sync`, `set_advertising_complete`).
fn smoke_pump_set_advertising_comes_first() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        // Whether the last data sent are those of the instance.
        let carries_the_instance = || {
            let sent = radio.sent();
            let data = sent
                .iter()
                .rfind(|c| c.opcode == op::HCI_LE_SET_ADVERTISING_DATA);
            data.map(|c| c.params[..4] == [3, 0x02, 0xFF, 0x55])
        };
        // Instance 1, connectable, with three octets of data.
        let instance = [1, 1, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0x02, 0xFF, 0x55];
        radio.set(ADD_ADVERTISING, &instance)?;
        let first = carries_the_instance();
        radio.set(SET_ADVERTISING, &[2])?;
        let global = carries_the_instance();
        radio.set(ADD_ADVERTISING, &instance)?;
        let recorded = carries_the_instance();
        radio.set(SET_ADVERTISING, &[0])?;
        let back = carries_the_instance();
        if (first, global, recorded, back) != (Some(true), Some(false), None, Some(true)) {
            return Err("the instance and SET_ADVERTISING were not told apart");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_set_advertising_comes_first);

/// Power-on puts SET_ADVERTISING or an instance on the air, and nothing where
/// there are both, until one of them changes (Linux
/// `hci_powered_update_adv_sync`).
fn smoke_pump_power_on_advertises_one_kind() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        let after_power_on = || {
            radio.set(SET_POWERED, &[0])?;
            radio.set(SET_POWERED, &[1])?;
            Ok::<bool, &'static str>(identity::advertised(0).is_some())
        };
        radio.set(SET_ADVERTISING, &[2])?;
        if !after_power_on()? {
            return Err("SET_ADVERTISING was not on the air after power-on");
        }
        // Instance 1, connectable, without a duration, timeout or data.
        radio.set(ADD_ADVERTISING, &[1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
        if after_power_on()? {
            return Err("one of the two was on the air after power-on");
        }
        radio.set(SET_ADVERTISING, &[0])?;
        if identity::advertised(0).is_none() || !after_power_on()? {
            return Err("the instance was not on the air");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_power_on_advertises_one_kind);

/// The reply of mgmt to `opcode`, from the status of a Command Complete on.
fn answer(opcode: u16, params: &[u8]) -> Vec<u8> {
    let mut frame = opcode.to_le_bytes().to_vec();
    frame.extend_from_slice(&[0, 0, params.len() as u8, 0]);
    frame.extend_from_slice(params);
    match crate::mgmt::handle(&frame).first() {
        Some(reply) if reply[0] == 0x01 => reply[8..].to_vec(),
        _ => Vec::new(),
    }
}

/// The instances are on the air by turns, and one with a timeout goes when
/// that is used up (Linux `adv_timeout_expire`,
/// `hci_schedule_adv_instance_sync`).
fn smoke_pump_instances_take_turns() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        // The last octet of the data that were sent, if any were.
        let on_air = || {
            let sent = radio.sent();
            let data = sent
                .iter()
                .rfind(|c| c.opcode == op::HCI_LE_SET_ADVERTISING_DATA);
            data.map(|c| c.params[3])
        };
        // Whether, with the turn over, the instance `id` is the next one.
        let next_is = |id: u8| {
            crate::mgmt::instances::__test_expire_turn(0);
            radio.settle();
            on_air() == Some(id) && identity::advertised(0).is_some()
        };
        let count = || answer(READ_ADV_FEATURES, &[]).get(8).copied();
        let _ = radio.sent();
        for (id, timeout) in [(1, 0), (2, 0), (3, 1)] {
            // Connectable, without a duration, with three octets of data.
            let instance = [id, 1, 0, 0, 0, 0, 0, timeout, 0, 3, 0, 0x02, 0xFF, id];
            radio.set(ADD_ADVERTISING, &instance)?;
            if on_air() != (id == 1).then_some(1) {
                return Err("a new instance did not wait for its turn");
            }
        }
        if !next_is(3) || !next_is(2) || !next_is(1) {
            return Err("the instances did not take turns");
        }
        if count() != Some(2) || !next_is(2) {
            return Err("the instance whose time was up is still there");
        }
        radio.set(SET_ADVERTISING, &[2])?;
        let _ = radio.sent();
        crate::mgmt::instances::__test_expire_turn(0);
        radio.settle();
        if !radio.sent().is_empty() {
            return Err("an instance had a turn with SET_ADVERTISING on");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_instances_take_turns);

/// ADD_EXT_ADV_PARAMS makes an instance, which ADD_EXT_ADV_DATA puts on the
/// air with its interval and data (Linux `add_ext_adv_params`,
/// `add_ext_adv_data`).
fn smoke_pump_instance_by_params_and_data() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        let _ = radio.sent();
        // Connectable, and an interval of its own: 0x00A0 to 0x00B0.
        let params = [
            1, 0x01, 0x40, 0, 0, 0, 0, 0, 0, 0xA0, 0, 0, 0, 0xB0, 0, 0, 0, 0,
        ];
        if answer(ADD_EXT_ADV_PARAMS, &params) != [0, 1, 0x7F, 31, 31] {
            return Err("the parameters of an instance were not taken");
        }
        if !radio.sent().is_empty() {
            return Err("an instance without data was put on the air");
        }
        let data = [1, 3, 3, 0x02, 0xFF, 0x55, 0x02, 0xFF, 0x66];
        radio.set(ADD_EXT_ADV_DATA, &data)?;
        let sent = radio.sent();
        if steps(&sent) != ADVERTISES
            || sent[0].params[..5] != [0xA0, 0x00, 0xB0, 0x00, 0x00]
            || sent[1].params[..4] != [3, 0x02, 0xFF, 0x55]
            || sent[2].params[..4] != [3, 0x02, 0xFF, 0x66]
        {
            return Err("the instance was not put on the air as given");
        }
        // Data for an instance that is not there.
        if radio.set(ADD_EXT_ADV_DATA, &[2, 0, 0]).is_ok() {
            return Err("data without an instance were taken");
        }
        // A record that is cut off: the instance goes.
        if radio.set(ADD_EXT_ADV_DATA, &[1, 2, 0, 0x02, 0xFF]).is_ok()
            || answer(READ_ADV_FEATURES, &[]).get(8) != Some(&0)
        {
            return Err("an instance with bad data stayed");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_instance_by_params_and_data);

/// The ADVERTISING setting is that of SET_ADVERTISING alone, whether an
/// instance is on the air or not (Linux `get_current_settings`).
fn smoke_pump_advertising_setting_is_for_set_advertising() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        let is_set = || crate::mgmt::current_settings(0) & SETTING_ADVERTISING != 0;
        // Instance 1, connectable, without a duration, timeout or data.
        radio.set(ADD_ADVERTISING, &[1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
        if is_set() || identity::advertised(0).is_none() {
            return Err("an instance has set ADVERTISING, or is not on the air");
        }
        radio.set(SET_ADVERTISING, &[2])?;
        if !is_set() {
            return Err("SET_ADVERTISING has not set ADVERTISING");
        }
        radio.set(SET_ADVERTISING, &[0])?;
        if is_set() || identity::advertised(0).is_none() {
            return Err("ADVERTISING stayed set, or the instance did not come back");
        }
        Ok(())
    })
}
kernel_test_in!(
    "bluetooth/pump",
    smoke_pump_advertising_setting_is_for_set_advertising
);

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

/// With SET_ADVERTISING on one LE link is made at a time, and none to a peer
/// that has one: another connect is told so at once (Linux `hci_connect_le`).
fn smoke_pump_second_le_connect_is_busy() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        radio.set(SET_CONNECTABLE, &[1])?;
        radio.set(SET_ADVERTISING, &[1])?;
        let mut other = [1u8; 7];
        other[1..].copy_from_slice(&OTHER);
        let first = || connect(0, peer_socket(), 0x0080, true, false);
        let same_peer = || connect(0, peer_socket(), 0x0081, true, false);
        let other_peer = || connect(0, other, 0x0080, true, false);
        if first() != BtConnectStatus::Pending {
            return Err("the connect does not wait for the peer");
        }
        // Before and after the controller has carried out the commands.
        for _ in 0..2 {
            if other_peer() != BtConnectStatus::Occupied
                || same_peer() != BtConnectStatus::Occupied
                || first() != BtConnectStatus::Pending
            {
                return Err("a second connect was not told that there is a first one");
            }
            radio.settle();
        }
        radio.links(0x40, 1, PEER);
        if same_peer() != BtConnectStatus::Occupied {
            return Err("a connect to a peer with a link was not refused");
        }
        if other_peer() != BtConnectStatus::Pending {
            return Err("another peer was not asked to connect after the link was up");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_second_le_connect_is_busy);

/// Turn on privacy with [`OWN_IRK`], and know [`PEER_IRK`].
fn know_the_keys() {
    test_entropy::install_stream(0x0123_4567_89AB_CDEF);
    crate::mgmt::__test_set_privacy(0, Some(OWN_IRK));
    let mut peer = [0u8; 7];
    peer[1..].copy_from_slice(&PEER);
    identity::add(
        0,
        Irk {
            identity: peer,
            key: PEER_IRK,
            rpa: [0; 6],
        },
    );
}

/// The mgmt addr_info of the public LE address `address`, and `rest`.
fn info_then(address: [u8; 6], rest: &[u8]) -> Vec<u8> {
    let mut params = address.to_vec();
    params.push(0x01);
    params.extend_from_slice(rest);
    params
}

/// A controller that resolves private addresses gets the peers that
/// SET_DEVICE_FLAGS says so of, in their privacy mode, before the scan for
/// them. They go when others take their place, and nothing is resolved while
/// the list changes.
fn smoke_pump_resolving_list_follows_the_peers() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(LL_PRIVACY)?;
        know_the_keys();
        // Address resolution and device privacy.
        radio.set(SET_DEVICE_FLAGS, &info_then(PEER, &[0x06, 0, 0, 0]))?;
        let _ = radio.sent();
        let lists = || -> Vec<(u16, Vec<u8>)> {
            let sent = radio.sent().into_iter();
            let changes = sent.filter(|c| {
                matches!(
                    c.opcode,
                    op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST
                        | op::HCI_LE_REMOVE_DEVICE_FROM_FILTER_ACCEPT_LIST
                        | op::HCI_LE_ADD_DEVICE_TO_RESOLVING_LIST
                        | op::HCI_LE_REMOVE_DEVICE_FROM_RESOLVING_LIST
                        | op::HCI_LE_SET_PRIVACY_MODE
                        | op::HCI_LE_SET_ADDRESS_RESOLUTION_ENABLE
                )
            });
            changes.map(|c| (c.opcode, c.params)).collect()
        };
        let named = |address: [u8; 6], rest: &[u8]| {
            let mut params = alloc::vec![0x00];
            params.extend_from_slice(&address);
            params.extend_from_slice(rest);
            params
        };
        radio.set(ADD_DEVICE, &info_then(PEER, &[0x02]))?;
        let mut keys = PEER_IRK.to_vec();
        keys.extend_from_slice(&OWN_IRK);
        let listed = [
            (op::HCI_LE_ADD_DEVICE_TO_RESOLVING_LIST, named(PEER, &keys)),
            (op::HCI_LE_SET_PRIVACY_MODE, named(PEER, &[0x01])),
            (
                op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST,
                named(PEER, &[]),
            ),
            (op::HCI_LE_SET_ADDRESS_RESOLUTION_ENABLE, alloc::vec![1]),
        ];
        if lists() != listed {
            return Err("the peer did not get into the lists with its key");
        }
        radio.set(REMOVE_DEVICE, &info_then(PEER, &[]))?;
        radio.set(ADD_DEVICE, &info_then(OTHER, &[0x02]))?;
        let replaced = [
            (op::HCI_LE_SET_ADDRESS_RESOLUTION_ENABLE, alloc::vec![0]),
            (
                op::HCI_LE_REMOVE_DEVICE_FROM_RESOLVING_LIST,
                named(PEER, &[]),
            ),
            (
                op::HCI_LE_REMOVE_DEVICE_FROM_FILTER_ACCEPT_LIST,
                named(PEER, &[]),
            ),
            (
                op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST,
                named(OTHER, &[]),
            ),
            (op::HCI_LE_SET_ADDRESS_RESOLUTION_ENABLE, alloc::vec![1]),
        ];
        if lists() != replaced {
            return Err("the peer did not leave the lists for another");
        }
        Ok(())
    })
}
kernel_test_in!(
    "bluetooth/pump",
    smoke_pump_resolving_list_follows_the_peers
);

/// With privacy, a controller that resolves addresses makes this side's own
/// (Own_Address_Type 0x03) for advertisements, scans and calls.
fn smoke_pump_controller_makes_the_own_address() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(LL_PRIVACY)?;
        know_the_keys();
        let _ = radio.sent();
        // The octet `at` of the last command `opcode`.
        let own_type = |opcode: u16, at: usize| {
            let sent = radio.sent();
            let last = sent.iter().rfind(|c| c.opcode == opcode);
            last.and_then(|c| c.params.get(at).copied())
        };
        radio.set(SET_CONNECTABLE, &[1])?;
        radio.set(SET_ADVERTISING, &[1])?;
        if own_type(op::HCI_LE_SET_ADVERTISING_PARAMETERS, 5) != Some(0x03) {
            return Err("an advertisement does not have the controller make the address");
        }
        radio.set(SET_ADVERTISING, &[0])?;
        radio.set(ADD_DEVICE, &info_then(PEER, &[0x02]))?;
        if own_type(op::HCI_LE_SET_SCAN_PARAMETERS, 5) != Some(0x03) {
            return Err("a scan does not have the controller make the address");
        }
        // Heard at an address that the controller has resolved.
        radio.hears_as(0x02, PEER);
        if own_type(op::HCI_LE_CREATE_CONNECTION, 12) != Some(0x03) {
            return Err("a call does not have the controller make the address");
        }
        Ok(())
    })
}
kernel_test_in!(
    "bluetooth/pump",
    smoke_pump_controller_makes_the_own_address
);

/// A controller with LE Extended Advertising is driven with the extended scan
/// and connect commands, and the call goes out on the PHYs that the peer was
/// heard on.
fn smoke_pump_extended_scan_and_connect() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered(EXTENDED)?;
        let _ = radio.sent();
        if connect(0, peer_socket(), 0x0080, true, false) != BtConnectStatus::Pending {
            return Err("the connect does not wait for the peer");
        }
        radio.settle();
        let sent = radio.sent();
        let has = |opcode: u16, params: &[u8]| {
            sent.iter()
                .any(|c| c.opcode == opcode && c.params == params)
        };
        // Public, accept list, LE 1M: passive, 60 ms of 60 ms.
        let scans = has(
            op::HCI_LE_SET_EXTENDED_SCAN_PARAMETERS,
            &[0x00, 0x01, 0x01, 0x00, 0x60, 0x00, 0x60, 0x00],
        ) && has(op::HCI_LE_SET_EXTENDED_SCAN_ENABLE, &[1, 1, 0, 0, 0, 0]);
        let legacy = [op::HCI_LE_SET_SCAN_PARAMETERS, op::HCI_LE_SET_SCAN_ENABLE];
        if !scans || sent.iter().any(|c| legacy.contains(&c.opcode)) {
            return Err("the scan did not use the extended commands");
        }
        // One extended report: connectable, a public address, on LE 1M and
        // then LE 2M, no set, TX power, RSSI, periodic interval, direct
        // address or data.
        let mut report = alloc::vec![0x0D, 0x01, 0x01, 0x00, 0x00];
        report.extend_from_slice(&PEER);
        report.extend_from_slice(&[0x01, 0x02, 0xFF, 0x7F, 0xC4, 0x00, 0x00, 0x00]);
        report.extend_from_slice(&[0; 7]);
        radio.event(EventCode::LeMeta, &report);
        // No accept list, own address public, the peer, both PHYs, and the
        // same timing for each.
        let mut call = alloc::vec![0x00, 0x00, 0x00];
        call.extend_from_slice(&PEER);
        call.push(0x03);
        let timing = [
            0x60, 0, 0x60, 0, 0x18, 0, 0x28, 0, 0, 0, 0x2A, 0, 0, 0, 0, 0,
        ];
        call.extend_from_slice(&timing);
        call.extend_from_slice(&timing);
        let last = radio.sent().pop();
        if last.map(|c| (c.opcode, c.params)) != Some((op::HCI_LE_EXTENDED_CREATE_CONNECTION, call))
        {
            return Err("the call did not go out on the PHYs of the peer");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_extended_scan_and_connect);

/// Without advertising sets a change reaches the air at once during a discovery
/// as well, under the random address that there is: the controller takes no
/// other while it scans (Linux `hci_update_connectable_sync`,
/// `hci_update_discoverable_sync`, `hci_update_random_address_sync`).
fn smoke_pump_settings_change_during_a_discovery() -> TestResult {
    // Advertising_Type and Own_Address_Type of the advertisement that has
    // begun in `sent`, unless another address was given for it.
    let begun = |sent: &[Command]| {
        let moved = sent
            .iter()
            .any(|c| c.opcode == op::HCI_LE_SET_RANDOM_ADDRESS);
        let on = steps(sent).last() == Some(&(op::HCI_LE_SET_ADVERTISING_ENABLE, Some(1)));
        let set = sent
            .iter()
            .rfind(|c| on && !moved && c.opcode == op::HCI_LE_SET_ADVERTISING_PARAMETERS)?;
        Some((*set.params.get(4)?, *set.params.get(5)?))
    };
    let result = run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        radio.set(SET_ADVERTISING, &[1])?;
        radio.set(START_DISCOVERY, &[0x06])?;
        let _ = radio.sent();
        // ADV_IND under the public address, and ADV_SCAN_IND under a random
        // one.
        for (on, wanted) in [(1, (0x00, 0x00)), (0, (0x02, 0x01))] {
            radio.set(SET_CONNECTABLE, &[on])?;
            if begun(&radio.sent()) != Some(wanted) {
                return Err("SET_CONNECTABLE did not reach the air during the discovery");
            }
        }
        let mut name = alloc::vec![0u8; 260];
        name[0] = b'n';
        radio.set(SET_LOCAL_NAME, &name)?;
        let told = [
            (op::HCI_WRITE_LOCAL_NAME, None),
            (op::HCI_LE_SET_SCAN_RESPONSE_DATA, None),
        ];
        if steps(&radio.sent()) != told {
            return Err("a new name did not reach the air during the discovery");
        }
        Ok(())
    });
    if !matches!(result, TestResult::Pass) {
        return result;
    }
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        radio.set(SET_POWERED, &[0])?;
        test_entropy::install_stream(0x0123_4567_89AB_CDEF);
        // Limited privacy.
        let mut privacy = alloc::vec![0x02];
        privacy.extend_from_slice(&OWN_IRK);
        radio.set(SET_PRIVACY, &privacy)?;
        radio.set(SET_POWERED, &[1])?;
        radio.set(SET_CONNECTABLE, &[1])?;
        radio.set(SET_BONDABLE, &[1])?;
        radio.set(SET_ADVERTISING, &[1])?;
        radio.set(START_DISCOVERY, &[0x06])?;
        let _ = radio.sent();
        radio.set(SET_DISCOVERABLE, &[1, 0, 0])?;
        if begun(&radio.sent()) != Some((0x00, 0x00)) {
            return Err("SET_DISCOVERABLE did not show the identity during the discovery");
        }
        radio.set(SET_BONDABLE, &[0])?;
        if begun(&radio.sent()) != Some((0x00, 0x01)) {
            return Err("SET_BONDABLE did not hide the identity during the discovery");
        }
        Ok(())
    })
}
kernel_test_in!(
    "bluetooth/pump",
    smoke_pump_settings_change_during_a_discovery
);

/// The LE scan of a discovery ends when its time is over: the interleaved
/// one goes on with an inquiry of half the length, and the one for LE is
/// done.
fn smoke_pump_discovery_goes_from_scan_to_inquiry() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        // LE, then BR/EDR and LE.
        for (kind, inquires) in [(0x06, false), (0x07, true)] {
            radio.set(START_DISCOVERY, &[kind])?;
            let _ = radio.sent();
            if with_core(0, |core| core.discovery.__test_expire()) != Some(true) {
                return Err("the scan of the discovery has no time limit");
            }
            radio.settle();
            let sent = radio.sent();
            let stopped = sent
                .iter()
                .any(|c| c.opcode == op::HCI_LE_SET_SCAN_ENABLE && c.params.first() == Some(&0));
            // The general access code, 4 times 1.28 s, any number of answers.
            let inquiry = sent.last().is_some_and(|c| {
                c.opcode == op::HCI_INQUIRY && c.params == [0x33, 0x8B, 0x9E, 0x04, 0x00]
            });
            let goes_on = with_core(0, |core| core.discovery.is_on());
            if !stopped || inquiry != inquires || goes_on != Some(inquires) {
                return Err("the scan did not end, or with the wrong thing after it");
            }
        }
        radio.event(EventCode::InquiryComplete, &[0x00]);
        if with_core(0, |core| core.discovery.is_on()) != Some(false) {
            return Err("the discovery did not end with the inquiry");
        }
        Ok(())
    })
}
kernel_test_in!(
    "bluetooth/pump",
    smoke_pump_discovery_goes_from_scan_to_inquiry
);

/// A BR/EDR connect while a discovery inquires cancels the inquiry, and the
/// page goes out when that is done: no Inquiry Complete follows (§7.1.2). The
/// discovery is over. A page that a reset leaves without an end keeps no
/// other one back. A connect right after STOP_DISCOVERY waits for that too.
fn smoke_pump_page_ends_the_discovery() -> TestResult {
    run_fixture(|| {
        let radio = Obedient::powered([0; 8])?;
        // BR/EDR alone.
        radio.set(START_DISCOVERY, &[0x01])?;
        let _ = radio.sent();
        if classic_connect(0, PEER).is_err() {
            return Err("the connect was refused");
        }
        radio.settle();
        let sent: Vec<u16> = radio.sent().iter().map(|c| c.opcode).collect();
        if sent != [op::HCI_INQUIRY_CANCEL, op::HCI_CREATE_CONNECTION] {
            return Err("the page did not go out when the inquiry was cancelled");
        }
        if with_core(0, |core| core.discovery.is_on()) != Some(false) {
            return Err("the discovery went on without its inquiry");
        }
        radio.set(SET_POWERED, &[0])?;
        radio.set(SET_POWERED, &[1])?;
        if classic_phase(0) != Some(ClassicPhase::Idle) {
            return Err("a page from before the reset is still waited for");
        }
        // The end of a link is not that of an inquiry next to it.
        let _ = with_core(0, |core| core.classic.note_connection_complete(0x00, 0x42));
        radio.set(START_DISCOVERY, &[0x01])?;
        let _ = with_core(0, |core| core.classic.note_disconnected());
        radio.event(EventCode::InquiryComplete, &[0x00]);
        if with_core(0, |core| core.discovery.is_on()) != Some(false) {
            return Err("a link that ended took the end of the inquiry with it");
        }
        radio.set(START_DISCOVERY, &[0x01])?;
        let _ = radio.sent();
        let stop = with_core(0, |core| core.discovery_stop());
        let pages = classic_connect(0, PEER);
        radio.settle();
        let last = radio.sent().pop().map(|c| c.opcode);
        if stop != Some(Ok(())) || pages.is_err() || last != Some(op::HCI_CREATE_CONNECTION) {
            return Err("a connect was refused while an inquiry was being cancelled");
        }
        Ok(())
    })
}
kernel_test_in!("bluetooth/pump", smoke_pump_page_ends_the_discovery);

/// SET_DISCOVERABLE in the limited mode, and in general.
const LIMITED: u8 = 2;
const GENERAL: u8 = 1;

/// What the mgmt sockets were told in the test below.
static TOLD: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn note_told(event: &[u8], _audience: narf_filesystem::bluetooth::MgmtAudience) {
    TOLD.lock().push(event.to_vec());
}

/// In the limited mode the inquiry access codes, the class and the Flags say
/// so, until the time is over: then the controller answers no inquiry any more
/// and the mgmt sockets are told. Another time for the same mode is no change.
/// In general there may be no end to it (Linux `set_discoverable`,
/// `discov_off`).
fn smoke_pump_discoverable_for_a_time() -> TestResult {
    let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(note_told);
    let mut result = TestResult::Pass;
    for features in [[0; 8], EXTENDED] {
        result = run_fixture(|| discoverable_for_a_time(features));
        if !matches!(result, TestResult::Pass) {
            break;
        }
    }
    if let Some(previous) = previous {
        narf_filesystem::bluetooth::install_mgmt_event_sink(previous);
    }
    TOLD.lock().clear();
    result
}
kernel_test_in!("bluetooth/pump", smoke_pump_discoverable_for_a_time);

/// A socket takes a controller that is off for itself: it is on for that
/// socket, which gets its packets in place of this side's stack, and has gone
/// for mgmt until the socket is closed (Linux `hci_sock_bind`,
/// `hci_sock_release`).
fn smoke_pump_user_channel_takes_the_controller() -> TestResult {
    let previous = narf_filesystem::bluetooth::install_mgmt_event_sink(note_told);
    let result = run_fixture(user_channel_takes_the_controller);
    if let Some(previous) = previous {
        narf_filesystem::bluetooth::install_mgmt_event_sink(previous);
    }
    TOLD.lock().clear();
    result
}
kernel_test_in!(
    "bluetooth/pump",
    smoke_pump_user_channel_takes_the_controller
);

fn user_channel_takes_the_controller() -> Result<(), &'static str> {
    use crate::user_channel::switch;
    use narf_filesystem::bluetooth::MgmtSocket;
    use narf_lib::errno::{EBUSY, ENODEV};
    const SOCKET: MgmtSocket = MgmtSocket(7);
    const OTHER: MgmtSocket = MgmtSocket(8);
    // MGMT_EV_INDEX_ADDED and MGMT_EV_INDEX_REMOVED.
    const ADDED: u8 = 0x04;
    const REMOVED: u8 = 0x05;
    let radio = Obedient::powered([0; 8])?;
    // READ_INDEX_LIST: how many controllers there are.
    let listed = || {
        let replies = crate::mgmt::handle(&[0x03, 0, 0xFF, 0xFF, 0, 0]);
        replies.first().and_then(|r| r.get(9).copied())
    };
    let events = || -> Vec<u8> {
        let told = core::mem::take(&mut *TOLD.lock());
        told.iter().filter_map(|e| e.first().copied()).collect()
    };
    let up = || crate::hci_sock::dev_info(0).and_then(|i| i.get(16).copied()) == Some(1);
    if switch(1, SOCKET, true) != Err(ENODEV) || switch(0, SOCKET, true) != Err(EBUSY) {
        return Err("a controller that is not there, or on, was taken");
    }
    if listed() != Some(1) {
        return Err("a refused socket has kept the controller");
    }
    radio.set(SET_POWERED, &[0])?;
    let _ = events();
    if switch(0, SOCKET, true).is_err() || events() != [REMOVED] || listed() != Some(0) || !up() {
        return Err("the controller was not taken");
    }
    // READ_INFO: Command Status, Invalid Index.
    let info = crate::mgmt::handle(&[0x04, 0, 0, 0, 0, 0]);
    let status = info.first().map(|r| (r[0], r.get(8).copied()));
    if status != Some((0x02, Some(0x11))) || switch(0, OTHER, true) != Err(EBUSY) {
        return Err("mgmt or another socket was let to the controller");
    }

    // A link is for the socket alone.
    while crate::hci_sock::drain_event(0).is_some() {}
    let _ = radio.sent();
    radio.links(0x40, 1, PEER);
    let known = with_core(0, |core| core.connection(0x40).is_some());
    if known != Some(false) || !radio.sent().is_empty() {
        return Err("this side's stack went on with the controller");
    }
    let packet = crate::hci_sock::drain_event(0).unwrap_or_default();
    // An event, LE Meta, LE Connection Complete.
    if packet.first() != Some(&0x04) || packet.get(1) != Some(&0x3E) || packet.get(3) != Some(&1) {
        return Err("the socket did not get the packet of the controller");
    }

    let _ = switch(0, OTHER, false);
    if !events().is_empty() || listed() != Some(0) {
        return Err("another socket has given the controller back");
    }
    let _ = switch(0, SOCKET, false);
    if events() != [ADDED] || listed() != Some(1) || up() || !crate::pm::is_parked(0) {
        return Err("the controller was not given back, and off");
    }
    if switch(0, OTHER, true).is_err() {
        return Err("another socket could not take the controller after that");
    }
    Ok(())
}

fn discoverable_for_a_time(features: [u8; 8]) -> Result<(), &'static str> {
    let radio = Obedient::powered(features)?;
    let discoverable = || crate::mgmt::current_settings(0) & SETTING_DISCOVERABLE != 0;
    // The parameters of the last command `opcode` in `sent`.
    let last = |sent: &[Command], opcode: u16| {
        let found = sent.iter().rfind(|c| c.opcode == opcode);
        found.map(|c| c.params.clone())
    };
    // The Flags in the last advertising data. Their structure comes first.
    let flags = |sent: &[Command]| {
        let (opcode, at) = if features == EXTENDED {
            (op::HCI_LE_SET_EXTENDED_ADVERTISING_DATA, 4)
        } else {
            (op::HCI_LE_SET_ADVERTISING_DATA, 1)
        };
        let data = last(sent, opcode)?;
        match data.get(at..at + 3)? {
            [2, 1, flags] => Some(*flags),
            _ => Some(0),
        }
    };
    radio.set(SET_CONNECTABLE, &[1])?;
    radio.set(SET_ADVERTISING, &[1])?;
    if radio.set(SET_DISCOVERABLE, &[LIMITED, 0, 0]).is_ok()
        || radio.set(SET_DISCOVERABLE, &[0, 60, 0]).is_ok()
        || discoverable()
    {
        return Err("the limited mode needs a time, and off takes none");
    }
    let _ = radio.sent();
    radio.set(SET_DISCOVERABLE, &[LIMITED, 60, 0])?;
    let sent = radio.sent();
    let codes = alloc::vec![2, 0x00, 0x8B, 0x9E, 0x33, 0x8B, 0x9E];
    if last(&sent, op::HCI_WRITE_CURRENT_IAC_LAP) != Some(codes)
        || last(&sent, op::HCI_WRITE_SCAN_ENABLE) != Some(alloc::vec![3])
        || last(&sent, op::HCI_WRITE_CLASS_OF_DEVICE) != Some(alloc::vec![0, 0x20, 0])
        || flags(&sent) != Some(0x01)
    {
        return Err("the controller was not told of the limited mode");
    }
    radio.set(SET_DISCOVERABLE, &[LIMITED, 30, 0])?;
    if !radio.sent().is_empty() || !discoverable() {
        return Err("another time was more than that");
    }
    TOLD.lock().clear();
    crate::mgmt::discoverable::__test_expire(0);
    radio.settle();
    let sent = radio.sent();
    if discoverable()
        || last(&sent, op::HCI_WRITE_SCAN_ENABLE) != Some(alloc::vec![2])
        || last(&sent, op::HCI_WRITE_CLASS_OF_DEVICE) != Some(alloc::vec![0; 3])
        || flags(&sent) != Some(0)
    {
        return Err("the controller went on when the time was over");
    }
    let settings = crate::mgmt::current_settings(0);
    if !TOLD
        .lock()
        .contains(&crate::mgmt::new_settings(0, settings))
    {
        return Err("userspace was not told that the time was over");
    }
    // The Flags change during a discovery as well.
    radio.set(START_DISCOVERY, &[0x06])?;
    let _ = radio.sent();
    radio.set(SET_DISCOVERABLE, &[GENERAL, 0, 0])?;
    let sent = radio.sent();
    if last(&sent, op::HCI_WRITE_CURRENT_IAC_LAP) != Some(alloc::vec![1, 0x33, 0x8B, 0x9E])
        || last(&sent, op::HCI_WRITE_CLASS_OF_DEVICE).is_some()
        || flags(&sent) != Some(0x02)
        || crate::mgmt::discoverable::next_timeout(0).is_some()
    {
        return Err("the general mode without a time was not that");
    }
    // One with a time does not outlast a power-off, and has none while off.
    radio.set(SET_DISCOVERABLE, &[GENERAL, 60, 0])?;
    radio.set(SET_POWERED, &[0])?;
    if discoverable() || radio.set(SET_DISCOVERABLE, &[GENERAL, 60, 0]).is_ok() {
        return Err("a time went on, or began, while the controller was off");
    }
    Ok(())
}
