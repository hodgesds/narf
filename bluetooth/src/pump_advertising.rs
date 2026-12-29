// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What userspace advertises goes on after the links and calls that it had to
//! make way for, and a socket has its peer connect with a directed
//! advertisement (Linux v7.4 `hci_enable_advertising`,
//! `hci_pause_advertising_sync`, `hci_le_directed_advertising_sync`).
//!
//! Each command goes out when the controller has answered the one before.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use narf_time::Deadline;

use super::{le_address, PumpCore, PUMPS};
use crate::gap::CentralPhase;
use crate::identity;
use crate::mgmt::advertise::{self, OnAir, Plan};
use crate::mgmt::instances;
use crate::opcode as op;

/// Interval of a directed advertisement (Linux
/// `hci_le_directed_advertising_sync`).
const DIRECTED_INTERVAL: (u16, u16) = (0x0020, 0x0020);

/// How long the peer has to answer one (Linux `L2CAP_CONN_TIMEOUT`, the send
/// timeout of a socket).
const DIRECTED_TIMEOUT_MS: u64 = 40_000;

/// The advertisement of one controller.
#[derive(Debug, Default)]
pub(super) struct Advertising {
    /// It is to be put on the air as userspace has it.
    due: bool,
    /// It was taken off for a call, and goes on when that has ended.
    paused: bool,
    /// Commands to be sent, and the one that is waited for.
    queue: VecDeque<(u16, Vec<u8>)>,
    awaiting: Option<(u16, Vec<u8>)>,
    /// The address that the commands are for.
    own: Option<[u8; 7]>,
    /// The peer that a directed advertisement asks to connect, and when that
    /// is given up.
    directed: Option<([u8; 7], Deadline)>,
    /// That advertisement is to be put on the air.
    asking: bool,
    /// Links to blocked peers that are being ended.
    refused: Vec<u16>,
}

impl Advertising {
    /// Whether the controller is being told of an advertisement.
    pub(super) fn is_busy(&self) -> bool {
        self.awaiting.is_some() || !self.queue.is_empty()
    }

    /// Whether some peer is asked to connect.
    pub(super) fn is_directed(&self) -> bool {
        self.directed.is_some()
    }

    /// Whether `peer` is asked to connect.
    pub(super) fn asks(&self, peer: &[u8; 7]) -> bool {
        self.directed.as_ref().is_some_and(|(p, _)| p == peer)
    }

    /// When [`PumpCore::run_directed_timeout`] has something to do.
    pub(super) fn next_timeout(&self) -> Option<Deadline> {
        self.directed.as_ref().map(|(_, until)| *until)
    }

    /// Test-only: the time of a directed advertisement is up.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn __test_expire(&mut self) {
        if let Some((_, until)) = self.directed.as_mut() {
            *until = Deadline::after_ms(0);
        }
    }

    /// A link that nobody asked for ended an advertisement, and is ended.
    pub(super) fn refuse(&mut self, handle: u16) {
        if !self.refused.contains(&handle) {
            self.refused.push(handle);
        }
    }
}

/// See [`PumpCore::on_air`]. Nothing for a controller without a pump.
pub(crate) fn on_air(index: usize) -> OnAir {
    let pumps = PUMPS.lock();
    let slot = pumps.iter().find(|s| s.index == index);
    slot.and_then(|s| s.core.as_ref())
        .map(PumpCore::on_air)
        .unwrap_or_default()
}

impl PumpCore {
    /// What the controller does with LE beside advertising.
    fn on_air(&self) -> OnAir {
        let mut links = self.connections.iter().filter(|c| c.le);
        OnAir {
            peripheral: links.clone().any(|c| !self.central.is_link(c.handle)),
            central: links.any(|c| self.central.is_link(c.handle)),
            busy: matches!(
                self.central.phase,
                CentralPhase::Connecting | CentralPhase::Scanning
            ),
        }
    }

    /// Whether a link to a new peer may be made next to those there are
    /// (Linux `check_pending_le_conn`): one that this side is the peripheral
    /// of leaves no room for it with most controllers.
    pub(super) fn may_call(&self) -> bool {
        !self.on_air().peripheral || self.info.le_states[3] & 0x10 != 0
    }

    /// The LE link `handle` has ended. An advertisement that the peer has
    /// connected to goes on (Linux `hci_disconn_complete_evt`). To be asked
    /// before the link is forgotten.
    pub(super) fn note_advertised_link_ended(&mut self, handle: u16) {
        let refused = self.advertising.refused.iter().position(|h| *h == handle);
        if let Some(pos) = refused {
            self.advertising.refused.remove(pos);
            self.advertising.due = true;
        }
        let ended = self.connections.iter().find(|c| c.handle == handle && c.le);
        if let Some(conn) = ended.filter(|_| !self.central.is_link(handle)) {
            instances::go_on_with(self.index as u16, conn.adv_instance);
            self.advertising.due = true;
        }
    }

    /// Take the advertisement off the air while this side calls a peer (Linux
    /// `hci_pause_advertising_sync`).
    pub(super) fn pause_advertising(&mut self) {
        if !self.advertising.paused && identity::advertised(self.index as u16).is_some() {
            advertise::pausing(self.index as u16);
        }
        self.advertising.paused |= self.stop_advertising();
        instances::pause_turns(self.index as u16);
    }

    /// When the turn of an instance ends, if one is on the air.
    pub(super) fn next_turn_end(&self) -> Option<Deadline> {
        let index = self.index as u16;
        let turns = advertise::wanted(index)
            && !advertise::calls_by_advertising(index)
            && !self.advertising.is_busy()
            && !self.advertising.is_directed();
        instances::next_turn(index).filter(|_| turns)
    }

    /// Have the next instance take its turn, or take the last one off the air
    /// when its time is used up (Linux `adv_timeout_expire`).
    pub(super) fn run_turns(&mut self) {
        let over = self.next_turn_end().is_some_and(|at| at.expired());
        if !over {
            return;
        }
        // The same one goes on, unless a peer has connected to it.
        let changes = instances::end_turn(self.index as u16);
        if changes || identity::advertised(self.index as u16).is_none() {
            self.advertising.due = true;
            self.background_service();
        }
    }

    /// Take whatever is advertised, or about to be, off the air. False when
    /// that is nothing.
    fn stop_advertising(&mut self) -> bool {
        let index = self.index as u16;
        if !self.advertising.is_busy() && identity::advertised(index).is_none() {
            return false;
        }
        self.advertising.queue.clear();
        self.advertising.awaiting = None;
        let _ = self.send_command(op::HCI_LE_SET_ADVERTISING_ENABLE, &[0x00]);
        identity::set_advertised(index, None);
        true
    }

    /// The call has ended, well or not (Linux
    /// `hci_resume_advertising_sync`).
    pub(super) fn resume_advertising(&mut self) {
        self.advertising.due |= core::mem::take(&mut self.advertising.paused);
    }

    /// Whether an LE link is being made, in either role (Linux
    /// `hci_lookup_le_connect`).
    pub(super) fn makes_le_link(&self) -> bool {
        self.advertising.is_directed()
            || self.pending_connect.is_some()
            || self.central.phase == CentralPhase::Connecting
    }

    /// Put the advertisement on the air again, or a directed one, if it is
    /// time for that. Run with the passive scan, whose commands it does not
    /// mix with.
    pub(super) fn run_advertising(&mut self) {
        let index = self.index as u16;
        if self.advertising.is_busy() {
            return;
        }
        if core::mem::take(&mut self.advertising.asking) {
            self.advertise_to_peer();
            return;
        }
        if !self.advertising.due || self.advertising.is_directed() {
            return;
        }
        self.advertising.due = false;
        if !advertise::wanted(index) {
            self.stop_advertising();
            return;
        }
        let public = self.info.bd_addr;
        let random = || identity::non_resolvable(&public).ok_or(crate::mgmt::STATUS_FAILED);
        let settings = crate::mgmt::current_settings(index);
        // What the controller does not do next to its links is left out.
        if let Ok(plan) = advertise::plan(index, settings, self.on_air(), random) {
            self.advertising.queue = plan.commands.into();
            self.advertising.own = plan.own;
            self.next_advertising_step();
        }
    }

    fn next_advertising_step(&mut self) {
        let Some((opcode, params)) = self.advertising.queue.pop_front() else {
            return;
        };
        if self.send_command(opcode, &params).is_ok() {
            self.advertising.awaiting = Some((opcode, params));
        } else {
            self.advertising.queue.clear();
        }
    }

    /// The controller has carried out, or refused, a command.
    pub(super) fn on_advertising_command_done(&mut self, opcode: u16, status: u8) {
        let advertising = &mut self.advertising;
        let Some((_, params)) = advertising.awaiting.take_if(|(o, _)| *o == opcode) else {
            return;
        };
        if status != 0 {
            advertising.queue.clear();
            return;
        }
        Plan::done(self.index as u16, advertising.own, opcode, &params);
        self.next_advertising_step();
    }

    // ── Directed advertising ────────────────────────────────────────

    /// Have `peer` connect to this side with a directed advertisement (Linux
    /// `hci_connect_le` in the peripheral role), as soon as the controller
    /// has done what it was told before. The outbound record is there.
    pub(super) fn ask_to_connect(&mut self, peer: [u8; 7]) {
        self.advertising.directed = Some((peer, Deadline::after_ms(DIRECTED_TIMEOUT_MS)));
        self.advertising.asking = true;
        self.background_service();
    }

    /// Put the directed advertisement of [`Self::ask_to_connect`] on the air.
    fn advertise_to_peer(&mut self) {
        let Some((peer, _)) = self.advertising.directed else {
            return;
        };
        let index = self.index as u16;
        let mut commands = VecDeque::new();
        if identity::advertised(index).is_some() {
            advertise::pausing(index);
            commands.push_back((op::HCI_LE_SET_ADVERTISING_ENABLE, alloc::vec![0]));
        }
        let own = match crate::mgmt::link_address(index) {
            Ok(None) => le_address(0, &self.info.bd_addr),
            Ok(Some((address, new))) => {
                if new {
                    commands.push_back((op::HCI_LE_SET_RANDOM_ADDRESS, address.to_vec()));
                }
                le_address(1, &address)
            }
            Err(_) => {
                self.advertising.directed = None;
                self.fail_outbound_to(&peer);
                return;
            }
        };
        let own_type = self.own_address_type(&own) as u8;
        instances::pause_turns(index);
        let on_air = identity::address_to_call(index, &peer);
        commands.push_back((
            op::HCI_LE_SET_ADVERTISING_PARAMETERS,
            advertise::parameters(
                DIRECTED_INTERVAL,
                advertise::ADV_DIRECT_IND,
                own_type,
                &on_air,
            ),
        ));
        commands.push_back((op::HCI_LE_SET_ADVERTISING_ENABLE, alloc::vec![1]));
        self.advertising.queue = commands;
        self.advertising.own = Some(own);
        self.advertising.paused = false;
        self.advertising.due = false;
        self.next_advertising_step();
    }

    /// `peer` has connected to this side.
    pub(super) fn directed_peer_connected(&mut self, peer: &[u8; 7]) {
        if self.advertising.asks(peer) {
            self.advertising.directed = None;
            self.advertising.asking = false;
        }
        // Another peer is asked all the same.
        if !self.advertising.is_directed() {
            self.advertising.queue.clear();
        }
    }

    /// The controller has ended a directed advertisement by itself. The peer
    /// has until the time is up to come some other way.
    pub(super) fn directed_ended(&mut self) {
        if self.advertising.directed.is_some() {
            identity::set_advertised(self.index as u16, None);
        }
    }

    /// Nobody waits for `peer` to connect any more: what userspace advertises
    /// goes on (Linux `hci_le_conn_failed`).
    pub(super) fn stop_asking(&mut self, peer: &[u8; 7]) {
        let waits = self
            .outbound
            .iter()
            .any(|o| o.awaits_le_link() && o.peer == *peer);
        if self.advertising.asks(peer) && !waits {
            self.advertising.directed = None;
            self.advertising.asking = false;
            self.stop_advertising();
            self.advertising.due = true;
        }
    }

    /// The peer has not come in time (Linux `le_conn_timeout`).
    pub(super) fn run_directed_timeout(&mut self) {
        let directed = &mut self.advertising.directed;
        if let Some((peer, _)) = directed.take_if(|(_, until)| until.expired()) {
            self.fail_outbound_to(&peer);
            self.advertising.asking = false;
            self.stop_advertising();
            self.advertising.due = true;
        }
    }
}
