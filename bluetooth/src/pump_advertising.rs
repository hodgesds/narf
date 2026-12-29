// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What userspace advertises goes on after the links and calls that it had to
//! make way for, and a socket has its peer connect with a directed
//! advertisement (Linux v7.4 `hci_enable_advertising`,
//! `hci_pause_advertising_sync`, `hci_le_directed_advertising_sync`).
//!
//! Each command goes out when the controller has answered the one before. With
//! a controller that has advertising sets it is about one of these, and the
//! others stay on the air.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use narf_time::Deadline;

use super::{core_scope, le_address, PumpCore, PUMPS};
use crate::event::LeAdvertisingSetTerminated;
use crate::gap::CentralPhase;
use crate::identity;
use crate::mgmt::adv_sets::{self, Step, DIRECTED, GLOBAL};
use crate::mgmt::advertise::{self, OnAir, Plan};
use crate::mgmt::{class, discoverable, instances};
use crate::opcode as op;

/// Interval of a directed advertisement (Linux
/// `hci_le_directed_advertising_sync`).
const DIRECTED_INTERVAL: (u16, u16) = (0x0020, 0x0020);

/// How long the peer has to answer one (Linux `L2CAP_CONN_TIMEOUT`, the send
/// timeout of a socket).
const DIRECTED_TIMEOUT_MS: u64 = 40_000;

/// LE Advertising Set Terminated for a set that this side has taken off the
/// air, of which a controller is not to tell (§7.7.65.18).
const STATUS_CANCELLED_BY_HOST: u8 = 0x44;

/// The advertisement of one controller.
#[derive(Debug, Default)]
pub(super) struct Advertising {
    /// It is to be put on the air as userspace has it.
    due: bool,
    /// Those that are to go on, on a set of the controller each.
    sets: Vec<u8>,
    /// It was taken off for a call, and goes on when that has ended.
    paused: bool,
    /// Commands to be sent, and the one that is waited for, with whose
    /// advertisement it is about.
    queue: VecDeque<Step>,
    awaiting: Option<(u8, u16, Vec<u8>)>,
    /// The address that the commands are for.
    own: Option<[u8; 7]>,
    /// The peer that a directed advertisement asks to connect, and when that
    /// is given up.
    directed: Option<([u8; 7], Deadline)>,
    /// That advertisement is to be put on the air.
    asking: bool,
    /// Links to blocked peers that are being ended, and the instance that
    /// each came of.
    refused: Vec<(u16, u8)>,
}

impl Advertising {
    /// Whether the controller is being told of an advertisement.
    pub(super) fn is_busy(&self) -> bool {
        self.awaiting.is_some() || !self.queue.is_empty()
    }

    /// Whether the controller is being told of the advertisement `id`.
    fn is_about(&self, id: u8) -> bool {
        let awaited = self.awaiting.as_ref().is_some_and(|(of, ..)| *of == id);
        awaited || self.queue.iter().any(|step| step.id() == id)
    }

    /// Whether the address of a set can be changed now.
    pub(super) fn takes_new_addresses(&self) -> bool {
        !self.is_busy() && !self.paused && self.sets.is_empty()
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
        if !self.refused.iter().any(|(h, _)| *h == handle) {
            self.refused.push((handle, GLOBAL));
        }
    }

    /// `id` is to go on.
    fn add(&mut self, id: u8) {
        if !self.sets.contains(&id) {
            self.sets.push(id);
        }
    }
}

/// See [`PumpCore::on_air`]. Nothing for a controller without a pump.
pub(crate) fn on_air(index: usize) -> OnAir {
    let _scope = core_scope();
    let pumps = PUMPS.lock();
    let slot = pumps.iter().find(|s| s.index == index);
    slot.and_then(|s| s.core.as_ref())
        .map(PumpCore::on_air)
        .unwrap_or_default()
}

/// Whether what controller `index` advertises has made way for a call (Linux
/// `hdev->advertising_paused`).
pub(crate) fn is_paused(index: usize) -> bool {
    let _scope = core_scope();
    let pumps = PUMPS.lock();
    let slot = pumps.iter().find(|s| s.index == index);
    slot.and_then(|s| s.core.as_ref())
        .is_some_and(|core| core.advertising.paused)
}

impl PumpCore {
    /// SET_DISCOVERABLE's time is over: the controller stops answering
    /// inquiries, and has its class and the Flags without it (Linux
    /// `discov_off`).
    pub(super) fn run_discoverable_timeout(&mut self) {
        let index = self.index as u16;
        if !discoverable::expire(index) || !crate::mgmt::is_powered(index) {
            return;
        }
        self.update_scan();
        let settings = crate::mgmt::current_settings(index);
        if let Some(class) = class::change(index, settings) {
            let _ = self.send_command(op::HCI_WRITE_CLASS_OF_DEVICE, &class);
            class::given(index, class);
        }
        // The instances have flags of their own.
        if self.uses_extended() && advertise::calls_by_advertising(index) {
            let step = adv_sets::new_flags(index, GLOBAL, settings);
            self.advertising.queue.extend(step);
            if crate::mgmt::has_limited_privacy(index) {
                // The address depends on them as well.
                adv_sets::begin_anew(index, GLOBAL);
                self.advertising.add(GLOBAL);
            }
            self.next_advertising_step();
        } else if !self.uses_extended() && advertise::calls_by_advertising(index) {
            let mut anew = crate::mgmt::has_limited_privacy(index);
            if self.advertising.is_busy() {
                // It is being given what was right until now.
                anew = true;
            } else if let Some((opcode, params)) = advertise::new_flags(index, settings) {
                let _ = self.send_command(opcode, &params);
            }
            if anew {
                self.advertising.due = true;
                self.background_service();
            }
        }
    }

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
        let mut refused = self.advertising.refused.iter();
        if let Some(pos) = refused.position(|(h, _)| *h == handle) {
            let (_, id) = self.advertising.refused.remove(pos);
            self.advertising.add(id);
            self.advertising.due = true;
        }
        let ended = self.connections.iter().find(|c| c.handle == handle && c.le);
        if let Some(conn) = ended.filter(|_| !self.central.is_link(handle)) {
            let id = conn.adv_instance;
            instances::go_on_with(self.index as u16, id);
            self.advertising.add(id);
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
        let awaited = self.advertising.awaiting.take();
        if self.uses_extended() {
            adv_sets::pause(index);
            if let Some((id, ..)) = awaited {
                // Whatever has become of that command, it begins anew.
                adv_sets::forget(index, id);
                self.advertising.add(id);
            }
        }
        if let Some((opcode, params)) = advertise::switch(index, false) {
            let _ = self.send_command(opcode, &params);
        }
        identity::set_advertised(index, None);
        true
    }

    /// Take what is on the air off it, or put it back, around a command that
    /// the controller refuses while it advertises.
    pub(super) fn switch_advertising(&mut self, on: bool) {
        if let Some((opcode, params)) = advertise::switch(self.index as u16, on) {
            let _ = self.send_command(opcode, &params);
        }
    }

    /// The call has ended, well or not (Linux
    /// `hci_resume_advertising_sync`).
    pub(super) fn resume_advertising(&mut self) {
        if core::mem::take(&mut self.advertising.paused) {
            self.advertising.due = true;
            for id in adv_sets::paused(self.index as u16) {
                self.advertising.add(id);
            }
        }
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
        if self.uses_extended() {
            self.next_advertising_step();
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
            self.advertising.own = plan.own;
            self.advertising.queue = plan.steps().collect();
            self.next_advertising_step();
        }
    }

    /// Send the next command, for the next set when one is done with.
    fn next_advertising_step(&mut self) {
        while self.advertising.awaiting.is_none() {
            let Some(step) = self.advertising.queue.pop_front() else {
                if self.queue_next_set() {
                    continue;
                }
                return;
            };
            let Some((opcode, params)) = step.command(self.index as u16) else {
                continue;
            };
            if self.send_command(opcode, &params).is_ok() {
                self.advertising.awaiting = Some((step.id(), opcode, params));
            } else {
                self.advertising.queue.clear();
            }
        }
    }

    /// Queue what has the next one of [`Advertising::sets`] go on. False
    /// without another one, and while this side calls a peer.
    fn queue_next_set(&mut self) -> bool {
        let index = self.index as u16;
        if !self.uses_extended() || !advertise::wanted(index) {
            self.advertising.sets.clear();
            return false;
        }
        // SET_ADVERTISING has made way for the directed advertisement.
        let directed = self.advertising.is_directed();
        let mut sets = self.advertising.sets.iter();
        let next = sets.position(|id| *id != GLOBAL || !directed);
        let Some(pos) = next.filter(|_| !self.advertising.paused) else {
            return false;
        };
        let id = self.advertising.sets.remove(pos);
        let public = self.info.bd_addr;
        let random = || identity::non_resolvable(&public).ok_or(crate::mgmt::STATUS_FAILED);
        let settings = crate::mgmt::current_settings(index);
        // On an error it stays as it is.
        if let Ok(steps) = adv_sets::go_on(index, id, settings, self.on_air(), &random) {
            self.advertising.queue = steps.into();
        }
        true
    }

    /// The controller has carried out, or refused, a command, and answered
    /// `ret`, whose first octet is the status.
    pub(super) fn on_advertising_command_done(&mut self, opcode: u16, status: u8, ret: &[u8]) {
        let index = self.index as u16;
        let advertising = &mut self.advertising;
        let awaited = advertising.awaiting.take_if(|(_, o, _)| *o == opcode);
        let Some((id, _, params)) = awaited else {
            return;
        };
        if status != 0 {
            // The other sets have nothing to do with that.
            advertising.queue.retain(|step| step.id() != id);
            advertising
                .queue
                .extend(adv_sets::refused(index, id, opcode));
            if id == DIRECTED {
                self.fail_directed();
            }
        } else {
            Plan::done(index, advertising.own, opcode, &params);
            adv_sets::done(index, id, opcode, &params, ret);
            if opcode == op::HCI_LE_REMOVE_ADVERTISING_SET && id != DIRECTED {
                instances::over(index, id);
            }
        }
        if status == 0 || self.uses_extended() {
            self.next_advertising_step();
        }
    }

    /// The controller has ended the advertisement of a set by itself, for a
    /// link or because its time is over (Linux `hci_le_ext_adv_term_evt`).
    pub(super) fn on_set_terminated(&mut self, ended: &LeAdvertisingSetTerminated) {
        let index = self.index as u16;
        if !self.uses_extended() || ended.status == STATUS_CANCELLED_BY_HOST {
            return;
        }
        let Some((owner, own)) = adv_sets::owner(index, ended.handle) else {
            return;
        };
        adv_sets::ended(index, owner);
        if ended.status != 0 {
            if !matches!(owner, GLOBAL | DIRECTED) {
                instances::over(index, owner);
            }
            return;
        }
        let id = if owner == DIRECTED { GLOBAL } else { owner };
        let handle = ended.connection_handle;
        let mut refused = self.advertising.refused.iter_mut();
        if let Some((_, instance)) = refused.find(|(h, _)| *h == handle) {
            *instance = id;
        }
        if let Some(conn) = self.connection_mut(handle).filter(|c| c.le) {
            conn.adv_instance = id;
            // Only now is it known which address the peer has connected to.
            if let Some(own) = own.filter(|_| !conn.own_is_made) {
                conn.own_on_air = own;
            }
        }
        // The peer that was asked has come to another advertisement.
        let asks = adv_sets::asks(index) || self.advertising.is_about(DIRECTED);
        if asks && !self.advertising.is_directed() {
            self.end_directed();
        }
    }

    /// The time of this side's private address is over: what was put on the
    /// air last begins anew (Linux `rpa_expired_sync`).
    pub(super) fn change_set_addresses(&mut self) {
        let id = adv_sets::address_over(self.index as u16);
        self.advertising.add(id);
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
        let sets = self.uses_extended();
        let mut commands = Vec::new();
        if identity::advertised(index).is_some() {
            advertise::pausing(index);
            if !sets {
                commands.push((op::HCI_LE_SET_ADVERTISING_ENABLE, alloc::vec![0]));
            }
        }
        let own = match crate::mgmt::link_address(index) {
            Ok(None) => le_address(0, &self.info.bd_addr),
            Ok(Some((address, new))) => {
                if new {
                    commands.push((op::HCI_LE_SET_RANDOM_ADDRESS, address.to_vec()));
                }
                le_address(1, &address)
            }
            Err(_) => {
                self.advertising.directed = None;
                self.fail_outbound_to(&peer);
                return;
            }
        };
        let own_type = self.own_address_type(&own);
        instances::pause_turns(index);
        let on_air = identity::address_to_call(index, &peer);
        if !sets {
            commands.push((
                op::HCI_LE_SET_ADVERTISING_PARAMETERS,
                advertise::parameters(
                    DIRECTED_INTERVAL,
                    advertise::ADV_DIRECT_IND,
                    own_type as u8,
                    &on_air,
                ),
            ));
            commands.push((op::HCI_LE_SET_ADVERTISING_ENABLE, alloc::vec![1]));
        }
        let commands = commands.into_iter();
        let mut queue: VecDeque<Step> = commands
            .map(|(opcode, params)| Step::Command(DIRECTED, opcode, params))
            .collect();
        self.resume_advertising();
        if sets {
            let settings = crate::mgmt::current_settings(index);
            let steps = adv_sets::directed(index, settings, &own, own_type, &on_air);
            queue.extend(steps);
            // The instances go on once the peer is asked.
            for id in adv_sets::paused(index) {
                if id != GLOBAL {
                    self.advertising.add(id);
                }
            }
        }
        self.advertising.queue = queue;
        self.advertising.own = Some(own);
        self.advertising.due = false;
        self.next_advertising_step();
    }

    /// `peer` has connected to this side.
    pub(super) fn directed_peer_connected(&mut self, peer: &[u8; 7]) {
        if self.advertising.asks(peer) {
            self.advertising.directed = None;
            self.advertising.asking = false;
        }
        // Another peer is asked all the same, and so do other sets go on.
        if !self.advertising.is_directed() && !self.uses_extended() {
            self.advertising.queue.clear();
        }
    }

    /// The controller has ended a directed advertisement by itself. The peer
    /// has until the time is up to come some other way.
    pub(super) fn directed_ended(&mut self) {
        let index = self.index as u16;
        if self.advertising.directed.is_none() {
            return;
        }
        if self.uses_extended() {
            adv_sets::ended(index, DIRECTED);
        } else {
            identity::set_advertised(index, None);
        }
    }

    /// Take the directed advertisement off the air, for what userspace
    /// advertises to go on.
    fn end_directed(&mut self) {
        let index = self.index as u16;
        if self.uses_extended() {
            let advertising = &mut self.advertising;
            advertising.queue.retain(|step| step.id() != DIRECTED);
            // What the controller is doing for it ends first.
            let awaited = advertising.awaiting.as_ref();
            if adv_sets::asks(index) || awaited.is_some_and(|(id, ..)| *id == DIRECTED) {
                let disable = adv_sets::disable(index, DIRECTED);
                advertising.queue.push_back(disable);
            }
            advertising.add(GLOBAL);
            self.next_advertising_step();
        } else {
            self.stop_advertising();
        }
        self.advertising.due = true;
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
            self.end_directed();
        }
    }

    /// The controller does not ask the peer to connect: whoever waits for it
    /// is told at once (Linux `create_le_conn_complete`).
    fn fail_directed(&mut self) {
        if let Some((peer, _)) = self.advertising.directed.take() {
            self.fail_outbound_to(&peer);
            self.advertising.asking = false;
            self.end_directed();
        }
    }

    /// The peer has not come in time (Linux `le_conn_timeout`).
    pub(super) fn run_directed_timeout(&mut self) {
        let directed = &mut self.advertising.directed;
        if let Some((peer, _)) = directed.take_if(|(_, until)| until.expired()) {
            self.fail_outbound_to(&peer);
            self.advertising.asking = false;
            self.end_directed();
        }
    }
}
