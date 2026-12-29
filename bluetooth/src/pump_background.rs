// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The passive scan by which this side finds the LE peers it is to call or
//! to report, and the calls that come of it (Linux v7.4
//! `hci_update_passive_scan_sync`, `hci_update_accept_list_sync`,
//! `check_pending_le_conn`, `hci_connect_le_scan`).
//!
//! A peer is called when it is heard, at the address it advertises from at
//! that moment. So a peer that changes its address is reached, and one that
//! is not there keeps the controller from nothing else.
//!
//! The controller filters by its accept list where it can: not when the host
//! has to resolve the private address of one of the peers, nor when the list
//! has no room for all of them. A controller that resolves addresses itself
//! (LL Privacy) does so for the peers that SET_DEVICE_FLAGS says so of.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use narf_time::Deadline;

use super::advertising::Advertising;
use super::{le_address, PendingConnect, PumpCore, STATUS_UNKNOWN_CONNECTION_ID};
use crate::autoconnect::{
    self, ConnParams, ACTION_ALWAYS, ACTION_DIRECT, ACTION_REPORT, FLAG_ADDRESS_RESOLUTION,
    FLAG_DEVICE_PRIVACY,
};
use crate::event::{EventCode, LeExtendedAdvertisingReport};
use crate::gap::{self, CentralPhase, ExtendedScannerPhase};
use crate::hci::Event;
use crate::identity;
use crate::opcode as op;
use crate::transport::TransportError;

/// Advertising report types (§7.7.65.2, Linux `LE_ADV_*`).
pub(super) const ADV_IND: u8 = 0x00;
pub(super) const ADV_DIRECT_IND: u8 = 0x01;
pub(super) const ADV_SCAN_IND: u8 = 0x02;
pub(super) const ADV_NONCONN_IND: u8 = 0x03;
pub(super) const ADV_SCAN_RSP: u8 = 0x04;

/// Interval and window of the passive scan while somebody waits for a peer,
/// and of a connect (Linux `DISCOV_LE_SCAN_INT_CONN`,
/// `DISCOV_LE_SCAN_WIN_CONN`).
const SCAN_CONNECT: (u16, u16) = (0x0060, 0x0060);

/// How long a connect may take (Linux `HCI_LE_CONN_TIMEOUT`).
pub(super) const CONNECT_TIMEOUT_MS: u64 = 20_000;

/// What the peers are told when this side is powered off, and what ends its
/// own side of the links (Linux `HCI_ERROR_REMOTE_POWER_OFF`,
/// `HCI_ERROR_LOCAL_HOST_TERM`).
const DISCONNECT_REASON_POWER_OFF: u8 = 0x15;
const REASON_LOCAL_HOST: u8 = 0x16;

/// Connection parameters for a peer LOAD_CONN_PARAM named none for (Linux
/// `hci_alloc_dev_priv`).
const DEFAULT_PARAMS: ConnParams = ConnParams {
    min_interval: 0x0018,
    max_interval: 0x0028,
    latency: 0x0000,
    timeout: 0x002A,
};

/// One advertisement that was heard.
pub(super) struct Heard<'a> {
    /// `ADV_*`.
    pub(super) kind: u8,
    /// As in the event: 0x02 and 0x03 say that the controller has resolved
    /// the address.
    pub(super) address_type: u8,
    pub(super) address: [u8; 6],
    pub(super) rssi: i8,
    pub(super) data: &'a [u8],
    /// It came from extended advertising PDUs.
    pub(super) extended: bool,
    /// The primary and the secondary PHY it was heard on.
    pub(super) phys: (u8, u8),
}

/// The `ADV_*` type of an extended report (Linux `ext_evt_type_to_legacy`).
pub(super) fn legacy_kind(report: &LeExtendedAdvertisingReport) -> Option<u8> {
    let kind = report.event_type;
    if kind & !0x0060 == 0 {
        return Some(ADV_NONCONN_IND);
    }
    if report.is_legacy() {
        return match kind {
            0x0013 => Some(ADV_IND),
            0x0015 => Some(ADV_DIRECT_IND),
            0x0012 => Some(ADV_SCAN_IND),
            0x0010 => Some(ADV_NONCONN_IND),
            0x001A | 0x001B => Some(ADV_SCAN_RSP),
            _ => None,
        };
    }
    match kind {
        k if k & 0x0001 != 0 && k & 0x0004 != 0 => Some(ADV_DIRECT_IND),
        k if k & 0x0001 != 0 => Some(ADV_IND),
        k if k & 0x0008 != 0 => Some(ADV_SCAN_RSP),
        k if k & 0x0002 != 0 => Some(ADV_SCAN_IND),
        k if k & 0x0004 != 0 => Some(ADV_NONCONN_IND),
        _ => None,
    }
}

/// A peer the passive scan is for.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    peer: [u8; 7],
    /// SET_DEVICE_FLAGS.
    flags: u32,
    /// Its IRK is held: it may be heard under a private address.
    known: bool,
}

/// What a passive scan is run with. Another plan needs another scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Plan {
    /// Peers to call.
    calls: Vec<Target>,
    /// Peers to report only.
    reports: Vec<Target>,
    interval: u16,
    window: u16,
    /// It goes out under a private address of this side.
    private: bool,
}

/// One command that readies the controller's lists.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    /// The advertisement on the air is stopped for the time that the
    /// resolving list changes, and goes on after (§7.8.38).
    Advertise(bool),
    /// LE Set Address Resolution Enable.
    Resolution(bool),
    ClearAccept,
    Unlist([u8; 7]),
    Unresolve([u8; 7]),
    Resolve([u8; 7]),
    DeviceMode([u8; 7]),
    List([u8; 7]),
}

/// A connect to a peer that was heard.
#[derive(Clone, Debug)]
pub(super) struct Found {
    /// The address to call, with its type.
    address: [u8; 7],
    /// The peer's identity.
    peer: [u8; 7],
    phys: (u8, u8),
}

/// The call under way.
#[derive(Debug)]
pub(super) struct Call {
    /// Nobody waits for it: the peer is one to be connected whenever it is
    /// there.
    pub(super) auto: bool,
    /// What the peer advertised when it was heard.
    pub(super) data: Vec<u8>,
}

/// What the controller has been told for the passive scan.
#[derive(Debug, Default)]
pub(super) struct Background {
    /// The accept list may hold more than is said here: it is cleared
    /// first.
    stale: bool,
    accept: Vec<[u8; 7]>,
    resolving: Vec<[u8; 7]>,
    /// Entries of `resolving` in device privacy mode.
    device_mode: Vec<[u8; 7]>,
    /// The controller resolves addresses.
    resolution: bool,
    /// Commands that are to come before the scan, and the one that is
    /// waited for.
    queue: VecDeque<Step>,
    awaiting: Option<(u16, Step)>,
    /// The scan these are for, and whether the accept list serves it.
    setup: Option<Plan>,
    filtered: bool,
    /// The scan on the air or about to be.
    pub(super) on_air: Option<Plan>,
    /// The scan that the controller refused. Another one is tried.
    refused: Option<Plan>,
    /// The call that came of a scan.
    pub(super) call: Option<Call>,
    /// [`autoconnect::power_epoch`] this belongs to.
    power_epoch: u64,
}

impl PumpCore {
    /// Whether the controller resolves private addresses itself (Linux
    /// `ll_privacy_capable`).
    fn resolves(&self) -> bool {
        self.info.le_features[0] & crate::mgmt::LE_LL_PRIVACY != 0
    }

    /// Whether the extended commands scan and connect (Linux `use_ext_scan`,
    /// `use_ext_conn`): a controller with LE Extended Advertising has them
    /// (Vol 4 Part E §3.1).
    pub(super) fn uses_extended(&self) -> bool {
        gap::supports_extended_advertising(&self.info.le_features)
    }

    /// Own_Address_Type for the address `own` (Linux
    /// `hci_update_random_address_sync`): with privacy, a controller that
    /// resolves addresses makes one for the peer, or uses the random one.
    pub(super) fn own_address_type(&self, own: &[u8; 7]) -> gap::OwnAddressType {
        if own[0] == 0 {
            gap::OwnAddressType::Public
        } else if self.resolves() && crate::mgmt::is_private(self.index as u16) {
            gap::OwnAddressType::ResolvableRandom
        } else {
            gap::OwnAddressType::Random
        }
    }

    /// Whether the scan on the air is the passive one of this module.
    pub(super) fn scans_passively(&self) -> bool {
        self.central.phase == CentralPhase::Scanning && self.background.on_air.is_some()
    }

    /// The peers somebody here waits for a link with: a socket that opens a
    /// channel, PAIR_DEVICE (Linux `explicit_connect`).
    fn awaited_peers(&self) -> Vec<[u8; 7]> {
        let sockets = self
            .outbound
            .iter()
            .filter(|o| o.awaits_le_link() && !self.advertising.asks(&o.peer))
            .map(|o| o.peer);
        let mut peers: Vec<[u8; 7]> = sockets.chain(self.pair_calls.iter().map(|p| p.0)).collect();
        peers.sort_unstable();
        peers.dedup();
        peers
    }

    /// Whether an LE link with `peer` is up.
    fn is_linked(&self, peer: &[u8; 7]) -> bool {
        self.connections
            .iter()
            .any(|c| c.le && c.peer_addr == *peer)
    }

    /// The scan that is to run now, if one is (Linux `pend_le_conns`,
    /// `pend_le_reports`).
    fn background_plan(&self) -> Option<Plan> {
        let index = self.index as u16;
        let target = |peer: [u8; 7], flags| Target {
            peer,
            flags,
            known: identity::by_address(index, &peer).is_some(),
        };
        let mut calls: Vec<Target> = Vec::new();
        for peer in self.awaited_peers() {
            if !self.is_linked(&peer) {
                calls.push(target(peer, autoconnect::flags(self.index, &peer)));
            }
        }
        let awaited = !calls.is_empty();
        let mut reports = Vec::new();
        if crate::mgmt::is_powered(index) {
            for t in autoconnect::targets(self.index).1 {
                let mut mgmt_peer = t.peer;
                // mgmt address types: 1 LE public, 2 LE random.
                mgmt_peer[0] += 1;
                if crate::mgmt::is_blocked(index, &mgmt_peer)
                    || calls.iter().any(|c| c.peer == t.peer)
                {
                    continue;
                }
                if t.action == ACTION_REPORT {
                    reports.push(target(t.peer, t.flags));
                } else if !self.is_linked(&t.peer) {
                    calls.push(target(t.peer, t.flags));
                }
            }
        }
        if calls.is_empty() && reports.is_empty() {
            return None;
        }
        let (interval, window) = if awaited {
            SCAN_CONNECT
        } else {
            crate::mgmt::background_scan(index)
        };
        Some(Plan {
            calls,
            reports,
            interval,
            window,
            private: crate::mgmt::is_private(index),
        })
    }

    /// Have the passive scan be the one that is wanted now. Run at the end
    /// of every pump step that is not parked, and when somebody starts to
    /// wait for a peer. A discovery has the scanner for itself, and nothing
    /// is scanned for while this side calls a peer.
    pub(super) fn background_service(&mut self) {
        let epoch = autoconnect::power_epoch(self.index);
        if epoch != self.background.power_epoch {
            // Power-on reset the controller: its lists are empty, and
            // nothing that was asked of it before will complete.
            self.background = Background {
                power_epoch: epoch,
                ..Background::default()
            };
            self.advertising = Advertising::default();
            self.connect_until = None;
            self.pending_connect = None;
            if !self.central.at_rest() {
                self.central.settle();
            }
        }
        if self.background.awaiting.is_some()
            || self.ext_central.phase != ExtendedScannerPhase::Idle
        {
            return;
        }
        self.run_advertising();
        if self.advertising.is_busy() {
            return;
        }
        if self.central.at_rest() {
            // A scan that is no more without this side having stopped it was
            // refused.
            if let Some(plan) = self.background.on_air.take() {
                self.background.refused = Some(plan);
            }
        } else if !self.scans_passively() {
            return;
        }
        if self.discovery.is_on() {
            if !self.discovery.wants_scanner() {
                return;
            }
            if self.scans_passively() {
                self.stop_passive_scan();
            } else {
                self.start_discovery_scan();
            }
            return;
        }
        if !crate::mgmt::low_energy(self.index as u16) || self.advertising.is_directed() {
            // The scan stays as it is and nobody is called. Whoever waits
            // for a peer goes on with that once LE is back, or the peer that
            // is asked to connect has done so (Linux
            // `hci_update_passive_scan_sync`, `hci_connect_le`).
            return;
        }
        let plan = self.background_plan();
        if plan == self.background.on_air {
            return;
        }
        if self.scans_passively() {
            self.stop_passive_scan();
        } else if let Some(plan) = plan.filter(|p| self.background.refused.as_ref() != Some(p)) {
            self.set_up_scan(plan);
        }
    }

    /// Take the passive scan off the air. What is to follow it does when the
    /// controller has done so.
    pub(super) fn stop_passive_scan(&mut self) {
        if self.send_scan_disable().is_ok() {
            self.background.on_air = None;
            self.central.note_scan_stopping();
        }
    }

    /// Ready the controller's lists for `plan`, and then scan (Linux
    /// `hci_update_accept_list_sync`).
    fn set_up_scan(&mut self, plan: Plan) {
        let resolves = self.resolves();
        if resolves && identity::advertised(self.index as u16).is_some() {
            crate::mgmt::advertise::pausing(self.index as u16);
        }
        let b = &self.background;
        let mut steps = VecDeque::new();
        let targets = || plan.calls.iter().chain(plan.reports.iter());
        if !b.stale {
            for peer in &b.accept {
                if self.is_linked(peer) || targets().any(|t| t.peer == *peer) {
                    continue;
                }
                if b.resolving.contains(peer) {
                    steps.push_back(Step::Unresolve(*peer));
                }
                steps.push_back(Step::Unlist(*peer));
            }
        } else {
            steps.push_back(Step::ClearAccept);
        }
        let mut filtered = true;
        for t in targets() {
            if t.known && !resolves {
                // The host resolves this one: it has to hear everybody.
                filtered = false;
                break;
            }
            if t.known && t.flags & FLAG_ADDRESS_RESOLUTION != 0 {
                if !b.resolving.contains(&t.peer) {
                    steps.push_back(Step::Resolve(t.peer));
                }
                if t.flags & FLAG_DEVICE_PRIVACY != 0 && !b.device_mode.contains(&t.peer) {
                    steps.push_back(Step::DeviceMode(t.peer));
                }
            }
            if b.stale || !b.accept.contains(&t.peer) {
                steps.push_back(Step::List(t.peer));
            }
        }
        if resolves {
            if !steps.is_empty() && b.resolution {
                steps.push_front(Step::Resolution(false));
            }
            if !steps.is_empty() || !b.resolution {
                steps.push_back(Step::Resolution(true));
                if identity::advertised(self.index as u16).is_some() {
                    steps.push_front(Step::Advertise(false));
                    steps.push_back(Step::Advertise(true));
                }
            }
        }
        let b = &mut self.background;
        b.queue = steps;
        b.filtered = filtered;
        b.setup = Some(plan);
        self.next_setup_step();
    }

    /// The command for `step`. `None` when it is about a key that is no
    /// longer held.
    fn setup_command(&self, step: &Step) -> Option<(u16, Vec<u8>)> {
        let index = self.index as u16;
        Some(match step {
            Step::Advertise(on) => (
                op::HCI_LE_SET_ADVERTISING_ENABLE,
                alloc::vec![u8::from(*on)],
            ),
            Step::Resolution(on) => (
                op::HCI_LE_SET_ADDRESS_RESOLUTION_ENABLE,
                alloc::vec![u8::from(*on)],
            ),
            Step::ClearAccept => (op::HCI_LE_CLEAR_FILTER_ACCEPT_LIST, Vec::new()),
            Step::Unlist(peer) => (
                op::HCI_LE_REMOVE_DEVICE_FROM_FILTER_ACCEPT_LIST,
                peer.to_vec(),
            ),
            Step::Unresolve(peer) => (op::HCI_LE_REMOVE_DEVICE_FROM_RESOLVING_LIST, peer.to_vec()),
            Step::Resolve(peer) => {
                let irk = identity::by_address(index, peer)?;
                let own = crate::mgmt::local_irk(index).unwrap_or([0; 16]);
                let mut params = Vec::with_capacity(39);
                params.extend_from_slice(peer);
                params.extend_from_slice(&irk.key);
                params.extend_from_slice(&own);
                (op::HCI_LE_ADD_DEVICE_TO_RESOLVING_LIST, params)
            }
            Step::DeviceMode(peer) => {
                let mut params = peer.to_vec();
                params.push(0x01);
                (op::HCI_LE_SET_PRIVACY_MODE, params)
            }
            Step::List(peer) => (op::HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST, peer.to_vec()),
        })
    }

    /// Send the next command of the set-up, or start the scan it was for.
    fn next_setup_step(&mut self) {
        while let Some(step) = self.background.queue.pop_front() {
            let Some((opcode, params)) = self.setup_command(&step) else {
                continue;
            };
            if self.send_command(opcode, &params).is_err() {
                let b = &mut self.background;
                b.stale = true;
                b.queue.clear();
                b.refused = b.setup.take();
                return;
            }
            self.background.awaiting = Some((opcode, step));
            return;
        }
        let Some(plan) = self.background.setup.take() else {
            return;
        };
        if !self.central.at_rest() {
            // Somebody else got the scanner meanwhile.
            return;
        }
        // The extended policies have the controller report directed
        // advertising to a private address of this side as well.
        let directed =
            plan.private && self.info.le_features[0] & crate::mgmt::LE_EXTENDED_SCAN_POLICIES != 0;
        let params = gap::ScanParameters {
            scan_type: gap::ScanType::Passive,
            scan_interval: plan.interval,
            scan_window: plan.window,
            own_address_type: gap::OwnAddressType::Public,
            scanning_filter_policy: match (self.background.filtered, directed) {
                (false, false) => gap::ScanFilterPolicy::AcceptAll,
                (true, false) => gap::ScanFilterPolicy::AcceptListOnly,
                (false, true) => gap::ScanFilterPolicy::AcceptAllRpa,
                (true, true) => gap::ScanFilterPolicy::AcceptListOnlyRpa,
            },
        };
        self.background.refused = None;
        if self.start_scan(params).is_ok() {
            self.background.on_air = Some(plan);
        } else {
            self.background.refused = Some(plan);
        }
    }

    /// Start a scan that filters duplicates (Linux `hci_start_scan_sync`).
    pub(super) fn start_scan(&mut self, params: gap::ScanParameters) -> Result<(), TransportError> {
        let own = match params.scan_type {
            gap::ScanType::Active => self.active_scan_address(),
            gap::ScanType::Passive => self.link_address()?,
        };
        self.send_scan_parameters(params, own, self.uses_extended())?;
        self.scan_filters = true;
        self.central.note_parameters_sent();
        Ok(())
    }

    /// The controller has carried out, or refused, a command. Nothing that
    /// follows a refused entry goes into the lists, and the scan goes on
    /// without the accept list.
    pub(super) fn on_setup_command_done(&mut self, opcode: u16, status: u8) {
        let b = &mut self.background;
        let Some((_, step)) = b.awaiting.take_if(|(awaited, _)| *awaited == opcode) else {
            return;
        };
        let done = status == 0;
        let mut goes_on = true;
        match step {
            Step::Resolution(on) if done => b.resolution = on,
            Step::Resolution(false) => goes_on = false,
            Step::ClearAccept => {
                b.accept.clear();
                b.stale = !done;
                goes_on = done;
            }
            Step::Unlist(peer) if done => b.accept.retain(|p| *p != peer),
            Step::Unresolve(peer) => {
                b.resolving.retain(|p| *p != peer);
                b.device_mode.retain(|p| *p != peer);
            }
            Step::Resolve(peer) if done => b.resolving.push(peer),
            Step::DeviceMode(peer) if done => b.device_mode.push(peer),
            Step::List(peer) if done => b.accept.push(peer),
            Step::List(peer) => {
                goes_on = false;
                if b.resolving.contains(&peer) {
                    b.queue.push_front(Step::Unresolve(peer));
                }
            }
            Step::Resolve(_) | Step::DeviceMode(_) => goes_on = false,
            Step::Advertise(_) | Step::Resolution(true) | Step::Unlist(_) => {}
        }
        if !goes_on {
            b.filtered = false;
            b.queue.retain(|step| {
                matches!(
                    step,
                    Step::Resolution(true) | Step::Advertise(true) | Step::Unresolve(_)
                )
            });
        }
        self.next_setup_step();
    }

    /// The controller resolves no addresses while this side scans actively
    /// (Linux `hci_pause_addr_resolution`).
    pub(super) fn pause_resolution(&mut self) {
        if !self.background.resolution {
            return;
        }
        let advertises = identity::advertised(self.index as u16).is_some();
        if advertises {
            let _ = self.send_command(op::HCI_LE_SET_ADVERTISING_ENABLE, &[0x00]);
        }
        let off = self.send_command(op::HCI_LE_SET_ADDRESS_RESOLUTION_ENABLE, &[0x00]);
        self.background.resolution = off.is_err();
        if advertises {
            let _ = self.send_command(op::HCI_LE_SET_ADVERTISING_ENABLE, &[0x01]);
        }
    }

    /// The controller was reset and has forgotten its lists.
    pub(super) fn forget_lists(&mut self) {
        let b = &mut self.background;
        b.stale = false;
        b.resolution = false;
        b.accept.clear();
        b.resolving.clear();
        b.device_mode.clear();
    }

    /// An advertisement was heard (Linux `process_adv_report`): whoever is
    /// known here goes by its identity, and is called if somebody waits for
    /// it.
    pub(super) fn on_heard(&mut self, heard: &Heard<'_>) {
        let index = self.index as u16;
        if heard.kind > ADV_SCAN_RSP {
            return;
        }
        let data = significant(heard.data);
        let on_air = le_address(heard.address_type, &heard.address);
        let peer = identity::heard(index, &on_air);
        let resolved = heard.address_type & 0x02 != 0;
        let mut address = [0u8; 6];
        address.copy_from_slice(&peer[1..]);
        self.central
            .report_advertisement(peer[0], address, heard.kind, data, heard.rssi);
        let passive = self.scans_passively();
        let reported = self
            .background
            .on_air
            .as_ref()
            .is_some_and(|p| p.reports.iter().any(|t| t.peer == peer));
        self.call_if_wanted(peer, if resolved { peer } else { on_air }, heard, data);
        if !passive {
            self.report_heard(peer, heard, data);
        } else if reported && heard.kind != ADV_DIRECT_IND {
            crate::mgmt::device_heard(self.index, &peer, heard.rssi, flags_of(heard.kind), data);
        }
    }

    /// Call `peer`, heard at `address`, if it can be connected to and is
    /// wanted (Linux `check_pending_le_conn`).
    fn call_if_wanted(&mut self, peer: [u8; 7], address: [u8; 7], heard: &Heard<'_>, data: &[u8]) {
        let connectable = (heard.kind == ADV_IND || heard.kind == ADV_DIRECT_IND)
            && crate::mgmt::low_energy(self.index as u16)
            && !self.advertising.is_directed()
            && self.may_call();
        if !connectable || self.central.phase != CentralPhase::Scanning || self.is_linked(&peer) {
            return;
        }
        let mut mgmt_peer = peer;
        mgmt_peer[0] += 1;
        if crate::mgmt::is_blocked(self.index as u16, &mgmt_peer) {
            return;
        }
        let awaited = self.awaited_peers().contains(&peer);
        let powered = crate::mgmt::is_powered(self.index as u16);
        let wanted = match autoconnect::action(self.index, &peer).filter(|_| powered) {
            _ if awaited => true,
            Some(ACTION_ALWAYS) => true,
            Some(ACTION_DIRECT) => heard.kind == ADV_DIRECT_IND,
            _ => false,
        };
        if !wanted || self.send_scan_disable().is_err() {
            return;
        }
        self.background.on_air = None;
        self.discovery.interrupt();
        self.central.note_scan_stopping();
        self.pending_connect = Some(PendingConnect::Found(Found {
            address,
            peer,
            phys: heard.phys,
        }));
        // Linux keeps what a connectable legacy advertisement said.
        let keeps = heard.kind == ADV_IND && !heard.extended;
        self.background.call = Some(Call {
            auto: !awaited,
            data: if keeps { data.to_vec() } else { Vec::new() },
        });
    }

    /// Connect to a peer that was heard (Linux `hci_le_create_conn_sync`,
    /// `hci_le_ext_create_conn_sync`).
    pub(super) fn call_found(&mut self, found: &Found) -> Result<(), TransportError> {
        self.pause_advertising();
        let own = self.link_address()?;
        let own_type = self.own_address_type(&own) as u8;
        let p = autoconnect::params(self.index, &found.peer).unwrap_or(DEFAULT_PARAMS);
        self.initiating_as = own;
        self.initiating_to = found.address;
        let mut timing = Vec::with_capacity(16);
        for word in [
            SCAN_CONNECT.0,
            SCAN_CONNECT.1,
            p.min_interval,
            p.max_interval,
            p.latency,
            p.timeout,
            0,
            0,
        ] {
            timing.extend_from_slice(&word.to_le_bytes());
        }
        let mut params;
        let opcode = if self.uses_extended() {
            params = alloc::vec![0x00, own_type];
            params.extend_from_slice(&found.address);
            // Bit 0 LE 1M, bit 1 LE 2M, bit 2 LE Coded, as PHYs 1 to 3.
            let heard = |phy: u8| found.phys.0 == phy || found.phys.1 == phy;
            let phys: Vec<u8> = (1u8..=3).filter(|phy| heard(*phy)).collect();
            params.push(phys.iter().fold(0, |mask, phy| mask | 1 << (phy - 1)));
            for _ in &phys {
                params.extend_from_slice(&timing);
            }
            op::HCI_LE_EXTENDED_CREATE_CONNECTION
        } else {
            params = timing[..4].to_vec();
            params.push(0x00);
            params.extend_from_slice(&found.address);
            params.push(own_type);
            params.extend_from_slice(&timing[4..]);
            op::HCI_LE_CREATE_CONNECTION
        };
        self.send_command(opcode, &params)
    }

    /// A call has taken too long: it is given up (Linux
    /// `hci_le_connect_cancel_sync`).
    pub(super) fn run_connect_timeout(&mut self) {
        if self.connect_until.take_if(|at| at.expired()).is_some()
            && self.central.phase == CentralPhase::Connecting
        {
            let _ = self.send_command(op::HCI_LE_CREATE_CONNECTION_CANCEL, &[]);
        }
    }

    /// When a call that starts now is given up.
    pub(super) fn connect_deadline() -> Option<Deadline> {
        Some(Deadline::after_ms(CONNECT_TIMEOUT_MS))
    }

    /// The call `call` came to nothing. Whoever waits for the peer is told;
    /// a peer that is only to be connected when it is there is listened for
    /// again (Linux `hci_connect_le_scan_cleanup`).
    pub(super) fn call_failed(&mut self, call: Option<Call>, status: u8) {
        if call.is_some_and(|c| c.auto) {
            return;
        }
        let peer = identity::resolve(self.index as u16, &self.initiating_to);
        self.fail_outbound_to(&peer);
        self.pair_call_failed(&peer, status);
        if status != STATUS_UNKNOWN_CONNECTION_ID {
            crate::mgmt::connect_failed(self.index, true, &peer, status);
        }
    }

    /// Power-off: nothing is scanned for or called any more.
    pub(super) fn quiesce_background(&mut self) {
        match self.central.phase {
            CentralPhase::Scanning => self.stop_passive_scan(),
            CentralPhase::Connecting => {
                let _ = self.send_command(op::HCI_LE_CREATE_CONNECTION_CANCEL, &[]);
            }
            _ => {}
        }
        self.background.queue.clear();
        self.background.setup = None;
        for (peer, _) in core::mem::take(&mut self.pair_calls) {
            crate::mgmt::pairing_complete(self.index, peer, crate::mgmt::STATUS_NOT_POWERED);
        }
        self.end_links();
        self.advertising = Advertising::default();
    }

    /// End every link because this side is powered off (Linux
    /// `hci_disconnect_all_sync`). None is waited for: the controller is
    /// reset before it is used again.
    fn end_links(&mut self) {
        let handles: Vec<u16> = self.connections.iter().map(|c| c.handle).collect();
        for handle in handles {
            let _ = self.send_command(
                op::HCI_DISCONNECT,
                &gap::build_disconnect(handle, DISCONNECT_REASON_POWER_OFF),
            );
            let [low, high] = handle.to_le_bytes();
            self.dispatch_event(&Event {
                code: EventCode::DisconnectionComplete as u8,
                params: alloc::vec![0x00, low, high, REASON_LOCAL_HOST],
            });
        }
    }

    /// PAIR_DEVICE for a peer without a link: it is looked for and called,
    /// and paired with once the link is up (Linux `pair_device`).
    pub(super) fn call_and_pair(&mut self, peer: [u8; 7], io_cap: u8) {
        self.pair_calls.push((peer, io_cap));
        let link = self
            .connections
            .iter()
            .find(|c| c.le && c.peer_addr == peer);
        match link.map(|c| c.handle) {
            Some(handle) => self.pair_on_link(handle, &peer),
            None => self.background_service(),
        }
    }

    /// CANCEL_PAIR_DEVICE before the link is up.
    pub(super) fn cancel_pair_call(&mut self, peer: &[u8; 7]) -> bool {
        let before = self.pair_calls.len();
        self.pair_calls.retain(|(p, _)| p != peer);
        if self.pair_calls.len() == before {
            return false;
        }
        let calls = self.central.phase == CentralPhase::Connecting
            && identity::resolve(self.index as u16, &self.initiating_to) == *peer;
        if calls && !self.awaited_peers().contains(peer) {
            let _ = self.send_command(op::HCI_LE_CREATE_CONNECTION_CANCEL, &[]);
        }
        self.background_service();
        true
    }
}

/// DEVICE_FOUND flags for an advertisement of type `kind`.
pub(super) fn flags_of(kind: u8) -> u32 {
    if kind == ADV_SCAN_IND || kind == ADV_NONCONN_IND {
        crate::mgmt::DEV_FOUND_NOT_CONNECTABLE
    } else {
        0
    }
}

/// The part of advertising data before the zeros that pad it, and without a
/// record that is cut short (Linux `process_adv_report`).
fn significant(data: &[u8]) -> &[u8] {
    let mut end = 0;
    while let Some(&len) = data.get(end).filter(|len| **len != 0) {
        let next = end + 1 + usize::from(len);
        if next > data.len() {
            break;
        }
        end = next;
    }
    &data[..end]
}
