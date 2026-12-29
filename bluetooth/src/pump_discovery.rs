// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Discovery of devices for the management interface (Linux v7.4
//! `hci_start_discovery_sync`, `hci_stop_discovery_sync`,
//! `le_scan_disable`, `process_adv_report`, `mgmt_device_found`): an active
//! LE scan, a BR/EDR inquiry, or one after the other, and then the names
//! that userspace asked for. It ends by itself.

use alloc::vec::Vec;

use narf_time::Deadline;

use super::background::{flags_of, Heard, ADV_IND, ADV_SCAN_IND, ADV_SCAN_RSP};
use super::{le_address, CentralError, PumpCore};
use crate::classic::{self, ClassicPhase};
use crate::gap::{self, CentralPhase};
use crate::identity;
use crate::mgmt::{DISCOV_TYPE_BREDR, DISCOV_TYPE_INTERLEAVED, DISCOV_TYPE_LE};
use crate::opcode as op;

/// How long a discovery scans for LE devices, alone and before an inquiry
/// (Linux `DISCOV_LE_TIMEOUT`, `DISCOV_INTERLEAVED_TIMEOUT`).
const LE_SCAN_MS: u64 = 10_240;
const INTERLEAVED_SCAN_MS: u64 = 5_120;
/// Length of an inquiry, in 1.28 s, alone and after a scan (Linux
/// `DISCOV_BREDR_INQUIRY_LEN`, `DISCOV_INTERLEAVED_INQUIRY_LEN`).
const INQUIRY_LENGTH: u8 = 0x08;
const INTERLEAVED_INQUIRY_LENGTH: u8 = 0x04;
/// For how long names are asked for (Linux `NAME_RESOLVE_DURATION`).
const NAMES_MS: u64 = 10_240;
/// Interval and window of the scan (Linux `DISCOV_LE_SCAN_INT`,
/// `DISCOV_LE_SCAN_WIN`).
const SCAN_TIMING: u16 = 0x0012;
/// The general and the limited inquiry access code, as sent.
const GIAC: [u8; 3] = [0x33, 0x8B, 0x9E];
const LIAC: [u8; 3] = [0x00, 0x8B, 0x9E];
/// An RSSI that is not known (Linux `HCI_RSSI_INVALID`).
const RSSI_INVALID: i8 = 127;
/// How many devices one inquiry is remembered for.
const MAX_HITS: usize = 512;

/// DEVICE_FOUND flags (Linux `MGMT_DEV_FOUND_*`).
const CONFIRM_NAME: u32 = 0x01;
const LEGACY_PAIRING: u32 = 0x02;
const SCAN_RESPONSE: u32 = 0x10;

/// What START_SERVICE_DISCOVERY lets through.
#[derive(Clone, Debug)]
pub(crate) struct ServiceFilter {
    /// The least RSSI, or [`RSSI_INVALID`] for any.
    pub(crate) rssi: i8,
    /// UUIDs one of which a device must name, least significant octet
    /// first; none for any device.
    pub(crate) uuids: Vec<[u8; 16]>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Stopped,
    /// The scan waits for the scanner.
    Starting,
    Finding,
    /// Names are asked for.
    Resolving,
}

/// Whether the name of a device is known (Linux `enum name_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NameState {
    /// Userspace has not said whether it knows it.
    Unknown,
    Needed,
    Pending,
    Known,
}

/// A device the inquiry found (Linux `struct inquiry_entry`).
#[derive(Debug)]
struct Hit {
    bd_addr: [u8; 6],
    repetition_mode: u8,
    clock_offset: u16,
    rssi: i8,
    simple_pairing: bool,
    name: NameState,
}

/// One inquiry result. `eir` comes with an extended one.
pub(super) struct InquiryHit<'a> {
    pub(super) bd_addr: [u8; 6],
    pub(super) repetition_mode: u8,
    pub(super) clock_offset: u16,
    pub(super) class: [u8; 3],
    pub(super) rssi: Option<i8>,
    pub(super) eir: Option<&'a [u8]>,
}

/// An advertisement that waits for its scan response.
#[derive(Debug)]
struct Unanswered {
    peer: [u8; 7],
    rssi: i8,
    flags: u32,
    data: Vec<u8>,
}

/// The discovery under way.
#[derive(Debug, Default)]
pub(super) struct Discovery {
    state: State,
    /// `DISCOV_TYPE_*`.
    kind: u8,
    limited: bool,
    filter: Option<ServiceFilter>,
    /// When the LE scan ends.
    scan_until: Option<Deadline>,
    /// When no more names are asked for.
    names_until: Option<Deadline>,
    /// The scan was taken off the air for a call, which ends the discovery.
    interrupted: bool,
    /// An inquiry was cancelled with the discovery: its Command Complete is
    /// its end (§7.1.2).
    cancelled: bool,
    unanswered: Option<Unanswered>,
    hits: Vec<Hit>,
}

impl Discovery {
    /// Whether a discovery is under way (Linux: `state` is not
    /// `DISCOVERY_STOPPED`).
    pub(super) fn is_on(&self) -> bool {
        self.state != State::Stopped
    }

    /// Whether its LE scan has yet to start.
    pub(super) fn wants_scanner(&self) -> bool {
        self.state == State::Starting
    }

    /// The scan goes off the air for a call.
    pub(super) fn interrupt(&mut self) {
        self.interrupted = self.is_on();
    }

    /// Test-only: the time of the LE scan is over. False when none is on.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn __test_expire(&mut self) -> bool {
        let runs = self.scan_until.is_some();
        self.scan_until = self.scan_until.map(|_| Deadline::after_ms(0));
        runs
    }

    /// When [`PumpCore::run_discovery_timeouts`] has something to do.
    pub(super) fn next_timeout(&self) -> Option<Deadline> {
        self.scan_until
    }
}

impl PumpCore {
    /// Start a discovery of `kind`. The scanner may first have to finish
    /// what it does.
    pub(crate) fn discovery_start(
        &mut self,
        kind: u8,
        limited: bool,
        filter: Option<ServiceFilter>,
    ) -> Result<(), CentralError> {
        if self.discovery.is_on() {
            return Err(CentralError::Busy);
        }
        self.discovery = Discovery {
            kind,
            limited,
            filter,
            cancelled: self.discovery.cancelled,
            ..Discovery::default()
        };
        if kind == DISCOV_TYPE_BREDR {
            if !self.send_inquiry(INQUIRY_LENGTH) {
                return Err(CentralError::Transport);
            }
            self.discovery.state = State::Finding;
            return Ok(());
        }
        self.discovery.state = State::Starting;
        self.background_service();
        if self.discovery.is_on() {
            Ok(())
        } else {
            Err(CentralError::Transport)
        }
    }

    /// Stop the discovery (Linux `hci_stop_discovery_sync`). Busy while its
    /// scan is being started.
    pub(crate) fn discovery_stop(&mut self) -> Result<(), CentralError> {
        if self.discovery.state == State::Finding
            && self.central.phase == CentralPhase::ParametersSent
            && self.background.call.is_none()
        {
            return Err(CentralError::Busy);
        }
        if self.classic.phase == ClassicPhase::Inquiring {
            self.send_command_obj(&classic::build_inquiry_cancel())
                .map_err(|_| CentralError::Transport)?;
            self.classic.note_inquiry_stopping();
            self.discovery.cancelled = true;
        }
        if self.central.phase == CentralPhase::Scanning && !self.scans_passively() {
            self.send_scan_disable()
                .map_err(|_| CentralError::Transport)?;
            self.central.note_scan_stopping();
        }
        let asked = self
            .discovery
            .hits
            .iter()
            .find(|h| h.name == NameState::Pending)
            .map(|h| h.bd_addr);
        if let Some(bd_addr) = asked {
            let _ = self.send_command(op::HCI_REMOTE_NAME_REQUEST_CANCEL, &bd_addr);
        }
        self.forget_discovery();
        Ok(())
    }

    fn forget_discovery(&mut self) {
        self.discovery = Discovery {
            cancelled: self.discovery.cancelled,
            ..Discovery::default()
        };
    }

    /// The discovery is over: tell userspace.
    fn discovery_over(&mut self) {
        if self.discovery.is_on() {
            self.forget_discovery();
            crate::mgmt::discovery_ended(self.index);
        }
    }

    /// Start the scan of a discovery that waits for the scanner, which is
    /// free (Linux `hci_active_scan_sync`).
    pub(super) fn start_discovery_scan(&mut self) {
        self.pause_resolution();
        let params = gap::ScanParameters {
            scan_type: gap::ScanType::Active,
            scan_interval: SCAN_TIMING,
            scan_window: SCAN_TIMING,
            own_address_type: gap::OwnAddressType::Public,
            scanning_filter_policy: gap::ScanFilterPolicy::AcceptAll,
        };
        if self.start_scan(params).is_ok() {
            self.discovery.state = State::Finding;
        } else {
            self.discovery_over();
        }
    }

    /// The address an active scan goes out under: this side's resolvable
    /// private one with privacy, else one that nobody can resolve (Linux
    /// `hci_update_random_address_sync` with `require_privacy`). Without
    /// either it is the public one. An advertisement that goes out under a
    /// random address keeps that, for both.
    pub(super) fn active_scan_address(&mut self) -> [u8; 7] {
        let index = self.index as u16;
        if identity::advertised(index).is_some() {
            crate::mgmt::advertise::pausing(index);
        }
        let public = le_address(0, &self.info.bd_addr);
        if crate::mgmt::is_private(index) {
            return self.link_address().unwrap_or(public);
        }
        let advertised = identity::advertised(index);
        if let Some(address) = advertised.filter(|a| a[0] == 1) {
            return address;
        }
        let Some(address) = identity::non_resolvable(&self.info.bd_addr) else {
            return public;
        };
        // The address cannot change while anything is advertised (§7.8.4).
        if advertised.is_some() {
            let _ = self.send_command(op::HCI_LE_SET_ADVERTISING_ENABLE, &[0x00]);
        }
        let set = self.send_command(op::HCI_LE_SET_RANDOM_ADDRESS, &address);
        identity::set_programmed(index, set.is_ok().then_some(address));
        if advertised.is_some() {
            let _ = self.send_command(op::HCI_LE_SET_ADVERTISING_ENABLE, &[0x01]);
        }
        if set.is_ok() {
            le_address(1, &address)
        } else {
            public
        }
    }

    /// Send an Inquiry for the discovery (Linux `hci_inquiry_sync`). False
    /// when it cannot go out.
    fn send_inquiry(&mut self, length: u8) -> bool {
        if !matches!(
            self.classic.phase,
            ClassicPhase::Idle | ClassicPhase::Connected
        ) {
            return false;
        }
        self.classic.peers.clear();
        self.discovery.hits.clear();
        if self.classic.inquiry_mode == 0 {
            // Results with an RSSI, or with an Extended Inquiry Response.
            let _ = self.classic_write_inquiry_mode(2);
        }
        let lap = if self.discovery.limited { LIAC } else { GIAC };
        let sent = self
            .send_command_obj(&classic::build_inquiry(lap, length, 0))
            .is_ok();
        if sent {
            self.classic.note_inquiry_started();
        }
        sent
    }

    /// The controller has answered the command that switches the scan on or
    /// off (Linux `le_set_scan_enable_complete`).
    pub(super) fn discovery_scan_switched(&mut self, on: bool) {
        if !self.discovery.is_on() || self.scans_passively() {
            return;
        }
        if on {
            let time = if self.discovery.kind == DISCOV_TYPE_INTERLEAVED {
                INTERLEAVED_SCAN_MS
            } else {
                LE_SCAN_MS
            };
            self.discovery.unanswered = None;
            self.discovery.scan_until = Some(Deadline::after_ms(time));
            return;
        }
        if let Some(last) = self.discovery.unanswered.take() {
            self.le_device_found(&last.peer, last.rssi, last.flags, &last.data, &[]);
        }
        if self.discovery.interrupted {
            self.discovery_over();
        }
    }

    /// The scan of the discovery did not start.
    pub(super) fn discovery_scan_refused(&mut self) {
        if self.discovery.state == State::Finding && self.discovery.scan_until.is_none() {
            self.discovery_over();
        }
    }

    /// The time of the LE scan is over: the discovery ends, or goes on with
    /// an inquiry (Linux `le_scan_disable`).
    pub(super) fn run_discovery_timeouts(&mut self) {
        if self
            .discovery
            .scan_until
            .take_if(|at| at.expired())
            .is_none()
        {
            return;
        }
        if self.central.phase == CentralPhase::Scanning && self.send_scan_disable().is_ok() {
            self.central.note_scan_stopping();
        }
        if self.discovery.kind == DISCOV_TYPE_LE || !self.send_inquiry(INTERLEAVED_INQUIRY_LENGTH) {
            self.discovery_over();
        }
    }

    /// The inquiry has ended, or was refused: names are asked for that
    /// userspace needs, and then the discovery is over (Linux
    /// `hci_inquiry_complete_evt`).
    pub(super) fn discovery_inquiry_done(&mut self) {
        self.discovery.cancelled = false;
        if self.discovery.state != State::Finding || self.discovery.scan_until.is_some() {
            return;
        }
        self.discovery.names_until = Some(Deadline::after_ms(NAMES_MS));
        if self.ask_next_name() {
            self.discovery.state = State::Resolving;
        } else {
            self.discovery_over();
        }
    }

    /// Whether the Inquiry Cancel that has completed was for a discovery
    /// that was stopped. No Inquiry Complete follows it (§7.1.2).
    pub(super) fn discovery_inquiry_cancelled(&mut self) -> bool {
        core::mem::take(&mut self.discovery.cancelled)
    }

    /// Ask the nearest device whose name is needed for it (Linux
    /// `hci_resolve_next_name`). False when there is none, or no time left.
    fn ask_next_name(&mut self) -> bool {
        if self
            .discovery
            .names_until
            .as_ref()
            .is_none_or(|at| at.expired())
        {
            return false;
        }
        let nearest = self
            .discovery
            .hits
            .iter_mut()
            .filter(|h| h.name == NameState::Needed)
            .min_by_key(|h| h.rssi.unsigned_abs());
        let Some(hit) = nearest else {
            return false;
        };
        hit.name = NameState::Pending;
        let bd_addr = hit.bd_addr;
        let request =
            classic::build_remote_name_request(bd_addr, hit.repetition_mode, hit.clock_offset);
        self.send_name_request(bd_addr, &request)
    }

    /// The request for the name of `bd_addr` has ended (Linux
    /// `hci_check_pending_name`).
    pub(super) fn discovery_name_done(&mut self, bd_addr: &[u8; 6], name: &[u8]) {
        if self.discovery.state != State::Resolving {
            return;
        }
        let Some(hit) = self
            .discovery
            .hits
            .iter_mut()
            .find(|h| h.name == NameState::Pending && h.bd_addr == *bd_addr)
        else {
            return;
        };
        hit.name = NameState::Known;
        crate::mgmt::remote_name(self.index, bd_addr, hit.rssi, name);
        if !self.ask_next_name() {
            self.discovery_over();
        }
    }

    /// CONFIRM_NAME (Linux `confirm_name`): whether userspace knows the name
    /// of a device the discovery found. `None` when none is under way, and
    /// false for a device that this is not asked about.
    pub(crate) fn discovery_confirm_name(
        &mut self,
        bd_addr: &[u8; 6],
        known: bool,
    ) -> Option<bool> {
        if !matches!(self.discovery.state, State::Finding | State::Resolving) {
            return None;
        }
        let asked = self
            .discovery
            .hits
            .iter_mut()
            .find(|h| h.name == NameState::Unknown && h.bd_addr == *bd_addr);
        Some(match asked {
            Some(hit) => {
                hit.name = if known {
                    NameState::Known
                } else {
                    NameState::Needed
                };
                true
            }
            None => false,
        })
    }

    /// A device answered the inquiry (Linux `hci_inquiry_result_evt`,
    /// `hci_extended_inquiry_result_evt`, `hci_inquiry_cache_update`).
    pub(super) fn on_inquiry_hit(&mut self, hit: &InquiryHit<'_>) {
        if self.discovery.state != State::Finding {
            return;
        }
        let rssi = hit.rssi.unwrap_or(RSSI_INVALID);
        let eir = hit.eir.unwrap_or_default();
        let names = gap::find(eir, gap::AD_COMPLETE_LOCAL_NAME).is_some();
        let simple = hit.eir.is_some();
        let mut flags = if simple { 0 } else { LEGACY_PAIRING };
        let hits = &mut self.discovery.hits;
        let pos = match hits.iter().position(|h| h.bd_addr == hit.bd_addr) {
            Some(pos) => {
                if !hits[pos].simple_pairing {
                    flags |= LEGACY_PAIRING;
                }
                pos
            }
            None => {
                if hits.len() >= MAX_HITS {
                    hits.remove(0);
                }
                hits.push(Hit {
                    bd_addr: hit.bd_addr,
                    repetition_mode: hit.repetition_mode,
                    clock_offset: hit.clock_offset,
                    rssi,
                    simple_pairing: simple,
                    name: NameState::Unknown,
                });
                hits.len() - 1
            }
        };
        let held = &mut hits[pos];
        if names && held.name != NameState::Pending {
            held.name = NameState::Known;
        }
        held.repetition_mode = hit.repetition_mode;
        held.clock_offset = hit.clock_offset;
        held.rssi = rssi;
        held.simple_pairing = simple;
        if held.name == NameState::Unknown {
            flags |= CONFIRM_NAME;
        }
        // Of an EIR only what comes before its padding (Linux
        // `eir_get_length`).
        let mut length = 0;
        while let Some(&len) = eir.get(length).filter(|len| **len != 0) {
            length += usize::from(len) + 1;
        }
        let eir = &eir[..length.min(eir.len())];
        if self.discovery.limited && hit.class[1] & 0x20 == 0 {
            return;
        }
        if !self.lets_through(rssi, eir, &[]) {
            return;
        }
        // Userspace is told 0 for an RSSI that is not known, but for a
        // service discovery (Linux `mgmt_device_found`).
        let shown = match hit.rssi {
            None if self.discovery.filter.is_none() => 0,
            _ => rssi,
        };
        let mut data = eir.to_vec();
        if gap::find(eir, gap::AD_CLASS_OF_DEVICE).is_none() {
            gap::append_record(&mut data, gap::AD_CLASS_OF_DEVICE, &hit.class);
        }
        crate::mgmt::classic_device_found(self.index, &hit.bd_addr, shown, flags, &data);
    }

    /// The active scan heard `peer`. An advertisement that is answered with
    /// a scan request waits for the response, and both are reported as one
    /// (Linux `process_adv_report`).
    pub(super) fn report_heard(&mut self, peer: [u8; 7], heard: &Heard<'_>, data: &[u8]) {
        if self.discovery.state != State::Finding {
            return;
        }
        let answered = heard.kind == ADV_SCAN_RSP;
        let flags = if answered {
            SCAN_RESPONSE
        } else {
            flags_of(heard.kind)
        };
        if let Some(last) = self.discovery.unanswered.take() {
            if last.peer == peer && answered {
                self.le_device_found(&peer, heard.rssi, last.flags, &last.data, data);
                return;
            }
            if last.peer != peer {
                self.le_device_found(&last.peer, last.rssi, last.flags, &last.data, &[]);
            }
        }
        if !heard.extended && (heard.kind == ADV_IND || heard.kind == ADV_SCAN_IND) {
            self.discovery.unanswered = Some(Unanswered {
                peer,
                rssi: heard.rssi,
                flags,
                data: data.to_vec(),
            });
            return;
        }
        self.le_device_found(&peer, heard.rssi, flags, data, &[]);
    }

    /// Report an LE device, if the discovery is for ones like it.
    fn le_device_found(&self, peer: &[u8; 7], rssi: i8, flags: u32, data: &[u8], response: &[u8]) {
        let limited = gap::flags(data).is_some_and(|f| f & gap::FLAGS_LE_LIMITED_DISCOVERABLE != 0);
        if !self.lets_through(rssi, data, response) || (self.discovery.limited && !limited) {
            return;
        }
        let mut all = Vec::with_capacity(data.len() + response.len());
        all.extend_from_slice(data);
        all.extend_from_slice(response);
        crate::mgmt::device_heard(self.index, peer, rssi, flags, &all);
    }

    /// Whether a service discovery asks for a device like this (Linux
    /// `is_filter_match`).
    fn lets_through(&self, rssi: i8, data: &[u8], response: &[u8]) -> bool {
        let Some(filter) = &self.discovery.filter else {
            return true;
        };
        if filter.rssi != RSSI_INVALID && (rssi == RSSI_INVALID || rssi < filter.rssi) {
            return false;
        }
        filter.uuids.is_empty()
            || names_service(data, &filter.uuids)
            || names_service(response, &filter.uuids)
    }
}

/// Whether advertising data or an EIR names one of the services `uuids`
/// (Linux `eir_has_uuids`).
fn names_service(data: &[u8], uuids: &[[u8; 16]]) -> bool {
    /// The Bluetooth Base UUID, least significant octet first.
    const BASE: [u8; 16] = [
        0xFB, 0x34, 0x9B, 0x5F, 0x80, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];
    gap::AdIter::new(data).flatten().any(|record| {
        let width = match record.ad_type {
            0x02 | 0x03 => 2,
            0x04 | 0x05 => 4,
            0x06 | 0x07 => 16,
            _ => return false,
        };
        record.payload.chunks_exact(width).any(|short| {
            let mut uuid = BASE;
            let at = if width == 16 { 0 } else { 12 };
            uuid[at..at + width].copy_from_slice(short);
            uuids.contains(&uuid)
        })
    })
}
