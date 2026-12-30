// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

//! Actual retained firmware/calibration/packet/Device through kernel DHCP.
//! Synthetic radio assets stay inside the private model and grant no device authority.
use super::radio_tests::RadioIo;
use crate::rtw88::{firmware_lifecycle::Lifecycle, interface::Device, station::Environment};
use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use core::{
    future::Future,
    sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
    task::{Context, Poll, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_net::{Interface, TxMeta};
use narf_wifi_fixtures::{udp_ipv4, ApPhase, DhcpServer, FakeAp, NetworkPlan};
use narf_wireless::eapol::{KeyFrame, KeyMgmt, Ptk};
use narf_wireless::{AssociateRequest, ScanRequest, SecurityConfig, WirelessNetIface};
#[path = "station_multi_tests.rs"]
mod multi_tests;
#[path = "station_rejoin_tests.rs"]
mod rejoin_tests;
#[path = "station_reset_tests.rs"]
mod reset_tests;
#[path = "station_system_pm_tests.rs"]
mod system_pm_tests;
#[path = "wmm_station_tests.rs"]
mod wmm_tests;
const OWN: [u8; 6] = [2, 4, 6, 8, 10, 12];
const AP: [u8; 6] = [2, 0, 0, 0, 0, 1];
const SSID: &[u8] = b"narf-8822ce";
const PMK: [u8; 32] = [0x55; 32];
const ANONCE: [u8; 32] = [0xaa; 32];
struct Env {
    clock: Arc<AtomicU64>,
    entropy: AtomicBool,
    nonce_seed: AtomicU8,
}
#[async_trait::async_trait]
impl Environment for Env {
    fn now_ms(&self) -> u64 {
        self.clock.load(Ordering::Acquire)
    }
    fn nonce(&self) -> Option<[u8; 32]> {
        self.entropy
            .load(Ordering::Acquire)
            .then_some([self.nonce_seed.load(Ordering::Acquire); 32])
    }
    async fn pause(&self) {
        let mut pending = true;
        core::future::poll_fn(|cx| {
            if pending {
                pending = false;
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                self.clock.fetch_add(1, Ordering::AcqRel);
                Poll::Ready(())
            }
        })
        .await;
    }
}
struct Ccm;
impl narf_wireless::ccmp::AesCcm for Ccm {
    fn encrypt(
        &self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<[u8; 8], narf_wireless::ccmp::CcmpError> {
        narf_crypto::aes_ccm::seal(key, nonce, aad, body)
            .map_err(|_| narf_wireless::ccmp::CcmpError::TooLong)
    }
    fn decrypt(
        &self,
        key: &[u8; 16],
        nonce: &[u8; 13],
        aad: &[u8],
        body: &mut [u8],
        tag: &[u8; 8],
    ) -> Result<(), narf_wireless::ccmp::CcmpError> {
        narf_crypto::aes_ccm::open(key, nonce, aad, body, tag)
            .map_err(|_| narf_wireless::ccmp::CcmpError::AuthFailed)
    }
}
pub(in crate::rtw88) struct Peer {
    pub(in crate::rtw88) wmm: Option<Vec<u8>>,
    pub(in crate::rtw88) qos: bool,
    pub(in crate::rtw88) association: Option<Vec<u8>>,
    pub(in crate::rtw88) response_rates: Option<Vec<u8>>,
    pub(in crate::rtw88) response_wmm: Option<Option<Vec<u8>>>,
    pub(in crate::rtw88) ht: Option<Vec<u8>>,
    pub(in crate::rtw88) declines: Vec<Vec<u8>>,
    pub(in crate::rtw88) ba_controls: Vec<Vec<u8>>,
    pub(in crate::rtw88) tx_ba_controls: Vec<Vec<u8>>,
    pub(in crate::rtw88) tx_ba_window: Option<u8>,
    pub(in crate::rtw88) tx_ba_timeout: u16,
    pub(in crate::rtw88) tx_ba_override: Option<Vec<u8>>,
    pub(in crate::rtw88) hold_tx_ba: bool,
    tx_next_sequence: [Option<u16>; 8],
    pub(in crate::rtw88) tx_sequences: Vec<(u8, u16, u64)>,
    /// Actual authenticated protected originals, including private non-QoS
    /// EAPOL replies that share the installed pairwise DATA key's PN counter.
    pub(in crate::rtw88) native_tx_pns: Vec<(u16, u64)>,
    pub(in crate::rtw88) hold_decline: bool,
    pub(in crate::rtw88) ap: FakeAp,
    pub(in crate::rtw88) plan: NetworkPlan,
    pub(super) server: DhcpServer,
    pub(in crate::rtw88) ptk: Option<Ptk>,
    pub(super) replay: narf_wireless::ccmp::ReplayWindow,
    pub(in crate::rtw88) pn: u64,
    pub(in crate::rtw88) data_sequence: u16,
    pub(in crate::rtw88) reorder_downlink: bool,
    pub(in crate::rtw88) uplink: Vec<Vec<u8>>,
    /// Admit QoS DATA on every TID (N2xQ); each uplink's TID is recorded.
    pub(in crate::rtw88) any_tid: bool,
    pub(in crate::rtw88) tids: Vec<u8>,
    pub(in crate::rtw88) hold_m4: bool,
    pub(in crate::rtw88) m2_data: Option<Vec<u8>>,
    pub(in crate::rtw88) m2_original: Option<Vec<u8>>,
    pub(in crate::rtw88) hold_data: bool,
    /// Actual software-scan Probe Request DMA bytes, in publication order.
    pub(in crate::rtw88) probes: Vec<Vec<u8>>,
    /// Null frames of connection polls.
    pub(in crate::rtw88) nulls: Vec<Vec<u8>>,
    /// Null frames stay in flight until the model releases them.
    hold_nulls: bool,
}
impl Peer {
    pub(in crate::rtw88) fn new(protected: bool) -> Self {
        Self::for_station(protected, OWN)
    }
    fn for_station(protected: bool, own: [u8; 6]) -> Self {
        let plan = NetworkPlan {
            station: own,
            bssid: AP,
            server_ip: [10, 88, 1, 1],
            lease_ip: [10, 88, 1, 42],
            netmask: [255, 255, 255, 0],
            lease_seconds: 3600,
        };
        let ap = if protected {
            FakeAp::wpa2(plan, SSID, 1, 42, PMK, ANONCE)
        } else {
            FakeAp::open(plan, SSID, 1, 42)
        }
        .unwrap()
        .with_basic_1mbps()
        .unwrap();
        Self {
            wmm: None,
            qos: false,
            association: None,
            response_rates: None,
            response_wmm: None,
            ht: None,
            declines: Vec::new(),
            ba_controls: Vec::new(),
            tx_ba_controls: Vec::new(),
            tx_ba_window: None,
            tx_ba_timeout: 0,
            tx_ba_override: None,
            hold_tx_ba: false,
            tx_next_sequence: [None; 8],
            tx_sequences: Vec::new(),
            native_tx_pns: Vec::new(),
            hold_decline: false,
            ap,
            plan,
            server: DhcpServer::new(plan),
            ptk: None,
            replay: narf_wireless::ccmp::ReplayWindow { last_seen_pn: 0 },
            pn: 1,
            data_sequence: 0,
            reorder_downlink: false,
            uplink: Vec::new(),
            any_tid: false,
            tids: Vec::new(),
            hold_m4: false,
            m2_data: None,
            m2_original: None,
            hold_data: false,
            probes: Vec::new(),
            nulls: Vec::new(),
            hold_nulls: false,
        }
    }
    pub(in crate::rtw88) fn downlink(&mut self, ethernet: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut frame = vec![
            if self.qos { 0x88 } else { 8 },
            if self.ap.protected() { 0x42 } else { 2 },
            0,
            0,
        ];
        frame.extend_from_slice(&ethernet[..6]);
        frame.extend_from_slice(&AP);
        frame.extend_from_slice(&ethernet[6..12]);
        frame.extend_from_slice(&(self.data_sequence << 4).to_le_bytes());
        self.data_sequence = (self.data_sequence + 1) & 4095;
        if self.qos {
            frame.extend_from_slice(&[0, 0]);
        }
        let mut body = vec![0xaa, 0xaa, 3, 0, 0, 0];
        body.extend_from_slice(&ethernet[12..]);
        if self.ap.protected() {
            let key: &[u8; 16] = self
                .ptk
                .as_ref()
                .ok_or("AP missing TK")?
                .tk
                .as_slice()
                .try_into()
                .map_err(|_| "AP TK extent")?;
            body = narf_wireless::ccmp::protect(&Ccm, &frame, key, self.pn, 0, 0, false, &mut body)
                .map_err(|_| "AP downlink CCMP")?;
            self.pn += 1;
        }
        frame.extend_from_slice(&body);
        Ok(frame)
    }
    pub(in crate::rtw88) fn react(
        &mut self,
        frame: &[u8],
    ) -> Result<(Vec<Vec<u8>>, bool), &'static str> {
        if frame.first() == Some(&0x40) {
            // An AP answers a wildcard or matching-SSID probe with its
            // beacon body as a unicast Probe Response to the probe SA.
            self.probes.push(frame.to_vec());
            if frame.len() < 26 || frame[24] != 0 || frame[4..10] != [255; 6] {
                return Err("native probe request header/SSID element");
            }
            let ssid = frame
                .get(26..26 + usize::from(frame[25]))
                .ok_or("native probe SSID extent")?;
            if !ssid.is_empty() && ssid != SSID {
                return Ok((Vec::new(), false));
            }
            let mut response = self.ap.beacon();
            response[0] = 0x50;
            response[4..10].copy_from_slice(&frame[10..16]);
            return Ok((vec![response], false));
        }
        if frame.len() == 20 && frame[..2] == [0x84, 0] {
            let ssn = u16::from_le_bytes([frame[18], frame[19]]);
            let control = u16::from_le_bytes([frame[16], frame[17]]);
            let tid = (control >> 12) as usize;
            if frame[4..10] != AP
                || frame[10..16] != self.plan.station
                || control & 0x0fff != 4
                || tid >= 6
                || tid != 0 && !self.any_tid
                || ssn & 15 != 0
                || self.tx_next_sequence[tid] != Some(ssn >> 4)
            {
                return Err("native BAR current source SSN/peer");
            }
            self.tx_ba_controls.push(frame.to_vec());
            let mut reply = vec![0x94, 0, 0, 0];
            reply.extend_from_slice(&self.plan.station);
            reply.extend_from_slice(&AP);
            reply.extend_from_slice(&control.to_le_bytes());
            reply.extend_from_slice(&ssn.to_le_bytes());
            reply.extend_from_slice(&[0; 8]);
            return Ok((vec![reply], self.hold_tx_ba));
        }
        if frame.len() < 24 || frame[4..10] != AP || frame[10..16] != self.plan.station {
            return Err("native AP peer identity");
        }
        if matches!(frame[0], 0x48 | 0xc8) {
            if narf_wireless::conn_monitor::null_frame_qos(frame) != Some(self.qos)
                || self.ap.phase() != ApPhase::Authorized
                || self.qos && frame[22..24] != [0, 0]
            {
                return Err("native connection poll form/phase");
            }
            self.nulls.push(frame.to_vec());
            return Ok((Vec::new(), self.hold_nulls));
        }
        if frame[0] == 0xd0 {
            if frame.len() == 33 && frame[24..26] == [3, 0] {
                let p = u16::from_le_bytes([frame[27], frame[28]]);
                let window = p >> 6;
                let tid = usize::from((p >> 2) & 15);
                let ssn = u16::from_le_bytes([frame[31], frame[32]]);
                let local = self
                    .tx_ba_window
                    .ok_or("unqualified AP received originator request")?;
                if self.ap.phase() != ApPhase::Authorized
                    || !self.qos
                    || self.ht.is_none()
                    || p & 3 != 2
                    || tid >= 6
                    || tid != 0 && !self.any_tid
                    || !(1..=64).contains(&window)
                    || ssn & 15 != 0
                {
                    return Err("native originator request phase/parameter/SSN");
                }
                self.tx_ba_controls.push(frame.to_vec());
                let selected = local.min(window as u8);
                let mut response = vec![0xd0, 0, 0, 0];
                response.extend_from_slice(&self.plan.station);
                response.extend_from_slice(&AP);
                response.extend_from_slice(&AP);
                response.extend_from_slice(&[0, 0, 3, 1, frame[26]]);
                response.extend_from_slice(&(if selected == 0 { 37u16 } else { 0 }).to_le_bytes());
                response.extend_from_slice(
                    &(2 | (tid as u16) << 2 | u16::from(selected) << 6).to_le_bytes(),
                );
                response.extend_from_slice(&self.tx_ba_timeout.to_le_bytes());
                self.tx_next_sequence[tid] = (selected != 0).then_some(ssn >> 4);
                return Ok((
                    vec![self.tx_ba_override.clone().unwrap_or(response)],
                    self.hold_tx_ba,
                ));
            }
            if frame.len() == 30
                && frame[24..26] == [3, 2]
                && (frame[27] & 8) != 0
                && frame[28..30] == [39, 0]
            {
                let parameter = u16::from_le_bytes([frame[26], frame[27]]);
                let tid = usize::from(parameter >> 12);
                if parameter & 0x0fff != 0x0800 || tid >= 6 || tid != 0 && !self.any_tid {
                    return Err("native originator DELBA TID/reserved/initiator");
                }
                self.tx_ba_controls.push(frame.to_vec());
                self.tx_next_sequence[tid] = None;
                return Ok((Vec::new(), self.hold_tx_ba));
            }
            if frame.len() == 33 && frame[24..26] == [3, 1] && frame[27..29] == [0, 0] {
                let p = u16::from_le_bytes([frame[29], frame[30]]);
                if frame[16..22] != AP
                    || p & 3 != 3
                    || (p >> 2) & 15 >= 8
                    || !(1..=64).contains(&(p >> 6))
                {
                    return Err("native RX BA success parameters");
                }
                self.ba_controls.push(frame.to_vec());
                return Ok((Vec::new(), self.hold_decline));
            }
            if frame.len() == 30 && frame[24..26] == [3, 2] && matches!(frame[28..30], [38 | 39, 0])
            {
                let p = u16::from_le_bytes([frame[26], frame[27]]);
                if frame[16..22] != AP || p & 0xfff != 0 || p >> 12 >= 8 {
                    return Err("native recipient DELBA parameters");
                }
                self.ba_controls.push(frame.to_vec());
                return Ok((Vec::new(), self.hold_decline));
            }
            if frame.len() != 33
                || frame[24..26] != [3, 1]
                || !matches!(frame[27..29], [37 | 38, 0])
            {
                return Err("native ADDBA decline differs");
            }
            self.declines.push(frame.to_vec());
            return Ok((Vec::new(), self.hold_decline));
        }
        if self.ap.phase() != ApPhase::Authorized || matches!(frame[0], 0 | 0xb0) {
            let before = self.ap.phase();
            if frame[0] == 0 {
                let count = frame
                    .get(28..)
                    .ok_or("native association IE extent")?
                    .windows(9)
                    .filter(|w| *w == narf_wireless::wmm::INFORMATION)
                    .count();
                if count > 1 || count == 1 && self.wmm.is_none() {
                    return Err("unexpected native station WMM Information IE");
                }
                self.qos = count == 1;
                self.association = Some(frame.to_vec());
            }
            let mut replies = self
                .ap
                .receive(frame)
                .map_err(|_| "shared AP rejected real native MLME/EAPOL")?;
            for response in &mut replies {
                if response.first() == Some(&0x10) {
                    if let Some(rates) = &self.response_rates {
                        let mut native = response[..30].to_vec();
                        let mut ies = &response[30..];
                        while !ies.is_empty() {
                            let end = 2 + usize::from(*ies.get(1).ok_or("AP response extent")?);
                            let ie = ies.get(..end).ok_or("AP response IE extent")?;
                            if !matches!(ie[0], 1 | 50) {
                                native.extend_from_slice(ie);
                            }
                            ies = &ies[end..];
                        }
                        let split = rates.len().min(8);
                        native.extend_from_slice(&[1, split as u8]);
                        native.extend_from_slice(&rates[..split]);
                        if rates.len() > split {
                            native.extend_from_slice(&[50, (rates.len() - split) as u8]);
                            native.extend_from_slice(&rates[split..]);
                        }
                        *response = native;
                    }
                    if let Some(wmm) = self
                        .response_wmm
                        .as_ref()
                        .map_or(self.wmm.as_ref(), |p| p.as_ref())
                    {
                        response.extend_from_slice(wmm);
                    }
                    if let Some(ht) = &self.ht {
                        response.extend_from_slice(ht);
                    }
                }
            }
            if before == ApPhase::Message2 {
                let key =
                    KeyFrame::decode(frame.get(36..).ok_or("M2 extent")?, 16).ok_or("M2 key")?;
                self.ptk = Some(narf_wireless::eapol::wpa_pmk_to_ptk(
                    KeyMgmt::Psk,
                    &PMK,
                    &AP,
                    &self.plan.station,
                    &ANONCE,
                    &key.key_nonce,
                    16,
                ));
                if let Some(ethernet) = self.m2_data.take() {
                    let original = self.downlink(&ethernet)?;
                    self.m2_original = Some(original.clone());
                    replies.push(original);
                }
            }
            return Ok((replies, before == ApPhase::Message4 && self.hold_m4));
        }
        let header = if self.qos && frame[0] == 0x88 { 26 } else { 24 };
        if header == 26 && frame.len() >= 26 && frame[24] < 8 {
            let tid = usize::from(frame[24]);
            if let Some(expected) = self.tx_next_sequence[tid] {
                if u16::from_le_bytes([frame[22], frame[23]]) >> 4 != expected {
                    return Err("actual negotiated originator SSN/sequence differs");
                }
                self.tx_next_sequence[tid] = Some((expected + 1) & 4095);
            }
        }
        if frame.len() < header
            || !matches!(frame[0], 8 | 0x88)
            || frame[0] == 0x88 && !self.qos
            || header == 26
                && frame[24..26] != [0, 0]
                && !(self.any_tid && frame[24] & 0xf8 == 0 && frame[25] == 0)
            || frame[1] & 3 != 1
            || (frame[1] & 0x40 != 0) != self.ap.protected()
        {
            return Err("native AP data protection/direction");
        }
        let mut body = frame[header..].to_vec();
        if self.ap.protected() {
            let key: &[u8; 16] = self
                .ptk
                .as_ref()
                .ok_or("AP missing uplink TK")?
                .tk
                .as_slice()
                .try_into()
                .map_err(|_| "AP uplink TK extent")?;
            body = narf_wireless::ccmp::unprotect(
                &Ccm,
                &frame[..header],
                key,
                if header == 26 { frame[24] & 15 } else { 0 },
                false,
                &mut self.replay,
                &mut body,
            )
            .map_err(|_| "AP uplink CCMP/MIC/replay")?;
        }
        if body.get(..6) != Some(&[0xaa, 0xaa, 3, 0, 0, 0]) {
            return Err("native AP RFC1042 extent");
        }
        let mut ethernet = frame[16..22].to_vec();
        ethernet.extend_from_slice(&frame[10..16]);
        ethernet.extend_from_slice(&body[6..]);
        if self.qos && header == 24 && ethernet.get(12..14) != Some(&[0x88, 0x8e]) {
            return Err("native WMM non-QoS data is not private EAPOL");
        }
        if self.ap.protected() {
            let protocol = ethernet
                .get(12..14)
                .ok_or("native AP protected EtherType extent")?;
            let pn = u64::from_le_bytes([
                frame[header],
                frame[header + 1],
                frame[header + 4],
                frame[header + 5],
                frame[header + 6],
                frame[header + 7],
                0,
                0,
            ]);
            self.native_tx_pns
                .push((u16::from_be_bytes([protocol[0], protocol[1]]), pn));
        }
        if header == 26 {
            self.tids.push(frame[24]);
            let pn = if self.ap.protected() && frame.len() >= 34 {
                u64::from_le_bytes([
                    frame[26], frame[27], frame[30], frame[31], frame[32], frame[33], 0, 0,
                ])
            } else {
                0
            };
            self.tx_sequences.push((
                frame[24],
                u16::from_le_bytes([frame[22], frame[23]]) >> 4,
                pn,
            ));
        }
        self.uplink.push(ethernet.clone());
        let replies = match self.server.receive(&ethernet) {
            Some(reply) => {
                let actual = self.downlink(&reply)?;
                if self.reorder_downlink {
                    let mut filler = self.plan.station.to_vec();
                    filler.extend_from_slice(&AP);
                    filler.extend_from_slice(&[0x88, 0xb5]);
                    filler.extend_from_slice(b"BA future before DHCP");
                    vec![self.downlink(&filler)?, actual]
                } else {
                    vec![actual]
                }
            }
            None => Vec::new(),
        };
        Ok((replies, self.hold_data))
    }
}

type TestDevice = Device<RadioIo>;
static ACTIVE_TEST: IrqSafeSpinLock<Option<TcbArc<TestDevice>>> = IrqSafeSpinLock::new(None);
fn send(bytes: &[u8], meta: TxMeta) -> Result<(), ()> {
    let device = ACTIVE_TEST.lock().clone().ok_or(())?;
    device.enqueue(bytes, meta)
}
fn drain() -> bool {
    let device = ACTIVE_TEST.lock().clone();
    device.is_some_and(|device| device.drain())
}
fn complete<T>(future: impl Future<Output = T>) -> T {
    let mut future = Box::pin(future);
    for _ in 0..100_000 {
        if let Poll::Ready(value) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            return value;
        }
    }
    panic!("RTL8822CE retained station fixture stalled");
}
struct Harness {
    device: TcbArc<TestDevice>,
    lifecycle: Arc<Lifecycle<RadioIo>>,
    peer: Arc<IrqSafeSpinLock<Peer>>,
    env: Arc<Env>,
    plan: NetworkPlan,
    calibration: narf_capabilities::Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>,
    native_dispatch: bool,
}
impl Harness {
    fn new(protected: bool) -> Self {
        Self::build(protected, OWN, false)
    }
    fn build(protected: bool, own: [u8; 6], native_dispatch: bool) -> Self {
        Self::build_paths(protected, own, native_dispatch, false)
    }
    fn build_paths(protected: bool, own: [u8; 6], native_dispatch: bool, ht2: bool) -> Self {
        Self::build_named(protected, own, native_dispatch, ht2, None)
    }
    fn build_named(
        protected: bool,
        own: [u8; 6],
        native_dispatch: bool,
        ht2: bool,
        name: Option<&'static str>,
    ) -> Self {
        if !native_dispatch {
            assert!(ACTIVE_TEST.lock().is_none());
        }
        let mut io = RadioIo::for_station(own);
        let env = Arc::new(Env {
            clock: io.clock.clone(),
            entropy: AtomicBool::new(true),
            nonce_seed: AtomicU8::new(0x33),
        });
        let peer = Arc::new(IrqSafeSpinLock::new(Peer::for_station(protected, own)));
        let plan = peer.lock().plan;
        let actor = peer.clone();
        io.packets.reaction = Some(Arc::new(move |bytes| {
            actor
                .lock()
                .react(bytes)
                .map_err(|_| crate::rtw88::packet_core::Error::Packet)
        }));
        let lifecycle = Arc::new(Lifecycle::new(0xc822));
        let rebound = name.is_some();
        let name = name.unwrap_or_else(|| narf_net::iface::reserve_name("r88-native%d"));
        let device = TcbArc::new(Device::new(name, own, lifecycle.clone(), env.clone()));
        if native_dispatch {
            crate::rtw88::interface::publish(device.clone()).unwrap();
        } else {
            *ACTIVE_TEST.lock() = Some(device.clone());
            narf_net::iface::register(name, own, send);
            device.admit_for_test();
        }
        if !rebound {
            narf_net::iface::set_link_state(name, true);
        } // operator IFF_UP
        narf_net::iface::set_link_metadata(name, false, None, None);
        narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
        narf_net::iface::install_rx_drain(drain);
        // This exact lifecycle retains the one firmware/radio owner before
        // its first simulated firmware publication and all real packet DMA.
        complete(lifecycle.initialize_bytes(move || Ok(io), super::mac_tests::firmware())).unwrap();
        complete(lifecycle.prepare_mac()).unwrap();
        let factory = super::power_policy_tests::make_factory_paths(0, 60, own, ht2);
        complete(lifecycle.prepare_phy_tables(&factory)).unwrap();
        let board = {
            let retained = lifecycle.retained.try_lock().unwrap();
            let owner = retained.as_ref().unwrap();
            crate::rtw88::power_policy::Board::new(
                &factory,
                owner.phy_info().unwrap(),
                owner.hardware_info().unwrap(),
                owner.image_digest().unwrap(),
            )
            .unwrap()
        };
        let calibration = narf_capabilities::Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        let domain = super::power_policy_tests::domain();
        let source = super::power_policy_tests::source(
            super::power_policy_tests::image(board, &factory),
            calibration,
        );
        let permission =
            complete(lifecycle.qualify_board_with_source(&factory, &domain, source)).unwrap();
        {
            let mut retained = lifecycle.retained.try_lock().unwrap();
            let owner = retained.as_mut().unwrap();
            owner.io.arm_calibration();
            *owner.io.policy.lock() = domain.clone();
        }
        complete(lifecycle.prepare_radio_with_policy(&factory, permission, || Ok(domain.clone())))
            .unwrap();
        complete(device.activate()).unwrap();
        {
            let beacon = peer.lock().ap.beacon();
            let mut retained = lifecycle.retained.try_lock().unwrap();
            retained
                .as_mut()
                .unwrap()
                .io
                .packets
                .receive(&beacon, false, false);
        }
        Self {
            device,
            lifecycle,
            peer,
            env,
            plan,
            calibration,
            native_dispatch,
        }
    }
    fn request(&self) -> AssociateRequest {
        AssociateRequest {
            bssid: AP,
            ssid: SSID.to_vec(),
            frequency_mhz: 2412,
            channel: 1,
            security: if self.peer.lock().ap.protected() {
                SecurityConfig::Wpa2 { psk: PMK }
            } else {
                SecurityConfig::Open
            },
            ie: Vec::new(),
        }
    }
    fn scan(&self) {
        let seen = complete(self.device.scan(ScanRequest {
            ssids: vec![SSID.to_vec()],
            frequencies_mhz: vec![2412],
            channels: vec![1],
            active: false,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: Some(1),
            duration_mandatory: false,
            extra_ies: Vec::new(),
        }))
        .unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].bssid, AP);
        assert_eq!(seen[0].ssid, SSID);
    }
    fn join(&self) {
        self.scan();
        complete(self.device.associate(self.request())).unwrap();
        assert!(self.device.link_up());
        assert_eq!(self.device.connected_bssid(), Some(AP));
    }
    fn model<T>(&self, operation: impl FnOnce(&mut RadioIo) -> T) -> T {
        let mut retained = self.lifecycle.retained.try_lock().unwrap();
        operation(&mut retained.as_mut().unwrap().io)
    }
    fn lifecycle_reclaimable(&self) -> bool {
        let retained = self.lifecycle.retained.try_lock().unwrap();
        retained.as_ref().unwrap().dma_reclaimable()
    }
    fn pump(&self) {
        for _ in 0..16 {
            self.device.drain();
        }
    }
    fn closed(&self) -> bool {
        !self.device.link_up()
            && self.device.connected_bssid().is_none()
            && narf_net::iface::lookup(self.device.name())
                .is_some_and(|iface| iface.link_up && !iface.carrier)
    }
    fn received(&self) -> Vec<Vec<u8>> {
        let mut result = Vec::new();
        let mut slot = self.device.rx_ring().lock();
        let ring = slot.as_mut().unwrap();
        while let Ok(Some(frame)) = ring.try_recv() {
            result.push(frame.payload().to_vec());
        }
        result
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        if self.native_dispatch {
            self.device.withdraw();
        } else {
            narf_net::iface::unregister(self.device.name());
        }
        let mut active = ACTIVE_TEST.lock();
        if active
            .as_ref()
            .is_some_and(|held| TcbArc::ptr_eq(held, &self.device))
        {
            *active = None;
        }
    }
}
fn composition(protected: bool) -> TestResult {
    let h = Harness::new(protected);
    if !h.closed() || narf_net::dhcp::acquire(h.device.name(), 100).is_ok() {
        return TestResult::Fail("RTL8822CE DHCP passed before native association");
    }
    h.join();
    let lease = match narf_net::dhcp::dhcp_acquire(h.device.name(), 0) {
        Ok(lease) => lease,
        Err(_) => return TestResult::Fail("RTL8822CE actual kernel DHCP failed"),
    };
    if !h.plan.matches_lease(&lease) {
        return TestResult::Fail("RTL8822CE native DORA lease differs");
    }
    {
        let peer = h.peer.lock();
        let seen = peer.server.observations();
        if seen.discovers != 1 || seen.requests != 1 || peer.uplink.len() != 2 {
            return TestResult::Fail("RTL8822CE native DHCP receipts differ");
        }
    }
    let uplink = udp_ipv4(
        AP,
        OWN,
        h.plan.lease_ip,
        h.plan.server_ip,
        49152,
        7,
        b"rtw8822ce-native-uplink",
    );
    if narf_net::iface::send_on(h.device.name(), &uplink).is_err() {
        return TestResult::Fail("RTL8822CE native IP TX refused");
    }
    h.pump();
    if h.peer.lock().uplink.last() != Some(&uplink) {
        return TestResult::Fail("RTL8822CE actual DMA IP TX differs");
    }
    let downlink = udp_ipv4(
        OWN,
        AP,
        h.plan.server_ip,
        h.plan.lease_ip,
        7,
        49152,
        b"rtw8822ce-native-downlink",
    );
    let wire = h.peer.lock().downlink(&downlink).unwrap();
    h.model(|io| io.packets.receive(&wire, false, false));
    h.pump();
    if !h.received().contains(&downlink) {
        return TestResult::Fail("RTL8822CE native IP RX differs");
    }
    if complete(h.device.disassociate()).is_err() || !h.closed() || h.model(|io| io.packets.active)
    {
        return TestResult::Fail("RTL8822CE terminal disconnect not parked");
    }
    // rtw_pci_stop + DMA idle proof ran once and released the mappings.
    if !h.model(|io| io.reclaimed && io.quiesces == 1) || !h.lifecycle_reclaimable() {
        return TestResult::Fail("RTL8822CE stopped idle owner kept its DMA retained");
    }
    if h.device.enqueue(&uplink, TxMeta::default()).is_ok() {
        return TestResult::Fail("RTL8822CE disconnected packet publication reopened");
    }
    TestResult::Pass
}
/// Linux `rtw_pci_remove` over a joined station: the shell withdraws, the
/// owner stops and proves DMA idle, and only then is it dropped with its
/// mappings released. No stage or station can start afterwards.
fn smoke_rtw8822ce_removal_withdraws_then_reclaims_after_dma_proof() -> TestResult {
    use crate::rtw88::firmware_lifecycle::Stage;
    let h = Harness::new(false);
    h.join();
    h.device.withdraw();
    let detached = narf_net::iface::lookup(h.device.name()).is_none_or(|iface| !iface.carrier);
    if !h.device.withdrawn()
        || !h.device.closed()
        || h.device.link_up()
        || h.device.connected_bssid().is_some()
        || !detached
        || h.device.enqueue(&[0; 64], TxMeta::default()).is_ok()
    {
        return TestResult::Fail("RTL8822CE removal left the shell open");
    }
    if !complete(h.lifecycle.remove()) {
        return TestResult::Fail("RTL8822CE idle removed owner kept DMA pinned");
    }
    let status = h.lifecycle.status();
    if !h.lifecycle.removed()
        || status.stage != Stage::Failed
        || status.error != Some(crate::rtw88::FirmwareError::Gone)
        || h.lifecycle.retained.try_lock().is_none_or(|o| o.is_some())
    {
        return TestResult::Fail("RTL8822CE removed lifecycle still retains an owner");
    }
    if complete(h.device.associate(h.request())).is_ok() || !complete(h.lifecycle.remove()) {
        return TestResult::Fail("RTL8822CE removed owner reopened");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_removal_withdraws_then_reclaims_after_dma_proof
);
/// Removal whose RXDMA never idles still tears the owner down but keeps
/// every published mapping pinned; a lifecycle removed before any owner
/// existed refuses later initialization.
fn smoke_rtw8822ce_removal_without_dma_proof_pins_and_blocks_initialize() -> TestResult {
    let h = Harness::new(false);
    h.join();
    h.model(|io| io.rx_dma_busy = true);
    h.device.withdraw();
    if complete(h.lifecycle.remove()) {
        return TestResult::Fail("RTL8822CE busy RXDMA removal reported reclaimed");
    }
    drop(h);
    let lifecycle = Lifecycle::<RadioIo>::new(0xc822);
    if !complete(lifecycle.remove())
        || complete(lifecycle.initialize_bytes(|| Ok(RadioIo::new()), Vec::new()))
            != Err(crate::rtw88::FirmwareError::State)
        || lifecycle.retained.try_lock().is_none_or(|o| o.is_some())
    {
        return TestResult::Fail("RTL8822CE removed lifecycle initialized an owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_removal_without_dma_proof_pins_and_blocks_initialize
);
/// A disconnect whose RXDMA never idles still completes, but every
/// published mapping stays retained (no reclaim without the proof).
fn smoke_rtw8822ce_disconnect_without_dma_idle_proof_retains_mappings() -> TestResult {
    let h = Harness::new(false);
    h.join();
    h.model(|io| io.rx_dma_busy = true);
    if complete(h.device.disassociate()).is_err() || !h.closed() {
        return TestResult::Fail("RTL8822CE disconnect failed on a missing DMA proof");
    }
    if h.model(|io| io.reclaimed || io.quiesces != 1) || h.lifecycle_reclaimable() {
        return TestResult::Fail("RTL8822CE busy RXDMA was released");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_disconnect_without_dma_idle_proof_retains_mappings
);
fn smoke_rtw8822ce_earned_native_device_open_kernel_dhcp_ip() -> TestResult {
    composition(false)
}
fn smoke_rtw8822ce_earned_native_device_wpa2_kernel_dhcp_ip() -> TestResult {
    composition(true)
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_earned_native_device_open_kernel_dhcp_ip
);
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_earned_native_device_wpa2_kernel_dhcp_ip
);

fn smoke_rtw8822ce_native_m4_requires_exact_terminal_receipt_and_idle_peer() -> TestResult {
    // Each case traverses the real firmware, factory, calibration, mailbox,
    // DMA, host EAPOL and public Device path before the actual M4 is held.
    for case in 0..4 {
        let h = Harness::new(true);
        h.scan();
        h.peer.lock().hold_m4 = true;
        let controls = h.model(|io| io.packets.controls.clone());
        let mut future = Box::pin(h.device.associate(h.request()));
        for _ in 0..500 {
            if controls.held.load(Ordering::Acquire) {
                break;
            }
            if future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
            {
                return TestResult::Fail("RTL8822CE held M4 completed association");
            }
        }
        if !controls.held.load(Ordering::Acquire)
            || !h.closed()
            || h.peer.lock().ap.phase() != ApPhase::Authorized
            || narf_net::dhcp::acquire(h.device.name(), 100).is_ok()
        {
            return TestResult::Fail("RTL8822CE M4 did not retain an actual closed DMA wait");
        }
        match case {
            0 => {
                drop(future);
                controls.release.store(true, Ordering::Release);
                h.pump();
                if !h.device.closed() || !h.closed() || h.model(|io| io.packets.active) {
                    return TestResult::Fail(
                        "RTL8822CE cancelled M4 later reopened or kept DMA active",
                    );
                }
                continue;
            }
            1 => controls.corrupt_receipt.store(true, Ordering::Release),
            2 => {
                let mut deauth = vec![0xc0, 0, 0, 0];
                deauth.extend_from_slice(&OWN);
                deauth.extend_from_slice(&AP);
                deauth.extend_from_slice(&AP);
                deauth.extend_from_slice(&[0, 0, 1, 0]);
                controls.incoming.lock().push_back(deauth);
            }
            _ => {}
        }
        controls.release.store(true, Ordering::Release);
        let result = complete(future);
        if case == 3 {
            if result.is_err() || !h.device.link_up() {
                return TestResult::Fail("RTL8822CE exact terminal M4 failed to authorize");
            }
            complete(h.device.disassociate()).unwrap();
        } else if result.is_ok() || !h.closed() || h.model(|io| io.packets.active) {
            return TestResult::Fail("RTL8822CE altered M4 or queued peer loss authorized");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_native_m4_requires_exact_terminal_receipt_and_idle_peer
);

fn smoke_rtw8822ce_native_entropy_peer_deadline_and_current_power_close() -> TestResult {
    let h = Harness::new(true);
    h.scan();
    h.env.entropy.store(false, Ordering::Release);
    let before = h.model(|io| io.packets.tx_publications);
    if complete(h.device.associate(h.request())).is_ok()
        || !h.closed()
        || h.model(|io| io.packets.tx_publications) != before
    {
        return TestResult::Fail("RTL8822CE entropy failure published authentication");
    }
    drop(h);
    for case in 0..3 {
        let h = Harness::new(false);
        h.join();
        match case {
            0 => {
                // This used to end the link after 5 s without a beacon. Linux
                // asks the access point first (`ieee80211_mgd_probe_ap`): an
                // ACK for the Null frame keeps the link, and it ends after two
                // Null frames without an ACK.
                h.env.clock.fetch_add(6000, Ordering::AcqRel);
                h.pump();
                if h.closed() || !h.device.link_up() || h.peer.lock().nulls.len() != 1 {
                    return TestResult::Fail(
                        "RTL8822CE missed beacons ended a link whose AP still answers",
                    );
                }
                let before = h.model(|io| {
                    io.packets.controls.silent.store(true, Ordering::Release);
                    io.packets.tx_publications
                });
                h.env.clock.fetch_add(6000, Ordering::AcqRel);
                h.pump();
                if h.model(|io| io.packets.tx_publications) != before + 2 {
                    return TestResult::Fail("RTL8822CE did not ask the silent AP exactly twice");
                }
            }
            1 => h.calibration.revoke(),
            _ => h.model(|io| io.policy.lock().rules.clear()),
        }
        h.pump();
        if !h.closed() || h.model(|io| io.packets.active) {
            return TestResult::Fail(
                "RTL8822CE expired peer or lost current power retained traffic",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_native_entropy_peer_deadline_and_current_power_close
);

/// `ieee80211_is_csa_in_progress`: no poll of the access point starts while a
/// channel switch is on its way, also not while the retune waits for the TX
/// queues. The monitor starts anew on the target.
fn smoke_rtw8822ce_channel_switch_polls_no_access_point_before_its_end() -> TestResult {
    let h = Harness::new(false);
    h.join();
    let before = h.model(|io| {
        io.retune_waits = 3;
        io.packets.tx_publications
    });
    // The access point has left the channel, so its beacons are overdue. The
    // switch runs with the watchdog, up to two seconds late.
    let due = h.env.clock.fetch_add(2000, Ordering::AcqRel) + 2000;
    {
        let mut retained = h.lifecycle.retained.try_lock().unwrap();
        let owner = retained.as_mut().unwrap();
        let station = owner.station.as_deref_mut().unwrap();
        station.switch_for_test(1, due);
    }
    let downlink = udp_ipv4(
        OWN,
        AP,
        h.plan.server_ip,
        h.plan.lease_ip,
        4711,
        9,
        b"during the retune",
    );
    let wire = h.peer.lock().downlink(&downlink).unwrap();
    h.model(|io| io.packets.receive(&wire, false, false));
    if !complete(h.device.watchdog()) {
        return TestResult::Fail("RTL8822CE channel switch did not run");
    }
    if h.closed()
        || !h.device.link_up()
        || h.model(|io| io.retuning || io.retune_waits != 0)
        || h.model(|io| io.packets.tx_publications) != before
    {
        return TestResult::Fail("RTL8822CE channel switch was polled into a disconnect");
    }
    h.pump();
    if !h.device.link_up() || !h.peer.lock().nulls.is_empty() {
        return TestResult::Fail("RTL8822CE monitor did not start anew after the switch");
    }
    if !h.received().contains(&downlink) {
        return TestResult::Fail("RTL8822CE retune lost a received frame");
    }
    h.env.clock.fetch_add(2000, Ordering::AcqRel);
    h.pump();
    if !h.device.link_up() || h.peer.lock().nulls.len() != 1 {
        return TestResult::Fail("RTL8822CE monitor stopped with the channel switch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_channel_switch_polls_no_access_point_before_its_end
);

/// `__ieee80211_suspend` stops and flushes the queues before the driver
/// suspends. A Null frame in flight, or an upload that always has the next
/// frame ready, used to turn a WoW suspend into a cold one, without the link.
fn smoke_rtw8822ce_wow_suspend_waits_for_a_frame_in_flight() -> TestResult {
    let h = Harness::new(false);
    h.join();
    let config = narf_wireless::WowlanConfig {
        disconnect: true,
        magic_packet: true,
        gtk_rekey_failure: false,
        patterns: Vec::new(),
        net_detect: None,
    };
    if h.device.set_wowlan(Some(config)).is_err() {
        return TestResult::Fail("RTL8822CE WoW configuration");
    }
    h.peer.lock().hold_nulls = true;
    h.env.clock.fetch_add(2000, Ordering::AcqRel);
    // Waits behind the Null frame.
    let upload = udp_ipv4(
        AP,
        OWN,
        h.plan.lease_ip,
        h.plan.server_ip,
        49153,
        9,
        b"rtw8822ce-upload",
    );
    if narf_net::iface::send_on(h.device.name(), &upload).is_err() {
        return TestResult::Fail("RTL8822CE upload before the suspend");
    }
    h.pump();
    if h.peer.lock().nulls.len() != 1 || !h.device.link_up() {
        return TestResult::Fail("RTL8822CE connection poll before the suspend");
    }
    let mut suspend = Box::pin(h.device.wow_suspend());
    if suspend
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_ready()
    {
        return TestResult::Fail("RTL8822CE suspend did not wait for the Null frame");
    }
    // The worker is not locked out while the suspend waits. It ends the poll
    // and does not start the next frame.
    h.peer.lock().hold_nulls = false;
    h.model(|io| io.packets.controls.release.store(true, Ordering::Release));
    h.pump();
    let ready = {
        let retained = h.lifecycle.retained.try_lock().unwrap();
        retained.as_ref().unwrap().station_ready()
    };
    if !ready || !h.device.link_up() || h.peer.lock().nulls.len() != 1 {
        return TestResult::Fail("RTL8822CE station not ready after the Null frame");
    }
    if h.peer.lock().uplink.contains(&upload) {
        return TestResult::Fail("RTL8822CE queue ran on during the suspend");
    }
    // A suspend that ends without WoW starts the queue again.
    drop(suspend);
    h.pump();
    if !h.peer.lock().uplink.contains(&upload) || !h.device.link_up() {
        return TestResult::Fail("RTL8822CE queue stayed stopped after the suspend");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_wow_suspend_waits_for_a_frame_in_flight
);

fn smoke_rtw8822ce_native_rekey_missing_m3_expires_despite_fresh_beacons() -> TestResult {
    use narf_wireless::eapol::{
        KI_KEY_ACK, KI_KEY_MIC, KI_KEY_TYPE_PAIRWISE, KI_VERSION_HMAC_SHA1_AES,
    };
    let h = Harness::new(true);
    h.join();
    let before = h.model(|io| io.packets.tx_publications);
    let mut m1 = KeyFrame::empty(16);
    m1.key_information = KI_KEY_TYPE_PAIRWISE | KI_KEY_ACK | KI_VERSION_HMAC_SHA1_AES;
    m1.key_length = 16;
    m1.replay_counter = 3;
    m1.key_nonce = [0xbb; 32];
    let mut ethernet = OWN.to_vec();
    ethernet.extend_from_slice(&AP);
    ethernet.extend_from_slice(&[0x88, 0x8e]);
    ethernet.extend_from_slice(&m1.into_eapol());
    let wire = h.peer.lock().downlink(&ethernet).unwrap();
    h.model(|io| io.packets.receive(&wire, false, false));
    h.pump();
    let m2 = h.peer.lock().uplink.last().cloned().unwrap_or_default();
    let reply = m2.get(18..).and_then(|bytes| KeyFrame::decode(bytes, 16));
    if reply.is_none_or(|key| key.replay_counter != 3 || key.key_information & KI_KEY_MIC == 0)
        || m2.get(12..14) != Some(&[0x88, 0x8e])
        || h.model(|io| io.packets.tx_publications) != before + 1
        || !h
            .lifecycle
            .retained
            .try_lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .station_ready()
        || !h.device.link_up()
    {
        return TestResult::Fail("RTL8822CE rekey lacks terminal old-key M2 and reopened old port");
    }
    let start = h.env.clock.load(Ordering::Acquire);
    for delta in [1000, 2000, 3000, 4000, 4999, 5001] {
        h.env.clock.store(start + delta, Ordering::Release);
        let beacon = h.peer.lock().ap.beacon();
        h.model(|io| io.packets.receive(&beacon, false, false));
        h.pump();
        if delta < 5000 && !h.device.link_up() {
            return TestResult::Fail("RTL8822CE rekey prematurely lost established carrier");
        }
    }
    if !h.closed() || h.model(|io| io.packets.active) {
        return TestResult::Fail("RTL8822CE fresh beacons hid whole-rekey M3 timeout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_native_rekey_missing_m3_expires_despite_fresh_beacons
);

fn smoke_rtw8822ce_native_publication_rechecks_actual_calibration_epoch() -> TestResult {
    let h = Harness::new(false);
    h.join();
    let uplink = udp_ipv4(
        AP,
        OWN,
        h.plan.lease_ip,
        h.plan.server_ip,
        49152,
        7,
        b"epoch-edge",
    );
    let mut wrong = uplink.clone();
    wrong[6] ^= 1;
    if h.device.enqueue(&wrong, TxMeta::default()).is_ok()
        || h.device
            .enqueue(
                &uplink,
                TxMeta {
                    tso_mss: Some(100),
                    ..TxMeta::default()
                },
            )
            .is_ok()
    {
        return TestResult::Fail("RTL8822CE queue accepted foreign source or unsupported offload");
    }
    h.device.enqueue(&uplink, TxMeta::default()).unwrap();
    let cap = h.calibration;
    let before = h.model(|io| {
        io.packets.after_descriptor = Some(Arc::new(move || {
            cap.revoke();
        }));
        io.packets.tx_publications
    });
    h.pump();
    if !h.closed()
        || h.model(|io| io.packets.active || io.packets.tx_publications != before)
        || !h.peer.lock().uplink.is_empty()
    {
        return TestResult::Fail("RTL8822CE revoked calibration after BD copy still rang doorbell");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_native_publication_rechecks_actual_calibration_epoch
);

fn smoke_rtw8822ce_native_disconnect_reservation_and_cancel_preserve_cleanup() -> TestResult {
    for cancel in [false, true] {
        let h = Harness::new(false);
        h.join();
        let retained = h.lifecycle.retained.try_lock().unwrap();
        let mut future = Box::pin(h.device.disassociate());
        if future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
            || !h.closed()
            || !h.device.admission().teardown_pending()
            || !retained.as_ref().unwrap().io.packets.active
        {
            return TestResult::Fail("RTL8822CE disconnect failed to reserve before owner wait");
        }
        drop(retained);
        h.pump();
        if !h.model(|io| io.packets.active) {
            return TestResult::Fail(
                "RTL8822CE worker terminalized native owner before media-down",
            );
        }
        if cancel {
            drop(future);
            h.pump();
        } else if complete(future).is_err() {
            return TestResult::Fail("RTL8822CE reserved disconnect could not finish cleanup");
        }
        if !h.closed() || h.model(|io| io.packets.active) || h.device.admission().teardown_pending()
        {
            return TestResult::Fail("RTL8822CE finished or cancelled disconnect retained traffic");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_native_disconnect_reservation_and_cancel_preserve_cleanup
);

fn active_request(ssids: Vec<Vec<u8>>, extra_ies: Vec<u8>) -> ScanRequest {
    ScanRequest {
        ssids,
        frequencies_mhz: vec![2412],
        channels: vec![1],
        active: true,
        random_mac: None,
        colocated_6ghz: false,
        duration_tu: Some(2),
        duration_mandatory: false,
        extra_ies,
    }
}
/// Expected mac80211 software-scan preq for this station, sequence masked.
fn expected_probe(ssid: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut f = vec![0x40, 0, 0, 0];
    f.extend_from_slice(&[255; 6]);
    f.extend_from_slice(&OWN);
    f.extend_from_slice(&[255; 6]);
    f.extend_from_slice(&[0, 0, 0, ssid.len() as u8]);
    f.extend_from_slice(ssid);
    f.extend_from_slice(&[1, 8, 0x02, 0x04, 0x0b, 0x16, 0x0c, 0x12, 0x18, 0x24]);
    f.extend_from_slice(&[50, 4, 0x30, 0x48, 0x60, 0x6c, 3, 1, 1]);
    f.extend_from_slice(extra);
    f
}
fn smoke_rtw8822ce_native_active_scan_probe_response_joins() -> TestResult {
    let h = Harness::new(false);
    // Consume the harness's initial beacon, then age it out (10s lifetime).
    h.scan();
    h.env.clock.fetch_add(20_000, Ordering::AcqRel);
    let passive = complete(h.device.scan(ScanRequest {
        active: false,
        ..active_request(vec![SSID.to_vec()], Vec::new())
    }));
    if !passive.is_ok_and(|seen| seen.is_empty()) || !h.peer.lock().probes.is_empty() {
        return TestResult::Fail("RTL8822CE passive scan transmitted or kept stale BSS");
    }
    let vendor = [221, 4, 0x00, 0x10, 0x18, 0x02];
    let before = h.model(|io| io.packets.descriptors.len());
    let seen = match complete(h.device.scan(active_request(
        vec![b"other".to_vec(), SSID.to_vec()],
        vendor.to_vec(),
    ))) {
        Ok(seen) => seen,
        Err(_) => return TestResult::Fail("RTL8822CE active channel1 scan failed"),
    };
    if seen.len() != 1 || seen[0].bssid != AP || seen[0].ssid != SSID {
        return TestResult::Fail("RTL8822CE active scan missed the probe response");
    }
    let probes = h.peer.lock().probes.clone();
    if probes.len() != 2 {
        return TestResult::Fail("RTL8822CE active scan probe count differs");
    }
    for (probe, ssid) in probes.iter().zip([&b"other"[..], SSID]) {
        let mut masked = probe.clone();
        masked[22..24].fill(0);
        if masked != expected_probe(ssid, &vendor) || probe[22] & 15 != 0 {
            return TestResult::Fail("RTL8822CE native probe request bytes differ");
        }
    }
    if probes[0][22..24] == probes[1][22..24] {
        return TestResult::Fail("RTL8822CE probes reused a management sequence number");
    }
    let descriptors = h.model(|io| io.packets.descriptors[before..].to_vec());
    if descriptors.len() != 2
        || descriptors.iter().any(|d| {
            let word = |i: usize| u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
            word(0) & (1 << 24) == 0 || (word(4) >> 8) & 31 != 18 || word(8) & (1 << 19) != 0
        })
    {
        return TestResult::Fail("RTL8822CE probe descriptor lacks BMC/MGMT or requested CCX");
    }
    if complete(h.device.associate(h.request())).is_err()
        || !h.device.link_up()
        || h.device.connected_bssid() != Some(AP)
    {
        return TestResult::Fail("RTL8822CE could not join a probe-response BSS");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_native_active_scan_probe_response_joins
);

/// `randomized_scan_mac`: `rtw_core_scan_start` points port0 `REG_MACID`
/// (0x610) at the random SA for the scan; `rtw_core_scan_complete`
/// restores the own address. The AP answers the random SA.
fn smoke_rtw8822ce_native_random_mac_scan_restores_port_address() -> TestResult {
    let h = Harness::new(false);
    h.scan();
    h.env.clock.fetch_add(20_000, Ordering::AcqRel);
    let random = narf_wireless::scan::ScanRandomMac {
        addr: [0x0a, 0x0b, 0, 0, 0, 0],
        mask: [0xff, 0xff, 0, 0, 0, 0],
    };
    let seen = complete(h.device.scan(ScanRequest {
        random_mac: Some(random),
        ..active_request(vec![SSID.to_vec()], Vec::new())
    }));
    if !seen.is_ok_and(|s| s.len() == 1 && s[0].bssid == AP) {
        return TestResult::Fail("RTL8822CE random-MAC scan missed the probe response");
    }
    let probes = h.peer.lock().probes.clone();
    let Some(sa) = probes.first().map(|p| p[10..16].to_vec()) else {
        return TestResult::Fail("RTL8822CE random-MAC scan sent no probe");
    };
    if sa[..2] != [0x0a, 0x0b] || sa == OWN {
        return TestResult::Fail("RTL8822CE probe SA is not the masked random address");
    }
    let port: Vec<u8> = (0..6)
        .map(|i| h.model(|io| io.register(0x610 + i) as u8))
        .collect();
    if port != OWN {
        return TestResult::Fail("RTL8822CE port0 MAC not restored after random scan");
    }
    if !h.model(|io| io.port_writes.contains(&sa[0])) {
        return TestResult::Fail("RTL8822CE port0 MAC never followed the random scan SA");
    }
    // Ordinary scans and association keep the own address afterwards.
    if complete(h.device.associate(h.request())).is_err() || !h.device.link_up() {
        return TestResult::Fail("RTL8822CE could not join after a random-MAC scan");
    }
    let assoc = h.peer.lock().association.clone().unwrap_or_default();
    if assoc.get(10..16) != Some(&OWN[..]) {
        return TestResult::Fail("RTL8822CE associated with the random scan address");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/random_scan",
    smoke_rtw8822ce_native_random_mac_scan_restores_port_address
);

fn smoke_rtw8822ce_native_active_scan_refuses_policy_and_unsupported_requests() -> TestResult {
    let h = Harness::new(false);
    for request in [
        ScanRequest {
            random_mac: Some(narf_wireless::scan::ScanRandomMac {
                addr: [3, 0, 0, 0, 0, 0],
                mask: [0xff, 0, 0, 0, 0, 0],
            }),
            ..active_request(Vec::new(), Vec::new())
        },
        active_request(vec![Vec::new(); 5], Vec::new()),
        ScanRequest {
            channels: vec![6],
            frequencies_mhz: vec![2437],
            ..active_request(Vec::new(), Vec::new())
        },
        ScanRequest {
            active: false,
            ..active_request(Vec::new(), vec![221, 3, 0, 0x10, 0x18])
        },
        active_request(Vec::new(), vec![0, 2, b'x', b'y']),
        active_request(Vec::new(), vec![221, 9, 0]),
    ] {
        if complete(h.device.scan(request)).is_ok() || !h.peer.lock().probes.is_empty() {
            return TestResult::Fail("RTL8822CE admitted an unsupported active scan request");
        }
    }
    // Rejected requests are refused before the owner is touched; the
    // station still completes a later active scan.
    if complete(h.device.scan(active_request(Vec::new(), Vec::new())))
        .map_or(true, |seen| seen.len() != 1)
        || h.peer.lock().probes.len() != 1
    {
        return TestResult::Fail("RTL8822CE request validation disturbed the station");
    }
    // Current regulatory policy is rechecked before the next probe DMA.
    h.model(|io| io.policy.lock().rules[0].flags = narf_wireless::reg::RegFlags::NO_IR);
    let before = h.model(|io| io.packets.tx_publications);
    if complete(h.device.scan(active_request(Vec::new(), Vec::new()))).is_ok()
        || h.model(|io| io.packets.tx_publications) != before
        || h.peer.lock().probes.len() != 1
    {
        return TestResult::Fail("RTL8822CE probed on a NO_IR policy");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw88/station",
    smoke_rtw8822ce_native_active_scan_refuses_policy_and_unsupported_requests
);
