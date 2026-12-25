// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

use super::*;
use alloc::sync::Arc;
use core::{
    cell::Cell,
    future::Future,
    pin::pin,
    sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    task::{Context, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};

// A native model contains large packet/BA owners. All shared preparation
// boundaries return a heap owner so nested fixtures cannot accumulate
// several by-value Session return places on the kernel boot stack.
type NativeSession = alloc::boxed::Box<Session<Model>>;

#[path = "ap_runtime_tests.rs"]
mod ap_runtime_tests;
#[path = "p2p_native_tests.rs"]
mod p2p;
#[path = "p2p_management_model.rs"]
mod p2p_management_model;

#[path = "active_scan_tests.rs"]
mod active_scan_tests;
#[path = "rxd_fields_tests.rs"]
mod rxd_fields_tests;
#[path = "sched_scan_tests.rs"]
mod sched_scan_tests;

#[path = "amsdu_rx_tests.rs"]
mod amsdu_rx_tests;

#[path = "cipher_tests.rs"]
mod cipher_tests;
#[path = "dfs_tests.rs"]
mod dfs_tests;
#[path = "dynamic_wmm_tests.rs"]
mod dynamic_wmm_tests;
#[path = "eht_tests.rs"]
mod eht_tests;
#[path = "frag_tests.rs"]
mod frag_tests;
#[path = "greenfield_tests.rs"]
mod greenfield_tests;
#[path = "he_tests.rs"]
mod he_tests;
#[path = "ht20_tests.rs"]
mod ht20_tests;
#[path = "ht40_tests.rs"]
mod ht40_tests;
#[path = "ht_protection_tests.rs"]
mod ht_protection_tests;
#[path = "join_retry_tests.rs"]
mod join_retry_tests;
#[path = "key_replace_tests.rs"]
mod key_replace_tests;
#[path = "monitor_tests.rs"]
mod monitor_tests;
#[path = "pmf_tests.rs"]
mod pmf_tests;
#[path = "receive_epoch_tests.rs"]
mod receive_epoch_tests;
#[path = "rx_ba_tests.rs"]
mod rx_ba_tests;
#[path = "rx_fragment_tests.rs"]
mod rx_fragment_tests;
#[path = "six_ghz_tests.rs"]
mod six_ghz_tests;
#[path = "station_stats_tests.rs"]
mod station_stats_tests;
#[path = "system_pm_tests.rs"]
mod system_pm_tests;
#[path = "tx_ba_restart_tests.rs"]
mod tx_ba_restart_tests;
#[path = "tx_ba_tests.rs"]
mod tx_ba_tests;
#[path = "tx_nss_tests.rs"]
mod tx_nss_tests;
#[path = "tx_pipeline_station_tests.rs"]
mod tx_pipeline_station_tests;
#[path = "vht160_tests.rs"]
mod vht160_tests;
#[path = "vht_tests.rs"]
mod vht_tests;
#[path = "wmm_regulatory_tests.rs"]
mod wmm_regulatory_tests;
#[path = "wmm_tests.rs"]
mod wmm_tests;

fn mt76_late_preflight_retry_and_owned_start_survive_cancelled_waiter() -> TestResult {
    let allocations = Cell::new(0);
    // The exact queued-start constructor used by public provisioning must not
    // begin a session for missing or malformed firmware. A later valid pair
    // can enter the same queue without a reset or an earlier owner to recover.
    // Boxed like Transport's session: a Session<Model> by value put this
    // KeyWork::prepare instance over the kernel frame budget.
    for missing in [true, false] {
        let attempt = KeyWork::prepare(
            || {
                let image = if missing {
                    Err(Error::InvalidFirmware)
                } else {
                    Firmware::prepare(&[], &[])
                }?;
                allocations.set(allocations.get() + 1);
                Ok(Session::new_boxed(Model::new(), image))
            },
            |session| alloc::boxed::Box::pin(async move { (session, Ok(())) }),
        );
        if !matches!(attempt, Err(Error::InvalidFirmware)) || allocations.get() != 0 {
            return TestResult::Fail("MT76 preflight consumed an owner before valid assets");
        }
    }
    let mut work = KeyWork::prepare(
        || {
            let image = firmware(32);
            allocations.set(allocations.get() + 1);
            Ok(Session::new_boxed(Model::new(), image))
        },
        |mut session| {
            alloc::boxed::Box::pin(async move {
                let result = async {
                    session.run().await?;
                    // Cancel a waiter between firmware DMA and radio setup.
                    narf_scheduler::yield_now().await;
                    session.initialize_radio().await.map(|_| ())
                }
                .await;
                (session, result)
            })
        },
    )
    .unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut waiter = pin!(poll_fn(|cx| work.poll(cx)));
        if waiter.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("MT76 staged startup skipped cancellation boundary");
        }
    }
    for _ in 0..1000 {
        if work.poll(&mut cx).is_ready() {
            break;
        }
    }
    let Some((mut session, result)) = work.completed.take() else {
        return TestResult::Fail("MT76 cancelled waiter lost retained initial startup");
    };
    if result.is_err()
        || allocations.get() != 1
        || !matches!(session.state, State::RadioReady(_))
        || session.station.security.is_some()
        || run(session.run()) != Err(Error::Busy)
    {
        return TestResult::Fail("MT76 staged startup replayed or published invalid radio state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/firmware",
    mt76_late_preflight_retry_and_owned_start_survive_cancelled_waiter
);

pub(super) fn firmware(bytes: usize) -> Firmware {
    let mut patch = vec![0u8; 96 + 64 + bytes];
    patch[44..48].copy_from_slice(&1u32.to_be_bytes());
    patch[96..100].copy_from_slice(&2u32.to_be_bytes());
    patch[100..104].copy_from_slice(&160u32.to_be_bytes());
    patch[104..108].copy_from_slice(&(bytes as u32).to_be_bytes());
    patch[108..112].copy_from_slice(&0x900000u32.to_be_bytes());
    patch[112..116].copy_from_slice(&(bytes as u32).to_be_bytes());
    patch[116..120].copy_from_slice(&u32::MAX.to_be_bytes());
    patch[160..].fill(0x55);
    let mut ram = vec![0u8; bytes + 40 + 36];
    ram[..bytes].fill(0xaa);
    ram[bytes + 16..bytes + 20].copy_from_slice(&0x400000u32.to_le_bytes());
    ram[bytes + 20..bytes + 24].copy_from_slice(&(bytes as u32).to_le_bytes());
    ram[bytes + 40 + 2] = 1;
    ram[bytes + 40 + 3] = 1;
    Firmware::prepare(&patch, &ram).unwrap()
}
fn test_permission() -> crate::mt7921::association::TxPermission {
    test_permission_for(6)
}
fn test_permission_for(channel: u8) -> crate::mt7921::association::TxPermission {
    crate::mt7921::association::TxPermission::from_domain(
        &narf_wireless::reg::RegulatoryDomain {
            country_code: *b"US",
            rules: vec![narf_wireless::reg::RegRule {
                freq_start_mhz: if channel <= 11 { 2402 } else { 5170 },
                freq_end_mhz: if channel <= 11 { 2472 } else { 5895 },
                max_bandwidth_mhz: 20,
                max_power_dbm: 17,
                flags: narf_wireless::reg::RegFlags::empty(),
                dfs_cac_ms: 0,
            }],
        },
        channel,
    )
    .unwrap()
}

fn ap_eapol_frame(own: [u8; 6], ap: [u8; 6], pdu: &[u8]) -> Vec<u8> {
    let mut frame = super::wrap_eapol_frame(ap, own, pdu);
    frame[1] = 2; // FromDS, not a reflected station transmission.
    frame[16..22].copy_from_slice(&ap);
    frame
}

fn event(cmd: u8, seq: u8, status: u8) -> Vec<u8> {
    let mut event = vec![0; 36];
    event[..4].copy_from_slice(&((7u32 << 27) | 36).to_le_bytes());
    event[24..26].copy_from_slice(&12u16.to_le_bytes());
    event[28] = if cmd == 0x10 { 4 } else { 1 };
    event[29] = seq;
    event[32] = status;
    event
}
#[derive(Debug, Default)]
struct RocModel {
    hold: AtomicBool,
    seen: AtomicBool,
    fault: AtomicU32,
    interval_ms: AtomicU32,
}
#[derive(Debug)]
struct Model {
    vif_bands: [u8; 4],
    beacon_monitor: super::beacon::Monitor,
    chip_id: u16,
    phy_capability: Option<[u8; 12]>,
    ap_hold: Option<Arc<ap_runtime_tests::Hold>>,
    p2p_hold: Option<Arc<ap_runtime_tests::Hold>>,
    packet_hold: Option<Arc<ap_runtime_tests::Hold>>,
    roc: Option<Arc<RocModel>>,
    ap_timing_pause: Option<u64>,
    ap_timing: Option<(u32, u32, u32, u16)>,
    receive_epoch: u64,
    receive_open: bool,
    captured_packets: VecDeque<CapturedData>,
    p2p_capture: super::p2p_management_capture::Queue,
    p2p_tx: Option<Arc<p2p_management_model::Observer>>,
    ticks: Cell<u64>,
    tick_step_ns: u64,
    /// Model the native owner with no interrupt line (`Hardware::irq`
    /// `None`): `park` is the hardware's polled-owner sleep, and time is
    /// the monotonic clock rather than ticks.
    polled_owner: bool,
    pace: super::Pace,
    management_stall_after: Option<usize>,
    ba_error_tag: Option<u16>,
    tx_ba_offer: Option<(u16, u16)>,
    tx_ba_status: u16,
    tx_ba_fault: u8,
    tx_ba_native: bool,
    tx_ba_native_tids: u8,
    tx_ba_late_rx: VecDeque<Vec<u8>>,
    data_aggregation: Vec<bool>,
    data_ba_disabled: Vec<bool>,
    entropy_fail: bool,
    entropy_calls: usize,
    live: bool,
    owner: Retained<Lease>,
    active: bool,
    frames: Vec<(bool, Vec<u8>)>,
    replies: VecDeque<Vec<u8>>,
    loaded: bool,
    tx_stall: bool,
    completion_budget: Option<usize>,
    completion_status: u8,
    tx_stall_after: Option<usize>,
    management_resume: Option<u64>,
    management_rates: Vec<u16>,
    data_protection: Vec<bool>,
    data_qos: Vec<bool>,
    wmm_reply: Option<Vec<u8>>,
    ht_reply: Option<Vec<u8>>,
    vht_reply: Option<Vec<u8>>,
    stall_edca: bool,
    edca_progress_fault: u8,
    deny_tx_after: Option<usize>,
    tx_policy: Option<Arc<CurrentPolicy>>,
    /// Keep the fixture AP after the station's closing deauth, for tests
    /// that reconnect to it (they restart its phase themselves).
    keep_access_point: bool,
    station_channel: u8,
    rx_stall: bool,
    idle_stall: bool,
    malformed: bool,
    semaphore: u8,
    notifications: usize,
    /// The MCU event ID of those notifications (seq 0, unsolicited).
    notification_eid: u8,
    revoke_on_submit: bool,
    wtbl_stall: bool,
    wtbl_clears: Vec<u8>,
    /// `frames.len()` when each WTBL clear was issued, to order it
    /// against the MCU commands around it.
    wtbl_clear_marks: Vec<usize>,
    /// The Protected bit of every station data frame on the management
    /// path (EAPOL), in submission order.
    eapol_protection: Vec<bool>,
    clc_result: bool,
    packets: VecDeque<Vec<u8>>,
    scan_stall: bool,
    reg_reply_fault: u8,
    resources: Arc<AtomicUsize>,
    psk: [u8; 32],
    anonce: [u8; 32],
    ap_mac: [u8; 6],
    own_mac: [u8; 6],
    /// KCK and KEK of the last PTK this model's authenticator derived, so a
    /// test can build the Group Key Handshake that follows.
    kck: Vec<u8>,
    kek: Vec<u8>,
    access_point: Option<narf_wifi_fixtures::FakeAp>,
    recovery_trace: Vec<(&'static str, u64)>,
    reset_asserted_at: Option<u64>,
    reset_stall: bool,
    /// When set, the next N WFSYS resets never report INIT_DONE and the
    /// ones after them do (`reset_stall` per assert).
    failed_resets: Option<usize>,
    link_stall: bool,
    pm: PowerModel,
    data_tids: Vec<u8>,
    /// The vif index (`OWN_MAC`) of every station/AP TX submission.
    tx_vifs: Vec<u8>,
    hw_amsdu: bool,
    data_amsdu: Vec<bool>,
    sequence: crate::mt7921::tx_sequence::Owner,
    tx_status: VecDeque<Vec<u8>>,
    data_headers: Vec<[u8; 64]>,
    /// The next N station management frames are lost on air: the fixture
    /// AP never sees them and their TX status reports no ACK (status 1).
    mlme_ack: Option<bool>,
    suppress_mlme_status: bool,
    unacked_management: usize,
    /// Restricts `unacked_management` to frames whose first byte (frame
    /// control) is this; others are delivered.
    unacked_kind: Option<u8>,
    /// The next N fixture-AP replies are lost on air after the AP took
    /// (and ACKed) the frame they answer.
    lost_replies: usize,
    /// TX statuses for submitted-but-unacknowledged management frames.
    unacked_status: VecDeque<u8>,
    /// The next (Re)Association Requests are refused by the fixture AP's
    /// address with this status and optional association comeback time
    /// (TUs); the AP itself keeps waiting for an association.
    assoc_refusals: VecDeque<(u16, Option<u32>)>,
}
#[path = "associated_scan_tests.rs"]
mod associated_scan_tests;
#[path = "wowlan_model.rs"]
mod wowlan_model;
#[path = "wowlan_tests.rs"]
mod wowlan_tests;
/// Low-power state of the model device, for system suspend/resume.
#[derive(Debug, Default)]
struct PowerModel {
    wow: wowlan_model::Fixture,
    trace: Vec<&'static str>,
    dma_enabled: bool,
    firmware_owned: bool,
    lose_dma: bool,
    lose_firmware: bool,
    firmware_own_stall: bool,
    driver_own_stall: bool,
}
impl Model {
    fn model_data(
        &mut self,
        frame: &[u8],
        protected: bool,
        qos: bool,
        tid: u8,
    ) -> Result<(), Error> {
        self.check()?;
        if self.access_point.as_ref().is_some_and(|ap| {
            ap.phase() != narf_wifi_fixtures::ApPhase::Authorized || ap.protected() != protected
        }) {
            return Err(Error::Bounds);
        }
        let mut header = if qos {
            crate::mt7921::packet_tx::ethernet_tid(frame, 0x1000, 1, 1, protected, tid)?
        } else {
            crate::mt7921::packet_tx::ethernet(frame, 0x1000, 1, 1, protected)?
        };
        if qos && self.hw_amsdu {
            crate::mt7921::packet_tx::set_hw_amsdu(&mut header);
        }
        if qos {
            if let Some(pid) = self.sequence.pid(tid)? {
                crate::mt7921::tx_sequence::request(&mut header, pid)?;
                self.sequence.begin(tid, 1)?;
            }
        }
        self.data_amsdu
            .push(u32::from_le_bytes(header[28..32].try_into().unwrap()) & (1 << 10) != 0);
        self.data_headers.push(header);
        self.frames.push((false, frame.to_vec()));
        self.data_protection.push(protected);
        self.data_qos.push(qos);
        self.data_aggregation.push(false);
        self.data_ba_disabled.push(header[15] & 0x10 != 0);
        Ok(())
    }
    fn new() -> Self {
        let resources = Arc::new(AtomicUsize::new(1));
        Self {
            chip_id: 0,
            vif_bands: [crate::mt7921::regs::MT7925_BAND_AUTO; 4],
            beacon_monitor: Default::default(),
            phy_capability: None,
            ap_hold: None,
            p2p_hold: None,
            packet_hold: None,
            roc: None,
            ap_timing_pause: None,
            ap_timing: None,
            receive_epoch: 0,
            receive_open: false,
            captured_packets: VecDeque::new(),
            p2p_capture: super::p2p_management_capture::Queue::new(),
            p2p_tx: None,
            ticks: Cell::new(0),
            tick_step_ns: 1_000_000,
            management_stall_after: None,
            ba_error_tag: None,
            tx_ba_offer: None,
            tx_ba_status: 0,
            tx_ba_fault: 0,
            tx_ba_native: false,
            tx_ba_native_tids: 0,
            tx_ba_late_rx: VecDeque::new(),
            data_aggregation: Vec::new(),
            data_ba_disabled: Vec::new(),
            entropy_fail: false,
            entropy_calls: 0,
            live: true,
            owner: Retained {
                storage: Some(Lease(resources.clone())),
                published: false,
            },
            active: false,
            frames: Vec::new(),
            replies: VecDeque::new(),
            loaded: false,
            tx_stall: false,
            completion_budget: None,
            completion_status: 0,
            tx_stall_after: None,
            management_resume: None,
            management_rates: Vec::new(),
            data_protection: Vec::new(),
            data_qos: Vec::new(),
            wmm_reply: None,
            ht_reply: None,
            vht_reply: None,
            stall_edca: false,
            edca_progress_fault: 0,
            deny_tx_after: None,
            tx_policy: None,
            keep_access_point: false,
            station_channel: 6,
            rx_stall: false,
            idle_stall: false,
            malformed: false,
            semaphore: 2,
            notifications: 0,
            notification_eid: 1,
            revoke_on_submit: false,
            wtbl_stall: false,
            wtbl_clears: Vec::new(),
            wtbl_clear_marks: Vec::new(),
            eapol_protection: Vec::new(),
            clc_result: false,
            packets: VecDeque::new(),
            scan_stall: false,
            reg_reply_fault: 0,
            resources,
            psk: [0; 32],
            anonce: [0; 32],
            ap_mac: [0; 6],
            own_mac: [0; 6],
            kck: Vec::new(),
            kek: Vec::new(),
            access_point: None,
            recovery_trace: Vec::new(),
            reset_asserted_at: None,
            reset_stall: false,
            failed_resets: None,
            link_stall: false,
            pm: PowerModel::default(),
            data_tids: Vec::new(),
            tx_vifs: Vec::new(),
            hw_amsdu: false,
            data_amsdu: Vec::new(),
            sequence: crate::mt7921::tx_sequence::Owner::new(),
            tx_status: VecDeque::new(),
            data_headers: Vec::new(),
            mlme_ack: None,
            suppress_mlme_status: false,
            unacked_management: 0,
            unacked_kind: None,
            lost_replies: 0,
            unacked_status: VecDeque::new(),
            assoc_refusals: VecDeque::new(),
            polled_owner: false,
            pace: super::Pace::default(),
        }
    }
}
#[derive(Debug)]
struct Lease(Arc<AtomicUsize>);

struct CurrentPolicy {
    database: narf_wireless::reg::db::Database,
    hold_bss_ack: AtomicBool,
}
impl core::fmt::Debug for CurrentPolicy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CurrentPolicy")
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.store(0, Ordering::SeqCst);
    }
}
impl Backend for Model {
    fn vif_bands(&mut self) -> &mut [u8; 4] {
        &mut self.vif_bands
    }
    fn beacon_monitor(&mut self) -> &mut super::beacon::Monitor {
        &mut self.beacon_monitor
    }
    fn chip_id(&self) -> Result<u16, Error> {
        Ok(self.chip_id)
    }
    fn random_bytes(&mut self, out: &mut [u8]) -> Result<(), Error> {
        self.entropy_calls += 1;
        // Explicit deterministic model boundary, never a native fallback.
        out.fill(0x73);
        if self.entropy_fail {
            Err(Error::EntropyUnavailable)
        } else {
            Ok(())
        }
    }
    fn now_ns(&self) -> u64 {
        if self.polled_owner {
            return narf_time::wall::monotonic_ns();
        }
        let now = self.ticks.get();
        self.ticks.set(now + self.tick_step_ns);
        now
    }
    fn park(&mut self, cx: &mut core::task::Context<'_>) -> bool {
        self.polled_owner && super::polled_park(&mut self.pace, cx)
    }
    fn check(&self) -> Result<(), Error> {
        if self.live {
            Ok(())
        } else {
            Err(Error::Authority)
        }
    }
    fn regulatory_domain(&self) -> Result<Arc<narf_wireless::reg::RegulatoryDomain>, Error> {
        self.tx_policy
            .as_ref()
            .map_or_else(narf_wireless::reg::db::snapshot, |policy| {
                policy.database.snapshot()
            })
            .ok_or(Error::Authority)
    }
    fn check_tx_permission(
        &self,
        permission: crate::mt7921::association::TxPermission,
    ) -> Result<(), Error> {
        self.check()?;
        if let Some(policy) = &self.tx_policy {
            current_station_permission(permission, policy.database.snapshot())?;
        }
        if self
            .deny_tx_after
            .is_some_and(|limit| self.frames.len() >= limit)
        {
            Err(Error::Authority)
        } else {
            Ok(())
        }
    }
    fn quiesce(&mut self) -> Result<(), Error> {
        Ok(())
    }
    fn idle(&mut self) -> Result<bool, Error> {
        Ok(!self.idle_stall)
    }
    fn initialize(&mut self) -> Result<(), Error> {
        self.recovery_trace.push(("initialize", self.ticks.get()));
        self.owner.published = true;
        Ok(())
    }
    fn request_driver_own(&mut self) -> Result<(), Error> {
        if !self.pm.driver_own_stall {
            self.pm.firmware_owned = false;
        }
        Ok(())
    }
    fn driver_owned(&mut self) -> Result<bool, Error> {
        Ok(!self.pm.firmware_owned)
    }
    fn fw_state(&mut self) -> Result<u32, Error> {
        Ok(if self.loaded { 3 } else { 1 })
    }
    fn submit(&mut self, scatter: bool, frame: &[u8]) -> Result<(), Error> {
        if self.active {
            return Err(Error::Busy);
        }
        self.active = true;
        self.frames.push((scatter, frame.to_vec()));
        if !scatter {
            let cmd = frame[36];
            if cmd == 2 {
                self.loaded = true;
            }
            if cmd != 4 {
                for _ in 0..self.notifications {
                    let mut notification = event(1, 0, 0);
                    notification[28] = self.notification_eid;
                    self.replies.push_back(notification);
                }
                self.notifications = 0;
                let status = if cmd == 0x10 {
                    if frame[64] == 1 {
                        self.semaphore
                    } else {
                        3
                    }
                } else {
                    0
                };
                let mut reply = event(cmd, frame[39], status);
                if frame[43] == 7 {
                    let mut result = [0u8; 8];
                    result[0] = frame[34];
                    if frame[34..36] == [3, 0]
                        && self.ba_error_tag.is_some_and(|tag| {
                            let mut rest = &frame[56..];
                            while let Some(header) = rest.get(..4) {
                                let length =
                                    usize::from(u16::from_le_bytes([header[2], header[3]]));
                                if length < 4 || length > rest.len() {
                                    return false;
                                }
                                if header[..2] == tag.to_le_bytes() {
                                    return true;
                                }
                                rest = &rest[length..];
                            }
                            false
                        })
                    {
                        result[4..8].copy_from_slice(&1u32.to_le_bytes());
                    }
                    if frame[34..36] == [3, 0]
                        && frame
                            .get(56..64)
                            // CONNAC2 12-byte or MT7925 UNI 16-byte
                            // STA_REC_BA: tid, ba_type, amsdu, ba_en alike.
                            .is_some_and(|b| {
                                b[..2] == [6, 0]
                                    && matches!(b[2..4], [12, 0] | [16, 0])
                                    && b[4] < 8
                                    && b[5] == 1
                            })
                        && result[4..] == [0; 4]
                    {
                        let tid = frame[60];
                        if frame[63] != 0 {
                            self.tx_ba_native_tids |= 1 << tid;
                        } else {
                            self.tx_ba_native_tids &= !(1 << tid);
                        }
                        self.tx_ba_native = self.tx_ba_native_tids & 1 != 0;
                        if self.tx_ba_native {
                            self.packets.append(&mut self.tx_ba_late_rx);
                        }
                    }
                    if frame[34..36] == [0x16, 0] && frame.get(52..54) == Some(&[1, 0]) {
                        // MT7925 may produce SCAN_DONE before acknowledging SCAN_REQ.
                        let mut payload = [0; 16];
                        payload[0] = frame[48];
                        payload[6] = 12;
                        let mut done = runtime_event(0x0e, 0, 0, &payload);
                        done[30] = 4;
                        self.replies.push_back(done);
                    }
                    reply = runtime_event(1, frame[39], 0, &result);
                } else if cmd == 3 {
                    let mut done = [0u8; 8];
                    done[0] = frame[64];
                    reply = runtime_event(0x0d, 0, 0, &done);
                } else if cmd == 0x8a {
                    let mut caps = capabilities();
                    if let Some(phy) = self.phy_capability {
                        caps[26..38].copy_from_slice(&phy);
                    }
                    if self.clc_result {
                        caps[55] |= 1;
                    }
                    reply = runtime_event(0x8a, frame[39], 0, &caps);
                } else if cmd == 0xc0 {
                    let mut reg = [0; 8];
                    reg[..4].copy_from_slice(&frame[64..68]);
                    reg[4..].copy_from_slice(&0x01020304u32.to_le_bytes());
                    reply = runtime_event(5, frame[39], 0, &reg);
                    match self.reg_reply_fault {
                        1 => reply[36] ^= 1,
                        2 => reply[28] = 6,
                        3 => {
                            reply.pop();
                            reply[24..26].copy_from_slice(&19u16.to_le_bytes());
                        }
                        _ => {}
                    }
                } else if cmd == 0xed && frame[41] == 1 {
                    let mut block = [0u8; 24];
                    block[..4].copy_from_slice(&frame[64..68]);
                    block[4] = 1;
                    block[19] = 1; // hardware type at 0x55b
                    reply = runtime_event(0xed, frame[39], 1, &block);
                } else if cmd == 0xed {
                    reply = runtime_event(0xed, frame[39], 0, &[]);
                } else if cmd == 0x5c {
                    let mut info = [0u8; 72];
                    info[6] = 68;
                    info[8] = 0x12;
                    reply = runtime_event(0x80, frame[39], 0, &info);
                }
                if self.malformed {
                    reply.truncate(10);
                }
                if !(cmd == 0x5c && frame[71] == 0
                    || cmd == 0x0f
                    || cmd == 0xca
                    || cmd == 0x5d
                    || cmd == 0x1b
                    || cmd == 0x1d
                    || cmd == 0xb0
                    || cmd == 0x61
                    || cmd == 0x62
                    || cmd == 0x16
                    || cmd == 0x17
                    || cmd == 3 && self.scan_stall)
                {
                    self.replies.push_back(reply);
                }
            }
        }
        if frame.len() == 76
            && frame[43] == 7
            && frame[34..36] == [0x27, 0]
            && frame[52..56] == [0, 0, 24, 0]
        {
            if let Some(model) = &self.roc {
                let fault = model.fault.load(Ordering::Acquire);
                if fault != 5 {
                    let mut grant = vec![0; 24];
                    grant[6..8].copy_from_slice(&20u16.to_le_bytes());
                    grant[8] = frame[56];
                    grant[9] = frame[57];
                    grant[11] = frame[58];
                    grant[13] = frame[60];
                    grant[15] = frame[62];
                    grant[17] = frame[67];
                    grant[18] = 0xff;
                    let reported = model.interval_ms.load(Ordering::Acquire);
                    let interval = if reported == 0 {
                        u32::from_le_bytes(frame[68..72].try_into().unwrap())
                    } else {
                        reported
                    };
                    grant[20..24].copy_from_slice(&interval.to_le_bytes());
                    if fault == 2 {
                        grant[11] ^= 1;
                    }
                    let mut event = runtime_event(0x27, 0, 0, &grant);
                    if fault != 3 {
                        event[30] |= 4;
                    }
                    if fault == 4 {
                        event.truncate(59);
                    }
                    if fault == 1 {
                        let mut old = event.clone();
                        old[45] ^= 0x80;
                        self.replies.push_back(old);
                    }
                    self.replies.push_back(event);
                }
            }
        }
        if self
            .tx_stall_after
            .is_some_and(|limit| self.frames.len() >= limit)
        {
            self.tx_stall = true;
        }
        if self.stall_edca && frame.get(36) == Some(&0x1d) {
            self.tx_stall = true;
        }
        if self.edca_progress_fault != 0 && frame.get(36) == Some(&0x1d) {
            self.reg_reply_fault = self.edca_progress_fault;
        }
        if self.revoke_on_submit {
            self.live = false;
        }
        Ok(())
    }
    fn tx_complete(&mut self, _: bool) -> Result<bool, Error> {
        if self.tx_stall {
            Ok(false)
        } else {
            self.active = false;
            Ok(true)
        }
    }
    fn receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if self
            .replies
            .front()
            .is_some_and(|event| event.get(28) == Some(&0x27))
        {
            if let Some(model) = &self.roc {
                model.seen.store(true, Ordering::Release);
                if model.hold.load(Ordering::Acquire) {
                    return Ok(None);
                }
            }
        }
        if self.frames.last().is_some_and(|(_, f)| {
            f.len() == 84 && f[43] == 7 && f[34..36] == [2, 0] && f[52..56] == [0, 0, 32, 0]
        }) {
            if let Some(hold) = &self.p2p_hold {
                hold.seen.store(true, Ordering::Release);
                if !hold.release.load(Ordering::Acquire) {
                    return Ok(None);
                }
            }
        }
        if self.frames.last().is_some_and(|(_, f)| {
            f.len() >= 54
                && f[43] == 7
                && (f.len() == 578 && f[34..36] == [2, 0] && f[52..54] == [7, 0]
                    || f.len() == 88 && f[34..36] == [3, 0] && f[50] == 2)
        }) {
            if let Some(hold) = &self.ap_hold {
                hold.seen.store(true, Ordering::Release);
                if !hold.release.load(Ordering::Acquire) {
                    return Ok(None);
                }
            }
        }
        if self.pm.wow.hold_offload_ack.load(Ordering::Acquire)
            && self.frames.last().is_some_and(|(_, frame)| {
                frame.len() >= 48 && frame[43] == 7 && frame[34..36] == [6, 0]
            })
        {
            return Ok(None);
        }
        let held = self.tx_policy.as_ref().is_some_and(|policy| {
            policy.hold_bss_ack.load(Ordering::SeqCst)
                && self.frames.last().is_some_and(|(_, frame)| {
                    frame.len() == 92 && frame[34..36] == [2, 0] && frame[43] == 7 && frame[88] == 1
                })
        });
        if self.rx_stall || held {
            Ok(None)
        } else {
            Ok(self.replies.pop_front())
        }
    }
    fn receive_data(&mut self) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.receive_data_captured()?.map(|packet| packet.bytes))
    }
    fn receive_data_captured(&mut self) -> Result<Option<CapturedData>, Error> {
        if let Some(packet) = self.captured_packets.pop_front() {
            return Ok(Some(packet));
        }
        Ok(self.packets.pop_front().map(|bytes| {
            self.p2p_capture.copy(&bytes, self.ticks.get());
            CapturedData {
                bytes,
                epoch: self.receive_epoch,
                port_open: self.receive_open,
            }
        }))
    }
    fn close_p2p_capture(&mut self) {
        self.p2p_capture.close();
    }
    fn configure_p2p_capture(
        &mut self,
        spec: Option<super::p2p_management_capture::Spec>,
    ) -> Result<(), Error> {
        self.p2p_capture.close();
        let Some(spec) = spec else {
            return Ok(());
        };
        self.check()?;
        let cut = self.packets.len();
        for _ in 0..cut {
            let bytes = self.packets.pop_front().ok_or(Error::Ring)?;
            self.captured_packets.push_back(CapturedData {
                bytes,
                epoch: self.receive_epoch,
                port_open: self.receive_open,
            });
        }
        self.p2p_capture.open_after_cut(spec, self.ticks.get())
    }
    fn receive_p2p_management(
        &mut self,
    ) -> Result<Option<super::p2p_management_capture::Captured>, Error> {
        self.check()?;
        if let Some(observer) = &self.p2p_tx {
            self.packets.append(&mut observer.received.lock());
        }
        if let Some(packet) = self.p2p_capture.pop() {
            return Ok(Some(packet));
        }
        for _ in 0..16 {
            let Some(bytes) = self.packets.pop_front() else {
                break;
            };
            self.p2p_capture.copy(&bytes, self.ticks.get());
            if self.captured_packets.len() == 32 {
                self.captured_packets.pop_front();
            }
            self.captured_packets.push_back(CapturedData {
                bytes,
                epoch: self.receive_epoch,
                port_open: self.receive_open,
            });
        }
        Ok(self.p2p_capture.pop())
    }
    fn close_receive_capture(&mut self, epoch: u64) {
        self.receive_epoch = epoch;
        self.receive_open = false;
    }
    fn open_receive_capture(&mut self, epoch: u64) -> Result<(), Error> {
        self.check()?;
        if epoch == 0 || epoch != self.receive_epoch {
            return Err(Error::Busy);
        }
        self.receive_open = true;
        Ok(())
    }
    fn release(&mut self) -> Result<(), Error> {
        self.recovery_trace.push(("release", self.ticks.get()));
        self.owner.published = false;
        Ok(())
    }
    fn suspend_dma(&mut self) -> Result<(), Error> {
        self.check()?;
        self.pm.trace.push("dma-off");
        self.pm.dma_enabled = false;
        Ok(())
    }
    fn request_firmware_own(&mut self) -> Result<(), Error> {
        self.check()?;
        self.pm.trace.push("fw-own");
        if !self.pm.firmware_own_stall {
            self.pm.firmware_owned = true;
        }
        Ok(())
    }
    fn firmware_owned(&mut self) -> Result<bool, Error> {
        Ok(self.pm.firmware_owned)
    }
    fn prepare_wake_route(
        &mut self,
        target: narf_power::system_pm::SystemSleepState,
    ) -> Result<(), Error> {
        self.wow_prepare_route(target)
    }
    fn arm_wake_route(
        &mut self,
        target: narf_power::system_pm::SystemSleepState,
    ) -> Result<(), Error> {
        self.wow_arm_route(target)
    }
    fn wake_power_settled(&self) -> bool {
        self.wow_settled()
    }
    fn enter_wake_d3hot(&mut self) -> Result<(), Error> {
        self.wow_enter_d3hot()
    }
    fn verify_wake_d3hot(&mut self) -> Result<(), Error> {
        self.wow_verify_d3hot()
    }
    fn begin_wake_d0(&mut self) -> Result<bool, Error> {
        self.wow_begin_d0()
    }
    fn verify_wake_d0(&mut self) -> Result<(), Error> {
        self.wow_verify_d0()
    }
    fn disarm_wake_route(&mut self) -> Result<(), Error> {
        self.wow_disarm_route()
    }
    fn restore_bus(&mut self) -> Result<(), Error> {
        self.check()?;
        self.pm.trace.push("bus");
        // The platform transition happened between suspend and this call.
        if self.pm.lose_firmware {
            self.loaded = false;
        }
        Ok(())
    }
    fn dma_needs_reinit(&mut self) -> Result<bool, Error> {
        Ok(self.pm.lose_dma)
    }
    fn reinit_dma(&mut self) -> Result<(), Error> {
        if self.pm.dma_enabled || !self.owner.published {
            return Err(Error::Busy);
        }
        self.pm.trace.push("reinit");
        self.pm.lose_dma = false;
        self.active = false;
        self.replies.clear();
        self.packets.clear();
        self.p2p_capture.close();
        self.pm.dma_enabled = true;
        Ok(())
    }
    fn resume_dma(&mut self) -> Result<(), Error> {
        if !self.owner.published {
            return Err(Error::Busy);
        }
        self.pm.trace.push("dma-on");
        self.pm.dma_enabled = true;
        Ok(())
    }
    fn park_bus_master(&mut self) -> Result<(), Error> {
        self.recovery_trace.push(("park", self.ticks.get()));
        self.check()
    }
    fn assert_reset(&mut self) -> Result<(), Error> {
        if let Some(remaining) = self.failed_resets.as_mut() {
            self.reset_stall = *remaining > 0;
            *remaining = remaining.saturating_sub(1);
        }
        self.reset_asserted_at = Some(self.ticks.get());
        self.recovery_trace.push(("assert", self.ticks.get()));
        self.check()
    }
    fn request_link_own(&mut self) -> Result<(), Error> {
        self.recovery_trace.push(("wake", self.ticks.get()));
        self.check()
    }
    fn link_owned(&mut self) -> Result<bool, Error> {
        Ok(!self.link_stall)
    }
    fn release_reset(&mut self) -> Result<(), Error> {
        let since = self.reset_asserted_at.ok_or(Error::Register)?;
        if self.ticks.get().saturating_sub(since) < 50_000_000 {
            return Err(Error::Register);
        }
        self.recovery_trace.push(("deassert", self.ticks.get()));
        self.check()
    }
    fn reset_done(&mut self) -> Result<bool, Error> {
        Ok(!self.reset_stall)
    }
    fn recycle(&mut self) -> Result<(), Error> {
        if self.owner.published {
            return Err(Error::Busy);
        }
        self.recovery_trace.push(("recycle", self.ticks.get()));
        self.ap_timing = None;
        self.ap_timing_pause = None;
        self.sequence.firmware_reset();
        self.tx_status.clear();
        self.active = false;
        self.loaded = false;
        self.replies.clear();
        self.packets.clear();
        self.tx_stall = false;
        self.rx_stall = false;
        self.management_resume = None;
        Ok(())
    }
    fn pause_ap_timing(&mut self) -> Result<(), Error> {
        self.check()?;
        self.ap_timing_pause = Some(self.ticks.get());
        Ok(())
    }
    fn finish_ap_timing(&mut self, five: bool, short_slot: bool) -> Result<(), Error> {
        self.check()?;
        if self
            .ap_timing_pause
            .is_none_or(|began| self.ticks.get().saturating_sub(began) < 1_000)
        {
            return Err(Error::Timeout);
        }
        let short = five || short_slot;
        self.ap_timing = Some((
            231 | 48 << 16,
            60 | 28 << 16,
            360 | 2 << 10
                | if five { 16 << 16 } else { 10 << 16 }
                | if short { 9 << 24 } else { 20 << 24 },
            if short { 0x49 } else { 3 },
        ));
        self.ap_timing_pause = None;
        Ok(())
    }
    fn configure_mac(&mut self) -> Result<(), Error> {
        self.check()
    }
    fn clear_wtbl(&mut self, index: u8) -> Result<(), Error> {
        if index >= 20 {
            return Err(Error::Bounds);
        }
        self.check()?;
        self.wtbl_clears.push(index);
        self.wtbl_clear_marks.push(self.frames.len());
        Ok(())
    }
    fn wtbl_idle(&mut self) -> Result<bool, Error> {
        Ok(!self.wtbl_stall)
    }
    fn submit_management(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        frame: &[u8],
        wcid: u16,
        rate: crate::mt7921::association::LegacyRate,
    ) -> Result<(), Error> {
        self.check()?;
        // A Protected data frame (EAPOL once the PTK is installed) is
        // encrypted by the hardware with the WCID's key; what the AP takes
        // after its decrypt is the plaintext frame. Record the request and
        // keep the decrypted view for the log and the fixture AP.
        let decrypted;
        let frame = if frame.first().is_some_and(|fc| fc & 0x0c == 0x08) {
            let protected = frame.get(1).is_some_and(|flags| flags & 0x40 != 0);
            self.eapol_protection.push(protected);
            if protected {
                let mut copy = frame.to_vec();
                copy[1] &= !0x40;
                decrypted = copy;
                &decrypted[..]
            } else {
                frame
            }
        } else {
            frame
        };
        self.tx_vifs.push(vif.index());
        self.management_rates.push(rate.hardware());
        self.frames.push((false, frame.to_vec()));
        let mlme = matches!(frame.first(), Some(0xb0 | 0x00 | 0x20));
        if mlme {
            self.mlme_ack = (!self.suppress_mlme_status).then_some(true);
        }
        if self.unacked_management > 0
            && self
                .unacked_kind
                .is_none_or(|kind| frame.first() == Some(&kind))
        {
            self.unacked_management -= 1;
            if mlme {
                self.mlme_ack = (!self.suppress_mlme_status).then_some(false);
            } else {
                self.unacked_status.push_back(1);
            }
            return Ok(());
        }
        if frame.first() == Some(&0xc0) {
            if let Some(ap) = &self.access_point {
                // The shared AP speaks auth/association/EAPOL through its
                // Authorized phase, not disconnect. This native adapter
                // validates the exact closing frame and retires that fixture
                // peer; it adds no production RX or cleanup acceptance.
                let beacon = ap.beacon();
                // Under PMF the closing deauth is CCMP protected (Protected bit).
                let protected = if ap.pmf() { 0x40 } else { 0 };
                if ap.phase() != narf_wifi_fixtures::ApPhase::Authorized
                    || frame.len() != 26
                    || frame[1..4] != [protected, 0, 0]
                    || frame[4..10] != beacon[10..16]
                    || frame[10..16] != [2, 0x11, 0x22, 0x33, 0x44, 0x55]
                    || frame[16..22] != beacon[10..16]
                    || frame[22..26] != [0, 0, 3, 0]
                {
                    return Err(Error::Bounds);
                }
                if !self.keep_access_point {
                    self.access_point = None;
                }
                return Ok(());
            }
        }
        if frame.first() == Some(&0xd0) {
            if let Some(ap) = &self.access_point {
                let beacon = ap.beacon();
                let protected = if ap.pmf() { 0x40 } else { 0 };
                // SA Query Response (category 8, action 1) under PMF.
                if ap.pmf()
                    && frame.len() == 28
                    && frame[1..4] == [0x40, 0, 0]
                    && frame[4..10] == beacon[10..16]
                    && frame[16..22] == beacon[10..16]
                    && frame[24..26] == [8, 1]
                {
                    return Ok(());
                }
                if ap.phase() != narf_wifi_fixtures::ApPhase::Authorized
                    // 36: an ADDBA response to an HE peer, with the extension.
                    || !matches!(frame.len(), 30 | 33 | 36)
                    || frame[1..4] != [protected, 0, 0]
                    || frame[4..10] != beacon[10..16]
                    || frame[10..16] != [2, 0x11, 0x22, 0x33, 0x44, 0x55]
                    || frame[16..22] != beacon[10..16]
                {
                    return Err(Error::Bounds);
                }
                if frame.len() == 30 {
                    let parameters = u16::from_le_bytes([frame[26], frame[27]]);
                    // A DELBA carries one of the QoS reason codes mac80211
                    // sends: QSTA_LEAVE_QBSS (36, teardown), QSTA_NOT_USE
                    // (37), QSTA_REQUIRE_SETUP (38, aggregation without an
                    // agreement) or QSTA_TIMEOUT (39). The AP takes any of
                    // them (`ieee80211_process_delba` ignores the reason).
                    let reason = u16::from_le_bytes([frame[28], frame[29]]);
                    if frame[24..26] != [3, 2]
                        || parameters & 0x7ff != 0
                        || parameters >> 12 >= 8
                        || !(36..=39).contains(&reason)
                    {
                        return Err(Error::Bounds);
                    }
                } else if frame[24..26] == [3, 0] {
                    let parameters = u16::from_le_bytes([frame[27], frame[28]]);
                    let tid = (parameters >> 2) & 15;
                    if tid >= 8
                        || parameters & !0x3c != 0x1003
                        || frame[29..31] != [0; 2]
                        || frame[31] & 15 != 0
                    {
                        return Err(Error::Bounds);
                    }
                    if let Some((window, timeout)) = self.tx_ba_offer {
                        let mut reply = vec![0; 33];
                        reply[0] = 0xd0;
                        reply[4..10].copy_from_slice(&frame[10..16]);
                        reply[10..16].copy_from_slice(&frame[4..10]);
                        reply[16..22].copy_from_slice(&frame[16..22]);
                        reply[24..27].copy_from_slice(&[3, 1, frame[26]]);
                        reply[27..29].copy_from_slice(&self.tx_ba_status.to_le_bytes());
                        reply[29..31].copy_from_slice(&(2 | tid << 2 | window << 6).to_le_bytes());
                        reply[31..33].copy_from_slice(&timeout.to_le_bytes());
                        match self.tx_ba_fault {
                            1 => reply[26] = reply[26].wrapping_add(1),
                            2 => reply[29] ^= 4,
                            3 => reply[29] |= 1,
                            4 => reply[29] &= !2,
                            5 => reply[4] ^= 2,
                            _ => {}
                        }
                        let mut native = descriptor(&reply);
                        // The reactive AP response belongs to the original
                        // management submit's peer, not always HOME WCID1.
                        // RXD1 WLAN_IDX is bits9:0 (connac2_mac.h).
                        if wcid > 0x3ff {
                            return Err(Error::Bounds);
                        }
                        native[4..8].copy_from_slice(&u32::from(wcid).to_le_bytes());
                        native[12..16]
                            .copy_from_slice(&(u32::from(self.station_channel) << 8).to_le_bytes());
                        if self.tx_ba_fault == 6 {
                            native[12..16].copy_from_slice(&(11u32 << 8).to_le_bytes());
                        }
                        if self.tx_ba_fault == 7 {
                            native[8..12].copy_from_slice(&0u32.to_le_bytes());
                        }
                        self.packets.push_back(native);
                    }
                } else if frame[24..26] != [3, 1] {
                    return Err(Error::Bounds);
                } else if matches!(frame[27..29], [37, 0] | [38, 0]) {
                    if frame[29] & !0x3e != 0 || frame[30..33] != [0; 3] {
                        return Err(Error::Bounds);
                    }
                } else if frame[27..29] == [0; 2] {
                    let parameters = u16::from_le_bytes([frame[29], frame[30]]);
                    let window = parameters >> 6;
                    let tid = ((parameters >> 2) & 15) as u8;
                    if parameters & 2 == 0
                        || tid >= 8
                        || !(1..=256).contains(&window) // HE peers: IEEE80211_MAX_AMPDU_BUF_HE
                        || !self.frames.iter().any(|(_, f)| {
                            // CONNAC2 12-byte STA_REC_BA carries the
                            // response's A-MSDU bit; the MT7925 UNI 16-byte
                            // record has amsdu = 0 (mac80211 RX_START).
                            (f.len() == 68
                                && f[56..60] == [6, 0, 12, 0]
                                && f[62] == u8::from(parameters & 1 != 0)
                                || f.len() == 72 && f[56..60] == [6, 0, 16, 0] && f[62] == 0)
                                && f[34..36] == [3, 0]
                                && f[60] == tid
                                && f[63] == 1 << tid
                                && f[66..68] == window.to_le_bytes()
                        })
                    {
                        return Err(Error::Bounds);
                    }
                } else {
                    return Err(Error::Bounds);
                }
                return Ok(()); // Bound firmware adapter, not a new AP/port authority.
            }
        }
        if matches!(frame.first(), Some(0x00 | 0x20)) && frame.len() >= 24 {
            if let (Some(ap), Some(&(status, comeback))) =
                (&self.access_point, self.assoc_refusals.front())
            {
                // hostapd `send_assoc_resp` refusing the request: the
                // matching response subtype, status, AID 0 and, for
                // WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY, the Timeout
                // Interval element (type 3, association comeback time).
                let bssid = ap.beacon()[10..16].to_vec();
                self.assoc_refusals.pop_front();
                let mut reply = vec![frame[0] + 0x10, 0, 0, 0];
                reply.extend_from_slice(&frame[10..16]);
                reply.extend_from_slice(&bssid);
                reply.extend_from_slice(&bssid);
                reply.extend_from_slice(&[0, 0, 0x11, 0]);
                reply.extend_from_slice(&status.to_le_bytes());
                reply.extend_from_slice(&[0, 0]);
                if let Some(tu) = comeback {
                    reply.extend_from_slice(&[56, 5, 3]);
                    reply.extend_from_slice(&tu.to_le_bytes());
                }
                let mut packet = vec![0u8; 32 + reply.len()];
                let len = packet.len();
                packet[..4].copy_from_slice(&((2u32 << 27) | len as u32).to_le_bytes());
                packet[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
                packet[8..12].copy_from_slice(&(1u32 << 30).to_le_bytes());
                packet[12..16]
                    .copy_from_slice(&(u32::from(self.station_channel) << 8).to_le_bytes());
                packet[28..32].copy_from_slice(&0x00007864u32.to_le_bytes());
                packet[32..].copy_from_slice(&reply);
                self.packets.push_back(packet);
                return Ok(());
            }
        }
        if let Some(ap) = &mut self.access_point {
            let replies = ap.receive(frame).map_err(|_| Error::Bounds)?;
            for mut reply in replies {
                if self.lost_replies > 0 {
                    self.lost_replies -= 1;
                    continue;
                }
                if reply.first() == Some(&0x10) {
                    if let Some(parameters) = &self.wmm_reply {
                        reply.extend_from_slice(parameters);
                    }
                    if let Some(ht) = &self.ht_reply {
                        reply.extend_from_slice(ht);
                    }
                    if let Some(vht) = &self.vht_reply {
                        reply.extend_from_slice(vht);
                    }
                }
                let mut packet = vec![0u8; 32 + reply.len()];
                let len = packet.len();
                packet[..4].copy_from_slice(&((2u32 << 27) | len as u32).to_le_bytes());
                packet[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
                packet[8..12].copy_from_slice(&(1u32 << 30).to_le_bytes());
                packet[12..16]
                    .copy_from_slice(&(u32::from(self.station_channel) << 8).to_le_bytes());
                packet[28..32].copy_from_slice(&0x00007864u32.to_le_bytes());
                if self.vht_reply.is_some() {
                    packet[24..28].copy_from_slice(&((1u32 << 24) | 11).to_le_bytes());
                    // actual basic6Mbps OFDM metadata.
                }
                packet[32..].copy_from_slice(&reply);
                self.packets.push_back(packet);
            }
            return Ok(());
        }
        if self.psk != [0u8; 32] {
            if let Some(eapol) = super::extract_eapol(frame) {
                if let Some(m2) = eapol
                    .get(4..)
                    .and_then(|b| narf_wireless::eapol::KeyFrame::decode(b, 16))
                {
                    if m2.has_mic() && !m2.key_ack() && m2.key_nonce != [0u8; 32] {
                        let snonce = m2.key_nonce;
                        struct TestHmac;
                        impl narf_wireless::eapol::HmacPrimitive for TestHmac {
                            fn out_len(&self) -> usize {
                                20
                            }
                            fn mac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
                                narf_crypto::pbkdf2_sha1::hmac_sha1(key, data).to_vec()
                            }
                        }
                        let ptk = narf_wireless::eapol::derive_ptk(
                            &TestHmac,
                            &self.psk,
                            &self.ap_mac,
                            &self.own_mac,
                            &self.anonce,
                            &snonce,
                            16,
                        );
                        let mut m3 = narf_wireless::eapol::KeyFrame::empty(16);
                        m3.descriptor_type = narf_wireless::eapol::KEY_DESCRIPTOR_RSN;
                        m3.key_information = narf_wireless::eapol::KI_KEY_TYPE_PAIRWISE
                            | narf_wireless::eapol::KI_KEY_ACK
                            | narf_wireless::eapol::KI_KEY_MIC
                            | narf_wireless::eapol::KI_INSTALL
                            | narf_wireless::eapol::KI_SECURE
                            | narf_wireless::eapol::KI_ENCRYPTED_KEY_DATA
                            | narf_wireless::eapol::KI_VERSION_HMAC_SHA1_AES;
                        m3.key_length = 16;
                        m3.replay_counter = m2.replay_counter + 1;
                        m3.key_nonce = self.anonce;
                        let rsn = narf_wireless::rsn::RsnIe::wpa2_psk_ccmp().encode_body();
                        let mut clear = vec![48, rsn.len() as u8];
                        clear.extend_from_slice(&rsn);
                        clear.extend_from_slice(&[221, 22, 0, 0x0f, 0xac, 1, 1, 0]);
                        clear.extend_from_slice(&[0x77; 16]);
                        if clear.len() % 8 != 0 {
                            clear.push(221);
                        }
                        while clear.len() % 8 != 0 {
                            clear.push(0);
                        }
                        m3.key_data = narf_crypto::aes_kw::aes_wrap(
                            ptk.kek.as_slice().try_into().unwrap(),
                            &clear,
                        )
                        .unwrap();
                        let mut m3_bytes = m3.into_eapol();
                        let mic_full = narf_crypto::pbkdf2_sha1::hmac_sha1(&ptk.kck, &m3_bytes);
                        self.kck = ptk.kck.clone();
                        self.kek = ptk.kek.clone();
                        m3_bytes[81..97].copy_from_slice(&mic_full[..16]);
                        let m3_frame = ap_eapol_frame(self.own_mac, self.ap_mac, &m3_bytes);
                        let mut m3_packet = vec![0u8; 32 + m3_frame.len()];
                        let len = m3_packet.len();
                        m3_packet[..4].copy_from_slice(&((2u32 << 27) | len as u32).to_le_bytes());
                        m3_packet[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
                        m3_packet[8..12].copy_from_slice(&(1u32 << 30).to_le_bytes());
                        m3_packet[12..16]
                            .copy_from_slice(&(u32::from(self.station_channel) << 8).to_le_bytes());
                        m3_packet[28..32].copy_from_slice(&0x00007864u32.to_le_bytes());
                        if self.vht_reply.is_some() {
                            m3_packet[24..28].copy_from_slice(&((1u32 << 24) | 11).to_le_bytes());
                        }
                        m3_packet[32..].copy_from_slice(&m3_frame);
                        self.packets.push_back(m3_packet);
                    }
                }
            }
        }
        Ok(())
    }
    fn submit_fragment(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
    ) -> Result<(), Error> {
        self.check()?;
        self.tx_vifs.push(link.bss());
        let mut header = crate::mt7921::packet_tx::fragment(frame, 0x1000, 1, link.peer().into())?;
        if frame[0] == 0x88 && frame[1] & 4 == 0 {
            let tid = frame[24] & 7;
            if let Some(pid) = self.sequence.pid(tid)? {
                crate::mt7921::tx_sequence::request(&mut header, pid)?;
                self.sequence.begin(tid, 1)?;
            }
        }
        self.data_headers.push(header);
        self.frames.push((false, frame.to_vec()));
        Ok(())
    }
    fn submit_data(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
        qos: bool,
    ) -> Result<(), Error> {
        self.tx_vifs.push(link.bss());
        self.model_data(frame, protected, qos, 0)
    }
    fn submit_ap_frame(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        frame: &[u8],
        wcid: u8,
        rate: crate::mt7921::association::LegacyRate,
    ) -> Result<(), Error> {
        self.check()?;
        self.tx_vifs.push(vif.index());
        let header = super::ap_packet::descriptor_on(vif, frame, 0x1000, 1, wcid, rate)?;
        self.data_headers.push(header);
        self.frames.push((false, frame.to_vec()));
        Ok(())
    }
    fn arm_ap_management(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        wcid: u8,
    ) -> Result<(), Error> {
        self.check()?;
        self.sequence.arm_ap_management_on(vif, wcid)
    }
    fn submit_ap_management(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        frame: &[u8],
        wcid: u8,
        rate: crate::mt7921::association::LegacyRate,
    ) -> Result<(), Error> {
        self.check()?;
        self.tx_vifs.push(vif.index());
        let mut header = super::ap_packet::descriptor_on(vif, frame, 0x1000, 1, wcid, rate)?;
        if let Some(pid) = self.sequence.pid(0)? {
            crate::mt7921::tx_sequence::request(&mut header, pid)?;
            self.sequence.begin(0, 1)?;
        }
        self.data_headers.push(header);
        self.frames.push((false, frame.to_vec()));
        Ok(())
    }
    fn poll_ap_management_ack(&mut self) -> Result<Option<bool>, Error> {
        self.check()?;
        for _ in 0..8 {
            let Some(report) = self.tx_status.pop_front() else {
                break;
            };
            self.sequence.receive(false, &report)?;
        }
        self.sequence.take_ap_ack()
    }
    fn give_up_management_ack(&mut self) -> Result<(), Error> {
        let now = self.now_ns();
        self.sequence.give_up_management_ack(now);
        Ok(())
    }
    fn arm_p2p_management(
        &mut self,
        vif: crate::mt7921::vif_slots::Vif,
        tid: u8,
    ) -> Result<(), Error> {
        self.check()?;
        self.sequence.arm_p2p_management(vif, tid)
    }
    fn submit_p2p_management(
        &mut self,
        frame: &[u8],
        vif: crate::mt7921::vif_slots::Vif,
        rate: crate::mt7921::association::LegacyRate,
    ) -> Result<(), Error> {
        self.check()?;
        let local = frame
            .get(10..16)
            .ok_or(Error::Bounds)?
            .try_into()
            .map_err(|_| Error::Bounds)?;
        let shape = super::p2p_management_tx_wire::Header::prepare(frame, local)?;
        let mut header = super::p2p_management_tx_wire::descriptor(
            frame,
            0x1000,
            1,
            vif,
            rate,
            shape.multicast,
        )?;
        if let Some(pid) = if shape.multicast {
            None
        } else {
            self.sequence.pid(shape.tid)?
        } {
            crate::mt7921::tx_sequence::request(&mut header, pid)?;
            self.sequence.begin(shape.tid, 1)?;
        }
        if let Some(observer) = &self.p2p_tx {
            observer.published.lock().push((header, frame.to_vec()));
        }
        self.data_headers.push(header);
        self.frames.push((false, frame.to_vec()));
        Ok(())
    }
    fn poll_p2p_management_ack(&mut self) -> Result<Option<bool>, Error> {
        self.check()?;
        if let Some(observer) = &self.p2p_tx {
            for _ in 0..8 {
                let Some(report) = observer.reports.lock().pop_front() else {
                    break;
                };
                self.sequence.receive(false, &report)?;
            }
        }
        self.sequence.take_ap_ack()
    }
    fn arm_transmit_sequence(&mut self, tid: u8) -> Result<(), Error> {
        self.check()?;
        self.sequence.arm(tid)
    }
    fn transmit_sequence_published(&self, tid: u8) -> bool {
        self.sequence.published(tid)
    }
    fn poll_transmit_sequence(&mut self, tid: u8) -> Result<Option<u16>, Error> {
        self.check()?;
        for _ in 0..8 {
            let Some(report) = self.tx_status.pop_front() else {
                break;
            };
            self.sequence.receive(false, &report)?;
        }
        self.sequence.take(tid)
    }
    fn cancel_transmit_sequence(&mut self) {
        self.sequence.cancel();
    }
    fn set_hw_amsdu(&mut self, enabled: bool) {
        self.hw_amsdu = enabled;
    }
    fn submit_data_tid(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
        tid: u8,
        _pipelined: bool,
    ) -> Result<(), Error> {
        if tid == 0 {
            return Err(Error::Bounds);
        }
        self.tx_vifs.push(link.bss());
        self.model_data(frame, protected, true, tid)?;
        let header = crate::mt7921::packet_tx::ethernet_tid(
            frame,
            0x1000,
            1,
            link.peer().into(),
            protected,
            tid,
        )?;
        self.data_tids.push(tid);
        *self.data_ba_disabled.last_mut().unwrap() = header[15] & 0x10 != 0;
        Ok(())
    }
    fn submit_data_aggregated(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
    ) -> Result<(), Error> {
        self.submit_data_tid_aggregated(link, frame, protected, 0)
    }
    fn submit_data_tid_aggregated(
        &mut self,
        link: crate::mt7921::vif_slots::Link,
        frame: &[u8],
        protected: bool,
        tid: u8,
    ) -> Result<(), Error> {
        if tid >= 8 || self.tx_ba_native_tids & (1 << tid) == 0 {
            return Err(Error::Bounds);
        }
        self.tx_vifs.push(link.bss());
        self.model_data(frame, protected, true, tid)?;
        let header = crate::mt7921::packet_tx::ethernet_tid_aggregated(
            frame,
            0x1000,
            1,
            link.peer().into(),
            protected,
            tid,
        )?;
        self.data_tids.push(tid);
        *self.data_aggregation.last_mut().unwrap() = true;
        *self.data_ba_disabled.last_mut().unwrap() = header[15] & 0x10 != 0;
        Ok(())
    }
    fn receive_idle(&self) -> Result<bool, Error> {
        self.check()?;
        Ok(self.packets.is_empty() && self.captured_packets.is_empty())
    }
    fn mlme_ack(&self) -> Option<bool> {
        self.mlme_ack
    }
    fn finish_mlme(&mut self, _: bool) {
        self.mlme_ack = None;
    }
    fn management_complete(
        &mut self,
    ) -> Result<Option<crate::mt7921::packet_tx::Completion>, Error> {
        self.check()?;
        if self.p2p_tx.as_ref().is_some_and(|observer| {
            !observer.published.lock().is_empty() && !observer.terminal.load(Ordering::Acquire)
        }) {
            return Ok(None);
        }
        if let Some(hold) = &self.packet_hold {
            hold.seen.store(true, Ordering::Release);
            if !hold.release.load(Ordering::Acquire) {
                return Ok(None);
            }
        }
        if self
            .management_stall_after
            .is_some_and(|after| self.frames.len() >= after)
        {
            return Ok(None);
        }
        if self.tx_stall
            && self
                .management_resume
                .is_none_or(|tick| self.ticks.get() < tick)
        {
            return Ok(None);
        }
        if let Some(budget) = &mut self.completion_budget {
            if *budget == 0 {
                return Ok(None);
            }
            *budget -= 1;
        }
        let completion = crate::mt7921::packet_tx::Completion {
            token: 1,
            status: self
                .unacked_status
                .pop_front()
                .unwrap_or(self.completion_status),
        };
        self.sequence.terminal(completion);
        Ok(Some(completion))
    }
}
fn run<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..20000 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("transport wait was not bounded")
}
fn mcu_firmware_header_matches_linux_and_scatter_is_headerless() -> TestResult {
    let frame = command_frame(0x10, 15, &[1, 0, 0, 0]).unwrap();
    if frame.len() != 68
        || frame[..8] != [68, 0, 0, 0x41, 0, 0, 1, 0x80]
        || frame[32..40] != [36, 0, 0, 0x80, 0x10, 0xa0, 3, 15]
    {
        return TestResult::Fail("MCU TXD differs from Linux connac2 framing");
    }
    let mut session = Session::new(Model::new(), firmware(9000));
    let report = match run(session.run()) {
        Ok(report) => report,
        Err(_) => return TestResult::Fail("firmware boot model failed"),
    };
    let scatter: Vec<_> = session
        .backend
        .frames
        .iter()
        .filter(|frame| frame.0)
        .collect();
    if report.bytes_transferred != 18000
        || scatter.len() != 6
        || scatter
            .iter()
            .any(|(_, frame)| frame.len() > 4096 || !matches!(frame[0], 0x55 | 0xaa))
        || !session.backend.owner.published
        || !matches!(session.state, State::Ready(_))
        || run(session.run()) != Err(Error::Busy)
    {
        return TestResult::Fail("scatter framing, ownership or single-attempt state");
    }
    let commands: Vec<_> = session
        .backend
        .frames
        .iter()
        .filter(|frame| !frame.0)
        .map(|(_, frame)| frame[36])
        .collect();
    if commands != [4, 0x10, 5, 7, 0x10, 1, 2] {
        return TestResult::Fail("firmware command order differs from Linux");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mcu_firmware_header_matches_linux_and_scatter_is_headerless
);

fn mcu_firmware_preflight_rejects_truncation_and_metadata_overlap() -> TestResult {
    let fw = firmware(32);
    for length in [0, 31, 92, 95, 96, 159] {
        if Firmware::prepare(&fw.patch[..length], &fw.ram).is_ok() {
            return TestResult::Fail("truncated patch accepted");
        }
    }
    let mut patch = fw.patch.to_vec();
    patch[100..104].copy_from_slice(&100u32.to_be_bytes());
    if Firmware::prepare(&patch, &fw.ram).is_ok() {
        return TestResult::Fail("patch copied its own metadata");
    }
    let mut ram = fw.ram.to_vec();
    ram[32 + 20..32 + 24].copy_from_slice(&u32::MAX.to_le_bytes());
    if Firmware::prepare(&fw.patch, &ram).is_ok() {
        return TestResult::Fail("RAM region exceeded payload");
    }
    let mut patch = fw.patch.to_vec();
    patch[44..48].copy_from_slice(&u32::MAX.to_be_bytes());
    if Firmware::prepare(&patch, &fw.ram).is_ok() {
        return TestResult::Fail("patch region count overflow");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mcu_firmware_preflight_rejects_truncation_and_metadata_overlap
);

fn mcu_firmware_timeouts_and_revocation_preserve_published_memory() -> TestResult {
    for failure in 0..5 {
        let mut model = Model::new();
        let expected = match failure {
            0 => {
                model.tx_stall = true;
                Error::Timeout
            }
            1 => {
                model.rx_stall = true;
                Error::Timeout
            }
            2 => {
                model.malformed = true;
                Error::MalformedEvent
            }
            3 => {
                model.revoke_on_submit = true;
                Error::Authority
            }
            _ => {
                model.semaphore = 0;
                Error::Rejected(0)
            }
        };
        let resources = model.resources.clone();
        let mut session = Session::new(model, firmware(32));
        if run(session.run()) != Err(expected)
            || !matches!(session.state, State::Failed { .. })
            || run(session.run()) != Err(Error::Busy)
        {
            return TestResult::Fail("failed session continued/replayed");
        }
        drop(session);
        if resources.load(Ordering::SeqCst) != 1 {
            return TestResult::Fail("failure released published buffers");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mcu_firmware_timeouts_and_revocation_preserve_published_memory
);

fn mcu_firmware_cancelled_future_cannot_replay_or_free_dma() -> TestResult {
    let mut model = Model::new();
    model.tx_stall = true;
    let resources = model.resources.clone();
    let mut session = Session::new(model, firmware(32));
    {
        let mut future = pin!(session.run());
        if future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            return TestResult::Fail("stalled submission completed");
        }
    }
    if session.state != State::Running(Stage::Restart) || run(session.run()) != Err(Error::Busy) {
        return TestResult::Fail("cancelled firmware sequence replayed");
    }
    drop(session);
    if resources.load(Ordering::SeqCst) != 1 {
        return TestResult::Fail("cancellation freed DMA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mcu_firmware_cancelled_future_cannot_replay_or_free_dma
);

/// Linux `mt7921_mcu_rx_event` frees an unsolicited event no owner reads
/// (`mt7921_mcu_rx_unsolicited_event`); a stream of them never fills the
/// mailbox. A kept one (SCAN_DONE) stays bounded.
fn mcu_firmware_notifications_are_bounded_and_patch_skip_is_explicit() -> TestResult {
    let mut model = Model::new();
    model.notifications = 2;
    model.semaphore = 1;
    let mut session = Session::new(model, firmware(32));
    if !matches!(
        run(session.run()),
        Ok(Report {
            patch_already_loaded: true,
            bytes_transferred: 32,
            ..
        })
    ) || !session.events.is_empty()
    {
        return TestResult::Fail("patch skip, or a notification no owner reads was kept");
    }
    let mut model = Model::new();
    model.notifications = 33;
    let mut session = Session::new(model, firmware(32));
    if run(session.run()).is_err() || !session.events.is_empty() {
        return TestResult::Fail("unread notifications filled the bounded mailbox");
    }
    let mut model = Model::new();
    model.notifications = 2;
    model.notification_eid = 0x0d;
    let mut session = Session::new(model, firmware(32));
    if run(session.run()).is_err() || session.events.len() != 2 {
        return TestResult::Fail("a SCAN_DONE notification was not kept for its owner");
    }
    let mut model = Model::new();
    model.notifications = 33;
    model.notification_eid = 0x0d;
    if run(Session::new(model, firmware(32)).run()) != Err(Error::EventOverflow) {
        return TestResult::Fail("kept unsolicited events exhausted an unbounded queue");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mcu_firmware_notifications_are_bounded_and_patch_skip_is_explicit
);

fn mcu_firmware_shutdown_frees_only_after_verified_idle() -> TestResult {
    for stuck in [false, true] {
        let model = Model::new();
        let resources = model.resources.clone();
        let mut session = Session::new(model, firmware(32));
        if run(session.run()).is_err() {
            return TestResult::Fail("setup boot failed");
        }
        session.backend.idle_stall = stuck;
        if run(session.shutdown()) != if stuck { Err(Error::Timeout) } else { Ok(()) } {
            return TestResult::Fail("shutdown idle result");
        }
        drop(session);
        if resources.load(Ordering::SeqCst) != if stuck { 1 } else { 0 } {
            return TestResult::Fail("shutdown reclaimed DMA before idle");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mcu_firmware_shutdown_frees_only_after_verified_idle
);

// Match the installed MT7922 format-2 image layout, including its opaque
// trailer gap and the non-downloadable CLC region; no firmware bytes embedded.
fn mcu_dma_mt7922_image_layout() -> TestResult {
    let mut patch = vec![0u8; 137632];
    patch[44..48].copy_from_slice(&1u32.to_be_bytes());
    for (offset, value) in [
        (96, 0x40002u32),
        (100, 160),
        (104, 137472),
        (108, 0x900000),
        (112, 137472),
        (116, 0x01000000),
    ] {
        patch[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    let mut ram = vec![0u8; 1231252];
    let table = ram.len() - 36 - 6 * 40;
    let lengths = [341904u32, 292816, 15312, 8144, 97168, 475488];
    let addresses = [9547776u32, 33643520, 4211712, 34643968, 3760193536, 0];
    for i in 0..6 {
        let region = table + i * 40;
        ram[region + 16..region + 20].copy_from_slice(&addresses[i].to_le_bytes());
        ram[region + 20..region + 24].copy_from_slice(&lengths[i].to_le_bytes());
        ram[region + 25] = if i == 5 { 2 } else { 0 };
        ram[region + 24] = if i == 0 {
            33
        } else if i == 5 {
            64
        } else {
            1
        };
    }
    // Structural stand-in for the opaque CLC payload, with the real extent.
    ram[755344..755348].copy_from_slice(&475488u32.to_le_bytes());
    ram[755349] = 1;
    let tail = ram.len() - 36;
    ram[tail + 2] = 6;
    ram[tail + 3] = 2;
    let Ok(fw) = Firmware::prepare(&patch, &ram) else {
        return TestResult::Fail("real MT7922 layout rejected");
    };
    if fw.patch_regions.len() != 1
        || fw.patch_regions[0].mode != 0x80000009
        || fw.ram_regions.len() != 5
        || fw.override_addr != 9547776
        || fw.ram_regions.iter().any(|r| r.mode != 0x80000009)
        || fw.ram_regions.last().unwrap().bytes.end != 755344
    {
        return TestResult::Fail("MT7922 encrypted or non-downloadable regions");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mcu_dma_mt7922_image_layout
);

fn runtime_event(eid: u8, seq: u8, ext: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 36 + payload.len()];
    let len = bytes.len();
    bytes[..4].copy_from_slice(&((7u32 << 27) | len as u32).to_le_bytes());
    bytes[24..26].copy_from_slice(&((len - 24) as u16).to_le_bytes());
    bytes[28] = eid;
    bytes[29] = seq;
    bytes[32] = ext;
    bytes[36..].copy_from_slice(payload);
    bytes
}
fn capabilities() -> Vec<u8> {
    let mut bytes = vec![4, 0, 0, 0];
    for (kind, value) in [
        (7u32, &[2u8, 0x11, 0x22, 0x33, 0x44, 0x55][..]),
        (8, &[1, 1, 1, 2, 2, 0, 1, 1, 1, 1, 3, 1][..]),
        (0x18, &[1][..]),
        (0x20, &[0x56, 0x34, 0x12, 0, 0, 0, 0, 0][..]),
    ] {
        bytes.extend_from_slice(&kind.to_le_bytes());
        bytes.extend_from_slice(&(value.len() as u32).to_le_bytes());
        bytes.extend_from_slice(value);
    }
    bytes
}
fn mcu_runtime_header_formats_and_status() -> TestResult {
    use super::station::Command;
    let ce = Command::Ce {
        id: 0x8a,
        query: false,
    }
    .encode(15, &[])
    .unwrap();
    let ext = Command::Extended { id: 1, query: true }
        .encode(1, &[0; 24])
        .unwrap();
    let uni = Command::Unified { id: 2 }.encode(2, &[0; 4]).unwrap();
    if ce.len() != 64
        || ce[32..40] != [32, 0, 0, 0x80, 0x8a, 0xa0, 1, 15]
        || ext[36..44] != [0xed, 0xa0, 0, 1, 0, 1, 0, 1]
        || uni.len() != 52
        || uni[32..44] != [20, 0, 2, 0, 0, 0xa0, 0, 2, 0, 0, 0, 7]
    {
        return TestResult::Fail("post-ROM CE/ext/unified wire headers");
    }
    let mut session = Session::new(Model::new(), firmware(32));
    let mut response = [0u8; 8];
    response[0] = 2;
    response[4..8].copy_from_slice(&0x12345678u32.to_le_bytes());
    session
        .backend
        .replies
        .push_back(runtime_event(1, 1, 0, &response));
    if run(session.exchange(Command::Unified { id: 2 }, &[0; 4]))
        != Err(Error::RejectedCommand(0x12345678))
    {
        return TestResult::Fail("unified rejection discarded or truncated");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/station",
    mcu_runtime_header_formats_and_status
);
fn mcu_nic_capability_parser_rejects_incomplete_identity() -> TestResult {
    let bytes = capabilities();
    let info = NicCapabilities::parse(&bytes).unwrap();
    if info.mac != [2, 0x11, 0x22, 0x33, 0x44, 0x55]
        || info.phy.spatial_streams != 2
        || info.phy.bands != 3
        || !info.has_6ghz
        || info.chip_capabilities != 0x123456
    {
        return TestResult::Fail("capabilities were inferred or misdecoded");
    }
    for end in 0..bytes.len() {
        if NicCapabilities::parse(&bytes[..end]).is_ok() {
            return TestResult::Fail("truncated capability table accepted");
        }
    }
    for bad in [0u8, 1, 0xff] {
        let mut invalid = bytes.clone();
        invalid[12] = bad;
        if bad == 0 {
            invalid[12..18].fill(0);
        }
        if NicCapabilities::parse(&invalid).is_ok() {
            return TestResult::Fail("invalid MAC accepted");
        }
    }
    let mut duplicate = bytes.clone();
    duplicate[0] = 5;
    duplicate.extend_from_slice(&bytes[4..18]);
    if NicCapabilities::parse(&duplicate).is_ok() {
        return TestResult::Fail("duplicate identity accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/station",
    mcu_nic_capability_parser_rejects_incomplete_identity
);
fn mcu_post_firmware_identity_and_calibration_are_real_commands() -> TestResult {
    let mut session = Session::new(Model::new(), firmware(32));
    if run(session.initialize_radio()) != Err(Error::Busy) || !session.backend.frames.is_empty() {
        return TestResult::Fail("radio configuration before firmware-ready");
    }
    if run(session.run()).is_err() {
        return TestResult::Fail("boot failed");
    }
    let before = session.backend.frames.len();
    let info = match run(session.initialize_radio()) {
        Ok(info) => info,
        Err(_) => return TestResult::Fail("post-firmware configuration failed"),
    };
    let frames = &session.backend.frames[before..];
    if frames.len() != 4
        || frames[0].1[36] != 0x8a
        || frames[1].1[41] != 1
        || frames[1].1[64..68] != [0x50, 5, 0, 0]
        || frames[2].1[41] != 0x21
        || frames[2].1[64..] != [0, 1, 0, 0]
        || info.hardware_type != 1
        || session.state != State::RadioReady(info)
        || run(session.initialize_radio()) != Err(Error::Busy)
    {
        return TestResult::Fail("real identity/EFUSE sequence or replay guard");
    }
    if run(session.shutdown()).is_err() {
        return TestResult::Fail("shutdown failed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/station",
    mcu_post_firmware_identity_and_calibration_are_real_commands
);
fn mcu_post_firmware_timeout_retains_owner_and_failure_stage() -> TestResult {
    let mut session = Session::new(Model::new(), firmware(32));
    if run(session.run()).is_err() {
        return TestResult::Fail("boot failed");
    }
    session.backend.rx_stall = true;
    let resources = session.backend.resources.clone();
    if run(session.initialize_radio()) != Err(Error::Timeout)
        || session.state
            != (State::Failed {
                stage: Stage::NicCapabilities,
                error: Error::Timeout,
            })
        || run(session.initialize_radio()) != Err(Error::Busy)
    {
        return TestResult::Fail("configuration timeout/replay guard");
    }
    drop(session);
    if resources.load(Ordering::SeqCst) != 1 {
        return TestResult::Fail("post-firmware failure released DMA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/station",
    mcu_post_firmware_timeout_retains_owner_and_failure_stage
);

fn clc_table(index: u8, package: u8, byte: u8) -> Vec<u8> {
    let mut table = vec![0u8; 42];
    table[..4].copy_from_slice(&42u32.to_le_bytes());
    table[4] = index;
    table[5] = 1;
    table[6] = 1;
    table[7] = package;
    table[16..20].copy_from_slice(b"00AB");
    table[20..22].copy_from_slice(&20u16.to_le_bytes());
    table[22..].fill(byte);
    table
}
fn mcu_clc_world_limits_select_package_and_validate_before_dispatch() -> TestResult {
    let mut fw = firmware(32);
    let mut tables = clc_table(0, 0, 0xaa);
    tables.extend_from_slice(&clc_table(0, 1, 0xbb));
    tables.extend_from_slice(&clc_table(3, 0, 0xcc));
    fw.ram = tables.clone().into();
    fw.clc_regions.clear();
    fw.clc_regions.push(0..tables.len());
    let commands = match fw.world_limits(1, true) {
        Ok(commands) => commands,
        Err(_) => return TestResult::Fail("valid CLC world table rejected"),
    };
    if commands.len() != 2
        || commands[0][..14] != [1, 0, 96, 0, 0, 1, 0, 1, b'0', b'0', b'A', b'B', 0, 0]
        || commands[0][76..] != [0xbb; 20]
        || commands[1][4] != 3
        || commands[1][76..] != [0xcc; 20]
    {
        return TestResult::Fail("CLC package/country/payload/header mismatch");
    }
    for length in [0u32, 15, 1000000] {
        let mut bad = tables.clone();
        bad[..4].copy_from_slice(&length.to_le_bytes());
        if station::validate_clc_tables(&bad).is_ok() {
            return TestResult::Fail("invalid CLC table length accepted");
        }
    }
    let mut missing = clc_table(0, 0, 0);
    missing[16..18].copy_from_slice(b"US");
    fw.ram = missing.clone().into();
    fw.clc_regions.clear();
    fw.clc_regions.push(0..missing.len());
    if fw.world_limits(0, false) != Err(Error::UnsupportedFirmware) {
        return TestResult::Fail("missing world rules silently bypassed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/station",
    mcu_clc_world_limits_select_package_and_validate_before_dispatch
);

fn mt7925_package_limits_use_segment_directory_and_uni_header() -> TestResult {
    let mut fw = firmware(32);
    let mut table = vec![0; 42];
    table[..4].copy_from_slice(&42u32.to_le_bytes());
    table[5..9].copy_from_slice(&[2, 1, 1, 1]);
    table[20..24].copy_from_slice(&24u32.to_le_bytes());
    table[24..28].copy_from_slice(&2u32.to_le_bytes());
    table[32..38].copy_from_slice(b"00-D\x01\x12");
    table[40..].copy_from_slice(&[0xab, 0xcd]);
    fw.ram = table.clone().into();
    fw.clc_regions = core::iter::once(0..table.len()).collect();
    let Ok((commands, channels)) = fw.mt7925_world_limits(1) else {
        return TestResult::Fail("valid MT7925 CLC v2 table rejected");
    };
    if channels != 0x12
        || commands.len() != 1
        || commands[0][4..14] != [3, 0, 80, 0, 2, 0, 2, 0, 0, 1]
        || &commands[0][16..20] != b"00-D"
        || commands[0][84..] != [0xab, 0xcd]
        || fw.mt7925_world_limits(0).is_ok()
    {
        return TestResult::Fail("MT7925 UNI power-limit segment/package mismatch");
    }
    for (offset, value) in [(36, 0), (36, 2), (20, 8), (24, 3)] {
        let mut bad = table.clone();
        bad[offset] = value;
        if station::mt7925_clc_tables(&bad, |_, _, _| Ok(())).is_ok() {
            return TestResult::Fail("invalid MT7925 CLC segment accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921",
    mt7925_package_limits_use_segment_directory_and_uni_header
);

fn mcu_station_cancel_and_wtbl_timeout_are_terminal() -> TestResult {
    let mut session = Session::new(Model::new(), firmware(32));
    if run(session.run()).is_err() {
        return TestResult::Fail("firmware boot");
    }
    session.backend.rx_stall = true;
    {
        let mut future = pin!(session.initialize_radio());
        let mut cx = Context::from_waker(Waker::noop());
        if future.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("expected identity RX wait");
        }
    }
    if session.state != State::Running(Stage::NicCapabilities)
        || run(session.initialize_radio()) != Err(Error::Busy)
        || !session.backend.owner.published
    {
        return TestResult::Fail("cancelled initialization was replayed or freed");
    }
    let mut stalled = Session::new(Model::new(), firmware(32));
    if run(stalled.run()).is_err() {
        return TestResult::Fail("firmware boot");
    }
    stalled.backend.wtbl_stall = true;
    if run(stalled.initialize_radio()) != Err(Error::Timeout)
        || stalled.state
            != (State::Failed {
                stage: Stage::MacInitialize,
                error: Error::Timeout,
            })
    {
        return TestResult::Fail("WTBL wait was unbounded or lost stage");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/station",
    mcu_station_cancel_and_wtbl_timeout_are_terminal
);

fn mcu_clc_commands_reach_dma_and_consume_capability_requested_result() -> TestResult {
    for responses in [false, true] {
        let mut fw = firmware(32);
        let mut table = clc_table(0, 1, 0xbb);
        table.extend_from_slice(&clc_table(3, 0, 0xcc));
        fw.ram = table.clone().into();
        fw.clc_regions.push(0..table.len());
        let mut model = Model::new();
        model.clc_result = responses;
        let mut session = Session::new(model, fw);
        if run(session.run()).is_err() {
            return TestResult::Fail("boot");
        }
        let info = match run(session.initialize_radio()) {
            Ok(info) => info,
            Err(_) => return TestResult::Fail("CLC init sequence"),
        };
        if info.world_limit_commands != 2
            || info.channel_configuration != if responses { Some(0x12) } else { None }
        {
            return TestResult::Fail("CLC result expectations differ from NIC capability");
        }
        let commands: Vec<_> = session
            .backend
            .frames
            .iter()
            .filter(|(scatter, f)| !scatter && f[36] == 0x5c)
            .collect();
        if commands.len() != 2
            || commands[0].1[64 + 76..] != [0xbb; 20]
            || commands[1].1[64 + 4] != 3
            || commands[0].1[71] != u8::from(responses)
        {
            return TestResult::Fail("CLC country table never reached real command submission");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/station",
    mcu_clc_commands_reach_dma_and_consume_capability_requested_result
);

fn scan_beacon(channel: u8, ssid: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 32 + 36 + 2 + ssid.len() + 3];
    let len = packet.len();
    packet[..4].copy_from_slice(&((2u32 << 27) | len as u32).to_le_bytes());
    packet[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    packet[12..16].copy_from_slice(&(u32::from(channel) << 8).to_le_bytes());
    packet[28..32].copy_from_slice(&0x00007864u32.to_le_bytes());
    let frame = &mut packet[32..];
    frame[0] = 0x80;
    frame[10..16].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    frame[16..22].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    frame[32..34].copy_from_slice(&100u16.to_le_bytes());
    frame[34..36].copy_from_slice(&0x11u16.to_le_bytes());
    frame[37] = ssid.len() as u8;
    frame[38..38 + ssid.len()].copy_from_slice(ssid);
    frame[38 + ssid.len()..].copy_from_slice(&[3, 1, channel]);
    packet
}
fn mcu_passive_scan_wire_layout_and_beacon_validation() -> TestResult {
    let body = scan::scan_request(127, &[1, 6, 11]).unwrap();
    if body.len() != 1186
        || body[..8] != [127, 0, 0, 1, 0, 0, 32, 1]
        || body[158..166] != [4, 3, 1, 1, 1, 6, 1, 11]
        || body[1110..1116] != [255; 6]
        || body[224..1110].iter().any(|b| *b != 0)
    {
        return TestResult::Fail("passive CONNAC2 scan wire layout");
    }
    for channels in [&[][..], &[0], &[12], &[1, 1]] {
        if scan::scan_request(1, channels).is_ok() {
            return TestResult::Fail("invalid or non-world channels accepted");
        }
    }
    let packet = scan_beacon(6, b"narf-test");
    let Some(bss) = scan::beacon(&packet, 2) else {
        return TestResult::Fail("valid beacon");
    };
    if bss.ssid != b"narf-test"
        || bss.signal_dbm != Some(-50)
        || bss.channel != 6
        || bss.beacon_interval != 100
    {
        return TestResult::Fail("RX group/IE/signal parse");
    }
    let mut forwarded = packet.clone();
    let length = forwarded.len() as u32;
    forwarded[..4].copy_from_slice(&((7u32 << 27) | (1 << 16) | length).to_le_bytes());
    if scan::beacon(&forwarded, 2).is_none() {
        return TestResult::Fail("firmware-forwarded normal beacon rejected");
    }
    for end in 0..packet.len() {
        if scan::beacon(&packet[..end], 2).is_some() {
            return TestResult::Fail("truncated beacon accepted");
        }
    }
    for (offset, mask) in [(7, 8u8), (9, 32), (10, 128), (11, 1)] {
        let mut bad = packet.clone();
        bad[offset] |= mask;
        if scan::beacon(&bad, 2).is_some() {
            return TestResult::Fail("FCS/translated/AMSDU/length error accepted");
        }
    }
    // cfg80211_get_bss_channel: an overheard 2.4 GHz Beacon is reported on
    // its DS Parameter Set channel; one beyond the sband (1..=11) is dropped.
    let mut overheard = packet.clone();
    *overheard.last_mut().unwrap() = 11;
    if scan::beacon(&overheard, 2).is_none_or(|bss| bss.channel != 11) {
        return TestResult::Fail("DS channel did not correct the RX channel");
    }
    *overheard.last_mut().unwrap() = 13;
    if scan::beacon(&overheard, 2).is_some() {
        return TestResult::Fail("DS channel outside the 2.4 GHz sband accepted");
    }
    // A 5 GHz DS channel the sband lacks leaves the RX channel.
    let mut five = scan_beacon(36, b"narf-test");
    *five.last_mut().unwrap() = 200;
    if scan::beacon(&five, 2).is_none_or(|bss| bss.channel != 36) {
        return TestResult::Fail("unknown 5 GHz DS channel replaced the RX channel");
    }
    *five.last_mut().unwrap() = 6;
    if scan::beacon(&five, 2).is_none_or(|bss| bss.channel != 36) {
        return TestResult::Fail("2.4 GHz DS channel moved a 5 GHz BSS across bands");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/scan",
    mcu_passive_scan_wire_layout_and_beacon_validation
);
fn mcu_passive_scan_dispatches_real_setup_and_deduplicates_bss() -> TestResult {
    let mut session = Session::new(Model::new(), firmware(32));
    if run(session.run()).is_err() || run(session.initialize_radio()).is_err() {
        return TestResult::Fail("radio init");
    }
    session.backend.packets.push_back(scan_beacon(6, &[]));
    session
        .backend
        .packets
        .push_back(scan_beacon(6, b"narf-test"));
    session
        .backend
        .packets
        .push_back(scan_beacon(11, b"off-channel"));
    session.backend.packets.push_back(vec![0; 8]);
    let before = session.backend.frames.len();
    let report = match run(session.scan_passive(&[1, 6])) {
        Ok(report) => report,
        Err(_) => return TestResult::Fail("hardware scan model failed"),
    };
    if report.bss.len() != 1
        || report.bss[0].ssid != b"narf-test"
        || report.received != 4
        || report.ignored != 1
        || report.truncated
        || !matches!(session.state, State::ScanReady(_))
    {
        return TestResult::Fail("scan observations/deduplication/state");
    }
    let frames = &session.backend.frames[before..];
    if frames.len() != 6
        || frames[0].1[34] != 1
        || frames[1].1[34] != 2
        || frames[2].1[36] != 0x0f
        || frames[3].1[41] != 0x46
        || frames[4].1[41] != 0x4e
        || frames[5].1[36] != 3
        || frames[5].1[66] != 0
        || frames[5].1[69] != 0
    {
        return TestResult::Fail("VIF/domain/MAC/RX/passive scan sequence");
    }
    for channel in frames[2].1[76..].chunks_exact(8) {
        if channel[4..8] != [2, 0, 0, 0] {
            return TestResult::Fail("channel domain allows active radiation");
        }
    }
    let before = session.backend.frames.len();
    if run(session.scan_passive(&[6])).is_err() || session.backend.frames.len() != before + 1 {
        return TestResult::Fail("repeat scan rebuilt VIF or reused stale completion");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/scan",
    mcu_passive_scan_dispatches_real_setup_and_deduplicates_bss
);
fn mcu_passive_scan_timeout_cancel_and_stale_completion_retain_dma() -> TestResult {
    let mut session = Session::new(Model::new(), firmware(32));
    if run(session.run()).is_err() || run(session.initialize_radio()).is_err() {
        return TestResult::Fail("radio init");
    }
    session.backend.scan_stall = true;
    let before = session.backend.frames.len();
    if !matches!(run(session.scan_passive(&[12])), Err(Error::Bounds))
        || session.backend.frames.len() != before
    {
        return TestResult::Fail("invalid scan published commands");
    }
    let mut done = [0u8; 8];
    done[0] = 127;
    session
        .backend
        .replies
        .push_back(runtime_event(0x0d, 0, 0, &done));
    if !matches!(run(session.scan_passive(&[1])), Err(Error::Timeout))
        || session.state
            != (State::Failed {
                stage: Stage::ScanWait,
                error: Error::Timeout,
            })
        || !session.backend.owner.published
    {
        return TestResult::Fail("stale completion accepted or timeout freed owner");
    }
    let mut cancelled = Session::new(Model::new(), firmware(32));
    if run(cancelled.run()).is_err() || run(cancelled.initialize_radio()).is_err() {
        return TestResult::Fail("radio init");
    }
    cancelled.backend.scan_stall = true;
    {
        let mut future = pin!(cancelled.scan_passive(&[1]));
        let mut cx = Context::from_waker(Waker::noop());
        if future.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("scan should wait");
        }
    }
    if !matches!(run(cancelled.scan_passive(&[1])), Err(Error::Busy))
        || !cancelled.backend.owner.published
    {
        return TestResult::Fail("cancelled scan replayed or freed DMA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/scan",
    mcu_passive_scan_timeout_cancel_and_stale_completion_retain_dma
);

fn mcu_live_join_open_dispatches_auth_assoc_and_sta_record() -> TestResult {
    let mut session = Session::new(Model::new(), firmware(32));
    if run(session.run()).is_err() || run(session.initialize_radio()).is_err() {
        return TestResult::Fail("radio init");
    }
    let own = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
    let ap = [2, 1, 2, 3, 4, 5];
    let bss = ScanBss {
        bssid: ap,
        ssid: b"narf-join".to_vec(),
        channel: 6,
        band: None,
        signal_dbm: Some(-45),
        capability: 1, // ESS, open
        beacon_interval: 100,
        information_elements: vec![
            0, 9, b'n', b'a', b'r', b'f', b'-', b'j', b'o', b'i', b'n', 1, 8, 0x82, 0x84, 0x8b,
            0x96, 12, 24, 48, 108, 3, 1, 6,
        ],
    };
    // Packet 1: unrelated beacon
    session
        .backend
        .packets
        .push_back(scan_beacon(6, b"other-bss"));

    // Packet 2: Authentication response (subtype 0xb0) from AP to own MAC
    let mut auth_resp = vec![0u8; 30];
    auth_resp[0] = 0xb0;
    auth_resp[4..10].copy_from_slice(&own);
    auth_resp[10..16].copy_from_slice(&ap);
    auth_resp[16..22].copy_from_slice(&ap);
    auth_resp[24..30].copy_from_slice(&[0, 0, 2, 0, 0, 0]); // Alg 0, Seq 2, Status 0
    let mut auth_packet = vec![0u8; 32 + auth_resp.len()];
    let len = auth_packet.len();
    auth_packet[..4].copy_from_slice(&((2u32 << 27) | len as u32).to_le_bytes());
    auth_packet[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    auth_packet[12..16].copy_from_slice(&(6u32 << 8).to_le_bytes());
    auth_packet[28..32].copy_from_slice(&0x00007864u32.to_le_bytes());
    auth_packet[32..].copy_from_slice(&auth_resp);
    session.backend.packets.push_back(auth_packet);

    // Packet 3: Association response (subtype 0x10) from AP to own MAC with AID 42
    let mut assoc_resp = vec![0u8; 30];
    assoc_resp[0] = 0x10;
    assoc_resp[4..10].copy_from_slice(&own);
    assoc_resp[10..16].copy_from_slice(&ap);
    assoc_resp[16..22].copy_from_slice(&ap);
    assoc_resp[24..26].copy_from_slice(&1u16.to_le_bytes()); // Capability: ESS
    assoc_resp[26..28].copy_from_slice(&0u16.to_le_bytes()); // Status: 0
    assoc_resp[28..30].copy_from_slice(&(42u16 | 0xc000).to_le_bytes()); // AID 42
    assoc_resp.extend_from_slice(&[1, 4, 0x82, 0x84, 0x8b, 0x96]);
    let mut assoc_packet = vec![0u8; 32 + assoc_resp.len()];
    let len = assoc_packet.len();
    assoc_packet[..4].copy_from_slice(&((2u32 << 27) | len as u32).to_le_bytes());
    assoc_packet[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    assoc_packet[12..16].copy_from_slice(&(6u32 << 8).to_le_bytes());
    assoc_packet[28..32].copy_from_slice(&0x00007864u32.to_le_bytes());
    assoc_packet[32..].copy_from_slice(&assoc_resp);
    session.backend.packets.push_back(assoc_packet);

    let before = session.backend.frames.len();
    let res = run(session.associate_station(
        &bss,
        b"narf-join",
        crate::mt7921::association::Security::Open,
        test_permission(),
        &[],
    ));
    if res != Ok(42) {
        return TestResult::Fail("associate_station failed");
    }
    match session.state {
        State::Associated {
            peer, channel, aid, ..
        } => {
            if peer != ap || channel != 6 || aid != 42 {
                return TestResult::Fail("associated state mismatch");
            }
        }
        _ => return TestResult::Fail("session state not Associated"),
    }
    let frames = &session.backend.frames[before..];
    let ch_switch = frames.iter().find(|(scatter, f)| {
        !scatter
            && f.len() >= 42
            && f[36] == 0xed
            && f[41] == crate::mt7921::regs::MCU_EXT_CMD_CHANNEL_SWITCH
    });
    if ch_switch.is_none() {
        return TestResult::Fail("channel switch command not emitted");
    }
    // Actual unified command payload starts at48. The Open associated
    // peer has CONN_STATE_PORT_SECURE=2 and AID42; initial setup has AID0.
    let sta_rec = frames.iter().find(|(scatter, f)| {
        !scatter
            && f.len() >= 168
            && f[34..36] == [3, 0]
            && f[43] == 7
            && f[64] == 2
            && f[66..68] == [42, 0]
    });
    match sta_rec {
        Some((_, frame)) if frame[80..82] == [15, 0] && frame[92..94] == [15, 0] => {}
        _ => return TestResult::Fail("native STA_REC retained optional rates removed by response"),
    }

    if run(session.disassociate_station()).is_err() {
        return TestResult::Fail("disassociate_station failed");
    }
    match session.state {
        State::ScanReady(_) => {}
        _ => return TestResult::Fail("session state not ScanReady after disassociate"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mcu_live_join_open_dispatches_auth_assoc_and_sta_record
);

fn mcu_live_join_peer_rejection_and_timeout() -> TestResult {
    let mut session = Session::new(Model::new(), firmware(32));
    if run(session.run()).is_err() || run(session.initialize_radio()).is_err() {
        return TestResult::Fail("radio init");
    }
    let own = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
    let ap = [2, 1, 2, 3, 4, 5];
    let bss = ScanBss {
        bssid: ap,
        ssid: b"narf-join".to_vec(),
        channel: 6,
        band: None,
        signal_dbm: Some(-45),
        capability: 1,
        beacon_interval: 100,
        information_elements: vec![
            0, 9, b'n', b'a', b'r', b'f', b'-', b'j', b'o', b'i', b'n', 1, 4, 0x82, 0x84, 0x8b,
            0x96, 3, 1, 6,
        ],
    };
    let mut auth_resp = vec![0u8; 30];
    auth_resp[0] = 0xb0;
    auth_resp[4..10].copy_from_slice(&own);
    auth_resp[10..16].copy_from_slice(&ap);
    auth_resp[16..22].copy_from_slice(&ap);
    auth_resp[24..30].copy_from_slice(&[0, 0, 2, 0, 1, 0]); // Status: 1 (rejected)
    let mut auth_packet = vec![0u8; 32 + auth_resp.len()];
    let len = auth_packet.len();
    auth_packet[..4].copy_from_slice(&((2u32 << 27) | len as u32).to_le_bytes());
    auth_packet[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    auth_packet[12..16].copy_from_slice(&(6u32 << 8).to_le_bytes());
    auth_packet[28..32].copy_from_slice(&0x00007864u32.to_le_bytes());
    auth_packet[32..].copy_from_slice(&auth_resp);
    session.backend.packets.push_back(auth_packet);

    let res = run(session.associate_station(
        &bss,
        b"narf-join",
        crate::mt7921::association::Security::Open,
        test_permission(),
        &[],
    ));
    if res != Err(Error::MalformedEvent) && !matches!(session.state, State::Failed { .. }) {
        return TestResult::Fail("rejection should fail join");
    }
    if !session.backend.owner.published {
        return TestResult::Fail("DMA should stay published on join failure");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mcu_live_join_peer_rejection_and_timeout
);

fn mcu_live_join_enabled_firmware_peer_does_not_authorize_host_data() -> TestResult {
    use crate::mt7921::association::Security;
    for protected in [false, true] {
        let (mut session, bss) = wmm_tests::prepared(false, protected);
        let hold = Arc::new(ap_runtime_tests::Hold::default());
        session.backend.packet_hold = Some(hold.clone());
        let security = if protected {
            Security::Wpa2Psk { psk: [0x55; 32] }
        } else {
            Security::Open
        };
        let start = session.backend.frames.len();
        let mut join = alloc::boxed::Box::pin(session.associate_station(
            &bss,
            b"narf",
            security,
            test_permission(),
            &[],
        ));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..8192 {
            if join.as_mut().poll(&mut cx).is_ready() {
                return TestResult::Fail("join completed without authentication TX retirement");
            }
            if hold.seen.load(Ordering::Acquire) {
                break;
            }
        }
        // A cancelled waiter must preserve the same closed host port while
        // the firmware owns its enabled peer and authentication token.
        drop(join);
        if !hold.seen.load(Ordering::Acquire)
            || session.state != State::Running(Stage::Authenticate)
            || session.backend.receive_open
            || session.station.security.is_some()
        {
            return TestResult::Fail("held authentication opened host state or capture");
        }
        let frames = &session.backend.frames[start..];
        let Some(auth) = frames.iter().position(|(_, f)| f.first() == Some(&0xb0)) else {
            return TestResult::Fail("initial authentication TX missing");
        };
        let Some((_, peer)) = frames[..auth]
            .iter()
            .rev()
            .find(|(_, f)| f.len() >= 168 && f[34..36] == [3, 0] && f[43] == 7 && f[49] == 1)
        else {
            return TestResult::Fail("authentication TX preceded enabled firmware peer");
        };
        // Unified payload begins at48: BASIC.conn_state +16, AID +18,
        // STATE.state +64. Linux sta_add enables the peer with MLME NONE.
        if peer[64] != 2 || peer[66..68] != [0, 0] || peer[112] != 0 {
            return TestResult::Fail("pre-authentication firmware peer differs from Linux sta_add");
        }
        let mut ethernet = vec![0xff; 18];
        ethernet[6..12].copy_from_slice(&wmm_tests::NETWORK.station);
        ethernet[12..14].copy_from_slice(&[8, 0]);
        if session.start_ethernet(&ethernet) != Err(Error::Busy)
            || session
                .receive_ethernet()
                .is_ok_and(|frame| frame.is_some())
            || session.backend.receive_open
        {
            return TestResult::Fail("enabled firmware peer bypassed host Ethernet port");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mcu_live_join_enabled_firmware_peer_does_not_authorize_host_data
);

fn mcu_live_join_cnm_roc_and_pre_auth_timing_rlm() -> TestResult {
    fn is_roc_acquire(f: &[u8]) -> bool {
        f.len() == 76 && f[34..36] == [0x27, 0] && f[56] == 0
    }
    fn is_roc_abort(f: &[u8]) -> bool {
        f.len() == 64 && f[34..36] == [0x27, 0] && f[56] == 0
    }
    fn is_rlm(f: &[u8]) -> bool {
        f.len() == 68 && f[34..36] == [2, 0] && f[43] == 7 && f[52..56] == [2, 0, 16, 0]
    }
    fn is_auth_tx((scatter, f): &(bool, Vec<u8>)) -> bool {
        !*scatter && f.len() >= 24 && f[0] == 0xb0
    }
    fn is_assoc_tx((scatter, f): &(bool, Vec<u8>), bssid: [u8; 6]) -> bool {
        !*scatter && f.len() >= 24 && f[0] == 0x00 && f[16..22] == bssid
    }

    // (a) + (d) With CNM capability, join programs timing + pre-auth RLM before
    // Auth TX and wraps both Auth and Assoc management exchanges in Kind::Join
    // (0) ROC acquire/abort pairs.
    let (mut session, bss) = wmm_tests::prepared(true, false);
    let base = firmware(32);
    let Ok(cnm_fw) = Firmware::prepare(&base.patch, &p2p::wm_features(0x80)) else {
        return TestResult::Fail("CNM firmware prepare");
    };
    session.firmware = cnm_fw.clone();
    let roc = Arc::new(RocModel::default());
    session.backend.roc = Some(roc.clone());
    let start = session.backend.frames.len();
    if run(session.associate_station(
        &bss,
        b"narf",
        crate::mt7921::association::Security::Open,
        test_permission(),
        &[],
    ))
    .is_err()
    {
        return TestResult::Fail("CNM open join");
    }
    if !matches!(session.state, State::Associated { .. }) {
        return TestResult::Fail("CNM join did not reach Associated");
    }
    if session.backend.ap_timing.is_none() {
        return TestResult::Fail("pre-auth ap_timing not programmed");
    }
    let frames = &session.backend.frames[start..];
    let acquires: Vec<(usize, &[u8])> = frames
        .iter()
        .enumerate()
        .filter(|(_, (_, f))| is_roc_acquire(f))
        .map(|(i, (_, f))| (i, f.as_slice()))
        .collect();
    let aborts: Vec<(usize, &[u8])> = frames
        .iter()
        .enumerate()
        .filter(|(_, (_, f))| is_roc_abort(f))
        .map(|(i, (_, f))| (i, f.as_slice()))
        .collect();
    let auth_idx = frames.iter().position(is_auth_tx);
    let assoc_idx = frames.iter().position(|item| is_assoc_tx(item, bss.bssid));
    let first_rlm = frames.iter().position(|(_, f)| is_rlm(f));
    let (Some(auth_i), Some(assoc_i), Some(rlm0)) = (auth_idx, assoc_idx, first_rlm) else {
        return TestResult::Fail("missing RLM, Auth TX, or Assoc TX frame");
    };
    if acquires.len() != 2 || aborts.len() != 2 {
        return TestResult::Fail("expected 2 Kind::Join ROC acquire+abort pairs");
    }
    if acquires[0].1[67] != 0
        || acquires[1].1[67] != 0
        || acquires[0].1[57] != aborts[0].1[57]
        || acquires[1].1[57] != aborts[1].1[57]
    {
        return TestResult::Fail("unexpected Join ROC kind or mismatched token");
    }
    if !(rlm0 < acquires[0].0
        && acquires[0].0 < auth_i
        && auth_i < aborts[0].0
        && aborts[0].0 < acquires[1].0
        && acquires[1].0 < assoc_i
        && assoc_i < aborts[1].0)
    {
        return TestResult::Fail("unexpected pre-auth RLM / Join ROC / Auth / Assoc order");
    }
    if !roc.seen.load(Ordering::Acquire) {
        return TestResult::Fail("RocModel did not observe Join ROC acquire");
    }

    // (b) Failure during Auth must abort the active Kind::Join ROC before returning.
    let mut rejected = Session::new_boxed(Model::new(), cnm_fw);
    if run(rejected.run()).is_err() || run(rejected.initialize_radio()).is_err() {
        return TestResult::Fail("rejected radio init");
    }
    let rej_roc = Arc::new(RocModel::default());
    rejected.backend.roc = Some(rej_roc);
    let own = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
    let ap = [2, 1, 2, 3, 4, 5];
    let rej_bss = ScanBss {
        bssid: ap,
        ssid: b"narf-join".to_vec(),
        channel: 6,
        band: None,
        signal_dbm: Some(-45),
        capability: 1,
        beacon_interval: 100,
        information_elements: vec![
            0, 9, b'n', b'a', b'r', b'f', b'-', b'j', b'o', b'i', b'n', 1, 4, 0x82, 0x84, 0x8b,
            0x96, 3, 1, 6,
        ],
    };
    let mut auth_resp = vec![0u8; 30];
    auth_resp[0] = 0xb0;
    auth_resp[4..10].copy_from_slice(&own);
    auth_resp[10..16].copy_from_slice(&ap);
    auth_resp[16..22].copy_from_slice(&ap);
    auth_resp[24..30].copy_from_slice(&[0, 0, 2, 0, 1, 0]);
    let mut auth_packet = vec![0u8; 32 + auth_resp.len()];
    let len = auth_packet.len();
    auth_packet[..4].copy_from_slice(&((2u32 << 27) | len as u32).to_le_bytes());
    auth_packet[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    auth_packet[12..16].copy_from_slice(&(6u32 << 8).to_le_bytes());
    auth_packet[28..32].copy_from_slice(&0x00007864u32.to_le_bytes());
    auth_packet[32..].copy_from_slice(&auth_resp);
    rejected.backend.packets.push_back(auth_packet);
    let rej_start = rejected.backend.frames.len();
    if run(rejected.associate_station(
        &rej_bss,
        b"narf-join",
        crate::mt7921::association::Security::Open,
        test_permission(),
        &[],
    ))
    .is_ok()
    {
        return TestResult::Fail("peer rejection unexpectedly succeeded");
    }
    let rej_frames = &rejected.backend.frames[rej_start..];
    let rej_acq: Vec<_> = rej_frames
        .iter()
        .filter(|(_, f)| is_roc_acquire(f))
        .collect();
    let rej_abt: Vec<_> = rej_frames.iter().filter(|(_, f)| is_roc_abort(f)).collect();
    if rej_acq.len() != 1 || rej_abt.len() != 1 || rej_acq[0].1[57] != rej_abt[0].1[57] {
        return TestResult::Fail("Auth failure did not abort active Kind::Join ROC");
    }

    // (c) Without CNM capability, join sends zero UNIFIED_ROC frames while still
    // programming pre-auth timing and RLM before Auth TX.
    let (mut non_cnm, non_bss) = wmm_tests::prepared(true, false);
    let nc_start = non_cnm.backend.frames.len();
    if run(non_cnm.associate_station(
        &non_bss,
        b"narf",
        crate::mt7921::association::Security::Open,
        test_permission(),
        &[],
    ))
    .is_err()
    {
        return TestResult::Fail("non-CNM open join");
    }
    let nc_frames = &non_cnm.backend.frames[nc_start..];
    if nc_frames
        .iter()
        .any(|(scatter, f)| !*scatter && f.len() >= 36 && f[34..36] == [0x27, 0])
    {
        return TestResult::Fail("non-CNM firmware emitted UNIFIED_ROC during join");
    }
    let nc_rlm0 = nc_frames.iter().position(|(_, f)| is_rlm(f));
    let nc_auth = nc_frames.iter().position(is_auth_tx);
    if non_cnm.backend.ap_timing.is_none()
        || !matches!((nc_rlm0, nc_auth), (Some(r), Some(a)) if r < a)
    {
        return TestResult::Fail("non-CNM join skipped pre-auth timing or pre-auth RLM");
    }

    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mcu_live_join_cnm_roc_and_pre_auth_timing_rlm
);

fn live_join_wpa2(channel: u8, ofdm: bool, entropy_failure: bool) -> TestResult {
    let mut model = Model::new();
    let own = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
    let ap = [2, 1, 2, 3, 4, 5];
    let psk = [0x55u8; 32];
    let anonce = [0xaau8; 32];
    model.entropy_fail = entropy_failure;
    model.psk = psk;
    model.anonce = anonce;
    model.ap_mac = ap;
    model.own_mac = own;
    model.station_channel = channel;

    let mut session = Session::new(model, firmware(32));
    if run(session.run()).is_err() || run(session.initialize_radio()).is_err() {
        return TestResult::Fail("radio init");
    }

    let rsn = narf_wireless::rsn::RsnIe::wpa2_psk_ccmp().encode_body();
    let mut ies = vec![0, 9, b'n', b'a', b'r', b'f', b'-', b'j', b'o', b'i', b'n'];
    if ofdm {
        ies.extend_from_slice(&[1, 3, 0x8c, 0x98, 0xb0]);
    } else {
        ies.extend_from_slice(&[1, 4, 0x82, 0x84, 0x8b, 0x96]);
    }
    ies.extend_from_slice(&[3, 1, channel, 48, rsn.len() as u8]);
    ies.extend_from_slice(&rsn);
    let bss = ScanBss {
        bssid: ap,
        ssid: b"narf-join".to_vec(),
        channel,
        band: None,
        signal_dbm: Some(-45),
        capability: 1 | 0x10,
        beacon_interval: 100,
        information_elements: ies,
    };

    // Select the actual observed BSS through the production scan parser.
    let mut observed = scan_beacon(channel, b"narf-join");
    observed.truncate(68);
    observed[66..68].copy_from_slice(&bss.capability.to_le_bytes());
    observed.extend_from_slice(&bss.information_elements);
    let length = observed.len();
    observed[..4].copy_from_slice(&((2u32 << 27) | length as u32).to_le_bytes());
    session.backend.packets.push_back(observed);
    let report = match run(session.scan_passive(&[channel])) {
        Ok(report) if report.bss.len() == 1 => report,
        _ => return TestResult::Fail("scan before native WPA2 join"),
    };
    let bss = &report.bss[0];

    // 1. Auth response (status 0)
    let mut auth_resp = vec![0u8; 30];
    auth_resp[0] = 0xb0;
    auth_resp[4..10].copy_from_slice(&own);
    auth_resp[10..16].copy_from_slice(&ap);
    auth_resp[16..22].copy_from_slice(&ap);
    auth_resp[24..30].copy_from_slice(&[0, 0, 2, 0, 0, 0]);
    let mut auth_packet = vec![0u8; 32 + auth_resp.len()];
    let len = auth_packet.len();
    auth_packet[..4].copy_from_slice(&((2u32 << 27) | len as u32).to_le_bytes());
    auth_packet[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    auth_packet[12..16].copy_from_slice(&(u32::from(channel) << 8).to_le_bytes());
    auth_packet[28..32].copy_from_slice(&0x00007864u32.to_le_bytes());
    auth_packet[32..].copy_from_slice(&auth_resp);
    session.backend.packets.push_back(auth_packet);

    // 2. Assoc response (status 0, aid 42)
    let mut assoc_resp = vec![0u8; 30];
    assoc_resp[0] = 0x10;
    assoc_resp[4..10].copy_from_slice(&own);
    assoc_resp[10..16].copy_from_slice(&ap);
    assoc_resp[16..22].copy_from_slice(&ap);
    assoc_resp[24..26].copy_from_slice(&0x0031u16.to_le_bytes());
    assoc_resp[26..28].copy_from_slice(&0u16.to_le_bytes());
    assoc_resp[28..30].copy_from_slice(&(42u16 | 0xc000).to_le_bytes());
    assoc_resp.extend_from_slice(if ofdm {
        &[1, 3, 0x8c, 0x98, 0xb0][..]
    } else {
        &[1, 4, 0x82, 0x84, 0x8b, 0x96][..]
    });
    let mut assoc_packet = vec![0u8; 32 + assoc_resp.len()];
    let len = assoc_packet.len();
    assoc_packet[..4].copy_from_slice(&((2u32 << 27) | len as u32).to_le_bytes());
    assoc_packet[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    assoc_packet[12..16].copy_from_slice(&(u32::from(channel) << 8).to_le_bytes());
    assoc_packet[28..32].copy_from_slice(&0x00007864u32.to_le_bytes());
    assoc_packet[32..].copy_from_slice(&assoc_resp);
    session.backend.packets.push_back(assoc_packet);

    // 3. EAPOL M1 from AP
    let mut m1 = narf_wireless::eapol::KeyFrame::empty(16);
    m1.descriptor_type = narf_wireless::eapol::KEY_DESCRIPTOR_RSN;
    m1.key_information = narf_wireless::eapol::KI_KEY_TYPE_PAIRWISE
        | narf_wireless::eapol::KI_KEY_ACK
        | narf_wireless::eapol::KI_VERSION_HMAC_SHA1_AES;
    m1.key_length = 16;
    m1.replay_counter = 1;
    m1.key_nonce = anonce;
    let m1_pdu = m1.into_eapol();
    let m1_frame = ap_eapol_frame(own, ap, &m1_pdu);
    let mut m1_packet = vec![0u8; 32 + m1_frame.len()];
    let len = m1_packet.len();
    m1_packet[..4].copy_from_slice(&((2u32 << 27) | len as u32).to_le_bytes());
    m1_packet[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    m1_packet[12..16].copy_from_slice(&(u32::from(channel) << 8).to_le_bytes());
    m1_packet[28..32].copy_from_slice(&0x00007864u32.to_le_bytes());
    m1_packet[32..].copy_from_slice(&m1_frame);
    session.backend.packets.push_back(m1_packet);

    let before = session.backend.frames.len();
    let res = run(session.associate_station(
        bss,
        b"narf-join",
        crate::mt7921::association::Security::Wpa2Psk { psk },
        test_permission_for(channel),
        &[],
    ));
    if entropy_failure {
        if res != Err(Error::EntropyUnavailable)
            || !matches!(
                session.state,
                State::Failed {
                    stage: Stage::EapolHandshake,
                    error: Error::EntropyUnavailable
                }
            )
            || session.station.security.is_some()
            || session.backend.entropy_calls != 1
            || session.backend.frames[before..]
                .iter()
                .any(|(_, frame)| join::extract_eapol(frame).is_some())
        {
            return TestResult::Fail("entropy failure sent EAPOL or admitted station/keys");
        }
        return TestResult::Pass;
    }
    if res != Ok(42) {
        return TestResult::Fail("associate_station WPA2 failed");
    }
    match session.state {
        State::Associated {
            peer,
            channel: joined_channel,
            aid,
            ..
        } => {
            if peer != ap || joined_channel != channel || aid != 42 {
                return TestResult::Fail("associated state mismatch");
            }
        }
        _ => return TestResult::Fail("session state not Associated"),
    }

    let frames = &session.backend.frames[before..];
    let eapol_frames: Vec<_> = frames
        .iter()
        .filter_map(|(scatter, f)| {
            if !scatter {
                super::extract_eapol(f)
            } else {
                None
            }
        })
        .collect();
    if eapol_frames.len() < 2 {
        return TestResult::Fail("expected at least M2 and M4 emitted");
    }
    let rx_filter = frames.iter().find(|(scatter, f)| {
        !scatter
            && f.len() == 64 + 68
            && f[36] == 0x0a
            && f[37] == 0xa0
            && f[64 + 4] == 1
            && f[64 + 8..64 + 12] == 0x8000_0000u32.to_le_bytes()
    });
    if rx_filter.is_none() {
        return TestResult::Fail("STA RX filter (MCU_CE_CMD_SET_RX_FILTER 0x0a) not emitted");
    }

    let secure_sta_rec = frames.iter().find(|(scatter, f)| {
        !scatter
            && f.len() >= 48
            && f[34..36] == [3, 0]
            && f[43] == 7
            && f.len() >= 48 + 44
            && f[49] == 1
            && f[f.len() - 44..f.len() - 32] == [17, 0, 44, 0, 0, 1, 0, 0, 5, 36, 0, 16]
    });
    if secure_sta_rec.is_none() {
        return TestResult::Fail("secure STA_REC with native KEY_V2 tag 17 not emitted");
    }

    let ethernet = [
        2, 1, 2, 3, 4, 5, 2, 0x11, 0x22, 0x33, 0x44, 0x55, 8, 0, 1, 2, 3,
    ];
    if run(session.send_ethernet(&ethernet)).is_err()
        || session.backend.data_protection.last() != Some(&true)
    {
        return TestResult::Fail("joined WPA2 transmit was not protected");
    }
    let mut encrypted = ccmp_packet(1, 0, false);
    encrypted[12..16].copy_from_slice(&(u32::from(channel) << 8).to_le_bytes());
    session.backend.packets.push_back(encrypted);
    if !matches!(session.receive_ethernet(), Ok(Some(_))) {
        return TestResult::Fail("joined WPA2 receive path");
    }
    let expected_rate = if ofdm { 75 } else { 0 };
    if session.backend.management_rates.len() < 4
        || session
            .backend
            .management_rates
            .iter()
            .any(|rate| *rate != expected_rate)
    {
        return TestResult::Fail("auth/assoc/EAPOL ignored AP basic rate");
    }

    if run(session.disassociate_station()).is_err() {
        return TestResult::Fail("disassociate_station failed");
    }
    match session.state {
        State::ScanReady(_) => {}
        _ => return TestResult::Fail("session state not ScanReady after disassociate"),
    }
    if session.backend.management_rates.last() != Some(&expected_rate) {
        return TestResult::Fail("deauthentication ignored AP basic rate");
    }
    if run(session.recover(own)).is_err()
        || session.station.security.is_some()
        || !matches!(session.state, State::RadioReady(_))
    {
        return TestResult::Fail("dual-band reset retained association/keys");
    }
    TestResult::Pass
}
fn mcu_live_join_wpa2_psk_dispatches_4way_handshake_and_secure_sta_record() -> TestResult {
    live_join_wpa2(6, false, false)
}
fn mt76_ofdm_only_24ghz_runs_scan_rsna_packets_disconnect_and_reset() -> TestResult {
    live_join_wpa2(6, true, false)
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mt76_ofdm_only_24ghz_runs_scan_rsna_packets_disconnect_and_reset
);
fn mt76_5ghz_runs_scan_rsna_packets_disconnect_and_reset() -> TestResult {
    live_join_wpa2(36, true, false)
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mt76_5ghz_runs_scan_rsna_packets_disconnect_and_reset
);

kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mcu_live_join_wpa2_psk_dispatches_4way_handshake_and_secure_sta_record
);

fn mcu_ethernet_tx_rx_frame_transport() -> TestResult {
    let mut session = Session::new(Model::new(), firmware(32));
    if run(session.run()).is_err() || run(session.initialize_radio()).is_err() {
        return TestResult::Fail("radio init");
    }

    let State::RadioReady(info) = session.state else {
        return TestResult::Fail("radio state");
    };
    session.station.permission = Some(test_permission());
    session.state = State::Associated {
        info,
        peer: [2, 1, 2, 3, 4, 5],
        channel: 6,
        aid: 42,
    };
    // Test TX:
    let eth = vec![
        2, 1, 2, 3, 4, 5, // DA
        2, 0x11, 0x22, 0x33, 0x44, 0x55, // SA
        0x08, 0x00, // EtherType: IPv4
        1, 2, 3, 4, 5, 6, 7, 8, // payload
    ];
    let before = session.backend.frames.len();
    if run(session.send_ethernet(&eth)).is_err() {
        return TestResult::Fail("send_ethernet failed");
    }
    if session.backend.frames.len() != before + 1 {
        return TestResult::Fail("send_ethernet frame not recorded");
    }
    let last = &session.backend.frames.last().unwrap().1;
    if last != &eth {
        return TestResult::Fail("transmitted payload mismatch");
    }

    // Test RX (CONNAC2 packet containing 802.11 QoS Data with LLC/SNAP):
    let mut dot11 = Vec::new();
    dot11.extend_from_slice(&[0x88, 0x02]); // QoS Data, from-DS
    dot11.extend_from_slice(&[0x00, 0x00]); // duration
    dot11.extend_from_slice(&[2, 0x11, 0x22, 0x33, 0x44, 0x55]); // Addr1: DA
    dot11.extend_from_slice(&[2, 1, 2, 3, 4, 5]); // Addr2: BSSID
    dot11.extend_from_slice(&[2, 1, 2, 3, 4, 5]); // Addr3: SA
    dot11.extend_from_slice(&[0x00, 0x00]); // seq
    dot11.extend_from_slice(&[0x00, 0x00]); // QoS control
    dot11.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]); // LLC/SNAP IPv4
    dot11.extend_from_slice(&[10, 20, 30, 40]); // payload

    let mut rx_packet = vec![0u8; 32 + dot11.len()];
    let len = rx_packet.len();
    rx_packet[..4].copy_from_slice(&((2u32 << 27) | len as u32).to_le_bytes());
    rx_packet[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
    rx_packet[12..16].copy_from_slice(&(6u32 << 8).to_le_bytes());
    rx_packet[28..32].copy_from_slice(&0x00007864u32.to_le_bytes());
    rx_packet[32..].copy_from_slice(&dot11);
    session.backend.packets.push_back(rx_packet);

    let received = session
        .backend
        .receive_data()
        .expect("receive_data")
        .expect("packet present");
    let frame = super::rx_frame(&received).expect("rx_frame parse");
    let eth_out = super::to_ethernet(frame).expect("to_ethernet parse");
    if eth_out.len() != 14 + 4
        || eth_out[..6] != [2, 0x11, 0x22, 0x33, 0x44, 0x55]
        || eth_out[6..12] != [2, 1, 2, 3, 4, 5]
        || eth_out[12..14] != [0x08, 0x00]
        || eth_out[14..] != [10, 20, 30, 40]
    {
        return TestResult::Fail("translated Ethernet frame mismatch");
    }

    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mcu_ethernet_tx_rx_frame_transport
);

fn native_data_packet(qos: bool) -> Vec<u8> {
    let mut frame = vec![0u8; if qos { 26 } else { 24 }];
    frame[..2].copy_from_slice(&[if qos { 0x88 } else { 0x08 }, 0x02]);
    frame[4..10].copy_from_slice(&[2, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame[10..16].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    frame[16..22].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
    frame.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0, 0x08, 0x00, 1, 2, 3]);
    let mut packet = vec![0u8; 24];
    packet[8..12].copy_from_slice(&(1u32 << 30).to_le_bytes());
    packet[..4].copy_from_slice(&((2u32 << 27) | (24 + frame.len()) as u32).to_le_bytes());
    packet[12..16].copy_from_slice(&(6u32 << 8).to_le_bytes());
    packet.extend_from_slice(&frame);
    packet
}

fn mt76_native_ethernet_conversion_rejects_unsupported_frame_layouts() -> TestResult {
    let packet = native_data_packet(true);
    let frame = &packet[24..];
    let Some(ethernet) = to_ethernet(frame) else {
        return TestResult::Fail("valid native QoS data rejected");
    };
    if ethernet
        != [
            2, 0x11, 0x22, 0x33, 0x44, 0x55, 2, 6, 7, 8, 9, 10, 0x08, 0x00, 1, 2, 3,
        ]
    {
        return TestResult::Fail("native address/SNAP conversion");
    }
    let mut ordered = frame[..26].to_vec();
    ordered[1] |= 0x80;
    ordered.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    ordered.extend_from_slice(&frame[26..]);
    if to_ethernet(&ordered).as_ref() != Some(&ethernet)
        || (26..30).any(|end| to_ethernet(&ordered[..end]).is_some())
    {
        return TestResult::Fail("QoS HT Control header length");
    }
    let mut legacy = native_data_packet(false)[24..].to_vec();
    legacy[1] |= 0x80;
    if to_ethernet(&legacy).as_ref() != Some(&ethernet) {
        return TestResult::Fail("non-QoS Order changed the LLC offset");
    }
    let mut invalid = Vec::new();
    invalid.push(ethernet); // An Ethernet frame is not a native 802.11 packet.
    for (offset, value) in [
        (0, 0x80),  // Beacon.
        (0, 0x48),  // Null data.
        (0, 0x89),  // Nonzero protocol version.
        (1, 0x03),  // Four-address WDS.
        (1, 0x06),  // More fragments.
        (1, 0x42),  // Protected payload without a decrypt/replay path.
        (22, 1),    // Nonzero fragment number.
        (24, 0x80), // A-MSDU requires deaggregation.
    ] {
        let mut bad = frame.to_vec();
        bad[offset] = value;
        invalid.push(bad);
    }
    // Header truncation, and a QoS body shorter than an 802.2 LLC header.
    for len in 0..29 {
        invalid.push(frame[..len].to_vec());
    }
    // An LLC body longer than ETH_DATA_LEN cannot be length-framed.
    let mut oversized = frame[..26].to_vec();
    oversized.extend_from_slice(&[0x42, 0x42, 0x03]);
    oversized.resize(26 + 1501, 0);
    invalid.push(oversized);
    for bad in invalid {
        if to_ethernet(&bad).is_some() {
            return TestResult::Fail("unsupported native frame became Ethernet");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mt76_native_ethernet_conversion_rejects_unsupported_frame_layouts
);

/// Linux `ieee80211_data_to_8023_exthdr` / `ieee80211_get_8023_tunnel_proto`:
/// only RFC1042 (minus AARP/IPX) and bridge-tunnel SNAP are translated to an
/// EtherType; every other LLC body is delivered as an 802.3 length frame.
fn mt76_native_rx_delivers_non_rfc1042_llc_as_8023() -> TestResult {
    let packet = native_data_packet(true);
    let header = &packet[24..50];
    let convert = |body: &[u8]| {
        let mut frame = header.to_vec();
        frame.extend_from_slice(body);
        to_ethernet(&frame)
    };
    let addresses = [2, 0x11, 0x22, 0x33, 0x44, 0x55, 2, 6, 7, 8, 9, 10];
    // Bridge-tunnel SNAP strips like RFC1042.
    let Some(tunnel) = convert(&[0xaa, 0xaa, 3, 0, 0, 0xf8, 0x80, 0x9b, 7, 8]) else {
        return TestResult::Fail("bridge-tunnel SNAP rejected");
    };
    if tunnel[..12] != addresses || tunnel[12..] != [0x80, 0x9b, 7, 8] {
        return TestResult::Fail("bridge-tunnel conversion");
    }
    // AARP/IPX under RFC1042, a foreign OUI, plain 802.2 (STP) and an
    // RFC1042 header carrying a length value all keep their LLC header.
    for body in [
        &[0xaa, 0xaa, 3, 0, 0, 0, 0x80, 0xf3, 1, 2][..],
        &[0xaa, 0xaa, 3, 0, 0, 0, 0x81, 0x37, 1][..],
        &[0xaa, 0xaa, 3, 0, 0x0c, 0x07, 0x20, 0x00, 1, 2, 3][..],
        &[0x42, 0x42, 3, 0, 0, 0, 0, 0][..],
        &[0xaa, 0xaa, 3, 0, 0, 0, 0x00, 0x20][..],
        &[0xf0, 0xf0, 3][..],
    ] {
        let Some(eth) = convert(body) else {
            return TestResult::Fail("non-RFC1042 LLC body rejected");
        };
        if eth[..12] != addresses
            || eth[12..14] != (body.len() as u16).to_be_bytes()
            || eth[14..] != *body
        {
            return TestResult::Fail("802.3 length framing");
        }
    }
    // A maximal 1500-byte LLC body is representable; RFC1042 keeps its
    // existing 1500-byte payload bound after the eight-byte strip.
    let mut max = vec![0x42, 0x42, 3];
    max.resize(1500, 0);
    if convert(&max).map(|eth| eth.len()) != Some(1514) {
        return TestResult::Fail("maximal LLC body");
    }
    let mut snap = vec![0xaa, 0xaa, 3, 0, 0, 0, 0x08, 0x00];
    snap.resize(1508, 0);
    if convert(&snap).map(|eth| eth.len()) != Some(1514) {
        return TestResult::Fail("maximal RFC1042 payload");
    }
    snap.push(0);
    if convert(&snap).is_some() {
        return TestResult::Fail("oversized RFC1042 payload");
    }
    // A length frame can never alias the EAPOL EtherType the station
    // reserves for its controlled port.
    let mut eapol_like = vec![0xaa, 0xaa, 3, 0, 0, 0x01, 0x88, 0x8e];
    eapol_like.extend_from_slice(&[1, 3, 0, 0]);
    match convert(&eapol_like) {
        Some(eth) if eth[12..14] == [0, 12] => {}
        _ => return TestResult::Fail("foreign-OUI EAPOL must stay length-framed"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mt76_native_rx_delivers_non_rfc1042_llc_as_8023
);

fn mt76_receive_discards_bad_descriptors_and_other_station_frames() -> TestResult {
    let mut session = Session::new(Model::new(), firmware(32));
    if run(session.run()).is_err() || run(session.initialize_radio()).is_err() {
        return TestResult::Fail("radio init");
    }
    let State::RadioReady(info) = session.state else {
        return TestResult::Fail("radio state");
    };
    let packet = native_data_packet(true);
    session.backend.packets.push_back(packet.clone());
    if session.receive_ethernet() != Err(Error::Busy) || session.backend.packets.len() != 1 {
        return TestResult::Fail("unassociated receive consumed data");
    }
    session.backend.packets.clear();
    session.state = State::Associated {
        info,
        peer: [2, 1, 2, 3, 4, 5],
        channel: 6,
        aid: 42,
    };
    // This isolated decoder fixture explicitly supplies its synthetic native
    // station grant and receive generation; state alone cannot open RX.
    session.station.permission = Some(test_permission());
    session.renew_receive_epoch().unwrap();
    for (offset, value) in [
        (3, 0),       // Invalid RX packet discriminator.
        (7, 0x02),    // Descriptor integrity-error bit.
        (24, 0x80),   // Management frame.
        (25, 0x42),   // Still-protected native payload.
        (24 + 4, 4),  // Unicast to another station.
        (24 + 10, 4), // A different transmitter/AP.
        (24 + 16, 3), // Multicast source address.
    ] {
        let mut bad = packet.clone();
        bad[offset] = value;
        session.backend.packets.push_back(bad);
    }
    session.backend.packets.push_back(packet.clone());
    let expected = to_ethernet(&packet[24..]).unwrap();
    if session.receive_ethernet() != Ok(Some(expected))
        || !session.backend.packets.is_empty()
        || session.receive_ethernet() != Ok(None)
    {
        return TestResult::Fail("rejected hardware/native packets reached Ethernet");
    }
    for _ in 0..17 {
        session.backend.packets.push_back(vec![0; 32]);
    }
    session.backend.packets.push_back(packet);
    if session.receive_ethernet() != Ok(None) || session.backend.packets.len() != 2 {
        return TestResult::Fail("malformed RX burst exceeded bounded work");
    }
    if !matches!(session.receive_ethernet(), Ok(Some(_))) {
        return TestResult::Fail("valid packet stranded behind malformed burst");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mt76_receive_discards_bad_descriptors_and_other_station_frames
);

fn descriptor(frame: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 24];
    packet[8..12].copy_from_slice(&(1u32 << 30).to_le_bytes()); // One MPDU, no BA aggregate.
    packet[..4].copy_from_slice(&((2u32 << 27) | (24 + frame.len()) as u32).to_le_bytes());
    let u2m = frame.get(4).is_some_and(|byte| byte & 1 == 0);
    packet[12..16].copy_from_slice(&((6u32 << 8) | u32::from(u2m) << 16).to_le_bytes());
    packet.extend_from_slice(frame);
    packet
}

fn mt76_eapol_rx_requires_native_peer_and_declared_pdu() -> TestResult {
    use narf_wireless::eapol::{
        KeyFrame, KI_KEY_ACK, KI_KEY_TYPE_PAIRWISE, KI_VERSION_HMAC_SHA1_AES,
    };
    let own = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
    let ap = [2, 1, 2, 3, 4, 5];
    let mut key = KeyFrame::empty(16);
    key.key_information = KI_KEY_ACK | KI_KEY_TYPE_PAIRWISE | KI_VERSION_HMAC_SHA1_AES;
    key.key_nonce = [0x55; 32];
    let pdu = key.into_eapol();
    let frame = ap_eapol_frame(own, ap, &pdu);
    let valid = descriptor(&frame);
    if join::peer_eapol(&valid, own, ap, 6, false) != Some(&pdu[..]) {
        return TestResult::Fail("native authenticator EAPOL rejected");
    }
    let mut padded = valid.clone();
    padded.extend_from_slice(&[0x55; 16]);
    let len = padded.len() as u32;
    padded[..4].copy_from_slice(&((2u32 << 27) | len).to_le_bytes());
    if join::peer_eapol(&padded, own, ap, 6, false) != Some(&pdu[..]) {
        return TestResult::Fail("EAPOL link padding entered the MIC/length extent");
    }
    // An EAP packet (type 0) passes too, for WPS enrollment (#2986). The
    // RSNA supplicant ignores it, as wpa_supplicant does.
    let mut eap = valid.clone();
    eap[57] = 0;
    let mut eap_pdu = pdu.clone();
    eap_pdu[1] = 0;
    if join::peer_eapol(&eap, own, ap, 6, false) != Some(&eap_pdu[..]) {
        return TestResult::Fail("native authenticator EAP packet rejected");
    }
    for (offset, value) in [
        (3, 0),
        (7, 2),
        (24, 0x80),
        (25, 1),
        (25, 6),
        (25, 0x42),
        (28, 4),
        (34, 4),
        (40, 4),
        (46, 1),
        (54, 8),
        (57, 1),
        (57, 2),
        (57, 4),
        (58, 0xff),
    ] {
        let mut bad = valid.clone();
        bad[offset] = value;
        if join::peer_eapol(&bad, own, ap, 6, false).is_some() {
            return TestResult::Fail("wrong peer/layout/descriptor/length accepted as EAPOL");
        }
    }
    for end in 0..valid.len() {
        if join::peer_eapol(&valid[..end], own, ap, 6, false).is_some() {
            return TestResult::Fail("truncated EAPOL hardware packet accepted");
        }
    }
    let mut ethernet = vec![0; 14];
    ethernet[..6].copy_from_slice(&own);
    ethernet[6..12].copy_from_slice(&ap);
    ethernet[12..14].copy_from_slice(&[0x88, 0x8e]);
    ethernet.extend_from_slice(&pdu);
    if join::peer_eapol(&ethernet, own, ap, 6, false).is_some()
        || extract_eapol(&ethernet).is_some()
    {
        return TestResult::Fail("Ethernet fallback bypassed native peer validation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mt76_eapol_rx_requires_native_peer_and_declared_pdu
);

#[inline(never)]
fn secure_model() -> NativeSession {
    use crate::mt7921::association::{JoinPlan, Security};
    let mut session = alloc::boxed::Box::new(Session::new(Model::new(), firmware(32)));
    run(session.run()).unwrap();
    let info = run(session.initialize_radio()).unwrap();
    let rsn = narf_wireless::rsn::RsnIe::wpa2_psk_ccmp().encode_body();
    let mut ies = vec![
        0,
        4,
        b'n',
        b'a',
        b'r',
        b'f',
        1,
        4,
        0x82,
        0x84,
        0x8b,
        0x96,
        48,
        rsn.len() as u8,
    ];
    ies.extend_from_slice(&rsn);
    let bss = ScanBss {
        bssid: [2, 1, 2, 3, 4, 5],
        ssid: b"narf".to_vec(),
        channel: 6,
        band: None,
        signal_dbm: Some(-45),
        capability: 0x11,
        beacon_interval: 100,
        information_elements: ies,
    };
    let plan = JoinPlan::prepare(
        &bss,
        info.capabilities.mac,
        b"narf",
        Security::Wpa2Psk { psk: [0x55; 32] },
    )
    .unwrap();
    let mut security =
        join::StationSecurity::new(&bss, &plan, info.capabilities.mac, &[0x55; 32]).unwrap();
    security
        .commit_group(&narf_wireless::eapol::Gtk {
            key_id: 1,
            tx: false,
            key: vec![0x77; 16],
            rsc: 5u64.to_le_bytes(),
        })
        .unwrap();
    security.port_open = true; // This helper explicitly synthesizes an installed test port.
    session.station.security = Some(security);
    session.station.permission = Some(test_permission());
    session.state = State::Associated {
        info,
        peer: bss.bssid,
        channel: 6,
        aid: 42,
    };
    session.boot_started = None;
    session.renew_receive_epoch().unwrap();
    session
}

fn ccmp_packet(pn: u64, key: u8, multicast: bool) -> Vec<u8> {
    let native = native_data_packet(true);
    let mut frame = native[24..].to_vec();
    frame[1] |= 0x40;
    if multicast {
        frame[4..10].fill(0xff);
    }
    let mut packet = vec![0; 40];
    packet[8..12].copy_from_slice(&(1u32 << 30).to_le_bytes());
    packet[..4].copy_from_slice(&((2u32 << 27) | (40 + frame.len()) as u32).to_le_bytes());
    packet[4..8]
        .copy_from_slice(&((4u32 << 16) | (1 << 11) | (u32::from(key) << 21)).to_le_bytes());
    packet[24..30].copy_from_slice(&pn.to_le_bytes()[..6]);
    packet[12..16].copy_from_slice(&(6u32 << 8).to_le_bytes());
    packet.extend_from_slice(&frame);
    packet
}

fn mt76_protected_rx_checks_decrypt_metadata_and_per_key_tid_replay() -> TestResult {
    let mut session = secure_model();
    session.backend.packets.push_back(native_data_packet(true)); // Plaintext IP on a secure link.
    let good = ccmp_packet(1, 0, false);
    for (offset, mask) in [(7, 2), (7, 1), (6, 1), (9, 32), (64, 0x80)] {
        let mut bad = good.clone();
        bad[offset] |= mask;
        session.backend.packets.push_back(bad);
    }
    session.backend.packets.push_back(good.clone());
    if !matches!(session.receive_ethernet(), Ok(Some(_))) {
        return TestResult::Fail("valid decrypted pairwise RX");
    }
    session.backend.packets.push_back(good);
    session.backend.packets.push_back(ccmp_packet(2, 1, false)); // Pairwise wrong key index.
    session.backend.packets.push_back(ccmp_packet(5, 1, true)); // At GTK's install RSC.
    session.backend.packets.push_back(ccmp_packet(7, 2, true)); // Unknown GTK.
    session.backend.packets.push_back(ccmp_packet(6, 1, true));
    if !matches!(session.receive_ethernet(), Ok(Some(_))) || !session.backend.packets.is_empty() {
        return TestResult::Fail("group key, plaintext or packet replay admission");
    }
    let mut malformed = ccmp_packet(100, 0, false);
    // A body shorter than an 802.2 LLC header is not an MSDU: must not
    // advance PN. (Other LLC bodies are now valid 802.3 length frames.)
    malformed.truncate(40 + 26 + 2);
    let length = malformed.len() as u32;
    malformed[..4].copy_from_slice(&((2u32 << 27) | length).to_le_bytes());
    session.backend.packets.push_back(malformed);
    session.backend.packets.push_back(ccmp_packet(2, 0, false));
    if !matches!(session.receive_ethernet(), Ok(Some(_))) {
        return TestResult::Fail("invalid body advanced replay PN");
    }
    let mut tid = ccmp_packet(1, 0, false);
    tid[64] = 1; // Independent QoS TID replay window.
    session.backend.packets.push_back(tid.clone());
    if !matches!(session.receive_ethernet(), Ok(Some(_))) {
        return TestResult::Fail("QoS TID replay window aliased");
    }
    session.backend.packets.push_back(tid);
    if session.receive_ethernet() != Ok(None) {
        return TestResult::Fail("same PN/TID replay accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mt76_protected_rx_checks_decrypt_metadata_and_per_key_tid_replay
);

fn mt76_packet_step_advances_without_executor_and_bounds_stalled_dma() -> TestResult {
    let mut session = secure_model();
    let packet = native_data_packet(false);
    let own = &packet[28..34];
    let mut tx = vec![0; 14];
    tx[..6].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    tx[6..12].copy_from_slice(own);
    tx[12..14].copy_from_slice(&[8, 0]);
    session.backend.tx_stall = true;
    let before = session.backend.frames.len();
    let first = session.step_network(Some(&tx)).unwrap();
    if !first.transmitted || session.backend.frames.len() != before + 1 {
        return TestResult::Fail("packet not published by synchronous step");
    }
    session.backend.packets.push_back(ccmp_packet(1, 0, false));
    let second = session.step_network(Some(&tx)).unwrap();
    if second.transmitted
        || second.received.len() != 1
        || session.backend.frames.len() != before + 1
    {
        return TestResult::Fail("stalled TX reused DMA or prevented RX progress");
    }
    session.backend.tx_stall = false;
    if !session.step_network(Some(&tx)).unwrap().transmitted {
        return TestResult::Fail("synchronous step did not retire completion before new TX");
    }
    session.backend.tx_stall = true;
    session
        .backend
        .ticks
        .set(session.backend.ticks.get() + 4_000_000_000);
    if !matches!(session.step_network(None), Err(Error::Timeout))
        || !matches!(session.state, State::Failed { .. })
        || !session.backend.owner.published
    {
        return TestResult::Fail("stalled data DMA did not fail bounded with ownership retained");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mt76_packet_step_advances_without_executor_and_bounds_stalled_dma
);

fn mt76_packet_step_drains_napi_poll_weight_frames_per_step() -> TestResult {
    let budget = super::join::RX_POLL_BUDGET;
    let mut session = secure_model();
    // One budget plus a remainder, with distinct PNs so the per-key
    // replay floor admits every frame: a single step must drain
    // exactly the NAPI poll budget, the next step the remainder.
    for pn in 1..=(budget + 6) as u64 {
        session.backend.packets.push_back(ccmp_packet(pn, 0, false));
    }
    let first = session.step_network(None).unwrap();
    if first.received.len() != budget {
        return TestResult::Fail("packet step drained fewer than the NAPI poll budget");
    }
    let second = session.step_network(None).unwrap();
    if second.received.len() != 6 {
        return TestResult::Fail("packet step did not drain the remainder after one budget");
    }
    if !session.step_network(None).unwrap().received.is_empty() {
        return TestResult::Fail("packet step reported frames after the queue drained");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mt76_packet_step_drains_napi_poll_weight_frames_per_step
);

fn mt76_tx_policy_requires_full_channel_and_keeps_open_tx_unprotected() -> TestResult {
    use crate::mt7921::{association::TxPermission, packet_tx};
    let rule = narf_wireless::reg::RegRule {
        freq_start_mhz: 2402,
        freq_end_mhz: 2472,
        max_bandwidth_mhz: 20,
        max_power_dbm: 17,
        flags: narf_wireless::reg::RegFlags::empty(),
        dfs_cac_ms: 0,
    };
    let mut domain = narf_wireless::reg::RegulatoryDomain {
        country_code: *b"US",
        rules: vec![rule],
    };
    let permit = TxPermission::from_domain(&domain, 6).unwrap();
    let body = permit.rate_limits();
    if body.len() != 206
        || body[..12] != [0, 0, 0, 0, 1, 1, 1, 0, b'U', b'S', 0, 0]
        || body[44] != 6
        || body[45..] != [34; 161]
    {
        return TestResult::Fail("Linux host power ceiling command");
    }
    domain.rules[0].freq_start_mhz = 2437;
    if TxPermission::from_domain(&domain, 6).is_some() {
        return TestResult::Fail("center-only policy permitted partial 20 MHz channel");
    }
    domain.rules[0].freq_start_mhz = 2402;
    domain.rules[0].flags = narf_wireless::reg::RegFlags::DFS;
    if TxPermission::from_domain(&domain, 6).is_some() {
        return TestResult::Fail("DFS transmission without CAC");
    }
    let mut frame = vec![0; 14];
    frame[12..14].copy_from_slice(&[8, 0]);
    let open = packet_tx::ethernet(&frame, 0x1000, 1, 1, false).unwrap();
    let secure = packet_tx::ethernet(&frame, 0x1000, 1, 1, true).unwrap();
    if u32::from_le_bytes(open[12..16].try_into().unwrap()) & 2 != 0
        || u32::from_le_bytes(secure[12..16].try_into().unwrap()) & 2 != 2
    {
        return TestResult::Fail("open TX forced encryption or secure TX omitted protection");
    }
    frame[..6].fill(0xff);
    let broadcast = packet_tx::ethernet(&frame, 0x1000, 1, 1, true).unwrap();
    if u32::from_le_bytes(broadcast[8..12].try_into().unwrap()) & (1 << 10) != 0
        || u32::from_le_bytes(broadcast[12..16].try_into().unwrap()) & 3 != 2
    {
        return TestResult::Fail("Ethernet broadcast bypassed unicast AP ACK/PTK semantics");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mt76_tx_policy_requires_full_channel_and_keeps_open_tx_unprotected
);

fn mt76_world_country_keeps_regulatory_channel_bounds() -> TestResult {
    use crate::mt7921::association::TxPermission;
    use narf_wireless::reg::{RegFlags, RegRule, RegulatoryDomain};
    let mut domain = RegulatoryDomain {
        country_code: *b"00",
        rules: vec![RegRule {
            freq_start_mhz: 2402,
            freq_end_mhz: 2472,
            max_bandwidth_mhz: 40,
            max_power_dbm: 20,
            flags: RegFlags::empty(),
            dfs_cac_ms: 0,
        }],
    };
    if TxPermission::from_domain(&domain, 6).is_none_or(|p| p.country != *b"00")
        || TxPermission::from_domain(&domain, 14).is_some()
    {
        return TestResult::Fail("world country rejected or unavailable channel enabled");
    }
    for flag in [RegFlags::NO_IR, RegFlags::DFS, RegFlags::INDOOR_ONLY] {
        domain.rules[0].flags = flag;
        if TxPermission::from_domain(&domain, 6).is_some() {
            return TestResult::Fail("world exception bypassed a TX restriction");
        }
    }
    domain.rules[0].flags = RegFlags::empty();
    for invalid in [*b"0A", *b"us", *b"\0\0"] {
        domain.country_code = invalid;
        if TxPermission::from_domain(&domain, 6).is_some() {
            return TestResult::Fail("world exception accepted invalid country");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport/regulatory",
    mt76_world_country_keeps_regulatory_channel_bounds
);

fn mt76_retained_key_work_survives_waiter_drop_and_sync_poll_progresses() -> TestResult {
    let mut session = secure_model();
    let State::Associated { info, peer, .. } = session.state else {
        unreachable!()
    };
    let mut m1 = narf_wireless::eapol::KeyFrame::empty(16);
    m1.key_information = 2 | (1 << 3) | (1 << 7);
    m1.key_length = 16;
    m1.replay_counter = 7;
    m1.key_nonce = [0x55; 32];
    session
        .backend
        .packets
        .push_back(descriptor(&ap_eapol_frame(
            info.capabilities.mac,
            peer,
            &m1.into_eapol(),
        )));
    if session.receive_ethernet() != Ok(None) || !session.keys_pending() {
        return TestResult::Fail("peer EAPOL was not routed to retained key work");
    }
    session.backend.tx_stall = true;
    session.backend.management_resume = Some(session.backend.ticks.get() + 200_000_000);
    let mut work = KeyWork {
        future: Some(alloc::boxed::Box::pin(async move {
            let result = session.service_keys().await;
            (session, result)
        })),
        completed: None,
    };
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut waiter = pin!(poll_fn(|cx| work.poll(cx)));
        if waiter.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("stalled key TX completed before hardware progress");
        }
    } // Cancelling the waiter must leave the driver-owned future alive.
    for _ in 0..1000 {
        if work.poll(&mut cx).is_ready() {
            break;
        }
    }
    let Some((session, result)) = work.completed.take() else {
        return TestResult::Fail("synchronous polling could not advance owned key TX");
    };
    if result.is_err()
        || !matches!(session.state, State::Associated { .. })
        || session.station.security.is_none()
        || session.keys_pending()
    {
        return TestResult::Fail("cancelled waiter lost RSNA state or transport owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mt76_retained_key_work_survives_waiter_drop_and_sync_poll_progresses
);

fn mt76_peer_disconnect_stops_data_and_teardown_requires_firmware_ack() -> TestResult {
    let mut session = secure_model();
    let State::Associated { info, peer, .. } = session.state else {
        unreachable!()
    };
    let mut deauth = vec![0; 26];
    deauth[0] = 0xc0;
    deauth[4..10].copy_from_slice(&info.capabilities.mac);
    deauth[10..16].copy_from_slice(&peer);
    deauth[16..22].copy_from_slice(&peer);
    deauth[24] = 3;
    let valid = descriptor(&deauth);
    let mut other = valid.clone();
    other[34] = 4;
    session.backend.packets.push_back(other);
    session.backend.packets.push_back(valid);
    if session.receive_ethernet() != Err(Error::DeviceGone)
        || !session.station.peer_lost
        || !matches!(session.step_network(None), Err(Error::DeviceGone))
    {
        return TestResult::Fail("peer deauthentication did not close the packet path");
    }
    if run(session.disassociate_station()).is_err()
        || !matches!(session.state, State::ScanReady(_))
        || session.station.peer_lost
        || session.station.security.is_some()
    {
        return TestResult::Fail("acknowledged peer/key cleanup did not restore scan-ready state");
    }
    let mut session = secure_model();
    session.backend.rx_stall = true;
    if run(session.disassociate_station()) != Err(Error::Timeout)
        || !matches!(session.state, State::Failed { .. })
        || !session.backend.owner.published
    {
        return TestResult::Fail("lost teardown ACK was ignored or released uncertain DMA");
    }
    if run(session.disassociate_station()) != Err(Error::Busy) {
        return TestResult::Fail("failed teardown was reported as clean/replayable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mt76_peer_disconnect_stops_data_and_teardown_requires_firmware_ack
);

/// mac80211 `ieee80211_rx_mgmt_deauth` -> `ieee80211_report_disconnect`:
/// the AP's Deauthentication ends the link with its own reason, reported
/// as sent by the AP, and the station does not answer it with one. A local
/// decision (`ieee80211_set_disassoc(..., tx = true)`) is reported as
/// locally generated, and its teardown sends the station's
/// Deauthentication so the AP (with PMF) keeps no stale association.
fn mt76_link_loss_reports_its_reason_and_origin() -> TestResult {
    let mut session = secure_model();
    let State::Associated { info, peer, .. } = session.state else {
        unreachable!()
    };
    let own = info.capabilities.mac;
    let mut deauth = vec![0; 26];
    deauth[0] = 0xc0;
    deauth[4..10].copy_from_slice(&own);
    deauth[10..16].copy_from_slice(&peer);
    deauth[16..22].copy_from_slice(&peer);
    deauth[24] = 7; // WLAN_REASON_CLASS3_FRAME_FROM_NONASSOC_STA
    session.backend.packets.push_back(descriptor(&deauth));
    if session.receive_ethernet() != Err(Error::DeviceGone)
        || session.station.loss
            != Some(LinkLoss {
                reason: 7,
                from_ap: true,
            })
    {
        return TestResult::Fail("the AP's Deauthentication was not recorded as its own");
    }
    let start = session.backend.frames.len();
    if run(session.disassociate_station()).is_err()
        || session.station.loss.is_some()
        || session.backend.frames[start..]
            .iter()
            .any(|(scatter, frame)| !scatter && frame.first() == Some(&0xc0))
    {
        return TestResult::Fail("a station deauthenticated by its AP answered with its own");
    }

    let mut session = secure_model();
    let _ = session.lose_peer(peer, 3, false, "test decision");
    if session.station.loss
        != Some(LinkLoss {
            reason: 3,
            from_ap: false,
        })
        || !matches!(session.step_network(None), Err(Error::DeviceGone))
    {
        return TestResult::Fail("a local leave was not recorded as locally generated");
    }
    let start = session.backend.frames.len();
    if run(session.disassociate_station()).is_err()
        || !matches!(session.state, State::ScanReady(_))
        || !session.backend.frames[start..]
            .iter()
            .any(|(scatter, frame)| {
                !scatter
                    && frame.len() == 26
                    && frame[0] == 0xc0
                    && frame[4..10] == peer
                    && frame[10..16] == own
                    && frame[24..26] == [3, 0]
            })
    {
        return TestResult::Fail("a local leave did not send its Deauthentication");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mt76_link_loss_reports_its_reason_and_origin
);

/// A native MT7925 (CONNAC3) RX packet for `frame` from WCID 1 on channel
/// 6: eight RXD words, no RX groups, SEC_MODE = CCMP. `mismatch` sets
/// RXD1 CM: the WCID holds a key the frame was not decrypted with.
fn connac3_rx(frame: &[u8], mismatch: bool) -> Vec<u8> {
    let mut packet = vec![0; 32];
    let len = (32 + frame.len()) as u32;
    packet[..4].copy_from_slice(&(0x3801_0000u32 | len).to_le_bytes());
    let cm = if mismatch { 1u32 << 23 } else { 0 };
    packet[4..8].copy_from_slice(&(cm | 1).to_le_bytes());
    packet[8..12].copy_from_slice(&(4u32 << 16).to_le_bytes());
    let u2m = frame.get(4).is_some_and(|byte| byte & 1 == 0);
    packet[12..16].copy_from_slice(&((6u32 << 8) | u32::from(u2m) << 16).to_le_bytes());
    packet.extend_from_slice(frame);
    packet
}

/// mt7925_mac_fill_rx never drops RXD1 CM/CLM frames; it only withholds
/// RX_FLAG_DECRYPTED. On a non-PMF RSNA the AP's plaintext Deauthentication
/// or Disassociation (e.g. its reason 6/7 class-2/3 reply after it dropped
/// the station) carries SEC_MODE = CCMP with CM, because the peer WCID
/// still holds the pairwise key. mac80211 `ieee80211_rx_mgmt_deauth`
/// accepts any reason code, 0 included. A Protected frame the hardware
/// did not decrypt is dropped; the AP's plaintext EAPOL is admitted.
fn mt7925_plaintext_deauth_with_cipher_mismatch_ends_the_link() -> TestResult {
    use super::scan::rx_drop::{total, Reason};
    for (subtype, reason) in [(0xc0u8, 7u16), (0xc0, 0), (0xa0, 6), (0xa0, 0)] {
        let mut session = secure_model();
        session.firmware.connac3 = true;
        let State::Associated { info, peer, .. } = session.state else {
            unreachable!()
        };
        let mut frame = vec![0; 26];
        frame[0] = subtype;
        frame[4..10].copy_from_slice(&info.capabilities.mac);
        frame[10..16].copy_from_slice(&peer);
        frame[16..22].copy_from_slice(&peer);
        frame[24..26].copy_from_slice(&reason.to_le_bytes());
        session.backend.packets.push_back(connac3_rx(&frame, true));
        if session.receive_ethernet() != Err(Error::DeviceGone)
            || session.station.loss
                != Some(LinkLoss {
                    reason,
                    from_ap: true,
                })
        {
            return TestResult::Fail(
                "plaintext MT7925 Deauth/Disassoc with CM did not end the link",
            );
        }
    }
    // A Protected unicast data frame with CM was not decrypted: dropped.
    let mut session = secure_model();
    session.firmware.connac3 = true;
    let mut frame = native_data_packet(true)[24..].to_vec();
    frame[1] |= 0x40;
    let before = total(Reason::Undecrypted);
    session.backend.packets.push_back(connac3_rx(&frame, true));
    if session.receive_ethernet() != Ok(None) || total(Reason::Undecrypted) <= before {
        return TestResult::Fail("undecrypted MT7925 Protected data admitted or not counted");
    }
    // Plaintext data under the RSNA is dropped; the AP's plaintext EAPOL
    // passes the control port.
    let before = total(Reason::Unprotected);
    let plain = native_data_packet(true)[24..].to_vec();
    session.backend.packets.push_back(connac3_rx(&plain, true));
    if session.receive_ethernet() != Ok(None) || total(Reason::Unprotected) <= before {
        return TestResult::Fail("plaintext MT7925 data admitted under an RSNA");
    }
    let State::Associated { info, peer, .. } = session.state else {
        unreachable!()
    };
    let mut key = narf_wireless::eapol::KeyFrame::empty(16);
    key.key_information = 2 | (1 << 3) | (1 << 7);
    key.key_length = 16;
    key.replay_counter = 9;
    key.key_nonce = [0x66; 32];
    let eapol = ap_eapol_frame(info.capabilities.mac, peer, &key.into_eapol());
    session.backend.packets.push_back(connac3_rx(&eapol, true));
    if session.receive_ethernet() != Ok(None) || !session.keys_pending() {
        return TestResult::Fail("the AP's plaintext MT7925 EAPOL with CM was dropped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7925/station",
    mt7925_plaintext_deauth_with_cipher_mismatch_ends_the_link
);

/// wpa_supplicant and mac80211 use the low six octets of the GTK Key RSC
/// for CCMP/GCMP; nonzero upper octets do not fail the key install.
fn mt76_gtk_rsc_ignores_upper_two_octets() -> TestResult {
    let mut session = secure_model();
    let security = session.station.security.as_mut().unwrap();
    let mut rsc = 9u64.to_le_bytes();
    rsc[6] = 0xaa;
    rsc[7] = 0x55;
    if security
        .commit_group(&narf_wireless::eapol::Gtk {
            key_id: 2,
            tx: false,
            key: vec![0x78; 16],
            rsc,
        })
        .is_err()
    {
        return TestResult::Fail("GTK with nonzero RSC upper octets rejected");
    }
    // The replay counter is the 48-bit PN 9: PN 9 replays, PN 10 passes.
    session.backend.packets.push_back(ccmp_packet(9, 2, true));
    session.backend.packets.push_back(ccmp_packet(10, 2, true));
    if !matches!(session.receive_ethernet(), Ok(Some(_))) || !session.backend.packets.is_empty() {
        return TestResult::Fail("GTK RSC upper octets entered the replay counter");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mt76_gtk_rsc_ignores_upper_two_octets
);

/// An idle associated link has no timed work (`service_deadline` is
/// `None`): the interrupt-driven worker sleeps until the device or the
/// host raises its line. Queued work is due at once; a frame in flight is
/// due at its TX completion watchdog; an unassociated owner is never timed.
fn mt76_idle_association_has_no_timed_service() -> TestResult {
    let unassociated = Session::new(Model::new(), firmware(32));
    if unassociated.service_deadline().is_some() {
        return TestResult::Fail("an unassociated owner asked for timed service");
    }
    let mut session = secure_model();
    if session.service_deadline().is_some() {
        return TestResult::Fail("an idle association asked for timed service");
    }
    session.station.control_pending.push_back(vec![0xd0; 28]);
    if session.service_deadline() != Some(0) {
        return TestResult::Fail("queued control work was not due at once");
    }
    session.station.control_pending.clear();
    let mut eth = vec![0u8; 60];
    eth[..6].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    eth[6..12].copy_from_slice(&[2, 0x11, 0x22, 0x33, 0x44, 0x55]);
    eth[12..14].copy_from_slice(&[0x08, 0x00]);
    let before = session.backend.ticks.get();
    if session.start_ethernet(&eth).is_err() {
        return TestResult::Fail("model data frame was not admitted");
    }
    match session.service_deadline() {
        Some(at) if at >= before + TIMEOUT_MS * 1_000_000 => {}
        _ => return TestResult::Fail("a frame in flight was not timed by its TX watchdog"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mt76_idle_association_has_no_timed_service
);

/// Boot 0026 reported these MT7925 words for a 118-byte unicast packet.
fn mt7925_native_auth_rx_with_translation_error() -> TestResult {
    let mut packet = [0u8; 118];
    let words = [0x38010076u32, 0x80070001, 0x62008c0f, 0x410613, 0x86680004];
    for (slot, word) in packet.chunks_exact_mut(4).zip(words) {
        slot.copy_from_slice(&word.to_le_bytes());
    }
    // Synthetic open-system reply, after the base RXD, groups 1/2/3 and padding.
    let mut reply = [0u8; 30];
    reply[0] = 0xb0;
    reply[26] = 2;
    packet[88..].copy_from_slice(&reply);
    if scan::rx_on_channel(&packet, 6, true) != Some(reply.as_slice())
        || scan::rx_on_channel(&packet, 11, true).is_some()
        || scan::rx_on_channel(&packet[..117], 6, true).is_some()
    {
        return TestResult::Fail("native MT7925 auth reply, group offsets, length or channel");
    }
    for invalid in [1u32 << 7, 1 << 23, 1 << 24] {
        packet[8..12].copy_from_slice(&(words[2] | invalid).to_le_bytes());
        if scan::rx_on_channel(&packet, 6, true).is_some() {
            return TestResult::Fail("MT7925 translated or invalid MPDU reached authentication");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7925/station",
    mt7925_native_auth_rx_with_translation_error
);

fn mt7921_native_auth_rx_with_translation_error() -> TestResult {
    let mut packet = [0u8; 54];
    packet[..4].copy_from_slice(&0x10000036u32.to_le_bytes());
    packet[8..12].copy_from_slice(&(1u32 << 25).to_le_bytes());
    packet[13] = 6;
    packet[24] = 0xb0;
    packet[50] = 2;
    if scan::rx_on_channel(&packet, 6, false) != Some(&packet[24..]) {
        return TestResult::Fail("native MT7921 authentication reply was discarded");
    }
    for invalid in [1u32 << 13, 1 << 23, 1 << 24] {
        packet[8..12].copy_from_slice(&((1 << 25) | invalid).to_le_bytes());
        if scan::rx_on_channel(&packet, 6, false).is_some() {
            return TestResult::Fail("MT7921 translated or invalid MPDU reached authentication");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/station",
    mt7921_native_auth_rx_with_translation_error
);

fn mt7925_station_tx_and_release_use_connac3_layout() -> TestResult {
    use crate::mt7921::{
        association::LegacyRate,
        packet_tx, txrx,
        vif_slots::{Link, Vif},
    };
    let mut auth = [0; 30];
    auth[0] = 0xb0;
    auth[4] = 2;
    let Ok(mut txd) =
        packet_tx::management_on(Vif::HOME, true, &auth, 0x1000, 7, 1, LegacyRate::SIX_MBPS)
    else {
        return TestResult::Fail("MT7925 authentication descriptor");
    };
    let word = |bytes: &[u8], index: usize| {
        u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap())
    };
    if word(&txd, 1) != 0x800c8001
        || word(&txd, 6) != (15 << 16 | 0x1c)
        || word(&txd, 7) != 0
        || txd[32..34] != 0x8007u16.to_le_bytes()
    {
        return TestResult::Fail("MT7925 header format, basic rate or TXP token");
    }
    for band in [1, 0xff, 0] {
        packet_tx::connac3_set_band(&mut txd, band);
        if word(&txd, 1) != (0x800c8001 | (u32::from(band & 3) << 12)) {
            return TestResult::Fail("MT7925 TXD1 must follow the vif's granted radio");
        }
    }
    let mut eth = [0; 64];
    eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let Ok(data) =
        packet_tx::connac3_station_data(Link::HOME, &eth, 0x2000, 8, true, Some(3), false, false)
    else {
        return TestResult::Fail("MT7925 Ethernet descriptor");
    };
    if word(&data, 1) != (3 << 21 | 1 << 20 | 1)
        || word(&data, 3) & 2 == 0
        || word(&data, 6) != 0x1c
    {
        return TestResult::Fail("MT7925 Ethernet QoS, key or MSDU descriptor");
    }
    let mut bytes = [0; 20];
    bytes[..4]
        .copy_from_slice(&((txrx::RXD0_PKT_TYPE_TXRX_NOTIFY << 27) | (2 << 16) | 20).to_le_bytes());
    bytes[6] = 4;
    bytes[11] = 0x80;
    bytes[15] = 0x40;
    bytes[16..].copy_from_slice(&(7u32 | (8 << 15)).to_le_bytes());
    let Ok(tokens) = packet_tx::connac3_releases(&bytes) else {
        return TestResult::Fail("MT7925 TX-free v4");
    };
    if tokens.len() != 2
        || tokens[0].token != 7
        || tokens[1].token != 8
        || packet_tx::connac3_releases(&bytes[..19]).is_ok()
    {
        return TestResult::Fail("MT7925 packed token retirement");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7925/station",
    mt7925_station_tx_and_release_use_connac3_layout
);

fn mt76_native_eapol_txd_sets_data_type_in_both_hardware_fields() -> TestResult {
    let mut native = vec![0u8; 32];
    native[..2].copy_from_slice(&[8, 1]);
    native[4..10].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    native[24..32].copy_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e]);
    let txd = crate::mt7921::packet_tx::management(
        &native,
        0x1000,
        1,
        1,
        crate::mt7921::association::LegacyRate::ONE_MBPS,
    )
    .unwrap();
    let word2 = u32::from_le_bytes(txd[8..12].try_into().unwrap());
    let word7 = u32::from_le_bytes(txd[28..32].try_into().unwrap());
    if word2 & 0x30 != 0x20 || word7 & 0x30_0000 != 0x20_0000 {
        return TestResult::Fail("native EAPOL type missing from TXD2 or TXD7");
    }
    native[0] = 0xb0;
    native[1] = 0;
    let txd = crate::mt7921::packet_tx::management(
        &native,
        0x1000,
        1,
        1,
        crate::mt7921::association::LegacyRate::ONE_MBPS,
    )
    .unwrap();
    if u32::from_le_bytes(txd[8..12].try_into().unwrap()) & 0x3f != 11 {
        return TestResult::Fail("management type/subtype changed by EAPOL correction");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mt76_native_eapol_txd_sets_data_type_in_both_hardware_fields
);

fn mt76_reset_recovers_cancelled_dma_then_requires_fresh_station() -> TestResult {
    let mut session = secure_model();
    let State::Associated { info, .. } = session.state else {
        unreachable!()
    };
    session.backend.tx_stall = true;
    {
        let mut request = pin!(session.disassociate_station());
        let mut cx = Context::from_waker(Waker::noop());
        if request.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("stalled deauthentication did not suspend");
        }
    }
    let start = session.backend.recovery_trace.len();
    // These must never survive into the new MCU/RX generation.
    session.events.push_back(vec![0x77; 36]);
    session.backend.replies.push_back(vec![0x66; 36]);
    session.backend.packets.push_back(vec![0x55; 36]);
    let result = run(session.recover(info.capabilities.mac));
    let trace = &session.backend.recovery_trace[start..];
    let labels: Vec<_> = trace.iter().map(|(label, _)| *label).collect();
    if result.is_err()
        || labels
            != [
                "park",
                "wake",
                "assert",
                "deassert",
                "release",
                "recycle",
                "initialize",
            ]
        || trace[3].1.saturating_sub(trace[2].1) < 50_000_000
        || !matches!(session.state, State::RadioReady(_))
        || session.station.security.is_some()
        || session.station.bss.is_some()
        || !session.data_pending.is_empty()
        || !session.events.is_empty()
        || !session.backend.packets.is_empty()
        || !session.backend.owner.published
        || session.start_ethernet(&[0; 14]) != Err(Error::Busy)
    {
        return TestResult::Fail(
            "reset replayed a port/key or recycled DMA before reset/stop proof",
        );
    }
    if run(session.scan_passive(&[6])).is_err() {
        return TestResult::Fail("recovered radio cannot start a fresh scan");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/recovery",
    mt76_reset_recovers_cancelled_dma_then_requires_fresh_station
);

fn mt76_reset_failure_retains_dma_and_never_recycles_descriptors() -> TestResult {
    for stall_stage in 0..3 {
        let mut session = secure_model();
        let State::Associated { info, .. } = session.state else {
            unreachable!()
        };
        let resources = session.backend.resources.clone();
        session.backend.link_stall = stall_stage == 0;
        session.backend.reset_stall = stall_stage == 1;
        session.backend.idle_stall = stall_stage == 2;
        let start = session.backend.recovery_trace.len();
        if run(session.recover(info.capabilities.mac)) != Err(Error::Timeout)
            || !matches!(session.state, State::Failed { .. })
            || !session.backend.owner.published
            || session.backend.recovery_trace[start..]
                .iter()
                .any(|(label, _)| matches!(*label, "recycle" | "initialize"))
            || session.backend.resources.load(Ordering::SeqCst) != 1
        {
            return TestResult::Fail("unproven reset/idle recycled or freed device-owned memory");
        }
        drop(session);
        if resources.load(Ordering::SeqCst) != 1 {
            return TestResult::Fail("failed reset owner released uncertain DMA");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/recovery",
    mt76_reset_failure_retains_dma_and_never_recycles_descriptors
);

fn mt76_owned_reset_survives_cancelled_waiter() -> TestResult {
    let session = secure_model();
    let State::Associated { info, .. } = session.state else {
        unreachable!()
    };
    let mut work = KeyWork {
        future: Some(alloc::boxed::Box::pin(async move {
            let mut session = session;
            let result = session.recover(info.capabilities.mac).await.map(|_| ());
            (session, result)
        })),
        completed: None,
    };
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut waiter = pin!(poll_fn(|cx| work.poll(cx)));
        if waiter.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("reset skipped the mandatory 50ms hold");
        }
    }
    for _ in 0..1000 {
        if work.poll(&mut cx).is_ready() {
            break;
        }
    }
    let Some((session, result)) = work.completed.take() else {
        return TestResult::Fail("owned reset stopped when its waiter was cancelled");
    };
    if result.is_err()
        || !matches!(session.state, State::RadioReady(_))
        || session.station.security.is_some()
    {
        return TestResult::Fail(
            "retained reset completion lost the owner or reopened the old port",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/recovery",
    mt76_owned_reset_survives_cancelled_waiter
);

fn mt76_reset_rejects_changed_radio_identity() -> TestResult {
    let mut session = secure_model();
    if run(session.recover([0; 6])) != Err(Error::Bounds)
        || !matches!(session.state, State::Associated { .. })
        || session.station.security.is_none()
    {
        return TestResult::Fail("invalid reset identity mutated a live station");
    }
    if run(session.recover([2, 0, 0, 0, 0, 99])) != Err(Error::InvalidIdentity)
        || !matches!(
            session.state,
            State::Failed {
                error: Error::InvalidIdentity,
                ..
            }
        )
        || session.station.security.is_some()
    {
        return TestResult::Fail("changed post-reset MAC reused an existing network interface");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/recovery",
    mt76_reset_rejects_changed_radio_identity
);

fn mt76_unregistered_boot_failure_can_recover_before_mac_discovery() -> TestResult {
    let mut model = Model::new();
    model.tx_stall = true;
    let mut session = Session::new(model, firmware(32));
    if run(session.run()) != Err(Error::Timeout) {
        return TestResult::Fail("boot timeout fixture did not fail before radio identity");
    }
    if run(session.recover_unregistered()).is_err()
        || !matches!(session.state, State::RadioReady(_))
        || session.station.security.is_some()
    {
        return TestResult::Fail(
            "initial boot failure could not establish a fresh unregistered radio",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/recovery",
    mt76_unregistered_boot_failure_can_recover_before_mac_discovery
);

/// mt7925e_mcu_init / mt7925e_mac_reset: with the rings enabled, the HIF
/// goes to firmware (mt792xe_mcu_fw_pmctrl) and back
/// (__mt792xe_mcu_drv_pmctrl) before mt7925_run_firmware's patch
/// semaphore; CONNAC2 keeps mt7921e_driver_own alone. Either half that
/// never syncs ends the boot before any MCU command.
fn mt7925_boot_cycles_hif_ownership_before_patch_semaphore() -> TestResult {
    let mut session = Session::new(Model::new(), firmware(32));
    if run(session.run()).is_err() || !session.backend.pm.trace.is_empty() {
        return TestResult::Fail("CONNAC2 boot handed the HIF to firmware");
    }
    let mut session = Session::new(Model::new(), firmware(32));
    session.firmware.connac3 = true;
    if run(session.run()).is_err()
        || session.backend.pm.trace != ["fw-own"]
        || session.backend.pm.firmware_owned
        || !session
            .backend
            .frames
            .first()
            .is_some_and(|(scatter, frame)| !scatter && frame[36] == 0x10)
    {
        return TestResult::Fail("MT7925 boot skipped the firmware-own/driver-own cycle");
    }
    for (firmware_stall, stage) in [(true, Stage::FirmwareOwn), (false, Stage::DriverOwn)] {
        let mut model = Model::new();
        model.pm.firmware_own_stall = firmware_stall;
        model.pm.driver_own_stall = !firmware_stall;
        let mut session = Session::new(model, firmware(32));
        session.firmware.connac3 = true;
        if run(session.run()) != Err(Error::Timeout)
            || session.state
                != (State::Failed {
                    stage,
                    error: Error::Timeout,
                })
            || !session.backend.frames.is_empty()
            || session.backend.pm.trace.len() != if firmware_stall { 10 } else { 1 }
        {
            return TestResult::Fail("unsynced HIF ownership reached the patch semaphore");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/recovery",
    mt7925_boot_cycles_hif_ownership_before_patch_semaphore
);

/// mt7925_mac_reset_work: up to ten mt792x_dev_reset passes, stopping at the
/// first success; all ten failing is "chip reset failed", not an endless
/// loop. An error no reset cures stops after one pass.
fn mt76_reset_retries_bounded_like_mac_reset_work() -> TestResult {
    use super::recovery::RESET_ATTEMPTS;
    let resets = |session: &NativeSession, start: usize| {
        session.backend.recovery_trace[start..]
            .iter()
            .filter(|(label, _)| *label == "assert")
            .count()
    };
    let mut session = secure_model();
    let State::Associated { info, .. } = session.state else {
        unreachable!()
    };
    let mac = info.capabilities.mac;
    session.backend.failed_resets = Some(RESET_ATTEMPTS - 1);
    let start = session.backend.recovery_trace.len();
    if run(session.recover(mac)).is_err()
        || resets(&session, start) != RESET_ATTEMPTS
        || !matches!(session.state, State::RadioReady(_))
    {
        return TestResult::Fail("a reset that succeeds on its last pass was abandoned");
    }
    let mut session = secure_model();
    session.backend.reset_stall = true;
    let start = session.backend.recovery_trace.len();
    if run(session.recover(mac)) != Err(Error::Timeout)
        || resets(&session, start) != RESET_ATTEMPTS
        || session.state
            != (State::Failed {
                stage: Stage::RecoveryReady,
                error: Error::Timeout,
            })
        || session.backend.recovery_trace[start..]
            .iter()
            .any(|(label, _)| matches!(*label, "recycle" | "initialize"))
    {
        return TestResult::Fail("a failing reset was not bounded at ten passes");
    }
    let mut session = secure_model();
    let start = session.backend.recovery_trace.len();
    if run(session.recover([2, 0, 0, 0, 0, 99])) != Err(Error::InvalidIdentity)
        || resets(&session, start) != 1
    {
        return TestResult::Fail("a changed radio identity was reset again");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/recovery",
    mt76_reset_retries_bounded_like_mac_reset_work
);

fn mt76_dual_band_scan_encodes_extension_and_rejects_6ghz_aliases() -> TestResult {
    let channels = crate::mt7921::channel::channels(3);
    let body = scan::scan_request(1, &channels).unwrap();
    if channels.len() != 39 || body[159] != 32 || body[826] != 7 || body[1110..1116] != [255; 6] {
        return TestResult::Fail("dual-band scan extension counts/offsets");
    }
    for (i, channel) in channels.iter().enumerate() {
        let offset = if i < 32 {
            160 + 2 * i
        } else {
            830 + 2 * (i - 32)
        };
        if body[offset..offset + 2] != [if *channel <= 11 { 1 } else { 2 }, *channel] {
            return TestResult::Fail("dual-band scan extension contents");
        }
        if scan::beacon(&scan_beacon(*channel, b"narf"), 2).map(|bss| bss.channel) != Some(*channel)
        {
            return TestResult::Fail("supported channel beacon rejected");
        }
    }
    for channel in [6, 36] {
        let mut packet = scan_beacon(channel, b"narf");
        packet[14] |= 1; // Actual RXD3 ADDR_TYPE=U2M, separate from CH_FREQ.
        if scan::beacon(&packet, 2).is_none_or(|bss| bss.channel != channel || bss.band.is_some()) {
            return TestResult::Fail("unicast address type contaminated the native channel");
        }
        packet[13] = 181; // Actual 6GHz channel1 RX tag, not a ninth channel bit.
        if scan::beacon(&packet, 2).is_some() {
            return TestResult::Fail("real6GHz RX tag aliased the legacy DS channel");
        }
    }
    let permit = test_permission_for(36);
    let power = permit.rate_limits();
    if !permit.permits(36) || permit.permits(6) || power[4..7] != [1, 2, 1] || power[44] != 36 {
        return TestResult::Fail("5 GHz power permission/band geometry");
    }
    let dfs = narf_wireless::reg::RegulatoryDomain {
        country_code: *b"US",
        rules: vec![narf_wireless::reg::RegRule {
            freq_start_mhz: 5250,
            freq_end_mhz: 5330,
            max_bandwidth_mhz: 20,
            max_power_dbm: 17,
            flags: narf_wireless::reg::RegFlags::DFS,
            dfs_cac_ms: 0,
        }],
    };
    if crate::mt7921::association::TxPermission::from_domain(&dfs, 52).is_some() {
        return TestResult::Fail("DFS transmission admitted without CAC/radar runtime");
    }
    let mut session = Session::new(Model::new(), firmware(32));
    run(session.run()).unwrap();
    run(session.initialize_radio()).unwrap();
    let State::RadioReady(mut info) = session.state else {
        return TestResult::Fail("radio init");
    };
    info.capabilities.phy.bands = 1;
    session.state = State::RadioReady(info);
    let before = session.backend.frames.len();
    if !matches!(
        run(session.scan_passive(&[36])),
        Err(Error::InvalidIdentity)
    ) || session.backend.frames.len() != before
    {
        return TestResult::Fail("firmware-unsupported band published scan commands");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/scan",
    mt76_dual_band_scan_encodes_extension_and_rejects_6ghz_aliases
);

fn mt76_native_rx_binds_channel_before_eapol_and_replay() -> TestResult {
    for channel in [6u8, 36] {
        let mut session = secure_model();
        if let State::Associated {
            channel: current, ..
        } = &mut session.state
        {
            *current = channel;
        }
        for frequency in [
            if channel == 6 { 36u16 } else { 6 },
            181, // Actual6GHz channel1 tag; RXD3 bit16 is U2M, not channel.
            0,
        ] {
            let mut invalid = ccmp_packet(100, 0, false);
            invalid[12..16].copy_from_slice(&(u32::from(frequency) << 8).to_le_bytes());
            session.backend.packets.push_back(invalid);
        }
        let mut good = ccmp_packet(1, 0, false);
        good[12..16].copy_from_slice(&((u32::from(channel) << 8) | 1 << 16).to_le_bytes());
        session.backend.packets.push_back(good);
        if !matches!(session.receive_ethernet(), Ok(Some(_))) || !session.backend.packets.is_empty()
        {
            return TestResult::Fail("off-channel RX accepted or consumed current PN");
        }
        let own = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
        let peer = [2, 1, 2, 3, 4, 5];
        let pdu = narf_wireless::eapol::KeyFrame::empty(16).into_eapol();
        let mut eapol = descriptor(&ap_eapol_frame(own, peer, &pdu));
        eapol[12..16].copy_from_slice(&((u32::from(channel) << 8) | 1 << 16).to_le_bytes());
        if join::peer_eapol(&eapol, own, peer, channel, false) != Some(pdu.as_slice())
            || join::peer_eapol(&eapol, own, peer, if channel == 6 { 36 } else { 6 }, false)
                .is_some()
        {
            return TestResult::Fail("EAPOL channel binding");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mt76_native_rx_binds_channel_before_eapol_and_replay
);

fn mt76_initial_nonce_failure_never_sends_m2_or_opens_port() -> TestResult {
    live_join_wpa2(6, false, true)
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mt76_initial_nonce_failure_never_sends_m2_or_opens_port
);

fn mt76_rekey_nonce_failure_closes_authorization_before_reply() -> TestResult {
    let mut session = secure_model();
    let State::Associated { info, peer, .. } = session.state else {
        unreachable!()
    };
    let mut m1 = narf_wireless::eapol::KeyFrame::empty(16);
    m1.key_information = 2 | (1 << 3) | (1 << 7);
    m1.key_length = 16;
    m1.replay_counter = 7;
    m1.key_nonce = [0x55; 32];
    session
        .backend
        .packets
        .push_back(descriptor(&ap_eapol_frame(
            info.capabilities.mac,
            peer,
            &m1.into_eapol(),
        )));
    if session.receive_ethernet() != Ok(None) || !session.keys_pending() {
        return TestResult::Fail("rekey M1 was not queued");
    }
    let sent = session.backend.frames.len();
    session.backend.entropy_fail = true;
    if run(session.service_keys()) != Err(Error::EntropyUnavailable)
        || session.backend.frames.len() != sent
        || session.station.security.is_some()
        || !matches!(
            session.state,
            State::Failed {
                stage: Stage::EapolHandshake,
                error: Error::EntropyUnavailable
            }
        )
        || session.receive_ethernet() != Err(Error::Busy)
    {
        return TestResult::Fail("rekey entropy failure emitted a reply or left port authorized");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/join",
    mt76_rekey_nonce_failure_closes_authorization_before_reply
);

fn mt76_retry_preflight_until_recovers_or_terminates_on_unretryable() -> TestResult {
    let session = secure_model();
    let State::Associated {
        info: sample_info, ..
    } = session.state
    else {
        unreachable!()
    };

    // Case 1: succeeds after retries while remaining in Absent state
    let attempts = Cell::new(0);
    let waits = Cell::new(0);
    let status_val = Cell::new(BootStatus::Absent);
    let result = narf_scheduler::block_on(retry_preflight_until(
        5,
        || status_val.get(),
        || {
            let n = attempts.get();
            attempts.set(n + 1);
            async move {
                if n < 2 {
                    Err(Error::InvalidFirmware)
                } else {
                    Ok(sample_info)
                }
            }
        },
        || {
            waits.set(waits.get() + 1);
            async {}
        },
    ));
    if result != Ok(sample_info) || attempts.get() != 3 || waits.get() != 2 {
        return TestResult::Fail(
            "retry_preflight_until failed to succeed after transient preflight error",
        );
    }

    // Case 2: stops early when status transitions to unretryable Failed state
    attempts.set(0);
    waits.set(0);
    let result = narf_scheduler::block_on(retry_preflight_until(
        10,
        || {
            if attempts.get() > 1 {
                BootStatus::Retained(State::Failed {
                    stage: Stage::PatchDownload,
                    error: Error::InvalidFirmware,
                })
            } else {
                BootStatus::Absent
            }
        },
        || {
            let n = attempts.get();
            attempts.set(n + 1);
            async move { Err(Error::InvalidFirmware) }
        },
        || {
            waits.set(waits.get() + 1);
            async {}
        },
    ));
    if result != Err(Error::InvalidFirmware) || attempts.get() != 2 || waits.get() != 1 {
        return TestResult::Fail(
            "retry_preflight_until did not terminate early on unretryable status",
        );
    }

    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/firmware",
    mt76_retry_preflight_until_recovers_or_terminates_on_unretryable
);

/// Association → carrier → DHCP composition (Wi-Fi program A1,
/// issue #706): the net-stack half of the station fixtures.
#[path = "dhcp_composition_tests.rs"]
mod dhcp_composition;

/// Polls a future only after its waker fired, expiring hrtimers between polls
/// as an executor round does, and counts the polls: a wait that wakes itself
/// every round is polled every pass here, as a task would be.
struct Woken {
    flag: Arc<WokenFlag>,
    waker: Waker,
    polls: Cell<usize>,
}
struct WokenFlag(AtomicBool);
impl alloc::task::Wake for WokenFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}
impl Woken {
    fn new() -> Self {
        let flag = Arc::new(WokenFlag(AtomicBool::new(true)));
        Self {
            waker: Waker::from(flag.clone()),
            flag,
            polls: Cell::new(0),
        }
    }
    fn run_for<F: Future + ?Sized>(
        &self,
        mut f: core::pin::Pin<&mut F>,
        ms: u64,
    ) -> Option<F::Output> {
        let deadline = narf_time::Deadline::after_ms(ms);
        loop {
            if self.flag.0.swap(false, Ordering::SeqCst) {
                self.polls.set(self.polls.get() + 1);
                if let Poll::Ready(v) = f.as_mut().poll(&mut Context::from_waker(&self.waker)) {
                    return Some(v);
                }
            }
            if deadline.expired() {
                return None;
            }
            let _ = narf_time::hrtimer::hrtimer_run_softirq();
            core::hint::spin_loop();
        }
    }
}

/// A native owner with no interrupt line (`Hardware::irq` `None`) waits as
/// Linux's `wait_event_timeout(dev->mcu.wait, ...)` does, a timed sleep:
/// it samples a condition that never comes true about once per 10 ms
/// `Pace` until the wait's timeout, rather than waking itself every
/// executor round and keeping CPU0 busy for the whole timeout.
fn mcu_polled_owner_wait_sleeps_on_the_pace() -> TestResult {
    let mut model = Model::new();
    model.polled_owner = true;
    let mut session = Session::new(model, firmware(32));
    let samples = Cell::new(0usize);
    let driver = Woken::new();
    let wait = pin!(session.wait(100, |_| {
        samples.set(samples.get() + 1);
        Ok(None::<()>)
    }));
    if driver.run_for(wait, 300) != Some(Err(Error::Timeout)) {
        return TestResult::Fail("polled owner wait did not reach its timeout");
    }
    // 100 ms at one sample per 10 ms, with slack for a late timer.
    if samples.get() > 20 || driver.polls.get() > 20 {
        return TestResult::Fail("polled owner re-sampled every round instead of every 10 ms");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport/pace",
    mcu_polled_owner_wait_sleeps_on_the_pace
);

/// Retained boot work whose owner lock another party holds (a synchronous
/// network drain advancing it) waits for that lock's release, as
/// `mutex_lock` sleeps, instead of re-polling every executor round.
fn boot_keys_wait_for_a_contended_owner_without_spinning() -> TestResult {
    let Some(held) = KEY_WORK.try_lock() else {
        return TestResult::Skip("boot key work in use");
    };
    if held.is_some() {
        return TestResult::Skip("boot key work retained");
    }
    let driver = Woken::new();
    let mut finish = pin!(finish_boot_keys());
    if driver.run_for(finish.as_mut(), 20).is_some() {
        return TestResult::Fail("finished while the owner lock was held");
    }
    let spun = driver.polls.get();
    drop(held);
    // The async owner is runnable but hasn't polled again. A synchronous
    // network drain must not replace its timer / IRQ waker with a noop,
    // and a second control task must park until the first releases its role.
    let mut noop = Context::from_waker(core::task::Waker::noop());
    if poll_boot_keys(&mut noop).is_ready() {
        return TestResult::Fail("packet drain overtook the parked async owner");
    }
    let second = Woken::new();
    let mut other = pin!(finish_boot_keys());
    if second.run_for(other.as_mut(), 10).is_some() {
        return TestResult::Fail("two async callers drove one retained operation");
    }
    if driver.run_for(finish.as_mut(), 10) != Some(Ok(())) {
        return TestResult::Fail("release of the owner lock did not resume the wait");
    }
    if second.run_for(other.as_mut(), 10) != Some(Ok(())) {
        return TestResult::Fail("second control task missed poller release");
    }
    if spun > 2 {
        return TestResult::Fail("contended owner lock was re-polled every round");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport/pace",
    boot_keys_wait_for_a_contended_owner_without_spinning
);

/// `mt7925_mcu_connection_loss_iter` / `mt7921_mcu_connection_loss_iter`
/// read only the event header's `bss_idx`: a monitored station BSS gets
/// `ieee80211_connection_loss` whatever the reason TLV holds, so a short
/// or odd TLV is still a loss. Another BSS, or a header with no index, is
/// consumed without one; any other event is left to its receiver.
fn mt76_beacon_loss_event_ends_a_monitored_link_whatever_its_tlv() -> TestResult {
    let event = |modern: bool, body: &[u8]| {
        let mut frame = vec![0u8; 36];
        frame[28] = if modern { 0x0c } else { 0x13 };
        frame[30] = if modern { 4 } else { 0 };
        frame.extend_from_slice(body);
        frame
    };
    let mut monitor = super::beacon::Monitor::default();
    monitor.set(0, true);
    for (modern, body) in [
        (true, &[0, 0, 0, 0, 0, 0, 8, 0, 3, 0, 0, 0][..]),
        (true, &[0, 0, 0, 0, 1, 0][..]),
        (true, &[0][..]),
        (false, &[0, 1, 0, 0][..]),
        (false, &[0][..]),
    ] {
        if !monitor.event(modern, &event(modern, body)) || !monitor.take_loss(0) {
            return TestResult::Fail("a monitored BSS's beacon-loss event was not a loss");
        }
    }
    for body in [&[1, 0, 0, 0][..], &[][..], &[9][..]] {
        if !monitor.event(true, &event(true, body)) || monitor.take_loss(0) || monitor.take_loss(1)
        {
            return TestResult::Fail("an unmonitored or index-less event was a loss");
        }
    }
    if monitor.event(true, &event(false, &[0, 1, 0, 0])) || monitor.take_loss(0) {
        return TestResult::Fail("a CONNAC2 event was taken as a UNI beacon loss");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mt76_beacon_loss_event_ends_a_monitored_link_whatever_its_tlv
);

/// The home station's link loss is recorded where the disconnect report
/// reads it without the owner lock: the AP's reason and origin survive an
/// owner held elsewhere, are taken once, and a new association clears them.
fn mt76_boot_link_loss_survives_a_held_owner() -> TestResult {
    let loss = LinkLoss {
        reason: 7,
        from_ap: true,
    };
    record_boot_link_loss(Some(loss));
    let held = BOOT_OWNER.try_lock();
    let reported = boot_link_loss();
    drop(held);
    if reported != Some(loss) || boot_link_loss().is_some() {
        return TestResult::Fail("recorded AP reason lost under a held owner, or reported twice");
    }
    record_boot_link_loss(Some(loss));
    record_boot_link_loss(None);
    if boot_link_loss().is_some() {
        return TestResult::Fail("a new association kept the previous link's loss");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/transport",
    mt76_boot_link_loss_survives_a_held_owner
);
