// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/. See LICENSES.md.

//! Actual retained Device → native CE/HTT/Supplicant → kernel DHCP/IP.
//! Only the firmware/AP and physical DMA register interface are models.
use super::*;
use crate::ath10k::interface::Device;
use alloc::{string::String, sync::Arc};
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};
use narf_net::Interface;
use narf_wireless::{AssociateRequest, ScanRequest, SecurityConfig, WirelessError};
use narf_lib::tcb_arena::TcbArc;
#[path = "associated_scan_conversation_tests.rs"]
mod associated_scan_conversation_tests;
#[path = "beacon_hint_conversation_tests.rs"]
mod beacon_hint_conversation_tests;
#[path = "chains_conversation_tests.rs"]
mod chains_conversation_tests;
#[path = "coding_conversation_tests.rs"]
mod coding_conversation_tests;
#[path = "coexistence_conversation_tests.rs"]
mod coexistence_conversation_tests;
#[path = "ht40_conversation_tests.rs"]
mod ht40_conversation_tests;
#[path = "ht_conversation_tests.rs"]
mod ht_conversation_tests;
#[path = "hw_keys_conversation_tests.rs"]
mod hw_keys_conversation_tests;
#[path = "indoor_conversation_tests.rs"]
mod indoor_conversation_tests;
#[path = "nwifi_conversation_tests.rs"]
mod nwifi_conversation_tests;
#[path = "offchannel_conversation_tests.rs"]
mod offchannel_conversation_tests;
#[path = "pmf_conversation_tests.rs"]
mod pmf_conversation_tests;
#[path = "protection_conversation_tests.rs"]
mod protection_conversation_tests;
#[path = "rebind_conversation_tests.rs"]
mod rebind_conversation_tests;
#[path = "sgi40_conversation_tests.rs"]
mod sgi40_conversation_tests;
#[path = "source_conversation_tests.rs"]
mod source_conversation_tests;
#[path = "vht_conversation_tests.rs"]
mod vht_conversation_tests;
#[path = "vht_wide_conversation_tests.rs"]
mod vht_wide_conversation_tests;
#[path = "wmm_conversation_tests.rs"]
mod wmm_conversation_tests;
#[path = "wow_conversation_tests.rs"]
mod wow_conversation_tests;
fn five_ghz_policy() -> narf_wireless::reg::RegulatoryDomain {
    let mut domain = station_tests::policy();
    for (low, high) in [(5150, 5350), (5725, 5850)] {
        domain.rules.push(narf_wireless::reg::RegRule {
            freq_start_mhz: low,
            freq_end_mhz: high,
            max_bandwidth_mhz: 20,
            max_power_dbm: 27,
            flags: narf_wireless::reg::RegFlags::empty(),
                    dfs_cac_ms: 0,
        });
    }
    domain
}
type ModelDevice = Device<RadioModel>;
static ACTIVE_TEST: IrqSafeSpinLock<Option<Arc<ModelDevice>>> = IrqSafeSpinLock::new(None);
/// A rebound generation name (`interface::generation_name`) for the next
/// Harness, in place of a fresh `wlan%d`.
static NEXT_NAME: IrqSafeSpinLock<Option<&'static str>> = IrqSafeSpinLock::new(None);
fn send(generation: u64, bytes: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let device = ACTIVE_TEST.lock().clone().ok_or(())?;
    device.enqueue_generation(generation, bytes, meta)
}
fn drain() -> bool {
    let device = ACTIVE_TEST.lock().clone();
    device.is_some_and(|device| device.drain())
}
struct NativeFirmware {
    ht: Option<u32>,
    radio: RadioSource,
    all_inventory: bool,
    features: u64,
    htt: (u8, u8),
    /// Linux `cryptmode=0`: the radio offloads station keys (`pci.rs`).
    hardware_keys: bool,
    /// SERVICE_READY also carries `WMI_TLV_SERVICE_NLO` (net-detect).
    nlo: bool,
}
struct Harness {
    device: Arc<ModelDevice>,
    policy: Arc<IrqSafeSpinLock<Option<narf_wireless::reg::RegulatoryDomain>>>,
    name: String,
    secured: bool,
    active_scan: bool,
    frequency: u16,
}
impl Harness {
    fn new(version: u32, dialect: Dialect, secured: bool) -> Self {
        Self::new_scan(version, dialect, secured, false)
    }
    fn new_scan(version: u32, dialect: Dialect, secured: bool, active_scan: bool) -> Self {
        Self::new_on(version, dialect, secured, active_scan, 2412, 0x64)
    }
    fn new_on(
        version: u32,
        dialect: Dialect,
        secured: bool,
        active_scan: bool,
        frequency: u16,
        factory: u32,
    ) -> Self {
        Self::new_on_ht(
            version,
            dialect,
            secured,
            active_scan,
            frequency,
            factory,
            None,
        )
    }
    fn new_on_ht(
        version: u32,
        dialect: Dialect,
        secured: bool,
        active_scan: bool,
        frequency: u16,
        factory: u32,
        ht: Option<u32>,
    ) -> Self {
        Self::new_on_profile(
            version,
            dialect,
            secured,
            active_scan,
            frequency,
            factory,
            (ht, 2),
        )
    }
    fn new_on_profile(
        version: u32,
        dialect: Dialect,
        secured: bool,
        active_scan: bool,
        frequency: u16,
        factory: u32,
        profile: (Option<u32>, u32),
    ) -> Self {
        Self::new_on_inventory(
            version,
            dialect,
            secured,
            active_scan,
            frequency,
            factory,
            (profile.0, profile.1, false),
        )
    }
    fn new_on_inventory(
        version: u32,
        dialect: Dialect,
        secured: bool,
        active_scan: bool,
        frequency: u16,
        factory: u32,
        profile: (Option<u32>, u32, bool),
    ) -> Self {
        let hardware = if dialect == Dialect::Tlv {
            HwRev::Qca6174
        } else if dialect == Dialect::TenFour {
            HwRev::Qca9984
        } else {
            HwRev::Qca988x
        };
        Self::new_on_source(
            version,
            dialect,
            secured,
            active_scan,
            frequency,
            factory,
            (
                profile.0,
                RadioSource {
                    hardware,
                    rf_chains: profile.1,
                    vht: None,
                },
                profile.2,
            ),
        )
    }
    fn new_on_source(
        version: u32,
        dialect: Dialect,
        secured: bool,
        active_scan: bool,
        frequency: u16,
        factory: u32,
        profile: (Option<u32>, RadioSource, bool),
    ) -> Self {
        Self::new_on_firmware(
            version,
            dialect,
            secured,
            active_scan,
            frequency,
            factory,
            NativeFirmware {
                ht: profile.0,
                radio: profile.1,
                all_inventory: profile.2,
                features: (1 << 10) | (1 << 2) | if dialect == Dialect::Tlv { 1 << 18 } else { 0 },
                htt: (3, 1),
                hardware_keys: false,
                nlo: false,
            },
        )
    }
    fn new_on_firmware(
        version: u32,
        dialect: Dialect,
        secured: bool,
        active_scan: bool,
        frequency: u16,
        factory: u32,
        profile: NativeFirmware,
    ) -> Self {
        Self::new_on_snapshot(
            version,
            dialect,
            secured,
            active_scan,
            frequency,
            factory,
            (profile, None),
        )
    }
    fn new_on_snapshot(
        version: u32,
        dialect: Dialect,
        secured: bool,
        active_scan: bool,
        frequency: u16,
        factory: u32,
        source: (
            NativeFirmware,
            Option<Arc<narf_wireless::reg::db::Database>>,
        ),
    ) -> Self {
        let (profile, snapshot) = source;
        let hardware = profile.radio.hardware;
        let mut radio = radio_boot_source_version(
            version,
            dialect,
            profile.features,
            profile.htt,
            factory,
            profile.ht,
            profile.radio,
        );
        radio.set_hardware_keys(profile.hardware_keys);
        if profile.features & (1 << 6) != 0 {
            // ATH10K_FW_FEATURE_WOWLAN_SUPPORT images advertise TLV service
            // WMI_TLV_SERVICE_WOW (13): word 3, bit 1 (`ath10k_wow_init`).
            if let Some(caps) = radio.htt.wmi.caps.as_mut() {
                caps.bitmap[12] |= 2;
                if profile.nlo {
                    // WMI_TLV_SERVICE_NLO (17): word 4, bit 1.
                    caps.bitmap[16] |= 2;
                }
            }
        }
        radio.htt.wmi.htc.transport.frequency = frequency;
        if let Some(database) = &snapshot {
            radio.beacon_policy_for_test(database.clone());
            radio.htt.wmi.htc.transport.beacon_hint = BeaconHintFixture::Beacon;
        }
        if active_scan {
            let mut fixture = if frequency < 3000 {
                super::super::active_scan_tests::Fixture::directed(1)
            } else {
                super::super::active_scan_tests::Fixture::band_pair(1, frequency)
            };
            fixture.extra_ies = super::super::active_scan_tests::PROBE_IES.to_vec();
            radio.htt.wmi.htc.transport.active = Some(fixture);
        }
        let pair = [2412, frequency.max(5180)];
        let configured: &[u16] = if active_scan && frequency < 3000 {
            &[2412, 2437, 5180]
        } else {
            &pair
        };
        if profile.all_inventory {
            radio.htt.wmi.htc.transport.default_channels = true;
            assert!(matches!(
                drive(radio.start_from_hardware()),
                Poll::Ready(Ok(_))
            ));
        } else {
            assert!(matches!(drive(radio.start(configured)), Poll::Ready(Ok(_))));
        }
        let m = &mut radio.htt.wmi.htc.transport;
        let mut fixture = Fixture::on_channel(
            secured,
            if frequency < 3000 {
                ((frequency - 2407) / 5) as u8
            } else {
                ((frequency - 5000) / 5) as u8
            },
        );
        fixture.automatic = true;
        m.data = Some(fixture);
        m.ce = Some(crate::ath10k::boot::CeFixture::new(hardware));
        let name = String::from(
            NEXT_NAME
                .lock()
                .take()
                .unwrap_or_else(|| narf_net::iface::reserve_name("wlan%d")),
        );
        let policy = Arc::new(IrqSafeSpinLock::new(Some(if frequency < 3000 {
            station_tests::policy()
        } else {
            five_ghz_policy()
        })));
        let current = policy.clone();
        let device = TcbArc::new(Device::for_test(
            &name,
            OWN,
            Arc::new(Mutex::new(radio)),
            move || match &snapshot {
                Some(database) => database.snapshot().map(|policy| policy.as_ref().clone()),
                None => current.lock().clone(),
            },
        ));
        narf_net::iface::register_with_context(&name, OWN, device.generation_for_test(), send);
        *ACTIVE_TEST.lock() = Some(device.clone());
        narf_net::iface::set_link_state(&name, true); // operator IFF_UP
        narf_net::iface::set_link_metadata(&name, false, None, None);
        narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
        narf_net::iface::install_rx_drain(drain);
        Self {
            device,
            policy,
            name,
            secured,
            active_scan,
            frequency,
        }
    }
    fn request(&self) -> AssociateRequest {
        AssociateRequest {
            bssid: AP,
            ssid: b"narf".to_vec(),
            frequency_mhz: u32::from(self.frequency),
            channel: u32::from(if self.frequency < 3000 {
                (self.frequency - 2407) / 5
            } else {
                (self.frequency - 5000) / 5
            }),
            security: if self.secured {
                SecurityConfig::Wpa2 { psk: PMK }
            } else {
                SecurityConfig::Open
            },
            ie: Vec::new(),
        }
    }
    fn scan(&self) -> Result<(), &'static str> {
        let Poll::Ready(Ok(bss)) = drive(self.device.scan(ScanRequest {
            ssids: vec![b"narf".to_vec()],
            frequencies_mhz: if self.active_scan && self.frequency > 3000 {
                vec![2412, u32::from(self.frequency)]
            } else if self.active_scan {
                vec![2412, 2437]
            } else {
                vec![u32::from(self.frequency)]
            },
            channels: if self.active_scan && self.frequency > 3000 {
                vec![1, u32::from((self.frequency - 5000) / 5)]
            } else if self.active_scan {
                vec![1, 6]
            } else {
                vec![u32::from(if self.frequency < 3000 {
                    (self.frequency - 2407) / 5
                } else {
                    (self.frequency - 5000) / 5
                })]
            },
            active: self.active_scan,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: None,
            duration_mandatory: false,
            extra_ies: if self.active_scan {
                super::super::active_scan_tests::PROBE_IES.to_vec()
            } else {
                Vec::new()
            },
        })) else {
            return Err("retained Device native scan failed");
        };
        if bss.len() != 1
            || bss[0].bssid != AP
            || bss[0].frequency_mhz != u32::from(self.frequency)
            || bss[0].channel != self.request().channel
        {
            return Err("retained Device scan identity");
        }
        Ok(())
    }
    fn join(&self) -> Result<(), &'static str> {
        self.scan()?;
        if !matches!(
            drive(self.device.associate_for_test(self.request(), [0x73; 32])),
            Poll::Ready(Ok(()))
        ) {
            return Err("native Device management/early-M1/RSNA failed");
        }
        if !self.device.link_up()
            || narf_net::iface::lookup(&self.name).is_none_or(|i| {
                !i.link_up || !i.carrier || i.carrier_up_count != 1 || i.carrier_down_count != 0
            })
        {
            return Err("real Device carrier did not follow exact authorization");
        }
        narf_net::iface::set_link_state(&self.name, false);
        self.device.drain();
        if narf_net::iface::lookup(&self.name).is_none_or(|i| i.link_up || !i.carrier) {
            return Err("native Device physical carrier overwrote operator DOWN");
        }
        narf_net::iface::set_link_state(&self.name, true);
        Ok(())
    }
    fn pump(&self) {
        for _ in 0..12 {
            self.device.drain();
        }
    }
    fn model<R>(&self, operation: impl FnOnce(&mut RadioModel) -> R) -> R {
        let mut r = self.device.radio.try_lock().unwrap();
        operation(&mut r.htt.wmi.htc.transport)
    }
    /// The AP side of a further association on the same radio.
    fn rearm(&self) {
        let channel = self.request().channel as u8;
        self.model(|m| {
            let mut fixture = Fixture::on_channel(self.secured, channel);
            fixture.automatic = true;
            m.data = Some(fixture);
            m.station = None;
            m.teardown = None;
            m.associated = None;
            m.ps_default_off = false;
        });
    }
    /// Scan, associate and move a packet again on the same radio.
    fn join_again(&self) -> Result<(), &'static str> {
        self.rearm();
        self.scan()?;
        if !matches!(
            drive(self.device.associate_for_test(self.request(), [0x73; 32])),
            Poll::Ready(Ok(()))
        ) || !self.device.link_up()
        {
            return Err("the same radio did not associate again");
        }
        self.uplink()
    }
    fn uplink(&self) -> Result<(), &'static str> {
        let (up, _) = packets();
        narf_net::iface::send_on(&self.name, &up).map_err(|_| "uplink after a new join")?;
        self.pump();
        if !self.model(|m| m.data.as_ref().unwrap().uplink.contains(&up)) {
            return Err("packet lost after a new join");
        }
        Ok(())
    }
    fn closed(&self) -> bool {
        !self.device.link_up()
            && narf_net::iface::lookup(&self.name).is_some_and(|i| {
                !i.carrier && i.link_up && i.carrier_up_count == 1 && i.carrier_down_count == 1
            })
    }
    fn never_opened(&self) -> bool {
        // A denied/cancelled first association must not publish even a
        // transient carrier. `closed` instead verifies retirement of an
        // established carrier, which necessarily has one up/down pair.
        !self.device.link_up()
            && narf_net::iface::lookup(&self.name).is_some_and(|i| {
                !i.carrier && i.link_up && i.carrier_up_count == 0 && i.carrier_down_count == 0
            })
    }
    fn received(&self, expected: &[u8]) -> bool {
        let mut rx = self.device.rx_ring().lock();
        let Some(rx) = rx.as_mut() else {
            return false;
        };
        for _ in 0..narf_net::RX_RING_N {
            let Ok(Some(frame)) = rx.try_recv() else {
                break;
            };
            if frame.payload() == expected {
                return true;
            }
        }
        false
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        *ACTIVE_TEST.lock() = None;
        narf_net::iface::set_link_state(&self.name, false);
        narf_net::iface::set_link_metadata(&self.name, false, None, None);
        narf_net::iface::unregister(&self.name);
    }
}
fn composition(version: u32, dialect: Dialect, secured: bool) -> Result<(), &'static str> {
    composition_scan(version, dialect, secured, false)
}

fn smoke_ath10k_recovery_generation_rejects_stale_net_snapshot_and_old_device() -> TestResult {
    for (version, dialect) in [(1, Dialect::Main), (4, Dialect::Tlv)] {
        for secured in [false, true] {
            let old = Harness::new(version, dialect, secured);
            if let Err(error) = old.join() {
                return TestResult::Fail(error);
            }
            let snapshot = narf_net::iface::lookup(&old.name).unwrap();
            old.device.retire_host();
            let new = Harness::new(version, dialect, secured);
            if let Err(error) = new.join() {
                return TestResult::Fail(error);
            }
            let (uplink, _) = packets();
            let before = new.model(|model| model.sent.len());
            if old.name == new.name
                || old.device.generation_for_test() == new.device.generation_for_test()
                || snapshot.xmit(&uplink).is_ok()
                || old
                    .device
                    .enqueue(&uplink, narf_net::TxMeta::plain())
                    .is_ok()
                || new.model(|model| model.sent.len()) != before
            {
                return TestResult::Fail("old interface generation admitted TX into replacement");
            }
            // Repeated late old-owner closure must not flap the new carrier.
            old.device.close_before_lock_for_test();
            if !new.device.link_up()
                || !narf_net::iface::lookup(&new.name).unwrap().carrier
                || narf_net::iface::lookup(&new.name)
                    .unwrap()
                    .xmit(&uplink)
                    .is_err()
            {
                return TestResult::Fail("retired owner closed replacement or rejected fresh TX");
            }
            new.device.drain();
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/recovery",
    smoke_ath10k_recovery_generation_rejects_stale_net_snapshot_and_old_device
);

fn retire_model(radio: &Arc<Mutex<radio::Radio<RadioModel>>>) {
    let mut active = ACTIVE_TEST.lock();
    let Some(device) = active
        .as_ref()
        .filter(|device| Arc::ptr_eq(&device.radio, radio))
        .cloned()
    else {
        return;
    };
    *active = None;
    drop(active);
    device.retire_host();
}
fn smoke_ath10k_recovery_cancelled_mutex_wait_keeps_host_generation_closed() -> TestResult {
    let h = Harness::new(4, Dialect::Tlv, true);
    if let Err(error) = h.join() {
        return TestResult::Fail(error);
    }
    let radio = h.device.radio.clone();
    let held = radio.try_lock().unwrap();
    let before = held.htt.wmi.htc.transport.sent.len();
    let quarantine = core::sync::atomic::AtomicBool::new(false);
    if !drive(crate::ath10k::pci::retire_radio(
        &radio,
        &quarantine,
        || retire_model(&radio),
    ))
    .is_pending()
        || !quarantine.load(core::sync::atomic::Ordering::Acquire)
        || h.device.link_up()
        || narf_net::iface::lookup(&h.name).is_some()
        || held.htt.wmi.htc.transport.sent.len() != before
        || held
            .htt
            .wmi
            .htc
            .transport
            .inner
            .storage
            .as_ref()
            .unwrap()
            .filled
            != 1023
        || held.htt.wmi.htc.transport.inner.inner.retained.is_none()
    {
        return TestResult::Fail("cancelled reset wait reopened host or touched/released live DMA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/recovery",
    smoke_ath10k_recovery_cancelled_mutex_wait_keeps_host_generation_closed
);

fn smoke_ath10k_recovery_fences_publication_between_first_close_and_radio_lock() -> TestResult {
    let h = Harness::new(4, Dialect::Tlv, false);
    if let Err(error) = h.join() {
        return TestResult::Fail(error);
    }
    let radio = h.device.radio.clone();
    let held = radio.try_lock().unwrap();
    *ACTIVE_TEST.lock() = None; // Old publication is still behind the Radio lock.
    let quarantine = core::sync::atomic::AtomicBool::new(false);
    {
        let mut future = core::pin::pin!(crate::ath10k::pci::retire_radio(
            &radio,
            &quarantine,
            || retire_model(&radio)
        ));
        let mut cx = Context::from_waker(Waker::noop());
        if !future.as_mut().poll(&mut cx).is_pending() {
            return TestResult::Fail("reset did not wait for old publication owner");
        }
        *ACTIVE_TEST.lock() = Some(h.device.clone()); // Real old Device becomes visible.
        drop(held);
        if !matches!(drive(future.as_mut()), Poll::Ready(_)) {
            return TestResult::Fail("reset did not acquire released old publication owner");
        }
    }
    let (uplink, _) = packets();
    if !quarantine.load(core::sync::atomic::Ordering::Acquire)
        || ACTIVE_TEST.lock().is_some()
        || h.device.link_up()
        || narf_net::iface::lookup(&h.name).is_some()
        || h.device.enqueue(&uplink, narf_net::TxMeta::plain()).is_ok()
        || radio.try_lock().unwrap().station_link().is_some()
    {
        return TestResult::Fail("late old publication escaped second under-lock retirement");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/recovery",
    smoke_ath10k_recovery_fences_publication_between_first_close_and_radio_lock
);
fn smoke_ath10k_recovery_cancelled_missing_publication_cannot_publish_late() -> TestResult {
    let h = Harness::new(4, Dialect::Tlv, false);
    let radio = h.device.radio.clone();
    let held = radio.try_lock().unwrap();
    if held.station_publishable().is_err() {
        return TestResult::Fail("late-publication fixture was not otherwise publishable");
    }
    *ACTIVE_TEST.lock() = None;
    narf_net::iface::unregister(&h.name);
    let quarantine = core::sync::atomic::AtomicBool::new(false);
    if !drive(crate::ath10k::pci::retire_radio(
        &radio,
        &quarantine,
        || retire_model(&radio),
    ))
    .is_pending()
    {
        return TestResult::Fail("late-publication cancellation fixture did not suspend");
    }
    // The actual production publication gate runs under ACTIVE, before any
    // registration writes. The owner remains publishable while its mutex is
    // held, so only the persistent retirement token may block this transaction.
    let mut active = ACTIVE_TEST.lock();
    let result = crate::ath10k::interface::admit_generation(&quarantine, || {
        narf_net::iface::register_with_context(&h.name, OWN, h.device.generation_for_test(), send);
        *active = Some(h.device.clone());
        Ok(())
    });
    if result != Err(radio::Error::Failed)
        || active.is_some()
        || narf_net::iface::lookup(&h.name).is_some()
        || held.station_publishable().is_err()
        || held.htt.wmi.htc.transport.inner.inner.retained.is_none()
    {
        return TestResult::Fail(
            "cancelled reset missed initial ACTIVE and allowed old publication",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/recovery",
    smoke_ath10k_recovery_cancelled_missing_publication_cannot_publish_late
);

fn smoke_ath10k_power_save_native_six_dialects_open_wpa2_dhcp_ip() -> TestResult {
    for (version, dialect) in [
        (1, Dialect::Main),
        (2, Dialect::TenOne),
        (3, Dialect::TenTwo),
        (4, Dialect::Tlv),
        (5, Dialect::TenTwoFour),
        (6, Dialect::TenFour),
    ] {
        for secured in [false, true] {
            if let Err(error) = composition_options(version, dialect, secured, false, true) {
                return TestResult::Fail(error);
            }
        }
    }
    TestResult::Pass
}
const BAND_DIALECTS: [(u32, Dialect); 6] = [
    (1, Dialect::Main),
    (2, Dialect::TenOne),
    (3, Dialect::TenTwo),
    (4, Dialect::Tlv),
    (5, Dialect::TenTwoFour),
    (6, Dialect::TenFour),
];
fn smoke_ath10k_fixed_country_5ghz_native_open_wpa2_dhcp_ip() -> TestResult {
    for (version, dialect) in BAND_DIALECTS {
        for frequency in [5180, 5825] {
            for secured in [false, true] {
                if let Err(error) =
                    composition_on(version, dialect, secured, false, true, frequency)
                {
                    return TestResult::Fail(error);
                }
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/5ghz",
    smoke_ath10k_fixed_country_5ghz_native_open_wpa2_dhcp_ip
);
fn smoke_ath10k_mixed_band_active_scan_native_limits_and_join() -> TestResult {
    for (version, dialect) in BAND_DIALECTS {
        for frequency in [5180, 5825] {
            for secured in [false, true] {
                if let Err(error) =
                    composition_on(version, dialect, secured, true, false, frequency)
                {
                    return TestResult::Fail(error);
                }
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/5ghz",
    smoke_ath10k_mixed_band_active_scan_native_limits_and_join
);
fn smoke_ath10k_5ghz_factory_world_and_country_mismatch_never_emit() -> TestResult {
    for factory in [0x64, 0x8114, 0xffff] {
        let h = Harness::new_on(4, Dialect::Tlv, true, false, 5180, factory);
        if let Err(error) = h.scan() {
            return TestResult::Fail(error);
        }
        let before = h.model(|m| m.sent.len());
        if !matches!(
            drive(h.device.associate_for_test(h.request(), [0x73; 32])),
            Poll::Ready(Err(_))
        ) || !h.never_opened()
            || h.model(|m| m.sent.len()) != before
        {
            return TestResult::Fail("world/country-mismatched factory5GHz acquired native TX");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/5ghz",
    smoke_ath10k_5ghz_factory_world_and_country_mismatch_never_emit
);
fn smoke_ath10k_5ghz_policy_overlap_and_live_restriction_are_terminal() -> TestResult {
    use narf_wireless::reg::RegFlags;
    for case in 0..8 {
        let h = Harness::new_on(4, Dialect::Tlv, false, false, 5180, 0x8348);
        if let Err(error) = h.scan() {
            return TestResult::Fail(error);
        }
        let before = h.model(|m| m.sent.len());
        {
            let mut p = h.policy.lock();
            let domain = p.as_mut().unwrap();
            match case {
                0 => domain.rules[1].flags = RegFlags::NO_IR,
                1 => domain.rules[1].flags = RegFlags::DFS,
                2 => domain.rules[1].flags = RegFlags::INDOOR_ONLY,
                3 => domain.rules[1].max_bandwidth_mhz = 10,
                4 => domain.rules[1].max_power_dbm = -1,
                5 => domain.rules[1].freq_start_mhz = 5175,
                6 => domain.country_code = *b"DE",
                _ => domain.rules.push(narf_wireless::reg::RegRule {
                    freq_start_mhz: 5181,
                    freq_end_mhz: 5184,
                    max_bandwidth_mhz: 20,
                    max_power_dbm: 30,
                    flags: RegFlags::NO_IR,
                                    dfs_cac_ms: 0,
                }),
            }
        }
        if !matches!(
            drive(h.device.associate_for_test(h.request(), [0x73; 32])),
            Poll::Ready(Err(_))
        ) || !h.never_opened()
            || h.model(|m| m.sent.len()) != before
        {
            return TestResult::Fail("5GHz restrictive overlapping rule was ignored");
        }
    }
    for clear in [false, true] {
        let h = Harness::new_on(4, Dialect::Tlv, true, false, 5180, 0x8348);
        if let Err(error) = h.join() {
            return TestResult::Fail(error);
        }
        if clear {
            *h.policy.lock() = None;
        } else {
            h.policy.lock().as_mut().unwrap().rules[1].max_power_dbm = 26;
        }
        let before = h.model(|m| m.sent.len());
        h.pump();
        *h.policy.lock() = Some(five_ghz_policy());
        if !h.closed()
            || h.model(|m| m.sent.len()) != before
            || h.device.request_power_save(false) != Err(-19)
        {
            return TestResult::Fail("5GHz live restriction or reinstallation reopened host");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/5ghz",
    smoke_ath10k_5ghz_policy_overlap_and_live_restriction_are_terminal
);
fn smoke_ath10k_5ghz_each_native_prepare_cancel_retains_dma() -> TestResult {
    for phase in 0..4 {
        let h = Harness::new_on(4, Dialect::Tlv, true, false, 5180, 0x8348);
        if let Err(error) = h.scan() {
            return TestResult::Fail(error);
        }
        h.model(|m| {
            let mut station = StationFixture::new();
            station.stall = Some(phase);
            m.station = Some(station);
        });
        if !drive(h.device.associate_for_test(h.request(), [0x73; 32])).is_pending() {
            return TestResult::Fail(
                "5GHz native prepare failed/completed instead of held publication",
            );
        }
        if !h.never_opened() {
            return TestResult::Fail("5GHz cancelled prepare reopened carrier");
        }
        if !h.model(|m| {
            m.inner.inner.retained.is_some() && m.inner.storage.as_ref().unwrap().filled == 1023
        }) {
            return TestResult::Fail("5GHz cancelled native prepare reopened/freed DMA");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/5ghz",
    smoke_ath10k_5ghz_each_native_prepare_cancel_retains_dma
);
kernel_test_in!(
    "drivers/wireless/ath10k/power-save",
    smoke_ath10k_power_save_native_six_dialects_open_wpa2_dhcp_ip
);

fn smoke_ath10k_power_save_each_cancelled_publication_closes_and_retains_dma() -> TestResult {
    for step in 0..6 {
        let h = Harness::new(4, Dialect::Tlv, true);
        if let Err(error) = h.join() {
            return TestResult::Fail(error);
        }
        let hold = Arc::new(core::sync::atomic::AtomicBool::new(true));
        h.model(|model| {
            let mut ps = super::super::power_save_tests::Fixture::new(Dialect::Tlv, true);
            ps.hold = Some((step, hold.clone()));
            model.ps = Some(ps);
        });
        h.device.request_power_save(true).unwrap();
        if !drive(h.device.apply_power_save()).is_pending()
            || !h.closed()
            || h.device.request_power_save(false) != Err(-19)
            || !h.model(|model| {
                model.inner.storage.as_ref().unwrap().filled == 1023
                    && model.inner.inner.retained.is_some()
            })
        {
            return TestResult::Fail(
                "cancelled PS control reopened host or released uncertain DMA",
            );
        }
        let before = h.model(|model| model.sent.len());
        hold.store(false, core::sync::atomic::Ordering::Release);
        h.pump();
        if !h.closed() || h.model(|model| model.sent.len()) != before {
            return TestResult::Fail("late PS send reopened cancelled owner");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/power-save",
    smoke_ath10k_power_save_each_cancelled_publication_closes_and_retains_dma
);

fn smoke_ath10k_power_save_policy_clear_and_native_failure_are_terminal() -> TestResult {
    for failure in [false, true] {
        for step in 0..6 {
            let h = Harness::new(4, Dialect::Tlv, false);
            if let Err(error) = h.join() {
                return TestResult::Fail(error);
            }
            h.model(|model| {
                let mut ps = super::super::power_save_tests::Fixture::new(Dialect::Tlv, true);
                if failure {
                    ps.fail = Some(step);
                } else {
                    ps.change = Some((step, h.policy.clone()));
                }
                model.ps = Some(ps);
            });
            h.device.request_power_save(true).unwrap();
            if !matches!(drive(h.device.apply_power_save()), Poll::Ready(Err(_))) || !h.closed() {
                return TestResult::Fail("PS ignored policy loss or failed native publication");
            }
            *h.policy.lock() = Some(station_tests::policy());
            if h.device.request_power_save(false) != Err(-19)
                || !h.model(|model| {
                    model.inner.inner.retained.is_some()
                        && model.inner.storage.as_ref().unwrap().filled == 1023
                })
            {
                return TestResult::Fail("restored policy reopened failed PS grant or freed DMA");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/power-save",
    smoke_ath10k_power_save_policy_clear_and_native_failure_are_terminal
);

fn smoke_ath10k_power_save_latest_preference_survives_inflight_completion() -> TestResult {
    let h = Harness::new(4, Dialect::Tlv, false);
    if let Err(error) = h.join() {
        return TestResult::Fail(error);
    }
    let hold = Arc::new(core::sync::atomic::AtomicBool::new(true));
    h.model(|model| {
        let mut ps = super::super::power_save_tests::Fixture::new(Dialect::Tlv, true);
        ps.queue(Dialect::Tlv, false);
        ps.hold = Some((5, hold.clone()));
        model.ps = Some(ps);
    });
    h.device.request_power_save(true).unwrap();
    {
        let mut applying = core::pin::pin!(h.device.apply_power_save());
        if !drive(applying.as_mut()).is_pending() {
            return TestResult::Fail("PS coalescing fixture did not wait");
        }
        h.device.request_power_save(false).unwrap();
        hold.store(false, core::sync::atomic::Ordering::Release);
        if !matches!(drive(applying.as_mut()), Poll::Ready(Ok(()))) {
            return TestResult::Fail("PS enable did not finish native receipt");
        }
    }
    if !matches!(drive(h.device.apply_power_save()), Poll::Ready(Ok(())))
        || !h.model(|model| {
            model
                .ps
                .as_ref()
                .is_some_and(|ps| ps.mode == Some(false) && ps.expected.is_empty() && ps.seen == 7)
        })
        || !h.device.link_up()
    {
        return TestResult::Fail("old PS completion overwrote newer disable preference");
    }
    let before = h.model(|model| model.sent.len());
    if !matches!(drive(h.device.apply_power_save()), Poll::Ready(Ok(())))
        || h.model(|model| model.sent.len()) != before
    {
        return TestResult::Fail("coalesced PS preference replayed a command");
    }
    *h.policy.lock() = None;
    if !matches!(drive(h.device.apply_power_save()), Poll::Ready(Err(_))) || !h.closed() {
        return TestResult::Fail("coalesced PS no-op bypassed current policy closure");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/power-save",
    smoke_ath10k_power_save_latest_preference_survives_inflight_completion
);

fn smoke_ath10k_power_save_no_ps_firmware_rejects_before_publication() -> TestResult {
    let mut radio = radio_boot_features(4, Dialect::Tlv, (1 << 10) | (1 << 17));
    if !matches!(drive(radio.start(&[2412, 5180])), Poll::Ready(Ok(_)))
        || radio.power_save_supported()
    {
        return TestResult::Fail("NO_PS firmware capability was misclassified");
    }
    let before = radio.htt.wmi.htc.transport.sent.len();
    let owner = Arc::new(Mutex::new(radio));
    let device = Device::for_test("narf-test-no-ps", OWN, owner.clone(), || {
        Some(station_tests::policy())
    });
    if device.request_power_save(true) != Err(-95)
        || device.request_power_save(false) != Err(-95)
        || owner.try_lock().unwrap().htt.wmi.htc.transport.sent.len() != before
    {
        return TestResult::Fail(
            "NO_PS setter changed native state or advertised unsupported control",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/power-save",
    smoke_ath10k_power_save_no_ps_firmware_rejects_before_publication
);

fn smoke_ath10k_power_save_host_close_during_send_cannot_reopen() -> TestResult {
    let h = Harness::new(4, Dialect::Tlv, false);
    if let Err(error) = h.join() {
        return TestResult::Fail(error);
    }
    let hold = Arc::new(core::sync::atomic::AtomicBool::new(true));
    h.model(|model| {
        let mut ps = super::super::power_save_tests::Fixture::new(Dialect::Tlv, true);
        ps.hold = Some((5, hold.clone()));
        model.ps = Some(ps);
    });
    h.device.request_power_save(true).unwrap();
    {
        let mut applying = core::pin::pin!(h.device.apply_power_save());
        if !drive(applying.as_mut()).is_pending() {
            return TestResult::Fail("close/PS fixture never held native send");
        }
        h.device.close_before_lock_for_test();
        hold.store(false, core::sync::atomic::Ordering::Release);
        if !matches!(drive(applying.as_mut()), Poll::Ready(Err(_))) {
            return TestResult::Fail("PS ignored concurrent host close");
        }
    }
    if !h.closed()
        || !h.model(|model| {
            model.inner.storage.as_ref().unwrap().filled == 1023
                && model.inner.inner.retained.is_some()
        })
    {
        return TestResult::Fail("late PS completion reopened carrier or released firmware DMA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/power-save",
    smoke_ath10k_power_save_host_close_during_send_cannot_reopen
);

fn composition_scan(
    version: u32,
    dialect: Dialect,
    secured: bool,
    active_scan: bool,
) -> Result<(), &'static str> {
    composition_options(version, dialect, secured, active_scan, false)
}
fn composition_options(
    version: u32,
    dialect: Dialect,
    secured: bool,
    active_scan: bool,
    power_save: bool,
) -> Result<(), &'static str> {
    composition_on(version, dialect, secured, active_scan, power_save, 2412)
}
fn composition_on(
    version: u32,
    dialect: Dialect,
    secured: bool,
    active_scan: bool,
    power_save: bool,
    frequency: u16,
) -> Result<(), &'static str> {
    composition_profile(
        version,
        dialect,
        secured,
        active_scan,
        power_save,
        frequency,
        false,
    )
}
fn composition_profile(
    version: u32,
    dialect: Dialect,
    secured: bool,
    active_scan: bool,
    power_save: bool,
    frequency: u16,
    qos: bool,
) -> Result<(), &'static str> {
    composition_radio(
        version,
        dialect,
        secured,
        active_scan,
        power_save,
        frequency,
        if qos { TestPhy::Wmm } else { TestPhy::Legacy },
    )
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum TestPhy {
    Legacy,
    Indoor,
    BeaconHint,
    Wmm,
    Ht,
    Ht40,
    Sgi40,
    Vht80,
    Mimo,
}
fn composition_radio(
    version: u32,
    dialect: Dialect,
    secured: bool,
    active_scan: bool,
    power_save: bool,
    frequency: u16,
    phy: TestPhy,
) -> Result<(), &'static str> {
    let qos = !matches!(phy, TestPhy::Legacy | TestPhy::Indoor | TestPhy::BeaconHint);
    let h = if phy == TestPhy::BeaconHint {
        beacon_hint_conversation_tests::harness(version, dialect, secured, None)
    } else {
        Harness::new_on_ht(
            version,
            dialect,
            secured,
            active_scan,
            frequency,
            if frequency < 3000 { 0x64 } else { 0x8348 },
            if phy == TestPhy::Sgi40 {
                Some(0x803)
            } else if phy == TestPhy::Mimo {
                Some(0x7b)
            } else {
                None
            },
        )
    };
    if phy == TestPhy::Indoor {
        indoor_conversation_tests::install(&h);
    }
    if qos {
        h.model(|model| {
            let f = model.data.as_mut().unwrap();
            f.wmm_offer = Some(WMM_PARAMETERS.to_vec());
            f.wmm_response = Some(WMM_PARAMETERS.to_vec());
        });
    }
    if phy == TestPhy::Ht {
        ht_conversation_tests::enable(&h);
        h.model(|m| m.data.as_mut().unwrap().rx_phy = Some((8, 7, 0x80)));
    }
    if phy == TestPhy::Ht40 {
        ht40_conversation_tests::enable(&h)?;
    }
    if phy == TestPhy::Sgi40 {
        sgi40_conversation_tests::enable(&h)?;
    }
    if phy == TestPhy::Vht80 {
        vht_conversation_tests::enable(&h, 2)?;
    }
    if phy == TestPhy::Mimo {
        chains_conversation_tests::enable(&h);
    }
    if power_save {
        h.model(|model| {
            model.ps = Some(super::super::power_save_tests::Fixture::new(dialect, true))
        });
        h.device
            .request_power_save(true)
            .map_err(|_| "PS preference rejected")?;
        if !matches!(drive(h.device.apply_power_save()), Poll::Ready(Ok(())))
            || h.model(|model| model.ps.as_ref().unwrap().seen) != 0
        {
            return Err("PS preference emitted before association");
        }
    }
    let (uplink, downlink) = packets();
    if narf_net::dhcp::acquire(&h.name, 0).is_ok()
        || h.device.enqueue(&uplink, narf_net::TxMeta::plain()).is_ok()
    {
        return Err("DHCP/data escaped preauthorization carrier");
    }
    h.join()?;
    if !power_save && !h.model(|model| model.ps_default_off) {
        return Err("awake default was not submitted before carrier");
    }
    if power_save
        && !h.model(|model| {
            model
                .ps
                .as_ref()
                .is_some_and(|ps| ps.seen == 6 && ps.expected.is_empty() && ps.mode == Some(true))
        })
    {
        return Err("power-save initialization did not precede carrier");
    }
    let lease = narf_net::dhcp::dhcp_acquire(&h.name, 0)
        .map_err(|_| "actual kernel DHCP through CE/HTT failed")?;
    if !network().matches_lease(&lease)
        || !h.model(|m| {
            let f = m.data.as_ref().unwrap();
            let seen = f.server.observations();
            seen.discovers == 1 && seen.requests == 1 && f.ap.phase() == ApPhase::Authorized
        })
    {
        return Err("native AP DHCP conversation or exact lease terms");
    }
    narf_net::iface::send_on(&h.name, &uplink).map_err(|_| "native netdev uplink enqueue")?;
    h.pump();
    if !h.model(|m| m.data.as_ref().unwrap().uplink.contains(&uplink)) {
        return Err("native HTT/AP IP uplink changed");
    }
    if qos
        && !h.model(|m| {
            let f = m.data.as_ref().unwrap();
            f.wmm_sent == 1 && f.qos_frames >= 3
        })
    {
        return Err("native response-bound WMM or QoS DHCP/DATA did not execute");
    }
    let before = narf_net::iface::lookup(&h.name).unwrap().stats.rx_packets;
    h.model(|m| {
        let f = m.data.as_mut().unwrap();
        let frame = f.downlink(&downlink);
        f.queue.push_back(frame);
    });
    h.pump();
    if !h.received(&downlink)
        || narf_net::iface::lookup(&h.name).unwrap().stats.rx_packets <= before
    {
        return Err("native IP downlink did not reach both Narf-Ring and kernel stack intact");
    }
    h.model(|m| teardown_tests::arm_data_disconnect(m, false));
    if !matches!(drive(h.device.disassociate()), Poll::Ready(Ok(()))) {
        return Err("native Device terminal peer/vdev disconnect failed");
    }
    h.pump();
    if !h.closed()
        || narf_net::iface::send_on(&h.name, &uplink).is_ok()
        || !h.model(|m| {
            m.ce.as_ref().unwrap().retained() && m.inner.storage.as_ref().unwrap().tx.pending() == 0
        })
    {
        return Err("native disconnect reused DMA or left carrier/data open");
    }
    let name = h.name.clone();
    drop(h);
    if narf_net::ipv4::lookup_binding(&name).is_some() {
        return Err("removed ath10k netdev retained DHCP binding");
    }
    Ok(())
}
fn smoke_ath10k_native_device_open_wpa2_dhcp_and_bidirectional_ip() -> TestResult {
    for (version, dialect) in [
        (1, Dialect::Main),
        (2, Dialect::TenOne),
        (3, Dialect::TenTwo),
        (4, Dialect::Tlv),
        (5, Dialect::TenTwoFour),
        (6, Dialect::TenFour),
    ] {
        for secured in [false, true] {
            if let Err(e) = composition(version, dialect, secured) {
                return TestResult::Fail(e);
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/station",
    smoke_ath10k_native_device_open_wpa2_dhcp_and_bidirectional_ip
);
fn smoke_ath10k_active_probe_cache_native_open_wpa2_dhcp_ip_and_teardown() -> TestResult {
    for (version, dialect) in [
        (1, Dialect::Main),
        (2, Dialect::TenOne),
        (3, Dialect::TenTwo),
        (4, Dialect::Tlv),
        (5, Dialect::TenTwoFour),
        (6, Dialect::TenFour),
    ] {
        for secured in [false, true] {
            if let Err(error) = composition_scan(version, dialect, secured, true) {
                return TestResult::Fail(error);
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/active-scan",
    smoke_ath10k_active_probe_cache_native_open_wpa2_dhcp_ip_and_teardown
);
fn occupancy(htt_first: bool) -> Result<(), &'static str> {
    let h = Harness::new(4, Dialect::Tlv, true);
    h.join()?;
    let (uplink, downlink) = packets();
    h.model(|m| {
        m.ce.as_mut().unwrap().hold_source(true);
        m.data.as_mut().unwrap().hold_data = true;
    });
    narf_net::iface::send_on(&h.name, &uplink).map_err(|_| "held native submit")?;
    h.pump();
    let (bounce, sent) = h.model(|m| {
        (
            m.ce.as_ref().unwrap().source_bytes(4),
            m.ce.as_ref().unwrap().sent,
        )
    });
    if !h.model(|m| {
        m.inner.storage.as_ref().unwrap().tx.pending() == 1
            && !m.ce.as_mut().unwrap().source_ready(4).unwrap()
    }) {
        return Err("fixture did not retain real CE/HTT owners");
    }
    narf_net::iface::send_on(&h.name, &uplink).map_err(|_| "queued second native submit")?;
    h.model(|m| {
        let f = m.data.as_mut().unwrap();
        let frame = f.downlink(&downlink);
        f.queue.push_back(frame);
    });
    h.pump();
    if !h.received(&downlink)
        || !h.device.link_up()
        || !h.model(|m| {
            m.ce.as_ref().unwrap().sent == sent
                && m.ce.as_ref().unwrap().source_bytes(4) == bounce
                && m.inner.storage.as_ref().unwrap().tx.pending() == 1
        })
    {
        return Err("pending CE bounce overwritten, forged HTT completion or RX stalled");
    }
    if htt_first {
        h.model(|m| {
            let id = m.data.as_mut().unwrap().held.pop_front().unwrap();
            complete(m, id, 0);
        });
        h.pump();
        if !h.model(|m| {
            m.ce.as_ref().unwrap().sent == sent
                && m.ce.as_ref().unwrap().source_bytes(4) == bounce
                && !m.ce.as_mut().unwrap().source_ready(4).unwrap()
                && m.inner.storage.as_ref().unwrap().tx.pending() == 0
        }) {
            return Err("HTT receipt reused CE bounce before its terminal source index");
        }
    }
    h.model(|m| m.ce.as_mut().unwrap().hold_source(false));
    if !h.model(|m| m.ce.as_mut().unwrap().source_ready(4).unwrap()) {
        return Err("fixture release did not publish actual terminal CE source index");
    }
    if !htt_first {
        // The terminal CE source index frees only the bounce slot. The first
        // HTT ID stays owned while the queued frame takes its own ID
        // (N-deep pipeline, Linux htt_tx.c::ath10k_htt_tx_alloc_msdu_id).
        h.pump();
        if !h.model(|m| {
            m.ce.as_ref().unwrap().sent == sent + 1
                && m.inner.storage.as_ref().unwrap().tx.pending() == 2
                && m.data.as_ref().unwrap().held.len() == 2
        }) {
            return Err("CE receipt substituted for actual HTT completion");
        }
        h.model(|m| {
            let id = m.data.as_mut().unwrap().held.pop_front().unwrap();
            complete(m, id, 0);
        });
    }
    h.pump();
    if !h.model(|m| {
        m.ce.as_ref().unwrap().sent == sent + 1
            && m.inner.storage.as_ref().unwrap().tx.pending() == 1
            && m.data.as_ref().unwrap().held.len() == 1
            && m.data.as_ref().unwrap().uplink == [uplink.clone(), uplink]
    }) {
        return Err("terminal HTT ID did not retire exactly its own frame");
    }
    Ok(())
}
fn smoke_ath10k_ce_bounce_busy_preserves_rx_and_exact_htt_ownership() -> TestResult {
    for htt_first in [false, true] {
        if let Err(e) = occupancy(htt_first) {
            return TestResult::Fail(e);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/station",
    smoke_ath10k_ce_bounce_busy_preserves_rx_and_exact_htt_ownership
);
fn smoke_ath10k_device_held_m4_cancellation_cannot_raise_carrier() -> TestResult {
    let h = Harness::new(4, Dialect::Tlv, true);
    if let Err(e) = h.scan() {
        return TestResult::Fail(e);
    }
    h.model(|m| m.data.as_mut().unwrap().hold_m4 = true);
    {
        let mut future = core::pin::pin!(h.device.associate_for_test(h.request(), [0x73; 32]));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..48 {
            if future.as_mut().poll(&mut cx).is_ready() {
                return TestResult::Fail("native held M4 raised carrier");
            }
        }
    }
    h.pump();
    if h.device.link_up()
        || narf_net::dhcp::acquire(&h.name, 0).is_ok()
        || !h.model(|m| {
            m.data.as_ref().unwrap().ap.phase() == ApPhase::Authorized
                && m.data.as_ref().unwrap().held.len() == 1
                && m.inner.storage.as_ref().unwrap().tx.pending() == 1
                && m.ce.as_ref().unwrap().retained()
        })
    {
        return TestResult::Fail("cancelled actual M4 lost DMA or opened DHCP/carrier");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/station",
    smoke_ath10k_device_held_m4_cancellation_cannot_raise_carrier
);
fn smoke_ath10k_device_connection_loss_and_failed_disconnect_stay_terminal() -> TestResult {
    for fail in [false, true] {
        let h = Harness::new(4, Dialect::Tlv, true);
        if let Err(e) = h.join() {
            return TestResult::Fail(e);
        }
        let (uplink, _) = packets();
        h.model(|m| m.data.as_mut().unwrap().hold_data = true);
        if narf_net::iface::send_on(&h.name, &uplink).is_err() {
            return TestResult::Fail("negative data enqueue");
        }
        h.pump();
        if fail {
            h.model(|m| teardown_tests::arm_data_disconnect(m, true));
            if !matches!(drive(h.device.disassociate()), Poll::Ready(Err(_))) {
                return TestResult::Fail("failed native disconnect accepted");
            }
        } else {
            h.device.radio.try_lock().unwrap().expire_data_for_test();
            h.pump();
        }
        if !h.closed()
            || narf_net::iface::send_on(&h.name, &uplink).is_ok()
            || !h.model(|m| {
                m.inner.storage.as_ref().unwrap().tx.pending() == 1
                    && m.ce.as_ref().unwrap().retained()
            })
            || !matches!(
                drive(h.device.associate_for_test(h.request(), [0x73; 32])),
                Poll::Ready(Err(_))
            )
        {
            return TestResult::Fail(
                "lost/failed native station reopened or reclaimed uncertain DMA",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/station",
    smoke_ath10k_device_connection_loss_and_failed_disconnect_stay_terminal
);

fn smoke_ath10k_host_close_worker_interleave_preserves_native_teardown() -> TestResult {
    let h = Harness::new(4, Dialect::Tlv, false);
    if let Err(e) = h.join() {
        return TestResult::Fail(e);
    }
    h.device.close_before_lock_for_test();
    h.pump();
    if h.device.radio.try_lock().unwrap().prepared_peer().is_none() {
        return TestResult::Fail(
            "host-close worker poisoned radio before teardown could acquire it",
        );
    }
    h.model(|m| teardown_tests::arm_data_disconnect(m, false));
    if !matches!(drive(h.device.disassociate()), Poll::Ready(Ok(())))
        || !h.closed()
        || !h.model(|m| teardown_tests::data_disconnect_completed(m))
    {
        return TestResult::Fail("worker interleave prevented real DOWN/DELETE/STOP correlation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/station",
    smoke_ath10k_host_close_worker_interleave_preserves_native_teardown
);

fn rekey_and_offloads() -> Result<(), &'static str> {
    let h = Harness::new(4, Dialect::Tlv, true);
    h.join()?;
    let (uplink, _) = packets();
    let before = h.model(|m| m.data.as_ref().unwrap().uplink.len());
    for meta in [
        narf_net::TxMeta::with_csum(narf_net::L4CsumKind::Udp),
        narf_net::TxMeta::with_tso(1200),
        narf_net::TxMeta {
            vlan_tag: Some(7),
            ..narf_net::TxMeta::plain()
        },
    ] {
        if h.device.enqueue(&uplink, meta).is_ok() {
            return Err("unsupported netdev offload admitted");
        }
        let memory = narf_io::alloc_coherent(uplink.len(), narf_lib::id::DomainId::DRIVER_0)
            .map_err(|_| "offload test memory")?;
        let mut frame = narf_net::Frame::new(memory, uplink.len() as u32);
        frame.payload_mut().copy_from_slice(&uplink);
        frame.set_tx_meta(meta);
        h.device
            .tx_ring()
            .lock()
            .as_mut()
            .unwrap()
            .try_send(frame)
            .map_err(|_| "direct offload ring submit")?;
        h.pump();
    }
    if h.model(|m| m.data.as_ref().unwrap().uplink.len()) != before {
        return Err("direct frame-ring client bypassed offload admission");
    }
    h.model(|m| {
        let f = m.data.as_mut().unwrap();
        f.hold_data = true;
        let group = f.group_rekey();
        f.queue.push_back(group);
    });
    h.pump();
    if !h.device.link_up()
        || !h.model(|m| {
            m.data.as_ref().unwrap().held.len() == 1 && m.data.as_ref().unwrap().group_replies == 1
        })
    {
        return Err("native GTK reply wait lost carrier or exact terminal owner");
    }
    narf_net::iface::send_on(&h.name, &uplink).map_err(|_| "rekey queued uplink")?;
    h.pump();
    if h.model(|m| m.data.as_ref().unwrap().uplink.len()) != before
        || narf_net::iface::lookup(&h.name)
            .is_none_or(|i| !i.carrier || i.carrier_up_count != 1 || i.carrier_down_count != 0)
    {
        return Err("GTK reply wait opened data port or flapped physical carrier");
    }
    h.model(|m| {
        let f = m.data.as_mut().unwrap();
        f.hold_data = false;
        let id = f.held.pop_front().unwrap();
        complete(m, id, 0);
    });
    h.pump();
    if !h.model(|m| m.data.as_ref().unwrap().uplink.contains(&uplink)) || !h.device.link_up() {
        return Err("real GTK reply receipt did not reopen queued native data");
    }
    Ok(())
}
fn smoke_ath10k_native_rekey_keeps_carrier_and_ring_offloads_stay_closed() -> TestResult {
    match rekey_and_offloads() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/wireless/ath10k/station",
    smoke_ath10k_native_rekey_keeps_carrier_and_ring_offloads_stay_closed
);

fn smoke_ath10k_close_mid_progress_fences_native_tx_rx_and_stale_carrier() -> TestResult {
    let h = Harness::new(4, Dialect::Tlv, true);
    if let Err(e) = h.join() {
        return TestResult::Fail(e);
    }
    let (uplink, downlink) = packets();
    if narf_net::iface::send_on(&h.name, &uplink).is_err() {
        return TestResult::Fail("mid-progress native TX enqueue");
    }
    h.model(|m| {
        let f = m.data.as_mut().unwrap();
        let frame = f.downlink(&downlink);
        f.queue.push_back(frame);
        super::poll(m).unwrap();
    });
    let sent = h.model(|m| m.ce.as_ref().unwrap().sent);
    let rx = narf_net::iface::lookup(&h.name).unwrap().stats.rx_packets;
    h.device.close_mid_progress_for_test();
    h.device.drain();
    h.device.stale_link_after_close_for_test(AP);
    if !h.closed()
        || h.received(&downlink)
        || narf_net::iface::lookup(&h.name).unwrap().stats.rx_packets != rx
        || h.model(|m| m.ce.as_ref().unwrap().sent) != sent
        || narf_net::iface::send_on(&h.name, &uplink).is_ok()
    {
        return TestResult::Fail(
            "host close raced native publication, RX dispatch or stale carrier intent",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/station",
    smoke_ath10k_close_mid_progress_fences_native_tx_rx_and_stale_carrier
);

fn smoke_ath10k_current_policy_restriction_fences_native_station_publication() -> TestResult {
    for (version, dialect) in [(1, Dialect::Main), (4, Dialect::Tlv)] {
        for restriction in 0..3 {
            let h = Harness::new(version, dialect, true);
            if let Err(e) = h.join() {
                return TestResult::Fail(e);
            }
            let (uplink, downlink) = packets();
            if narf_net::iface::send_on(&h.name, &uplink).is_err() {
                return TestResult::Fail("policy restriction host TX setup");
            }
            h.model(|m| {
                let f = m.data.as_mut().unwrap();
                let frame = f.downlink(&downlink);
                f.queue.push_back(frame);
            });
            let sent = h.model(|m| m.ce.as_ref().unwrap().sent);
            let rx = narf_net::iface::lookup(&h.name).unwrap().stats.rx_packets;
            let mut restricted = station_tests::policy();
            match restriction {
                // This still permits channel1, but no longer permits the
                // power actually programmed by START. It cannot be silently
                // accepted without a distinct native retune/power owner.
                0 => restricted.rules[0].max_power_dbm = 16,
                1 => restricted.rules[0].freq_start_mhz = 2427,
                _ => {}
            }
            *h.policy.lock() = (restriction != 2).then_some(restricted);
            h.pump();
            if !h.closed()
                || h.received(&downlink)
                || narf_net::iface::lookup(&h.name).unwrap().stats.rx_packets != rx
                || !h.model(|m| {
                    m.ce.as_ref().unwrap().sent == sent
                        && m.inner.storage.as_ref().unwrap().tx.pending() == 0
                        && m.data.as_ref().unwrap().uplink.is_empty()
                })
                || narf_net::iface::send_on(&h.name, &uplink).is_ok()
            {
                return TestResult::Fail(
                    "restricted current policy published native TX/RX or retained carrier",
                );
            }
            *h.policy.lock() = Some(station_tests::policy());
            h.pump();
            if !h.closed() || h.model(|m| m.ce.as_ref().unwrap().sent) != sent {
                return TestResult::Fail("policy restoration reopened terminal station");
            }
        }
        let h = Harness::new(version, dialect, false);
        if let Err(e) = h.scan() {
            return TestResult::Fail(e);
        }
        let sent = h.model(|m| m.sent.len());
        let mut restricted = station_tests::policy();
        restricted.rules[0].freq_start_mhz = 2427;
        *h.policy.lock() = Some(restricted);
        if !matches!(
            drive(h.device.associate_for_test(h.request(), [0x73; 32])),
            Poll::Ready(Err(_))
        ) || h.model(|m| m.sent.len()) != sent
            || h.device.radio.try_lock().unwrap().prepared_peer().is_some()
            || h.device.link_up()
        {
            return TestResult::Fail(
                "association used policy captured before the current restriction",
            );
        }
        let h = Harness::new(version, dialect, false);
        let sent = h.model(|m| m.sent.len());
        *h.policy.lock() = None;
        if h.scan().is_ok() || h.model(|m| m.sent.len()) != sent {
            return TestResult::Fail("passive scan published without current receive policy");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/station",
    smoke_ath10k_current_policy_restriction_fences_native_station_publication
);

fn smoke_ath10k_station_publish_admission_stages_missing_regulatory_only_for_raw_radio(
) -> TestResult {
    use crate::ath10k::interface::{classify_domain_admission, Admission};
    use narf_firmware::FirmwareError;
    use narf_wireless::reg::policy::Error as RegPolicyError;

    if classify_domain_admission(Err(RegPolicyError::Firmware(FirmwareError::NotFound)), true)
        != Ok(Admission::PendingAssets)
        || classify_domain_admission(Err(RegPolicyError::Authority), false)
            != Ok(Admission::PendingAssets)
        || classify_domain_admission(Err(RegPolicyError::Authority), true)
            != Err(crate::ath10k::wmi_runtime::Error::Unsupported)
        || classify_domain_admission(Err(RegPolicyError::Unsigned), true)
            != Err(crate::ath10k::wmi_runtime::Error::Unsupported)
        || classify_domain_admission(Err(RegPolicyError::Format("bad")), true)
            != Err(crate::ath10k::wmi_runtime::Error::Unsupported)
        || classify_domain_admission(Ok(station_tests::policy()), true) != Ok(Admission::Ready)
    {
        return TestResult::Fail(
            "ath10k regulatory staging classification mishandled error states",
        );
    }

    let mut non_raw = radio_boot_features(4, Dialect::Tlv, 1 << 2);
    assert!(matches!(
        drive(non_raw.start(&[2412, 5180])),
        Poll::Ready(Ok(_))
    ));
    if non_raw.station_publishable() != Err(crate::ath10k::wmi_runtime::Error::Unsupported) {
        return TestResult::Fail("non-RAW ath10k radio was admitted as station-publishable");
    }

    let mut raw = radio_boot_features(4, Dialect::Tlv, (1 << 10) | (1 << 2) | (1 << 18));
    if raw.station_publishable() != Err(crate::ath10k::wmi_runtime::Error::Failed) {
        return TestResult::Fail("unstarted ath10k radio was admitted as station-publishable");
    }
    assert!(matches!(
        drive(raw.start(&[2412, 5180])),
        Poll::Ready(Ok(_))
    ));
    if raw.station_publishable() != Ok(OWN) {
        return TestResult::Fail("started RAW ath10k radio was not station-publishable");
    }
    raw.fail_station_data();
    if raw.station_publishable() != Err(crate::ath10k::wmi_runtime::Error::Failed) {
        return TestResult::Fail("failed ath10k radio remained station-publishable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath10k/station",
    smoke_ath10k_station_publish_admission_stages_missing_regulatory_only_for_raw_radio
);
