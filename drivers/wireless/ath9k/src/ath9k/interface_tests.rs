// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath9k/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Production Device/Radio/Packet, actual Narf-Rings and kernel DHCP. The
//! shared AR9285 fixture reacts only after reading actual doorbell DMA.
use super::*;
use crate::ath9k::{
    packet::tests::Model,
    station::tests::{self, Env, Peer, TestRadio, AP, PMK, SSID},
};
use core::{
    future::Future,
    task::{Context, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;
use narf_wifi_fixtures::{udp_ipv4, NetworkPlan};
type TestDevice = Device<Arc<Model>, Arc<Env>>;
static ACTIVE_TEST: IrqSafeSpinLock<Option<TcbArc<TestDevice>>> = IrqSafeSpinLock::new(None);
fn send(bytes: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let device = ACTIVE_TEST.lock().clone().ok_or(())?;
    device.enqueue(bytes, meta)
}
fn drain() -> bool {
    let device = ACTIVE_TEST.lock().clone();
    device.is_some_and(|device| device.drain())
}
struct Harness {
    device: TcbArc<TestDevice>,
    model: Arc<Model>,
    peer: Arc<IrqSafeSpinLock<Peer>>,
    env: Arc<Env>,
    plan: NetworkPlan,
}
impl Harness {
    fn new(protected: bool) -> Self {
        Self::new_rates(protected, None)
    }
    fn new_rates(protected: bool, rates: Option<&[u8]>) -> Self {
        Self::new_inner(protected, rates, None)
    }
    fn new_ht(protected: bool, mcs: u8) -> Self {
        Self::new_inner(protected, None, Some(mcs))
    }
    fn new_inner(protected: bool, rates: Option<&[u8]>, ht: Option<u8>) -> Self {
        assert!(ACTIVE_TEST.lock().is_none());
        let tests::Fixture {
            radio,
            model,
            peer,
            env,
            plan,
        } = if let Some(mask) = ht {
            tests::fixture_ht(protected, mask)
        } else {
            tests::fixture_rates(protected, rates)
        }
        .unwrap();
        let radio: Arc<Mutex<TestRadio>> = Arc::new(Mutex::new(radio));
        let name = narf_net::iface::reserve_name("ar9-native%d");
        let device = TcbArc::new(Device::new(name, radio).unwrap());
        device.admit_for_test();
        *ACTIVE_TEST.lock() = Some(device.clone());
        narf_net::iface::register(name, plan.station, send);
        narf_net::iface::set_link_state(name, true); // operator IFF_UP
        device.link(None);
        narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
        narf_net::iface::install_rx_drain(drain);
        Self {
            device,
            model,
            peer,
            env,
            plan,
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
        self.scan_mode(false);
    }
    fn scan_mode(&self, active: bool) {
        let result = tests::complete(self.device.scan(ScanRequest {
            ssids: vec![SSID.to_vec()],
            frequencies_mhz: vec![2412],
            channels: vec![1],
            active,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: Some(1),
            duration_mandatory: false,
            extra_ies: Vec::new(),
        }))
        .unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].bssid, AP);
        assert_eq!(result[0].ssid, SSID);
    }
    fn join(&self) {
        self.join_mode(false);
    }
    fn join_mode(&self, active: bool) {
        self.scan_mode(active);
        tests::complete(self.device.associate(self.request())).unwrap();
        assert!(self.device.link_up());
        assert_eq!(self.device.connected_bssid(), Some(AP));
        // Operator DOWN must survive another real radio carrier sample.
        narf_net::iface::set_link_state(self.device.name(), false);
        self.device.drain();
        assert!(narf_net::iface::lookup(self.device.name())
            .is_some_and(|iface| !iface.link_up && iface.carrier));
        narf_net::iface::set_link_state(self.device.name(), true);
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
                .is_some_and(|iface| !iface.carrier && iface.link_up)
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
    fn rx_count(&self) -> u64 {
        narf_net::iface::snapshot_counters()
            .iter()
            .find(|iface| iface.name == self.device.name())
            .map_or(0, |iface| iface.rx_packets)
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        *ACTIVE_TEST.lock() = None;
        narf_net::iface::unregister(self.device.name());
    }
}
static DELIVERED: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
/// A receive handler that drains again, as a socket wait on another CPU can
/// while the worker still delivers its batch.
fn second_caller(name: &str, frame: &mut [u8]) {
    if name.starts_with("ar9-native") {
        DELIVERED.lock().push(frame.to_vec());
        drain();
    }
}
/// A second caller does not deliver a later batch into the middle of this one.
fn smoke_ar9285_two_receive_callers_deliver_in_order() -> TestResult {
    let h = Harness::new(false);
    h.join();
    h.pump();
    let mut expected = Vec::new();
    for n in 0..96u8 {
        let frame = udp_ipv4(
            h.plan.station,
            AP,
            h.plan.server_ip,
            h.plan.lease_ip,
            7,
            49152,
            &[n],
        );
        let wire = h.peer.lock().downlink(&frame).unwrap();
        if n == 0 {
            h.model.inject(&wire, 0).unwrap();
        } else {
            h.model.air.borrow_mut().push_back(wire);
        }
        expected.push(frame);
    }
    DELIVERED.lock().clear();
    narf_net::iface::install_rx_handler(second_caller);
    while h.device.drain() {}
    narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
    if core::mem::take(&mut *DELIVERED.lock()) != expected {
        return TestResult::Fail("a later batch was delivered before the end of an earlier one");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_two_receive_callers_deliver_in_order
);
type User = core::pin::Pin<Box<dyn Future<Output = ()> + Send>>;
/// A transmit or a control request on another CPU can use the radio while a
/// batch is delivered. The rest of the batch waits for it and stays in order.
fn smoke_ar9285_receive_batch_waits_for_a_radio_in_use() -> TestResult {
    let h = Harness::new(false);
    h.join();
    h.pump();
    let mut expected = Vec::new();
    for n in 0..24u8 {
        let frame = udp_ipv4(
            h.plan.station,
            AP,
            h.plan.server_ip,
            h.plan.lease_ip,
            7,
            49152,
            &[n],
        );
        let wire = h.peer.lock().downlink(&frame).unwrap();
        if n == 0 {
            h.model.inject(&wire, 0).unwrap();
        } else {
            h.model.air.borrow_mut().push_back(wire);
        }
        expected.push(frame);
    }
    let user = Arc::new(IrqSafeSpinLock::new(None::<User>));
    let slot = user.clone();
    let device = h.device.clone();
    let calls = core::sync::atomic::AtomicUsize::new(0);
    *h.device.receive_hook.lock() = Some(Arc::new(move |at| {
        if at != ReceivePoint::BeforeCallbackAdmission || calls.fetch_add(1, Ordering::AcqRel) != 3
        {
            return;
        }
        let device = device.clone();
        let mut busy: User = Box::pin(async move {
            let _radio = device.radio.lock().await;
            core::future::pending::<()>().await;
        });
        let _ = busy.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        *slot.lock() = Some(busy);
    }));
    DELIVERED.lock().clear();
    narf_net::iface::install_rx_handler(second_caller);
    let first = h.device.service();
    let held = h.device.service();
    let early = DELIVERED.lock().len();
    *h.device.receive_hook.lock() = None;
    let busy = user.lock().take();
    drop(busy);
    while h.device.drain() {}
    narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
    let delivered = core::mem::take(&mut *DELIVERED.lock());
    if (first, held, early) != (Some(true), Some(false), 3) {
        return TestResult::Fail("the radio in use did not stop the delivery");
    }
    if delivered != expected || !h.device.link_up() {
        return TestResult::Fail("a radio in use lost or reordered received frames");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_receive_batch_waits_for_a_radio_in_use
);
/// The PCI callbacks and the stack wait for a step of the worker on another
/// CPU, and give up on a lock that stays taken.
fn smoke_ath9k_brief_lock_waits_for_its_holder() -> TestResult {
    let mut left = 3;
    let taken = crate::ath9k::brief_lock(1000, || {
        left -= 1;
        (left == 0).then_some(7u8)
    });
    if (taken, left) != (Some(7), 0) {
        return TestResult::Fail("a lock that became free was not taken once");
    }
    if crate::ath9k::brief_lock(1, || None::<u8>).is_some() {
        return TestResult::Fail("a lock that stays taken was reported as taken over");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ath9k_brief_lock_waits_for_its_holder
);
struct Wakes(AtomicU64);
impl alloc::task::Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}
static WAITING: IrqSafeSpinLock<Option<(User, Arc<Wakes>)>> = IrqSafeSpinLock::new(None);
/// A receive handler that does what the worker does when it loses the turn.
fn worker_beside(name: &str, _: &mut [u8]) {
    if !name.starts_with("ar9-native") || WAITING.lock().is_some() {
        return;
    }
    let Some(device) = ACTIVE_TEST.lock().clone() else {
        return;
    };
    if device.service().is_some() {
        return;
    }
    let mut worker: User = Box::pin(async move { device.receive_free().await });
    let wakes = Arc::new(Wakes(AtomicU64::new(0)));
    let waker = Waker::from(wakes.clone());
    let polled = worker.as_mut().poll(&mut Context::from_waker(&waker));
    if polled.is_pending() && wakes.0.load(Ordering::Acquire) == 0 {
        *WAITING.lock() = Some((worker, wakes));
    }
}
/// A worker that loses the turn sleeps until the other caller is done.
fn smoke_ar9285_worker_waits_for_another_receive_caller() -> TestResult {
    let h = Harness::new(false);
    h.join();
    h.pump();
    let frame = udp_ipv4(
        h.plan.station,
        AP,
        h.plan.server_ip,
        h.plan.lease_ip,
        7,
        49152,
        b"one",
    );
    let wire = h.peer.lock().downlink(&frame).unwrap();
    h.model.inject(&wire, 0).unwrap();
    WAITING.lock().take();
    narf_net::iface::install_rx_handler(worker_beside);
    h.device.drain();
    narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
    let Some((mut worker, wakes)) = WAITING.lock().take() else {
        return TestResult::Fail("the worker did not wait for the other caller");
    };
    if wakes.0.load(Ordering::Acquire) != 1
        || worker
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    {
        return TestResult::Fail("the end of the delivery did not wake the worker");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_worker_waits_for_another_receive_caller
);
fn composition(protected: bool) -> TestResult {
    composition_mode(protected, false)
}
fn smoke_ar9285_legacy_rate_profiles_native_open_wpa2_kernel_dhcp_ip() -> TestResult {
    for profile in [
        &[0x82, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108][..],
        &[0x8c, 24, 48, 108][..],
        &[0x82, 4, 11, 22][..],
    ] {
        for protected in [false, true] {
            if let failure @ TestResult::Fail(_) =
                composition_rates(protected, false, Some(profile))
            {
                return failure;
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rates",
    smoke_ar9285_legacy_rate_profiles_native_open_wpa2_kernel_dhcp_ip
);
fn composition_mode(protected: bool, active: bool) -> TestResult {
    composition_rates(protected, active, None)
}
fn composition_rates(protected: bool, active: bool, rates: Option<&[u8]>) -> TestResult {
    composition_inner(protected, active, rates, None)
}
fn composition_inner(
    protected: bool,
    active: bool,
    rates: Option<&[u8]>,
    ht: Option<u8>,
) -> TestResult {
    composition_profile(protected, active, rates, ht, None, None, false)
}
fn composition_profile(
    protected: bool,
    active: bool,
    rates: Option<&[u8]>,
    ht: Option<u8>,
    ba: Option<u8>,
    protection: Option<(u8, bool)>,
    sender: bool,
) -> TestResult {
    let h = if let Some(mask) = ht {
        Harness::new_ht(protected, mask)
    } else {
        Harness::new_rates(protected, rates)
    };
    if let Some(window) = ba {
        crate::ath9k::rx_ba::tests::qualify(&h.model, window);
    }
    if sender {
        crate::ath9k::tx_ba::tests::qualify(&h.model, 64);
    }
    if let Some((mode, erp)) = protection {
        h.peer.lock().ht = Some(crate::ath9k::ht::tests::protection_elements(mode, erp));
        let beacon = h.peer.lock().beacon();
        h.model.inject(&beacon, 0).unwrap();
        h.device.radio.try_lock().unwrap().poll().unwrap();
    }
    if !h.closed() || narf_net::dhcp::acquire(h.device.name(), 100).is_ok() {
        return TestResult::Fail("AR9285 DHCP passed before real native association");
    }
    h.join_mode(active);
    if let Some(window) = ba {
        h.model
            .inject(
                &crate::ath9k::rx_ba::tests::addba(0, 0, u16::from(window), 0, false),
                0,
            )
            .unwrap();
        h.pump();
        if h.peer.lock().ba_accepts.len() != 1
            || h.model.registers.borrow().get(&0x803c) != Some(&0x417)
        {
            return TestResult::Fail("DHCP BA setup lacked actual response/filter receipt");
        }
        h.model.rx_aggr.set((1 << 17) | (1 << 29));
    }
    if active {
        let sent = h.model.transmitted.borrow().len();
        let request = ScanRequest {
            ssids: vec![SSID.to_vec()],
            frequencies_mhz: vec![2412],
            channels: vec![1],
            active: true,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: Some(20),
            duration_mandatory: false,
            extra_ies: Vec::new(),
        };
        if !matches!(
            tests::complete(h.device.scan(request)),
            Err(WirelessError::Busy)
        ) || h.model.transmitted.borrow().len() != sent
            || !h.device.link_up()
        {
            return TestResult::Fail(
                "associated AR9285 active scan changed carrier or native owner",
            );
        }
    }
    let lease = match narf_net::dhcp::dhcp_acquire(h.device.name(), 0) {
        Ok(lease) => lease,
        Err(_) => return TestResult::Fail("AR9285 actual kernel DHCP failed"),
    };
    if !h.plan.matches_lease(&lease) {
        return TestResult::Fail("AR9285 DHCP terms differ from reactive AP lease");
    }
    {
        let peer = h.peer.lock();
        let seen = peer.server.observations();
        if seen.discovers != 1 || seen.requests != 1 || peer.uplink.len() != 2 {
            return TestResult::Fail("AR9285 real native DORA receipts differ");
        }
    }
    let uplink = udp_ipv4(
        AP,
        h.plan.station,
        h.plan.lease_ip,
        h.plan.server_ip,
        49152,
        7,
        b"ar9285-device-native-uplink",
    );
    if narf_net::iface::send_on(h.device.name(), &uplink).is_err() {
        return TestResult::Fail("AR9285 Device rejected IP uplink");
    }
    h.pump();
    if h.peer.lock().uplink.last() != Some(&uplink) {
        return TestResult::Fail("AR9285 actual DMA Ethernet/IP uplink differs");
    }
    let downlink = udp_ipv4(
        h.plan.station,
        AP,
        h.plan.server_ip,
        h.plan.lease_ip,
        7,
        49152,
        b"ar9285-device-native-downlink",
    );
    let before = h.rx_count();
    let wire = { h.peer.lock().downlink(&downlink).unwrap() };
    h.model.inject(&wire, 0).unwrap();
    h.pump();
    if !h.received().contains(&downlink) || h.rx_count() <= before {
        return TestResult::Fail("AR9285 exact IP downlink missed real Narf-Ring or stack");
    }
    if protection.is_some() {
        let d = h.model.registers.borrow()[&0x800];
        if h.model.word(d + 8).unwrap() & ((1 << 22) | (1 << 31)) != 1 << 22
            || h.model.word(d + 24).unwrap() & 0x8000 == 0
            || h.model.word(d + 36).unwrap() >> 20 & 255 != 0x1b
        {
            return TestResult::Fail("real DHCP/IP lost native RTS/CTS protection/control rate");
        }
    }
    if sender {
        let first = udp_ipv4(
            AP,
            h.plan.station,
            h.plan.lease_ip,
            h.plan.server_ip,
            49201,
            7,
            b"native-first-burst-original",
        );
        let second = udp_ipv4(
            AP,
            h.plan.station,
            h.plan.lease_ip,
            h.plan.server_ip,
            49202,
            7,
            b"native-second-burst-original",
        );
        if narf_net::iface::send_on(h.device.name(), &first).is_err()
            || narf_net::iface::send_on(h.device.name(), &second).is_err()
        {
            return TestResult::Fail("real sender IPC burst admission");
        }
        h.pump();
        let peer = h.peer.lock();
        if peer.uplink.get(peer.uplink.len().saturating_sub(2)..) != Some(&[first, second][..])
            || peer.tx_ba_requests.len() != 1
        {
            return TestResult::Fail(
                "two original DMA packets missed real AP/DHCP/IP sender continuation",
            );
        }
        drop(peer);
        let Some((head, tail)) = h.model.last_pair.get() else {
            return TestResult::Fail("kernel IP burst did not use actual two-descriptor aggregate");
        };
        if h.model.word(head) != Ok(tail)
            || h.model.word(tail + 56).unwrap() & (1 << 30) == 0
            || h.model.word(tail + 92).unwrap() & 1 == 0
            || h.model.tx.get().is_some()
        {
            return TestResult::Fail("real kernel burst lacks tail BA/idle receipt");
        }
    }
    if tests::complete(h.device.disassociate()).is_err() || !h.closed() || h.model.master.get() {
        return TestResult::Fail("AR9285 Device disconnect retained carrier or active DMA");
    }
    if tests::complete(h.device.associate(h.request())).is_ok()
        || narf_net::iface::send_on(h.device.name(), &uplink).is_ok()
    {
        return TestResult::Fail("AR9285 terminal station reopened");
    }
    TestResult::Pass
}
fn smoke_ar9285_native_device_open_kernel_dhcp_exact_bidirectional_ip() -> TestResult {
    composition(false)
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_native_device_open_kernel_dhcp_exact_bidirectional_ip
);
fn smoke_ar9285_native_device_wpa2_kernel_dhcp_exact_bidirectional_ip() -> TestResult {
    composition(true)
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_native_device_wpa2_kernel_dhcp_exact_bidirectional_ip
);

fn smoke_ar9285_native_device_held_m4_cancel_and_modified_dma_never_authorize() -> TestResult {
    for cancel in [true, false] {
        let h = Harness::new(true);
        h.scan();
        h.peer.lock().hold_m4 = true;
        let mut future = Box::pin(h.device.associate(h.request()));
        let mut held = false;
        for _ in 0..200 {
            if future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
            {
                return TestResult::Fail("AR9285 held M4 completed Device association");
            }
            held = h.peer.lock().ap.phase() == narf_wifi_fixtures::ApPhase::Authorized
                && h.model.tx.get().is_some();
            if held {
                break;
            }
        }
        if !held || !h.closed() || narf_net::dhcp::acquire(h.device.name(), 100).is_ok() {
            return TestResult::Fail(
                "AR9285 held M4 lacked native DMA hold or controlled port stayed open",
            );
        }
        if cancel {
            drop(future);
            h.model.complete(true).unwrap();
            h.pump();
        } else {
            let descriptor = h.model.tx.get().unwrap();
            let body = h.model.word(descriptor + 4).unwrap();
            let word = h.model.word(body).unwrap();
            h.model.put(body, word ^ 0x1000_0000).unwrap();
            h.model.complete(true).unwrap();
            if tests::complete(future).is_ok() {
                return TestResult::Fail("AR9285 modified actual M4 DMA receipt authorized keys");
            }
            h.pump();
        }
        if !h.closed() || h.model.master.get() || !h.peer.lock().uplink.is_empty() {
            return TestResult::Fail("AR9285 failed M4 reopened carrier or data");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_native_device_held_m4_cancel_and_modified_dma_never_authorize
);

fn direct(device: &TestDevice, bytes: &[u8], meta: narf_net::TxMeta) {
    let buffer = narf_io::alloc_staging(bytes.len(), narf_lib::id::DomainId::DRIVER_0).unwrap();
    let mut frame = Frame::new(buffer, bytes.len() as u32);
    frame.payload_mut().copy_from_slice(bytes);
    frame.set_tx_meta(meta);
    device
        .tx_ring()
        .lock()
        .as_mut()
        .unwrap()
        .try_send(frame)
        .unwrap();
}
fn smoke_ar9285_native_device_direct_ring_metadata_policy_and_capability_fail_closed() -> TestResult
{
    for capability in [false, true] {
        let h = Harness::new(true);
        h.join();
        let data = udp_ipv4(
            AP,
            h.plan.station,
            h.plan.lease_ip,
            h.plan.server_ip,
            49152,
            7,
            b"ar9285-direct-native-ip",
        );
        for meta in [
            narf_net::TxMeta::with_csum(narf_net::L4CsumKind::Udp),
            narf_net::TxMeta {
                tso_mss: Some(512),
                ..Default::default()
            },
            narf_net::TxMeta {
                vlan_tag: Some(3),
                ..Default::default()
            },
        ] {
            if h.device.enqueue(&data, meta).is_ok() {
                return TestResult::Fail("AR9285 callback accepted unsupported metadata");
            }
            direct(&h.device, &data, meta);
        }
        let mut source = data.clone();
        source[6] ^= 2;
        direct(&h.device, &source, Default::default());
        let mut eapol = data.clone();
        eapol[12..14].copy_from_slice(&[0x88, 0x8e]);
        direct(&h.device, &eapol, Default::default());
        h.pump();
        if !h.peer.lock().uplink.is_empty() || !h.device.link_up() {
            return TestResult::Fail("AR9285 raw IPC bypassed metadata/source/EAPOL admission");
        }
        direct(&h.device, &data, Default::default());
        h.pump();
        if h.peer.lock().uplink != vec![data.clone()] {
            return TestResult::Fail("AR9285 valid direct-ring data missed native DMA");
        }
        if capability {
            h.model.authority.set(false);
        } else {
            h.model.allowed.set(false);
        }
        h.pump();
        if !h.closed()
            || h.device.enqueue(&data, Default::default()).is_ok()
            || !capability && h.model.master.get()
        {
            return TestResult::Fail("AR9285 stale policy/capability retained native admission");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_native_device_direct_ring_metadata_policy_and_capability_fail_closed
);

fn smoke_ar9285_native_device_disconnect_cancellation_and_stale_publication_stay_closed(
) -> TestResult {
    let h = Harness::new(true);
    h.join();
    h.peer.lock().hold_data = true;
    let bytes = udp_ipv4(
        AP,
        h.plan.station,
        h.plan.lease_ip,
        h.plan.server_ip,
        49152,
        7,
        b"ar9285-held-before-disconnect",
    );
    h.device.enqueue(&bytes, Default::default()).unwrap();
    h.pump();
    if h.model.tx.get().is_none() {
        return TestResult::Fail("AR9285 disconnect fixture lacks actual pending DMA");
    }
    let owner = h.device.radio.try_lock().unwrap();
    let previous = owner.peer();
    let mut disconnect = Box::pin(h.device.disassociate());
    if disconnect
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_ready()
        || !h.closed()
    {
        return TestResult::Fail("AR9285 disconnect did not close before waiting for native owner");
    }
    h.device.link(previous);
    if !h.closed() {
        return TestResult::Fail("AR9285 stale native publisher reopened closed station");
    }
    drop(disconnect);
    drop(owner);
    h.pump();
    if !h.closed()
        || h.model.master.get()
        || h.model.tx.get().is_some()
        || h.model.released.borrow().is_empty()
    {
        return TestResult::Fail("AR9285 cancelled disconnect did not abort and reclaim DMA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_native_device_disconnect_cancellation_and_stale_publication_stay_closed
);

fn smoke_ar9285_native_device_entropy_and_peer_deadline_fail_closed() -> TestResult {
    {
        let h = Harness::new(true);
        h.scan();
        h.env.entropy.store(false, Ordering::Release);
        let before = h.model.transmitted.borrow().len();
        if tests::complete(h.device.associate(h.request())).is_ok()
            || !h.closed()
            || h.model.transmitted.borrow().len() != before
        {
            return TestResult::Fail("AR9285 unavailable entropy published MLME or carrier");
        }
    }
    // This used to end the link after 5 s without a beacon. Linux asks the
    // access point first (`ieee80211_mgd_probe_ap`), and an ACK for the Null
    // frame keeps the link. It ends after two Null frames without an ACK.
    let h = Harness::new(false);
    h.join();
    h.env.now.fetch_add(6000, Ordering::AcqRel);
    h.pump();
    if h.peer.lock().nulls.len() != 1 || h.closed() || !h.device.link_up() {
        return TestResult::Fail("AR9285 missed beacons ended a link whose AP still answers");
    }
    let before = h.model.transmitted.borrow().len();
    h.model.silent.set(true);
    h.env.now.fetch_add(6000, Ordering::AcqRel);
    h.pump();
    let nulls = {
        let transmitted = h.model.transmitted.borrow();
        transmitted[before..]
            .iter()
            .filter(|frame| {
                narf_wireless::conn_monitor::null_frame_qos(frame.as_slice()) == Some(false)
            })
            .count()
    };
    if !h.closed() || h.model.master.get() {
        return TestResult::Fail("AR9285 peer deadline retained carrier or packet DMA");
    }
    if nulls != 2 || h.model.transmitted.borrow().len() != before + 2 {
        return TestResult::Fail("AR9285 did not ask the silent AP exactly twice");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_native_device_entropy_and_peer_deadline_fail_closed
);
/// `ath9k_flush` before a WoW suspend: the Null frame of a connection poll in
/// flight is waited for, since the suspend takes no station with one.
fn smoke_ar9285_wow_flush_waits_for_a_connection_poll() -> TestResult {
    let h = Harness::new(false);
    h.join();
    h.env.now.fetch_add(2000, Ordering::AcqRel);
    {
        let Some(mut radio) = h.device.radio.try_lock() else {
            return TestResult::Fail("AR9285 radio lock");
        };
        // One step sends the Null frame, the next one would read its status.
        if radio.poll().is_err() || !radio.connection_polled() {
            return TestResult::Fail("AR9285 missed beacons did not start a poll");
        }
        let mut looks = 0;
        radio.wow_flush(|| {
            looks += 1;
            looks > 64
        });
        if looks == 0 || looks > 64 || radio.connection_polled() || radio.terminal() {
            return TestResult::Fail("AR9285 flush did not finish the Null frame");
        }
        // Nothing in flight: no step at all.
        radio.wow_flush(|| {
            looks = 0;
            true
        });
        if looks == 0 {
            return TestResult::Fail("AR9285 flush of an idle station waited");
        }
    }
    h.pump();
    if h.closed() || !h.device.link_up() || h.peer.lock().nulls.len() != 1 {
        return TestResult::Fail("AR9285 flush cost the link");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_wow_flush_waits_for_a_connection_poll
);

fn smoke_ar9285_native_rekey_missing_m3_expires_despite_fresh_beacons() -> TestResult {
    use narf_wireless::eapol::{KeyFrame, KI_KEY_MIC};
    let h = Harness::new(true);
    h.join();
    let mappings = h
        .model
        .regions
        .borrow()
        .iter()
        .map(|r| (r.bus, r.cpu, r.len))
        .collect::<Vec<_>>();
    let before = h.model.transmitted.borrow().len();
    let wire = h.peer.lock().pairwise_rekey();
    h.model.inject(&wire, 0).unwrap();
    h.pump();
    let m2 = h.peer.lock().uplink.last().cloned().unwrap_or_default();
    let reply = m2.get(18..).and_then(|bytes| KeyFrame::decode(bytes, 16));
    if reply.is_none_or(|key| key.replay_counter != 3 || key.key_information & KI_KEY_MIC == 0)
        || m2.get(12..14) != Some(&[0x88, 0x8e])
        || h.model.transmitted.borrow().len() != before + 1
        || h.model.tx.get().is_some()
        || h.peer.lock().pairwise_replies != 1
        || !h.device.radio.try_lock().unwrap().ready()
        || !h.device.link_up()
    {
        return TestResult::Fail(
            "AR9285 rekey lacks real terminal old-key M2 and reopened old-key port",
        );
    }
    let probe = udp_ipv4(
        AP,
        h.plan.station,
        h.plan.lease_ip,
        h.plan.server_ip,
        49152,
        7,
        b"ar9285-missing-rekey-m3",
    );
    // Peer::react opens this actual DMA packet with the retained OLD TK. Its
    // candidate PTK was used only to check M2's MIC and was never installed.
    if h.device.enqueue(&probe, Default::default()).is_err() {
        return TestResult::Fail("AR9285 old-key DATA remained closed after terminal M2");
    }
    h.pump();
    if h.peer.lock().uplink.last() != Some(&probe)
        || h.model.tx.get().is_some()
        || !h.device.radio.try_lock().unwrap().ready()
    {
        return TestResult::Fail("AR9285 actual old-key DATA failed while awaiting replacement M3");
    }
    let start = h.env.now.load(Ordering::Acquire);
    for delta in [1000, 2000, 3000, 4000, 4999] {
        h.env.now.store(start + delta, Ordering::Release);
        let beacon = h.peer.lock().ap.beacon();
        h.model.inject(&beacon, 0).unwrap();
        h.pump();
        if !h.device.link_up() || !h.device.radio.try_lock().unwrap().ready() {
            return TestResult::Fail(
                "AR9285 valid beacons failed to retain the pre-deadline old-key station",
            );
        }
    }
    h.env.now.store(start + 5001, Ordering::Release);
    let beacon = h.peer.lock().ap.beacon();
    h.model.inject(&beacon, 0).unwrap();
    h.pump();
    let retained = h
        .model
        .regions
        .borrow()
        .iter()
        .map(|r| (r.bus, r.cpu, r.len))
        .collect::<Vec<_>>();
    if !h.closed()
        || h.model.master.get()
        || h.device.enqueue(&probe, Default::default()).is_ok()
        || h.device.radio.try_lock().unwrap().ready()
        || retained != mappings
        || h.model.tx.get().is_some()
    {
        return TestResult::Fail(
            "AR9285 fresh beacons hid M3 timeout or terminal failure lost retained DMA",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_native_rekey_missing_m3_expires_despite_fresh_beacons
);

fn smoke_ar9285_active_probe_native_open_wpa2_dhcp_and_bidirectional_ip() -> TestResult {
    for protected in [false, true] {
        if let TestResult::Fail(error) = composition_mode(protected, true) {
            return TestResult::Fail(error);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/active-scan",
    smoke_ar9285_active_probe_native_open_wpa2_dhcp_and_bidirectional_ip
);

fn smoke_ar9285_drive_scheduled_retries_policy_and_stops_on_terminal_error() -> TestResult {
    use crate::ath9k::{BringUpError, RadioCalibration};
    let sample = RadioCalibration {
        country: [b'U', b'S'],
        frequency_mhz: 2412,
        max_power_half_dbm: 40,
        pa_offset: Some(0),
        iq_i: 0,
        iq_q: 0,
        measured_noise_dbm: -95,
        noise_dbm: -95,
    };

    // Case 1: retries on BringUpError::Policy and succeeds
    let attempts = core::cell::Cell::new(0);
    let waits = core::cell::Cell::new(0);
    let result = narf_scheduler::block_on(crate::ath9k::drive_scheduled(
        5,
        || {
            let n = attempts.get();
            attempts.set(n + 1);
            async move {
                if n < 2 {
                    Err(BringUpError::Policy)
                } else {
                    Ok(sample)
                }
            }
        },
        || {
            waits.set(waits.get() + 1);
            async {}
        },
    ));
    if result != Ok(sample) || attempts.get() != 3 || waits.get() != 2 {
        return TestResult::Fail("ath9k drive_scheduled failed to retry on Policy");
    }

    // Case 2: terminates immediately on non-Policy error (e.g. BadState)
    attempts.set(0);
    waits.set(0);
    let result = narf_scheduler::block_on(crate::ath9k::drive_scheduled(
        10,
        || {
            let n = attempts.get();
            attempts.set(n + 1);
            async move { Err(BringUpError::BadState) }
        },
        || {
            waits.set(waits.get() + 1);
            async {}
        },
    ));
    if result != Err(BringUpError::BadState) || attempts.get() != 1 || waits.get() != 0 {
        return TestResult::Fail(
            "ath9k drive_scheduled did not terminate immediately on non-Policy error",
        );
    }

    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_drive_scheduled_retries_policy_and_stops_on_terminal_error
);
fn smoke_ar9285_ht20_native_open_wpa2_all_mcs_kernel_dhcp_and_bidirectional_ip() -> TestResult {
    let _policy = crate::ath9k::ht::tests::Policy::install();
    for protected in [false, true] {
        for mcs in 0..8 {
            if let failure @ TestResult::Fail(_) =
                composition_inner(protected, false, None, Some(1 << mcs))
            {
                return failure;
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/ht",
    smoke_ar9285_ht20_native_open_wpa2_all_mcs_kernel_dhcp_and_bidirectional_ip
);
fn aggregate_for(h: &Harness, pn: u64) -> (Vec<u8>, Vec<Vec<u8>>) {
    let (body, expected) = crate::ath9k::ht::tests::aggregate_body(h.plan.station);
    let mut header = vec![0x88, 0x42, 0, 0];
    header.extend_from_slice(&h.plan.station);
    header.extend_from_slice(&AP);
    header.extend_from_slice(&AP);
    header.extend_from_slice(&[0x10, 0, 0x8f, 0]);
    let key: [u8; 16] = h
        .peer
        .lock()
        .ptk
        .as_ref()
        .unwrap()
        .tk
        .as_slice()
        .try_into()
        .unwrap();
    let mut body = body;
    let cipher =
        narf_wireless::ccmp::protect(&tests::Ccm, &header, &key, pn, 0, 15, false, &mut body)
            .unwrap();
    header.extend_from_slice(&cipher);
    (header, expected)
}
fn smoke_ar9285_ht20_native_final_allocation_and_callback_source_fences() -> TestResult {
    let _policy = crate::ath9k::ht::tests::Policy::install();
    for point in [
        ReceivePoint::AfterFrameAllocation,
        ReceivePoint::BeforeCallbackAdmission,
    ] {
        let h = Harness::new_ht(true, 255);
        h.join();
        let (wire, _) = aggregate_for(&h, 9);
        let model = h.model.clone();
        let called = Arc::new(AtomicBool::new(false));
        let seen = called.clone();
        *h.device.receive_hook.lock() = Some(Arc::new(move |at| {
            if at == point && !seen.swap(true, Ordering::AcqRel) {
                model.allowed.set(false);
            }
        }));
        let before = h.rx_count();
        h.model.inject(&wire, 0).unwrap();
        h.device.drain();
        if !called.load(Ordering::Acquire)
            || !h.closed()
            || h.rx_count() != before
            || !h.received().is_empty()
        {
            return TestResult::Fail(
                "HT source lost at actual IPC/callback boundary still published",
            );
        }
        h.model.allowed.set(true);
        h.model.inject(&wire, 0).ok();
        h.pump();
        if !h.closed()
            || h.device
                .enqueue(
                    &udp_ipv4(
                        AP,
                        h.plan.station,
                        h.plan.lease_ip,
                        h.plan.server_ip,
                        1,
                        2,
                        b"closed",
                    ),
                    narf_net::TxMeta::plain(),
                )
                .is_ok()
        {
            return TestResult::Fail("restored current policy reopened terminal HT interface");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/ht",
    smoke_ar9285_ht20_native_final_allocation_and_callback_source_fences
);
fn smoke_ar9285_ht20_native_same_drain_group_reply_keeps_aggregate_and_carrier() -> TestResult {
    let _policy = crate::ath9k::ht::tests::Policy::install();
    let h = Harness::new_ht(true, 255);
    h.join();
    let (wire, _) = aggregate_for(&h, 9);
    let group = {
        let mut p = h.peer.lock();
        p.hold_group = true;
        p.group_rekey()
    };
    h.model.inject(&wire, 0).unwrap();
    h.model.inject(&group, 0).unwrap();
    h.device.drain();
    if !h.device.link_up()
        || !h.received().is_empty()
        || h.peer.lock().group_replies != 1
        || h.model.tx.get().is_none()
        || h.device.radio.try_lock().unwrap().receive_open()
    {
        return TestResult::Fail(
            "same-drain group epoch leaked aggregate prefix/carrier or forged receipt",
        );
    }
    let (closed_wire, _) = aggregate_for(&h, 10);
    h.model.inject(&closed_wire, 0).unwrap();
    h.device.drain();
    h.model.complete(true).unwrap();
    h.pump();
    // mac80211 goes on with data while a group key is replaced. Here it waits
    // for the reply: neither what came before the exchange nor during it is lost.
    if h.received().len() != 6 || !h.device.radio.try_lock().unwrap().receive_open() {
        return TestResult::Fail("a group key exchange lost received data");
    }
    h.model.inject(&closed_wire, 0).unwrap();
    h.pump();
    if !h.received().is_empty() || !h.device.link_up() {
        return TestResult::Fail("data received during a group key exchange came twice");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/ht",
    smoke_ar9285_ht20_native_same_drain_group_reply_keeps_aggregate_and_carrier
);
type HtCallback = Arc<dyn Fn(&mut [u8]) + Send + Sync>;
static HT_CALLBACK: IrqSafeSpinLock<Option<HtCallback>> = IrqSafeSpinLock::new(None);
fn ht_callback(_name: &str, bytes: &mut [u8]) {
    let callback = HT_CALLBACK.lock().clone();
    if let Some(f) = callback {
        f(bytes);
    }
}
struct RestoreHtCallback;
impl Drop for RestoreHtCallback {
    fn drop(&mut self) {
        *HT_CALLBACK.lock() = None;
        narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
    }
}
fn smoke_ar9285_ht20_native_reentrant_aggregate_rekey_epoch_and_ordinary_tx_credit() -> TestResult {
    let _policy = crate::ath9k::ht::tests::Policy::install();
    for mode in 0..3 {
        let h = Arc::new(Harness::new_ht(true, 255));
        h.join();
        let (wire, expected) = aggregate_for(&h, 9);
        let group = h.peer.lock().group_rekey();
        let seen = Arc::new(IrqSafeSpinLock::new(Vec::<Vec<u8>>::new()));
        let count = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let okay = Arc::new(AtomicBool::new(true));
        let target = h.clone();
        let got = seen.clone();
        let calls = count.clone();
        let valid = okay.clone();
        *HT_CALLBACK.lock() = Some(Arc::new(move |bytes| {
            got.lock().push(bytes.to_vec());
            if calls.fetch_add(1, Ordering::AcqRel) != 0 {
                return;
            }
            // Actual stack callback must own none of the driver/radio/ring/
            // publication locks. It can synchronously queue host TX, and a
            // control request can run a step meanwhile. A nested `drain` does
            // nothing, because this batch still holds the turn.
            if target.device.radio.try_lock().is_none()
                || target.device.rings.state.try_lock().is_none()
                || target.device.publication.try_lock().is_none()
                || target.device.rings.rx.try_lock().is_none()
                || target.device.rings.tx.try_lock().is_none()
            {
                valid.store(false, Ordering::Release);
                return;
            }
            if mode == 0 {
                target.peer.lock().hold_data = true;
                let packet = udp_ipv4(
                    AP,
                    target.plan.station,
                    target.plan.lease_ip,
                    target.plan.server_ip,
                    100,
                    101,
                    b"held TX",
                );
                if target
                    .device
                    .enqueue(&packet, narf_net::TxMeta::plain())
                    .is_err()
                {
                    valid.store(false, Ordering::Release);
                }
                let _ = target.device.progress();
            } else {
                target.peer.lock().hold_group = mode == 1;
                target.model.inject(&group, 0).unwrap();
                let _ = target.device.progress();
                if mode == 2 {
                    let _ = target.device.progress();
                }
            }
        }));
        let _restore = RestoreHtCallback;
        narf_net::iface::install_rx_handler(ht_callback);
        h.model.inject(&wire, 0).unwrap();
        h.device.drain();
        // A group key ends nothing that is on its way to the stack.
        if !okay.load(Ordering::Acquire) || !h.device.link_up() || *seen.lock() != expected {
            return TestResult::Fail("a reentrant callback lost the rest of its aggregate");
        }
        h.peer.lock().hold_data = false;
        if h.model.tx.get().is_some() {
            h.model.complete(true).unwrap();
        }
        h.pump();
        let (fresh, _) = aggregate_for(&h, 10);
        h.model.inject(&fresh, 0).unwrap();
        h.pump();
        if seen.lock().len() != 6 {
            return TestResult::Fail("no aggregate after a reentrant callback");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/ht",
    smoke_ar9285_ht20_native_reentrant_aggregate_rekey_epoch_and_ordinary_tx_credit
);
fn smoke_ar9285_ht20_native_held_m4_pre_authorization_aggregate_has_no_late_pn_commit() -> TestResult
{
    let _policy = crate::ath9k::ht::tests::Policy::install();
    let h = Harness::new_ht(true, 255);
    h.scan();
    h.peer.lock().hold_m4 = true;
    let mut future = Box::pin(h.device.associate(h.request()));
    let mut reached = false;
    for _ in 0..256 {
        if future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            return TestResult::Fail("held native HT M4 completed early");
        }
        if h.peer.lock().ap.phase() == narf_wifi_fixtures::ApPhase::Authorized
            && h.model.tx.get().is_some()
        {
            reached = true;
            break;
        }
    }
    if !reached || !h.closed() {
        return TestResult::Fail("initial held M4 published carrier");
    }
    let (wire, _) = aggregate_for(&h, 13);
    h.model.inject(&wire, 0).unwrap();
    for _ in 0..3 {
        if future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            return TestResult::Fail("preauthorization RX supplied M4 receipt");
        }
    }
    h.model.complete(true).unwrap();
    if tests::complete(future).is_err() || !h.device.link_up() {
        return TestResult::Fail("exact positive native M4 could not authorize current link");
    }
    h.pump();
    if !h.received().is_empty() {
        return TestResult::Fail("late M4 retrospectively published old captured aggregate");
    }
    h.model.inject(&wire, 0).unwrap();
    h.pump();
    if h.received().len() != 3 {
        return TestResult::Fail("discarded pre-M4 native ciphertext advanced controlled-port PN");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/ht",
    smoke_ar9285_ht20_native_held_m4_pre_authorization_aggregate_has_no_late_pn_commit
);
fn smoke_ar9285_rx_ba_native_open_wpa2_kernel_dhcp_and_bidirectional_ip() -> TestResult {
    let _policy = crate::ath9k::ht::tests::Policy::install();
    for protected in [false, true] {
        if let failure @ TestResult::Fail(_) =
            composition_profile(protected, false, None, Some(255), Some(64), None, false)
        {
            return failure;
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_rx_ba_native_open_wpa2_kernel_dhcp_and_bidirectional_ip
);
fn smoke_ar9285_ht20_native_mixed_bss_protection_kernel_dhcp_and_bidirectional_ip() -> TestResult {
    let _policy = crate::ath9k::ht::tests::Policy::install();
    for protected in [false, true] {
        for ba in [None, Some(64)] {
            if let failure @ TestResult::Fail(_) = composition_profile(
                protected,
                false,
                None,
                Some(255),
                ba,
                Some((3, true)),
                false,
            ) {
                return failure;
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/ht",
    smoke_ar9285_ht20_native_mixed_bss_protection_kernel_dhcp_and_bidirectional_ip
);
fn smoke_ar9285_tx_ba_native_open_wpa2_kernel_dhcp_ip_two_originals_and_recipient_coexistence(
) -> TestResult {
    let _policy = crate::ath9k::ht::tests::Policy::install();
    for protected in [false, true] {
        for recipient in [None, Some(64)] {
            if let failure @ TestResult::Fail(_) =
                composition_profile(protected, false, None, Some(255), recipient, None, true)
            {
                return failure;
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/tx-ba",
    smoke_ar9285_tx_ba_native_open_wpa2_kernel_dhcp_ip_two_originals_and_recipient_coexistence
);
fn smoke_ar9285_native_ht_rx_ba_receive_runs_during_held_data_then_waits_for_rekey_receipt(
) -> TestResult {
    let _policy = crate::ath9k::ht::tests::Policy::install();
    for ba in [false, true] {
        let h = Harness::new_ht(true, 255);
        if ba {
            crate::ath9k::rx_ba::tests::qualify(&h.model, 64);
        }
        h.join();
        if ba {
            h.model
                .inject(&crate::ath9k::rx_ba::tests::addba(0, 0, 64, 0, true), 0)
                .unwrap();
            h.pump();
            h.model.rx_aggr.set((1 << 17) | (1 << 29));
        }
        h.peer.lock().hold_data = true;
        let up = udp_ipv4(
            AP,
            h.plan.station,
            h.plan.lease_ip,
            h.plan.server_ip,
            4501,
            4502,
            b"held actual data TX",
        );
        h.device.enqueue(&up, narf_net::TxMeta::plain()).unwrap();
        h.device.drain();
        let pending = h.model.tx.get().unwrap();
        let down = udp_ipv4(
            h.plan.station,
            AP,
            h.plan.server_ip,
            h.plan.lease_ip,
            4502,
            4501,
            b"fresh RX during held TX",
        );
        let wire = h.peer.lock().downlink(&down).unwrap();
        h.model.inject(&wire, 0).unwrap();
        h.device.drain();
        if h.model.tx.get() != Some(pending) || !h.received().contains(&down) || !h.device.link_up()
        {
            return TestResult::Fail(
                "ordinary native DATA credit stalled independent RX authorization",
            );
        }
        let group = {
            let mut peer = h.peer.lock();
            peer.hold_group = true;
            peer.group_rekey()
        };
        h.model.inject(&group, 0).unwrap();
        h.device.drain();
        // The stack may go on sending: its frame waits for the reply.
        if !h.device.link_up()
            || h.device.radio.try_lock().unwrap().receive_open()
            || h.peer.lock().group_replies != 0
            || h.device.enqueue(&up, narf_net::TxMeta::plain()).is_err()
            || h.model.tx.get() != Some(pending)
        {
            return TestResult::Fail(
                "actual rekey did not hold RX while ordinary TX held, or refused a frame to send",
            );
        }
        h.model.complete(true).unwrap();
        h.device.drain();
        if h.peer.lock().group_replies != 1 || h.model.tx.get().is_none() {
            return TestResult::Fail(
                "terminal ordinary TX did not continue real pending group reply",
            );
        }
        let closed = h.peer.lock().downlink(&down).unwrap();
        h.model.inject(&closed, 0).unwrap();
        h.device.drain();
        assert!(h.received().is_empty());
        h.model.complete(true).unwrap();
        h.pump();
        if h.received() != vec![down] || !h.device.link_up() {
            return TestResult::Fail("data received during a group key exchange was lost");
        }
        h.model.inject(&closed, 0).unwrap();
        h.pump();
        if !h.received().is_empty() || !h.device.link_up() {
            return TestResult::Fail("data received during a group key exchange came twice");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/rx-ba",
    smoke_ar9285_native_ht_rx_ba_receive_runs_during_held_data_then_waits_for_rekey_receipt
);
/// Host retirement of one generation: carrier/rings close, the name leaves
/// the interface table and stays reserved, and late TX cannot re-enter.
fn smoke_ar9285_native_device_retire_host_withdraws_generation() -> TestResult {
    let h = Harness::new(false);
    h.join();
    let name = h.device.name();
    h.device.retire_host();
    let bytes = udp_ipv4(
        AP,
        h.plan.station,
        h.plan.lease_ip,
        h.plan.server_ip,
        49152,
        7,
        b"ar9285-after-retire",
    );
    if h.device.link_up()
        || h.device.connected_bssid().is_some()
        || narf_net::iface::lookup(name).is_some()
        || h.device.enqueue(&bytes, Default::default()).is_ok()
        || narf_net::iface::reserve_name("ar9-native%d") == name
    {
        return TestResult::Fail("retired AR9285 generation stayed reachable");
    }
    h.pump();
    if h.model.master.get() || h.model.released.borrow().is_empty() {
        return TestResult::Fail("retired generation did not stop and reclaim DMA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath9k/device",
    smoke_ar9285_native_device_retire_host_withdraws_generation
);
#[path = "interface_aggregate_tests.rs"]
mod aggregate_tests;
#[path = "interface_periodic_tests.rs"]
mod periodic_tests;
#[path = "interface_ps_tests.rs"]
mod ps_tests;

fn smoke_ath9k_monitor_capture() -> TestResult {
    let h = Harness::new(false);
    let name = h.device.name();
    // Down-only switch; ACTIVE/injection flags and a wrong channel refuse.
    if h.device.set_iftype(6).is_ok() {
        return TestResult::Fail("monitor switch accepted while administratively UP");
    }
    narf_net::iface::set_link_state(name, false);
    if h.device.validate_monitor_flags(1 << 6).is_ok()
        || h.device
            .validate_monitor_flags((1 << 3) | (1 << 4))
            .is_err()
        || h.device.set_iftype(6).is_err()
        || h.device.current_iftype() != 6
        || !h
            .device
            .get_wireless_info()
            .modes
            .contains(narf_wireless::iface::WirelessModes::MONITOR)
    {
        return TestResult::Fail("down-only monitor switch or flag profile refused");
    }
    let channel = |frequency_mhz: u32, width: u32| narf_wireless::monitor::Channel {
        frequency_mhz,
        width,
        center1_mhz: frequency_mhz,
        center2_mhz: 0,
    };
    if h.device.set_monitor_channel(channel(5180, 1)).is_ok()
        || h.device.set_monitor_channel(channel(2412, 2)).is_ok()
        || h.device.set_monitor_channel(channel(2412, 1)).is_err()
    {
        return TestResult::Fail("monitor channel admission wrong");
    }
    // Injection and station operations refuse in monitor mode.
    if h.device.enqueue(&[0; 60], Default::default()).is_ok() {
        return TestResult::Fail("monitor injection accepted");
    }
    narf_net::iface::set_link_state(name, true);
    h.device.drain();
    if h.model.registers.borrow().get(&0x803c) != Some(&0x7f)
        || !narf_net::iface::lookup(name).is_some_and(|entry| {
            entry.carrier && entry.link_layer == narf_net::iface::LinkLayer::Ieee80211Radiotap
        })
    {
        return TestResult::Fail("monitor UP did not program promiscuous filter/capture");
    }
    // Multi-frame capture: beacon, ACK, other-BSS multicast data. An
    // FCS-error frame is dropped. Publication is AF_PACKET only, so the
    // station RX ring stays empty while the interface counter advances.
    let before = h.rx_count();
    let mut beacon = vec![0x5a; 60];
    beacon[..2].copy_from_slice(&[0x80, 0]);
    beacon[4..10].copy_from_slice(&[0xff; 6]);
    beacon[10..16].copy_from_slice(&[2, 9, 9, 9, 9, 9]);
    beacon[16..22].copy_from_slice(&[2, 9, 9, 9, 9, 9]);
    let ack: Vec<u8> = vec![0xd4, 0, 0, 0, 2, 9, 9, 9, 9, 9];
    let mut multicast = vec![0x44; 80];
    multicast[..2].copy_from_slice(&[8, 1]);
    multicast[4..10].copy_from_slice(&[0xff; 6]);
    multicast[10..16].copy_from_slice(&[2, 8, 8, 8, 8, 8]);
    multicast[16..22].copy_from_slice(&[2, 8, 8, 8, 8, 8]);
    for frame in [&beacon, &ack, &multicast] {
        if h.model.inject(frame, 0).is_err() {
            return TestResult::Fail("monitor fixture inject");
        }
    }
    if h.model.inject(&beacon, 4).is_err() {
        return TestResult::Fail("monitor fixture error inject");
    }
    h.pump();
    if h.rx_count() != before + 3 || !h.received().is_empty() {
        return TestResult::Fail("monitor capture did not publish exactly the valid frames");
    }
    // Generation fence: DOWN ends capture; later frames publish nothing.
    narf_net::iface::set_link_state(name, false);
    h.device.drain();
    if h.model.registers.borrow().get(&0x803c) != Some(&0x17) {
        return TestResult::Fail("monitor DOWN did not restore station filter");
    }
    let before = h.rx_count();
    if h.model.inject(&beacon, 0).is_err() {
        return TestResult::Fail("monitor fixture post-down inject");
    }
    h.pump();
    if h.rx_count() != before {
        return TestResult::Fail("capture survived administrative DOWN");
    }
    if h.device.set_iftype(2).is_err() || h.device.current_iftype() != 2 {
        return TestResult::Fail("monitor exit to station refused");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/wireless/ath9k/device", smoke_ath9k_monitor_capture);
