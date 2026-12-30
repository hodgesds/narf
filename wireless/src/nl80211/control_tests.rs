// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::boxed::Box;
use alloc::sync::Arc;
use narf_ipc::{Consumer, Producer};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_net::{Frame, Interface, RX_RING_N, TX_RING_N};

#[path = "ibss_parse_tests.rs"]
mod ibss_parse;
#[path = "p2p_iftype_tests.rs"]
mod p2p_iftype;
#[path = "p2p_scan_tests.rs"]
mod p2p_scan;
#[path = "permission_tests.rs"]
mod permission;
#[path = "pmf_tests.rs"]
mod pmf;
#[cfg(feature = "kernel-test")]
#[path = "supplicant_e2e_tests.rs"]
mod supplicant_e2e;
#[path = "tdls_parse_tests.rs"]
mod tdls_parse;
#[path = "wiphy_ops_tests.rs"]
mod wiphy_ops;
#[path = "wpa_supplicant_wire_tests.rs"]
mod wpa_supplicant_wire;

struct InterfaceStub {
    name: &'static str,
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}
#[path = "lifetime_tests.rs"]
mod lifetime_tests;
#[path = "mlo_surface_tests.rs"]
mod mlo_surface_tests;

struct CacheNetdev(&'static str);
impl Drop for CacheNetdev {
    fn drop(&mut self) {
        CACHE.lock().retain(|cache| cache.name != self.0);
        station::unregister_wdev(self.0);
        crate::registry::unregister(self.0);
        narf_net::iface::unregister(self.0);
    }
}
fn cache_netdev(name: &'static str) -> (CacheNetdev, TcbArc<dyn crate::WirelessNetIface>, u32) {
    let iface: TcbArc<dyn crate::WirelessNetIface> = TcbArc::new(InterfaceStub {
        name,
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
    });
    narf_net::iface::register(name, iface.mac(), |_, _| Ok(()));
    crate::registry::register(iface.clone());
    let index = narf_net::netlink_route::ifindex_for_name(name).unwrap();
    (CacheNetdev(name), iface, index)
}
fn replace_cache_netdev(iface: &dyn crate::WirelessNetIface) -> u32 {
    narf_net::iface::unregister(iface.name());
    narf_net::iface::register(iface.name(), iface.mac(), |_, _| Ok(()));
    narf_net::netlink_route::ifindex_for_name(iface.name()).unwrap()
}
fn smoke_nl80211_reused_netdev_name_cannot_inherit_scan_facts() -> TestResult {
    use core::future::Future;
    let (_cleanup, iface, index) = cache_netdev("wifi-cache-gen");
    let guard = begin_operation(iface.name(), 0, index).unwrap();
    let admin = narf_net::kernel_admin(iface.name()).unwrap();
    let mut scan = core::pin::pin!(execute(
        iface.clone(),
        admin,
        0,
        index,
        Operation::Scan(crate::ScanRequest {
            ssids: Vec::new(),
            frequencies_mhz: alloc::vec![5180],
            channels: Vec::new(),
            active: false,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: None,
            duration_mandatory: false,
            extra_ies: Vec::new(),
        })
    ));
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    if scan.as_mut().poll(&mut cx).is_pending()
        || cached_bss(iface.as_ref(), 0, index, [2, 1, 2, 3, 4, 5], 5180, b"test").is_err()
    {
        return TestResult::Fail("actual stub scan did not populate its own cache");
    }
    drop(guard);
    let replacement = replace_cache_netdev(iface.as_ref());
    if replacement == index
        || cached_bss(
            iface.as_ref(),
            0,
            replacement,
            [2, 1, 2, 3, 4, 5],
            5180,
            b"test",
        )
        .is_ok()
    {
        return TestResult::Fail("new netdev identity inherited old radio scan facts");
    }
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 3, &replacement.to_ne_bytes());
    if !matches!(handle(GET_SCAN,&attrs,true,RequestContext::default()),Ok(ref replies) if replies.is_empty())
    {
        return TestResult::Fail("scan dump exposed the old identity's BSS");
    }
    let _next = begin_operation(iface.name(), 0, replacement).unwrap();
    if CACHE
        .lock()
        .iter()
        .any(|c| c.name == iface.name() && (!c.results.is_empty() || c.ifindex != replacement))
    {
        return TestResult::Fail("new operation retained stale scan cache");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_reused_netdev_name_cannot_inherit_scan_facts
);
fn smoke_nl80211_cancelled_old_operation_cannot_release_new_busy_owner() -> TestResult {
    let (_cleanup, iface, index) = cache_netdev("wifi-cache-op");
    let old = begin_operation(iface.name(), 0, index).unwrap();
    let replacement = replace_cache_netdev(iface.as_ref());
    let new = begin_operation(iface.name(), 0, replacement).unwrap();
    if !matches!(begin_operation(iface.name(), 0, index), Err(ENODEV)) {
        return TestResult::Fail("stale admission replaced the new radio's busy owner");
    }
    drop(old);
    if !matches!(begin_operation(iface.name(), 0, replacement), Err(EBUSY)) {
        return TestResult::Fail("old operation drop released new radio's busy owner");
    }
    drop(new);
    if begin_operation(iface.name(), 0, replacement).is_err() {
        return TestResult::Fail("current operation failed to release its own busy owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_cancelled_old_operation_cannot_release_new_busy_owner
);

struct CacheWaitIface {
    base: InterfaceStub,
    scan_ready: core::sync::atomic::AtomicBool,
    associate_ready: core::sync::atomic::AtomicBool,
    associations: core::sync::atomic::AtomicUsize,
    disconnects: core::sync::atomic::AtomicUsize,
}
impl Interface for CacheWaitIface {
    fn name(&self) -> &str {
        self.base.name()
    }
    fn mac(&self) -> [u8; 6] {
        self.base.mac()
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        false
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.base.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.base.tx
    }
}
#[async_trait::async_trait]
impl crate::WirelessNetIface for CacheWaitIface {
    fn get_wireless_info(&self) -> crate::WirelessIfaceInfo {
        crate::WirelessNetIface::get_wireless_info(&self.base)
    }
    async fn scan(
        &self,
        request: crate::ScanRequest,
    ) -> Result<Vec<crate::BssInfo>, crate::WirelessError> {
        core::future::poll_fn(|_| {
            if self.scan_ready.load(core::sync::atomic::Ordering::Acquire) {
                core::task::Poll::Ready(())
            } else {
                core::task::Poll::Pending
            }
        })
        .await;
        crate::WirelessNetIface::scan(&self.base, request).await
    }
    async fn associate(&self, _: crate::AssociateRequest) -> Result<(), crate::WirelessError> {
        self.associations
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        core::future::poll_fn(|_| {
            if self
                .associate_ready
                .load(core::sync::atomic::Ordering::Acquire)
            {
                core::task::Poll::Ready(())
            } else {
                core::task::Poll::Pending
            }
        })
        .await;
        Ok(())
    }
    async fn disassociate(&self) -> Result<(), crate::WirelessError> {
        self.disconnects
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
    async fn set_config(&self, _: crate::WirelessConfig) -> Result<(), crate::WirelessError> {
        Err(crate::WirelessError::NotSupported)
    }
}
fn smoke_nl80211_retired_async_connect_cannot_touch_replacement_or_publish() -> TestResult {
    use core::{
        future::Future,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        task::{Context, Waker},
    };
    let _sink = SinkRestore(narf_net::netlink_generic::install_event_sink(interop_sink));
    for held_scan in [true, false] {
        let name = if held_scan {
            "wifi-wait-scan"
        } else {
            "wifi-wait-join"
        };
        let (_cleanup, _, index) = cache_netdev(name);
        let iface = TcbArc::new(CacheWaitIface {
            base: InterfaceStub {
                name,
                rx: IrqSafeSpinLock::new(None),
                tx: IrqSafeSpinLock::new(None),
            },
            scan_ready: AtomicBool::new(!held_scan),
            associate_ready: AtomicBool::new(false),
            associations: AtomicUsize::new(0),
            disconnects: AtomicUsize::new(0),
        });
        crate::registry::register(iface.clone());
        let old = begin_operation(name, 0, index).unwrap();
        let mut operation = core::pin::pin!(execute(
            iface.clone(),
            narf_net::kernel_admin(name).unwrap(),
            0,
            index,
            Operation::Connect {
                ssid: b"test".to_vec(),
                bssid: Some([2, 1, 2, 3, 4, 5]),
                frequency_mhz: Some(5180),
                cred: Credential::Psk(Zeroizing::new([0x11; 32])),
                ie: Vec::new(),
                owner: None,
                mlo: false,
            }
        ));
        let mut cx = Context::from_waker(Waker::noop());
        INTEROP_EVENTS.lock().clear();
        if operation.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("held scan/association completed without a receipt");
        }
        let replacement = replace_cache_netdev(iface.as_ref());
        let new = begin_operation(name, 0, replacement).unwrap();
        station::set_owner(name, 0, 99, Some([2, 9, 9, 9, 9, 9]));
        let marker = crate::BssInfo {
            bssid: [2, 9, 9, 9, 9, 9],
            ssid: b"replacement".to_vec(),
            frequency_mhz: 5180,
            channel: 36,
            rssi: -91,
            security: crate::scan::BssSecurity::Open,
        };
        CACHE
            .lock()
            .iter_mut()
            .find(|c| c.matches(name, 0, replacement))
            .unwrap()
            .results = alloc::vec![(marker.clone(), Vec::new())];
        iface.scan_ready.store(true, Ordering::Release);
        iface.associate_ready.store(true, Ordering::Release);
        if operation.as_mut().poll(&mut cx).is_pending() {
            return TestResult::Fail("retired native operation did not terminate");
        }
        drop(old);
        if iface.associations.load(Ordering::Relaxed) != usize::from(!held_scan)
            || iface.disconnects.load(Ordering::Relaxed) != usize::from(!held_scan)
            || !INTEROP_EVENTS.lock().is_empty()
            || station::check_owner(name, 99).is_err()
            || station::check_owner(name, 77).is_ok()
            || CACHE
                .lock()
                .iter()
                .find(|c| c.matches(name, 0, replacement))
                .is_none_or(|c| {
                    !c.busy || c.results.len() != 1 || c.results[0].0.bssid != marker.bssid
                })
        {
            return TestResult::Fail(
                "retired CONNECT altered replacement owner/cache or published an old event",
            );
        }
        drop(new);
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_retired_async_connect_cannot_touch_replacement_or_publish
);
impl Interface for InterfaceStub {
    fn name(&self) -> &str {
        self.name
    }
    fn mac(&self) -> [u8; 6] {
        [2, 0, 0, 0, 0, 1]
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        false
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx
    }
}
#[async_trait::async_trait]
impl crate::WirelessNetIface for InterfaceStub {
    fn max_scan_ssids(&self) -> u8 {
        16
    }
    fn max_scan_ie_len(&self) -> u16 {
        256
    }

    fn phy_capabilities(&self, band: u32) -> Option<crate::iface::PhyCapabilities> {
        let mut ht = [0; 26];
        ht[..5].copy_from_slice(&[0x6e, 0, 0x13, 0xff, 0xff]);
        ht[15] = 1;
        Some(crate::iface::PhyCapabilities {
            ht,
            vht: (band == 5000).then_some([0x20, 0, 0x80, 1, 0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0]),
        })
    }
    fn get_wireless_info(&self) -> crate::WirelessIfaceInfo {
        crate::WirelessIfaceInfo {
            base_name: self.name().into(),
            base_mac: self.mac(),
            bands: Vec::new(),
            modes: crate::iface::WirelessModes::STATION,
            hw_caps: crate::iface::HwCaps {
                ht_supported: false,
                vht_supported: false,
                he_supported: false,
                eht_supported: false,
            },
        }
    }
    async fn scan(
        &self,
        _: crate::ScanRequest,
    ) -> Result<Vec<crate::BssInfo>, crate::WirelessError> {
        Ok(alloc::vec![crate::BssInfo {
            bssid: [2, 1, 2, 3, 4, 5],
            ssid: b"test".to_vec(),
            frequency_mhz: 5180,
            channel: 36,
            rssi: -47,
            security: crate::scan::BssSecurity::Wpa2
        }])
    }
    async fn associate(&self, _: crate::AssociateRequest) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    async fn disassociate(&self) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    async fn set_config(&self, _: crate::WirelessConfig) -> Result<(), crate::WirelessError> {
        Err(crate::WirelessError::NotSupported)
    }
}

fn smoke_nl80211_scan_ie_budget_matches_wiphy_and_parser() -> TestResult {
    let iface = InterfaceStub {
        name: "wlan-ie-budget-test",
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
    };
    let info = crate::WirelessNetIface::get_wireless_info(&iface);
    let encoded = wiphy_attrs(0, &info, Some(&iface));
    let fallback = wiphy_attrs(0, &info, None);
    if find_attr(&encoded, 56) != Some(&256u16.to_ne_bytes()[..])
        || find_attr(&fallback, 56) != Some(&512u16.to_ne_bytes()[..])
    {
        return TestResult::Fail("wiphy IE budget does not match the selected driver");
    }
    let mut ssids = Vec::new();
    push_attr(&mut ssids, 1, b"narf");
    for length in [0, 256, 257] {
        let bytes = alloc::vec![0xa5; length];
        let mut attrs = Vec::new();
        push_attr(&mut attrs, 45 | NLA_F_NESTED, &ssids);
        push_attr(&mut attrs, 42, &bytes);
        let parsed = parse_operation_caps(
            SCAN,
            &attributes(&attrs).unwrap(),
            ConnectCaps::of(&iface),
            0,
        );
        if length <= 256 {
            if !matches!(parsed, Ok(Operation::Scan(ref request)) if request.extra_ies == bytes) {
                return TestResult::Fail(
                    "advertised probe IE budget failed to reach driver request",
                );
            }
        } else if !matches!(parsed, Err(EINVAL)) {
            return TestResult::Fail("parser exceeded the advertised probe IE budget");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_scan_ie_budget_matches_wiphy_and_parser
);

fn smoke_nl80211_band_ht_vht_attributes() -> TestResult {
    let iface = InterfaceStub {
        name: "wlan-phy-test",
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
    };
    let mut info = crate::WirelessNetIface::get_wireless_info(&iface);
    info.bands = alloc::vec![
        crate::iface::WirelessBand {
            freq_mhz: 2400,
            channels: alloc::vec![1, 6, 11]
        },
        crate::iface::WirelessBand {
            freq_mhz: 5000,
            channels: alloc::vec![36, 40]
        },
    ];
    let attrs = wiphy_attrs(7, &info, Some(&iface));
    let bands = find_attr(&attrs, 22).unwrap();
    for band_id in 0..=1 {
        let band = find_attr(bands, band_id).unwrap();
        if find_attr(band, 3).is_none_or(|mcs| mcs.len() != 16 || mcs[..2] != [0xff; 2])
            || find_attr(band, 4) != Some(&0x6eu16.to_ne_bytes()[..])
            || find_attr(band, 5) != Some(&[3][..])
            || find_attr(band, 6) != Some(&[4][..])
        {
            return TestResult::Fail("nl80211 HT capability/MCS/AMPDU fields");
        }
        if band_id == 0 {
            if find_attr(band, 7).is_some() || find_attr(band, 8).is_some() {
                return TestResult::Fail("VHT incorrectly advertised in 2.4 GHz band");
            }
        } else if find_attr(band, 7) != Some(&[0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0][..])
            || find_attr(band, 8) != Some(&0x01800020u32.to_ne_bytes()[..])
        {
            return TestResult::Fail("nl80211 VHT capability/MCS fields");
        }
    }
    TestResult::Pass
}
kernel_test_in!("wireless/nl80211", smoke_nl80211_band_ht_vht_attributes);

fn smoke_nl80211_attribute_and_security_validation() -> TestResult {
    let mut bytes = Vec::new();
    push_attr(&mut bytes, 52, b"test");
    push_attr(&mut bytes, 6, &[2, 1, 2, 3, 4, 5]);
    push_attr(&mut bytes, 38, &5180u32.to_ne_bytes());
    if !matches!(
        parse_operation(CONNECT, &attributes(&bytes).unwrap(), true, false),
        Ok(Operation::Connect {
            frequency_mhz: Some(5180),
            cred: Credential::Open,
            ..
        })
    ) {
        return TestResult::Fail("open connect decode");
    }
    let mut duplicate = bytes.clone();
    push_attr(&mut duplicate, 52, b"other");
    if attributes(&duplicate).is_ok() || attributes(&[8, 0, 3, 0, 0]).is_ok() {
        return TestResult::Fail("ambiguous/truncated attributes accepted");
    }
    let mut excessive = Vec::new();
    for kind in 1..=129 {
        push_attr(&mut excessive, kind, &[]);
    }
    if attributes(&excessive).is_ok() {
        return TestResult::Fail("unbounded attribute walk accepted");
    }
    push_attr(&mut bytes, 254, &[7; 32]);
    for (kind, value) in [
        (75, 2u32),
        (76, 0x000fac02),
        (73, 0x000fac04),
        (74, 0x000fac04),
    ] {
        push_attr(&mut bytes, kind, &value.to_ne_bytes());
    }
    if parse_operation(CONNECT, &attributes(&bytes).unwrap(), true, false).is_err()
        || parse_operation(CONNECT, &attributes(&bytes).unwrap(), false, false).is_ok()
    {
        return TestResult::Fail("PSK handshake offload gating");
    }
    push_attr(&mut bytes, 66, &2u32.to_ne_bytes());
    if parse_operation(CONNECT, &attributes(&bytes).unwrap(), true, false).is_ok() {
        return TestResult::Fail("unsupported MFP request silently downgraded");
    }
    // ieee80211_freq_khz_to_channel: 5955 MHz is 6 GHz channel 1; off-raster
    // and out-of-band frequencies have no channel.
    if channel(5955) != Ok(1)
        || channel(7115) != Ok(233)
        || channel(5181).is_ok()
        || channel(7120).is_ok()
        || channel(2400).is_ok()
    {
        return TestResult::Fail("unsupported frequency accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_attribute_and_security_validation
);

/// `nl80211_policy` for `NL80211_ATTR_IFNAME`.
fn smoke_nl80211_interface_name_attribute() -> TestResult {
    let cases: [(&[u8], Result<&str, i32>); 6] = [
        (b"p2p-wlan0-0\0", Ok("p2p-wlan0-0")),
        (b"wlan1\0x\0", Ok("wlan1")),
        (b"fifteen-bytes-x\0", Ok("fifteen-bytes-x")),
        (b"wlan1", Err(EINVAL)),
        (b"sixteen-bytes-xx\0", Err(EINVAL)),
        (b"wlan1\0-and-more-bytes\0", Err(ERANGE)),
    ];
    for (raw, want) in cases {
        if interface_name(&[(4, raw)]) != want {
            return TestResult::Fail("NL80211_ATTR_IFNAME read wrong");
        }
    }
    if interface_name(&[]) != Err(EINVAL) {
        return TestResult::Fail("a request without a name not -EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/nl80211", smoke_nl80211_interface_name_attribute);

fn smoke_nl80211_authority_and_scan_completion() -> TestResult {
    let iface: TcbArc<dyn crate::WirelessNetIface> = TcbArc::new(InterfaceStub {
        name: "nlwifi-test",
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
    });
    narf_net::iface::register(iface.name(), iface.mac(), |_, _| Ok(()));
    crate::registry::register(iface.clone());
    let _cleanup = CacheNetdev("nlwifi-test");
    let index = narf_net::netlink_route::ifindex_for_name(iface.name()).unwrap();
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 3, &index.to_ne_bytes());
    if !matches!(
        handle(SCAN, &attrs, false, RequestContext::default()),
        Err(EPERM)
    ) {
        return TestResult::Fail("ambient netlink scan authority");
    }
    let wrong = narf_net::initial_loopback_admin();
    if !matches!(
        handle(
            SCAN,
            &attrs,
            false,
            RequestContext {
                net_ns_id: 0,
                admin: Some(&wrong),
                ..RequestContext::default()
            }
        ),
        Err(EPERM)
    ) {
        return TestResult::Fail("cross-interface capability accepted");
    }
    // Positive authority must bind an actual registered netdev lifetime;
    // rtnetlink's synthetic loopback entry is not a wireless radio.
    let admin = narf_net::kernel_admin(iface.name()).unwrap();
    if !authorized(&admin, iface.as_ref(), 0) || authorized(&admin, iface.as_ref(), 99) {
        return TestResult::Fail("namespace-bound admin validation");
    }
    let guard = begin_operation(iface.name(), 0, index).unwrap();
    narf_scheduler::block_on_spin(execute(
        iface.clone(),
        admin.clone(),
        0,
        index,
        Operation::Scan(crate::ScanRequest {
            ssids: Vec::new(),
            frequencies_mhz: Vec::new(),
            channels: Vec::new(),
            active: false,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: None,
            duration_mandatory: false,
            extra_ies: Vec::new(),
        }),
    ));
    let cached = CACHE
        .lock()
        .iter()
        .find(|c| c.matches(iface.name(), 0, index))
        .unwrap()
        .results
        .clone();
    if cached.len() != 1
        || !scan_reply(index, &cached[0].0, &cached[0].1, false, None)
            .attrs
            .windows(4)
            .any(|b| b == b"test")
    {
        return TestResult::Fail("native scan did not populate Linux dump");
    }
    drop(guard);
    if CACHE
        .lock()
        .iter()
        .find(|c| c.name == iface.name())
        .unwrap()
        .busy
    {
        return TestResult::Fail("cancelled operation stayed busy");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_authority_and_scan_completion
);

fn smoke_nl80211_active_scan_and_ssid_connect() -> TestResult {
    let mut ssids = Vec::new();
    push_attr(&mut ssids, 1, &[]);
    push_attr(&mut ssids, 2, b"hidden");
    let mut request = Vec::new();
    push_attr(&mut request, 45 | NLA_F_NESTED, &ssids);
    match parse_operation(SCAN, &attributes(&request).unwrap(), true, false).unwrap() {
        Operation::Scan(req)
            if req.active && req.ssids == alloc::vec![Vec::new(), b"hidden".to_vec()] => {}
        _ => return TestResult::Fail("active wildcard/directed scan request lost"),
    }
    if !matches!(
        parse_operation(SCAN, &[], true, false),
        Ok(Operation::Scan(crate::ScanRequest { active: false, .. }))
    ) {
        return TestResult::Fail("passive scan became active");
    }
    request.clear();
    push_attr(&mut request, 52, b"home");
    if !matches!(
        parse_operation(CONNECT, &attributes(&request).unwrap(), true, false),
        Ok(Operation::Connect {
            bssid: None,
            frequency_mhz: None,
            ..
        })
    ) {
        return TestResult::Fail("SSID-only Linux connect rejected");
    }
    let weak = crate::BssInfo {
        bssid: [2; 6],
        ssid: b"home".to_vec(),
        frequency_mhz: 2412,
        channel: 1,
        rssi: -80,
        security: crate::scan::BssSecurity::Wpa2,
    };
    let mut strong = weak.clone();
    strong.bssid = [4; 6];
    strong.frequency_mhz = 5180;
    strong.channel = 36;
    strong.rssi = -40;
    let mut open = strong.clone();
    open.bssid = [6; 6];
    open.rssi = -10;
    open.security = crate::scan::BssSecurity::Open;
    let list = [weak, strong, open];
    // The frequency filter is NL80211_ATTR_WIPHY_FREQ, in MHz: the weak BSS
    // on channel 1 is selected by 2412, not by its channel number.
    let pick =
        |bssid, freq| select_bss(list.iter(), b"home", bssid, freq, Akm::Psk).map(|b| b.bssid);
    if pick(None, None) != Some([4; 6])
        || pick(None, Some(2412)) != Some([2; 6])
        || pick(Some([6; 6]), None).is_some()
    {
        return TestResult::Fail("connect selection ignored security/BSSID/channel filters");
    }
    // WPA1 (vendor element only): a PSK connect selects it, as
    // wpa_supplicant's default `proto=WPA RSN` network does; WEP / WPA3
    // stay out of a PSK connect and WPA1 out of SAE / Open ones.
    let mut wpa1 = list[0].clone();
    wpa1.bssid = [8; 6];
    wpa1.rssi = -20;
    wpa1.security = crate::scan::BssSecurity::Wpa;
    let mut wep = wpa1.clone();
    wep.bssid = [10; 6];
    wep.rssi = -5;
    wep.security = crate::scan::BssSecurity::Wep;
    let mut wpa3 = wep.clone();
    wpa3.bssid = [12; 6];
    wpa3.security = crate::scan::BssSecurity::Wpa3;
    let mixed = [list[1].clone(), wpa1, wep, wpa3];
    let pick2 = |akm| select_bss(mixed.iter(), b"home", None, None, akm).map(|b| b.bssid);
    if pick2(Akm::Psk) != Some([8; 6]) {
        return TestResult::Fail("PSK connect did not select the stronger WPA1 BSS");
    }
    if select_bss(mixed[1..2].iter(), b"home", None, None, Akm::Sae).is_some()
        || select_bss(mixed[1..2].iter(), b"home", None, None, Akm::Open).is_some()
        || select_bss(mixed[2..].iter(), b"home", None, None, Akm::Psk).is_some()
    {
        return TestResult::Fail("WPA1 / WEP / WPA3 crossed the PSK / SAE / Open filters");
    }
    // The WPS enrollee open-associates to a protected registrar BSS:
    // privacy is not a BSS filter for it (Linux IEEE80211_PRIVACY_ANY),
    // while a plain Open connect still takes only an open BSS.
    if select_bss(list[..2].iter(), b"home", None, None, Akm::Any).map(|b| b.bssid) != Some([4; 6])
        || select_bss(list[..2].iter(), b"home", None, None, Akm::Open).is_some()
    {
        return TestResult::Fail("WPS enrollee selection filtered the protected registrar BSS");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_active_scan_and_ssid_connect
);

// ── Full supplicant-interoperability walk ─────────────────────────
//
// Replays the exact nl80211 exchange a real wpa_supplicant (via libnl)
// drives against a firmware-SME/offload station, through the production
// `netlink_generic` dispatcher and multicast event sink:
//
//   CTRL_CMD_GETFAMILY("nl80211")  → family id + scan/mlme group ids
//   GET_WIPHY                      → SUPPORTED_COMMANDS + CCMP + 4-way PSK
//   GET_INTERFACE                  → station iftype/MAC/ifindex
//   TRIGGER_SCAN completion        → NEW_SCAN_RESULTS on the scan group
//   GET_SCAN (dump)                → the scanned BSS record
//   CONNECT (WPA2-PSK, PMK)        → CONNECT success event + BSSID
//   DISCONNECT                     → DISCONNECT event with reason code
//
// All command/attribute/group ids and errnos are validated against
// /usr/src/linux include/uapi/linux/nl80211.h (6.17-rc2).

/// An offload-capable station: advertises WPA2-PSK handshake offload, so the
/// PMK connect path (what wpa_supplicant uses with a firmware-SME driver) is
/// exercised, and reports a single WPA2 AP from `scan()`.
struct OffloadStub {
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}
const INTEROP_NAME: &str = "wlan-interop";
const INTEROP_MAC: [u8; 6] = [2, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
const INTEROP_BSSID: [u8; 6] = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
const INTEROP_SAE_BSSID: [u8; 6] = [2, 0x66, 0x77, 0x88, 0x99, 0xaa];
impl Interface for OffloadStub {
    fn name(&self) -> &str {
        INTEROP_NAME
    }
    fn mac(&self) -> [u8; 6] {
        INTEROP_MAC
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        false
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx
    }
}
#[async_trait::async_trait]
impl crate::WirelessNetIface for OffloadStub {
    fn max_scan_ssids(&self) -> u8 {
        16
    }

    fn supports_handshake_offload(&self) -> bool {
        true
    }
    fn supports_sae_offload(&self) -> bool {
        true
    }
    fn get_wireless_info(&self) -> crate::WirelessIfaceInfo {
        crate::WirelessIfaceInfo {
            base_name: INTEROP_NAME.into(),
            base_mac: INTEROP_MAC,
            bands: alloc::vec![
                crate::iface::WirelessBand {
                    freq_mhz: 2400,
                    channels: alloc::vec![1, 6, 11],
                },
                crate::iface::WirelessBand {
                    freq_mhz: 5000,
                    channels: alloc::vec![36, 40],
                },
            ],
            modes: crate::iface::WirelessModes::STATION,
            hw_caps: crate::iface::HwCaps {
                ht_supported: true,
                vht_supported: true,
                he_supported: false,
                eht_supported: false,
            },
        }
    }
    async fn scan(
        &self,
        _: crate::ScanRequest,
    ) -> Result<Vec<crate::BssInfo>, crate::WirelessError> {
        Ok(alloc::vec![
            crate::BssInfo {
                bssid: INTEROP_BSSID,
                ssid: b"narf-ap".to_vec(),
                frequency_mhz: 5180,
                channel: 36,
                rssi: -42,
                security: crate::scan::BssSecurity::Wpa2,
            },
            crate::BssInfo {
                bssid: INTEROP_SAE_BSSID,
                ssid: b"narf-ap3".to_vec(),
                frequency_mhz: 5200,
                channel: 40,
                rssi: -45,
                security: crate::scan::BssSecurity::Wpa3,
            },
        ])
    }
    async fn associate(&self, _: crate::AssociateRequest) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    async fn disassociate(&self) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    async fn set_config(&self, _: crate::WirelessConfig) -> Result<(), crate::WirelessError> {
        Err(crate::WirelessError::NotSupported)
    }
}

static INTEROP_EVENTS: IrqSafeSpinLock<Vec<(u64, u32, Vec<u8>)>> = IrqSafeSpinLock::new(Vec::new());
fn interop_sink(net_ns_id: u64, group: u32, message: &[u8]) {
    // This sink observes nl80211 (scan group 18 and mlme group 19) only:
    // other families' multicast notifications — e.g. the netdev family's
    // DEV_ADD/DEL_NTF on every register/unregister — are not nl80211
    // events and must not pollute the retirement assertions below, which
    // count exact nl80211 deliveries. Both nl80211 groups are needed:
    // the supplicant interop test asserts the scan group's
    // NEW_SCAN_RESULTS, while the retirement tests assert on mlme.
    if group != 18 && group != 19 {
        return;
    }
    INTEROP_EVENTS
        .lock()
        .push((net_ns_id, group, message.to_vec()));
}

/// Restore the production multicast sink when the test ends, on every path.
struct SinkRestore(Option<fn(u64, u32, &[u8])>);
impl Drop for SinkRestore {
    fn drop(&mut self) {
        if let Some(previous) = self.0 {
            narf_net::netlink_generic::install_event_sink(previous);
        }
        CACHE.lock().retain(|c| c.name != INTEROP_NAME);
    }
}

/// Frame one generic-netlink request as libnl would: nlmsghdr + genlmsghdr.
fn genl_request(family: u16, command: u8, flags: u16, seq: u32, attrs: &[u8]) -> Vec<u8> {
    let mut body = alloc::vec![command, 1, 0, 0];
    body.extend_from_slice(attrs);
    let len = 16 + body.len();
    let mut out = Vec::with_capacity(align(len));
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&family.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(&body);
    out.resize(align(len), 0);
    out
}

/// Extract the u32 payloads of a flat nested attribute set (e.g. the command
/// list inside NL80211_ATTR_SUPPORTED_COMMANDS).
fn nested_u32s(nested: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 4 <= nested.len() {
        let len = u16::from_ne_bytes(nested[off..off + 2].try_into().unwrap()) as usize;
        if len < 4 || off + len > nested.len() {
            break;
        }
        if len >= 8 {
            out.push(u32::from_ne_bytes(
                nested[off + 4..off + 8].try_into().unwrap(),
            ));
        }
        off += align(len);
    }
    out
}

fn smoke_nl80211_supplicant_interop() -> TestResult {
    use narf_net::netlink_generic::{build_replies_with_context, install_event_sink, ReplyOptions};
    const NL: u16 = NL80211_FAMILY_ID; // 0x13
    const CTRL: u16 = 0x10; // GENL_ID_CTRL
    const REQUEST: u16 = 1; // NLM_F_REQUEST
    const DUMP: u16 = 0x300; // NLM_F_DUMP (ROOT|MATCH)

    super::register();
    let _restore = SinkRestore(install_event_sink(interop_sink));

    let iface: TcbArc<dyn crate::WirelessNetIface> = TcbArc::new(OffloadStub {
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
    });
    narf_net::iface::register(INTEROP_NAME, INTEROP_MAC, |_, _| Ok(()));
    crate::registry::register(iface.clone());
    let ifindex = match narf_net::netlink_route::ifindex_for_name(INTEROP_NAME) {
        Some(index) => index,
        None => return TestResult::Fail("interop iface has no ifindex"),
    };
    let wiphy = match crate::registry::list()
        .iter()
        .find(|i| i.name() == INTEROP_NAME)
        .and_then(|i| crate::registry::wiphy_index(i.wiphy_id()))
    {
        Some(index) => index,
        None => return TestResult::Fail("interop iface missing from registry"),
    };
    let ctx = RequestContext {
        net_ns_id: 0,
        admin: None,
        ..RequestContext::default()
    };

    // 1. CTRL_CMD_GETFAMILY("nl80211"): family id + scan/mlme group resolution.
    let mut family_name = b"nl80211".to_vec();
    family_name.push(0);
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 2, &family_name); // CTRL_ATTR_FAMILY_NAME
    let request = genl_request(CTRL, 3, REQUEST, 1, &attrs); // CTRL_CMD_GETFAMILY
    let replies = match build_replies_with_context(&request, ReplyOptions::default(), ctx) {
        Ok(replies) if !replies.is_empty() => replies,
        _ => return TestResult::Fail("GETFAMILY(nl80211) returned nothing"),
    };
    let reply = &replies[0];
    if u16::from_ne_bytes(reply[4..6].try_into().unwrap()) != CTRL {
        return TestResult::Fail("GETFAMILY reply not from nlctrl");
    }
    let body = &reply[20..];
    if find_attr(body, 1) != Some(&NL.to_ne_bytes()[..]) {
        return TestResult::Fail("GETFAMILY did not resolve nl80211 family id");
    }
    let groups = match find_attr(body, 7 | NLA_F_NESTED) {
        Some(groups) => groups,
        None => return TestResult::Fail("GETFAMILY lacks CTRL_ATTR_MCAST_GROUPS"),
    };
    let (mut scan_group, mut mlme_group) = (None, None);
    let mut off = 0;
    while off + 4 <= groups.len() {
        let len = u16::from_ne_bytes(groups[off..off + 2].try_into().unwrap()) as usize;
        if len < 4 || off + len > groups.len() {
            break;
        }
        let entry = &groups[off + 4..off + len];
        let name = find_attr(entry, 1).map(|n| n.strip_suffix(&[0]).unwrap_or(n));
        let id = find_attr(entry, 2)
            .filter(|b| b.len() == 4)
            .map(|b| u32::from_ne_bytes(b.try_into().unwrap()));
        match (name, id) {
            (Some(b"scan"), id) => scan_group = id,
            (Some(b"mlme"), id) => mlme_group = id,
            _ => {}
        }
        off += align(len);
    }
    if scan_group != Some(18) || mlme_group != Some(19) {
        return TestResult::Fail("GETFAMILY mcast group ids mismatch (scan=18, mlme=19)");
    }

    // 2. GET_WIPHY: capabilities wpa_supplicant keys off to pick the PMK path.
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 1, &wiphy.to_ne_bytes()); // NL80211_ATTR_WIPHY
    let request = genl_request(NL, NL80211_CMD_GET_WIPHY, REQUEST, 2, &attrs);
    let replies = match build_replies_with_context(&request, ReplyOptions::default(), ctx) {
        Ok(replies) if !replies.is_empty() => replies,
        _ => return TestResult::Fail("GET_WIPHY returned nothing"),
    };
    let reply = &replies[0];
    if reply[16] != NL80211_CMD_NEW_WIPHY {
        return TestResult::Fail("GET_WIPHY did not return NEW_WIPHY");
    }
    let body = &reply[20..];
    let commands = match find_attr(body, NL80211_ATTR_SUPPORTED_COMMANDS | NLA_F_NESTED) {
        Some(commands) => nested_u32s(commands),
        None => return TestResult::Fail("GET_WIPHY lacks SUPPORTED_COMMANDS"),
    };
    for needed in [33u32, 32, 46, 48] {
        if !commands.contains(&needed) {
            return TestResult::Fail("GET_WIPHY missing a supplicant-required command");
        }
    }
    if find_attr(body, 57) != Some(&0x000fac04u32.to_ne_bytes()[..]) {
        return TestResult::Fail("GET_WIPHY cipher suites not CCMP");
    }
    match find_attr(body, 217) {
        Some(ext) if ext.len() >= 2 && ext[1] & 0x80 != 0 => {}
        _ => return TestResult::Fail("GET_WIPHY missing 4WAY_HANDSHAKE_STA_PSK ext feature"),
    }
    if find_attr(body, 43).is_none() {
        return TestResult::Fail("GET_WIPHY missing MAX_NUM_SCAN_SSIDS");
    }

    // 3. GET_INTERFACE: station-mode identity.
    let mut attrs = Vec::new();
    let mut ifname = INTEROP_NAME.as_bytes().to_vec();
    ifname.push(0);
    push_attr(&mut attrs, NL80211_ATTR_IFNAME, &ifname);
    let request = genl_request(NL, NL80211_CMD_GET_INTERFACE, REQUEST, 3, &attrs);
    let replies = match build_replies_with_context(&request, ReplyOptions::default(), ctx) {
        Ok(replies) if !replies.is_empty() => replies,
        _ => return TestResult::Fail("GET_INTERFACE returned nothing"),
    };
    let reply = &replies[0];
    if reply[16] != NL80211_CMD_NEW_INTERFACE {
        return TestResult::Fail("GET_INTERFACE did not return NEW_INTERFACE");
    }
    let body = &reply[20..];
    if find_attr(body, NL80211_ATTR_IFTYPE) != Some(&NL80211_IFTYPE_STATION.to_ne_bytes()[..]) {
        return TestResult::Fail("GET_INTERFACE iftype not STATION");
    }
    if find_attr(body, NL80211_ATTR_MAC) != Some(&INTEROP_MAC[..]) {
        return TestResult::Fail("GET_INTERFACE MAC mismatch");
    }
    if find_attr(body, NL80211_ATTR_IFINDEX) != Some(&ifindex.to_ne_bytes()[..]) {
        return TestResult::Fail("GET_INTERFACE ifindex mismatch");
    }

    // 4. TRIGGER_SCAN completion → NEW_SCAN_RESULTS (cmd 34) on the scan group.
    CACHE.lock().retain(|c| c.name != INTEROP_NAME);
    CACHE.lock().push(Cache {
        name: INTEROP_NAME.into(),
        ifindex,
        namespace: 0,
        busy: true,
        results: Vec::new(),
        seen: Vec::new(),
        generation: 0,
    });
    INTEROP_EVENTS.lock().clear();
    narf_scheduler::block_on_spin(execute(
        iface.clone(),
        narf_net::kernel_admin(INTEROP_NAME).unwrap(),
        0,
        ifindex,
        Operation::Scan(crate::ScanRequest {
            ssids: Vec::new(),
            frequencies_mhz: Vec::new(),
            channels: Vec::new(),
            active: false,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: None,
            duration_mandatory: false,
            extra_ies: Vec::new(),
        }),
    ));
    if !INTEROP_EVENTS
        .lock()
        .iter()
        .any(|(ns, group, msg)| *ns == 0 && *group == 18 && msg.get(16) == Some(&34))
    {
        return TestResult::Fail("scan completion did not emit NEW_SCAN_RESULTS on group 18");
    }

    // 5. GET_SCAN (dump) → the BSS record libnl parses.
    let mut attrs = Vec::new();
    push_attr(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    let request = genl_request(NL, 32, REQUEST | DUMP, 4, &attrs); // GET_SCAN
    let replies = match build_replies_with_context(&request, ReplyOptions::default(), ctx) {
        Ok(replies) => replies,
        _ => return TestResult::Fail("GET_SCAN failed"),
    };
    let bss_present = replies.iter().any(|reply| {
        reply.get(16) == Some(&34)
            && find_attr(&reply[20..], 47 | NLA_F_NESTED)
                .and_then(|bss| find_attr(bss, 1)) // NL80211_BSS_BSSID
                == Some(&INTEROP_BSSID[..])
    });
    if !bss_present {
        return TestResult::Fail("GET_SCAN dump missing the scanned BSS");
    }

    // 6. CONNECT (WPA2-PSK offload) → CONNECT (cmd 46) success event with BSSID.
    INTEROP_EVENTS.lock().clear();
    narf_scheduler::block_on_spin(execute(
        iface.clone(),
        narf_net::kernel_admin(INTEROP_NAME).unwrap(),
        0,
        ifindex,
        Operation::Connect {
            ssid: b"narf-ap".to_vec(),
            bssid: None,
            frequency_mhz: None,
            cred: Credential::Psk(Zeroizing::new([0x42u8; 32])),
            ie: Vec::new(),
            owner: None,
            mlo: false,
        },
    ));
    if !INTEROP_EVENTS.lock().iter().any(|(ns, group, msg)| {
        *ns == 0
            && *group == 19
            && msg.get(16) == Some(&46)
            && find_attr(&msg[20..], 72) == Some(&0u16.to_ne_bytes()[..]) // STATUS_CODE = success
            && find_attr(&msg[20..], 6) == Some(&INTEROP_BSSID[..]) // NL80211_ATTR_MAC = BSSID
    }) {
        return TestResult::Fail("CONNECT did not emit a success event with the BSSID");
    }

    // 7. DISCONNECT → DISCONNECT (cmd 48) event with a reason code.
    INTEROP_EVENTS.lock().clear();
    narf_scheduler::block_on_spin(execute(
        iface.clone(),
        narf_net::kernel_admin(INTEROP_NAME).unwrap(),
        0,
        ifindex,
        Operation::Disconnect,
    ));
    if !INTEROP_EVENTS.lock().iter().any(|(ns, group, msg)| {
        *ns == 0 && *group == 19 && msg.get(16) == Some(&48) && find_attr(&msg[20..], 54).is_some()
    }) {
        return TestResult::Fail("DISCONNECT did not emit an event with a reason code");
    }

    TestResult::Pass
}
kernel_test_in!("wireless/nl80211", smoke_nl80211_supplicant_interop);

// ── WPA3-SAE (NL80211_EXT_FEATURE_SAE_OFFLOAD) ────────────────────
//
// wpa_supplicant drives WPA3-Personal against an SAE-offload driver by
// issuing CONNECT with AKM=SAE (00-0F-AC:8), SAE auth, required MFP, CCMP,
// and NL80211_ATTR_SAE_PASSWORD(277) instead of a PMK. Attribute/suite
// values are validated against /usr/src/linux nl80211.h / ieee80211.h.

fn smoke_nl80211_wpa3_sae_connect() -> TestResult {
    use narf_net::netlink_generic::install_event_sink;

    // A complete WPA3-SAE CONNECT attribute set.
    let mut sae = Vec::new();
    push_attr(&mut sae, 52, b"narf-ap3"); // SSID
    push_attr(&mut sae, 53, &4u32.to_ne_bytes()); // AUTH_TYPE = SAE
    push_attr(&mut sae, 66, &1u32.to_ne_bytes()); // USE_MFP = NL80211_MFP_REQUIRED
    push_attr(&mut sae, 75, &2u32.to_ne_bytes()); // WPA_VERSIONS = 2 (RSN)
    push_attr(&mut sae, 76, &0x000fac08u32.to_ne_bytes()); // AKM_SUITES = SAE
    push_attr(&mut sae, 73, &0x000fac04u32.to_ne_bytes()); // CIPHER pairwise = CCMP
    push_attr(&mut sae, 74, &0x000fac04u32.to_ne_bytes()); // CIPHER group = CCMP
    push_attr(&mut sae, 277, b"correct horse battery"); // SAE_PASSWORD
    let parsed = attributes(&sae).unwrap();

    // Decoded only when the driver offloads SAE; never silently downgraded.
    if !matches!(
        parse_operation(CONNECT, &parsed, false, true),
        Ok(Operation::Connect {
            cred: Credential::Sae(_),
            ..
        })
    ) {
        return TestResult::Fail("SAE connect not decoded under sae offload");
    }
    if parse_operation(CONNECT, &parsed, true, false).is_ok() {
        return TestResult::Fail("SAE connect accepted without sae offload capability");
    }
    // A SAE password alongside a PMK, or with OPEN-system auth, is contradictory.
    let mut with_pmk = sae.clone();
    push_attr(&mut with_pmk, 254, &[0u8; 32]);
    if parse_operation(CONNECT, &attributes(&with_pmk).unwrap(), true, true).is_ok() {
        return TestResult::Fail("SAE password combined with a PMK accepted");
    }
    let mut open_auth = Vec::new();
    push_attr(&mut open_auth, 52, b"narf-ap3");
    push_attr(&mut open_auth, 53, &0u32.to_ne_bytes()); // AUTH_TYPE = OPEN
    push_attr(&mut open_auth, 66, &1u32.to_ne_bytes());
    push_attr(&mut open_auth, 75, &2u32.to_ne_bytes());
    push_attr(&mut open_auth, 76, &0x000fac08u32.to_ne_bytes());
    push_attr(&mut open_auth, 73, &0x000fac04u32.to_ne_bytes());
    push_attr(&mut open_auth, 74, &0x000fac04u32.to_ne_bytes());
    push_attr(&mut open_auth, 277, b"correct horse battery");
    if parse_operation(CONNECT, &attributes(&open_auth).unwrap(), true, true).is_ok() {
        return TestResult::Fail("SAE password with OPEN-system auth accepted");
    }

    // End to end: SAE association selects the WPA3 BSS and emits a success event.
    super::register();
    let _restore = SinkRestore(install_event_sink(interop_sink));
    let iface: TcbArc<dyn crate::WirelessNetIface> = TcbArc::new(OffloadStub {
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
    });
    narf_net::iface::register(INTEROP_NAME, INTEROP_MAC, |_, _| Ok(()));
    crate::registry::register(iface.clone());
    let ifindex = match narf_net::netlink_route::ifindex_for_name(INTEROP_NAME) {
        Some(index) => index,
        None => return TestResult::Fail("sae iface has no ifindex"),
    };
    INTEROP_EVENTS.lock().clear();
    narf_scheduler::block_on_spin(execute(
        iface.clone(),
        narf_net::kernel_admin(INTEROP_NAME).unwrap(),
        0,
        ifindex,
        Operation::Connect {
            ssid: b"narf-ap3".to_vec(),
            bssid: None,
            frequency_mhz: None,
            cred: Credential::Sae(Zeroizing::new(b"correct horse battery".to_vec())),
            ie: Vec::new(),
            owner: None,
            mlo: false,
        },
    ));
    if !INTEROP_EVENTS.lock().iter().any(|(ns, group, msg)| {
        *ns == 0
            && *group == 19
            && msg.get(16) == Some(&46)
            && find_attr(&msg[20..], 72) == Some(&0u16.to_ne_bytes()[..]) // STATUS_CODE = success
            && find_attr(&msg[20..], 6) == Some(&INTEROP_SAE_BSSID[..]) // WPA3 BSSID
    }) {
        return TestResult::Fail("WPA3-SAE connect did not emit a success event with the BSSID");
    }

    TestResult::Pass
}
kernel_test_in!("wireless/nl80211", smoke_nl80211_wpa3_sae_connect);

// A CONNECT targeting a different BSS of the current ESS must route through
// roam() and surface an NL80211_CMD_ROAM (47) event, not CONNECT (46).
const ROAM_NAME: &str = "wlan-roam";
const ROAM_NEW_BSSID: [u8; 6] = [2, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb];
struct RoamStub {
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    /// `roam_mlo` calls (CONNECT with MLO_SUPPORT on an MLO wiphy).
    mlo_roams: core::sync::atomic::AtomicUsize,
}
impl Interface for RoamStub {
    fn name(&self) -> &str {
        ROAM_NAME
    }
    fn mac(&self) -> [u8; 6] {
        [2, 0, 0, 0, 0, 2]
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        true
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx
    }
}
#[async_trait::async_trait]
impl crate::WirelessNetIface for RoamStub {
    fn max_scan_ssids(&self) -> u8 {
        16
    }

    fn get_wireless_info(&self) -> crate::WirelessIfaceInfo {
        crate::WirelessIfaceInfo {
            base_name: ROAM_NAME.into(),
            base_mac: self.mac(),
            bands: Vec::new(),
            modes: crate::iface::WirelessModes::STATION,
            hw_caps: crate::iface::HwCaps {
                ht_supported: false,
                vht_supported: false,
                he_supported: false,
                eht_supported: false,
            },
        }
    }
    // Already associated to another BSS of this ESS.
    fn connected_bssid(&self) -> Option<[u8; 6]> {
        Some([2, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa])
    }
    async fn scan(
        &self,
        _: crate::ScanRequest,
    ) -> Result<Vec<crate::BssInfo>, crate::WirelessError> {
        Ok(alloc::vec![crate::BssInfo {
            bssid: ROAM_NEW_BSSID,
            ssid: b"roam-net".to_vec(),
            frequency_mhz: 5180,
            channel: 36,
            rssi: -40,
            security: crate::scan::BssSecurity::Open,
        }])
    }
    // associate() must NOT be used for a roam; fail loudly if it is.
    async fn associate(&self, _: crate::AssociateRequest) -> Result<(), crate::WirelessError> {
        Err(crate::WirelessError::HardwareError)
    }
    fn supports_roam(&self) -> bool {
        true
    }
    async fn roam(&self, _: crate::AssociateRequest) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    fn supports_mlo(&self) -> bool {
        true
    }
    async fn roam_mlo(&self, _: crate::AssociateRequest) -> Result<(), crate::WirelessError> {
        self.mlo_roams
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        Ok(())
    }
    async fn disassociate(&self) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    async fn set_config(&self, _: crate::WirelessConfig) -> Result<(), crate::WirelessError> {
        Err(crate::WirelessError::NotSupported)
    }
}

// ── Userspace-SME management path ─────────────────────────────────
//
// A wpa_supplicant driving its own SME (no CONNECT/SAE offload) uses the
// low-level MLME: REGISTER_FRAME to receive management frames, AUTHENTICATE
// and ASSOCIATE to perform the exchange, FRAME to transmit action frames
// (answered with a cookie + an NL80211_CMD_FRAME_TX_STATUS), and
// DEAUTHENTICATE/DISASSOCIATE/EXTERNAL_AUTH. Command/attribute ids and errnos
// are validated against /usr/src/linux include/uapi/linux/nl80211.h.

const SME_NAME: &str = "wlan-sme";
const SME_MAC: [u8; 6] = [2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
const SME_PEER: [u8; 6] = [2, 0x01, 0x02, 0x03, 0x04, 0x05];
// Distinguishable management frames the stub "exchanges", so each event can be
// matched to its operation. First octet is the 802.11 frame-control type/subtype.
const SME_AUTH_RESP: &[u8] = &[0xb0, 0x00, 0xa0, 0x01];
const SME_ASSOC_RESP: &[u8] = &[0x10, 0x00, 0xa0, 0x02];
const SME_DEAUTH: &[u8] = &[0xc0, 0x00, 0xa0, 0x03];
const SME_DISASSOC: &[u8] = &[0xa0, 0x00, 0xa0, 0x04];

struct SmeStub {
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    registered: core::sync::atomic::AtomicU32,
    external_status: core::sync::atomic::AtomicU32,
    assoc_comeback: core::sync::atomic::AtomicBool,
}
impl Interface for SmeStub {
    fn name(&self) -> &str {
        SME_NAME
    }
    fn mac(&self) -> [u8; 6] {
        SME_MAC
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        false
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx
    }
}
#[async_trait::async_trait]
impl crate::WirelessNetIface for SmeStub {
    fn max_scan_ssids(&self) -> u8 {
        16
    }

    fn supports_userspace_mlme(&self) -> bool {
        true
    }
    fn get_wireless_info(&self) -> crate::WirelessIfaceInfo {
        crate::WirelessIfaceInfo {
            base_name: SME_NAME.into(),
            base_mac: SME_MAC,
            bands: Vec::new(),
            modes: crate::iface::WirelessModes::STATION,
            hw_caps: crate::iface::HwCaps {
                ht_supported: false,
                vht_supported: false,
                he_supported: false,
                eht_supported: false,
            },
        }
    }
    async fn scan(
        &self,
        _: crate::ScanRequest,
    ) -> Result<Vec<crate::BssInfo>, crate::WirelessError> {
        Ok(Vec::new())
    }
    async fn associate(&self, _: crate::AssociateRequest) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    async fn disassociate(&self) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    async fn set_config(&self, _: crate::WirelessConfig) -> Result<(), crate::WirelessError> {
        Err(crate::WirelessError::NotSupported)
    }
    async fn mlme_authenticate(
        &self,
        req: crate::MlmeAuthRequest,
    ) -> Result<Vec<u8>, crate::WirelessError> {
        if req.peer != SME_PEER {
            return Err(crate::WirelessError::InvalidArgs);
        }
        Ok(SME_AUTH_RESP.to_vec())
    }
    async fn mlme_associate(
        &self,
        _: crate::MlmeAssocRequest,
    ) -> Result<Vec<u8>, crate::WirelessError> {
        if self
            .assoc_comeback
            .load(core::sync::atomic::Ordering::SeqCst)
        {
            return Ok(sme_assoc_comeback());
        }
        Ok(SME_ASSOC_RESP.to_vec())
    }
    async fn mlme_deauthenticate(
        &self,
        _: [u8; 6],
        _: u16,
    ) -> Result<Vec<u8>, crate::WirelessError> {
        Ok(SME_DEAUTH.to_vec())
    }
    async fn mlme_disassociate(&self, _: [u8; 6], _: u16) -> Result<Vec<u8>, crate::WirelessError> {
        Ok(SME_DISASSOC.to_vec())
    }
    fn register_mgmt_frame(
        &self,
        frame_type: u16,
        _match_prefix: &[u8],
    ) -> Result<(), crate::WirelessError> {
        self.registered
            .store(frame_type as u32, core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    async fn mgmt_tx(
        &self,
        _cookie: u64,
        _req: crate::MgmtTxRequest,
    ) -> Result<bool, crate::WirelessError> {
        Ok(true)
    }
    async fn external_auth_status(
        &self,
        _bssid: [u8; 6],
        status: u16,
    ) -> Result<(), crate::WirelessError> {
        self.external_status
            .store(status as u32, core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// Status 30 Association Response with Timeout Interval / Association
/// Comeback (100 TUs).  The test needs a full fixed response header because
/// the nl80211 path deliberately rejects truncated management frames.
fn sme_assoc_comeback() -> Vec<u8> {
    let mut frame = alloc::vec![0; 30];
    frame[0] = 0x10; // Association Response
    frame[26..28].copy_from_slice(&30u16.to_le_bytes());
    frame.extend_from_slice(&[56, 5, 3, 100, 0, 0, 0]);
    frame
}

fn smoke_nl80211_userspace_sme_mlme() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_net::netlink_generic::install_event_sink;
    super::register();
    let _restore = SinkRestore(install_event_sink(interop_sink));
    let stub = TcbArc::new(SmeStub {
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
        registered: core::sync::atomic::AtomicU32::new(0),
        external_status: core::sync::atomic::AtomicU32::new(0xffff),
        assoc_comeback: core::sync::atomic::AtomicBool::new(false),
    });
    let iface: TcbArc<dyn crate::WirelessNetIface> = stub.clone();
    narf_net::iface::register(SME_NAME, SME_MAC, |_, _| Ok(()));
    crate::registry::register(iface.clone());
    let ifindex = match narf_net::netlink_route::ifindex_for_name(SME_NAME) {
        Some(index) => index,
        None => return TestResult::Fail("sme iface has no ifindex"),
    };
    let admin = match narf_net::kernel_admin(SME_NAME) {
        Some(admin) => admin,
        None => return TestResult::Fail("no kernel admin for sme iface"),
    };
    let ctx = RequestContext {
        net_ns_id: 0,
        admin: Some(&admin),
        ..RequestContext::default()
    };

    // GET_WIPHY advertises the userspace-SME commands wpa_supplicant keys off.
    let wiphy = crate::registry::list()
        .iter()
        .position(|i| i.name() == SME_NAME)
        .unwrap_or(0) as u32;
    let attrs = wiphy_attrs(wiphy, &iface.get_wireless_info(), Some(iface.as_ref()));
    let commands = match find_attr(&attrs, NL80211_ATTR_SUPPORTED_COMMANDS | NLA_F_NESTED) {
        Some(commands) => nested_u32s(commands),
        None => return TestResult::Fail("GET_WIPHY lacks SUPPORTED_COMMANDS"),
    };
    for needed in [37u32, 38, 39, 40, 58, 59, 127] {
        if !commands.contains(&needed) {
            return TestResult::Fail("SME iface did not advertise an MLME command");
        }
    }

    // AUTHENTICATE (nl80211_authenticate order): a down netdev -ENETDOWN
    // (NEED_NETDEV_UP); MAC / AUTH_TYPE / SSID / WIPHY_FREQ each -EINVAL;
    // a BSS not in the scan results -ENOENT; FILS (no FILS_STA) and
    // AUTH_TYPE past NL80211_AUTHTYPE_MAX -EINVAL; SAE without AUTH_DATA,
    // or AUTH_DATA without SAE, -EINVAL; LOCAL_STATE_CHANGE a no-op.
    let auth = |kind: u32, extra: &[(u16, &[u8])]| {
        let mut a = Vec::new();
        push_attr(&mut a, 3, &ifindex.to_ne_bytes());
        push_attr(&mut a, 6, &SME_PEER);
        push_attr(&mut a, 38, &2437u32.to_ne_bytes());
        push_attr(&mut a, 52, b"sme-net");
        push_attr(&mut a, 53, &kind.to_ne_bytes());
        for (k, v) in extra {
            push_attr(&mut a, *k, v);
        }
        a
    };
    if !matches!(handle(AUTHENTICATE, &auth(0, &[]), false, ctx), Err(100)) {
        return TestResult::Fail("AUTHENTICATE on a down netdev not ENETDOWN");
    }
    narf_net::iface::set_link_state(SME_NAME, true);
    for missing in [6u16, 53, 52, 38] {
        let mut a = Vec::new();
        for (k, v) in attributes(&auth(0, &[])).unwrap() {
            if k != missing {
                push_attr(&mut a, k, v);
            }
        }
        if !matches!(handle(AUTHENTICATE, &a, false, ctx), Err(EINVAL)) {
            return TestResult::Fail("AUTHENTICATE without a mandatory attribute not EINVAL");
        }
    }
    if !matches!(handle(AUTHENTICATE, &auth(0, &[]), false, ctx), Err(ENOENT)) {
        return TestResult::Fail("AUTHENTICATE to an unscanned BSS not ENOENT");
    }
    CACHE.lock().retain(|c| c.name != SME_NAME);
    CACHE.lock().push(Cache {
        name: SME_NAME.into(),
        ifindex,
        namespace: 0,
        busy: false,
        results: alloc::vec![(
            crate::BssInfo {
                bssid: SME_PEER,
                ssid: b"sme-net".to_vec(),
                frequency_mhz: 2437,
                channel: 6,
                rssi: -40,
                security: crate::scan::BssSecurity::Wpa3,
            },
            Vec::new(),
        )],
        seen: Vec::new(),
        generation: 0,
    });
    if handle(AUTHENTICATE, &auth(0, &[]), false, ctx).is_err() {
        return TestResult::Fail("valid AUTHENTICATE rejected");
    }
    let sae_data: &[u8] = &[1, 0, 0, 0, 19, 0];
    if handle(AUTHENTICATE, &auth(4, &[(156, sae_data)]), false, ctx).is_err() {
        return TestResult::Fail("SAE AUTHENTICATE with AUTH_DATA rejected");
    }
    if !matches!(handle(AUTHENTICATE, &auth(4, &[]), false, ctx), Err(EINVAL))
        || !matches!(
            handle(AUTHENTICATE, &auth(0, &[(156, sae_data)]), false, ctx),
            Err(EINVAL)
        )
        || !matches!(
            handle(AUTHENTICATE, &auth(4, &[(156, &[1, 0])]), false, ctx),
            Err(34)
        )
        || !matches!(handle(AUTHENTICATE, &auth(5, &[]), false, ctx), Err(EINVAL))
        || !matches!(handle(AUTHENTICATE, &auth(9, &[]), false, ctx), Err(EINVAL))
    {
        return TestResult::Fail("AUTHENTICATE AUTH_TYPE / AUTH_DATA errnos");
    }
    if handle(AUTHENTICATE, &auth(0, &[(95, &[])]), false, ctx).map(|r| r.is_empty()) != Ok(true) {
        return TestResult::Fail("LOCAL_STATE_CHANGE AUTHENTICATE not a no-op");
    }
    let mut mcast = auth(0, &[]);
    mcast.clear();
    push_attr(&mut mcast, 3, &ifindex.to_ne_bytes());
    push_attr(&mut mcast, 6, &SME_MAC);
    push_attr(&mut mcast, 38, &2437u32.to_ne_bytes());
    push_attr(&mut mcast, 52, b"sme-net");
    push_attr(&mut mcast, 53, &0u32.to_ne_bytes());
    if !matches!(handle(AUTHENTICATE, &mcast, false, ctx), Err(ENOENT)) {
        return TestResult::Fail("AUTHENTICATE to an unknown BSS not ENOENT");
    }
    // ASSOCIATE / DEAUTHENTICATE / DISASSOCIATE argument errnos.
    let mut assoc = Vec::new();
    push_attr(&mut assoc, 3, &ifindex.to_ne_bytes());
    push_attr(&mut assoc, 6, &SME_PEER);
    push_attr(&mut assoc, 38, &2437u32.to_ne_bytes());
    let mut no_ssid = assoc.clone();
    push_attr(&mut assoc, 52, b"sme-net");
    let mut optional = assoc.clone();
    push_attr(&mut optional, 66, &2u32.to_ne_bytes());
    let mut no_freq = Vec::new();
    push_attr(&mut no_freq, 3, &ifindex.to_ne_bytes());
    push_attr(&mut no_freq, 6, &SME_PEER);
    push_attr(&mut no_freq, 52, b"sme-net");
    push_attr(&mut no_ssid, 66, &1u32.to_ne_bytes());
    let mut over = assoc.clone();
    push_attr(&mut over, 264, &[]);
    if !matches!(handle(ASSOCIATE, &no_ssid, false, ctx), Err(EINVAL))
        || !matches!(handle(ASSOCIATE, &optional, false, ctx), Err(EINVAL))
        || !matches!(handle(ASSOCIATE, &no_freq, false, ctx), Err(EINVAL))
        || !matches!(handle(ASSOCIATE, &over, false, ctx), Err(EINVAL))
    {
        return TestResult::Fail("ASSOCIATE argument errnos");
    }
    let mut owned = over.clone();
    push_attr(&mut owned, 204, &[]);
    if !matches!(handle(ASSOCIATE, &owned, false, ctx), Err(EOPNOTSUPP)) {
        return TestResult::Fail("CONTROL_PORT_OVER_NL80211 without the feature not EOPNOTSUPP");
    }
    if handle(ASSOCIATE, &assoc, false, ctx).is_err() {
        return TestResult::Fail("valid ASSOCIATE rejected");
    }
    let mut deauth = Vec::new();
    push_attr(&mut deauth, 3, &ifindex.to_ne_bytes());
    push_attr(&mut deauth, 6, &SME_PEER);
    let mut zero = deauth.clone();
    push_attr(&mut zero, 54, &0u16.to_ne_bytes());
    if !matches!(handle(DEAUTHENTICATE, &deauth, false, ctx), Err(EINVAL))
        || !matches!(handle(DEAUTHENTICATE, &zero, false, ctx), Err(EINVAL))
    {
        return TestResult::Fail("DEAUTHENTICATE without / with reason 0 not EINVAL");
    }
    let mut reason = deauth.clone();
    push_attr(&mut reason, 54, &3u16.to_ne_bytes());
    if handle(DEAUTHENTICATE, &reason, false, ctx).is_err() {
        return TestResult::Fail("valid DEAUTHENTICATE rejected");
    }
    // cfg80211_mlme_disassoc: not connected to that BSS -ENOTCONN.
    if !matches!(handle(DISASSOCIATE, &reason, false, ctx), Err(107)) {
        return TestResult::Fail("DISASSOCIATE while not connected not ENOTCONN");
    }

    // A driver that does not run its SME in userspace rejects the MLME path.
    let plain: TcbArc<dyn crate::WirelessNetIface> = TcbArc::new(InterfaceStub {
        name: "wlan-nosme",
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
    });
    narf_net::iface::register("wlan-nosme", plain.mac(), |_, _| Ok(()));
    crate::registry::register(plain.clone());
    if let (Some(plain_index), Some(plain_admin)) = (
        narf_net::netlink_route::ifindex_for_name("wlan-nosme"),
        narf_net::kernel_admin("wlan-nosme"),
    ) {
        let pctx = RequestContext {
            net_ns_id: 0,
            admin: Some(&plain_admin),
            ..RequestContext::default()
        };
        let mut a = Vec::new();
        push_attr(&mut a, 3, &plain_index.to_ne_bytes());
        push_attr(&mut a, 6, &SME_PEER);
        push_attr(&mut a, 38, &2437u32.to_ne_bytes());
        push_attr(&mut a, 52, b"sme-net");
        push_attr(&mut a, 53, &0u32.to_ne_bytes());
        narf_net::iface::set_link_state("wlan-nosme", true);
        if !matches!(handle(AUTHENTICATE, &a, false, pctx), Err(EOPNOTSUPP)) {
            return TestResult::Fail("non-SME driver AUTHENTICATE not EOPNOTSUPP");
        }
    }

    // REGISTER_FRAME records a management subtype; a non-mgmt type is EINVAL.
    let mut reg = Vec::new();
    push_attr(&mut reg, 3, &ifindex.to_ne_bytes());
    push_attr(&mut reg, 91, &[]); // NL80211_ATTR_FRAME_MATCH (empty = all)
    push_attr(&mut reg, 101, &0x00b0u16.to_ne_bytes()); // mgmt/auth frame type
    if handle(REGISTER_FRAME, &reg, false, ctx).is_err()
        || stub.registered.load(Ordering::SeqCst) != 0xb0
    {
        return TestResult::Fail("REGISTER_FRAME did not record the mgmt subtype");
    }
    let mut reg_data = Vec::new();
    push_attr(&mut reg_data, 3, &ifindex.to_ne_bytes());
    push_attr(&mut reg_data, 101, &0x0008u16.to_ne_bytes()); // data frame type
    if !matches!(handle(REGISTER_FRAME, &reg_data, false, ctx), Err(EINVAL)) {
        return TestResult::Fail("REGISTER_FRAME of a non-mgmt type not EINVAL");
    }

    // FRAME returns a cookie synchronously; a sub-header frame is EINVAL.
    let mgmt = alloc::vec![0xd0u8; 28]; // action frame, full MAC header
    let mut frame = Vec::new();
    push_attr(&mut frame, 3, &ifindex.to_ne_bytes());
    push_attr(&mut frame, 51, &mgmt);
    match handle(FRAME, &frame, false, ctx) {
        Ok(replies)
            if replies.len() == 1
                && replies[0].command == FRAME
                && find_attr(&replies[0].attrs, 88).is_some_and(|c| c.len() == 8) => {}
        _ => return TestResult::Fail("FRAME did not return a cookie reply"),
    }
    let mut short = Vec::new();
    push_attr(&mut short, 3, &ifindex.to_ne_bytes());
    push_attr(&mut short, 51, &[0xd0u8; 10]);
    if !matches!(handle(FRAME, &short, false, ctx), Err(EINVAL)) {
        return TestResult::Fail("sub-header FRAME not EINVAL");
    }

    // EXTERNAL_AUTH forwards the status code to the driver.
    let mut ext = Vec::new();
    push_attr(&mut ext, 3, &ifindex.to_ne_bytes());
    push_attr(&mut ext, 6, &SME_PEER);
    push_attr(&mut ext, 72, &0u16.to_ne_bytes()); // STATUS_CODE = success
    if handle(EXTERNAL_AUTH, &ext, false, ctx).is_err() {
        return TestResult::Fail("valid EXTERNAL_AUTH rejected");
    }

    // The async frame exchanges surface as `mlme`-group (19) events carrying
    // NL80211_ATTR_FRAME (51); FRAME_TX_STATUS carries the cookie + ACK flag.
    let event_has = |cmd: u8, frame: &[u8]| {
        INTEROP_EVENTS.lock().iter().any(|(ns, group, msg)| {
            *ns == 0
                && *group == 19
                && msg.get(16) == Some(&cmd)
                && find_attr(&msg[20..], 51) == Some(frame)
        })
    };

    INTEROP_EVENTS.lock().clear();
    narf_scheduler::block_on_spin(run_mlme(
        iface.clone(),
        0,
        ifindex,
        MlmeExec::Authenticate(crate::MlmeAuthRequest {
            peer: SME_PEER,
            ssid: b"sme-net".to_vec(),
            frequency_mhz: 0,
            auth_type: 0,
            auth_data: Vec::new(),
            ie: Vec::new(),
        }),
    ));
    if !event_has(AUTHENTICATE, SME_AUTH_RESP) {
        return TestResult::Fail("AUTHENTICATE event missing the response frame");
    }

    INTEROP_EVENTS.lock().clear();
    narf_scheduler::block_on_spin(run_mlme(
        iface.clone(),
        0,
        ifindex,
        MlmeExec::Associate(crate::MlmeAssocRequest {
            peer: SME_PEER,
            ssid: b"sme-net".to_vec(),
            frequency_mhz: 0,
            ie: Vec::new(),
            prev_bssid: None,
            use_mfp: true,
            control_port: crate::ControlPort::default(),
            privacy: true,
        }),
    ));
    if !event_has(ASSOCIATE, SME_ASSOC_RESP) {
        return TestResult::Fail("ASSOCIATE event missing the response frame");
    }

    // A temporary association rejection reports the standardized deferred
    // retry event, not a failed CONNECT result or an ownership teardown.
    stub.assoc_comeback.store(true, Ordering::SeqCst);
    INTEROP_EVENTS.lock().clear();
    narf_scheduler::block_on_spin(run_mlme(
        iface.clone(),
        0,
        ifindex,
        MlmeExec::Associate(crate::MlmeAssocRequest {
            peer: SME_PEER,
            ssid: b"sme-net".to_vec(),
            frequency_mhz: 0,
            ie: Vec::new(),
            prev_bssid: None,
            use_mfp: true,
            control_port: crate::ControlPort::default(),
            privacy: true,
        }),
    ));
    let comeback = INTEROP_EVENTS.lock().iter().any(|(ns, group, msg)| {
        *ns == 0
            && *group == 19
            && msg.get(16) == Some(&ASSOC_COMEBACK)
            && find_attr(&msg[20..], 6) == Some(&SME_PEER[..])
            && find_attr(&msg[20..], ATTR_TIMEOUT) == Some(&100u32.to_ne_bytes()[..])
    });
    let connect_result = INTEROP_EVENTS
        .lock()
        .iter()
        .any(|(ns, group, msg)| *ns == 0 && *group == 19 && msg.get(16) == Some(&CONNECT));
    stub.assoc_comeback.store(false, Ordering::SeqCst);
    if !comeback || connect_result {
        return TestResult::Fail("ASSOC_COMEBACK event / CONNECT suppression incorrect");
    }

    INTEROP_EVENTS.lock().clear();
    narf_scheduler::block_on_spin(run_mlme(
        iface.clone(),
        0,
        ifindex,
        MlmeExec::Deauthenticate {
            peer: SME_PEER,
            reason: 3,
        },
    ));
    if !event_has(DEAUTHENTICATE, SME_DEAUTH) {
        return TestResult::Fail("DEAUTHENTICATE event missing the frame");
    }

    INTEROP_EVENTS.lock().clear();
    narf_scheduler::block_on_spin(run_mlme(
        iface.clone(),
        0,
        ifindex,
        MlmeExec::Disassociate {
            peer: SME_PEER,
            reason: 8,
        },
    ));
    if !event_has(DISASSOCIATE, SME_DISASSOC) {
        return TestResult::Fail("DISASSOCIATE event missing the frame");
    }

    INTEROP_EVENTS.lock().clear();
    narf_scheduler::block_on_spin(run_mlme(
        iface.clone(),
        0,
        ifindex,
        MlmeExec::MgmtTx {
            cookie: 0x1234,
            request: crate::MgmtTxRequest {
                frequency_mhz: 0,
                frame: mgmt.clone(),
                offchannel_ok: false,
                duration: 0,
                no_cck: false,
            },
        },
    ));
    let tx_status_ok = INTEROP_EVENTS.lock().iter().any(|(ns, group, msg)| {
        *ns == 0
            && *group == 19
            && msg.get(16) == Some(&FRAME_TX_STATUS)
            && find_attr(&msg[20..], 88) == Some(&0x1234u64.to_ne_bytes()[..]) // COOKIE
            && find_attr(&msg[20..], 92) == Some(&[][..]) // ACK flag
            && find_attr(&msg[20..], 51) == Some(&mgmt[..]) // the TX'd frame
    });
    if !tx_status_ok {
        return TestResult::Fail("FRAME_TX_STATUS missing cookie/ACK/frame");
    }

    narf_scheduler::block_on_spin(run_mlme(
        iface.clone(),
        0,
        ifindex,
        MlmeExec::ExternalAuth {
            bssid: SME_PEER,
            status: 0,
        },
    ));
    if stub.external_status.load(Ordering::SeqCst) != 0 {
        return TestResult::Fail("EXTERNAL_AUTH status not forwarded to the driver");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/nl80211", smoke_nl80211_userspace_sme_mlme);

// ── Access-Point mode ─────────────────────────────────────────────
//
// hostapd brings up an AP with START_AP (beacon template + channel), manages
// the station table with NEW_STATION/DEL_STATION, and tears down with STOP_AP.
// Command/attribute ids and errnos are validated against /usr/src/linux
// include/uapi/linux/nl80211.h; the AP interface reports iftype AP(3).

const AP_NAME: &str = "wlan-ap";
const AP_MAC: [u8; 6] = [2, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e];
const AP_STA: [u8; 6] = [2, 0x51, 0x52, 0x53, 0x54, 0x55];

struct ApStub {
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    started: core::sync::atomic::AtomicBool,
    stopped: core::sync::atomic::AtomicBool,
    channel: core::sync::atomic::AtomicU32,
    sta_added: core::sync::atomic::AtomicU32,
    sta_deleted: core::sync::atomic::AtomicU32,
}
impl Interface for ApStub {
    fn name(&self) -> &str {
        AP_NAME
    }
    fn mac(&self) -> [u8; 6] {
        AP_MAC
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        true
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx
    }
}
#[async_trait::async_trait]
impl crate::WirelessNetIface for ApStub {
    fn max_scan_ssids(&self) -> u8 {
        16
    }

    fn supports_ap(&self) -> bool {
        true
    }
    fn current_iftype(&self) -> u32 {
        3 // NL80211_IFTYPE_AP
    }
    fn get_wireless_info(&self) -> crate::WirelessIfaceInfo {
        crate::WirelessIfaceInfo {
            base_name: AP_NAME.into(),
            base_mac: AP_MAC,
            bands: Vec::new(),
            modes: crate::iface::WirelessModes::STATION | crate::iface::WirelessModes::AP,
            hw_caps: crate::iface::HwCaps {
                ht_supported: true,
                vht_supported: false,
                he_supported: false,
                eht_supported: false,
            },
        }
    }
    async fn scan(
        &self,
        _: crate::ScanRequest,
    ) -> Result<Vec<crate::BssInfo>, crate::WirelessError> {
        Ok(Vec::new())
    }
    async fn associate(&self, _: crate::AssociateRequest) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    async fn disassociate(&self) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    async fn set_config(&self, _: crate::WirelessConfig) -> Result<(), crate::WirelessError> {
        Err(crate::WirelessError::NotSupported)
    }
    fn start_ap(&self, cfg: crate::ApConfig) -> Result<(), crate::WirelessError> {
        self.channel
            .store(cfg.frequency_mhz, core::sync::atomic::Ordering::SeqCst);
        self.started
            .store(true, core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn stop_ap(&self) -> Result<(), crate::WirelessError> {
        self.stopped
            .store(true, core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn set_beacon(
        &self,
        _: Option<Vec<u8>>,
        _: Option<Vec<u8>>,
        _: Option<Vec<u8>>,
    ) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    fn add_station(&self, _: crate::StationConfig) -> Result<(), crate::WirelessError> {
        self.sta_added
            .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    fn set_station(&self, _: crate::StationConfig) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    fn del_station(&self, _: Option<[u8; 6]>, _: u16) -> Result<(), crate::WirelessError> {
        self.sta_deleted
            .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

fn smoke_nl80211_ap_mode() -> TestResult {
    use core::sync::atomic::Ordering;
    super::register();
    let stub = TcbArc::new(ApStub {
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
        started: core::sync::atomic::AtomicBool::new(false),
        stopped: core::sync::atomic::AtomicBool::new(false),
        channel: core::sync::atomic::AtomicU32::new(0),
        sta_added: core::sync::atomic::AtomicU32::new(0),
        sta_deleted: core::sync::atomic::AtomicU32::new(0),
    });
    let iface: TcbArc<dyn crate::WirelessNetIface> = stub.clone();
    narf_net::iface::register(AP_NAME, AP_MAC, |_, _| Ok(()));
    crate::registry::register(iface.clone());
    let ifindex = match narf_net::netlink_route::ifindex_for_name(AP_NAME) {
        Some(index) => index,
        None => return TestResult::Fail("ap iface has no ifindex"),
    };
    let admin = match narf_net::kernel_admin(AP_NAME) {
        Some(admin) => admin,
        None => return TestResult::Fail("no kernel admin for ap iface"),
    };
    let ctx = RequestContext {
        net_ns_id: 0,
        admin: Some(&admin),
        ..RequestContext::default()
    };

    // GET_WIPHY advertises AP iftype and the AP commands; GET_INTERFACE reports
    // iftype AP(3).
    let info = iface.get_wireless_info();
    let wattrs = wiphy_attrs(0, &info, Some(iface.as_ref()));
    let iftypes = find_attr(&wattrs, NL80211_ATTR_SUPPORTED_IFTYPES | NLA_F_NESTED);
    if iftypes
        .and_then(|t| find_attr(t, NL80211_IFTYPE_AP as u16))
        .is_none()
    {
        return TestResult::Fail("wiphy does not advertise AP iftype");
    }
    let commands = match find_attr(&wattrs, NL80211_ATTR_SUPPORTED_COMMANDS | NLA_F_NESTED) {
        Some(commands) => nested_u32s(commands),
        None => return TestResult::Fail("GET_WIPHY lacks SUPPORTED_COMMANDS"),
    };
    for needed in [14u32, 15, 16, 18, 19, 20] {
        if !commands.contains(&needed) {
            return TestResult::Fail("AP iface did not advertise an AP command");
        }
    }
    let iattrs = interface_attrs(0, iface.as_ref(), iface.current_iftype());
    if find_attr(&iattrs, NL80211_ATTR_IFTYPE) != Some(&3u32.to_ne_bytes()[..]) {
        return TestResult::Fail("GET_INTERFACE did not report iftype AP");
    }

    // START_AP: a complete request starts beaconing on 2412 MHz. Keeping the
    // frequency (rather than a channel number) is necessary for 6 GHz.
    let beacon_head = alloc::vec![0x80u8; 36];
    let mut start = Vec::new();
    push_attr(&mut start, 3, &ifindex.to_ne_bytes());
    push_attr(&mut start, 52, b"narf-ap"); // SSID
    push_attr(&mut start, 14, &beacon_head); // BEACON_HEAD
    push_attr(&mut start, 12, &100u32.to_ne_bytes()); // BEACON_INTERVAL
    push_attr(&mut start, 13, &2u32.to_ne_bytes()); // DTIM_PERIOD
    push_attr(&mut start, 38, &2412u32.to_ne_bytes()); // WIPHY_FREQ
    if handle(START_AP, &start, false, ctx).is_err()
        || !stub.started.load(Ordering::SeqCst)
        || stub.channel.load(Ordering::SeqCst) != 2412
    {
        return TestResult::Fail("valid START_AP did not retain the AP frequency");
    }
    // Missing beacon head, zero interval, and missing channel are each EINVAL.
    let mut no_head = Vec::new();
    push_attr(&mut no_head, 3, &ifindex.to_ne_bytes());
    push_attr(&mut no_head, 52, b"narf-ap");
    push_attr(&mut no_head, 12, &100u32.to_ne_bytes());
    push_attr(&mut no_head, 38, &2412u32.to_ne_bytes());
    if !matches!(handle(START_AP, &no_head, false, ctx), Err(EINVAL)) {
        return TestResult::Fail("START_AP without a beacon head not EINVAL");
    }
    let mut no_chan = Vec::new();
    push_attr(&mut no_chan, 3, &ifindex.to_ne_bytes());
    push_attr(&mut no_chan, 52, b"narf-ap");
    push_attr(&mut no_chan, 14, &beacon_head);
    push_attr(&mut no_chan, 12, &100u32.to_ne_bytes());
    if !matches!(handle(START_AP, &no_chan, false, ctx), Err(EINVAL)) {
        return TestResult::Fail("START_AP without a channel not EINVAL");
    }

    // NEW_STATION: a valid AID adds a station; AID 0 is EINVAL.
    let mut sta = Vec::new();
    push_attr(&mut sta, 3, &ifindex.to_ne_bytes());
    push_attr(&mut sta, 6, &AP_STA);
    push_attr(&mut sta, 16, &1u16.to_ne_bytes()); // STA_AID
    push_attr(&mut sta, 18, &5u16.to_ne_bytes()); // STA_LISTEN_INTERVAL
    push_attr(&mut sta, 19, &[0x82, 0x84, 0x8b, 0x96]); // STA_SUPPORTED_RATES
    if handle(NEW_STATION, &sta, false, ctx).is_err() || stub.sta_added.load(Ordering::SeqCst) != 1
    {
        return TestResult::Fail("valid NEW_STATION did not add a station");
    }
    let mut sta_no_aid = Vec::new();
    push_attr(&mut sta_no_aid, 3, &ifindex.to_ne_bytes());
    push_attr(&mut sta_no_aid, 6, &AP_STA);
    if !matches!(handle(NEW_STATION, &sta_no_aid, false, ctx), Err(EINVAL)) {
        return TestResult::Fail("NEW_STATION without an AID not EINVAL");
    }

    // DEL_STATION removes the station; SET_BEACON needs a head/tail; STOP_AP
    // tears down.
    let mut del = Vec::new();
    push_attr(&mut del, 3, &ifindex.to_ne_bytes());
    push_attr(&mut del, 6, &AP_STA);
    push_attr(&mut del, 54, &2u16.to_ne_bytes()); // REASON_CODE
    if handle(DEL_STATION, &del, false, ctx).is_err()
        || stub.sta_deleted.load(Ordering::SeqCst) != 1
    {
        return TestResult::Fail("DEL_STATION did not remove the station");
    }
    let mut empty_beacon = Vec::new();
    push_attr(&mut empty_beacon, 3, &ifindex.to_ne_bytes());
    if !matches!(handle(SET_BEACON, &empty_beacon, false, ctx), Err(EINVAL)) {
        return TestResult::Fail("SET_BEACON with no head/tail not EINVAL");
    }
    let mut stop = Vec::new();
    push_attr(&mut stop, 3, &ifindex.to_ne_bytes());
    if handle(STOP_AP, &stop, false, ctx).is_err() || !stub.stopped.load(Ordering::SeqCst) {
        return TestResult::Fail("STOP_AP did not stop the AP");
    }

    // A non-AP driver rejects the AP path with EOPNOTSUPP.
    let plain: TcbArc<dyn crate::WirelessNetIface> = TcbArc::new(InterfaceStub {
        name: "wlan-noap",
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
    });
    narf_net::iface::register("wlan-noap", plain.mac(), |_, _| Ok(()));
    crate::registry::register(plain.clone());
    if let (Some(pidx), Some(padmin)) = (
        narf_net::netlink_route::ifindex_for_name("wlan-noap"),
        narf_net::kernel_admin("wlan-noap"),
    ) {
        let pctx = RequestContext {
            net_ns_id: 0,
            admin: Some(&padmin),
            ..RequestContext::default()
        };
        let mut a = Vec::new();
        push_attr(&mut a, 3, &pidx.to_ne_bytes());
        if !matches!(handle(STOP_AP, &a, false, pctx), Err(EOPNOTSUPP)) {
            return TestResult::Fail("non-AP driver STOP_AP not EOPNOTSUPP");
        }
    }
    TestResult::Pass
}
kernel_test_in!("wireless/nl80211", smoke_nl80211_ap_mode);

fn smoke_nl80211_connect_to_new_bss_roams() -> TestResult {
    roam_connect(false)
}

/// A roam CONNECT with MLO_SUPPORT on an MLO wiphy calls `roam_mlo`
/// (CONNECT_REQ_MLO_SUPPORT holds for roams too); without it, `roam`.
fn smoke_nl80211_connect_mlo_roam_uses_roam_mlo() -> TestResult {
    roam_connect(true)
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_connect_mlo_roam_uses_roam_mlo
);

fn roam_connect(mlo: bool) -> TestResult {
    use narf_net::netlink_generic::install_event_sink;
    super::register();
    let _restore = SinkRestore(install_event_sink(interop_sink));
    let stub = TcbArc::new(RoamStub {
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
        mlo_roams: core::sync::atomic::AtomicUsize::new(0),
    });
    let iface: TcbArc<dyn crate::WirelessNetIface> = stub.clone();
    narf_net::iface::register(ROAM_NAME, iface.mac(), |_, _| Ok(()));
    crate::registry::register(iface.clone());
    let ifindex = match narf_net::netlink_route::ifindex_for_name(ROAM_NAME) {
        Some(index) => index,
        None => return TestResult::Fail("roam iface has no ifindex"),
    };
    CACHE.lock().retain(|c| c.name != ROAM_NAME);
    CACHE.lock().push(Cache {
        name: ROAM_NAME.into(),
        ifindex,
        namespace: 0,
        busy: true,
        results: Vec::new(),
        seen: Vec::new(),
        generation: 0,
    });
    INTEROP_EVENTS.lock().clear();
    narf_scheduler::block_on_spin(execute(
        iface.clone(),
        narf_net::kernel_admin(ROAM_NAME).unwrap(),
        0,
        ifindex,
        Operation::Connect {
            ssid: b"roam-net".to_vec(),
            bssid: None,
            frequency_mhz: None,
            cred: Credential::Open,
            ie: Vec::new(),
            owner: None,
            mlo,
        },
    ));
    let roamed = INTEROP_EVENTS.lock().iter().any(|(ns, group, msg)| {
        *ns == 0
            && *group == 19
            && msg.get(16) == Some(&47) // NL80211_CMD_ROAM
            && find_attr(&msg[20..], 72) == Some(&0u16.to_ne_bytes()[..])
            && find_attr(&msg[20..], 6) == Some(&ROAM_NEW_BSSID[..])
    });
    CACHE.lock().retain(|c| c.name != ROAM_NAME);
    if !roamed {
        return TestResult::Fail("CONNECT to a new BSS did not emit a ROAM event");
    }
    let mlo_roams = stub.mlo_roams.load(core::sync::atomic::Ordering::Acquire);
    if mlo_roams != usize::from(mlo) {
        return TestResult::Fail("roam_mlo use differs from CONNECT's MLO_SUPPORT");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/nl80211", smoke_nl80211_connect_to_new_bss_roams);

const PASSIVE_NAME: &str = "wlan-passive";
const PASSIVE_MAC: [u8; 6] = [2, 0x70, 0x71, 0x72, 0x73, 0x74];
const PASSIVE_BSSID: [u8; 6] = [2, 0x80, 0x81, 0x82, 0x83, 0x84];

struct PassiveOnlyStub {
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    associated: core::sync::atomic::AtomicBool,
}
impl Interface for PassiveOnlyStub {
    fn name(&self) -> &str {
        PASSIVE_NAME
    }
    fn mac(&self) -> [u8; 6] {
        PASSIVE_MAC
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        self.associated.load(core::sync::atomic::Ordering::SeqCst)
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx
    }
}
#[async_trait::async_trait]
impl crate::WirelessNetIface for PassiveOnlyStub {
    fn get_wireless_info(&self) -> crate::WirelessIfaceInfo {
        crate::WirelessIfaceInfo {
            base_name: PASSIVE_NAME.into(),
            base_mac: PASSIVE_MAC,
            bands: alloc::vec![crate::iface::WirelessBand {
                freq_mhz: 2400,
                channels: alloc::vec![1, 6, 11],
            }],
            modes: crate::iface::WirelessModes::STATION,
            hw_caps: crate::iface::HwCaps {
                ht_supported: false,
                vht_supported: false,
                he_supported: false,
                eht_supported: false,
            },
        }
    }
    async fn scan(
        &self,
        req: crate::ScanRequest,
    ) -> Result<Vec<crate::BssInfo>, crate::WirelessError> {
        if req.active || !req.ssids.is_empty() {
            return Err(crate::WirelessError::NotSupported);
        }
        Ok(alloc::vec![crate::BssInfo {
            bssid: PASSIVE_BSSID,
            ssid: b"passive-ap".to_vec(),
            frequency_mhz: 2412,
            channel: 1,
            rssi: -48,
            security: crate::scan::BssSecurity::Open,
        }])
    }
    async fn associate(&self, req: crate::AssociateRequest) -> Result<(), crate::WirelessError> {
        if req.bssid != PASSIVE_BSSID || req.ssid != b"passive-ap" || req.frequency_mhz != 2412 {
            return Err(crate::WirelessError::InvalidArgs);
        }
        self.associated
            .store(true, core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    async fn disassociate(&self) -> Result<(), crate::WirelessError> {
        self.associated
            .store(false, core::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    async fn set_config(&self, _: crate::WirelessConfig) -> Result<(), crate::WirelessError> {
        Err(crate::WirelessError::NotSupported)
    }
}

fn smoke_nl80211_passive_only_wiphy_scan_limit_and_connect_discovery() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_net::netlink_generic::install_event_sink;
    super::register();
    let _restore = SinkRestore(install_event_sink(interop_sink));
    let stub = TcbArc::new(PassiveOnlyStub {
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
        associated: core::sync::atomic::AtomicBool::new(false),
    });
    let iface: TcbArc<dyn crate::WirelessNetIface> = stub.clone();
    narf_net::iface::register(PASSIVE_NAME, PASSIVE_MAC, |_, _| Ok(()));
    crate::registry::register(iface.clone());
    let ifindex = match narf_net::netlink_route::ifindex_for_name(PASSIVE_NAME) {
        Some(index) => index,
        None => return TestResult::Fail("passive iface has no ifindex"),
    };
    let wattrs = wiphy_attrs(0, &iface.get_wireless_info(), Some(iface.as_ref()));
    if find_attr(&wattrs, 43) != Some(&[0u8][..]) {
        return TestResult::Fail("passive-only wiphy advertised non-zero MAX_NUM_SCAN_SSIDS");
    }
    let mut ssids = Vec::new();
    push_attr(&mut ssids, 1, b"hidden");
    let mut active_scan = Vec::new();
    push_attr(&mut active_scan, 3, &ifindex.to_ne_bytes());
    push_attr(&mut active_scan, 45 | NLA_F_NESTED, &ssids);
    if parse_operation_caps(
        SCAN,
        &attributes(&active_scan).unwrap(),
        ConnectCaps::of(iface.as_ref()),
        0,
    )
    .is_ok()
    {
        return TestResult::Fail("passive-only wiphy accepted TRIGGER_SCAN SSIDs");
    }

    CACHE.lock().retain(|c| c.name != PASSIVE_NAME);
    CACHE.lock().push(Cache {
        name: PASSIVE_NAME.into(),
        ifindex,
        namespace: 0,
        busy: true,
        results: Vec::new(),
        seen: Vec::new(),
        generation: 0,
    });
    INTEROP_EVENTS.lock().clear();
    narf_scheduler::block_on_spin(execute(
        iface.clone(),
        narf_net::kernel_admin(PASSIVE_NAME).unwrap(),
        0,
        ifindex,
        Operation::Connect {
            ssid: b"passive-ap".to_vec(),
            bssid: None,
            frequency_mhz: Some(2412),
            cred: Credential::Open,
            ie: Vec::new(),
            owner: None,
            mlo: false,
        },
    ));
    let connected = INTEROP_EVENTS.lock().iter().any(|(ns, group, msg)| {
        *ns == 0
            && *group == 19
            && msg.get(16) == Some(&CONNECT)
            && find_attr(&msg[20..], 72) == Some(&0u16.to_ne_bytes()[..])
            && find_attr(&msg[20..], 6) == Some(&PASSIVE_BSSID[..])
    });
    CACHE.lock().retain(|c| c.name != PASSIVE_NAME);
    if !connected || !stub.associated.load(Ordering::SeqCst) {
        return TestResult::Fail("passive-only CONNECT cache miss did not use passive discovery");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_passive_only_wiphy_scan_limit_and_connect_discovery
);

/// A station connected to `HELD_BSS`, for the BSS-table tests.
struct HeldBssStub {
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}
const HELD_BSS: [u8; 6] = [2, 0x4b, 0, 0, 0, 1];
impl Interface for HeldBssStub {
    fn name(&self) -> &str {
        "nlwifi-held"
    }
    fn mac(&self) -> [u8; 6] {
        [2, 0, 0, 0, 0x4b, 2]
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        true
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx
    }
}
#[async_trait::async_trait]
impl crate::WirelessNetIface for HeldBssStub {
    fn get_wireless_info(&self) -> crate::WirelessIfaceInfo {
        crate::WirelessIfaceInfo {
            base_name: self.name().into(),
            base_mac: self.mac(),
            bands: Vec::new(),
            modes: crate::iface::WirelessModes::STATION,
            hw_caps: crate::iface::HwCaps {
                ht_supported: false,
                vht_supported: false,
                he_supported: false,
                eht_supported: false,
            },
        }
    }
    fn connected_bssid(&self) -> Option<[u8; 6]> {
        Some(HELD_BSS)
    }
    async fn scan(
        &self,
        _: crate::ScanRequest,
    ) -> Result<Vec<crate::BssInfo>, crate::WirelessError> {
        Ok(Vec::new())
    }
    async fn associate(&self, _: crate::AssociateRequest) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    async fn disassociate(&self) -> Result<(), crate::WirelessError> {
        Ok(())
    }
    async fn set_config(&self, _: crate::WirelessConfig) -> Result<(), crate::WirelessError> {
        Err(crate::WirelessError::NotSupported)
    }
}

/// cfg80211's BSS table across scans: a scan merges into the table
/// (`cfg80211_bss_update`) rather than replacing it, an entry not reported
/// for `IEEE80211_SCAN_RESULT_EXPIRE` (30 s) is aged out
/// (`cfg80211_bss_expire`, also at the start of `nl80211_dump_scan`), and
/// the connected BSS is held (`cfg80211_hold_bss`). A later scan that
/// misses the connected BSS still dumps it, as NL80211_BSS_STATUS_ASSOCIATED,
/// so wpa_supplicant keeps finding its current network.
fn smoke_nl80211_scan_table_holds_the_connected_bss() -> TestResult {
    let iface: TcbArc<dyn crate::WirelessNetIface> = TcbArc::new(HeldBssStub {
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
    });
    narf_net::iface::register(iface.name(), iface.mac(), |_, _| Ok(()));
    crate::registry::register(iface.clone());
    let _cleanup = CacheNetdev("nlwifi-held");
    let index = narf_net::netlink_route::ifindex_for_name(iface.name()).unwrap();
    let bss = |bssid: [u8; 6], frequency_mhz: u32| crate::BssInfo {
        bssid,
        ssid: b"held".to_vec(),
        frequency_mhz,
        channel: 0,
        rssi: -50,
        security: crate::scan::BssSecurity::Wpa2,
    };
    let other = [2, 0x4b, 0, 0, 0, 2];
    let later = [2, 0x4b, 0, 0, 0, 3];
    let start = narf_time::wall::monotonic_ns().saturating_sub(40_000_000_000);
    drop(begin_operation(iface.name(), 0, index).unwrap());
    {
        let mut caches = CACHE.lock();
        let Some(cache) = caches
            .iter_mut()
            .find(|c| c.matches(iface.name(), 0, index))
        else {
            return TestResult::Fail("no table for the netdev");
        };
        // The scan that found the AP the station then connected to.
        cache.merge(
            alloc::vec![
                (bss(HELD_BSS, 5805), Vec::new()),
                (bss(other, 5180), Vec::new())
            ],
            Some(HELD_BSS),
            start,
            true,
        );
        // A later scan that misses both, 31 s on: the unheld entry ages out.
        cache.merge(
            alloc::vec![(bss(later, 2437), Vec::new())],
            Some(HELD_BSS),
            start + 31_000_000_000,
            true,
        );
    }
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 3, &index.to_ne_bytes());
    let Ok(replies) = handle(GET_SCAN, &attrs, true, RequestContext::default()) else {
        return TestResult::Fail("GET_SCAN dump failed");
    };
    let mut dumped = Vec::new();
    for reply in &replies {
        let Some(nested) = find_attr(&reply.attrs, 47 | NLA_F_NESTED) else {
            return TestResult::Fail("dump entry without NL80211_ATTR_BSS");
        };
        let (Some(bssid), Some(seen)) = (find_attr(nested, 1), find_attr(nested, 10)) else {
            return TestResult::Fail("dump entry without BSSID or SEEN_MS_AGO");
        };
        let associated = find_attr(nested, 9) == Some(&1u32.to_ne_bytes()[..]);
        dumped.push((bssid.to_vec(), associated, seen.to_vec()));
    }
    if dumped.len() != 2
        || !dumped
            .iter()
            .any(|(bssid, associated, _)| bssid[..] == HELD_BSS && *associated)
        || !dumped
            .iter()
            .any(|(bssid, associated, _)| bssid[..] == later && !*associated)
        || dumped.iter().any(|(bssid, _, _)| bssid[..] == other)
    {
        return TestResult::Fail("table lost the connected BSS or kept an expired entry");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_scan_table_holds_the_connected_bss
);

/// `__cfg80211_disconnected` -> `nl80211_send_disconnected`: a driver's
/// own disconnect releases the connection owner (`conn_owner_nlportid = 0`)
/// and the DISCONNECT event leads with NL80211_ATTR_WIPHY, then IFINDEX,
/// REASON_CODE and DISCONNECTED_BY_AP, on the mlme group.
fn smoke_nl80211_driver_disconnect_matches_cfg80211_disconnected() -> TestResult {
    let iface: TcbArc<dyn crate::WirelessNetIface> = TcbArc::new(HeldBssStub {
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
    });
    narf_net::iface::register(iface.name(), iface.mac(), |_, _| Ok(()));
    crate::registry::register(iface.clone());
    let _cleanup = CacheNetdev("nlwifi-held");
    let _restore = SinkRestore(narf_net::netlink_generic::install_event_sink(interop_sink));
    let index = narf_net::netlink_route::ifindex_for_name(iface.name()).unwrap();
    let wiphy = crate::registry::wiphy_index(iface.wiphy_id()).unwrap();
    station::set_owner(iface.name(), 0, 77, Some(HELD_BSS));
    if station::check_owner(iface.name(), 78).is_ok() {
        return TestResult::Fail("fixture owner was not installed");
    }
    INTEROP_EVENTS.lock().clear();
    super::super::notify_disconnect(iface.name(), 7, true);
    let event = INTEROP_EVENTS
        .lock()
        .iter()
        .find(|(ns, group, msg)| *ns == 0 && *group == 19 && msg.get(16) == Some(&48))
        .map(|(_, _, msg)| msg[20..].to_vec());
    let Some(attrs) = event else {
        return TestResult::Fail("no DISCONNECT event on the mlme group");
    };
    if attrs.get(2..4) != Some(&1u16.to_ne_bytes()[..])
        || find_attr(&attrs, 1) != Some(&wiphy.to_ne_bytes()[..])
        || find_attr(&attrs, 3) != Some(&index.to_ne_bytes()[..])
        || find_attr(&attrs, 54) != Some(&7u16.to_ne_bytes()[..])
        || find_attr(&attrs, 71).is_none()
    {
        return TestResult::Fail("DISCONNECT attributes differ from nl80211_send_disconnected");
    }
    if station::check_owner(iface.name(), 78).is_err() {
        return TestResult::Fail("the connection owner survived the disconnect");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_driver_disconnect_matches_cfg80211_disconnected
);

/// WPS enrollee CONNECT classification: an open CONNECT whose only
/// security-adjacent element is the WPS element (221 / `00:50:f2` / 4,
/// hostap `wps_build_assoc_req_ie`) is an unprotected external
/// association -- privacy false, control port retained -- so EAP-WSC
/// reaches the userspace SME instead of being dropped with no owner.
/// Without an external supplicant it stays Open (and the over-nl80211
/// control port is refused, as before); a plain open CONNECT is
/// unchanged; MFP on the open enrollee association is refused.
fn smoke_nl80211_wps_enrollee_connect_classification() -> TestResult {
    let wps: [u8; 22] = [
        221, 20, 0x00, 0x50, 0xf2, 4, 0x10, 0x4a, 0x00, 0x01, 0x20, 0x10, 0x3a, 0x00, 0x01, 0x01,
        0x10, 0x12, 0x00, 0x02, 0x00, 0x04,
    ];
    let build = |ie: Option<&[u8]>, mfp: bool| {
        let mut bytes = Vec::new();
        push_attr(&mut bytes, 52, b"wps-test");
        push_attr(&mut bytes, 68, &[]); // CONTROL_PORT
        push_attr(&mut bytes, 102, &crate::ETH_P_PAE.to_ne_bytes());
        push_attr(&mut bytes, 204, &[]); // SOCKET_OWNER
        push_attr(&mut bytes, 264, &[]); // CONTROL_PORT_OVER_NL80211
        if mfp {
            push_attr(&mut bytes, 66, &1u32.to_ne_bytes());
        }
        if let Some(ie) = ie {
            push_attr(&mut bytes, 42, ie);
        }
        bytes
    };
    let external = ConnectCaps {
        external: true,
        control_port_over_nl80211: true,
        ..ConnectCaps::default()
    };
    let parse =
        |bytes: &[u8], caps| parse_operation_caps(CONNECT, &attributes(bytes).unwrap(), caps, 7);
    match parse(&build(Some(&wps), false), external) {
        Ok(Operation::Connect { cred, ie, .. })
            if matches!(
                &cred,
                Credential::External(e)
                    if !e.privacy
                        && !e.use_mfp
                        && e.control_port.enabled
                        && e.control_port.over_nl80211
            ) && cred.akm() == Akm::Any
                && ie == wps => {}
        _ => return TestResult::Fail("WPS enrollee CONNECT not unprotected external"),
    }
    if !matches!(
        parse(&build(None, false), external),
        Ok(Operation::Connect {
            cred: Credential::Open,
            ..
        })
    ) {
        return TestResult::Fail("plain open CONNECT reclassified");
    }
    if parse(&build(Some(&wps), true), external).is_ok() {
        return TestResult::Fail("MFP admitted on an open WPS enrollee CONNECT");
    }
    // No external supplicant: the WPS element alone creates no port,
    // and asking for it over nl80211 is refused rather than dropped.
    if !matches!(
        parse(&build(Some(&wps), false), ConnectCaps::default()),
        Err(EOPNOTSUPP)
    ) {
        return TestResult::Fail("WPS CONNECT without external supplicant not refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_wps_enrollee_connect_classification
);

/// `nl80211_dump_scan` in more than one datagram: each
/// goes on behind the last entry of the one before, and a table that changed in
/// between is marked with `NLM_F_DUMP_INTR` once.
fn smoke_nl80211_scan_dump_goes_on_where_it_was() -> TestResult {
    use narf_net::netlink_dump::{messages, Answer, NoSocket};
    use narf_net::netlink_generic::{answer, DeferredReplySink, ReplyOptions};
    /// The rest of the socket that asks.
    #[derive(Debug)]
    struct Asking;
    impl DeferredReplySink for Asking {
        fn current(&self) -> bool {
            true
        }
        fn deliver(&self, _message: Vec<u8>) -> Result<(), i32> {
            Ok(())
        }
    }
    const NLM_F_DUMP_INTR: u16 = 0x10;
    const COUNT: u8 = 60;
    let bss = |number: u8| crate::BssInfo {
        bssid: [2, 0x4c, 0, 0, 0, number],
        ssid: b"dump".to_vec(),
        frequency_mhz: 2412,
        channel: 1,
        rssi: -50,
        security: crate::scan::BssSecurity::Open,
    };
    super::register();
    let (_cleanup, iface, index) = cache_netdev("wifi-dump");
    drop(begin_operation(iface.name(), 0, index).unwrap());
    let merge = |results| {
        let now = narf_time::wall::monotonic_ns();
        let mut caches = CACHE.lock();
        let cache = caches.iter_mut().find(|cache| cache.name == iface.name());
        cache.unwrap().merge(results, None, now, false);
    };
    // Each with 100 bytes of elements: some twenty to a datagram.
    let elements = [&[221u8, 98][..], &[0; 98]].concat();
    merge((0..COUNT).map(|n| (bss(n), elements.clone())).collect());
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 3, &index.to_ne_bytes());
    let request = genl_request(NL80211_FAMILY_ID, GET_SCAN, 0x301, 5, &attrs);
    let sink: Arc<dyn DeferredReplySink> = Arc::new(Asking);
    for changed in [false, true] {
        let context = RequestContext::default();
        let Ok(Answer::Dump(mut dump)) = answer(&request, ReplyOptions::default(), context, &sink)
        else {
            return TestResult::Fail("GET_SCAN is a dump");
        };
        if dump.start(&NoSocket).is_err() {
            return TestResult::Fail("GET_SCAN did not start");
        }
        let (mut listed, mut datagrams, mut marked) = (Vec::new(), 0, 0);
        while !dump.ended() {
            let datagram = dump.next_datagram(0, 0, false, &NoSocket);
            datagrams += 1;
            for message in messages(&datagram.messages) {
                let flags = u16::from_ne_bytes([message[6], message[7]]);
                marked += u32::from(flags & NLM_F_DUMP_INTR != 0);
                if message[4..6] == 3u16.to_ne_bytes() {
                    continue;
                }
                let nested = find_attr(&message[20..], 47 | NLA_F_NESTED);
                let bssid = nested.and_then(|nested| find_attr(nested, 1));
                listed.push(bssid.map_or(u8::MAX, |bssid| bssid[5]));
            }
            if changed && datagrams == 1 {
                merge(alloc::vec![(bss(COUNT), elements.clone())]);
            }
        }
        let expected: Vec<u8> = (0..COUNT + u8::from(changed)).collect();
        if datagrams < 3 || listed != expected {
            return TestResult::Fail("a scan dump lost or repeated an entry");
        }
        if marked != u32::from(changed) {
            return TestResult::Fail("NLM_F_DUMP_INTR marks a table that changed, once");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_scan_dump_goes_on_where_it_was
);
