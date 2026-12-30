// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SET_WIPHY fragmentation threshold, scan RANDOM_SN and
//! START/STOP_SCHED_SCAN through the generic-netlink entry point.
use super::*;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;
use narf_net::netlink_generic::{build_replies_with_context, ReplyOptions};

const NAME: &str = "wlan-wops";

#[path = "wowlan_limits_tests.rs"]
mod wowlan_limits;

struct OpsIface {
    base: InterfaceStub,
    frag: AtomicU32,
    sched_started: AtomicU32,
    sched_match_sets: AtomicU32,
    sched_stopped: AtomicU32,
    /// The last user TX power level + 1 (0: AUTOMATIC).
    txpower: AtomicU32,
}
impl Interface for OpsIface {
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
impl crate::WirelessNetIface for OpsIface {
    fn get_wireless_info(&self) -> crate::WirelessIfaceInfo {
        crate::WirelessNetIface::get_wireless_info(&self.base)
    }
    async fn scan(
        &self,
        request: crate::ScanRequest,
    ) -> Result<Vec<crate::BssInfo>, crate::WirelessError> {
        crate::WirelessNetIface::scan(&self.base, request).await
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
    fn set_tx_power(&self, setting: u32, mbm: i32) -> Result<(), i32> {
        let level = crate::user_power_level(setting, mbm)?;
        self.txpower
            .store(level.map_or(0, |dbm| dbm as u32 + 1), Ordering::Relaxed);
        Ok(())
    }
    fn fragmentation_threshold(&self) -> Option<u32> {
        Some(self.frag.load(Ordering::Relaxed))
    }
    fn set_fragmentation_threshold(&self, threshold: u32) -> Result<(), i32> {
        self.frag.store(threshold, Ordering::Relaxed);
        Ok(())
    }
    fn sched_scan_support(&self) -> Option<crate::SchedScanSupport> {
        Some(crate::SchedScanSupport {
            max_match_sets: 4,
            ..crate::SchedScanSupport::NET_DETECT
        })
    }
    fn start_sched_scan(&self, request: crate::SchedScanRequest) -> Result<(), i32> {
        self.sched_match_sets
            .store(request.matches.len() as u32, Ordering::Relaxed);
        self.sched_started.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn stop_sched_scan(&self) -> Result<(), i32> {
        self.sched_stopped.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn message(command: u8, attrs: &[u8]) -> Vec<u8> {
    let mut body = alloc::vec![command, 1, 0, 0];
    body.extend_from_slice(attrs);
    let len = 16 + body.len();
    let mut out = Vec::new();
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&NL80211_FAMILY_ID.to_ne_bytes());
    out.extend_from_slice(&5u16.to_ne_bytes()); // NLM_F_REQUEST | NLM_F_ACK
    out.extend_from_slice(&9u32.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(&body);
    out
}
/// The errno of the first reply (0 for an ACK).
fn send(command: u8, attrs: &[u8]) -> i32 {
    let root = RequestContext {
        init_net_admin: true,
        net_admin: true,
        ..RequestContext::default()
    };
    let replies =
        build_replies_with_context(&message(command, attrs), ReplyOptions::default(), root)
            .unwrap();
    let first = &replies[0];
    if u16::from_ne_bytes(first[4..6].try_into().unwrap()) == 2 {
        -i32::from_ne_bytes(first[16..20].try_into().unwrap())
    } else {
        0
    }
}
fn with_ifindex(ifindex: u32, rest: &[(u16, &[u8])]) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_attr(&mut attrs, 3, &ifindex.to_ne_bytes());
    for (kind, value) in rest {
        push_attr(&mut attrs, *kind, value);
    }
    attrs
}

fn smoke_nl80211_frag_threshold_sched_scan_and_random_sn() -> TestResult {
    register();
    let ops = TcbArc::new(OpsIface {
        base: InterfaceStub {
            name: NAME,
            rx: IrqSafeSpinLock::new(None),
            tx: IrqSafeSpinLock::new(None),
        },
        frag: AtomicU32::new(u32::MAX),
        sched_started: AtomicU32::new(0),
        sched_match_sets: AtomicU32::new(0),
        sched_stopped: AtomicU32::new(0),
        txpower: AtomicU32::new(0),
    });
    let iface: TcbArc<dyn crate::WirelessNetIface> = ops.clone();
    narf_net::iface::register(NAME, iface.mac(), |_, _| Ok(()));
    crate::registry::register(iface);
    let Some(ifindex) = narf_net::netlink_route::ifindex_for_name(NAME) else {
        return TestResult::Fail("stub has no ifindex");
    };

    // SET_WIPHY fragmentation threshold (attribute 63).
    if send(2, &with_ifindex(ifindex, &[(63, &1001u32.to_ne_bytes())])) != 0
        || ops.frag.load(Ordering::Relaxed) != 1000
    {
        return TestResult::Fail("odd fragmentation threshold not rounded down and applied");
    }
    if send(2, &with_ifindex(ifindex, &[(63, &255u32.to_ne_bytes())])) != EINVAL
        || ops.frag.load(Ordering::Relaxed) != 1000
    {
        return TestResult::Fail("threshold below 256 accepted");
    }
    if send(2, &with_ifindex(ifindex, &[(63, &u32::MAX.to_ne_bytes())])) != 0
        || ops.frag.load(Ordering::Relaxed) != u32::MAX
    {
        return TestResult::Fail("disabling fragmentation failed");
    }

    // SET_WIPHY TX power (97 SETTING, 98 LEVEL mBm): LIMITED 15 dBm, a
    // level required unless AUTOMATIC, mac80211's whole-dBm rule.
    let limited = [
        (97, &1u32.to_ne_bytes()[..]),
        (98, &1500u32.to_ne_bytes()[..]),
    ];
    if send(2, &with_ifindex(ifindex, &limited)) != 0 || ops.txpower.load(Ordering::Relaxed) != 16 {
        return TestResult::Fail("LIMITED TX power not delivered as 15 dBm");
    }
    if send(2, &with_ifindex(ifindex, &[(97, &2u32.to_ne_bytes())])) != EINVAL
        || send(
            2,
            &with_ifindex(
                ifindex,
                &[(97, &1u32.to_ne_bytes()), (98, &1550u32.to_ne_bytes())],
            ),
        ) != EOPNOTSUPP
        || ops.txpower.load(Ordering::Relaxed) != 16
    {
        return TestResult::Fail("TX power without a level or with a fractional dBm accepted");
    }
    if send(2, &with_ifindex(ifindex, &[(97, &0u32.to_ne_bytes())])) != 0
        || ops.txpower.load(Ordering::Relaxed) != 0
    {
        return TestResult::Fail("AUTOMATIC TX power did not clear the limit");
    }

    // START_SCHED_SCAN: one SSID match set and one plan.
    let mut ssid = Vec::new();
    push_attr(&mut ssid, 1, b"narf");
    let mut matches = Vec::new();
    push_attr(&mut matches, 1 | NLA_F_NESTED, &ssid);
    let mut plan = Vec::new();
    push_attr(&mut plan, 1, &30u32.to_ne_bytes());
    let mut plans = Vec::new();
    push_attr(&mut plans, 1 | NLA_F_NESTED, &plan);
    let start = with_ifindex(
        ifindex,
        &[(132 | NLA_F_NESTED, &matches), (225 | NLA_F_NESTED, &plans)],
    );
    if send(75, &start) != 0
        || ops.sched_started.load(Ordering::Relaxed) != 1
        || ops.sched_match_sets.load(Ordering::Relaxed) != 1
    {
        return TestResult::Fail("START_SCHED_SCAN did not reach the driver");
    }
    // Missing match sets: EINVAL from nl80211_parse_sched_scan's checks.
    let bad = with_ifindex(ifindex, &[(225 | NLA_F_NESTED, &plans)]);
    if send(75, &bad) != EINVAL || ops.sched_started.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("START_SCHED_SCAN without match sets accepted");
    }
    if send(76, &with_ifindex(ifindex, &[(88, &5u64.to_ne_bytes())])) != ENOENT {
        return TestResult::Fail("STOP_SCHED_SCAN for an unknown request id");
    }
    if send(76, &with_ifindex(ifindex, &[])) != 0 || ops.sched_stopped.load(Ordering::Relaxed) != 1
    {
        return TestResult::Fail("STOP_SCHED_SCAN did not reach the driver");
    }

    // RANDOM_SN is gated on the wiphy capability.
    let flags = (1u32 << 11).to_ne_bytes();
    let scan = [(158u16, &flags[..])];
    let attrs = attributes_owned(&scan);
    let caps = |random_sn| ConnectCaps {
        max_scan_ssids: 16,
        max_scan_ie_len: 512,
        scan_random_sn: random_sn,
        ..ConnectCaps::default()
    };
    if !matches!(
        parse_operation_caps(SCAN, &attributes(&attrs).unwrap(), caps(false), 0),
        Err(EOPNOTSUPP)
    ) {
        return TestResult::Fail("RANDOM_SN accepted without the extended feature");
    }
    if !matches!(
        parse_operation_caps(SCAN, &attributes(&attrs).unwrap(), caps(true), 0),
        Ok(Operation::ScanFlagged(
            _,
            crate::ScanFlags {
                random_sn: true,
                ..
            }
        ))
    ) {
        return TestResult::Fail("RANDOM_SN not carried to the driver");
    }
    if !matches!(
        parse_operation_caps(SCAN, &[], caps(true), 0),
        Ok(Operation::Scan(_))
    ) {
        return TestResult::Fail("flagless scan changed shape");
    }
    // LOW_PRIORITY and the OCE/FILS/MIN_PREQ_CONTENT bits need the wiphy's
    // ScanFeatures (nl80211_check_scan_flags) and then reach the driver.
    let oce = ((1u32 << 0) | (1 << 5) | (1 << 6) | (1 << 12)).to_ne_bytes();
    let oce_scan = attributes_owned(&[(158u16, &oce[..])]);
    let featured = |features| ConnectCaps {
        max_scan_ssids: 16,
        max_scan_ie_len: 512,
        scan_features: features,
        ..ConnectCaps::default()
    };
    if !matches!(
        parse_operation_caps(SCAN, &attributes(&oce_scan).unwrap(), caps(false), 0),
        Err(EOPNOTSUPP)
    ) {
        return TestResult::Fail("OCE/low-priority flags accepted without the features");
    }
    let partial = crate::ScanFeatures {
        low_priority: true,
        accept_bcast_probe_resp: true,
        oce_probe_req_high_tx_rate: true,
        ..Default::default()
    };
    if !matches!(
        parse_operation_caps(SCAN, &attributes(&oce_scan).unwrap(), featured(partial), 0),
        Err(EOPNOTSUPP)
    ) {
        return TestResult::Fail("MIN_PREQ_CONTENT accepted without its ext feature");
    }
    let all = crate::ScanFeatures {
        min_preq_content: true,
        ..partial
    };
    if !matches!(
        parse_operation_caps(SCAN, &attributes(&oce_scan).unwrap(), featured(all), 0),
        Ok(Operation::ScanFlagged(
            _,
            crate::ScanFlags {
                low_priority: true,
                accept_bcast_probe_resp: true,
                oce_probe_req_high_tx_rate: true,
                min_preq_content: true,
                fils_max_channel_time: false,
                random_sn: false,
                ..
            }
        ))
    ) {
        return TestResult::Fail("admitted scan flags not carried to the driver");
    }
    TestResult::Pass
}
fn attributes_owned(list: &[(u16, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, value) in list {
        push_attr(&mut out, *kind, value);
    }
    out
}
kernel_test_in!(
    "wireless/nl80211",
    smoke_nl80211_frag_threshold_sched_scan_and_random_sn
);

#[path = "monitor_control_tests.rs"]
mod monitor_control_tests;
