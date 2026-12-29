// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NL80211_CMD_SET_TID_TO_LINK_MAPPING against a stub driver, in
//! `nl80211_set_ttlm`'s check order (`net/wireless/nl80211.c`).
use super::*;
use alloc::boxed::Box;
use narf_ipc::{Consumer, Producer};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::{Frame, Interface, RX_RING_N, TX_RING_N};

struct TtlmStub {
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    iftype: u32,
    connected: bool,
    seen: IrqSafeSpinLock<Vec<crate::TtlmParams>>,
}

impl Interface for TtlmStub {
    fn name(&self) -> &str {
        "wlan-ttlm"
    }
    fn mac(&self) -> [u8; 6] {
        [2, 0, 0, 0, 0, 7]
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
impl crate::WirelessNetIface for TtlmStub {
    fn current_iftype(&self) -> u32 {
        self.iftype
    }
    fn connected_bssid(&self) -> Option<[u8; 6]> {
        self.connected.then_some([2, 0, 0, 0, 0, 0x20])
    }
    fn set_ttlm(&self, params: crate::TtlmParams) -> Result<(), i32> {
        self.seen.lock().push(params);
        Ok(())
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
                eht_supported: true,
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
}

fn stub(iftype: u32, connected: bool) -> TtlmStub {
    TtlmStub {
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
        iftype,
        connected,
        seen: IrqSafeSpinLock::new(Vec::new()),
    }
}

fn smoke_nl80211_set_ttlm_contract() -> TestResult {
    let mut raw = [0u8; 16];
    for tid in 0..8 {
        raw[tid * 2..tid * 2 + 2].copy_from_slice(&(0b110u16 | tid as u16 & 1).to_ne_bytes());
    }
    let short = [0u8; 14];
    let attrs: Vec<(u16, &[u8])> = alloc::vec![(328, &raw[..]), (329, &raw[..])];
    let bad: Vec<(u16, &[u8])> = alloc::vec![(328, &short[..]), (329, &raw[..])];
    // NLA_POLICY_EXACT_LEN(16).
    if link_map(&bad, 328) != Err(ERANGE) || link_map(&attrs, 330) != Ok(None) {
        return TestResult::Fail("TTLM map length policy");
    }
    let map = link_map(&attrs, 328).unwrap();
    if map.is_none_or(|map| map[0] != 0b110 || map[1] != 0b111) {
        return TestResult::Fail("TTLM map host-order decoding");
    }
    // An AP netdev, then an unconnected station, then a missing map.
    if ttlm_request(&stub(3, true), map, map).err() != Some(EOPNOTSUPP) {
        return TestResult::Fail("SET_TID_TO_LINK_MAPPING accepted on an AP");
    }
    if ttlm_request(&stub(2, false), map, map).err() != Some(station::ENOLINK) {
        return TestResult::Fail("SET_TID_TO_LINK_MAPPING accepted while unconnected");
    }
    if ttlm_request(&stub(2, true), map, None).err() != Some(EINVAL) {
        return TestResult::Fail("SET_TID_TO_LINK_MAPPING accepted without ULINK");
    }
    let client = stub(8, true);
    if ttlm_request(&client, map, map).is_err() {
        return TestResult::Fail("P2P-client SET_TID_TO_LINK_MAPPING refused");
    }
    let seen = client.seen.lock();
    if seen.as_slice()
        != [crate::TtlmParams {
            dlink: map.unwrap(),
            ulink: map.unwrap(),
        }]
    {
        return TestResult::Fail("TTLM parameters did not reach rdev_set_ttlm");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/mlo", smoke_nl80211_set_ttlm_contract);
