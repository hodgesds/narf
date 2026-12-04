// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! TDLS request contract: `nl80211_set_station` for a TDLS peer
//! (`cfg80211_check_station_change`, TDLS_PEER_SETUP) and the wiphy
//! TDLS advertisement.
use super::*;
use crate::tdls::Request;

struct TdlsStub {
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    seen: IrqSafeSpinLock<Vec<crate::StationConfig>>,
}

impl Interface for TdlsStub {
    fn name(&self) -> &str {
        "wlan-tdls-parse"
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
impl crate::WirelessNetIface for TdlsStub {
    fn supports_tdls(&self) -> bool {
        true
    }
    fn tdls(&self, request: Request) -> Result<(), i32> {
        match request {
            Request::ChangePeer(config) => {
                self.seen.lock().push(*config);
                Ok(())
            }
            _ => Err(EOPNOTSUPP),
        }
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

fn flags2(mask: u32, set: u32) -> [u8; 8] {
    let mut raw = [0; 8];
    raw[..4].copy_from_slice(&mask.to_ne_bytes());
    raw[4..].copy_from_slice(&set.to_ne_bytes());
    raw
}

const PEER: [u8; 6] = [2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

fn smoke_nl80211_tdls_set_station_contract() -> TestResult {
    let iface = TdlsStub {
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
        seen: IrqSafeSpinLock::new(Vec::new()),
    };
    let rates = [0x82u8, 0x84, 12, 24];
    // AUTHORIZED | WME | TDLS_PEER set.
    let authorize = flags2(
        (1 << 1) | (1 << 3) | (1 << 6),
        (1 << 1) | (1 << 3) | (1 << 6),
    );
    let no_tdls = flags2(1 << 1, 1 << 1);
    let mfp = flags2((1 << 4) | (1 << 6), 1 << 6);
    let listen = 10u16.to_ne_bytes();
    let base: Vec<(u16, &[u8])> = alloc::vec![(3, &[1, 0, 0, 0][..]), (19, &rates[..])];
    let with = |extra: &[(u16, &'static [u8])]| {
        let mut attrs = base.clone();
        attrs.extend_from_slice(extra);
        attrs
    };
    let mut missing_flag = base.clone();
    missing_flag.push((67, &no_tdls[..]));
    if tdls::set_station_for_test(&iface, &missing_flag, PEER).err() != Some(EINVAL) {
        return TestResult::Fail("TDLS statype without the TDLS flag accepted");
    }
    let mut other_flag = base.clone();
    other_flag.push((67, &mfp[..]));
    if tdls::set_station_for_test(&iface, &other_flag, PEER).err() != Some(EINVAL) {
        return TestResult::Fail("MFP change on a TDLS peer accepted");
    }
    let mut with_listen = base.clone();
    with_listen.push((67, &authorize[..]));
    with_listen.push((18, &listen[..]));
    if tdls::set_station_for_test(&iface, &with_listen, PEER).err() != Some(EINVAL) {
        return TestResult::Fail("listen interval on a TDLS peer accepted");
    }
    let mut good = with(&[]);
    good.push((67, &authorize[..]));
    if tdls::set_station_for_test(&iface, &good, PEER).is_err() {
        return TestResult::Fail("TDLS authorize refused");
    }
    let seen = iface.seen.lock();
    let Some(config) = seen.last() else {
        return TestResult::Fail("no ChangePeer reached the driver");
    };
    if config.mac != PEER
        || config.authorized != Some(true)
        || config.wme != Some(true)
        || config.supported_rates != rates
    {
        return TestResult::Fail("ChangePeer fields");
    }
    drop(seen);
    let info = crate::WirelessNetIface::get_wireless_info(&iface);
    let wiphy = wiphy_attrs(0, &info, Some(&iface));
    if find_attr(&wiphy, 139).is_none() || find_attr(&wiphy, 140).is_none() {
        return TestResult::Fail("TDLS wiphy flags not advertised");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/tdls", smoke_nl80211_tdls_set_station_contract);
