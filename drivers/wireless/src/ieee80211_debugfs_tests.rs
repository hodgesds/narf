// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `ieee80211/phy<N>/` against Linux 7.4-rc6 `net/wireless/debugfs.c`,
//! `net/mac80211/debugfs.c` and `debugfs_netdev.c`, with two fake radios:
//! a mac80211 one with a station netdev and a FullMAC one.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use async_trait::async_trait;
use narf_filesystem::{DirOps, FileOps, FsError, FsInstance};
use narf_ipc::{Consumer, Producer};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_net::{Frame, Interface, RX_RING_N, TX_RING_N};
use narf_wireless::iface::{HwCaps, WirelessModes};
use narf_wireless::{
    AssociateRequest, BssInfo, ScanRequest, WirelessConfig, WirelessError, WirelessIfaceInfo,
    WirelessNetIface,
};

struct FakeRadio {
    name: &'static str,
    wiphy: u64,
    mac80211: bool,
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}

impl FakeRadio {
    fn new(name: &'static str, wiphy: u64, mac80211: bool) -> narf_lib::tcb_arena::TcbArc<Self> {
        narf_lib::tcb_arena::TcbArc::new(Self {
            name,
            wiphy,
            mac80211,
            rx: IrqSafeSpinLock::new(None),
            tx: IrqSafeSpinLock::new(None),
        })
    }
}

impl Interface for FakeRadio {
    fn name(&self) -> &str {
        self.name
    }
    fn mac(&self) -> [u8; 6] {
        [0x02, 0, 0, 0, 0, 1]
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

#[async_trait]
impl WirelessNetIface for FakeRadio {
    fn wiphy_id(&self) -> u64 {
        self.wiphy
    }
    fn mac80211_hw(&self) -> bool {
        self.mac80211
    }
    fn rts_threshold(&self) -> Option<u32> {
        self.mac80211.then_some(2347)
    }
    fn tx_power_dbm(&self) -> Option<i32> {
        Some(20)
    }
    fn connected_bssid(&self) -> Option<[u8; 6]> {
        Some([0x00, 0x11, 0x22, 0xaa, 0xbb, 0x0c])
    }
    fn get_wireless_info(&self) -> WirelessIfaceInfo {
        WirelessIfaceInfo {
            base_name: self.name.into(),
            base_mac: self.mac(),
            bands: Vec::new(),
            modes: WirelessModes::STATION,
            hw_caps: HwCaps {
                ht_supported: false,
                vht_supported: false,
                he_supported: false,
                eht_supported: false,
            },
        }
    }
    async fn scan(&self, _req: ScanRequest) -> Result<Vec<BssInfo>, WirelessError> {
        Ok(Vec::new())
    }
    async fn associate(&self, _req: AssociateRequest) -> Result<(), WirelessError> {
        Ok(())
    }
    async fn disassociate(&self) -> Result<(), WirelessError> {
        Ok(())
    }
    async fn set_config(&self, _cfg: WirelessConfig) -> Result<(), WirelessError> {
        Ok(())
    }
}

fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn raw_waker() -> RawWaker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        unsafe fn no_op(_: *const ()) {}
        const VTAB: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: the vtable's no-op fns are sound for a single-threaded test poll.
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local that outlives this block and is not moved.
    match unsafe { Pin::new_unchecked(&mut fut) }.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn read(dir: &TcbArc<dyn DirOps>, name: &str) -> Result<String, FsError> {
    let file: TcbArc<dyn FileOps> = dir.lookup(name).ok_or(FsError::NotFound)?;
    let mut buf = alloc::vec![0u8; 256];
    let n = poll_once(file.read(0, &mut buf)).ok_or(FsError::WouldBlock)??;
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

fn mode(dir: &TcbArc<dyn DirOps>, name: &str) -> u16 {
    dir.lookup(name).map_or(0, |f| f.stat().mode.perms)
}

fn phy_dir(wiphy: u64) -> Option<TcbArc<dyn DirOps>> {
    let index = narf_wireless::registry::wiphy_index(wiphy)?;
    narf_filesystem::debugfs::DebugFs::new()
        .root()
        .lookup_dir("ieee80211")?
        .lookup_dir(&alloc::format!("phy{index}"))
}

fn check() -> Result<(), &'static str> {
    const SOFT: u64 = 0x8021_1d0f_0000_0001;
    const FULL: u64 = 0x8021_1d0f_0000_0002;
    let soft = phy_dir(SOFT).ok_or("mac80211 phy dir missing")?;
    if read(&soft, "rts_threshold").as_deref() != Ok("2347\n")
        || read(&soft, "fragmentation_threshold").as_deref() != Ok("-1\n")
        || read(&soft, "short_retry_limit").as_deref() != Ok("7\n")
        || read(&soft, "long_retry_limit").as_deref() != Ok("4\n")
        || mode(&soft, "rts_threshold") != 0o444
    {
        return Err("cfg80211 files");
    }
    if read(&soft, "rate_ctrl_alg").as_deref() != Ok("hw/driver\n")
        || mode(&soft, "rate_ctrl_alg") != 0o400
    {
        return Err("rate_ctrl_alg");
    }
    let stats = soft.lookup_dir("statistics").ok_or("statistics/")?;
    if read(&stats, "dot11FCSErrorCount") != Err(FsError::Unsupported) {
        return Err("devstats without get_stats must be EOPNOTSUPP");
    }
    let nd = soft
        .lookup_dir("netdev:dbgsoft0")
        .ok_or("netdev:dbgsoft0 missing")?;
    if read(&nd, "txpower").as_deref() != Ok("20\n")
        || read(&nd, "bssid").as_deref() != Ok("00:11:22:aa:bb:0c\n")
        || mode(&nd, "bssid") != 0o400
    {
        return Err("netdev files");
    }
    let full = phy_dir(FULL).ok_or("FullMAC phy dir missing")?;
    if read(&full, "rts_threshold").as_deref() != Ok("-1\n")
        || full.lookup("rate_ctrl_alg").is_some()
        || full.lookup_dir("netdev:dbgfull0").is_some()
    {
        return Err("a FullMAC radio has only the cfg80211 files");
    }
    Ok(())
}

fn smoke_ieee80211_debugfs_phy_files() -> TestResult {
    super::init();
    let soft = FakeRadio::new("dbgsoft0", 0x8021_1d0f_0000_0001, true);
    let full = FakeRadio::new("dbgfull0", 0x8021_1d0f_0000_0002, false);
    narf_wireless::registry::register(soft);
    narf_wireless::registry::register(full);
    let result = check();
    narf_wireless::registry::unregister("dbgsoft0");
    narf_wireless::registry::unregister("dbgfull0");
    if let Err(why) = result {
        return TestResult::Fail(why);
    }
    // Unregistered radios lose their directories.
    let gone = narf_filesystem::debugfs::DebugFs::new()
        .root()
        .lookup_dir("ieee80211")
        .is_some_and(|root| {
            root.iter().all(|e| {
                root.lookup_dir(&e.name)
                    .is_none_or(|d| d.lookup_dir("netdev:dbgsoft0").is_none())
            })
        });
    if !gone {
        return TestResult::Fail("phy dir outlived its wiphy");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ieee80211_debugfs",
    smoke_ieee80211_debugfs_phy_files
);
