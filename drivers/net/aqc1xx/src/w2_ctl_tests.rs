#![cfg(target_arch = "x86_64")]
//! Wave-2 "ctl" fixtures: the per-op ethtool set hooks reaching the
//! Atlantic firmware on every request. Expected values are Linux 7.4's
//! (`aq_ethtool.c`, `aq_nic.c`, `hw_atl_utils_fw2x.c`,
//! `net/ethtool/ioctl.c`).

use alloc::sync::Arc;
use alloc::vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_net::nic::{
    LinkKsettingsSet, NicControl, Pause, RingParam, RxfhSet, AUTONEG_DISABLE, AUTONEG_ENABLE,
    DUPLEX_FULL, DUPLEX_HALF, DUPLEX_UNKNOWN, RXH_XFRM_NO_CHANGE,
};

use crate::fw_tests::{fake_netif, FwFake, MPI_CONTROL, MPI_CONTROL2};

fn send(_: &[u8], _: narf_net::TxMeta) -> core::result::Result<(), ()> {
    Ok(())
}

/// The interface name, unregistered on drop.
struct Iface(alloc::string::String);
impl Drop for Iface {
    fn drop(&mut self) {
        narf_net::iface::unregister(&self.0);
    }
}

fn put(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_ne_bytes());
}

/// `ETHTOOL_SPAUSEPARAM` / `SLINKSETTINGS` repeated through the ethtool
/// codec each reach the firmware again (Linux `ethtool_set_pauseparam` /
/// `ethtool_set_link_ksettings` call `set_pauseparam` /
/// `set_link_ksettings` on every request): FW 2.x `set_flow_control`
/// rewrites MPI_CONTROL2 (FULL → 0x18, `aq_fw2x_upd_flow_control_bits`),
/// `set_link_speed` rewrites MPI_CONTROL with
/// `link_speed_mask_2fw2x_ratemask` (AQC107 autoneg: 10G 0x800 | 5G
/// 0x400 | 2.5G 0x200 | 1G 0x100 | 100M 0x20 = 0xF20; forced 1G 0x100).
fn smoke_aqc_w2_ethtool_repeated_sets_reach_firmware() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let Some(nif) = fake_netif(&fake, 0x07B1) else {
        return TestResult::Fail("board entry");
    };
    let nic = nif.nic.clone();
    let name = Iface(narf_net::iface::register(
        "aqw2ctl%d",
        [2, 0x17, 0xb6, 0, 0, 1],
        send,
    ));
    narf_net::iface::set_device_control(&name.0, Arc::new(nif));
    let run = |b: &mut [u8]| narf_net::ethtool::execute(&name.0, b);

    // SPAUSEPARAM rx + tx twice: two firmware writes of 0x18.
    let mut pause = vec![0u8; 16];
    put(&mut pause, 0, 0x13);
    put(&mut pause, 8, 1);
    put(&mut pause, 12, 1);
    fake.clear_writes();
    kt_assert!(run(&mut pause).is_ok());
    kt_assert!(run(&mut pause).is_ok());
    kt_assert_eq!(fake.writes_to(MPI_CONTROL2), vec![0x18, 0x18]);
    // aq_ethtool_set_pauseparam: pause autoneg is -EOPNOTSUPP.
    put(&mut pause, 4, 1);
    kt_assert_eq!(run(&mut pause), Err(95));

    // SLINKSETTINGS autoneg twice: aq_nic_set_link_ksettings takes the
    // caps mask each time.
    let mut link = vec![0u8; 72];
    put(&mut link, 0, 0x4d);
    link[8] = DUPLEX_FULL;
    link[11] = AUTONEG_ENABLE;
    link[15] = 2;
    fake.clear_writes();
    kt_assert!(run(&mut link).is_ok());
    kt_assert!(run(&mut link).is_ok());
    kt_assert_eq!(fake.writes_to(MPI_CONTROL), vec![0xF20, 0xF20]);
    kt_assert!(nic.lock().hw.cfg.is_autoneg);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w2_ethtool_repeated_sets_reach_firmware
);

/// The per-op hooks carry Linux's request fields into the Atlantic ops:
/// `aq_nic_set_link_ksettings` reads `duplex == DUPLEX_FULL` (so
/// DUPLEX_UNKNOWN above 1G is -EINVAL, like half duplex), a speed with no
/// rate is `-1` (-EPERM); `aq_set_ringparam` refuses mini / jumbo rings
/// (-EOPNOTSUPP) before touching the device; `aq_ethtool_set_rss` refuses
/// a hash function other than Toeplitz (-EOPNOTSUPP).
fn smoke_aqc_w2_ethtool_per_op_request_fields() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let Some(nif) = fake_netif(&fake, 0x07B1) else {
        return TestResult::Fail("board entry");
    };
    let forced = |speed, duplex| LinkKsettingsSet {
        speed,
        duplex,
        autoneg: AUTONEG_DISABLE,
        ..LinkKsettingsSet::default()
    };
    fake.clear_writes();
    kt_assert!(nif.set_link_ksettings(&forced(1000, DUPLEX_FULL)).is_ok());
    kt_assert_eq!(fake.writes_to(MPI_CONTROL), vec![0x100]);
    kt_assert!(!nif.nic.lock().hw.cfg.is_autoneg);
    kt_assert_eq!(nif.set_link_ksettings(&forced(2500, DUPLEX_HALF)), Err(22));
    kt_assert_eq!(
        nif.set_link_ksettings(&forced(2500, DUPLEX_UNKNOWN)),
        Err(22)
    );
    kt_assert_eq!(nif.set_link_ksettings(&forced(40, DUPLEX_FULL)), Err(1));
    // An autoneg byte other than AUTONEG_ENABLE is a forced request.
    let mut odd = forced(1000, DUPLEX_FULL);
    odd.autoneg = 2;
    kt_assert!(nif.set_link_ksettings(&odd).is_ok());
    kt_assert!(!nif.nic.lock().hw.cfg.is_autoneg);

    let rxds = nif.nic.lock().hw.cfg.rxds;
    let ring = RingParam {
        rx_pending: 512,
        rx_mini_pending: 1,
        tx_pending: 512,
        ..RingParam::default()
    };
    kt_assert_eq!(nif.set_ringparam(ring), Err(95));
    kt_assert_eq!(nif.nic.lock().hw.cfg.rxds, rxds);

    // ETH_RSS_HASH_XOR (2): refused before the key is copied.
    let key = [0x5au8; 40];
    let before = nif.nic.lock().hw.cfg.aq_rss.hash_secret_key;
    let xor = RxfhSet {
        indir: None,
        key: Some(&key),
        hfunc: 2,
        input_xfrm: RXH_XFRM_NO_CHANGE,
    };
    kt_assert_eq!(nif.set_rxfh(&xor), Err(95));
    kt_assert_eq!(nif.nic.lock().hw.cfg.aq_rss.hash_secret_key, before);
    kt_assert!(nif
        .set_pauseparam(Pause {
            autoneg: false,
            rx: false,
            tx: false,
        })
        .is_ok());
    kt_assert_eq!(nif.nic.lock().hw.cfg.fc.req, 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w2_ethtool_per_op_request_fields
);
