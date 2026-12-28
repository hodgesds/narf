// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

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
use narf_lib::tcb_arena::TcbArc;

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
    narf_net::iface::set_device_control(&name.0, TcbArc::new(nif));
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
    // caps mask each time. The request is the 48-byte base plus three
    // masks of `__ETHTOOL_LINK_MODE_MASK_NU32` (4) words.
    let mut link = vec![0u8; 96];
    put(&mut link, 0, 0x4d);
    link[8] = DUPLEX_FULL;
    link[11] = AUTONEG_ENABLE;
    link[15] = 4;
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

/// Linux `vlan_add_rx_filter_info` / `vlan_kill_rx_filter_info`: with
/// HW_VLAN_CTAG_FILTER active the VID reaches `aq_ndo_vlan_rx_add_vid`
/// (`set_bit(vid, active_vlans)`) only while `netif_device_present`; once
/// `netif_device_detach` cleared it, `vlan_vid_add` is -ENODEV and
/// records nothing, and the last `vlan_vid_del` forgets the VID without
/// reaching `aq_ndo_vlan_rx_kill_vid` (its bit stays set, as in Linux).
fn smoke_aqc_w2_vlan_filter_needs_device_present() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let Some(nif) = fake_netif(&fake, 0x07B1) else {
        return TestResult::Fail("board entry");
    };
    let nic = nif.nic.clone();
    crate::netdev::netif_device_attach(&nic);
    let name = Iface(narf_net::iface::register(
        "aqw2vlan%d",
        [2, 0x17, 0xb6, 0, 0, 2],
        send,
    ));
    narf_net::iface::set_device_control(&name.0, TcbArc::new(nif));
    // NETIF_F_HW_VLAN_CTAG_FILTER (bit 9) toggleable and active.
    narf_net::iface::set_hw_features(&name.0, 1 << 9, 1 << 9);
    let q = narf_net::iface::ETH_P_8021Q;
    let vlan_bit =
        |vid: u16| nic.lock().active_vlans[usize::from(vid) / 64] & (1 << (vid % 64)) != 0;
    kt_assert!(narf_net::iface::vlan_vid_add(&name.0, q, 5).is_ok());
    kt_assert!(vlan_bit(5));
    crate::netdev::netif_device_detach(&nic);
    kt_assert_eq!(narf_net::iface::vlan_vid_add(&name.0, q, 6), Err(19));
    kt_assert!(!vlan_bit(6));
    kt_assert!(narf_net::iface::vlan_vid_del(&name.0, q, 5).is_ok());
    kt_assert!(vlan_bit(5));
    kt_assert!(narf_net::iface::vlan_vids(&name.0).is_empty());
    crate::netdev::netif_device_attach(&nic);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w2_vlan_filter_needs_device_present
);

/// Linux `aq_drvinfo_init` registers the hwmon device with
/// `devm_hwmon_device_register_with_info` (name = the netdev's), and the
/// devres release on unbind is `hwmon_device_unregister`: after
/// `aq_drvinfo_exit` the device and its name snapshot are gone from the
/// registry (and its sysfs node with them); a second exit is a no-op.
fn smoke_aqc_w2_hwmon_unregistered_on_remove() -> TestResult {
    use narf_drivers_hwmon::registry;
    let fake = Arc::new(FwFake::new());
    let Some(nif) = fake_netif(&fake, 0x07B1) else {
        return TestResult::Fail("board entry");
    };
    let (devices, snapshots) = (registry::device_count(), registry::count());
    kt_assert!(crate::drvinfo::aq_drvinfo_init(&nif.nic).is_ok());
    kt_assert_eq!(registry::device_count(), devices + 1);
    kt_assert_eq!(registry::count(), snapshots + 1);
    crate::drvinfo::aq_drvinfo_exit(&nif.nic);
    kt_assert_eq!(registry::device_count(), devices);
    kt_assert_eq!(registry::count(), snapshots);
    crate::drvinfo::aq_drvinfo_exit(&nif.nic);
    kt_assert_eq!(registry::device_count(), devices);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w2_hwmon_unregistered_on_remove
);
