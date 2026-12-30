// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

#![cfg(target_arch = "x86_64")]
//! Wave-3 "ctl2" fixtures: the Atlantic ethtool surface through the codec
//! with Linux 7.4's core (`net/ethtool/ioctl.c`) and `aq_ethtool.c`.
//! Expected values are Linux's: `__ETHTOOL_LINK_MODE_MASK_NU32` = 4, the
//! `ETHTOOL_LINK_MODE_*_BIT` numbers, `AQ_NIC_WOL_MODES` = WAKE_MAGIC |
//! WAKE_PHY, `AQ_CFG_WOL_MODES` = WAKE_MAGIC, `HW_ATL_B0_MAX_{R,T}XD` =
//! 8184, `AQ_CFG_{R,T}XDS_DEF` = 2048 / 4096.

use alloc::sync::Arc;
use alloc::vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use crate::fw_tests::{fake_netif, FwFake};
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
fn get(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(b[at..at + 4].try_into().unwrap())
}

/// `HW_ATL_MIF_ADDR`: every firmware mailbox dword read
/// (`hw_atl_utils_fw_downld_dwords`) writes it.
const MIF_ADDR: u64 = 0x208;

/// GLINKSETTINGS on an AQC107 (`aq_ethtool_get_link_ksettings` →
/// `aq_nic_get_link_ksettings`): the `ethtool_get_link_ksettings`
/// handshake answers nwords -4, then the masks come in four words each.
/// Supported is 10000baseT_Full (12), 5000baseT_Full (48),
/// 2500baseT_Full (47), 1000baseT_Full (5), 100baseT_Full (3), Autoneg
/// (6), TP (7), Pause (13) and Asym_Pause (14): word 0 0x70E8, word 1
/// bits 15 + 16, words 2 / 3 empty. Advertising with no flow control:
/// the rates + Autoneg + TP.
fn smoke_aqc_w3_glinksettings_four_word_masks() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let Some(nif) = fake_netif(&fake, 0x07B1) else {
        return TestResult::Fail("board entry");
    };
    nif.nic.lock().hw.cfg.fc.cur = 0;
    let name = Iface(narf_net::iface::register(
        "aqw3ks%d",
        [2, 0x17, 0xb6, 0, 0, 3],
        send,
    ));
    narf_net::iface::set_device_control(&name.0, TcbArc::new(nif));
    let run = |b: &mut [u8]| narf_net::ethtool::execute(&name.0, b);

    let mut base = vec![0u8; 48];
    put(&mut base, 0, 0x4c);
    base[15] = 2;
    kt_assert!(run(&mut base).is_ok());
    kt_assert_eq!(base[15] as i8, -4);

    let mut link = vec![0u8; 96];
    put(&mut link, 0, 0x4c);
    link[15] = 4;
    kt_assert!(run(&mut link).is_ok());
    kt_assert_eq!(link[15], 4);
    kt_assert_eq!(link[9], narf_net::nic::PORT_TP);
    kt_assert_eq!(link[11], 1);
    // supported 48.., advertising 64.., lp_advertising 80..
    kt_assert_eq!(
        [
            get(&link, 48),
            get(&link, 52),
            get(&link, 56),
            get(&link, 60)
        ],
        [0x70E8, (1 << 15) | (1 << 16), 0, 0]
    );
    kt_assert_eq!(
        [
            get(&link, 64),
            get(&link, 68),
            get(&link, 72),
            get(&link, 76)
        ],
        [0x10E8, (1 << 15) | (1 << 16), 0, 0]
    );
    kt_assert_eq!(
        [
            get(&link, 80),
            get(&link, 84),
            get(&link, 88),
            get(&link, 92)
        ],
        [0, 0, 0, 0]
    );

    // SLINKSETTINGS with the old 2-word count is -EINVAL before the
    // driver (`ethtool_set_link_ksettings`).
    let mut short = vec![0u8; 48];
    put(&mut short, 0, 0x4d);
    short[15] = 2;
    kt_assert_eq!(run(&mut short), Err(22));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w3_glinksettings_four_word_masks
);

/// GWOL / GRINGPARAM / GPAUSEPARAM and the SWOL / SRINGPARAM core checks
/// run only `aq_ethtool_get_wol` / `aq_get_ringparam` /
/// `aq_ethtool_get_pauseparam` — no firmware mailbox read (the EEE rate
/// `settings()` used to fetch). `ethtool_set_wol`: an unchanged request
/// returns 0, a mode outside AQ_NIC_WOL_MODES -EINVAL;
/// `ethtool_set_ringparam`: above 8184 or any mini / jumbo ring -EINVAL.
/// Atlantic has no `get_channels` / `set_channels`: -EOPNOTSUPP. GREGS
/// reports `regs->version` 1 (`aq_nic_get_regs`).
fn smoke_aqc_w3_ethtool_gets_skip_firmware() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let Some(nif) = fake_netif(&fake, 0x07B1) else {
        return TestResult::Fail("board entry");
    };
    let name = Iface(narf_net::iface::register(
        "aqw3get%d",
        [2, 0x17, 0xb6, 0, 0, 4],
        send,
    ));
    narf_net::iface::set_device_control(&name.0, TcbArc::new(nif));
    let run = |b: &mut [u8]| narf_net::ethtool::execute(&name.0, b);
    fake.clear_writes();

    let mut gwol = vec![0u8; 20];
    put(&mut gwol, 0, 0x05);
    kt_assert!(run(&mut gwol).is_ok());
    kt_assert_eq!((get(&gwol, 4), get(&gwol, 8)), (0x21, 0x20));
    let mut swol = gwol.clone();
    put(&mut swol, 0, 0x06);
    kt_assert!(run(&mut swol).is_ok());
    put(&mut swol, 8, 0x40); // WAKE_MAGICSECURE
    kt_assert_eq!(run(&mut swol), Err(22));

    let mut gring = vec![0u8; 36];
    put(&mut gring, 0, 0x10);
    kt_assert!(run(&mut gring).is_ok());
    kt_assert_eq!(
        [4, 8, 12, 16, 20, 24, 28, 32].map(|at| get(&gring, at)),
        [8184, 0, 0, 8184, 2048, 0, 0, 4096]
    );
    let mut sring = gring.clone();
    put(&mut sring, 0, 0x11);
    put(&mut sring, 20, 8185);
    kt_assert_eq!(run(&mut sring), Err(22));
    put(&mut sring, 20, 2048);
    put(&mut sring, 28, 1);
    kt_assert_eq!(run(&mut sring), Err(22));

    let mut gpause = vec![0u8; 16];
    put(&mut gpause, 0, 0x12);
    kt_assert!(run(&mut gpause).is_ok());
    kt_assert_eq!(get(&gpause, 4), 0);

    kt_assert!(fake.writes_to(MIF_ADDR).is_empty());

    let mut ch = vec![0u8; 36];
    put(&mut ch, 0, 0x3c);
    kt_assert_eq!(run(&mut ch), Err(95));
    put(&mut ch, 0, 0x3d);
    put(&mut ch, 32, 2);
    kt_assert_eq!(run(&mut ch), Err(95));

    let mut regs = vec![0u8; 12];
    put(&mut regs, 0, 0x04);
    put(&mut regs, 4, 0xdead);
    kt_assert!(run(&mut regs).is_ok());
    kt_assert_eq!(get(&regs, 4), 1);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w3_ethtool_gets_skip_firmware
);
