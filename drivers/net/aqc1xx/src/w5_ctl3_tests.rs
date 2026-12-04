// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

#![cfg(target_arch = "x86_64")]
//! Wave-5 "ctl3" fixtures: Atlantic's `aq_nic.c` messages name the
//! interface through `AqNicInner` (`netdev_name(self->ndev)`), with
//! Linux's texts and `__netdev_printk`'s prefix (`"(unnamed net_device)
//! (uninitialized)"` before `register_netdev`). Expected values are
//! Linux's: `AQ_HW_MEDIA_DETECT_CNT` = 6000, the 10 / 20 Mbit/s TC rate
//! floors of `aq_nic_setup_tc_max_rate` / `aq_nic_setup_tc_min_rate`.

use alloc::sync::Arc;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use crate::fw_tests::{fake_netif, FwFake};
use crate::hw::NicError;
use crate::os::narf_console;

/// One kernel-log record from `seq` on is exactly `line`.
fn logged_since(seq: u64, line: &str) -> bool {
    let text = narf_console::klog::text_since(seq);
    core::str::from_utf8(&text).is_ok_and(|t| t.lines().any(|l| l == line))
}

/// `aq_nic_set_downshift` ("downshift counter should be <= 15"),
/// `aq_nic_set_media_detect` ("EDPD on this device could have only fixed
/// value of 6000") and the TC rate floors ("Setting max rate / min rate to
/// the minimum usable value of 10Mbps / 20Mbps.") print under the NIC lock
/// with the interface's name: unnamed before registration, the published
/// name (the `AqNdev::ifname` slot `AqNicInner` shares) after.
fn smoke_aqc_w5_nic_messages_name_the_interface() -> TestResult {
    let fake = Arc::new(FwFake::new());
    let Some(nif) = fake_netif(&fake, 0x07B1) else {
        return TestResult::Fail("board entry");
    };
    let nic = &nif.nic;
    let seq = narf_console::klog::next_seq();
    kt_assert_eq!(nic.lock().aq_nic_set_downshift(16), Err(NicError::Invalid));
    kt_assert!(logged_since(
        seq,
        "(unnamed net_device) (uninitialized): downshift counter should be <= 15"
    ));
    nic.ndev.ifname.set(alloc::string::String::from("aqw5log0"));
    kt_assert_eq!(nic.lock().ndev_name(), "aqw5log0");
    let seq = narf_console::klog::next_seq();
    kt_assert_eq!(
        nic.lock().aq_nic_set_media_detect(5),
        Err(NicError::Invalid)
    );
    kt_assert!(logged_since(
        seq,
        "aqw5log0: EDPD on this device could have only fixed value of 6000"
    ));
    let seq = narf_console::klog::next_seq();
    kt_assert!(nic.lock().aq_nic_setup_tc_max_rate(1, 5).is_ok());
    kt_assert!(nic.lock().aq_nic_setup_tc_min_rate(1, 7).is_ok());
    kt_assert!(logged_since(
        seq,
        "aqw5log0: Setting max rate to the minimum usable value of 10Mbps."
    ));
    kt_assert!(logged_since(
        seq,
        "aqw5log0: Setting min rate to the minimum usable value of 20Mbps."
    ));
    kt_assert_eq!(nic.lock().hw.cfg.tc_max_rate[1], 10);
    kt_assert_eq!(nic.lock().hw.cfg.tc_min_rate[1], 20);
    // A usable rate prints nothing.
    let seq = narf_console::klog::next_seq();
    kt_assert!(nic.lock().aq_nic_setup_tc_max_rate(1, 100).is_ok());
    kt_assert!(!logged_since(
        seq,
        "aqw5log0: Setting max rate to the minimum usable value of 10Mbps."
    ));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w5_nic_messages_name_the_interface
);
