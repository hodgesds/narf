// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/net-sysfs.c (net_class_attrs).
// Linux kernel credits: see LICENSES.md.

//! Test for what a network device's files say and take.

use alloc::string::ToString;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::sysfs;

/// What read(2) gives of the file `ifalias` in the directory `dev`.
fn alias_as_read(dev: &Arc<Kobject>) -> Option<Vec<u8>> {
    let file = sysfs::__net_dir_for_test(dev, 0).lookup("ifalias")?;
    let file = file.open_instance().unwrap_or(file);
    let mut text = [0u8; 32];
    let len = crate::wait_sync(file.read(0, &mut text)).ok()?;
    Some(text[..len].to_vec())
}

/// Linux: `net_class_attrs` (net/core/net-sysfs.c). These files have the mode 0644 and
/// give what is written to the network stack, and its errno back; those that say
/// something of a link that is up are EINVAL while the device is down.
fn smoke_sysfs_net_attributes_are_written() -> TestResult {
    const WRITABLE: [&str; 11] = [
        "carrier",
        "mtu",
        "netdev_group",
        "ifalias",
        "tx_queue_len",
        "gro_flush_timeout",
        "napi_defer_hard_irqs",
        "proto_down",
        "threaded",
        "flags",
        "uevent",
    ];
    fn devices() -> alloc::vec::Vec<NetIfaceInfo> {
        alloc::vec![NetIfaceInfo {
            key: "test0".to_string(),
            name: "test0".to_string(),
            ifindex: 9,
            arphrd: ARPHRD_NONE,
            ifalias: b"of a test\xff".to_vec(),
            ..NetIfaceInfo::default()
        }]
    }
    let before = swap_store(Some(|key, file, data| match (key, file, data) {
        ("test0", "mtu", b"1400\n") => Ok(()),
        ("test0", "flags", _) => Err(1),
        _ => Err(34),
    }));
    sysfs::install_net_snapshot_hook(devices);
    sysfs::__reset_for_test();
    sysfs::populate_net_class();
    let dev = sysfs::get_root()
        .get_child("devices")
        .and_then(|devices| devices.get_child("virtual"))
        .and_then(|devices| devices.get_child("net"))
        .and_then(|net| net.get_child("test0"));
    let verdict = dev.map_or(TestResult::Fail("the device has no directory"), |dev| {
        let mut writable = dev.attr_names();
        writable.retain(|name| dev.attr_is_writable(name));
        let says = |name: &str, text: &str| dev.attr_show(name).as_deref() == Some(text);
        if writable.len() != WRITABLE.len() || !WRITABLE.iter().all(|n| writable.contains(n)) {
            TestResult::Fail("other files are writable than those of Linux")
        } else if !matches!(dev.attr_store("mtu", b"1400\n"), Some(Ok(()))) {
            TestResult::Fail("the network stack did not get what was written")
        } else if !matches!(
            dev.attr_store("flags", b"0"),
            Some(Err(FsError::OperationNotPermitted))
        ) || !matches!(dev.attr_store("mtu", b"0"), Some(Err(FsError::OutOfRange)))
        {
            TestResult::Fail("the errno of the network stack is another one")
        } else if [
            "carrier",
            "speed",
            "duplex",
            "dormant",
            "testing",
            "name_assign_type",
        ]
        .iter()
        .any(|name| !matches!(dev.attr_show_result(name), Err(FsError::InvalidData)))
        {
            TestResult::Fail("a device that is down says something of its link")
        } else if !says("ifalias", "of a test\u{fffd}\n") || !says("address", "\n") {
            TestResult::Fail("the alias or the address reads otherwise")
        } else if !says("type", "65534\n") || !says("addr_len", "0\n") {
            TestResult::Fail("a device without a link-layer header has an address")
        } else if alias_as_read(&dev).as_deref() != Some(&b"of a test\xff\n"[..]) {
            TestResult::Fail("an alias does not read as the bytes that it is")
        } else {
            TestResult::Pass
        }
    });
    sysfs::install_net_snapshot_hook(alloc::vec::Vec::new);
    sysfs::__reset_for_test();
    swap_store(before);
    verdict
}
kernel_test_in!("filesystem", smoke_sysfs_net_attributes_are_written);

/// Linux: `speed_show` and `duplex_show` are EINVAL for a driver without
/// `get_link_ksettings`, also while the device is up; one that does not know them is of
/// the speed -1 and an unknown duplex.
fn smoke_sysfs_net_speed_is_the_drivers() -> TestResult {
    fn devices() -> Vec<NetIfaceInfo> {
        let dev = |name: &str| NetIfaceInfo {
            key: name.to_string(),
            name: name.to_string(),
            ifindex: 9,
            link_up: true,
            ..NetIfaceInfo::default()
        };
        alloc::vec![dev("none0"), dev("unknown0"), dev("known0")]
    }
    let before = swap_link_settings(Some(|key| match key {
        "unknown0" => Some((None, None)),
        "known0" => Some((Some(100), Some(NetDuplex::Half))),
        _ => None,
    }));
    sysfs::install_net_snapshot_hook(devices);
    sysfs::__reset_for_test();
    sysfs::populate_net_class();
    let shows = |name: &str, attr: &str| {
        let net = sysfs::get_root()
            .get_child("devices")
            .and_then(|devices| devices.get_child("virtual"))
            .and_then(|devices| devices.get_child("net"))
            .and_then(|net| net.get_child(name));
        net.map_or(Err(FsError::NotFound), |dev| dev.attr_show_result(attr))
    };
    let mut verdict = TestResult::Pass;
    for (name, speed, duplex) in [
        ("none0", None, None),
        ("unknown0", Some("-1\n"), Some("unknown\n")),
        ("known0", Some("100\n"), Some("half\n")),
    ] {
        for (attr, want) in [("speed", speed), ("duplex", duplex)] {
            let want = want.map(ToString::to_string).ok_or(FsError::InvalidData);
            if shows(name, attr) != want {
                verdict = TestResult::Fail("speed or duplex is not what the driver says");
            }
        }
    }
    sysfs::install_net_snapshot_hook(Vec::new);
    sysfs::__reset_for_test();
    swap_link_settings(before);
    verdict
}
kernel_test_in!("filesystem", smoke_sysfs_net_speed_is_the_drivers);
