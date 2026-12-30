// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a write to each attribute of a device changes, who may write it, and what it
//! refuses.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{kstrtoul, store, EINVAL, ENODEV, EOPNOTSUPP, EPERM, ERANGE};
use crate::iface::{self, NetIfaceSnapshot};
use crate::netdev_genl::{napi_add, napi_by_id, napi_del};
use crate::netlink_route::link_event_tests::heard;
use crate::netlink_route::link_ops::{rtnl_link_ops_get, LinkReq};

const DEV: &str = "sysattr0";
const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x53, 0x41];

fn discard(_: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

fn dev() -> Result<NetIfaceSnapshot, &'static str> {
    iface::lookup(DEV).ok_or("the device is gone")
}

fn write(attr: &str, data: &[u8]) -> Result<(), i32> {
    store(DEV, attr, data, &|_| true)
}

fn result(outcome: Result<(), &'static str>) -> TestResult {
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// `kstrtoul(buf, 0, ..)`.
fn smoke_attrs_numbers_are_those_of_kstrtoul() -> TestResult {
    for (text, want) in [
        (&b"1500\n"[..], Ok(1500)),
        (b"+7", Ok(7)),
        (b"0x5dC\n", Ok(1500)),
        (b"010", Ok(8)),
        (b"0\n", Ok(0)),
        (b"18446744073709551615", Ok(u64::MAX)),
        (b"18446744073709551616", Err(ERANGE)),
        (b"5\0junk", Ok(5)),
        (b"", Err(EINVAL)),
        (b"-1", Err(EINVAL)),
        (b"0x", Err(EINVAL)),
        (b"08", Err(EINVAL)),
        (b"5 ", Err(EINVAL)),
        (b"5\n\n", Err(EINVAL)),
    ] {
        if kstrtoul(text) != want {
            return TestResult::Fail("a number is read otherwise than by kstrtoul");
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/iface_attrs", smoke_attrs_numbers_are_those_of_kstrtoul);

/// Each attribute of a device that can be written, with the message that the change
/// sends, and the values that v7.4 refuses.
fn smoke_attrs_change_the_device() -> TestResult {
    iface::register(DEV, MAC, discard);
    let napi = napi_add(DEV);
    let outcome = (|| {
        let one = |attr: &str, data: &[u8]| {
            let (done, told) = heard(DEV, || write(attr, data));
            (done, told.len())
        };
        if one("flags", b"0x1003") != (Ok(()), 1) || !dev()?.link_up {
            return Err("flags: the device is not up, or not one message");
        }
        if one("mtu", b"1400\n") != (Ok(()), 1) || dev()?.mtu != 1400 {
            return Err("mtu: no new MTU, or not one message");
        }
        if one("mtu", b"1400\n") != (Ok(()), 0) || one("mtu", b"1") != (Err(EINVAL), 0) {
            return Err("mtu: the same one and one too small");
        }
        if one("tx_queue_len", b"99") != (Ok(()), 1) || dev()?.tx_queue_len != 99 {
            return Err("tx_queue_len: no new length, or not one message");
        }
        if one("tx_queue_len", b"32768") != (Err(ERANGE), 0) {
            return Err("tx_queue_len above S16_MAX not ERANGE");
        }
        if one("ifalias", b"to the lab\n") != (Ok(()), 1) || dev()?.ifalias != b"to the lab" {
            return Err("ifalias: no new alias, or not one message");
        }
        if one("ifalias", &[b'a'; 256]) != (Err(EINVAL), 0) || dev()?.ifalias != b"to the lab" {
            return Err("ifalias: IFALIASZ bytes were taken");
        }
        // `dev_set_group` tells nobody.
        if one("netdev_group", b"5") != (Ok(()), 0) || dev()?.netdev_group != 5 {
            return Err("netdev_group: no new group, or a message");
        }
        let timers = [
            write("gro_flush_timeout", b"20000"),
            write("napi_defer_hard_irqs", b"2"),
            write("threaded", b"1"),
        ];
        let has = napi_by_id(napi).ok_or("no NAPI instance")?;
        if timers != [Ok(()); 3]
            || (dev()?.gro_flush_timeout_ns, dev()?.napi_defer_hard_irqs) != (20_000, 2)
            || !dev()?.threaded
            || (has.gro_flush_timeout, has.defer_hard_irqs, has.threaded) != (20_000, 2, 1)
        {
            return Err("the settings of NAPI are not those of the device's instances");
        }
        if write("napi_defer_hard_irqs", b"2147483648") != Err(ERANGE)
            || write("threaded", b"2") != Err(EOPNOTSUPP)
        {
            return Err("a setting of NAPI out of its bounds was taken");
        }
        // No `ndo_change_carrier`, no `change_proto_down`.
        if write("carrier", b"0") != Err(EOPNOTSUPP) || write("proto_down", b"1") != Err(EOPNOTSUPP)
        {
            return Err("an Ethernet device lets programs set its carrier");
        }
        Ok(())
    })();
    napi_del(napi);
    iface::unregister(DEV);
    if outcome.is_ok() && write("mtu", b"1500") != Err(ENODEV) {
        return TestResult::Fail("a write to a device that is gone not ENODEV");
    }
    result(outcome)
}
kernel_test_in!("net/iface_attrs", smoke_attrs_change_the_device);

/// `netif_set_alias` looks at the length of an alias and at nothing in it: Latin-1 is
/// kept as it is and told of in `IFLA_IFALIAS`, up to a NUL.
fn smoke_attrs_alias_is_any_bytes() -> TestResult {
    iface::register(DEV, MAC, discard);
    iface::set_link_state(DEV, true);
    let outcome = (|| {
        for (written, alias) in [
            (&b"caf\xe9 \xff\xfe\n"[..], &b"caf\xe9 \xff\xfe"[..]),
            (b"one\0two", b"one"),
        ] {
            let (done, told) = heard(DEV, || write("ifalias", written));
            if done != Ok(()) || told.len() != 1 || dev()?.ifalias != alias {
                return Err("an alias was refused, or is another one than was written");
            }
            if iface::attrs::alias_of(0, DEV).as_deref() != Some(alias) {
                return Err("IFLA_IFALIAS has another alias than was written");
            }
        }
        Ok(())
    })();
    iface::unregister(DEV);
    result(outcome)
}
kernel_test_in!("net/iface_attrs", smoke_attrs_alias_is_any_bytes);

/// `netdev_store`, `tx_queue_len_store` and `carrier_store`: CAP_NET_ADMIN over the
/// namespace of the device, and over the host for what is the host's.
fn smoke_attrs_ask_who_writes() -> TestResult {
    iface::register(DEV, MAC, discard);
    let of_namespace = |net: Option<u64>| net == Some(0);
    let mut outcome = Ok(());
    for (attr, nobody, admin) in [
        ("mtu", EPERM, Ok(())),
        ("flags", EPERM, Ok(())),
        ("ifalias", EPERM, Ok(())),
        ("netdev_group", EPERM, Ok(())),
        ("tx_queue_len", EPERM, Err(EPERM)),
        ("gro_flush_timeout", EPERM, Err(EPERM)),
        ("napi_defer_hard_irqs", EPERM, Err(EPERM)),
        ("proto_down", EPERM, Err(EOPNOTSUPP)),
        ("carrier", EOPNOTSUPP, Err(EOPNOTSUPP)),
    ] {
        // What the device has, or nothing of consequence.
        let data: &[u8] = if attr == "mtu" { b"1500" } else { b"0" };
        if store(DEV, attr, data, &|_| false) != Err(nobody)
            || store(DEV, attr, data, &of_namespace) != admin
        {
            outcome = Err(attr);
        }
    }
    iface::unregister(DEV);
    result(outcome)
}
kernel_test_in!("net/iface_attrs", smoke_attrs_ask_who_writes);

/// `dummy_change_carrier`, and `netif_change_proto_down` of a macvlan device: it has
/// no carrier while it is set, and that of its lower device afterwards.
fn smoke_attrs_carrier_and_proto_down() -> TestResult {
    const LOWER: &str = "sysattrl0";
    const OTHER: &str = "sysattrm0";
    let carrier = |name: &str| iface::lookup(name).is_some_and(|dev| dev.carrier);
    let add = |kind: &str, name: &str| {
        let ops = rtnl_link_ops_get(kind).ok_or("no such kind")?;
        let req = LinkReq {
            ifname: Some(name),
            link: iface::ifindex_of(LOWER),
            ..LinkReq::default()
        };
        (ops.newlink)(&req, None).map_err(|_| "the device was not made")
    };
    let set = |name: &str, attr: &str, data: &[u8]| store(name, attr, data, &|_| true);
    let outcome = (|| {
        add("dummy", LOWER)?;
        add("macvlan", OTHER)?;
        if set(LOWER, "carrier", b"0") != Err(EINVAL) {
            return Err("the carrier of a closed device was set");
        }
        iface::set_link_state(LOWER, true);
        iface::set_link_state(OTHER, true);
        if set(OTHER, "proto_down", b"1") != Ok(()) || carrier(OTHER) {
            return Err("proto_down left a macvlan device its carrier");
        }
        // What the lower device tells meanwhile does not bring it back.
        let toggled = set(LOWER, "carrier", b"0").and_then(|()| set(LOWER, "carrier", b"1"));
        if toggled != Ok(()) || !carrier(LOWER) || carrier(OTHER) {
            return Err("a macvlan device has a carrier while proto_down is set");
        }
        if set(OTHER, "proto_down", b"0") != Ok(()) || !carrier(OTHER) {
            return Err("the carrier did not come back");
        }
        let lost = set(LOWER, "carrier", b"0");
        iface::linkwatch_run_queue();
        if lost != Ok(()) || carrier(LOWER) || carrier(OTHER) {
            return Err("a dummy device kept its carrier");
        }
        if set(OTHER, "proto_down", b"0") != Ok(()) || carrier(OTHER) {
            return Err("a macvlan device has a carrier that its lower device has not");
        }
        if set(LOWER, "carrier", b"1") != Ok(()) || !carrier(LOWER) {
            return Err("a dummy device did not get its carrier back");
        }
        Ok(())
    })();
    for (kind, name) in [("macvlan", OTHER), ("dummy", LOWER)] {
        if let Some(dellink) = rtnl_link_ops_get(kind).and_then(|ops| ops.dellink) {
            let _ = dellink(name);
        }
    }
    result(outcome)
}
kernel_test_in!("net/iface_attrs", smoke_attrs_carrier_and_proto_down);
