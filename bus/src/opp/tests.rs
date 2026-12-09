// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! OPP table smokes: `drivers/opp/core.c` ordering, duplicates, lookups,
//! availability and notifiers, and `drivers/opp/of.c` parsing of v2 and v1
//! Devicetree tables.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

/// A flattened Devicetree: `(name, props, children)` nodes under `/`.
struct Node<'a>(&'a str, &'a [(&'a str, &'a [u8])], &'a [Node<'a>]);

fn blob(root: &[Node<'_>]) -> Vec<u8> {
    use narf_firmware_fdt as fdt;
    fn pad(s: &mut Vec<u8>) {
        while s.len() % 4 != 0 {
            s.push(0);
        }
    }
    fn emit(s: &mut Vec<u8>, strings: &mut Vec<u8>, n: &Node<'_>) {
        s.extend_from_slice(&fdt::FDT_BEGIN_NODE.to_be_bytes());
        s.extend_from_slice(n.0.as_bytes());
        s.push(0);
        pad(s);
        for (name, value) in n.1 {
            let off = strings.len() as u32;
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            s.extend_from_slice(&fdt::FDT_PROP.to_be_bytes());
            s.extend_from_slice(&(value.len() as u32).to_be_bytes());
            s.extend_from_slice(&off.to_be_bytes());
            s.extend_from_slice(value);
            pad(s);
        }
        for c in n.2 {
            emit(s, strings, c);
        }
        s.extend_from_slice(&fdt::FDT_END_NODE.to_be_bytes());
    }
    let (mut s, mut strings) = (Vec::new(), Vec::new());
    emit(&mut s, &mut strings, &Node("", &[], root));
    s.extend_from_slice(&fdt::FDT_END.to_be_bytes());
    let off_struct = 56u32;
    let off_strings = off_struct + s.len() as u32;
    let total = off_strings + strings.len() as u32;
    let mut out = Vec::new();
    for v in [
        fdt::FDT_MAGIC,
        total,
        off_struct,
        off_strings,
        40,
        17,
        16,
        0,
        strings.len() as u32,
        s.len() as u32,
    ] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&s);
    out.extend_from_slice(&strings);
    out
}

const fn be32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

const fn be64(v: u64) -> [u8; 8] {
    v.to_be_bytes()
}

fn freqs(t: &OppTable) -> Vec<u64> {
    t.opps().iter().map(Opp::freq).collect()
}

/// `_opp_add` keeps the list ascending and drops an identical duplicate;
/// a duplicate with another voltage is `-EEXIST`. `ceil` / `floor` skip
/// unavailable points and miss with `-ERANGE`; enable / disable notify.
fn smoke_opp_dynamic_order_lookup_and_notify() -> TestResult {
    let t = OppTable::new();
    let events = Arc::new(AtomicU32::new(0));
    let e = events.clone();
    let id = t.register_notifier(Arc::new(move |ev, _| {
        let bit = match ev {
            OppEvent::Add => 1,
            OppEvent::Remove => 1 << 8,
            OppEvent::Enable => 1 << 16,
            OppEvent::Disable => 1 << 24,
            OppEvent::AdjustVoltage => 0,
        };
        e.fetch_add(bit, Ordering::AcqRel);
    }));
    for f in [400_000_000u64, 100_000_000, 200_000_000] {
        if t.add_dynamic(OppData::freq(f, 900_000)).is_err() {
            return TestResult::Fail("add_dynamic refused a new point");
        }
    }
    if freqs(&t) != [100_000_000, 200_000_000, 400_000_000] {
        return TestResult::Fail("OPP list is not ascending");
    }
    if t.add_dynamic(OppData::freq(200_000_000, 900_000)) != Ok(()) || t.count() != 3 {
        return TestResult::Fail("an identical duplicate must be dropped silently");
    }
    if t.add_dynamic(OppData::freq(200_000_000, 1_000_000)) != Err(OppError::Exists) {
        return TestResult::Fail("a duplicate with another voltage must be -EEXIST");
    }
    let ceil = |f| t.find_freq_ceil(f).map(|o| o.freq());
    let floor = |f| t.find_freq_floor(f).map(|o| o.freq());
    if ceil(150_000_000) != Ok(200_000_000)
        || ceil(0) != Ok(100_000_000)
        || ceil(500_000_000) != Err(OppError::Range)
        || floor(399_999_999) != Ok(200_000_000)
        || floor(u64::MAX) != Ok(400_000_000)
        || floor(99) != Err(OppError::Range)
    {
        return TestResult::Fail("ceil/floor differ from _compare_ceil/_compare_floor");
    }
    if t.disable(200_000_000).is_err() || t.count() != 2 {
        return TestResult::Fail("disable must drop the point from the available count");
    }
    if ceil(150_000_000) != Ok(400_000_000) || floor(399_999_999) != Ok(100_000_000) {
        return TestResult::Fail("lookups must skip an unavailable point");
    }
    if t.find_freq_exact(200_000_000, false).map(|o| o.freq()) != Ok(200_000_000)
        || t.find_freq_exact(200_000_000, true) != Err(OppError::Range)
    {
        return TestResult::Fail("find_freq_exact must match on availability");
    }
    if t.enable(200_000_000).is_err() || t.enable(200_000_000).is_err() {
        return TestResult::Fail("enable failed");
    }
    if t.disable(123) != Err(OppError::NoDevice) {
        return TestResult::Fail("disabling an unknown point must be -ENODEV");
    }
    if !t.remove(400_000_000) || t.remove(400_000_000) {
        return TestResult::Fail("dev_pm_opp_remove");
    }
    // 3 adds, 1 disable, 1 enable (the second was a no-op), 1 remove.
    if events.load(Ordering::Acquire) != 3 | (1 << 8) | (1 << 16) | (1 << 24) {
        return TestResult::Fail("notifier events differ");
    }
    if !t.unregister_notifier(id) || t.unregister_notifier(id) {
        return TestResult::Fail("unregister_notifier");
    }
    t.set_clk_count(2);
    if t.find_freq_ceil(0) != Err(OppError::Invalid) {
        return TestResult::Fail("a frequency lookup on a multi-clock table is -EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("bus/opp", smoke_opp_dynamic_order_lookup_and_notify);

/// An `operating-points-v2` table: rates and supplies (single and
/// triplet), `opp-suspend`, `turbo-mode`, the disabled child and the
/// `opp-supported-hw` filter, `clock-latency-ns`, and the shared table.
fn smoke_opp_of_v2_table() -> TestResult {
    let hz1 = be64(200_000_000);
    let hz2 = be64(400_000_000);
    let hz3 = be64(600_000_000);
    let hz4 = be64(800_000_000);
    let mv1 = be32(800_000);
    let mut mv2 = Vec::new();
    for v in [900_000u32, 850_000, 950_000] {
        mv2.extend_from_slice(&be32(v));
    }
    let mv3 = be32(1_000_000);
    let lat = be32(50_000);
    let hw = be32(0x2);
    let ph = be32(7);
    let fdt = blob(&[Node(
        "soc",
        &[],
        &[
            Node(
                "gpu-opp-table",
                &[
                    ("compatible", b"operating-points-v2\0"),
                    ("phandle", &ph),
                    ("opp-shared", &[]),
                ],
                &[
                    Node(
                        "opp-200000000",
                        &[("opp-hz", &hz1), ("opp-microvolt", &mv1)],
                        &[],
                    ),
                    Node(
                        "opp-400000000",
                        &[
                            ("opp-hz", &hz2),
                            ("opp-microvolt", &mv1),
                            ("opp-suspend", &[]),
                            ("clock-latency-ns", &lat),
                        ],
                        &[],
                    ),
                    Node(
                        "opp-600000000",
                        &[("opp-hz", &hz3), ("status", b"disabled\0")],
                        &[],
                    ),
                    Node(
                        "opp-800000000",
                        &[
                            ("opp-hz", &hz4),
                            ("opp-microvolt", &mv3),
                            ("opp-supported-hw", &hw),
                            ("turbo-mode", &[]),
                        ],
                        &[],
                    ),
                ],
            ),
            Node("gpu@1000", &[("operating-points-v2", &ph)], &[]),
            Node("gpu@2000", &[("operating-points-v2", &ph)], &[]),
        ],
    )]);
    let t = match of::add_table(&fdt, "/soc/gpu@1000") {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("the v2 table did not parse"),
    };
    if freqs(&t) != [200_000_000, 400_000_000] {
        return TestResult::Fail("disabled / unsupported points must be skipped");
    }
    let opps = t.opps();
    if opps[0].supplies
        != [Supply {
            u_volt: 800_000,
            u_volt_min: 800_000,
            u_volt_max: 800_000,
            u_amp: 0,
            u_watt: 0,
        }]
    {
        return TestResult::Fail("a single opp-microvolt is target = min = max");
    }
    if t.suspend_freq() != 400_000_000 || t.max_clock_latency_ns() != 50_000 {
        return TestResult::Fail("opp-suspend / clock-latency-ns");
    }
    if !t.shared() || t.of_node() != Some("/soc/gpu-opp-table") {
        return TestResult::Fail("opp-shared / table node");
    }
    match of::add_table(&fdt, "/soc/gpu@2000") {
        Ok(t2) if Arc::ptr_eq(&t, &t2) => {}
        _ => return TestResult::Fail("an opp-shared table must be built once (_managed_opp)"),
    }
    drop(t);
    // The platform declares hardware versions 0x3: both points that name
    // a matching version are in, the one that names none is out
    // (`_opp_is_supported`), and the triplet voltages are parsed.
    let hw1 = be32(0x1);
    let mut tri = Vec::new();
    for v in [1_000_000u32, 950_000, 1_050_000] {
        tri.extend_from_slice(&be32(v));
    }
    let fdt2 = blob(&[Node(
        "soc",
        &[],
        &[
            Node(
                "t",
                &[("phandle", &ph)],
                &[
                    Node(
                        "opp-1",
                        &[
                            ("opp-hz", &hz1),
                            ("opp-microvolt", &mv2),
                            ("opp-supported-hw", &hw1),
                        ],
                        &[],
                    ),
                    Node("opp-3", &[("opp-hz", &hz3)], &[]),
                    Node(
                        "opp-2",
                        &[
                            ("opp-hz", &hz4),
                            ("opp-microvolt", &tri),
                            ("opp-supported-hw", &hw),
                            ("turbo-mode", &[]),
                        ],
                        &[],
                    ),
                ],
            ),
            Node("dev@0", &[("operating-points-v2", &ph)], &[]),
        ],
    )]);
    let t = match of::add_table_indexed(&fdt2, "/soc/dev@0", 0, |t| t.set_supported_hw(&[0x3])) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("the supported-hw table did not parse"),
    };
    let opps = t.opps();
    if freqs(&t) != [200_000_000, 800_000_000] || !opps[1].turbo || opps[0].turbo {
        return TestResult::Fail("opp-supported-hw matching / turbo-mode");
    }
    if opps[0].supplies[0].u_volt_min != 850_000 || opps[1].supplies[0].u_volt_max != 1_050_000 {
        return TestResult::Fail("triplet opp-microvolt");
    }
    TestResult::Pass
}
kernel_test_in!("bus/opp", smoke_opp_of_v2_table);

/// Parse failures: a point with no key (`-ENODEV`), an `opp-hz` count
/// that does not match the clocks (`-EINVAL`), a table of only
/// unsupported points (`-ENOENT`), a device with neither binding
/// (`-ENODEV`); and the v1 `operating-points` pairs with
/// `voltage-tolerance`.
fn smoke_opp_of_errors_and_v1() -> TestResult {
    let ph = be32(3);
    let hz = be64(100_000_000);
    let mut two = Vec::new();
    two.extend_from_slice(&be64(1));
    two.extend_from_slice(&be64(2));
    let lvl = be32(5);
    let hw = be32(1);
    let parse = |children: &[Node<'_>]| {
        let fdt = blob(&[
            Node("t", &[("phandle", &ph)], children),
            Node("d", &[("operating-points-v2", &ph)], &[]),
        ]);
        of::add_table(&fdt, "/d").map(|t| freqs(&t))
    };
    if parse(&[Node("opp-a", &[("opp-microvolt", &lvl)], &[])]) != Err(OppError::NoDevice) {
        return TestResult::Fail("a point without opp-hz/bw/level must be -ENODEV");
    }
    if parse(&[Node("opp-a", &[("opp-hz", &two)], &[])]) != Err(OppError::Invalid) {
        return TestResult::Fail("two rates on a one-clock table must be -EINVAL");
    }
    if parse(&[Node(
        "opp-a",
        &[("opp-hz", &hz), ("opp-supported-hw", &hw)],
        &[],
    )]) != Err(OppError::NoEntry)
    {
        return TestResult::Fail("a table with no supported point must be -ENOENT");
    }
    if parse(&[Node("opp-a", &[("opp-level", &lvl)], &[])]) != Ok(alloc::vec![0]) {
        return TestResult::Fail("a level-only point is keyed by its level");
    }
    let tree = [Node("d", &[], &[])];
    if of::add_table(&blob(&tree), "/d").err() != Some(OppError::NoDevice)
        || of::add_table(&blob(&tree), "/nope").err() != Some(OppError::NoDevice)
    {
        return TestResult::Fail("no binding / no node must be -ENODEV");
    }
    // v1: <kHz µV> pairs, the window widened by voltage-tolerance (%).
    let mut pts = Vec::new();
    for v in [500_000u32, 1_000_000, 250_000, 900_000] {
        pts.extend_from_slice(&be32(v));
    }
    let tol = be32(10);
    let fdt = blob(&[Node(
        "d",
        &[("operating-points", &pts), ("voltage-tolerance", &tol)],
        &[],
    )]);
    let t = match of::add_table(&fdt, "/d") {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("v1 operating-points did not parse"),
    };
    let opps = t.opps();
    if freqs(&t) != [250_000_000, 500_000_000]
        || opps[0].supplies[0].u_volt_min != 810_000
        || opps[0].supplies[0].u_volt_max != 990_000
        || opps[0].dynamic
    {
        return TestResult::Fail("v1 points / voltage-tolerance differ");
    }
    let odd = be32(1);
    let fdt = blob(&[Node("d", &[("operating-points", &odd)], &[])]);
    if of::add_table(&fdt, "/d").err() != Some(OppError::Invalid) {
        return TestResult::Fail("an odd operating-points cell count must be -EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("bus/opp", smoke_opp_of_errors_and_v1);

/// `required-opps`: a parent table whose points name points of a child
/// table, from the Devicetree and built by hand, translated with
/// `dev_pm_opp_xlate_required_opp`.
fn smoke_opp_required_opps_xlate() -> TestResult {
    let (pp, cp, c1, c2) = (be32(10), be32(20), be32(21), be32(22));
    let (h1, h2) = (be64(1_000_000_000), be64(2_000_000_000));
    let (b1, b2) = (be64(100_000_000), be64(300_000_000));
    let fdt = blob(&[
        Node(
            "child-table",
            &[("phandle", &cp)],
            &[
                Node("opp-100", &[("opp-hz", &b1), ("phandle", &c1)], &[]),
                Node("opp-300", &[("opp-hz", &b2), ("phandle", &c2)], &[]),
            ],
        ),
        Node(
            "parent-table",
            &[("phandle", &pp)],
            &[
                Node("opp-1g", &[("opp-hz", &h1), ("required-opps", &c1)], &[]),
                Node("opp-2g", &[("opp-hz", &h2), ("required-opps", &c2)], &[]),
            ],
        ),
        Node("parent", &[("operating-points-v2", &pp)], &[]),
        Node("child", &[("operating-points-v2", &cp)], &[]),
    ]);
    let (Ok(parent), Ok(child)) = (
        of::add_table(&fdt, "/parent"),
        of::add_table(&fdt, "/child"),
    ) else {
        return TestResult::Fail("the linked tables did not parse");
    };
    let Ok(p2) = parent.find_freq_ceil(1_500_000_000) else {
        return TestResult::Fail("parent lookup");
    };
    match OppTable::xlate_required(&parent, &child, &p2) {
        Ok(o) if o.freq() == 300_000_000 => {}
        _ => return TestResult::Fail("the 2 GHz point requires the 300 MHz child point"),
    }
    let Ok(c) = child.find_freq_ceil(0) else {
        return TestResult::Fail("child lookup");
    };
    if OppTable::xlate_required(&child, &parent, &c) != Err(OppError::Invalid) {
        return TestResult::Fail("a table without required tables must be -EINVAL");
    }
    // The same link built by a driver.
    let (Ok(a), Ok(b)) = (
        OppTable::from_freqs(&[10, 20]),
        OppTable::from_freqs(&[5, 7, 9]),
    ) else {
        return TestResult::Fail("from_freqs");
    };
    if a.set_required(20, &b, 9).is_err() || a.set_required(30, &b, 5).is_ok() {
        return TestResult::Fail("set_required");
    }
    let (Ok(a20), Ok(a10)) = (a.find_freq_ceil(20), a.find_freq_ceil(10)) else {
        return TestResult::Fail("lookup");
    };
    if OppTable::xlate_required(&a, &b, &a20).map(|o| o.freq()) != Ok(9)
        || OppTable::xlate_required(&a, &b, &a10) != Err(OppError::NoDevice)
    {
        return TestResult::Fail("a driver-built required-opps link");
    }
    TestResult::Pass
}
kernel_test_in!("bus/opp", smoke_opp_required_opps_xlate);
