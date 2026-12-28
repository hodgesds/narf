// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI device enumeration: drivers/acpi/scan.c (acpi_bus_scan,
// acpi_set_pnp_ids, acpi_device_set_name), drivers/acpi/glue.c
// (acpi_find_child_device), ACPICA utids.c / nsrepair2.c.
// Linux kernel credits: see LICENSES.md.

//! `acpi_scan` over a synthetic namespace: names, parents, IDs and the
//! recorded identification objects, `_DEP` postponement, power resources
//! named before their first consumer, the fixed-feature buttons, and the
//! `_ADR` child scoring of `acpi_find_child_device`.

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

/// `op` followed by a PkgLength (ACPI 6.5 §20.2.4) covering `body`.
fn pkg(op: &[u8], body: &[u8]) -> Vec<u8> {
    let mut n = 1;
    while n < 4 && body.len() + n >= [1 << 6, 1 << 12, 1 << 20][n - 1] {
        n += 1;
    }
    let total = body.len() + n;
    let mut out = op.to_vec();
    if n == 1 {
        out.push(total as u8);
    } else {
        out.push(((n - 1) << 6) as u8 | (total & 0xf) as u8);
        for i in 0..n - 1 {
            out.push((total >> (4 + 8 * i)) as u8);
        }
    }
    out.extend_from_slice(body);
    out
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn scope(path: &[u8], body: &[u8]) -> Vec<u8> {
    pkg(&[0x10], &cat(&[path, body]))
}

fn device(seg: &[u8; 4], body: &[u8]) -> Vec<u8> {
    pkg(&[0x5b, 0x82], &cat(&[seg, body]))
}

fn processor(seg: &[u8; 4], id: u8) -> Vec<u8> {
    pkg(&[0x5b, 0x83], &cat(&[seg, &[id, 0x10, 0x04, 0, 0, 6]]))
}

fn power_resource(seg: &[u8; 4], body: &[u8]) -> Vec<u8> {
    pkg(&[0x5b, 0x84], &cat(&[seg, &[0, 0, 0], body]))
}

fn thermal_zone(seg: &[u8; 4]) -> Vec<u8> {
    pkg(&[0x5b, 0x85], seg)
}

fn name(seg: &[u8; 4], value: &[u8]) -> Vec<u8> {
    cat(&[&[0x08], seg, value])
}

fn method(seg: &[u8; 4], argc: u8, code: &[u8]) -> Vec<u8> {
    pkg(&[0x14], &cat(&[seg, &[argc], code]))
}

fn dword(v: u32) -> Vec<u8> {
    cat(&[&[0x0c], &v.to_le_bytes()])
}

fn string(s: &str) -> Vec<u8> {
    cat(&[&[0x0d], s.as_bytes(), &[0]])
}

fn package(elements: &[&[u8]]) -> Vec<u8> {
    pkg(
        &[0x12],
        &cat(&[&[elements.len() as u8], &elements.concat()]),
    )
}

fn buffer(bytes: &[u8]) -> Vec<u8> {
    pkg(&[0x11], &cat(&[&[0x0a, bytes.len() as u8], bytes]))
}

/// EisaId("PNP0A08") and friends, as ASL compiles them.
const PNP0A08: u32 = 0x080a_d041;
const PNP0A03: u32 = 0x030a_d041;
const PNP0C09: u32 = 0x090c_d041;
const PNP0C0A: u32 = 0x0a0c_d041;
const PNP0D80: u32 = 0x800d_d041;

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// The ID helpers: `acpi_ex_eisa_id_to_string`, `acpi_ns_repair_HID`,
/// `acpi_ex_pci_cls_to_string`, the `_STR` decode and full pathnames.
fn smoke_acpi_scan_id_formats() -> TestResult {
    result((|| {
        check(
            eisa_id_to_string(u64::from(PNP0A08)) == "PNP0A08",
            "EISA ID",
        )?;
        check(
            eisa_id_to_string(0x1_0000_0000 | u64::from(PNP0C09)) == "PNP0C09",
            "EISA ID above 32 bits not truncated",
        )?;
        check(repair_id("*pnp0c0a") == "PNP0C0A", "_HID repair")?;
        check(repair_id("**ab") == "*AB", "repair drops one asterisk")?;
        let cls = Value::Package(crate::shared::shared_vec_of([
            Value::Integer(0x01),
            Value::Integer(0x06),
            Value::Integer(0x01),
        ]));
        check(class_code(&cls).as_deref() == Some("010601"), "_CLS")?;
        let short = Value::Package(crate::shared::shared_vec_of([
            Value::Integer(0x0c),
            Value::String(crate::shared::SharedString::new()),
        ]));
        check(
            class_code(&short).as_deref() == Some("0C0000"),
            "short _CLS",
        )?;
        check(
            unique_id(&Value::Integer(17)).as_deref() == Some("17"),
            "_UID integer",
        )?;
        check(
            utf16le_description(b"A\0B\0\0\0C\0") == "AB",
            "_STR stops at NUL",
        )?;
        check(
            utf16le_description(&[0x3d, 0xd8, b'x', 0, 0xe9, 0]) == "x\u{e9}",
            "_STR unpaired surrogate not dropped",
        )?;
        check(acpi_full_pathname("\\") == "\\", "root pathname")?;
        check(
            acpi_full_pathname("\\_SB.PCI0.EC") == "\\_SB_.PCI0.EC__",
            "pathname padding",
        )?;
        Ok(())
    })())
}
kernel_test_in!("aml/acpi_scan", smoke_acpi_scan_id_formats);

fn fixture() -> Vec<u8> {
    let rp01 = device(
        b"RP01",
        &cat(&[
            &name(b"_ADR", &dword(0x001c_0000)),
            &name(b"_PR0", &package(&[b"PXP0"])),
            &name(b"_PR3", &package(&[b"PXP0", b"PXP0"])),
            &power_resource(b"PXP0", &method(b"_STA", 0, &[0xa4, 0x01])),
            &device(b"PXSX", &name(b"_ADR", &[0x00])),
        ]),
    );
    let pci0 = device(
        b"PCI0",
        &cat(&[
            &name(b"_HID", &dword(PNP0A08)),
            &name(b"_CID", &dword(PNP0A03)),
            &name(b"_UID", &[0x00]),
            &name(b"_BBN", &[0x00]),
            &device(
                b"GFX0",
                &cat(&[
                    &name(b"_ADR", &dword(0x0002_0000)),
                    &method(b"_DOS", 1, &[]),
                ]),
            ),
            &rp01,
            &device(
                b"DUP1",
                &cat(&[&name(b"_ADR", &dword(0x0014_0000)), &name(b"_STA", &[0x00])]),
            ),
            &device(b"DUP2", &name(b"_ADR", &dword(0x0014_0000))),
        ]),
    );
    let sb = cat(&[
        &pci0,
        &device(
            b"EC0_",
            &cat(&[&name(b"_HID", &dword(PNP0C09)), &name(b"_UID", &[0x01])]),
        ),
        &device(
            b"SCU0",
            &cat(&[
                &name(b"_HID", &string("intc1026")),
                &name(b"_STA", &[0x0a, 0x0b]),
                &name(b"_STR", &buffer(b"S\0C\0U\0\0\0")),
                &name(b"_SUN", &[0x0a, 0x07]),
            ]),
        ),
        &device(
            b"BAT0",
            &cat(&[
                &name(b"_HID", &dword(PNP0C0A)),
                &name(b"_DEP", &package(&[b"\\\x2e_SB_EC0_"])),
                &device(b"BCHD", &name(b"_HID", &string("XYZ0002"))),
            ]),
        ),
        &device(b"PEP0", &name(b"_HID", &dword(PNP0D80))),
        &device(
            b"DEV1",
            &cat(&[
                &name(b"_HID", &string("XYZ0001")),
                &name(b"_DEP", &package(&[b"\\\x2e_SB_PEP0"])),
            ]),
        ),
        &device(b"NOID", &name(b"_STA", &[0x00])),
        &device(b"DOCK", &method(b"_DCK", 1, &[])),
        &device(
            b"CLS0",
            &cat(&[
                &name(b"_HID", &string("XYZ0004")),
                &name(b"_CID", &package(&[&string("ab01"), &dword(PNP0A03)])),
                &name(b"_CLS", &package(&[&[0x01], &[0x0a, 0x06], &[0x01]])),
            ]),
        ),
    ]);
    cat(&[
        &scope(b"\\_PR_", &processor(b"CPU0", 1)),
        &scope(b"\\_SB_", &sb),
        &scope(b"\\_TZ_", &thermal_zone(b"TZ00")),
    ])
}

fn scan_fixture(flags: Option<u32>) -> Result<Vec<AcpiDevice>, &'static str> {
    crate::__parse_body_for_test(&fixture(), "\\").map_err(|_| "fixture parse")?;
    Ok(scan_namespace(flags))
}

fn by_name<'a>(devices: &'a [AcpiDevice], name: &str) -> Result<&'a AcpiDevice, &'static str> {
    devices
        .iter()
        .find(|d| d.name == name)
        .ok_or("expected device missing")
}

fn parent_name(devices: &[AcpiDevice], dev: &AcpiDevice) -> Option<String> {
    dev.parent.map(|p| devices[p].name.clone())
}

/// Names, order and parents as `acpi_bus_scan` + `acpi_bus_scan_fixed`
/// produce them.
fn smoke_acpi_scan_names_and_parents() -> TestResult {
    // SAFETY: kernel smokes serialize namespace use.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        let devices = scan_fixture(Some(0))?;
        let names: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
        let want = [
            "LNXSYSTM:00",
            "LNXCPU:00",
            "LNXSYBUS:00",
            "PNP0A08:00",
            "LNXVIDEO:00",
            // RP01's _PR0 resource is added before RP01 itself.
            "LNXPOWER:00",
            "device:00",
            "device:01",
            "device:02",
            "device:03",
            "PNP0C09:00",
            "INTC1026:00",
            "PNP0D80:00",
            "XYZ0001:00",
            "device:04",
            "LNXDOCK:00",
            "XYZ0004:00",
            "LNXSYBUS:01",
            "LNXTHERM:00",
            // _DEP on the EC postpones the battery and its subtree.
            "PNP0C0A:00",
            "XYZ0002:00",
            "LNXPWRBN:00",
            "LNXSLPBN:00",
        ];
        check(
            names == want,
            "scan order or names differ from acpi_bus_scan",
        )?;
        let parent = |n: &str| by_name(&devices, n).map(|d| parent_name(&devices, d));
        check(parent("LNXSYSTM:00")?.is_none(), "root has a parent")?;
        check(
            parent("LNXCPU:00")?.as_deref() == Some("LNXSYSTM:00"),
            "processor parent",
        )?;
        check(
            parent("LNXPOWER:00")?.as_deref() == Some("PNP0A08:00"),
            "power resource parent is not the nearest existing device",
        )?;
        check(
            parent("device:01")?.as_deref() == Some("device:00"),
            "PXSX parent",
        )?;
        check(
            parent("XYZ0002:00")?.as_deref() == Some("PNP0C0A:00"),
            "postponed child parent",
        )?;
        check(
            parent("LNXTHERM:00")?.as_deref() == Some("LNXSYBUS:01"),
            "thermal zone parent",
        )?;
        check(
            parent("LNXPWRBN:00")?.as_deref() == Some("LNXSYSTM:00"),
            "fixed button parent",
        )?;
        check(
            by_name(&devices, "LNXPWRBN:00")?.handle.is_none(),
            "fixed button has a handle",
        )?;
        let hw_reduced = scan_namespace(Some(ACPI_FADT_HW_REDUCED));
        check(
            !hw_reduced
                .iter()
                .any(|d| d.bus_type == BusType::PowerButton),
            "fixed button on HW-reduced firmware",
        )?;
        let cm_buttons = scan_namespace(Some(ACPI_FADT_POWER_BUTTON | ACPI_FADT_SLEEP_BUTTON));
        check(
            cm_buttons.len() == want.len() - 2,
            "fixed button despite a control-method button",
        )?;
        Ok(())
    })())
}
kernel_test_in!("aml/acpi_scan", smoke_acpi_scan_names_and_parents);

/// The recorded identification objects.
fn smoke_acpi_scan_recorded_objects() -> TestResult {
    // SAFETY: kernel smokes serialize namespace use.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        let devices = scan_fixture(None)?;
        let pci0 = by_name(&devices, "PNP0A08:00")?;
        check(pci0.ids == ["PNP0A08", "PNP0A03"], "PCI0 ids")?;
        check(pci0.uid.as_deref() == Some("0"), "PCI0 _UID")?;
        check(pci0.pci_root == Some((0, 0)), "PCI0 root bus")?;
        check(pci0.path().as_deref() == Some("\\_SB_.PCI0"), "PCI0 path")?;
        check(
            pci0.pnp_modalias() == "acpi:PNP0A08:PNP0A03:",
            "PCI0 modalias",
        )?;
        check(
            pci0.cid == Evaluated::Value(alloc::vec![String::from("PNP0A03")]),
            "PCI0 cid",
        )?;
        let gfx = by_name(&devices, "LNXVIDEO:00")?;
        check(gfx.backlight && gfx.adr == Some(0x2_0000), "video device")?;
        check(!gfx.platform_id && !gfx.sta.exists(), "video device ids")?;
        let rp01 = by_name(&devices, "device:00")?;
        let pxp0 = devices.iter().position(|d| d.name == "LNXPOWER:00");
        check(
            rp01.power_manageable
                && rp01.has_power_resources
                && rp01.power_resources[0] == pxp0.into_iter().collect::<Vec<_>>()
                && rp01.power_resources[3].len() == 1,
            "RP01 power resources",
        )?;
        let pxp0 = by_name(&devices, "LNXPOWER:00")?;
        check(
            pxp0.sta == Evaluated::Value(1) && pxp0.status == ACPI_STA_DEFAULT,
            "power resource _STA",
        )?;
        let scu = by_name(&devices, "INTC1026:00")?;
        check(scu.ids == ["INTC1026"] && scu.platform_id, "SCU ids")?;
        check(scu.status == 0x0b && scu.present(), "SCU status")?;
        check(
            scu.description == Evaluated::Value(String::from("SCU")),
            "SCU _STR",
        )?;
        check(scu.sun == Evaluated::Value(7), "SCU _SUN")?;
        check(!scu.hrv.exists() && !scu.ejectable, "SCU optional objects")?;
        let noid = by_name(&devices, "device:04")?;
        check(
            noid.status == 0 && !noid.present() && noid.ids.is_empty(),
            "NOID status",
        )?;
        check(noid.pnp_modalias().is_empty(), "NOID modalias")?;
        let cls = by_name(&devices, "XYZ0004:00")?;
        check(
            cls.ids == ["XYZ0004", "AB01", "PNP0A03", "010601"],
            "_CID / _CLS id order",
        )?;
        let ec = by_name(&devices, "PNP0C09:00")?;
        check(ec.uid.as_deref() == Some("1"), "EC _UID")?;
        let dock = by_name(&devices, "LNXDOCK:00")?;
        check(dock.ids == ["LNXDOCK"], "dock ids")?;
        let sb = by_name(&devices, "LNXSYBUS:00")?;
        check(sb.handle.as_deref() == Some("\\_SB"), "\\_SB handle")?;
        Ok(())
    })())
}
kernel_test_in!("aml/acpi_scan", smoke_acpi_scan_recorded_objects);

/// `acpi_find_child_device`: a present child without `_STA` beats one
/// whose `_STA` says absent; the PCI root matches its `_SEG` / `_BBN`.
fn smoke_acpi_scan_find_child() -> TestResult {
    // SAFETY: kernel smokes serialize namespace use.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        let devices = scan_fixture(None)?;
        let root = pci_root(&devices, 0, 0).ok_or("no PCI root")?;
        check(devices[root].name == "PNP0A08:00", "PCI root")?;
        check(
            pci_root(&devices, 0, 1).is_none(),
            "PCI root on the wrong bus",
        )?;
        let child = |adr, check_children| {
            find_child_device(&devices, root, adr, check_children).map(|i| devices[i].name.as_str())
        };
        check(
            child(0x2_0000, false) == Some("LNXVIDEO:00"),
            "GFX0 by _ADR",
        )?;
        check(
            child(0x14_0000, false) == Some("device:03"),
            "absent DUP1 chosen",
        )?;
        check(
            child(0x1c_0000, true) == Some("device:00"),
            "bridge with children",
        )?;
        check(
            child(0x1f_0000, false).is_none(),
            "match for a missing _ADR",
        )?;
        let rp01 = devices
            .iter()
            .position(|d| d.name == "device:00")
            .ok_or("RP01")?;
        check(
            find_child_device(&devices, rp01, 0, false).map(|i| devices[i].name.as_str())
                == Some("device:01"),
            "PXSX under RP01",
        )?;
        Ok(())
    })())
}
kernel_test_in!("aml/acpi_scan", smoke_acpi_scan_find_child);

/// `acpi_device_get_busid`: the NameSeg with at most two trailing `_`
/// dropped; `ACPI` for the root.
fn smoke_acpi_scan_device_bid() -> TestResult {
    let cases = [
        ("\\", "ACPI"),
        ("\\_SB.PCI0.LPCB.EC0.BAT0", "BAT0"),
        ("\\_SB.PCI0.LPCB.EC0", "EC0"),
        ("\\_SB.AC", "AC"),
        ("\\_SB.A", "A_"),
        ("\\_TZ.TZ00", "TZ00"),
        ("\\_SB", "_SB"),
    ];
    for (handle, bid) in cases {
        if acpi_device_bid(handle) != bid {
            return TestResult::Fail("bus id differs from acpi_device_get_busid");
        }
    }
    TestResult::Pass
}
kernel_test_in!("aml/acpi_scan", smoke_acpi_scan_device_bid);
