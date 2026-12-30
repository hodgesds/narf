// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `intel-rapl` powercap smokes (`power/powercap`): zones built over a fake
//! MSR file in a private sysfs root, checked against the values
//! intel_rapl_common.c derives from the same registers.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

static FAKE_MSRS: IrqSafeSpinLock<Vec<(u32, u64)>> = IrqSafeSpinLock::new(Vec::new());

fn fake_read(msr: u32) -> Option<u64> {
    FAKE_MSRS
        .lock()
        .iter()
        .find(|(m, _)| *m == msr)
        .map(|(_, v)| *v)
}

fn set_msrs(regs: &[(u32, u64)]) {
    let mut g = FAKE_MSRS.lock();
    g.clear();
    g.extend_from_slice(regs);
}

fn dir(root: &TcbArc<Kobject>, path: &[&str]) -> Result<TcbArc<Kobject>, &'static str> {
    let mut k = root.clone();
    for p in path {
        k = k.get_child(p).ok_or("zone directory missing")?;
    }
    Ok(k)
}

fn read(k: &Kobject, name: &str) -> Result<String, FsError> {
    k.attr_show_result(name)
}

fn text(k: &Kobject, name: &str) -> String {
    read(k, name).unwrap_or_else(|_| String::from("<err>"))
}

fn check(cond: bool, why: &'static str) -> Result<(), &'static str> {
    if cond {
        Ok(())
    } else {
        Err(why)
    }
}

const ZONE: [&str; 4] = ["devices", "virtual", "powercap", "intel-rapl"];

/// Power unit 1/8 W, energy unit 2^-14 J (61035 pJ), time unit 2^-10 s.
const INTEL_UNITS: u64 = 0x000A_0E03;

fn intel_pl4() -> Result<(), &'static str> {
    // PL1 15 W enabled, window Y=10 F=1; PL2 25 W enabled, window Y=1 F=0.
    let pkg_limit = 120 | 1 << 15 | 0x2A << 17 | 200 << 32 | 1 << 47 | 0x01 << 49;
    set_msrs(&[
        (MSR_RAPL_POWER_UNIT, INTEL_UNITS),
        (MSR_PKG_ENERGY_STATUS, 0xFFFF_0000_0001_0000),
        (MSR_PKG_POWER_LIMIT, pkg_limit),
        (MSR_PKG_POWER_INFO, 120 | 400 << 32),
        (MSR_VR_CURRENT_CONFIG, 0xE280),
        (MSR_PP0_ENERGY_STATUS, 1000),
        (MSR_PP0_POWER_LIMIT, 0),
        // A zero counter: no uncore zone. DRAM faults: no dram zone.
        (MSR_PP1_ENERGY_STATUS, 0),
        (MSR_PLATFORM_ENERGY_STATUS, 5),
    ]);
    let root = Kobject::new_root("sys");
    check(
        publish(&root, Defaults::CorePl4, fake_read),
        "publish failed",
    )?;

    let ct = dir(&root, &ZONE)?;
    check(
        text(&ct, "enabled") == "1\n",
        "control type enabled is not 1",
    )?;
    check(
        ct.attr_store("enabled", b"0") == Some(Err(FsError::NotImplemented))
            && ct.attr_store("enabled", b"x") == Some(Err(FsError::InvalidData)),
        "control type enabled store differs from enabled_store",
    )?;
    check(
        ct.get_symlink("subsystem").as_deref() == Some("../../../../class/powercap")
            && ct.has_attr("uevent"),
        "control type is not a powercap device",
    )?;

    let pkg = dir(&root, &[ZONE[0], ZONE[1], ZONE[2], ZONE[3], "intel-rapl:0"])?;
    check(text(&pkg, "name") == "package-0\n", "package name")?;
    check(
        text(&pkg, "energy_uj") == "3999989\n" && pkg.attr_mode("energy_uj") == Some(0o400),
        "package energy_uj (65536 x 61035 pJ, 0400)",
    )?;
    check(
        text(&pkg, "max_energy_range_uj") == "262143328850\n",
        "max_energy_range_uj",
    )?;
    check(text(&pkg, "enabled") == "1\n", "package PL1 is enabled")?;
    for (attr, want) in [
        ("constraint_0_name", "long_term\n"),
        ("constraint_0_power_limit_uw", "15000000\n"),
        ("constraint_0_time_window_us", "1249280\n"),
        ("constraint_0_max_power_uw", "15000000\n"),
        ("constraint_1_name", "short_term\n"),
        ("constraint_1_power_limit_uw", "25000000\n"),
        ("constraint_1_time_window_us", "1952\n"),
        ("constraint_1_max_power_uw", "50000000\n"),
        ("constraint_2_name", "peak_power\n"),
        ("constraint_2_power_limit_uw", "80000000\n"),
        ("constraint_2_max_power_uw", "100000000\n"),
    ] {
        check(text(&pkg, attr) == want, "package constraint value")?;
    }
    check(
        read(&pkg, "constraint_2_time_window_us") == Err(FsError::NoData),
        "PL4 has no time window: ENODATA",
    )?;
    check(
        pkg.attr_store("constraint_0_power_limit_uw", b"10000000\n") == Some(Err(FsError::NoData))
            && pkg.attr_store("constraint_0_time_window_us", b"-1")
                == Some(Err(FsError::InvalidData))
            && !pkg.attr_is_writable("constraint_0_max_power_uw")
            && !pkg.attr_is_writable("energy_uj"),
        "constraint stores",
    )?;

    let core = pkg.get_child("intel-rapl:0:0").ok_or("no core zone")?;
    check(text(&core, "name") == "core\n", "core name")?;
    check(text(&core, "energy_uj") == "61035\n", "core energy_uj")?;
    check(
        text(&core, "enabled") == "0\n"
            && text(&core, "constraint_0_time_window_us") == "976\n"
            && read(&core, "constraint_0_max_power_uw") == Err(FsError::NoData)
            && !core.has_attr("constraint_1_name"),
        "core constraint (PL1 only, no POWER_INFO)",
    )?;
    check(
        core.get_symlink("subsystem").as_deref() == Some("../../../../../../class/powercap"),
        "core subsystem link",
    )?;
    check(
        pkg.get_child("intel-rapl:0:1").is_none(),
        "uncore / dram must be absent",
    )?;

    let psys = ct.get_child("intel-rapl:1").ok_or("no psys zone")?;
    check(
        text(&psys, "name") == "psys\n"
            && text(&psys, "enabled") == "0\n"
            && !psys.has_attr("constraint_0_name"),
        "psys without a readable limit register",
    )?;

    let class = dir(&root, &["class", "powercap"])?;
    for (link, target) in [
        ("intel-rapl", "../../devices/virtual/powercap/intel-rapl"),
        (
            "intel-rapl:0",
            "../../devices/virtual/powercap/intel-rapl/intel-rapl:0",
        ),
        (
            "intel-rapl:0:0",
            "../../devices/virtual/powercap/intel-rapl/intel-rapl:0/intel-rapl:0:0",
        ),
        (
            "intel-rapl:1",
            "../../devices/virtual/powercap/intel-rapl/intel-rapl:1",
        ),
    ] {
        check(
            class.get_symlink(link).as_deref() == Some(target),
            "class/powercap link",
        )?;
    }
    check(
        class.symlink_names().len() == 4,
        "extra class/powercap links",
    )
}

fn locked_server() -> Result<(), &'static str> {
    set_msrs(&[
        (MSR_RAPL_POWER_UNIT, INTEL_UNITS),
        (MSR_PKG_ENERGY_STATUS, 7),
        // PL1 enabled but the register is locked.
        (MSR_PKG_POWER_LIMIT, 120 | 1 << 15 | 1 << 63),
        (MSR_PP1_ENERGY_STATUS, 9),
        (MSR_PP1_POWER_LIMIT, 1 << 15),
        (MSR_DRAM_ENERGY_STATUS, 1000),
        (MSR_DRAM_POWER_LIMIT, 1 << 15 | 1 << 31),
        (MSR_DRAM_POWER_INFO, 80),
    ]);
    let root = Kobject::new_root("sys");
    check(
        publish(&root, Defaults::HswServer, fake_read),
        "publish failed",
    )?;
    let pkg = dir(&root, &[ZONE[0], ZONE[1], ZONE[2], ZONE[3], "intel-rapl:0"])?;
    check(
        text(&pkg, "enabled") == "0\n",
        "a locked PL1 reads as disabled",
    )?;
    check(
        text(&pkg, "constraint_0_power_limit_uw") == "15000000\n"
            && !pkg.has_attr("constraint_2_name"),
        "locked limit still shown; no PL4 on this model",
    )?;
    let uncore = pkg
        .get_child("intel-rapl:0:0")
        .ok_or("uncore must take id 0")?;
    check(
        text(&uncore, "name") == "uncore\n" && text(&uncore, "enabled") == "1\n",
        "uncore zone",
    )?;
    let dram = pkg
        .get_child("intel-rapl:0:1")
        .ok_or("dram must take id 1")?;
    check(
        text(&dram, "name") == "dram\n"
            && text(&dram, "energy_uj") == "15300\n"
            && text(&dram, "max_energy_range_uj") == "65712999613\n",
        "dram counts in 15.3 uJ (dram_domain_energy_unit)",
    )?;
    check(
        text(&dram, "enabled") == "0\n" && text(&dram, "constraint_0_max_power_uw") == "10000000\n",
        "dram lock bit 31 and THERMAL_SPEC_POWER",
    )
}

fn amd() -> Result<(), &'static str> {
    set_msrs(&[
        // Energy unit 2^-16 J (15258 pJ).
        (MSR_AMD_RAPL_POWER_UNIT, 0x000A_1003),
        (MSR_AMD_PKG_ENERGY_STATUS, 16),
        (0xC001_029A, 1234),
        // The Intel registers must not be consulted.
        (MSR_RAPL_POWER_UNIT, INTEL_UNITS),
        (MSR_PKG_POWER_LIMIT, 1 << 15),
    ]);
    let root = Kobject::new_root("sys");
    check(publish(&root, Defaults::Amd, fake_read), "publish failed")?;
    let pkg = dir(&root, &[ZONE[0], ZONE[1], ZONE[2], ZONE[3], "intel-rapl:0"])?;
    check(
        text(&pkg, "name") == "package-0\n"
            && text(&pkg, "energy_uj") == "244\n"
            && text(&pkg, "max_energy_range_uj") == "65532610987\n",
        "AMD package counter",
    )?;
    check(
        text(&pkg, "enabled") == "0\n" && !pkg.has_attr("constraint_0_name"),
        "AMD has no power limits",
    )?;
    check(
        pkg.child_names().is_empty(),
        "the per-core AMD counter is not published",
    )
}

fn absent() -> Result<(), &'static str> {
    // No unit register (QEMU), then no package counter.
    set_msrs(&[(MSR_PKG_ENERGY_STATUS, 1)]);
    let root = Kobject::new_root("sys");
    check(
        !publish(&root, Defaults::Core, fake_read),
        "published without units",
    )?;
    set_msrs(&[
        (MSR_RAPL_POWER_UNIT, INTEL_UNITS),
        (MSR_PP0_ENERGY_STATUS, 1),
    ]);
    check(
        !publish(&root, Defaults::Core, fake_read),
        "published without a package",
    )?;
    check(
        root.child_names().is_empty(),
        "a failed probe left directories",
    )
}

fn model_table() -> Result<(), &'static str> {
    for (vendor, family, model, want) in [
        (Vendor::Intel, 6, 0x9A, Some(Defaults::CorePl4)),
        (Vendor::Intel, 6, 0x8E, Some(Defaults::Core)),
        (Vendor::Intel, 6, 0x55, Some(Defaults::HswServer)),
        (Vendor::Intel, 6, 0x8F, Some(Defaults::SprServer)),
        (Vendor::Intel, 18, 0x01, Some(Defaults::CorePl4)),
        (Vendor::Intel, 6, 0x37, None),
        (Vendor::Intel, 6, 0x01, None),
        (Vendor::Amd, 0x19, 0x50, Some(Defaults::Amd)),
        (Vendor::Amd, 0x15, 0x02, None),
        (Vendor::Unknown, 6, 0x9A, None),
    ] {
        check(
            defaults_for(vendor, family, model) == want,
            "rapl_ids entry",
        )?;
    }
    Ok(())
}

fn powercap_intel_rapl_zones() -> TestResult {
    let r = intel_pl4()
        .and_then(|()| locked_server())
        .and_then(|()| amd())
        .and_then(|()| absent())
        .and_then(|()| model_table());
    set_msrs(&[]);
    match r {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("power/powercap", powercap_intel_rapl_zones);
