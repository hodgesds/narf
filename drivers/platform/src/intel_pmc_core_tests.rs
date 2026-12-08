// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `pmc_core/` over a fake PWRMBASE, against Linux 7.4-rc6
//! `drivers/platform/x86/intel/pmc/core.c` (`pmc_core_ppfear_show`,
//! `pmc_core_ltr_show`, `pmc_core_send_ltr_ignore`,
//! `pmc_core_substate_res_show`, `pmc_core_lpm_latch_mode_show` /
//! `_write`, `pmc_core_pkgc_show`, `pmc_core_pmc_get_low_power_modes`).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

/// A PWRMBASE window in memory, shared with the test.
#[derive(Clone)]
struct FakeRegs(Arc<IrqSafeSpinLock<Vec<u8>>>);

impl FakeRegs {
    fn new() -> Self {
        Self(Arc::new(IrqSafeSpinLock::new(vec![0; 0x2000])))
    }
    fn set(&self, offset: u32, value: u32) {
        let o = offset as usize;
        self.0.lock()[o..o + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn get(&self, offset: u32) -> u32 {
        let o = offset as usize;
        let g = self.0.lock();
        u32::from_le_bytes([g[o], g[o + 1], g[o + 2], g[o + 3]])
    }
}

impl Regs for FakeRegs {
    fn read32(&self, offset: u32) -> u32 {
        self.get(offset)
    }
    fn read8(&self, offset: u32) -> u8 {
        self.0.lock()[offset as usize]
    }
    fn write32(&self, offset: u32, value: u32) {
        self.set(offset, value);
    }
}

/// A TGL-map PMC with S0i2.0 and S0i3.0 enabled and no valid priority
/// register (the default order).
fn tgl_pmc() -> (Pmc, FakeRegs) {
    let regs = FakeRegs::new();
    regs.set(TGL_LPM_EN_OFFSET, 0b1001);
    (Pmc::new(&TGL_REG_MAP, Box::new(regs.clone())), regs)
}

fn pad(s: &str, width: usize) -> String {
    let mut out = String::from(s);
    while out.len() < width {
        out.push(' ');
    }
    out
}

/// `intel_pmc_core_ids` and `pmc_core_pmc_get_low_power_modes`.
fn smoke_pmc_core_maps_and_modes() -> TestResult {
    if !core::ptr::eq(map_for_model(6, 0x9A).unwrap_or(&ADL_REG_MAP), &TGL_REG_MAP)
        || !core::ptr::eq(map_for_model(6, 0x97).unwrap_or(&TGL_REG_MAP), &ADL_REG_MAP)
        || map_for_model(6, 0x8D).is_some()
        || map_for_model(0x19, 0x9A).is_some()
    {
        return TestResult::Fail("map_for_model");
    }
    let (pmc, _) = tgl_pmc();
    if pmc.lpm_en_modes() != [0, 3] {
        return TestResult::Fail("default priority order");
    }
    // A valid priority register: mode i at level i, highest level first.
    let regs = FakeRegs::new();
    regs.set(TGL_LPM_EN_OFFSET, 0b1001);
    regs.set(TGL_LPM_PRI_OFFSET, 0x7654_3210);
    if Pmc::new(&TGL_REG_MAP, Box::new(regs.clone())).lpm_en_modes() != [3, 0] {
        return TestResult::Fail("register priority order");
    }
    // Duplicate levels fail verification: the default order again.
    regs.set(TGL_LPM_PRI_OFFSET, 0x7654_3200);
    if Pmc::new(&TGL_REG_MAP, Box::new(regs)).lpm_en_modes() != [0, 3] {
        return TestResult::Fail("bad priority register not refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/intel_pmc_core",
    smoke_pmc_core_maps_and_modes
);

/// `slp_s0_residency_usec`: 122 µs ticks on TGL, 30 µs LPM ticks on ADL.
fn smoke_pmc_core_slp_s0() -> TestResult {
    let (pmc, regs) = tgl_pmc();
    regs.set(CNP_PMC_SLP_S0_RES_COUNTER_OFFSET, 1000);
    if pmc.slp_s0_residency_us() != 122_000 {
        return TestResult::Fail("tgl slp_s0");
    }
    let regs = FakeRegs::new();
    regs.set(ADL_PMC_SLP_S0_RES_COUNTER_OFFSET, 1000);
    if Pmc::new(&ADL_REG_MAP, Box::new(regs)).slp_s0_residency_us() != 30_000 {
        return TestResult::Fail("adl slp_s0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/intel_pmc_core", smoke_pmc_core_slp_s0);

/// `pch_ip_power_gating_status`: one line per IP, `Off` when its PPFEAR
/// bit is set; the second TGL map is indexed from byte 0 as in Linux.
fn smoke_pmc_core_ppfear() -> TestResult {
    let (pmc, regs) = tgl_pmc();
    // PMC (byte 0 bit 0) and SPI/eSPI (bit 2) off; SATA (byte 1 bit 0) off.
    regs.set(CNP_PMC_HOST_PPFEAR0A, 0x0000_0105);
    let text = pmc.ppfear_text();
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != 71 {
        return TestResult::Fail("line count");
    }
    let want = [
        (0, "0 ", "PMC", "Off"),
        (1, "1 ", "OPI-DMI", "On"),
        (2, "2 ", "SPI/eSPI", "Off"),
        (8, "8 ", "SATA", "Off"),
        (63, "63", "PSF8", "On"),
        (64, "64", "PSF9", "Off"),
        (70, "70", "TBTLSX", "On"),
    ];
    for (line, ip, name, state) in want {
        let expect = alloc::format!("PMC0:PCH IP: {ip} - {}\tState: {state}", pad(name, 32));
        if lines[line] != expect {
            return TestResult::Fail("ppfear line");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/intel_pmc_core", smoke_pmc_core_ppfear);

/// `ltr_show` decodes snoop / non-snoop latencies and the ignore bits;
/// `ltr_ignore` / `ltr_restore` set and clear them up to `ltr_ignore_max`.
fn smoke_pmc_core_ltr() -> TestResult {
    let (pmc, regs) = tgl_pmc();
    // Snoop: requirement, scale 2, value 5 (5120 ns). Non-snoop:
    // requirement, scale 3, value 3 (98304 ns).
    regs.set(0x1B60, 0x8C03_8805);
    regs.set(CNP_PMC_LTR_IGNORE_OFFSET, (1 << 0) | (1 << 24));
    let text = pmc.ltr_text();
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != 25 {
        return TestResult::Fail("line count");
    }
    let first = alloc::format!(
        "0\tPMC0:{}\tLTR: RAW: 0x{}\tNon-Snoop(ns): {}\tSnoop(ns): {}\tLTR_IGNORE: 1",
        pad("SOUTHPORT_A", 32),
        pad("8c038805", 16),
        pad("98304", 16),
        pad("5120", 16)
    );
    let last = alloc::format!(
        "24\tPMC0:{}\tLTR: RAW: 0x{}\tNon-Snoop(ns): {}\tSnoop(ns): {}\tLTR_IGNORE: 0",
        pad("AGGREGATED_SYSTEM", 32),
        pad("0", 16),
        pad("0", 16),
        pad("0", 16)
    );
    if lines[0] != first || lines[24] != last {
        return TestResult::Fail("ltr_show lines");
    }
    if pmc.ltr_write(b"5\n", true).is_err() || regs.get(CNP_PMC_LTR_IGNORE_OFFSET) & (1 << 5) == 0 {
        return TestResult::Fail("ltr_ignore");
    }
    if pmc.ltr_write(b"5", false).is_err() || regs.get(CNP_PMC_LTR_IGNORE_OFFSET) & (1 << 5) != 0 {
        return TestResult::Fail("ltr_restore");
    }
    if pmc.ltr_write(b"24", true) != Err(FsError::InvalidData)
        || pmc.ltr_write(b"x", true) != Err(FsError::InvalidData)
        || pmc.ltr_write(b" 5", true) != Err(FsError::InvalidData)
    {
        return TestResult::Fail("bad ltr index accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/intel_pmc_core", smoke_pmc_core_ltr);

/// `substate_residencies` and `lpm_latch_mode`.
fn smoke_pmc_core_substates() -> TestResult {
    let (pmc, regs) = tgl_pmc();
    regs.set(TGL_LPM_RESIDENCY_OFFSET, 100);
    regs.set(TGL_LPM_RESIDENCY_OFFSET + 12, 7);
    let want = "pmc0   Substate       Residency\n         S0i2.0            3050\n         \
                S0i3.0             213\n";
    if pmc.substate_residencies_text() != want {
        return TestResult::Fail("substate_residencies");
    }
    if pmc.latch_mode_text() != "[c10] S0i2.0 S0i3.0 clear\n" {
        return TestResult::Fail("latch mode c10");
    }
    if pmc.latch_mode_write(b"S0i3.0\n").is_err()
        || regs.get(TGL_LPM_STS_LATCH_EN_OFFSET) != 0x8000_0008
        || pmc.latch_mode_text() != "c10 S0i2.0 [S0i3.0] clear\n"
    {
        return TestResult::Fail("latch S0i3.0");
    }
    if pmc.latch_mode_write(b"c10").is_err()
        || regs.get(TGL_LPM_STS_LATCH_EN_OFFSET) != 0x0000_0008
        || pmc.latch_mode_text() != "[c10] S0i2.0 S0i3.0 clear\n"
    {
        return TestResult::Fail("latch c10");
    }
    regs.set(ETR3_OFFSET, 0x1);
    if pmc.latch_mode_write(b"clear\n").is_err() || regs.get(ETR3_OFFSET) != 0x1000_0001 {
        return TestResult::Fail("clear");
    }
    if pmc.latch_mode_write(b"S0i2.1") != Err(FsError::InvalidData)
        || pmc.latch_mode_write(b"S0i3.0xx") != Err(FsError::InvalidData)
        || pmc.latch_mode_write(b"c11") != Err(FsError::InvalidData)
    {
        return TestResult::Fail("bad latch mode accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/intel_pmc_core", smoke_pmc_core_substates);

/// `package_cstate_show`: µs per readable MSR, unreadable ones skipped.
fn smoke_pmc_core_pkgc() -> TestResult {
    let read = |msr: u32| match msr {
        0x60D => Some(2_000_000),
        0x632 => Some(0),
        _ => None,
    };
    if pkgc_text(&read, 2000) != "Package C2 : 1000000\nPackage C10 : 0\n" {
        return TestResult::Fail("pkgc text");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/intel_pmc_core", smoke_pmc_core_pkgc);

/// `pmc_core_dbgfs_register`'s file set.
fn smoke_pmc_core_files() -> TestResult {
    let root = DebugDir::root();
    if create_files(&root, "pmc_core_kt").is_err() {
        return TestResult::Fail("create_files");
    }
    let names = root.child("pmc_core_kt").map(|d| d.names());
    root.remove("pmc_core_kt");
    let want = [
        "slp_s0_residency_usec",
        "pch_ip_power_gating_status",
        "ltr_ignore",
        "ltr_restore",
        "ltr_show",
        "package_cstate_show",
        "substate_residencies",
        "lpm_latch_mode",
    ];
    match names {
        Some(names) if names.iter().map(String::as_str).eq(want) => TestResult::Pass,
        _ => TestResult::Fail("pmc_core file names"),
    }
}
kernel_test_in!("drivers/platform/intel_pmc_core", smoke_pmc_core_files);
