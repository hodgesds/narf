// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixtures for the GS201 ACPM cpufreq model: a tree mirroring
//! the stock `exynos-acme` domains and `exynos-dm` cross-check
//! parsed in the M0 audit, admission refusals, command encoding
//! against Linux `exynos-acpm-dvfs.c`, and the evidence gate
//! (fixed conservative clocks until every leg holds).

extern crate alloc;

use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::{encode_get_rate, encode_set_rate, parse_dt, DtError, DvfsGate, Evidence, GateError};

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Stock-shaped tree: three ACME domains (LITTLE/MID/BIG with the
/// stock cal-ids and frequency bounds), the DVFS manager on
/// channel 1 with matching `dm_domains`, TMU on channel 9.
/// `bad_cal` corrupts one dm cal_id for the mismatch case.
fn gs201_tree(bad_cal: bool) -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let zero = be(&[0]);
    let cal0 = be(&[0xb040_002]);
    let cal1 = be(&[0xb040_003]);
    let cal2 = be(&[0xb040_004]);
    let cal_bad = be(&[0xb040_099]);
    let (min0, max0, res0) = (be(&[300_000]), be(&[1_803_000]), be(&[1_197_000]));
    let (min1, max1, res1) = (be(&[400_000]), be(&[2_348_000]), be(&[1_491_000]));
    let (min2, max2, res2) = (be(&[500_000]), be(&[2_850_000]), be(&[1_826_000]));
    let ph0 = be(&[0x191]);
    let ph1 = be(&[0x18e]);
    let ph2 = be(&[0x18b]);
    let cooling = be(&[2]);
    let dm_type1 = be(&[1]);
    let dm_type2 = be(&[2]);
    let acme_children = [
        TreeNode {
            name: "domain@0",
            props: &[
                ("sibling-cpus", b"0-3\0"),
                ("cal-id", &cal0[..]),
                ("dm-type", &zero[..]),
                ("min-freq", &min0[..]),
                ("max-freq", &max0[..]),
                ("resume-freq", &res0[..]),
                ("#cooling-cells", &cooling[..]),
                ("tz-cooling-name", b"LITTLE\0"),
                ("phandle", &ph0[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "domain@1",
            props: &[
                ("sibling-cpus", b"4-5\0"),
                ("cal-id", &cal1[..]),
                ("dm-type", &dm_type1[..]),
                ("min-freq", &min1[..]),
                ("max-freq", &max1[..]),
                ("resume-freq", &res1[..]),
                ("#cooling-cells", &cooling[..]),
                ("tz-cooling-name", b"MID\0"),
                ("phandle", &ph1[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "domain@2",
            props: &[
                ("sibling-cpus", b"6-7\0"),
                ("cal-id", &cal2[..]),
                ("dm-type", &dm_type2[..]),
                ("min-freq", &min2[..]),
                ("max-freq", &max2[..]),
                ("resume-freq", &res2[..]),
                ("#cooling-cells", &cooling[..]),
                ("tz-cooling-name", b"BIG\0"),
                ("phandle", &ph2[..]),
            ],
            children: &[],
        },
    ];
    let dm_cal2 = if bad_cal { &cal_bad } else { &cal2 };
    let dm_children = [
        TreeNode {
            name: "cpufreq_cl0",
            props: &[("dm-index", &zero[..]), ("cal_id", &cal0[..])],
            children: &[],
        },
        TreeNode {
            name: "cpufreq_cl1",
            props: &[("dm-index", &one[..]), ("cal_id", &cal1[..])],
            children: &[],
        },
        TreeNode {
            name: "cpufreq_cl2",
            props: &[("dm-index", &two[..]), ("cal_id", &dm_cal2[..])],
            children: &[],
        },
    ];
    let dm_domains = [TreeNode {
        name: "dm_domains",
        props: &[],
        children: &dm_children,
    }];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "exynos-acme",
                props: &[("compatible", b"samsung,exynos-acme\0")],
                children: &acme_children,
            },
            TreeNode {
                name: "exynos-dm@17000000",
                props: &[
                    ("compatible", b"samsung,exynos-dvfs-manager\0"),
                    ("acpm-ipc-channel", &one[..]),
                ],
                children: &dm_domains,
            },
            TreeNode {
                name: "acpm_tmu",
                props: &[("acpm-ipc-channel", &be(&[9])[..])],
                children: &[],
            },
        ],
    )
}

fn smoke_acpm_cpufreq_parse_stock_shape() -> TestResult {
    let platform = match parse_dt(&gs201_tree(false)) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("stock-shaped ACME tree did not parse"),
    };
    if platform.dvfs_ipc_channel != Some(1) || platform.tmu_ipc_channel != Some(9) {
        return TestResult::Fail("ACPM channel binding mismatch");
    }
    if platform.domains.len() != 3 {
        return TestResult::Fail("domain count mismatch");
    }
    let big = &platform.domains[2];
    if big.name != "BIG"
        || big.cpu_mask != 0b1100_0000
        || big.cal_id != 0xb040_004
        || big.min_khz != 500_000
        || big.max_khz != 2_850_000
        || big.resume_khz != 1_826_000
        || big.phandle != Some(0x18b)
        || big.dm_index != Some(2)
    {
        return TestResult::Fail("BIG domain parse mismatch");
    }
    let little = &platform.domains[0];
    if little.cpu_mask != 0b1111 || little.dm_index != Some(0) {
        return TestResult::Fail("LITTLE domain parse mismatch");
    }
    // The two descriptions disagreeing is refused, not reconciled
    // by guessing.
    if parse_dt(&gs201_tree(true)) != Err(DtError::DomainMismatch) {
        return TestResult::Fail("dm/acme cal_id mismatch accepted");
    }
    if parse_dt(&build_rooted(&[], &[])) != Err(DtError::NoDomains) {
        return TestResult::Fail("domain-less tree accepted");
    }
    TestResult::Pass
}
kernel_test_in!("power/acpm-cpufreq", smoke_acpm_cpufreq_parse_stock_shape);

fn smoke_acpm_cpufreq_command_encoding() -> TestResult {
    // Linux acpm_dvfs_init_set_rate_cmd / _get_rate_cmd.
    if encode_set_rate(0xb040_004, 1_826_000, 1234) != [4, 1_826_000, 0, 1234] {
        return TestResult::Fail("set-rate encoding mismatch");
    }
    if encode_get_rate(0xb040_002, 99) != [2, 0, 1, 99] {
        return TestResult::Fail("get-rate encoding mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("power/acpm-cpufreq", smoke_acpm_cpufreq_command_encoding);

fn smoke_acpm_cpufreq_evidence_gate() -> TestResult {
    let platform = match parse_dt(&gs201_tree(false)) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("stock-shaped tree did not parse"),
    };
    let big = platform.domains[2].clone();
    let mut gate = DvfsGate::new(platform);
    // Fresh boot: gated. No request raises BIG above resume-freq,
    // and no command is encoded at all.
    if gate.dvfs_enabled()
        || gate.target_khz(&big, big.max_khz, Some(40_000), 95_000, 120_000) != big.resume_khz
        || gate.set_rate_command(&big, big.max_khz, Some(40_000), 95_000, 120_000, 0)
            != Err(GateError::Gated)
    {
        return TestResult::Fail("DVFS not gated at boot");
    }
    // Each missing leg keeps the gate shut.
    let full = Evidence {
        thermal_readout_trusted: true,
        acpm_transport_present: true,
        clk_id_mapping_evidenced: true,
        clocks_ready: true,
        regulators_ready: true,
    };
    for missing in 0..5 {
        let mut e = full;
        match missing {
            0 => e.thermal_readout_trusted = false,
            1 => e.acpm_transport_present = false,
            2 => e.clk_id_mapping_evidenced = false,
            3 => e.clocks_ready = false,
            _ => e.regulators_ready = false,
        }
        gate.set_evidence(e);
        if gate.dvfs_enabled() {
            return TestResult::Fail("DVFS enabled with an evidence leg missing");
        }
    }
    gate.set_evidence(full);
    if !gate.dvfs_enabled() {
        return TestResult::Fail("DVFS not enabled with complete evidence");
    }
    // Enabled: request clamps to the domain, thermal ceiling
    // steps resume at the control trip and min at hot / unknown.
    let cases = [
        (Some(40_000), big.max_khz),
        (Some(95_000), big.resume_khz),
        (Some(119_999), big.resume_khz),
        (Some(120_000), big.min_khz),
        (None, big.min_khz),
    ];
    for (temp, want) in cases {
        if gate.target_khz(&big, u32::MAX, temp, 95_000, 120_000) != want {
            return TestResult::Fail("thermal ceiling mismatch");
        }
    }
    if gate.target_khz(&big, 1, Some(40_000), 95_000, 120_000) != big.min_khz {
        return TestResult::Fail("request below min-freq not clamped");
    }
    match gate.set_rate_command(&big, big.max_khz, Some(40_000), 95_000, 120_000, 7) {
        Ok(cmd) if cmd == [4, big.max_khz, 0, 7] => TestResult::Pass,
        _ => TestResult::Fail("enabled set-rate command mismatch"),
    }
}
kernel_test_in!("power/acpm-cpufreq", smoke_acpm_cpufreq_evidence_gate);
