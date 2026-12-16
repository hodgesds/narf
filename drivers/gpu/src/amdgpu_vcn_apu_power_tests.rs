// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// `smu_dpm_set_vcn_enable` / `smu_dpm_set_jpeg_enable`: blocks start gated
/// (`smu_sw_init`), only a state change sends, a refused message leaves the
/// state, and per-instance VCN state is independent.
fn apu_power_gate_sends_only_on_change() -> TestResult {
    let mut g = PowerGate::new(true);
    if !g.vcn_gated(0) || !g.vcn_gated(1) || !g.jpeg_gated() {
        return TestResult::Fail("smu_sw_init leaves VCN/JPEG gated");
    }
    if g.vcn_sends(0, false) || !g.vcn_sends(0, true) || g.jpeg_sends(false) || !g.jpeg_sends(true)
    {
        return TestResult::Fail("a gated block powers up only");
    }
    // A refused PowerUpVcn changes nothing; an accepted one ungates inst 0.
    if !g.vcn_sends(0, true) {
        return TestResult::Fail("a refused message changed the state");
    }
    g.vcn_done(0, true);
    if g.vcn_gated(0) || !g.vcn_gated(1) || g.vcn_sends(0, true) || !g.vcn_sends(0, false) {
        return TestResult::Fail("VCN instance state");
    }
    g.jpeg_done(true);
    if g.jpeg_sends(true) || !g.jpeg_sends(false) {
        return TestResult::Fail("JPEG state");
    }
    if g.vcn_sends(MAX_VCN_INSTANCES, true) {
        return TestResult::Fail("an instance past AMDGPU_MAX_VCN_INSTANCES");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vcn_apu_power",
    apu_power_gate_sends_only_on_change
);

/// `is_vcn_enabled` false (a block with no engine owner): `smu_hw_init`'s
/// power-up and `smu_hw_fini`'s power-down send nothing; PMFW keeps VCN and
/// JPEG in their default, power-gated state.
fn apu_power_gate_skips_blocks_without_an_owner() -> TestResult {
    let g = PowerGate::new(false);
    if g.blocks_valid() || g.vcn_sends(0, true) || g.vcn_sends(0, false) || g.jpeg_sends(true) {
        return TestResult::Fail("a skipped block was powered");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/vcn_apu_power",
    apu_power_gate_skips_blocks_without_an_owner
);
