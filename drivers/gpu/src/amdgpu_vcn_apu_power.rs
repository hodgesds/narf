// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The APU PMFW's view of VCN and JPEG power: Linux's `smu_power_gate`
//! with `smu_dpm_set_vcn_enable` / `smu_dpm_set_jpeg_enable`
//! (`drivers/gpu/drm/amd/pm/swsmu/amdgpu_smu.c`).
//!
//! * `smu_sw_init` starts every VCN instance and JPEG gated.
//! * A request sends `PowerUp*` / `PowerDown*` only when it changes that
//!   state (`atomic_read(&vcn_gated[inst]) ^ enable` returns early), and the
//!   state follows only an accepted message.
//! * `is_vcn_enabled`: when the VCN or JPEG IP block is not valid — skipped,
//!   or, in NARF, a block no engine owner drives — nothing is sent at all
//!   ("don't poweron vcn/jpeg when they are skipped"). `smu_hw_init`'s APU
//!   power-up is then a no-op and the PMFW keeps the blocks in their default,
//!   power-gated state.
//!
//! Phoenix (VCN/JPEG 4.0.2) and Strix Point (VCN/JPEG 4.0.5) have no NARF
//! engine owner, so their blocks are not valid. Model-tested only; no APU
//! hardware ran this.

/// `AMDGPU_MAX_VCN_INSTANCES` the APUs use: Strix has two, the others one.
pub const MAX_VCN_INSTANCES: usize = 2;

/// `struct smu_power_gate` with the `is_vcn_enabled` verdict of this PMFW
/// lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerGate {
    vcn_gated: [bool; MAX_VCN_INSTANCES],
    jpeg_gated: bool,
    /// `is_vcn_enabled`: every VCN and JPEG IP block of the device is valid.
    blocks_valid: bool,
}

impl PowerGate {
    /// `smu_sw_init`: VCN and JPEG gated. `blocks_valid` is
    /// `is_vcn_enabled` — whether this device's VCN and JPEG blocks have an
    /// engine owner.
    pub const fn new(blocks_valid: bool) -> Self {
        Self {
            vcn_gated: [true; MAX_VCN_INSTANCES],
            jpeg_gated: true,
            blocks_valid,
        }
    }
    /// Whether `smu_dpm_set_vcn_enable(enable, inst)` sends its message now.
    pub fn vcn_sends(&self, instance: usize, enable: bool) -> bool {
        self.blocks_valid && self.vcn_gated.get(instance).is_some_and(|&g| g == enable)
    }
    /// The PMFW accepted the VCN message for `instance`.
    pub fn vcn_done(&mut self, instance: usize, enable: bool) {
        if let Some(gated) = self.vcn_gated.get_mut(instance) {
            *gated = !enable;
        }
    }
    /// Whether `smu_dpm_set_jpeg_enable(enable)` sends its message now.
    pub fn jpeg_sends(&self, enable: bool) -> bool {
        self.blocks_valid && self.jpeg_gated == enable
    }
    /// The PMFW accepted the JPEG message.
    pub fn jpeg_done(&mut self, enable: bool) {
        self.jpeg_gated = !enable;
    }
    /// `vcn_gated[instance]`.
    pub fn vcn_gated(&self, instance: usize) -> bool {
        self.vcn_gated.get(instance).copied().unwrap_or(true)
    }
    /// `jpeg_gated`.
    pub fn jpeg_gated(&self) -> bool {
        self.jpeg_gated
    }
    /// `is_vcn_enabled`.
    pub fn blocks_valid(&self) -> bool {
        self.blocks_valid
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_vcn_apu_power_tests.rs"]
mod tests;
