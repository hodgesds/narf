// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared `pp_dpm_*` sysfs surface for amdgpu: Linux
//! `amdgpu_get_pp_dpm_sclk` / `amdgpu_set_pp_dpm_sclk` and siblings
//! (`drivers/gpu/drm/amd/pm/amdgpu_pm.c`, `pp_dpm_*` attributes).
//!
//! A read lists the DPM levels of one clock domain, one per line, with
//! ` *` on the level the clock is currently running at:
//!
//! ```text
//! 0: 500Mhz
//! 1: 800Mhz *
//! 2: 1200Mhz
//! ```
//!
//! (Linux's format is `"%d: %uMhz %s\n"` — a space, then `*` or nothing —
//! so non-current lines carry a trailing space, as here.) The levels come
//! from PMFW's `GetDpmFreqByIndex` walk, read on demand like the hwmon
//! attributes; the `*` marker comes from the same read's metrics-table
//! current clock, so a level list never names a frequency PMFW does not
//! offer. A write is a decimal level index, as Linux's
//! `amdgpu_set_pp_dpm_*` parses it, and pins that domain's soft
//! min/max to the level's frequency (Linux `smu_force_clk_levels`).
//!
//! Deliberate divergence from Linux: NARF applies a `pp_dpm_*` pin
//! directly, without requiring `power_dpm_force_performance_level` to
//! be `manual` first — `manual` is still refused by the force-level
//! controls on every ASIC, and a later force-level write restores the
//! AUTO bounds (0 / 0xffff) for GFXCLK, dropping any sclk pin. The pin
//! is per-domain and last-writer-wins against the force-level bounds.
//! A pin below a display-admitted floor is the writer's responsibility,
//! as on Linux; nothing here re-runs display admission.
//!
//! ASIC coverage: Navi22 (SMU11), Navi31 (SMU13, installed by its
//! ColdBoot SMU stage) and Navi48 (SMU14) have a live SMU owner to
//! walk. Navi32/33 publish the files but answer -EBUSY until their
//! boot path installs an owner, and the APU has no DPM-table source
//! wired, so it publishes no `pp_dpm_*` files — no fabricated levels.
use alloc::{string::String, vec::Vec};
use core::fmt::Write;
use narf_filesystem::FsError;

/// One clock domain with a `pp_dpm_*` file. The PPCLK numbers are the
/// `PPCLK_e` indices shared by SMU11/13/14 (0 GFXCLK, 1 SOCCLK, 2 UCLK,
/// 3 FCLK), as the in-tree `PPCLK_*` constants already spell them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock {
    /// `pp_dpm_sclk`, GFXCLK.
    Sclk,
    /// `pp_dpm_mclk`, UCLK.
    Mclk,
    /// `pp_dpm_fclk`, FCLK.
    Fclk,
    /// `pp_dpm_socclk`, SOCCLK.
    Socclk,
}

impl Clock {
    /// All domains, in the order Linux lists them.
    pub const ALL: [Clock; 4] = [Clock::Sclk, Clock::Mclk, Clock::Fclk, Clock::Socclk];

    /// The sysfs file name, without any directory.
    pub fn name(self) -> &'static str {
        match self {
            Clock::Sclk => "pp_dpm_sclk",
            Clock::Mclk => "pp_dpm_mclk",
            Clock::Fclk => "pp_dpm_fclk",
            Clock::Socclk => "pp_dpm_socclk",
        }
    }

    /// The `PPCLK_e` index to pass to `GetDpmFreqByIndex`.
    pub fn ppclk(self) -> u32 {
        match self {
            Clock::Sclk => 0,
            Clock::Socclk => 1,
            Clock::Mclk => 2,
            Clock::Fclk => 3,
        }
    }

    /// Parse a `pp_dpm_*` file name.
    pub fn parse(name: &str) -> Option<Clock> {
        Self::ALL.iter().copied().find(|c| c.name() == name)
    }
}

/// The level the `*` marker belongs on: the level running at
/// `current_mhz`, or the nearest level when the current frequency is
/// not exactly a DPM level (PMFW reports the instantaneous clock, which
/// can sit between levels during a transition). `None` for an empty
/// table.
pub fn mark_index(levels: &[u32], current_mhz: Option<u32>) -> Option<usize> {
    let current = current_mhz?;
    if levels.is_empty() {
        return None;
    }
    if let Some(exact) = levels.iter().position(|&mhz| mhz == current) {
        return Some(exact);
    }
    levels
        .iter()
        .enumerate()
        .min_by_key(|(_, &mhz)| mhz.abs_diff(current))
        .map(|(i, _)| i)
}

/// Linux `pp_dpm_*` show text for `levels` in MHz: `"{i}: {mhz}Mhz *\n"`
/// on the running level, `"{i}: {mhz}Mhz \n"` elsewhere.
pub fn format_levels(levels: &[u32], current_mhz: Option<u32>) -> String {
    let marked = mark_index(levels, current_mhz);
    let mut out = String::new();
    for (i, &mhz) in levels.iter().enumerate() {
        let _ = writeln!(
            out,
            "{i}: {mhz}Mhz {}",
            if marked == Some(i) { "*" } else { "" }
        );
    }
    out
}

/// Parse a `pp_dpm_*` store: a decimal level index, as Linux's
/// `amdgpu_set_pp_dpm_*` (`kstrtoul`) reads it. The index is checked
/// against the level list by the caller, which owns the live table.
pub fn parse_level(bytes: &[u8]) -> Result<u32, FsError> {
    let text = core::str::from_utf8(bytes).map_err(|_| FsError::InvalidData)?;
    let text = text.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FsError::InvalidData);
    }
    text.parse().map_err(|_| FsError::InvalidData)
}

/// A validated pin: the level index and its frequency in MHz.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    pub index: u32,
    pub mhz: u32,
}

/// Resolve a store's index against the live level list.
pub fn resolve_pin(levels: &[u32], index: u32) -> Result<Pin, FsError> {
    let mhz = levels
        .get(index as usize)
        .copied()
        .ok_or(FsError::InvalidData)?;
    Ok(Pin { index, mhz })
}

/// The level list of one clock domain, as a `GetDpmFreqByIndex` walk
/// returns it. Kept here so the per-ASIC readers share the shape.
pub type Levels = Vec<u32>;

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_pp_dpm_tests.rs"]
mod tests;
