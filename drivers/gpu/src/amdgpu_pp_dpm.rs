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
//! offer. A write is Linux's level list (`amdgpu_read_mask`, see
//! [`parse_mask`]): `echo "1 3" > pp_dpm_sclk` sets that domain's soft
//! minimum to level 1's frequency and its soft maximum to level 3's, one
//! index pins both, as `*_force_clk_levels` does ([`resolve_mask`]).
//!
//! A pin needs `power_dpm_force_performance_level` `manual` first on every
//! generation, as in Linux (`smu_force_smuclk_levels`,
//! drivers/gpu/drm/amd/pm/swsmu/amdgpu_smu.c:2608): otherwise the write is
//! `EINVAL`. `manual` itself keeps the bounds the previous level left, and
//! the next level write replaces every bound it moves, dropping the pin.
//! A pin below a display-admitted floor is the writer's responsibility,
//! as on Linux; nothing here re-runs display admission.
//!
//! ASIC coverage: Navi22 (SMU11), Navi31 (SMU13, installed by its
//! ColdBoot SMU stage) and Navi48 (SMU14) have a live SMU owner to
//! walk. `pp_dpm_vclk`/`pp_dpm_dclk` publish on Navi31/Navi48 (and the
//! APUs after Renoir):
//! Linux `smu13_driver_if.h` (dcn32) and `dcn401_smu14_driver_if.h`
//! both number `PPCLK_DCLK_0 = 4`, `PPCLK_VCLK_0 = 5`, while the
//! SMU11 indices are unverified in tree, so Navi22 neither publishes
//! nor pins them rather than send a guessed PPCLK to PMFW.
//! Navi32/33 publish the files but answer -EBUSY until their
//! boot path installs an owner. The APUs read their files through the
//! APU perf-level owner (`amdgpu_dpm_level::apu`), whose files take no
//! writes yet (`EOPNOTSUPP`).
use alloc::{string::String, vec::Vec};
use core::fmt::Write;
use narf_filesystem::FsError;

/// One clock domain with a `pp_dpm_*` file. The PPCLK numbers are the
/// `PPCLK_e` indices shared by SMU11/13/14 for the first four
/// (0 GFXCLK, 1 SOCCLK, 2 UCLK, 3 FCLK); VCLK/DCLK (5/4) are the
/// SMU13/SMU14 `PPCLK_VCLK_0`/`PPCLK_DCLK_0` indices only.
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
    /// `pp_dpm_vclk`, VCLK_0 (SMU13/SMU14 only).
    Vclk,
    /// `pp_dpm_dclk`, DCLK_0 (SMU13/SMU14 only).
    Dclk,
}

impl Clock {
    /// All domains, in the order Linux lists them.
    pub const ALL: [Clock; 6] = [
        Clock::Sclk,
        Clock::Mclk,
        Clock::Fclk,
        Clock::Socclk,
        Clock::Vclk,
        Clock::Dclk,
    ];

    /// The sysfs file name, without any directory.
    pub fn name(self) -> &'static str {
        match self {
            Clock::Sclk => "pp_dpm_sclk",
            Clock::Mclk => "pp_dpm_mclk",
            Clock::Fclk => "pp_dpm_fclk",
            Clock::Socclk => "pp_dpm_socclk",
            Clock::Vclk => "pp_dpm_vclk",
            Clock::Dclk => "pp_dpm_dclk",
        }
    }

    /// The `PPCLK_e` index to pass to `GetDpmFreqByIndex`.
    pub fn ppclk(self) -> u32 {
        match self {
            Clock::Sclk => 0,
            Clock::Socclk => 1,
            Clock::Mclk => 2,
            Clock::Fclk => 3,
            Clock::Dclk => 4,
            Clock::Vclk => 5,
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

/// Linux `AMDGPU_MASK_BUF_MAX` (amdgpu_pm.c): the worst case of 32 levels,
/// each in octal at 12 characters plus a separator. A longer store is
/// read up to here.
const MASK_BUF_MAX: usize = 32 * 13; // linux: AMDGPU_MASK_BUF_MAX

/// Parse a `pp_dpm_*` store into a level mask as Linux's `amdgpu_read_mask`
/// (drivers/gpu/drm/amd/pm/amdgpu_pm.c:1018) does: the first
/// [`MASK_BUF_MAX`] bytes, up to a NUL, split on spaces and newlines; each
/// token is one level index in `kstrtoul` base 0 (decimal, `0x` hex or
/// leading-`0` octal, an optional `+`) and sets that bit; the first empty
/// token ends the list, so `"1 2\n"` is levels 1 and 2 and a store that
/// starts with a separator (`"\n"`, `" 3"`) is the empty mask. A level past
/// 31 or a malformed token is `EINVAL`, as `amdgpu_set_pp_dpm_clock`
/// returns.
pub fn parse_mask(bytes: &[u8]) -> Result<u32, FsError> {
    let bytes = &bytes[..bytes.len().min(MASK_BUF_MAX)];
    let bytes = bytes.split(|&b| b == 0).next().unwrap_or_default();
    let mut mask = 0u32;
    for token in bytes.split(|&b| b == b' ' || b == b'\n') {
        if token.is_empty() {
            break;
        }
        let level = kstrtoul(token)
            .filter(|&level| level <= 31)
            .ok_or(FsError::InvalidData)?;
        mask |= 1 << level;
    }
    Ok(mask)
}

/// Linux `kstrtoul(s, 0, &v)` (lib/kstrtox.c `kstrtoull`, `_kstrtoull`,
/// `_parse_integer_fixup_radix`) on one token, which holds no newline:
/// an optional `+`, then `0x`/`0X` and a hex digit selects base 16, a
/// leading `0` base 8, anything else base 10; every remaining byte must be
/// a digit of that base, and the value must fit 64 bits.
fn kstrtoul(token: &[u8]) -> Option<u64> {
    let token = token.strip_prefix(b"+").unwrap_or(token);
    let (base, digits) = match token {
        [b'0', x, hex, ..] if x.to_ascii_lowercase() == b'x' && hex.is_ascii_hexdigit() => {
            (16, &token[2..])
        }
        [b'0', ..] => (8, token),
        _ => (10, token),
    };
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u64, |value, &byte| {
        let digit = char::from(byte).to_digit(16).filter(|&d| d < base)?;
        value
            .checked_mul(u64::from(base))?
            .checked_add(u64::from(digit))
    })
}

/// `*_force_clk_levels`' levels for a mask: the soft minimum at its lowest
/// set bit (`ffs(mask) - 1`) and the soft maximum at its highest
/// (`fls(mask) - 1`), both level 0 for the empty mask.
pub fn mask_levels(mask: u32) -> (u32, u32) {
    if mask == 0 {
        (0, 0)
    } else {
        (mask.trailing_zeros(), 31 - mask.leading_zeros())
    }
}

/// One `pp_dpm_*` write resolved against the live level list: the soft
/// range from the lowest selected level's frequency to the highest's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SoftRange {
    pub min_level: u32,
    pub max_level: u32,
    pub min_mhz: u32,
    pub max_mhz: u32,
}

/// The levels `*_force_clk_levels` selects for `mask` on a table of `count`
/// levels: [`mask_levels`], then on a fine-grained clock, whose table has
/// "only 2 levels", each clamped to level 1. A level past the table is
/// `EINVAL`, as SMU13/14 refuse it.
pub fn resolve_levels(count: usize, mask: u32, fine_grained: bool) -> Result<(u32, u32), FsError> {
    let (mut min_level, mut max_level) = mask_levels(mask);
    if fine_grained {
        min_level = min_level.min(1);
        max_level = max_level.min(1);
    }
    if max_level as usize >= count {
        return Err(FsError::InvalidData);
    }
    Ok((min_level, max_level))
}

/// Resolve a mask as `smu_v13_0_0_force_clk_levels`
/// (drivers/gpu/drm/amd/pm/swsmu/smu13/smu_v13_0_0_ppt.c:1941),
/// `smu_v14_0_2_force_clk_levels` (smu14/smu_v14_0_2_ppt.c:1305) and
/// `sienna_cichlid_force_clk_levels` (smu11/sienna_cichlid_ppt.c:1402) do:
/// [`resolve_levels`], and the range is those levels' frequencies.
/// sienna_cichlid sends a level past the table to PMFW unchecked, which
/// NARF does not (no frequency PMFW never listed is sent).
pub fn resolve_mask(levels: &[u32], mask: u32, fine_grained: bool) -> Result<SoftRange, FsError> {
    let (min_level, max_level) = resolve_levels(levels.len(), mask, fine_grained)?;
    Ok(SoftRange {
        min_level,
        max_level,
        min_mhz: levels[min_level as usize],
        max_mhz: levels[max_level as usize],
    })
}

/// The level list of one clock domain, as a `GetDpmFreqByIndex` walk
/// returns it. Kept here so the per-ASIC readers share the shape.
pub type Levels = Vec<u32>;

/// Linux `power_dpm_state` (`amdgpu_get_dpm_state` /
/// `amdgpu_set_dpm_state` in `amdgpu_pm.c`): a legacy user state,
/// `battery` / `balanced` / `performance`, read-write. On the newer
/// GPUs NARF drives the VBIOS provides no such power state and
/// Linux's store changes nothing in hardware — it records the user
/// state and the show reads it back. That recorded state is the
/// whole semantics here too; it is not the PCI D-state, which the
/// old frozen `"D0"` show conflated it with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DpmState {
    Battery,
    Balanced,
    Performance,
}

impl DpmState {
    pub fn name(self) -> &'static str {
        match self {
            DpmState::Battery => "battery",
            DpmState::Balanced => "balanced",
            DpmState::Performance => "performance",
        }
    }

    /// Linux parses by prefix (`strncmp` against each name), so a
    /// trailing newline — or anything else after the name — is
    /// accepted; anything else is `-EINVAL`.
    pub fn parse(text: &str) -> Option<DpmState> {
        if text.starts_with("battery") {
            Some(DpmState::Battery)
        } else if text.starts_with("balanced") {
            Some(DpmState::Balanced)
        } else if text.starts_with("performance") {
            Some(DpmState::Performance)
        } else {
            None
        }
    }
}

/// The recorded user state. Linux zero-initialises
/// `adev->pm.dpm.user_state`, whose show falls through to
/// `performance`, so that is the boot value. One amdgpu card owns
/// the power controls in NARF, as with the other `pp_*` statics.
static DPM_STATE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(2);

pub fn dpm_state() -> DpmState {
    match DPM_STATE.load(core::sync::atomic::Ordering::Acquire) {
        0 => DpmState::Battery,
        1 => DpmState::Balanced,
        _ => DpmState::Performance,
    }
}

pub fn set_dpm_state(text: &str) -> Result<(), FsError> {
    let state = DpmState::parse(text).ok_or(FsError::InvalidData)?;
    DPM_STATE.store(
        match state {
            DpmState::Battery => 0,
            DpmState::Balanced => 1,
            DpmState::Performance => 2,
        },
        core::sync::atomic::Ordering::Release,
    );
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_pp_dpm_tests.rs"]
mod tests;
