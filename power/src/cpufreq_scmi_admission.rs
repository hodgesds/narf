// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! cpufreq SCMI performance-domain admission (Refs #2932).
//!
//! On aarch64 the sequenced plan ends at SCMI: the platform
//! firmware owns performance domains, and the kernel discovers
//! them through the SCMI perf protocol — domain count, per-
//! domain level ranges, sustained/max levels, transition
//! latency, and whether fast-channel or message-based control
//! is offered. Linux `scmi-cpufreq` validates all of it before
//! registering a policy per domain; a domain advertising an
//! inverted level range or a sustained level above its maximum is
//! firmware fiction and must not become a cpufreq policy.
//!
//! This module is that admission decision, pure: given the
//! discovered domain facts, it decides which domains become
//! policies, what frequency table each exposes (levels mapped
//! through the domain's level->frequency description), and
//! whether level changes may use the fast channel. The SCMI
//! code (`drivers/platform/src/scmi_perf.rs`) feeds it
//! protocol responses.
//!
//! An admitted domain gives its CPUs an energy model
//! ([`ScmiPolicy::register_energy_model`]): the firmware knows the power of
//! each level. The cpufreq driver
//! (`drivers/platform/src/scmi_cpufreq.rs`) asks for it.

use narf_lib::cpumask::CpuMask;

use crate::energy_model::{register_perf_domain, ActivePower, EmError, Source};

/// Maximum performance levels retained per domain (`MAX_OPPS`).
pub const MAX_SCMI_LEVELS: usize = 64;

/// One performance level as SCMI describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScmiLevel {
    /// Performance level value written to firmware.
    pub level: u32,
    /// Frequency in kHz this level corresponds to.
    pub freq_khz: u32,
    /// Transition latency in microseconds.
    pub latency_us: u32,
    /// What the domain uses at this level, in the unit that the firmware
    /// names ([`ScmiPowerScale`]).
    pub power: u32,
}

/// The unit of [`ScmiLevel::power`] (`enum scmi_power_scale`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScmiPowerScale {
    /// No unit, only comparable among the domains.
    BogoWatts,
    MilliWatts,
    MicroWatts,
}

/// Discovered facts about one SCMI performance domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScmiDomainFacts {
    /// Domain ID from firmware.
    pub domain_id: u32,
    /// Number of CPUs in the domain (shared policy).
    pub cpu_count: u32,
    /// Sustained performance level (thermal steady state).
    pub sustained_level: u32,
    /// Maximum performance level (boost ceiling).
    pub max_level: u32,
    /// Minimum performance level.
    pub min_level: u32,
    /// Fast-channel control offered for level set/get.
    pub fast_channel: bool,
    /// Level-set may be done from atomic context via fast
    /// channel (governor fast-switch eligibility).
    pub fast_switch: bool,
}

/// Why a domain was refused as a cpufreq policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScmiAdmissionError {
    /// No CPUs in the domain: nobody to govern.
    NoCpus,
    /// Level range inverted.
    BadLevelRange,
    /// Sustained level outside [min, max].
    SustainedOutOfRange,
    /// No usable levels supplied.
    NoLevels,
    /// Levels do not cover the advertised range endpoints.
    LevelsDoNotCoverRange,
}

/// An admitted domain policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScmiPolicy {
    /// Domain ID.
    pub domain_id: u32,
    /// CPUs sharing this policy.
    pub cpu_count: u32,
    levels: [Option<ScmiLevel>; MAX_SCMI_LEVELS],
    len: usize,
    /// Whether level changes may use the fast channel.
    pub use_fast_channel: bool,
    /// Whether the governor may fast-switch this policy.
    pub fast_switch: bool,
    /// Sustained level index into `levels` (thermal cap).
    pub sustained_index: usize,
}

impl ScmiPolicy {
    /// Levels ascending by frequency.
    pub fn levels(&self) -> impl Iterator<Item = ScmiLevel> + '_ {
        self.levels[..self.len].iter().filter_map(|l| *l)
    }

    /// Number of levels.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the policy has no levels (never after admission).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Select the level for a target frequency: lowest level
    /// at or above target, saturating at the maximum. When
    /// `thermal_cap` is set, selection never exceeds the
    /// sustained level.
    pub fn select(&self, target_khz: u32, thermal_cap: bool) -> ScmiLevel {
        let ceiling = if thermal_cap {
            self.sustained_index
        } else {
            self.len - 1
        };
        for (index, level) in self.levels().enumerate() {
            if index > ceiling {
                break;
            }
            if level.freq_khz >= target_khz {
                return level;
            }
        }
        self.levels[ceiling].unwrap()
    }
}

impl ScmiPolicy {
    /// `scmi_get_cpu_power` and `scmi_dvfs_est_power_get`: the lowest level of
    /// at least `khz`.
    fn cpu_power(&self, scale: ScmiPowerScale, khz: u64) -> Option<ActivePower> {
        let mut levels = self.levels();
        let level = levels.find(|level| u64::from(level.freq_khz) >= khz)?;
        // `MICROWATT_PER_MILLIWATT`. Bogo watts stay as they are.
        let unit = if scale == ScmiPowerScale::MilliWatts {
            1000
        } else {
            1
        };
        Some(ActivePower {
            power: u64::from(level.power) * unit,
            frequency: u64::from(level.freq_khz),
        })
    }

    /// `scmi_cpufreq_register_em`: an energy model for `cpus`, `cpu` among
    /// them, which share the operating points of the domain. Firmware whose
    /// power has no unit gives no model.
    pub fn register_energy_model(
        &self,
        cpu: u32,
        cpus: &CpuMask,
        scale: ScmiPowerScale,
    ) -> Result<(), EmError> {
        let active_power = |khz: u64| self.cpu_power(scale, khz);
        let source = Source {
            nr_states: self.len(),
            active_power: &active_power,
            get_cost: None,
            microwatts: scale != ScmiPowerScale::BogoWatts,
            set_inefficient: Some(crate::cpufreq_policy::set_inefficient),
        };
        register_perf_domain(cpu, cpus, &source)
    }
}

/// Admit one domain as a cpufreq policy.
///
/// Levels are sanitised like the _PSS path: zero-frequency
/// entries drop, duplicates keep the lowest latency, result
/// sorted ascending. The level *values* must cover the
/// advertised [min, max] endpoints, or the firmware's range
/// and table disagree and neither can be trusted.
pub fn admit_scmi_domain(
    facts: &ScmiDomainFacts,
    levels: &[ScmiLevel],
) -> Result<ScmiPolicy, ScmiAdmissionError> {
    if facts.cpu_count == 0 {
        return Err(ScmiAdmissionError::NoCpus);
    }
    // One level is a domain that cannot change, as Linux has it.
    if facts.min_level > facts.max_level {
        return Err(ScmiAdmissionError::BadLevelRange);
    }
    if facts.sustained_level < facts.min_level || facts.sustained_level > facts.max_level {
        return Err(ScmiAdmissionError::SustainedOutOfRange);
    }
    let mut policy = ScmiPolicy {
        domain_id: facts.domain_id,
        cpu_count: facts.cpu_count,
        levels: [None; MAX_SCMI_LEVELS],
        len: 0,
        use_fast_channel: facts.fast_channel,
        fast_switch: facts.fast_channel && facts.fast_switch,
        sustained_index: 0,
    };
    for level in levels {
        if level.freq_khz == 0 || level.level < facts.min_level || level.level > facts.max_level {
            continue;
        }
        let mut duplicate = false;
        for slot in policy.levels[..policy.len].iter_mut().flatten() {
            if slot.level == level.level {
                if level.latency_us < slot.latency_us {
                    *slot = *level;
                }
                duplicate = true;
                break;
            }
        }
        if !duplicate && policy.len < MAX_SCMI_LEVELS {
            policy.levels[policy.len] = Some(*level);
            policy.len += 1;
        }
    }
    if policy.len == 0 {
        return Err(ScmiAdmissionError::NoLevels);
    }
    for i in 1..policy.len {
        let mut j = i;
        while j > 0 {
            let prev = policy.levels[j - 1].unwrap();
            let cur = policy.levels[j].unwrap();
            if prev.freq_khz <= cur.freq_khz {
                break;
            }
            policy.levels[j - 1] = Some(cur);
            policy.levels[j] = Some(prev);
            j -= 1;
        }
    }
    let covers_min = policy.levels().any(|l| l.level == facts.min_level);
    let covers_max = policy.levels().any(|l| l.level == facts.max_level);
    if !covers_min || !covers_max {
        return Err(ScmiAdmissionError::LevelsDoNotCoverRange);
    }
    let sustained_index = policy
        .levels()
        .position(|l| l.level >= facts.sustained_level)
        .unwrap_or(policy.len - 1);
    policy.sustained_index = sustained_index;
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> ScmiDomainFacts {
        ScmiDomainFacts {
            domain_id: 0,
            cpu_count: 4,
            sustained_level: 200,
            max_level: 300,
            min_level: 100,
            fast_channel: true,
            fast_switch: true,
        }
    }

    fn levels() -> [ScmiLevel; 3] {
        [
            ScmiLevel {
                level: 100,
                freq_khz: 600_000,
                latency_us: 50,
                power: 0,
            },
            ScmiLevel {
                level: 200,
                freq_khz: 1_200_000,
                latency_us: 50,
                power: 0,
            },
            ScmiLevel {
                level: 300,
                freq_khz: 1_800_000,
                latency_us: 50,
                power: 0,
            },
        ]
    }

    #[test]
    fn valid_domain_admitted() {
        let policy = admit_scmi_domain(&facts(), &levels()).unwrap();
        assert_eq!(policy.len(), 3);
        assert!(!policy.is_empty());
        assert!(policy.use_fast_channel && policy.fast_switch);
        assert_eq!(policy.sustained_index, 1);
    }

    #[test]
    fn fast_switch_requires_fast_channel() {
        let mut f = facts();
        f.fast_channel = false;
        let policy = admit_scmi_domain(&f, &levels()).unwrap();
        assert!(!policy.use_fast_channel);
        assert!(!policy.fast_switch);
    }

    #[test]
    fn firmware_fiction_refused() {
        let mut f = facts();
        f.cpu_count = 0;
        assert_eq!(
            admit_scmi_domain(&f, &levels()),
            Err(ScmiAdmissionError::NoCpus)
        );
        let mut f = facts();
        f.min_level = 301;
        assert_eq!(
            admit_scmi_domain(&f, &levels()),
            Err(ScmiAdmissionError::BadLevelRange)
        );
        let mut f = facts();
        f.sustained_level = 400;
        assert_eq!(
            admit_scmi_domain(&f, &levels()),
            Err(ScmiAdmissionError::SustainedOutOfRange)
        );
        assert_eq!(
            admit_scmi_domain(&facts(), &[]),
            Err(ScmiAdmissionError::NoLevels)
        );
        // Levels missing the max endpoint.
        assert_eq!(
            admit_scmi_domain(&facts(), &levels()[..2]),
            Err(ScmiAdmissionError::LevelsDoNotCoverRange)
        );
    }

    #[test]
    fn select_and_thermal_cap() {
        let policy = admit_scmi_domain(&facts(), &levels()).unwrap();
        assert_eq!(policy.select(900_000, false).level, 200);
        assert_eq!(policy.select(9_999_999, false).level, 300);
        // Thermal cap holds at sustained even when asked higher.
        assert_eq!(policy.select(9_999_999, true).level, 200);
        assert_eq!(policy.select(100_000, true).level, 100);
    }

    #[test]
    fn out_of_range_levels_dropped() {
        let mut lv = levels().to_vec();
        lv.push(ScmiLevel {
            level: 999,
            freq_khz: 9_000_000,
            latency_us: 1,
            power: 0,
        });
        lv.push(ScmiLevel {
            level: 150,
            freq_khz: 0,
            latency_us: 1,
            power: 0,
        });
        let policy = admit_scmi_domain(&facts(), &lv).unwrap();
        assert_eq!(policy.len(), 3);
    }
}
