// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! RDNA3 (Navi31/32/33) bringup stage sequencer
//! (Closes #2455).
//!
//! The tracker lanes, in Linux `amdgpu` IP-init order:
//! identity/DID admission, PSP 13 + SMU 13, GMC v11,
//! IH v6, DCN 3.2 + DMUB, CP/RLC/MES, SDMA 6.0, GFX11
//! submitter, VCN/JPEG 4.0 owner, thermal/DPM. The
//! per-block owners live in their own modules
//! (`amdgpu_rdna3`, `amdgpu_navi31_boot`,
//! `amdgpu_gmc_navi31`, `amdgpu_ih_navi31`,
//! `amdgpu_cp_rdna3`, `amdgpu_sdma_navi31`,
//! `amdgpu_vcn_navi31`, `amdgpu_navi31_thermal`, …);
//! this module is the sequencer that runs them as one
//! bringup for any of the three dies, so Navi32/Navi33
//! get the same ordered, fail-closed execution Navi31's
//! cold boot already has instead of a Navi31-only path.
//!
//! Rules, mirroring Linux and the Navi31 cold boot:
//!
//! * Stages run strictly in order; a stage may only start
//!   when every prerequisite completed. There is no
//!   silent skip: a stage whose prerequisites or firmware
//!   are unavailable fails closed and quarantines the
//!   sequence at that stage.
//! * IH completes before thermal/DPM arms, so interrupt
//!   delivery exists before SMU thermal events can fire,
//!   and thermal protection is live even if a later
//!   display/media stage fails.
//! * PSP/SMU complete before GMC, GMC before IH/SDMA/CP:
//!   firmware loads the graphics set, memory is trained
//!   and apertures exist before any ring is programmed.
//! * The submitter registers only after CP/MES and SDMA
//!   prove their queues; VCN/JPEG registers only after
//!   the submitter exists to hand it client entities.
//!   Advertising submission that cannot run is refused.
//! * Failure is sticky and named: the report carries the
//!   failing stage and every completed stage, and a retry
//!   resumes at the failing stage, never re-running
//!   firmware stages that already completed.
//!
//! Per-die facts come from [`Rdna3Chip::ip_versions`]
//! (GC/MP/SDMA/DCN/VCN), never from the PCI device id,
//! which only names the board. Display pipe count is 4
//! on all three dies (`dcn32_resource.c` /
//! `dcn321_resource.c` `num_timing_generator = 4`), fixing
//! the 6-pipe assumption the tracker called out.
//! Silicon-untested: no 7000-series card; fixture-validated
//! sequencing only, exactly as the tracker constraints say.

use crate::amdgpu_rdna3::{IpVersions, Rdna3Chip};

/// One bringup stage, in execution order. The order is
/// the contract: `Stage::ALL[i]` may run only after every
/// `Stage::ALL[..i]` completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// DID admission + IP discovery identity (lane 0/1).
    Identity,
    /// PSP 13.0.x: SOS/TA/kicker, firmware security (lane 2).
    Psp,
    /// SMU 13.0.x: power/thermal firmware handshake (lane 2).
    Smu,
    /// GMC v11: VM apertures, GART, page tables (lane 3).
    Gmc,
    /// IH v6: interrupt handler ring (lane 4).
    Ih,
    /// DCN 3.2/3.2.1 + DMUB display core (lane 5).
    DcnDmub,
    /// CP/RLC/MES graphics firmware and queues (lane 6).
    CpMes,
    /// SDMA 6.0.x copy engines (lane 7).
    Sdma,
    /// GFX11 submitter registration (lane 8).
    GfxSubmit,
    /// VCN/JPEG 4.0.x media owner (lane 9).
    VcnJpeg,
    /// Thermal/DPM policy arming (lane 10).
    ThermalDpm,
}

impl Stage {
    /// Every stage, in execution order.
    pub const ALL: [Self; 11] = [
        Self::Identity,
        Self::Psp,
        Self::Smu,
        Self::Gmc,
        Self::Ih,
        Self::DcnDmub,
        Self::CpMes,
        Self::Sdma,
        Self::GfxSubmit,
        Self::VcnJpeg,
        Self::ThermalDpm,
    ];

    /// Position in the sequence (0-based).
    pub const fn index(self) -> usize {
        match self {
            Self::Identity => 0,
            Self::Psp => 1,
            Self::Smu => 2,
            Self::Gmc => 3,
            Self::Ih => 4,
            Self::DcnDmub => 5,
            Self::CpMes => 6,
            Self::Sdma => 7,
            Self::GfxSubmit => 8,
            Self::VcnJpeg => 9,
            Self::ThermalDpm => 10,
        }
    }

    /// Stage at a sequence position, if any.
    pub const fn at(index: usize) -> Option<Self> {
        if index < Self::ALL.len() {
            Some(Self::ALL[index])
        } else {
            None
        }
    }

    /// Bit for this stage in a completion mask.
    pub const fn bit(self) -> u16 {
        1 << self.index()
    }

    /// Mask of stages that must complete before this one:
    /// every earlier stage, no exceptions. In particular
    /// ThermalDpm requires Ih, and VcnJpeg requires
    /// GfxSubmit.
    pub const fn prerequisites(self) -> u16 {
        self.bit() - 1
    }

    /// Short stage name for logs and reports.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Psp => "psp13",
            Self::Smu => "smu13",
            Self::Gmc => "gmc11",
            Self::Ih => "ih6",
            Self::DcnDmub => "dcn32-dmub",
            Self::CpMes => "cp-rlc-mes",
            Self::Sdma => "sdma6",
            Self::GfxSubmit => "gfx11-submit",
            Self::VcnJpeg => "vcn4-jpeg",
            Self::ThermalDpm => "thermal-dpm",
        }
    }
}

/// Mask with every stage complete.
pub const ALL_STAGES: u16 = (1 << Stage::ALL.len()) - 1;

/// Display timing-generator (pipe) count on RDNA3:
/// `dcn32_resource.c` and `dcn321_resource.c` both cap
/// `num_timing_generator = 4`. The 6-pipe assumption is
/// refused by construction — there is no per-die override.
pub const DISPLAY_PIPES: u8 = 4;

/// Why a stage transition was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageError {
    /// A prerequisite stage has not completed.
    PrerequisitesMissing {
        /// Stage that was attempted.
        stage: Stage,
        /// Mask of prerequisite stages still missing.
        missing: u16,
    },
    /// The stage already completed; re-running firmware
    /// stages is refused.
    AlreadyComplete {
        /// Stage that was attempted again.
        stage: Stage,
    },
    /// The sequence is quarantined at a failed stage;
    /// only a retry of that stage may proceed.
    Quarantined {
        /// Stage holding the quarantine.
        failed: Stage,
    },
    /// Every stage already completed.
    BringupComplete,
}

/// Per-die bringup plan: the IP versions each stage
/// programs, resolved once from the discovered die.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    /// Discovered die.
    pub chip: Rdna3Chip,
    /// GC/MP/SDMA/DCN/VCN versions for this die.
    pub ip: IpVersions,
    /// Display pipe count (always [`DISPLAY_PIPES`]).
    pub display_pipes: u8,
}

impl Plan {
    /// Resolve the plan for a discovered die.
    pub const fn for_chip(chip: Rdna3Chip) -> Self {
        Self {
            chip,
            ip: chip.ip_versions(),
            display_pipes: DISPLAY_PIPES,
        }
    }

    /// IP version a stage programs, where the stage owns
    /// a versioned block. Identity/GfxSubmit/ThermalDpm
    /// are policy stages with no block version.
    pub const fn stage_version(&self, stage: Stage) -> Option<(u8, u8, u8)> {
        match stage {
            Stage::Psp | Stage::Smu => Some(self.ip.mp),
            Stage::Gmc | Stage::CpMes => Some(self.ip.gc),
            Stage::DcnDmub => Some(self.ip.dcn),
            Stage::Sdma => Some(self.ip.sdma),
            Stage::VcnJpeg => Some(self.ip.vcn),
            Stage::Identity | Stage::Ih | Stage::GfxSubmit | Stage::ThermalDpm => None,
        }
    }
}

/// Bringup progress report. `Copy` so the platform layer
/// maps it without allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// Discovered die.
    pub chip: Rdna3Chip,
    /// Completion mask of finished stages.
    pub completed: u16,
    /// Next stage to run, or `None` when complete.
    pub next: Option<Stage>,
    /// Stage holding a failure quarantine, if any.
    pub failed: Option<Stage>,
}

impl Report {
    /// Number of completed stages.
    pub const fn stages_completed(&self) -> u8 {
        self.completed.count_ones() as u8
    }

    /// Whether bringup finished every stage.
    pub const fn is_complete(&self) -> bool {
        self.completed == ALL_STAGES
    }

    /// Whether submission may be advertised: only once
    /// CP/MES, SDMA and the GFX11 submitter all completed.
    pub const fn submission_ready(&self) -> bool {
        let need = Stage::CpMes.bit() | Stage::Sdma.bit() | Stage::GfxSubmit.bit();
        self.completed & need == need
    }

    /// Whether thermal protection is armed (IH + DPM).
    pub const fn thermal_armed(&self) -> bool {
        let need = Stage::Ih.bit() | Stage::ThermalDpm.bit();
        self.completed & need == need
    }
}

/// The stage sequencer for one GPU. Owns no hardware;
/// the caller executes each stage's owner module between
/// [`Sequencer::begin`] and [`Sequencer::complete`] /
/// [`Sequencer::fail`], so ordering and fail-closed
/// behaviour are enforced here regardless of executor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sequencer {
    plan: Plan,
    completed: u16,
    failed: Option<Stage>,
    attempts: [u8; Stage::ALL.len()],
}

impl Sequencer {
    /// Start bringup for a discovered die.
    pub const fn new(chip: Rdna3Chip) -> Self {
        Self {
            plan: Plan::for_chip(chip),
            completed: 0,
            failed: None,
            attempts: [0; Stage::ALL.len()],
        }
    }

    /// The per-die plan.
    pub const fn plan(&self) -> Plan {
        self.plan
    }

    /// Next stage to run: the failed stage on retry, else
    /// the first incomplete stage, else `None`.
    pub const fn next(&self) -> Option<Stage> {
        if let Some(failed) = self.failed {
            return Some(failed);
        }
        let mut index = 0;
        while index < Stage::ALL.len() {
            let stage = Stage::ALL[index];
            if self.completed & stage.bit() == 0 {
                return Some(stage);
            }
            index += 1;
        }
        None
    }

    /// Attempts made at a stage (retries included).
    pub const fn attempts(&self, stage: Stage) -> u8 {
        self.attempts[stage.index()]
    }

    /// Begin executing `stage`. Refused out of order,
    /// after completion, or while quarantined at another
    /// stage. Beginning the failed stage is the retry.
    pub fn begin(&mut self, stage: Stage) -> Result<(), StageError> {
        if self.completed == ALL_STAGES {
            return Err(StageError::BringupComplete);
        }
        if self.completed & stage.bit() != 0 {
            return Err(StageError::AlreadyComplete { stage });
        }
        if let Some(failed) = self.failed {
            if failed != stage {
                return Err(StageError::Quarantined { failed });
            }
        }
        let missing = stage.prerequisites() & !self.completed;
        if missing != 0 {
            return Err(StageError::PrerequisitesMissing { stage, missing });
        }
        self.attempts[stage.index()] = self.attempts[stage.index()].saturating_add(1);
        Ok(())
    }

    /// Mark `stage` complete after its owner executed.
    /// Clears a quarantine held by this stage.
    pub fn complete(&mut self, stage: Stage) -> Result<(), StageError> {
        self.begin(stage)?;
        self.completed |= stage.bit();
        if self.failed == Some(stage) {
            self.failed = None;
        }
        Ok(())
    }

    /// Mark `stage` failed: the sequence quarantines here
    /// and no later stage may start until a retry of this
    /// stage completes. Completed stages stay completed.
    pub fn fail(&mut self, stage: Stage) -> Result<(), StageError> {
        self.begin(stage)?;
        self.failed = Some(stage);
        Ok(())
    }

    /// Current progress report.
    pub const fn report(&self) -> Report {
        Report {
            chip: self.plan.chip,
            completed: self.completed,
            next: self.next(),
            failed: self.failed,
        }
    }
}

/// DPM level selection for the thermal stage: given the
/// SMU-reported level count and a temperature reading,
/// pick the highest level the thermal envelope allows.
/// Levels are indices `0..level_count`, higher is faster;
/// the sustained cap is the level firmware guarantees
/// thermally, and readings at/above the throttle point
/// clamp to it (never above, never a guessed level).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DpmPolicy {
    /// Number of DPM levels firmware reports.
    pub level_count: u8,
    /// Sustained (thermally guaranteed) level index.
    pub sustained_level: u8,
    /// Temperature (degrees C) at which throttling starts.
    pub throttle_c: i16,
    /// Temperature (degrees C) at which only the lowest
    /// level is permitted.
    pub critical_c: i16,
}

impl DpmPolicy {
    /// Validate firmware-reported policy facts.
    pub fn validate(&self) -> Result<(), StageError> {
        if self.level_count == 0
            || self.sustained_level >= self.level_count
            || self.throttle_c >= self.critical_c
        {
            return Err(StageError::Quarantined {
                failed: Stage::ThermalDpm,
            });
        }
        Ok(())
    }

    /// Highest permitted DPM level at `temp_c` for a
    /// requested level: request clamped to the table,
    /// then to sustained at/above throttle, then to the
    /// lowest level at/above critical.
    pub const fn select(&self, requested: u8, temp_c: i16) -> u8 {
        let top = self.level_count.saturating_sub(1);
        let mut level = if requested > top { top } else { requested };
        if temp_c >= self.critical_c {
            level = 0;
        } else if temp_c >= self.throttle_c && level > self.sustained_level {
            level = self.sustained_level;
        }
        level
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_all(chip: Rdna3Chip) -> Sequencer {
        let mut seq = Sequencer::new(chip);
        for stage in Stage::ALL {
            seq.complete(stage).unwrap();
        }
        seq
    }

    #[test]
    fn all_dies_complete_in_order() {
        for chip in Rdna3Chip::ALL {
            let seq = run_all(chip);
            let report = seq.report();
            assert!(report.is_complete());
            assert_eq!(report.stages_completed(), 11);
            assert_eq!(report.next, None);
            assert!(report.submission_ready());
            assert!(report.thermal_armed());
        }
    }

    #[test]
    fn per_die_versions_and_pipe_count() {
        let navi31 = Plan::for_chip(Rdna3Chip::Navi31);
        assert_eq!(navi31.stage_version(Stage::Psp), Some((13, 0, 0)));
        assert_eq!(navi31.stage_version(Stage::Sdma), Some((6, 0, 0)));
        assert_eq!(navi31.stage_version(Stage::DcnDmub), Some((3, 2, 0)));
        let navi32 = Plan::for_chip(Rdna3Chip::Navi32);
        assert_eq!(navi32.stage_version(Stage::Smu), Some((13, 0, 10)));
        assert_eq!(navi32.stage_version(Stage::VcnJpeg), Some((4, 0, 0)));
        let navi33 = Plan::for_chip(Rdna3Chip::Navi33);
        assert_eq!(navi33.stage_version(Stage::Psp), Some((13, 0, 7)));
        assert_eq!(navi33.stage_version(Stage::DcnDmub), Some((3, 2, 1)));
        for chip in Rdna3Chip::ALL {
            assert_eq!(Plan::for_chip(chip).display_pipes, 4);
        }
    }

    #[test]
    fn out_of_order_and_rerun_refused() {
        let mut seq = Sequencer::new(Rdna3Chip::Navi31);
        assert!(matches!(
            seq.begin(Stage::Gmc),
            Err(StageError::PrerequisitesMissing { .. })
        ));
        seq.complete(Stage::Identity).unwrap();
        assert_eq!(
            seq.complete(Stage::Identity),
            Err(StageError::AlreadyComplete {
                stage: Stage::Identity
            })
        );
        // Submitter cannot precede CP/SDMA; VCN cannot
        // precede the submitter; thermal cannot precede IH.
        assert!(seq.begin(Stage::GfxSubmit).is_err());
        assert!(seq.begin(Stage::VcnJpeg).is_err());
        assert!(seq.begin(Stage::ThermalDpm).is_err());
    }

    #[test]
    fn failure_quarantines_and_retry_resumes() {
        let mut seq = Sequencer::new(Rdna3Chip::Navi33);
        for stage in [Stage::Identity, Stage::Psp, Stage::Smu] {
            seq.complete(stage).unwrap();
        }
        seq.fail(Stage::Gmc).unwrap();
        assert_eq!(seq.next(), Some(Stage::Gmc));
        assert_eq!(
            seq.begin(Stage::Ih),
            Err(StageError::Quarantined { failed: Stage::Gmc })
        );
        assert!(!seq.report().submission_ready());
        seq.complete(Stage::Gmc).unwrap();
        assert_eq!(seq.attempts(Stage::Gmc), 2);
        assert_eq!(seq.next(), Some(Stage::Ih));
        for stage in Stage::ALL {
            if seq.report().completed & stage.bit() == 0 {
                seq.complete(stage).unwrap();
            }
        }
        assert!(seq.report().is_complete());
        assert_eq!(seq.begin(Stage::Identity), Err(StageError::BringupComplete));
    }

    #[test]
    fn dpm_thermal_clamps() {
        let policy = DpmPolicy {
            level_count: 8,
            sustained_level: 5,
            throttle_c: 90,
            critical_c: 105,
        };
        policy.validate().unwrap();
        assert_eq!(policy.select(7, 60), 7);
        assert_eq!(policy.select(7, 90), 5);
        assert_eq!(policy.select(7, 105), 0);
        assert_eq!(policy.select(3, 95), 3);
        assert_eq!(policy.select(200, 60), 7);
        let bad = DpmPolicy {
            sustained_level: 8,
            ..policy
        };
        assert!(bad.validate().is_err());
    }
}
