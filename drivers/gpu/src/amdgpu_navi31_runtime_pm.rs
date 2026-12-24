// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi31-class runtime/system power-management policy: Linux
//! `amdgpu_device_detect_runtime_pm_mode` (`amdgpu.runpm`),
//! `amdgpu_runtime_idle_check_display`, and the suspend/resume step
//! ordering of `amdgpu_device_suspend` / `amdgpu_device_resume`, as
//! pure decisions the future Navi31 platform owner executes.
//!
//! Navi22 (GFXOFF) and Navi48 (BACO/BAMACO) already register runtime
//! PM and a system-PM hook; Navi31 registers neither, so an S3 cycle
//! today leaves the card live and resume has no owner to rebuild it.
//! This module is the fixture-validated policy half only: it decides
//! the mode, refuses idle while a display can be seen, names the
//! ordered suspend steps and their rollback, and accounts wakeup
//! events. It touches no hardware. The execution half (SMU13 BACO
//! enter/exit messages, VRAM evict/restore, PSP/SMU firmware reload
//! through the ColdBoot resume post, PCI D3hot/D0) is held: the
//! SMU13 BACO message constants are not in tree and must not be
//! invented, and sleep cycles are silicon validation. Until that
//! owner lands, `execution_ready` is false and no caller may claim
//! the card runtime-suspends.
//!
//! BACO support comes from the board PPTable platform caps
//! (`smu_v13_0_0_check_powerplay_table`): MACO only counts when BACO
//! is also supported. The cap bit values are not in tree, so callers
//! pass the already-decoded `BACO_SUPPORT | MACO_SUPPORT` mask (the
//! `amdgpu_smu.h` values Navi48 already spells) rather than raw caps.

/// `amdgpu_smu.h` `BACO_SUPPORT`.
pub const BACO_SUPPORT: u8 = 1;
/// `amdgpu_smu.h` `MACO_SUPPORT` (only works if BACO is supported).
pub const MACO_SUPPORT: u8 = 2;
/// `amdgpu_pci_probe`'s `pm_runtime_set_autosuspend_delay`.
pub const AUTOSUSPEND_MS: i32 = 5000;

/// `enum amdgpu_runpm_mode`, Navi31 subset. PX (ATPX) and BOCO
/// (`_PR3`) need AML NARF does not execute, so they are decided
/// honestly as unavailable rather than silently mapped to BACO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    None,
    Baco,
    Bamaco,
}

/// What `amdgpu_device_detect_runtime_pm_mode` sees of the platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Platform {
    /// `pci_is_thunderbolt_attached || dev_is_removable`.
    pub external: bool,
    /// `amdgpu_passthrough`.
    pub passthrough: bool,
}

/// Normalise a decoded support mask: MACO without BACO is no
/// support at all (`smu_v13_0_0_check_powerplay_table`).
pub fn normalize_support(support: u8) -> u8 {
    if support & BACO_SUPPORT == 0 {
        0
    } else {
        support & (BACO_SUPPORT | MACO_SUPPORT)
    }
}

/// Linux `amdgpu_device_detect_runtime_pm_mode` for a Navi31 dGPU
/// (no Vega10/20/Arcturus special cases, no PX/BOCO without AML).
pub fn detect_mode(runpm: i32, support: u8, platform: Platform) -> Mode {
    if platform.external {
        return Mode::None;
    }
    let support = normalize_support(support);
    match runpm {
        2 if support & MACO_SUPPORT != 0 => Mode::Bamaco,
        2 if support == BACO_SUPPORT => Mode::Baco,
        1 if support & BACO_SUPPORT != 0 => Mode::Baco,
        -1 | -2 if support == 0 || platform.passthrough => Mode::None,
        -1 | -2 if support & MACO_SUPPORT != 0 => Mode::Bamaco,
        -1 | -2 => Mode::Baco,
        _ => Mode::None,
    }
}

/// The `dev_info` line Linux prints for the decision.
pub fn describe(runpm: i32, support: u8, mode: Mode, platform: Platform) -> &'static str {
    match (mode, runpm) {
        (Mode::None, _) if platform.external => {
            "Runtime PM disabled for externally attached device"
        }
        (Mode::None, 0) => "runtime pm is manually disabled",
        (Mode::None, _) => "Runtime PM not available",
        (Mode::Bamaco, 2) => "Forcing BAMACO for runtime pm",
        (Mode::Baco, 2) if normalize_support(support) == BACO_SUPPORT => {
            "Requested mode BAMACO not available,fallback to use BACO"
        }
        (Mode::Baco, 1) => "Forcing BACO for runtime pm",
        (Mode::Bamaco, _) => "Using BAMACO for runtime pm",
        (Mode::Baco, _) => "Using BACO for runtime pm",
    }
}

/// `amdgpu.runpm` (int, default -1).
pub fn parse_runpm(value: Option<&str>) -> i32 {
    value
        .and_then(|v| v.trim().parse::<i32>().ok())
        .unwrap_or(-1)
}

/// Why a runtime-idle check refused, Linux's `-EBUSY` cases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleRefusal {
    /// A CRTC is lit; it holds a runtime-PM reference.
    DisplayLit,
    /// A connector is connected and `runpm != -2` (the hotplug
    /// while suspended workaround in
    /// `amdgpu_runtime_idle_check_display`).
    ConnectorConnected,
    /// A kernel console draws into this GPU's VRAM.
    ConsoleOnGpu,
}

/// `amdgpu_runtime_idle_check_display` plus the fbcon reference:
/// idle is allowed only when nothing can be seen on the card.
pub fn check_idle(
    runpm: i32,
    lit_crtcs: u8,
    connected: bool,
    console_on_gpu: bool,
) -> Result<(), IdleRefusal> {
    if lit_crtcs != 0 {
        return Err(IdleRefusal::DisplayLit);
    }
    if console_on_gpu {
        return Err(IdleRefusal::ConsoleOnGpu);
    }
    if runpm != -2 && connected {
        return Err(IdleRefusal::ConnectorConnected);
    }
    Ok(())
}

/// One ordered step of a Navi31 suspend, following
/// `amdgpu_device_suspend`: quiesce users, evict VRAM, suspend IPs
/// (phase 1 ungates GFX, phase 2 stops PSP/SMU-facing blocks), then
/// enter the low-power state. Runtime suspend and S3 share the
/// sequence; S3 additionally lets the PCI/ACPI layer cut power.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspendStep {
    /// Withdraw the client path and drain rings
    /// (`amdgpu_device_prepare` / fence drain).
    QuiesceClients,
    /// Evict client VRAM to system memory; scanout is rebuilt at
    /// resume, never read back from a powered-off card.
    EvictVram,
    /// `amdgpu_device_ip_suspend` phase 1 (UNGATE) and phase 2:
    /// media, display, then PSP (`psp_suspend`, TMR released).
    SuspendIps,
    /// SMU BACO/BAMACO entry for runtime PM; for S3 the platform
    /// power cut that follows is the PCI/ACPI layer's.
    EnterLowPower,
}

/// The suspend sequence for `mode`; `Mode::None` has none, which is
/// the honest answer until the execution owner lands.
pub fn suspend_sequence(mode: Mode) -> &'static [SuspendStep] {
    match mode {
        Mode::None => &[],
        Mode::Baco | Mode::Bamaco => &[
            SuspendStep::QuiesceClients,
            SuspendStep::EvictVram,
            SuspendStep::SuspendIps,
            SuspendStep::EnterLowPower,
        ],
    }
}

/// Resume is the exact reverse, with firmware reload inside the IP
/// step (`amdgpu_device_resume`: PSP/SMU firmware is staged again
/// from system memory before engines restart). A failed suspend
/// step rolls back through the resume steps already completed, in
/// reverse order; `EnterLowPower` has no rollback of its own
/// because a failed entry leaves the card awake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResumeStep {
    ExitLowPower,
    /// Reload PSP/SMU firmware and resume IPs (phase 2 then 1).
    ResumeIpsReloadFirmware,
    RestoreVram,
    RestoreClients,
}

/// Rollback for a suspend that failed at `failed`: resume steps for
/// every suspend step completed before it, in reverse order.
pub fn rollback(failed: SuspendStep) -> &'static [ResumeStep] {
    match failed {
        SuspendStep::QuiesceClients => &[],
        SuspendStep::EvictVram => &[ResumeStep::RestoreClients],
        SuspendStep::SuspendIps => &[ResumeStep::RestoreVram, ResumeStep::RestoreClients],
        SuspendStep::EnterLowPower => &[
            ResumeStep::ResumeIpsReloadFirmware,
            ResumeStep::RestoreVram,
            ResumeStep::RestoreClients,
        ],
    }
}

/// Full resume sequence from a parked suspend.
pub fn resume_sequence(mode: Mode) -> &'static [ResumeStep] {
    match mode {
        Mode::None => &[],
        Mode::Baco | Mode::Bamaco => &[
            ResumeStep::ExitLowPower,
            ResumeStep::ResumeIpsReloadFirmware,
            ResumeStep::RestoreVram,
            ResumeStep::RestoreClients,
        ],
    }
}

/// Wakeup accounting (`pm_wakeup_event` / `wakeup_count`): an HPD
/// or other wake source only counts while the card is actually
/// runtime-suspended; events while active are ordinary interrupts,
/// and a wakeup during suspend entry aborts the entry instead of
/// being counted as a completed wake.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WakeupAccounting {
    pub wakeup_count: u64,
    pub aborted_suspends: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardState {
    Active,
    Suspending,
    RuntimeSuspended,
}

impl WakeupAccounting {
    /// Record one wake-source event in `state`; returns true when
    /// the caller must resume (or abort entry) for it.
    pub fn wake_event(&mut self, state: CardState) -> bool {
        match state {
            CardState::Active => false,
            CardState::Suspending => {
                self.aborted_suspends = self.aborted_suspends.saturating_add(1);
                true
            }
            CardState::RuntimeSuspended => {
                self.wakeup_count = self.wakeup_count.saturating_add(1);
                true
            }
        }
    }
}

/// Whether a Navi31 card may claim runtime PM today. The policy
/// above is ready; the SMU13 BACO execution owner is not, so this
/// stays false and registration must not happen yet.
pub fn execution_ready() -> bool {
    false
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi31_runtime_pm_tests.rs"]
mod tests;

/// Execution-owner admission (#3530 remainders 2,3,5): runtime PM
/// may be registered only when the SMU13 BACO enter/exit messages
/// are grounded (constants not in tree — never invented), the
/// ColdBoot resume post rebuilds PSP/SMU firmware, VRAM
/// evict/restore is wired, and wakeup-source accounting is
/// exposed. `execution_ready()` stays false until a caller can
/// supply all four; this verdict names what is missing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Navi31ExecutionFacts {
    pub smu13_baco_grounded: bool,
    pub coldboot_resume_post: bool,
    pub vram_evict_restore: bool,
    pub wakeup_sysfs: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Navi31ExecutionVerdict {
    Ready,
    NotReady(Navi31ExecutionFacts),
}

pub const fn navi31_execution_verdict(f: Navi31ExecutionFacts) -> Navi31ExecutionVerdict {
    if f.smu13_baco_grounded && f.coldboot_resume_post && f.vram_evict_restore && f.wakeup_sysfs {
        Navi31ExecutionVerdict::Ready
    } else {
        Navi31ExecutionVerdict::NotReady(Navi31ExecutionFacts {
            smu13_baco_grounded: !f.smu13_baco_grounded,
            coldboot_resume_post: !f.coldboot_resume_post,
            vram_evict_restore: !f.vram_evict_restore,
            wakeup_sysfs: !f.wakeup_sysfs,
        })
    }
}

/// SMU13 BACO/BAMACO message ids (#3530 remainder 3), grounded
/// in Linux `drivers/gpu/drm/amd/pm/swsmu/inc/pmfw_if/
/// smu_v13_0_0_ppsmc.h`: `PPSMC_MSG_EnterBaco 0x15`,
/// `PPSMC_MSG_ExitBaco 0x16`, both mapped with parameter 0 in
/// `smu_v13_0_0_message_map`. These are the only BACO constants
/// this owner uses; no other SMU13 message id is guessed here.
pub const PPSMC_MSG_ENTER_BACO: u32 = 0x15;
pub const PPSMC_MSG_EXIT_BACO: u32 = 0x16;

/// The SMU message for one low-power transition, or `None` for
/// a mode with no BACO entry (registration must not happen).
pub const fn baco_message(mode: Mode, enter: bool) -> Option<u32> {
    match mode {
        Mode::None => None,
        Mode::Baco | Mode::Bamaco => Some(if enter {
            PPSMC_MSG_ENTER_BACO
        } else {
            PPSMC_MSG_EXIT_BACO
        }),
    }
}

/// Ordered runtime-suspend execution plan: quiesce, evict,
/// suspend IPs, then EnterBaco last. A failure at any step
/// rolls back through `rollback` and never sends EnterBaco.
pub const fn suspend_plan(mode: Mode) -> Option<[SuspendStep; 4]> {
    match mode {
        Mode::None => None,
        Mode::Baco | Mode::Bamaco => Some([
            SuspendStep::QuiesceClients,
            SuspendStep::EvictVram,
            SuspendStep::SuspendIps,
            SuspendStep::EnterLowPower,
        ]),
    }
}

#[cfg(test)]
mod baco_message_tests {
    use super::*;
    #[test]
    fn baco_ids_and_plan_order() {
        assert_eq!(baco_message(Mode::Baco, true), Some(0x15));
        assert_eq!(baco_message(Mode::Bamaco, false), Some(0x16));
        assert_eq!(baco_message(Mode::None, true), None);
        let plan = suspend_plan(Mode::Baco).unwrap();
        assert_eq!(plan[3], SuspendStep::EnterLowPower);
        assert!(suspend_plan(Mode::None).is_none());
    }
}
