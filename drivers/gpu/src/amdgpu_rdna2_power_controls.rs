// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Runtime RX 6000 power controls behind the DRM card's sysfs attributes:
//! Linux `power_dpm_force_performance_level`, `pp_power_profile_mode`,
//! `pp_dpm_*` pins and `pp_features`.
//!
//! sysfs stores are synchronous, while every SMU change runs under the
//! platform owner's async lock. A store therefore validates its input, then
//! queues the change to a task; all changes are serialized by [`CONTROL`].
//! Writes apply one at a time in the order they were accepted
//! (`amdgpu_dpm_level::ControlQueue`), whichever CPU runs their tasks, as
//! Linux applies them under `adev->pm.mutex` (a level depends on the one
//! before it: `manual` keeps what it finds, `profile_exit` returns to the
//! saved level); a profile or `pp_features` write that a newer write of the
//! same attribute follows is skipped when its turn comes (latest wins, as
//! consecutive Linux writes would end). Reads report the last applied state.
//!
//! Every Linux performance level is implemented (`amdgpu_dpm_level`,
//! `Smu::force_performance_level`); the device boots at `high` or at
//! `amdgpu.performance_level=` (see `amdgpu_dpm_level` for that NARF-only
//! default), applied by [`publish`] through the same path as a write, and a
//! recovery re-applies the level and workload profile the user last set,
//! as Linux's `smu_restore_user_profile` does across a reset. The first
//! publish then applies the NARF-only `amdgpu.pp_dpm_{sclk,mclk,socclk,fclk}=`
//! boot knobs (`manual` first when they differ from the level; see
//! `amdgpu_dpm_level`); a recovery does not re-apply `pp_dpm_*` ranges.
//!
//! `low` and `high` pin GFXCLK, UCLK and SOCCLK at their DPM tables'
//! minimum or maximum, as `smu_v11_0_set_performance_level` does; the
//! display's DAL hard minimums still bound every clock from below.
//!
//! Deliberate divergences from Linux, keeping display admission intact:
//! * `pp_features` may change only bits a power-policy feature owns (GFXOFF,
//!   hub power gating, memory/fabric DPM, deep sleep), each all-or-none
//!   (deep sleep with or without DS_LCLK, which follows ASPM); enabling still
//!   passes that feature's display-admission and driver gates.
//! * The UMD stable pstate of the `profile_*` levels holds a GFXOFF
//!   reference and switches GPO, GFX ULV and deep sleep off, as Linux does,
//!   but does not yet ungate GFX clock gating, enter RLC safe mode, stop
//!   perfmon MGCG or turn ASPM off (`nv_update_umd_stable_pstate`).
use crate::amdgpu_dpm_level::{ForcedLevel, GpuClass};
use crate::amdgpu_navi22_power_policy::{policy_smu_bits, OptIn};
use crate::amdgpu_workload_profile::PowerProfile;
use alloc::string::String;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use narf_filesystem::FsError;
use narf_lib::{mutex::SharedMutex, sync::IrqSafeSpinLock};

/// Serializes every queued control change.
static CONTROL: SharedMutex<()> = SharedMutex::new(());
/// Set once a completed boot publishes its controls; cleared on loss.
static READY: AtomicBool = AtomicBool::new(false);
/// The applied level ([`ForcedLevel::code`]); the user's level for a
/// recovery to restore.
static LEVEL: AtomicU8 = AtomicU8::new(ForcedLevel::Auto.code());
/// Set once the first publish applied the boot level.
static BOOTED: AtomicBool = AtomicBool::new(false);
/// The level the queued level writes leave, for a `pp_dpm_*` store's
/// `manual` check and a `profile_exit` store's profile check.
static PENDING_LEVEL: crate::amdgpu_dpm_level::PendingLevel =
    crate::amdgpu_dpm_level::PendingLevel::new();
/// The user's `pp_power_profile_mode` profile, for a recovery to restore.
static USER_PROFILE: AtomicU8 = AtomicU8::new(PowerProfile::BootupDefault as u8);
/// The `pp_power_profile_mode` text: PMFW's tables change only through
/// this file's writes, so it is read at publish and after each write.
static PROFILES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbString> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbString::new());
static PROFILE_GENERATION: AtomicU64 = AtomicU64::new(0);
static FEATURES_GENERATION: AtomicU64 = AtomicU64::new(0);
static RUNNING: AtomicU64 = AtomicU64::new(0);

/// sienna_cichlid's PMFW feature map in bit order (`FEA_MAP` entries of
/// `sienna_cichlid_feature_mask_map`; bits 23 and 43 are unmapped).
const FEATURE_NAMES: [(&str, u8); 43] = [
    ("DPM_PREFETCHER", 0),       // linux-lit: 0=FEATURE_DPM_PREFETCHER_BIT
    ("DPM_GFXCLK", 1),           // linux-lit: 1=FEATURE_DPM_GFXCLK_BIT
    ("DPM_GFX_GPO", 2),          // linux-lit: 2=FEATURE_DPM_GFX_GPO_BIT
    ("DPM_UCLK", 3),             // linux-lit: 3=FEATURE_DPM_UCLK_BIT
    ("DPM_FCLK", 4),             // linux-lit: 4=FEATURE_DPM_FCLK_BIT
    ("DPM_SOCCLK", 5),           // linux-lit: 5=FEATURE_DPM_SOCCLK_BIT
    ("DPM_MP0CLK", 6),           // linux-lit: 6=FEATURE_DPM_MP0CLK_BIT
    ("DPM_LINK", 7),             // linux-lit: 7=FEATURE_DPM_LINK_BIT
    ("DPM_DCEFCLK", 8),          // linux-lit: 8=FEATURE_DPM_DCEFCLK_BIT
    ("DPM_XGMI", 9),             // linux-lit: 9=FEATURE_DPM_XGMI_BIT
    ("MEM_VDDCI_SCALING", 10),   // linux-lit: 10=FEATURE_MEM_VDDCI_SCALING_BIT
    ("MEM_MVDD_SCALING", 11),    // linux-lit: 11=FEATURE_MEM_MVDD_SCALING_BIT
    ("DS_GFXCLK", 12),           // linux-lit: 12=FEATURE_DS_GFXCLK_BIT
    ("DS_SOCCLK", 13),           // linux-lit: 13=FEATURE_DS_SOCCLK_BIT
    ("DS_FCLK", 14),             // linux-lit: 14=FEATURE_DS_FCLK_BIT
    ("DS_LCLK", 15),             // linux-lit: 15=FEATURE_DS_LCLK_BIT
    ("DS_DCEFCLK", 16),          // linux-lit: 16=FEATURE_DS_DCEFCLK_BIT
    ("DS_UCLK", 17),             // linux-lit: 17=FEATURE_DS_UCLK_BIT
    ("GFX_ULV", 18),             // linux-lit: 18=FEATURE_GFX_ULV_BIT
    ("FW_DSTATE", 19),           // linux-lit: 19=FEATURE_FW_DSTATE_BIT
    ("GFXOFF", 20),              // linux-lit: 20=FEATURE_GFXOFF_BIT
    ("BACO", 21),                // linux-lit: 21=FEATURE_BACO_BIT
    ("MM_DPM_PG", 22),           // linux-lit: 22=FEATURE_MM_DPM_PG_BIT
    ("PPT", 24),                 // linux-lit: 24=FEATURE_PPT_BIT
    ("TDC", 25),                 // linux-lit: 25=FEATURE_TDC_BIT
    ("APCC_PLUS", 26),           // linux-lit: 26=FEATURE_APCC_PLUS_BIT
    ("GTHR", 27),                // linux-lit: 27=FEATURE_GTHR_BIT
    ("ACDC", 28),                // linux-lit: 28=FEATURE_ACDC_BIT
    ("VR0HOT", 29),              // linux-lit: 29=FEATURE_VR0HOT_BIT
    ("VR1HOT", 30),              // linux-lit: 30=FEATURE_VR1HOT_BIT
    ("FW_CTF", 31),              // linux-lit: 31=FEATURE_FW_CTF_BIT
    ("FAN_CONTROL", 32),         // linux-lit: 32=FEATURE_FAN_CONTROL_BIT
    ("THERMAL", 33),             // linux-lit: 33=FEATURE_THERMAL_BIT
    ("GFX_DCS", 34),             // linux-lit: 34=FEATURE_GFX_DCS_BIT
    ("RM", 35),                  // linux-lit: 35=FEATURE_RM_BIT
    ("LED_DISPLAY", 36),         // linux-lit: 36=FEATURE_LED_DISPLAY_BIT
    ("GFX_SS", 37),              // linux-lit: 37=FEATURE_GFX_SS_BIT
    ("OUT_OF_BAND_MONITOR", 38), // linux-lit: 38=FEATURE_OUT_OF_BAND_MONITOR_BIT
    ("TEMP_DEPENDENT_VMIN", 39), // linux-lit: 39=FEATURE_TEMP_DEPENDENT_VMIN_BIT
    ("MMHUB_PG", 40),            // linux-lit: 40=FEATURE_MMHUB_PG_BIT
    ("ATHUB_PG", 41),            // linux-lit: 41=FEATURE_ATHUB_PG_BIT
    ("APCC_DFLL", 42),           // linux-lit: 42=FEATURE_APCC_DFLL_BIT
    ("RSMU_SMN_CG", 44),         // linux-lit: 44=FEATURE_RSMU_SMN_CG_BIT
];

/// Parse a `power_dpm_force_performance_level` write: every Linux level.
/// `perf_determinism` is refused here as `smu_v11_0_set_performance_level`
/// refuses it (`EINVAL`).
pub fn parse_level(text: &str) -> Result<ForcedLevel, FsError> {
    match ForcedLevel::parse(text)? {
        ForcedLevel::PerfDeterminism => Err(FsError::InvalidData),
        level => Ok(level),
    }
}

/// The applied level as Linux spells it.
pub fn level() -> &'static str {
    applied_level().name()
}

fn applied_level() -> ForcedLevel {
    ForcedLevel::from_code(LEVEL.load(Ordering::Acquire)).unwrap_or(ForcedLevel::Auto)
}

/// Parse a `pp_features` write: a hex mask, with or without `0x`.
pub fn parse_mask(text: &str) -> Result<u64, FsError> {
    let text = text.trim();
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u64::from_str_radix(digits, 16).map_err(|_| FsError::InvalidData)
}

/// The opt-in a `pp_features` write of `mask` requests, given the running
/// mask and the opt-in currently requested. Bits no policy feature owns must
/// be left as they run; a feature's bits must be all set or all clear.
pub fn requested_optin(mask: u64, running: u64, current: OptIn) -> Result<OptIn, FsError> {
    let owned = policy_smu_bits();
    if (mask ^ running) & !owned != 0 {
        return Err(FsError::OperationNotPermitted);
    }
    current.with_smu_mask(mask).ok_or(FsError::InvalidData)
}

/// Linux `smu_cmn_get_pp_feature_mask` output for `running`.
pub fn format_features(running: u64) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "features high: 0x{:08x} low: 0x{:08x}",
        (running >> 32) as u32,
        running as u32
    );
    // Linux: "%-2s. %-20s  %-3s : %-s" over "No", "Feature", "Bit", "State".
    out.push_str(
        "No. Feature               Bit : State
",
    );
    for (index, (name, bit)) in FEATURE_NAMES.iter().enumerate() {
        let state = if running >> bit & 1 != 0 {
            "enabled"
        } else {
            "disabled"
        };
        let _ = writeln!(out, "{index:02}. {name:<20} ({bit:2}) : {state}");
    }
    out
}

/// `pp_features` show: empty until a completed boot publishes its controls.
pub fn features() -> String {
    if READY.load(Ordering::Acquire) {
        format_features(RUNNING.load(Ordering::Acquire))
    } else {
        String::new()
    }
}

/// Publish the controls after a completed boot (and its power saving), or
/// again after a recovery: sample the running mask once so reads need no
/// SMU round trip, send the boot workload profile
/// (`AMD_PP_TASK_COMPLETE_INIT`), then apply the level through the write
/// path — the boot level (`amdgpu.performance_level=`, default `high`) and
/// then the `amdgpu.pp_dpm_*=` boot knobs the first time, the user's last
/// level and profile after a recovery (not its `pp_dpm_*` ranges).
pub async fn publish() {
    let _serial = CONTROL.lock().await;
    // A recovery's fresh GFXOFF controller owns no earlier reference.
    umd_reference(false).await;
    let Ok(running) = crate::amdgpu_navi22_platform::running_features().await else {
        return;
    };
    RUNNING.store(running, Ordering::Release);
    if let Err(error) = crate::amdgpu_navi22_platform::complete_init().await {
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: rdna2 boot workload profile failed: {error:?}"
        );
    }
    let profile = PowerProfile::from_index(USER_PROFILE.load(Ordering::Acquire).into())
        .unwrap_or(PowerProfile::BootupDefault);
    if profile != PowerProfile::BootupDefault {
        apply_profile(profile, &[]).await;
    }
    let first = !BOOTED.swap(true, Ordering::AcqRel);
    let level = if first {
        crate::amdgpu_dpm_level::boot_level_from_args(GpuClass::Discrete, "rdna2")
    } else {
        applied_level()
    };
    // A fresh SMU owner runs at `auto`, with nothing saved.
    LEVEL.store(ForcedLevel::Auto.code(), Ordering::Release);
    PENDING_LEVEL.reset_saved();
    apply_level(level).await;
    if first {
        apply_boot_knobs().await;
    }
    refresh_profiles().await;
    READY.store(true, Ordering::Release);
}

/// Apply a level through the platform owner; a read reports it once PMFW
/// accepted it. As `amdgpu_dpm_force_performance_level`, GFX is ungated
/// before a profiling level is set and gated again once none runs. Caller
/// holds [`CONTROL`].
async fn apply_level(level: ForcedLevel) {
    if level.is_profile() {
        umd_reference(true).await;
    }
    let result = crate::amdgpu_navi22_platform::force_performance_level(level).await;
    if result.is_ok() {
        // `profile_exit` resolves to the saved level.
        let applied = crate::amdgpu_navi22_platform::performance_level()
            .await
            .unwrap_or(level);
        LEVEL.store(applied.code(), Ordering::Release);
    }
    if !applied_level().is_profile() {
        umd_reference(false).await;
    }
    if let Err(error) = result {
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: rdna2 performance level {} failed: {error:?}",
            level.name()
        );
    }
}

/// `amdgpu_dpm_enter_umd_state`'s GFX power-gating half on GC 10.3.2
/// (`gfx_v10_0_set_powergating_state` → `amdgpu_gfx_off_ctrl`): a GFXOFF
/// disable request held while a profiling level runs.
async fn umd_reference(hold: bool) {
    static UMD_GFXOFF: SharedMutex<Option<crate::amdgpu_navi22_gfxoff::Reference>> =
        SharedMutex::new(None);
    let mut slot = UMD_GFXOFF.lock().await;
    if !hold {
        *slot = None;
    } else if slot.is_none() {
        match crate::amdgpu_navi22_gfxoff::Reference::acquire().await {
            Ok(reference) => *slot = Some(reference),
            Err(error) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: rdna2 UMD pstate GFXOFF reference failed: {error:?}"
                );
            }
        }
    }
}

/// Re-read PMFW's activity-monitor tables into the `pp_power_profile_mode`
/// text. Caller holds [`CONTROL`].
async fn refresh_profiles() {
    match crate::amdgpu_navi22_platform::power_profiles().await {
        Ok(text) => *PROFILES.lock() = narf_lib::tcb_arena::TcbString::copy_from_str(&text),
        Err(error) => {
            *PROFILES.lock() = narf_lib::tcb_arena::TcbString::new();
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: rdna2 activity monitor tables unreadable: {error:?}"
            );
        }
    }
}

/// Apply a `pp_power_profile_mode` write; caller holds [`CONTROL`].
async fn apply_profile(profile: PowerProfile, params: &[i64]) -> bool {
    match crate::amdgpu_navi22_platform::set_power_profile_mode(profile, params).await {
        Ok(()) => {
            USER_PROFILE.store(profile as u8, Ordering::Release);
            true
        }
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: rdna2 power profile {} failed: {error:?}",
                profile.name()
            );
            false
        }
    }
}

/// `pp_power_profile_mode` show: empty until a completed boot publishes
/// its controls.
pub fn profiles() -> String {
    if READY.load(Ordering::Acquire) {
        String::from(PROFILES.lock().as_str())
    } else {
        String::new()
    }
}

/// Queue a `pp_power_profile_mode` write. The text is parsed now
/// (`amdgpu_set_pp_power_profile_mode`), so a malformed write fails the
/// write itself; it applies after every control write accepted before it,
/// and a newer profile write supersedes one that has not started.
pub fn request_profile(text: &str) -> Result<(), FsError> {
    let write = crate::amdgpu_navi22_power_profile::parse(text)?;
    if !ready() {
        return Err(FsError::NoDevice);
    }
    let generation = PROFILE_GENERATION.fetch_add(1, Ordering::AcqRel) + 1;
    submit(Request::Profile { write, generation });
    Ok(())
}

/// Withdraw the controls (device loss or a reset in progress).
pub fn withdraw() {
    READY.store(false, Ordering::Release);
}

/// Controls are published.
pub fn ready() -> bool {
    READY.load(Ordering::Acquire)
}

/// The accepted control writes, applied in acceptance order under
/// [`CONTROL`].
static CONTROLS: crate::amdgpu_dpm_level::ControlQueue<Request> =
    crate::amdgpu_dpm_level::ControlQueue::new();

/// One accepted control write.
enum Request {
    Level {
        level: ForcedLevel,
        _ticket: crate::amdgpu_dpm_level::LevelTicket,
    },
    Dpm {
        clock: crate::amdgpu_pp_dpm::Clock,
        mask: u32,
    },
    Profile {
        write: crate::amdgpu_navi22_power_profile::ProfileWrite,
        generation: u64,
    },
    Features {
        mask: u64,
        optin: OptIn,
        generation: u64,
    },
}

/// Accept a write and spawn the task that applies the oldest one.
fn submit(request: Request) {
    CONTROLS.push(request);
    // DRIVER_2 (graphics): queued level/DPM/profile/feature writes
    // applied through this GPU's SMU owner; no escaping alloc.
    narf_scheduler::spawn_in_domain(
        CONTROLS.run_next(&CONTROL, apply_request),
        narf_lib::id::DomainId::DRIVER_2,
    );
}

/// Apply one accepted write; caller holds [`CONTROL`].
async fn apply_request(request: Request) {
    if !ready() {
        return;
    }
    match request {
        Request::Level { level, .. } => apply_level(level).await,
        Request::Dpm { clock, mask } => {
            if let Err(failure) = apply_dpm(clock, mask).await {
                failure.report(clock, mask);
            }
        }
        Request::Profile { write, generation } => {
            if PROFILE_GENERATION.load(Ordering::Acquire) == generation
                && apply_profile(write.profile, &write.params).await
            {
                refresh_profiles().await;
            }
        }
        Request::Features {
            mask,
            optin,
            generation,
        } => {
            if FEATURES_GENERATION.load(Ordering::Acquire) == generation {
                // Out of line: the re-planned power saving is the largest
                // of these futures and would size every write's task.
                crate::out_of_line::boxed!(apply_features(mask, optin)).await;
            }
        }
    }
}

/// Apply a `pp_features` write; caller holds [`CONTROL`].
async fn apply_features(mask: u64, optin: OptIn) {
    // SAFETY: a completed boot published these controls; every GC MMIO
    // client takes a GFXOFF reference and this task holds no lock the
    // platform takes.
    let result = unsafe { crate::amdgpu_navi22_platform::replace_power_saving(optin) }.await;
    if let Err(error) = result {
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: rdna2 pp_features {mask:#x} failed: {error:?}"
        );
    }
    if let Ok(running) = crate::amdgpu_navi22_platform::running_features().await {
        RUNNING.store(running, Ordering::Release);
    }
}

/// Queue a performance level change, applied after every level and
/// `pp_dpm_*` write accepted before it
/// ([`crate::amdgpu_dpm_level::ControlQueue`]). `profile_exit` outside a
/// profiling level (the one the queued writes leave) fails the write
/// itself, as `amdgpu_dpm_force_performance_level` does.
pub fn request_level(text: &str) -> Result<(), FsError> {
    let level = parse_level(text)?;
    if !ready() {
        return Err(FsError::NoDevice);
    }
    let ticket = PENDING_LEVEL.push(applied_level(), level)?;
    submit(Request::Level {
        level,
        _ticket: ticket,
    });
    Ok(())
}

/// Queue a `pp_dpm_*` write: Linux's level mask (`amdgpu_read_mask`,
/// [`crate::amdgpu_pp_dpm::parse_mask`]) through
/// `sienna_cichlid_force_clk_levels` (smu11/sienna_cichlid_ppt.c:1402).
/// As in Linux (`smu_force_smuclk_levels`,
/// drivers/gpu/drm/amd/pm/swsmu/amdgpu_smu.c:2608) it needs the `manual`
/// level: `EINVAL` unless the queued level writes leave `manual`, and
/// refused again on the executor if the applied level is not `manual` then
/// (a queued `manual` PMFW rejected). The clock name and mask are
/// validated now, so a malformed write fails the write itself; the mask is
/// resolved on the executor against the live `GetDpmFreqByIndex` walk
/// ([`crate::amdgpu_pp_dpm::resolve_mask`]: lowest to highest selected
/// level, a fine-grained clock clamped to two levels by its
/// `DpmDescriptor`), and the soft range applies after every earlier
/// control write. A level past the table is refused there with a console
/// line where sienna_cichlid would send the index to PMFW unchecked. It
/// holds until the next level write.
pub fn request_dpm_level(name: &str, text: &str) -> Result<(), FsError> {
    use crate::amdgpu_pp_dpm::Clock;
    let clock = Clock::parse(name).ok_or(FsError::InvalidData)?;
    if ready() && PENDING_LEVEL.level(applied_level()) != ForcedLevel::Manual {
        return Err(FsError::InvalidData);
    }
    // SMU11 VCLK/DCLK PPCLK indices are unverified; refuse the pin
    // rather than send a guessed PPCLK to PMFW.
    if matches!(clock, Clock::Vclk | Clock::Dclk) {
        return Err(FsError::Unsupported);
    }
    let mask = crate::amdgpu_pp_dpm::parse_mask(text.as_bytes())?;
    if !ready() {
        return Err(FsError::NoDevice);
    }
    submit(Request::Dpm { clock, mask });
    Ok(())
}

/// Why a `pp_dpm_*` write did not apply.
enum DpmFailure {
    NotManual(ForcedLevel),
    Unreadable(crate::amdgpu_smu_navi22::Error),
    Invalid(FsError),
    Rejected(
        crate::amdgpu_pp_dpm::SoftRange,
        crate::amdgpu_navi22_boot::Error,
    ),
}

impl DpmFailure {
    /// The sysfs write's console line.
    fn report(&self, clock: crate::amdgpu_pp_dpm::Clock, mask: u32) {
        let name = clock.name();
        let _ = match self {
            Self::NotManual(level) => writeln!(
                narf_console::Writer,
                "amdgpu: rdna2 {name} write refused: level is {}, not manual",
                level.name()
            ),
            Self::Unreadable(error) => writeln!(
                narf_console::Writer,
                "amdgpu: rdna2 {name} levels unreadable: {error:?}"
            ),
            Self::Invalid(error) => writeln!(
                narf_console::Writer,
                "amdgpu: rdna2 {name} levels {mask:#x} invalid: {error:?}"
            ),
            Self::Rejected(range, error) => writeln!(
                narf_console::Writer,
                "amdgpu: rdna2 {name} range {}-{} MHz failed: {error:?}",
                range.min_mhz,
                range.max_mhz
            ),
        };
    }
}

/// Whether `clock`'s DPM feature runs in the sampled `pp_features` mask
/// (sienna_cichlid DPM_GFXCLK 1, DPM_UCLK 3, DPM_FCLK 4, DPM_SOCCLK 5);
/// VCLK/DCLK take no SMU11 write here (see [`request_dpm_level`]).
fn dpm_runs(running: u64, clock: crate::amdgpu_pp_dpm::Clock) -> bool {
    use crate::amdgpu_pp_dpm::Clock;
    let bit = match clock {
        Clock::Sclk => 1,   // linux: FEATURE_DPM_GFXCLK_BIT
        Clock::Mclk => 3,   // linux: FEATURE_DPM_UCLK_BIT
        Clock::Fclk => 4,   // linux: FEATURE_DPM_FCLK_BIT
        Clock::Socclk => 5, // linux: FEATURE_DPM_SOCCLK_BIT
        Clock::Vclk | Clock::Dclk => return false,
    };
    running & (1 << bit) != 0
}

/// One clock's `(level count, fine-grained)` for a mask write: the live
/// `GetDpmFreqByIndex` walk and the board's `DpmDescriptor`.
async fn dpm_table(
    clock: crate::amdgpu_pp_dpm::Clock,
) -> Result<(alloc::vec::Vec<u32>, bool), crate::amdgpu_smu_navi22::Error> {
    let levels = crate::amdgpu_navi22_platform::dpm_levels(clock.ppclk()).await?;
    let fine_grained = crate::amdgpu_navi22_power::snapshot()
        .and_then(|s| s.limits)
        .is_some_and(|l| l.fine_grained(clock.ppclk()));
    Ok((levels, fine_grained))
}

/// The `pp_dpm_*` write: `smu_force_smuclk_levels`' `manual` check, then
/// `sienna_cichlid_force_clk_levels` over the live table. Caller holds
/// [`CONTROL`], which orders it after every earlier level write.
async fn apply_dpm(clock: crate::amdgpu_pp_dpm::Clock, mask: u32) -> Result<(), DpmFailure> {
    if applied_level() != ForcedLevel::Manual {
        return Err(DpmFailure::NotManual(applied_level()));
    }
    let (levels, fine_grained) = dpm_table(clock).await.map_err(DpmFailure::Unreadable)?;
    let range = crate::amdgpu_pp_dpm::resolve_mask(&levels, mask, fine_grained)
        .map_err(DpmFailure::Invalid)?;
    crate::amdgpu_navi22_platform::set_soft_range(clock.ppclk(), range.min_mhz, range.max_mhz)
        .await
        .map_err(|error| DpmFailure::Rejected(range, error))
}

/// The `amdgpu.pp_dpm_*` boot knobs, right after the boot level (see
/// `amdgpu_dpm_level`): decided against the level the boot left and the
/// live tables (`plan_knobs`), then applied through the level and
/// `pp_dpm_*` write paths. A refused or failed knob is one console line
/// naming its option. Caller holds [`CONTROL`].
async fn apply_boot_knobs() {
    use crate::amdgpu_dpm_level::{plan_knobs, warn_knob, KnobRefusal, KnobStep};
    let knobs = crate::amdgpu_dpm_level::boot_knobs_from_args("rdna2");
    if knobs.is_empty() {
        return;
    }
    // A clock whose DPM does not run is neither moved by a level nor
    // pinned (`smu_cmn_clk_dpm_is_enabled` in
    // `smu_v11_0_set_soft_freq_limited_range`).
    let running = RUNNING.load(Ordering::Acquire);
    let moved: alloc::vec::Vec<_> = crate::amdgpu_dpm_level::SMU11_LEVEL_CLOCKS
        .iter()
        .copied()
        .filter(|&clock| dpm_runs(running, clock))
        .collect();
    let mut tables = alloc::vec::Vec::with_capacity(knobs.len());
    for knob in &knobs {
        let table = if dpm_runs(running, knob.clock) {
            dpm_table(knob.clock).await.ok()
        } else {
            None
        };
        tables.push(table.map(|(levels, fine)| (levels.len(), fine)));
    }
    let plan = plan_knobs(applied_level(), &moved, &knobs, &tables);
    for (index, refusal) in plan.ignored {
        warn_knob("rdna2", &knobs[index], refusal);
    }
    for step in plan.steps {
        match step {
            KnobStep::Manual => apply_level(ForcedLevel::Manual).await,
            KnobStep::Write { knob, mask } => {
                if apply_dpm(knobs[knob].clock, mask).await.is_err() {
                    warn_knob("rdna2", &knobs[knob], KnobRefusal::Failed);
                }
            }
        }
    }
}

/// Queue a `pp_features` change. Validation against the running mask runs
/// now, so malformed or forbidden masks fail the write itself; the change
/// applies after every control write accepted before it.
pub fn request_features(text: &str) -> Result<(), FsError> {
    let mask = parse_mask(text)?;
    if !ready() {
        return Err(FsError::NoDevice);
    }
    let current = crate::amdgpu_navi22_platform::requested_power_saving();
    let optin = requested_optin(mask, RUNNING.load(Ordering::Acquire), current)?;
    if optin == current {
        return Ok(());
    }
    let generation = FEATURES_GENERATION.fetch_add(1, Ordering::AcqRel) + 1;
    submit(Request::Features {
        mask,
        optin,
        generation,
    });
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_rdna2_power_controls_tests.rs"]
mod tests;
