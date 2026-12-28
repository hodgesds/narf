// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi48 sensors, power controls and the Linux amdgpu hwmon ABI
//! (amdgpu_pm.c `hwmon_attributes`), on demand.
//!
//! Linux polls nothing here: a hwmon or sysfs read takes the pm lock, reads
//! the metrics table through `smu_cmn_get_metrics_table`'s 1 ms cache and
//! returns. This module does the same through the retained SMU owner. No
//! task refreshes telemetry and nothing diffs successive samples: an idle
//! system sends PMFW no sensor message. The software CTF check runs from the
//! THM interrupt alone (`thermal`, `thermal_alert`), as
//! `smu_swctf_delayed_work_handler` does; SMU14's interrupt handler has no
//! throttling context (`smu_v14_0_irq_process`), so nothing reports one.
//!
//! Fan control stays automatic: smu_v14_0_2_ppt.c provides no fan-mode or
//! PWM setters, so `pwm1`/`pwm1_enable` are read-only as in Linux.
//! `power1_cap` is writable (amdgpu_hwmon_set_power_cap: microwatts to watts,
//! checked against `power1_cap_{min,max}`) and reads
//! `smu->current_power_limit`, not PMFW. Factory workload controls below
//! change only the selected heuristics and the workload's deep sleep.
use crate::amdgpu_dpm_level::ForcedLevel;
use crate::amdgpu_smu_navi48 as smu;
use crate::amdgpu_smu_navi48_telemetry::{Limits, Metrics, CRIT_HYST_MILLI};
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use narf_filesystem::FsError;
use narf_lib::{mutex::SharedMutex, sync::SharedRegistryLock};
static GENERATION: AtomicU64 = AtomicU64::new(0);
#[path = "amdgpu_navi48_thermal.rs"]
pub mod thermal;

/// Linux's delayed SW CTF confirmation and the `ms_until_forced` of the
/// hardware-protection power-off. Power-off never runs from an IH or SMU
/// call frame.
pub const SWCTF_DELAY_MS: u64 = 50;
pub const FORCED_POWEROFF_MS: u64 = 10_000;
static HOT_NOTIFIED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static ALERTS: AlertSlots = AlertSlots(AtomicU64::new(0));
struct AlertSlots(AtomicU64);
struct AlertLease<'a> {
    slots: &'a AlertSlots,
    token: u64,
}
impl AlertSlots {
    fn claim(&self, generation: u64) -> Option<AlertLease<'_>> {
        let token = generation.wrapping_add(1).max(1);
        self.0
            .compare_exchange(0, token, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(AlertLease { slots: self, token })
    }
    fn cancel(&self) {
        self.0.store(0, Ordering::Release);
    }
}
impl Drop for AlertLease<'_> {
    fn drop(&mut self) {
        // An old task cannot clear a newer owner's pending alert.
        let _ = self
            .slots
            .0
            .compare_exchange(self.token, 0, Ordering::AcqRel, Ordering::Acquire);
    }
}
async fn alert_delay<'a>(
    lease: AlertLease<'a>,
    delay: impl core::future::Future<Output = ()>,
) -> AlertLease<'a> {
    delay.await;
    lease
}
/// `smu_swctf_delayed_work_handler`, once per hot episode: the high-threshold
/// interrupt armed at `limit` is confirmed by the hotspot read after the
/// delay. It is fail-safe: a hotspot that cannot be read, or a board with no
/// limit, is the emergency. A reading below the limit ends the episode.
fn thermal_trip(
    notified: &core::sync::atomic::AtomicBool,
    hotspot_milli: Option<i32>,
    limit: u16,
) -> bool {
    let hot = match hotspot_milli {
        Some(hotspot) if limit != 0 => hotspot / 1000 >= i32::from(limit),
        _ => true,
    };
    if !hot {
        notified.store(false, Ordering::Release);
        return false;
    }
    !notified.swap(true, Ordering::AcqRel)
}
/// Called inside the platform OWNER critical section that supplied the
/// reading. Stop/restart change GENERATION under that same owner: a stale
/// sensor read can never request shutdown after a reset/PM successor is
/// published.
fn thermal_trip_if_current(
    owner: &AtomicU64,
    generation: u64,
    notified: &core::sync::atomic::AtomicBool,
    hotspot_milli: Option<i32>,
    limit: u16,
) -> bool {
    owner.load(Ordering::Acquire) == generation && thermal_trip(notified, hotspot_milli, limit)
}
fn observe_thermal(generation: u64, hotspot_milli: Option<i32>, limit: u16) {
    if thermal_trip_if_current(&GENERATION, generation, &HOT_NOTIFIED, hotspot_milli, limit) {
        narf_power::orderly::hw_protection_shutdown(
            "RX 9000 GPU software critical temperature",
            FORCED_POWEROFF_MS,
        );
    }
}
/// The retained thermal IRQ controller captured a high-threshold event.
/// One task per owner waits 50 ms, then confirms through the SMU lock
/// alone, never the platform owner. No IRQ-safe
/// lock is held while it waits or requests the orderly worker.
pub(crate) fn thermal_alert(limit: u16) {
    let generation = GENERATION.load(Ordering::Acquire);
    let Some(lease) = ALERTS.claim(generation) else {
        return;
    };
    narf_scheduler::spawn(async move {
        let _lease = alert_delay(
            lease,
            narf_time::SleepUntil::new(narf_time::Deadline::after_ms(SWCTF_DELAY_MS).as_instant()),
        )
        .await;
        if GENERATION.load(Ordering::Acquire) != generation {
            return;
        }
        // Linux reads AMDGPU_PP_SENSOR_HOTSPOT_TEMP: the metrics table
        // through its cache.
        crate::amdgpu_navi48_platform::read_metrics_with(|metrics| {
            observe_thermal(generation, metrics.ok().map(|m| m.hotspot_milli), limit);
        })
        .await;
    });
}

/// What sensor reads and controls are answered from besides the hardware,
/// for hwmon, sysfs and diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// The metrics of the last read a reader asked for and when it was
    /// answered (monotonic ns). Never refreshed on its own.
    pub metrics: Option<(u64, Metrics)>,
    pub limits: Option<Limits>,
    /// `smu->current_power_limit`: PMFW's limit when the owner started
    /// (`smu_late_init`), then the last accepted `power1_cap` write.
    pub ppt_limit_w: Option<u32>,
    /// The last `power_dpm_force_performance_level` PMFW accepted.
    pub level: ForcedLevel,
    pub profile: smu::PowerProfile,
    pub coefficients: Option<smu::ProfileCoefficients>,
    /// Why reads and controls are refused without touching the hardware:
    /// the owner was stopped for a reset or suspend.
    pub error: Option<smu::Error>,
    /// Metrics reads that reached the SMU owner since it started.
    pub reads: u64,
}

impl Snapshot {
    /// The edge temperature of the last read, if a reader fetched one no
    /// more than `max_age_ns` before `now_ns`.
    pub(crate) fn edge_milli(&self, now_ns: u64, max_age_ns: u64) -> Option<i32> {
        let (at, metrics) = self.metrics?;
        let current = now_ns.checked_sub(at).is_some_and(|age| age <= max_age_ns);
        (self.error.is_none() && current).then_some(metrics.edge_milli)
    }
}

/// What a new owner starts from: its board limits, the control state the
/// SMU owner booted with and PMFW's power limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Seed {
    pub limits: Option<Limits>,
    pub level: ForcedLevel,
    pub profile: smu::PowerProfile,
    pub coefficients: Option<smu::ProfileCoefficients>,
    pub ppt_limit_w: Option<u32>,
}
impl Seed {
    fn snapshot(self) -> Snapshot {
        Snapshot {
            metrics: None,
            limits: self.limits,
            ppt_limit_w: self.ppt_limit_w,
            level: self.level,
            profile: self.profile,
            coefficients: self.coefficients,
            error: None,
            reads: 0,
        }
    }
}

static SNAPSHOT: SharedRegistryLock<Option<Snapshot>> = SharedRegistryLock::new(None);

pub fn snapshot() -> Option<Snapshot> {
    *SNAPSHOT.lock()
}

/// Record what one SMU-lock-serialized metrics read returned. Called under
/// the SMU lock, so records keep firmware acquisition order; a stopped
/// owner's late answer is not recorded.
pub(crate) fn note(metrics: &Result<Metrics, smu::Error>, now_ns: u64) {
    let mut published = SNAPSHOT.lock();
    let Some(snapshot) = published.as_mut().filter(|s| s.error.is_none()) else {
        return;
    };
    snapshot.reads += 1;
    if let Ok(metrics) = metrics {
        snapshot.metrics = Some((now_ns, *metrics));
    }
}
/// `smu_v14_0_set_power_limit`: `smu->current_power_limit = limit` once
/// PMFW accepted it, while OWNER is retained.
pub(crate) fn applied_power_cap(watts: u32) {
    if let Some(snapshot) = SNAPSHOT.lock().as_mut() {
        snapshot.ppt_limit_w = Some(watts);
    }
}

/// Serializes queued level and `pp_dpm_*` writes without holding an
/// IRQ-safe lock.
static LEVEL_CONTROL: SharedMutex<()> = SharedMutex::new(());
/// The accepted level and `pp_dpm_*` writes, applied in acceptance order.
static CONTROLS: crate::amdgpu_dpm_level::ControlQueue<Request> =
    crate::amdgpu_dpm_level::ControlQueue::new();
/// The level the queued level writes leave, for a `pp_dpm_*` store's
/// `manual` check.
static PENDING_LEVEL: crate::amdgpu_dpm_level::PendingLevel =
    crate::amdgpu_dpm_level::PendingLevel::new();

/// One accepted control write, fenced to the owner generation that
/// accepted it.
enum Request {
    Level {
        level: ForcedLevel,
        generation: u64,
        _ticket: crate::amdgpu_dpm_level::LevelTicket,
    },
    Dpm {
        clock: crate::amdgpu_pp_dpm::Clock,
        mask: u32,
        generation: u64,
    },
    BootKnobs {
        knobs: Vec<crate::amdgpu_dpm_level::BootKnob<'static>>,
        generation: u64,
    },
    /// A `power1_cap` write, in watts. Not fenced to a generation: the
    /// limit is the board's, whichever owner takes it.
    PowerCap { watts: u32 },
}

/// Linux performance-level spellings this owner implements
/// (`amdgpu_dpm_level::soft_limit_level`); the other Linux levels are
/// `EOPNOTSUPP` here.
pub fn parse_level(text: &str) -> Result<ForcedLevel, FsError> {
    crate::amdgpu_dpm_level::soft_limit_level(ForcedLevel::parse(text)?)
}
fn applied_level(snapshot: Option<Snapshot>) -> ForcedLevel {
    snapshot.map_or(ForcedLevel::Auto, |s| s.level)
}
fn level_name(snapshot: Option<Snapshot>) -> &'static str {
    applied_level(snapshot).name()
}
/// Last successfully applied level; no mailbox exchange on a read.
pub fn level() -> &'static str {
    level_name(snapshot())
}
fn controls_live(snapshot: Option<Snapshot>) -> bool {
    snapshot.is_some_and(|s| s.error.is_none())
}
/// Caller holds OWNER, excluding stop/restart and stale read publication.
pub(crate) fn level_owner_current(generation: u64) -> bool {
    GENERATION.load(Ordering::Acquire) == generation && controls_live(snapshot())
}
/// Publish only after PMFW accepted every clock's bounds, while OWNER is
/// retained.
pub(crate) fn publish_level(level: ForcedLevel) {
    if let Some(snapshot) = SNAPSHOT.lock().as_mut() {
        snapshot.level = level;
    }
}
/// Accept a write and spawn the task that applies the oldest one.
fn submit(request: Request) {
    CONTROLS.push(request);
    // DRIVER_2 (graphics): SMU level applies on this GPU, scalar
    // snapshot updates, no escaping alloc. The thermal-alert spawn
    // above stays unscoped: it can order protection shutdown.
    narf_scheduler::spawn_in_domain(
        CONTROLS.run_next(&LEVEL_CONTROL, apply),
        narf_lib::id::DomainId::DRIVER_2,
    );
}
/// Apply one accepted write; caller holds [`LEVEL_CONTROL`].
async fn apply(request: Request) {
    use core::fmt::Write as _;
    match request {
        Request::Level {
            level, generation, ..
        } => {
            let result =
                crate::amdgpu_navi48_platform::set_performance_level_current(level, generation)
                    .await;
            if let Err(error) = result {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: rdna4 performance level {} failed: {error:?}",
                    level.name()
                );
            }
        }
        Request::Dpm {
            clock,
            mask,
            generation,
        } => {
            if let Err(error) = apply_dpm(clock, mask, generation).await {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: rdna4 {} levels {mask:#x} failed: {error:?}",
                    clock.name()
                );
            }
        }
        Request::BootKnobs { knobs, generation } => apply_boot_knobs(&knobs, generation).await,
        Request::PowerCap { watts } => {
            if let Err(e) = crate::amdgpu_navi48_platform::set_power_cap(watts).await {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi48 power1_cap {watts} W refused: {e:?}"
                );
            }
        }
    }
}
/// The `pp_dpm_*` write: `smu_force_smuclk_levels`' `manual` check, then
/// `smu_v14_0_2_force_clk_levels` over the live `GetDpmFreqByIndex` walk.
async fn apply_dpm(
    clock: crate::amdgpu_pp_dpm::Clock,
    mask: u32,
    generation: u64,
) -> Result<(), crate::amdgpu_navi48_boot::Error> {
    // LEVEL_CONTROL orders this after every earlier level write, so the
    // published level is the one PMFW runs at.
    if applied_level(snapshot()) != ForcedLevel::Manual {
        return Err(crate::amdgpu_navi48_boot::Error::Invalid);
    }
    let (levels, fine_grained) = crate::amdgpu_navi48_platform::dpm_levels(clock.ppclk())
        .await
        .map_err(crate::amdgpu_navi48_boot::Error::Smu)?;
    let range = crate::amdgpu_pp_dpm::resolve_mask(&levels, mask, fine_grained)
        .map_err(|_| crate::amdgpu_navi48_boot::Error::Invalid)?;
    crate::amdgpu_navi48_platform::set_soft_range_current(
        clock.ppclk(),
        range.min_mhz,
        range.max_mhz,
        generation,
    )
    .await
}
/// Validate synchronously, then apply on the executor after every write
/// accepted before it, in order ([`crate::amdgpu_dpm_level::ControlQueue`]):
/// no write is folded into a later one (`manual` keeps what it finds).
/// Reset/PM owner changes refuse old queued requests before any clock
/// write. Readback changes only after the retained SMU owner accepted every
/// clock's new bounds.
pub fn request_level(text: &str) -> Result<(), FsError> {
    queue_level(parse_level(text)?)
}
fn queue_level(level: ForcedLevel) -> Result<(), FsError> {
    let generation = GENERATION.load(Ordering::Acquire);
    if !controls_live(snapshot()) {
        return Err(FsError::NoDevice);
    }
    let ticket = PENDING_LEVEL.push(applied_level(snapshot()), level)?;
    submit(Request::Level {
        level,
        generation,
        _ticket: ticket,
    });
    Ok(())
}

/// Queue a `pp_dpm_*` write: Linux's level mask (`amdgpu_read_mask`,
/// [`crate::amdgpu_pp_dpm::parse_mask`]) through
/// `smu_v14_0_2_force_clk_levels` (smu14/smu_v14_0_2_ppt.c:1305). As in
/// Linux (`smu_force_smuclk_levels`,
/// drivers/gpu/drm/amd/pm/swsmu/amdgpu_smu.c:2608) it needs the `manual`
/// level: `EINVAL` unless the queued level writes leave `manual`, and
/// refused again on the executor if the applied level is not `manual` then
/// (a queued `manual` PMFW rejected). The clock name and mask are
/// validated now, so a malformed write fails the write itself; the mask is
/// resolved on the executor against the live `GetDpmFreqByIndex` walk
/// ([`crate::amdgpu_pp_dpm::resolve_mask`]: lowest to highest selected
/// level, a fine-grained clock clamped to two levels) — a level past the
/// table is refused there with a console line, where Linux fails the
/// write — and the soft range applies after every earlier control write,
/// fenced to the owner that admitted it. It holds until the next level
/// write.
pub fn request_dpm_level(name: &str, text: &str) -> Result<(), FsError> {
    use crate::amdgpu_pp_dpm::Clock;
    let clock = Clock::parse(name).ok_or(FsError::InvalidData)?;
    let mask = crate::amdgpu_pp_dpm::parse_mask(text.as_bytes())?;
    let generation = GENERATION.load(Ordering::Acquire);
    if !controls_live(snapshot()) {
        return Err(FsError::NoDevice);
    }
    if PENDING_LEVEL.level(applied_level(snapshot())) != ForcedLevel::Manual {
        return Err(FsError::InvalidData);
    }
    submit(Request::Dpm {
        clock,
        mask,
        generation,
    });
    Ok(())
}

/// The `amdgpu.pp_dpm_*` boot knobs, queued right after the boot level
/// (see `amdgpu_dpm_level`): decided against the level the boot left and
/// the live `GetDpmFreqByIndex` walks (`plan_knobs`), then applied through
/// the level and `pp_dpm_*` write paths. A refused or failed knob is one
/// console line naming its option.
async fn apply_boot_knobs(knobs: &[crate::amdgpu_dpm_level::BootKnob<'static>], generation: u64) {
    use crate::amdgpu_dpm_level::{plan_knobs, warn_knob, KnobRefusal, KnobStep};
    let mut tables = Vec::with_capacity(knobs.len());
    for knob in knobs {
        let table = crate::amdgpu_navi48_platform::dpm_levels(knob.clock.ppclk()).await;
        tables.push(table.ok().map(|(levels, fine)| (levels.len(), fine)));
    }
    let plan = plan_knobs(
        applied_level(snapshot()),
        crate::amdgpu_dpm_level::SMU13_14_LEVEL_CLOCKS,
        knobs,
        &tables,
    );
    for (index, refusal) in plan.ignored {
        warn_knob("navi48", &knobs[index], refusal);
    }
    let mut manual = true;
    for step in plan.steps {
        match step {
            KnobStep::Manual => {
                manual = crate::amdgpu_navi48_platform::set_performance_level_current(
                    ForcedLevel::Manual,
                    generation,
                )
                .await
                .is_ok();
            }
            KnobStep::Write { knob, mask } => {
                let clock = knobs[knob].clock;
                if !manual || apply_dpm(clock, mask, generation).await.is_err() {
                    warn_knob("navi48", &knobs[knob], KnobRefusal::Failed);
                }
            }
        }
    }
}

/// Linux amdgpu hwmon attribute names, filtered as `hwmon_attributes_visible`
/// does for a fan-equipped (or fanless) SMU14.0.2 dGPU (no RPM setters).
pub(crate) fn attributes(fan: bool) -> Vec<&'static str> {
    let mut names = crate::amdgpu_hwmon::attributes(fan, false);
    names.extend_from_slice(&["power1_cap_min", "power1_cap_max"]);
    names
}

/// A `power1_cap` write in microwatts, as amdgpu_hwmon_set_power_cap: the
/// watt value must lie in the board's non-overdrive range (smu_set_ppt_limit
/// -EINVAL otherwise; 0 there means the default only for the default limit
/// type, which hwmon does not use).
pub(crate) fn power_cap_request(limits: Option<Limits>, bytes: &[u8]) -> Result<u32, FsError> {
    let microwatts = crate::amdgpu_hwmon::parse_u32(bytes).ok_or(FsError::InvalidData)?;
    let watts = microwatts / 1_000_000;
    let limits = limits.ok_or(FsError::NoDevice)?;
    if watts < limits.ppt_min_w || watts > limits.ppt_max_w || watts == 0 {
        return Err(FsError::InvalidData);
    }
    Ok(watts)
}
fn store(name: &'static str, bytes: &[u8]) -> Result<(), FsError> {
    if name != "power1_cap" {
        return Err(FsError::OperationNotPermitted);
    }
    let watts = power_cap_request(snapshot().and_then(|s| s.limits), bytes)?;
    // sysfs stores run in a syscall; the SMU exchange needs the async
    // platform owner, so apply on the executor. power1_cap reads the
    // accepted limit (`smu->current_power_limit`) once PMFW took it. In
    // the queue of the other controls: the last of two writes wins, as
    // with Linux's `adev->pm.mutex`, whichever CPU runs which task.
    submit(Request::PowerCap { watts });
    Ok(())
}

/// Where a metrics read is answered: the retained SMU owner in production.
pub(crate) trait Source {
    async fn metrics(&mut self) -> Result<Metrics, smu::Error>;
}

/// Linux `amdgpu_pm_get_access_if_active`: a suspended or resetting device
/// answers with its error and is not woken or waited for.
fn gate(state: Option<&Snapshot>) -> Result<(), smu::Error> {
    match state {
        None => Err(smu::Error::Busy),
        Some(state) => state.error.map_or(Ok(()), Err),
    }
}

/// One metrics read for a sysfs reader.
pub(crate) async fn read_metrics() -> Result<Metrics, smu::Error> {
    gate(snapshot().as_ref())?;
    crate::amdgpu_navi48_platform::read_metrics_with(|metrics| metrics).await
}

struct Owner;
impl Source for Owner {
    async fn metrics(&mut self) -> Result<Metrics, smu::Error> {
        read_metrics().await
    }
}

/// Whether a hwmon attribute is a metrics-table field: every measurement
/// is, on SMU14 (`smu_v14_0_2_read_sensor`, `smu_v14_0_2_get_fan_speed_pwm`
/// and `_rpm`). Labels and board limits need no hardware, and `power1_cap`
/// is `smu->current_power_limit` (`smu_get_power_limit` asks PMFW only for
/// the MP1 versions it lists; 14.0.x is not one).
pub(crate) fn measured(name: &str) -> bool {
    matches!(
        name,
        "temp1_input"
            | "temp2_input"
            | "temp3_input"
            | "pwm1"
            | "fan1_input"
            | "fan1_target"
            | "in0_input"
            | "in1_input"
            | "power1_average"
            | "power1_input"
            | "freq1_input"
            | "freq2_input"
    )
}

fn reading(state: Option<&Snapshot>, m: Option<Metrics>) -> crate::amdgpu_hwmon::Reading {
    let l = state.and_then(|s| s.limits);
    crate::amdgpu_hwmon::Reading {
        temp: [
            m.map(|m| m.edge_milli),
            m.map(|m| m.hotspot_milli),
            m.map(|m| m.mem_milli),
        ],
        crit: [
            l.map(|l| l.edge_crit_milli),
            l.map(|l| l.hotspot_crit_milli),
            l.map(|l| l.mem_crit_milli),
        ],
        crit_hyst: [l.map(|_| CRIT_HYST_MILLI); 3],
        emergency: [
            l.map(|l| l.edge_emergency_milli),
            l.map(|l| l.hotspot_emergency_milli),
            l.map(|l| l.mem_emergency_milli),
        ],
        pwm: m.map(|m| m.fan_pwm),
        fan_rpm: m.map(|m| m.fan_rpm),
        fan_max_rpm: l.and_then(|l| l.fan_max_rpm),
        vddgfx_mv: m.map(|m| m.vddgfx_mv),
        vddsoc_mv: m.and_then(|m| m.vddsoc_mv),
        power_average_w: m.map(|m| m.socket_power_w.into()),
        power_input_w: m.and_then(|m| crate::amdgpu_info_stats::latest_power_w(m.socket_power_w)),
        power_cap_w: state
            .and_then(|s| s.ppt_limit_w)
            .or(l.map(|l| l.ppt_default_w.into())),
        power_cap_default_w: l.map(|l| l.ppt_default_w.into()),
        power_cap_min_w: l.map(|l| l.ppt_min_w),
        power_cap_max_w: l.map(|l| l.ppt_max_w),
        // sclk is METRICS_AVERAGE_GFXCLK, mclk METRICS_CURR_UCLK.
        sclk_mhz: m.map(|m| m.gfx_mhz.into()),
        mclk_mhz: m.map(|m| m.uclk_mhz),
    }
}

/// One attribute's sysfs text. Labels, board limits and `power1_cap` come
/// from `state` alone; a measurement is one `source` read of the metrics
/// table, and its failure is the read's error (Linux returns the getter's
/// errno).
pub(crate) async fn show(
    source: &mut impl Source,
    state: Option<&Snapshot>,
    name: &str,
) -> Result<String, FsError> {
    let metrics = if measured(name) {
        Some(
            source
                .metrics()
                .await
                .map_err(crate::amdgpu_info_stats::smu14_error)?,
        )
    } else {
        None
    };
    Ok(crate::amdgpu_hwmon::show(&reading(state, metrics), name))
}

/// Linux `pp_dpm_*` show for one clock domain: the level list from
/// PMFW (`GetDpmFreqByIndex`) plus the running level from the same
/// read's metrics table. GFXCLK uses the metrics average — SMU14
/// decodes no instantaneous GFXCLK `CurrClock` — while UCLK, FCLK and
/// SOCCLK use their instantaneous `CurrClock` entries.
pub(crate) async fn pp_dpm(clock: crate::amdgpu_pp_dpm::Clock) -> Result<String, FsError> {
    use crate::amdgpu_pp_dpm::Clock;
    let (levels, _) = crate::amdgpu_navi48_platform::dpm_levels(clock.ppclk())
        .await
        .map_err(crate::amdgpu_info_stats::smu14_error)?;
    let m = read_metrics()
        .await
        .map_err(crate::amdgpu_info_stats::smu14_error)?;
    let current = match clock {
        Clock::Sclk => u32::from(m.gfx_mhz),
        Clock::Mclk => m.uclk_mhz,
        Clock::Fclk => m.fclk_current_mhz,
        Clock::Socclk => m.socclk_mhz,
        Clock::Vclk => m.vclk_current_mhz,
        Clock::Dclk => m.dclk_current_mhz,
    };
    Ok(crate::amdgpu_pp_dpm::format_levels(&levels, Some(current)))
}

/// Publish `/sys/class/hwmon/hwmon<N>` (first free N) named `amdgpu`.
/// Returns the class index, for the device-directory node of the same
/// device.
pub(crate) fn publish(limits: Option<Limits>) -> Option<u32> {
    let index = crate::amdgpu_hwmon::publish_writable(
        attributes(limits.is_some_and(|l| l.fan_max_rpm.is_some())),
        |name| narf_filesystem::wait_sync(show(&mut Owner, snapshot().as_ref(), name)),
        &["power1_cap"],
        store,
    );
    if let Some(index) = index {
        DEVICE_NODE.class_node(index, publish_device);
    }
    index
}

/// The class node's index and the PCI device directory, for the
/// device-directory node of the same device.
static DEVICE_NODE: crate::amdgpu_hwmon::DeviceNode = crate::amdgpu_hwmon::DeviceNode::new();

/// Publish this card's hwmon node under its PCI device directory
/// (`.../device/hwmon/hwmon<N>`), the Linux path, with the same attributes
/// as the class node, once both exist, in whichever order they arrive
/// ([`crate::amdgpu_hwmon::DeviceNode`]).
pub(crate) fn publish_device_hwmon(
    dev_kobj: &narf_lib::tcb_arena::TcbArc<narf_filesystem::sysfs::Kobject>,
) {
    DEVICE_NODE.device_dir(dev_kobj, publish_device);
}
fn publish_device(
    dev_kobj: &narf_lib::tcb_arena::TcbArc<narf_filesystem::sysfs::Kobject>,
    index: u32,
) {
    let limits = snapshot().and_then(|s| s.limits);
    crate::amdgpu_hwmon::publish_under_device(
        dev_kobj,
        index,
        attributes(limits.is_some_and(|l| l.fan_max_rpm.is_some())),
        |name| narf_filesystem::wait_sync(show(&mut Owner, snapshot().as_ref(), name)),
        &["power1_cap"],
        store,
    )
}

/// Seed the owner's state and publish hwmon. Call once, after the retained
/// boot succeeded. Nothing is spawned: sensors are read when asked for.
pub(crate) fn start(seed: Seed) {
    {
        let mut published = SNAPSHOT.lock();
        if published.is_some() {
            return;
        }
        *published = Some(seed.snapshot());
    }
    publish(seed.limits);
    // `amdgpu.performance_level=` (default `high` on this dGPU), through
    // the sysfs write path so a read reports it once PMFW accepted it.
    let level = crate::amdgpu_dpm_level::boot_soft_limit_level_from_args("navi48");
    if level != ForcedLevel::Auto {
        let _ = queue_level(level);
    }
    // `amdgpu.pp_dpm_*=`, after the boot level; once per boot (`restart`
    // re-applies the user's level only).
    let knobs = crate::amdgpu_dpm_level::boot_knobs_from_args("navi48");
    if !knobs.is_empty() {
        submit(Request::BootKnobs {
            knobs,
            generation: GENERATION.load(Ordering::Acquire),
        });
    }
}

/// Refuse reads and controls before reset or suspend (Linux -EBUSY from
/// `amdgpu_pm_dev_state_check`), and fence a thermal confirmation already
/// waiting on the old owner. Recovery creates exactly one successor.
pub(crate) fn stop() {
    GENERATION.fetch_add(1, Ordering::AcqRel);
    ALERTS.cancel();
    if let Some(snapshot) = SNAPSHOT.lock().as_mut() {
        snapshot.error = Some(smu::Error::Busy);
    }
}
pub(crate) fn restart(seed: Seed) {
    GENERATION.fetch_add(1, Ordering::AcqRel);
    ALERTS.cancel();
    // The original boot already published hwmon; do not register a second node.
    // The fresh owner runs at `auto`; re-apply the level the user had, as
    // Linux's `smu_restore_user_profile` does after a reset.
    let previous = SNAPSHOT.lock().replace(seed.snapshot());
    let level = previous.map_or(ForcedLevel::Auto, |s| s.level);
    if level != ForcedLevel::Auto {
        let _ = queue_level(level);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi48_power_tests.rs"]
mod tests;

#[path = "amdgpu_navi48_profile.rs"]
mod profile;
pub(crate) use profile::{applied as applied_profile, ProfileRequest};
pub use profile::{profiles, request_profile};
