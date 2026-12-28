// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi31-class runtime power state: the board limits and the Linux amdgpu
//! hwmon ABI (amdgpu_pm.c `hwmon_attributes`), serviced by the retained
//! SMU13 owner (`amdgpu_smu_navi31`). Fan control stays automatic:
//! smu_v13_0_0_ppt.c provides no fan-mode or PWM setters, so
//! `pwm1`/`pwm1_enable` are read-only as in Linux.
//!
//! Sensors are read on demand, as in Linux and as the Navi22 and Navi48
//! owners do: a hwmon read asks the SMU owner for the metrics table through
//! `smu_cmn_get_metrics_table`'s cache, and nothing refreshes or diffs
//! samples on a timer. `power1_cap` is writable and reads
//! `smu->current_power_limit`, not PMFW. `seed` publishes the empty node
//! for the Navi32/33 identity skeleton (and a Navi31 boot that failed
//! before its SMU stage): limits unknown, measurements empty, nothing
//! faked. A live Navi31 boot calls `start` from its SMU stage instead,
//! with the board limits and PMFW's current PPT limit, and the same node
//! gains measurements and the writable cap. `thermal_alert` is the
//! interrupt side: after Linux's 50 ms SW CTF delay it re-reads the
//! hotspot through the SMU owner and only powers off if the reading
//! still confirms the crossing (or cannot be read, Linux's fail-safe);
//! `hw_ctf_alert` is a fault that already happened.
use crate::amdgpu_dpm_level::ForcedLevel;
use crate::amdgpu_smu_navi31 as smu;
use crate::amdgpu_smu_navi31_telemetry::{Limits, Metrics, CRIT_HYST_MILLI};
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_filesystem::FsError;
use narf_lib::{mutex::SharedMutex, sync::SharedRegistryLock};
static GENERATION: AtomicU64 = AtomicU64::new(0);

#[path = "amdgpu_navi31_thermal.rs"]
pub mod thermal;

/// Linux's delayed SW CTF confirmation and the `ms_until_forced` of the
/// hardware-protection power-off. Power-off never runs from an IH or SMU
/// call frame.
pub const SWCTF_DELAY_MS: u64 = 50;
pub const FORCED_POWEROFF_MS: u64 = 10_000;
static HOT_NOTIFIED: AtomicBool = AtomicBool::new(false);
static HW_CTF_NOTIFIED: AtomicBool = AtomicBool::new(false);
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
/// Whether a re-read hotspot confirms a software CTF, as Linux
/// `smu_swctf_delayed_work_handler`: at or above the limit, or
/// unreadable / out of range (fail-safe). A plausible reading below
/// the limit refutes the IRQ — a stale or spurious crossing must not
/// power the machine off on the interrupt alone.
pub(crate) fn swctf_confirmed(limit_c: u16, hotspot_milli: Option<i32>) -> bool {
    match hotspot_milli {
        Some(milli) if (0..=150_000).contains(&milli) => milli / 1000 >= i32::from(limit_c),
        _ => true,
    }
}

/// The retained thermal IRQ controller captured a high-threshold event.
/// One task per owner waits 50 ms, re-reads the hotspot through the
/// SMU owner, and orders the protection shutdown only if the reading
/// confirms the crossing (or cannot be read).
pub fn thermal_alert(limit: u16) {
    if limit == 0 {
        return;
    }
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
        // Re-read, do not trust the IRQ alone.
        let hotspot = read_metrics().await.ok().map(|m| m.hotspot_milli);
        if !swctf_confirmed(limit, hotspot) {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi31 source=sw-ctf-irq refuted by re-read hotspot {hotspot:?} mC below limit {limit} C; not powering off"
            );
            return;
        }
        if !HOT_NOTIFIED.swap(true, Ordering::AcqRel) {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "amdgpu: navi31 source=sw-ctf-irq confirmed by re-read hotspot {hotspot:?} mC at/above limit {limit} C (or unreadable)"
            );
            narf_power::orderly::hw_protection_shutdown(
                "RX 7000 GPU software critical temperature",
                FORCED_POWEROFF_MS,
            );
        }
    });
}
/// The retained thermal IRQ controller captured a GPIO19 hardware CTF: the
/// fault already happened, so the shutdown is ordered at once — still off
/// the IH frame, via the executor — and only once per owner generation.
pub fn hw_ctf_alert() {
    let generation = GENERATION.load(Ordering::Acquire);
    if HW_CTF_NOTIFIED.swap(true, Ordering::AcqRel) {
        return;
    }
    narf_scheduler::spawn(async move {
        if GENERATION.load(Ordering::Acquire) != generation {
            return;
        }
        narf_power::orderly::hw_protection_shutdown(
            "RX 7000 GPU hardware critical temperature",
            FORCED_POWEROFF_MS,
        );
    });
}

/// Why sensor reads are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshError {
    Rejected(u32),
    DeviceGone,
}

/// What sensor reads are answered from besides the hardware, for hwmon and
/// diagnostics.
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
    /// Set when the owner was stopped for a reset.
    pub error: Option<RefreshError>,
}

static SNAPSHOT: SharedRegistryLock<Option<Snapshot>> = SharedRegistryLock::new(None);

pub fn snapshot() -> Option<Snapshot> {
    *SNAPSHOT.lock()
}

/// Linux amdgpu hwmon attribute names, filtered as `hwmon_attributes_visible`
/// does for a fan-equipped (or fanless) SMU 13.0.0 dGPU (no RPM setters).
pub fn attributes(fan: bool) -> Vec<&'static str> {
    let mut names = crate::amdgpu_hwmon::attributes(fan, false);
    names.extend_from_slice(&["power1_cap_min", "power1_cap_max"]);
    names
}

/// A `power1_cap` write in microwatts, as amdgpu_hwmon_set_power_cap: the
/// watt value must lie in the board's non-overdrive range (smu_set_ppt_limit
/// -EINVAL otherwise; 0 there means the default only for the default limit
/// type, which hwmon does not use).
pub fn power_cap_request(limits: Option<Limits>, bytes: &[u8]) -> Result<u32, FsError> {
    let microwatts = crate::amdgpu_hwmon::parse_u32(bytes).ok_or(FsError::InvalidData)?;
    let watts = microwatts / 1_000_000;
    let limits = limits.ok_or(FsError::NoDevice)?;
    if watts < limits.ppt_min_w || watts > limits.ppt_max_w || watts == 0 {
        return Err(FsError::InvalidData);
    }
    Ok(watts)
}

fn reading(snapshot: Option<&Snapshot>, m: Option<Metrics>) -> crate::amdgpu_hwmon::Reading {
    let l = snapshot.and_then(|s| s.limits);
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
        power_cap_w: snapshot.and_then(|s| s.ppt_limit_w),
        power_cap_default_w: l.map(|l| l.ppt_default_w.into()),
        power_cap_min_w: l.map(|l| l.ppt_min_w),
        power_cap_max_w: l.map(|l| l.ppt_max_w),
        // sclk is METRICS_AVERAGE_GFXCLK, mclk METRICS_CURR_UCLK.
        sclk_mhz: m.map(|m| m.gfx_mhz.into()),
        mclk_mhz: m.map(|m| m.uclk_mhz),
    }
}

/// One attribute's sysfs text from the board limits and, for a measurement,
/// the metrics table read for this attribute (`smu_v13_0_0_read_sensor`).
/// Values without their source read empty (an error to lm-sensors), never
/// as a fake zero.
pub fn show(snapshot: Option<&Snapshot>, metrics: Option<Metrics>, name: &str) -> String {
    crate::amdgpu_hwmon::show(&reading(snapshot, metrics), name)
}

/// SMU13 owner error to sysfs errno, as `smu14_error` does for SMU14.
pub(crate) fn smu_error(error: smu::Error) -> FsError {
    use smu::Error;
    match error {
        Error::Revoked | Error::DeviceGone => FsError::NoDevice,
        // Linux -EBUSY: the owner is stopped, resetting or mid-command.
        Error::Busy | Error::TelemetryPending => FsError::Busy,
        _ => FsError::InvalidData,
    }
}

/// Linux `amdgpu_pm_get_access_if_active`: a stopped or skeleton device
/// answers with its error and is not woken or waited for.
fn gate(state: Option<&Snapshot>) -> Result<(), smu::Error> {
    match state {
        None => Err(smu::Error::Busy),
        Some(state) => state.error.map_or(Ok(()), |_| Err(smu::Error::DeviceGone)),
    }
}

/// One metrics read for a sysfs reader, through the retained SMU13
/// owner and its 1 ms cache. The sample is recorded for readers that
/// answer from the snapshot (busy percent) without a second transfer.
pub(crate) async fn read_metrics() -> Result<Metrics, smu::Error> {
    gate(snapshot().as_ref())?;
    let mut owner = smu::lock().await;
    let smu = owner.as_mut().ok_or(smu::Error::Busy)?;
    let metrics = smu.read_metrics().await;
    if let Ok(metrics) = metrics {
        if let Some(snapshot) = SNAPSHOT.lock().as_mut().filter(|s| s.error.is_none()) {
            snapshot.metrics = Some((narf_time::monotonic_ns(), metrics));
        }
    }
    metrics
}

/// Whether a hwmon attribute is a metrics-table field
/// (`smu_v13_0_0_read_sensor` and the fan getters). Labels and board
/// limits need no hardware, and `power1_cap` is
/// `smu->current_power_limit`.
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

/// One attribute's sysfs text for a live reader: labels, board limits
/// and `power1_cap` from the snapshot alone; a measurement is one
/// metrics read, and its failure is the read's error (Linux returns
/// the getter's errno). A skeleton/empty node has no owner, so
/// measurements answer -EBUSY rather than a fake zero.
async fn show_live(name: &str) -> Result<String, FsError> {
    let metrics = if measured(name) {
        Some(read_metrics().await.map_err(smu_error)?)
    } else {
        None
    };
    Ok(show(snapshot().as_ref(), metrics, name))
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
    /// A `power1_cap` write, in watts.
    PowerCap { watts: u32, generation: u64 },
}

/// Linux performance-level spellings this owner implements
/// (`amdgpu_dpm_level::soft_limit_level`); the other Linux levels are
/// `EOPNOTSUPP` here.
pub fn parse_level(text: &str) -> Result<ForcedLevel, FsError> {
    crate::amdgpu_dpm_level::soft_limit_level(ForcedLevel::parse(text)?)
}
fn applied_level() -> ForcedLevel {
    snapshot().map_or(ForcedLevel::Auto, |s| s.level)
}
/// Last successfully applied level; no mailbox exchange on a read.
pub fn level() -> &'static str {
    applied_level().name()
}
fn controls_live(snapshot: Option<Snapshot>) -> bool {
    snapshot.is_some_and(|s| s.error.is_none() && s.limits.is_some())
}
/// Accept a write and spawn the task that applies the oldest one.
fn submit(request: Request) {
    CONTROLS.push(request);
    // DRIVER_2 (graphics): as navi22's cap queue — SMU level/cap
    // applies on this GPU, scalar snapshot updates, no escaping alloc.
    // The thermal-alert spawns above stay unscoped: they can order
    // the machine's protection shutdown.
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
            if let Err(error) = apply_level(level, generation).await {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: rdna3 performance level {} failed: {error:?}",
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
                    "amdgpu: rdna3 {} levels {mask:#x} failed: {error:?}",
                    clock.name()
                );
            }
        }
        Request::BootKnobs { knobs, generation } => apply_boot_knobs(&knobs, generation).await,
        Request::PowerCap { watts, generation } => {
            if let Err(e) = apply_power_cap(watts, generation).await {
                let _ = writeln!(
                    narf_console::Writer,
                    "amdgpu: navi31 power1_cap {watts} W refused: {e:?}"
                );
            }
        }
    }
}
/// The `power1_cap` write: `smu_v13_0_set_ppt_limit` through the SMU
/// owner, recorded once PMFW accepted it.
async fn apply_power_cap(watts: u32, generation: u64) -> Result<(), smu::Error> {
    if GENERATION.load(Ordering::Acquire) != generation {
        return Err(smu::Error::Busy);
    }
    let mut owner = smu::lock().await;
    let smu = owner.as_mut().ok_or(smu::Error::Busy)?;
    smu.set_ppt_limit(watts).await?;
    if let Some(snapshot) = SNAPSHOT.lock().as_mut() {
        snapshot.ppt_limit_w = Some(watts);
    }
    Ok(())
}
/// The level write: `smu_v13_0_set_performance_level` through the SMU
/// owner, published only once PMFW accepted every clock's bounds.
async fn apply_level(level: ForcedLevel, generation: u64) -> Result<(), smu::Error> {
    if GENERATION.load(Ordering::Acquire) != generation {
        return Err(smu::Error::Busy);
    }
    let mut owner = smu::lock().await;
    let smu = owner.as_mut().ok_or(smu::Error::Busy)?;
    smu.set_performance_level(level).await?;
    if let Some(snapshot) = SNAPSHOT.lock().as_mut() {
        snapshot.level = level;
    }
    Ok(())
}
/// The `pp_dpm_*` write: `smu_force_smuclk_levels`' `manual` check, then
/// `smu_v13_0_0_force_clk_levels` over the boot-built table.
async fn apply_dpm(
    clock: crate::amdgpu_pp_dpm::Clock,
    mask: u32,
    generation: u64,
) -> Result<(), smu::Error> {
    if GENERATION.load(Ordering::Acquire) != generation {
        return Err(smu::Error::Busy);
    }
    let mut owner = smu::lock().await;
    let smu = owner.as_mut().ok_or(smu::Error::Busy)?;
    if smu.performance_level() != ForcedLevel::Manual {
        return Err(smu::Error::Invalid);
    }
    let table = smu.dpm_levels(clock.ppclk())?;
    let range = mask_range(&table, mask).map_err(|_| smu::Error::Invalid)?;
    smu.set_soft_range(clock.ppclk(), range.min_mhz, range.max_mhz)
        .await
}
/// Validate synchronously, then apply on the executor after every write
/// accepted before it, in order ([`crate::amdgpu_dpm_level::ControlQueue`]):
/// no write is folded into a later one (`manual` keeps what it finds). An
/// owner-generation change refuses old queued requests before any clock
/// write. Readback changes only after PMFW accepted every clock's bounds.
pub fn request_level(text: &str) -> Result<(), FsError> {
    queue_level(parse_level(text)?)
}
fn queue_level(level: ForcedLevel) -> Result<(), FsError> {
    let generation = GENERATION.load(Ordering::Acquire);
    if !controls_live(snapshot()) {
        return Err(FsError::NoDevice);
    }
    let ticket = PENDING_LEVEL.push(applied_level(), level)?;
    submit(Request::Level {
        level,
        generation,
        _ticket: ticket,
    });
    Ok(())
}

/// Queue a `pp_dpm_*` write: Linux's level mask (`amdgpu_read_mask`,
/// [`crate::amdgpu_pp_dpm::parse_mask`]) through
/// `smu_v13_0_0_force_clk_levels` (smu13/smu_v13_0_0_ppt.c:1941). As in
/// Linux (`smu_force_smuclk_levels`,
/// drivers/gpu/drm/amd/pm/swsmu/amdgpu_smu.c:2608) it needs the `manual`
/// level: `EINVAL` unless the queued level writes leave `manual`, and
/// refused again on the executor if the level PMFW runs at then is not
/// `manual` (a queued `manual` it rejected). The clock name and mask are
/// validated now, so a malformed write fails the write itself; the mask is
/// resolved against the boot-built table on the executor (`mask_range`)
/// — a level past the table is refused there with a console line, where
/// Linux fails the write — and the soft range applies after every earlier
/// control write, fenced to the owner that admitted it. It holds until
/// the next level write.
pub fn request_dpm_level(name: &str, text: &str) -> Result<(), FsError> {
    use crate::amdgpu_pp_dpm::Clock;
    let clock = Clock::parse(name).ok_or(FsError::InvalidData)?;
    let mask = crate::amdgpu_pp_dpm::parse_mask(text.as_bytes())?;
    let generation = GENERATION.load(Ordering::Acquire);
    if !controls_live(snapshot()) {
        return Err(FsError::NoDevice);
    }
    if PENDING_LEVEL.level(applied_level()) != ForcedLevel::Manual {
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
/// the boot-built tables (`plan_knobs`), then applied through the level
/// and `pp_dpm_*` write paths. A refused or failed knob is one console
/// line naming its option.
async fn apply_boot_knobs(knobs: &[crate::amdgpu_dpm_level::BootKnob<'static>], generation: u64) {
    use crate::amdgpu_dpm_level::{plan_knobs, warn_knob, KnobRefusal, KnobStep};
    let tables: Vec<Option<(usize, bool)>> = {
        let owner = smu::lock().await;
        knobs
            .iter()
            .map(|knob| {
                let table = owner.as_ref()?.dpm_levels(knob.clock.ppclk()).ok()?;
                Some((table.levels.len(), table.fine_grained))
            })
            .collect()
    };
    let plan = plan_knobs(
        applied_level(),
        crate::amdgpu_dpm_level::SMU13_14_LEVEL_CLOCKS,
        knobs,
        &tables,
    );
    for (index, refusal) in plan.ignored {
        warn_knob("navi31", &knobs[index], refusal);
    }
    let mut manual = true;
    for step in plan.steps {
        match step {
            KnobStep::Manual => {
                manual = apply_level(ForcedLevel::Manual, generation).await.is_ok();
            }
            KnobStep::Write { knob, mask } => {
                let clock = knobs[knob].clock;
                if !manual || apply_dpm(clock, mask, generation).await.is_err() {
                    warn_knob("navi31", &knobs[knob], KnobRefusal::Failed);
                }
            }
        }
    }
}

/// `smu_v13_0_0_force_clk_levels`' soft range for a `pp_dpm_*` mask over
/// one boot-built table: its lowest and highest selected levels, refused
/// past the table's count; a fine-grained table has "only 2 levels", so
/// any level past 0 selects level 1.
fn mask_range(
    table: &smu::DpmTable,
    mask: u32,
) -> Result<crate::amdgpu_pp_dpm::SoftRange, FsError> {
    crate::amdgpu_pp_dpm::resolve_mask(&table.levels, mask, table.fine_grained)
}

/// Linux `pp_dpm_*` show for one clock domain
/// (`smu_v13_0_0_emit_clk_levels` through `smu_cmn_print_dpm_clk_levels`):
/// the boot-built DPM table, GFXCLK's top level capped at GameClockAc,
/// plus the running clock from the metrics table. GFXCLK uses the metrics
/// average; UCLK, FCLK and SOCCLK use their instantaneous `CurrClock`
/// entries.
pub(crate) async fn pp_dpm(clock: crate::amdgpu_pp_dpm::Clock) -> Result<String, FsError> {
    use crate::amdgpu_pp_dpm::Clock;
    gate(snapshot().as_ref()).map_err(smu_error)?;
    let table = {
        let owner = smu::lock().await;
        let smu = owner.as_ref().ok_or(FsError::Busy)?;
        smu.dpm_levels(clock.ppclk()).map_err(smu_error)?
    };
    let m = read_metrics().await.map_err(smu_error)?;
    let current = match clock {
        Clock::Sclk => u32::from(m.gfx_mhz),
        Clock::Mclk => m.uclk_mhz,
        Clock::Fclk => m.fclk_current_mhz,
        Clock::Socclk => m.socclk_mhz,
        Clock::Vclk => m.vclk_current_mhz,
        Clock::Dclk => m.dclk_current_mhz,
    };
    Ok(crate::amdgpu_navi22_power::render_pp_dpm(
        &table.levels,
        current,
        table.fine_grained,
    ))
}

/// SMU13.0.0's PMFW feature map in bit order: the `FEA_MAP` entries of
/// Linux `smu_v13_0_0_feature_mask_map` (`smu_v13_0_0_ppt.c`), whose
/// bits are `FEATURE_*_BIT` in `smu13_driver_if_v13_0_0.h` (0..=49;
/// 50 is EDC_PWRBRK, which the map does not name, and 51.. are spare).
/// Navi32 shares this map (Linux routes MP1 13.0.10 to the same PPT
/// functions); Navi33's 13.0.7 map is not grounded here and its
/// skeleton has no SMU owner to read in any case.
const FEATURE_NAMES: [(&str, u8); 50] = [
    ("FW_DATA_READ", 0),
    ("DPM_GFXCLK", 1),
    ("DPM_GFX_POWER_OPTIMIZER", 2),
    ("DPM_UCLK", 3),
    ("DPM_FCLK", 4),
    ("DPM_SOCCLK", 5),
    ("DPM_MP0CLK", 6),
    ("DPM_LINK", 7),
    ("DPM_DCN", 8),
    ("VMEMP_SCALING", 9),
    ("VDDIO_MEM_SCALING", 10),
    ("DS_GFXCLK", 11),
    ("DS_SOCCLK", 12),
    ("DS_FCLK", 13),
    ("DS_LCLK", 14),
    ("DS_DCFCLK", 15),
    ("DS_UCLK", 16),
    ("GFX_ULV", 17),
    ("FW_DSTATE", 18),
    ("GFXOFF", 19),
    ("BACO", 20),
    ("MM_DPM", 21),
    ("SOC_MPCLK_DS", 22),
    ("BACO_MPCLK_DS", 23),
    ("THROTTLERS", 24),
    ("SMARTSHIFT", 25),
    ("GTHR", 26),
    ("ACDC", 27),
    ("VR0HOT", 28),
    ("FW_CTF", 29),
    ("FAN_CONTROL", 30),
    ("GFX_DCS", 31),
    ("GFX_READ_MARGIN", 32),
    ("LED_DISPLAY", 33),
    ("GFXCLK_SPREAD_SPECTRUM", 34),
    ("OUT_OF_BAND_MONITOR", 35),
    ("OPTIMIZED_VMIN", 36),
    ("GFX_IMU", 37),
    ("BOOT_TIME_CAL", 38),
    ("GFX_PCC_DFLL", 39),
    ("SOC_CG", 40),
    ("DF_CSTATE", 41),
    ("GFX_EDC", 42),
    ("BOOT_POWER_OPT", 43),
    ("CLOCK_POWER_DOWN_BYPASS", 44),
    ("DS_VCN", 45),
    ("BACO_CG", 46),
    ("MEM_TEMP_READ", 47),
    ("ATHUB_MMHUB_PG", 48),
    ("SOC_PCC", 49),
];

/// Linux `smu_cmn_get_pp_feature_mask` output for `running`, in the
/// same shape the RDNA2 owner renders (`amdgpu_rdna2_power_controls`).
pub fn format_features(running: u64) -> String {
    use core::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "features high: 0x{:08x} low: 0x{:08x}",
        (running >> 32) as u32,
        running as u32
    );
    out.push_str("No. Feature               Bit : State\n");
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

/// A `pp_features` write may only restate the running mask. Linux
/// enables/disables individual features through
/// `Enable/DisableSmuFeaturesLow/High`; on RDNA3 no feature has a
/// runtime owner yet (deep sleep, GFXOFF, BACO and hub power gating
/// stay off until theirs exist, and the boot mask's protections must
/// never drop), so any change is refused `-EPERM` rather than
/// half-applied -- the same restriction shape the RDNA2 owner uses
/// for bits no policy feature owns, here covering every bit.
pub fn validate_feature_mask(mask: u64, running: u64) -> Result<(), FsError> {
    if mask == running {
        Ok(())
    } else {
        Err(FsError::OperationNotPermitted)
    }
}

async fn running_features() -> Result<u64, FsError> {
    gate(snapshot().as_ref()).map_err(smu_error)?;
    let mut owner = smu::lock().await;
    let smu = owner.as_mut().ok_or(FsError::Busy)?;
    smu.running_features().await.map_err(smu_error)
}

/// `pp_features` show: the live PMFW running mask, read on demand as
/// Linux's getter does. Empty until a live SMU13 owner answers (the
/// Navi32/33 skeleton, or a Navi31 boot that failed before its SMU
/// stage), never a fabricated mask.
pub fn features() -> String {
    match narf_filesystem::wait_sync(running_features()) {
        Ok(running) => format_features(running),
        Err(_) => String::new(),
    }
}

/// `pp_features` store: a hex mask, validated against the live
/// running mask (see [`validate_feature_mask`]).
pub fn request_features(text: &str) -> Result<(), FsError> {
    let mask = crate::amdgpu_rdna2_power_controls::parse_mask(text)?;
    let running = narf_filesystem::wait_sync(running_features())?;
    validate_feature_mask(mask, running)
}

/// Publish `/sys/class/hwmon/hwmon<N>` (first free N) named `amdgpu`,
/// with `power1_cap` writable. Records the class index, for the
/// device-directory node of the same device. The skeleton seed
/// publishes the same node; its cap store refuses for lack of board
/// limits, and measurements answer -EBUSY for lack of an owner.
pub fn publish(limits: Option<Limits>) {
    let index = crate::amdgpu_hwmon::publish_writable(
        attributes(limits.is_some_and(|l| l.fan_max_rpm.is_some())),
        |name| narf_filesystem::wait_sync(show_live(name)),
        &["power1_cap"],
        store,
    );
    if let Some(index) = index {
        DEVICE_NODE.class_node(index, publish_device);
    }
}

/// The class node's index and the PCI device directory, for the
/// device-directory node of the same device.
static DEVICE_NODE: crate::amdgpu_hwmon::DeviceNode = crate::amdgpu_hwmon::DeviceNode::new();

fn store(name: &'static str, bytes: &[u8]) -> Result<(), FsError> {
    if name != "power1_cap" {
        return Err(FsError::OperationNotPermitted);
    }
    let watts = power_cap_request(snapshot().and_then(|s| s.limits), bytes)?;
    let generation = GENERATION.load(Ordering::Acquire);
    // sysfs stores run in a syscall; the SMU exchange needs the async
    // owner lock, so apply on the executor. power1_cap reads the
    // accepted limit (`smu->current_power_limit`) once PMFW took it. In
    // the queue of the other controls: the last of two writes wins, as
    // with Linux's `adev->pm.mutex`, whichever CPU runs which task.
    submit(Request::PowerCap { watts, generation });
    Ok(())
}

/// Publish this card's hwmon node under its PCI device directory
/// (`.../device/hwmon/hwmon<N>`), the Linux path, with the same
/// attributes as the class node, once both exist: the Stage::Late DRM
/// projection usually populates the directory before the platform
/// starts ([`crate::amdgpu_hwmon::DeviceNode`]).
pub fn publish_device_hwmon(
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
        |name| narf_filesystem::wait_sync(show_live(name)),
        &["power1_cap"],
        store,
    );
}

/// What a live owner starts from: its board limits and PMFW's current
/// PPT limit (`smu->current_power_limit` at `smu_late_init`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Seed {
    pub limits: Limits,
    pub ppt_limit_w: u32,
}

/// Start the live owner's state and publish hwmon. Call once, from
/// the ColdBoot SMU stage after the SMU owner is installed. If the
/// empty skeleton node was already seeded (it is not on the Navi31
/// path), the snapshot is upgraded in place and the node is not
/// republished; its fan attributes were chosen without board limits.
pub(crate) fn start(seed: Seed) {
    let publish_node = {
        let mut published = SNAPSHOT.lock();
        let fresh = published.is_none();
        *published = Some(Snapshot {
            metrics: None,
            limits: Some(seed.limits),
            ppt_limit_w: Some(seed.ppt_limit_w),
            level: ForcedLevel::Auto,
            error: None,
        });
        fresh
    };
    if publish_node {
        publish(Some(seed.limits));
    }
    // `amdgpu.performance_level=` (default `high` on this dGPU), through
    // the sysfs write path so a read reports it once PMFW accepted it.
    let level = crate::amdgpu_dpm_level::boot_soft_limit_level_from_args("navi31");
    if level != ForcedLevel::Auto {
        let _ = queue_level(level);
    }
    // `amdgpu.pp_dpm_*=`, after the boot level.
    let knobs = crate::amdgpu_dpm_level::boot_knobs_from_args("navi31");
    if !knobs.is_empty() {
        submit(Request::BootKnobs {
            knobs,
            generation: GENERATION.load(Ordering::Acquire),
        });
    }
}

/// Seed the empty node and publish hwmon: the Navi32/33 identity
/// skeleton, and a Navi31 boot that failed before its SMU stage.
/// Idempotent, and never downgrades a live snapshot. Nothing is
/// spawned: there is no SMU owner to ask.
pub fn seed(limits: Option<Limits>) {
    {
        let mut published = SNAPSHOT.lock();
        if published.is_some() {
            return;
        }
        *published = Some(Snapshot {
            metrics: None,
            limits,
            ppt_limit_w: None,
            level: ForcedLevel::Auto,
            error: None,
        });
    }
    publish(limits);
}

/// Refuse the old owner's readers and pending thermal confirmations before
/// reset. Recovery creates exactly one successor.
pub fn stop() {
    GENERATION.fetch_add(1, Ordering::AcqRel);
    ALERTS.cancel();
    HOT_NOTIFIED.store(false, Ordering::Release);
    HW_CTF_NOTIFIED.store(false, Ordering::Release);
    if let Some(snapshot) = SNAPSHOT.lock().as_mut() {
        snapshot.error = Some(RefreshError::DeviceGone);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi31_power_tests.rs"]
mod tests;
