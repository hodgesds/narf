// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi22 sensors and the Linux amdgpu hwmon ABI (amdgpu_pm.c), on demand.
//!
//! Linux polls nothing here: a hwmon or sysfs read takes the pm lock, asks
//! PMFW for what that one attribute needs and returns, and the metrics table
//! is reused inside `smu_cmn_get_metrics_table`'s 1 ms window. This module
//! does the same through the SMU lock. No task refreshes telemetry
//! and nothing diffs successive samples: an idle system sends PMFW no sensor
//! message, and a read holds the SMU lock for at most the traffic of
//! Linux's getter (see [`sensor_of`]).
//!
//! Throttling is PMFW's to report, through the SMU-to-driver interrupt
//! (`amdgpu_navi22_thermal`, `amdgpu_smu_throttle`); thermal shutdown policy
//! is driven by the THM/CTF interrupts there, as in Linux.
//!
//! Fan control stays automatic (PMFW FAN_CONTROL); NARF exposes none of
//! sienna_cichlid's fan or power-limit setters, so every attribute is
//! read-only. Nothing here changes clocks, limits or protection.
use crate::amdgpu_smu_navi22 as smu;
use crate::amdgpu_smu_navi22_telemetry::{Limits, Metrics, Sensor, Value, CRIT_HYST_MILLI};
use alloc::{string::String, vec::Vec};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;

/// What sensor reads are answered from besides the hardware, for hwmon and
/// diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub limits: Option<Limits>,
    /// `smu->default_power_limit`: the PMFW limit read when the owner
    /// started (`smu_late_init`).
    pub ppt_default_w: Option<u32>,
    /// Why reads are refused without touching the hardware: the owner is
    /// suspended or being recovered (`Busy`, Linux's -EBUSY from
    /// `amdgpu_pm_dev_state_check`) or lost.
    pub error: Option<smu::Error>,
    /// The metrics of the last read a reader asked for and when it was
    /// answered (monotonic ns). Never refreshed on its own.
    pub metrics: Option<(u64, Metrics)>,
    /// Sensor reads that reached the SMU owner since it started.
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

static SNAPSHOT: IrqSafeSpinLock<Option<Snapshot>> = IrqSafeSpinLock::new(None);

pub fn snapshot() -> Option<Snapshot> {
    *SNAPSHOT.lock()
}

/// Record what one SMU-serialized read returned. Called under the SMU
/// lock, so records keep firmware acquisition order; a stopped owner's late
/// answer is not recorded.
pub(crate) fn note(value: &Result<Value, smu::Error>, now_ns: u64) {
    let mut published = SNAPSHOT.lock();
    let Some(snapshot) = published.as_mut().filter(|s| s.error.is_none()) else {
        return;
    };
    snapshot.reads += 1;
    if let Ok(Value::Metrics(metrics)) = value {
        snapshot.metrics = Some((now_ns, *metrics));
    }
}

/// Where a sensor read is answered: the retained SMU owner in production.
pub(crate) trait Source {
    async fn read(&mut self, sensor: Sensor) -> Result<Value, smu::Error>;
}

/// Linux `amdgpu_pm_get_access_if_active`: a suspended, resetting or lost
/// device answers with its error and is not woken or waited for.
fn gate(state: Option<&Snapshot>) -> Result<(), smu::Error> {
    match state {
        None => Err(smu::Error::Busy),
        Some(state) => state.error.map_or(Ok(()), Err),
    }
}

/// One sensor read for a sysfs reader.
pub(crate) async fn read(sensor: Sensor) -> Result<Value, smu::Error> {
    gate(snapshot().as_ref())?;
    crate::amdgpu_navi22_platform::read_sensor(sensor).await
}

struct Owner;
impl Source for Owner {
    async fn read(&mut self, sensor: Sensor) -> Result<Value, smu::Error> {
        read(sensor).await
    }
}

/// Linux amdgpu hwmon attribute names for an SMU11 dGPU: SMU11 has RPM
/// setters, so `fan1_target`/`fan1_enable` are visible with a fan.
pub(crate) fn attributes(fan: bool) -> Vec<&'static str> {
    crate::amdgpu_hwmon::attributes(fan, true)
}

/// What a hwmon attribute reads from the SMU owner; None for the labels and
/// board limits that need no hardware. Each is Linux's getter for it:
/// temperatures, `fan1_input`/`fan1_target`, `power1_average`, `in1_input`
/// and the clocks are `sienna_cichlid_read_sensor` /
/// `sienna_cichlid_get_fan_speed_rpm` metrics fields; `pwm1` is
/// `smu_v11_0_get_fan_speed_pwm`; `in0_input` is `smu_v11_0_get_gfx_vdd`;
/// `power1_cap` is `smu_get_power_limit(SMU_PPT_LIMIT_CURRENT)`.
pub(crate) fn sensor_of(name: &str) -> Option<Sensor> {
    match name {
        "temp1_input" | "temp2_input" | "temp3_input" | "fan1_input" | "fan1_target"
        | "in1_input" | "power1_average" | "power1_input" | "freq1_input" | "freq2_input" => {
            Some(Sensor::Metrics)
        }
        "pwm1" => Some(Sensor::FanPwm),
        "in0_input" => Some(Sensor::Vddgfx),
        "power1_cap" => Some(Sensor::PowerLimit),
        _ => None,
    }
}

fn reading(state: Option<&Snapshot>, value: Option<Value>) -> crate::amdgpu_hwmon::Reading {
    let l = state.and_then(|s| s.limits);
    let mut r = crate::amdgpu_hwmon::Reading {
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
        fan_max_rpm: l.and_then(|l| l.fan_max_rpm),
        power_cap_default_w: state
            .and_then(|s| s.ppt_default_w)
            .or(l.map(|l| l.ppt_table_w.into())),
        // power1_cap_{min,max} are not listed for SMU11: the cap is
        // read-only here.
        ..Default::default()
    };
    match value {
        Some(Value::Metrics(m)) => {
            r.temp = [Some(m.edge_milli), Some(m.hotspot_milli), Some(m.mem_milli)];
            r.fan_rpm = Some(m.fan_rpm);
            r.vddsoc_mv = m.vddsoc_mv;
            r.power_average_w = Some(m.socket_power_w.into());
            r.power_input_w = crate::amdgpu_info_stats::latest_power_w(m.socket_power_w);
            // sclk is METRICS_AVERAGE_GFXCLK, mclk METRICS_CURR_UCLK.
            r.sclk_mhz = Some(m.gfx_mhz.into());
            r.mclk_mhz = Some(m.uclk_mhz);
        }
        Some(Value::FanPwm(pwm)) => r.pwm = pwm,
        Some(Value::Vddgfx(mv)) => r.vddgfx_mv = Some(mv),
        Some(Value::PowerLimit(watts)) => r.power_cap_w = Some(watts),
        None => {}
    }
    r
}

/// One attribute's text. Labels and board limits come from `state` alone; a
/// measurement is one `source` read of what [`sensor_of`] names, and its
/// failure is the read's error (Linux returns the getter's errno).
pub(crate) async fn show(
    source: &mut impl Source,
    state: Option<&Snapshot>,
    name: &str,
) -> Result<String, FsError> {
    let value = match sensor_of(name) {
        Some(sensor) => Some(
            source
                .read(sensor)
                .await
                .map_err(crate::amdgpu_info_stats::smu_error)?,
        ),
        None => None,
    };
    Ok(crate::amdgpu_hwmon::show(&reading(state, value), name))
}

static PUBLISHED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The state a new owner starts from: no reading, no reads, nothing
/// refused. Spawns nothing and asks PMFW nothing.
fn seed(limits: Option<Limits>, ppt_default_w: Option<u32>) {
    let mut published = SNAPSHOT.lock();
    *published = Some(Snapshot {
        limits,
        ppt_default_w: ppt_default_w.or(published.and_then(|p| p.ppt_default_w)),
        error: None,
        metrics: None,
        reads: 0,
    });
}

/// Linux `pp_dpm_*` show for one clock domain: the level list from
/// PMFW (`GetDpmFreqByIndex`) plus the running level from the same
/// read's metrics table (`CurrClock`). A metrics failure fails the
/// read rather than listing levels with no marker, as the hwmon reads
/// do for their measurements.
pub(crate) async fn pp_dpm(clock: crate::amdgpu_pp_dpm::Clock) -> Result<String, FsError> {
    use crate::amdgpu_pp_dpm::Clock;
    gate(snapshot().as_ref()).map_err(crate::amdgpu_info_stats::smu_error)?;
    let levels = crate::amdgpu_navi22_platform::dpm_levels(clock.ppclk())
        .await
        .map_err(crate::amdgpu_info_stats::smu_error)?;
    let current = match read(Sensor::Metrics).await {
        Ok(Value::Metrics(m)) => Some(match clock {
            Clock::Sclk => m.gfx_current_mhz,
            Clock::Mclk => m.uclk_mhz,
            Clock::Fclk => m.fclk_current_mhz,
            Clock::Socclk => m.socclk_mhz,
        }),
        Ok(_) => None,
        Err(error) => return Err(crate::amdgpu_info_stats::smu_error(error)),
    };
    Ok(crate::amdgpu_pp_dpm::format_levels(&levels, current))
}

/// Seed limits and publish hwmon once for the current owner. A recovered
/// owner calls this again: the hwmon node persists. `ppt_default_w` is the
/// PMFW limit the platform read once for this owner; a failed read keeps
/// the previous owner's. Returns the hwmon node name (`hwmon<N>`) on the
/// first publish, empty afterwards — the caller links it under the DRM
/// device node only once.
pub(crate) fn start(limits: Option<Limits>, ppt_default_w: Option<u32>) -> String {
    seed(limits, ppt_default_w);
    if !PUBLISHED.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return crate::amdgpu_hwmon::publish(
            attributes(limits.is_some_and(|l| l.fan_max_rpm.is_some())),
            |name| narf_filesystem::wait_sync(show(&mut Owner, snapshot().as_ref(), name)),
        );
    }
    String::new()
}

/// Refuse further reads: `Busy` across a suspend or recovery, the cause
/// after a loss. A read already at the owner finishes there.
pub(crate) fn stop(error: Option<smu::Error>) {
    if let Some(snapshot) = SNAPSHOT.lock().as_mut() {
        snapshot.error = Some(error.unwrap_or(smu::Error::Busy));
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_navi22_power_tests.rs"]
mod tests;
