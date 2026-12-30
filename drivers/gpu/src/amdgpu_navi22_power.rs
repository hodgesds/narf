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
//! sienna_cichlid's fan setters. `power1_cap` is writable through PMFW's
//! `SetPptLimit`, validated against the board's powerplay range; nothing
//! here changes clocks or protection.
use crate::amdgpu_smu_navi22 as smu;
use crate::amdgpu_smu_navi22_telemetry::{Limits, Metrics, Sensor, Value, CRIT_HYST_MILLI};
use alloc::{format, string::String, vec::Vec};
use narf_filesystem::FsError;
use narf_lib::{mutex::SharedMutex, sync::SharedRegistryLock};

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

static SNAPSHOT: SharedRegistryLock<Option<Snapshot>> = SharedRegistryLock::new(None);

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
    let mut names = crate::amdgpu_hwmon::attributes(fan, true);
    names.extend_from_slice(&["power1_cap_min", "power1_cap_max"]);
    names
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
        power_cap_min_w: l.map(|l| l.ppt_min_w),
        power_cap_max_w: l.map(|l| l.ppt_max_w),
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
/// Accepted `power1_cap` writes, applied one at a time in acceptance order.
static CAP_WRITES: crate::amdgpu_dpm_level::ControlQueue<u32> =
    crate::amdgpu_dpm_level::ControlQueue::new();
static CAP_CONTROL: SharedMutex<()> = SharedMutex::new(());

async fn apply_power_cap(watts: u32) {
    if let Err(e) = crate::amdgpu_navi22_platform::set_power_cap(watts).await {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "amdgpu: navi22 power1_cap {watts} W refused: {e:?}"
        );
    }
}
fn store(name: &'static str, bytes: &[u8]) -> Result<(), FsError> {
    if name != "power1_cap" {
        return Err(FsError::OperationNotPermitted);
    }
    let watts = power_cap_request(snapshot().and_then(|s| s.limits), bytes)?;
    // sysfs stores run in a syscall; the SMU exchange needs the async
    // platform owner, so apply on the executor. `power1_cap` reads PMFW
    // on every read, so the new limit is visible without recording it.
    // Queued: the last of two writes wins, as with Linux's
    // `adev->pm.mutex`, whichever CPU runs which task.
    CAP_WRITES.push(watts);
    // DRIVER_2 (graphics): applying a queued cap is an SMU mailbox
    // exchange on this GPU plus a scalar snapshot update; the request
    // was queued by the syscall caller, nothing allocated here escapes.
    narf_scheduler::spawn_in_domain(
        CAP_WRITES.run_next(&CAP_CONTROL, apply_power_cap),
        narf_lib::id::DomainId::DRIVER_2,
    );
    Ok(())
}

static PUBLISHED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// The class node's index and the PCI device directory, for the
/// device-directory node of the same device.
static DEVICE_NODE: crate::amdgpu_hwmon::DeviceNode = crate::amdgpu_hwmon::DeviceNode::new();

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
    // SMU11 VCLK/DCLK PPCLK indices are unverified; never walk a
    // guessed domain. Navi22 does not publish those files.
    if matches!(clock, Clock::Vclk | Clock::Dclk) {
        return Err(FsError::Unsupported);
    }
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
            Clock::Vclk | Clock::Dclk => 0,
        }),
        Ok(_) => None,
        Err(error) => return Err(crate::amdgpu_info_stats::smu_error(error)),
    };
    Ok(crate::amdgpu_pp_dpm::format_levels(&levels, current))
}

/// Seed limits and publish hwmon once for the current owner. A recovered
/// owner calls this again: the hwmon node persists. `ppt_default_w` is the
/// PMFW limit the platform read once for this owner; a failed read keeps
/// the previous owner's.
pub(crate) fn start(limits: Option<Limits>, ppt_default_w: Option<u32>) {
    seed(limits, ppt_default_w);
    if !PUBLISHED.swap(true, core::sync::atomic::Ordering::AcqRel) {
        if let Some(index) = crate::amdgpu_hwmon::publish_writable(
            attributes(limits.is_some_and(|l| l.fan_max_rpm.is_some())),
            |name| narf_filesystem::wait_sync(show(&mut Owner, snapshot().as_ref(), name)),
            &["power1_cap"],
            store,
        ) {
            DEVICE_NODE.class_node(index, publish_device);
        }
    }
}

/// Publish this card's hwmon node under its PCI device directory
/// (`.../device/hwmon/hwmon<N>`), the Linux path, with the same attributes
/// as the class node, once both exist ([`crate::amdgpu_hwmon::DeviceNode`]):
/// the Stage::Late DRM projection usually populates the directory before
/// the power owner starts.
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
    );
}

/// Linux `smu_cmn_freqs_match`: two frequencies are the same DPM level
/// when within 25 MHz.
fn freqs_match(a: u32, b: u32) -> bool {
    a.abs_diff(b) <= 25
}

/// One `"%d: %uMhz %s\n"` level line, as Linux prints it (a trailing space
/// when the level is not the current one).
fn dpm_level_line(index: u32, freq_mhz: u32, marked: bool) -> String {
    format!("{index}: {freq_mhz}Mhz {}\n", if marked { "*" } else { "" })
}

/// One `pp_dpm_*` file, in Linux's `smu_cmn_print_dpm_clk_levels` format:
/// the clock's DPM levels with the current level marked. `levels` is the
/// clock's enumerated DPM table (ascending, min first); `current_mhz` is
/// the current clock from the metrics table; `fine_grained` is the clock's
/// `DpmDescriptor.SnapToDiscrete == 0`. A fine-grained clock with more
/// than one level prints its range (min, max, the current clock inserted
/// as its own marked level when it matches neither); a discrete clock, or
/// a single-level table, prints every level. A current clock below half
/// the minimum is deep sleep: an `S:` line, then the levels numbered from
/// 1 with no mark. (Linux's October 2026 "mark the current dpm clock
/// level active" change — nearest-level marking for discrete tables, deep
/// sleep below the minimum instead of below half of it — is not mirrored
/// yet.)
pub(crate) fn render_pp_dpm(levels: &[u32], current_mhz: u32, fine_grained: bool) -> String {
    let mut out = String::new();
    let Some(&min_mhz) = levels.first() else {
        return out;
    };
    let max_mhz = levels[levels.len() - 1];
    if current_mhz < min_mhz / 2 {
        out.push_str(&format!("S: {current_mhz}Mhz *\n"));
        if fine_grained && levels.len() > 1 {
            out.push_str(&dpm_level_line(1, min_mhz, false));
            out.push_str(&dpm_level_line(2, max_mhz, false));
        } else {
            for (i, &freq) in levels.iter().enumerate() {
                out.push_str(&dpm_level_line(i as u32 + 1, freq, false));
            }
        }
        return out;
    }
    if fine_grained && levels.len() > 1 {
        if freqs_match(current_mhz, min_mhz) {
            out.push_str(&dpm_level_line(0, min_mhz, true));
            out.push_str(&dpm_level_line(1, max_mhz, false));
        } else if freqs_match(current_mhz, max_mhz) {
            out.push_str(&dpm_level_line(0, min_mhz, false));
            out.push_str(&dpm_level_line(1, max_mhz, true));
        } else {
            out.push_str(&dpm_level_line(0, min_mhz, false));
            out.push_str(&dpm_level_line(1, current_mhz, true));
            out.push_str(&dpm_level_line(2, max_mhz, false));
        }
        return out;
    }
    for (i, &freq) in levels.iter().enumerate() {
        out.push_str(&dpm_level_line(
            i as u32,
            freq,
            freqs_match(current_mhz, freq),
        ));
    }
    out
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
