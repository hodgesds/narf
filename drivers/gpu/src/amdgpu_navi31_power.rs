// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi31 runtime power state: the board limits and the Linux amdgpu hwmon
//! ABI (amdgpu_pm.c `hwmon_attributes`). Fan control stays automatic:
//! smu_v13_0_0_ppt.c provides no fan-mode or PWM setters, so
//! `pwm1`/`pwm1_enable` are read-only as in Linux.
//!
//! Sensors are read on demand, as in Linux and as the Navi22 and Navi48
//! owners do: a hwmon read asks the SMU owner for the metrics table through
//! `smu_cmn_get_metrics_table`'s cache, and nothing refreshes or diffs
//! samples on a timer. This module owns no platform singleton and Navi31 has
//! no runtime SMU owner yet (#2464, #2459), so [`show`] is given the metrics
//! of that read and production has none to give: `seed` publishes the board
//! limits and the hwmon node, and measurements read empty.
//! `thermal_alert`/`hw_ctf_alert` are the interrupt side, confirmed against
//! the IRQ alone because no sensor can be read yet; throttling will be
//! counted from the SMU-to-driver interrupt (`thermal`) once the platform
//! run loop lands and drives `Monitor::handle` — today no production
//! caller of it exists, so the counter stays zero. `power1_cap` is validated
//! by [`power_cap_request`] but not writable until the platform can apply
//! it, so hwmon publishes read-only — under the class node and, since
//! #3195's all-ASIC extension, under the DRM device directory too, with
//! the same attributes. Both nodes stay empty (limits unknown, no
//! measurements) until the SMU owner lands; nothing here is faked.
use crate::amdgpu_smu_navi31_telemetry::{Limits, Metrics, CRIT_HYST_MILLI};
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;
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
/// The retained thermal IRQ controller captured a high-threshold event.
/// One task per owner waits 50 ms, then orders the protection shutdown.
/// No live sample exists yet to confirm against (no platform singleton),
/// so the IRQ itself is the evidence: a known thermal-high IRQ is
/// fail-safe if its confirmation cannot read the sensor.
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
        if !HOT_NOTIFIED.swap(true, Ordering::AcqRel) {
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
    pub limits: Option<Limits>,
    /// `smu->current_power_limit`; None until an SMU owner reads it.
    pub ppt_limit_w: Option<u32>,
    /// Set when the owner was stopped for a reset.
    pub error: Option<RefreshError>,
}

static SNAPSHOT: IrqSafeSpinLock<Option<Snapshot>> = IrqSafeSpinLock::new(None);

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
/// type, which hwmon does not use). Pure validation: the platform that
/// applies it does not exist yet, so no store is registered for it.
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

/// Publish `/sys/class/hwmon/hwmon<N>` (first free N) named `amdgpu`.
/// Read-only until the platform can apply `power1_cap` writes. Records
/// the class index, for the device-directory node of the same device.
pub fn publish(limits: Option<Limits>) {
    let index = crate::amdgpu_hwmon::publish(
        attributes(limits.is_some_and(|l| l.fan_max_rpm.is_some())),
        // No runtime SMU owner to read the metrics table from yet.
        |name| Ok(show(snapshot().as_ref(), None, name)),
    );
    if let Some(index) = index {
        CLASS_INDEX.store(index, Ordering::Release);
    }
}

/// The `/sys/class/hwmon/hwmon<N>` index this owner published, for the
/// device-directory node of the same device.
static CLASS_INDEX: AtomicU32 = AtomicU32::new(u32::MAX);
static DEVICE_PUBLISHED: AtomicBool = AtomicBool::new(false);

/// No attribute is writable until the SMU owner lands, so no store ever
/// runs; the shared helper still takes one. Refuse, never accept-and-drop.
fn store(_name: &str, _bytes: &[u8]) -> Result<(), FsError> {
    Err(FsError::InvalidData)
}

/// Publish this card's hwmon node under its PCI device directory
/// (`.../device/hwmon/hwmon<N>`), the Linux path, with the same attributes
/// as the class node. No-op until the class node exists: the skeleton
/// platform seeds during boot, before the Stage::Late DRM projection
/// populates the device directory. A re-populate finds the existing node.
pub fn publish_device_hwmon(dev_kobj: &alloc::sync::Arc<narf_filesystem::sysfs::Kobject>) {
    let index = CLASS_INDEX.load(Ordering::Acquire);
    if index == u32::MAX || DEVICE_PUBLISHED.swap(true, Ordering::AcqRel) {
        return;
    }
    let limits = snapshot().and_then(|s| s.limits);
    crate::amdgpu_hwmon::publish_under_device(
        dev_kobj,
        index,
        attributes(limits.is_some_and(|l| l.fan_max_rpm.is_some())),
        |name| Ok(show(snapshot().as_ref(), None, name)),
        &[],
        store,
    );
}

/// Seed limits and publish hwmon. Call once, after the retained boot
/// succeeded. Nothing is spawned: sensors are read when asked for, once an
/// SMU owner exists to ask (#2464, #2459).
pub fn seed(limits: Option<Limits>) {
    {
        let mut published = SNAPSHOT.lock();
        if published.is_some() {
            return;
        }
        *published = Some(Snapshot {
            limits,
            ppt_limit_w: None,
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
