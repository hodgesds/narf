// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! devfreq as a thermal cooling device: Linux
//! `drivers/thermal/devfreq_cooling.c` without the energy model (NARF's is
//! of CPUs only; this is the "missing proper EM for cooling device" path).
//!
//! Cooling state `s` (0 ..= `max_state`, `max_state` = OPP count - 1) caps
//! the device at the `s`-th highest OPP through a `DEV_PM_QOS_MAX_FREQUENCY`
//! request (`devfreq_cooling_set_cur_state`), so the devfreq core's own
//! clamping does the throttling. The NARF thermal registry drives one
//! system-wide level 0..=255 into every cooling device; it maps linearly
//! onto the states, rounded to the nearest.
//!
//! The registry calls `set_level` under its spinlock, so a state change
//! only moves the QoS request; the devfreq core re-evaluates the device
//! from `devfreq_wq`, where the driver's `target` may sleep (Linux's
//! thermal core calls `set_cur_state` where it may sleep, and the QoS
//! notifier updates the device there).

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_filesystem::FsError;
use narf_lib::tcb_arena::TcbVec;

use super::qos::{FreqQosRequest, FreqQosType, FREQ_QOS_MAX_DEFAULT_VALUE};
use super::Devfreq;
use crate::thermal::{register_cooling_device, unregister_cooling_device, CoolingDevice};

/// `struct devfreq_cooling_device`.
pub struct DevfreqCooling {
    /// `devfreq-<name>`, the cooling device's type.
    name: &'static str,
    devfreq: TcbWeak<Devfreq>,
    /// `freq_table`, highest first.
    freq_table: TcbVec<u64>,
    /// `cooling_state`.
    state: AtomicU32,
    /// `req_max_freq`.
    req_max_freq: FreqQosRequest,
}

impl core::fmt::Debug for DevfreqCooling {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevfreqCooling")
            .field("name", &self.name)
            .field("state", &self.cur_state())
            .finish_non_exhaustive()
    }
}

impl DevfreqCooling {
    /// `devfreq_cooling_get_max_state`: an index, not a count.
    pub fn max_state(&self) -> u32 {
        (self.freq_table.len() as u32).saturating_sub(1)
    }

    /// `devfreq_cooling_get_cur_state`.
    pub fn cur_state(&self) -> u32 {
        self.state.load(Ordering::Acquire)
    }

    /// The device it throttles.
    pub fn devfreq(&self) -> Option<TcbArc<Devfreq>> {
        self.devfreq.upgrade()
    }

    /// `devfreq_cooling_set_cur_state`: cap the device at the `state`-th
    /// highest OPP (kHz rounded up). `-EINVAL` past `max_state`. Any
    /// context; the device follows from its deferred re-evaluation.
    pub fn set_cur_state(&self, state: u32) -> Result<(), FsError> {
        if state == self.cur_state() {
            return Ok(());
        }
        if state > self.max_state() {
            return Err(FsError::InvalidData);
        }
        let freq = self.freq_table[state as usize];
        self.req_max_freq
            .update_dev_pm_qos(super::div_round_up_khz(freq) as i32);
        self.state.store(state, Ordering::Release);
        Ok(())
    }

    /// The state for a thermal-registry level (0 = none, 255 = most).
    pub fn level_to_state(&self, level: u8) -> u32 {
        let max = self.max_state();
        (u32::from(level) * max + 127) / 255
    }
}

impl CoolingDevice for DevfreqCooling {
    fn name(&self) -> &'static str {
        self.name
    }

    fn set_level(&self, level: u8) {
        let _ = self.set_cur_state(self.level_to_state(level));
    }
}

/// `devfreq_cooling_gen_tables`: the available OPPs, highest first.
fn gen_table(df: &Devfreq) -> Result<Vec<u64>, FsError> {
    let n = df.opp_table().count();
    let mut t = Vec::with_capacity(n);
    let mut freq = u64::MAX;
    for _ in 0..n {
        let opp = df
            .opp_table()
            .find_freq_floor(freq)
            .map_err(|_| FsError::InvalidData)?;
        t.push(opp.freq());
        freq = opp.freq().wrapping_sub(1);
    }
    Ok(t)
}

/// `devfreq_cooling_register` (via `devfreq_cooling_em_register` without
/// an EM): build the table, add the ceiling request and hand the device
/// to the thermal registry. A registry that is not up fails the call,
/// which the devfreq core ignores, as Linux does.
#[allow(clippy::type_complexity)]
pub(super) fn register(
    df: &TcbArc<Devfreq>,
) -> Result<(Arc<DevfreqCooling>, Arc<dyn CoolingDevice>), FsError> {
    let dev = build(df)?;
    let cap = crate::bootstrap_thermal_authority();
    let handle: Arc<dyn CoolingDevice> = dev.clone();
    register_cooling_device(&cap, handle.clone()).map_err(|_| FsError::NoDevice)?;
    Ok((dev, handle))
}

/// The cooling device of `df` before registration: the table, the
/// ceiling request and the name.
pub(super) fn build(df: &TcbArc<Devfreq>) -> Result<Arc<DevfreqCooling>, FsError> {
    let freq_table = gen_table(df)?;
    if freq_table.is_empty() {
        return Err(FsError::InvalidData);
    }
    let req_max_freq = df
        .qos()
        .add_request(FreqQosType::Max, FREQ_QOS_MAX_DEFAULT_VALUE)?;
    // The registry keeps `&'static str` names; one per registration.
    let name: &'static str = Box::leak(String::into_boxed_str(format!("devfreq-{}", df.name())));
    Ok(Arc::new(DevfreqCooling {
        name,
        devfreq: TcbArc::downgrade(df),
        freq_table: freq_table.into_iter().collect(),
        state: AtomicU32::new(0),
        req_max_freq,
    }))
}

/// `devfreq_cooling_unregister`, with the handle [`register`] returned.
pub(super) fn unregister(handle: &Arc<dyn CoolingDevice>) {
    let cap = crate::bootstrap_thermal_authority();
    let _ = unregister_cooling_device(&cap, handle);
}
