// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The built-in devfreq governors: Linux
//! `drivers/devfreq/governor_simpleondemand.c`, `governor_performance.c`,
//! `governor_powersave.c`, `governor_userspace.c` and
//! `governor_passive.c`.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::opp::OppTable;
use narf_filesystem::FsError;

use super::{
    cpufreq_source, devfreq_recommended_opp, mult_frac, sysfs, CpuData, Devfreq, DevfreqState,
    GovEvent, Governor, GovernorData, PassiveParent, Transition, UserData, CPUFREQ_FOLLOWERS,
    DEVFREQ_GOV_ATTR_POLLING_INTERVAL, DEVFREQ_GOV_ATTR_TIMER, DEVFREQ_GOV_FLAG_IMMUTABLE,
    DEVFREQ_GOV_PASSIVE, DEVFREQ_GOV_PERFORMANCE, DEVFREQ_GOV_POWERSAVE,
    DEVFREQ_GOV_SIMPLE_ONDEMAND, DEVFREQ_GOV_USERSPACE, DEVFREQ_MAX_FREQ, DEVFREQ_MIN_FREQ,
    HZ_PER_KHZ,
};

/// The built-in governors in Linux's link order (`drivers/devfreq/Makefile`),
/// each registered by its own `subsys_initcall`.
pub(super) fn builtin() -> [Arc<dyn Governor>; 5] {
    [
        Arc::new(SimpleOndemand),
        Arc::new(Performance),
        Arc::new(Powersave),
        Arc::new(Userspace),
        Arc::new(Passive),
    ]
}

/// `DFSO_UPTHRESHOLD`.
pub const DFSO_UPTHRESHOLD: u32 = 90;
/// `DFSO_DOWNDIFFERENTIAL`.
pub const DFSO_DOWNDIFFERENTIAL: u32 = 5;

/// `devfreq_simple_ondemand`: the device's load (`busy_time / total_time`
/// from `get_dev_status`) above `upthreshold`% runs it at its maximum;
/// within `downdifferential` below that keeps the current frequency;
/// otherwise the frequency that would bring the load to
/// `upthreshold - downdifferential / 2`%.
#[derive(Debug)]
pub struct SimpleOndemand;

impl Governor for SimpleOndemand {
    fn name(&self) -> &'static str {
        DEVFREQ_GOV_SIMPLE_ONDEMAND
    }

    fn attrs(&self) -> u32 {
        DEVFREQ_GOV_ATTR_POLLING_INTERVAL | DEVFREQ_GOV_ATTR_TIMER
    }

    /// `devfreq_simple_ondemand_func`.
    fn get_target_freq(
        &self,
        df: &Devfreq,
        st: &mut DevfreqState,
        freq: &mut u64,
    ) -> Result<(), FsError> {
        df.update_stats(st)?;
        let (mut up, mut down) = (DFSO_UPTHRESHOLD, DFSO_DOWNDIFFERENTIAL);
        if let GovernorData::SimpleOndemand(d) = df.data() {
            if d.upthreshold != 0 {
                up = d.upthreshold;
            }
            if d.downdifferential != 0 {
                down = d.downdifferential;
            }
        }
        if up > 100 || up < down {
            return Err(FsError::InvalidData);
        }
        let stat = &mut st.last_status;
        // Assume MAX if it is going to be divided by zero.
        if stat.total_time == 0 {
            *freq = DEVFREQ_MAX_FREQ;
            return Ok(());
        }
        // Prevent overflow.
        if stat.busy_time >= 1 << 24 || stat.total_time >= 1 << 24 {
            stat.busy_time >>= 7;
            stat.total_time >>= 7;
        }
        let (busy, total, cur) = (stat.busy_time, stat.total_time, stat.current_frequency);
        // Busy enough: MAX.
        if busy.wrapping_mul(100) > total.wrapping_mul(u64::from(up)) {
            *freq = DEVFREQ_MAX_FREQ;
            return Ok(());
        }
        // Unknown initial frequency: MAX.
        if cur == 0 {
            *freq = DEVFREQ_MAX_FREQ;
            return Ok(());
        }
        // Inside the hysteresis band: keep the current frequency.
        if busy.wrapping_mul(100) > total.wrapping_mul(u64::from(up - down)) {
            *freq = cur;
            return Ok(());
        }
        // Total time can be zero only before the shift, handled above.
        let total = total.max(1);
        let b = busy.wrapping_mul(cur) / total;
        *freq = b.wrapping_mul(100) / u64::from(up - down / 2);
        Ok(())
    }

    /// `devfreq_simple_ondemand_handler`.
    fn event_handler(&self, df: &Arc<Devfreq>, event: GovEvent) -> Result<(), FsError> {
        match event {
            GovEvent::Start => df.monitor_start(),
            GovEvent::Stop => df.monitor_stop(),
            GovEvent::UpdateInterval(ms) => df.update_interval(ms),
            GovEvent::Suspend => df.monitor_suspend(),
            GovEvent::Resume => df.monitor_resume(),
        }
        Ok(())
    }
}

/// `devfreq_performance`: always the maximum (`target` gets the floor).
#[derive(Debug)]
pub struct Performance;

impl Governor for Performance {
    fn name(&self) -> &'static str {
        DEVFREQ_GOV_PERFORMANCE
    }

    fn get_target_freq(
        &self,
        _: &Devfreq,
        _: &mut DevfreqState,
        freq: &mut u64,
    ) -> Result<(), FsError> {
        *freq = DEVFREQ_MAX_FREQ;
        Ok(())
    }

    /// `devfreq_performance_handler`: START re-evaluates.
    fn event_handler(&self, df: &Arc<Devfreq>, event: GovEvent) -> Result<(), FsError> {
        match event {
            GovEvent::Start => df.update_devfreq(),
            _ => Ok(()),
        }
    }
}

/// `devfreq_powersave`: always the minimum.
#[derive(Debug)]
pub struct Powersave;

impl Governor for Powersave {
    fn name(&self) -> &'static str {
        DEVFREQ_GOV_POWERSAVE
    }

    fn get_target_freq(
        &self,
        _: &Devfreq,
        _: &mut DevfreqState,
        freq: &mut u64,
    ) -> Result<(), FsError> {
        *freq = DEVFREQ_MIN_FREQ;
        Ok(())
    }

    /// `devfreq_powersave_handler`: START re-evaluates.
    fn event_handler(&self, df: &Arc<Devfreq>, event: GovEvent) -> Result<(), FsError> {
        match event {
            GovEvent::Start => df.update_devfreq(),
            _ => Ok(()),
        }
    }
}

/// `devfreq_userspace`: the frequency written to `userspace/set_freq`,
/// or the current one until something is written.
#[derive(Debug)]
pub struct Userspace;

impl Governor for Userspace {
    fn name(&self) -> &'static str {
        DEVFREQ_GOV_USERSPACE
    }

    /// `devfreq_userspace_func`.
    fn get_target_freq(
        &self,
        _: &Devfreq,
        st: &mut DevfreqState,
        freq: &mut u64,
    ) -> Result<(), FsError> {
        *freq = match st.user {
            Some(UserData {
                user_frequency,
                valid: true,
            }) => user_frequency,
            _ => st.previous_freq,
        };
        Ok(())
    }

    /// `devfreq_userspace_handler`: START makes `userspace/set_freq`
    /// (`userspace_init`), STOP removes it (`userspace_exit`).
    fn event_handler(&self, df: &Arc<Devfreq>, event: GovEvent) -> Result<(), FsError> {
        match event {
            GovEvent::Start => {
                df.state.lock().user = Some(UserData::default());
                sysfs::add_userspace(df);
            }
            GovEvent::Stop => {
                sysfs::remove_userspace(df);
                df.state.lock().user = None;
            }
            _ => {}
        }
        Ok(())
    }
}

/// `set_freq_store` without the parsing: remember `freq` and re-evaluate.
pub fn userspace_set_freq(df: &Devfreq, freq: u64) -> Result<(), FsError> {
    let mut st = df.state.lock();
    let Some(user) = st.user.as_mut() else {
        // The attribute only exists while the governor runs.
        return Err(FsError::NoDevice);
    };
    user.user_frequency = freq;
    user.valid = true;
    df.update_target(&mut st, 0)
}

/// `set_freq_show` without the formatting: `None` while undefined.
pub fn userspace_freq(df: &Devfreq) -> Result<Option<u64>, FsError> {
    let st = df.state.lock();
    match st.user {
        None => Err(FsError::NoDevice),
        Some(u) => Ok(u.valid.then_some(u.user_frequency)),
    }
}

/// `devfreq_passive`: the frequency follows a parent devfreq device
/// (through `required-opps`, else the same index in the frequency
/// tables) or the CPUs (`required-opps` of the CPU OPP tables, else the
/// CPU's position in its range mapped onto the device's). Immutable.
#[derive(Debug)]
pub struct Passive;

/// `get_target_freq_by_required_opp`: the point of `table` the parent
/// point for `freq` requires; 0 without one.
fn by_required_opp(p_table: &OppTable, table: &OppTable, freq: u64) -> u64 {
    let mut f = freq;
    let Ok(p_opp) = devfreq_recommended_opp(p_table, &mut f, 0) else {
        return 0;
    };
    OppTable::xlate_required(p_table, table, &p_opp).map_or(0, |o| o.freq())
}

/// `get_target_freq_with_devfreq`.
fn with_devfreq(df: &Devfreq, parent: &Devfreq, freq: &mut u64) -> Result<(), FsError> {
    let child = by_required_opp(&parent.opp_table, &df.opp_table, *freq);
    if child != 0 {
        *freq = child;
        return Ok(());
    }
    let Some(i) = parent.freq_table.iter().position(|&f| f == *freq) else {
        return Err(FsError::InvalidData);
    };
    *freq = match df.freq_table.get(i) {
        Some(&f) => f,
        None => df.freq_table.last().copied().unwrap_or(0),
    };
    Ok(())
}

/// `get_target_freq_with_cpufreq`: the highest frequency any policy asks.
fn with_cpufreq(df: &Devfreq, st: &DevfreqState, target: &mut u64) -> Result<(), FsError> {
    for cd in &st.cpu_data {
        let cpu_cur = u64::from(cd.cur_freq) * HZ_PER_KHZ;
        let freq = by_required_opp(&cd.opp_table, &df.opp_table, cpu_cur);
        if freq != 0 {
            *target = freq.max(*target);
            continue;
        }
        let (dev_min, dev_max) = df.freq_range(st);
        let (min, max, cur) = (
            u64::from(cd.min_freq),
            u64::from(cd.max_freq),
            u64::from(cd.cur_freq),
        );
        // Linux divides by zero for a single-frequency policy; that
        // policy sits at the bottom of its range here.
        let percent = match max.wrapping_sub(min) {
            0 => 0,
            span => cur.wrapping_sub(min).wrapping_mul(100) / span,
        };
        let freq = dev_min.wrapping_add(mult_frac(dev_max.wrapping_sub(dev_min), percent, 100));
        *target = freq.max(*target);
    }
    Ok(())
}

/// `cpufreq_passive_register_notifier`: snapshot every policy, follow
/// their changes, and evaluate once. `-EPROBE_DEFER` without cpufreq or a
/// policy, `-ENODEV` for a CPU without an OPP table.
fn cpufreq_register(df: &Arc<Devfreq>) -> Result<(), FsError> {
    let src = cpufreq_source().ok_or(FsError::WouldBlock)?;
    let policies = src.policies().ok_or(FsError::WouldBlock)?;
    let mut data: Vec<CpuData> = Vec::new();
    for p in policies {
        if data.iter().any(|d| d.first_cpu == p.first_cpu) {
            continue;
        }
        let opp_table = p.opp_table.ok_or(FsError::NoDevice)?;
        data.push(CpuData {
            first_cpu: p.first_cpu,
            opp_table,
            cur_freq: p.cur_khz,
            min_freq: p.min_khz,
            max_freq: p.max_khz,
        });
    }
    df.state.lock().cpu_data = data;
    CPUFREQ_FOLLOWERS.lock().push(Arc::downgrade(df));
    df.update_devfreq()
}

/// `cpufreq_passive_unregister_notifier`.
fn cpufreq_unregister(df: &Arc<Devfreq>) {
    CPUFREQ_FOLLOWERS
        .lock()
        .retain(|w| w.strong_count() > 0 && !core::ptr::eq(w.as_ptr(), Arc::as_ptr(df)));
    df.state.lock().cpu_data.clear();
}

/// `devfreq_passive_register_notifier`: re-evaluate before the parent
/// slows down and after it speeds up (`devfreq_passive_notifier_call`).
fn devfreq_register(df: &Arc<Devfreq>, parent: &Arc<Devfreq>) {
    let weak = Arc::downgrade(df);
    let id = parent.register_transition_notifier(Arc::new(move |t, freqs| {
        let Some(child) = weak.upgrade() else {
            return;
        };
        let mut st = child.state.lock();
        // Linux warns "failed to update devfreq using passive governor".
        let _ = match t {
            Transition::PreChange if freqs.previous > freqs.new => {
                child.update_target(&mut st, freqs.new)
            }
            Transition::PostChange if freqs.previous < freqs.new => {
                child.update_target(&mut st, freqs.new)
            }
            _ => Ok(()),
        };
    }));
    df.state.lock().passive_nb = Some(id);
}

impl Governor for Passive {
    fn name(&self) -> &'static str {
        DEVFREQ_GOV_PASSIVE
    }

    fn flags(&self) -> u32 {
        DEVFREQ_GOV_FLAG_IMMUTABLE
    }

    /// `devfreq_passive_get_target_freq`.
    fn get_target_freq(
        &self,
        df: &Devfreq,
        st: &mut DevfreqState,
        freq: &mut u64,
    ) -> Result<(), FsError> {
        let GovernorData::Passive(p) = df.data() else {
            return Err(FsError::InvalidData);
        };
        if let Some(f) = &p.get_target_freq {
            return f(df, st, freq);
        }
        match &p.parent {
            PassiveParent::Devfreq(parent) => with_devfreq(df, parent, freq),
            PassiveParent::Cpufreq => with_cpufreq(df, st, freq),
        }
    }

    /// `devfreq_passive_event_handler`.
    fn event_handler(&self, df: &Arc<Devfreq>, event: GovEvent) -> Result<(), FsError> {
        let GovernorData::Passive(p) = df.data() else {
            return Err(FsError::InvalidData);
        };
        match (event, &p.parent) {
            (GovEvent::Start, PassiveParent::Devfreq(parent)) => {
                devfreq_register(df, parent);
                Ok(())
            }
            (GovEvent::Start, PassiveParent::Cpufreq) => cpufreq_register(df),
            (GovEvent::Stop, PassiveParent::Devfreq(parent)) => {
                let id = df.state.lock().passive_nb.take();
                if let Some(id) = id {
                    parent.unregister_transition_notifier(id);
                }
                Ok(())
            }
            (GovEvent::Stop, PassiveParent::Cpufreq) => {
                cpufreq_unregister(df);
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
