// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The built-in devfreq governors: Linux
//! `drivers/devfreq/governor_simpleondemand.c`, `governor_performance.c`,
//! `governor_powersave.c`, `governor_userspace.c` and
//! `governor_passive.c`.
//!
//! `get_target_freq` runs with the device lock held ([`DevfreqGuard`]) and
//! may sleep in the driver's `get_dev_status`; `event_handler` runs
//! without it and takes it where Linux does.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_bus::opp::OppTable;
use narf_filesystem::FsError;

use super::{
    cpufreq_source, devfreq_recommended_opp, mult_frac, sysfs, CpuData, Devfreq, DevfreqFuture,
    DevfreqGuard, GovEvent, Governor, GovernorData, PassiveParent, Transition, UserData,
    CPUFREQ_FOLLOWERS, DEVFREQ_GOV_ATTR_POLLING_INTERVAL, DEVFREQ_GOV_ATTR_TIMER,
    DEVFREQ_GOV_FLAG_IMMUTABLE, DEVFREQ_GOV_PASSIVE, DEVFREQ_GOV_PERFORMANCE,
    DEVFREQ_GOV_POWERSAVE, DEVFREQ_GOV_SIMPLE_ONDEMAND, DEVFREQ_GOV_USERSPACE, DEVFREQ_MAX_FREQ,
    DEVFREQ_MIN_FREQ, HZ_PER_KHZ,
};

/// The built-in governors in Linux's link order (`drivers/devfreq/Makefile`),
/// each registered by its own `subsys_initcall`.
pub(super) fn builtin() -> [TcbArc<dyn Governor>; 5] {
    [
        TcbArc::new(SimpleOndemand),
        TcbArc::new(Performance),
        TcbArc::new(Powersave),
        TcbArc::new(Userspace),
        TcbArc::new(Passive),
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

/// `devfreq_simple_ondemand_func` after the sample: the decision.
fn ondemand_decide(df: &Devfreq) -> Result<u64, FsError> {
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
    let mut st = df.state.lock();
    let stat = &mut st.last_status;
    // Assume MAX if it is going to be divided by zero.
    if stat.total_time == 0 {
        return Ok(DEVFREQ_MAX_FREQ);
    }
    // Prevent overflow.
    if stat.busy_time >= 1 << 24 || stat.total_time >= 1 << 24 {
        stat.busy_time >>= 7;
        stat.total_time >>= 7;
    }
    let (busy, total, cur) = (stat.busy_time, stat.total_time, stat.current_frequency);
    // Busy enough: MAX.
    if busy.wrapping_mul(100) > total.wrapping_mul(u64::from(up)) {
        return Ok(DEVFREQ_MAX_FREQ);
    }
    // Unknown initial frequency: MAX.
    if cur == 0 {
        return Ok(DEVFREQ_MAX_FREQ);
    }
    // Inside the hysteresis band: keep the current frequency.
    if busy.wrapping_mul(100) > total.wrapping_mul(u64::from(up - down)) {
        return Ok(cur);
    }
    // Total time can be zero only before the shift, handled above.
    let total = total.max(1);
    let b = busy.wrapping_mul(cur) / total;
    Ok(b.wrapping_mul(100) / u64::from(up - down / 2))
}

impl Governor for SimpleOndemand {
    fn name(&self) -> &'static str {
        DEVFREQ_GOV_SIMPLE_ONDEMAND
    }

    fn attrs(&self) -> u32 {
        DEVFREQ_GOV_ATTR_POLLING_INTERVAL | DEVFREQ_GOV_ATTR_TIMER
    }

    /// `devfreq_simple_ondemand_func`: sample the load (the driver may
    /// sleep), then decide.
    fn get_target_freq<'a>(&'a self, g: &'a DevfreqGuard<'a>, _: u64) -> DevfreqFuture<'a, u64> {
        Box::pin(async move {
            g.update_stats().await?;
            ondemand_decide(g.devfreq())
        })
    }

    /// `devfreq_simple_ondemand_handler`.
    fn event_handler<'a>(
        &'a self,
        df: &'a TcbArc<Devfreq>,
        event: GovEvent,
    ) -> DevfreqFuture<'a, ()> {
        Box::pin(async move {
            match event {
                GovEvent::Start => df.monitor_start().await,
                GovEvent::Stop => df.monitor_stop().await,
                GovEvent::UpdateInterval(ms) => df.update_interval(ms).await,
                GovEvent::Suspend => df.monitor_suspend().await,
                GovEvent::Resume => df.monitor_resume().await,
            }
            Ok(())
        })
    }
}

/// `devfreq_performance`: always the maximum (`target` gets the floor).
#[derive(Debug)]
pub struct Performance;

impl Governor for Performance {
    fn name(&self) -> &'static str {
        DEVFREQ_GOV_PERFORMANCE
    }

    fn get_target_freq<'a>(&'a self, _: &'a DevfreqGuard<'a>, _: u64) -> DevfreqFuture<'a, u64> {
        Box::pin(async { Ok(DEVFREQ_MAX_FREQ) })
    }

    /// `devfreq_performance_handler`: START re-evaluates.
    fn event_handler<'a>(
        &'a self,
        df: &'a TcbArc<Devfreq>,
        event: GovEvent,
    ) -> DevfreqFuture<'a, ()> {
        Box::pin(async move {
            match event {
                GovEvent::Start => df.update_devfreq().await,
                _ => Ok(()),
            }
        })
    }
}

/// `devfreq_powersave`: always the minimum.
#[derive(Debug)]
pub struct Powersave;

impl Governor for Powersave {
    fn name(&self) -> &'static str {
        DEVFREQ_GOV_POWERSAVE
    }

    fn get_target_freq<'a>(&'a self, _: &'a DevfreqGuard<'a>, _: u64) -> DevfreqFuture<'a, u64> {
        Box::pin(async { Ok(DEVFREQ_MIN_FREQ) })
    }

    /// `devfreq_powersave_handler`: START re-evaluates.
    fn event_handler<'a>(
        &'a self,
        df: &'a TcbArc<Devfreq>,
        event: GovEvent,
    ) -> DevfreqFuture<'a, ()> {
        Box::pin(async move {
            match event {
                GovEvent::Start => df.update_devfreq().await,
                _ => Ok(()),
            }
        })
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
    fn get_target_freq<'a>(&'a self, g: &'a DevfreqGuard<'a>, _: u64) -> DevfreqFuture<'a, u64> {
        let f = {
            let st = g.devfreq().state.lock();
            match st.user {
                Some(UserData {
                    user_frequency,
                    valid: true,
                }) => user_frequency,
                _ => st.previous_freq,
            }
        };
        Box::pin(async move { Ok(f) })
    }

    /// `devfreq_userspace_handler`: START makes `userspace/set_freq`
    /// (`userspace_init`), STOP removes it (`userspace_exit`). The data
    /// changes under the device lock.
    fn event_handler<'a>(
        &'a self,
        df: &'a TcbArc<Devfreq>,
        event: GovEvent,
    ) -> DevfreqFuture<'a, ()> {
        Box::pin(async move {
            match event {
                GovEvent::Start => {
                    {
                        let _g = df.lock().await;
                        df.state.lock().user = Some(UserData::default());
                    }
                    sysfs::add_userspace(df);
                }
                GovEvent::Stop => {
                    sysfs::remove_userspace(df);
                    let _g = df.lock().await;
                    df.state.lock().user = None;
                }
                _ => {}
            }
            Ok(())
        })
    }
}

/// `set_freq_store` without the parsing: under the device lock, remember
/// `freq` and re-evaluate (the driver's `target` may sleep).
pub async fn userspace_set_freq(df: &Devfreq, freq: u64) -> Result<(), FsError> {
    let g = df.lock().await;
    {
        let mut st = df.state.lock();
        let Some(user) = st.user.as_mut() else {
            // The attribute only exists while the governor runs.
            return Err(FsError::NoDevice);
        };
        user.user_frequency = freq;
        user.valid = true;
    }
    g.update_target(0).await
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
fn with_devfreq(df: &Devfreq, parent: &Devfreq, freq: u64) -> Result<u64, FsError> {
    let child = by_required_opp(&parent.opp_table, &df.opp_table, freq);
    if child != 0 {
        return Ok(child);
    }
    let Some(i) = parent.freq_table.iter().position(|&f| f == freq) else {
        return Err(FsError::InvalidData);
    };
    Ok(match df.freq_table.get(i) {
        Some(&f) => f,
        None => df.freq_table.last().copied().unwrap_or(0),
    })
}

/// `get_target_freq_with_cpufreq`: the highest frequency any policy asks.
fn with_cpufreq(df: &Devfreq, hint: u64) -> Result<u64, FsError> {
    let cpu_data: Vec<CpuData> = df.state.lock().cpu_data.iter().cloned().collect();
    let mut target = hint;
    for cd in &cpu_data {
        let cpu_cur = u64::from(cd.cur_freq) * HZ_PER_KHZ;
        let freq = by_required_opp(&cd.opp_table, &df.opp_table, cpu_cur);
        if freq != 0 {
            target = freq.max(target);
            continue;
        }
        let (dev_min, dev_max) = df.get_freq_range();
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
        target = freq.max(target);
    }
    Ok(target)
}

/// `cpufreq_passive_register_notifier`: snapshot every policy, follow
/// their changes, and evaluate once. `-EPROBE_DEFER` without cpufreq or a
/// policy, `-ENODEV` for a CPU without an OPP table.
async fn cpufreq_register(df: &TcbArc<Devfreq>) -> Result<(), FsError> {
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
    let g = df.lock().await;
    df.state.lock().cpu_data = data.into_iter().collect();
    CPUFREQ_FOLLOWERS.lock().push(TcbArc::downgrade(df));
    g.update_target(0).await
}

/// `cpufreq_passive_unregister_notifier`.
async fn cpufreq_unregister(df: &TcbArc<Devfreq>) {
    CPUFREQ_FOLLOWERS
        .lock()
        .retain(|w| w.strong_count() > 0 && !core::ptr::eq(w.as_ptr(), TcbArc::as_ptr(df)));
    let _g = df.lock().await;
    df.state.lock().cpu_data.clear();
}

/// `devfreq_passive_register_notifier`: re-evaluate before the parent
/// slows down and after it speeds up (`devfreq_passive_notifier_call`),
/// under the child's lock taken inside the parent's.
fn devfreq_register(df: &TcbArc<Devfreq>, parent: &TcbArc<Devfreq>) {
    let weak = TcbArc::downgrade(df);
    let id = parent.register_transition_notifier(Arc::new(move |t, freqs| {
        let weak = weak.clone();
        Box::pin(async move {
            let follow = match t {
                Transition::PreChange => freqs.previous > freqs.new,
                Transition::PostChange => freqs.previous < freqs.new,
            };
            let Some(child) = weak.upgrade().filter(|_| follow) else {
                return;
            };
            let g = child.lock().await;
            // Linux warns "failed to update devfreq using passive
            // governor". A removed child has no governor: -EINVAL.
            let _ = g.update_target(freqs.new).await;
        })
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
    fn get_target_freq<'a>(&'a self, g: &'a DevfreqGuard<'a>, hint: u64) -> DevfreqFuture<'a, u64> {
        let df = g.devfreq();
        let GovernorData::Passive(p) = df.data() else {
            return Box::pin(async { Err(FsError::InvalidData) });
        };
        if let Some(f) = &p.get_target_freq {
            return f(g, hint);
        }
        let r = match &p.parent {
            PassiveParent::Devfreq(parent) => with_devfreq(df, parent, hint),
            PassiveParent::Cpufreq => with_cpufreq(df, hint),
        };
        Box::pin(async move { r })
    }

    /// `devfreq_passive_event_handler`.
    fn event_handler<'a>(
        &'a self,
        df: &'a TcbArc<Devfreq>,
        event: GovEvent,
    ) -> DevfreqFuture<'a, ()> {
        Box::pin(async move {
            let GovernorData::Passive(p) = df.data() else {
                return Err(FsError::InvalidData);
            };
            match (event, &p.parent) {
                (GovEvent::Start, PassiveParent::Devfreq(parent)) => {
                    devfreq_register(df, parent);
                    Ok(())
                }
                (GovEvent::Start, PassiveParent::Cpufreq) => cpufreq_register(df).await,
                (GovEvent::Stop, PassiveParent::Devfreq(parent)) => {
                    let id = df.state.lock().passive_nb.take();
                    if let Some(id) = id {
                        parent.unregister_transition_notifier(id);
                    }
                    Ok(())
                }
                (GovEvent::Stop, PassiveParent::Cpufreq) => {
                    cpufreq_unregister(df).await;
                    Ok(())
                }
                _ => Ok(()),
            }
        })
    }
}
