// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! devfreq: Linux `drivers/devfreq/devfreq.c`, the framework that scales
//! the clock of a non-CPU device (an SoC GPU, a memory or bus controller,
//! an interconnect) through a governor.
//!
//! A driver adds a device with [`devfreq_add_device`]: its
//! [`DevfreqDevice`] callbacks (`struct devfreq_dev_profile`: `target`,
//! `get_dev_status`, `get_cur_freq`, `exit`), its [`OppTable`] and the
//! governor to start. The device appears as `/sys/class/devfreq/<name>`
//! with Linux's attributes (`devfreq/sysfs.rs`); a governor picks a
//! frequency, which is clamped to the device's PM QoS floor and ceiling
//! (the `min_freq` / `max_freq` requests, [`qos`]) and to the available
//! OPPs, then programmed through `target` between the transition
//! notifiers' PRECHANGE and POSTCHANGE.
//!
//! The governors are Linux's: `simple_ondemand` (load from busy / total
//! time, polled by a delayed work on the freezable `devfreq_wq`),
//! `performance`, `powersave`, `userspace` (`userspace/set_freq`) and
//! the immutable `passive`, which follows a parent devfreq device or the
//! CPU frequency ([`governors`]). A device can also be a thermal cooling
//! device ([`cooling`]).
//!
//! NARF drives no hardware with devfreq-style scaling: no SoC GPU, memory
//! controller, bus monitor or interconnect provider, on either
//! architecture (on x86 Linux almost nothing uses devfreq either: amdgpu
//! and i915 have their own interfaces). So `/sys/class/devfreq` exists
//! and is empty, as on such a Linux system; the framework is exercised by
//! the kernel-test fake device only. A passive device that follows the
//! CPU needs a [`CpufreqSource`] (per-policy frequencies and CPU OPP
//! tables), which no cpufreq backend installs yet: such a device fails to
//! start with `-EPROBE_DEFER` ([`FsError::WouldBlock`]), as Linux's does
//! without a policy.
//!
//! Locking: the device lock (`devfreq->lock`) is an IRQ-safe spinlock held
//! across the governor's `get_target_freq` and the driver's `target`, so
//! the driver callbacks run with interrupts off and must not sleep or
//! re-enter their own device. A governor change, the system suspend pass
//! and governor registration serialise on one framework lock
//! (`devfreq_list_lock`), taken before any device lock. A parent's
//! transition notifiers run under the parent's lock and take only the
//! child's.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU64, Ordering};

use narf_bus::opp::{Opp, OppError, OppEvent, OppTable};
use narf_filesystem::FsError;
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};
use narf_scheduler::workqueue::{
    alloc_workqueue, cancel_delayed_work, queue_delayed_work, DelayedWork, WorkFn, WorkRef,
    Workqueue, WQ_FREEZABLE, WQ_MEM_RECLAIM, WQ_UNBOUND,
};

use qos::{FreqQos, FreqQosRequest, FreqQosType, FREQ_QOS_MAX_DEFAULT_VALUE};

pub mod cooling;
pub mod governors;
pub mod qos;
mod sysfs;

#[cfg(feature = "kernel-test")]
mod tests;

/// `DEVFREQ_NAME_LEN`: governor and timer names compare on this many bytes.
pub const DEVFREQ_NAME_LEN: usize = 16;
/// `DEVFREQ_FLAG_LEAST_UPPER_BOUND`: `target` should pick the highest
/// point at or below the frequency (it was clamped down to the ceiling).
pub const DEVFREQ_FLAG_LEAST_UPPER_BOUND: u32 = 0x1;
/// `DEVFREQ_GOV_FLAG_IMMUTABLE`: the governor cannot be switched from or to.
pub const DEVFREQ_GOV_FLAG_IMMUTABLE: u32 = 1 << 0;
/// `DEVFREQ_GOV_FLAG_IRQ_DRIVEN`: the governor needs no polling.
pub const DEVFREQ_GOV_FLAG_IRQ_DRIVEN: u32 = 1 << 1;
/// `DEVFREQ_GOV_ATTR_POLLING_INTERVAL`: `polling_interval` is shown.
pub const DEVFREQ_GOV_ATTR_POLLING_INTERVAL: u32 = 1 << 0;
/// `DEVFREQ_GOV_ATTR_TIMER`: `timer` is shown.
pub const DEVFREQ_GOV_ATTR_TIMER: u32 = 1 << 1;
/// `DEVFREQ_MIN_FREQ`.
pub const DEVFREQ_MIN_FREQ: u64 = 0;
/// `DEVFREQ_MAX_FREQ` (`ULONG_MAX`).
pub const DEVFREQ_MAX_FREQ: u64 = u64::MAX;

/// `DEVFREQ_GOV_SIMPLE_ONDEMAND`.
pub const DEVFREQ_GOV_SIMPLE_ONDEMAND: &str = "simple_ondemand";
/// `DEVFREQ_GOV_PERFORMANCE`.
pub const DEVFREQ_GOV_PERFORMANCE: &str = "performance";
/// `DEVFREQ_GOV_POWERSAVE`.
pub const DEVFREQ_GOV_POWERSAVE: &str = "powersave";
/// `DEVFREQ_GOV_USERSPACE`.
pub const DEVFREQ_GOV_USERSPACE: &str = "userspace";
/// `DEVFREQ_GOV_PASSIVE`.
pub const DEVFREQ_GOV_PASSIVE: &str = "passive";

const HZ_PER_KHZ: u64 = 1000;

/// `enum devfreq_timer`: the monitor's timer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DevfreqTimer {
    /// `DEVFREQ_TIMER_DEFERRABLE`: does not wake an idle CPU.
    Deferrable,
    /// `DEVFREQ_TIMER_DELAYED`.
    Delayed,
}

impl DevfreqTimer {
    /// Every timer, in `timer_name[]` order.
    pub const ALL: [DevfreqTimer; 2] = [DevfreqTimer::Deferrable, DevfreqTimer::Delayed];

    /// `timer_name[]`.
    pub const fn name(self) -> &'static str {
        match self {
            DevfreqTimer::Deferrable => "deferrable",
            DevfreqTimer::Delayed => "delayed",
        }
    }
}

/// `DEVFREQ_GOV_START` .. `DEVFREQ_GOV_RESUME`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GovEvent {
    Start,
    Stop,
    /// `DEVFREQ_GOV_UPDATE_INTERVAL` with the new interval, ms.
    UpdateInterval(u32),
    Suspend,
    Resume,
}

/// `DEVFREQ_PRECHANGE` / `DEVFREQ_POSTCHANGE`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Transition {
    PreChange,
    PostChange,
}

/// `struct devfreq_freqs`, plus the device's `previous_freq` at the call
/// (Linux notifiers read `devfreq->previous_freq` under the lock the
/// caller holds; here they cannot take it).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DevfreqFreqs {
    pub old: u64,
    pub new: u64,
    pub previous: u64,
}

/// A transition notifier (`devfreq_register_notifier(...,
/// DEVFREQ_TRANSITION_NOTIFIER)`). Runs with the device lock held.
pub type TransitionNotifier = Arc<dyn Fn(Transition, &DevfreqFreqs) + Send + Sync>;

/// `struct devfreq_dev_status`: busy and total time since the last
/// sample (any unit), and the frequency during it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DevStatus {
    pub total_time: u64,
    pub busy_time: u64,
    pub current_frequency: u64,
}

/// The callbacks of `struct devfreq_dev_profile`. They run with the
/// device lock held (interrupts off) and must not re-enter the device.
pub trait DevfreqDevice: Send + Sync {
    /// `target`: switch to `*freq` (a floor, or with
    /// [`DEVFREQ_FLAG_LEAST_UPPER_BOUND`] a ceiling) and store the
    /// frequency actually set.
    fn target(&self, freq: &mut u64, flags: u32) -> Result<(), FsError>;
    /// `get_dev_status`: the load since the last call. `None` when the
    /// device has none (the load governors fail with `-EINVAL`).
    fn get_dev_status(&self) -> Option<Result<DevStatus, FsError>> {
        None
    }
    /// `get_cur_freq`: the frequency read back from the hardware.
    fn get_cur_freq(&self) -> Option<Result<u64, FsError>> {
        None
    }
    /// `exit`: the device is gone from the framework.
    fn exit(&self) {}
}

/// The data fields of `struct devfreq_dev_profile`.
#[derive(Clone, Debug)]
pub struct DevfreqProfile {
    /// `initial_freq`: the frequency at registration.
    pub initial_freq: u64,
    /// `polling_ms`: the monitor interval; 0 polls never.
    pub polling_ms: u32,
    /// `timer`.
    pub timer: DevfreqTimer,
    /// `freq_table` (either order); `None` builds it from the OPP table,
    /// ascending.
    pub freq_table: Option<Vec<u64>>,
    /// `is_cooling_device`: register a `devfreq-<name>` cooling device.
    pub is_cooling_device: bool,
}

impl Default for DevfreqProfile {
    fn default() -> Self {
        DevfreqProfile {
            initial_freq: 0,
            polling_ms: 0,
            timer: DevfreqTimer::Deferrable,
            freq_table: None,
            is_cooling_device: false,
        }
    }
}

/// `struct devfreq_simple_ondemand_data`; 0 keeps the default (90 / 5).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct OndemandData {
    pub upthreshold: u32,
    pub downdifferential: u32,
}

/// `devfreq_passive_data::get_target_freq`: a driver's own mapping.
pub type PassiveTargetFn =
    Arc<dyn Fn(&Devfreq, &mut DevfreqState, &mut u64) -> Result<(), FsError> + Send + Sync>;

/// `enum devfreq_parent_dev_type`.
#[derive(Clone, Debug)]
pub enum PassiveParent {
    /// `DEVFREQ_PARENT_DEV`.
    Devfreq(Arc<Devfreq>),
    /// `CPUFREQ_PARENT_DEV`: the CPU frequency ([`CpufreqSource`]).
    Cpufreq,
}

/// `struct devfreq_passive_data`.
#[derive(Clone)]
pub struct PassiveData {
    pub parent: PassiveParent,
    pub get_target_freq: Option<PassiveTargetFn>,
}

impl core::fmt::Debug for PassiveData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PassiveData")
            .field("parent", &self.parent)
            .field("get_target_freq", &self.get_target_freq.is_some())
            .finish()
    }
}

/// The `data` a driver hands its governor.
#[derive(Clone, Debug, Default)]
pub enum GovernorData {
    #[default]
    None,
    SimpleOndemand(OndemandData),
    Passive(PassiveData),
}

/// `struct devfreq_governor`.
pub trait Governor: Send + Sync {
    /// `name`, at most [`DEVFREQ_NAME_LEN`] bytes significant.
    fn name(&self) -> &'static str;
    /// `attrs`: `DEVFREQ_GOV_ATTR_*`.
    fn attrs(&self) -> u32 {
        0
    }
    /// `flags`: `DEVFREQ_GOV_FLAG_*`.
    fn flags(&self) -> u32 {
        0
    }
    /// `get_target_freq`, with the device lock held: `*freq` comes in as
    /// the caller's hint (a passive parent's new frequency, else 0).
    fn get_target_freq(
        &self,
        df: &Devfreq,
        st: &mut DevfreqState,
        freq: &mut u64,
    ) -> Result<(), FsError>;
    /// `event_handler`, without the device lock.
    fn event_handler(&self, df: &Arc<Devfreq>, event: GovEvent) -> Result<(), FsError>;
}

/// `struct devfreq_stats`.
#[derive(Clone, Debug, Default)]
struct Stats {
    total_trans: u32,
    /// `max_state * max_state`, `[from * max_state + to]`.
    trans_table: Vec<u32>,
    /// Jiffies per level.
    time_in_state: Vec<u64>,
    last_update: u64,
}

/// `struct userspace_data`.
#[derive(Copy, Clone, Debug, Default)]
struct UserData {
    user_frequency: u64,
    valid: bool,
}

/// `struct devfreq_cpu_data`.
#[derive(Clone)]
struct CpuData {
    first_cpu: u32,
    opp_table: Arc<OppTable>,
    cur_freq: u32,
    min_freq: u32,
    max_freq: u32,
}

/// The fields of `struct devfreq` its lock covers.
pub struct DevfreqState {
    governor: Option<Arc<dyn Governor>>,
    previous_freq: u64,
    scaling_min_freq: u64,
    scaling_max_freq: u64,
    suspend_freq: u64,
    resume_freq: u64,
    /// `profile->polling_ms`.
    polling_ms: u32,
    /// `profile->timer`.
    timer: DevfreqTimer,
    stop_polling: bool,
    /// The live monitor work's address.
    monitor: Option<usize>,
    last_status: DevStatus,
    stats: Stats,
    /// `governor_data` of the userspace governor.
    user: Option<UserData>,
    /// The passive governor's notifier on its parent device.
    passive_nb: Option<u64>,
    /// `p_data->cpu_data_list`.
    cpu_data: Vec<CpuData>,
}

impl core::fmt::Debug for DevfreqState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevfreqState")
            .field("governor", &self.governor_name())
            .field("previous_freq", &self.previous_freq)
            .field("polling_ms", &self.polling_ms)
            .field("stop_polling", &self.stop_polling)
            .finish_non_exhaustive()
    }
}

impl DevfreqState {
    /// `previous_freq`: the last frequency set.
    pub fn previous_freq(&self) -> u64 {
        self.previous_freq
    }

    /// `last_status`.
    pub fn last_status(&self) -> DevStatus {
        self.last_status
    }

    /// `profile->polling_ms`.
    pub fn polling_ms(&self) -> u32 {
        self.polling_ms
    }

    /// The current governor's name.
    pub fn governor_name(&self) -> Option<&'static str> {
        self.governor.as_ref().map(|g| g.name())
    }

    fn irq_driven(&self) -> bool {
        self.governor
            .as_ref()
            .is_some_and(|g| g.flags() & DEVFREQ_GOV_FLAG_IRQ_DRIVEN != 0)
    }
}

/// What a device holds outside its lock: sysfs nodes, QoS requests and
/// notifier registrations.
#[derive(Default)]
struct Regs {
    sysfs: Option<sysfs::Node>,
    user_min: Option<Arc<FreqQosRequest>>,
    user_max: Option<Arc<FreqQosRequest>>,
    qos_nb: Vec<u64>,
    opp_nb: Option<u64>,
    /// The cooling device and the handle it was registered under.
    cooling: Option<(
        Arc<cooling::DevfreqCooling>,
        Arc<dyn crate::thermal::CoolingDevice>,
    )>,
    removed: bool,
}

/// `struct devfreq`.
pub struct Devfreq {
    /// `dev_name(devfreq->dev.parent)`, also the device's own name.
    name: String,
    this: Weak<Devfreq>,
    dev: Arc<dyn DevfreqDevice>,
    opp_table: Arc<OppTable>,
    /// `freq_table[max_state]`, fixed at registration.
    freq_table: Vec<u64>,
    data: GovernorData,
    is_cooling_device: bool,
    /// The parent device's frequency QoS.
    qos: Arc<FreqQos>,
    state: IrqSafeSpinLock<DevfreqState>,
    transition: IrqSafeSpinLock<Vec<(u64, TransitionNotifier)>>,
    next_id: AtomicU64,
    suspend_count: AtomicI32,
    regs: IrqSafeSpinLock<Regs>,
}

impl core::fmt::Debug for Devfreq {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Devfreq")
            .field("name", &self.name)
            .field("freq_table", &self.freq_table)
            .finish_non_exhaustive()
    }
}

/// What [`devfreq_add_device`] registers.
pub struct DevfreqConfig {
    /// `dev_name(dev)`: the class device's name and `name` attribute.
    pub name: String,
    /// The parent device's sysfs node: the device goes under its
    /// `devfreq/` directory, with a `device` link to it. `None` puts it
    /// under `/sys/devices/virtual/devfreq`.
    pub parent: Option<Arc<narf_filesystem::sysfs::Kobject>>,
    /// The device's OPPs (`dev_pm_opp_get_opp_table(dev)`).
    pub opp_table: Arc<OppTable>,
    pub profile: DevfreqProfile,
    /// The governor to start.
    pub governor: String,
    pub data: GovernorData,
}

impl core::fmt::Debug for DevfreqConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevfreqConfig")
            .field("name", &self.name)
            .field("profile", &self.profile)
            .field("governor", &self.governor)
            .field("data", &self.data)
            .finish_non_exhaustive()
    }
}

/// `strncmp(a, b, DEVFREQ_NAME_LEN) == 0`.
fn name_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a[..a.len().min(DEVFREQ_NAME_LEN)] == b[..b.len().min(DEVFREQ_NAME_LEN)]
}

fn same_governor(a: &Arc<dyn Governor>, b: &Arc<dyn Governor>) -> bool {
    Arc::as_ptr(a) as *const () == Arc::as_ptr(b) as *const ()
}

/// `devfreq_list`, oldest first (Linux prepends; its walks are mirrored).
static DEVICES: IrqSafeSpinLock<Vec<Arc<Devfreq>>> = IrqSafeSpinLock::new(Vec::new());
/// `devfreq_governor_list`, newest first (`list_add`).
static GOVERNORS: IrqSafeSpinLock<Vec<Arc<dyn Governor>>> = IrqSafeSpinLock::new(Vec::new());
/// `devfreq_list_lock`'s serialising role: governor changes, governor
/// registration and the system suspend pass.
static LIST_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
static INIT: narf_lib::sync::Once = narf_lib::sync::Once::new();
/// `devfreq_wq`, made on first use.
static WQ: AtomicPtr<Workqueue> = AtomicPtr::new(core::ptr::null_mut());

/// `devfreq_init` + the built-in governors' `subsys_initcall`s: the
/// `/sys/class/devfreq` class, `devfreq/devfreq_summary` in debugfs, and
/// `simple_ondemand`, `performance`, `powersave`, `userspace` and
/// `passive` in Linux's link order. Idempotent.
pub fn init() {
    INIT.call_once(|| {
        sysfs::init();
        for g in governors::builtin() {
            let _ = devfreq_add_governor(g);
        }
    });
}

/// `devfreq_wq`: `create_freezable_workqueue("devfreq_wq")`.
fn devfreq_wq() -> &'static Workqueue {
    let p = WQ.load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: workqueues are leaked, never freed.
        return unsafe { &*p };
    }
    let wq = alloc_workqueue("devfreq_wq", WQ_FREEZABLE | WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
    match WQ.compare_exchange(
        core::ptr::null_mut(),
        wq as *const Workqueue as *mut Workqueue,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => wq,
        // SAFETY: as above.
        Err(p) => unsafe { &*p },
    }
}

/// `find_devfreq_governor`.
fn find_governor(name: &str) -> Option<Arc<dyn Governor>> {
    GOVERNORS
        .lock()
        .iter()
        .find(|g| name_eq(g.name(), name))
        .cloned()
}

/// The registered governors, newest first.
pub fn governors() -> Vec<Arc<dyn Governor>> {
    GOVERNORS.lock().clone()
}

/// The registered devices, oldest first.
pub fn devices() -> Vec<Arc<Devfreq>> {
    DEVICES.lock().clone()
}

/// The device named `name`.
pub fn find_device(name: &str) -> Option<Arc<Devfreq>> {
    DEVICES.lock().iter().find(|d| d.name == name).cloned()
}

/// `devfreq_add_governor`: `-EINVAL` when the name is taken. Devices
/// already running a governor of that name restart on the new one.
pub fn devfreq_add_governor(governor: Arc<dyn Governor>) -> Result<(), FsError> {
    let _l = LIST_LOCK.lock();
    {
        let mut g = GOVERNORS.lock();
        if g.iter().any(|x| name_eq(x.name(), governor.name())) {
            return Err(FsError::InvalidData);
        }
        g.insert(0, governor.clone());
    }
    for df in devices().iter().rev() {
        let cur = df.state.lock().governor.clone();
        let Some(cur) = cur else { continue };
        if !name_eq(cur.name(), governor.name()) {
            continue;
        }
        let _ = cur.event_handler(df, GovEvent::Stop);
        df.state.lock().governor = Some(governor.clone());
        let _ = governor.event_handler(df, GovEvent::Start);
    }
    Ok(())
}

/// `devfreq_remove_governor`: devices running it stop and are left
/// without a governor. `-ENODEV` when it is not registered.
pub fn devfreq_remove_governor(name: &str) -> Result<(), FsError> {
    let _l = LIST_LOCK.lock();
    let gov = find_governor(name).ok_or(FsError::NoDevice)?;
    for df in devices().iter().rev() {
        let cur = df.state.lock().governor.clone();
        if cur.is_some_and(|c| same_governor(&c, &gov)) {
            let _ = gov.event_handler(df, GovEvent::Stop);
            df.state.lock().governor = None;
            sysfs::update_gov_attrs(df);
        }
    }
    GOVERNORS.lock().retain(|g| !same_governor(g, &gov));
    Ok(())
}

/// `devfreq_recommended_opp`: the OPP for a `target` request, the floor
/// of `*freq` under [`DEVFREQ_FLAG_LEAST_UPPER_BOUND`] and its ceiling
/// otherwise, the other side when that misses. `*freq` becomes the OPP's.
pub fn devfreq_recommended_opp(
    table: &OppTable,
    freq: &mut u64,
    flags: u32,
) -> Result<Opp, OppError> {
    let opp = if flags & DEVFREQ_FLAG_LEAST_UPPER_BOUND != 0 {
        match table.find_freq_floor(*freq) {
            Err(OppError::Range) => table.find_freq_ceil(*freq),
            r => r,
        }
    } else {
        match table.find_freq_ceil(*freq) {
            Err(OppError::Range) => table.find_freq_floor(*freq),
            r => r,
        }
    }?;
    *freq = opp.freq();
    Ok(opp)
}

/// The monitor's delayed work: one per queued monitor, freed by the
/// canceller when it was still pending, or by its own run once it is no
/// longer the device's live monitor.
#[repr(C)]
struct MonitorWork {
    /// First field: the work function's `WorkRef` is this struct.
    dw: DelayedWork,
    df: Weak<Devfreq>,
}

/// `devfreq_monitor`: re-evaluate, then requeue unless polling stopped.
fn monitor_run(r: WorkRef) {
    let addr = r.as_ptr() as usize;
    // SAFETY: only `MonitorWork` uses `monitor_run`; its delayed work
    // (whose `work` is first) is its first field, and it is alive until
    // freed below or by a canceller that found it pending.
    let work = unsafe { &*(addr as *const MonitorWork) };
    let keep = match work.df.upgrade() {
        None => false,
        Some(df) => {
            let mut st = df.state.lock();
            if st.monitor != Some(addr) {
                false
            } else {
                // Linux logs "dvfs failed with (%d) error" and goes on.
                let _ = df.update_target(&mut st, 0);
                if st.stop_polling || st.polling_ms == 0 {
                    st.monitor = None;
                    false
                } else {
                    // SAFETY: the work stays alive while queued: only a
                    // canceller that takes it off the queue, or this
                    // function, frees it.
                    unsafe {
                        queue_delayed_work(
                            devfreq_wq(),
                            &work.dw,
                            narf_time::timer::msecs_to_jiffies(u64::from(st.polling_ms)),
                        )
                    };
                    true
                }
            }
        }
    };
    if !keep {
        // SAFETY: not queued (this run did not requeue) and no longer the
        // device's live monitor, so nothing else reaches it; the pool
        // never touches a work after calling its function.
        drop(unsafe { Box::from_raw(addr as *mut MonitorWork) });
    }
}

/// Clamp as Linux's `clamp()` does (`__clamp`).
const fn clamp(v: u64, lo: u64, hi: u64) -> u64 {
    if v >= hi {
        hi
    } else if v <= lo {
        lo
    } else {
        v
    }
}

/// `DIV_ROUND_UP(hz, HZ_PER_KHZ)`, wrapping as the C macro does.
const fn div_round_up_khz(hz: u64) -> u64 {
    hz.wrapping_add(HZ_PER_KHZ - 1) / HZ_PER_KHZ
}

/// `mult_frac(x, n, d)`.
const fn mult_frac(x: u64, n: u64, d: u64) -> u64 {
    let q = x / d;
    let r = x % d;
    q.wrapping_mul(n).wrapping_add(r.wrapping_mul(n) / d)
}

impl Devfreq {
    /// The device's name (`dev_name(devfreq->dev.parent)`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The device's OPP table.
    pub fn opp_table(&self) -> &Arc<OppTable> {
        &self.opp_table
    }

    /// `freq_table`.
    pub fn freq_table(&self) -> &[u64] {
        &self.freq_table
    }

    /// `max_state`.
    pub fn max_state(&self) -> usize {
        self.freq_table.len()
    }

    /// The governor data the driver gave.
    pub fn data(&self) -> &GovernorData {
        &self.data
    }

    /// The parent device's frequency QoS, for a driver's own requests.
    pub fn qos(&self) -> &Arc<FreqQos> {
        &self.qos
    }

    /// `mutex_lock(&devfreq->lock)`.
    pub fn lock(&self) -> IrqSafeSpinLockGuard<'_, DevfreqState> {
        self.state.lock()
    }

    /// `previous_freq`.
    pub fn previous_freq(&self) -> u64 {
        self.state.lock().previous_freq
    }

    /// The current governor's name.
    pub fn governor_name(&self) -> Option<&'static str> {
        self.state.lock().governor_name()
    }

    /// `last_status`: the last load sample.
    pub fn last_status(&self) -> DevStatus {
        self.state.lock().last_status
    }

    /// The device's sysfs directory.
    pub fn kobject(&self) -> Option<Arc<narf_filesystem::sysfs::Kobject>> {
        self.regs.lock().sysfs.as_ref().map(|n| n.kobj.clone())
    }

    /// The thermal cooling device, when `is_cooling_device` registered one.
    pub fn cooling(&self) -> Option<Arc<cooling::DevfreqCooling>> {
        self.regs.lock().cooling.as_ref().map(|c| c.0.clone())
    }

    /// `devfreq_get_freq_level`.
    fn level(&self, freq: u64) -> Option<usize> {
        self.freq_table.iter().position(|&f| f == freq)
    }

    /// `devfreq_get_freq_range` with the lock held: the table's ends,
    /// raised to the QoS floor and lowered to the QoS ceiling (kHz, as C
    /// converts them), then kept inside the available OPPs.
    pub fn freq_range(&self, st: &DevfreqState) -> (u64, u64) {
        let (first, last) = match (self.freq_table.first(), self.freq_table.last()) {
            (Some(&a), Some(&b)) => (a, b),
            _ => (0, 0),
        };
        let (mut min, mut max) = if first < last {
            (first, last)
        } else {
            (last, first)
        };
        let qmin = self.qos.read_value(FreqQosType::Min);
        let qmax = self.qos.read_value(FreqQosType::Max);
        // `HZ_PER_KHZ * qos` in unsigned long arithmetic.
        min = min.max(HZ_PER_KHZ.wrapping_mul(qmin as i64 as u64));
        if qmax != FREQ_QOS_MAX_DEFAULT_VALUE {
            max = max.min(HZ_PER_KHZ.wrapping_mul(qmax as i64 as u64));
        }
        max = clamp(max, st.scaling_min_freq, st.scaling_max_freq);
        min = clamp(min, st.scaling_min_freq, max);
        (min, max)
    }

    /// [`Self::freq_range`], taking the lock.
    pub fn get_freq_range(&self) -> (u64, u64) {
        let st = self.state.lock();
        self.freq_range(&st)
    }

    /// `devfreq_update_stats`: the driver's load sample into `last_status`.
    pub fn update_stats(&self, st: &mut DevfreqState) -> Result<DevStatus, FsError> {
        match self.dev.get_dev_status() {
            None => Err(FsError::InvalidData),
            Some(r) => {
                st.last_status = r?;
                Ok(st.last_status)
            }
        }
    }

    /// `devfreq_update_status`: charge the time since the last update to
    /// the previous level and count a level change to `freq`.
    pub fn update_status(&self, st: &mut DevfreqState, freq: u64) -> Result<(), FsError> {
        let now = narf_time::timer::jiffies();
        let r = (|| {
            if st.previous_freq == 0 {
                return Ok(());
            }
            let prev = self.level(st.previous_freq).ok_or(FsError::InvalidData)?;
            st.stats.time_in_state[prev] =
                st.stats.time_in_state[prev].wrapping_add(now.wrapping_sub(st.stats.last_update));
            let lev = self.level(freq).ok_or(FsError::InvalidData)?;
            if lev != prev {
                let i = prev * self.max_state() + lev;
                st.stats.trans_table[i] = st.stats.trans_table[i].wrapping_add(1);
                st.stats.total_trans = st.stats.total_trans.wrapping_add(1);
            }
            Ok(())
        })();
        st.stats.last_update = now;
        r
    }

    /// `devfreq_notify_transition`.
    fn notify_transition(&self, t: Transition, freqs: &DevfreqFreqs) {
        let list: Vec<TransitionNotifier> = self
            .transition
            .lock()
            .iter()
            .map(|(_, f)| f.clone())
            .collect();
        for f in list {
            f(t, freqs);
        }
    }

    /// `devfreq_set_target`.
    fn set_target(
        &self,
        st: &mut DevfreqState,
        mut new_freq: u64,
        flags: u32,
    ) -> Result<(), FsError> {
        // Linux ignores a failing `get_cur_freq` here.
        let cur = match self.dev.get_cur_freq() {
            Some(Ok(f)) => f,
            _ => st.previous_freq,
        };
        let mut freqs = DevfreqFreqs {
            old: cur,
            new: new_freq,
            previous: st.previous_freq,
        };
        self.notify_transition(Transition::PreChange, &freqs);
        if let Err(e) = self.dev.target(&mut new_freq, flags) {
            freqs.new = cur;
            self.notify_transition(Transition::PostChange, &freqs);
            return Err(e);
        }
        freqs.new = new_freq;
        self.notify_transition(Transition::PostChange, &freqs);
        // Linux warns "Couldn't update frequency transition information."
        let _ = self.update_status(st, new_freq);
        st.previous_freq = new_freq;
        if st.suspend_freq != 0 {
            st.resume_freq = new_freq;
        }
        Ok(())
    }

    /// `devfreq_update_target`: ask the governor (`freq` is its hint),
    /// clamp to [`Self::freq_range`] (a ceiling clamp asks `target` for the
    /// least upper bound) and set it. `-EINVAL` without a governor.
    pub fn update_target(&self, st: &mut DevfreqState, mut freq: u64) -> Result<(), FsError> {
        let gov = st.governor.clone().ok_or(FsError::InvalidData)?;
        gov.get_target_freq(self, st, &mut freq)?;
        let (min, max) = self.freq_range(st);
        let mut flags = 0;
        if freq < min {
            freq = min;
            flags &= !DEVFREQ_FLAG_LEAST_UPPER_BOUND;
        }
        if freq > max {
            freq = max;
            flags |= DEVFREQ_FLAG_LEAST_UPPER_BOUND;
        }
        self.set_target(st, freq, flags)
    }

    /// `update_devfreq`, taking the lock.
    pub fn update_devfreq(&self) -> Result<(), FsError> {
        let mut st = self.state.lock();
        self.update_target(&mut st, 0)
    }

    /// `devfreq_register_notifier(DEVFREQ_TRANSITION_NOTIFIER)`.
    pub fn register_transition_notifier(&self, f: TransitionNotifier) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.transition.lock().push((id, f));
        id
    }

    /// `devfreq_unregister_notifier`.
    pub fn unregister_transition_notifier(&self, id: u64) -> bool {
        let mut g = self.transition.lock();
        let before = g.len();
        g.retain(|(i, _)| *i != id);
        g.len() != before
    }

    /// `devfreq_register_opp_notifier`: re-read the available OPP range and
    /// re-evaluate whenever the table changes (`devfreq_notifier_call`).
    pub fn register_opp_notifier(&self) -> Result<(), FsError> {
        let weak = self.this.clone();
        let id = self
            .opp_table
            .register_notifier(Arc::new(move |_: OppEvent, _: &Opp| {
                if let Some(df) = weak.upgrade() {
                    df.opp_changed();
                }
            }));
        let mut r = self.regs.lock();
        if let Some(old) = r.opp_nb.replace(id) {
            self.opp_table.unregister_notifier(old);
        }
        Ok(())
    }

    /// `devfreq_unregister_opp_notifier`.
    pub fn unregister_opp_notifier(&self) -> Result<(), FsError> {
        let id = self.regs.lock().opp_nb.take().ok_or(FsError::NotFound)?;
        self.opp_table.unregister_notifier(id);
        Ok(())
    }

    /// `devfreq_notifier_call`.
    fn opp_changed(&self) {
        let mut st = self.state.lock();
        st.scaling_min_freq = self.opp_table.find_freq_ceil(0).map_or(0, |o| o.freq());
        if st.scaling_min_freq == 0 {
            return;
        }
        st.scaling_max_freq = self
            .opp_table
            .find_freq_floor(u64::MAX)
            .map_or(0, |o| o.freq());
        if st.scaling_max_freq == 0 {
            st.scaling_max_freq = u64::MAX;
            return;
        }
        // Linux logs "failed to update frequency from OPP notifier".
        let _ = self.update_target(&mut st, 0);
    }

    /// Queue a fresh monitor work (`INIT_(DEFERRABLE_)WORK` + queue).
    fn queue_monitor(&self, st: &mut DevfreqState) {
        let work: &'static MonitorWork = Box::leak(Box::new(MonitorWork {
            dw: DelayedWork::new(
                WorkFn::Sync(monitor_run),
                st.timer == DevfreqTimer::Deferrable,
            ),
            df: self.this.clone(),
        }));
        st.monitor = Some(work as *const MonitorWork as usize);
        // SAFETY: leaked; freed only by `cancel_monitor` after taking it
        // off the queue, or by its own last run.
        unsafe {
            queue_delayed_work(
                devfreq_wq(),
                &work.dw,
                narf_time::timer::msecs_to_jiffies(u64::from(st.polling_ms)),
            )
        };
    }

    /// `cancel_delayed_work_sync(&devfreq->work)`, from the device's side:
    /// the work stops being the live monitor; a pending one is taken off
    /// its timer and freed here, a running one frees itself when it finds
    /// it is no longer live (it needs the lock this caller holds).
    fn cancel_monitor(st: &mut DevfreqState) {
        if let Some(addr) = st.monitor.take() {
            // SAFETY: a live monitor work is alive: it frees itself only
            // after finding it is not live, under the lock held here.
            let work = unsafe { &*(addr as *const MonitorWork) };
            if cancel_delayed_work(&work.dw) {
                // SAFETY: it was pending and is now off its timer and
                // worklist, so it will not run; nothing else refers to it.
                drop(unsafe { Box::from_raw(addr as *mut MonitorWork) });
            }
        }
    }

    /// `devfreq_monitor_start`.
    pub fn monitor_start(&self) {
        let mut st = self.state.lock();
        if st.irq_driven() {
            return;
        }
        if st.monitor.is_none() && st.polling_ms != 0 {
            self.queue_monitor(&mut st);
        }
        st.stop_polling = false;
    }

    /// `devfreq_monitor_stop`.
    pub fn monitor_stop(&self) {
        let mut st = self.state.lock();
        if st.irq_driven() || st.stop_polling {
            return;
        }
        st.stop_polling = true;
        Self::cancel_monitor(&mut st);
    }

    /// `devfreq_monitor_suspend`: close the statistics and stop polling.
    pub fn monitor_suspend(&self) {
        let mut st = self.state.lock();
        if st.stop_polling {
            return;
        }
        let prev = st.previous_freq;
        let _ = self.update_status(&mut st, prev);
        st.stop_polling = true;
        if st.irq_driven() {
            return;
        }
        Self::cancel_monitor(&mut st);
    }

    /// `devfreq_monitor_resume`.
    pub fn monitor_resume(&self) {
        let mut st = self.state.lock();
        if !st.irq_driven() {
            if !st.stop_polling {
                return;
            }
            if st.monitor.is_none() && st.polling_ms != 0 {
                self.queue_monitor(&mut st);
            }
        }
        st.stats.last_update = narf_time::timer::jiffies();
        st.stop_polling = false;
        if let Some(Ok(f)) = self.dev.get_cur_freq() {
            st.previous_freq = f;
        }
    }

    /// `devfreq_update_interval`.
    pub fn update_interval(&self, delay: u32) {
        let mut st = self.state.lock();
        let cur = st.polling_ms;
        st.polling_ms = delay;
        if st.irq_driven() || st.stop_polling {
            return;
        }
        if delay == 0 {
            Self::cancel_monitor(&mut st);
            return;
        }
        if cur == 0 {
            if st.monitor.is_none() {
                self.queue_monitor(&mut st);
            }
            return;
        }
        if cur > delay {
            Self::cancel_monitor(&mut st);
            if !st.stop_polling {
                self.queue_monitor(&mut st);
            }
        }
    }

    /// Whether a monitor work is live (`delayed_work_pending`, roughly).
    pub fn monitor_active(&self) -> bool {
        self.state.lock().monitor.is_some()
    }

    /// `devfreq_suspend_device`: nested; the first call suspends the
    /// governor and moves to the suspend OPP.
    pub fn suspend_device(self: &Arc<Self>) -> Result<(), FsError> {
        // `atomic_inc_return(..) > 1`.
        if self.suspend_count.fetch_add(1, Ordering::AcqRel) >= 1 {
            return Ok(());
        }
        let gov = self.state.lock().governor.clone();
        if let Some(g) = gov {
            g.event_handler(self, GovEvent::Suspend)?;
        }
        let mut st = self.state.lock();
        if st.suspend_freq != 0 {
            let f = st.suspend_freq;
            self.set_target(&mut st, f, 0)?;
        }
        Ok(())
    }

    /// `devfreq_resume_device`: the last call restores the frequency and
    /// resumes the governor.
    pub fn resume_device(self: &Arc<Self>) -> Result<(), FsError> {
        // `atomic_dec_return(..) >= 1`.
        if self.suspend_count.fetch_sub(1, Ordering::AcqRel) > 1 {
            return Ok(());
        }
        {
            let mut st = self.state.lock();
            if st.resume_freq != 0 {
                let f = st.resume_freq;
                self.set_target(&mut st, f, 0)?;
            }
        }
        let gov = self.state.lock().governor.clone();
        if let Some(g) = gov {
            g.event_handler(self, GovEvent::Resume)?;
        }
        Ok(())
    }

    /// `governor_store` without the parsing: switch to the governor
    /// `name`. `-EINVAL` without a current governor, for an unknown name,
    /// or when either governor is immutable; the old governor's STOP
    /// error is returned as is. A new governor that fails to START is
    /// replaced by the old one again (and that is not an error, as in
    /// Linux); if the old one fails too the device is left without one.
    pub fn set_governor(self: &Arc<Self>, name: &str) -> Result<(), FsError> {
        let _l = LIST_LOCK.lock();
        let cur = self
            .state
            .lock()
            .governor
            .clone()
            .ok_or(FsError::InvalidData)?;
        let new = find_governor(name).ok_or(FsError::InvalidData)?;
        if same_governor(&cur, &new) {
            return Ok(());
        }
        if cur.flags() & DEVFREQ_GOV_FLAG_IMMUTABLE != 0
            || new.flags() & DEVFREQ_GOV_FLAG_IMMUTABLE != 0
        {
            return Err(FsError::InvalidData);
        }
        cur.event_handler(self, GovEvent::Stop)?;
        self.state.lock().governor = Some(new.clone());
        if new.event_handler(self, GovEvent::Start).is_err() {
            self.state.lock().governor = Some(cur.clone());
            if let Err(e) = cur.event_handler(self, GovEvent::Start) {
                self.state.lock().governor = None;
                sysfs::update_gov_attrs(self);
                return Err(e);
            }
        }
        sysfs::update_gov_attrs(self);
        Ok(())
    }

    /// `polling_interval_store` without the parsing.
    pub fn set_polling_interval(self: &Arc<Self>, ms: u32) -> Result<(), FsError> {
        let _l = LIST_LOCK.lock();
        let gov = self.state.lock().governor.clone();
        let Some(gov) = gov.filter(|g| g.attrs() & DEVFREQ_GOV_ATTR_POLLING_INTERVAL != 0) else {
            return Err(FsError::InvalidData);
        };
        // Linux ignores the handler's result here.
        let _ = gov.event_handler(self, GovEvent::UpdateInterval(ms));
        Ok(())
    }

    /// `timer_store` without the parsing: a new timer restarts the
    /// governor.
    pub fn set_timer(self: &Arc<Self>, timer: DevfreqTimer) -> Result<(), FsError> {
        let _l = LIST_LOCK.lock();
        let gov = self.state.lock().governor.clone();
        let Some(gov) = gov.filter(|g| g.attrs() & DEVFREQ_GOV_ATTR_TIMER != 0) else {
            return Err(FsError::InvalidData);
        };
        {
            let mut st = self.state.lock();
            if st.timer == timer {
                return Ok(());
            }
            st.timer = timer;
        }
        gov.event_handler(self, GovEvent::Stop)?;
        gov.event_handler(self, GovEvent::Start)
    }

    /// The `min_freq` sysfs request (`user_min_freq_req`), Hz → kHz
    /// rounded down. `-EAGAIN` before the request exists.
    pub fn set_user_min_freq(&self, hz: u64) -> Result<(), FsError> {
        let req = self
            .regs
            .lock()
            .user_min
            .clone()
            .ok_or(FsError::WouldBlock)?;
        req.update_dev_pm_qos((hz / HZ_PER_KHZ) as i32);
        Ok(())
    }

    /// The `max_freq` sysfs request (`user_max_freq_req`), Hz → kHz
    /// rounded up so the interval never shrinks; 0 lifts it. `-EINVAL`
    /// before the request exists.
    pub fn set_user_max_freq(&self, hz: u64) -> Result<(), FsError> {
        let req = self
            .regs
            .lock()
            .user_max
            .clone()
            .ok_or(FsError::InvalidData)?;
        let khz = if hz != 0 {
            div_round_up_khz(hz) as i32
        } else {
            FREQ_QOS_MAX_DEFAULT_VALUE
        };
        req.update_dev_pm_qos(khz);
        Ok(())
    }
}

/// `qos_notifier_call`.
fn qos_changed(weak: &Weak<Devfreq>) {
    if let Some(df) = weak.upgrade() {
        // Linux logs "failed to update frequency from PM QoS".
        let _ = df.update_devfreq();
    }
}

/// `devfreq_add_device(dev, profile, governor_name, data)`.
///
/// `-EINVAL` for an empty name or one already registered, a timer out
/// of range, an OPP table with no available point, or an unknown
/// governor; the governor's START error otherwise. On success the device
/// is at `/sys/class/devfreq/<name>` with its governor started.
pub fn devfreq_add_device(
    dev: Arc<dyn DevfreqDevice>,
    cfg: DevfreqConfig,
) -> Result<Arc<Devfreq>, FsError> {
    init();
    if cfg.name.is_empty() || find_device(&cfg.name).is_some() {
        return Err(FsError::InvalidData);
    }
    let table = cfg.opp_table;
    // `set_freq_table`, unless the profile brings one.
    let freq_table = match cfg.profile.freq_table {
        Some(t) if !t.is_empty() => t,
        _ => {
            let count = table.count();
            if count == 0 {
                return Err(FsError::InvalidData);
            }
            let mut t = Vec::with_capacity(count);
            let mut freq = 0u64;
            for _ in 0..count {
                let opp = table
                    .find_freq_ceil(freq)
                    .map_err(|_| FsError::InvalidData)?;
                freq = opp.freq();
                t.push(freq);
                freq = freq.wrapping_add(1);
            }
            t
        }
    };
    // `find_available_min_freq` / `find_available_max_freq`.
    let scaling_min_freq = table.find_freq_ceil(0).map_or(0, |o| o.freq());
    let scaling_max_freq = table.find_freq_floor(u64::MAX).map_or(0, |o| o.freq());
    if scaling_min_freq == 0 || scaling_max_freq == 0 {
        return Err(FsError::InvalidData);
    }
    let max_state = freq_table.len();
    let initial = cfg.profile.initial_freq;
    let df = Arc::new_cyclic(|this| Devfreq {
        name: cfg.name,
        this: this.clone(),
        dev,
        freq_table,
        data: cfg.data,
        is_cooling_device: cfg.profile.is_cooling_device,
        qos: FreqQos::new(),
        state: IrqSafeSpinLock::new(DevfreqState {
            governor: None,
            previous_freq: initial,
            scaling_min_freq,
            scaling_max_freq,
            suspend_freq: table.suspend_freq(),
            resume_freq: 0,
            polling_ms: cfg.profile.polling_ms,
            timer: cfg.profile.timer,
            stop_polling: false,
            monitor: None,
            last_status: DevStatus {
                current_frequency: initial,
                ..DevStatus::default()
            },
            stats: Stats {
                total_trans: 0,
                trans_table: alloc::vec![0; max_state * max_state],
                time_in_state: alloc::vec![0; max_state],
                last_update: narf_time::timer::jiffies(),
            },
            user: None,
            passive_nb: None,
            cpu_data: Vec::new(),
        }),
        opp_table: table,
        transition: IrqSafeSpinLock::new(Vec::new()),
        next_id: AtomicU64::new(1),
        suspend_count: AtomicI32::new(0),
        regs: IrqSafeSpinLock::new(Regs::default()),
    });
    // `device_register`.
    let node = sysfs::add(&df, cfg.parent.as_ref());
    df.regs.lock().sysfs = Some(node);
    // `dev_pm_qos_add_request` x2 + `dev_pm_qos_add_notifier` x2.
    let reqs = df.qos.add_request(FreqQosType::Min, 0).and_then(|min| {
        let max = df
            .qos
            .add_request(FreqQosType::Max, FREQ_QOS_MAX_DEFAULT_VALUE)?;
        Ok((min, max))
    });
    let (min, max) = match reqs {
        Ok(r) => r,
        Err(e) => {
            release(&df);
            return Err(e);
        }
    };
    let mut ids = Vec::new();
    for ty in [FreqQosType::Min, FreqQosType::Max] {
        let weak = Arc::downgrade(&df);
        ids.push(
            df.qos
                .add_notifier(ty, Arc::new(move |_| qos_changed(&weak))),
        );
    }
    {
        let mut r = df.regs.lock();
        r.user_min = Some(Arc::new(min));
        r.user_max = Some(Arc::new(max));
        r.qos_nb = ids;
    }
    let started = {
        let _l = LIST_LOCK.lock();
        match find_governor(&cfg.governor) {
            None => Err(FsError::InvalidData),
            Some(gov) => {
                df.state.lock().governor = Some(gov.clone());
                match gov.event_handler(&df, GovEvent::Start) {
                    Ok(()) => {
                        sysfs::update_gov_attrs(&df);
                        DEVICES.lock().push(df.clone());
                        Ok(())
                    }
                    Err(e) => {
                        // Not started: nothing for STOP to undo.
                        df.state.lock().governor = None;
                        Err(e)
                    }
                }
            }
        }
    };
    if let Err(e) = started {
        release(&df);
        return Err(e);
    }
    if df.is_cooling_device {
        if let Ok(c) = cooling::register(&df) {
            df.regs.lock().cooling = Some(c);
        }
    }
    pm_hook_update();
    Ok(df)
}

/// `device_unregister` + `devfreq_dev_release`: sysfs, QoS, the OPP
/// notifier, the list and `profile->exit`.
fn release(df: &Arc<Devfreq>) {
    let regs = {
        let mut r = df.regs.lock();
        if r.removed {
            return;
        }
        let regs = core::mem::take(&mut *r);
        r.removed = true;
        regs
    };
    if let Some(node) = regs.sysfs {
        sysfs::remove(node);
    }
    DEVICES.lock().retain(|d| !Arc::ptr_eq(d, df));
    for id in regs.qos_nb {
        df.qos.remove_notifier(id);
    }
    drop(regs.user_max);
    drop(regs.user_min);
    if let Some(id) = regs.opp_nb {
        df.opp_table.unregister_notifier(id);
    }
    df.dev.exit();
}

/// `devfreq_remove_device`: the cooling device, the governor's STOP, then
/// the device itself.
pub fn devfreq_remove_device(df: &Arc<Devfreq>) -> Result<(), FsError> {
    if df.regs.lock().removed {
        return Err(FsError::InvalidData);
    }
    let cool = df.regs.lock().cooling.take();
    if let Some((_, handle)) = cool {
        cooling::unregister(&handle);
    }
    let gov = df.state.lock().governor.clone();
    if let Some(g) = gov {
        let _ = g.event_handler(df, GovEvent::Stop);
    }
    release(df);
    pm_hook_update();
    Ok(())
}

/// `devfreq_suspend`: every device, newest first. Failures are logged by
/// Linux and skipped.
pub fn devfreq_suspend() {
    let _l = LIST_LOCK.lock();
    for df in devices().iter().rev() {
        let _ = df.suspend_device();
    }
}

/// `devfreq_resume`: every device, newest first.
pub fn devfreq_resume() {
    let _l = LIST_LOCK.lock();
    for df in devices().iter().rev() {
        let _ = df.resume_device();
    }
}

/// The `device_pm` entry that runs [`devfreq_suspend`] / [`devfreq_resume`]
/// (Linux calls them from `dpm_suspend` / `dpm_resume`). Registered while
/// a device exists, so its slot follows the first device's driver: it
/// suspends before and resumes after it.
const PM_NAME: &str = "devfreq";
static PM_REGISTERED: IrqSafeSpinLock<bool> = IrqSafeSpinLock::new(false);

fn pm_suspend() -> Result<(), crate::device_pm::DeviceSuspendError> {
    devfreq_suspend();
    Ok(())
}

fn pm_resume() -> Result<(), crate::device_pm::DeviceSuspendError> {
    devfreq_resume();
    Ok(())
}

fn pm_hook_update() {
    let any = !DEVICES.lock().is_empty();
    let mut reg = PM_REGISTERED.lock();
    if any && !*reg {
        crate::device_pm::register_device_pm(PM_NAME, pm_suspend, pm_resume);
        *reg = true;
    } else if !any && *reg {
        crate::device_pm::unregister_device_pm(PM_NAME);
        *reg = false;
    }
}

/// A CPU frequency policy as the passive governor follows it.
#[derive(Clone, Debug)]
pub struct CpufreqPolicy {
    /// `cpumask_first(policy->related_cpus)`.
    pub first_cpu: u32,
    /// `policy->cur`, kHz.
    pub cur_khz: u32,
    /// `policy->cpuinfo.min_freq`, kHz.
    pub min_khz: u32,
    /// `policy->cpuinfo.max_freq`, kHz.
    pub max_khz: u32,
    /// The policy CPU's OPP table (`dev_pm_opp_get_opp_table(cpu_dev)`).
    pub opp_table: Option<Arc<OppTable>>,
}

/// What the passive governor reads the CPU frequency from: a cpufreq
/// backend that keeps per-policy frequencies and CPU OPP tables.
pub trait CpufreqSource: Send + Sync {
    /// The policy of every possible CPU (one entry per policy). `None`
    /// when a possible CPU has no policy yet.
    fn policies(&self) -> Option<Vec<CpufreqPolicy>>;
}

static CPUFREQ: IrqSafeSpinLock<Option<Arc<dyn CpufreqSource>>> = IrqSafeSpinLock::new(None);
/// The passive devices following the CPU (`CPUFREQ_TRANSITION_NOTIFIER`
/// registrations).
static CPUFREQ_FOLLOWERS: IrqSafeSpinLock<Vec<Weak<Devfreq>>> = IrqSafeSpinLock::new(Vec::new());

/// Install (or remove) the cpufreq backend passive devices follow.
pub fn set_cpufreq_source(src: Option<Arc<dyn CpufreqSource>>) {
    *CPUFREQ.lock() = src;
}

fn cpufreq_source() -> Option<Arc<dyn CpufreqSource>> {
    CPUFREQ.lock().clone()
}

/// A cpufreq `CPUFREQ_POSTCHANGE`: the policy whose first CPU is
/// `first_cpu` now runs at `new_khz` (`cpufreq_passive_notifier_call`).
pub fn cpufreq_postchange(first_cpu: u32, new_khz: u32) {
    let followers: Vec<Arc<Devfreq>> = {
        let mut g = CPUFREQ_FOLLOWERS.lock();
        g.retain(|w| w.strong_count() > 0);
        g.iter().filter_map(Weak::upgrade).collect()
    };
    for df in followers {
        let mut st = df.state.lock();
        let Some(i) = st.cpu_data.iter().position(|c| c.first_cpu == first_cpu) else {
            continue;
        };
        let old = st.cpu_data[i].cur_freq;
        if old == new_khz {
            continue;
        }
        st.cpu_data[i].cur_freq = new_khz;
        if df.update_target(&mut st, u64::from(new_khz)).is_err() {
            st.cpu_data[i].cur_freq = old;
        }
    }
}
