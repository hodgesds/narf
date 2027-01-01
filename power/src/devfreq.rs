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
//! controller, bus monitor, interconnect provider or SCMI performance
//! domain, on either architecture (on x86 Linux almost nothing uses
//! devfreq either: amdgpu and i915 have their own interfaces). So
//! `/sys/class/devfreq` exists and is empty, as on such a Linux system;
//! the framework is exercised by the kernel-test fake device only. A
//! passive device that follows the CPU needs a [`CpufreqSource`]
//! (per-policy frequencies and CPU OPP tables). [`crate::cpufreq_policy`]
//! installs none, for there is no such device: one fails to start with
//! `-EPROBE_DEFER` ([`FsError::WouldBlock`]), as Linux's does without a
//! policy.
//!
//! # Locking
//!
//! `devfreq->lock` is an async FIFO mutex ([`narf_lib::mutex::Mutex`]),
//! held, as in Linux, across the governor's `get_target_freq` and the
//! driver's `target`, `get_dev_status` and `get_cur_freq`. Those callbacks
//! are futures and may sleep (a PLL relock, a regulator ramp, a firmware
//! message): no spinlock is held and interrupts stay as the caller had
//! them. [`DevfreqGuard`] is the held lock; whatever needs it (a
//! governor's `get_target_freq`, `update_target`) takes the guard.
//!
//! The fields that sysfs reads, the statistics and the monitor bookkeeping
//! live behind a separate IRQ-safe spinlock, taken only for short copies
//! and updates that never span a callback or an `.await`; so `cur_freq`
//! (without `get_cur_freq`), `target_freq`, `min_freq`, `max_freq`,
//! `trans_stat` and `devfreq_summary` never wait for a driver. The fields
//! that change a frequency decision change only with the mutex held.
//!
//! Lock order, outermost first:
//! 1. `devfreq_list_lock` (an async mutex): device add and remove, governor
//!    switches, `timer` and `polling_interval` stores, governor
//!    registration, the system suspend pass. Held across governor START /
//!    STOP, which take device locks.
//! 2. A device's mutex; a passive parent's before its children's (a
//!    parent's transition notifiers run under its lock and take the
//!    child's, `mutex_lock_nested`). Nothing takes `devfreq_list_lock`
//!    while holding a device mutex.
//! 3. Spinlocks, leaves only: the device list, the governor list, a
//!    device's state, notifier lists and deferred-update slot, the
//!    frequency QoS, OPP tables, the thermal registry.
//!
//! A frequency QoS or OPP change can come from a context that cannot sleep
//! (the thermal registry drives cooling devices under its spinlock), so
//! its notifier only queues a re-evaluation on `devfreq_wq`; the next
//! update of the device, that work or [`Devfreq::flush_pending_update`]
//! (which the `min_freq` / `max_freq` stores call, so a write returns
//! with the new frequency set, as in Linux) applies it. Linux runs that
//! re-evaluation in the notifier itself.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU64, Ordering};

use narf_bus::opp::{Opp, OppError, OppEvent, OppTable};
use narf_filesystem::FsError;
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_arena::{TcbString, TcbVec};
use narf_scheduler::workqueue::{
    alloc_workqueue, cancel_delayed_work, queue_delayed_work, DelayedWork, WorkFn, WorkFuture,
    WorkRef, Workqueue, WQ_FREEZABLE, WQ_MEM_RECLAIM, WQ_UNBOUND,
};

use narf_lib::tcb_arena::{TcbArc, TcbWeak};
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

/// A driver or governor callback that may sleep.
pub type DevfreqFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, FsError>> + Send + 'a>>;

/// A transition notifier's run.
pub type NotifyFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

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
/// caller holds).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DevfreqFreqs {
    pub old: u64,
    pub new: u64,
    pub previous: u64,
}

/// A transition notifier (`devfreq_register_notifier(...,
/// DEVFREQ_TRANSITION_NOTIFIER)`). Its future runs with the notifying
/// device's lock held and may sleep (an SRCU chain in Linux).
pub type TransitionNotifier =
    TcbArc<dyn Fn(Transition, DevfreqFreqs) -> NotifyFuture + Send + Sync>;

/// `struct devfreq_dev_status`: busy and total time since the last
/// sample (any unit), and the frequency during it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DevStatus {
    pub total_time: u64,
    pub busy_time: u64,
    pub current_frequency: u64,
}

/// The callbacks of `struct devfreq_dev_profile`. `target`,
/// `get_dev_status` and `get_cur_freq` run with the device lock (a mutex)
/// held and no spinlock, and may sleep; they must not re-enter their own
/// device's lock.
pub trait DevfreqDevice: Send + Sync {
    /// `target`: switch to `freq` (a floor, or with
    /// [`DEVFREQ_FLAG_LEAST_UPPER_BOUND`] a ceiling); resolves to the
    /// frequency actually set.
    fn target(&self, freq: u64, flags: u32) -> DevfreqFuture<'_, u64>;
    /// `get_dev_status`: the load since the last call. `None` when the
    /// device has no such callback (the load governors fail with
    /// `-EINVAL`).
    fn get_dev_status(&self) -> Option<DevfreqFuture<'_, DevStatus>> {
        None
    }
    /// `get_cur_freq`: the frequency read back from the hardware; `None`
    /// without the callback.
    fn get_cur_freq(&self) -> Option<DevfreqFuture<'_, u64>> {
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
    /// Domain the monitor and deferred re-evaluation works run in
    /// (#4011 S4). The callbacks are the registering driver's, so
    /// the domain is the driver's to declare — a GPU devfreq device
    /// declares DRIVER_2, as its service tasks do. `FRAME` (the
    /// default) is unscoped, exactly as before. Declaring one is
    /// the census audit: the governor and device callbacks must not
    /// touch another domain's tagged heap, private slot or confined
    /// BPF window.
    pub domain: narf_lib::id::DomainId,
}

impl Default for DevfreqProfile {
    fn default() -> Self {
        DevfreqProfile {
            initial_freq: 0,
            polling_ms: 0,
            timer: DevfreqTimer::Deferrable,
            freq_table: None,
            is_cooling_device: false,
            domain: narf_lib::id::DomainId::FRAME,
        }
    }
}

/// `struct devfreq_simple_ondemand_data`; 0 keeps the default (90 / 5).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct OndemandData {
    pub upthreshold: u32,
    pub downdifferential: u32,
}

/// `devfreq_passive_data::get_target_freq`: a driver's own mapping, with
/// the device lock held; resolves to the frequency.
pub type PassiveTargetFn =
    TcbArc<dyn for<'a> Fn(&'a DevfreqGuard<'a>, u64) -> DevfreqFuture<'a, u64> + Send + Sync>;

/// `enum devfreq_parent_dev_type`.
#[derive(Clone, Debug)]
pub enum PassiveParent {
    /// `DEVFREQ_PARENT_DEV`.
    Devfreq(TcbArc<Devfreq>),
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
    /// `get_target_freq`, with the device lock held (`g`): `hint` is the
    /// caller's frequency (a passive parent's new one, else 0); resolves to
    /// the frequency the governor wants.
    fn get_target_freq<'a>(&'a self, g: &'a DevfreqGuard<'a>, hint: u64) -> DevfreqFuture<'a, u64>;
    /// `event_handler`, without the device lock (the handler takes it).
    fn event_handler<'a>(
        &'a self,
        df: &'a TcbArc<Devfreq>,
        event: GovEvent,
    ) -> DevfreqFuture<'a, ()>;
}

/// `struct devfreq_stats`.
#[derive(Clone, Debug, Default)]
struct Stats {
    total_trans: u32,
    /// `max_state * max_state`, `[from * max_state + to]`.
    trans_table: TcbVec<u32>,
    /// Jiffies per level.
    time_in_state: TcbVec<u64>,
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

/// The fields of `struct devfreq` behind the state spinlock. Those that
/// steer a frequency decision change only with the device mutex held too.
struct DevfreqState {
    governor: Option<TcbArc<dyn Governor>>,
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
    cpu_data: TcbVec<CpuData>,
    /// Released: no callback runs any more.
    removed: bool,
}

impl core::fmt::Debug for DevfreqState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevfreqState")
            .field("governor", &self.governor.as_ref().map(|g| g.name()))
            .field("previous_freq", &self.previous_freq)
            .field("polling_ms", &self.polling_ms)
            .field("stop_polling", &self.stop_polling)
            .finish_non_exhaustive()
    }
}

impl DevfreqState {
    fn irq_driven(&self) -> bool {
        self.governor
            .as_ref()
            .is_some_and(|g| g.flags() & DEVFREQ_GOV_FLAG_IRQ_DRIVEN != 0)
    }
}

/// A re-evaluation queued by a QoS or OPP notifier.
#[derive(Default)]
struct Deferred {
    /// The queued work's address.
    pending: Option<usize>,
    /// An OPP changed availability: re-read the available range first.
    opp: bool,
    /// The device is gone: queue nothing.
    removed: bool,
}

/// What a device holds besides its state: sysfs nodes, QoS requests and
/// notifier registrations.
#[derive(Default)]
struct Regs {
    sysfs: Option<sysfs::Node>,
    user_min: Option<Arc<FreqQosRequest>>,
    user_max: Option<Arc<FreqQosRequest>>,
    qos_nb: TcbVec<u64>,
    opp_nb: Option<u64>,
    /// The cooling device and the handle it was registered under.
    cooling: Option<(
        Arc<cooling::DevfreqCooling>,
        Arc<dyn crate::thermal::CoolingDevice>,
    )>,
}

/// `struct devfreq`.
pub struct Devfreq {
    /// `dev_name(devfreq->dev.parent)`, also the device's own name.
    name: TcbString,
    this: TcbWeak<Devfreq>,
    dev: TcbArc<dyn DevfreqDevice>,
    opp_table: Arc<OppTable>,
    /// `freq_table[max_state]`, fixed at registration.
    freq_table: TcbVec<u64>,
    data: GovernorData,
    is_cooling_device: bool,
    /// Declared domain of the monitor/deferred works; see
    /// [`DevfreqProfile::domain`].
    domain: narf_lib::id::DomainId,
    /// The parent device's frequency QoS.
    qos: Arc<FreqQos>,
    /// `devfreq->lock`.
    mutex: Mutex<()>,
    state: IrqSafeSpinLock<DevfreqState>,
    transition: IrqSafeSpinLock<TcbVec<(u64, TransitionNotifier)>>,
    deferred: IrqSafeSpinLock<Deferred>,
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

/// `devfreq->lock` held: what may call the governor and the driver.
pub struct DevfreqGuard<'a> {
    df: &'a Devfreq,
    _lock: MutexGuard<'a, ()>,
}

impl core::fmt::Debug for DevfreqGuard<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevfreqGuard")
            .field("devfreq", &self.df.name)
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
    pub parent: Option<TcbArc<narf_filesystem::sysfs::Kobject>>,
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

fn same_governor(a: &TcbArc<dyn Governor>, b: &TcbArc<dyn Governor>) -> bool {
    TcbArc::as_ptr(a) as *const () == TcbArc::as_ptr(b) as *const ()
}

/// `devfreq_list`, oldest first (Linux prepends; its walks are mirrored).
static DEVICES: SharedRegistryLock<TcbVec<TcbArc<Devfreq>>> =
    SharedRegistryLock::new(TcbVec::new());
/// `devfreq_governor_list`, newest first (`list_add`).
static GOVERNORS: SharedRegistryLock<TcbVec<TcbArc<dyn Governor>>> =
    SharedRegistryLock::new(TcbVec::new());
/// `devfreq_list_lock`'s serialising role (see the module docs).
static LIST_LOCK: Mutex<()> = Mutex::new(());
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
        // No device can run before this, so there is nothing to restart.
        let mut g = GOVERNORS.lock();
        for gov in governors::builtin() {
            if !g.iter().any(|x| name_eq(x.name(), gov.name())) {
                g.insert(0, gov);
            }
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
fn find_governor(name: &str) -> Option<TcbArc<dyn Governor>> {
    GOVERNORS
        .lock()
        .iter()
        .find(|g| name_eq(g.name(), name))
        .cloned()
}

/// The registered governors, newest first.
pub fn governors() -> Vec<TcbArc<dyn Governor>> {
    GOVERNORS.lock().iter().cloned().collect()
}

/// The registered devices, oldest first.
pub fn devices() -> Vec<TcbArc<Devfreq>> {
    DEVICES.lock().iter().cloned().collect()
}

/// The device named `name`.
pub fn find_device(name: &str) -> Option<TcbArc<Devfreq>> {
    DEVICES
        .lock()
        .iter()
        .find(|d| d.name.as_str() == name)
        .cloned()
}

/// `devfreq_add_governor`: `-EINVAL` when the name is taken. Devices
/// already running a governor of that name restart on the new one.
pub async fn devfreq_add_governor(governor: TcbArc<dyn Governor>) -> Result<(), FsError> {
    init();
    narf_memory::debug_assert_shared(&*governor);
    let _l = LIST_LOCK.lock().await;
    {
        let mut g = GOVERNORS.lock();
        if g.iter().any(|x| name_eq(x.name(), governor.name())) {
            return Err(FsError::InvalidData);
        }
        g.insert(0, governor.clone());
    }
    for df in devices().iter().rev() {
        let Some(cur) = df.governor() else { continue };
        if !name_eq(cur.name(), governor.name()) {
            continue;
        }
        let _ = cur.event_handler(df, GovEvent::Stop).await;
        df.swap_governor(Some(governor.clone())).await;
        let _ = governor.event_handler(df, GovEvent::Start).await;
    }
    Ok(())
}

/// `devfreq_remove_governor`: devices running it stop and are left
/// without a governor. `-ENODEV` when it is not registered.
pub async fn devfreq_remove_governor(name: &str) -> Result<(), FsError> {
    let _l = LIST_LOCK.lock().await;
    let gov = find_governor(name).ok_or(FsError::NoDevice)?;
    for df in devices().iter().rev() {
        if df.governor().is_some_and(|c| same_governor(&c, &gov)) {
            let _ = gov.event_handler(df, GovEvent::Stop).await;
            df.swap_governor(None).await;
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

/// A delayed work on `devfreq_wq` (the monitor, or a deferred
/// re-evaluation): one per queueing, freed by whoever takes it off the
/// queue while it is still pending, or by its own run once it is no
/// longer the device's live one. Its run takes the device lock first, so
/// liveness is decided under that lock.
#[repr(C)]
struct DevfreqWork {
    /// First field: the work function's `WorkRef` is this struct.
    dw: DelayedWork,
    df: TcbWeak<Devfreq>,
}

impl DevfreqWork {
    /// Leak a new work running `f`.
    fn leak(
        f: fn(WorkRef) -> WorkFuture,
        deferrable: bool,
        df: TcbWeak<Devfreq>,
        domain: narf_lib::id::DomainId,
    ) -> usize {
        // Shared: the wheel and the workqueue link it, whichever protection
        // domain the driver runs in.
        let w: &'static DevfreqWork = Box::leak(narf_lib::sync::with_shared_alloc(|| {
            Box::new(DevfreqWork {
                dw: DelayedWork::new_in_domain(WorkFn::Async(f), deferrable, domain),
                df,
            })
        }));
        w as *const DevfreqWork as usize
    }

    /// The work at `addr`.
    ///
    /// # Safety
    /// `addr` came from [`Self::leak`] and the work is not freed yet.
    unsafe fn at<'a>(addr: usize) -> &'a DevfreqWork {
        // SAFETY: caller contract.
        unsafe { &*(addr as *const DevfreqWork) }
    }

    /// Queue it after `delay` jiffies.
    ///
    /// # Safety
    /// As for [`Self::at`]; it stays allocated while queued (only a
    /// canceller that took it off the queue, or its own run, frees it).
    unsafe fn queue(addr: usize, delay: u64) {
        // SAFETY: caller contract.
        unsafe { queue_delayed_work(devfreq_wq(), &Self::at(addr).dw, delay) };
    }

    /// Take it off the queue; free it if it was pending. A running one is
    /// left to free itself.
    ///
    /// # Safety
    /// As for [`Self::at`], and the caller has just made it stale (no
    /// longer the device's live work) with the device lock held, or before
    /// it was ever queued.
    unsafe fn cancel(addr: usize) {
        // SAFETY: caller contract.
        if cancel_delayed_work(&unsafe { Self::at(addr) }.dw) {
            // SAFETY: it was pending and is now off its timer and worklist,
            // so it will not run; nothing else refers to it.
            drop(unsafe { Box::from_raw(addr as *mut DevfreqWork) });
        }
    }

    /// Free it.
    ///
    /// # Safety
    /// Its own run, once it neither requeued it nor is it live.
    unsafe fn free(addr: usize) {
        // SAFETY: caller contract; the pool never touches a work after
        // calling its function.
        drop(unsafe { Box::from_raw(addr as *mut DevfreqWork) });
    }
}

/// `devfreq_monitor`: re-evaluate, then requeue unless polling stopped.
fn monitor_run(r: WorkRef) -> WorkFuture {
    let addr = r.as_ptr() as usize;
    // SAFETY: running, so alive: a canceller frees only a pending work.
    let df = unsafe { DevfreqWork::at(addr) }.df.clone();
    narf_scheduler::workqueue::work_future(async move {
        let keep = match df.upgrade() {
            None => false,
            Some(df) => {
                let g = df.lock().await;
                if df.state.lock().monitor != Some(addr) {
                    false
                } else {
                    // Linux logs "dvfs failed with (%d) error" and goes on.
                    let _ = g.update_target(0).await;
                    let requeue = {
                        let mut st = df.state.lock();
                        if st.stop_polling || st.polling_ms == 0 {
                            st.monitor = None;
                            None
                        } else {
                            Some(st.polling_ms)
                        }
                    };
                    match requeue {
                        None => false,
                        Some(ms) => {
                            // SAFETY: live under the lock held here, so
                            // alive; it stays allocated while queued.
                            unsafe {
                                DevfreqWork::queue(
                                    addr,
                                    narf_time::timer::msecs_to_jiffies(u64::from(ms)),
                                )
                            };
                            true
                        }
                    }
                }
            }
        };
        if !keep {
            // SAFETY: not requeued, and stale or no longer the live
            // monitor, so nothing else reaches it.
            unsafe { DevfreqWork::free(addr) };
        }
    })
}

/// The deferred re-evaluation a QoS or OPP notifier queued
/// (`qos_notifier_call` / `devfreq_notifier_call`).
fn deferred_run(r: WorkRef) -> WorkFuture {
    let addr = r.as_ptr() as usize;
    // SAFETY: running, so alive: a canceller frees only a pending work.
    let df = unsafe { DevfreqWork::at(addr) }.df.clone();
    narf_scheduler::workqueue::work_future(async move {
        if let Some(df) = df.upgrade() {
            let g = df.lock().await;
            let mine = {
                let mut d = df.deferred.lock();
                if d.pending == Some(addr) {
                    d.pending = None;
                    Some(core::mem::take(&mut d.opp))
                } else {
                    None
                }
            };
            if let Some(opp) = mine {
                // Linux logs "failed to update frequency from PM QoS" (or
                // "from OPP notifier").
                let _ = g.apply_deferred(opp).await;
            }
        }
        // SAFETY: never requeued; taken (or stale) under the lock, so
        // nothing else reaches it.
        unsafe { DevfreqWork::free(addr) };
    })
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

    /// The declared domain of the monitor/deferred works.
    pub fn domain(&self) -> narf_lib::id::DomainId {
        self.domain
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
    /// A change is applied by the device's next update (see
    /// [`Self::flush_pending_update`]).
    pub fn qos(&self) -> &Arc<FreqQos> {
        &self.qos
    }

    /// `mutex_lock(&devfreq->lock)`: sleeps until the lock is free.
    pub async fn lock(&self) -> DevfreqGuard<'_> {
        let lock = self.mutex.lock().await;
        DevfreqGuard {
            df: self,
            _lock: lock,
        }
    }

    /// `previous_freq`: the last frequency set.
    pub fn previous_freq(&self) -> u64 {
        self.state.lock().previous_freq
    }

    /// The current governor.
    pub fn governor(&self) -> Option<TcbArc<dyn Governor>> {
        self.state.lock().governor.clone()
    }

    /// The current governor's name.
    pub fn governor_name(&self) -> Option<&'static str> {
        self.state.lock().governor.as_ref().map(|g| g.name())
    }

    /// `profile->polling_ms`.
    pub fn polling_ms(&self) -> u32 {
        self.state.lock().polling_ms
    }

    /// `last_status`: the last load sample.
    pub fn last_status(&self) -> DevStatus {
        self.state.lock().last_status
    }

    /// The device's sysfs directory.
    pub fn kobject(&self) -> Option<TcbArc<narf_filesystem::sysfs::Kobject>> {
        self.regs.lock().sysfs.as_ref().map(|n| n.kobj.clone())
    }

    /// The thermal cooling device, when `is_cooling_device` registered one.
    pub fn cooling(&self) -> Option<Arc<cooling::DevfreqCooling>> {
        self.regs.lock().cooling.as_ref().map(|c| c.0.clone())
    }

    /// Whether the device was removed.
    pub fn is_removed(&self) -> bool {
        self.state.lock().removed
    }

    /// `devfreq_get_freq_level`.
    fn level(&self, freq: u64) -> Option<usize> {
        self.freq_table.iter().position(|&f| f == freq)
    }

    /// `devfreq_get_freq_range` on a state snapshot: the table's ends,
    /// raised to the QoS floor and lowered to the QoS ceiling (kHz, as C
    /// converts them), then kept inside the available OPPs.
    fn freq_range_of(&self, st: &DevfreqState) -> (u64, u64) {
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

    /// `devfreq_get_freq_range`: `(min, max)` as `min_freq` / `max_freq`
    /// show them.
    pub fn get_freq_range(&self) -> (u64, u64) {
        let st = self.state.lock();
        self.freq_range_of(&st)
    }

    /// `devfreq_update_status` on the state: charge the time since the
    /// last update to the previous level and count a level change to
    /// `freq`.
    fn update_status_of(&self, st: &mut DevfreqState, freq: u64) -> Result<(), FsError> {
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

    /// `devfreq_notify_transition`: each notifier in turn, sleeping as it
    /// needs (the caller holds the device lock).
    async fn notify_transition(&self, t: Transition, freqs: DevfreqFreqs) {
        let list: Vec<TransitionNotifier> = self
            .transition
            .lock()
            .iter()
            .map(|(_, f)| f.clone())
            .collect();
        for f in list {
            f(t, freqs).await;
        }
    }

    /// `update_devfreq`: take the lock and re-evaluate.
    pub async fn update_devfreq(&self) -> Result<(), FsError> {
        let g = self.lock().await;
        g.update_target(0).await
    }

    /// Apply a re-evaluation a QoS or OPP notifier deferred, now, in the
    /// caller's context (Linux applies it in the notifier). The sysfs
    /// `min_freq` / `max_freq` stores call this; a driver that changes a
    /// request from a context that may sleep can too.
    pub async fn flush_pending_update(&self) -> Result<(), FsError> {
        let g = self.lock().await;
        match self.take_deferred() {
            Some(opp) => g.apply_deferred(opp).await,
            None => Ok(()),
        }
    }

    /// Whether a deferred re-evaluation is queued.
    pub fn update_pending(&self) -> bool {
        self.deferred.lock().pending.is_some()
    }

    /// Queue a re-evaluation on `devfreq_wq` (`opp`: re-read the available
    /// OPP range first). Any context; coalesces with one already queued.
    fn queue_deferred(&self, opp: bool) {
        let addr = {
            let mut d = self.deferred.lock();
            if d.removed {
                return;
            }
            d.opp |= opp;
            if d.pending.is_some() {
                return;
            }
            let addr = DevfreqWork::leak(deferred_run, false, self.this.clone(), self.domain);
            d.pending = Some(addr);
            addr
        };
        // Queued outside the slot's lock: a taker that got here first
        // found it not pending and left it to free itself when it runs.
        // SAFETY: just leaked; it frees itself when it runs.
        unsafe { DevfreqWork::queue(addr, 0) };
    }

    /// Take the queued re-evaluation, if any: whether an OPP changed.
    /// Called with the device lock held; any update satisfies it.
    fn take_deferred(&self) -> Option<bool> {
        let (addr, opp) = {
            let mut d = self.deferred.lock();
            let addr = d.pending.take()?;
            (addr, core::mem::take(&mut d.opp))
        };
        // SAFETY: it was the slot's, so alive; now stale under the lock.
        unsafe { DevfreqWork::cancel(addr) };
        Some(opp)
    }

    /// `find_available_min_freq` / `find_available_max_freq` into the
    /// scaling range (`devfreq_notifier_call`): false when the table has
    /// no available point, which skips the update.
    fn refresh_scaling(&self) -> bool {
        let min = self.opp_table.find_freq_ceil(0).map_or(0, |o| o.freq());
        let max = self
            .opp_table
            .find_freq_floor(u64::MAX)
            .map_or(0, |o| o.freq());
        let mut st = self.state.lock();
        st.scaling_min_freq = min;
        if min == 0 {
            return false;
        }
        if max == 0 {
            st.scaling_max_freq = u64::MAX;
            return false;
        }
        st.scaling_max_freq = max;
        true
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
    /// re-evaluate whenever the table changes (`devfreq_notifier_call`,
    /// deferred to `devfreq_wq`).
    pub fn register_opp_notifier(&self) -> Result<(), FsError> {
        let weak = self.this.clone();
        let id = self
            .opp_table
            .register_notifier(Arc::new(move |_: OppEvent, _: &Opp| {
                if let Some(df) = weak.upgrade() {
                    df.queue_deferred(true);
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

    /// Queue a fresh monitor work (`INIT_(DEFERRABLE_)WORK` + queue),
    /// with the device lock held.
    fn queue_monitor(&self, _g: &DevfreqGuard<'_>) {
        let (addr, ms) = {
            let mut st = self.state.lock();
            let addr = DevfreqWork::leak(
                monitor_run,
                st.timer == DevfreqTimer::Deferrable,
                self.this.clone(),
                self.domain,
            );
            st.monitor = Some(addr);
            (addr, st.polling_ms)
        };
        // SAFETY: just leaked and live; freed only by `cancel_monitor`
        // after taking it off the queue, or by its own last run.
        unsafe { DevfreqWork::queue(addr, narf_time::timer::msecs_to_jiffies(u64::from(ms))) };
    }

    /// `cancel_delayed_work_sync(&devfreq->work)`, from the device's side
    /// and with its lock held: the work stops being the live monitor; a
    /// pending one is freed here, a running one frees itself when it gets
    /// the lock and finds it is no longer live.
    fn cancel_monitor(&self, _g: &DevfreqGuard<'_>) {
        let taken = self.state.lock().monitor.take();
        if let Some(addr) = taken {
            // SAFETY: the live monitor is alive (it frees itself only after
            // finding it is not live, under the lock held here).
            unsafe { DevfreqWork::cancel(addr) };
        }
    }

    /// `devfreq_monitor_start`.
    pub async fn monitor_start(&self) {
        let g = self.lock().await;
        let start = {
            let mut st = self.state.lock();
            if st.irq_driven() {
                return;
            }
            let start = st.monitor.is_none() && st.polling_ms != 0;
            st.stop_polling = false;
            start
        };
        if start {
            self.queue_monitor(&g);
        }
    }

    /// `devfreq_monitor_stop`.
    pub async fn monitor_stop(&self) {
        let g = self.lock().await;
        {
            let mut st = self.state.lock();
            if st.irq_driven() || st.stop_polling {
                return;
            }
            st.stop_polling = true;
        }
        self.cancel_monitor(&g);
    }

    /// `devfreq_monitor_suspend`: close the statistics and stop polling.
    pub async fn monitor_suspend(&self) {
        let g = self.lock().await;
        let irq = {
            let mut st = self.state.lock();
            if st.stop_polling {
                return;
            }
            let prev = st.previous_freq;
            let _ = self.update_status_of(&mut st, prev);
            st.stop_polling = true;
            st.irq_driven()
        };
        if !irq {
            self.cancel_monitor(&g);
        }
    }

    /// `devfreq_monitor_resume`.
    pub async fn monitor_resume(&self) {
        let g = self.lock().await;
        let start = {
            let st = self.state.lock();
            if !st.irq_driven() && !st.stop_polling {
                return;
            }
            !st.irq_driven() && st.monitor.is_none() && st.polling_ms != 0
        };
        if start {
            self.queue_monitor(&g);
        }
        let cur = match self.dev.get_cur_freq() {
            Some(f) => f.await.ok(),
            None => None,
        };
        let mut st = self.state.lock();
        st.stats.last_update = narf_time::timer::jiffies();
        st.stop_polling = false;
        if let Some(f) = cur {
            st.previous_freq = f;
        }
    }

    /// `devfreq_update_interval`.
    pub async fn update_interval(&self, delay: u32) {
        let g = self.lock().await;
        let cur = {
            let mut st = self.state.lock();
            let cur = st.polling_ms;
            st.polling_ms = delay;
            if st.irq_driven() || st.stop_polling {
                return;
            }
            cur
        };
        if delay == 0 {
            self.cancel_monitor(&g);
            return;
        }
        if cur == 0 {
            if !self.monitor_active() {
                self.queue_monitor(&g);
            }
            return;
        }
        if cur > delay {
            self.cancel_monitor(&g);
            if !self.state.lock().stop_polling {
                self.queue_monitor(&g);
            }
        }
    }

    /// Whether a monitor work is live (`delayed_work_pending`, roughly).
    pub fn monitor_active(&self) -> bool {
        self.state.lock().monitor.is_some()
    }

    /// `devfreq_suspend_device`: nested; the first call suspends the
    /// governor and moves to the suspend OPP.
    pub async fn suspend_device(self: &TcbArc<Self>) -> Result<(), FsError> {
        // `atomic_inc_return(..) > 1`.
        if self.suspend_count.fetch_add(1, Ordering::AcqRel) >= 1 {
            return Ok(());
        }
        if let Some(g) = self.governor() {
            g.event_handler(self, GovEvent::Suspend).await?;
        }
        let g = self.lock().await;
        let f = self.state.lock().suspend_freq;
        if f != 0 {
            g.set_target(f, 0).await?;
        }
        Ok(())
    }

    /// `devfreq_resume_device`: the last call restores the frequency and
    /// resumes the governor.
    pub async fn resume_device(self: &TcbArc<Self>) -> Result<(), FsError> {
        // `atomic_dec_return(..) >= 1`.
        if self.suspend_count.fetch_sub(1, Ordering::AcqRel) > 1 {
            return Ok(());
        }
        {
            let g = self.lock().await;
            let f = self.state.lock().resume_freq;
            if f != 0 {
                g.set_target(f, 0).await?;
            }
        }
        if let Some(g) = self.governor() {
            g.event_handler(self, GovEvent::Resume).await?;
        }
        Ok(())
    }

    /// `devfreq->governor = new`, once any update in flight is done.
    async fn swap_governor(&self, new: Option<TcbArc<dyn Governor>>) {
        let _g = self.lock().await;
        self.state.lock().governor = new;
    }

    /// `governor_store` without the parsing: switch to the governor
    /// `name`. `-EINVAL` without a current governor, for an unknown name,
    /// or when either governor is immutable; the old governor's STOP
    /// error is returned as is. A new governor that fails to START is
    /// replaced by the old one again (and that is not an error, as in
    /// Linux); if the old one fails too the device is left without one.
    pub async fn set_governor(self: &TcbArc<Self>, name: &str) -> Result<(), FsError> {
        let _l = LIST_LOCK.lock().await;
        let cur = self.governor().ok_or(FsError::InvalidData)?;
        let new = find_governor(name).ok_or(FsError::InvalidData)?;
        if same_governor(&cur, &new) {
            return Ok(());
        }
        if cur.flags() & DEVFREQ_GOV_FLAG_IMMUTABLE != 0
            || new.flags() & DEVFREQ_GOV_FLAG_IMMUTABLE != 0
        {
            return Err(FsError::InvalidData);
        }
        cur.event_handler(self, GovEvent::Stop).await?;
        self.swap_governor(Some(new.clone())).await;
        if new.event_handler(self, GovEvent::Start).await.is_err() {
            self.swap_governor(Some(cur.clone())).await;
            if let Err(e) = cur.event_handler(self, GovEvent::Start).await {
                self.swap_governor(None).await;
                sysfs::update_gov_attrs(self);
                return Err(e);
            }
        }
        sysfs::update_gov_attrs(self);
        Ok(())
    }

    /// `polling_interval_store` without the parsing.
    pub async fn set_polling_interval(self: &TcbArc<Self>, ms: u32) -> Result<(), FsError> {
        let _l = LIST_LOCK.lock().await;
        let Some(gov) = self
            .governor()
            .filter(|g| g.attrs() & DEVFREQ_GOV_ATTR_POLLING_INTERVAL != 0)
        else {
            return Err(FsError::InvalidData);
        };
        // Linux ignores the handler's result here.
        let _ = gov.event_handler(self, GovEvent::UpdateInterval(ms)).await;
        Ok(())
    }

    /// `timer_store` without the parsing: a new timer restarts the
    /// governor.
    pub async fn set_timer(self: &TcbArc<Self>, timer: DevfreqTimer) -> Result<(), FsError> {
        let _l = LIST_LOCK.lock().await;
        let Some(gov) = self
            .governor()
            .filter(|g| g.attrs() & DEVFREQ_GOV_ATTR_TIMER != 0)
        else {
            return Err(FsError::InvalidData);
        };
        {
            let _g = self.lock().await;
            let mut st = self.state.lock();
            if st.timer == timer {
                return Ok(());
            }
            st.timer = timer;
        }
        gov.event_handler(self, GovEvent::Stop).await?;
        gov.event_handler(self, GovEvent::Start).await
    }

    /// The `min_freq` sysfs request (`user_min_freq_req`), Hz → kHz
    /// rounded down, applied before returning. `-EAGAIN` before the
    /// request exists.
    pub async fn set_user_min_freq(&self, hz: u64) -> Result<(), FsError> {
        let req = self
            .regs
            .lock()
            .user_min
            .clone()
            .ok_or(FsError::WouldBlock)?;
        if req.update_dev_pm_qos((hz / HZ_PER_KHZ) as i32) {
            // Linux logs the notifier's failure and returns success.
            let _ = self.flush_pending_update().await;
        }
        Ok(())
    }

    /// The `max_freq` sysfs request (`user_max_freq_req`), Hz → kHz
    /// rounded up so the interval never shrinks; 0 lifts it. Applied
    /// before returning. `-EINVAL` before the request exists.
    pub async fn set_user_max_freq(&self, hz: u64) -> Result<(), FsError> {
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
        if req.update_dev_pm_qos(khz) {
            let _ = self.flush_pending_update().await;
        }
        Ok(())
    }
}

impl<'a> DevfreqGuard<'a> {
    /// The device whose lock this is.
    pub fn devfreq(&self) -> &'a Devfreq {
        self.df
    }

    /// `devfreq_update_stats`: the driver's load sample into `last_status`.
    /// `-EINVAL` without `get_dev_status`.
    pub async fn update_stats(&self) -> Result<DevStatus, FsError> {
        let fut = self.df.dev.get_dev_status().ok_or(FsError::InvalidData)?;
        let s = fut.await?;
        self.df.state.lock().last_status = s;
        Ok(s)
    }

    /// `devfreq_set_target`: PRECHANGE, the driver's `target`, POSTCHANGE,
    /// then the statistics and `previous_freq`.
    async fn set_target(&self, new_freq: u64, flags: u32) -> Result<(), FsError> {
        let df = self.df;
        let previous = {
            let st = df.state.lock();
            if st.removed {
                return Err(FsError::NoDevice);
            }
            st.previous_freq
        };
        // Linux ignores a failing `get_cur_freq` here.
        let cur = match df.dev.get_cur_freq() {
            Some(f) => f.await.unwrap_or(previous),
            None => previous,
        };
        let mut freqs = DevfreqFreqs {
            old: cur,
            new: new_freq,
            previous,
        };
        df.notify_transition(Transition::PreChange, freqs).await;
        let set = match df.dev.target(new_freq, flags).await {
            Ok(f) => f,
            Err(e) => {
                freqs.new = cur;
                df.notify_transition(Transition::PostChange, freqs).await;
                return Err(e);
            }
        };
        freqs.new = set;
        df.notify_transition(Transition::PostChange, freqs).await;
        let mut st = df.state.lock();
        // Linux warns "Couldn't update frequency transition information."
        let _ = df.update_status_of(&mut st, set);
        st.previous_freq = set;
        if st.suspend_freq != 0 {
            st.resume_freq = set;
        }
        Ok(())
    }

    /// `devfreq_update_target`: ask the governor (`hint` is its hint),
    /// clamp to the range (a ceiling clamp asks `target` for the least
    /// upper bound) and set it. `-EINVAL` without a governor. Satisfies a
    /// deferred QoS or OPP re-evaluation.
    pub async fn update_target(&self, hint: u64) -> Result<(), FsError> {
        if let Some(true) = self.df.take_deferred() {
            self.df.refresh_scaling();
        }
        self.evaluate(hint).await
    }

    /// The deferred re-evaluation itself: an OPP change re-reads the
    /// available range first and gives up when none is left.
    async fn apply_deferred(&self, opp: bool) -> Result<(), FsError> {
        if opp && !self.df.refresh_scaling() {
            return Ok(());
        }
        self.evaluate(0).await
    }

    async fn evaluate(&self, hint: u64) -> Result<(), FsError> {
        let gov = self.df.governor().ok_or(FsError::InvalidData)?;
        let mut freq = gov.get_target_freq(self, hint).await?;
        let (min, max) = self.df.get_freq_range();
        let mut flags = 0;
        if freq < min {
            freq = min;
            flags &= !DEVFREQ_FLAG_LEAST_UPPER_BOUND;
        }
        if freq > max {
            freq = max;
            flags |= DEVFREQ_FLAG_LEAST_UPPER_BOUND;
        }
        self.set_target(freq, flags).await
    }
}

/// `devfreq_add_device(dev, profile, governor_name, data)`.
///
/// `-EINVAL` for an empty name or one already registered, an OPP table
/// with no available point, or an unknown governor; the governor's START
/// error otherwise. On success the device is at `/sys/class/devfreq/<name>`
/// with its governor started. May sleep (START calls the driver).
pub async fn devfreq_add_device(
    dev: TcbArc<dyn DevfreqDevice>,
    cfg: DevfreqConfig,
) -> Result<TcbArc<Devfreq>, FsError> {
    init();
    narf_memory::debug_assert_shared(&*dev);
    let _l = LIST_LOCK.lock().await;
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
    // Sysfs, the polling task and the followers of the CPU hold it.
    let df = narf_lib::sync::with_shared_alloc(|| {
        TcbArc::new_cyclic(|this| Devfreq {
            name: TcbString::copy_from_str(&cfg.name),
            this: this.clone(),
            dev,
            freq_table: freq_table.into_iter().collect(),
            data: cfg.data,
            is_cooling_device: cfg.profile.is_cooling_device,
            domain: cfg.profile.domain,
            qos: FreqQos::new(),
            mutex: Mutex::new(()),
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
                    trans_table: {
                        let mut table = TcbVec::new();
                        table.resize(max_state * max_state, 0);
                        table
                    },
                    time_in_state: {
                        let mut times = TcbVec::new();
                        times.resize(max_state, 0);
                        times
                    },
                    last_update: narf_time::timer::jiffies(),
                },
                user: None,
                passive_nb: None,
                cpu_data: TcbVec::new(),
                removed: false,
            }),
            opp_table: table,
            transition: IrqSafeSpinLock::new(TcbVec::new()),
            deferred: IrqSafeSpinLock::new(Deferred::default()),
            next_id: AtomicU64::new(1),
            suspend_count: AtomicI32::new(0),
            regs: IrqSafeSpinLock::new(Regs::default()),
        })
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
            release(&df).await;
            return Err(e);
        }
    };
    let mut ids = Vec::new();
    for ty in [FreqQosType::Min, FreqQosType::Max] {
        let weak = TcbArc::downgrade(&df);
        ids.push(df.qos.add_notifier(
            ty,
            Arc::new(move |_| {
                if let Some(df) = weak.upgrade() {
                    df.queue_deferred(false);
                }
            }),
        ));
    }
    {
        let mut r = df.regs.lock();
        r.user_min = Some(Arc::new(min));
        r.user_max = Some(Arc::new(max));
        r.qos_nb = ids.into_iter().collect();
    }
    let started = match find_governor(&cfg.governor) {
        None => Err(FsError::InvalidData),
        Some(gov) => {
            df.swap_governor(Some(gov.clone())).await;
            match gov.event_handler(&df, GovEvent::Start).await {
                Ok(()) => {
                    sysfs::update_gov_attrs(&df);
                    DEVICES.lock().push(df.clone());
                    Ok(())
                }
                Err(e) => {
                    // Not started: nothing for STOP to undo.
                    df.swap_governor(None).await;
                    Err(e)
                }
            }
        }
    };
    if let Err(e) = started {
        release(&df).await;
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

/// `device_unregister` + `devfreq_dev_release`: no callback after this
/// (marked under the device lock, with the governor gone and the
/// deferred work and monitor cancelled), then sysfs, the list, QoS, the
/// OPP notifier and `profile->exit`.
async fn release(df: &TcbArc<Devfreq>) {
    {
        let g = df.lock().await;
        {
            let mut st = df.state.lock();
            if st.removed {
                return;
            }
            st.removed = true;
            st.governor = None;
        }
        df.deferred.lock().removed = true;
        let _ = df.take_deferred();
        df.cancel_monitor(&g);
    }
    let regs = core::mem::take(&mut *df.regs.lock());
    if let Some(node) = regs.sysfs {
        sysfs::remove(node);
    }
    DEVICES.lock().retain(|d| !TcbArc::ptr_eq(d, df));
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
/// the device itself. `-EINVAL` when already removed. May sleep.
pub async fn devfreq_remove_device(df: &TcbArc<Devfreq>) -> Result<(), FsError> {
    {
        let _l = LIST_LOCK.lock().await;
        if df.is_removed() {
            return Err(FsError::InvalidData);
        }
        let cool = df.regs.lock().cooling.take();
        if let Some((_, handle)) = cool {
            cooling::unregister(&handle);
        }
        if let Some(g) = df.governor() {
            let _ = g.event_handler(df, GovEvent::Stop).await;
        }
        release(df).await;
    }
    pm_hook_update();
    Ok(())
}

/// `devfreq_suspend`: every device, newest first. Failures are logged by
/// Linux and skipped.
pub async fn devfreq_suspend() {
    let _l = LIST_LOCK.lock().await;
    for df in devices().iter().rev() {
        let _ = df.suspend_device().await;
    }
}

/// `devfreq_resume`: every device, newest first.
pub async fn devfreq_resume() {
    let _l = LIST_LOCK.lock().await;
    for df in devices().iter().rev() {
        let _ = df.resume_device().await;
    }
}

/// The asynchronous system-PM hook that runs [`devfreq_suspend`] /
/// [`devfreq_resume`] (Linux calls them at the start of `dpm_suspend` and
/// the end of `dpm_resume`, where they may sleep). Registered while a
/// device exists.
const PM_NAME: &str = "devfreq";

#[derive(Debug)]
struct DevfreqPm;

impl crate::system_pm::AsyncSystemPm for DevfreqPm {
    fn prepare_suspend<'a>(&'a self) -> crate::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            devfreq_suspend().await;
            Ok(())
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> crate::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            devfreq_resume().await;
            Ok(())
        })
    }
}

/// Register the hook while a device exists (replacing by name keeps its
/// slot), withdraw it when none is left.
fn pm_hook_update() {
    if DEVICES.lock().is_empty() {
        crate::system_pm::unregister_async_system_pm(PM_NAME);
    } else {
        crate::system_pm::register_async_system_pm(PM_NAME, TcbArc::new(DevfreqPm));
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

static CPUFREQ: SharedRegistryLock<Option<TcbArc<dyn CpufreqSource>>> =
    SharedRegistryLock::new(None);
/// The passive devices following the CPU (`CPUFREQ_TRANSITION_NOTIFIER`
/// registrations).
static CPUFREQ_FOLLOWERS: SharedRegistryLock<TcbVec<TcbWeak<Devfreq>>> =
    SharedRegistryLock::new(TcbVec::new());

/// Install (or remove) the cpufreq backend passive devices follow.
pub fn set_cpufreq_source(src: Option<TcbArc<dyn CpufreqSource>>) {
    if let Some(src) = &src {
        narf_memory::debug_assert_shared(&**src);
    }
    *CPUFREQ.lock() = src;
}

fn cpufreq_source() -> Option<TcbArc<dyn CpufreqSource>> {
    CPUFREQ.lock().clone()
}

/// A cpufreq `CPUFREQ_POSTCHANGE`: the policy whose first CPU is
/// `first_cpu` now runs at `new_khz` (`cpufreq_passive_notifier_call`).
/// Takes each follower's lock and may sleep, as the SRCU chain may.
pub async fn cpufreq_postchange(first_cpu: u32, new_khz: u32) {
    let followers: Vec<TcbArc<Devfreq>> = {
        let mut g = CPUFREQ_FOLLOWERS.lock();
        g.retain(|w| w.strong_count() > 0);
        g.iter().filter_map(TcbWeak::upgrade).collect()
    };
    for df in followers {
        let g = df.lock().await;
        let old = {
            let mut st = df.state.lock();
            let Some(cd) = st.cpu_data.iter_mut().find(|c| c.first_cpu == first_cpu) else {
                continue;
            };
            if cd.cur_freq == new_khz {
                continue;
            }
            core::mem::replace(&mut cd.cur_freq, new_khz)
        };
        if g.update_target(u64::from(new_khz)).await.is_err() {
            let mut st = df.state.lock();
            if let Some(cd) = st.cpu_data.iter_mut().find(|c| c.first_cpu == first_cpu) {
                cd.cur_freq = old;
            }
        }
    }
}
