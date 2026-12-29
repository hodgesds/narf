// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/thunderbolt/nhi.c (GPL-2.0): nhi_suspend_noirq.
// - drivers/thunderbolt/tb.c (GPL-2.0): tb_suspend_noirq.
// - drivers/thunderbolt/switch.c (GPL-2.0): tb_switch_suspend.
// - drivers/thunderbolt/usb4.c (GPL-2.0): usb4_switch_set_wake,
//   usb4_switch_set_sleep.
// Linux kernel credits: see LICENSES.md.

//! The connection manager and its host controller in a system sleep.
//!
//! The PCI bus puts the host controller into D3, where its registers do not
//! answer. So each domain's task parks first: it tells the routers to sleep,
//! stops the control rings and the interrupts, and touches nothing until the
//! resume. Then it brings the controller up again and goes on.
//!
//! This is work for a task, so it runs ahead of the device phases, as an
//! [`AsyncSystemPm`]. A domain with live tunnels cannot park that early:
//! devices still work over them. Its task only holds still then. In the last
//! phase, when every device behind the tunnels sleeps (`tb_suspend_noirq`), the
//! handler in `pm.rs` has it park, and in the first phase of the resume
//! (`tb_resume_noirq`) has it bring the tunnels up again before the devices
//! need them. No task runs in those phases, so the handler polls the domain's
//! future itself: see [`Task`] and [`drive`].

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};

use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_power::device_pm::DevicePmError;
use narf_power::system_pm::{AsyncSystemPm, SystemPmFuture};

use super::cm::{route_depth, CfgSpace};
use super::control::{Config, Control, Link};
use super::ring::Error;
use super::topology::{wait_bit, Domain, ResumeRecovery, Router};

/// How long the domains get to park. A scan of the fabric may be under way.
const PARK_MS: u64 = 10_000;
/// How often a parked domain looks whether the system is awake again.
const PARKED_POLL_MS: u64 = 20;
/// How long the domains with tunnels get in the last phase of the suspend: a
/// DisplayPort tunnel may take half a second for each of its paths.
const PARK_LATE_MS: u64 = 10_000;
/// How long they get in the first phase of the resume: a controller start, a
/// scan and the tunnels.
const RESTORE_MS: u64 = 20_000;

const ROUTER_CS_5: u16 = 5;
const ROUTER_CS_5_SLP: u32 = 1 << 0;
const ROUTER_CS_5_WOP: u32 = 1 << 1;
const ROUTER_CS_5_WOU: u32 = 1 << 2;
const ROUTER_CS_5_WOD: u32 = 1 << 3;
const ROUTER_CS_6: u16 = 6;
const ROUTER_CS_6_SLPR: u32 = 1 << 0;
const PORT_CS_19: u16 = 0x13;
const PORT_CS_19_PC: u32 = 1 << 3;
const PORT_CS_19_WOC: u32 = 1 << 16;
const PORT_CS_19_WOD: u32 = 1 << 17;
const PORT_CS_19_WOU4: u32 = 1 << 18;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Phase {
    Awake,
    /// The task is to park, or to hold still.
    Requested,
    /// It holds still, for its tunnels are in use.
    Holding,
    /// The devices behind the tunnels sleep: the task is to park.
    Leaving,
    /// It has parked, and the controller may lose power.
    Parked,
}

#[derive(Debug)]
struct Entry {
    id: u32,
    phase: Phase,
    /// It parked in the last phase, so the first one of the resume wakes it.
    /// Stays set until its tunnels are up.
    late: bool,
    task: Arc<Task>,
}

/// The domains with a running task.
static DOMAINS: SharedRegistryLock<Vec<Entry>> = SharedRegistryLock::new(Vec::new());

pub(crate) type TaskFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The future of a domain's task. The executor polls it, and [`drive`] does
/// while the executor does not run.
struct Task {
    /// Taken for the time of a poll.
    future: IrqSafeSpinLock<Option<TaskFuture>>,
    done: AtomicBool,
    /// The executor's, for when [`drive`] has left its own in the timers.
    waker: IrqSafeSpinLock<Option<Waker>>,
}

impl core::fmt::Debug for Task {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Task")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl Task {
    fn new() -> Self {
        Self {
            future: IrqSafeSpinLock::new(None),
            done: AtomicBool::new(false),
            waker: IrqSafeSpinLock::new(None),
        }
    }

    fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        let taken = self.future.lock().take();
        let Some(mut future) = taken else {
            if self.done.load(Ordering::Acquire) {
                return Poll::Ready(());
            }
            // Another CPU polls it. Look again when that has ended.
            cx.waker().wake_by_ref();
            return Poll::Pending;
        };
        let result = future.as_mut().poll(cx);
        if result.is_ready() {
            self.done.store(true, Ordering::Release);
        } else {
            *self.future.lock() = Some(future);
        }
        result
    }
}

/// Run `future` as the task of domain `id`, which is [`Attached`].
pub(crate) async fn run(id: u32, future: TaskFuture) {
    let task = {
        let domains = DOMAINS.lock();
        let entry = domains.iter().find(|d| d.id == id);
        entry.map(|d| d.task.clone())
    };
    let Some(task) = task else {
        return;
    };
    *task.future.lock() = Some(future);
    core::future::poll_fn(|cx| {
        *task.waker.lock() = Some(cx.waker().clone());
        task.poll(cx)
    })
    .await;
}

/// Poll the domains' tasks on this CPU until `done`, or until the limit has
/// passed. For the phases with interrupts off, in which no task runs.
fn drive(limit_ms: u64, done: impl Fn() -> bool) -> bool {
    let tasks: Vec<Arc<Task>> = DOMAINS.lock().iter().map(|d| d.task.clone()).collect();
    let deadline = narf_time::Deadline::after_ms(limit_ms);
    narf_scheduler::block_on_spin(core::future::poll_fn(|cx| {
        if done() || deadline.expired() {
            return Poll::Ready(());
        }
        for task in &tasks {
            let _ = task.poll(cx);
        }
        Poll::Pending
    }));
    for task in &tasks {
        // The executor waits for its own waker.
        let waker = task.waker.lock().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
    done()
}

/// A domain's task, from before it touches the controller until it has shut it
/// down.
#[derive(Debug)]
pub(crate) struct Attached(u32);

impl Attached {
    pub(crate) fn new(id: u32) -> Self {
        DOMAINS.lock().push(Entry {
            id,
            phase: Phase::Awake,
            late: false,
            task: Arc::new(Task::new()),
        });
        Self(id)
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        DOMAINS.lock().retain(|d| d.id != self.0);
    }
}

fn phase(id: u32) -> Phase {
    let domains = DOMAINS.lock();
    let found = domains.iter().find(|d| d.id == id);
    found.map_or(Phase::Awake, |d| d.phase)
}

/// A request becomes `next`, unless the sleep was called off meanwhile.
fn answer(id: u32, next: Phase) {
    let mut domains = DOMAINS.lock();
    if let Some(domain) = domains.iter_mut().find(|d| d.id == id) {
        if matches!(domain.phase, Phase::Requested | Phase::Leaving) {
            domain.phase = next;
        }
    }
}

/// Whether the domain's task is to call [`park`], after [`hold`] if it has
/// tunnels.
pub(crate) fn requested(id: u32) -> bool {
    phase(id) == Phase::Requested
}

/// Hold still until the devices behind the domain's tunnels sleep. `false` when
/// the system does not go to sleep after all.
pub(crate) async fn hold(id: u32) -> bool {
    answer(id, Phase::Holding);
    while phase(id) == Phase::Holding {
        narf_time::sleep_ms(PARKED_POLL_MS).await;
    }
    phase(id) == Phase::Leaving
}

/// Whether the domain's task waits in [`hold`].
pub(crate) fn holding(id: u32) -> bool {
    phase(id) == Phase::Holding
}

/// The tunnels are up again, if there were any.
pub(crate) fn restored(id: u32) {
    let mut domains = DOMAINS.lock();
    if let Some(domain) = domains.iter_mut().find(|d| d.id == id) {
        if domain.phase == Phase::Awake {
            domain.late = false;
        }
    }
}

/// Whether every domain has parked, or its task has ended.
pub(crate) fn all_parked() -> bool {
    DOMAINS.lock().iter().all(|d| d.phase == Phase::Parked)
}

/// Whether every domain has parked or holds still.
pub(crate) fn all_still() -> bool {
    let domains = DOMAINS.lock();
    let mut phases = domains.iter().map(|d| d.phase);
    phases.all(|phase| matches!(phase, Phase::Parked | Phase::Holding))
}

fn wake_all() {
    for domain in DOMAINS.lock().iter_mut() {
        domain.phase = Phase::Awake;
        domain.late = false;
    }
}

/// `tb_suspend_noirq` for the domains with tunnels: every device sleeps.
/// `false`, with those domains awake again, when one did not park.
pub(crate) fn park_late() -> bool {
    for domain in DOMAINS.lock().iter_mut() {
        if domain.phase == Phase::Holding {
            domain.phase = Phase::Leaving;
            domain.late = true;
        }
    }
    let answered = || DOMAINS.lock().iter().all(|d| d.phase != Phase::Leaving);
    if (answered() || drive(PARK_LATE_MS, answered)) && all_parked() {
        return true;
    }
    for domain in DOMAINS.lock().iter_mut().filter(|d| d.late) {
        domain.phase = Phase::Awake;
        domain.late = false;
    }
    false
}

/// `tb_resume_noirq` for the domains that [`park_late`] parked: their tunnels
/// come up before the devices behind them wake. Returns whether there was such
/// a domain. One that needs too long goes on in its task.
pub(crate) fn wake_late() -> bool {
    let mut any = false;
    for domain in DOMAINS.lock().iter_mut().filter(|d| d.late) {
        domain.phase = Phase::Awake;
        any = true;
    }
    if any {
        let _ = drive(RESTORE_MS, || DOMAINS.lock().iter().all(|d| !d.late));
        for domain in DOMAINS.lock().iter_mut() {
            domain.late = false;
        }
    }
    any
}

/// Have every domain park or hold still.
async fn park_all(limit_ms: u64) -> Result<(), DevicePmError> {
    for domain in DOMAINS.lock().iter_mut() {
        domain.phase = Phase::Requested;
        domain.late = false;
    }
    let deadline = narf_time::Deadline::after_ms(limit_ms);
    while DOMAINS.lock().iter().any(|d| d.phase == Phase::Requested) {
        if deadline.expired() {
            wake_all();
            return Err(DevicePmError::Busy);
        }
        narf_time::sleep_ms(1).await;
    }
    Ok(())
}

/// The part of the sleep that needs the domains' tasks.
#[derive(Debug)]
pub(crate) struct CmSleep;

impl AsyncSystemPm for CmSleep {
    fn prepare_suspend(&self) -> SystemPmFuture<'_> {
        super::firmware::add_links_once();
        Box::pin(park_all(PARK_MS))
    }
    fn resume_from_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(async {
            wake_all();
            Ok(())
        })
    }
}

/// The rest of `tb_suspend_noirq` and `nhi_suspend_noirq`, then the whole sleep,
/// then the controller half of `nhi_resume_noirq`. The caller scans the fabric again and
/// then calls [`disable_wakes`]. A controller that does not stop keeps the
/// system awake: it is brought up again at once.
pub(crate) async fn park<R: Link>(
    ctl: &mut Control<R>,
    domain: &Domain,
    controller: &mut impl ResumeRecovery<R>,
) -> Result<(), Error> {
    suspend_routers(ctl, domain).await;
    let quiet = controller.quiet(ctl);
    answer(domain.id, if quiet { Phase::Parked } else { Phase::Awake });
    while phase(domain.id) == Phase::Parked {
        narf_time::sleep_ms(PARKED_POLL_MS).await;
    }
    controller.recover(ctl).await?;
    ctl.clear_failed();
    Ok(())
}

/// `tb_switch_suspend` for every router, the farthest ones first. As there, a
/// router that does not answer does not stop the sleep.
async fn suspend_routers(ctl: &mut impl Config, domain: &Domain) {
    let mut routers: Vec<&Router> = domain.routers.iter().collect();
    routers.sort_by_key(|r| core::cmp::Reverse(route_depth(r.route)));
    for router in routers {
        let _ = set_wake(ctl, router, true).await;
        let _ = set_sleep(ctl, router.route).await;
    }
}

/// `tb_switch_resume` for a configured router: no wakes while awake.
pub(crate) async fn disable_wakes(ctl: &mut impl Config, domain: &Domain) {
    for router in &domain.routers {
        let _ = set_wake(ctl, router, false).await;
    }
}

/// `usb4_switch_set_wake`. Routers may wake the system (`tb_switch_add`), for
/// the links in use and the USB 3 and PCIe devices behind them. A plug event may
/// not: Linux leaves that off until a user turns on the port's own wakeup.
async fn set_wake(ctl: &mut impl Config, router: &Router, enable: bool) -> Result<(), Error> {
    let route = router.route;
    for port in &router.ports {
        let upstream = port.number == router.upstream;
        if port.kind != 1 || port.usb4_cap == 0 || (route == 0 && upstream) {
            continue;
        }
        let at = port.usb4_cap + PORT_CS_19;
        let read = ctl.read(route, port.number, CfgSpace::Port, at, 1).await?[0];
        let mut value = read & !(PORT_CS_19_WOC | PORT_CS_19_WOD | PORT_CS_19_WOU4);
        if upstream || (enable && value & PORT_CS_19_PC != 0) {
            value |= PORT_CS_19_WOU4;
        }
        ctl.write(route, port.number, CfgSpace::Port, at, &[value])
            .await?;
    }
    if route != 0 {
        let read = ctl.read(route, 0, CfgSpace::Switch, ROUTER_CS_5, 1).await?[0];
        let mut value = read & !(ROUTER_CS_5_WOP | ROUTER_CS_5_WOU | ROUTER_CS_5_WOD);
        if enable {
            value |= ROUTER_CS_5_WOP | ROUTER_CS_5_WOU;
        }
        ctl.write(route, 0, CfgSpace::Switch, ROUTER_CS_5, &[value])
            .await?;
    }
    Ok(())
}

/// `usb4_switch_set_sleep`.
async fn set_sleep(ctl: &mut impl Config, route: u64) -> Result<(), Error> {
    let value = ctl.read(route, 0, CfgSpace::Switch, ROUTER_CS_5, 1).await?[0];
    ctl.write(
        route,
        0,
        CfgSpace::Switch,
        ROUTER_CS_5,
        &[value | ROUTER_CS_5_SLP],
    )
    .await?;
    wait_bit(ctl, route, ROUTER_CS_6, ROUTER_CS_6_SLPR, true).await?;
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "sleep_tests.rs"]
mod tests;
