// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Asynchronous device suspend and resume: the `pm_async_enabled` paths
//! of Linux `drivers/base/power/main.c` (`dpm_suspend`,
//! `dpm_suspend_late`, `dpm_noirq_suspend_devices`,
//! `dpm_noirq_resume_devices`, `dpm_resume_early`, `dpm_resume`).
//!
//! [`build`] orders the registrations into a `dpm_list`. Each device comes
//! after its parent and its suppliers (`device_pm_add`,
//! `device_reorder_to_tail`), keeping registration order otherwise. For a
//! registration bound to a bus device, the parent is the registration of
//! the nearest PCI bridge above that device. For a second registration of
//! one device (a class device its probe created), the parent is the
//! device's first registration, whose parent in turn is the bus's own
//! registration of the function, if there is one. For a named one, it is the
//! parent [`super::set_device_pm_parent`] gave. The suppliers come from the
//! device links of [`narf_bus::device_link`].
//!
//! LINUX-GAP: a registration with no device and no named parent has no
//! known place in the device tree. It acts as a barrier: it stays ordered
//! against every async registration as registration order placed it
//! (each async registration made before it is its superior, each one made
//! after it its subordinate). Async devices then never overtake it in
//! either direction. Linux orders such a device by its real parent only.
//!
//! A phase runs every device's callback once its subordinates (suspend:
//! children and consumers, `dpm_wait_for_subordinate`) or superiors
//! (resume: parent and suppliers, `dpm_wait_for_superior`) are done. Sync
//! devices run on the calling CPU in list order (reverse when
//! suspending). Async devices go to a ready queue once nothing they wait
//! for is pending. As in `dpm_suspend`, the leaves (suspend) or roots
//! (resume) are queued up front. Helper tasks pinned to the other online
//! CPUs take work from the queue; the role of `async_schedule_dev`'s
//! workers. The calling CPU takes work from it too while it waits, so a
//! phase completes with no other CPU online (the S3 wake path). A
//! callback runs with interrupts masked wherever it runs when the caller
//! masked them, as the S3 path does.
//!
//! A failing suspend callback sets the phase's error (`async_error`).
//! Devices that start after that skip their callback (`device_suspend`'s
//! `goto Complete`), the in-order walk stops, and devices that never
//! started never run (`dpm_async_suspend_complete_all`). The walk then
//! waits for the callbacks in flight (`async_synchronize_full`). Resume
//! phases record errors and go on.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};

use narf_bus::{BusAddr, BusDevice};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbDeque, TcbVec};

use super::{
    callback_failed, complete_prepared, device_async_suspend_enabled, hibernate_is_recovering,
    note, platform_prepare_noirq, platform_restore_noirq, prepare_transition,
    set_hibernate_recovering, stat_step, DevicePmEntry, DeviceSuspendError, FanoutReport, Phase,
    Transition, DIRECT, LATE, NOIRQ, PREPARED, REGISTRY, SUSPENDED,
};

/// Most helper tasks one phase starts.
const MAX_HELPERS: usize = 8;

/// The registrations as one transition orders them.
pub(super) struct Graph {
    /// `dpm_list` order: parents and suppliers before what depends on them.
    pub(super) entries: TcbVec<DevicePmEntry>,
    /// What each entry waits for when resuming (parent, suppliers).
    pub(super) superiors: TcbVec<TcbVec<usize>>,
    /// What each entry waits for when suspending (children, consumers).
    pub(super) subordinates: TcbVec<TcbVec<usize>>,
    /// `is_async`: `power.async_suspend` of a device whose place is known.
    pub(super) is_async: TcbVec<bool>,
}

/// The bus's own registration of `addr` ([`crate::pci_bus_pm`]).
fn bus_of(snap: &[DevicePmEntry], addr: BusAddr) -> Option<usize> {
    snap.iter()
        .position(|e| e.topo.bus && e.topo.devices.contains(&addr))
}

/// The registration naming `addr` first: the device's own `dev_pm_ops`. For a
/// device without a driver, that of its bus.
fn primary_of(snap: &[DevicePmEntry], addr: BusAddr) -> Option<usize> {
    snap.iter()
        .position(|e| !e.topo.bus && e.topo.devices.contains(&addr))
        .or_else(|| bus_of(snap, addr))
}

/// The registration of `addr` (with `include_self`) or of the nearest PCI
/// bridge above it.
fn nearest_registered(
    snap: &[DevicePmEntry],
    devices: &[BusDevice],
    addr: BusAddr,
    include_self: bool,
) -> Option<usize> {
    if include_self {
        if let Some(i) = primary_of(snap, addr) {
            return Some(i);
        }
    }
    let mut current = addr;
    for _ in 0..256 {
        current = narf_bus::device_link::pci_parent_in(devices, current)?;
        if let Some(i) = primary_of(snap, current) {
            return Some(i);
        }
    }
    None
}

fn push_unique(list: &mut Vec<usize>, j: usize, me: usize) {
    if j != me && !list.contains(&j) {
        list.push(j);
    }
}

/// Order `snap` (registration order) into a [`Graph`].
pub(super) fn build(snap: &[DevicePmEntry]) -> Graph {
    let n = snap.len();
    let devices = if snap.iter().any(|e| !e.topo.devices.is_empty()) {
        narf_bus::registry::devices()
    } else {
        Vec::new()
    };
    let mut sup: Vec<Vec<usize>> = alloc::vec![Vec::new(); n];
    let mut known = alloc::vec![false; n];
    for (i, e) in snap.iter().enumerate() {
        if let Some(j) = e
            .topo
            .parent
            .as_deref()
            .and_then(|name| snap.iter().position(|o| o.name == name))
        {
            push_unique(&mut sup[i], j, i);
            known[i] = true;
        }
        for &addr in &e.topo.devices {
            known[i] = true;
            match primary_of(snap, addr) {
                // Another registration of the same device: its child.
                Some(p) if p != i && !e.topo.bus => push_unique(&mut sup[i], p, i),
                _ => {
                    // The driver's half of a device goes with the bus's.
                    if let Some(bus) = bus_of(snap, addr) {
                        push_unique(&mut sup[i], bus, i);
                    }
                    // dev->parent: the bridge above it.
                    if let Some(j) = nearest_registered(snap, &devices, addr, false) {
                        push_unique(&mut sup[i], j, i);
                    }
                    // Its suppliers, or for one without a registration of
                    // its own, the bridge above that supplier.
                    for supplier in narf_bus::device_link::suppliers_of(addr) {
                        if let Some(j) = nearest_registered(snap, &devices, supplier, true) {
                            push_unique(&mut sup[i], j, i);
                        }
                    }
                }
            }
        }
    }
    // dpm_list: registration order, each entry after its superiors.
    let mut order = Vec::with_capacity(n);
    let mut placed = alloc::vec![false; n];
    while order.len() < n {
        let next = (0..n).find(|&i| !placed[i] && sup[i].iter().all(|&j| placed[j]));
        let next = match next {
            Some(i) => i,
            None => {
                // A cycle (a link against the bridge hierarchy): the
                // first entry left goes next without its open edges.
                let Some(i) = (0..n).find(|&i| !placed[i]) else {
                    break;
                };
                let done = placed.clone();
                sup[i].retain(|&j| done[j]);
                i
            }
        };
        placed[next] = true;
        order.push(next);
    }
    let mut pos = alloc::vec![0usize; n];
    for (k, &i) in order.iter().enumerate() {
        pos[i] = k;
    }
    let is_async_reg: Vec<bool> = (0..n)
        .map(|i| {
            let e = &snap[i];
            if e.topo.devices.is_empty() {
                known[i] && e.topo.async_opt_in
            } else {
                e.topo.devices.iter().all(|&a| {
                    (e.topo.bus || primary_of(snap, a) == Some(i))
                        && device_async_suspend_enabled(a)
                })
            }
        })
        .collect();
    // Barriers: an entry of unknown place keeps its order against every
    // async entry.
    for u in (0..n).filter(|&u| !known[u]) {
        for a in (0..n).filter(|&a| is_async_reg[a]) {
            if pos[a] < pos[u] {
                push_unique(&mut sup[u], a, u);
            } else {
                push_unique(&mut sup[a], u, a);
            }
        }
    }
    let mut superiors: Vec<Vec<usize>> = alloc::vec![Vec::new(); n];
    let mut subordinates: Vec<Vec<usize>> = alloc::vec![Vec::new(); n];
    for (k, &i) in order.iter().enumerate() {
        for &j in &sup[i] {
            superiors[k].push(pos[j]);
            subordinates[pos[j]].push(k);
        }
    }
    Graph {
        entries: order.iter().map(|&i| snap[i].clone()).collect(),
        superiors: superiors
            .into_iter()
            .map(|v| v.into_iter().collect())
            .collect(),
        subordinates: subordinates
            .into_iter()
            .map(|v| v.into_iter().collect())
            .collect(),
        is_async: order.iter().map(|&i| is_async_reg[i]).collect(),
    }
}

const IDLE: u8 = 0;
const RUNNING: u8 = 1;
const DONE: u8 = 2;

/// Callback results by entry, in completion order.
type Results = TcbVec<(usize, Result<(), DeviceSuspendError>)>;

/// One phase over a [`Graph`] (`pm_transition` with its `async_error`).
struct PhaseRun {
    graph: Arc<Graph>,
    phase: Phase,
    /// The `is_suspended` / `is_late_suspended` / `is_noirq_suspended`
    /// flag the phase sets (suspend) or clears (resume).
    bit: u8,
    suspend: bool,
    /// Record successful callbacks in the report too.
    record_ok: bool,
    /// The caller runs with interrupts masked: so does every callback,
    /// on whichever CPU it runs.
    masked: bool,
    /// Callbacks not yet done among what each entry waits for.
    pending: TcbVec<AtomicU32>,
    state: TcbVec<AtomicU8>,
    /// Async entries nothing holds back.
    ready: IrqSafeSpinLock<TcbDeque<usize>>,
    /// `async_error`.
    error: AtomicBool,
    /// It is the `-EBUSY` of a pending wakeup.
    wakeup_pending: AtomicBool,
    /// Callers between claiming an entry and finishing it.
    in_flight: AtomicUsize,
    /// The phase is over; helper tasks leave.
    finished: AtomicBool,
    /// Callback results, in completion order.
    results: IrqSafeSpinLock<Results>,
}

impl PhaseRun {
    fn unblocks(&self, i: usize) -> &[usize] {
        if self.suspend {
            &self.graph.superiors[i]
        } else {
            &self.graph.subordinates[i]
        }
    }

    /// The entries in the order the phase walks them.
    fn walk(&self) -> Vec<usize> {
        let n = self.graph.entries.len();
        if self.suspend {
            (0..n).rev().collect()
        } else {
            (0..n).collect()
        }
    }

    /// Run `i` if nobody claimed it yet.
    fn try_run(&self, i: usize) {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        if self.state[i]
            .compare_exchange(IDLE, RUNNING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.run(i);
        }
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }

    /// `device_suspend*` / `device_resume*` past the wait.
    fn run(&self, i: usize) {
        let entry = &self.graph.entries[i];
        if self.suspend
            && self.bit != NOIRQ
            && !self.error.load(Ordering::Acquire)
            && narf_bus::wakeup_count::pm_wakeup_pending()
        {
            self.wakeup_pending.store(true, Ordering::Release);
            self.error.store(true, Ordering::Release);
        }
        if !(self.suspend && self.error.load(Ordering::Acquire)) {
            if !self.suspend {
                entry.set(self.bit, false);
            }
            let result = if self.masked {
                narf_lib::sync::without_interrupts(|| entry.run(self.phase))
            } else {
                entry.run(self.phase)
            };
            if self.suspend {
                if result.is_ok() {
                    entry.set(self.bit, true);
                } else {
                    self.error.store(true, Ordering::Release);
                }
            }
            if let Err(error) = result {
                callback_failed(entry, self.phase, self.graph.is_async[i], error);
            }
            if result.is_err() || self.record_ok {
                self.results.lock().push((i, result));
            }
        }
        self.complete(i);
    }

    /// `complete_all(&dev->power.completion)`, then queue what was waiting
    /// only for this entry (`dpm_async_suspend_superior` /
    /// `dpm_async_resume_subordinate`).
    fn complete(&self, i: usize) {
        self.state[i].store(DONE, Ordering::Release);
        for &j in self.unblocks(i) {
            if self.pending[j].fetch_sub(1, Ordering::AcqRel) == 1
                && self.graph.is_async[j]
                && self.state[j].load(Ordering::Acquire) == IDLE
            {
                self.ready.lock().push_back(j);
            }
        }
    }

    /// Run one queued entry. `false` when the queue is empty.
    fn help_once(&self) -> bool {
        let next = self.ready.lock().pop_front();
        match next {
            Some(i) => {
                self.try_run(i);
                true
            }
            None => false,
        }
    }

    /// Wait for `done`, running queued entries meanwhile.
    fn wait_until(&self, done: impl Fn() -> bool) {
        while !done() {
            if !self.help_once() {
                narf_lib::sync::service_masked_spin();
                core::hint::spin_loop();
            }
        }
    }
}

/// A helper task: runs queued entries until the phase is over.
async fn helper(run: Arc<PhaseRun>) {
    while !run.finished.load(Ordering::Acquire) {
        if !run.help_once() {
            narf_scheduler::yield_now().await;
        }
    }
}

/// Start up to one helper per other online CPU.
fn spawn_helpers(run: &Arc<PhaseRun>, async_count: usize) {
    let want = async_count.min(MAX_HELPERS);
    if want == 0 {
        return;
    }
    let here = narf_lib::percpu::current_cpu();
    let mut started = 0;
    for cpu in 0..narf_lib::smp::cpu_count() {
        if started == want {
            break;
        }
        if cpu as usize == here || !narf_lib::smp::is_online(cpu) {
            continue;
        }
        let mut spec = narf_scheduler::TaskSpec::unthrottled();
        spec.affinity = narf_scheduler::Affinity::pinned(narf_scheduler::affinity::CpuId(cpu));
        narf_scheduler::spawn_with_spec(helper(run.clone()), spec);
        started += 1;
    }
}

/// Run one phase and return its callback results in completion order, and
/// whether a pending wakeup ended it.
fn run_phase(
    graph: &Arc<Graph>,
    phase: Phase,
    bit: u8,
    suspend: bool,
    eligible: &[bool],
    record_ok: bool,
) -> (Results, bool) {
    let n = graph.entries.len();
    let waits = |i: usize| {
        if suspend {
            &graph.subordinates[i]
        } else {
            &graph.superiors[i]
        }
    };
    let run = Arc::new(PhaseRun {
        graph: graph.clone(),
        phase,
        bit,
        suspend,
        record_ok,
        masked: !narf_arch::interrupts_enabled(),
        pending: (0..n)
            .map(|i| AtomicU32::new(waits(i).iter().filter(|&&j| eligible[j]).count() as u32))
            .collect(),
        state: (0..n)
            .map(|i| AtomicU8::new(if eligible[i] { IDLE } else { DONE }))
            .collect(),
        ready: IrqSafeSpinLock::new(TcbDeque::new()),
        error: AtomicBool::new(false),
        wakeup_pending: AtomicBool::new(false),
        in_flight: AtomicUsize::new(0),
        finished: AtomicBool::new(false),
        results: IrqSafeSpinLock::new(TcbVec::new()),
    });
    // Async leaves (suspend) / roots (resume) start up front.
    let walk = run.walk();
    let mut async_count = 0;
    for &i in &walk {
        if eligible[i] && graph.is_async[i] {
            async_count += 1;
            if run.pending[i].load(Ordering::Acquire) == 0 {
                run.ready.lock().push_back(i);
            }
        }
    }
    spawn_helpers(&run, async_count);
    for &i in &walk {
        if graph.is_async[i] || run.state[i].load(Ordering::Acquire) != IDLE {
            continue;
        }
        if suspend && run.error.load(Ordering::Acquire) {
            break;
        }
        run.wait_until(|| run.pending[i].load(Ordering::Acquire) == 0);
        if suspend && run.error.load(Ordering::Acquire) {
            break;
        }
        run.try_run(i);
    }
    if suspend && run.error.load(Ordering::Acquire) {
        // dpm_async_suspend_complete_all: what has not started never runs.
        for state in &run.state {
            let _ = state.compare_exchange(IDLE, DONE, Ordering::AcqRel, Ordering::Acquire);
        }
        run.wait_until(|| run.in_flight.load(Ordering::Acquire) == 0);
    } else {
        // async_synchronize_full.
        run.wait_until(|| run.state.iter().all(|s| s.load(Ordering::Acquire) == DONE));
    }
    run.finished.store(true, Ordering::Release);
    let results = core::mem::take(&mut *run.results.lock());
    (results, run.wakeup_pending.load(Ordering::Acquire))
}

/// One suspend or resume phase, folded into `report` as the in-order
/// fan-out does: `false` when a callback failed or a wakeup is pending.
fn phase(
    graph: &Arc<Graph>,
    phase: Phase,
    bit: u8,
    suspend: bool,
    needs: u8,
    record_ok: bool,
    report: &mut FanoutReport,
) -> bool {
    let eligible: Vec<bool> = graph
        .entries
        .iter()
        .map(|e| {
            if suspend {
                // power.direct_complete: no suspend callbacks at all.
                e.flags() & DIRECT == 0 && (needs == 0 || e.flags() & needs != 0)
            } else {
                e.flags() & bit != 0
            }
        })
        .collect();
    let (results, wakeup_pending) = run_phase(graph, phase, bit, suspend, &eligible, record_ok);
    report.wakeup_pending |= wakeup_pending;
    let mut failed = wakeup_pending;
    for (i, result) in results {
        let entry = &graph.entries[i];
        note(report, entry, result);
        if result.is_err() {
            crate::suspend_stats::dpm_save_failed_dev(&entry.name);
            failed = true;
        }
    }
    if failed {
        crate::suspend_stats::dpm_save_failed_step(stat_step(bit, suspend));
    }
    !failed
}

fn resume_phase(graph: &Arc<Graph>, p: Phase, bit: u8, report: &mut FanoutReport) {
    let _ = phase(graph, p, bit, false, 0, true, report);
}

/// The registrations ordered for this transition, or `None` when none of
/// them is async (the in-order fan-out then runs, unchanged).
fn async_graph() -> Option<(Vec<DevicePmEntry>, Arc<Graph>)> {
    let snap = REGISTRY.lock().clone();
    let graph = build(&snap);
    if !graph.is_async.iter().any(|&a| a) {
        return None;
    }
    Some((snap.into(), Arc::new(graph)))
}

/// `dpm_suspend` + `dpm_suspend_end` with async devices.
pub(super) fn suspend_transition(t: Transition, end: bool) -> Option<FanoutReport> {
    let (_, graph) = async_graph()?;
    let mut report = FanoutReport {
        outcomes: Vec::with_capacity(graph.entries.len()),
        failure_count: 0,
        wakeup_pending: false,
    };
    for entry in &graph.entries {
        entry.set(SUSPENDED | LATE | NOIRQ | PREPARED | DIRECT, false);
    }
    // dpm_prepare, in order, before the async phases.
    if !prepare_transition(&graph.entries, t, &mut report) {
        return Some(report);
    }
    // dpm_suspend.
    if !phase(&graph, t.suspend[0], SUSPENDED, true, 0, true, &mut report) || !end {
        return Some(report);
    }
    // The late / noirq unwinds run as resume_event(state): PMSG_RECOVER for
    // PMSG_FREEZE.
    let freeze = t.suspend[0] == Phase::Freeze;
    let unwind = |report: &mut FanoutReport, noirq: bool| {
        let was = hibernate_is_recovering();
        if freeze {
            set_hibernate_recovering(true);
        }
        if noirq {
            resume_phase(&graph, t.resume[0], NOIRQ, report);
            platform_restore_noirq();
            narf_bus::wakeup::device_wakeup_disarm_wake_irqs();
        }
        resume_phase(&graph, t.resume[1], LATE, report);
        if freeze {
            set_hibernate_recovering(was);
        }
    };
    // dpm_suspend_late, then dpm_suspend_noirq.
    if !phase(
        &graph,
        t.suspend[1],
        LATE,
        true,
        SUSPENDED,
        false,
        &mut report,
    ) {
        unwind(&mut report, false);
        return Some(report);
    }
    narf_bus::wakeup::device_wakeup_arm_wake_irqs();
    platform_prepare_noirq();
    narf_bus::wakeup::device_wakeup_enable_wake_irqs();
    if !phase(&graph, t.suspend[2], NOIRQ, true, LATE, false, &mut report) {
        unwind(&mut report, true);
        return Some(report);
    }
    Some(report)
}

/// `dpm_resume_start` + `dpm_resume_end` with async devices; the
/// `dpm_complete` pass stays in order.
pub(super) fn resume_transition(t: Transition) -> Option<FanoutReport> {
    let (snap, graph) = async_graph()?;
    let mut report = FanoutReport {
        outcomes: Vec::with_capacity(graph.entries.len()),
        failure_count: 0,
        wakeup_pending: false,
    };
    resume_phase(&graph, t.resume[0], NOIRQ, &mut report);
    platform_restore_noirq();
    narf_bus::wakeup::device_wakeup_disarm_wake_irqs();
    resume_phase(&graph, t.resume[1], LATE, &mut report);
    resume_phase(&graph, t.resume[2], SUSPENDED, &mut report);
    complete_prepared(&snap);
    Some(report)
}
