// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2007 Red Hat, Inc., Ingo Molnar <mingo@redhat.com>
// Copyright (C) 2007 Red Hat, Inc., Peter Zijlstra
// (C) Copyright 2016 Intel Corporation
// Linux sources for portions of this file:
// - kernel/sched/fair.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/sched/fair.c
//   Original authors: Ingo Molnar, Peter Zijlstra
// - kernel/sched/topology.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/sched/topology.c
// - arch/x86/kernel/itmt.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/itmt.c
//   Original authors: Tim Chen
// Related Linux source (v7.1-rc5): kernel/sched/sched.h,
// arch/x86/kernel/smpboot.c, drivers/cpufreq/amd-pstate.c.
// Modified for NARF, 2026-12-09 and 2026-12-10. The idle-core search of the
// wake path
// (select_idle_sibling, select_idle_smt, select_idle_cpu, select_idle_core),
// the per-LLC idle-core hint (__update_idle_core, test_idle_cores,
// set_idle_cores), the per-LLC scan bound (SIS_UTIL, update_idle_cpu_scan),
// the core-priority rules (sched_set_itmt_core_prio,
// sched_set_itmt_support, sched_clear_itmt_support, sched_asym_prefer,
// sched_use_asym_prio, sched_asym, sched_group_asym, smt_balance,
// asym_active_balance, should_we_balance) are adapted from those files. The
// CPU masks as 64-bit words, their registration from each CPU's own
// identities, and the decision made on the busy CPU's tick are NARF's own.

//! The scheduler's view of CPU topology and the placement rules that read it.
//!
//! Three facts per CPU, each a 64-bit mask published once at CPU start:
//!
//! - its **SMT siblings** — the threads of its physical core (Linux
//!   `cpu_smt_mask`), from the core identity `arch/` derives;
//! - its **last-level cache** span (Linux `sd_llc`), from the LLC identity
//!   the steal policies already use;
//! - its **NUMA node** span, from the ACPI SRAT.
//!
//! On machines with clusters of cores that share an L2 (Linux `SD_CLUSTER`,
//! the efficiency cores of Intel hybrid parts) also its **cluster**, and
//! everywhere the **size** of its last-level cache, which the CPUs of one
//! machine need not have in common.
//!
//! And two numbers per CPU: its **core priority** (Linux
//! `sched_core_priority`, `arch_asym_cpu_priority`), which the cpufreq
//! driver sets from the platform's preferred-core ranking, and its
//! **capacity** (Linux `cpu_scale`), of which [`crate::cpu_capacity`] tells
//! what it is for.
//!
//! Placement reads them the way Linux's fair class does:
//!
//! - A wake that leaves its previous CPU looks for a **fully idle core**
//!   first, then an idle thread ([`SchedTopology::select_idle_sibling`]).
//!   The search is steered by one flag per LLC, **has idle cores**, set by a
//!   CPU that goes idle with every sibling idle and cleared by a search that
//!   finds no idle core, so a wake never scans for a core that is not there.
//!   The scan for an idle thread is bounded by how busy the LLC is
//!   (Linux `SIS_UTIL`, [`SchedTopology::update_idle_scan`]).
//! - A CPU asked to pull queued work is one on a fully idle core when there
//!   is one ([`SchedTopology::idle_pull_target`]).
//! - A running task is moved off its CPU when a **more preferred idle core**
//!   exists (asym packing), or when it **shares its core** with another
//!   running task while a core sits idle
//!   ([`SchedTopology::active_balance_target`]).
//!
//! Wake, fork and exec placement do not read the priorities: Linux's
//! `select_idle_sibling` and `sched_balance_find_dst_group` do not either
//! (`update_pick_idlest`: "not used in the slow wakeup path"). The ranking
//! acts through balancing, which moves a task to the best ranked idle core
//! within one balance interval and keeps it there.
//!
//! Every read here is a relaxed load of a word that changes only when a CPU
//! starts or a ranking changes; the only word placement itself writes is the
//! LLC's idle-core flag, on the LLC's own cache line, which also holds the
//! scan bound that ticks and idle entries refresh. Nothing takes a lock. Every
//! answer is advisory: the caller re-validates the task and the destination
//! under the usual queue rules before anything moves.
//!
//! # Public use by custom policies
//!
//! The topology is part of the scheduler's public extension surface, in the
//! shape of Linux `sched_ext`: the core calls into the policy through the
//! [`Scheduler`](crate::policy::Scheduler) trait, and the policy consumes
//! topology, LLC, and core/CPU context to decide. The built-in policies are
//! implementations of that public interface, not special cases.
//!
//! A policy reaches the topology two ways:
//!
//! - Threaded context: [`CpuSchedContext::topology`](crate::policy::CpuSchedContext::topology)
//!   hands the live topology to the hooks that take a context
//!   (`on_tick`, `wakeup_preempt`, `wakeup_preemption`), and
//!   [`Scheduler::select_task_rq`](crate::policy::Scheduler::select_task_rq)
//!   receives it as a parameter — the placement hook, where LLC and
//!   core awareness decides. A policy that factors its placement over a
//!   `&SchedTopology` can unit-test it against a fabricated topology
//!   ([`SchedTopology::new`] + [`SchedTopology::register`]).
//! - Global accessor: [`current`] returns the live `&'static`
//!   topology for the hooks that take no context (`on_install`,
//!   `on_cpu_attach`/`on_cpu_detach`, `on_cpu_state_change`,
//!   `on_task_queue_event`) and for any policy background logic — the
//!   analogue of sched_ext's topology kfuncs.
//!
//! Ownership: the core publishes identities at CPU start and the cpufreq
//! driver publishes the core ranking; a policy must treat the live
//! topology as read-only. The mutation methods (`register`, `set_nodes`,
//! `set_core_prio`, `set_itmt_support`, `clear_itmt_support`) are
//! bring-up, driver, and test entry points — they exist so tests and
//! models can build a topology of their own, not so a policy can rewrite
//! the live one. The one exception is the per-LLC idle-core hint
//! (`test_idle_cores`, `set_idle_cores`, `update_idle_core`): whoever
//! runs the idle-core search maintains the flag for the LLCs it scans.
//! The scan bound is the core's; [`SchedTopology::select_idle_sibling`]
//! applies it for every caller.

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};

use crate::affinity::CpuId;
use crate::cpu_capacity::CpuCapacities;

/// The number of CPUs a topology mask can name (`narf_lib`'s `MAX_CPUS`).
/// Masks never hold CPUs at or above this bound.
pub const MAX_CPUS: usize = narf_lib::percpu::MAX_CPUS;
const UNKNOWN: u64 = u64::MAX;

/// Failed balance passes before a running task is moved to spread a core
/// when no priority decides it: Linux `imbalanced_active_balance`,
/// `sd->nr_balance_failed > sd->cache_nice_tries + 2`, with the
/// multi-core level's `cache_nice_tries` of 1.
pub const ACTIVE_BALANCE_TRIES: u32 = 3;

/// Linux `struct sched_domain_shared`: state the CPUs of one LLC share. One
/// cache line per LLC, so a wake in one LLC does not bounce another's.
#[repr(align(64))]
#[derive(Debug)]
struct LlcShared {
    /// Linux `has_idle_cores`.
    has_idle_cores: AtomicBool,
    /// Linux `nr_idle_scan`: how many CPUs a scan for an idle thread may look
    /// at. [`NOT_MEASURED`] until the second refresh.
    nr_idle_scan: AtomicU32,
    /// Held by the CPU that refreshes `nr_idle_scan`. Others skip the refresh;
    /// nobody waits.
    scan_owner: AtomicBool,
    /// The cycle count at which the next refresh is due.
    scan_due: AtomicU64,
    /// The busy and the accounted time of the LLC's CPUs at the last refresh,
    /// in nanoseconds.
    scan_busy_ns: AtomicU64,
    scan_total_ns: AtomicU64,
    /// Linux `util_avg` and `capacity`: the utilisation and the capacity of the
    /// LLC's CPUs at the last refresh. A capacity of zero is not known.
    util_avg: AtomicU64,
    capacity: AtomicU64,
}

/// What a refresh of [`LlcShared`] reads of one CPU.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct LlcSample {
    /// The busy and the accounted time so far, in nanoseconds.
    pub busy_ns: u64,
    pub total_ns: u64,
    /// `cpu_util` and `capacity_of`, zero where nothing compares the caches.
    pub util: u64,
    pub capacity: u64,
}

/// NUMA nodes the distance table names (Linux `CONFIG_NODES_SHIFT` 6). A node
/// above that keeps the distances the ACPI SLIT defaults to.
const MAX_NODES: usize = 64;

/// Linux `LOCAL_DISTANCE`, `REMOTE_DISTANCE` and `RECLAIM_DISTANCE`.
const LOCAL_DISTANCE: u32 = 10;
const REMOTE_DISTANCE: u32 = 20;
const RECLAIM_DISTANCE: u32 = 30;

/// `nr_idle_scan` of an LLC whose utilisation is not known yet: no bound.
const NOT_MEASURED: u32 = u32::MAX;

/// Linux `SCHED_CAPACITY_SCALE`.
const CAPACITY_SCALE: u64 = 1024;

/// Linux `sd->imbalance_pct` of an LLC domain (`sd_init`, `SD_SHARE_LLC`).
const LLC_IMBALANCE_PCT: u64 = 117;

/// In `update_idle_cpu_scan`, `max(llc_weight, 32)`: a scan of a few CPUs costs
/// little, so it is only cut short when hardly one of them can be idle.
const SCAN_WEIGHT_MIN: u32 = 32;

/// Linux `update_idle_cpu_scan`: how many of an LLC's `weight` CPUs a scan may
/// look at when they were busy for `busy` of `total` accounted time. It falls
/// with the square of the utilisation, to zero at 100/117 (85%), where an LLC
/// counts as overloaded. A small LLC is taken for one of [`SCAN_WEIGHT_MIN`]
/// CPUs. The equation numbers are Linux's.
fn sis_util_nr_scan(weight: u32, busy: u64, total: u64) -> u32 {
    if weight == 0 || total == 0 {
        return NOT_MEASURED;
    }
    // [3]: the mean utilisation, scaled by SCHED_CAPACITY_SCALE.
    let x = (u128::from(busy.min(total)) * u128::from(CAPACITY_SCALE) / u128::from(total)) as u64;
    // [4]
    let pct = LLC_IMBALANCE_PCT;
    let tmp = (x * x * pct * pct / (10_000 * CAPACITY_SCALE)).min(CAPACITY_SCALE);
    let y = CAPACITY_SCALE - tmp;
    // [2]
    let nr = y * u64::from(weight.max(SCAN_WEIGHT_MIN)) / CAPACITY_SCALE;
    nr.min(u64::from(weight)) as u32
}

/// What a placement decision needs to know about the other CPUs, as the
/// caller sees them at this instant.
pub struct CpuView<'a> {
    /// Linux `available_idle_cpu`: halted in its executor with nothing staged
    /// for it, and schedulable.
    pub idle: &'a dyn Fn(usize) -> bool,
    /// Runs a task now (Linux `rq->curr != rq->idle`).
    pub running: &'a dyn Fn(usize) -> bool,
    /// Takes part in scheduling: online and `Active` or `Idle`. A CPU that
    /// does not is no sibling of anyone (Linux removes an offlined CPU from
    /// `cpu_smt_mask`).
    pub present: &'a dyn Fn(usize) -> bool,
}

impl CpuView<'_> {
    /// Whether `cpu`, as a sibling, leaves its core idle.
    #[inline]
    fn sibling_idle(&self, cpu: usize) -> bool {
        !(self.present)(cpu) || (self.idle)(cpu)
    }
}

impl fmt::Debug for CpuView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The fields are `&dyn Fn` closures, which have no `Debug` impl;
        // name the view without invoking them.
        f.debug_struct("CpuView").finish_non_exhaustive()
    }
}

/// The closures of one wake-time search.
struct Scan<'a> {
    /// Online and inside the task's affinity.
    usable: &'a dyn Fn(usize) -> bool,
    idle: &'a dyn Fn(usize) -> bool,
    sibling_idle: &'a dyn Fn(usize) -> bool,
}

/// What one LLC scan found.
#[derive(Default)]
struct Found {
    /// A CPU whose whole core is idle.
    core: Option<usize>,
    /// The first idle CPU seen on the way.
    idle: Option<usize>,
}

impl Found {
    #[inline]
    fn pick(&self) -> Option<usize> {
        self.core.or(self.idle)
    }
}

/// Where the busy CPU's tick sends its running task: the `dst` of an
/// [`SchedTopology::active_balance_target`] decision.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ActivePush {
    /// The CPU the task should move to.
    pub dst: usize,
    /// Linux `asym_active_balance`: move at once. Otherwise the move waits
    /// for [`ACTIVE_BALANCE_TRIES`] failed passes
    /// (`imbalanced_active_balance`).
    pub immediate: bool,
}

/// See the module documentation.
///
/// The live topology is one `&'static` instance ([`current`]); a policy
/// under test builds its own with [`SchedTopology::new`] and publishes
/// identities with [`SchedTopology::register`]. All reads are relaxed
/// atomic loads; nothing here takes a lock.
#[derive(Debug)]
pub struct SchedTopology {
    core_id: [AtomicU64; MAX_CPUS],
    llc_id: [AtomicU64; MAX_CPUS],
    /// Linux `cpu_smt_mask(cpu)`. Empty until the CPU registers; read
    /// through [`Self::smt_mask`], which always includes the CPU itself.
    smt: [AtomicCpuMask; MAX_CPUS],
    /// Linux `sched_domain_span(sd_llc)`. Empty when the LLC is unknown.
    llc: [AtomicCpuMask; MAX_CPUS],
    /// The CPUs of this CPU's NUMA node. Empty when the node is unknown.
    node: [AtomicCpuMask; MAX_CPUS],
    /// The number of this CPU's NUMA node plus one; zero when it is unknown.
    node_id: [AtomicU32; MAX_CPUS],
    /// Linux `node_distance(from, to)` at `from * MAX_NODES + to`; zero when
    /// the firmware gave none.
    distance: [AtomicU8; MAX_NODES * MAX_NODES],
    /// Linux `node_reclaim_distance`; zero for `RECLAIM_DISTANCE`.
    reclaim_distance: AtomicU32,
    /// The CPUs whose last-level cache is known, and those whose NUMA node is.
    with_llc: AtomicCpuMask,
    with_node: AtomicCpuMask,
    /// Every CPU that ever called [`Self::register`]: with the firmware's
    /// CPU count, bounds the scans that would otherwise walk all
    /// `MAX_CPUS` ids.
    registered: AtomicCpuMask,
    /// Linux `sched_core_priority`.
    priority: [AtomicI32; MAX_CPUS],
    /// Linux `cpu_l2c_id`: which CPUs share an L2, where `arch` finds that they
    /// may be more than the threads of one core.
    cluster_id: [AtomicU64; MAX_CPUS],
    /// Linux `cpu_clustergroup_mask(cpu)`. Empty where the L2 is not known.
    cluster: [AtomicCpuMask; MAX_CPUS],
    /// The size of each CPU's last-level cache in bytes (`get_cpu_cacheinfo_llc`
    /// as that CPU reports it); zero when it is unknown.
    llc_bytes: [AtomicU64; MAX_CPUS],
    /// Linux `cpu_scale`, see [`crate::cpu_capacity`].
    pub(crate) capacities: CpuCapacities,
    /// Indexed by the lowest CPU of the LLC.
    shared: [LlcShared; MAX_CPUS],
    /// Linux `sched_smt_present`: some core has more than one thread.
    smt_present: AtomicBool,
    /// Linux `cpu_smt_num_threads`: the most threads that a core has.
    smt_threads: AtomicU32,
    /// Linux `sched_cache_present`: a last-level cache of several CPUs is not
    /// the only one.
    several_llcs: AtomicBool,
    /// Linux `sched_cluster_active`: some L2 is shared by several cores.
    cluster_active: AtomicBool,
    /// Two last-level caches of different size are known. Everything that
    /// compares cache sizes looks at this first, so it costs other machines
    /// one load.
    llc_sizes_differ: AtomicBool,
    /// Linux `sched_itmt_capable`.
    itmt_capable: AtomicBool,
    /// Linux `sysctl_sched_itmt_enabled`: the multi-core levels carry
    /// `SD_ASYM_PACKING` (`x86_sched_itmt_flags`).
    itmt_enabled: AtomicBool,
}

static TOPOLOGY: SchedTopology = SchedTopology::new();

/// The running system's topology: the `&'static` instance the core
/// publishes at CPU start. Reads are relaxed atomic loads; a policy
/// treats it as read-only (see the module documentation).
#[inline]
pub fn current() -> &'static SchedTopology {
    &TOPOLOGY
}

/// Publish the executing CPU's core and LLC identities and refresh the NUMA
/// node spans. Cold: BSP scheduler init and each AP's executor entry.
pub(crate) fn register_current_cpu(llc: Option<u64>) {
    let cpu = narf_lib::percpu::current_cpu();
    #[cfg(target_arch = "x86_64")]
    let core = narf_arch::x86_64::cache_topology::current_core_id().map(u64::from);
    // No SMT identity is derived on other architectures: each CPU is the
    // only thread of its core.
    #[cfg(not(target_arch = "x86_64"))]
    let core = None;
    TOPOLOGY.register(cpu, core, llc);
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::cache_topology::{cpu_cluster_id, current_llc};
        TOPOLOGY.register_cache(
            cpu,
            cpu_cluster_id(cpu).map(u64::from),
            current_llc().map_or(0, |llc| llc.bytes),
        );
    }
    // The SRAT map is keyed through the MADT, which a later CPU start may
    // have completed: rebuild rather than extend.
    TOPOLOGY.set_nodes(|cpu| narf_acpi::cpu_node(cpu as u32));
    TOPOLOGY.set_node_distances(|from, to| u32::from(narf_acpi::node_distance(from, to)));
    crate::core_sched::topology_changed();
    // Linux `init_amd_zen_common`: two hops are near enough on Zen.
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::ident::{read, Vendor};
        let ident = read();
        if ident.vendor == Vendor::Amd && ident.family >= 0x17 {
            TOPOLOGY.reclaim_distance.store(32, Ordering::Release);
            narf_memory::reclaim::set_node_reclaim_distance(32);
        }
    }
    TOPOLOGY.rebuild_capacity_domains();
    crate::energy::cpus_changed();
}

/// Record one identity and link the CPUs that share it. Concurrent
/// registrations each store their identity before they read the others'
/// (`SeqCst`), so of two sharers at least one sees the other and sets both
/// bits; the masks only ever gain bits.
fn link(
    ids: &[AtomicU64; MAX_CPUS],
    masks: &[AtomicCpuMask; MAX_CPUS],
    cpu: usize,
    id: Option<u64>,
) -> bool {
    let Some(id) = id.filter(|id| *id != UNKNOWN) else {
        return false;
    };
    ids[cpu].store(id, Ordering::SeqCst);
    masks[cpu].set(cpu, Ordering::SeqCst);
    let mut linked = false;
    for (other, other_id) in ids.iter().enumerate() {
        if other != cpu && other_id.load(Ordering::SeqCst) == id {
            masks[other].set(cpu, Ordering::SeqCst);
            masks[cpu].set(other, Ordering::SeqCst);
            linked = true;
        }
    }
    linked
}

// Manual `Default`: `#[derive(Default)]` is not available here — the
// pinned toolchain caps array `Default` at 32 elements, and this struct
// holds `[T; MAX_CPUS]` arrays.
impl Default for SchedTopology {
    fn default() -> Self {
        Self::new()
    }
}

impl SchedTopology {
    /// An empty topology: no CPU registered, no ranking, no idle-core
    /// hint. The live instance is [`current`]; this constructor is for
    /// tests and models, which publish identities with [`Self::register`].
    pub const fn new() -> Self {
        Self {
            core_id: [const { AtomicU64::new(UNKNOWN) }; MAX_CPUS],
            llc_id: [const { AtomicU64::new(UNKNOWN) }; MAX_CPUS],
            smt: [const { AtomicCpuMask::new() }; MAX_CPUS],
            llc: [const { AtomicCpuMask::new() }; MAX_CPUS],
            node: [const { AtomicCpuMask::new() }; MAX_CPUS],
            node_id: [const { AtomicU32::new(0) }; MAX_CPUS],
            distance: [const { AtomicU8::new(0) }; MAX_NODES * MAX_NODES],
            reclaim_distance: AtomicU32::new(0),
            with_llc: AtomicCpuMask::new(),
            with_node: AtomicCpuMask::new(),
            registered: AtomicCpuMask::new(),
            priority: [const { AtomicI32::new(0) }; MAX_CPUS],
            cluster_id: [const { AtomicU64::new(UNKNOWN) }; MAX_CPUS],
            cluster: [const { AtomicCpuMask::new() }; MAX_CPUS],
            llc_bytes: [const { AtomicU64::new(0) }; MAX_CPUS],
            capacities: CpuCapacities::new(),
            shared: [const {
                LlcShared {
                    has_idle_cores: AtomicBool::new(false),
                    nr_idle_scan: AtomicU32::new(NOT_MEASURED),
                    scan_owner: AtomicBool::new(false),
                    scan_due: AtomicU64::new(0),
                    scan_busy_ns: AtomicU64::new(0),
                    scan_total_ns: AtomicU64::new(0),
                    util_avg: AtomicU64::new(0),
                    capacity: AtomicU64::new(0),
                }
            }; MAX_CPUS],
            smt_present: AtomicBool::new(false),
            smt_threads: AtomicU32::new(0),
            several_llcs: AtomicBool::new(false),
            cluster_active: AtomicBool::new(false),
            llc_sizes_differ: AtomicBool::new(false),
            itmt_capable: AtomicBool::new(false),
            itmt_enabled: AtomicBool::new(false),
        }
    }

    /// [`Self::new`] on the heap, never materialised on the stack: with
    /// `MAX_CPUS` = 1024 a topology is ~620 KiB, more than a kernel stack
    /// and a sizeable share of a host test thread's. For tests and models
    /// that need a topology of their own outside a `static`.
    pub fn new_boxed() -> alloc::boxed::Box<Self> {
        let layout = core::alloc::Layout::new::<Self>();
        // SAFETY: `layout` is `Self`'s, which is not zero-sized. Every field
        // is an atomic integer or bool, or an array or struct of them, for
        // which all-zero bytes are a valid value, so the zeroed allocation
        // is an initialised `Self`; `Box::from_raw` takes ownership of the
        // global-allocator block with that same layout.
        let mut topology = unsafe {
            let ptr = alloc::alloc::alloc_zeroed(layout).cast::<Self>();
            if ptr.is_null() {
                alloc::alloc::handle_alloc_error(layout);
            }
            alloc::boxed::Box::from_raw(ptr)
        };
        // The non-zero initial values: identities start unknown, and so does
        // how busy an LLC is.
        for id in topology
            .core_id
            .iter_mut()
            .chain(topology.llc_id.iter_mut())
            .chain(topology.cluster_id.iter_mut())
        {
            *id.get_mut() = UNKNOWN;
        }
        for shared in &mut topology.shared {
            *shared.nr_idle_scan.get_mut() = NOT_MEASURED;
        }
        topology
    }

    /// Publish `cpu`'s core and LLC identities. An identity of `None` leaves
    /// the CPU the only thread of its core, or its LLC unknown.
    ///
    /// Bring-up and test entry point: the core calls this for the live
    /// topology when a CPU starts. A policy must never register on
    /// [`current`] — the live topology is read-only for policies.
    pub fn register(&self, cpu: usize, core: Option<u64>, llc: Option<u64>) {
        if cpu >= MAX_CPUS {
            return;
        }
        self.registered.set(cpu, Ordering::Release);
        if link(&self.core_id, &self.smt, cpu, core) {
            self.smt_present.store(true, Ordering::Release);
        }
        link(&self.llc_id, &self.llc, cpu, llc);
        if !self.llc_span(cpu).is_empty() {
            self.with_llc.set(cpu, Ordering::AcqRel);
        }
        let threads = self.smt_mask(cpu).count() as u32;
        self.smt_threads.fetch_max(threads, Ordering::Release);
        // `sd_in_multi_llcs`: "it does not make sense to aggregate to 1 CPU".
        // Only among the CPUs whose cache is known: on arm64 every CPU
        // registers without one first, and learns it from the firmware later.
        if !self.several_llcs.load(Ordering::Relaxed) {
            let known = self.with_llc.load(Ordering::Acquire);
            let several = |cpu: usize| {
                let llc = self.llc_span(cpu);
                llc.count() > 1 && !known.is_subset_of(&llc)
            };
            if known.iter().any(several) {
                self.several_llcs.store(true, Ordering::Release);
            }
        }
    }

    /// Publish what else is known about `cpu`'s caches: the identity of the L2
    /// it shares with other cores, and the size of its last-level cache in
    /// bytes, zero when it is unknown. Call it after [`Self::register`] for the
    /// same CPU; bring-up and test entry point like that one.
    pub fn register_cache(&self, cpu: usize, cluster: Option<u64>, llc_bytes: u64) {
        if cpu >= MAX_CPUS {
            return;
        }
        // Linux drops a cluster domain that is no more than the core
        // (`sd_parent_degenerate`).
        if link(&self.cluster_id, &self.cluster, cpu, cluster)
            && self.cluster_span(cpu) != self.smt_mask(cpu)
        {
            self.cluster_active.store(true, Ordering::Release);
        }
        // `SeqCst`, as in `link`: of two CPUs that start together, one sees the
        // size of the other.
        self.llc_bytes[cpu].store(llc_bytes, Ordering::SeqCst);
        let differs = |other: &AtomicU64| {
            let other = other.load(Ordering::SeqCst);
            other != 0 && other != llc_bytes
        };
        if llc_bytes != 0 && self.llc_bytes.iter().any(differs) {
            self.llc_sizes_differ.store(true, Ordering::Release);
        }
    }

    /// The firmware's tables tell the last-level cache of a CPU that registered
    /// without one: see [`crate::steal::publish_firmware_llc`].
    pub(crate) fn learn_llc(&self, cpu: usize, id: u64, bytes: u64) {
        self.register(cpu, None, Some(id));
        self.register_cache(cpu, None, bytes);
        // Which CPUs a search by capacity covers depends on the caches.
        self.rebuild_capacity_domains();
    }

    /// Rebuild every CPU's NUMA node span from `node_of`.
    ///
    /// Bring-up and test entry point, as [`Self::register`]: the core
    /// rebuilds the live spans when a CPU starts; policies read them.
    ///
    /// One pass groups the CPUs by node, a second stores each CPU's group:
    /// O(`MAX_CPUS` × nodes), not the O(`MAX_CPUS`²) of comparing every pair,
    /// which at 1024 CPUs would cost a million comparisons per CPU start.
    pub fn set_nodes(&self, node_of: impl Fn(usize) -> Option<u32>) {
        let mut spans: alloc::vec::Vec<(u32, CpuMask)> = alloc::vec::Vec::new();
        for cpu in 0..self.node.len() {
            let Some(node) = node_of(cpu) else {
                continue;
            };
            match spans.iter_mut().find(|(n, _)| *n == node) {
                Some((_, span)) => span.set(cpu),
                None => spans.push((node, CpuMask::single(cpu))),
            }
        }
        for (cpu, mask) in self.node.iter().enumerate() {
            let span = node_of(cpu)
                .and_then(|node| spans.iter().find(|(n, _)| *n == node))
                .map_or(CpuMask::EMPTY, |(_, span)| *span);
            mask.store(&span, Ordering::Release);
            self.with_node
                .assign(cpu, !span.is_empty(), Ordering::Release);
            let id = node_of(cpu).and_then(|node| node.checked_add(1));
            self.node_id[cpu].store(id.unwrap_or(0), Ordering::Release);
        }
    }

    /// Record how far the nodes that hold CPUs are from each other, as
    /// `node_distance` tells it. Bring-up and test entry point, after
    /// [`Self::set_nodes`]. Placement reads this copy, so it takes no lock.
    pub fn set_node_distances(&self, node_distance: impl Fn(u32, u32) -> u32) {
        let mut nodes = 0u64;
        for id in &self.node_id {
            let node = id.load(Ordering::Acquire).wrapping_sub(1) as usize;
            if node < MAX_NODES {
                nodes |= 1u64 << node;
            }
        }
        let present = |node: &usize| (nodes >> *node) & 1 != 0;
        for from in (0..MAX_NODES).filter(present) {
            for to in (0..MAX_NODES).filter(present) {
                let distance = node_distance(from as u32, to as u32).clamp(1, 255);
                self.distance[from * MAX_NODES + to].store(distance as u8, Ordering::Release);
            }
        }
    }

    /// Linux `cpu_to_node(cpu)`; `None` when it is unknown.
    #[inline]
    pub fn node_of(&self, cpu: usize) -> Option<u32> {
        self.node_id
            .get(cpu)
            .and_then(|id| id.load(Ordering::Relaxed).checked_sub(1))
    }

    /// Linux `node_distance` between the nodes of two CPUs. A CPU whose node
    /// is unknown is local to the others like it and remote from the rest.
    #[inline]
    pub fn node_distance(&self, from: usize, to: usize) -> u32 {
        let node = |cpu: usize| {
            self.node_id
                .get(cpu)
                .map_or(0, |id| id.load(Ordering::Relaxed) as usize)
        };
        let (from, to) = (node(from), node(to));
        if (1..=MAX_NODES).contains(&from) && (1..=MAX_NODES).contains(&to) {
            let at = (from - 1) * MAX_NODES + (to - 1);
            let distance = self.distance[at].load(Ordering::Relaxed);
            if distance != 0 {
                return u32::from(distance);
            }
        }
        if from == to {
            LOCAL_DISTANCE
        } else {
            REMOTE_DISTANCE
        }
    }

    /// Linux `node_reclaim_distance`: fork and exec balancing and affine wakes
    /// do not reach nodes that are further away (`sd_init`).
    #[inline]
    pub fn node_reclaim_distance(&self) -> u32 {
        match self.reclaim_distance.load(Ordering::Relaxed) {
            0 => RECLAIM_DISTANCE,
            distance => distance,
        }
    }

    /// Whether a wake may be affine between two CPUs: Linux leaves
    /// `SD_WAKE_AFFINE` off a domain that spans nodes further apart than
    /// `node_reclaim_distance` (`sd_init`).
    #[inline]
    pub(crate) fn wake_affine_spans(&self, from: usize, to: usize) -> bool {
        self.node_distance(from, to) <= self.node_reclaim_distance()
    }

    /// Linux `cpu_smt_mask(cpu)`; always contains `cpu` (when `cpu` is in
    /// range; empty otherwise).
    #[inline]
    pub fn smt_mask(&self, cpu: usize) -> CpuMask {
        self.smt
            .get(cpu)
            .map_or(CpuMask::EMPTY, |mask| mask.load(Ordering::Relaxed))
            .with(cpu)
    }

    /// The CPUs sharing `cpu`'s last-level cache; empty when it is unknown.
    #[inline]
    pub fn llc_span(&self, cpu: usize) -> CpuMask {
        self.llc
            .get(cpu)
            .map_or(CpuMask::EMPTY, |mask| mask.load(Ordering::Relaxed))
    }

    /// Linux `cpu_clustergroup_mask(cpu)`: the CPUs that share `cpu`'s L2;
    /// empty when they are unknown.
    #[inline]
    pub fn cluster_span(&self, cpu: usize) -> CpuMask {
        self.cluster
            .get(cpu)
            .map_or(CpuMask::EMPTY, |mask| mask.load(Ordering::Relaxed))
    }

    /// Linux `cpu_smt_num_threads`.
    #[inline]
    pub(crate) fn smt_threads(&self) -> u32 {
        self.smt_threads.load(Ordering::Relaxed).max(1)
    }

    /// Linux `sched_cache_present`: there is more than one last-level cache,
    /// and one of several CPUs.
    #[inline]
    pub(crate) fn several_llcs(&self) -> bool {
        self.several_llcs.load(Ordering::Relaxed)
    }

    /// Linux `cpus_share_cache(a, b)`; false when a cache is not known.
    #[inline]
    pub(crate) fn share_llc(&self, a: usize, b: usize) -> bool {
        self.llc
            .get(a)
            .is_some_and(|mask| mask.contains(b, Ordering::Relaxed))
    }

    /// Linux `cpus_share_resources(a, b)`: they share an L2 cluster, or the
    /// last-level cache where there is no cluster (`sd_share_id`).
    pub(crate) fn share_resources(&self, a: usize, b: usize) -> bool {
        let id = |cpu: usize| {
            let cluster = self.cluster_span(cpu);
            match cluster.is_empty() || cluster == self.smt_mask(cpu) {
                true => self.llc_peers(cpu).first(),
                false => cluster.first(),
            }
        };
        a == b || id(a) == id(b)
    }

    /// Linux `sched_cluster_active`: some cores share an L2.
    #[inline]
    pub fn cluster_active(&self) -> bool {
        self.cluster_active.load(Ordering::Relaxed)
    }

    /// The size in bytes of `cpu`'s last-level cache as that CPU reports it;
    /// zero when it is unknown.
    #[inline]
    pub fn llc_bytes(&self, cpu: usize) -> u64 {
        self.llc_bytes
            .get(cpu)
            .map_or(0, |bytes| bytes.load(Ordering::Relaxed))
    }

    /// Whether the machine has last-level caches of different sizes.
    #[inline]
    pub fn llc_sizes_differ(&self) -> bool {
        self.llc_sizes_differ.load(Ordering::Relaxed)
    }

    /// The CPUs of `cpu`'s NUMA node; empty when it is unknown.
    #[inline]
    pub fn node_span(&self, cpu: usize) -> CpuMask {
        self.node
            .get(cpu)
            .map_or(CpuMask::EMPTY, |mask| mask.load(Ordering::Relaxed))
    }

    /// Linux `cpumask_of_node(cpu_to_node(cpu))`. Linux gives a CPU that the
    /// firmware left out some node (`numa_init_array`); here all of those count
    /// as one node, as [`Self::node_distance`] has it.
    #[inline]
    pub(crate) fn node_peers(&self, cpu: usize) -> CpuMask {
        let node = self.node_span(cpu);
        if node.is_empty() {
            CpuMask::FULL.and_not(&self.with_node.load(Ordering::Relaxed))
        } else {
            node
        }
    }

    /// Linux `cpu_coregroup_mask(cpu)` (drivers/base/arch_topology.c): the CPUs
    /// of its last-level cache. Where no cache is known that is the node, or
    /// what is left of it without the CPUs of known caches.
    #[inline]
    pub(crate) fn llc_peers(&self, cpu: usize) -> CpuMask {
        let llc = self.llc_span(cpu);
        if llc.is_empty() {
            self.node_peers(cpu)
                .and_not(&self.with_llc.load(Ordering::Relaxed))
        } else {
            llc
        }
    }

    /// The CPUs one multi-core balance pass spreads over (Linux: the span of
    /// the MC domain): the LLC, else the node, else every CPU.
    #[inline]
    pub fn balance_span(&self, cpu: usize) -> CpuMask {
        let llc = self.llc_span(cpu);
        if !llc.is_empty() {
            return llc;
        }
        let node = self.node_span(cpu);
        if !node.is_empty() {
            return node;
        }
        CpuMask::FULL
    }

    /// The CPUs priorities are compared across. Linux puts `SD_ASYM_PACKING`
    /// on the levels up to the package; the scheduler knows the node, which
    /// is the package on the parts that report a ranking.
    #[inline]
    pub fn asym_span(&self, cpu: usize) -> CpuMask {
        let node = self.node_span(cpu);
        if node.is_empty() {
            CpuMask::FULL
        } else {
            node
        }
    }

    /// Every CPU that ever registered.
    #[inline]
    pub(crate) fn registered_cpus(&self) -> CpuMask {
        self.registered.load(Ordering::Relaxed)
    }

    /// The CPU ids worth scanning when no span narrows a search: every CPU
    /// that registered, plus every id below `cpu_id_bound` (Linux
    /// `nr_cpu_ids`: each id the firmware reported or that was ever marked
    /// online). Walking the complement of a span over all `MAX_CPUS` ids
    /// instead would cost a closure call per absent CPU on a wake.
    #[inline]
    pub(crate) fn present_ids(&self) -> CpuMask {
        self.registered_cpus() | CpuMask::first_n(narf_lib::smp::cpu_id_bound())
    }

    /// Linux `sched_smt_active()`.
    #[inline]
    pub fn smt_active(&self) -> bool {
        self.smt_present.load(Ordering::Relaxed)
    }

    // ── The per-LLC idle-core hint ───────────────────────────────────────

    #[inline]
    fn llc_shared(&self, cpu: usize) -> Option<&LlcShared> {
        self.shared.get(self.llc_span(cpu).first()?)
    }

    /// Linux `test_idle_cores(cpu)`.
    #[inline]
    pub fn test_idle_cores(&self, cpu: usize) -> bool {
        self.llc_shared(cpu)
            .is_some_and(|shared| shared.has_idle_cores.load(Ordering::Relaxed))
    }

    /// Linux `set_idle_cores(cpu, val)`. Writes only on a change, so a
    /// steady state leaves the LLC's line shared.
    ///
    /// Maintained by whoever runs the idle-core search: the core maintains
    /// it when its own search runs; a policy running its own LLC scan
    /// owns the flag for the LLCs it scans.
    #[inline]
    pub fn set_idle_cores(&self, cpu: usize, val: bool) {
        if let Some(shared) = self.llc_shared(cpu) {
            if shared.has_idle_cores.load(Ordering::Relaxed) != val {
                shared.has_idle_cores.store(val, Ordering::Relaxed);
            }
        }
    }

    /// Linux `is_core_idle(cpu)`: every SMT sibling of `cpu`, other than
    /// `cpu` itself, is idle.
    #[inline]
    pub fn is_core_idle(&self, cpu: usize, sibling_idle: &dyn Fn(usize) -> bool) -> bool {
        self.smt_mask(cpu).without(cpu).iter().all(sibling_idle)
    }

    /// Linux `__update_idle_core(rq)`: `cpu` is going idle. If every sibling
    /// already is, the LLC has an idle core. One shared load when the flag
    /// is already set.
    pub fn update_idle_core(&self, cpu: usize, sibling_idle: &dyn Fn(usize) -> bool) {
        if !self.smt_active() || self.test_idle_cores(cpu) {
            return;
        }
        if self.is_core_idle(cpu, sibling_idle) {
            self.set_idle_cores(cpu, true);
        }
    }

    // ── The per-LLC scan bound (SIS_UTIL) ────────────────────────────────

    /// The scan bound of `cpu`'s LLC, [`NOT_MEASURED`] without one.
    #[inline]
    pub(crate) fn nr_idle_scan(&self, cpu: usize) -> u32 {
        self.llc_shared(cpu).map_or(NOT_MEASURED, |shared| {
            shared.nr_idle_scan.load(Ordering::Relaxed)
        })
    }

    /// Whether the scan bound of `cpu`'s LLC is due a refresh at `now`.
    #[inline]
    pub(crate) fn idle_scan_due(&self, cpu: usize, now: u64) -> bool {
        self.llc_shared(cpu)
            .is_some_and(|shared| now >= shared.scan_due.load(Ordering::Relaxed))
    }

    /// Linux `get_llc_stats`: the utilisation and the capacity of the CPUs of
    /// `cpu`'s LLC, as of the last [`Self::update_idle_scan`]. `None` while they
    /// are not known.
    #[inline]
    pub(crate) fn llc_stats(&self, cpu: usize) -> Option<(u64, u64)> {
        let shared = self.llc_shared(cpu)?;
        let capacity = shared.capacity.load(Ordering::Relaxed);
        (capacity != 0).then(|| (shared.util_avg.load(Ordering::Relaxed), capacity))
    }

    /// Linux `update_idle_cpu_scan`: set the scan bound of `cpu`'s LLC from how
    /// busy its CPUs were since the last refresh, and its utilisation and
    /// capacity (`record_sg_llc_stats`). `sample(c)` is what CPU `c` adds, or
    /// `None` if `c` takes no part in scheduling.
    ///
    /// One CPU does it, once per `interval` cycles, and writes the bound only
    /// when it changes: every wake in the LLC reads that cache line.
    pub(crate) fn update_idle_scan(
        &self,
        cpu: usize,
        now: u64,
        interval: u64,
        sample: &dyn Fn(usize) -> Option<LlcSample>,
    ) {
        let Some(shared) = self.llc_shared(cpu) else {
            return;
        };
        if shared.scan_owner.swap(true, Ordering::Acquire) {
            return;
        }
        if now >= shared.scan_due.load(Ordering::Relaxed) {
            let (mut busy, mut total, mut weight) = (0u64, 0u64, 0u32);
            let (mut util, mut capacity) = (0u64, 0u64);
            for sample in self.llc_span(cpu).iter().filter_map(sample) {
                busy = busy.saturating_add(sample.busy_ns);
                total = total.saturating_add(sample.total_ns);
                util = util.saturating_add(sample.util);
                capacity = capacity.saturating_add(sample.capacity);
                weight += 1;
            }
            shared.util_avg.store(util, Ordering::Relaxed);
            shared.capacity.store(capacity, Ordering::Relaxed);
            let last_busy = shared.scan_busy_ns.swap(busy, Ordering::Relaxed);
            let last_total = shared.scan_total_ns.swap(total, Ordering::Relaxed);
            // The first sample has nothing to compare with, and a CPU that
            // went offline takes its time out of the sums.
            if last_total != 0 && total > last_total {
                let nr =
                    sis_util_nr_scan(weight, busy.saturating_sub(last_busy), total - last_total);
                if shared.nr_idle_scan.load(Ordering::Relaxed) != nr {
                    shared.nr_idle_scan.store(nr, Ordering::Relaxed);
                }
            }
            shared
                .scan_due
                .store(now.saturating_add(interval), Ordering::Relaxed);
        }
        shared.scan_owner.store(false, Ordering::Release);
    }

    // ── Wake placement ───────────────────────────────────────────────────

    /// Linux `select_idle_smt`: an idle thread of `target`'s own core.
    fn select_idle_smt(&self, target: usize, span: &CpuMask, scan: &Scan<'_>) -> Option<usize> {
        (self.smt_mask(target) & span)
            .without(target)
            .iter()
            .find(|&cpu| (scan.usable)(cpu) && (scan.idle)(cpu))
    }

    /// Linux `select_idle_core`: whether every thread of `core`'s core is
    /// idle. Otherwise the core leaves `cpus`, and the first idle usable
    /// thread seen is remembered in `idle_cpu`.
    fn select_idle_core(
        &self,
        core: usize,
        cpus: &mut CpuMask,
        idle_cpu: &mut Option<usize>,
        scan: &Scan<'_>,
    ) -> bool {
        let smt = self.smt_mask(core);
        let mut idle = true;
        for cpu in smt.iter() {
            if !(scan.sibling_idle)(cpu) {
                idle = false;
                if idle_cpu.is_none() {
                    continue;
                }
                break;
            }
            if idle_cpu.is_none() && cpus.contains(cpu) && (scan.usable)(cpu) && (scan.idle)(cpu) {
                *idle_cpu = Some(cpu);
            }
        }
        if idle {
            return true;
        }
        *cpus = cpus.and_not(&smt);
        false
    }

    /// Linux `select_idle_cpu`: scan `span` from the CPU after `target`,
    /// wrapping. With `has_idle_core`, look for a fully idle core and
    /// remember the first idle thread; without, stop at the first idle CPU,
    /// or after `limit` usable CPUs. A `limit` of zero is an LLC too busy to
    /// have an idle CPU or core, and nothing is scanned. `target` itself is
    /// the busy CPU the task is leaving and is never returned.
    fn select_idle_cpu(
        &self,
        span: &CpuMask,
        has_idle_core: bool,
        target: usize,
        limit: u32,
        scan: &Scan<'_>,
    ) -> Found {
        let mut found = Found::default();
        if limit == 0 {
            return found;
        }
        let mut budget = limit;
        let mut cpus = span.without(target);
        // "Scan cluster first": `sched_cluster_active` and `SD_CLUSTER`.
        if self.cluster_active() {
            let cluster = self.cluster_span(target) & cpus;
            if self.scan_idle(
                &cluster,
                &mut cpus,
                has_idle_core,
                target,
                &mut budget,
                scan,
                &mut found,
            ) {
                return found;
            }
            cpus = cpus.and_not(&cluster);
        }
        let rest = cpus;
        self.scan_idle(
            &rest,
            &mut cpus,
            has_idle_core,
            target,
            &mut budget,
            scan,
            &mut found,
        );
        found
    }

    /// One `for_each_cpu_wrap` loop of `select_idle_cpu`, over `span`. `cpus`
    /// are the CPUs not judged yet. Returns whether the search is over: a core
    /// or CPU was found, or `budget` is used up.
    #[allow(clippy::too_many_arguments)]
    fn scan_idle(
        &self,
        span: &CpuMask,
        cpus: &mut CpuMask,
        has_idle_core: bool,
        target: usize,
        budget: &mut u32,
        scan: &Scan<'_>,
        found: &mut Found,
    ) -> bool {
        for cpu in span.iter_wrap(target + 1) {
            // A core already judged took its threads out of `cpus`.
            if !cpus.contains(cpu) || !(scan.usable)(cpu) {
                continue;
            }
            if has_idle_core {
                if self.select_idle_core(cpu, cpus, &mut found.idle, scan) {
                    found.core = Some(cpu);
                    return true;
                }
            } else {
                if *budget == 0 {
                    return true;
                }
                *budget -= 1;
                if (scan.idle)(cpu) {
                    found.idle = Some(cpu);
                    return true;
                }
            }
        }
        false
    }

    /// The part of Linux `select_idle_sibling` that searches one last-level
    /// cache, whose CPUs are `span`, for a task that would wait on `target`.
    /// `prev` is the task's own CPU if it is one of them.
    fn select_idle_llc(
        &self,
        target: usize,
        prev: Option<usize>,
        span: &CpuMask,
        scan: &Scan<'_>,
    ) -> Option<usize> {
        let mut has_idle_core = false;
        if self.smt_active() {
            has_idle_core = self.test_idle_cores(target);
            if !has_idle_core {
                let sibling = prev.and_then(|prev| self.select_idle_smt(prev, span, scan));
                if sibling.is_some() {
                    return sibling;
                }
            }
        }
        let limit = self.nr_idle_scan(target);
        let found = self.select_idle_cpu(span, has_idle_core, target, limit, scan);
        if has_idle_core && limit != 0 && found.core.is_none() {
            self.set_idle_cores(target, false);
        }
        found.pick()
    }

    /// Linux `select_idle_sibling` for a wake that is affine to `target`, the
    /// busy CPU of the waker: an idle CPU of its last-level cache
    /// ([`Self::llc_peers`]). `prev` is the wakee's own CPU, which is busy, in
    /// that cache or not. `None` when there is none, and the wakee then queues
    /// on `target`.
    pub(crate) fn select_idle_in_cache(
        &self,
        prev: CpuId,
        target: CpuId,
        is_online: &dyn Fn(CpuId) -> bool,
        is_idle: &dyn Fn(CpuId) -> bool,
        allowed: &dyn Fn(CpuId) -> bool,
    ) -> Option<CpuId> {
        let target = target.0 as usize;
        let span = self.llc_peers(target) & self.present_ids();
        let prev = Some(prev.0 as usize).filter(|&prev| span.contains(prev));
        let usable = |cpu: usize| is_online(CpuId(cpu as u32)) && allowed(CpuId(cpu as u32));
        let idle = |cpu: usize| is_idle(CpuId(cpu as u32));
        let sibling_idle = |cpu: usize| !is_online(CpuId(cpu as u32)) || idle(cpu);
        let scan = Scan {
            usable: &usable,
            idle: &idle,
            sibling_idle: &sibling_idle,
        };
        self.select_idle_llc(target, prev, &span, &scan)
            .map(|cpu| CpuId(cpu as u32))
    }

    /// Wake-time idle-CPU selection for a task leaving the busy `prev_cpu`:
    /// Linux `select_idle_sibling`, intersected with the wakee's affinity.
    ///
    /// 1. Wake-affine: the waker's CPU when it is idle and shares a cache
    ///    with `prev_cpu` (`wake_affine_idle`; an unknown LLC falls back to
    ///    the node test).
    /// 2. Inside `prev_cpu`'s LLC: when the LLC's idle-core flag is set, the
    ///    first fully idle core scanning from the CPU after `prev_cpu`
    ///    (`select_idle_core`), and failing that the first idle thread the
    ///    scan passed, clearing the flag; when it is clear, an idle thread of
    ///    `prev_cpu`'s own core (`select_idle_smt`), then the first idle CPU
    ///    (`select_idle_cpu`), looking at no more CPUs than the LLC's scan
    ///    bound. The CPUs that share `prev_cpu`'s L2 are scanned before the
    ///    others. Without SMT this is the first idle CPU. An LLC busy beyond
    ///    85% is not scanned.
    /// 3. Outside the LLC, where Linux's fast path does not look: the node,
    ///    then any CPU, a fully idle core before an idle thread. This keeps
    ///    a wake storm from serialising on a full LLC while others idle.
    ///
    /// `None` keeps the wakee on `prev_cpu`. An offline CPU counts as an idle
    /// sibling and is never returned.
    pub fn select_idle_sibling(
        &self,
        prev_cpu: CpuId,
        waker_cpu: CpuId,
        is_online: &dyn Fn(CpuId) -> bool,
        is_idle: &dyn Fn(CpuId) -> bool,
        allowed: &dyn Fn(CpuId) -> bool,
    ) -> Option<CpuId> {
        let prev = prev_cpu.0 as usize;
        let waker = waker_cpu.0 as usize;
        if prev >= MAX_CPUS {
            return None;
        }
        let llc = self.llc_span(prev);
        let node = self.node_span(prev);
        let same_node = |cpu: usize| node.is_empty() || node.contains(cpu);
        let shares_cache = |cpu: usize| {
            if !llc.is_empty() && !self.llc_span(cpu).is_empty() {
                llc.contains(cpu)
            } else {
                same_node(cpu)
            }
        };
        if waker != prev
            && waker < MAX_CPUS
            && is_online(waker_cpu)
            && is_idle(waker_cpu)
            && shares_cache(waker)
            && allowed(waker_cpu)
        {
            return Some(waker_cpu);
        }
        let usable = |cpu: usize| is_online(CpuId(cpu as u32)) && allowed(CpuId(cpu as u32));
        let idle = |cpu: usize| is_idle(CpuId(cpu as u32));
        let sibling_idle = |cpu: usize| !is_online(CpuId(cpu as u32)) || idle(cpu);
        let scan = Scan {
            usable: &usable,
            idle: &idle,
            sibling_idle: &sibling_idle,
        };
        let smt = self.smt_active();
        if !llc.is_empty() {
            if let Some(cpu) = self.select_idle_llc(prev, Some(prev), &llc, &scan) {
                return Some(CpuId(cpu as u32));
            }
        }
        let mut seen = llc;
        if !node.is_empty() {
            let found = self.select_idle_cpu(&node.and_not(&seen), smt, prev, u32::MAX, &scan);
            if let Some(cpu) = found.pick() {
                return Some(CpuId(cpu as u32));
            }
            seen |= node;
        }
        let rest = self.present_ids().and_not(&seen);
        self.select_idle_cpu(&rest, smt, prev, u32::MAX, &scan)
            .pick()
            .map(|cpu| CpuId(cpu as u32))
    }

    // ── Core priorities (ITMT, AMD preferred core) ───────────────────────

    /// Linux `sched_set_itmt_core_prio(prio, cpu)`.
    ///
    /// Driver and test entry point: the cpufreq driver sets the live
    /// ranking through [`sched_set_itmt_core_prio`]; a policy must never
    /// rewrite the live ranking. Tests set a fabricated topology's
    /// ranking with this method directly.
    pub fn set_core_prio(&self, prio: i32, cpu: usize) {
        if let Some(slot) = self.priority.get(cpu) {
            slot.store(prio, Ordering::Relaxed);
        }
    }

    /// Linux `arch_asym_cpu_priority(cpu)`.
    #[inline]
    pub fn core_prio(&self, cpu: usize) -> i32 {
        self.priority
            .get(cpu)
            .map_or(0, |slot| slot.load(Ordering::Relaxed))
    }

    /// Linux `sched_asym_prefer(a, b)`.
    #[inline]
    pub fn asym_prefer(&self, a: usize, b: usize) -> bool {
        self.core_prio(a) > self.core_prio(b)
    }

    /// Linux `sched_set_itmt_support()`: the platform ranks its cores, so
    /// the scheduler packs onto the preferred ones.
    ///
    /// Driver and test entry point, as [`Self::set_core_prio`].
    pub fn set_itmt_support(&self) {
        if !self.itmt_capable.swap(true, Ordering::AcqRel) {
            self.itmt_enabled.store(true, Ordering::Release);
        }
    }

    /// Linux `sched_clear_itmt_support()`.
    ///
    /// Driver and test entry point, as [`Self::set_core_prio`].
    pub fn clear_itmt_support(&self) {
        if self.itmt_capable.swap(false, Ordering::AcqRel) {
            self.itmt_enabled.store(false, Ordering::Release);
        }
    }

    /// Whether priorities steer balancing (Linux: the multi-core levels have
    /// `SD_ASYM_PACKING`).
    #[inline]
    pub fn asym_packing(&self) -> bool {
        self.itmt_enabled.load(Ordering::Relaxed)
    }

    /// Linux `sched_use_asym_prio(sd, cpu)` at a multi-core level: with SMT a
    /// CPU's priority counts only while the rest of its core is idle.
    #[inline]
    fn use_asym_prio(&self, cpu: usize, view: &CpuView<'_>) -> bool {
        self.asym_packing()
            && (!self.smt_active() || self.is_core_idle(cpu, &|sibling| view.sibling_idle(sibling)))
    }

    // ── Balancing ────────────────────────────────────────────────────────

    /// The idle CPU to ask for a pull of queued work `victim` holds, among
    /// `candidates` for which `ready` holds, scanning from the CPU after
    /// `victim`, wrapping. Linux `should_we_balance`: an idle CPU on a fully
    /// idle core before the idle sibling of a busy one. With asym packing,
    /// among the idle cores of `victim`'s span the most preferred, which is
    /// where asym packing would move the task next. `None` when no candidate
    /// is ready.
    pub fn idle_pull_target(
        &self,
        victim: usize,
        candidates: CpuMask,
        ready: &dyn Fn(usize) -> bool,
        view: &CpuView<'_>,
    ) -> Option<usize> {
        let smt = self.smt_active();
        let asym = self.asym_packing();
        let span = self.asym_span(victim);
        let sibling_idle = |cpu: usize| view.sibling_idle(cpu);
        let mut preferred: Option<usize> = None;
        let mut idle_core: Option<usize> = None;
        let mut idle_smt: Option<usize> = None;
        for cpu in candidates.without(victim).iter_wrap(victim + 1) {
            // With an idle core in hand, only a more preferred one matters:
            // one priority load rules the rest out before their state is read.
            let outranks =
                span.contains(cpu) && preferred.is_none_or(|best| self.asym_prefer(cpu, best));
            if (idle_core.is_some() && !outranks) || !ready(cpu) {
                continue;
            }
            if smt && !self.is_core_idle(cpu, &sibling_idle) {
                idle_smt.get_or_insert(cpu);
                continue;
            }
            if !asym {
                return Some(cpu);
            }
            idle_core.get_or_insert(cpu);
            if outranks {
                preferred = Some(cpu);
            }
        }
        preferred.or(idle_core).or(idle_smt)
    }

    /// Whether the task running alone on the busy CPU `src` should move, and
    /// where: the decision Linux's idle balance reaches for a source whose
    /// only task cannot be detached because it is running
    /// (`sched_balance_rq` → `need_active_balance`), made here from `src`'s
    /// own tick. `candidates` are the online CPUs the task may run on.
    ///
    /// - **Asym packing** (`group_asym_packing`): `src`'s core has exactly
    ///   one busy CPU (`sched_group_asym`), and a candidate on a fully idle
    ///   core (`sched_use_asym_prio`) outranks the core's most preferred CPU
    ///   (`sched_asym`). The most preferred such candidate is the
    ///   destination. Immediate (`asym_active_balance`).
    /// - **SMT balance** (`group_smt_balance`): more than one CPU of `src`'s
    ///   core runs a task, and a candidate in the balance span sits on a
    ///   fully idle core (`smt_balance`; a busy core against an idle one is
    ///   never "balanced"). Immediate under asym packing, where the
    ///   destination's priority counts and the source's does not
    ///   (`asym_active_balance`); otherwise after
    ///   [`ACTIVE_BALANCE_TRIES`] failed passes.
    ///
    /// `None` leaves the task where it is: siblings stay paired when every
    /// core is busy.
    pub fn active_balance_target(
        &self,
        src: usize,
        candidates: CpuMask,
        view: &CpuView<'_>,
    ) -> Option<ActivePush> {
        if src >= MAX_CPUS {
            return None;
        }
        let smt = self.smt_active();
        let asym = self.asym_packing();
        if !smt && !asym {
            return None;
        }
        let sibling_idle = |cpu: usize| view.sibling_idle(cpu);
        let candidates = candidates.without(src);
        // The source core as a balance pass counts it.
        let mut busy = 0u32;
        let mut running = 0u32;
        let mut core_prio = self.core_prio(src);
        for cpu in self.smt_mask(src).iter() {
            if cpu != src && !(view.present)(cpu) {
                continue;
            }
            core_prio = core_prio.max(self.core_prio(cpu));
            if cpu == src || !(view.idle)(cpu) {
                busy += 1;
            }
            if cpu == src || (view.running)(cpu) {
                running += 1;
            }
        }
        let idle_core = |cpu: usize| {
            cpu < MAX_CPUS && (view.idle)(cpu) && (!smt || self.is_core_idle(cpu, &sibling_idle))
        };
        if asym && busy == 1 {
            let mut best: Option<usize> = None;
            for cpu in (candidates & self.asym_span(src)).iter() {
                if self.core_prio(cpu) > core_prio
                    && best.is_none_or(|best| self.asym_prefer(cpu, best))
                    && idle_core(cpu)
                {
                    best = Some(cpu);
                }
            }
            if let Some(dst) = best {
                return Some(ActivePush {
                    dst,
                    immediate: true,
                });
            }
        }
        if smt && running > 1 {
            let mut best: Option<usize> = None;
            for cpu in (candidates & self.balance_span(src)).iter_wrap(src + 1) {
                if best.is_some_and(|best| !self.asym_prefer(cpu, best)) || !idle_core(cpu) {
                    continue;
                }
                best = Some(cpu);
                if !asym {
                    break;
                }
            }
            if let Some(dst) = best {
                // `asym_active_balance`: the destination's core is idle, so
                // its priority counts; the source's core is not, so its
                // priority does not.
                return Some(ActivePush {
                    dst,
                    immediate: asym && self.use_asym_prio(dst, view),
                });
            }
        }
        None
    }

    /// Whether `cpu`, which carries no load, is a worse place for a new task
    /// than another unloaded CPU: its core has a loaded thread. Linux's fork
    /// and exec placement picks the group with the most idle CPUs
    /// (`sched_balance_find_dst_group`, `group_has_spare`), which at the
    /// multi-core level is a fully idle core before a half-busy one.
    #[inline]
    pub fn shares_loaded_core(&self, cpu: usize, loaded: &dyn Fn(usize) -> bool) -> bool {
        self.smt_active() && !self.is_core_idle(cpu, &|sibling| !loaded(sibling))
    }

    /// Forget everything (smokes build a topology of their own).
    #[doc(hidden)]
    pub(crate) fn __reset_for_test(&self) {
        for id in self
            .core_id
            .iter()
            .chain(&self.llc_id)
            .chain(&self.cluster_id)
        {
            id.store(UNKNOWN, Ordering::SeqCst);
        }
        for mask in self
            .smt
            .iter()
            .chain(&self.llc)
            .chain(&self.node)
            .chain(&self.cluster)
        {
            mask.store(&CpuMask::EMPTY, Ordering::SeqCst);
        }
        for bytes in &self.llc_bytes {
            bytes.store(0, Ordering::SeqCst);
        }
        self.smt_threads.store(0, Ordering::SeqCst);
        self.several_llcs.store(false, Ordering::SeqCst);
        self.cluster_active.store(false, Ordering::SeqCst);
        self.llc_sizes_differ.store(false, Ordering::SeqCst);
        for id in &self.node_id {
            id.store(0, Ordering::SeqCst);
        }
        for distance in &self.distance {
            distance.store(0, Ordering::SeqCst);
        }
        self.reclaim_distance.store(0, Ordering::SeqCst);
        self.with_llc.store(&CpuMask::EMPTY, Ordering::SeqCst);
        self.with_node.store(&CpuMask::EMPTY, Ordering::SeqCst);
        self.registered.store(&CpuMask::EMPTY, Ordering::SeqCst);
        for priority in &self.priority {
            priority.store(0, Ordering::SeqCst);
        }
        self.capacities.reset();
        for shared in &self.shared {
            shared.has_idle_cores.store(false, Ordering::SeqCst);
            shared.nr_idle_scan.store(NOT_MEASURED, Ordering::SeqCst);
            shared.scan_owner.store(false, Ordering::SeqCst);
            shared.scan_due.store(0, Ordering::SeqCst);
            shared.scan_busy_ns.store(0, Ordering::SeqCst);
            shared.scan_total_ns.store(0, Ordering::SeqCst);
            shared.util_avg.store(0, Ordering::SeqCst);
            shared.capacity.store(0, Ordering::SeqCst);
        }
        self.smt_present.store(false, Ordering::SeqCst);
        self.itmt_capable.store(false, Ordering::SeqCst);
        self.itmt_enabled.store(false, Ordering::SeqCst);
    }
}

/// Record the priority of `cpu`'s core for asym packing: a higher value is a
/// more preferred core. Linux `sched_set_itmt_core_prio(prio, cpu)`
/// (arch/x86/kernel/itmt.c). The cpufreq driver calls it with the platform's
/// ranking of each CPU (AMD CPPC highest performance, Intel HWP), at init and
/// again whenever the platform changes the ranking; the next balance pass
/// reads the new value. Takes effect once [`sched_set_itmt_support`] has run.
pub fn sched_set_itmt_core_prio(prio: i32, cpu: u32) {
    TOPOLOGY.set_core_prio(prio, cpu as usize);
}

/// Declare that the platform ranks its cores and turn asym packing on. Linux
/// `sched_set_itmt_support()`. Call it after the priorities are set.
/// Idempotent.
pub fn sched_set_itmt_support() {
    TOPOLOGY.set_itmt_support();
}

/// Withdraw [`sched_set_itmt_support`]: priorities no longer steer
/// balancing. Linux `sched_clear_itmt_support()`. Idempotent.
pub fn sched_clear_itmt_support() {
    TOPOLOGY.clear_itmt_support();
}

mod tests {
    use super::{ActivePush, CpuView, SchedTopology};
    use crate::affinity::CpuId;
    use core::sync::atomic::Ordering;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::cpumask::CpuMask;

    /// A Ryzen 5 7600X as Linux numbers it: six cores, twelve threads,
    /// siblings (0,1), (2,3), … (10,11), one LLC, one node.
    fn zen4(topology: &SchedTopology) {
        topology.__reset_for_test();
        for cpu in 0..12usize {
            topology.register(cpu, Some(cpu as u64 / 2), Some(7));
        }
        topology.set_nodes(|cpu| (cpu < 12).then_some(0));
    }

    /// The CPPC rankings measured on that part, per core.
    const RANKING: [i32; 6] = [186, 181, 186, 176, 166, 171];

    fn rank(topology: &SchedTopology) {
        for cpu in 0..12usize {
            topology.set_core_prio(RANKING[cpu / 2], cpu);
        }
        topology.set_itmt_support();
    }

    const ONLINE: u64 = 0xfff;

    /// A view in which exactly the CPUs of `busy` run a task.
    fn wake(topology: &SchedTopology, prev: u32, busy: u64, allowed: u64) -> Option<u32> {
        let online = |cpu: CpuId| ONLINE & (1 << cpu.0) != 0;
        let idle = |cpu: CpuId| busy & (1 << cpu.0) == 0;
        let allowed = |cpu: CpuId| allowed & (1 << cpu.0) != 0;
        topology
            .select_idle_sibling(CpuId(prev), CpuId(prev), &online, &idle, &allowed)
            .map(|cpu| cpu.0)
    }

    fn push(topology: &SchedTopology, src: usize, busy: u64, allowed: u64) -> Option<ActivePush> {
        let idle = |cpu: usize| busy & (1 << cpu) == 0;
        let running = |cpu: usize| busy & (1 << cpu) != 0;
        let present = |cpu: usize| ONLINE & (1 << cpu) != 0;
        topology.active_balance_target(
            src,
            CpuMask::from_u64(allowed & ONLINE),
            &CpuView {
                idle: &idle,
                running: &running,
                present: &present,
            },
        )
    }

    fn pull(topology: &SchedTopology, victim: usize, busy: u64, allowed: u64) -> Option<usize> {
        let idle = |cpu: usize| busy & (1 << cpu) == 0;
        let running = |cpu: usize| busy & (1 << cpu) != 0;
        let present = |cpu: usize| ONLINE & (1 << cpu) != 0;
        topology.idle_pull_target(
            victim,
            CpuMask::from_u64(allowed & ONLINE),
            &idle,
            &CpuView {
                idle: &idle,
                running: &running,
                present: &present,
            },
        )
    }

    /// The last thread of each fully idle core goes idle.
    fn settle_idle(topology: &SchedTopology, busy: u64) {
        let sibling_idle = |cpu: usize| busy & (1 << cpu) == 0;
        for cpu in 0..12usize {
            if busy & (1 << cpu) == 0 {
                topology.update_idle_core(cpu, &sibling_idle);
            }
        }
    }

    /// A wake leaving a busy CPU takes a fully idle core over the idle thread
    /// of a half-busy core that comes first in the scan.
    fn smoke_sched_wake_prefers_fully_idle_core() -> TestResult {
        static TOPOLOGY: SchedTopology = SchedTopology::new();
        zen4(&TOPOLOGY);
        // Core 0 full, core 1 half busy (CPU 3 idle), core 2 fully idle.
        let busy = 0b0000_0000_0111;
        settle_idle(&TOPOLOGY, busy);
        if !TOPOLOGY.test_idle_cores(0) {
            return TestResult::Fail("a core going fully idle did not raise the LLC's hint");
        }
        match wake(&TOPOLOGY, 0, busy, ONLINE) {
            Some(4) => {}
            Some(3) => {
                return TestResult::Fail(
                    "wake took the idle thread of a half-busy core over an idle core",
                )
            }
            _ => return TestResult::Fail("wake did not find the fully idle core"),
        }
        // Every core has a busy thread: the scan finds no idle core, returns
        // the first idle thread it passed and clears the hint.
        let busy = 0b0101_0101_0111;
        if wake(&TOPOLOGY, 0, busy, ONLINE) != Some(3) {
            return TestResult::Fail("wake with no idle core did not fall back to an idle thread");
        }
        if TOPOLOGY.test_idle_cores(0) {
            return TestResult::Fail("a scan that found no idle core left the hint set");
        }
        // Hint clear: the idle thread of the previous CPU's own core first.
        let busy = 0b0101_0101_0101;
        if wake(&TOPOLOGY, 0, busy, ONLINE) != Some(1) {
            return TestResult::Fail("wake did not take the idle thread of the previous core");
        }
        // A core goes fully idle again: its last thread raises the hint and
        // the next wake lands there, past nearer idle threads.
        let busy = 0b0101_0001_0101;
        settle_idle(&TOPOLOGY, busy);
        if wake(&TOPOLOGY, 0, busy, ONLINE) != Some(6) {
            return TestResult::Fail("wake did not follow a core that went idle");
        }
        // Nothing idle keeps the previous CPU.
        if wake(&TOPOLOGY, 0, ONLINE, ONLINE).is_some() {
            return TestResult::Fail("wake left its CPU for a busy one");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_wake_prefers_fully_idle_core
    );

    /// A wake looks at no more CPUs than the LLC's utilisation allows (Linux
    /// `SIS_UTIL`), and at none in an LLC busy beyond 85%.
    fn smoke_sched_wake_scan_bounded_by_llc_utilisation() -> TestResult {
        use super::{sis_util_nr_scan, LlcSample, NOT_MEASURED};
        for (weight, pct, nr) in [
            (12, 0, 12),
            (12, 50, 12),
            (12, 70, 10),
            (12, 75, 7),
            (12, 85, 0),
            (12, 100, 0),
            (64, 0, 64),
            (64, 50, 42),
            (64, 75, 14),
            (64, 85, 0),
        ] {
            if sis_util_nr_scan(weight, pct, 100) != nr {
                return TestResult::Fail("the scan bound is not Linux's");
            }
        }
        let topology = SchedTopology::new_boxed();
        zen4(&topology);
        // Only CPU 9 is idle, the ninth that a scan from CPU 0 looks at.
        let busy = ONLINE & !(1 << 9);
        if topology.nr_idle_scan(0) != NOT_MEASURED || wake(&topology, 0, busy, ONLINE) != Some(9) {
            return TestResult::Fail("an LLC that was not measured bounded the scan");
        }
        let sample = |busy_ns: u64, total_ns: u64| LlcSample {
            busy_ns,
            total_ns,
            util: 256,
            capacity: 1024,
        };
        if topology.llc_stats(0).is_some() {
            return TestResult::Fail("an LLC that was not measured has a utilisation");
        }
        topology.update_idle_scan(0, 1_000, 500, &|_| Some(sample(10, 100)));
        // Of twelve CPUs, and all of them read the same.
        if topology.llc_stats(5) != Some((12 * 256, 12 * 1024)) {
            return TestResult::Fail("the utilisation is not the sum of the CPUs'");
        }
        if topology.nr_idle_scan(0) != NOT_MEASURED {
            return TestResult::Fail("one sample gave a bound");
        }
        if topology.idle_scan_due(3, 1_499) || !topology.idle_scan_due(3, 1_500) {
            return TestResult::Fail("the next refresh is not due one interval later");
        }
        // Busy for 75 of the 100 ns since.
        topology.update_idle_scan(3, 1_500, 500, &|_| Some(sample(85, 200)));
        if topology.nr_idle_scan(0) != 7 {
            return TestResult::Fail("an LLC of twelve CPUs busy for 75% is not bounded to seven");
        }
        if wake(&topology, 0, busy, ONLINE).is_some() {
            return TestResult::Fail("the scan went past its bound");
        }
        if wake(&topology, 0, ONLINE & !(1 << 5), ONLINE) != Some(5) {
            return TestResult::Fail("the scan missed an idle CPU within its bound");
        }
        topology.update_idle_scan(0, 2_000, 500, &|_| Some(sample(2_200, 2_340)));
        if topology.nr_idle_scan(0) != 0 {
            return TestResult::Fail("an overloaded LLC is still scanned");
        }
        // Not even for an idle core, whose hint stays for the next scan.
        let busy = 0b0000_0011_1111;
        settle_idle(&topology, busy);
        if wake(&topology, 0, busy, ONLINE).is_some() || !topology.test_idle_cores(0) {
            return TestResult::Fail("an overloaded LLC was searched for an idle core");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_wake_scan_bounded_by_llc_utilisation
    );

    /// An affine wake finds an idle CPU in the cache of its waker and nowhere
    /// else, and does not reach a node beyond `node_reclaim_distance`. CPUs
    /// that report no cache share their node's.
    fn smoke_sched_affine_wake_stays_in_the_wakers_cache() -> TestResult {
        let topology = SchedTopology::new_boxed();
        // Node 0: CPUs 0-3 with a cache, 4-7 that report none. Node 1: 8-11.
        for cpu in 0..12usize {
            let llc = match cpu {
                0..=3 => Some(1),
                4..=7 => None,
                _ => Some(2),
            };
            topology.register(cpu, None, llc);
        }
        topology.set_nodes(|cpu| (cpu < 12).then_some(u32::from(cpu >= 8)));
        let pick = |target: u32, busy: u64, allowed: u64| {
            let online = |cpu: CpuId| cpu.0 < 12;
            let idle = |cpu: CpuId| busy & (1 << cpu.0) == 0;
            let allowed = |cpu: CpuId| allowed & (1 << cpu.0) != 0;
            topology
                .select_idle_in_cache(CpuId(9), CpuId(target), &online, &idle, &allowed)
                .map(|cpu| cpu.0)
        };
        if pick(0, 0b0011, ONLINE) != Some(2) || pick(0, 0b0011, 0b1000) != Some(3) {
            return TestResult::Fail("an idle CPU of the waker's cache was not found");
        }
        if pick(0, 0b1111, ONLINE).is_some() {
            return TestResult::Fail("an affine wake left the waker's cache");
        }
        if pick(4, 0b0011_0000, ONLINE) != Some(6) || pick(4, 0b1111_0000, ONLINE).is_some() {
            return TestResult::Fail("CPUs without a known cache do not count as sharing one");
        }
        topology.set_node_distances(|from, to| if from == to { 10 } else { 30 });
        if !topology.wake_affine_spans(0, 4) || !topology.wake_affine_spans(0, 8) {
            return TestResult::Fail("a near node was out of reach of an affine wake");
        }
        topology.set_node_distances(|from, to| if from == to { 10 } else { 31 });
        if !topology.wake_affine_spans(0, 4) || topology.wake_affine_spans(0, 8) {
            return TestResult::Fail("an affine wake crossed node_reclaim_distance");
        }
        // Threads (0,1), (2,3), … of one cache, no core known to be idle: the
        // idle thread of the wakee's core comes before the scan from the waker.
        let threads = SchedTopology::new_boxed();
        zen4(&threads);
        let online = |cpu: CpuId| cpu.0 < 12;
        let idle = |cpu: CpuId| cpu.0 == 3 || cpu.0 == 9;
        let anywhere = |_: CpuId| true;
        let picked = threads.select_idle_in_cache(CpuId(8), CpuId(0), &online, &idle, &anywhere);
        if picked != Some(CpuId(9)) {
            return TestResult::Fail("the idle thread of the wakee's own core was passed over");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_affine_wake_stays_in_the_wakers_cache
    );

    /// The tick refreshes the running system's scan bound: in an LLC with no
    /// idle time, no CPU would do it on its way to idle.
    fn smoke_sched_tick_refreshes_scan_bound() -> TestResult {
        let topology = super::current();
        let cpu = narf_lib::percpu::current_cpu();
        let Some(shared) = topology.llc_shared(cpu) else {
            return TestResult::Skip("the CPU reports no last-level cache");
        };
        narf_lib::sync::without_interrupts(|| {
            // Another CPU that is refreshing now stores a due time itself.
            shared.scan_due.store(0, Ordering::Relaxed);
            crate::kick_idle_balance_from_tick();
        });
        if shared.scan_due.load(Ordering::Relaxed) == 0 {
            return TestResult::Fail("a tick left a due refresh undone");
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler/topology", smoke_sched_tick_refreshes_scan_bound);

    /// A task running alone on a low-ranked core is sent to the most
    /// preferred fully idle core, and stays once it is on it.
    fn smoke_sched_asym_packing_picks_best_ranked_idle_core() -> TestResult {
        static TOPOLOGY: SchedTopology = SchedTopology::new();
        zen4(&TOPOLOGY);
        // Without a ranking a lone task stays.
        if push(&TOPOLOGY, 8, 1 << 8, ONLINE).is_some() {
            return TestResult::Fail("a lone task moved with no ranking published");
        }
        rank(&TOPOLOGY);
        // Core 4 (166) → core 0 (186), the first of the two best.
        if push(&TOPOLOGY, 8, 1 << 8, ONLINE)
            != Some(ActivePush {
                dst: 0,
                immediate: true,
            })
        {
            return TestResult::Fail("lone task was not packed onto the best ranked idle core");
        }
        // On the best ranked core already: nothing outranks it.
        if push(&TOPOLOGY, 0, 1 << 0, ONLINE).is_some()
            || push(&TOPOLOGY, 4, 1 << 4, ONLINE).is_some()
        {
            return TestResult::Fail("task on a best ranked core was moved");
        }
        // Core 0 half busy: its idle thread is not an idle core. Core 2
        // (186) is the best idle one.
        if push(&TOPOLOGY, 8, (1 << 8) | (1 << 1), ONLINE).map(|push| push.dst) != Some(4) {
            return TestResult::Fail("packing chose the idle thread of a half-busy core");
        }
        // Cores 0 and 2 busy: core 1 (181) is next.
        if push(&TOPOLOGY, 8, (1 << 8) | (1 << 0) | (1 << 5), ONLINE).map(|push| push.dst)
            != Some(2)
        {
            return TestResult::Fail("packing skipped the next best ranked idle core");
        }
        // Only lower ranked cores idle: stay.
        let busy = (1 << 6) | 0b11_1111;
        if push(&TOPOLOGY, 6, busy, ONLINE).is_some() {
            return TestResult::Fail("task moved to a lower ranked core");
        }
        // Queued work is pulled by the best ranked idle core, too.
        if pull(&TOPOLOGY, 8, 1 << 8, ONLINE) != Some(0) {
            return TestResult::Fail("pull kick did not go to the best ranked idle core");
        }
        if pull(&TOPOLOGY, 8, (1 << 8) | 0b11_0011, ONLINE) != Some(2) {
            return TestResult::Fail("pull kick did not go to the best ranked core left idle");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_asym_packing_picks_best_ranked_idle_core
    );

    /// Two tasks on the threads of one core are spread while a core is idle,
    /// and stay paired once every core is busy.
    fn smoke_sched_siblings_pair_only_when_every_core_busy() -> TestResult {
        static TOPOLOGY: SchedTopology = SchedTopology::new();
        zen4(&TOPOLOGY);
        // CPUs 0 and 1 run tasks; the other five cores are idle. No ranking:
        // the move waits for failed passes, as Linux's does.
        let busy = 0b11;
        match push(&TOPOLOGY, 0, busy, ONLINE) {
            Some(ActivePush {
                dst: 2,
                immediate: false,
            }) => {}
            _ => return TestResult::Fail("paired siblings were not spread to the idle core"),
        }
        // One thread busy on every other core: nowhere better to go.
        let busy = 0b0101_0101_0111;
        if push(&TOPOLOGY, 0, busy, ONLINE).is_some() || push(&TOPOLOGY, 1, busy, ONLINE).is_some()
        {
            return TestResult::Fail("siblings were split with every core busy");
        }
        // A lone task is not moved for SMT reasons.
        if push(&TOPOLOGY, 0, 1, ONLINE).is_some() {
            return TestResult::Fail("a lone task was moved without a ranking");
        }
        // With a ranking the spread is immediate and goes to the best ranked
        // idle core: core 2 (186), not the nearer core 1 (181).
        rank(&TOPOLOGY);
        if push(&TOPOLOGY, 0, 0b11, ONLINE)
            != Some(ActivePush {
                dst: 4,
                immediate: true,
            })
        {
            return TestResult::Fail("ranked spread did not go to the best ranked idle core");
        }
        // A pull kick goes to a fully idle core before the idle thread of a
        // busy one, and to that thread only when no core is idle.
        static PLAIN: SchedTopology = SchedTopology::new();
        zen4(&PLAIN);
        if pull(&PLAIN, 0, 0b0000_0000_0101, ONLINE) != Some(4) {
            return TestResult::Fail("pull kick went to the sibling of a busy CPU");
        }
        if pull(&PLAIN, 0, 0b0101_0101_0101, ONLINE) != Some(1) {
            return TestResult::Fail("pull kick found no idle thread with every core busy");
        }
        // New tasks: an unloaded CPU beside a loaded sibling is the worse
        // place.
        let loaded = |cpu: usize| cpu == 2;
        if !PLAIN.shares_loaded_core(3, &loaded) || PLAIN.shares_loaded_core(4, &loaded) {
            return TestResult::Fail(
                "fork placement cannot tell a half-busy core from an idle one",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_siblings_pair_only_when_every_core_busy
    );

    /// A ranking changed at run time decides the next pass, and withdrawing
    /// ITMT support stops packing.
    fn smoke_sched_itmt_ranking_update_is_honoured() -> TestResult {
        static TOPOLOGY: SchedTopology = SchedTopology::new();
        zen4(&TOPOLOGY);
        rank(&TOPOLOGY);
        if push(&TOPOLOGY, 8, 1 << 8, ONLINE).map(|push| push.dst) != Some(0) {
            return TestResult::Fail("initial ranking not followed");
        }
        // The platform now prefers core 5 (CPUs 10, 11).
        TOPOLOGY.set_core_prio(200, 10);
        TOPOLOGY.set_core_prio(200, 11);
        if push(&TOPOLOGY, 8, 1 << 8, ONLINE).map(|push| push.dst) != Some(10) {
            return TestResult::Fail("raised ranking was not followed");
        }
        if push(&TOPOLOGY, 0, 1 << 0, ONLINE).map(|push| push.dst) != Some(10) {
            return TestResult::Fail("task on a formerly best core did not follow the ranking");
        }
        // And demotes core 0 below everything: its task leaves for core 5.
        TOPOLOGY.set_core_prio(100, 0);
        TOPOLOGY.set_core_prio(100, 1);
        if push(&TOPOLOGY, 10, 1 << 10, ONLINE).is_some() {
            return TestResult::Fail("task on the best ranked core was moved");
        }
        if push(&TOPOLOGY, 8, (1 << 8) | (1 << 10), ONLINE).map(|push| push.dst) != Some(4) {
            return TestResult::Fail("demoted core still attracted a task");
        }
        TOPOLOGY.clear_itmt_support();
        if push(&TOPOLOGY, 8, 1 << 8, ONLINE).is_some() {
            return TestResult::Fail("packing continued after ITMT support was cleared");
        }
        // Support can come back (driver re-registration).
        TOPOLOGY.set_itmt_support();
        if push(&TOPOLOGY, 8, 1 << 8, ONLINE).map(|push| push.dst) != Some(10) {
            return TestResult::Fail("packing did not resume with ITMT support");
        }
        // The exported entry points reach the running system's table.
        let live = super::current();
        let (old_prio, was_on) = (live.core_prio(super::MAX_CPUS - 1), live.asym_packing());
        super::sched_set_itmt_core_prio(old_prio.wrapping_add(7), super::MAX_CPUS as u32 - 1);
        let stored = live.core_prio(super::MAX_CPUS - 1) == old_prio.wrapping_add(7);
        super::sched_set_itmt_core_prio(old_prio, super::MAX_CPUS as u32 - 1);
        if !was_on {
            super::sched_set_itmt_support();
            let on = live.asym_packing();
            super::sched_clear_itmt_support();
            if !on || live.asym_packing() {
                return TestResult::Fail("ITMT support did not toggle asym packing");
            }
        }
        if !stored {
            return TestResult::Fail("sched_set_itmt_core_prio did not reach the live table");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_itmt_ranking_update_is_honoured
    );

    /// No rule places a task outside its affinity.
    fn smoke_sched_placement_respects_affinity() -> TestResult {
        static TOPOLOGY: SchedTopology = SchedTopology::new();
        zen4(&TOPOLOGY);
        rank(&TOPOLOGY);
        // Wake: the only idle core (CPUs 4, 5) is forbidden; the allowed idle
        // thread of a half-busy core is taken instead.
        let busy = 0b1111_1100_0111;
        settle_idle(&TOPOLOGY, busy);
        let allowed = ONLINE & !0b11_0000;
        if wake(&TOPOLOGY, 0, busy, allowed) != Some(3) {
            return TestResult::Fail("wake ignored affinity or missed the allowed idle thread");
        }
        // That scan saw no idle core among the allowed CPUs and cleared the
        // hint; the core's threads going idle raise it again. One thread of
        // the idle core allowed: the core is still idle as a whole, and the
        // allowed thread is the one returned.
        if TOPOLOGY.test_idle_cores(0) {
            return TestResult::Fail("a scan with no allowed idle core left the hint set");
        }
        settle_idle(&TOPOLOGY, busy);
        if wake(&TOPOLOGY, 0, busy, ONLINE & !(1 << 4)) != Some(5) {
            return TestResult::Fail("wake did not use the allowed thread of an idle core");
        }
        // Nothing allowed is idle.
        if wake(&TOPOLOGY, 0, busy, 0b0111).is_some() {
            return TestResult::Fail("wake placed a task outside its affinity");
        }
        // Packing: the best ranked cores are forbidden, the best allowed one
        // is chosen; with nothing better allowed the task stays.
        let allowed = ONLINE & !0b11_0011;
        if push(&TOPOLOGY, 8, 1 << 8, allowed).map(|push| push.dst) != Some(2) {
            return TestResult::Fail("packing did not choose the best ranked allowed core");
        }
        if push(&TOPOLOGY, 8, 1 << 8, 0b0011_0000_0000).is_some() {
            return TestResult::Fail("packing moved a task with no better allowed core");
        }
        // Spreading: only the forbidden cores are idle.
        let busy = 0b0000_1111_1111;
        if push(&TOPOLOGY, 0, busy, 0b0000_1111_1111).is_some() {
            return TestResult::Fail("spread moved a task outside its affinity");
        }
        // Pull kick: never to a CPU outside the mask.
        if pull(&TOPOLOGY, 8, 1 << 8, 0b1100_0000_0000) != Some(10) {
            return TestResult::Fail("pull kick left the allowed CPUs");
        }
        if pull(&TOPOLOGY, 8, 1 << 8, 1 << 8).is_some() {
            return TestResult::Fail("pull kick aimed at the victim itself");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_placement_respects_affinity
    );

    /// Public-surface placement proof: a policy that only ever names the
    /// scheduler's public API (`crate::SchedTopology`, `crate::CpuView`,
    /// `crate::ActivePush`, `crate::MAX_CPUS`) can still decide
    /// topology-, LLC-, and core/CPU-aware placement — prefer a fully idle
    /// core in the same LLC, then the most preferred idle core by asym
    /// rank. Every scheduler type this smoke names comes through the
    /// public re-exports; it never touches `super::` (crate-internal)
    /// paths, so it pins the public shape an out-of-crate policy sees.
    /// The out-of-crate proof itself is `scheduler/policy-example`, a
    /// separate crate that places wakees through this same surface.
    fn smoke_sched_public_topology_guides_placement() -> TestResult {
        use crate::affinity::CpuId;
        use crate::{ActivePush, CpuView, SchedTopology, MAX_CPUS};

        // Two LLCs, two cores each, SMT pairs (0,1) (2,3) on LLC 0 and
        // (4,5) (6,7) on LLC 1; one NUMA node. Core 3 is the most
        // preferred, core 0 the least.
        static TOPOLOGY: SchedTopology = SchedTopology::new();
        const RANKING: [i32; 4] = [166, 176, 171, 186];
        for cpu in 0..8usize {
            TOPOLOGY.register(cpu, Some(cpu as u64 / 2), Some(cpu as u64 / 4));
        }
        TOPOLOGY.set_nodes(|cpu| (cpu < 8).then_some(0));
        for cpu in 0..8usize {
            TOPOLOGY.set_core_prio(RANKING[cpu / 2], cpu);
        }
        TOPOLOGY.set_itmt_support();

        // ── Topology: spans ──
        if TOPOLOGY.smt_mask(0) != CpuMask::from_u64(0b11) {
            return TestResult::Fail("smt_mask(0) is not its SMT pair");
        }
        if TOPOLOGY.llc_span(0) != CpuMask::from_u64(0b1111)
            || TOPOLOGY.llc_span(4) != CpuMask::from_u64(0b1111_0000)
        {
            return TestResult::Fail("llc_span does not name the LLC's CPUs");
        }
        if TOPOLOGY.node_span(0) != CpuMask::from_u64(0xff)
            || TOPOLOGY.balance_span(0) != CpuMask::from_u64(0b1111)
        {
            return TestResult::Fail("node/balance spans are wrong for a two-LLC node");
        }
        if !TOPOLOGY.smt_active() || !TOPOLOGY.smt_mask(MAX_CPUS).is_empty() {
            return TestResult::Fail("smt_active or the MAX_CPUS boundary is wrong");
        }

        // ── Core/CPU: idle queries and asym ranking ──
        if !TOPOLOGY.is_core_idle(2, &|_| true) || TOPOLOGY.is_core_idle(2, &|c| c != 3) {
            return TestResult::Fail("is_core_idle misjudged a core's siblings");
        }
        if TOPOLOGY.core_prio(4) != 171 || !TOPOLOGY.asym_prefer(6, 4) || !TOPOLOGY.asym_packing() {
            return TestResult::Fail("core_prio / asym_prefer / asym_packing are wrong");
        }
        if !TOPOLOGY.shares_loaded_core(2, &|c| c == 3)
            || TOPOLOGY.shares_loaded_core(4, &|c| c == 3)
        {
            return TestResult::Fail("shares_loaded_core misjudged a half-busy core");
        }

        let online = |cpu: CpuId| cpu.0 < 8;
        let allow_all = |_cpu: CpuId| true;

        // ── LLC-aware wake: a fully idle core in the same LLC beats an
        // idle core in the other LLC. CPUs 0-1 busy, 2-3 idle (core 1),
        // 6 idle (core 3, other LLC).
        let busy = 0b0000_0011u64;
        let sibling_idle = |cpu: usize| busy & (1 << cpu) == 0;
        for cpu in 0..8usize {
            if busy & (1 << cpu) == 0 {
                TOPOLOGY.update_idle_core(cpu, &sibling_idle);
            }
        }
        if !TOPOLOGY.test_idle_cores(0) {
            return TestResult::Fail("an idle core did not raise its LLC's hint");
        }
        let idle = |cpu: CpuId| busy & (1 << cpu.0) == 0;
        match TOPOLOGY.select_idle_sibling(CpuId(0), CpuId(0), &online, &idle, &allow_all) {
            Some(t) if t.0 == 2 => {}
            _ => return TestResult::Fail("wake left its LLC for an idle core elsewhere"),
        }

        // A scan that finds no idle core in the LLC clears the hint and
        // falls through to the node: CPUs 0-3 busy, only 4 and 6 idle.
        TOPOLOGY.set_idle_cores(0, true);
        let busy = 0b1010_1111u64;
        let idle = |cpu: CpuId| busy & (1 << cpu.0) == 0;
        match TOPOLOGY.select_idle_sibling(CpuId(0), CpuId(0), &online, &idle, &allow_all) {
            Some(t) if t.0 == 4 => {}
            _ => return TestResult::Fail("wake did not fall through to the node's idle thread"),
        }
        if TOPOLOGY.test_idle_cores(0) {
            return TestResult::Fail("a scan with no idle core left the LLC hint set");
        }

        // ── Asym pull: among idle cores the most preferred wins, not the
        // first scanned. CPUs 4-7 idle (cores 2 and 3), 0-1 running.
        let idle = |cpu: usize| (4..8).contains(&cpu);
        let running = |cpu: usize| cpu < 2;
        let present = |cpu: usize| cpu < 8;
        let view = CpuView {
            idle: &idle,
            running: &running,
            present: &present,
        };
        match TOPOLOGY.idle_pull_target(0, CpuMask::from_u64(0b1111_0000), &idle, &view) {
            Some(6) => {}
            _ => return TestResult::Fail("pull did not pick the most preferred idle core"),
        }

        // ── Asym active balance: a task alone on a busy core whose sibling
        // also runs moves to the fully idle core in its LLC, immediately.
        let busy = 0b0000_0011u64;
        let idle = |cpu: usize| busy & (1 << cpu) == 0;
        let running = |cpu: usize| busy & (1 << cpu) != 0;
        let present = |cpu: usize| cpu < 8;
        let view = CpuView {
            idle: &idle,
            running: &running,
            present: &present,
        };
        match TOPOLOGY.active_balance_target(0, CpuMask::from_u64(0xff), &view) {
            Some(ActivePush {
                dst: 2,
                immediate: true,
            }) => {}
            _ => return TestResult::Fail("active balance missed the idle core in the LLC"),
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "scheduler/topology",
        smoke_sched_public_topology_guides_placement
    );
}
