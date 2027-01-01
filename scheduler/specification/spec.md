# scheduler — Specification

> Status: **v1.0** (Stage 4 design lock). v0.3 specified PKRS/TCF
> save-restore on every preemption + direct-context-transfer
> boundary; v1.0 locks the priority class taxonomy, the
> heterogeneous-core policy, the wake-overhead cap, the
> realtime class shape, hot-plug PKS coherence, and ABI
> versioning.

## 1. Purpose & scope

**Owns:** The global async executor, per-CPU run queues, task wake-up
path, direct context transfer semantics, timer-driven preemption point,
work stealing (Stage 3+), **CPU topology model**, **affinity hints**,
**resource-account caps** (CPU share, time-slice budgets), **CPU
hot-plug** lifecycle.

**Does NOT own:** Trap entry (`frame/`), IRQ routing (`interrupts/`),
IPC (`ipc/`), memory quotas (`memory/`). The executor is driven by
those — it is the glue, not the signal source.

## 2. Assumptions

- Tasks are `Future`s pinned in kernel-allocated storage (`memory/`).
- Wakers are provided by IPC/interrupt sources.
- The Frame can disable interrupts around critical sections.

## 3. Public interface

`StealStrategy::visit_victims(thief, &StealContext, visitor)` is an object-safe
search hook that permits allocation-free policies. Its default adapts the existing
`order_victims` method, preserving custom implementations. Only that adapter builds
the full online CPU list. The core supplies an O(1) online-bitmap snapshot.
The context exposes read-only online, idle, runnable-peer, LLC, NUMA, clock, and
nonblocking per-CPU queued-load facts; hints are advisory and may be stale.
The core supplies the context and a visitor that revalidates the real queue and
moves at most one task. Policy retains candidate selection, locality preference,
and search admission; the core retains ownership and eligibility enforcement.

The optional `LlcAwareSteal` skips idle CPUs and CPUs without a runnable-peer hint, tries LLC
peers before same-NUMA and remote donors, and bounds concurrent searches within
a described LLC by idle demand and possible local donors (one searcher for a
remote-only search). Its permit spans actual queue probes and releases on return.
No search permit is touched when there are no possible donors. Cache geometry
is discovered once on each x86 CPU during startup and cached. On arm64 the
devicetree describes the caches: the sysfs code reads it for each CPU after that
has started and hands the last level to the scheduler
(`steal::publish_firmware_llc`). CPUs without either report unknown LLC topology
and retain NUMA fallback.
`steal::llc_id(cpu)` publishes that per-CPU LLC identity for other subsystems
(e.g. the sysfs per-LLC speculation-policy files); it returns `None` where the
identity is unknown, which callers treat as "no LLC distinction", never as a
group of its own.
Hotplug/wake snapshots affect search effort only, never task ownership or wakeups.
`NumaAwareSteal` remains the default full-scan policy, explicitly selectable as
`steal_policy=full` (`numa` is an alias). It is the latency-oriented comparison
policy; actual latency depends on workload and platform.
`set_default_steal_policy("full" | "numa" | "llc" | "pick2")` stages the choice
before init.
Runtime replacement retains `install_steal_strategy` and its existing capability
check. The LLC policy is a workload choice, not a change to idle timers or task slices.

`Pick2Steal` caches LLC / remaining same-NUMA / remote peer masks per thief,
refreshing on online-mask changes or cold per-CPU topology publication. Each
search samples two distinct peers per tier using private per-CPU random state,
then tries the larger nonblocking queued-load sample first. Queue length is only
a ranking hint; the core still checks runnable surplus, affinity, budgets and
migration age. Candidate selection uses bounded word operations, not CPU-list
enumeration. Queue eligibility checks retain their existing cost.
After four unsuccessful searches, it attempts rotating full coverage of online
peers, ignoring advisory hints so sparse or misreported work cannot be hidden
indefinitely. Empty searches back off exponentially from 1 us to at most 1 ms;
observed queued work or a successful steal clears that backoff. These are initial
experimental defaults. Backoff delays only future stealing, not local dispatch,
reschedule IPIs, timers, or the core halt handshake. No policy-state lock spans
queue sampling or migration. There are no new per-enqueue publication writes.

Idle no longer arms the former 2 ms lost-wakeup recovery deadline. The
halted-publish/recheck handshake covers reschedule requests, staged remote
wakes, local deferred wakes, and dispatchable queued tasks; with reliable
interrupts, the recheck and atomic enable-and-halt run with IRQs masked.
Real timer-wheel deadlines, execution budgets and replenishment deadlines remain
armed. Both empty and parked queues use the power governor with typed deadline
hints and per-CPU residency feedback. Governor selection finishes before the
final wake check; no policy lock spans sleep. Supported local clockevents stop
the periodic tick when the governor permits it and restart it before either
normal or nested task dispatch. A CPU that holds objects waiting for an RCU
grace period (`rcu::needs_cpu`) keeps its tick, as Linux's
`tick_nohz_next_event` does. Unsupported clockevents retain periodic ticks. `set_idle_backstop_hook`
retains its historical public name but supplies scheduler clockevents, not
an idle recovery timer.

### Caller authority and lifetime

Caller-authority APIs and state described here require `native-ring`, off
by default. With it disabled, task creation/poll/retirement do not allocate,
publish, or consult native authority state. Stackful tasks keep their logical
domain byte directly; plain futures save it across polls. Domain scope
wrappers use the architecture entry/exit implementation directly. Hardware
domain save/restore, executor policy, and generic IPC remain independent.

`create_user_authority(TaskId)` creates a prepared `TcbArc<CallerAuthority>`
(TCB-arena storage: dispatchers in any domain retain the owner, so it is
never keyed to the spawning task's slab; the same holds for
`prepare_user_authority`, `task_authority`, `CallerAuthority::watch`
returning `TcbArc<AuthorityWatch>`, and the shared domain state)
and a unique `AuthorityControl` together before task publication. The Task
and scheduler slot retain the same owner; spawn publishes it only after
inherited state is installed. No native capability is implicitly inherited
by compatibility fork/clone. An abandoned preparation unregisters and retires
its owner. `AuthorityControl::{retire, replace_image}` belong to Task lifecycle;
a retained dispatch handle cannot obtain lifecycle control. Scheduler slot
destruction also retires admission. `release_caller_authority` removes only
the matching registration, including while passive owners retain storage.

`CallerAuthority::{image, domain_for_image}` read one atomic admission word
with logical domain, publication/retirement state and execution generation.
Image exhaustion retires permanently. Scope restoration changes only the
domain bits, preserving retirement and generation. `enter_domain_scope` and
`exit_domain_scope` couple the architecture's logical scope transition
(`arch::AllocRouting`: the reported domain and the open shared-allocation
windows) with this task-owned state; hardware rights/fences remain architecture-owned.
The current KernelTask and its slot share that domain state across preemption,
migration and direct transfer. Executor/trap FRAME entry is separate.

FRAME-closed pilot dispatch (`frame_close::dispatch_pilot`) runs one
bounded work unit on a domain-keyed stack with a domain slab grant,
copy-typed boundary values and enumerated ABI crossings; a contained
enforcement fault quarantines the domain until reset. FRAME is closed
around the unit alone (`BuiltinDomainScope::run_closed`): the scope and
the outcome are moved with FRAME open, since a move may call `memcpy`,
which the compiler reaches through a table in FRAME memory. Backends that
cannot express closure (PCID, MTE, inactive) refuse explicitly with
`BackendCannotClose` and run the unit in the ordinary scope.

`CallerAuthority::validate_caps` resolves the fixed cap array under one
owner-local lock, with an empty-array fast path. `task_authority(TaskId)` and
the existing lookup/install/transfer functions are cold management APIs over
an ordered task index. Dispatch retains its source directly; cross-task
transfer resolves only its selected receiver through that index.
`AuthorityWatch` is registered once per dispatcher; queue blocking arms its
waker and rechecks admission to avoid lost retirement/exec/session-close wakes.
Arena-handle ownership pins storage and does not prove liveness.

### 3.1 Core executor API

```rust
pub fn spawn<F: Future<Output=()> + Send + 'static>(f: F) -> TaskId;
pub fn spawn_with_spec(
    f: impl Future<Output=()> + Send + 'static,
    spec: TaskSpec,
) -> TaskId;
pub fn spawn_stackful_with_spec(
    f: impl Future<Output=()> + Send + 'static,
    spec: TaskSpec,
    options: StackfulOptions,
) -> TaskId;
/// Built-in domain declaration (#4011 S4): each poll runs in
/// `domain` (FRAME plus that domain reachable, the other fourteen
/// denied). The plain form enters per poll on the executor stack
/// and never across an await; the stackful form enters on the task
/// stack with no preemption pin, so the scope may span synchronous
/// sleeps, parks, preemption and migration — rights, reported byte
/// and TCO are task context carried by `kernel_switch` /
/// `poll_to_yield` / direct handoff, which restores the
/// dispatcher's byte. A declared stackful task reports `domain`
/// between polls and keeps a FRAME stack. `StackfulOptions::domain`
/// alone only stamps the reported domain (USERSPACE_K);
/// `StackfulOptions::declared_domain` is the declaration. The audit
/// bar is in `scheduler/src/domain_scope.rs`: no escaping
/// allocations, no foreign tagged heap, no cross-domain/shutdown
/// callbacks; registration state is built before the spawn.
/// The future is dropped in `domain` too, by the executor and by the
/// RCU callback that frees a stackful task: what it captured, and what
/// a cancelled task still holds, is that domain's memory.
/// `DomainTask::new(f, domain)` is the wrapper itself. Code of another
/// domain awaits it for a future of `domain`; the output comes back by
/// value, and a stackful task may sleep in such a poll.
pub fn spawn_in_domain<F: Future<Output=()> + Send + 'static>(
    f: F, domain: DomainId,
) -> TaskId;
pub fn spawn_stackful_in_domain<F: Future<Output=()> + Send + 'static>(
    f: F, domain: DomainId,
) -> TaskId;
pub fn spawn_stackful_on_boot_cpu_in_domain<F: Future<Output=()> + Send + 'static>(
    f: F, domain: DomainId,
) -> TaskId;
pub fn spawn_on_boot_cpu_in_domain<F: Future<Output=()> + Send + 'static>(
    f: F, domain: DomainId,
) -> TaskId;
/// Nested crossing (#4011 S4): enter `domain` from inside another
/// domain scope (or FRAME). Rights are single-domain plus FRAME,
/// never a union: the displaced domain's rights and reported byte
/// are saved and restored on drop, and entering FRAME is a real
/// FRAME-only narrowing. Same-domain nesting is a no-op. On a
/// stackful task the scope is non-pinning task context and may span
/// sleeps/parks/preemption/migration/awaits; otherwise it is the
/// pinned synchronous shape. Cross-family data travels on the
/// shared allocation seam or by copy, never by widening rights.
pub struct NestedDomainScope;
impl NestedDomainScope { pub fn enter(domain: DomainId) -> Self; }
/// Gives `f` back, unpolled, when there is no memory for a kernel stack.
pub fn try_spawn_stackful_with_spec<F: Future<Output=()> + Send + 'static>(
    f: F,
    spec: TaskSpec,
    options: StackfulOptions,
) -> Result<TaskId, F>;
/// The kernel stack of a thread to be made, charged with the objects that the
/// scheduler has for it to the memory cgroup of the task that calls `new`, until
/// the thread is gone. `None`: ENOMEM. The room for what `userspace/` keeps of a
/// task is made here too, since that is charged with locks held.
pub struct stackful::UserStack { .. }
impl stackful::UserStack { pub fn new() -> Option<Self>; }
/// `spawn_user` on a stack that is there already; `None` makes one that nobody
/// is charged for.
pub fn spawn_user_on(
    id: TaskId,
    f: impl Future<Output = ()> + Send + 'static,
    spec: TaskSpec,
    addr_space: Arc<AddressSpace>,
    stack: Option<stackful::UserStack>,
) -> TaskId;
pub fn spawn_user(
    id: TaskId,
    f: impl Future<Output=()> + Send + 'static,
    spec: TaskSpec,
    address_space: Arc<AddressSpace>,
) -> TaskId;
/// System-wide task admission (Linux `kernel/fork.c` `max_threads`, the
/// `kernel.threads-max` sysctl). `init` calls `fork_init`, which sizes it
/// from managed RAM as `set_max_threads` does: the tasks' kernel stacks
/// (`stackful::DEFAULT_KERNEL_STACK_BYTES` each) take at most an eighth of
/// it, clamped to [MIN_THREADS, MAX_THREADS]. fork/clone refuse with EAGAIN
/// while `live_user_task_count() >= max_threads()`, for every uid. There is
/// no fixed task count; init's RLIMIT_NPROC is `boot_max_threads() / 2`.
pub const MAX_THREADS: usize = 0x3fff_ffff; // FUTEX_TID_MASK
pub const MIN_THREADS: usize = 20;
pub fn threads_for_ram(ram_bytes: u64) -> usize;
pub fn fork_init();
pub fn max_threads() -> usize;
pub fn boot_max_threads() -> usize;
pub fn set_max_threads(threads: usize) -> Result<(), ThreadsMaxOutOfRange>; // [1, MAX_THREADS]
pub fn live_user_task_count() -> usize;
pub fn user_nproc_available() -> bool; // live_user_task_count() < max_threads()
pub fn yield_now() -> impl Future<Output=()>;
/// Handle sched_yield for the current own-stack task; an eligible local peer
/// may use the bounded direct-transfer path; false selects fallback.
pub fn stackful::sched_yield_current() -> bool;
/// An intrusive wait-queue entry a stackful task links from its own stack
/// while it parks (Linux's on-stack wait_queue_entry). A slot dropped
/// without resuming (budget Kill, revoked cap) never unwinds its frames, so
/// the task records the entry; StackfulAdapter::drop (and the KernelTask
/// backstop) call its detach once, while the stack is still mapped, before
/// the stack is retired. One record per task at a time.
pub struct stackful::StackWait;
impl stackful::StackWait {
    pub const unsafe fn new(data: *const (), detach: unsafe fn(*const ())) -> Self;
}
pub fn stackful::record_stack_wait(wait: Pin<&StackWait>) -> Option<StackWaitRecord<'_>>;
/// Conservative current-CPU probe: false only when no runnable peer,
/// deferred wake, due timer, or staged cross-CPU wake can use a yield.
pub fn has_other_runnable_work(current: u64) -> bool;
pub fn donate_to(task: TaskId, cap: &Cap<Task, Invoke>)
    -> Result<(), DonateError>;
/// Per-task capability tables (#1363 wiring; `capabilities/` §9.7).
/// Every spawn creates an empty table owned by the task slot; the
/// creator installs bootstrap caps (slots 0..16) before first
/// dispatch, and ABI dispatch resolves a submission's caps against
/// the submitting task's table only.
pub fn lookup_task_cap(task: TaskId, presented: CapSlot) -> Result<CapSlot, CapError>;
pub fn install_task_bootstrap_cap<T: CapType, R: Rights>(task: TaskId, cap: &Cap<T, R>)
    -> Result<u32, CapError>;
pub fn transfer_task_cap(sender: TaskId, receiver: TaskId, grant: CapSlot, cap: CapSlot)
    -> Result<u32, CapError>;
pub fn set_task_mems_allowed(task: u64, mask: u64);
pub fn task_mems_allowed(task: u64) -> u64;
pub fn clear_task_mems_allowed(task: u64);
pub fn install_memory_pid_resolver(resolve: fn(task: u64) -> Option<u64>);
pub fn install_process_task_resolver(resolve: fn(pid: u64) -> Option<u64>);
pub fn online_cpu_set() -> CpuSet;
/// The initcalls are done: the default tasks they spawned may leave the boot CPU.
pub fn release_boot_tasks();
/// Run `start` at once, or while boot tasks are held in one of them: for a
/// spawn that names a CPU but must not start before the initcalls are done.
#[track_caller]
pub fn run_after_initcalls(start: impl FnOnce() + Send + 'static);
/// Best-effort initial placement for a new kernel task (Linux `WF_FORK`).
/// Samples allowed, online run queues without blocking; `first` breaks ties.
pub fn select_fork_cpu(allowed: CpuSet, first: CpuId) -> Option<CpuId>;
/// The same for a child of the running user task, whose memory NUMA balancing
/// found on `node`. `footprint` is how much of it is resident, in bytes. With
/// `reset` it does not get the parent's utilisation clamps.
pub fn select_fork_cpu_near(allowed: CpuSet, first: CpuId, node: Option<u32>,
    footprint: Option<u64>, reset: bool) -> Option<CpuId>;
/// Move the running task, which is about to exec, to the best CPU for it.
pub fn sched_exec(node: Option<u32>) -> bool;
pub fn task_affinity(task: TaskId) -> Option<CpuSet>;
/// Whether the task's CPUs are the kernel's decision (`PF_NO_SETAFFINITY`): a
/// kernel task bound to some, or a workqueue worker or rescuer.
pub fn task_affinity_is_bound(task: TaskId) -> bool;
pub fn set_task_affinity(task: TaskId, requested: CpuSet)
    -> Result<(), SetAffinityError>;
/// Distinct live user address spaces, including currently-polled tasks.
pub fn all_address_spaces() -> Vec<Arc<AddressSpace>>;
// A task's AS while some CPU is polling it (popped off its ready queue):
// read from the CPU's active-AS cell only when CURRENT_TASK names the task
// under that cell's lock. `address_space_of_live` = queued, else running.
pub fn address_space_of_running(id: TaskId) -> Option<Arc<AddressSpace>>;
pub fn address_space_of_live(id: TaskId) -> Option<Arc<AddressSpace>>;
/// `AddressSpace::identity` of the address space published in `cpu`'s
/// active-AS cell (0: none), without its lock (Linux
/// `cpu_tlbstate.loaded_mm`). Every guard of the cell stores it before the
/// lock is released, so it changes only with the cell, and before any
/// switch hook that runs for the published address space.
pub fn active_user_as_identity(cpu: usize) -> u64;
/// The online CPUs that run a user task whose address space `selects` picks.
/// Read under the lock of each cell, so the memory accesses of a task that is
/// left out are ordered before or after those of the caller, who needs a
/// barrier only on the CPUs returned (`membarrier(2)`).
pub fn cpus_running_user(selects: impl FnMut(&AddressSpace) -> bool) -> CpuMask;
pub fn set_user_perf_switch_hook(hook: fn(task: u64, running: bool));
/// In that hook, when a task leaves the CPU: whether it was preempted.
pub fn stackful::perf_switch_preempted() -> bool;
/// Runs when a CPU goes idle, with interrupts masked, after the last look for
/// work. What it leaves to `narf_lib::deferred_wake` is done before the CPU sleeps.
pub fn set_user_perf_idle_hook(hook: fn());
pub unsafe fn set_current_user_context(context: *mut ());
pub fn current_user_context() -> *mut ();
#[cfg(target_arch = "x86_64")]
pub fn stackful::arm_current_user_fpu();
#[cfg(target_arch = "x86_64")]
pub fn stackful::materialize_current_user_fpu() -> bool;
#[cfg(target_arch = "x86_64")]
pub fn stackful::reset_current_user_fpu() -> bool;
#[cfg(target_arch = "x86_64")]
pub fn stackful::handle_user_fpu_unavailable() -> bool;
/// The per-task user hardware-debug state (`narf_arch` x86_64 `debugreg` /
/// aarch64 `debug::TaskDebug`): `f` runs on the current task's, which is then
/// made live on this CPU. None without a current task. Switch-out takes a
/// task's off the CPU; switch-in puts the next one's on.
pub type stackful::UserDebug;
pub fn stackful::with_current_user_debug<R>(f: impl FnOnce(&UserDebug) -> R)
    -> Option<R>;
/// Kernel-mode #DB: record the hit breakpoints in the current task's virtual
/// DR6 without touching the debug registers.
#[cfg(target_arch = "x86_64")]
pub fn stackful::note_current_user_breakpoints(bits: u64);
/// Guarded kernel stacks: every stackful task runs on a `narf_memory::kstack::
/// KernelStack` (≤ 128 KiB; `StackfulOptions::stack_bytes` above that panics).
pub fn stackful::KernelTask::stack_bounds(&self) -> (u64, u64);
/// Bytes of the task stack ever written (stacks start zeroed).
pub fn stackful::KernelTask::stack_high_water(&self) -> usize;
pub fn stackful::current_stackful_high_water() -> Option<(usize, usize)>;
/// Trap layer, after reporting an overflow of [base, top) at `fault`:
/// Some((pc, sp)) only for an overflow a kernel test armed for this stack.
pub fn stackful::overflow_test_recovery(base: u64, top: u64, fault: u64)
    -> Option<(u64, u64)>;
pub fn note_forward_progress();          // bounded completion heartbeat
pub fn forward_progress_count() -> u64;  // fatal-watchdog snapshot
/// Mark a dequeued synchronous waiter for an immediate local handoff.
pub fn note_urgent_wake_preempt(woken: u64);
/// Consume one exact waiter's waker; preserve ordinary remote placement.
pub fn wake_preempt_task(waker: core::task::Waker, expected_task: u64);
/// Wake and ask for the task to run on `cpu` (block rq_affinity 0 / 2).
pub fn wake_on(waker: &core::task::Waker, cpu: u32);
/// Recognize task wakers whose wake_by_ref can publish with IRQs masked.
pub fn is_scheduler_waker(waker: &core::task::Waker) -> bool;
/// Alias a native task waker with advisory blocking-I/O wake metadata.
pub fn blocking_io_waker(waker: &core::task::Waker, expected_task: u64)
    -> core::task::Waker;
pub fn dbg_cpu_stall(cpu: usize) -> (usize, usize, bool, bool);
pub fn dbg_slot_state(task: u64)
    -> Option<(bool, u32, usize, u64, u32, bool)>;
pub fn dbg_ready_slots(cpu: usize)
    -> Vec<(u64, bool, u32, u64, bool)>;
pub enum RunnableHold { Ready, WakeInbox, ParkedWake }
pub struct OldestRunnable { pub task: u64, pub since_cycles: u64, pub hold: RunnableHold,
                            pub origin: &'static str,
                            pub site: &'static core::panic::Location<'static>,
                            pub affinity: u64, pub allowed: bool }
pub fn dbg_oldest_runnable(cpu: usize) -> Option<OldestRunnable>;
pub fn dbg_cpu_in_executor(cpu: usize) -> Option<u64>;   // entry cycle
pub fn dbg_cpu_current_task(cpu: usize) -> u64;
pub fn dbg_task_origin(task: u64)
    -> Option<(&'static str, &'static core::panic::Location<'static>)>;
/// Cold queued/parked snapshot: id, static origin/site, home CPU, runnable,
/// TaskTimes, completed outer polls and stackful slice-start dispatches.
pub fn task_diagnostics() -> Vec<TaskDiagnostic>;
pub fn origin_comm(origin: &'static str) -> &'static str;
```

`task_diagnostics` retains only accounting accumulator owners while holding
one queue/parked-map lock at a time, then samples them after dropping all
queue locks. It returns scalar snapshots and static source metadata, never
mutable task references. Migration duplicates are deduplicated by TaskId;
currently polled or inbox-staged tasks may be absent. No dispatch counter,
policy change, logging, or periodic sampler is installed by this API.

Executor internals are per-CPU queues plus global stealing. The dispatch
contract folds pending target-CPU wake activations into READY before
each policy selection in both `poll_one_round` and `run_until_empty`. A wake
published during the preceding task's execution is therefore visible at the
next selection rather than waiting for the rest of an executor round. Wakes
racing the drain remain pending for the following boundary. The round's
initial queue length still bounds its number of polls; it does not promise a
distinct task for each poll. Class, priority and budget checks continue to
determine which activated task runs.

The specified design requires every task to carry `DomainId` plus
architecture-neutral `DomainSavedState`, with the executor switching domain before polling. The
current `TaskSlot` carries an opaque architecture-neutral state and switches it
at cooperative poll boundaries. Common trap entry neutralises domain rights,
while the private direct-context-transfer path saves and restores the
architecture state required by an involuntary switch. The state remains
executor-private and is intentionally absent from the policy interface.
The per-task NUMA mask is the task-identity seam for cgroup-v2
`cpuset.mems`; the page-fault policy resolver treats it as a hard
allocation boundary and removes it when the task exits or detaches. Before the
first restrictive mask is published, a monotonic acquire/release gate proves
that every lookup returns the unconstrained mask without entering a task-map
shard. The publisher raises that gate before table insertion, so a racing
reader may conservatively take the slow path but cannot miss a completed
restriction; the gate is never cleared.
Cgroup controllers name a task by its Linux id, the pid of a process's leader
or the tid of another thread, and `install_process_task_resolver` takes it to
the `TaskId`; `set_cgroup_mems` and `cgroup_set_affinity` go through it. A task
that runs on a CPU which a new affinity mask leaves out is taken off it at the
next interrupt there.
The memory-controller charge provider resolves the executor-private `TaskId`
through `install_memory_pid_resolver` before charging: cgroup membership is
keyed by the outer userspace ProcessId, never by a numerically coincident task
id. Kernel tasks and unmapped bootstrap tasks remain unattributed.
The cgroup-v2 `cpu` controller publishes each member's effective config
(hierarchical `cpu.weight`, any-ancestor `cpu.idle`, the quota group of the
nearest `cpu.max`, and the clamps that all levels of `cpu.uclamp.min` and
`cpu.uclamp.max` leave, §3.2) keyed by outer pid — or Linux tid for a threaded
override, resolved through `install_task_tid_resolver` — and every thread
folds it into `TaskSpec.cgroup` at enqueue/dispatch/charge boundaries,
separately from nice and the `Priority(-rt_priority)` encoding, which a
weight write never rewrites. Fair-class vruntime is charged at the
entity weight — nice weight scaled by `cpu.weight / 100` — and a
weight change reweights preserving lag, as a nice change does;
`cpu.idle` demotes fair picks below non-idle
fair peers. `set_cgroup_quota_group` publishes one quota group per level with
a `cpu.max`, and `link_cgroup_quota_groups` names the next one above it, so
that every level of any hierarchy limits a member. Before each run a member
takes `kernel.sched_cfs_bandwidth_slice_us` from the pool of its group and of
all above it, or as much as the least of them has, and the run ends with that
time; one that gets nothing goes on inside the kernel and stops where it would
return to user mode. What a run left goes back, and what it ran beyond is owed
by the pool and paid by later periods. Runs on many CPUs therefore share one
quota. Each group has a lock of its own, and no two are held at once, so the
depth of a hierarchy costs its own members time and no others. A pool
with nothing left reports throttled eligibility with the deadline of the
period that brings time again, or 5 ms while runs under way may give some
back. It holds a task only where that stopped on its way to user mode, or
between two turns of a virtual machine it runs (`throttle_cfs_rq_work`): a task
that stopped inside the kernel goes on, as it may own what others wait for, and
its groups owe the time. Realtime and deadline tasks are outside `cpu.max`, as on Linux. Detach
clears the key and restores the default config.
An own-stack task may publish one opaque owner-defined context pointer in its
private `KernelTask`. The scheduler never dereferences it and returns it only
while that same task is current on the calling CPU. The publishing future must
retain the pointee until task destruction. This lets userspace recover its
current refcounted task state across direct resume and migration without a
process-wide identity-registry lock; cross-task lookup remains userspace-owned.
The optional userspace PMU hook brackets every stackful continuation in
executor context after run-queue locks have been released. `running=true`
precedes the switch into the task and `running=false` follows every switch
back, including preemption and migration.
The executor owns a scoped `active_mm`-style address-space handoff with lazy
TLB (Linux `context_switch` -> `enter_lazy_tlb`, `switch_mm_irqs_off`,
`cpu_tlbstate.loaded_mm`). The user root a CPU has loaded stays loaded after
its task stops running: a later user task sharing the same
`Arc<AddressSpace>`, in the same round or after any number of round ends and
idle periods, runs without a root load; a different user address space
switches directly; a kernel task restores the executor root before its poll.
A block between two threads of one process therefore costs no root load and
a block between two processes one. A task's address space has one record, the
`TaskMm` in its wake cell (Linux `task_struct::mm`). Every switch to the task,
an executor dispatch or a direct transfer, moves the strong `Arc` from there
into the CPU-local active publication, and the end of the run moves back
whatever the publication then holds. An `execve` replaces the publication, so
the next switch by either path enters the new address space;
neither path clones or drops a shared reference. The installed root
remains strongly owned until after the
hardware transition. The executor restores its incoming root before a kernel
task, before return to its caller, and at the first round end that finds the
held address space with no user left (`scheduler_user_tasks() == 0`: the
address space has been or is being torn down, and its own invalidation
interrupts every CPU holding the root, which brings an idle holder to that
round end). RCU maintenance, stealing, the sleep pumps and idle run with the
held root loaded. Policy callbacks and that executor code may therefore
execute with the prior task's user low-half root active, as Linux scheduler
callbacks and the idle task do; they must use only kernel-owned addresses.
While a CPU holds a root it reads as running it to
`narf_memory::tlb_shootdown`, so every invalidation of that address space
reaches it (memory §4). On x86_64
the kernel high half is present in every user root and SMAP blocks accidental
supervisor access to user leaves; on aarch64 the kernel remains in TTBR1. If a
poll body replaces and activates its address space (notably inline `execve`),
the post-poll publication mismatch forces an executor-root restore while both
old and replacement roots remain strongly owned; a stale outer Arc can never
authorize a same-MM switch elision. The final slot drop empties the `TaskMm`,
so a waker that outlives the task cannot retain an address space.
Each user slot also owns exactly one execution-liveness count in its address
space. Spawn increments before registry/run-queue publication; exec increments
the replacement before publishing it and decrements the displaced root only
after the active/queued owner has switched; final `TaskSlot` drop decrements
after the future can no longer be polled. This counter intentionally does not
follow passive `Arc` clones, including `active_mm`: memory's OOM reaper needs an
O(1) proof that no task can fault or contend a VMA lock, not proof that no
kernel code retains the page-table allocation.
On x86_64 and aarch64, every switch of an own-stack continuation (executor ↔
task in `poll_to_yield`, task ↔ task in a direct handoff) also switches its
CPU-time context word (§3.4.1): the outgoing continuation keeps the context it
stopped in, so off-CPU residency of a parked or preempted task is never charged
to it, and a task preempted inside an idle bracket or softirq handler does not
leave that context on the CPU.
Own-stack user tasks are timer-preemptible at the CPL3 scheduler tick. The
preemption path retains the task's live trap frame, FPU state, address space,
TLS base, and dedicated kernel-stack continuation across requeue, so a
syscall-free user loop cannot monopolize a CPU and strand runnable siblings.
On x86_64, switch-out saves an FP/SIMD image only after the task has consumed
the register file, then arms CR0.TS; the first user FP/SIMD instruction after
resume raises `#NM`, restores that task's image, and retries. A task is always
saved before it can migrate. Successful exec resets that task-owned image to
architectural initial state before the replacement program enters user mode.
A privileged consumer that must observe or replace user
FP/SIMD state (notably signal-frame construction and sigreturn) first calls
`materialize_current_user_fpu`; this restores a deferred task image, clears TS,
and marks the registers live before capture or replacement. With no published
image it still clears hardware TS and the scheduler mirror together. No
post-boot in-tree privileged consumer may execute a raw `clts`. A nested
scheduler pump saves the outer current task before polling an inner stackful
task and re-establishes the outer task's ownership before its kernel
continuation resumes. AArch64 keeps the eager FPSIMD save/restore path.
When x86 PKU is enabled, PKRU is additionally saved at every user-task
switch-out and restored before every user-task return. It is intentionally
eager rather than folded into the lazy FP/SIMD image: `WRPKRU` may execute
without first taking the CR0.TS-driven `#NM` path. While a task is switched in
the register is authoritative, so an XSAVE restoration that contains PKRU puts
back what the register held before. A task starts with `pku::INIT`, where only
key 0 is open; a child or thread starts with its parent's value
(`set_current_user_pkru`), and exec resets it.
Kernel-test builds expose a hidden reset for the process-wide own-stack latch;
the userspace test-hook reset invokes it so distributed tests remain independent
of link-order. Production builds neither compile nor call this reset.
Their CPL0 syscall continuations remain run-to-completion except at explicit
park/yield points. A scheduler tick that observes a slice, budget, or
fair-quantum decision while such a continuation is running sets a sticky
task-local reschedule request; the completed syscall consumes it immediately
before returning to user mode, matching Linux's `TIF_NEED_RESCHED` shape
without suspending an unaudited lock-bearing continuation. Any intervening
voluntary switch clears the request because it already starts a fresh slice.
NARF now has a nestable CPU-local `preempt_disable()` guard,
but syscall/driver critical regions have not completed the adoption audit;
enabling arbitrary CPL0 timer preemption before that would still make an
unannotated lock-bearing continuation migratable and could strand shared state.
An own-stack task may also park from a synchronous exception continuation
(notably a demand-file page fault). The task records that the continuation was
entered through an IRQ-masking gate and always returns through the executor,
never a direct task-to-task handoff. Once the task stack is suspended the
executor unmasks IRQs so block-I/O completion can run; immediately before the
exact continuation resumes it masks IRQs again. Thus the frame's non-nested
exception contract remains intact without deadlocking the completion IRQ.
`note_urgent_wake_preempt` publishes the exact task selected by a synchronous
wake. An own-stack source may consume that publication as a bounded direct
handoff when both tasks are stackful tasks using the same execution kind, the
target is an awake default-class/normal-priority task with no period, budget
cap, or donation, and the installed source and target policies are the built-in
class or FIFO policy. A local target remains in its home queue under a
core-owned atomic claim. A remote target stays on its authoritative home and
follows ordinary dispatch through the executor's scoped `active_mm` handoff;
the direct path never moves a task or hardware address-space owner across run
queues. Dispatch and stealing skip a locally claimed target until the final
switch has completed.
When an exact synchronous wake makes a sleeping, direct-eligible partner
runnable on another CPU, the core makes a non-blocking attempt to move the
sleeping wakee to the waker's side, whichever CPU that is. It does so before the
wakee's own CPU is told of the wake, so a wakee that moves costs that CPU no
IPI. The conditions are those of Linux `select_task_rq_fair` and
`wake_affine_idle(..., sync)`:

- the waker is all its CPU runs (`rq->nr_running == 1`): a task runs there, so
  the wake does not come from an interrupt of an idle CPU, and there is no other
  runnable peer;
- waker and wakee do not both have more partners than the last-level cache has
  CPUs (`wake_wide`; each task counts how often a synchronous wake of it goes to
  another partner than the last one, halved once a second, `record_wakee`). The
  cache has its online CPUs (`sd_llc_size`); CPUs that report no cache, as all on
  aarch64, share their node's;
- neither CPU is isolated, their nodes are no further apart than
  `node_reclaim_distance` (beyond it Linux clears `SD_WAKE_AFFINE`), the waker's
  CPU is online and `Active` or `Idle`, and it is inside the wakee's live
  hard-affinity mask;
- where CPUs are of unequal capacity, the waker's CPU is big enough for the
  wakee (`task_fits_cpu`).

As in Linux, that only chooses the side; `select_idle_sibling` then chooses the
CPU. The wakee stays on its own CPU if that is idle and shares the waker's
cache, else it goes to an idle CPU of the waker's cache (`select_idle_in_cache`:
the search of §3.3 within that cache, under the same `SIS_UTIL` bound), and only
if there is none does it queue on the waker's CPU. On CPUs of unequal capacity
the first of these has to be big enough, and the second is the one that
`select_idle_capacity` finds from the waker's CPU on. One difference is
deliberate: a waker that is about to block and switches to the wakee directly
takes it to its own CPU without looking for an idle one, because that switch
costs no IPI and no idle exit. Such a waker is itself direct-eligible on a
uniform queue, and the last time it woke a partner synchronously it slept within
100 µs (`WakeeFlips::sleeps_soon`). One that ran on for longer is treated as in
Linux until it sleeps soon after such a wake again. Linux's per-task
`recent_used_cpu` does not exist here.

The source policy and ready-queue locks must also be immediately available, and
both CPUs must use built-in direct-handoff policies. The slot is
removed under its source queue lock and requeued through the ordinary migration
path, so policy events, virtual-runtime normalization, task ownership, and
executor restore checks remain intact; `ttwu_move_affine` counts a move to the
waker's CPU, `ttwu_move_balance` one to an idle CPU.
In every other case the wake is an ordinary one (§3.3, "A wake or enqueue never
waits"): the wakee stays on its CPU, or goes to an idle one if its CPU is busy.
The waker itself never moves, as in Linux. A waker that goes on running does not
keep the wakee: the enqueue kicks an idle CPU, and the tick does so again, and
that CPU's steal pass takes the wakee once it is no longer cache-hot.
Once the pair is co-located, the existing bounded local direct path may handle
later exchanges. A synchronous wake of a fair wakee whose CPU is the waker's
leaves it there, where Linux would look for an idle CPU first; if the waker runs
on, the tick has an idle CPU come for the wakee. A realtime wakee that cannot
preempt its waker is placed by priority like after any other wake (Linux
`select_task_rq_rt` does not look at `WF_SYNC`).

The wait-queue locks of pipes and sockets mask interrupts, and a wake with
interrupts masked is not placed on an idle CPU (§3.3): an affine one takes the
wakee to the waker's CPU, any other leaves it on its own. A pipe, a FIFO or a
connected AF_UNIX socket therefore collects the blocked reader or writer that it
selected in `SyncWakes`, for every transfer size and for a relay to the next one
too, and wakes it when its locks are gone, as Linux's `wake_q_add` and `wake_up_q`
do. The waker is not preempted in between, because nobody else wakes a waiter
that was taken off its queue: a user task is not preempted in a system call at
all, and any other task holds a `PreemptGuard` from the first waiter on. A
transfer that wakes nobody touches no preemption count. A provider that is called
with interrupts masked already wakes in place.

Still different from Linux, whose `select_task_rq` runs under the wait-queue lock
with interrupts off: poll, select and epoll observers, the waiters that a last
close wakes, and every waiter of another file with a readiness cell, such as an
INET socket, are woken under such a lock. No idle CPU is looked for, so an epoll
server whose CPU runs another task waits until it is dispatched there or a tick
has an idle CPU come for it. The number of observers has no bound, and an epoll
registration passes the wake on under a lock of its own, so `SyncWakes` cannot
take them. The other files do not use it yet.

`wake_on` stores a one-shot destination in the task's `WakeCell` and then
wakes it with `wake_by_ref`, so it is safe with IRQs masked. The task's next
runnable `enqueue_on` (the activation of its staged wake, or wake
placement's own move) consumes it and enqueues on that CPU instead when the
task's affinity allows it, user-task SMP permits it and the CPU is online
and `Active`/`Idle`; otherwise the destination is dropped. Foreign wakers
are woken plainly. An enqueue with no destination pending pays one relaxed
load.
`wake_preempt_task` preserves an exact local futex wake's scheduler-owned
`WakeCell` instead of rediscovering it through a task-id queue scan. The wake
still publishes the durable runnable bit and activation inbox entry first.
A local direct-eligible waiter retains its indexed parked owner, allowing the
existing validated direct claim to use that owner in O(1). A deferred inbox
activation cannot duplicate or dispatch a directly claimed continuation.
Remote waiters retain ordinary placement and receive their normal kick; this
API does not request synchronous affinity migration. Foreign wakers and
noneligible local tasks keep their validated fallback. Self-wakes and a
mismatched expected identity cannot publish an exact handoff.
The urgent id and optional owning handle are one cache-line-isolated per-CPU
hint. A short IRQ-safe lock serializes publication and consumption of the pair;
an acquire-read of the pending id keeps the empty dispatch path free of writes.
An id-only publication preserves a handle for that same task and removes any
other task's handle. Replaced owners are dropped after releasing the hint lock.
The hint never authorizes execution: the existing queue claim still validates
ownership, policy, affinity, budget, completion and execution kind.
Direct entry and direct return additionally require the conservative per-CPU
uniform-queue guard. Once mixed class, priority, budget or capability metadata
has been published, these shortcuts defer to ordinary policy selection. A
higher-class enqueue during a handoff therefore prevents its direct root
return, so pending higher-tier work runs through the executor first.
The target normally returns to the source's root executor continuation. It may
instead switch directly to the root's saved task continuation when that exact
off-queue root is still runnable: either an urgent publication names the same
`WakeCell`, or no competing urgent publication exists and the root's own
runnable flag remains set from the cooperative re-arm that started the
handoff. A missing runnable flag declines; an urgent publication naming any
third task is restored to its ordinary validated path and also declines. That
same fixed root may begin another exact handoff, but the batch is capped at 64
target-to-root returns; its next yield then must reach the executor. This
amortizes executor re-entry while retaining a finite fairness and RCU-
quiescence progress bound. An exiting direct target may use the same exact-root
return, with the same runnable, hint and uniform-metadata checks. It poisons its
saved context before publishing completion and saves its abandoned exit only
into per-CPU dead scratch storage. After the final switch the return consumer
destroys the abandoned poll's owning waker before releasing the target claim.
The completed resident slot remains queued for ordinary executor retirement
and RCU reclamation. A declined terminal return follows the original executor
continuation. The off-queue root is pinned by its in-flight
executor poll, the exact root pointer plus `WakeCell` identity substitutes for
a queue lookup, and its borrow-only wake-cell pointer is published only after the
task-owned `Arc`, cleared before current-task unpublication, and remains backed
by that owner until RCU-deferred task destruction. A CPU-local whole-poll gate
refuses nested sources and arbitrary target-to-third-task chains. Before either
task's first resumed instruction,
the core publishes
its task/address-space identity and restores its hardware root, kernel-stack
target, TLS, domain byte plus architecture-saved enforcement state, FPU/SIMD
ownership, and PMU attribution. Switch-out saves the same state first. A
contended, first-run, affinity-excluded, periodic, capped, donated,
higher-class, or external-policy target declines to the ordinary
exact-buddy/full-validation path and re-kicks its authoritative home. Generic
every-wake preemption is on by default (Linux parity: `SCHED_FEAT(WAKEUP_PREEMPTION, true)`, torvalds/linux v7.4-rc5); wake-next remains opt-in. The direct path exchanges
the target's strong address-space owner into the CPU-local active slot under
its IRQ-safe lock after activation succeeds. The displaced source owner is
carried by the handoff in a non-locking per-CPU cell and moved back on return.
That cell is accessed only by its owning CPU while interrupts are masked (or by
the quiescent kernel-test reset); ownership is always moved rather than
borrowed. Thus both hardware-root transitions retain the outgoing page tables
without extra Arc clones, nested IRQ-lock operations, or an observable
ownerless interval. When the global perf gate is off, switch
attribution stops before the cross-crate callback; an enabled gate still
reaches the perf registry's authoritative live-event check. While the gate is
on, each slice start says whether its task last ran on another CPU
(`narf_lib::perf::slice_starts`), which the switch hook that follows counts as
the task's migration.
Syscall-frequency per-CPU wake, urgent-handoff, and runnable-peer cells occupy
separate cache lines; independent CPUs never serialize their local scheduling
hints through false sharing. This is a representation rule only: the same
release publication and acquire/exchange consumption remain authoritative.
The progress counter advances when bounded synchronous waits complete, so a
long syscall with continuing I/O is not misclassified as a scheduler stall.
Forward-progress and remote-reschedule telemetry is cache-line-isolated per CPU
on update and aggregated across CPUs only for watchdog or test snapshots.
Ordinary background task polls deliberately do not advance it: scheduler churn
must not hide a foreground task that has stopped making useful progress.
The `dbg_*` functions are bounded, read-only fatal-watchdog snapshots.
They use nonblocking queue acquisition and report current queue ownership,
awake state, affinity, and CPU idle/lock state. They deliberately maintain no
per-poll, per-pop, per-requeue, or global per-wake counters on the normal
scheduling path. `dbg_oldest_runnable(cpu)` is the stall watchdog's
runnable-task probe (Linux `wq_watchdog_timer_fn` per task): the
dispatchable task on `cpu`'s ready queue, wake inbox or woken parked set
whose `since_cycles` — the later of its wake stamp (the run-delay stamp a
fresh wake already takes, and a task's creation, as Linux's
`wake_up_new_task` stamps `sched_info.last_queued`) and the end of its last
run — is oldest, allocation-free. It samples a CPU only while that CPU is
inside its executor (`dbg_cpu_in_executor`: `run_forever`,
`run_until_empty` or a `poll_one_round`, task polls included; a per-CPU
depth and entry cycle written on executor entry and exit and after a sleep of the
system, never per poll),
and counts no stamp from before the entry. `dbg_task_origin` names a queued or parked
task's future and spawn site; `origin_comm` is the kthread-style name the
reports print for a kernel task.

Cross-CPU wakes publish owned task slots or pinned, intrusive parked-wake nodes
before setting the target's `WAKE_PENDING` notification. Its false-to-true edge
sends an IPI even to a busy CPU; subsequent wakes coalesce until the target
claims the batch. A halted target retains the final halt-race kick. Notification
does not set `NEED_RESCHED`: that flag carries policy, timer, and control requests.
Within one wake, parked-node publication records the CPU it notified; later
placement skips a duplicate notification to that same CPU, even if the CPU has
already claimed the batch. A changed destination is still notified, and the
original inbox owner keeps its notification so it can drain the pinned node.
Independent wakes retain the pending-bit and halt-handshake checks.
Scheduler wakers invoked with interrupts masked publish the awake bit and
activation node and notify its owner, but skip optional placement callbacks
and migration. An owner that is not rescheduling is notified without an IPI, and
an idle CPU is asked to pull the task instead; an owner found halted by then is
kicked, since a notification set on a halted CPU stands for a kick under way.
This includes direct hard-hrtimer expiry before architecture
IRQ-depth accounting begins. The executor or safe user-return boundary performs
activation where queue growth and policy callbacks are permitted.
Both channels and the pending queues participate in the idle-halt handshake.
Idle destination selection excludes CPUs with pending activation.

The IPI handler must not grow a ready queue or invoke a policy callback.
Activation runs on the target at an executor boundary or through
`stackful::finish_user_return()`, on the task's own stack after IRQ accounting,
EOI, and lock release. The latter enables interrupts for activation, invokes
`Scheduler::wakeup_preemption` against the activated queue, and honors an approved
request through the existing own-stack switch. It clears the notification before
activation and masks interrupts before rechecking; architecture return code
must keep them masked until SYSRET/IRET/ERET restores user state. Thus a late
wake is either processed by the loop or delivered as a pending user-mode IRQ.
`CurrentTask` includes the dispatched priority as well as class and virtual
runtime. The class policy preserves equal-priority realtime FIFO order and
batch/idle batching, and preempts for higher class/priority. For equal-priority
fair peers it shares EEVDF's weighted adaptation of Linux `protect_slice`,
`vruntime_eligible` and `pick_eevdf`: the running task keeps a protected slice
of its request slice over its weight from its dispatch, inside which no fair
peer preempts it; past that slice, include the running task's elapsed service
in the weight-weighted runnable average, yield at once when current is
ineligible, and otherwise compare eligible deadlines. Protection comes first
because a waking task is placed by its frozen runtime, bounded to one base slice
behind the CPU's floor, where Linux places it by its preserved lag; see `scheduling-policies.md` §5. The
same bounded sleeper-credit view applies to the runner and queued peers. Exact
wide sums avoid rounding eligibility across a boundary. The decision uses
allocation-free scans of the existing queue; group scheduling and Linux's
augmented tree are not introduced.
`Scheduler::wakeup_preemption` returns `KeepRunning`, `Now`, or `After(elapsed)`.
The default adapter preserves the existing boolean `wakeup_preempt` hook.
`After` retains an O(1) deadline check in the running task until a subsequent
user-return boundary or scheduler tick reaches the requested
dispatch-relative time — the tick check is what cedes a runner that went
back to pure userspace — and it neither expires the task's quantum nor
creates a periodic recovery timer. With `WAKEUP_PREEMPTION` off, no
ordinary wake-preemption decision is taken at any boundary (local hint,
cross-CPU fold at user return, or deferred deadline); slice, budget,
policy-update, and urgent synchronous-handoff requests remain live.
`CurrentTask`/`SchedRow` carry a `batch` flag (native Batch class or
`SCHED_BATCH` projected into fair): a batch wakee does not preempt a
non-batch fair runner, a non-batch wakee is not held off by a batch
runner's protected slice, and same-class Batch/Idle peers are observed
like fair peers so their wakes preempt past the slice. Under EEVDF an
idle task additionally receives a tiny-share bypass pick over fair
work once per 128-base-slice interval of floor advance when its raw
lag exceeds that interval (approximating Linux's weight-3 idle class
across the strict native-class boundary); interactive/RT/DL work is
never jumped. A wake-next/urgent buddy under EEVDF is honored only in the
highest class dispatchable at the top eligibility tier and
vruntime-eligible against its same-class peers; otherwise the ordinary
deadline-ordered pick stands. An actual
dispatch clears the old deadline. Direct task-to-task transfers publish the
target's policy snapshot only after validation succeeds and restore the root's
snapshot on a direct return; an intervening executor dispatch supplies its own
fresh snapshot instead.
The same user-return loop drains this CPU's deferred IRQ wakers outside hard-IRQ
context before activation. Its no-work check uses the library's cache-line
isolated local presence flag, so a syscall does not scan deferred slots or
consult a global wake counter.

The target is not the inbox's only consumer. A staged slot has not been
admitted to the target's policy, so an idle CPU's balance pass may remove one
under a non-blocking inbox lock and admit it locally instead (§3.3). A task
enqueued across CPUs is therefore not held until its target next reaches an
executor boundary.

#### 3.1.0 Locks to hold while a device works (`device_lock`)

```rust
/// Drive a future from synchronous code anywhere, also inside a poll.
pub fn block_on_any<F: Future>(fut: F) -> F::Output;

pub struct device_lock::DeviceLock<T: ?Sized>;   // DeviceGate = DeviceLock<()>
impl<T: ?Sized> DeviceLock<T> {
    pub fn lock(&self) -> DeviceGuard<'_, T>;
    pub fn lock_unless_here(&self) -> Option<DeviceGuard<'_, T>>;
    pub fn try_lock(&self) -> Option<DeviceGuard<'_, T>>;
    pub async fn lock_async(&self) -> DeviceGuard<'_, T>;
    pub fn is_locked(&self) -> bool;
}
pub struct device_lock::SleepingLock<T: ?Sized>;
impl<T: ?Sized> SleepingLock<T> {
    pub fn lock(&self) -> SleepingGuard<'_, T>;
    pub fn lock_chained(&self) -> SleepingGuard<'_, T>;      // child, then parent
    pub fn try_lock(&self) -> Option<SleepingGuard<'_, T>>;
    pub fn lock_until(&self, deadline: Deadline) -> Option<SleepingGuard<'_, T>>;
}
pub struct device_lock::KeepCpu;                 // what a DeviceGuard holds
pub fn device_lock::give_way() -> bool;
pub fn device_lock::wait_for_holder();
pub struct device_lock::HolderMark;
pub struct sleep_pumps::NestedBlock;             // from block_nested()
pub fn stackful::waits_on_its_stack() -> bool;   // a StackWait is recorded

pub mod lock_order {                             // for narf_lib::lockdep
    pub fn before(map: &LockMap, nest: u8);
    pub fn chained(map: &LockMap) -> u8;
    pub fn taken(map: &LockMap, nest: u8, waited: bool) -> HeldSleeping<'_>;
}
```

- A `DeviceLock` leaves interrupts as they are, for its holder and for those who
  wait. Its holder keeps the CPU: it is not preempted, and no task is polled on
  top of its waits. So the holder always runs, and whoever spins for the lock is
  on another CPU. It may be taken in a system call, in a poll and in a wait
  nested in either. The holder must not yield; the guard is not `Send`.
- `lock` panics when its own CPU has the lock, because it would wait for ever.
  Sleep pumps and timer callbacks, which may run on top of the holder, use
  `lock_unless_here`. Interrupt handlers use `try_lock`.
- A `SleepingLock` is for synchronous holders that may sleep. Who waits gives
  its CPU to other tasks, so no caller that keeps the CPU may take it.
- A `NestedBlock` counts for the stack it is taken on: for a task with a stack of
  its own it is a field of the task and goes with it to another CPU, through every
  switch and direct handoff; for the executor's stack it is the CPU's. While one is
  live on a stack, no task is polled on top of that stack's waits.
- A waiter with a stack of its own is switched out. One that is polled on the
  executor's stack cannot be, so `wait_for_holder` polls the tasks of its CPU that
  are off the CPU with a lock (`NestedBlock` or `HolderMark`), a user program's
  task included, and no others. The holder is therefore reached wherever it is.
- `HolderMark` is for a lock whose holder waits for work of other tasks: it is
  found by waiters as the holder of a `SleepingLock` is, and tasks are still polled
  on top of its waits.
- The state of a loadable module's callback (`callback_state`: the module that
  runs, its preemption pins, its sleeping locks) is kept in the same way, by stack.
  What a callback leaves behind when it faults is given back.
- `lock_order` keeps the list of sleeping locks that a stack holds, for the check
  of the order in which they are taken (`lib/specification/spec.md` §3.1.1).
  `SleepingLock` and `rtnl_lock` use it. It is empty in a kernel that does not
  check. `lock_order::RECLAIM_CLASS` puts reclaim into that order as a class of its
  own (Linux `fs_reclaim`), for `narf_memory::slowpath`.
- `current_is_realtime()` says of the running task whether it has a real-time or a
  deadline policy (Linux `rt_or_dl_task(current)`), without a lock: `narf_memory` asks
  under its own.
- The memalloc scopes on a CPU are those of the stack that runs. A task takes its own
  along when it gives up the CPU and when the timer takes it, and a round of tasks
  that is polled on top of a wait begins without those of the waiter. Pumps and timer
  callbacks that run on top of a wait allocate in a `NO_WAIT` scope: they do not wait
  for memory in the middle of another's wait.
- `block_on_any` gives way to the CPU's other tasks between polls where the
  caller can, and otherwise runs the pumps and timers as `block_on_spin` does.
  Its future must poll its device or be completed by an interrupt or a timer.

#### 3.1.0.1 Callbacks (`callback_gate`, `notifier`)

```rust
pub struct callback_gate::CallbackGate;
impl CallbackGate {
    pub const fn new() -> Self;
    pub fn run<R>(&self, callback: impl FnOnce() -> R) -> Option<R>;  // None if closed
    pub fn close(&self);
    pub fn close_and_wait(&self) -> bool;            // whether no other run is left
}
pub fn callback_gate::may_wait() -> bool;            // whether that waits here

pub struct notifier::NotifierId(u64);
pub struct notifier::NotifierChain<E: 'static>(…);
impl<E: 'static> NotifierChain<E> {
    pub const fn new() -> Self;
    pub fn register<F>(&self, call: F) -> NotifierId
        where F: Fn(&E) + Send + Sync + 'static;
    pub fn unregister(&self, id: NotifierId) -> bool;
    pub fn call(&self, event: &E);
    pub fn clear(&self);
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
}
```

- A `CallbackGate` counts the runs of one callback. Once `close` returns, no run
  begins. `close_and_wait` also waits for the runs in progress, on whatever stack
  they are, as `wait_for_holder` does for the holder of a lock.
- It does not wait for a run on the caller's own stack, so that a callback may
  take itself off. Runs that wait in it do not wait for each other.
- It does not wait if the caller may not sleep (interrupts masked or served,
  preemption off, an RCU read section, a spin lock) or has a `DeviceLock`, a
  `SleepingLock` or the rtnl lock, which a run may want. The owner of the callback
  then keeps what it uses alive until the last run is over.
- The caller must not have an async `Mutex` that a run waits for: nothing notices
  that. The wait then ends after 30 seconds, with a line on the console.
- The runs of a stack are listed in its task, or its CPU for the executor's stack.
  A task that is killed while it sleeps in a callback takes its runs off the count.
- The callbacks of a `NotifierChain` run in the order they were registered, and
  **no lock is held around one**: it may sleep if the caller of `call` may, and may
  use the chain. A callback that is registered during a `call` gets the next event.
  `unregister` and `clear` close the gate of a callback and wait as above. What its
  closure owns lives until the last run is over. The list and the closures are in
  the shared arena, so any domain may register or call.

#### 3.1.1 Pluggable scheduling policy

Scheduling policy may be implemented in a separate `no_std` crate using only
the public interface below:

```rust
pub trait Scheduler: Any + Send + Sync + 'static {
    fn name(&self) -> &'static str;
    fn quantum_unit(&self) -> QuantumUnit { QuantumUnit::Nanos }
    fn pick_next(&self, cpu: CpuId, queue: &RunQueue<'_>)
        -> Option<TaskHandle>;
    fn pick_wakeup(&self, cpu: CpuId, queue: &RunQueue<'_>)
        -> Option<TaskHandle> { None }
    fn pick_boosted(&self, cpu: CpuId, queue: &RunQueue<'_>)
        -> Option<TaskHandle> { None }
    fn on_task_runtime(&self, cpu: CpuId, runtime: TaskRuntime) { }
    fn on_install(&self) { }
    fn on_cpu_attach(&self, cpu: CpuId) { }
    fn on_cpu_detach(&self, cpu: CpuId) { }
    fn on_task_queue_event(&self, cpu: CpuId, event: TaskQueueEvent) { }
    fn on_uninstall(&self) { }
    fn on_cpu_state_change(&self, cpu: CpuId, change: CpuStateChange) { }
}

pub struct TaskMeta {
    pub rt_order: i64, // stable FIFO/RR position across involuntary preemption
    pub wake_reason: Option<WakeReason>,
    pub id: TaskId,
    pub work_kind: WorkKind,
    pub class: SchedClass,
    pub priority: Priority,
    pub deadline_cycles: Option<u64>,
    pub budget: ResourceBudget,
    pub account: BudgetAccount,
    pub budget_state: BudgetView,
    pub runnable: bool,
    pub affinity: Affinity,
    pub addr_space: bool,
}

pub enum WorkKind { UserThread, KernelThread, AsyncTask, SoftIrq, Idle }
pub enum WakeReason { BlockingIo }
pub enum DispatchReason { Policy, Wakeup, Boost }
pub struct TaskRuntime {
    pub task: TaskHandle,
    pub cycles: u64,
    pub reason: DispatchReason,
}
pub enum SchedClass { Idle, Batch, Default, Interactive, Realtime }
pub enum QuantumUnit { Nanos, Cycles, Instructions }
pub enum TaskEnqueueReason { Admitted, Requeued, Migrated, PolicyReplacement }
pub enum TaskDequeueReason { Selected, Migrated, PolicyReplacement }
pub enum TaskQueueEvent {
    Enqueued { task: TaskMeta, reason: TaskEnqueueReason },
    Dequeued { task: TaskMeta, reason: TaskDequeueReason },
}
pub enum CpuState { Offline, Starting, Active, Idle, Draining }
pub struct CpuStateChange {
    pub previous: CpuState,
    pub current: CpuState,
    pub idle: Option<CpuIdleMeta>,
}
pub struct CpuIdleMeta {
    pub queued: usize,
    pub parked: usize,
    pub throttled: usize,
    pub borrowable: usize,
    pub next_budget_replenishment: Option<u64>,
}
```

`QuantumUnit::Instructions` is an opt-in slice allowance under the
`instruction-quantum` Cargo feature (forwarded by `narf-frame`).
`StackfulOptions::instruction_limit` configures the work allowance independently
of `slice_cycles`, which remains the TSC time ceiling. Defaults are 1,000,000
retired instructions and the existing `DEFAULT_SLICE_CYCLES` time ceiling.
Either boundary requests rescheduling when runnable competition exists;
periodic CPU caps and virtual-runtime accounting remain time-based. This is
instruction execution, not a measure of application-level useful work.

The core samples a dedicated local counter at each continuation entry and
checks its delta on timer ticks, deferring syscall rescheduling to a safe exit.
Direct handoffs and nested stackful polls pause the source account before
entering a peer and resume it without refunding its already-used allowance.
AMD uses IRPERF
(`CPUID.80000008H:EBX[1]`, MSR `C000_00E9`, HWCR bit 30), excluding the early
Zen1 models affected by erratum 1054. Intel uses architectural perfmon v2+
fixed counter 0 with OS+USR enabled, AnyThread/PMI disabled, and the enumerated
counter width. Initial setup refuses an already enabled Intel fixed counter 0,
preserves unrelated control bits, catches unavailable/locked MSRs, and verifies
that counting advances. The counter remains reserved for the boot; userspace
perf events continue to use their existing programmable counter allocations.
The aarch64 backend is unavailable in this initial implementation.

Each physical executor prepares its own counter before dispatch. Explicit
installation returns `SchedulerError::InstructionModeUnavailable`, before
publishing a policy, if the feature is absent or any physically started or
logically online CPU is unprepared or unsupported. Logical CPU bring-up returns
`HotPlugError::Busy` rather than
admitting such a CPU while instruction mode is active. The counter is never
probed remotely or from a timer/NMI. The task captures its instruction-mode
baseline at entry so a rolling policy replacement cannot reinterpret a stale
baseline. Migration gets a fresh local baseline; cross-CPU samples are rejected.

Hardware counter deltas use width-masked wrapping subtraction. The existing
hard-IRQ guards and an instruction-feature-only x86 NMI guard subtract measured
interrupt work, including nested spans exactly once. Entry/exit instrumentation
and context-switch boundary overhead remain part of the measured intervals;
this is not an exact deterministic instruction boundary. Counter sampling uses
no overflow interrupt and cannot preempt a non-preemptible continuation. Hrtick
continues to arm only the separate TSC ceiling. `/sys/kernel/debug/sched/quantum_unit`
reports `instructions` while that unit is active.

`RunQueue` is a read-only, callback-scoped projection. It exposes queue length,
the first opaque handle, and iteration over `(TaskHandle, TaskMeta)` snapshots;
it never exposes `TaskSlot`, futures, saved domain state, stacks, queue locks,
or context-switch entry points. A policy returns only an opaque handle. The
executor validates that the handle is still queued and in the highest available
eligibility tier, then performs removal itself. `None`, a stale handle, or an
ineligible handle falls back to the first eligible core-owned slot. When no
slot is dispatchable, the core may detach one slot only for cap/affinity
maintenance and rechecks its budget before polling. A faulty policy therefore
cannot detach, duplicate, lose, run throttled work, or strand a task.
The projection handed to `wakeup_preemption` and `wakeup_preempt` can end with
one `SchedRow` for a runnable task of the CPU that is in no queue: the woken
root of a direct handoff (below). `iter_sched` yields it after the queued
slots. It has no slot, so `len`, `front` and `iter_meta` describe the queue
alone and no pick hook is ever shown it.

Each CPU has a local publication slot containing a generation-stamped reference
to the active policy. Dispatch takes no global policy lock and performs no
shared `Arc` reference-count write; it touches only the CPU-local policy slot
and run queue. `pick_next` executes with both local locks held and therefore
must not allocate, sleep, re-enter the scheduler, or acquire an IRQ-contended
lock.

`pick_wakeup` is an optional policy decision over per-task provider wake
metadata. Its default preserves ordinary `pick_next` ordering. The core
validates any returned handle at the highest eligibility tier and retains
ClassScheduler's class/priority ordering. The ordinary policy request remains
observable and supplies the fallback. Wake metadata is advisory, retained
independently for every task until execution begins; it neither transfers a
continuation nor changes affinity, budget authority or wake delivery.

The core calls `pick_wakeup` only while a slot in the CPU's run queue carries
such metadata. A per-CPU gate is opened by the waker, after it has published
the task's mark, and by every insertion of a marked slot into `READY`. A pick
that finds the gate open closes it, looks at the queue under the queue lock,
and opens it again only if a marked slot is there. The gate therefore closes
at the first pick after the last blocking-I/O wakee has left the queue, with
nothing to release and nothing that can leak; while it is closed a pick pays
one load. This is the lifetime Linux gives its next buddy (`cfs_rq->next`,
set by `set_next_buddy` at the wake and dropped by `clear_buddies` when the
entity is picked or dequeued, `kernel/sched/fair.c`). A wake that reads the
task's home CPU while the task moves to another one can open the wrong gate;
that wake is dispatched in queue order, as an untagged wake is.

`pick_boosted` lets a policy run a task ahead of its turn. The core asks it
before `pick_next` and validates its answer the same way; `None`, the default,
leaves the choice to `pick_next`. A run granted like this is reported as
`DispatchReason::Boost`. It is charged to virtual runtime at a discount for its
first base slice, and moves the CPU's virtual-time floor to one base slice
behind it at most. Only
`BoostScheduler` implements it: `scheduling-policies.md` §5.1 says whom it
prefers and what limits that. `BOOST_TUNABLES` lists its values that can change at
run time, each a `BoostTunable` with `name()`, `range()`, `get()` and
`set(value: u64) -> bool`, which refuses what is out of range. `SchedRow::boost_level` and
`CurrentTask::boost_level` are its input, 0 under every other policy.

`on_task_runtime` receives the core's already-computed charged TSC cycles,
excluding IRQ and direct-peer execution, after each poll and before the next
selection. The run of a direct-transfer target is an event of its own,
delivered on that CPU as the target switches away: always for a `Wakeup`
dispatch, and for an ordinary one only while ClassScheduler's credit has debt
for it to repay or BoostScheduler's is not full, which keeps the policy lock off the common direct switch.
It runs under the CPU policy lock without a READY lock. The current
policy receives the event even when execution began before replacement; it
must tolerate unknown task handles and must not allocate or re-enter scheduling.
`DispatchReason::Wakeup` means the policy granted a preferred dispatch. It is
charged even when the wakee is first in ordinary order, so repeated
wake/selection pairs cannot obtain unaccounted preference.

ClassScheduler owns a CPU-local blocking-I/O credit policy: one fair-share
quantum (a quarter of a default task slice) of credit, charged by actual
preferred runtime, repaid by ordinary runtime, capped at one fair-share quantum. Overshoot remains debt. Repeated wakes and
short polls do not refill it. The core owns wake metadata, runtime measurement,
validation and context transfer; it does not implement this credit decision.
Other schedulers inherit the no-preference/no-op defaults or implement their
own behavior through the same hooks. Connected AF_UNIX stream blockers use
the tagged waker; persistent poll/epoll observers keep their normal wakers.

`on_task_queue_event` is the task-control lifecycle boundary. `Enqueued` means
the copied task is now in that CPU policy's selectable set; `Dequeued` means it
has left that set for selection or migration. The callback is serialized with
`pick_next` under the same CPU-local policy/run-queue lock order, so a policy
never observes selection before enqueue. It is a bounded hot-path callback and
must not allocate, sleep, re-enter the scheduler, or acquire an IRQ-contended
lock. Runnable/wake changes remain visible in authoritative `RunQueue`
snapshots rather than invoking arbitrary policy code from a waker or IRQ.
The five exact in-tree policy types that inherit the default no-op queue-event
hook (`FifoScheduler`, `PriorityScheduler`, `ClassScheduler`, `EevdfScheduler`,
and `BoostScheduler`) are treated as non-observers, so the core may omit their
callback and its `TaskMeta` snapshot. Any external/wrapper policy remains
observable by default. `ClassScheduler` selection may be fused into the core's
mandatory eligibility scan, but produces the same class/priority/deadline/FIFO
ordering and remains subordinate to core budget validation. As in Linux's
`activate_task`/`deactivate_task` split, only runnable tasks are present in the
policy-visible per-CPU `READY` queue. A task that returns `Pending` without a
self-wake moves to scheduler-owned `PARKED` storage. Reusable per-CPU slots
provide O(1) park and activation without allocation after their high-water
capacity has been reached. Each task publishes its `(CPU, slot index)` token;
every lookup also checks the stable task id, so reuse cannot activate another
task. Cold affinity/introspection operations may still search by id.

An exact synchronous same-CPU wake under a built-in, non-observing policy may
activate immediately under non-blocking policy→runnable→parked locks when the
runnable deque already has capacity. Contention, remote ownership, capacity
growth, and observing policies defer activation to the executor. This keeps
local wake-preemption snapshots current without allocating or invoking
arbitrary callbacks in an IRQ. The local wake-preemption probe also recognizes
an eligible, awake parked owner whose activation is pending. Existing providers
can therefore wake normally and then publish a local urgent hint without
forcing remote waiters onto the caller's CPU. Broadcast and exit-spread wakes
retain ordinary activation and placement.

A deferred false→true waker publishes a task-owned intrusive activation node.
One inbox `Arc` pins each queued node, repeated wakes coalesce, and node
publication never allocates. Per-CPU inbox state occupies separate cache lines.
A leaf inbox gate covers only publication/detachment; it is never held over
ownership locks, policy callbacks, allocation, or teardown. The owner reverses
a detached batch into arrival order, consumes each next link before releasing
its node claim, then activates the unique parked slot under its policy/queue
boundary. A round also drains pending activations after restoring its active
address space and before deciding to steal or enter idle, so local work cannot
be mistaken for an empty runnable queue. A delayed node follows a migrated
task's current parked token; the CPU-offline path drains again after moving its
resident owners, paired with producers' token recheck under the inbox gate.

A node on a CPU's public inbox list names a task parked on that CPU, or one
reaped from it that has no further wake to lose. Every path that takes a task
out of a CPU's parked set to run it unlinks the task's node under the gate
before the slot is enqueued anywhere: the owner's drain, wake-time placement,
synchronous wake affinity, a runtime affinity move, local activation, donation,
the park-time wake recheck, and an idle CPU's pull. The owner's drain is on
that list because it releases a detached node's claim before it takes the slot
(a wake after the release must be able to stage itself), and a wake in that
window links the cell on the public list again. While the slot is in the
taker's hands its parked token is clear, so no producer can link the node
again. Without this the node's claim would coalesce the task's next wake, and
a task that slept again on its new CPU would wait for its old home to drain.
The one node a taker cannot unlink is one in the owner's detached batch; the
drain that detached it is already running and releases or forwards it. The
lock order is parked set, then gate; the gate remains a leaf.

Each node carries the stamp — CPU and detach generation — of the public list
it was last linked on, written under that list's gate at link and cleared at
unlink; a detach moves the list's generation on instead of touching its
nodes. Under a list's gate the stamp therefore says whether a node is on that
list, and a taker walks the list only then. A claim that is set while the
node is in the owner's batch, or not linked yet, costs one comparison rather
than a walk of everything staged there with ownership locks held.

Home publication precedes the SeqCst parked-token store. The subsequent
SeqCst awake-bit recheck pairs with the waker's SeqCst flag swap followed by
token load: both sides cannot miss the transition. Node-claim release and
recheck use the same ordering so a coalesced wake survives node reuse. Donation
is an explicit activation source and performs the same ownership transition.
Runnable dequeue, in-flight poll, parked ownership, and remote runnable staging
are mutually exclusive slot states; a direct transfer instead pins its resident
slot under an atomic claim. Releasing that claim re-stages any pending wake or
completion. Each completed direct run contributes to the target's virtual
runtime immediately. Policy reads include that charge while the slot is
resident. Ordinary dispatch folds it into the slot once, as does migration
before normalizing virtual runtime against the destination CPU. The resumed
root's elapsed slice excludes the cycles spent running the target.
Sleeping residents continue to receive timer/pump maintenance,
and a separate capped-slot index observes revocation without walking uncapped
sleepers.

`ClassScheduler` may detach the `READY` head in O(1) when there is no pending
wake-next buddy and a per-CPU count proves that every slot now published there
is default-class, normal-priority, unbudgeted, and uncapped. The count covers
the slots in `READY`, the slots in the wake inbox and the slot the executor is
running; a parked slot is not counted. Admission, activation, migration,
demotion, and live priority mutation count an exceptional slot before it
becomes runnable-queue visible. The slot records the CPU that counts it, so the
count falls when the slot parks, moves to another CPU (the destination is
counted first) or is dropped, and the shortcut and the direct transfer below
engage again once the last exceptional slot has left. Nothing resets the count
by hand, so a missed release can only leave the shortcut disabled, while a zero
count proves the runnable head is the strict-class FIFO position. Linux decides
the same way from live counts (`__pick_next_task`, `kernel/sched/core.c`:
`rq->nr_running == rq->cfs.h_nr_queued`). Any exceptional slot and every
external policy retain the full validation scan.

The other pre-scan executor selection is an exact synchronous-handoff hint for
an awake task with no periodic budget: that state proves the highest
eligibility tier without budget accounting. Before returning through the
executor, an eligible bounded direct transfer may instead claim that same resident slot
under its home queue lock; external policies, periodic/capped/donated targets,
and non-default task classes always retain the full callback and validation
scan. Under `ClassScheduler`, a monotone per-CPU mask of classes admitted or
migrated there conservatively forces the full scan once a higher class could be
present; a zero exception count overrides the mask for the default and higher
classes, since it proves that no such slot is runnable there now. Mixed
priority or budget metadata also disables the shortcut. A buddy
is honored only within the winning class and priority, and must match the
winning deadline for equal-priority realtime work. This preserves the class
policy's ordering before applying the buddy preference. Stale summary bits can
only disable the shortcut. The homogeneous FIFO path refreshes the
runnable-peer hint from queue cardinality before removal (one runnable slot has no peer; additional
slots are peers), using the same store-before-wake ordering as the full scan.
The exact-handoff path leaves the hint conservatively set until a later full
scan. Neither can erase a later concurrent wake.

A task that blocks picks its successor on its own stack whenever the executor
would have chosen the same slot without its full scan, as Linux `__schedule`
does (`pick_next_task` then `context_switch`, `kernel/sched/core.c`). The
direct transfer therefore has three sources of a target: the exact wakee of a
synchronous wake, the peer a `sched_yield` selects, and, for a block with
neither, the block-time pick: the head of `READY`, or a queued blocking-I/O
wakee when the policy's `pick_wakeup` prefers one. The last is taken only when
the exception count is zero, the installed policy permits direct transfers, no
reschedule request or scheduling-policy update is waiting for the executor, no
exact or buddy wake is pending for the next pick, the wake inbox is empty, and
the picked slot is runnable, direct-eligible and resident on this CPU; the
blocking task must itself be direct-eligible, not realtime, and not runnable
(a preempted or yielding task leaves its queue position to the executor). Any
other block returns to the executor, which owns the full scan and the
per-round maintenance. The 64-return bound on a direct batch is unchanged, so
that maintenance still runs at the same bounded interval.
The block-time pick asks the policy under the same locks, in the same order,
as the executor's pick (policy slot, then `READY`), and only while a queued
slot carries wake metadata. In a uniform queue the executor takes a runnable
`pick_wakeup` answer as it is and charges the run as a `Wakeup` dispatch; the
direct transfer records the same reason and delivers the run to
`on_task_runtime` when the target switches away, so a blocking-I/O wakee
spends the same credit on either path and, once the credit is spent, waits its
turn in queue order on both. A preferred wakee that the transfer cannot enter
(not a stackful direct-eligible task, another address-space kind, a first run)
keeps its wake metadata and is left to the executor, which asks the policy
again and charges its answer.
Before that pick the blocking task folds the wakes staged for its CPU into
`READY` on its own stack (`fold_wakes_before_block`), as the executor round
would have. Linux activates a local wake at once and folds a remote one in
`sched_ttwu_pending`, so `__schedule` always picks from a queue that holds its
wakees; here a wake of a parked task is staged until an executor round or a
return to user mode, and a task that wakes another and then blocks inside one
system call reaches neither in between. The fold runs with interrupts enabled,
after the task has withdrawn its current-task publication (so it cannot be
preempted or moved), and only when the lock-free conditions above hold, the
policy permits direct transfers, and at least 16 KiB of the task's kernel
stack is left below the block (the fold moves task slots by value, and a
block can sit at the bottom of the deepest call chains); under any other
condition the executor folds as before. A wake that arrives after the fold
still sends the block through the executor.

The root of a direct handoff stays in its executor's frame while its target
runs: it is in no queue and no wake list, so a wake stages nothing for it. The
wake still sets its runnable flag and raises its CPU's wake notification (an
IPI from another CPU), and the target's next return to user mode treats the
runnable root as it treats a wake it has just folded into `READY`: it asks the
policy for a wake-preemption decision, in which the root is a peer with the
class and priority it was dispatched with and the virtual runtime it had when
it switched away (Linux `try_to_wake_up` then `wakeup_preempt`,
`kernel/sched/core.c`). `Now` makes the target yield while runnable, which
returns to the root directly inside the 64-return bound and through the
executor otherwise; `After` is looked at again at the usual user-return
boundary. One wake does not ask for a decision: the exact synchronous wake
issued on the same CPU, whose waker is expected to block and then switches to
the root itself (Linux `preempt_sync`, `kernel/sched/fair.c`). The exact-wake
hint records whether its waker ran on the hinted CPU for this. A root named
that way is still a peer in every decision another wake or the end of the
protected slice asks for.
A wake that reaches the source of a handoff while it is still published as its
CPU's running task takes it for a wake of the runner and neither marks a
runnable peer nor raises the notification. The handoff therefore looks at the
source's runnable flag once more after publishing the target as running (store
the identity, fence, load the flag, against the waker's swap of the flag and
load of the identity) and does both itself when a block was woken in that
window.
The root's slot does not move while it is pinned, so a woken root cannot be
placed on an idle CPU until its target leaves this one; the preempted target
is what becomes movable. Parking the root from its own stack needs the
executor to stop owning the slot it is polling and is not done here.

Per-task hardware state that follows the running task is switched in one
place on the direct path, `prepare_direct_arch_state`, which both the transfer
to a target and the return to the root go through; the executor's resume path
is `poll_to_yield`. State added per task belongs in both.

Policy replacement is a first-class rolling operation ordered by an atomic
generation ticket. `on_install` runs once before publication;
`on_cpu_attach(cpu)` runs before that CPU can enter the new policy. Replacement
of a CPU slot waits for its in-flight callback to return, publishes the new
complete instance, then calls the old policy's `on_cpu_detach(cpu)` outside the
slot lock. `on_uninstall` runs once when the last CPU/reference releases the old
instance. A completed, non-concurrent `install_scheduler` call has processed
every CPU slot. During the bounded rolling interval, different CPUs may use old
and new policies, but one dispatch never mixes them. Task slots, runnable state,
budget/debt, affinity, and switch/domain state stay core-owned, so policy
replacement neither migrates nor reconstructs task execution state. Stateful
policies receive `Dequeued(PolicyReplacement)` on the old instance and
`Enqueued(PolicyReplacement)` on the new instance for every task queued during
the CPU-local cutover. A task already executing left the old policy at
selection; if it returns `Pending`, its later requeue enters whichever policy
is then active. This makes task-control events balanced without stopping CPUs.
Install/CPU lifecycle callbacks may allocate, but task queue callbacks may not;
none may recursively install a policy.
Concurrent installers are ordered by generation: the newest issued generation
wins every CPU slot, and an older overlapping caller returns
`SchedulerError::Superseded` if that newer ticket existed at its completion
linearization point. Superseded instances still receive balanced detach and
uninstall callbacks; callers may retry with a newly constructed policy.

`on_cpu_state_change` is an edge-triggered observation delivered after relevant
run-queue/lifecycle locks are released. `Idle` includes copied queue and budget
state; other transitions carry `idle: None`. The callback may update bounded,
nonblocking policy telemetry, but does not grant authority over hot-plug,
stealing, clockevents, architecture halt, or power state.

A second, policy-independent edge hook exists for the built-in cpufreq
governor: `set_cpu_state_hook(f: fn(CpuId, CpuState, CpuState))` registers one
`fn` pointer, invoked from the same `notify_cpu_state` path after the policy
callback, with the same lock-free delivery guarantee. It is the Linux
`cpufreq_update_util` analogue — the governor learns about Idle↔Active
transitions from the scheduler instead of polling. The hook must be
nonblocking, must not allocate, and must not take any scheduler lock; it may
run in interrupt context, so a hook that needs more than atomics must defer
the work (e.g. via a stored waker). A hook that loops forever denies service
on the calling CPU, the same trust the policy callback carries.

A separate crate is an API and build boundary, not a protection boundary. The
core remains safe against a returned stale/invalid choice, but a policy that
loops forever can deny service on the calling CPU. Policy implementations are
therefore trusted for availability and require TCB-grade review until policy
execution is moved behind a protected-domain/RPC boundary.

Budget and accounting values in `TaskMeta` are immutable copies for policy
ranking. Budget-cap liveness checks, elapsed-time charging, donation settlement,
throttling, task removal, and accounting attribution remain executor-owned.
In particular, `WorkKind` is descriptive policy input and never substitutes for
a capability, process/cgroup identity, domain id, or IRQ-source identity.
Hard IRQ/NMI execution is not a schedulable `WorkKind`; hard-IRQ entry/exit is
charged to per-CPU counters and subtracted from task dispatch time, while
deferred interrupt work uses `SoftIrq`. The same public guard exists for NMI;
architecture NMI/FIQ entry wiring remains a gate.

### Diagnostic task counters (O(1) `/proc` sources)

`total_task_count()`, `parked_task_count()` and `unparked_task_count()`
are maintained `Relaxed` atomics, not scans: the total increments at
each `TaskSlot` construction site and decrements in `Drop for TaskSlot`;
the parked count moves in `ParkedTasks::insert` / `take` / `clear`.
`unparked_task_count()` is `total - parked` (Linux `nr_running`
analogue: READY + wake inbox + currently polling; throttled READY
slots count). `/proc/stat` (`processes`, `procs_running`) and
`/proc/loadavg` (total, R) and the load-average sampler (§3.4.2) read these instead of
`all_task_ids()` / `cpu_queue_depths()` / the dispatchable scan, so a
procfs read never locks a queue or allocates. The counters are
diagnostic only — no scheduling decision reads them. The exact
dispatchable scan survives as `runnable_task_count()` for the stall
watchdog, which needs the precise "dispatchable work stranded" notion.

### 3.2 CPU topology

```rust
pub struct CpuId(u16);
pub struct NumaNodeId(u8);
pub struct CpuSet;                        // narf_lib CpuMask: MAX_CPUS (1024) bits; ids past it are never members

pub fn cpu_count() -> u16;
pub fn cpu_topology() -> &'static Topology;
pub struct Topology {
    pub cpus: &'static [CpuInfo],
    pub numa_nodes: &'static [NumaInfo],
}
pub struct CpuInfo { pub id: CpuId, pub node: NumaNodeId, pub smt_sibling_of: Option<CpuId>,
                     pub llc_group: u16, pub freq_hint_mhz: u16 }
```

- Topology is discovered once by `arch/` at boot (CPUID leaves on
  x86_64; `MPIDR_EL1` + ACPI/DT on aarch64) and published here
  read-only.
- NUMA awareness: each `CpuInfo` records its node; `memory/`
  coordinates so per-CPU kernel storage lands on the local node.
- SMT/HyperThread sibling tracking: the scheduler avoids scheduling
  two cache-competing tasks on SMT siblings unless explicitly opted
  in (see §3.4).

**The placement view (`scheduler/src/topology.rs`).** What placement reads
today is three 64-bit masks per CPU, published once by the CPU itself when it
enters the scheduler (`steal::register_current_cpu`) and read with relaxed
loads afterwards:

| Mask | Linux | Source |
|------|-------|--------|
| SMT siblings | `cpu_smt_mask(cpu)` | `arch` `cache_topology::current_core_id()` (x86_64; other architectures: one thread per core) |
| last-level cache | `sched_domain_span(sd_llc)` | `cache_topology::current_llc_id()`, on arm64 the devicetree (zero when unknown) |
| L2 cluster | `cpu_clustergroup_mask(cpu)` | `cache_topology::cpu_cluster_id()` (Intel, Centaur, Zhaoxin; zero elsewhere, where an L2 belongs to one core) |
| NUMA node | node span | ACPI SRAT (`narf_acpi::cpu_node`; zero when unknown) |

`llc_bytes(cpu)` is the size of the CPU's last-level cache. Every CPU reads
CPUID leaf 4 or 8000_001Dh for itself, so the dies of an AMD part with extra L3
on one of them, and the cores of an Intel part that have no L3 (their cache is
the L2), are told apart. `llc_sizes_differ()` is true once two sizes are known;
code that compares sizes looks at it first. `cluster_active()` (Linux
`sched_cluster_active`) is true once an L2 is shared by several cores.
`several_llcs()` (Linux `sched_cache_present`) is true once a cache of several
CPUs is known not to be the only one. CPUs whose cache is not known do not count,
since on arm64 every CPU starts that way.

`smt_active()` (Linux `sched_smt_active()`) is true once two registered CPUs
share a core. Each LLC has one cache line of shared state (Linux
`sched_domain_shared`). It holds `nr_idle_scan`, the `SIS_UTIL` bound on the
wake-time search (§3.3), with it, where `several_llcs()`, `util_avg` and
`capacity`, the sums over the CPUs of the LLC, and `has_idle_cores`: a CPU that enters its idle
wait with every SMT sibling idle sets it (`__update_idle_core`), raised
after the final resched check and the deadline check, so a CPU whose
deadline already passed never raises it; and a wake-time search that
finds no idle core clears it. A sibling that is not schedulable (offline,
`Draining`, `Starting`) counts as absent, so the thread left on its core is
an idle core.

```rust
/// Linux `sched_set_itmt_core_prio(prio, cpu)`: a higher value is a more
/// preferred core. Callable again at any time; the next balance pass reads it.
pub fn sched_set_itmt_core_prio(prio: i32, cpu: u32);
/// Linux `sched_set_itmt_support()`: turn asym packing on. Idempotent.
pub fn sched_set_itmt_support();
/// Linux `sched_clear_itmt_support()`. Idempotent.
pub fn sched_clear_itmt_support();
```

The cpufreq driver is the caller: `power/`'s amd-pstate path passes each
CPU's CPPC highest performance (the preferred-core ranking) and enables
support once every online CPU has reported and the rankings differ (Linux
`amd_pstate_init_prefcore`, `amd_pstate_register_driver`). On Intel it is the
highest performance of `_CPC` or HWP (`intel_pstate_set_itmt_prio`), except
where capacities take the place of the ranking (below). Priorities are
plain per-CPU values read on demand; nothing caches a "preferred CPU", so a
ranking the platform changes at run time takes effect at the next pass.
Priorities are compared across the CPUs of one NUMA node (Linux: the
levels up to the package carry `SD_ASYM_PACKING`), and with SMT a CPU's
priority counts only while the rest of its core is idle
(`sched_use_asym_prio`).

**CPUs of unequal capacity (`scheduler/src/cpu_capacity.rs`).** Big and LITTLE
cores, or P and E cores: each CPU has a capacity from 1 to 1024, the best CPU's
(Linux `arch_scale_cpu_capacity`).

```rust
/// Linux `topology_set_cpu_scale`, `arch_set_cpu_capacity`: in any unit.
pub fn set_cpu_capacity(cpu: u32, capacity: u64, max_capacity: u64);
/// Linux `arch_rebuild_sched_domains`: call it when all CPUs are set.
pub fn rebuild_sched_domains();
/// Linux `arch_scale_cpu_capacity`; sysfs `cpu<N>/cpu_capacity`.
pub fn cpu_capacity(cpu: u32) -> u32;
```

The callers are the devicetree's `capacity-dmips-mhz` on aarch64
(`filesystem/src/sysfs/arch_topology.rs`), the `_CPC` of an aarch64 machine with
ACPI (`power/src/cppc_cpufreq.rs`) and Intel's HWP on hybrid parts without
SMT (`power/src/hybrid_capacity.rs`). `SchedTopology::asym_capacity()`
(Linux `sched_asym_cpucap_active`) is true once two CPUs differ. A machine of
equal CPUs pays for one relaxed load of it at each decision and each time a CPU
turns to something else, and its placement is the one described below,
unchanged. Where the flag is up, the domain of a CPU (`sd_asym_cpucapacity`) is
the smallest of its last-level cache, its node and the machine that has a CPU of
every capacity.
A task's size is its PELT utilisation (`task_util_est`), and the PELT clock of a
CPU runs slower by its capacity, so that the same work is the same size on every
CPU. What a CPU has left (`capacity_of`) is its capacity less the PELT averages
of its realtime and deadline tasks, and of interrupt and stolen time
(`scale_rt_capacity`), and less what a frequency limit takes (`set_cpu_limit`,
Linux `cpufreq_update_pressure`; the HWP driver and the policies of `narf_power::cpufreq_policy` report it). A task fits when a
fifth of that stays free (`fits_capacity`), or by its utilisation clamps
(`util_fits_cpu`, below). No PMU counter is used.
A realtime task needs a CPU as big as its effective minimum clamp
(`rt_task_fits_capacity`), which is the biggest one if nobody has asked for less.
When it wakes up on a smaller one it goes to a CPU that is big enough, busy ones
included, where the weakest task runs (`cpupri_find_fitness`). If there is none
its size does not count. The enqueue looks at that again, as for a deadline task.
Deadline admission counts a CPU for its capacity (`total_capacity`, Linux
`dl_bw_capacity`). A deadline task needs a CPU of `runtime * 1024 / deadline`
(`dl_task_fits_capacity`). When it wakes up on a smaller one, or has outgrown
the one that it runs on, it goes to a CPU that is big enough and runs no deadline
task, idle ones first, or else to the biggest such CPU (`cpudl_find`). Its runtime
is used up slower the less its CPU gets done (`dl_scaled_delta_exec`), also on a
CPU that is too small for it, and the window of a dispatch is longer by the same
factor. See "`SCHED_DEADLINE` and the deadline server" in §3.

**Utilisation clamps (`scheduler/src/uclamp.rs`, Linux `CONFIG_UCLAMP_TASK` and
`CONFIG_UCLAMP_TASK_GROUP`).** A task, a cgroup and the whole system each have a
minimum and a maximum from 0 to 1024 of the utilisation that a task counts for.

```rust
pub enum Clamp { Min, Max }
/// The highest value among the tasks that are runnable on `cpu`.
pub fn rq(cpu: usize, clamp: Clamp) -> u32;
pub fn rq_is_idle(cpu: usize) -> bool;
pub fn rq_is_capped(cpu: usize) -> bool;
/// Linux `util_fits_cpu`: 0, -1 and 1.
pub enum Fit { No, MinMissed, Yes }
pub fn fits_cpu(util: u64, min: u32, max: u32, cpu: usize) -> Fit;

/// `sched_setattr`: `None` without the flag, -1 to go back to the default.
pub struct ClampRequest { pub min: Option<i32>, pub max: Option<i32> }
pub fn validate(task: TaskId, asked: &ClampRequest) -> Result<(), InvalidClamps>;
/// After the policy of `task` is published, with or without clamps.
pub fn set_scheduler(task: TaskId, asked: &ClampRequest);
/// What the task asked for, and what is left of that: the minimum first.
pub fn requested(task: TaskId) -> (u32, u32);
pub fn effective(task: TaskId) -> (u32, u32);
pub fn fork(parent: TaskId, child: TaskId, reset: bool);

/// `kernel.sched_util_clamp_{min,max,min_rt_default}`.
pub enum ClampSysctl { Min, Max, MinRtDefault }
pub fn sysctl(which: ClampSysctl) -> u32;
pub fn set_sysctl(which: ClampSysctl, value: u32) -> bool;

/// A cgroup's clamps; `below` gives the effective ones under a parent's.
pub struct Limits { pub min: u16, pub max: u16 }
pub fn enable_for_group();

/// For the governor.
pub fn perf_request(cpu: usize, wanted: u16) -> u16;
pub fn set_change_hook(f: fn(CpuId));
pub fn exempt_current();
```

What counts is the effective value (`uclamp_eff_value`): what the task asked for,
held between the two of its cgroup and below the one of the system. A realtime
task that asked for nothing asks for `kernel.sched_util_clamp_min_rt_default`,
which starts at 1024. A child gets the clamps of its parent, or none with
`sched_reset_on_fork`. A change by any of the three reaches the user tasks that
are runnable at once and all others at their next wake.

Each CPU counts its runnable tasks in five buckets per clamp, from the wake to
the sleep, and has the highest value of them. An idle CPU keeps the maximum of
its last task. Until somebody sets a clamp nothing is counted, and wakes, sleeps
and ticks pay for one relaxed load (`sched_uclamp_used`). Deadline tasks have no
clamps, and what they use of their reservations counts instead (`cpu_bw_dl`).

A task fits a CPU also when its maximum is not above the CPU's capacity, however
much it uses, and does not when its minimum is above what the CPU has under its
frequency limit. The wake, the misfit check, fork and exec go by that. Among idle
CPUs that all miss the minimum the wake takes the one that comes closest
(`select_idle_capacity`). On equal CPUs the clamps change no placement.
`perf_request` holds what the governor asks for between the clamps of the CPU,
above what interrupts and deadline tasks need (`sugov_effective_cpu_perf`). When
a clamp of a CPU changes, its next tick calls the change hook.

**What a cpufreq governor gets (`scheduler/src/cpufreq.rs`).** For `schedutil` of
`narf_power::cpufreq_policy`, which chooses the frequency of CPUs that do not do it
by themselves.

```rust
/// Linux `cpufreq_update_util`: called for a CPU whose utilisation may have changed.
pub fn set_update_hook(f: Option<fn(CpuId)>);
pub struct CpuNeed { pub perf: u64, pub min: u64 }
/// Linux `sugov_get_util`. `target`: what the policy asks for in place of the load.
pub fn cpu_need(cpu: usize, target: Option<u64>, boost: u64) -> CpuNeed;
/// Linux `cpu_bw_dl`.
pub fn deadline_bandwidth(cpu: usize) -> u64;
```

The hook is called in the tick of a CPU, as a task is put into its queue, and as
another task comes to run on it. It runs in any context, also under locks of the
scheduler, so it may not wake a task, allocate, or take a lock under which one of
those happens. What a CPU needs is the load of its fair tasks with an estimate for
those that slept (`util_est`), or how long tasks waited if that is more, then what
its realtime and deadline tasks and interrupts take, held between the clamps of its
tasks and with a quarter in reserve. While the hook is set the queues also keep the
runnable time and the interrupt time, which they otherwise do only on CPUs of
unequal capacity. Without one each of these places pays for one relaxed load.

**Energy aware scheduling (`scheduler/src/energy.rs`).** Linux
`find_energy_efficient_cpu` and what belongs to it, as of v7.4. A performance
domain is the CPUs whose frequency changes together, with a table of what a unit
of work costs at each frequency. `narf_power::energy_model` makes the tables.

```rust
pub struct PerfState { performance, frequency, power, cost: u64, inefficient: bool }
pub struct PerfDomain { cpus: CpuMask, states: TcbVec<PerfState>, min_state, max_state: usize, skip_inefficient: bool }
/// Replaces all domains. No CPU in two of them.
pub fn set_perf_domains(domains: TcbVec<PerfDomain>);
/// Linux `arch_scale_freq_invariant`, `cpufreq_ready_for_eas`.
pub fn set_frequency_invariant(invariant: bool);
pub fn set_frequency_follows_load(cpu: u32, follows: bool);
/// Linux `build_perf_domains`: look at the conditions again.
pub fn rebuild();
/// `kernel.sched_energy_aware`. None, an error: this machine cannot do it.
pub fn energy_aware() -> Option<bool>;
pub fn set_energy_aware(aware: bool) -> Result<(), EnergyAwareImpossible>;
```

It is on while all of this holds (`sched_is_eas_possible`): the CPUs are of
unequal capacity, there is no SMT, the load averages know the frequency, every
CPU's governor is `schedutil`, every CPU has a table, and the administrator has
not turned it off. The CPUs in question are the online ones that are not
isolated. Everywhere else a wake, an enqueue and a tick pay for one relaxed load
of a flag.

- *Overutilized.* A CPU whose fair tasks use more than 80% of what it has left is
  overutilized (`cpu_overutilized`), and then so is the machine. An enqueue and
  the tick of a fair task find that out. A balance pass, once a millisecond per
  CPU at most, looks at all CPUs and ends the state. While the machine is
  overutilized, everything goes on as described in the rest of this chapter.
- *A wake* of a fair task goes to the CPU where it adds the least energy, whether
  that CPU is idle or not, before anything else is asked: neither a synchronous
  wake nor an idle CPU nearby counts. Of each domain two CPUs are candidates, the
  one with the most spare capacity and the one where the task was. Only CPUs
  count that the task fits, that its affinity and cpuset allow, and whose core
  runs its core scheduling cookie. The energy of a domain comes from its busiest
  CPU, which sets the frequency with the reserve that schedutil adds, and from
  what all its CPUs do. The task stays where it was unless another CPU costs less.
  A search reads each CPU's averages once, takes no lock and allocates nothing. A
  wake with interrupts masked is not placed; there the enqueue sends the task on
  when its CPU activates it. A CPU that does not get to its queue keeps no task
  for energy's sake.
- *Balance.* An idle CPU takes no fair task from another CPU, and is not asked to,
  except from one that does not get to its queue or is forced idle by core
  scheduling (`sched_balance_find_src_group`, `sched_core_balance`). A running
  task moves only if it has outgrown its CPU. Realtime and deadline tasks are
  balanced as always.
- *A fork or an exec* is placed as on any machine of unequal CPUs. A CPU counts as
  overloaded by its utilisation only while tasks are placed by energy
  (`group_is_overloaded`).

For this each CPU also keeps how long its fair tasks were runnable
(`runnable_avg`, on CPUs of unequal capacity), and, while tasks are placed by
energy, what the tasks that are runnable now ask for: the sum of their estimates
(`util_est`) and the number of realtime tasks. What deadline tasks need
(`cpu_bw_dl`) and the utilisation clamps come from their own modules.

**Extensibility by default (sched_ext posture).** The scheduler is
extensible by default, in the shape of Linux `sched_ext`: a
well-defined scheduler-ops interface (the [`Scheduler`] trait), the
core calls into the policy, the policy gets the context it needs to
decide (task state, CPU, and the topology / LLC / core-CPU context
below), and the default scheduler is one implementation among many
rather than special-cased. A third-party scheduler is written entirely
against the public surface — `narf_scheduler`'s re-exports plus the
[`Scheduler`] trait — without touching scheduler internals. The
out-of-tree proof is `scheduler/policy-example`, a separate crate that
implements a policy (including topology-aware placement) using only
that surface; if a change leaks an internal type into the policy
surface, that crate stops compiling.

**Public topology API for custom policies
(`scheduler/src/topology.rs`).** The placement view is public:
[`SchedTopology`] (a `&'static` instance via [`current`], all atomics,
no lock, no allocation) with the query surface a policy decides from —
topology spans (`smt_mask`, `llc_span`, `node_span`, `balance_span`,
`asym_span`, `smt_active`), LLC awareness (`llc_span`, the per-LLC
idle-core hint `test_idle_cores` / `set_idle_cores` /
`update_idle_core`, and the LLC-aware placement helpers
`select_idle_sibling`, `idle_pull_target`, `active_balance_target`),
and core/CPU awareness (`smt_mask`, per-CPU core priority
`core_prio` / `asym_prefer` / `asym_packing`, idle-core queries
`is_core_idle`, `shares_loaded_core`). A policy reaches it two ways,
mirroring sched_ext's ops-plus-kfuncs split:

- *Threaded context:* [`CpuSchedContext::topology`] hands the live
  topology to the hooks that take a context (`on_tick`,
  `wakeup_preempt`, `wakeup_preemption`), and
  [`Scheduler::select_task_rq`] receives it as a parameter — the
  placement hook, where LLC and core awareness decides. A policy that
  factors its placement over a `&SchedTopology` can unit-test it
  against a fabricated topology (`SchedTopology::new` + `register`).
  `pick_next` takes no topology: it chooses among tasks already queued
  on one CPU.
- *Global accessor:* [`current`] returns the live topology for the
  hooks that take no context (`on_install`, `on_cpu_attach` /
  `on_cpu_detach`, `on_cpu_state_change`, `on_task_queue_event`) and
  for policy background logic.

Ownership: the core publishes identities at CPU start and the cpufreq
driver publishes the core ranking; a policy must treat the live
topology as read-only. The mutation methods (`register`, `set_nodes`,
`set_core_prio`, `set_itmt_support`, `clear_itmt_support`) are
bring-up, driver, and test entry points — they exist so tests and
models can build a topology of their own, not so a policy can rewrite
the live one. The one exception is the per-LLC idle-core hint:
whoever runs the idle-core search maintains the flag for the LLCs it
scans.

**Frequency hints for custom policies
(`scheduler/src/policy.rs`, `scheduler/src/lib.rs`).** A policy
states the frequency it wants through the public methods — the
value-carrying half of Linux `cpufreq_update_util` (schedutil's
input is the scheduler's utilisation, and a policy that knows its
workload may state the frequency directly instead):

```rust
pub enum FreqHint { Util(u16), TargetKhz(u64), Clear }
/// On the context the hooks receive:
impl CpuSchedContext {
    pub fn set_freq_hint(&self, hint: FreqHint);
    pub fn clear_freq_hint(&self);
}
/// Context-less form, for hooks that take no context:
pub fn set_freq_hint(cpu: CpuId, hint: FreqHint);
/// Governor-side install (the `power` crate calls this once):
pub fn set_freq_hint_hook(f: fn(CpuId, FreqHint));
```

The hint is advisory to the governor, not a hardware program: the
cpufreq side translates it per backend — the governor worker
replaces its sampled utilisation under the schedutil-shaped
policies on HWP / `_PSS`, `schedutil` of `cpufreq_policy` takes it
in place of the load of the fair tasks, and amd-pstate's setpolicy
driver (which has no governor to steer) turns it into a
minimum-frequency request — and the thermal ceiling still binds. A hint is sticky
until replaced or cleared. The transport follows the CPU-state
edge hook's shape (a static hook, no `power` dependency in the
scheduler crate), and the hook itself only stores atomics and wakes
the governor, so it is safe from any policy hook including
interrupt context. `Performance` keeps its max and `Userspace`
keeps its governor-owned speed — the hint is schedutil input, not
a policy override.

**Lifecycle-hook gaps (known, not fixed here).** The hooks give a
custom policy everything it needs to decide *except* topology-change
notification:

- `on_cpu_attach(cpu)` fires at publish time for every CPU slot,
  including CPUs that have not started yet and therefore have not
  registered their topology (registration happens at executor entry).
  A policy must not snapshot topology at attach; read it lazily at
  decision time through the threaded context or [`current`].
- Topology registration emits no `on_cpu_state_change` event, so a
  policy cannot learn "CPU X's topology just published" except by
  reading [`current`] at decision time.
- `on_install` takes no arguments; the live topology may still be
  empty at install (the boot default installs before APs start).
- `on_task_queue_event` carries the full `TaskMeta` snapshot — no gap.
- `select_task_rq`'s signature change is a *loud* break, not a silent
  one: an out-of-tree policy that overrides it fails to compile until
  it accepts the new `topology` parameter. In-tree overriders (Class,
  EEVDF) and the core call site were updated with it.

### 3.3 Affinity and placement

```rust
pub struct Affinity { pub allowed: CpuSet, pub preferred: Option<CpuId> }
pub struct TaskSpec {
    pub affinity: Affinity,
    pub budget: ResourceBudget,
    pub budget_cap: Option<Cap<CpuBudget, Spend>>,
    pub work_kind: WorkKind,
    pub class: SchedClass,
    pub priority: Priority,
    pub smt: SmtSharePolicy,
}
```

- **Hints, not guarantees.** The executor honours `Affinity.preferred`
  for initial placement when possible; when `Affinity.preferred` is `None`
  and SMP work-stealing is enabled across multiple schedulable CPUs, initial
  placement balances like a fork (`select_fork_cpu` with a rotating
  tie-breaker; a `WorkKind::UserThread` only once user SMP is enabled). A completed
  poll remains on its current CPU while that CPU is allowed, and a local
  enqueue that leaves a migratable task queued behind another wakes an idle
  allowed peer via `kick_idle_puller`. Work-stealing may move a task
  within `allowed` under load. Idle balancing does not detach a victim's
  final runnable task: the currently executing task and dispatchable queued
  slots together must exceed one before a thief may take a queued slot. A task
  that ran within the migration-cost window
  (`tunables::migration_cost_ns`, Linux `sysctl_sched_migration_cost`:
  500 us, `u32::MAX` every task hot, 0 none) is cache-hot and is not an
  idle-steal or push candidate; a new task that has not run yet is not hot
  (Linux `__sched_fork`: `se.exec_start` is 0), and explicit affinity and
  CPU-lifecycle moves are exempt.
  A newly-idle steal moves one task (`detach_tasks` on a preemptible
  kernel); a pass run by a CPU an idle-balance kick woke moves half the
  victim's runnable tasks, at least one and at most `tunables::nr_migrate`
  (`sysctl_sched_nr_migrate`, 32; 0 stops idle balancing), each re-checked
  against the floor and the window. A user task without a custom slice runs
  `tunables::base_slice_ns` (default `DEFAULT_BASE_SLICE_NS`, 2.5 ms,
  converted with the calibrated TSC scale; a write is clamped to 0.1–100 ms).
  Under the boost policy that is the longest slice, and a busy CPU's are shorter
  (`scheduling-policies.md` §5.1). The aarch64 executor still enforces
  `DEFAULT_SLICE_CYCLES` for every fair user task except under that policy.
  Before TSC calibration the enforced cycles are the raw ns count (the scale
  is the identity until `calibrate_clocks()` runs); boot calibrates before
  the first user-task poll, and on total calibration failure boot logs and
  continues with the enforced slice short while the knob still reports
  2.5 ms. The hot paths read each tunable with relaxed loads: one for the
  stored value, plus the calibrated ns→cycles scale where a cycles getter converts (`base_slice_cycles`
  in default mode is three relaxed loads: the stored cycles, then the scale's mult and shift).
- **A woken task is runnable wherever it is held.** Besides its ready queue a
  CPU holds woken tasks it has not activated yet: cross-CPU enqueues in its
  wake inbox, and woken sleepers still in its parked set. They count toward
  the victim's runnable work above, and when the ready queue offers a thief
  nothing it may pull one of them under the same rules — dispatchable, inside
  `allowed`, permitted by the steal strategy, not cache-hot, and leaving the
  victim one runnable or running task (Linux `sched_balance_newidle`). A
  healthy CPU that is idle with a single staged wake keeps it. "Running" is
  not the only way to be unreachable: the executor has no current task while
  it runs deferred destructors, the slab drain, the sleep pumps or the timer
  wheel, and a CPU stuck there looks idle. So the floor is also lifted for a
  victim that is **not rescheduling**: awake (not halted) and past no
  scheduling point for 1 ms, by the pass stamp its executor writes at every
  scheduling point (see the next item). The same victim gives no warm cache
  back to a hot task, so the cache-hot window does not apply to its staged
  wakes either (Linux migrates a hot task once balancing on its behalf keeps
  failing). Neither test depends on the victim taking interrupts. The floor counts tasks, not
  inbox nodes: a node can outlive its wake (its task ran under a direct
  handoff and sleeps again, or is running that way now), so the thief judges
  the woken sleepers in its window first and applies the floor to the ones
  that are still runnable, before taking from either holding place. Nodes
  outside the window are counted at face value. One pull judges at most 32
  staged entries per holding place. The wake inbox is a queue and is scanned
  oldest first; the parked-wake list is a stack and is scanned newest first.
  The window moves: a pull that judges a full window and takes nothing starts
  the next pull on that victim one window further on and wraps at the end, so
  entries no thief may take (pinned to the victim, cache-hot, throttled,
  directly claimed, stale) do not hide the entries behind them. The inbox is
  indexed and every entry is reachable this way. Reaching a window on the
  parked-wake list means walking to it under the gate, so its start is
  limited to 96 nodes down: the newest 128 nodes are reachable by successive
  pulls, older ones only as newer ones leave. For woken sleepers the thief pins those nodes
  under the inbox gate, releases it, and only then judges and takes a slot
  under the victim's parked-set lock, so the gate is never held over an
  eligibility check or a steal-strategy callback. A pulled task moves as a whole slot, exactly like a ready-queue
  steal: saved domain state, address-space owner, FP/SIMD image and budget
  account travel with it and are restored by the thief's ordinary dispatch.
- **A busy CPU advertises wakes it is not serving.** Each CPU's executor
  counts the scheduling points it passes — a dispatch round starting, a polled
  task returning to it, a direct task-to-task handoff — in a counter only that
  CPU writes, and stamps the time of the latest one beside it. When a CPU's timer tick
  finds wakes staged there and its executor has passed no scheduling point
  since the previous such tick, it sends one reschedule kick to a halted CPU
  (Linux `sched_balance_trigger` → `nohz_balancer_kick` → `kick_ilb`). The
  kick names no task; the woken CPU's steal pass applies the rules above. It
  is aimed and rationed, as `find_new_ilb` and `NOHZ_BALANCE_KICK` do for
  Linux:
  - the target must be in the union of the hard affinity masks of the staged,
    runnable tasks (up to 32 per holding place are read, under `try_lock`);
    if no other CPU is, no kick is sent, so wakes pinned to the stalled CPU
    and nodes whose task went back to sleep wake nobody;
  - the target must be online, halted, and `Active` or `Idle` — a logically
    offlined CPU also publishes itself halted and stays online, but runs no
    steal pass;
  - a target whose `NEED_RESCHED` is still set has not consumed the last
    kick or wake and is skipped;
  - among those, the nearest higher-numbered CPU is chosen, wrapping;
  - within one stall, stalled ticks 1, 2, 4, 8, … send while the number of
    staged entries is unchanged, and a change starts over.

  A kicked CPU consumes `NEED_RESCHED` at its next halt commit, so one kick
  buys two steal passes. With tickless idle a halted CPU takes no periodic
  tick, so a kick is what starts its steal pass. A CPU with interrupts masked
  takes no tick and sends no kick, so the tick-side kick is only a second
  line: wakers and enqueuers act first (next item), and nothing relies on the
  stalled CPU's own tick or on any periodic backstop.
- **A wake or enqueue never waits behind a CPU that is not rescheduling**
  (Linux `try_to_wake_up` → `select_task_rq` → `select_idle_sibling`, and
  `nohz_balancer_kick` → `kick_ilb`). The waker classifies the wakee's
  previous CPU (`home`):
  - halted: the task stays and `home` gets one reschedule IPI; under tickless
    idle that IPI, not a tick, starts it;
  - awake, running no task and rescheduling: the task stays and `home` runs it
    at its next round (no IPI); only a backlog of two or more fresh wakes
    since that round asks for an idle sibling;
  - running another task (Linux: `prev` busy): the task moves to an idle
    sibling if there is one;
  - not rescheduling (awake, no scheduling point for 1 ms, perhaps with
    interrupts masked): the task moves to an idle sibling; if the wake-time
    move cannot take it (contended queue, or a slot it does not move:
    non-default class or priority, a budget, a donation), the waker IPIs that
    idle CPU and its steal pass pulls the wake under the rules above.

  While tasks are placed by energy (§3.2) the wake of a fair task looks for the
  CPU that costs the least, and none of the rules here apply to it.

  On CPUs of unequal capacity the core first looks at the size of the wakee
  (`wake_by_capacity`; Linux `asym_fits_cpu`, `select_idle_capacity`). An idle
  `home` keeps it only if it is big enough. Otherwise, and when `home` is busy,
  the wakee goes to the first idle CPU of the asymmetric domain that is big
  enough; if none is, to one on an idle core, then to a thread that is big
  enough beside a busy one, then to any, and among equals to the one with the
  most capacity. When no other CPU is better, the rules here go on. The
  built-in policies are not asked, because `select_task_rq` does not say how big
  the task is. Any other policy is asked as on equal CPUs, and finds the sizes in
  `SchedTopology::cpu_capacity`. With SMT a CPU keeps or gets the wakee at once
  only on an idle core. A synchronous wake brings the wakee to the
  waker's CPU, or keeps it there, only if that CPU is big enough for it.
  `home` is told of a parked wakee before this (`parked_wake_push`), so a halted
  `home` may run it once although it is too small; if the task stays busy there,
  the misfit balance below moves it.

  A wake whose `home` is the waker's own CPU, and a self-wake, keep `home`.
  An idle sibling is a halted, online, `Active`/`Idle` CPU inside the task's
  hard affinity: the policy's `select_task_rq` chooses it, and when the
  policy names none for a busy or stalled `home` the core uses
  `select_idle_sibling`: the waker's CPU if idle and cache-local
  (`wake_affine_idle`); then inside `home`'s last-level cache a **fully idle
  core before an idle SMT thread** — while the LLC's `has_idle_cores` is set,
  the first CPU after `home` whose whole core is idle (`select_idle_core`),
  else the first idle thread that scan passed, clearing the flag; while it is
  clear, an idle thread of `home`'s own core (`select_idle_smt`), then the
  first idle CPU (`select_idle_cpu`), both looking at the cores that share
  `home`'s L2 first (`SD_CLUSTER`); then the NUMA node and then any CPU,
  where Linux's fast path does not look, again a fully idle core first.
  Without SMT this is the nearest idle CPU, as before. The search takes no
  lock and writes only the LLC's flag. It does not read core priorities:
  Linux's `select_idle_sibling` does not either, and the ranking acts through
  asym packing below. The scan for an idle CPU is bounded as Linux's
  `SIS_UTIL` bounds it (`nr_idle_scan`, `update_idle_cpu_scan`): it looks at
  no more than `max(llc_weight, 32) × (1 − (1.17 u)²)` CPUs of the LLC, `u`
  being the mean utilisation of its CPUs, so an LLC of a few CPUs is scanned
  whole until it is nearly full, and from 85% the LLC is searched neither for
  an idle CPU nor for an idle core. One CPU of the LLC refreshes the bound
  once per balance interval (one millisecond per CPU of the LLC), from its
  tick or on its way to idle. `u` is not from `pelt`: it is the busy share of the
  CPUs' `cputime` since the last refresh, without steal time, and a smaller CPU
  counts for its capacity. An LLC not yet
  measured has no bound, and neither do the searches outside the LLC.
  A cross-CPU enqueue onto a CPU that is not rescheduling stages the slot in
  that CPU's wake inbox as before and IPIs one halted, schedulable, allowed CPU
  to pull it instead of IPI-ing the stalled target. Each wake or enqueue sends
  at most one reschedule IPI, and a wake one more to the target if that went
  idle while the other CPU was being asked.
- **Steal policies see staged wakes.** The hints the core hands a
  `StealStrategy` (`StealContext`) count them: a CPU with wakes staged is not
  reported idle whatever its executor state, is reported as possibly having a
  runnable peer, and its queued load is its ready queue plus its staged
  entries. `LlcAwareSteal` and `Pick2Steal` skip idle, peer-less and
  empty-queued donors, and a CPU stuck in executor maintenance reports `Idle`
  with an empty ready queue, so without this they would not visit it. The
  hints stay advisory; the pull applies every rule above.
- **A changed affinity moves a task only when it has to.** `preferred` is the
  spawner's wish for the first placement; it is never filled in when nobody
  asked, and later changes do not read it. When a new mask
  (`sched_setaffinity`, a cpuset change) still contains the task's CPU, the
  task stays; otherwise it goes to the next allowed active CPU after the one
  this CPU handed out last (Linux `__set_cpus_allowed_ptr_locked`,
  `cpumask_any_and_distribute`), so a group moved into a cpuset is spread over
  its CPUs.
- **Kernel tasks and isolated CPUs.** A kernel task spawned with
  `CpuSet::ALL`, a worker of an unbound workqueue among them, keeps off the
  CPUs of `isolated` cpuset partitions (Linux
  `housekeeping_cpumask(HK_TYPE_DOMAIN)`) as long as another one is online.
  It starts on the others, and `isolation::set_isolated_cpus` moves the
  existing ones when the set changes (`kthreads_update_housekeeping`,
  `workqueue_unbound_housekeeping_update`), which also replaces a mask given to
  one with `sched_setaffinity`. A kernel task spawned with a narrower mask is
  bound (`kthread_bind`): it stays on its CPUs, isolated or not. Bound tasks,
  and the workers and rescuers of every workqueue (`kthread_bind_mask`), are
  not user space's to move: `task_affinity_is_bound` has
  `sched_setaffinity(2)` and a cgroup move refuse them with `EINVAL` before any
  permission check (`PF_NO_SETAFFINITY`). The kernel itself can still move one,
  as an interrupt thread follows its interrupt.
- **Kernel tasks run on any CPU.** A Linux kthread runs anywhere unless
  something binds it, and so does a kernel task here: `spawn`, `spawn_stackful`,
  `spawn_stackful_with_options`, `spawn_budgeted`, `TaskSpec::unthrottled`,
  `TaskSpec::budgeted` and `TaskSpec::default` allow every CPU and prefer none.
  Placement at spawn is that of a fork (below), except in a hard interrupt,
  where the task starts on the interrupted CPU, as unbound work queued there
  does (`wq_select_unbound_cpu`); so a spawner may hold locks and may have
  interrupts masked. A CPU that goes offline hands its unbound tasks
  on; one that is bound there keeps the CPU online.

  **During the initcalls they stay on the boot CPU.** That CPU serves its queue
  only after the last initcall, so what an initcall spawns this way finds what
  later ones set up: firmware of the root filesystem, hooks, bridges between
  drivers. Every boot path ends this with
  `release_boot_tasks` (`frame/`, before its executor or its tests run), also
  where an initcall failed. The held tasks get the CPUs of any other default
  task, through the path that `sched_setaffinity` uses, and those that are
  queued are placed like new ones, which wakes idle CPUs. A task that another
  CPU spawns meanwhile is either found or free from its start: both sides look
  under the lock of the affinity registry. A task is not held if its spawner
  names CPUs or uses `TaskSpec::kernel_any`, if `kthreads=boot` binds it for
  good, or once something set its affinity. The pollers and interrupt tasks of
  a module name their CPU, but a module that is loaded during boot counts on
  firmware all the same: they are spawned with `run_after_initcalls`, which
  leaves the spawn itself to a held task.

  These hold for every such task:
  - Everything it shares with another task or with an interrupt handler is
    behind a lock or an atomic, and nothing depends on two tasks taking turns:
    no unlocked state that is only consistent between two `.await`s, no order
    of two tasks that comes from their order in one queue.
  - A waker is stored before the condition is looked at again. The wake can
    come from another CPU between the two.
  - Two spinlocks are always taken in the same order.
  - It keeps nothing of one CPU (`current_cpu()`, per-CPU state, registers)
    across an `.await`.
  - One side that clears a flag and then looks for work, and another that adds
    work and then looks at the flag, use `SeqCst` on both sides. A release
    store and a later acquire load may change places, on x86_64 too.
  - Its spawner needs nothing done before the task starts: after the initcalls
    it can start before the spawning function returns.
  - It may run while the devices sleep. A suspend runs on CPU 0 without a turn
    for its other tasks, but not for those elsewhere, so a task that uses a
    device stops for the suspend itself (Linux: a freezable kthread or a PM
    notifier). No poll of it takes long: a CPU has 100 ms to come between two
    polls when it is parked.
  - Its deepest poll fits the executor's stack, unless it has one of its own:
    64 KiB on x86_64, 128 KiB on aarch64, the same on every CPU.

  A task for which one of them cannot hold names its CPU, with the reason at the
  call: `TaskSpec::boot_cpu`, `spawn_on_boot_cpu` and `spawn_stackful_on_boot_cpu`
  for the boot CPU, `spawn_irq_thread` (`interrupts/`) for the CPU of an
  interrupt. Linux runs the work of ACPI GPEs on CPU 0 (`acpi_os_execute`),
  because the SMI it can cause corrupts memory elsewhere on some machines. Such
  a task is bound: it stays there whatever is isolated or taken offline.

  The boot argument `kthreads=boot` (`set_kthreads_default`) puts the tasks whose
  spawner names no CPU back on the boot CPU, so that one boot tells whether a
  freeze comes from two of them at once. It does not touch tasks spawned with an
  affinity or with `TaskSpec::kernel_any`, which means any CPU whatever the
  argument says. A kernel-test boot takes `boot` by default, and also runs with
  work stealing off, where every task stays on the CPU that spawned it. A test
  uses `__wait_off_this_cpu_for_test` to show that a task needs no turn on the
  boot CPU; default and work stealing are as after a normal boot meanwhile.
- **Fork placement** (`scheduler/src/fork_balance.rs`) is Linux's slow path of
  `select_task_rq_fair`, for a new process and a new thread alike
  (`wake_up_new_task` passes `WF_FORK` for both) and for unpreferred kernel
  spawns. It goes down the scheduling domains of the CPU that forks
  (`sched_balance_find_dst_cpu`): the nodes within `node_reclaim_distance`
  (30, on AMD Zen 32), the node, the last-level cache, the cores that share an
  L2 (`SD_CLUSTER`), the core. At each level
  it compares the groups one level below (`sched_balance_find_dst_group`): the
  one with the most idle CPUs wins, then the least used one; when none has
  room, the one with the lowest load. It stays in its own group when no other
  is better, and across nodes also while the imbalance is at most two CPUs and
  the node runs no more than `imb_numa_nr` tasks (an eighth of a node with one
  cache, else its number of caches). CPUs without a known cache count as one
  cache per node (`cpu_coregroup_mask`), and those that the firmware names no
  node for as one node, at `REMOTE_DISTANCE` from the others; a node on which NUMA balancing found most
  of the task's memory is taken, or kept, while there is room. In a group
  (`sched_balance_find_dst_group_cpu`) it takes a CPU that only has
  `SCHED_IDLE` tasks, else the idle CPU with the lowest exit latency, else the
  one with the lowest load.
  A CPU counts its running task, its dispatchable queued tasks and the staged
  ones; a throttled task does not count, and a direct handoff's target, which
  keeps its place in the queue, counts once. The load and utilisation are the
  CPU's PELT averages. A contended queue is conservatively busy. No global lock
  is taken and nothing is allocated. Linux breaks a tie between idle CPUs at
  random; here the caller's rotation does (per parent for user forks), which
  keeps a burst of siblings spread when earlier children park during setup.
  Core priorities are not read (`update_pick_idlest`: `group_asym_packing` is
  "not used in the slow wakeup path"). On CPUs of unequal capacity a group
  counts for the sum of what its CPUs have left, and one with no CPU that is big
  enough for the task (`group_misfit_task`) comes after one that is merely busy.
  That is for an exec: a fork has used nothing yet and fits everywhere, so the
  number of idle CPUs decides, as in Linux. A CPU of an isolated partition has no
  domain: what is forked there starts there. Kernel tasks spawned there start
  from the rotation's CPU instead, as Linux forks them from `kthreadd`.
  The result is only an `Affinity.preferred` hint; admission, hard affinity,
  CPU lifecycle, and dispatch-time security-state restoration remain
  authoritative.
- **Caches of different size** (not in Linux, whose slow path takes every
  last-level cache as equal). A new thread whose process has more memory
  resident than the smaller of two caches of a node holds prefers the larger
  one. The preference counts as `sched/llc_size_bias_pct` percent (25; 0 is
  off) of the smaller group's CPUs, at least one, on top of the larger one's
  idle CPUs. It applies only while the larger group has a wholly idle core, so
  no task waits or shares a core for it. The core ranking comes first: while
  asym packing is on and the group with the smaller cache has a more preferred
  core, there is no preference. On AMD parts with extra L3 on one die the
  firmware ranks that die first in the `amd_x3d_mode` "cache" and the other one
  in "frequency", so the mode decides. Nor is there a preference where the group
  with the smaller cache has a CPU of more capacity. The resident memory is an
  upper bound for what a process works with, which is why the weight is small. It
  is the only signal; no performance counter and no cache monitoring is read. New
  processes (fork, and vfork and posix_spawn, which share the memory only until
  the child executes a program), execs, wakes and stealing do not look at sizes.
  On a machine with equal caches the search makes the same choices as without.
  Threads that already run are moved by cache-aware scheduling, below.
- **Exec placement** is the same search with `WF_EXEC` (`sched_exec`, Linux
  `kernel/sched/core.c`). `execve` calls it where `bprm_execve` does: after
  the checks that depend on the old program, before the image is loaded. The
  task's own load does not count against its CPU. When another CPU is better
  the running task is requeued there and goes on from the same point; Linux
  uses the CPU stopper for that. The task leaves the request in its wake cell
  and gives up the CPU; the executor serves it once, if the CPU takes part in
  scheduling and the affinity still allows it (`is_cpu_allowed`). The task's
  state moves as it does when an idle CPU steals a task that stopped inside a
  system call. Realtime tasks stay, and so does everything while user tasks are
  kept on one CPU (`enable_user_task_smp`).
- **Queued work goes to a fully idle core first.** The idle CPU an enqueuer
  or a stalled CPU's tick kicks to pull queued work (`kick_idle_puller`,
  `kick_idle_balance_from_tick`), and the peer `ClassScheduler`'s tick pass
  sheds to, is one whose SMT siblings are idle too when there is one, and the
  idle thread of a busy core only otherwise (Linux `should_we_balance`). Here
  idle means halted with no wake staged (`cpu_available_idle`): a halted CPU
  with a task staged in its wake inbox does not count as an idle core. Under
  asym packing it is the most preferred idle core of the node. Without SMT
  and without a ranking the choice is unchanged (the nearest halted CPU
  above the victim). On CPUs of unequal capacity one that is not smaller than
  the victim comes first, and a smaller one is asked when no such CPU is idle:
  queued work never waits for a big CPU while another one idles. Linux v7.4 lets
  it wait until the big CPU is overloaded by the averages
  (`update_sd_pick_busiest`, `sgc->min_capacity`). A thief leaves
  a deadline task that gets more done on the victim, but only if the victim gets
  to it soon (`deadline::kept_by`): not when the victim runs one with an earlier
  deadline (`find_later_rq` takes a smaller CPU that is free then) or does not
  reschedule, as in a long system call.
- **A task running alone is moved when a better core is idle** (active
  balance; Linux `need_active_balance` → `active_load_balance_cpu_stop`). A
  running task is in no queue, so no idle CPU can pull it. Its own CPU's tick
  decides, once per balance interval (one millisecond per CPU of the LLC
  while it sees an imbalance, twice that while it does not: Linux's
  `sd->min_interval` and `max_interval` for an idle CPU at the multi-core
  level), when the CPU has no other runnable or staged work, work stealing
  is on and the task is not realtime:
  - *Asym packing* (`group_asym_packing`, `asym_active_balance`): the task's
    core has exactly one busy CPU, and an allowed CPU on a fully idle core of
    the node outranks the core's most preferred CPU. The most preferred such
    CPU is the destination. The move is immediate.
  - *Cache balance* (`group_llc_balance`): the task's process prefers another
    last-level cache, and an allowed CPU there is idle. See *Cache-aware
    scheduling* below. The move is immediate.
  - *SMT balance* (`group_smt_balance`): another CPU of the task's core is
    running a task, and an allowed CPU in the LLC sits on a fully idle core.
    Under asym packing the destination is the most preferred such core and
    the move is immediate; otherwise it is the nearest one and the move
    happens on the fourth consecutive pass that finds the same imbalance
    (`imbalanced_active_balance`: `nr_balance_failed > cache_nice_tries + 2`).

  On CPUs of unequal capacity the tick also looks after a *misfit*
  (`scheduler/src/cpu_capacity/misfit.rs`; Linux `update_misfit_status`,
  `group_misfit_task`), whether or not other tasks are queued beside it: a task
  that no longer fits its CPU and may use a bigger one. The idle CPUs balance for
  it in the order of `_nohz_idle_balance`: the first CPU on an idle core of the
  machine, or without one the first idle CPU (`find_new_ilb`),
  looks after all of them, from the one after itself on, and itself last. Each
  goes up its domains (threads, cache, node, nodes) until in one of them another
  CPU of its group is the one to balance (`should_we_balance`). In a domain
  whose CPUs differ it takes the misfit with the most load from the group with
  the biggest one, if its own core is idle (`dst_core_idle`) and its own group has
  spare capacity, it has more than about
  5% more left than any CPU of that group, and no group is overloaded. In a
  domain of equal CPUs it takes a task that is alone on a CPU which has lost more
  than a seventh of its capacity (`sched_reduced_capacity`), if it has as much
  more left. The first CPU whose pass ends at this task is the destination, at
  once (`migrate_misfit`). It is not always the biggest one, and in a domain of
  equal CPUs it may be the other thread of a busy core. A CPU that runs out of
  work and finds none queued
  makes the same pass for itself (`sched_balance_newidle`), without
  `should_we_balance`, and leaves its number with the CPU that has the task,
  whose next tick answers.

  Otherwise nothing moves when every core is busy: siblings stay paired, and a
  task is never moved to a lower ranked core except to leave a shared one. The tick
  records the destination in its CPU's own state (`rq->active_balance`,
  `rq->push_cpu`) and requests a reschedule; the executor carries the move
  out where it owns the slot again, at poll return (or, for a task a direct
  handoff ran, at the top of its next round), through the ordinary
  `enqueue_on(.., Migrated)` path, after re-checking that the destination is
  still an idle CPU on an idle core (for a misfit, an idle CPU whose core takes
  the task's cookie; for *Cache balance* likewise, and of the cache that the
  process prefers), that the task's current affinity and the
  steal strategy's `allow_steal` admit it, and that the slot is dispatchable.
  The cache-hot window does not apply (`LBF_ACTIVE_LB`). A task that slept,
  exited or was pulled in between is not moved. The state is written only by
  its own CPU; a move sends at most the one wake IPI of the enqueue. Linux
  reaches the best ranked idle core through successive pulls by whichever
  idle CPU balances next; here the source names it directly, so the resting
  place is the same and the task moves once.
- **Cache-aware scheduling** (`scheduler/src/cache_aware.rs`, Linux
  `CONFIG_SCHED_CACHE`) gathers the threads of one process on one last-level
  cache while that has room. It acts on machines with more than one such cache;
  others pay one load per tick, per switch between two tasks and per idle search.
  - *Process data* (`narf_memory::sched_cache::SchedCacheGroup`, Linux
    `sched_cache_grp`) is made when the second thread starts. The address space
    and every thread hold a reference: a thread gets its own when it is spawned
    (`sched_cache_fork`), changes it with its address space
    (`sched_cache_exec_mmap`) and gives it up when it exits
    (`sched_cache_exit_mm`). It is in the task's `TaskCputime`, and is read on the
    CPU that runs the task with interrupts masked, or under the lock of the queue
    where the task waits.
  - *Run time* (`account_mm_sched`): whenever a task leaves a CPU, and in the
    tick, the CPU time that it used since the last time is added to what its
    process ran on that CPU and to what the CPU ran of all processes. Realtime,
    deadline and kernel tasks do not count. Both are series that halve with every
    epoch (`epoch_period`, 10 ms, in jiffies). A CPU's epochs begin when it next
    accounts something, for as many periods as have passed. Only the CPU itself
    writes either; there is no lock.
  - *Preferred cache* (`task_tick_cache`, `task_cache_work`): the first tick of a
    process in each epoch sums up its share of each CPU per cache. The cache with
    the largest sum becomes the preferred one if that is more than twice the
    present one's. A CPU where nothing is left of the process is not looked at
    again until the process runs there. If NUMA balancing wants the running
    thread on a node, only that node, the present one and that of the preferred
    cache are looked at (`get_scan_cpumasks`). A process that no tick has looked
    at for `epoch_affinity_timeout` (5) epochs has no preference.
  - No cache is preferred by a process with one thread, or by one whose running
    threads, averaged, times the threads per core, reach 80% of the cache's
    CPUs times `aggr_tolerance` (`invalid_llc_nr`), or by one that uses more
    pages than the cache holds times `1 + (aggr_tolerance - 1) * 256`
    (`exceed_llc_capacity`). With an `aggr_tolerance` of 0 none ever is, and with
    100 neither limit counts. Both are checked whenever run time is accounted, by
    the scan, and before a task goes to a cache. CPUs that balancing does not use
    take their part out of a cache (`get_effective_llc_bytes`). The pages in use
    come from the process layer (`cache_aware::note_footprint`), which knows them
    where NUMA balancing samples the memory. As in Linux there is no such limit
    elsewhere.
  - A move towards or away from the preferred cache follows `can_migrate_llc`:
    a cache has room below `overaggr_pct` (50; half as much again without SMT)
    percent utilisation, and may be `imb_pct` (20) percent busier than the
    other. The utilisation and the capacity of a cache are sums that are
    refreshed together with its scan bound, once per millisecond and CPU of the
    cache, by its own CPUs or, when they all sleep, by who compares it. No
    balancing decision adds them up under a lock of the victim. The capacity is
    what the CPUs have left (`capacity_of`). Asym packing comes first.
  - *Pull for the cache* (`group_llc_balance`, `migrate_llc_task`): an idle CPU
    first looks for one waiting thread that prefers its cache, on the CPU where
    the most of them wait of the cache where the most of them wait. A CPU that
    runs such a thread leaves a hint for the cache (a mask per cache, written when
    a thread is accounted away from its cache); who balances counts the threads in
    the queues of the hinted CPUs, at most 32 in each, and takes back a hint that
    no longer holds. Linux keeps the counts as tasks come and go (`llc_counts`).
    This comes before the steal strategy orders its victims; only the strategy's
    `allow_steal` has a say.
  - *Refusal* (`migrate_degrades_llc`): otherwise an idle CPU of another cache
    leaves a waiting thread that `can_migrate_llc` keeps where it is, for as long
    as that says so. It wakes an idle CPU of the thread's cache for it. A thread
    with a core scheduling cookie is not kept, nor is one on a CPU that does not
    reschedule.
  - *Nobody waits for a CPU that will not come.* A thread is kept only while
    another CPU of its cache is in its affinity, on a core that takes it, not too
    small for it, and either idle or busy for less of its time than `overaggr_pct`
    allows, so that it soon looks for work itself. And of the balance passes
    (one millisecond per CPU of the domain apart) that refused the thread on one
    CPU, two may fail to get it another one (`cache_nice_tries + 1`); then any CPU
    may take it. The count starts again when the thread has moved, or was not
    refused for four passes. Linux looks at the averages only and does not count
    such a pass (`LBF_LLC_PINNED`), so threads bound to a few CPUs of a cache that
    is otherwise idle share those for ever.
  - *Push* (`need_active_balance`): a thread that runs alone goes to an idle CPU of
    its preferred cache, on an idle core if there is one (`should_we_balance`),
    and not to one that is ranked lower. After two pushes that did not come about
    the other reasons to move it get their turn. A push that is carried out later
    than the preference holds is dropped (`migrate_llc_task_wrong_dst`).
  - On CPUs of unequal capacity a waiting thread that fits its CPU does not go to
    one that is too small for it (`task_misfits_asym_cpu`); for one that fits
    neither, the preference decides. A running one that is too big for its CPU goes
    to a bigger one first (*Misfit*, `llc_balance`). For its cache a thread that
    runs alone goes only to a noticeably bigger CPU, unless its core has another
    busy thread or the two CPUs are the same and L2 clusters are known
    (`sched_balance_find_src_rq`). So a thread that is too big for every CPU does
    not go to and fro between its cache and the balancing of misfits.
  - NUMA balancing comes first (`get_pref_llc`): a thread whose memory was found
    on another node than that of the preferred cache has no preferred cache. The
    process layer tells the scheduler that node with
    `TaskCputime::set_numa_preferred` (`p->numa_preferred_nid`) when a pass of
    faults ends, when a thread starts and when one takes over its process.
  - On a node whose caches differ in size, a process with more memory resident
    than its cache holds prefers the largest cache that its running threads fit
    in, whose best core is not ranked lower and whose biggest CPU is no smaller.
    The pages in use then have to fit that cache, not the one where a thread runs.
    Not in Linux; `sched/llc_size_bias_pct` of 0 turns it off.
  - The switch and the values are in `sched/llc_balancing/`. Linux shows nothing
    else of this, in neither `sched/debug` nor `/proc/schedstat`, and neither does
    NARF.
- Runtime affinity updates are published in a task-identity registry so
  a currently-polled slot cannot miss them. A parked slot whose queue is
  excluded is moved immediately; a running cooperative continuation is
  moved only after it yields back to the executor. Every poll-return move
  to a different CPU, including an affinity-forced move without a synchronous
  wake hint, uses `TaskEnqueueReason::Migrated`. It applies the existing
  destination virtual-time rebasing and policy notification; a same-CPU return
  remains `Requeued` and retains its accumulated scheduling debt. This prevents
  a runnable affinity-pinned worker from importing an unrelated CPU's virtual
  time and waiting indefinitely behind the destination's local tasks.
- The Linux compatibility projection places `UserPolicy::Normal` and
  `UserPolicy::Batch` in the same native `Default` class. `SCHED_BATCH` remains
  distinct in the ABI/inherited request and retains nice, with distinct
  wake behaviour (above), but cannot become a strict lower-class
  dependency beneath a normal waiter. Native `Batch` class callers
  retain their explicit class. The `sched/classes` default class
  applies only to unspecified kernel spawns; an unspecified user task
  is `SCHED_OTHER` and stays `Default`. Desktop boot configurations select the
  existing `sched_policy=eevdf` backend for fair service across nice levels.
- The infallible spawn API validates that an initial mask contains an online
  CPU. A partly offline mask is retained for future hot-plug; if an internal
  caller supplies a wholly stale/offline mask, creation falls back to the
  caller's online CPU instead of admitting an unrunnable slot. Subsequent
  runtime updates reject an empty effective mask.
- **`smt_share: Require`** is opt-in (latency-sensitive driver pairs
  that benefit from sharing an LLC). `TaskSpec::smt` is carried but not yet
  consulted: SMT placement above is Linux's and treats every task alike.
- Native domain callers that restrict another domain's tasks require
  `Cap<CpuAffinity, Pin>`; the capability-bearing control surface remains
  separate from Linux process compatibility. The Linux-compat
  `sched_setaffinity(2)` bridge authorises self/same-uid processes and calls
  the task-identity/online-mask checked scheduler path.

### 3.3.1 Core scheduling (`core_sched`, Linux `CONFIG_SCHED_CORE`)

```rust
/// sched_smt_active(): some core has more than one thread, and user tasks have
/// a kernel stack of their own.
pub fn core_sched_available() -> bool;
/// 0 for none, else a number no other cookie has had.
pub fn core_sched_cookie(id: TaskId) -> u64;
/// A new cookie for `task`.
pub fn core_sched_create(task: TaskId);
/// The cookie of `from`, or none, for `task`.
pub fn core_sched_share(from: TaskId, task: TaskId);
/// One cookie for the group that `list` puts into `tasks`: a new one, or that of
/// `from`. `false`: `tasks` had no room. An error of `list` changes nothing.
pub fn core_sched_set_group<E>(
    from: Option<TaskId>,
    tasks: &mut Vec<u64>,
    list: impl FnOnce(&mut Vec<u64>) -> Result<bool, E>,
) -> Result<bool, E>;
/// sched_core_fork(): the cookie of `parent`, or none, for its new `child`.
pub fn core_sched_fork(parent: TaskId, child: TaskId);
/// The cookie of `thread`, or none, for the task `leader` that it execs as.
pub fn core_sched_exec(thread: TaskId, leader: TaskId);
/// kvm_vcpu_exit_request(), the scheduler's part.
pub fn stackful::guest_entry_must_wait() -> bool;
pub fn stackful::resched_requests_served();
pub fn stackful::settle_wakes_before_guest();
```

A user task may carry a cookie (`UserControl`, mirrored in its wake cell). A
child inherits it, an exec keeps it, and it ends with the last task that has it.
While one thread of a core runs a task, the others run only tasks of the same
cookie, or idle. Tasks without a cookie have cookie 0; kernel tasks are among
them, as Linux's kernel threads are.

- **Off** until the first cookie exists: one relaxed load per dispatch, per return
  to user mode, per direct handoff and per placement question. Turning it on
  brings every CPU through its executor. It goes off at a dispatch at least one
  second after the last cookie is gone, so a loop that makes and drops a cookie
  interrupts the CPUs once a second at most (Linux leaves the last
  `sched_core_put` to a work item).
- **Groups.** A group-wide change lists its tasks, checks and changes them under
  one lock, which a new task's copy of its creator's cookie takes too, after the
  task can be found in all its groups and before it runs (`tasklist_lock` in
  `sched_core_share_pid` and `copy_process`). No clone escapes a change. Others
  can find the new task a little before that step, which Linux makes one: a
  cookie that `PR_SCHED_CORE` gave it by then, or took from it, stands
  (`CookieState::given`).
- **The pick.** Each CPU picks with its own policy, then asks its core
  (`core_sched::start`). A core has one seat per thread: idle, running, forced
  idle, or evicted. The strongest of the caller's task and what the siblings run
  or wait to run decides the cookie (`pick_next_task`, `prio_less`): class,
  realtime priority or deadline, and among fair tasks (`SCHED_IDLE` included)
  the virtual runtime past the CPU's floor, placed as for a dispatch
  (`settle_for_dispatch`). The floors stay as they were while the core has a
  forced idle thread (`cfs_rq_fi_update`), so waiting counts. Of equals, a
  running one keeps the core and a waiting one loses to the caller: two realtime
  tasks of one priority do not evict each other.
- **The caller's cookie wins:** siblings running another one are evicted. They
  are marked (`must_leave`) and interrupted, and the caller goes on at once, as
  in Linux. **Another cookie wins:** the caller runs its best queued task of that
  cookie (`sched_core_find`), else it is forced idle and halts.
- **A forced idle CPU** looks again when a sibling's seat changes in its favour,
  when it is given a task, and at a deadline of its own: when its task's virtual
  runtime is the lower one, not before the running task had half a slice
  (`MIN_NR_TASKS_DURING_FORCEIDLE`), and every 100 ms. It needs no tick of the
  sibling, so a sibling without a tick starves nobody.
- **Balancing** (`sched_core_cookie_match`): a CPU steals, and an idle CPU is
  woken for, only a task that its core lets it run: by the enqueuer or waker
  (`kick_idle_puller`) and by the tick (`idle_pull_mask`) alike. On CPUs of unequal
  capacity a wakee goes only to an idle CPU that it fits by its cookie too
  (`select_idle_by_capacity`). A packed task is pushed to an idle core, which
  takes any cookie, and a misfit to an idle CPU whose core takes its own. A
  deadline task goes by capacity and deadline alone, as in Linux, for it takes the core from every other class. Fork and exec placement
  skips groups and CPUs that the task does not fit (`sched_group_cookie_match`,
  `fork_balance::Request::fits`). A kernel task is placed without a cookie,
  whoever spawns it, as Linux forks it from `kthreadd`. A forced idle CPU is not an
  idle one to placement, its only task may be stolen, and it asks an idle CPU
  that fits to come for it.
- **Forced idle time** is charged to the tasks that ran meanwhile
  (`__sched_core_account_forceidle`), read through `cgroup_forced_idle_for`.

- **Guests.** `KVM_RUN` asks `stackful::guest_entry_must_wait` with interrupts
  masked right before each entry and keeps them masked into the guest, whose turn
  the next interrupt ends. An evicted task's guest is so not entered, and one that
  runs leaves (`virt/`). A reschedule request, a wake that this CPU has not taken
  in and a timer softirq that has not run keep the guest out as well, for their
  interrupt is over. The task then goes through the executor, and takes in what
  has come since (`settle_wakes_before_guest`) before it asks again.

SMT siblings are known on x86_64, so elsewhere no core has two threads and the
prctl answers `ENODEV`. The checks are the same on aarch64: every exception from
EL0 returns through `finish_user_return`, IRQ and synchronous alike, and the first
entry of a task and the entry after an exec call
`settle_core_before_user_entry`. A CPU that starts later joins its core with
`topology::register_current_cpu`.

### 3.4 Resource accounting (CPU share)

```rust
pub struct ResourceBudget {
    pub share_ppm: u32,                  // parts-per-million of a CPU
    pub burst_cycles: u64,               // contiguous-poll burst allowance
    pub deadline_cycles: Option<u64>,    // absolute monotonic-cycle deadline
    pub policy: OverrunPolicy,
    pub period: Option<PeriodBudget>,
}
pub struct PeriodBudget {
    pub runtime_cycles: u64,
    pub period_cycles: u64,
    pub max_borrow_cycles: u64,
    pub exhaustion: ExhaustionPolicy,     // Strict | IdleBorrow
}
pub struct BudgetView {
    pub eligibility: BudgetEligibility,   // Eligible | Borrowable | Throttled
    pub remaining_cycles: u64,
    pub replenish_at_cycles: Option<u64>,
    pub borrowed_cycles: u64,
    pub debt_cycles: u64,
}
pub type CpuBudgetCap = Cap<CpuBudget, Spend>;
pub fn spawn_realtime<F>(f: F, spec: TaskSpec, authority: &CpuBudgetCap)
    -> Result<TaskId, AdmissionError>;
pub fn spawn_realtime_with_options<F>(f: F, spec: TaskSpec,
    authority: &CpuBudgetCap, options: StackfulOptions)
    -> Result<TaskId, AdmissionError>;
pub fn realtime_bandwidth(cpu: CpuId) -> RealtimeBandwidth;
```

- `burst_cycles` and `OverrunPolicy` govern an individual dispatch that runs
  too long (`Throttle`, `Demote`, `Kill`, or `Ignore`). `PeriodBudget` governs
  aggregate runtime across dispatches and is authoritative when present.
- The executor initialises a period on first dispatch, deducts actual elapsed
  cycles after every poll/switch-back, and advances an expired replenishment
  boundary without looping once per missed period. Unused runtime does not
  accumulate.
- `Strict` makes an exhausted task ineligible until replenishment, even if the
  CPU would otherwise idle. `IdleBorrow` exposes a lower `Borrowable` tier:
  bounded idle capacity may run only when no `Eligible` work exists and is
  retained as debt against later replenishment.
- Cooperative/non-preemptible overshoot is also debt. It is not silently
  forgiven at the next boundary.
- Before a stackful switch-in, the core publishes soft and hard budget
  ends and arms the clockevent. At the soft end, an idle borrower resumes the
  same continuation when no competitor exists, avoiding a switch to idle and
  back. A competitor wake makes it preemptible at the next tick; the hard end
  or period boundary always switches.
- Policy receives `BudgetView` by value. It can rank eligible tasks but cannot
  replenish runtime, modify debt, or make `Throttled` work runnable. Core-side
  validation enforces `Eligible` before `Borrowable` regardless of policy.
- Budget caps are **revocable** like any cap; revocation causes the executor
  to reap the task at the next cap check.
- Realtime admission reserves the ceiling-rounded `runtime/period` utilization
  atomically against the selected CPU, the online system, and the
  `CpuBudget` capability-object domain. A conservative hash collision may
  reject admission but can never permit overcommit. Five percent of each CPU
  remains outside RT reservations for IRQ and kernel progress.
- Admitted RT tasks are pinned to their admission CPU; affinity mutation
  returns `RealtimePinned`. Generic `spawn_with_spec` and `spawn_user` demote a
  bare `Realtime` label to `Default`, so policy metadata cannot mint service.
- Driver domains typically carry a `share_ppm` large enough that they
  never hit the cap; the mechanism is there to *limit* misbehaving
  tasks, not to micro-manage well-behaved ones.
- `share_ppm` is descriptive unless a consistent `PeriodBudget` is attached;
  `runtime_cycles/period_cycles` is the enforcement source of truth.
- Stackless futures remain bounded only at cooperative poll returns. Stackful
  kernel tasks and own-stack user tasks are tick-preemptive on both
  architectures. NMI/FIQ entry accounting remains incomplete.

### 3.4.0 Polling idle, reschedule kicks and `/proc/schedstat`

A CPU committing to idle in its executor publishes a per-CPU idle word before
`CPU_HALTED` and its Dekker fence: `IDLE_EXEC` always, and `IDLE_POLLING` when
the prepared idle plan polls (power §3.1). Every remote kick of a halted CPU
(`notify_wake_cpu`, `notify_pulled_wake`, `resched_remote`,
`resched_remote_force`) first tries Linux
`set_nr_if_polling`: if `IDLE_POLLING` is set it stores `IDLE_KICKED` into the
monitored word and sends no IPI. A wake to a CPU halted in its executor whose
`WAKE_PENDING` is already set sends no second IPI (the setter that took the
false→true edge kicked it, as `llist_add` on an empty `call_single_queue`
does); a CPU halted in a `block_on` bridge or a lifecycle park, which does not
consume `WAKE_PENDING`, is still kicked for every wake. The CPU drops the word
(consuming a kick) after it leaves idle and before its next executor round.

Wake placement keeps Linux `wake_affine_idle`: when the wakee's previous CPU is
busy and the waking CPU is idle (its executor runs no task, nothing else is
runnable or staged there), shares a last-level cache with it, and is allowed,
the wakee is enqueued on the waking CPU — locally, with no IPI.

```rust
pub struct ReschedKickStats { pub ipi_sent: u64, pub skip_pending: u64,
                              pub skip_polling: u64, pub skip_in_flight: u64 }
pub fn resched_kick_stats(cpu: usize) -> ReschedKickStats; // this CPU as sender
pub fn cpu_idle_polling(cpu: usize) -> bool;               // diagnostic snapshot

// narf_scheduler::schedstat — Linux /proc/schedstat version 17
pub const SCHEDSTAT_VERSION: u32 = 17;
pub struct CpuSchedstat {
    pub yld_count: u64, pub sched_count: u64, pub sched_goidle: u64,
    pub ttwu_count: u64, pub ttwu_local: u64, pub rq_cpu_time_ns: u64,
    pub run_delay_ns: u64, pub pcount: u64,
    pub ttwu_move_affine: u64, pub ttwu_move_balance: u64,
    pub ttwu_move_balance_far: u64, pub ttwu_remote_llc: u64, pub ttwu_remote_far: u64,
}
pub fn cpu_schedstat(cpu: usize) -> CpuSchedstat;
pub struct SchedDomain { pub name: &'static str, pub span: u64 }
pub fn sched_domains(cpu: usize) -> ([SchedDomain; 2], usize); // MC, then PKG if wider
impl TaskCputime { pub fn run_delay_ns(&self) -> u64; }      // /proc/<pid>/schedstat
```

`ttwu_count`/`ttwu_local` are counted on the waking CPU, as Linux's
`ttwu_stat` counts on `this_rq()`; a task re-arming its own waker is not a
wakeup. `run_delay` and `pcount` are charged at dispatch, from the wake or, for
a task that was still runnable when it last stopped running, from that stop
(Linux `sched_info_depart`): a wake that finds the task running starts no wait.
A wake writes the start of the wait before it marks the task runnable, so that
a dispatch on another CPU cannot overtake it.
The load-balancer columns of the domain lines are zero: NARF has no periodic
balancer with Linux's per-idle-type accounting.

### 3.4.1 CPU-time accounting (`cputime`)

The pinned x86 dispatch identity also carries a generation-stamped L3 cache
class. On an identity change, an enabled allocation policy resolves the
generation and programs PQR_ASSOC when the class changes. This covers nested
dispatch, migration, and direct handoff. With allocation inactive, switches
perform a gate check with no PID lookup or MSR access. Real CPU resets and
sleep invalidate active register ownership before resumed work uses it.

The same identity carries the task's Speculative Store Bypass Disable request
(`TaskCputime::set_ssbd`, Linux `TIF_SSBD`). Whenever `transition` installs a
context word that names a task different from the previous word's, it calls
`narf_arch::x86_64::spec_ctrl::switch_task_ssbd(cpu, task.ssbd)`: the hook
sits beside the store of the task's CPU, inside the transition's
interrupt-masked write section. Every way a task comes to run passes it:
executor dispatch, stackful switch-in, direct handoff and its return, and the
restore after a nested poll. Words that name no task (the executor between
polls, idle, softirq) do not call it, so the CPU keeps the last task's
setting until another task is installed; the CPU's SSBD register
(`SPEC_CTRL`, or the AMD `LS_CFG` / `VIRT_SPEC_CTRL` form the system has) is
written only when the incoming task's setting differs from that. A task changing its own request
calls `cputime::refresh_ssbd()`; a change made to another task applies at
that task's next switch-in.

Linux `kernel/sched/cputime.c` with `VIRT_CPU_ACCOUNTING_GEN` (time measured at
every transition) and `IRQ_TIME_ACCOUNTING` (interrupt time removed from the
interrupted context). Source of `/proc/stat`'s CPU lines and `ctxt`, and of
every task's utime/stime (`/proc/<pid>/stat`, getrusage, times, wait4 rusage,
`CLOCK_*_CPUTIME_ID`, CPU itimers, RLIMIT_CPU, perf task-clock).

```rust
pub struct TaskCputime;                     // utime/stime of one task
impl TaskCputime {
    pub const fn new() -> Self;
    pub fn sample(&self) -> TaskTimes;      // includes the open span
    pub fn set_nice(&self, nice: i8);       // nice > 0 ⇒ `nice` column
    #[cfg(target_arch = "x86_64")]
    pub fn set_ssbd(&self, on: bool);       // Linux TIF_SSBD
    #[cfg(target_arch = "x86_64")]
    pub fn ssbd(&self) -> bool;
    pub fn switches(&self) -> (u64, u64);   // nvcsw, nivcsw
    pub fn count_faults(&self, major: bool, count: u64); // called by the task layer
    pub fn faults(&self) -> (u64, u64);     // min_flt, maj_flt
    pub fn load(&self) -> pelt::Load;       // se.avg, as of now if it runs
    pub fn set_fair(&self, fair: bool);     // a real-time task's load stays as it is
    pub fn set_weight(&self, weight: u32);  // load_weight of a fair task
    pub fn migrations(&self) -> u64;        // se.nr_migrations
    pub fn exec_start_ns(&self) -> u64;     // last time it came to a CPU
    pub fn vruntime_ns(&self) -> u64;       // as of its last pick
    #[cfg(target_arch = "x86_64")]
    pub fn avx512_elapsed_ns(&self) -> Option<u64>; // /proc/<pid>/arch_status
}
#[cfg(target_arch = "x86_64")]
pub fn cputime::refresh_ssbd();             // apply the running task's TIF_SSBD now
pub struct TaskTimes { pub utime_ns: u64, pub stime_ns: u64 }
pub struct CpuTimes { pub user, nice, system, idle, iowait, irq, softirq, steal: u64 } // ns
pub fn cpu_times(cpu: usize) -> CpuTimes;   // lock-free, includes the open span
pub fn nr_context_switches() -> u64;        // `ctxt`
pub fn cputime::cpu_context_switches(cpu: usize) -> u64;
pub fn user_task_cputime(id: TaskId) -> Option<TcbArc<TaskCputime>>; // from alloc_user_task_id; arena-backed
pub fn cpu_idle_ns(cpu: usize) -> u64;      // idle + iowait
// Trap boundary, called by frame/ with interrupts masked:
pub unsafe fn cputime::user_exit_irqs_off(); // entered the kernel from CPL3/EL0
pub unsafe fn cputime::user_enter_irqs_off(); // about to return to CPL3/EL0
pub fn cputime::user_enter();                // masking variant (first user entry)
pub const cputime::USER_HZ: u64 = 100;
pub const fn cputime::ns_to_clock_t(ns: u64) -> u64;
pub fn cputime::cputime_adjust(stime: u64, utime: u64, rtime: u64,
    prev: &mut (u64, u64)) -> (u64, u64);   // Linux cputime_adjust
```

- Each CPU is in exactly one context — user, system, softirq or idle — and
  each span between transitions is charged to that context minus the hard
  IRQ/NMI cycles measured inside it (`accounting`) and minus KVM steal
  (sampled at most once per ms and removed from later spans). `irq` is the
  hard-IRQ accounting itself; `steal` is `cpu_steal_ns`. A CPU's columns
  therefore sum to its elapsed time since its first transition.
- Transitions: trap/syscall entry from and return to user mode (frame/), the
  first user entry of a task (userspace/), `poll_with_domain` (dispatch of
  every task: system, or softirq for `WorkKind::SoftIrq`), the stackful
  switches (each continuation keeps its own context word), every idle halt
  bracket, and the softirq scopes installed into `narf_lib::kstat`.
- The running task is charged the same span: user spans as utime, system and
  softirq-kind dispatch spans as stime. Idle and softirq handlers that
  interrupt a task are charged to no task.
- A task whose wake bit is clear when it leaves its CPU went to sleep, which is
  a voluntary switch. One that could have gone on, preempted or after
  `sched_yield`, counts an involuntary switch once another task or the idle
  loop had that CPU, and none if it is picked again (`__schedule`).
- Idle with `narf_lib::kstat::nr_iowait(cpu) > 0` is iowait
  (`get_cpu_iowait_time_us`).
- `ctxt` counts changes of the task (or idle) a CPU runs (`prev != next`).
- `/proc/<pid>/sched` reads the last four. They are relaxed stores by the CPU
  that dispatches the task, beside those that the dispatch makes already: the
  start of the slice, the vruntime where `CURRENT_SCHED` is published, a
  migration only when the CPU changed, and the AVX-512 time only when a
  switch-out saved such state. No scheduling decision reads them.
- `pelt` is Linux's per-entity load tracking (`kernel/sched/pelt.c`) of each
  task: how much it has been runnable, and has run, in periods of 1024 us that
  halve every 32. The run, the sleep and the wait since the task last came to a
  CPU are added where it comes to one, by that CPU, in `transition`; a switch-out
  only notes the time and whether the task went to sleep. A reader adds the run
  that is still on to a copy, and divides. The time of a run is the CPU time of
  the task, without interrupts and stolen time.
- Each CPU has a `pelt::Queue` (`cfs_rq->avg` with `rq->clock_pelt`): the sums of
  the fair tasks that it has, by their use and their weight (`nice_weight`, or 3
  for SCHED_IDLE), and the time that the others used. The CPU brings it up to date
  when what it runs changes (a task, a real-time task, idle) and in its tick. A task
  takes its averages along when it comes to another CPU or changes its weight, and
  gives them up when it becomes real-time or is dropped. The CPU that it left
  removes them at its next update (`cfs_rq->removed`).
- With `pelt::set_frequency_hook` the tick asks how fast the CPU ran since the last
  one (`power`'s `freq_invariance`, from APERF and MPERF), and busy time at less
  than the highest frequency counts for less (`update_rq_clock_pelt`). What the
  clock falls behind by is made up when the CPU becomes idle, unless it was fully
  used (`lost_idle_time`). A task's run loses its share of that, its wait is
  scaled by the current frequency, and its sleep gets back what the CPU made up.
  Without a hook, and on aarch64, the frequency always counts as the highest. A
  hook that cannot tell in one tick leaves the last one in force. The capacity of
  the CPU comes on top (§3, "CPUs of unequal capacity").
- A new task starts with its full load and, once it comes to a CPU, with the use
  that the tasks there have for its weight, but at most half of what they leave
  (`post_init_entity_util_avg`). `/proc/<pid>/sched` shows a task's averages.
  Fork and exec placement read those of the CPUs, and on CPUs of unequal capacity
  so does every placement.
- A kernel task with a realtime reservation is no fair task, like one with
  `SCHED_FIFO`: it is in the CPU's realtime average, not in its load.
- Writers are the owning CPU only, with interrupts masked, inside a
  sequence-count section; a transition costs one TSC read and stores to the
  CPU's own cache lines — no lock, allocation or I/O. Readers on other CPUs
  retry a torn snapshot (bounded) and add the open span themselves, so each
  column and each task field is monotonic.

### 3.4.2 Load average (`narf_scheduler::loadavg`, Linux `kernel/sched/loadavg.c`)

```rust
pub mod loadavg {
    pub const FSHIFT: u32 = 11;
    pub const FIXED_1: u64 = 1 << FSHIFT;
    pub const EXP_1: u64 = 1884;  // 1/exp(5s/1min)
    pub const EXP_5: u64 = 2014;  // 1/exp(5s/5min)
    pub const EXP_15: u64 = 2037; // 1/exp(5s/15min)
    pub const LOAD_FREQ_NS: u64;  // 5*HZ+1 jiffies: 5.001 s
    pub fn calc_load(load: u64, exp: u64, active: u64) -> u64;
    pub fn calc_load_n(load: u64, exp: u64, active: u64, n: u64) -> u64;
    pub fn start();                                  // arm the sampler; idempotent
    pub fn get_avenrun(offset: u64, shift: u32) -> [u64; 3];
    pub fn __test_reset();                           // zero, restart the windows
}
```

`avenrun[3]` are sampled every `LOAD_FREQ` by a hard-IRQ hrtimer, the role
`calc_global_load()` plays on Linux's timekeeping tick, whether or not
anyone reads them; `/proc/loadavg` (`get_avenrun(FIXED_1/200, 0)`, rounding
two decimals to nearest) and `sysinfo(2)` (`get_avenrun(0, SI_LOAD_SHIFT -
FSHIFT)`) only read. The sample is `unparked_task_count() * FIXED_1`
(Linux's `calc_load_tasks` also counts `nr_uninterruptible`). `calc_load`
is Linux's, rounding a rising average up so it reaches the load.
A sampler that missed windows folds them in bulk at the current count
(`calc_global_nohz`). The timer has 1 s of slack so it can share a wakeup;
Linux never wakes a CPU for the sample at all. `narf_filesystem` starts it
from a `Stage::Core` initcall, after clock calibration.

### 3.5 CPU hot-plug

```rust
pub fn cpu_online(id: CpuId) -> bool;
pub fn cpu_state(id: CpuId) -> CpuState;
pub fn cpu_bring_up(id: CpuId, cap: &Cap<CpuLifecycle, Invoke>)
    -> Result<(), HotPlugError>;
pub fn cpu_take_offline(id: CpuId, cap: &Cap<CpuLifecycle, Invoke>)
    -> Result<(), HotPlugError>;

// scheduler::cpu_hotplug, Linux kernel/cpu.c
pub fn hotpluggable(id: CpuId) -> bool;
pub fn cpu_down(id: CpuId, cap: &Cap<CpuLifecycle, Invoke>) -> Result<(), HotPlugError>;
pub fn cpu_up(id: CpuId, cap: &Cap<CpuLifecycle, Invoke>) -> Result<(), HotPlugError>;
pub struct Step { pub online: fn(CpuId), pub offline: fn(CpuId), pub dead: fn(CpuId) }
pub fn register_step(step: Step);
```

- `cpu_down` unplugs a CPU from the running system and `cpu_up` starts it again:
  a write to `/sys/devices/system/cpu/cpu<N>/online` (`power/src/cpu_online.rs`).
  The boot CPU stays, as does every CPU that the architecture cannot stop
  (`hotpluggable`, `PhysicalHooks::disable`). `Busy` means that a realtime
  reservation is bound to the CPU, that every other CPU is isolated, that the
  other CPUs have too little bandwidth for the deadline tasks
  (`dl_bw_deactivate`), or that the CPU's executor stayed in one poll for 2 s;
  then the CPU goes on as before.
- The order is Linux's. The steps' `offline` runs while the CPU still runs tasks
  (cpufreq). The caller leaves the CPU, whose executor then stops between two
  polls. Its tasks move, its device interrupts move (`PhysicalHooks::dying`), and
  it leaves the online CPUs. After a grace period of RCU nobody waits for it for a
  call or a TLB flush any more. It gives back its slab magazines, masks its
  interrupts for good and says so (`cpuhp_report_idle_dead`, for which the caller
  waits up to 10 s); it turns itself off (`PhysicalHooks::die`) or is stopped, its
  timers and RCU callbacks go to the caller, and the page caches are drained. The
  steps' `dead` is last. `cpu_up` starts the CPU, takes its managed interrupts
  back and calls the steps' `online`.
- A task that may run on no other CPU still leaves (`select_fallback_rq`). A user
  task gets its cpuset's CPUs, or all where those are offline too, and loses what
  it asked for with `sched_setaffinity`. A bound kernel task, such as a worker of
  the CPU's workqueue pools, runs on the housekeeping CPUs until the CPU is back
  and then returns to it (`unbind_worker`, `rebind_workers`). So does a task whose
  cpuset has no other CPU.
- `cpu_bring_up` and `cpu_take_offline` change the scheduler's view alone. The CPU
  halts between two polls, is not stopped and still takes interrupts.
- The implementation publishes `Draining` and waits for a target-CPU
  between-polls acknowledgement before inspecting its queue. The target's
  run loop cannot overwrite a lifecycle state with a late Active/Idle edge and
  remains logically parked while Draining/Offline. A bounded acknowledgement
  timeout, a realtime reservation or too little deadline bandwidth on the other
  CPUs returns `HotPlugError::Busy`; otherwise the core migrates the queue without holding source and destination locks together
  before publishing `Offline`. Its hrtimers, its timer-wheel timers and the
  objects it retired to RCU (`rcu::migrate_callbacks`) move to the calling CPU.
  The target sees to those objects before it acknowledges, and takes no RCU
  lock from the acknowledgement on while it is `Draining`: the CPU that asked
  may take the objects over, or stop the target at any instruction.
- Before a CPU goes offline, and before `stop_parked` stops one, it leaves its
  perf counters (`narf_lib::perf::cpu_down`); once it runs again its events go
  back on them (`cpu_up`). Going offline also ends the perf events of that CPU
  (Linux `perf_event_exit_cpu`); parking and stopping alone does not.

Frequency control is deliberately not part of `Scheduler`. Scheduling classes
express ordering, deadlines, and latency intent; the core publishes CPU/load
observations; a separately capability-gated `power/` governor owns DVFS and
must enforce thermal and platform constraints. An external scheduler policy
therefore cannot write P-states or architecture frequency registers.

```rust
pub fn cpu_demand(cpu: CpuId) -> CpuDemand;
pub fn interrupt_account_enter(kind: InterruptKind) -> InterruptAccountGuard;
pub fn preempt_disable() -> PreemptGuard;
pub fn preempt_count() -> u32;

// scheduler::stackful — a continuation gave up its CPU holding CPU-local
// state (§4). Detection is always on; these only shape the report.
pub struct ParkViolation {
    pub task: u64,
    pub cpu: u32,
    pub rcu_readers: usize,
    pub preempt_depth: u32,
    pub site: &'static core::panic::Location<'static>,
}
pub type ParkSyscallHook = fn(task: u64, syscall: &mut [u64; 9]) -> bool;
pub fn set_park_syscall_hook(hook: ParkSyscallHook);
pub fn set_park_violation_hook(hook: fn(&ParkViolation));
pub fn park_violation_count() -> u64;
```

`preempt_disable` puts off the switch and not the tick, as `preempt_count` does
for Linux `sched_tick`: a tick that lands under a guard still runs the policy's
`on_tick`, and a user task finds the reschedule request when it returns to user
mode. A kernel task is switched at the first tick after the guard; Linux does it
in `preempt_enable`. The count of each CPU has a cache line of its own.

`CpuDemand` reads only one CPU-local queue and copied/atomic counters. It
reports runnable work-kind counts, RT reservation, next deadline, state, and
cumulative hard-IRQ/NMI cycles. It is a governor input, never a frequency
control callback.

#### 3.5.1 Parking secondary CPUs for a sleep of the system

```rust
pub fn cpu_park(id: CpuId, cap: &Cap<CpuLifecycle, Invoke>) -> Result<(), HotPlugError>;
pub fn cpu_unpark(id: CpuId, cap: &Cap<CpuLifecycle, Invoke>) -> Result<(), HotPlugError>;
pub struct PhysicalHooks {
    pub disable: fn(u32) -> Result<(), HotPlugError>,  // op_cpu_disable: can it be stopped?
    pub die: Option<fn(u32)>,                          // cpu_die: the CPU turns itself off
    pub stop: unsafe fn(u32),                          // arch_cpuhp_cleanup_dead_cpu
    pub restart: unsafe fn(u32) -> Result<(), HotPlugError>,  // __cpu_up
    pub dying: fn(u32), pub starting: fn(u32),         // cpu_down and cpu_up alone
    pub stuck: fn() -> bool,                           // cpus_stuck_in_kernel
}
pub fn set_parked_idle(idle: fn() -> bool);            // how a parked CPU waits, by power/
pub fn set_physical_hooks(hooks: PhysicalHooks);       // installed by frame/ after start_aps
pub fn can_stop(id: CpuId) -> bool;
pub fn cpus_are_stuck() -> bool;                       // cpus_are_stuck_in_kernel
pub unsafe fn stop_parked(id: CpuId) -> bool;          // smp::mark_offline, die, stop
pub unsafe fn restart_parked(id: CpuId) -> bool;
```

This is hibernation's `freeze_secondary_cpus`, without a hot-unplug.
`cpu_park` moves an online CPU to `Draining` and waits, up to 100 ms, for
the same between-polls acknowledgement `cpu_take_offline` waits for. It
does not drain the queue. The CPU's tasks, pinned per-CPU work included,
stay where they are, so no subsystem but perf (above) needs an offline
callback. The online mask is untouched.

A CPU does the `deferred_wake` work that is left to it before it acknowledges
(`smpcfd_dying_cpu`), and again when it is offline, but not in between, where
it may be stopped. So a parked CPU holds no lock and runs no task.
`stop_parked` takes it offline there, waits for a grace period, since another CPU
may have seen it online and be about to wait for it, and stops it as `cpu_down`
does. `restart_parked` starts it from the top.
`run_forever` clears the park's idle marks (`CPU_HALTED`, the TLB-shootdown
idle bit) on entry, and the restarted executor picks up its queue. A restart
works in a restored hibernation image too: on x86_64 the trampoline is
reinstalled first, because low memory may hold the boot kernel's copy, and on
aarch64 the entry code is cleaned to memory, where a CPU without caches reads it.

How a CPU stops and starts is up to the architecture. On x86_64 every CPU can:
another one stops it with INIT and starts it with INIT-SIPI-SIPI. On aarch64
(`frame/src/aarch64/cpu_hotplug.rs`) a CPU that PSCI started turns itself off with
`CPU_OFF`, after it has disabled its timer, its PMU interrupt and its SGIs. The one
that asked polls `AFFINITY_INFO` for up to 100 ms, and `CPU_ON` starts it, for
which a CPU that is still on its way off gets another 5 s. The firmware's refusals
are `HotPlugError::Denied` (`-EPERM`), `Unsupported` (`-EOPNOTSUPP`) and `Firmware`
(`-EINVAL`); a CPU that does not come online in 5 s is `DidNotStart` (`-EIO`). A CPU
that came out of a spin table cannot go back into it, and the one that a trusted OS
is resident on may not go off, so these two stay. One that was started, at boot too,
did not come online and is not known to be off is stuck: it may still run kernel
code, so there is no hibernation.

Suspend-to-idle parks the CPUs and does not stop them. A parked CPU stays online,
takes interrupts and halts between them. While the system is suspended to idle it
waits as the function of `set_parked_idle` does instead, which is called with
interrupts off, holds no lock when it waits, and returns false for the plain halt.
`touch_stall_watchdog()` (`touch_all_softlockup_watchdogs`) says that no CPU
served its queue on purpose up to now; the stall watchdog counts from there.

### 3.6 Workqueues (`narf_scheduler::workqueue`, Linux `kernel/workqueue.c`)

| Linux | NARF |
| --- | --- |
| `struct work_struct`, `INIT_WORK`, `work_func_t` | `WorkStruct::new(WorkFn::Sync(fn) \| WorkFn::Async(fn -> WorkFuture))`; an async future is built with `workqueue::work_future(f)` into TCB-arena storage (the work runs in its declared domain, a FRAME worker polls/drops it); the function gets a `WorkRef` (pointer) and may free its work |
| `struct delayed_work`, `INIT_(DEFERRABLE_)DELAYED_WORK` | `DelayedWork::new(fn, deferrable)`: a work and a timer-wheel `timer_list` |
| `alloc_workqueue(name, flags, max_active)`, `alloc_ordered_workqueue` | same; `WQ_UNBOUND`, `WQ_HIGHPRI`, `WQ_MEM_RECLAIM`, `WQ_FREEZABLE`, `WQ_POWER_EFFICIENT` (unbound) |
| `system_wq`, `system_highpri_wq`, `system_long_wq`, `system_unbound_wq`, `system_power_efficient_wq` | same, created at `workqueue_init` (scheduler `init`) |
| `queue_work(_on)`, `schedule_work`, `queue_delayed_work(_on)`, `schedule_delayed_work`, `mod_delayed_work(_on)` | same; never allocate or block (callable from timer callbacks and interrupt handlers) |
| `cancel_work_sync`, `cancel_delayed_work(_sync)`, `flush_work` | same, async; `*_blocking` forms drive nested executor rounds |
| per-CPU normal / highpri `worker_pool`s, unbound pool | same; per-CPU workers are pinned tasks, unbound ones run anywhere |
| concurrency management (`nr_running`, `wq_worker_sleeping`, `kick_pool`) | per-CPU pools only: a pending async work puts its worker to sleep; queued work with no running worker gets a new worker (from interrupt context: the pool's manager timer, next jiffy). The unbound pool is not concurrency managed (`WORKER_UNBOUND`): queued work always wakes an idle worker, and a worker about to run a work kicks the pool so the rest go to other workers (`process_one_work` → `kick_pool`) |
| `max_active`, inactive list | per workqueue, queue order kept |
| `freeze_workqueues_begin`, `freeze_workqueues_busy`, `thaw_workqueues` | same: a `WQ_FREEZABLE` workqueue's active limit is 0 while frozen (also for one created during a freeze), so new work waits on its inactive list and active work finishes; the thaw restores `max_active`. Called by `narf_power::freezer::freeze_kernel_threads` |
| rescuer, `send_mayday` | a pool at `MAX_WORKERS_PER_POOL` sends its `WQ_MEM_RECLAIM` work to the workqueue's rescuer task |
| `may_start_working` / `manage_workers` | a worker about to run a work makes sure the pool keeps an idle worker in reserve |
| `WORKER_IDLE`, `idle_list`, `idle_worker_timeout`, `too_many_workers`, `IDLE_WORKER_TIMEOUT` (300 s) | idle workers park on the pool's idle list; the pool's idle timer reaps those beyond the reserve (more than 2 idle, idle ≥ busy / 4) after 300 s |
| `HIGHPRI_NICE_LEVEL` (`MIN_NICE`) | high-priority pool workers run at `Priority(-20)` |

An idle worker marks itself to the executor (`set_idle_worker`) before it
parks; the executor counts it as no work, so `run_until_empty` treats a CPU
whose only parked tasks are idle workers as empty (`ParkedTasks::busy_len`).

Departures, each because of the executor: a synchronous work that spins
holds its CPU as a non-preemptible kthread would; the rescuer is started on
mayday (task creation does not fail). `__reset_queues_for_test` forgets every
pool with the workers it drops.

### 3.7 Kernel call chains (`narf_scheduler::unwind`)

```rust
pub fn unwind::walk_kernel(ip: u64, fp: u64, visit: impl FnMut(u64) -> bool);
/// The return addresses of the caller and of who called it (`dump_stack`).
pub fn unwind::walk_callers(visit: impl FnMut(u64) -> bool);
pub fn unwind::read_kernel_text(address: u64, buffer: &mut [u8]) -> usize;
```

The kernel is built with frame pointers (`-C force-frame-pointers=yes`, Linux
`CONFIG_UNWINDER_FRAME_POINTER`), and an exception entry links its handler's
frame record to the trap frame, marked by bit 0. For an interrupt or NMI
handler, `walk_kernel` gives the return addresses of the kernel code it
interrupted on this CPU. It takes no lock, does not allocate and cannot fault:
it reads the stacks of `kstack::cpu_stacks()` and the current task's own, only
upwards in each, does not return to one it left, and stops at an address that is
not kernel text.

`read_kernel_text` copies the code at an address for such a handler that has to
look at an instruction. It says how much of it there is, 0 for any address outside
the image's text, so the address need not be trusted.

### 3.8 Scheduler tracepoints (`narf_scheduler::task_trace`)

The events of Linux's `include/trace/events/sched.h` that the scheduler makes
itself (`narf_lib::tracepoint`). Everything they say of a task is in atomics of
its `TaskCputime`, so an event takes no lock:

- `sched_waking` and `sched_wakeup`, with `sched_stat_sleep`,
  `sched_stat_iowait` and `sched_stat_blocked`, right before a wake makes a task
  runnable that slept. Of racing wakers one tells of it. A wake that raced with
  the task going to sleep is told of when the task comes to a CPU.
- `sched_wakeup_new` when a task is first queued, and `sched_migrate_task` when
  it is queued on another CPU than before.
- `sched_stat_wait` when a task gets its CPU, while the task before it is the
  running one still, and `sched_stat_runtime` at the tick and when a task leaves,
  each since the last one, and each with the call chain of that moment.
- `sched_switch` when a CPU goes from one task, or the idle task, to another.
  The executor runs in between; what the event says of the task that left, and
  the call chain it left with (`tracepoint::keep_context`), are kept for the CPU
  meanwhile. `prev_state` is `R`, `R+` for a preempted kernel, `S`, `D` for a
  recorded uninterruptible wait or I/O, or `X` or `Z` for a task that is done.

`set_task_ids`, `set_task_comm`, `set_task_zombie`: the process layer tells what
user space calls a task. A kernel task is `ktask/<id>`, the idle task
`swapper/<cpu>`. `current_info` names the running task in any context, and
`context_flags(irqs_off)` gives the `common_flags` and `common_preempt_count` of
a record made here (`tracing_gen_ctx_irq_test`). A pending reschedule is both
`TRACE_FLAG_NEED_RESCHED` and `TRACE_FLAG_PREEMPT_RESCHED`.

The idle path reports `power:cpu_idle` around the wait, with the number that the
state has in sysfs. An event of that path can raise work for the CPU after its
last check for work; the CPU then does not halt.

### Live Linux user-thread policies

```rust
pub enum UserPolicy { Normal, Batch, Idle, Fifo, RoundRobin, Deadline }
pub struct UserScheduling {
    pub policy: UserPolicy,
    pub nice: i8,
    pub rt_priority: u8,       // 1..=99 for FIFO/RR; zero otherwise
    pub slice_cycles: u64,    // RR CPU quantum; zero = default fair slice
    pub deadline: DeadlineParams, // zero unless policy is Deadline, and on a loan
}
pub struct DeadlineParams {
    pub runtime_cycles: u64, pub deadline_cycles: u64, pub period_cycles: u64,
    pub overrun: bool,        // SCHED_FLAG_DL_OVERRUN
    pub reclaim: bool,        // SCHED_FLAG_RECLAIM
}
pub struct UserSchedulingAuthority { /* explicit per-CPU Cap<CpuBudget, Spend> grants */ }
pub fn UserSchedulingAuthority::new(budgets: Vec<Cap<CpuBudget, Spend>>) -> Self; // budgets[cpu]; a CPU past the end has no grant
pub fn inheritable_task_affinity(id: TaskId) -> Option<CpuSet>;
pub fn alloc_user_task_id() -> TaskId;
pub fn task_last_cpu(id: TaskId) -> Option<u32>;
pub fn user_scheduling(id: TaskId) -> Option<UserScheduling>;
pub fn set_user_scheduling(id: TaskId, config: UserScheduling,
    authority: Option<TcbArc<UserSchedulingAuthority>>) -> Result<(), UserSchedulingError>;
pub fn set_user_scheduling_lent(id: TaskId, config: UserScheduling,
    authority: Option<TcbArc<UserSchedulingAuthority>>,
    loan: Option<deadline::DeadlineLoan>) -> Result<(), UserSchedulingError>;
pub fn inherit_user_scheduling(parent: TaskId, child: TaskId, config: UserScheduling)
    -> Result<(), UserSchedulingError>;
pub fn yield_user_scheduling(id: TaskId);
pub fn release_user_scheduling(id: TaskId);
pub fn take_dl_overrun(id: TaskId) -> bool;
pub fn current_is_deadline() -> bool;
pub fn deadline::to_ratio(period: u64, runtime: u64) -> u64;   // of 1 << 20
pub fn deadline::admit(id: TaskId, old: u64, new: u64) -> bool; // false: -EBUSY
pub fn deadline::leave(id: TaskId, bandwidth: u64);            // at the 0-lag time
pub fn deadline::exchange(old: u64, new: u64);
pub fn deadline::give_back(bandwidth: u64);
pub fn deadline::last_deadline(task: TaskId) -> u64;           // p->dl.deadline
pub fn deadline::instance(id: TaskId) -> Option<(i64, u64)>;   // runtime left and deadline, ns
pub fn deadline::DeadlineLoan::from_task(lender: TaskId) -> Option<DeadlineLoan>;
pub fn deadline::DeadlineLoan::follow(self, lender: TaskId) -> DeadlineLoan;
pub fn deadline::fair_server_params(cpu: usize) -> Option<(u64, u64)>; // ns
pub fn deadline::set_fair_server_params(cpu: usize, runtime: Option<u64>,
    period: Option<u64>) -> Result<(), ParamError>;
pub fn stackful::current_realtime_runtime_ns() -> u64;
pub fn stackful::realtime_irq_pending() -> bool;
```

The Linux ABI owns credentials, rlimits, policy numbers and error ordering.
The core owns safe publication to running/ready/parked threads, FIFO position,
RR remaining CPU time, runtime charging and revocable bandwidth authority.
Ordinary policy selection remains pluggable. Every installed policy must
respect live RT priority/position and the core's shared eligibility checks.
Pending updates prohibit claiming the affected continuation as a direct
handoff target until applied.

FIFO has no fair-share quantum. Higher RT priorities preempt; an equal
priority retains FIFO order across involuntary switches. Actual wake and
`sched_yield` join the tail; lowering RT priority joins the head of its new
priority queue. RR rotates on exhaustion of its 100 ms CPU-time quantum,
retains unused credit across preemption/blocking, and does not refill on yield.
IRQ residency is excluded. RT bypasses optional instruction/APERF slice units.
Timer/deferred wakes still visit the executor even when FIFO never expires;
RT IRQ returns may switch only after EOI/accounting, with existing own-stack,
privilege and preemption guards. Kernel-mode user continuations defer to a safe
completed syscall exit.

Linux FIFO/RR threads have no runtime limit. The deadline server keeps time for
ordinary tasks (below). Migration spends the delegated CPU grant of the
destination. Revocation is checked at dispatch and parked maintenance; inherited grants
retain revocation state. Any original per-task budget capability remains an
additional revocation gate across policy changes, including RT promotion.
Native admitted RT tasks retain their existing pinned reservation contract.
The frame delegates grants at boot; a scheduling setter cannot mint one.
Explicit affinity requests and their descendants inherit the requested mask.
Native boot-init/getty/shell placement pins stay per-task and do not restrict
their workload descendants to the BSP.
The priority that a waiter for a PI futex lends the owner comes in through the
same setter (`userspace` `rt_mutex_setprio`), and with it the deadline
parameters (`set_user_scheduling_lent`; "Inheritance" below).

### `SCHED_DEADLINE` and the deadline server

`scheduler/src/deadline.rs` and its submodules, after Linux
`kernel/sched/deadline.c` and `cpudeadline.c`.

- **Order.** The earliest absolute deadline runs first, before every realtime
  task. A task that asks for `runtime` in each `period`, to be had by `deadline`,
  has a reservation (`deadline::entity`, `struct sched_dl_entity`): what it runs
  is taken from the runtime, scaled by the CPU's frequency and capacity
  (`dl_scaled_delta_exec`); without runtime it waits for its next period, which a
  hard hrtimer begins (`dl_task_timer`); one that ran too long pays with whole
  periods; one that wakes up keeps its runtime and deadline only if that is no
  more than its share (`dl_entity_overflow`, and `update_dl_revised_wakeup` for a
  deadline before the end of the period). `sched_yield` gives up the rest of the
  runtime. The window of a dispatch ends with the runtime. `deadline::instance`
  tells what is left of it and the deadline, with the run in progress counted
  (`__getparam_dl`).
- **`SCHED_FLAG_DL_OVERRUN`** sends `SIGXCPU` at the next tick of the task
  (`check_dl_overrun`).
- **Bandwidth** (`deadline::bandwidth`). What is promised to tasks and servers is
  at most `sched_rt_runtime_us` / `sched_rt_period_us` of the CPUs' capacity
  (all of it by default, `-1`: no limit). Bandwidth is given back when a task leaves the class or ends,
  at its 0-lag time (`inactive_task_timer`). A CPU goes offline only if the others
  have enough for the deadline tasks (`dl_bw_deactivate`). Each CPU also counts
  what its tasks and its server have reserved (`this_bw`) and what of it is in use
  (`running_bw`). A task with `SCHED_FLAG_RECLAIM` uses its runtime up slower by
  the rest (`grub_reclaim`).
- **Placement** (`deadline::balance`). With N CPUs those with the N earliest
  deadlines run. Every CPU publishes the deadline that it runs and the earliest one
  that waits there. A task that would wait claims a CPU without a deadline task,
  or the one with the latest deadline if that is later than its own: when it is
  queued (`select_task_rq_dl`, `task_woken_dl`), and when its CPU goes on with
  another one (`push_dl_tasks`). A claim that loses against an earlier deadline is
  tried again elsewhere, three times (`DL_MAX_TRIES`). A CPU whose deadline task
  sleeps or waits for runtime pulls one that waits elsewhere (`pull_dl_task`). An
  isolated CPU takes no part. A wake with interrupts masked, such as a timer's, is
  placed when its CPU activates it.
- **The deadline server** (`deadline::server`, Linux `rq->fair_server`) keeps
  realtime and deadline tasks from starving the others: every CPU reserves 50 ms
  in 1000 ms for its tasks below the realtime class, kernel tasks included. It is
  deferred: from when an ordinary task waits behind a realtime or deadline one it
  waits for its laxity to be zero, 950 ms later, less what ordinary tasks get to run
  meanwhile. Then it takes part among the deadline tasks with its own deadline and
  comes before every realtime task, until its runtime is used up. The policy picks
  the task that it runs, from a queue without the realtime and deadline ones. Such
  a task counts as a deadline task to placement and to core scheduling. The server
  is active only while there is such a contention: it is stopped when the CPU idles,
  when nobody waits, and when ordinary tasks had a whole runtime with nothing before
  them. A CPU that runs no realtime or deadline task pays a relaxed load of a word of
  its own for a pick, for the start and the end of a run, and for a wake.
- `/sys/kernel/debug/sched/fair_server/cpu<N>/{runtime,period}` are its parameters
  in ns. A runtime of 0 switches it off, and those of a CPU that is offline cannot
  be set (`-EBUSY`). There is no other guard against realtime
  starvation.
- **Inheritance** (`deadline::inherit`, Linux `rt_mutex_setprio`). A deadline task
  that waits for a PI futex lends the owner its runtime, deadline and period
  (`DeadlineLoan`, `dl.pi_se`), which are those that it was lent itself if it was
  (`pi_task->dl.pi_se`). Whoever keeps the waiters in order decides to whom: an
  owner of any other class, or a deadline task whose absolute deadline is later
  than the waiter's (`last_deadline`).
  - An owner of another class is a deadline task as long as it has the loan. It
    begins with all of the runtime and the relative deadline of the loan, and again
    each time the runtime is used up (`replenish_dl_entity` with no parameters of
    its own). Any CPU is big enough for it. Its own policy, and what is left of a
    `SCHED_RR` quantum, stay.
  - A deadline task keeps its present runtime and deadline, and goes on with the
    runtime and the period of the loan when the runtime is used up or the deadline
    has passed. When the loan is over its own ones count again.
  - Nobody on a loan is throttled, and a task that is throttled when it gets one
    can run at once (`enqueue_task_dl`, `update_curr_dl_se`, `dl_task_timer`).
  - No bandwidth moves. An owner without a reservation has none on its CPU either.
    A deadline task that gets another policy meanwhile keeps its bandwidth until
    the loan is over (`switched_from_dl`).
  - A loan is published with the policy, and the slot takes it over with that. It
    is a copy: when the parameters of the lender change, whoever lent them
    publishes them again (`DeadlineLoan::follow`), which begins no new period.

## 4. Invariants & safety properties

- **Every stackful task stack is guarded** (`memory/` §4, kernel stacks): an
  overflow faults on unmapped VA and is reported by `frame/` (§4), never
  written into a neighbouring object. The per-CPU stack cache holds
  `KernelStack` handles, so a recycled stack keeps its mapping and guards; it
  is zeroed before it enters the cache and is recycled only on the
  RCU-confirmed-dead path. An overflowed task is never resumed: outside
  kernel-test builds the report panics.
- **The raw-waker path reserves no `TaskSlot`-sized frame.** Helpers that move
  a `TaskSlot` (`try_activate_parked_local`, `try_bring_wakee`,
  `try_migrate_wakee_to`) stay out of line, so a wake that does not move a
  slot — the common case, and the one taken from interrupts on a deep task
  stack — pays only its own small frames.
- A task initially polls in its spawn domain and resumes in its saved domain;
  scope entry/exit updates the same task-owned logical authority state.
- **On x86_64 a task runs with its own Speculative Store Bypass setting.**
  While a CPU's context word names task T, that CPU's `SPEC_CTRL.SSBD`
  equals T's `TIF_SSBD` as of the word's installation or T's last
  `cputime::refresh_ssbd()` (§3.4.1). User code of T runs only under a word
  that names T, so no task's user code runs with another task's setting. The
  hook must stay at the single point every switch passes, `cputime`'s
  `transition`; a switch path that changed the running task without
  installing its identity there would break both this and CPU-time
  accounting.
- A user task polls with its own address-space root active. On both
  architectures the executor captures the complete incoming root once, retains
  an `Arc` to every root while hardware can reference it, skips the register
  write for an exact same-MM successor, and switches directly to a different
  user MM. The loaded user root is kept across round ends and idle while its
  address space has a user; a kernel task, an address space with no user left,
  or return to the caller restores the incoming root before proceeding. A CPU
  never has a user root loaded that `tlb_shootdown` does not record for it, and
  never runs a kernel task on a user root. Lifetime-scoped x86 PCIDs and the ASIDs of an
  aarch64 generation make nonzero-tag user switches non-flushing; a PCID is not reused
  until the memory subsystem completes a system-wide invalidation, and an ASID not before
  a rollover, after which each CPU invalidates its TLB. An incoming process root is
  restored with an ASID that is its own at that time. A poll-time address-space
  replacement is reconciled before either root owner is dropped and forces a
  restore rather than carrying stale same-MM identity into the next dispatch.
- **A task resumes on the address space it last ran on, whatever path switches
  to it.** The task's `TaskMm` is the only record of it while the task is
  off-CPU, and is empty while it runs. Only a switch that has the task to itself
  takes from it: the executor after popping the slot, a direct transfer while
  it holds the slot's claim. The claim is released only after the return has
  put the address space back. A transfer that fails after taking it puts it
  back before releasing the claim. Other readers look under the lock of the
  collection that holds the slot and skip a claimed one.
  The same spawn/exec/final-drop boundaries maintain one live-task count per
  slot. A zero count is published only after no task can execute through that
  root; replacement publication never exposes a runnable root at zero.
- **A task holds one user reference on one address space at most.** It takes it
  at spawn, moves it with `replace_address_space` and gives it up in `exit_mm`.
  A thread-group leader that has been through `exit_mm` can run a new image for
  another thread's exec: it takes a new reference with `adopt_address_space`,
  which drops none on the space it had.
- On x86_64 the executor publishes the address space's lifetime process PCID
  before loading `root|pcid|NOFLUSH`. Kernel-root restore and own-stack resume
  preserve nonzero tags. Residency is conservative history and remains set
  until tag retirement, so mapping invalidation reaches CPUs that previously
  ran even a single-threaded process. If the all-CPU PCIDE+INVPCID boot gate or
  tag allocation fails, PCID 0 retains the plain flushing behavior. A CPU
  entering either scheduler halt path marks itself TLB-idle; after wake it
  clears that state and completes any deferred full non-global flush before
  another task root or domain context can load.
  The idle/debt publication handshake guarantees a racing shootdown is handled
  either by its ordinary IPI acknowledgement or by this pre-dispatch flush.
- `donate_to` does not bypass capability checks; caller must hold a
  `Cap<Task, Invoke>` (Stage 3).
- The executor never holds a lock across a poll boundary.
- A direct transfer never selects a task the executor's next pick on that CPU
  could rank differently: every target is claimed under its home queue lock
  while the CPU's exception count is zero, and a block without an exact wakee
  takes only the `READY` head.
- A wake of the root of a direct handoff is a wake-preemption event for the
  handoff's target. The wake, or the handoff's own second look at the root's
  runnable flag when the wake arrived before the target was published as
  running, marks a runnable peer and raises the CPU's wake notification; the
  target's return to user mode that consumes the notification weighs the root
  as a peer. Only an exact synchronous wake issued on that CPU is left to its
  waker's block. The root's slot never moves while it is pinned.
- A task that parks with hardware IRQs masked cannot use direct handoff. The
  receiving executor runs with IRQs enabled, while the saved exception
  continuation resumes masked until its architecture epilogue restores the
  interrupted state.
- Work-stealing preserves per-task FIFO ordering of wakes.
- A woken task has exactly one owner at every instant, and a non-owner takes
  it only under the lock that owner uses: the ready-queue lock, the wake-inbox
  lock, or the parked-set lock. The owner's drain, a direct-handoff claim,
  wake-time placement and an idle pull all decide a parked task under the
  parked-set lock, so exactly one of them gets the slot. A pull never takes a
  running continuation or one under a direct-handoff claim, and takes every
  victim-side lock except the leaf inbox gate without blocking.
- **Two threads of a core do not run user code of tasks with different core
  scheduling cookies** (§3.3.1), but for the time an interrupt takes to arrive.
  Every start of a task asks the core: both executor rounds under the core's
  lock, and a direct handoff by going only to a task of the cookie that the CPU
  holds. A CPU marked `must_leave` does not enter user mode: `finish_user_return`,
  the first entry of a task and the entry after an exec
  (`stackful::settle_core_before_user_entry`) look at the mark with
  interrupts masked, and the eviction sends its interrupt after setting it. The
  mark is cleared only by the CPU's own next pick. A cookie that changes evicts
  the task if it runs. Kernel code is not covered, as in Linux: a system call of
  an evicted task finishes beside the new one, and the kernel tasks that a nested
  round polls inside a system call count as work of its task. For that reason no
  CPU ever waits for a sibling, and nothing that spins in the kernel can deadlock
  on it.
- A woken or enqueued task never depends on a CPU that is not rescheduling to
  reach it: the waker or enqueuer moves it to an idle CPU or IPIs an idle CPU
  to pull it (§3.3), and every move is a whole-slot `enqueue_on(...,
  Migrated)` under the owner's locks above. No periodic timer is part of the
  guarantee; the only residual wait is a CPU whose own task wakes a peer that
  last ran on that same CPU and then keeps the CPU with interrupts masked.
- **A running task changes CPU only at its executor's ownership boundary.**
  An active-balance move (§3.3) is decided on the task's own CPU, recorded in
  that CPU's own state, and carried out by that CPU's executor once the poll
  has returned and it holds the whole slot, through the same
  `enqueue_on(..., Migrated)` an affinity change uses. No other CPU reads or
  writes the request, and no CPU touches a slot that another CPU's poll
  still owns. The destination, the task's current hard affinity and the
  steal strategy's consent are checked at that boundary, not at the tick.
  While a request names the running task, `has_other_runnable_work` reports
  work, so the tick's ordinary preemption returns the task to its executor.
- `has_other_runnable_work` may return a false positive under queue contention
  but never blocks to refine the answer. A false result means the caller can
  elide a voluntary self-yield without withholding the CPU from known work.
  The executor republishes its CPU-local runnable-peer hint after every full
  eligibility scan, while a false-to-true enqueue/wake transition sets it
  immediately; deferred wakes, due timers, and cross-CPU inbox state remain
  conservative fallbacks.
- On x86_64, a task's FP/SIMD memory image is authoritative whenever CR0.TS is
  armed. The user `#NM` path clears TS, restores only the currently published
  own-stack task image, and marks the register image live.
  Signal-frame capture performs that same materialization before reading
  hardware registers; it may not clear TS independently of the scheduler
  mirror, including when no task image is published. Every path that can switch
  or migrate that task, including a scheduler poll nested inside its syscall,
  saves a live image and re-arms TS first. The nested return restores the outer
  task's ownership before resuming its continuation. Successful exec overwrites
  the same task-owned image with architectural initial state while TS remains
  armed. A kernel-mode `#NM` is never attributed to a user task.
- A task is never scheduled on a CPU outside its `Affinity.allowed`
  set. Work-stealing and runtime requeue both respect this as a hard
  constraint; a mask change takes effect at the next cooperative poll
  boundary if the task is already executing.
- `cpu_take_offline` is atomic from a running-task's perspective:
  it sees either the old CPU or a new CPU; never a torn migration. The new
  CPU is the first allowed one that takes part in scheduling on the same NUMA
  node, else the first anywhere (Linux `__select_fallback_rq`).
- Resource-budget accounting is never racy: a task that exceeds its
  budget cannot cause a refund to another task.
- CPU-time accounting (§3.4.1) is observational: no scheduling, budget,
  preemption or domain decision reads it. Only the owning CPU writes its
  cell, always with interrupts masked; a transition never takes a lock,
  allocates or performs I/O, and every task pointer in a CPU's context word is
  pinned by the dispatch or switch that installed it until a later transition
  removes it. Remote readers never dereference another CPU's task pointer.
- A policy cannot override budget eligibility. Regular eligible work always
  outranks idle-borrow work, and strict-throttled work cannot be polled before
  replenishment.
- Idle borrowing is bounded and accounted as debt. It may save a context
  switch only while no competing eligible work exists.
- A task-scoped PMU event is active only between its matching switch-in and
  switch-out hook calls. The hook must stop and fold the current CPU's counter
  before the executor or another task runs.
- **Domain state is task context, with mechanism owned below policy.** On
  every cooperative poll return the executor calls
  `memory::save_domain_state()` before touching
  any executor-local state. On every resume it calls
  `memory::restore_domain_state(&task.domain_saved)` before the
  first instruction of the resumed task executes. No memory access in
  the new task's domain is allowed before the restore. Without this,
  every preemption is a TOCTOU window on domain rights. For stackful and
  involuntary paths, architecture-owned trap frames and `kernel_switch` close
  the same boundary without exposing register details to scheduler policy:
  entry neutralises before Rust/outgoing stores, and restore occurs after the
  last incoming-context load and before the resumed continuation.
- A task that was never polled starts with the kernel's neutral rights
  (`memory::DomainSavedState::neutral`), also when its first poll is in a
  nested round inside somebody's domain scope. The executor adds the key of
  the stack it polls on for the poll alone.
- **Shared-allocation windows are task context too.** A window that a guard
  holds open across an `.await` belongs to the code inside the poll. The slot
  of a plain task and `KernelTask` carry it between runs, and a future that
  enters a domain scope per poll (`DomainTask`, asynchronous work, device-file
  futures, sleepable BPF) keeps the windows of its inside in
  `domain_scope::CarriedWindows`.
- **A release waits where it may.** `domain_scope::finish_release(work, domain)`
  runs `work` in `domain`, for a `Drop` that has to wait for a device or a
  callback. A task with a stack of its own that keeps neither its CPU nor a
  lock waits for the end. For anybody else a task of `domain` does it, and
  `false` says so.
- **A waiter runs foreign work as the kernel, or not at all.** Sleep pumps,
  due soft timers and nested executor rounds run from a wait
  (`sleep_pumps::run`, `responsive_spin_until`, `block_on`,
  `poll_one_round_nested`) go through `domain_scope::run_kernel_work`: neutral
  rights, FRAME routing, and the waiter's own back afterwards. With a spin lock
  held, or in an interrupt, the wait runs none of it and only answers other
  CPUs (`lib::sync::service_masked_spin`), since the work could want the
  waiter's lock. A masked interrupt flag alone does not count as a lock:
  aarch64 system calls and early boot run that way.
  Only a kernel test's model of a device (`sleep_pumps::register_device_model`)
  goes on there too, as the hardware would. It takes no lock of a driver.
  `responsive_spin_until` runs it at least once a millisecond, however long a
  look at the condition takes.
- The synchronous-wake and `sched_yield` direct-transfer paths restore the
  callee's saved
  architecture domain state, reported domain byte, shared-allocation
  windows and module context before its first
  instruction, and captures both before returning to the exact root task or
  its executor continuation. A direct root return requires that root's own
  runnable flag and refuses any urgent publication naming a different task;
  it does not infer runnable state from the pinned continuation alone. Every
  exact-root return restores that root's state before its first resumed
  instruction; only that fixed root may start another transfer and the 64th
  return forces the next yield through the executor, so the batch cannot
  extend to a third task or run unbounded.
  `sched_yield` may select only the first already-runnable, same-CPU slot that
  passes the same default-class, normal-priority, affinity, budget, and policy
  eligibility predicate as a synchronous direct wake. Selection and claim use
  one authoritative run-queue lock after consuming any earlier exact-wake
  publication; an exact wake racing later remains published for the direct
  target's return boundary or the executor. Any failed check falls back to
  executor selection.
  A remotely queued target is not admitted directly to context handoff. An
  exact synchronous wake may first move that sleeping slot to the waker's run
  queue under non-blocking source-policy and source-queue locks; on failure the
  wake is an ordinary one, and the running waker is never asked to move. The
  move checks the live allowed mask, online topology, and CPU lifecycle before
  the ordinary `enqueue_on(..., Migrated)` path changes queue ownership. The
  wake path never transfers a running continuation, address-space owner, saved
  domain state, or FP/SIMD image across CPUs.
  `donate_to` remains a separate capability-checked budget and queue operation;
  it does not branch directly to the donee.
- **A task never polls across an await with a `ReadGuard` held
  (except sleepable-RCU guards).** The executor's `report_quiescent`
  hook relies on poll-boundary release; holding a non-sleepable guard
  across await is a UAF waiting to happen. Enforced by `!Send` + type
  discipline in `rcu/`; the scheduler treats the invariant as given.
- **A timer tick from user mode is an RCU quiescent state.** `frame/` calls
  `rcu_user_tick()` on the tick's exit path when it interrupted user mode
  (Linux `rcu_sched_clock_irq(user = 1)`), since a task computing there
  reaches no poll boundary and a preempted return reports nothing. The call
  comes before the preemption hooks. It does nothing inside a nested round
  (`poll_one_round_nested`), whose outer frame may hold raw RCU pointers.
- **A stackful continuation gives up its CPU holding no CPU-local state.**
  The type discipline above covers `async fn` state machines only: a
  stackful continuation is switched as a stack, so a `ReadGuard` or a
  `PreemptGuard` live in one of its frames crosses the switch unseen. Both are
  counted on the CPU that took them until they are dropped. Taking one masks
  interrupts for the CPU lookup and the count, so that the timer cannot move
  the caller in between. The switch-out itself holds a `PreemptGuard` from the
  lookup of the current task until that task is no longer current; the timer
  leaves a CPU without a current task alone.
  A CPU that panics (`lib/` §3.16) switches to no other task:
  `cooperative_yield` returns `false` there, and `block_on` waits as
  `block_on_spin` does, without the sleep pumps and timers and with interrupts
  still masked.
  A sleeping task may be resumed by any allowed CPU (wake-time placement, a
  ready-queue steal, an idle pull of a staged wake), so the scheduler checks
  at the switch itself:
  - Every voluntary switch-out (`yield_current_stackful`, `cooperative_yield`,
    `sched_yield_current`, the syscall-exit reschedule) reads this CPU's QSBR
    reader nesting (`rcu::reader_nesting()`) and preempt-disable depth: two
    loads of the CPU's own counters. Either being non-zero is a
    `ParkViolation`. It is counted, and reported once per requesting source
    location with the task, CPU, both counts and — through
    `set_park_syscall_hook`, which `userspace/` installs — the system call the
    task is in. `set_park_violation_hook` replaces the built-in line. Under
    the `kernel-test` feature it is a panic unless the test armed
    `__test_expect_park_violation`. A switch-out made inside a nested executor
    round is not judged: the enclosing frame's state is counted on the same
    CPU and stays there with it.
  - Involuntary preemption of a kernel continuation is refused while the
    reader nesting is non-zero (it is already refused while preemption is
    disabled). The request stays pending and the next tick acts on it, as
    with Linux's non-preemptible `rcu_read_lock()`.

## 5. Architecture notes

### x86_64
- Preemption point via LAPIC timer (TSC-deadline) raising a reschedule IPI.
- `mwait`/`umwait` for idle with exit latency small enough not to hurt
  wake responsiveness.
- Topology discovery: CPUID leaves `0x0B` / `0x1F` (x2APIC topology);
  LLC info from leaf `4`; NUMA from ACPI SRAT.
- Hot-plug: startup IPI (INIT-SIPI-SIPI) for bring-up; `HLT` with
  IPIs disabled for park.

### aarch64
- User tasks run on every CPU (`enable_user_task_smp`), as on x86_64. What a task
  has in registers moves with it: general and FP/SIMD registers in its trap frame,
  `TPIDR_EL0` and the debug registers at the switch. EL1's control registers
  (`SCTLR_EL1`, `TCR_EL1`, `CPACR_EL1`) hold the same on every CPU, because a
  kernel context can carry `SCTLR_EL1` along. `kernel_switch` waits with a
  `DSB ISH` for the TLB and cache maintenance that the outgoing task issued.
- A system call runs with interrupts on. An abort is handled with them masked
  until it waits.
- Programs are told what all CPUs have in common (`AT_HWCAP`, and `CTR_EL0`, which
  traps and is emulated where the CPUs differ). It is settled when the last CPU
  of the boot is up, and no CPU runs a task before. A CPU that comes later and
  lacks any of it, or has fewer ASID bits, does not come online.
- Preemption via the generic timer.
- `WFI` in idle, `SEV` to wake remote CPUs.
- Topology discovery: `MPIDR_EL1` + ACPI PPTT / devicetree
  `cpu-map` nodes.
- Hot-plug: PSCI `CPU_ON` / `CPU_OFF` for the CPUs that PSCI starts
  (§3.5.1). A CPU that cannot be stopped is only parked for a system sleep.

## 6. Dependencies

- **Consumes:** `arch/` (timer, CPU pause, topology discovery, IPI,
  PSCI), `frame/` (enter_domain), `memory/` (task storage + NUMA-local
  per-CPU storage), `interrupts/` (timer IRQ, reschedule IPI),
  `capabilities/` (Stage 3 donation check; affinity and budget caps),
  `time/` (deadlines), `power/` (thermal/capacity feedback; never direct
  frequency-register access from scheduling policy).
- **Provides to:** every other subsystem (anything async); `power/`
  (CPU lifecycle and read-only demand/state observations for DVFS decisions);
  `rcu/` (`report_quiescent` hook at each poll boundary, `rcu_user_tick` at
  each timer tick from user mode).

## 7. Stage assignment

Stage 1: single-CPU cooperative executor; no preemption; static topology (n=1).
Stage 2: SMP with topology discovery, timer-driven preemption point,
NUMA-aware per-CPU state, CPU hot-plug (bring up APs).
Stage 3: direct context transfer, capability-checked donation, work
stealing, affinity honoured, `ResourceBudget` accounting.
Stage 4: CPU take-offline path for suspend/resume (with `power/`),
SMT-aware placement, deadline-ish realtime class.

## 8. Resolved decisions

### 8.1 Wake-overhead cap (resolved)

**Decision:** **2 µs** (≈ 6000 cycles at 3 GHz) is the budget
for a wake-and-poll round trip in the executor. Synchronous exclusive wakes may
use the bounded direct-handoff path above; other hot paths use Narf-Ring polling
on the consumer side. `donate_to` changes budget credit and queue position and
is not itself a context transfer.

The 2 µs cap is profile-tracked; `tracing/` emits
`scheduler.wake_latency` histograms and a CI gate fails if
the p99 regresses past 2.5 µs.

### 8.2 Priority taxonomy (resolved)

**Decision:** **fixed-priority levels with budget-based
preemption**, not CFS-shaped. Five classes:

```rust
pub enum SchedClass {
    Idle,         // background; preempted by anything
    Batch,        // non-interactive bulk work
    Default,      // ordinary kernel/user tasks
    Interactive,  // boosted for low-latency response
    Realtime,     // bounded latency; see §8.4
}
```

Within a class, scheduling is per-CPU FIFO with budget caps.
Inter-class is strict priority (Realtime preempts
Interactive preempts Default …).

### 8.3 Driver-domain vs user-task fairness (resolved)

**Decision:** **per-domain budget caps**. This is the aggregation target, not
yet an implemented root-pool mechanism. Each `DomainId` will get a budget pool
(configurable at boot and manifest-overridable per driver). Tasks attribute CPU
to their domain; a spendthrift domain is throttled, not its individual tasks.

Default budgets:
- `DOMAIN_FRAME / CAPS / MEMORY_MGR` — uncapped (TCB).
- Driver domains and ACPI (7) — 100 ms / sec / CPU each (tunable). ACPI
  slab quota is the default capped per-domain limit, root-raisable;
  namespace/result allocation is on the shared seam, not the ACPI slab.
- `DOMAIN_USERSPACE_K` — uncapped per-task; per-process caps
  set by `process/`.

### 8.4 E-core / P-core (resolved)

**Decision:** as Linux. CPUs have no class and tasks declare no
preference. A CPU has a capacity (§3, "CPUs of unequal capacity") or, on
parts with SMT, a core priority, and a task has the size that its load
average shows. An earlier version of this section planned a `CpuClass` in
`TaskSpec`. It was never built.

### 8.5 Gang scheduling (resolved)

**Decision (was open):** **no gang scheduling**. The current `donate_to`
operation transfers bounded budget credit and moves an already queued donee
to the head of its core-owned queue; it does not branch directly to the donee.
This covers the present IPC-pair priority-inheritance case without multi-CPU
coordinated dispatch. The synchronous-wake direct path is a single-CPU,
one-target transfer that returns either to the exact root once or to the root
executor, forces the next root yield through the executor, and remains subject
to the first-instruction domain-restore gate in §4; it does not coordinate a
gang.
Other producer-consumer pairs express cache locality via affinity hints.

Revisit if profiling shows specific pairs that lose >10% to
inter-CPU cache misses.

### 8.6 Realtime class shape (resolved)

**Decision:** **fixed-priority with deadline annotations and core-owned
period bandwidth**, not a claim of full Linux `SCHED_DEADLINE`. RT tasks use:

```rust
TaskSpec::realtime_periodic(runtime_cycles, period_cycles, deadline_cycles)
```

The deadline orders equal-priority realtime tasks. Runtime/period is strictly
enforced by the core. `spawn_realtime` requires a live
`Cap<CpuBudget, Spend>`, ceiling-rounds utilization, and atomically reserves it
against CPU, online-system, and capability-object-domain ceilings before the
task becomes visible. The admitted task is CPU-pinned and retains an RAII
reservation until its slot is destroyed. A label supplied through a generic
spawn path is demoted to `Default`; native service requires successful
admission. Linux FIFO/RR and `SCHED_DEADLINE` use the interface of §3, with
migration and queue-position rules of their own. This provides bounded
fixed-priority periodic service. A native task that needs the guarantees of
`SCHED_DEADLINE` does not get them from this class.

### 8.7 CPU hot-plug PKS coherence (resolved)

**Decision:** **AP bring-up sequence includes a PKS-init
barrier** before the AP is marked ready. Sequence:

1. AP boot trampoline: enable PKS (`CR4.PKS=1` on x86_64;
   equivalent MTE init on aarch64).
2. Initialise per-CPU `current_domain = DomainId::FRAME`
   and write the corresponding PKRS / TCF.
3. Issue a memory fence visible to the BSP.
4. BSP polls a shared `online_count` until the AP has
   completed steps 1-3.
5. Only then is the AP accepted into the run-queue
   shuffler.

This guarantees that any task migrated to the new AP sees a
coherent domain-rights state from the first instruction.

## 9. ABI versioning

`scheduler/` exports through SDK at `@v0`:
- `spawn`, `spawn_with_spec`, `spawn_stackful_with_spec`,
  `try_spawn_stackful_with_spec`, `spawn_user`.
- `run_until_empty`, `yield_now`.
- `Scheduler`, `RunQueue`, `TaskHandle`, `TaskMeta`, `WorkKind`, `SchedClass`,
  `TaskQueueEvent`, `TaskEnqueueReason`, `TaskDequeueReason`, `CpuState`,
  `CpuStateChange`, `CpuIdleMeta`, `cpu_state`.
- `ResourceBudget`, `PeriodBudget`, `BudgetView`, `BudgetEligibility`.
- `spawn_realtime`, `spawn_realtime_with_options`, `AdmissionError`,
  `RealtimeBandwidth`, `realtime_bandwidth`.
- `CpuDemand`, `cpu_demand`, `InterruptKind`, `interrupt_account_enter`.
- `PreemptGuard`, `preempt_disable`, `preempt_count`.
- `Cap<Task, _>`, `Cap<CpuBudget, _>`.

Task waking and IRQ integration follows
`interrupts/spec` §8 (`wait_for_irq`'s waker contract).

`SCHEDULER_ABI_MAJOR = 1`, `SCHEDULER_ABI_MINOR = 4`.

## 10. Open implementation gates

- MTE allocation-tag ownership on aarch64 (switch/vector state preservation is
  complete; enforcement is structural until the allocator is tag-aware).
- Adoption audit for arbitrary kernel-mode user-continuation preempt guards.
- NMI/FIQ entry wiring and a bounded softirq execution policy.
