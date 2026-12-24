# Authoring a scheduling policy

> Status: **draft**. Companion to [`spec.md`](spec.md) and
> [`preemption.md`](preemption.md). Covers the pluggable `Scheduler` trait in
> [`scheduler/src/policy.rs`](../src/policy.rs): what a policy owns, what the
> core owns, the method contract, and how to add a new policy without bolting
> hacks onto the core. Worked examples: `FifoScheduler` (naive) and
> `EevdfScheduler` (default, eligibility-based).

## 1. The core/policy split

The executor is deliberately factored so that **mechanism** lives in the core
(`lib.rs` / `stackful.rs`) and **policy** lives behind the `Scheduler` trait.

- **Core owns** (a policy cannot and must not reimplement these): the per-CPU
  ready `VecDeque<TaskSlot>`, admission/park/wake transitions, work-stealing and
  migration, CPU hot-plug, time-slice/tick preemption at CPL3, budget throttling
  and eligibility tiers, the bounded synchronous-wake batch (one fixed root,
  one target at a time, at most 64 exact-root returns), and the run-time
  *accounting* every policy needs (a task's
  accumulated virtual runtime
  — see §4). Accounting is core-owned because
  it is charged on the hottest path (once per dispatch) and every policy reads
  the same numbers; duplicating it per policy would add a virtual call to that
  path for no benefit.
- **Policy owns** the *decisions*: which runnable slot to run next
  (`pick_next`), and whether a wake should preempt the running task
  (`wakeup_preempt`). Policies are pure readers of core-published metadata.
  `pick_wakeup` optionally changes selection using `TaskMeta::wake_reason`.
  `on_task_runtime` supplies charged execution for policy-private state; the
  common clock, virtual-runtime and bandwidth accounting remain core-owned.

**Rule of thumb (do not add hacks):** if a policy needs information or a
decision point the trait does not expose, **add a method or a `TaskMeta` field
to the trait**, with a default that preserves existing behavior — do not reach
around the seam with a global flag, a side table keyed by task id, or a
special-case in the core. The trait is the contract; grow it deliberately.

## 2. The `Scheduler` trait

```rust
pub trait Scheduler: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    fn pick_next(&self, cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle>;
    fn pick_wakeup(&self, cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> { None }
    fn pick_boosted(&self, cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> { None }
    fn on_task_runtime(&self, cpu: CpuId, runtime: TaskRuntime) { }
    fn wakeup_preempt(&self, ctx: &CpuSchedContext, queue: &RunQueue<'_>) -> bool { false }
    // lifecycle (all defaulted): on_install, on_cpu_attach, on_cpu_detach,
    //                            on_task_queue_event, on_cpu_state_change, on_uninstall
}
```

### `pick_next` — required
Choose one runnable slot from `queue`. The **core validates** the return: a
`None`, a stale handle, or a task below the highest available eligibility tier
falls back to the first candidate in that tier (`pick_next_slot`,
`policy.rs`). A policy therefore *cannot* strand core-owned or throttled work,
and need not re-check throttling itself beyond the `TaskMeta.budget_state`
eligibility it is handed. Keep it a single O(n) scan over `queue.iter_meta()`;
allocation, locking, or re-entering the scheduler from here is forbidden.
The built-in class/FIFO path may select an exact, awake synchronous-handoff
buddy before this scan only when the task has no periodic budget. Such a task
is necessarily in the highest core eligibility tier; periodic-budget tasks and
external policies still take the ordinary validated path. `ClassScheduler`
also falls back when a higher-class task is awake, and the ordinary path applies
the buddy only within the class selected by strict class ordering. A per-CPU
class bitmask is a conservative guard only: admission and migration publish a
class before its slot becomes visible, and bits remain sticky so a race cannot
create a false negative. A stale higher-class bit only forces the validated
path.

Before returning through the executor, the core may directly enter that exact
wakee only for the built-in class/FIFO/EEVDF policies and a default-class,
normal-priority stackful task with no period, budget cap, or donation. A local
target remains resident under a home-run-queue claim. A remote target stays on
its authoritative home and runs through ordinary executor dispatch; direct
handoff never rehomes a task across run queues. Target runtime is charged back
to its own virtual runtime. External and wrapper
policies are never bypassed: their wakees return through `pick_next` so policy
observation and ordering remain complete.

For an exact synchronous wake of a sleeping direct-eligible partner on another
CPU, the core may make a non-blocking attempt to move the queued wakee to the
waker's CPU when both source and destination use the built-in class/FIFO
policies and the destination has no other runnable peer. This is the Linux
`wake_affine_idle(..., sync)` `rq->nr_running == 1` direction (NARF's running
waker is temporarily off-queue): the sleeping
slot moves, never the currently executing continuation. Failure may instead
request that the running direct-eligible waker join the wakee's authoritative
home after the waker returns to the executor. Both `WF_SYNC`-shaped placement
paths revalidate live hard affinity and CPU lifecycle state and use the same
core-owned migration enqueue as every other allowed move; the destination
still dispatches through `pick_next`. The exact wake also suppresses the
generic idle-sibling pull hint, which would let a thief split the pair that
co-location and the urgent buddy are establishing.

### `wakeup_preempt` — defaulted, opt-in

The target CPU invokes `wakeup_preemption(ctx, queue)` after activating pending
wakes at a safe user return. Its default implementation adapts the boolean hook.
A policy can instead return `WakePreemption::After(elapsed_cycles)` to retain a
check until slice protection expires. The task stores that deadline locally;
ordinary returns test it in O(1), and a new dispatch clears it. No recovery
timer is introduced. `CurrentTask` includes the dispatched priority.

The boolean hook returns `true` when a runnable peer should preempt the current
task, and defaults to `false`. Class and EEVDF implement protected wake
preemption; FIFO retains its default. The queue is inspected when activation
adds runnable work or a retained policy deadline becomes due. An activation
node belonging to the currently claimed direct-handoff task does not trigger a
queue-policy scan merely to rearm that same task.

### `pick_boosted` — defaulted, opt-in
Name a task to run ahead of its turn. The core asks before `pick_next`, and
validates the answer the same way. A run granted like this costs less virtual
runtime and moves `VFLOOR` to a base slice behind it at most, so the policy has to limit how often it
answers. `on_task_runtime` reports each such run as `DispatchReason::Boost`.
Only the boost policy uses it (§5.1).

### Lifecycle hooks — defaulted
ClassScheduler uses per-task blocking-I/O wake metadata with a
CPU-time credit ledger, owned by its implementation in `policy/blocking.rs`.
It spends preferred execution, retains overshoot debt and repays it with
ordinary execution, capped at one fair-share quantum. The core validates the preferred
handle and reports the charged span and whether preference was granted.
Every granted dispatch spends credit, even when already first in ordinary
queue order. The burst cap is one fair-share quantum (a quarter of a default
task slice). A delegating policy must
forward runtime and lifecycle hooks along with `pick_wakeup` to preserve ClassScheduler's credit accounting.
`pick_wakeup` preserves ordinary policy fallback, class/priority and throttle
checks. Per-task metadata retains simultaneous wakes; no single next-buddy id
can overwrite another receiver. Other policies retain their defaults.

`on_install`/`on_uninstall`, `on_cpu_attach`/`on_cpu_detach`,
`on_task_queue_event`, `on_cpu_state_change`. Serialized with `pick_next` on
their CPU. Observational: must not allocate, block, or re-enter policy
installation. Use these for policy-internal per-CPU bookkeeping if a policy
maintains any (EEVDF does not — it derives everything from core metadata).

## 3. `TaskMeta` — what a policy may read
`RunQueue::iter_meta()` yields `(TaskHandle, TaskMeta)`. `TaskMeta` projects the
private `TaskSlot` so policy code never sees its body. Fields relevant to a
policy: `runnable`, `priority` (lower `raw()` = scheduling-higher), `sched_class`,
`deadline` (RT), `budget_state.eligibility` (`Eligible`/`Borrowable`/`Throttled`),
and **`vruntime`** (§4). Add a field here (and copy it in `from_slot_at`) when a
new policy needs a new signal.

## 4. Virtual runtime (core-owned accounting)
Each `TaskSlot` carries a `vruntime`. The core charges it at the two
dispatch sites in `lib.rs` (`poll_one_round`, `run_until_empty`) with the
`elapsed` value already computed there for slice accounting, weighted as
Linux `calc_delta_fair`: `vruntime += elapsed * NICE_0_LOAD / weight`, where
`weight` is `sched_prio_to_weight[nice]` for the fair classes,
`WEIGHT_IDLEPRIO` (3) for the idle class, and neutral (1024) for realtime,
whose ordering never reads vruntime. Direct-handoff service folds at the
same weight. A parked task's `vruntime` is frozen (it is not charged while
it is not running), which is exactly the "sleeper credit" that lets an
eligibility policy react to a just-woken task. Per-CPU `VFLOOR[cpu]` tracks
the maximum vruntime dispatched in each class (a boosted run counts less a base
slice, §5.1), so a long sleeper's credit can
be clamped to one base slice of real time (`VFLOOR - BASE_SLICE * NICE_0_LOAD /
weight`, Linux `place_entity()`'s lag clamp) and cross-CPU origin skew
after a steal can be renormalized in core (policy never writes slots).
`VFLOOR` below means the floor of the task's own class.

Classes have separate floors because virtual runtime only orders tasks of one
class, while a higher class can hold the CPU for any length of time. With a
common floor, that time would place each waking task behind the peers in its
class that stayed runnable. A class change therefore moves the task from one
clock to another, and carries over at most one base slice of lag either way.
The idle class's floor also advances with `Batch` and `Default` service, which
is what its tiny share (§5) is measured against.

The sleeper clamp is written to the slot, once per sleep
(`TaskSlot::place_after_sleep`), as `place_entity` writes `se->vruntime`.
A view of it on the policy side is not enough: such a bound moves with the
floor, so a runtime left N seconds behind would keep winning the
pick until the task had run for N seconds, starving everything else in its
class. `WakeCell::slept` records the sleep, because a task that blocks around
a direct handoff is not parked: the root's slot stays with its executor, and a
target's may stay in `READY`.

A task that stays runnable on its CPU keeps the lag it is owed, up to twice its
request slice and at least twice the executor's default slice of real time
(`eevdf::lag_limit`; the size is that of Linux `update_entity_lag`). The pick
reads its runtime within that bound, and its dispatch stores it.
Tasks that take turns never reach that. A task that `cpu.idle` or an exhausted
`cpu.max` holds back would: it stays runnable throughout, and its peers would
otherwise wait for it to catch up.

The floor also follows a stackful task that runs alone. Once its slice is used
up and nothing else can run, the task keeps the CPU without a new dispatch, so
the tick raises the floor to the runtime it has reached
(`advance_lone_vfloor`; Linux `update_curr` on the tick, with
`avg_vruntime` counting `rq->curr`). Otherwise a task placed there later
would be owed all the time that the other had run alone. The time counted
leaves out interrupts and never exceeds what the executor will charge.

A nice change reweights the entity preserving its lag in real time: the
virtual lag against `VFLOOR` scales by `old_weight / new_weight` (Linux
`reweight_entity` + `place_entity`), on both the `sched_setattr`/`setpriority`
refresh path and the cgroup `cpu.weight` priority path.

## 5. Weighted EEVDF and its Linux lineage
`EevdfScheduler` adapts Linux `kernel/sched/fair.c` weighted accounting
(tracker #3711, defect 1: nice was previously a tiebreak only):

- **Virtual deadline:** `d = ve + slice * NICE_0_LOAD / weight`, where
  `ve = max(vruntime, VFLOOR - lag_limit)` (§4) and `slice` is the entity's
  request — a custom
  `sched_setattr` slice, else the fair base slice (`sched/base_slice_ns`)
  for a user task, else the `BASE_SLICE` horizon for a kernel task. The
  request travels on `SchedRow::slice_cycles`; the runner's protected
  deadline is published in `CurrentTask::vdeadline` at dispatch.
- **Pick:** within the top budget eligibility tier and class, choose the
  earliest virtual deadline among *eligible* entities — `ve` at or below
  the weight-weighted average `V = sum(w_i * ve_i) / sum(w_i)`, i.e. lag
  `V - ve >= 0` — with nice only as the final tiebreak. An ineligible
  high-weight entity with an early deadline does not jump an eligible
  peer. Two allocation-free O(n) scans: the winning group's weighted
  sums, then the eligible deadline minimum.
- **Wake:** the runner keeps a protected slice of one request slice from
  its dispatch (Linux `set_protect_slice`/`protect_slice`,
  `RUN_TO_PARITY`), its virtual clock advancing at its own weight. Inside
  it no fair peer preempts, whatever the eligibility comparison says;
  nice is not a strict priority here, so a low-nice peer waits out the
  slice and a high-nice peer is weighed rather than ignored. Past it,
  follow `vruntime_eligible` and `pick_eevdf`: include the runner's
  elapsed service when computing runnable eligibility; an ineligible
  runner yields at once; an eligible runner whose request has expired
  competes with eligible peers by deadline. ClassScheduler applies this
  rule only within its strict class/priority tier, so a higher class or
  priority still preempts at once; equal-priority realtime FIFO/RR order
  remains intact.

  Protection comes before eligibility because of how sleepers are placed.
  Linux places a waking task by the lag it had when it left the queue
  (`place_entity`), so a peer that slept while the runner served its slice
  does not make the runner ineligible, and `pick_eevdf` can test eligibility
  first. NARF keeps a parked task's runtime frozen (the bounded sleeper
  credit above), so that same service does count against the runner: testing
  eligibility first preempted the waker of every synchronous exchange as soon
  as it had run a little longer than its partner. The cost of the order
  chosen is that a peer which really is owed service waits up to one
  request slice, where Linux would let a positive-lag task preempt.
- **Deferred check:** inside the protected slice the next boundary is its
  end; past it, the first cycle at which current becomes ineligible.
  Weighted eligibility compares exact sums, without rounding the average,
  and the virtual boundary is converted back to real elapsed cycles at
  the runner's weight. `After` remains a request for the core's existing
  safe-boundary recheck; it does not arm a new timer.

In the wake decision, both sides use the bounded credit of a sleeper,
`v_eff = max(vruntime, VFLOOR - BASE_SLICE * NICE_0_LOAD / weight)`. The pick
must not: that bound is smaller than an ordinary request slice, so a task that
waits for its turn would see its deadline move along with the floor and could
wait for seconds beside peers of another weight or slice. NARF does
not yet provide Linux's group runqueue hierarchy (cgroup `cpu.weight`
still collapses to a per-task nice), persistent per-entity deadlines and
lag, or an augmented runqueue tree; the native classes also remain strict
above the fair group, so `Batch`/`Idle` peers do not compete with
`Default` work even though Linux folds `SCHED_BATCH`/`SCHED_IDLE` into
the fair class. `BASE_SLICE` remains derived from
`DEFAULT_SLICE_CYCLES`. Existing core budget, class, affinity and safe
context-switch checks remain authoritative.

### 5.1 The boost policy
`sched_policy=boost` (`boost.rs`) is EEVDF with a preference for tasks that use
little CPU: a desktop's compositor beside a build. It is off unless selected.
The numbers below are defaults, and most of them can be tuned (last paragraph).

**What earns a boost.** The core keeps two averages per task of the share of
time that it is on a CPU, on the PELT series (`pelt::Share`). They rise while it
runs, fall while it sleeps and stand still while it waits for a CPU, so that a
long queue does not make every task look light.

| Average | Half-life | Use |
|---|---|---|
| slow | 128 ms | below 1/4, 1/8, 1/16 it earns level 1, 2, 3 |
| fast | 8 ms | a boosted task is judged on it, at twice those limits |

When the fast average reaches 1/2 the boost ends and the slow one is raised to
match. While boosted, a task's level follows the fast average alone: one that
earned level 1 is at level 3 after a sleep long enough. A light task that turns
heavy therefore loses its boost after about 8 ms of running, and needs to sleep
for 128 ms or more in all to earn it again.
A new task starts at level 0 with its parent's slow average, or 1/4 if that is
more. Level 0 always applies to kernel tasks, every class but `Default`, nice
above 0, `SCHED_BATCH` and `cpu.idle` groups. The averages move with a task from
CPU to CPU. Runs and sleeps are measured at the context switches and the wake
stamp, where run delay is, because a direct handoff can hide a whole sleep from
the run queue.

**What a boost does.** All of it needs credit (below), and a virtual runtime of
at most one base slice past the queue's weighted average (`reach`; never more
than `DEFAULT_SLICE_CYCLES`, whatever the base slice).
- A wakee interrupts a runner of a lower level at once.
- The pick takes the highest level first, then the earliest virtual deadline,
  within the budget tier, class and `cpu.idle` group that EEVDF would pick from.
- The run is charged at 1/4, 1/16 or 1/64 for level 1, 2 or 3, for up to one
  base slice. Quotas, load tracking and CPU time count it in full.
- The slice halves with each level, but no level takes it under
  `EEVDF_BASE_SLICE`.
- `VFLOOR` follows a boosted run one base slice behind. A light task that has a
  CPU to itself is boosted at every wake, and a floor that did not follow would
  put a task that joins it far behind.
- An executor round that runs only kernel tasks, as a wait inside the kernel
  does, takes a kernel task whenever one without a period budget can run.

**What limits it.** Each CPU has a credit of at most two base slices. Boosted
runs spend their real time, and may leave a debt. Other runs refill it with
theirs, and an idle CPU fills it. Without credit the policy is EEVDF with
shorter slices, so boosted runs get no more than about half of a CPU that others
want. Every other task makes progress at least as EEVDF gives it on the rest.

**Saturation.** Two measures, for two effects:
- **This CPU's queue** sets the slice: 8 ms shared by its runnable tasks, between
  one tick and `base_slice_ns`. Slices end at ticks, so each is set 1/8 tick
  under a whole number of them. With `hrtick` it needs no rounding. A slice set
  with `sched_setattr` stays as it is.
- **The system's load** sets the refill of the credit: at 3 or more runnable
  tasks per online CPU, averaged with a half-life of 16 ms, other runs refill a
  quarter of their time, until the average is below 2.25. Boosted runs then get
  about a fifth of a busy CPU this way.

**Direct handoff.** A synchronous wake still switches straight to its wakee. A
block or a yield goes through the executor while a boosted task waits and there
is credit, because the direct path takes the head of the queue. So does the
return to a boosted root, which charges the run and decides on the next.
The target of a direct switch keeps the slice of its last executor dispatch.

**Tuning.** `/sys/kernel/debug/sched/boost/` has a file per value
(`boost/tunables.rs`). A new value takes effect at the next pick, charge, context
switch or sample of the load, and stays when the policy is switched off and on.

| File | Default | Range | What it sets |
|---|---|---|---|
| `fast_half_life_ns` | 8000000 | 1 ms to 1 s | how fast a boost is lost |
| `slow_half_life_ns` | 128000000 | 1 ms to 1 s | how fast one is earned |
| `light_pct` | 25 | 1 to 40 | the CPU use, in percent, to stay below for level 1; a half and a quarter of it for levels 2 and 3, and twice it ends a boost |
| `discount_shift` | 2 | 0 to 3 | each level divides the price of a run by two to the power of this |
| `credit_ns` | 5000000 | 0 to 100 ms | the most boosted time that a CPU can save up; 0 turns boosts off. Until it is written it is two base slices, up to 100 ms |
| `refill_pct` | 100 | 0 to 100 | how much of the time of other runs refills the credit |
| `saturated_refill_pct` | 25 | 0 to 100 | the same under saturation |
| `round_ns` | 8000000 | 1 ms to 100 ms | the time to serve each runnable task of a CPU once |
| `min_slice_ns` | 1000000 | 1 tick (0.1 ms with `hrtick`) to 100 ms | the shortest slice before a level halves it, rounded up to whole ticks without `hrtick` |
| `saturated_load_pct` | 300 | 100 to 10000 | runnable tasks per 100 CPUs from which the system is saturated |
| `saturated_exit_pct` | 75 | 1 to 100 | the percentage of that load below which it no longer is |

A value outside its range is refused with `EINVAL`, and one that does not fit
64 bits with `ERANGE`. The ranges keep what
everyone's progress rests on, in any combination: other runs never refill more
than the time they took, so boosted runs stay at about half of a contended CPU;
the credit is at most 100 ms, so a burst of boosted runs lasts no longer than that
and the run that uses it up; a task that runs all
the time loses its boost, since `light_pct` ends it at 80% or below; and no slice
is zero or longer than the base slice. `reach` is not tunable. The floor follows a
boosted run at that distance, and tasks that wait are pulled along at their lag
limit, twice the default slice or more. With a longer reach the average would
follow the boosted task, and others could wait without end.

## 6. Selecting a policy
`install_scheduler(&cap, impl)` performs a cap-gated rolling swap;
`current_scheduler_name()` reflects the active policy. Boot arg
`sched_policy=<fifo|priority|class|eevdf|boost>` and the writable debugfs
`sched/policy` knob select among the built-ins. The debugfs knob writes
through `install_builtin_policy(name)` — the same rolling swap, restricted
to the five built-ins, with unknown names refused (`UnknownPolicy`) before
any state changes; it mints no capability (see #2683 for the open
cap-gated-path design point). The default (installed by
`install_default_if_unset`) is `eevdf` (Phase-5 flip, 2026-12-13,
resolving #3137; the direct-handoff gate admits EEVDF, so #3112's pipe
sync handoff stays on); `class` remains selectable, and `fifo` remains
available as the naive, zero-accounting reference and for A/B
measurement. The writable debugfs `sched/steal_strategy` knob likewise
selects among the built-in steal strategies
(`numa-aware|llc-aware|pick2|random`) via
`install_builtin_steal_strategy(name)`, unknown names refused.

## 7. Checklist for a new policy
1. `impl Scheduler`; keep `pick_next` a single allocation-free O(n) scan.
2. Read only `TaskMeta`; if you need a new signal, **add a `TaskMeta` field or a
   trait method with a default** — do not add a core special-case.
3. Unit-test the decision as a **pure free function** (see
   `syscall_exit_yield_decision`'s test in `stackful.rs`): futex-spinner →
   preempt, balanced-peer → no de-batch, woken-hog → no starvation of others.
4. Validate throughput/latency with the A/B matrix (stress-ng
   futex/pipe/sem/switch/msg + `redis-bench` + `mt-echo-bench`) — redis
   pipelining is the canonical de-batch canary (a prior wake-next buddy dispatch
   was reverted, #235, for exactly this).
5. Land behind a flag/selectable first; flip the default only after the A/B.


## Live user FIFO/RR policies

The boot default is `EevdfScheduler`. Linux policy setters publish core-owned
user configuration after credential checks. FIFO/RR outrank ordinary work and
retain a stable `TaskMeta::rt_order`; the core also validates this RT contract
for external policies. An equal-priority wake cannot jump an older FIFO turn.
Actual wake/yield and RR exhaustion rotate; involuntary preemption retains the
turn and RR credit. Shared per-CPU RT budget eligibility is authoritative for
all policies and cannot be replenished by queue events or callback selection.
See scheduler `spec.md` §3 for authority, inheritance and migration contracts.
