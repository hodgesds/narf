# rcu — Specification

> Status: **v1.0** (Stage 4 design lock). v0.1 outlined QSBR
> + sleepable readers; v1.0 locks the IRQ-context policy, the
> sleepable-scope granularity, the per-domain reclamation
> fairness, and the priority-inversion handling.
>
> **Name vs. mechanism.** The folder is `rcu/` because engineers search
> for "RCU" when they want this shape. The underlying mechanism is
> **epoch-based reclamation** (with QSBR, hazard-pointer, and sleepable
> variants). This spec never relies on preemption boundaries as grace-
> period markers — NARF is async, so poll boundaries are the natural
> quiescent states.

## 1. Purpose & scope

**Owns:**

- `ReadGuard` / `Atomic<T>` / `Owned<T>` / `Shared<'g, T>` primitives.
- Grace-period / epoch machinery.
- Four reclamation variants:
  - **QSBR** — quiescent-state-based; readers are free, writers wait
    for the executor to announce quiescence at every poll boundary.
  - **Epoch** — crossbeam-style; cheap read-side (one atomic per pin).
  - **Hazard pointers** — per-reader slots announcing currently-held
    objects; bounded reclamation latency.
  - **Sleepable** — readers may `await` while holding a reservation;
    analogous to Linux SRCU but async-native.
- `defer_drop` queues, drained per domain.
- Executor integration hook (`report_quiescent`) called at every
  `Future::poll` boundary.

**Does NOT own:**

- General allocator — `memory/`.
- Lock primitives (Mutex, RwLock) — those live in `lib/` / `std` with
  `no_std` adaptations; this spec provides an *alternative* pattern,
  not a replacement for all locks.
- Specific data-structures (hash maps, tries) — consumers build them
  using the primitives here.

## 2. Assumptions

- `scheduler/` can call `rcu::report_quiescent()` at each poll
  boundary (it is free — one per-CPU `fetch_add`).
- `memory/` can allocate per-CPU and per-domain storage for epoch
  counters and `defer_drop` queues.
- `time/` provides a monotonic clock for sleepable-RCU reader-timeout
  enforcement.
- `capabilities/` exists but this subsystem deliberately needs *no*
  cap gate on reads (the guarantee is safety, not authorisation).
  Sleepable reads do need a cap — see §3.5.

## 3. Public interface

### 3.1 Core types

```rust
pub struct ReadGuard<'g>;                  // pins current epoch; !Send
pub struct Owned<T>;                       // exclusively-owned allocation
pub struct Shared<'g, T>;                  // tied to a ReadGuard's lifetime

pub struct Atomic<T>;                       // epoch-collected pointer cell
impl<T> Owned<T> {
    pub fn try_new(value: T) -> Result<Self, alloc::alloc::AllocError>;
}
impl<T> Atomic<T> {
    pub fn try_new(value: T) -> Result<Self, alloc::alloc::AllocError>;
    pub fn load<'g>(&self, g: &'g ReadGuard) -> Shared<'g, T>;
    pub fn store(&self, owned: Owned<T>, g: &ReadGuard);
    pub fn clear(&self, g: &ReadGuard);      // empty publication, no allocation
    pub fn compare_and_set<'g>(
        &self, expected: Shared<'_, T>, new: Owned<T>, g: &'g ReadGuard,
    ) -> Result<Shared<'g, T>, (Owned<T>, Shared<'g, T>)>;
}

pub fn pin() -> ReadGuard<'static>;        // QSBR / epoch variant
pub fn defer_drop<T>(owned: Owned<T>, g: &ReadGuard);
pub fn sync() -> impl Future<Output = ()>; // wait one grace period
pub async fn barrier();                    // wait for every pending destructor
pub fn stalled_cpu_mask(now_ns: u64, threshold_ns: u64) -> u64;
```

`'g` ties `Shared<'g, T>` to the guard; the borrow checker forbids
keeping it past `drop(g)`. UAF is a compile error for well-typed
consumers.

`try_new` returns allocation failure instead of invoking the allocation-error
handler; its consumed value is dropped on failure. `clear` atomically publishes
an empty cell and retires its previous node through the same grace-period
protocol as `store`. Clearing an already-empty cell is a no-op, and neither
clearing nor retiring allocates. This permits close/exit paths to withdraw
lookup metadata even when no new node can be allocated.

`stalled_cpu_mask` is an allocation-free watchdog snapshot. Bit `N` is set
when active CPU `N` has not reported a QSBR quiescent boundary within the
requested interval; inactive CPUs are omitted.

### 3.2 Variant selection

```rust
pub enum ReclamationPolicy { Qsbr, Epoch, Hazard, Sleepable }

pub struct Collector<P: Policy>;           // optional per-structure override
```

Global default per call site is chosen by the consumer; NARF picks:

| Consumer / data                                  | Variant          |
| ------------------------------------------------ | ---------------- |
| `capabilities/` cap-table lookup                 | **QSBR**         |
| `tracing/` probe-site table                      | Epoch            |
| `interrupts/` IRQ routing table / UITT           | **QSBR**         |
| `time/` clocksource current-best pointer         | **QSBR**         |
| `filesystem/` dentry-equivalent cache            | **Sleepable** (§3.5) |
| `drivers/` driver registry                       | Epoch            |
| Long-lived structures with many pointers         | Hazard           |

### 3.3 QSBR (default hot-path variant)

- Every kernel task is a Future. The executor calls
  `rcu::report_quiescent()` at every poll boundary — O(1), typically
  one per-CPU atomic store.
- `pin()` bumps a per-CPU "reader-in-flight" counter; dropping the
  guard bumps it down. **Read path is nearly free.** Preemptible kernel
  code can be moved to another CPU between any two instructions, so
  `pin()` masks interrupts while it looks its CPU up and bumps the
  counter; the guard keeps the CPU it is counted on. For the same reason
  a deferred-drop list is looked up with interrupts masked, and a
  grace-period wait reports its CPU with them masked. The list has a lock
  of its own, which another CPU takes only to take over the entries of an
  offline one or for a barrier (§3.7). An NMI handler that retires an object
  only tries that lock (§3.7).
- `sync()` samples the global epoch, then awaits until every CPU has
  passed a quiescent boundary beyond that epoch. Written as:

  ```rust
  let target = global_epoch.fetch_add(1, Release);
  loop {
      if all_cpus_past(target) { break; }
      yield_once().await;      // scheduler re-polls us
  }
  ```

- **Strict rule for QSBR readers: you may not `await` inside a read
  critical section.** The executor treats an `await` as a quiescent
  state; doing so while holding a `ReadGuard` would allow reclamation
  under your feet. The Rust type system enforces this by making
  `ReadGuard` `!Send` *and* making the sleepable path a different type
  (§3.5).
- **Bounded grace-period detection.** If any CPU has not reported
  quiescence within a configurable window (default 100 ms),
  `rcu/` emits a `tracing/` event at `warn` and starts incrementing
  a `stuck_quiescent_cpu` counter per CPU. At 1 s a `critical`-severity
  event fires with the offending CPU's current task ID. This catches
  infinite-loop Futures and CPUs that never enter the poll loop —
  without detection, reclamation stalls indefinitely with no visible
  symptom until memory pressure surfaces it.
- **Expedited grace periods** (`sync_expedited()` /
  `sync_expedited_until(deadline)`, Linux `synchronize_rcu_expedited`):
  the waiter marks every other CPU still behind the target and interrupts
  it through the hook `set_expedite_kick(fn(u64 cpu_mask))` that
  `interrupts/` installs (x86 reschedule vector, aarch64 resched SGI),
  re-kicking each `EXPEDITE_REKICK_NS` (1 ms) while any lags. The
  target's handler calls `take_expedite_request()` and, when it returns
  true, `resched_current()`, so quiescence is reported at that CPU's next
  poll boundary or user-mode tick report (§3.7). Quiescence is
  never reported from an interrupt handler. The same marks and interrupts
  serve a grace period that deferred drops have waited for too long
  ("Overdue grace periods", §3.7).
- **Grace-period mode** (`rcu::gp_mode`, Linux `rcu_expedited` /
  `rcu_normal`): `sync()`/`sync_until`/`SyncFuture` take the expedited
  path while `rcu_expedited != 0`; `rcu_normal != 0` forces every wait,
  explicit expedited ones included, onto the normal path. The choice is
  one relaxed byte load per wait. `set_expedited` / `set_normal` back
  `/sys/kernel/rcu_expedited` and `/sys/kernel/rcu_normal`;
  `apply_boot_params(cmdline)` reads `rcupdate.rcu_expedited=`,
  `rcupdate.rcu_normal=` and `rcupdate.rcu_normal_after_boot=`, and
  `end_inkernel_boot()` (called as PID 1 is prepared) applies the last.
  LINUX-GAP: boot-time grace periods are not expedited by default.

### 3.4 Epoch variant

- Functionally identical to crossbeam-epoch: each reader's `pin()`
  pushes a snapshot of the global epoch into a per-thread slot;
  writers advance the global epoch and reclaim anything queued in
  epochs ≥ 2 behind every thread's snapshot.
- Read-side cost: one atomic load + one atomic store on pin, one
  atomic store on drop.
- Writer cost: proportional to number of per-thread slots.
- Used where poll-boundary QSBR doesn't apply naturally (e.g. inside
  interrupt handlers that don't go through the executor).

### 3.5 Sleepable variant (SRCU-analogue)

The feature you asked for. Readers may hold a reservation *across*
`await` points; writers wait for those reservations to release, up
to a configurable timeout.

```rust
pub struct SleepableReader;                 // cap-gated; Send + pinning a scope
pub struct SleepableGuard<'a>;              // !Send but Future-safe
pub type SleepableCap = Cap<rcu::SleepableReader, Read>;

pub fn sleepable_read(cap: &SleepableCap) -> SleepableGuard<'_>;  // cheap
pub fn sleepable_sync(scope: SleepableScope) -> impl Future<Output = SyncOutcome>;
```

Semantics:

- A **scope** is the unit of sleepable-RCU concurrency. Each call
  site that uses sleepable-RCU creates a scope (a counter + a
  per-scope reader census) at init time. Scopes are isolated: a sync
  on scope X does not wait for readers in scope Y.
- `sleepable_read(cap)` returns a guard tied to the scope. The caller
  may `await` anything while holding it. Loads through the scope's
  `Atomic<T>` pointers remain safe.
- `sleepable_sync(scope)` waits until every currently-held
  `SleepableGuard` on that scope has been dropped, *or* the
  per-scope deadline expires (default: configurable, typically 250 ms
  for filesystem-scale scopes, tighter for hot paths).
- On deadline expiry, `SyncOutcome::Timeout(set_of_delinquent_tasks)`
  is returned. The writer decides: escalate (cap-revoke the
  offenders), log-and-retry, or panic per policy.

Cap requirement:

- `SleepableCap` is minted by the scope owner. This prevents a
  misbehaving user task from holding a sleepable reservation
  indefinitely and stalling writers. Every scope has a per-cap
  **budget** (max simultaneous reservations, max duration). Budget
  violation → the cap is auto-revoked (see `capabilities/` §3).

Scope granularity (resolves an open question):

- **`filesystem/` uses one scope per mount point**, not per FS driver
  and not per VFS instance. SRCU practice in Linux has settled on
  per-mount: a driver serving 100 mounts with one scope serialises
  all their syncs, which is unacceptable. Per-mount scope is the
  default; subsystems with different scaling characteristics
  document their own scope strategy (e.g. `interrupts/` uses one
  scope per IRQ-routing-table generation).

Rust invariants:

- `SleepableGuard<'a>` is `!Send` across an async task (to keep it on
  one CPU, simplifying epoch tracking) but *is* allowed to live
  across `.await` — this is the whole point.
- Reference material borrowed from the scope uses a separate
  lifetime; the guard's drop runs scope-accounting but doesn't
  generally reclaim by itself (reclamation is batched at
  `sleepable_sync`).

Key differences vs. Linux SRCU:

- **Async-native timeout.** Linux SRCU waits unbounded; NARF returns
  a `Timeout(…)` so the writer is never wedged by a buggy reader.
- **Cap-gated.** Long-held readers need explicit authority.
- **Per-scope budgets.** A misbehaving scope can't starve the rest
  of the kernel.
- **Compile-time guard discipline.** Classic SRCU API is pair-of-
  function-calls; NARF's is RAII so forgetting to release is a
  linter error (`#[must_use]`).

### 3.6 Hazard pointers

Optional third variant where:

- Each reader has a small fixed array of slots it can publish a
  pointer into before dereferencing.
- Writers scan all hazard slots; an object is reclaimable only when
  no slot names it.
- The slots are read while the lock of the list of retired objects is held, and
  what no slot names is dropped after it is released, sixteen at a time: a
  destructor may retire something itself. The holder has interrupts masked and is
  not preempted.
- Bounded memory footprint regardless of grace-period length; higher
  read-side cost than epoch or QSBR.
- Target use case: long-lived reads across many pointers (e.g.
  `filesystem/` dentry-like walks *when sleepable is unavailable*),
  or structures where epoch "stuck reader" blocks too much memory.

### 3.7 Executor integration

One hook in `scheduler/`:

```rust
// Called by the executor exactly once around each Future::poll
rcu::report_quiescent();
```

This single call:

- Publishes the current CPU's epoch snapshot.
- Advances any `sleepable_sync` tracker if its scope's readers have
  all released.
- Detaches this CPU's grace-period-expired `defer_drop` entries and
  hands them to the reclamation worker (below). It does **not** run
  their destructors. Entries that must still wait are not visited.

Only the top-level executor round reports. A round driven from inside
another kernel frame (`scheduler::poll_one_round_nested`, the
sleep-pump step during a driver busy-wait) is not a quiescent point:
the interrupted frame may hold driver gates, locks or raw RCU
pointers.

**Ticks and user-mode returns (Linux `rcu_sched_clock_irq(user = 1)`).** A task
computing in user mode reaches no poll boundary, and one preempted there
returns through the scheduler's suppressed path, so poll boundaries alone
leave its CPU holding every grace period open. The timer tick reports for it:

```rust
// Tick exit for user mode, or a deferred report at user return, through
// scheduler::rcu_user_tick(), which leaves out nested rounds.
pub fn report_quiescent_from_user_tick();
```

- User code holds no kernel reference, and the call is made with interrupts
  masked after every handler has returned, before anything that may switch
  tasks. The executor frame below the task holds what it polls by ownership.
- It reports nothing while a `ReadGuard` is live on the CPU, nor inside a
  nested round, for the reason given above. A tick that interrupted kernel
  code reports nothing at that point. That code may hold references no
  guard counts. Short syscalls can take every tick this way. For an own-stack
  user task the tick sets a per-CPU flag. The next return to user mode on
  that CPU consumes it after kernel work has unwound, with the same guards.
- A kernel task preempted while it holds an RCU reference is not protected by
  the executor withholding its report: the next cooperative return on that CPU
  reports, and so does this tick. Preemptible kernel code holds such a
  reference only under `pin()` or `scheduler::preempt_disable()`, both of
  which refuse the switch.
- It also does the rest of a poll boundary's work for this CPU's deferred
  entries: it opens the epoch they need and hands expired ones to the
  reclamation worker. It runs no destructor. With no worker installed the
  entries stay queued for the next poll boundary.
- It runs with interrupts masked, so its cost does not depend on how many
  entries wait: it moves whole segments (below).

**Segments (Linux `rcu_segcblist`).** Every quiescent report looks at this
CPU's waiting entries, so its cost must not depend on how many there are: a
grace period that stays open would otherwise slow down every task switch.

- A CPU keeps its entries in three segments, in the order they were retired:
  two closed ones, each with the epoch its newest entry waits for, and one
  that collects. A segment leaves as a whole, by pointer, once every CPU has
  been quiescent in a later epoch than that. Entries that wait are never
  visited.
- The collecting segment is closed when an entry of a new epoch arrives or at
  a report, if one of the two places is free. Steady retirement therefore
  cannot keep older entries from leaving. While both places are taken, newer
  epochs collect together and leave together.
- A report with no entries, or with none retired before the open epoch, costs
  two loads. Under an open grace period it first looks at the one CPU that held
  the grace period up last time, and scans the others only when that one has
  reported.
- `advance_epoch_if_pending` opens an epoch only for an entry retired in the
  current one. The older ones have the later epoch they need.
- An explicit wait takes the entries retired before it one by one from the
  front, also when newer ones share their segment.

**Overdue grace periods (Linux `rcu_force_quiescent_state`).** A report that
finds entries still waiting asks the CPUs that hold them up for a quiescent
state, through the marks and the interrupt of an expedited grace period
(§3.3): when the grace period is 100 ms old (`jiffies_to_sched_qs`), at once
when the list has grown by 10 000 entries since it last did (`qhimark`), and
every millisecond from 20 000 entries on (`qovld`). Linux has one grace-period
kthread that asks for all CPUs. Here every CPU asks for its own entries, so
they share one pace: a CPU asks only when no other has within the same 100 ms,
or 1 ms from 20 000 entries on. One that is refused because of the age of its
grace period tries again at its next report.

Retiring an object also looks at the length of the list, as `call_rcu` does,
unless the caller has interrupts masked. When the list has grown by `qhimark`,
it opens the epoch the entries wait for and asks the CPUs in the way, the
calling one included: a long poll that retires much is often all there is in
the way, and reports nothing before it ends.

The request makes the asked CPU reschedule. The switch away from a preempted
kernel task is not a quiescent state (`scheduler/` §4), so that CPU reports
when another task returns to its executor cooperatively, when the tick
interrupts user mode, or at a user return with a deferred tick.

LINUX-GAP: Linux's grace-period kthread checks the age. Here that waits for a
report, so a CPU asks nobody because of the age while it does not itself reach
a quiescent state.

**Retiring from an NMI (Linux `CONFIG_RCU_DEFER`).** A CPU's list has a lock,
which an NMI may find taken by the code it interrupted. Retiring an object
therefore only tries the lock. When it is taken, the stamped entry goes on a
lock-free list beside the bucket. Every holder of the lock moves such entries
into the bucket when it takes the lock and looks again after it let go, and
whoever staged one tries the lock once more. A full fence on both sides leaves
no order in which neither sees to the entry. No context waits, and an entry is
staged only until the holder is done, where Linux waits for an irq_work.
`retire_box` allocates and is not for an NMI; `defer_drop`, `Atomic::store` and
`Atomic::clear` are.

**Idle CPUs (Linux `rcu_needs_cpu`).** Only the CPU that holds an entry opens
the epoch it needs and hands it on. `needs_cpu()` tells whether any entry
waits, and the executor keeps the tick of an idle CPU while one does. Each tick
ends the halt, and the CPU opens an epoch, reports and looks at its entries on
its way back to idle. A CPU without entries stops its tick as before.

**CPU offline.** `migrate_callbacks(from)` (Linux
`rcutree_migrate_callbacks`) moves what waits on an offline CPU to the calling
CPU. `scheduler::cpu_take_offline` calls it once the CPU is parked. A CPU that
was taken offline but still has power looks at what an interrupt retires on it
afterwards when an interrupt ends its halt.

A second, read-only hook exists for the scheduler:

```rust
pub fn reader_nesting() -> usize;   // live QSBR guards on this CPU
```

`pin()` and the guard's drop both act on the CPU they run on. `ReadGuard`
is `!Send`, which keeps a guard from crossing an `.await` in an `async fn`,
but a stackful continuation is suspended and resumed as a stack and is
never subject to that check. If one leaves its CPU inside a read section
and resumes elsewhere, the CPU it left stays pinned for ever and the CPU
it reaches counts below zero. The scheduler therefore reads
`reader_nesting()` at each point where a stackful continuation gives up
its CPU: it refuses to preempt while the count is non-zero, and it
reports a voluntary park or yield made with a non-zero count
(`scheduler/` §4).

**Idle exit, interrupts and NMIs (Linux `rcu_eqs_exit`, `rcu_irq_enter`,
`rcu_nmi_enter`).** `report_idle()` takes a CPU out of the grace-period
census: its word becomes the inactive sentinel, which counts as past every
epoch, so a grace period never waits on a halted CPU. A CPU must rejoin
before anything that may read RCU-protected data runs on it:

```rust
// Executor: when an idle halt ends, and before every task poll.
// Returns whether the CPU was idle; one load when it was not.
pub fn exit_idle() -> bool;

// Interrupt and NMI dispatch: first thing, before any handler runs.
// Rejoins if the CPU was idle; dropping the guard returns it to idle.
pub struct IrqEntry;
impl IrqEntry { pub fn enter() -> Self; }
```

- Rejoining reads the epoch with a read-modify-write, stores it, and
  issues a full fence, before the caller's first RCU load. A retirer
  fences between unpublishing an object and reading the epoch it stamps
  it with; a reclaimer fences before scanning the per-CPU words. Either
  the woken reader cannot load the retired object, or the reclaimer sees
  the adopted epoch, which is no newer than the object's stamp — and the
  object waits for that CPU's next quiescent report.
- `IrqEntry` is for interrupt and NMI context: lock-free, no clock read,
  and nesting-safe. An entry nested in a context that already rejoined
  does nothing; one that lands inside another path's idle transition
  completes its own round trip before that path resumes.
- Before this, the executor rejoined only at its first quiescent report,
  after the first poll: that poll ran invisible to grace periods
  (`scheduler/rcu_idle` reproduces the use-after-free).

**Reclamation worker.** Destructors are arbitrary `Drop` code — the
last reference to an address space, a mapped device file or a GPU
buffer — and may take driver gates or wait on hardware. Linux runs
RCU callbacks from softirq / the rcuo kthreads, never inline in the
code that happened to pass a quiescent state; NARF does the same:

```rust
// Installed once at boot, after the scheduler's ready queues exist.
rcu::set_reclaim_offload(workers: usize, wake: fn(worker: usize));
// Remove the hook (tests): implicit drains run destructors inline again.
rcu::clear_reclaim_offload();
// Run every handed-off destructor; returns how many ran.
rcu::run_offloaded_reclaim() -> usize;
// Run the callbacks assigned to one worker for one turn.
rcu::run_offloaded_reclaim_for(worker: usize) -> usize;
```

- Installing the hook hands what inline batches left on any queue to the
  workers and wakes them.
- With a hook installed, `report_quiescent` / `report_idle` append
  expired entries to cache-line-separated intrusive worker queues and call
  `wake(worker)` once until that worker's next batch (coalesced). Install the
  hook once, after creating `1..=MAX_CPUS` workers; reconfiguration requires
  producers and workers to be stopped. The producing CPU modulo the fixed
  worker count selects a queue in O(1), without allocation. The queue's lock
  is held to append a chain or to take one entry, never while a destructor
  runs. A batch clears the queue's wake flag before it takes its first entry;
  publication racing the batch therefore wakes another run.
  The boot hook creates one persistent stackful task per initially online CPU.
  Each calls `run_offloaded_reclaim_for` on its own queue, so
  a destructor runs with interrupts enabled, holding nothing of its
  caller's, and can `cooperative_yield` on a busy device gate.
  Workers prefer separate CPUs but remain migratable: CPU hot-unplug cannot
  strand a queue, and newly online CPUs route to existing workers. Each worker
  yields after a turn to let the executor report a real quiescent boundary.
- A worker's turn ends after 3 ms (`rcu_resched_ns`, the clock being read every
  32 destructors), or when its queue is empty. The rest stays queued in order,
  and the worker is woken again. As in Linux's `rcu_do_batch`, which applies
  the count limit below in softirq context only, a worker has none: the timer
  preempts it for other tasks.
- Without a hook (early boot, kernel tests) each CPU has a queue of its own
  and a drain runs one batch of it inline: 10 destructors (`blimit`), or one in
  128 of a longer queue (`rcu_divisor`). Past 10 000 entries (`qhimark`) the
  limit is 10 000 until 100 are left (`qlowmark`). A batch of more than 100
  also ends after 3 ms. The next report goes on with the rest, and a CPU that
  goes idle runs all of it.
- The numbers here and under "Overdue grace periods" are defaults. `rcu::params`
  holds the parameters that set them, with the types, limits and modes of
  `kernel/rcu/tree.c`; the boot command line (`rcutree.<name>=`) and
  `/sys/module/rcutree/parameters/` reach them (`filesystem/` §3):

  | Parameter | Default | Sets |
  | --- | --- | --- |
  | `blimit` | 10 | destructors of an inline batch |
  | `qhimark` | 10000 | what makes a flood, and the growth that pushes a grace period |
  | `qlowmark` | 100 | what ends a flood |
  | `qovld` | 20000 | the length from which a grace period is pushed all the time; negative: twice `qhimark`, 0: never |
  | `rcu_divisor` | 7 | the least share of a long queue in one inline batch, 1 in `2^n` |
  | `rcu_resched_ns` | 3000000 | the worker's turn and a long inline batch, 1 ms to 1 s |
  | `jiffies_till_sched_qs` | not given | the age at which CPUs are asked for a quiescent state |
  | `jiffies_till_first_fqs`, `jiffies_till_next_fqs` | 3, more on a large machine | that age when it is not given (first + 2 next, at least 100 ms); a third of the second is the interval past `qovld` |
  | `jiffies_to_sched_qs` | 100 | nothing: shows the age in use |

  LINUX-GAP: there is no grace-period kthread whose scans the two `fqs` delays
  would space, because every report scans. The parameters of the grace-period
  kthread, of `rcu_node` and of the torture tests do not exist.
- The explicit grace-period waits (`sync`, `sync_until`,
  `SyncFuture`) keep their contract: they drain their own bucket and
  drain all worker queues before returning, so everything retired before
  the wait has been dropped, except an entry that a worker is destroying at
  that moment: its destructor has begun, and may still run when the wait
  returns. That holds for what was retired on the caller's CPU. When a
  report has already queued an older segment, an explicit wait drains
  that ready queue before taking newer expired entries from the bucket.
- `barrier().await` (Linux `rcu_barrier`) waits for all of it: when it returns,
  the destructor of every object retired before the call has run to its end, on
  whichever CPU the object was retired. An entry is in a bucket, on a queue or
  in hand, and moves on under a lock, so the barrier looks at the buckets and
  then at the queues. It waits a grace period and destroys what is left in the
  buckets from before it. Then it empties each queue and waits for the entries
  in hand: each counts in one of two groups of its queue until its destructor
  has returned, and the barrier switches the groups, so that newer entries do
  not keep it waiting. Barriers run one at a time. A destructor must not wait
  for one. Linux's barrier starts no grace period of its own; this one does.

Reclamation runs *inside the domain that owned the allocation* so
the `Drop` impl sees the correct PKS/MTE rights.

## 4. Invariants & safety properties

- `ReadGuard` is `!Send` *and* `!Sync`. Hot-path guards cannot cross
  executor poll boundaries. (`SleepableGuard` is the carefully-
  designed exception.)
- `Shared<'g, T>` never outlives its guard — lifetime-tagged.
- A quiescent report never visits an entry that must still wait, and no
  report executes more than one batch of destructors, except when a CPU with no
  worker goes idle. A worker reports between two turns of bounded length.
- An entry is in one bucket, staged beside it, on one queue or in one hand, and
  moves between them only under a lock or by one atomic exchange. Retiring waits
  for no lock.
- An object queued for `defer_drop` is not actually dropped until
  every reader whose guard existed at the queue-time has either
  reported quiescence (QSBR / epoch) or released its reservation
  (sleepable / hazard).
- Reclamation happens in the owner's domain; cross-domain free is
  impossible by construction.
- Once a reclaim offload is installed, no destructor runs inside
  `report_quiescent` / `report_idle`: those only detach and hand off.
  A quiescent report can therefore never re-enter a driver gate or
  lock held by the frame that reported it. The report made by a tick from
  user mode never runs one, worker or not.
- A sleepable reader whose cap is revoked has its guard forcibly
  drained at its next `await` boundary (cooperative — the task sees
  a cancellation signal, its Drop runs, reservation releases).
- `sleepable_sync` terminates in bounded time: either all readers
  released, or deadline fired. Unbounded waits are impossible.
- No use of `rcu::` primitives is visible to code that does not
  explicitly link it — pay-for-what-you-use.

## 5. Architecture notes

Largely arch-neutral. Two points of contact:

- **Per-CPU atomic epoch counter.** On x86_64 a plain `mov` + release
  fence suffices; on aarch64 use `STLR` for release semantics on the
  epoch publish.
- **Memory ordering of `Atomic<T>::load`.** Acquire ordering both
  arches; ensures the pointed-to object's fields are visible to the
  reader.

## 6. Dependencies

- **Consumes:** `scheduler/` (per-poll `report_quiescent` hook),
  `memory/` (per-CPU + per-domain storage, domain-aware drops),
  `time/` (sleepable-sync deadline), `capabilities/` (SleepableCap
  + budget revocation), `arch/` (atomics + memory ordering).
- **Provides to:** `capabilities/` (cap-table readers), `interrupts/`
  (routing-table readers), `tracing/` (probe-site readers), `time/`
  (clocksource selection), `filesystem/` (dentry-like cache,
  mount-tree walks — sleepable), `drivers/` (driver registry — epoch).

## 7. Stage assignment

| Stage | Lands                                                              |
| ----- | ------------------------------------------------------------------ |
| 1     | API surface (types, traits, `Atomic<T>`, `pin` / `sync` stubs). Single-CPU executor calls the `report_quiescent` hook; sync is a no-op. No reclamation yet. |
| 2     | Real QSBR + Epoch variants with SMP; `defer_drop` queues; per-domain reclamation worker Future. |
| 3     | Hazard-pointer variant; **Sleepable variant** with cap-gated scopes, budgets, and timeout-bounded sync; first consumers adopt (`capabilities/`, `interrupts/`, `time/`, `filesystem/` dentry). |
| 4     | Tuning: batched reclamation, per-domain deferred-drop pacing, NUMA-aware queues, expanded consumers. |

## 8. Resolved decisions

### 8.1 IRQ-context RCU (resolved)

**Decision:** **forbidden**. RCU primitives must not be
called from interrupt handlers. Handlers produce short
messages (atomic writes, ring-pushes) and a Future processes
them. This keeps the QSBR model simple — every read is
in-Future, every quiescent state is a poll boundary.

The `narf-rcu` crate enforces via `#[narf_rcu::no_irq]` lint
(checked by CI) on functions that take RCU read-guards.
Handlers calling into a function tagged with this fail
build.

### 8.2 Sleepable-scope granularity (resolved)

**Decision:** **one scope per filesystem instance**, not per
mount and not per driver. A filesystem driver may be hosting
multiple mounts (each its own `FsInstance`); each instance
gets its own SRCU-style scope. This bounds the worst-case
"how long can a sleepable reader hold up sync" to a single
mount's IO patterns.

Driver-internal RCU usage (e.g. driver's own data structures)
uses QSBR scopes, not sleepable. SRCU scopes are reserved for
the IO-blocking path that filesystems need.

### 8.3 Sleepable budget defaults (resolved)

**Decision:** **defaults driven by per-system measurement**,
revisited every release. Initial v1.0 numbers:

- Max sleepable read duration: 5 seconds (then escalates to
  warn + force-quiesce).
- Max simultaneous sleepable readers per scope: 256.
- Max scopes system-wide: 64 (1 per FS instance).

These are tunable via `narf.rcu.*` boot params. The 5-second
ceiling is generous for normal IO; a reader exceeding it is
almost certainly buggy.

### 8.4 Reclamation per-domain fairness (resolved)

**Decision:** **round-robin across domains in the
reclamation worker**, not strict equal allocation. The worker
is a Future that polls each domain's deferred-drop queue in
turn, draining a bounded chunk per pass. A chatty domain's
queue doesn't block others — at worst its drains are spread
across N round-robin passes.

Per-domain quota on outstanding deferrals: 1000 items default.
Exhaustion blocks the producer (synchronous drop) instead of
unbounded queue growth.

### 8.5 Priority inversion in `sync` (resolved)

**Decision:** **priority boost for sleepable readers blocking
a high-priority writer**. The writer's priority is propagated
to all current readers in the same scope; readers run at
boosted priority until quiescence. Mirrors Linux's PREEMPT_RT
priority inheritance for RCU.

For QSBR (non-sleepable): readers complete in O(µs) — boost
doesn't matter and adds complexity. No boost; the writer's
sync just polls.

### 8.6 Cross-kernel-migration (resolved by punting)

**Decision:** **out of scope for v1.0**. Live kernel update
is deferred indefinitely; if it ever lands, RCU semantics
across kernels would need fresh design.

### 8.7 Tracing events (resolved)

**Decision:** v1.0 emits these `tracing/` events:

- `rcu.qsbr.scope_size` — periodic gauge of active QSBR
  scopes per CPU.
- `rcu.sync.duration` — histogram of `sync` wait times.
- `rcu.timeout.fired` — count of timeouts on
  `sync_with_timeout`.
- `rcu.reclaim.queue_depth` — per-domain reclamation queue
  depth gauge.
- `rcu.sleepable.read_duration` — histogram of sleepable
  read durations.

All fields are stable at v1.0; adding new events / fields is
a minor bump.

### 8.8 IRQ and NMI readers (note)

§8.1's prohibition stands as written, but it is no longer what the grace
period's correctness rests on: interrupt and NMI entry rejoin the census
(`IrqEntry`, §3.7), as Linux lets handlers be RCU readers. The prohibition
is enforced defensively rather than relied on. Whether to lift it — the
stall detector and crash dump already run from NMI — is open.

## 9. ABI versioning

`narf-rcu` exports through SDK at `@v0`:

- Scope guards (`ReadGuard`, `SleepableReadGuard`).
- `synchronize_rcu`, `synchronize_rcu_with_timeout`.
- `Cap<SleepableReader, _>` (drivers requesting sleepable
  semantics).

Drivers consume RCU through these stable APIs; the
implementation (epoch counters, deferred-drop machinery) is
internal.

`RCU_ABI_MAJOR = 1`, `RCU_ABI_MINOR = 0`.

## 10. Open questions

(none — all v0.1 questions resolved in §8)
