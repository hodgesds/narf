# lib — Specification

> Status: **v1.0** (Stage 2 design lock). v0.1 outlined the
> primitives; v1.0 locks vendored-vs-in-tree policy, the
> allocator-collections boundary, the async-Mutex policy,
> the crate layout, and ABI versioning.

## 1. Purpose & scope

**Owns:**

- **Sync primitives** beyond RCU: `SpinLock`, `IrqSafeSpinLock`,
  `TicketSpinLock`, `IrqSafeTicketSpinLock`,
  `Mutex` (async-aware), `RwLock` (async-aware), `SeqLock`,
  `Once`, `OnceLock`.
- **Intrusive collections:** linked list, doubly-linked list,
  FIFO / LIFO, priority heap, RB-tree, skiplist. All
  non-allocating, caller-owns-nodes.
- **Bitmaps / bitsets** with arch-optimised scans (BMI2 / CLZ,
  `CLZ` on aarch64).
- **Typed IDs:** `CpuId`, `DomainId`, `TaskId`, `NodeId`, … — all
  newtype-wrapped `u{8,16,32,64}` with conversion discipline.
- **Error helpers:** `NarfError` base, `thiserror`-lite derive macros,
  context chaining without allocation.
- **Assertion macros:** `debug_assert_in_domain!`, `assert_tcb!`,
  `bug_on!` — attribute failures to the active domain so
  `tracing/` can log them.
- **Small utility types:** `Zeroizing<T>` re-export policy from
  `crypto/` dependency, `BoundedString`, `ArrayVec`-equivalent.

**Does NOT own:**

- Allocation — `memory/`.
- Deferred reclamation — `rcu/`.
- Crypto primitives — `crypto/`.
- IPC rings — `ipc/`.
- Generic algorithms better left to vetted external crates
  (`hashbrown`, `arrayvec`, `smallvec`) — those are pinned via
  `build/`'s workspace.

## 2. Assumptions

- `arch/` provides atomic primitives at the widths we need.
- `build/` pins external dependencies consistently for every crate.
- `no_std`-first; anything that could require `alloc` is feature-
  gated and explicitly crossed.

## 3. Public interface (selected)

### 3.1 Sync primitives

```rust
pub trait IrqState: Sealed {}
pub struct IrqsEnabled;       // marker
pub struct IrqsDisabled;      // marker
impl IrqState for IrqsEnabled {}
impl IrqState for IrqsDisabled {}

pub struct SpinLock<T>(…);
pub struct SpinLockGuard<'a, T, I: IrqState>(…);

impl<T> SpinLock<T> {
    /// Requires `IrqsEnabled` at the call site (typestate enforced
    /// via the executor's per-CPU `IrqState` token).
    pub fn lock(&self, _: &IrqContext<IrqsEnabled>)
        -> SpinLockGuard<'_, T, IrqsEnabled>;
}

pub struct IrqSafeSpinLock<T>(…);
impl<T> IrqSafeSpinLock<T> {
    /// Disables IRQs around the critical section; safe from any context.
    pub fn lock(&self) -> SpinLockGuard<'_, T, IrqsDisabled>;
    /// Returns the old value, so that the caller drops it with the lock
    /// released; `*lock.lock() = value` drops it with the lock held.
    pub fn replace(&self, value: T) -> T;
}

/// FIFO-fair ticket variants of the spinlocks above: waiters take
/// monotonically increasing tickets and are served strictly in ticket
/// order, so a waiter cannot be overtaken indefinitely by later arrivals
/// (the starvation mode of the ticket-free `SpinLock`). `try_lock` on
/// either variant never jumps the queue — it fails when a waiter already
/// holds a ticket, even if the lock itself is momentarily free. Fairness
/// only: ticket locks change acquisition order under contention, not
/// critical-section speed; no throughput gain is claimed for them. The
/// epoll instance locks (`inner` / `ready` / `waiters`) use the IRQ-safe
/// variant; the plain `IrqSafeSpinLock` remains the default elsewhere.
/// Plain (`SpinLock`/`TicketSpinLock`) holders are counted per CPU
/// (`plain_spinlocks_held`) and pinned to that CPU for the guard's
/// life: the scheduler installs a preemption hook at init
/// (`set_plain_lock_preempt_hook`, Linux `spin_lock` disabling
/// preemption), so migration cannot strand the count on the CPU a
/// holder left and hide a held lock from the allocator. The pin is
/// taken before the lock is won or the ticket drawn, and a failed
/// `try_lock` gives it back: no holder is ever off the CPU while
/// others spin. `Once::call_once` pins its claimer the same way for
/// as long as `init` runs, so `init` must not sleep, and an interrupt
/// handler must not be the one that waits for it.
/// `Once::call_once_irqsafe` runs a short `init` with interrupts off,
/// for handlers too (Linux `DO_ONCE`); `OnceLock` stores its value so.
pub fn plain_spinlocks_held() -> Option<u32>;
pub fn set_plain_lock_preempt_hook(hook: fn(bool));
pub struct TicketSpinLock<T>(…);
impl<T> TicketSpinLock<T> {
    /// FIFO ticket order; requires `IrqsEnabled` at the call site.
    pub fn lock(&self, _: &IrqContext<IrqsEnabled>)
        -> TicketSpinLockGuard<'_, T, IrqsEnabled>;
}

pub struct IrqSafeTicketSpinLock<T>(…);
impl<T> IrqSafeTicketSpinLock<T> {
    /// FIFO ticket order; disables IRQs around the critical section.
    pub fn lock(&self) -> IrqSafeTicketSpinLockGuard<'_, T>;
}

/// Fatal-path diagnostic: the IrqSafeSpinLock address on which a CPU is
/// spinning, or zero when no throttled contention is active.
pub fn contended_irq_lock(cpu: usize) -> usize;

/// How many IRQ-safe locks this CPU holds; ask with IRQs off. `None` in host
/// builds, where many threads share one notional CPU.
pub fn irq_safe_locks_held() -> Option<u32>;

/// The guard that `lock` takes, once `out` has room for `most` more rows. The
/// room is allocated with the lock free, and again if the table grew meanwhile.
pub fn lock_with_room<G: Deref, U>(lock: impl Fn() -> G, out: &mut Vec<U>,
    most: impl Fn(&G::Target) -> usize) -> G;
/// The list that `fill` makes of what the lock guards, in room made that way.
pub fn snapshot_pre_reserved<G: Deref, U>(lock: impl Fn() -> G,
    most: impl Fn(&G::Target) -> usize,
    fill: impl Fn(&G::Target, &mut Vec<U>)) -> Vec<U>;

/// The guard that `lock` takes on a table, once `more` rows fit in it without
/// an allocation; `_in` where the table is a field of what the lock guards. The
/// table grows with the lock free. Where there is no memory the guard comes
/// without the room, and the insertion says so in its way.
pub trait Roomy;  // Vec, VecDeque, TcbVec, TcbDeque, an Option of one
pub fn lock_with_spare<G: DerefMut>(lock: impl Fn() -> G, more: usize) -> G;
pub fn lock_with_spare_in<G: DerefMut, T: Roomy>(lock: impl Fn() -> G,
    field: impl Fn(&mut G::Target) -> &mut T, more: usize) -> G;

/// `context::might_fault`: every copy to or from user memory asks this. With
/// debug assertions on it panics if this CPU holds a spinlock.
pub fn might_fault();

pub struct Mutex<T>(…);                    // async; await-safe, uses scheduler waker
pub struct RwLock<T>(…);                   // async; prefer RCU where applicable
pub struct SeqLock<T: Copy>(…);            // T: Copy is load-bearing — see §4
pub struct Once<T>(…);                     // single-initialise
```

`Mutex::try_lock_unqueued()` grants a guard only when the mutex is free and
its waiter queue is empty, checked together under the existing internal lock.
Failure does not enroll or select a waiter. Providers with an optional bounded
optimistic wait can use it without bypassing queued sleepers; ordinary mutex
acquisition, FIFO wake selection, and cancellation remain unchanged.

**Under a spinlock.** An allocation has only the pages that are free at that
moment, in one piece, and none beyond a small reserve in a driver's domain. So
nothing whose length a program chooses is allocated there: a list is made with
`snapshot_pre_reserved` or `lock_with_room`, and where that is not possible the
allocation is a fallible one with the errno or the drop that Linux has. A table
that grows there lies in blocks (§3.21), or gets its room before
(`lock_with_spare`). User memory is not touched there either: snapshot, unlock,
copy.

**Typestate IRQ safety.** `SpinLockGuard<'_, T, I: IrqState>` makes
mixed-IRQ-context use a compile error. Acquiring a `SpinLock` from a
context tagged `IrqsDisabled` is a type-error; use `IrqSafeSpinLock`
instead. Acquiring an `IrqSafeSpinLock` from `IrqsEnabled` is fine and
returns a `IrqsDisabled` guard. The runtime panic that the original
spec relied on becomes a compile error — which matters because the
runtime panic only fires under specific timings, and a compile-time
check covers every reachable path.

**`SeqLock<T>` requires `T: Copy`.** This is not a stylistic choice —
the reader samples `T`'s bytes without synchronisation and retries on
sequence mismatch. A `T` containing pointers, references, or owned
heap is undefined behaviour under torn-state sampling (the reader
might dereference a half-written pointer before noticing the
sequence mismatch and retrying). For non-`Copy` use cases that
genuinely need seqlock semantics, an `unsafe SeqLockUnchecked<T>`
exists with documented-by-caller preconditions.

Chosen crate baseline: start with `spin`, `parking_lot` patterns
ported to `no_std`, and custom async `Mutex` tied to `scheduler/`
wakers. Exactly which of these live in-tree vs. vendored-from-crate
is a `build/` decision.

#### 3.1.1 The order of locks (`lockdep`)

```rust
pub const lockdep::CHECKED: bool;     // debug builds and the `lockdep` feature
impl<T: ?Sized> SpinLock<T> {
    pub fn lock_nested(&self, _: IrqsEnabled, nest: u8) -> SpinLockGuard<'_, T, IrqsEnabled>;
}
impl<T: ?Sized> IrqSafeSpinLock<T> {
    pub fn lock_nested(&self, nest: u8) -> IrqSafeSpinLockGuard<'_, T>;
    pub fn lock_chained(&self) -> IrqSafeSpinLockGuard<'_, T>;   // child, then parent
    pub fn chain_level(&self) -> u8;    // for the other locks of a member of the chain
    pub fn lock_in_set(&self) -> IrqSafeSpinLockGuard<'_, T>;    // one of many
    pub const fn new_like<U: ?Sized>(other: &IrqSafeSpinLock<U>, data: T) -> Self;
}                                     // SharedRegistryLock::lock_nested and IrqSafeTicketSpinLock::lock_nested as well
pub fn lock_all<T, const N: usize>(locks: [&IrqSafeSpinLock<T>; N]) -> AllLocked<'_, T, N>;
pub fn lockdep::take_report() -> Option<Report>;
pub fn lockdep::set_report_hook(hook: fn(&Report));
pub fn lockdep::pause();              // on this CPU, until resume()
pub fn lockdep::resume();
pub fn lockdep::any_sleeping(stack: &SleepingStack) -> bool;  // holds one of these locks
```

A checked kernel notes in which order spin locks, `DeviceLock`s and sleeping locks
(`scheduler/`'s `lock_order`) are taken, and reports an order that can deadlock the
first time it is seen, whether or not another CPU was there to deadlock with.

- A class is the set of locks made at one place in the source, told apart by the
  nesting level they are taken with. `new` of every lock type, and of the types
  that are one lock with something around it, is `#[track_caller]`. A type that
  makes locks for its owner at run time makes them `new_like` the owner's.
- `lock_all` takes every lock of a table in the table's order. The checker holds
  them to be one lock of their class, and interrupts stay masked until the last of
  them is let go. `lock_in_set` does the same for locks that are no table, such as
  those of several address spaces: what orders their holders, or keeps other
  holders of several out, is the caller's to say, and interrupts are masked for
  longer than any of them is held.
- A lock taken again by its holder panics before it hangs. Every other finding is
  reported once and the kernel goes on: two locks of one class with the same nesting
  level; an order that closes a circle through any number of classes; a class that
  interrupt handlers wait for, held with interrupts on, or held while a class is
  taken that is held with interrupts on elsewhere; a wait for a sleeping lock with
  a lock held that keeps the CPU.
- `try_lock` waits for nothing, so nothing is checked before it. What is taken with
  its lock held is ordered after it.
- Reclaim of memory is a class among the sleeping locks (`scheduler/`'s
  `lock_order::RECLAIM_CLASS`): an allocation that may enter a filesystem, made with a
  sleeping lock held that reclaim takes, is reported while there is memory enough.
- The kernel test harness fails the test in which a report was made and prints it.
  A debug kernel prints `WARNING: lock order: …`, and `cargo narf test boot-smoke`
  fails on that line.
- The checker does not allocate and takes none of the locks it checks. Its tables
  are fixed: 8191 classes, 32767 orders, 24 spin locks held by a CPU and 8 sleeping
  locks by a stack. When one is full it says so and stops.
- In a build that does not check, the part of a lock that belongs to it has no size
  (asserted at compile time) and its functions are empty.
- Not covered: the async `Mutex`, whose holder is a future and not a stack, and
  what runs in an NMI, where no lock is waited for.

`HolderPin` (`pin_holder()`) keeps the caller's CPU for it as a plain spin lock
does, for a lock word of a crate below the scheduler whose holder others spin for.
It does not count as a spin lock.

### 3.2 Intrusive collections

```rust
pub struct IntrusiveList<T: Linked>;     // doubly-linked, O(1) unlink
impl<T> IntrusiveList<T> {
    pub fn push_back(&self, node: Pin<&mut Node<T>>);
    pub fn push_front(&self, node: Pin<&mut Node<T>>);
    pub fn pop_front(&self) -> Option<NonNull<Node<T>>>;
    pub unsafe fn unlink(&self, node: NonNull<Node<T>>);   // node in this list
    // Walk without unlinking: read `next` before unlinking the current
    // node (Linux `list_for_each_entry_safe`).
    pub fn front(&self) -> Option<NonNull<Node<T>>>;
    pub unsafe fn next(&self, node: NonNull<Node<T>>) -> Option<NonNull<Node<T>>>;
}
pub trait Linked { fn link(&self) -> &ListLink<Self>; }

pub struct RbTree<K, T: RbNode<K>>;
pub struct BinaryHeap<T: Ord>;           // pin-stable
```

Intrusive means the caller provides storage; `lib/` never
allocates. Mirrors the shapes used by `scheduler/` run-queues,
`time/` timer wheel, `tracing/` recorder registries.

### 3.3 Bitmaps

```rust
pub struct Bitmap<const N: usize>;
pub struct DynBitmap;                    // backed by allocator; used sparsely
impl<const N: usize> Bitmap<N> {
    pub fn first_set(&self) -> Option<usize>;
    pub fn first_clear(&self) -> Option<usize>;
    pub fn iter_set(&self) -> impl Iterator<Item = usize>;
}
```

Used by `capabilities/` cap-slot allocation, `interrupts/` IRQ allocation,
`bus/` BAR management. CPU sets use [`CpuMask`](#315-cpu-masks-and-cpu-ids).

### 3.4 Assertion / diagnostic macros

```rust
debug_assert_in_domain!(expected);             // attribute failure to current domain
assert_tcb!();                                  // must be inside the TCB
bug_on!(cond, "bug: {}", detail);              // panics; records into tracing/ before
```

Failure path: if `tracing/` is initialised, emit a USDT-style
event with file/line + domain id + a stack fingerprint; then call
`frame::panic` with a structured reason.

### 3.5 Typed IDs

```rust
macro_rules! define_typed_id {
    ($name:ident, $repr:ty) => { /* newtype + display + Hash + Eq impls */ };
}
define_typed_id!(CpuId, u16);
define_typed_id!(DomainId, u8);
/* ... etc ... */
```

Eliminates "is this a `u32` a PID or a CPU id?" bug class.

### 3.6 Execution-context tracking (`context`)

Per-CPU IRQ-depth counter that the arch IRQ dispatcher
brackets around every interrupt body. Lets allocators and
synchronization primitives ask "am I in IRQ?" without each
crate growing its own ad-hoc tracking.

```rust
pub fn enter_irq();          // bump this CPU's depth
pub fn exit_irq();           // saturating-at-0
pub fn in_irq() -> bool;     // depth > 0
```

`narf-interrupts::dispatch::on_irq` calls `enter_irq` /
`exit_irq` around every synchronous handler + waker run.
`narf-memory::context` composes this with the arch
RFLAGS.IF / DAIF.I read to expose `is_sleepable()` and the
`AllocContext { Sleepable | Atomic | IrqOff }` enum that
`slab::alloc` debug-asserts on.

Storage: `[AtomicU32; MAX_CPUS]` indexed by `current_cpu()`.
Lock-free; only the owning CPU writes its cell.

### 3.6.1 Per-CPU telemetry counters

```rust
pub struct PerCpuCounterBank<const N: usize>;
pub struct PerCpuCounterSnapshot<const N: usize>;

impl<const N: usize> PerCpuCounterBank<N> {
    pub const fn new() -> Self;
    pub fn new_boxed() -> Box<Self>;   // zeroed on the heap, never on a stack
    pub fn increment(&self, counter: usize);
    pub fn add(&self, counter: usize, value: u64);
    pub fn snapshot(&self) -> PerCpuCounterSnapshot<N>;
    pub fn snapshot_cpu(&self, cpu: usize) -> PerCpuCounterSnapshot<N>;
}
impl<const N: usize> Default for PerCpuCounterBank<N> {
    fn default() -> Self;
}
impl<const N: usize> PerCpuCounterSnapshot<N> {
    pub fn get(&self, counter: usize) -> u64;
    pub fn delta_since(self, previous: Self) -> Self;
}
```

`PerCpuCounterBank` is the low-overhead telemetry primitive: the CPU that
records an event only writes its own cache-line-padded counter array with a
relaxed load/store, avoiding locked RMW and cross-CPU cache-line bouncing.
Snapshots are intentionally eventually consistent; callers measure an interval
by taking two snapshots and applying wrapping `delta_since`. A bank is a cache
line per CPU (64 KiB at `MAX_CPUS` = 1024), so a bank owned by an object rather
than a static comes from `new_boxed`.

### 3.6.2 Zeroed heap values (`zeroed`)

```rust
/// Safety: all zero bytes must be a valid `T`.
pub unsafe fn zeroed_box<T>() -> Box<T>;
```

Linux's `kzalloc` for a type: the value is zeroed where it will live.
`Box::default()` may build it on the stack first and copy it over, and whether
that copy is elided changes with inlining, so a type of several KiB whose
initial value is all zeroes comes from `zeroed_box`. Panics on a zero-sized
type.

### 3.6.3 Literals of a zstd frame (`zstd`)

```rust
pub fn literals_fit(frame: &[u8], window: u64) -> bool;
```

Whether every compressed block of the frame keeps its literals to the smaller
of `window` and 128 KiB (RFC 8878 `Block_Maximum_Size`,
`ZSTD_decodeLiteralsBlock`). Btrfs and UBIFS ask before they decode, as the
decoder does not look at the literals.

### 3.7 Durable readiness

```rust
pub struct Readiness;
impl Readiness {
    pub fn arm(&self, id: u64, interest: u32, waker: &Waker) -> Poll<u32>;
    pub fn arm_exclusive(&self, id: u64, interest: u32, waker: &Waker)
        -> Poll<u32>;
    pub fn arm_persistent(&self, id: u64, interest: u32, waker: &Waker) -> u32;
    pub fn arm_persistent_exclusive(
        &self, id: u64, interest: u32, waker: &Waker
    ) -> u32;
    pub fn set(&self, add: u32, clear: u32);
    pub fn set_event(&self, add: u32, clear: u32, event: u32);
    pub fn set_event_with_exclusive_id(
        &self, add: u32, clear: u32, event: u32
    ) -> Option<u64>;
    pub fn set_wake_all(&self, add: u32, clear: u32);
    pub fn publish_sample(&self, sample: u64, add: u32, clear: u32, event: u32);
    pub fn publish_sample_chained(&self, sample: u64, add: u32, clear: u32, event: u32);
    pub fn publish_sample_with_exclusive_wake(
        &self, sample: u64, add: u32, clear: u32, event: u32,
        wake_exclusive: impl FnOnce(u64, &Waker),
    ) -> Option<u64>;
    pub fn publish_sample_wake_all(&self, sample: u64, add: u32, clear: u32);
    pub fn set_event_with_continuation(
        &self, add: u32, clear: u32, event: u32, continuation: u32,
        wake: impl FnMut(u64, &Waker),
    ) -> Option<u64>;
    pub fn notify(&self, bits: u32);
    pub fn disarm(&self, id: u64);
}
```

`arm` and `arm_persistent` are non-exclusive observers; every matching event
wakes all of them. `arm_exclusive` joins a FIFO in which each matching event
wakes at most one waiter, after the non-exclusive observers. Selection removes
only the waiter's integer FIFO entry in the event path; its allocation-bearing
waker remains stored until task-context re-arm or disarm.
`arm_persistent_exclusive` is the epoll form: selection leaves the registration
armed and rotates its integer id to the FIFO tail, so successive source events
are distributed among exclusive epoll subscriptions in O(1). This matches
Linux wait-queue exclusivity without permitting a waker drop or allocation in
IRQ context. All arm variants check the current level under the same lock used
by `set`, preserving the lost-wake-free contract. `set_event` folds a same-level
provider notification into the state publication so one operation cannot
select two exclusive waiters. `set_event_with_exclusive_id` performs the same
atomic publication and additionally returns the selected exclusive waiter's id
after its waker has fired, allowing a provider to request a scheduler handoff
without coupling this primitive to the scheduler. It returns `None` when only
ordinary observers fired or the event made no waiter eligible. `set_wake_all` is
the terminal-state form: it wakes and logically dequeues all exclusive waiters
without dropping their wakers.

The `publish_sample*` calls are the same three publications for a provider
that samples its level under its own lock and publishes after releasing it.
The provider numbers its samples in the order of the changes they describe.
The cell takes the level only from a sample newer than the last one it took;
an older sample leaves the level alone and delivers its event against the
level now in the cell. Publishers that overtake each other between sampling
and publishing therefore cannot leave an older level behind, and the provider
needs no lock of its own around the publication: the wake runs holding the
cell's lock and nothing else, which is what Linux holds in `__wake_up` when
`sk_data_ready` runs after `unix_state_unlock` (net/unix/af_unix.c). A cell
takes its levels through the numbered calls or the unnumbered ones, not both.
AF_UNIX rings publish this way, and so does an epoll that another epoll
watches. `publish_sample_chained` is for that epoll's event, which arrives with
the cell below it locked; the caller says that no cell is reached from itself.

`set_event_with_continuation` publishes directed provider events and relays
remaining work to one exclusive waiter in the other direction. Pipes use OUT
events with IN continuation after a read, and the reverse after a write.
Continuation alone does not create a poll edge. The callback can run once per
direction under the readiness lock and must neither allocate nor drop wakers.
This prevents available data/space from stranding other exclusive blockers.

```rust
pub trait ReadinessOwner: Send + Sync {
    fn readiness(&self) -> &Readiness;
}
pub struct WaitNode; // Send, !Sync, !Unpin
impl WaitNode {
    pub const fn new() -> Self;
    pub fn prepare(self: Pin<&Self>, owner: Arc<dyn ReadinessOwner>, id: u64,
                   interest: u32, exclusive: bool, waker: Waker) -> Poll<u32>;
    pub fn is_queued(&self) -> bool;
    pub fn finish(&self);
}
```

`WaitNode` is the entry a blocking system call waits with: Linux's
`wait_queue_entry` with `autoremove_wake_function` (kernel/sched/wait.c). The
waiter owns it; the cell holds only intrusive links, oldest first. `prepare`
checks the level and queues the node under the cell lock, so it has the same
lost-wake-free contract as the keyed arms. It allocates nothing and moves the
waker in instead of cloning it. A wake that selects the node — any event for an
ordinary node, one event for the oldest matching exclusive node, a terminal
wake for all — wakes it and then unlinks it under the cell lock. Later events
therefore do not wake a task that is already runnable, `has_waiters` turns
false with the wake, and `finish` after a wake takes no lock. `finish` before
a wake unlinks under the lock. Exclusive nodes are served before keyed
exclusive registrations, which never leave the queue. The exclusive-wake
callbacks receive the node's `id` and a reference to its waker.

A queued node holds its `ReadinessOwner`, so the cell cannot go away under it.
The node must not move while queued (`Pin`) and is unlinked by `Drop`: a task
torn down while parked does not have to be resumed for the list to stay
sound, provided its node is dropped. The wake drops nothing — node and waker
stay the waiter's — so it remains legal from IRQ context.

```rust
pub struct WaitQueue;
impl WaitQueue {
    pub const fn new() -> Self;
    pub fn arm(&self, id: u64, interest: u32, waker: &Waker,
               level: impl FnOnce() -> u32) -> Poll<u32>;
    pub fn arm_persistent(&self, id: u64, interest: u32, waker: &Waker,
                          level: impl FnOnce() -> u32) -> u32;
    pub fn disarm(&self, id: u64);
    pub fn wake(&self, bits: u32);
}
```

`WaitQueue` is the Linux `wait_queue_head_t` for providers whose readiness is
computed by the provider (`->poll`) rather than held as a level: a sequence
cursor (`/dev/kmsg`, mountinfo, `cgroup.events`), a line discipline (ttys,
ptys), a request queue (`/dev/fuse`). It keeps no level, so it cannot hold a
stale one. `arm` and `arm_persistent` register first and then call `level`,
outside the queue lock (`poll_wait(); mask = compute();`); `arm` removes the
registration when it reports `Ready`. A producer publishes its state change and
then calls `wake`, which wakes every waiter whose interest intersects `bits`
by reference under the queue lock (IRQ-safe, allocation-free). Either the
waiter's computation sees the change or the wake finds the waiter queued.

```rust
pub struct WakerList;
impl WakerList {
    pub const fn new() -> Self;
    pub fn add(&self, waker: &Waker);
    pub fn wake_all(&self);
    pub fn take(&self) -> TcbVec<Waker>;
}
pub struct WakerSlot;
impl WakerSlot {
    pub const fn new() -> Self;
    pub fn set(&self, waker: &Waker);
    pub fn wake(&self);
    pub fn take(&self) -> Option<Waker>;
}
```

`WakerList` (`waker_list`) is for waiters that look at a condition themselves:
add the waker, look, sleep. `wake_all` wakes and forgets everyone. Under its
lock the list only compares, moves in and moves out wakers; cloning, growing,
waking and dropping happen outside, so a wake or a drop may use the list again
and the lock orders with no other. The entries of `WakerList`, `Readiness`,
`WaitQueue` and `mutex::Mutex` are never allocated from the heap of the
waiter's protection domain, because whoever wakes them may run in another.

`WakerSlot` is the same for one task: the owner of a request, or a worker that an
interrupt kicks. The task stays registered over a wake. `wake` may be called from
any context: it wakes with the slot unlocked and leaves a last reference for
process context to drop.

### 3.8 Deferred IRQ wakes

`deferred_wake::{push_pending_iter, try_push_one}` publish wakers to a bounded
CPU-local stash without allocation. `has_pending_local()` is one acquire load
of a cache-line-isolated presence flag; it never scans slots or uses another
CPU's wake count. Producers set that flag under the queue lock.
`drain_and_wake()` takes the batch and clears presence under the same lock,
then invokes wakers after unlocking, outside hard-IRQ context. A callback may
enqueue another waker; its new presence publication survives for the next pass.
The scheduler drains at executor and completed own-stack user-return boundaries.

`raise_work(Work)` asks the CPU for one of a few fixed jobs instead of a wake,
like Linux's `irq_work`. It is a single atomic operation and may be called with
any lock held and from an NMI. `drain_and_wake` does the raised jobs of its CPU,
and `has_pending_local` counts them, so a CPU does not halt before they are
done. `take_work` hands a raised job to a caller that does it itself.

### 3.9 Clockevent delta conversion (`clockevent_scale`)

```rust
pub struct ClockEventScale; // Copy
impl ClockEventScale {
    pub const fn from_measurement(units: u64, ticks: u64, units_err: u64,
                                  min_ticks: u64, max_ticks: u64) -> Option<Self>;
    pub const fn program(&self, delta: u64) -> Programmed;
    pub const fn ticks_to_units(&self, ticks: u64) -> u64;
    pub const fn min_delta(&self) -> u64;
    pub const fn max_delta(&self) -> u64;
}
pub struct Programmed { pub ticks: u64, pub latest: u64 }
```

Linux `clockevents_config` + `clockevents_program_event` for a one-shot device
calibrated against a reference counter (x86: LAPIC TMICT ticks against TSC
cycles). `from_measurement` keeps the calibration's uncertainty (`units_err`
reference units, one tick per end): `program` clamps the delta to
`[min_delta, max_delta]` and converts with the fastest admissible device rate,
so the device never fires before the delta; `Programmed::latest` uses the
slowest, so recording `now + latest` as the armed time never treats a still
counting device as expired. Pure 32.32 fixed point with 128-bit products;
host-tested.

### 3.10 Kernel CPU statistics (`kstat`)

Linux `kernel_stat.h` softirq counters and `rq->nr_iowait`, kept here because
their producers (time, rcu, block) sit below the scheduler.

```rust
pub const NR_SOFTIRQS: usize = 10;
pub mod vector { HI, TIMER, NET_TX, NET_RX, BLOCK, IRQ_POLL, TASKLET, SCHED, HRTIMER, RCU }
pub const SOFTIRQ_NAMES: [&str; NR_SOFTIRQS];
pub fn softirq_enter(vec: usize) -> SoftirqGuard;   // count + softirq CPU time until drop
pub fn note_softirq(vec: usize);                    // count only
pub fn softirq_count(cpu: usize, vec: usize) -> u64;
pub fn set_softirq_time_hooks(enter: fn() -> usize, exit: fn(usize)); // scheduler
pub struct IoWait;  // block() on the waiting CPU, wake()/drop on any CPU
pub struct IoWaitFuture<F>; // Pending polls are I/O wait
pub fn nr_iowait(cpu: usize) -> u64;
pub fn nr_iowait_total() -> u64;                    // /proc/stat procs_blocked
pub fn account_fault(task: u64, major: bool);       // mm_account_fault
pub fn account_populated(major: bool, faults: u64); // the same with no registers
pub fn set_task_fault_hook(hook: fn(bool, u64));    // the task layer: min_flt, maj_flt
pub fn faults() -> (u64, u64);                      // /proc/vmstat pgfault, pgmajfault
```

`account_fault` is called once for each page fault that was resolved, by what
resolved it. It counts for the CPU, for the calling task through the hook, and
for perf if `task` is not 0. A fault is major if its page had to be read, or if
it waited for another task to read it.

`perf::with_event_address(addr, body)` gives what `body` notes with
`perf::note_sw_event` an address, which the hook of that function finds in
`perf::event_address()` (0 without one). `body` runs with interrupts masked.

Vector mapping: `TIMER` = timer-wheel expiry, `HRTIMER` = soft hrtimer expiry,
`NET_RX` = a `WorkKind::SoftIrq` task poll, `SCHED` = a policy-requested
migration, `RCU` = an RCU callback batch; `HI`, `NET_TX`, `BLOCK`, `IRQ_POLL`
and `TASKLET` have no NARF equivalent and stay 0. A vector counts once per
handler execution that had work. `SoftirqGuard` is `!Send`; the hooks mask
interrupts themselves and neither allocates nor takes a lock. A task counts in
`nr_iowait` of the CPU it blocked on until its wait completes (`SyncSubmit` /
`SyncFlush` waits on a queued block request are I/O wait).

### 3.11 CPU-time arithmetic (`cputime`)

Pure, host-tested helpers behind `scheduler/` §3.4.1 and the `/proc` and
syscall reporting:

```rust
pub const USER_HZ: u64 = 100;
pub const fn ns_to_clock_t(ns: u64) -> u64;          // nsec_to_clock_t, truncating
pub const fn clock_t_to_ns(ticks: u64) -> u64;
pub const fn exclusive_span(now: u64, stamp: u64, irq_now: u64, irq_stamp: u64) -> u64;
pub fn cputime_adjust(stime: u64, utime: u64, rtime: u64,
    prev: &mut (u64, u64)) -> (u64, u64);            // Linux cputime_adjust
```

### 3.12 Uninterruptible kernel waits (`hung_task`)

```rust
pub struct WaitKind { pub name: &'static str, pub detail: &'static str }
pub static MUTEX: WaitKind;                 // async Mutex waiter; detail = waiter id
pub const MAX_BLOCKED: usize = 256;
pub fn set_hooks(current_task: fn() -> u64, now_ns: fn() -> u64);
pub struct BlockedWait;                     // held by the waiting future
impl BlockedWait {
    pub const fn new() -> Self;
    pub fn block(&mut self, kind: &'static WaitKind,
                 site: &'static core::panic::Location<'static>,
                 object: usize, detail: u64);
    pub fn wake(&mut self);                 // also on Drop
    pub const fn is_blocked(&self) -> bool;
}
pub struct BlockedInfo { pub owner: u64, pub since_ns: u64, pub kind: &'static WaitKind,
                         pub site: Option<&'static core::panic::Location<'static>>,
                         pub object: usize, pub detail: u64 }
pub fn for_each_blocked(f: impl FnMut(&BlockedInfo));
pub const fn owner_is_anonymous(owner: u64) -> bool;
pub fn overflowed() -> u64;
```

Linux's `TASK_UNINTERRUPTIBLE` for async kernel code, so the hung-task
detector sees kernel tasks. A future that waits the way Linux waits
uninterruptibly (`Mutex::lock` — `__mutex_lock_common`; the btrfs
transaction gate's join and close) records the wait on its first `Pending`
— the owner (the scheduler task being polled, or `1 << 63 | cpu` outside
any task), when it began, the kind, the waiting call's site, the lock's
address and a kind-specific detail — and releases it on `Ready` or drop.
Re-polls of the same wait keep its start. The table is fixed-size and
lock-free: a claim is one compare-exchange per slot tried, on the wait's
slow path only; a full table counts (`overflowed`) and does not track.
`for_each_blocked` never blocks a waiter and allocates nothing (the stall
watchdog scans it from a timer interrupt); a slot changing hands mid-read
is skipped. Nothing is recorded until the scheduler installs `set_hooks`.

### 3.13 Single-CPU function calls (`smp_call`)

```rust
pub type CallFn = fn(u64) -> u64;
pub enum CallError { Offline, Unavailable, Timeout }
pub const PENDING_SPIN_LIMIT: u64;
pub fn call_on_cpu(cpu: u32, func: CallFn, arg: u64) -> Result<u64, CallError>;
pub fn service_pending_calls();
pub fn serviced_count() -> u64;
```

Linux `smp_call_function_single(cpu, func, info, 1)`, the base of
`rdmsrq_on_cpu`. Each CPU has one mailbox (`FREE`, `RESERVED`, `PENDING`,
`RUNNING`, `DONE`). The caller reserves it, publishes the call and raises the
membarrier IPI on the target. The target runs `func` with interrupts masked
from `smp::service_pending_barriers`, which the IPI handler and the lock spin
paths already call, and then hands back the result. It runs with the
kernel's own allocation routing, not that of the interrupted or spinning code.
A call on the caller's own CPU runs inline, the same way. Interrupts stay masked until the result is in: the
mailbox's owner must not be preempted or interrupted by another caller. It
waits with `sync::service_masked_spin`, which serves its own mailbox,
`membarrier` rendezvous and TLB shootdowns, so two CPUs that wait for each
other cannot deadlock. Every wait for another CPU that can run with
interrupts masked must serve all three, as `smp::remote_barrier`, the
shootdown sender, `hrtimer_cancel` and `del_timer_sync` do. If the target
never picks the call up, the caller withdraws it after `PENDING_SPIN_LIMIT`
polls (`Timeout`). A call the target has already claimed is always waited
for. `func` runs in interrupt context, possibly on top of a lock spin, so it
must not take locks, sleep or allocate. An offline or out-of-range target
gives `Offline`. Before an interrupt controller wires the IPI, the answer is
`Unavailable`.

### 3.14 Big-endian CRC-32 (`crc32`)

```rust
pub fn crc32_be(crc: u32, data: &[u8]) -> u32;   // lib/crc32.c crc32_be
```

Polynomial 0x04C11DB7, MSB first, no reflection and no final inversion;
the caller seeds it (`!0` for CRC-32/MPEG-2). Table driven (one 1 KiB
`const` table).

The little-endian CRC-32 (IEEE 802.3, reflected 0xEDB88320) is in the
same module:

```rust
pub fn crc32_le(crc: u32, data: &[u8]) -> u32;          // lib/crc32.c crc32_le
pub fn crc32_le_portable(crc: u32, data: &[u8]) -> u32; // table fallback
pub fn install_crc32_le_fold(fold: fn(u32, &[u8]) -> u32);
pub fn crc32_le_accelerated() -> bool;
```

Raw running update (zlib's CRC-32 is `!crc32_le(!0, data)`, check value
0xCBF4_3926). aarch64 with FEAT_CRC32 runs the `crc32x` instructions
(with a PMULL three-stream merge). x86_64 has no instruction for this
polynomial; like Linux's `crc32_le_arch` (`lib/crc/x86/crc32.h`) it folds
with PCLMULQDQ / VPCLMULQDQ, which needs `crypto::simd::section`, so
`narf_crypto` installs that fold through `install_crc32_le_fold` at its
CPU registration, after checking it against the table code; buffers
under 64 bytes, and everything before the install, take the table. The
installed fold must equal `crc32_le_portable` for every input and be
callable wherever `crc32_le` is; other architectures ignore it.
`crc32_le_accelerated` reports whether a CPU path is in use.

CRC-32C (Castagnoli, polynomial 0x1EDC6F41 reflected 0x82F63B78) lives
alongside it in `crc32c`:

```rust
pub fn crc32c(seed: u32, data: &[u8]) -> u32;           // lib/crc32c.c crc32c
pub fn crc32c_portable(seed: u32, data: &[u8]) -> u32;  // slicing-by-8 fallback
```

Raw running update, no pre/post inversion (standard form is
`!crc32c(!0, data)`, check value 0xE306_9283 for `"123456789"`).
`crc32c` dispatches on a probed-once capability check — x86 SSE4.2
`crc32` (CPUID.01H:ECX bit 20) or aarch64 FEAT_CRC32 `crc32c*`
(`ID_AA64ISAR0_EL1` bits 19:16) — to the CPU instruction, falling back
to `crc32c_portable`. Both instructions are GP-register-only, so no
SIMD guard (`crypto::simd::section`) is needed and any kernel context
may call it. This is the tree's one CRC32C; btrfs, ext4 metadata
checksums and SCTP delegate to it.

CRC-T10DIF (`crc_t10dif`) and CRC64 (`crc64`) follow Linux `lib/crc`:

```rust
pub fn crc_t10dif_update(crc: u16, data: &[u8]) -> u16;  // 0x8BB7, MSB first, raw
pub fn crc_t10dif(data: &[u8]) -> u16;                    // crc_t10dif_update(0, data)
pub fn crc_t10dif_portable(crc: u16, data: &[u8]) -> u16;
pub fn crc64_be(crc: u64, data: &[u8]) -> u64;            // ECMA-182 0x42F0E1EBA9EA3693, MSB first, raw
pub fn crc64_be_portable(crc: u64, data: &[u8]) -> u64;
pub fn crc64_nvme(crc: u64, data: &[u8]) -> u64;          // !raw(!crc), reflected 0x9A6C9329AC4BC9B5
pub fn crc64_nvme_portable(crc: u64, data: &[u8]) -> u64;
```

Check values for `"123456789"`: `crc_t10dif` 0xD0DB (CRC-16/T10-DIF),
`crc64_be(0, ..)` 0x6C40DF5F0B497347 (CRC-64/ECMA-182),
`crc64_nvme(0, ..)` 0xAE8B14860A799888 (CRC-64/NVME). On aarch64 they
fold with carry-less multiplies: `crc_t10dif` from 16 bytes on FEAT_PMULL,
or past 16 bytes on the base NEON 8-bit `PMULL` without it; both CRC64s
from 128 bytes on FEAT_PMULL. Elsewhere one table step per byte. The x86
PCLMULQDQ / VPCLMULQDQ folds need a SIMD section and live in
`narf_crypto::crc`, which has the same functions.

### 3.15 CPU masks and CPU ids

Linux `NR_CPUS` / `struct cpumask` / `nr_cpu_ids` (include/linux/cpumask.h).

```rust
pub const MAX_CPUS: usize = 1024;            // percpu: every per-CPU array, every mask
pub const CPU_MASK_WORDS: usize;              // MAX_CPUS / 64
pub struct CpuMask { /* [u64; CPU_MASK_WORDS] */ }   // Copy, Eq, Default
impl CpuMask {
    pub const EMPTY: Self;  pub const FULL: Self;
    pub const fn first_n(n: usize) -> Self;   // CPUs 0..n, clamped
    pub const fn single(cpu: usize) -> Self;  // empty when cpu >= MAX_CPUS
    pub const fn from_u64(low: u64) -> Self;  pub const fn low_u64(&self) -> u64;
    pub const fn contains(&self, cpu: usize) -> bool;  // false at or past MAX_CPUS
    pub fn set(&mut self, cpu: usize);  pub fn clear(&mut self, cpu: usize);
    pub fn count(&self) -> usize;  pub fn first(&self) -> Option<usize>;
    pub fn next_wrap(&self, after: usize) -> Option<usize>;
    pub fn iter(&self) -> CpuMaskIter;  pub fn iter_wrap(&self, start: usize) -> _;
    pub fn and_not(self, other: &Self) -> Self;  pub fn below(self, n: usize) -> Self;
    pub fn from_le_bytes(bytes: &[u8]) -> (Self, bool);   // user cpu_set_t; bool = bits past MAX_CPUS
    pub fn write_le_bytes(&self, out: &mut [u8]) -> usize;
    pub fn list(&self) -> CpuList<'_>;                 // "0-3,8" (cpulist)
    pub fn hex(&self, nr_bits: usize) -> CpuMaskHex<'_>; // %*pb; 0 bits print nothing
    pub fn parse_list(s: &str, nr_bits: usize) -> Result<Self, CpuMaskParseError>;
    pub fn parse_hex(s: &str, nr_bits: usize) -> Result<Self, CpuMaskParseError>;
}   // also &, |, ^, !, FromIterator<usize>
pub struct AtomicCpuMask;    // per-word atomics: set/clear/assign/contains/load/store/
                             // fetch_or/fetch_and_not/take/count/contains_all/intersects
pub struct PendingCpus;      // post(cpu) -> was-empty; take() drains (IPI fan-out)

// smp
pub fn cpu_count() -> u32;            // CPUs the firmware reported
pub fn cpu_id_bound() -> usize;       // nr_cpu_ids: one past the highest id reported or ever online
pub fn reserve_cpu_id(logical_id: u32); // raise cpu_id_bound for an id a test fakes online
pub fn cpumask_size() -> usize;       // bytes of a user cpu_set_t covering cpu_id_bound
pub fn online_bitmap() -> CpuMask;
```

A mask is `MAX_CPUS / 8` bytes (128 at 1024); `AtomicCpuMask` updates
each 64-bit word atomically, so a reader sees no torn word but may see a
mix of words from two writers' updates, as with Linux's cpumask bitops.
Scans over per-CPU state stop at `cpu_id_bound()`, not `MAX_CPUS`.
Per-CPU state that is large per CPU is allocated at boot or on first use
for `cpu_id_bound()` CPUs rather than declared as a `[T; MAX_CPUS]` static.

### 3.16 The panicking CPU (`panic_cpu`)

Linux's `panic_cpu` (`kernel/panic.c`). `console/` runs the panic path; the
crates below it ask here.

```rust
pub fn try_start() -> bool;        // panic_try_start
pub fn in_progress() -> bool;      // panic_in_progress
pub fn on_this_cpu() -> bool;      // panic_on_this_cpu
pub fn on_other_cpu() -> bool;     // panic_on_other_cpu
pub fn begin_stop();               // masked lock spins on other CPUs stop
pub fn self_stop() -> !;           // panic_smp_self_stop
pub fn self_stopped() -> CpuMask;
pub fn set_lost_lock_hook(hook: fn());
```

- After `begin_stop`, a CPU that spins on an `IrqSafeSpinLock` or an
  `IrqSafeTicketSpinLock`, or in another wait that runs the lock spin hook,
  parks there. With interrupts masked it cannot take the interrupt that stops
  the others. The check is one load in every 256 spins.
- A lock the panicking CPU finds held for 2^22 spins belongs to a stopped CPU
  or to the code that the panic interrupted. Then the lost-lock hook runs, and
  `console/` gives up the step that wants the lock. Linux has no such bound:
  its panic path deadlocks there.

### 3.17 Perf sampling limits (`perf_limits`)

```rust
pub const HZ: u64;                        // the timer's, 1000
pub const TICK_NSEC: u64;
pub static LIMITS: Limits;
impl Limits {
    pub fn max_sample_rate(&self) -> i32;          // boots 100_000
    pub fn cpu_time_max_percent(&self) -> i32;     // boots 25
    pub fn max_samples_per_tick(&self) -> u64;
    pub fn set_max_sample_rate(&self, rate: i32) -> Result<(), InvalidLimit>;
    pub fn set_cpu_time_max_percent(&self, percent: i32) -> Result<bool, InvalidLimit>;
    pub fn take_report(&self) -> Option<TookTooLong>;
}
pub fn sample_event_took(cpu: usize, sample_len_ns: u64) -> bool; // NMI-safe
```

What `kernel/events/core.c` keeps behind `kernel.perf_event_max_sample_rate`
and `kernel.perf_cpu_time_max_percent` (`filesystem/` serves the files,
`userspace/` samples). `max_samples_per_tick` is the rate over `HZ`, rounded up.
`sample_event_took` keeps a decaying average of the last 128 overflow interrupts
of each CPU. When it is over `10^9 / rate * percent / 100` ns, that allowed
length becomes the average and a quarter, and the rate what fits the CPU share
with it, at least one sample a tick; `take_report` has it printed later. The
percentages 0 and 100 switch this off, and the rate then takes no write. One
write of either value is served at a time, and an average that was over an
allowed length which a write has replaced meanwhile changes nothing. What the
interrupt uses is atomic.

### 3.18 Performance monitoring units (`perf_pmu`)

```rust
pub fn register(description: PmuDescription) -> Arc<Pmu>;
pub fn find(type_id: u32) -> Option<Arc<Pmu>>;
pub fn all() -> Vec<Arc<Pmu>>;
pub static CORE_MUX_INTERVAL: MuxInterval;     // of `cpu` or `cpu_core`
pub static ATOM_MUX_INTERVAL: MuxInterval;     // of `cpu_atom`
```

The registry of the PMUs besides the CPUs' own (`perf_pmu_register`). A PMU
registers for good, with its name, the attributes of its `format`, `events` and
`caps` directories, the kind of context its events live in (`task_ctx_nr`), what
the open refuses for it, and, if several CPUs share it, the CPUs that count for
the others. It gets the lowest type from `PERF_TYPE_MAX` on that no other PMU
has, 8 being that of `cpu_atom`. One that registers a second time keeps its type.
`filesystem/` publishes the directories, `userspace/` runs the events.
`MuxInterval` is `perf_event_mux_interval_ms`: 1 ms at first, any `i32` from 1
on.

### 3.19 Static tracepoints (`tracepoint`)

`tracepoint` holds the events that the kernel reports to a tracer, with Linux's
names, fields and print formats (`include/trace/events/*.h`):

- A function per event (`sched_switch`, `irq_handler_entry`, …) and
  `syscalls::{enter, exit}` for the system calls. While nobody uses an event its
  function is one relaxed load and a branch (`enabled`).
- `Record` lays a record out as C does: eight common bytes, the fields at their
  natural alignment, `__data_loc` strings behind them, and the size rounded so
  that it is a multiple of 8 together with the `u32` before it in a perf sample.
- `format::{describe, find}` give an event's id, field table and the text of its
  `format` file from the same tables that `Record` follows. Ids fit Linux's
  `u16`; a system call's two events have fixed ids by its number.
- `filter::Filter` compiles and tests Linux's filter language for one event.
- `set_consumer` installs the one consumer of records (perf). `use_event`
  counts the users of an event.

A site may run with any lock held, with interrupts masked, or in the slow path
of a lock. The consumer therefore takes no lock that it would have to wait for,
allocates nothing, wakes nobody and ignores events that it causes itself. What
has to be done after an emission is raised as a `deferred_wake::Work`.

`SpinLock`, `IrqSafeSpinLock`, the ticket locks and `Mutex` report the waits of
their slow paths as `lock:contention_begin` and `lock:contention_end`.

### 3.20 Shared allocation over a scope (`shared_alloc`)

`sync::with_shared_alloc` makes what a closure allocates shared memory. This
module has the forms that a closure cannot take:

- `SharedAllocScope::enter()` is a guard: allocations are shared until it is
  dropped. It is not `Send`, so a future cannot hold it over an `.await`.
- `SharedAllocFuture::new(future)` opens the window around every poll and
  around the drop. `shared_future(future)` boxes one in shared memory: for a
  request that one domain submits and another polls or drops.
- `shared_clone(&value)` copies strings and lists that a registry takes over
  from a caller. `shared_static_str(text)` is a name for the life of the kernel.

They change where memory comes from, never which domains the CPU may access. A
layer uses them where its objects belong to every domain, as the block layer
and the device classes do. Key material below such a layer closes the window
again with `narf_memory::OwnAllocScope`.

### 3.21 Tables as long as programs make them

```rust
pub struct TcbMap<K, V>;    // tcb_map: a `BTreeMap` in the TCB arena
pub struct TcbSet<K>;       // a `BTreeSet`
pub struct TcbChunks<T>;    // a `Vec` in blocks
pub struct TcbQueue<T>;     // a `VecDeque` in blocks
pub struct ByteQueue;       // byte_queue: the bytes of a stream, in pages
```

They are for a registry, a list or a queue under a spinlock whose length a
program chooses. No block has more than 32 KiB, the most that a buddy
allocator is asked for without compaction (Linux `PAGE_ALLOC_COSTLY_ORDER`), and
growing moves no row, so neither the memory asked for nor the time that the
lock is held for it grows with the table. The memory is that of the TCB arena
(`tcb_arena::TcbAlloc`), whichever protection domain inserts; that of a
`ByteQueue` is the caller's.

`TcbMap` and `TcbSet` are the standard trees, which they dereference to, and
their `range` of nothing is empty where the standard one panics. `TcbChunks`
names a row by its place in constant time; `swap_remove` and `remove_range` are
for the many, and `insert` and `remove` move the rows behind the place. `pieces`
gives the rows as slices, for what takes one.
`TcbQueue` pushes and pops at both ends in constant time. `try_reserve` and
`try_reserve_one` are for whoever has an errno for having no memory, and
`lock_with_chunk` takes the lock of a `TcbChunks` with room for one more row,
whose chunk it allocated with the lock free.
`ByteQueue::push` takes as many bytes as there is memory for and returns how
many that were.

## 4. Invariants & safety properties

- All `no_std`-clean. No hidden `alloc` dependency without a
  feature gate.
- `SpinLock` used from an IRQ-possible context is a compile error
  via a marker trait on the guard (`Send`/`!Send` discipline).
- Intrusive collection nodes are pinned; moving a linked node is
  UB, enforced at type level (`!Unpin`) where possible.
- Assertion macros compile out in release builds when marked
  `debug_`; the `bug_on!` / `assert_tcb!` forms always compile in.
- No macro in `lib/` silently allocates.

## 5. Architecture notes

- Bitmap scan implementations use `#[cfg(target_arch)]` paths:
  `tzcnt` / `lzcnt` on x86_64 with BMI1, `CLZ` / `RBIT` on aarch64.
  All paths have a portable fallback.
- `SeqLock` uses release/acquire ordering carefully — aarch64's
  weaker model demands explicit fences where x86_64 gets them free.

## 6. Dependencies

- **Consumes:** `arch/` (atomics, bit-scan instructions).
- **Provides to:** every other subsystem.

## 7. Stage assignment

| Stage | Lands                                                         |
| ----- | ------------------------------------------------------------- |
| 1     | Typed IDs, `SpinLock`, `IrqSafeSpinLock`, `Once`, `OnceLock`, `Bitmap`, `IntrusiveList`, base assertion macros. |
| 2     | `SeqLock`, `BinaryHeap`, `RbTree`, `Mutex`/`RwLock` tied to `scheduler/` wakers, `BoundedString`. |
| 3     | Domain-aware assertion macros integrated with `tracing/` and `frame/` panic path. |
| 4     | Additional intrusive structures as consumers demand; skiplist if a use case earns it. |

## 8. Resolved decisions

### 8.1 In-tree vs vendored (resolved)

**Decision:** in-tree implementations for primitives that
touch PKS/MTE state, run in trap context, define
cap-crossing types, or are read by the audit team. Vendored
+ pinned external crates are fine for non-TCB auxiliaries.

`IrqSafeSpinLock`, `SpinLock`, intrusive lists, typed IDs,
`Once`, atomic primitives → in-tree. `hashbrown` (non-domain
hash maps), `crossbeam-utils` (non-trap queues) → vendored.

### 8.2 Allocator-backed collections (resolved)

**Decision:** reuse `alloc` crate transparently. `memory/`'s
allocator implements `GlobalAlloc`; `Vec`/`BTreeMap`/`Box`
work without `lib/`-side mirroring. Domain tagging is implicit
from the calling context.

### 8.3 Async Mutex policy (resolved)

**Decision:** donation-via-scheduler for critical sections
< 100 µs (the common case); async `Mutex<T>` for genuinely
long sections. The crossover is profile-driven via
`tracing/` lock-hold-time histograms.

### 8.4 Crate layout (resolved)

**Decision:** **one `narf-lib` crate**, not per-primitive.
Foundational primitives change rarely; rebuild scope is
acceptable. Compile-time and dependency-graph clarity outweigh
workspace tidiness.

## 9. ABI versioning

`LIB_ABI_MAJOR = 1`, `LIB_ABI_MINOR = 0`. Re-exported through
SDK at `@v0`: `IrqSafeSpinLock`, `SpinLock`, `Once`,
`OnceLock`, intrusive primitives, typed-ID types.

## 10. Open questions

(none — all v0.1 questions resolved in §8)
