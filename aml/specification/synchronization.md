# AML synchronization ownership and lifetime

<!-- Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
drivers/acpi/acpica/exmutex.c::{acpi_ex_acquire_mutex_object,
acpi_ex_release_all_mutexes} and exsystem.c::acpi_ex_system_wait_mutex;
exutils.c, evregion.c, dsmethod.c and evmisc.c for §3.1 to §3.3. The documented resource bound and Rust synchronization are NARF policy. -->

## 1. Purpose and scope

Who may evaluate AML when: the interpreter lock, the mutexes of Serialized
methods, sync levels, the named Mutex/Event runtime with real owner identity,
recursive acquisition and terminal cleanup, and when Notify handlers run.

## 2. Assumptions

Scheduler task IDs are unique during a live evaluation and survive migration.
Early boot evaluations have no task ID and stay on their boot CPU. Callers
retain their existing platform/OpRegion authority.

## 3. Public interface

`sync::acquire(path, timeout_ms)` and `sync::wait(path, timeout_ms)` return
`Ok(true)` only after acquiring the mutex or consuming a real event signal.
An explicit finite timeout returns `Ok(false)`. Timeout zero tries once.
`0xffff` indefinite waits have a declared five-second implementation resource
bound; reaching it returns terminal `AmlError::ExecutionLimit`, propagated by
statement and expression evaluation so protected operations do not continue.
Deadlines use calibrated `narf_time::Deadline`, not an assumed cycle/ns ratio.

`sync::release(path)` accepts only the actual owner and decrements its recursive
depth. An unowned/foreign release returns `OperandValue` and changes nothing.
Owner and depth are updated atomically relative to all callers under the
existing runtime table lock. `signal` increments a saturating event count;
`wait` consumes one count and `reset` clears it. No expiry fabricates a signal.

Each public compatibility evaluation entry holds a crate-private
`sync::evaluation_scope()` guard. Nested public reentry shares the current
execution owner's scope depth; only outermost completion releases every
still-held AML mutex, including after an interpreter error bypasses Release.
This follows ACPICA's per-thread acquired-mutex list cleanup. Normal nested
method calls share the outer owner and guard.

`sync::GLOBAL_LOCK` (`\_GL`) is ACPICA's predefined global-lock mutex:
`parse_namespace` adds it as a root Mutex node, and its runtime entry exists
without one. Its first acquisition by an owner also takes the firmware-shared
FACS lock (`narf_acpi::global_lock::try_acquire`: owned bit set, or pending
set and the attempt retried until the deadline), and the release that ends
the owner's depth — `Release`, or the outermost evaluation scope's cleanup —
frees it (`release`, writing PM1 `GBL_RLS` when the firmware was waiting).
`acquire_global_lock(timeout_ms)` / `release_global_lock()` are
`acpi_acquire_global_lock` / `acpi_release_global_lock` for non-AML callers
and share the owner's recursion. The hardware lock is in use only after
`narf_acpi::global_lock::init` (x86_64, once the SCI is installed) found a
FACS and the `GBL` enable bit stuck; until then, and without one, the
OS-side mutex alone is the lock, as in ACPICA. NARF polls the lock dword
where ACPICA sleeps until the `GBL` interrupt; the interrupt is still
handled (cleared and counted).

### 3.1 The interpreter lock (`interpreter::enter`, `interpreter::unlocked`)

One owner evaluates AML at a time (ACPICA `ACPI_MTX_INTERPRETER`), in either
evaluator, and an access to a Field from outside AML counts as an evaluation.
The lock is given up, with all its levels, and taken back afterwards around:

- `Sleep`; a wait for a Mutex, an Event, a method mutex or a running table
  load (not around the first attempt, which does not wait);
- a call of the EC, GPIO, GenericSerialBus, SMBus, IPMI or PCC region handler,
  as ACPICA does for every handler that is not its own. SystemMemory, SystemIO,
  PCI_Config and CMOS accesses keep it, and so do both halves of an IndexField
  access and the parts of a read-modify-write on them;
- the hook of `oregion::claim_system_io`, which runs before a SystemIO access to
  ports that a driver shares with the AML of its device. The access itself keeps
  it;
- the hook that reports an installed table.

An evaluation by the owner itself does not wait: a region handler or a helper
of the evaluator may evaluate a method. A task on its own stack sleeps until
the lock is free. Plain kernel tasks, boot code and callers with interrupts or
preemption off spin; for them the owner is not preempted and has no task polled
on its stack while it holds the lock, so it always makes progress. A wait ends
after 30 s (`ACPI_MAX_LOOP_TIMEOUT`) with `InterpreterTimeout`; ACPICA has no
interpreter-lock wait limit. This contention error is retryable and distinct
from firmware execution exhausting `ExecutionLimit`. A caller must not hold
a spinlock that a region handler takes. No interrupt handler evaluates AML.

Compatibility evaluation shares a 65,536-step budget and a 30-second elapsed
deadline across the outer owner's method frames, deferred data evaluation and
public reentry. The clock starts at the first compatibility opcode, excluding
the initial interpreter wait. Both statements and expression terms consume
fuel, including empty While predicates. Exhaustion aborts with
`ExecutionLimit`; it never acts as Break or permits following hardware writes.
The elapsed bound follows ACPICA's loop timeout; the shared fuel and the
deadline covering the complete evaluation are NARF resource bounds while its
interpreter owner is not preemptible. The strict evaluator retains its own
existing budget.

### 3.2 Serialized methods and sync levels

A method with SerializeFlag has a mutex, held from its call to its return
across every wait in between; so has a method whose body creates a named object
(`acpi_ds_auto_serialize_method`). The owner may call it recursively. The wait
is bounded as in §3.1. `Acquire` of a Mutex, or a call of a declared Serialized
method, below the evaluation's current sync level, and `Release` of a Mutex
that is not at it, abort with `AmlError::MutexOrder`. An auto-serialized method
ignores the levels, and an evaluation from outside AML starts at level 0.

A plain task that waits polls other tasks on its own stack. One of those that
wants a method the task below it is running is let in, because the lower one
cannot return before it. Tasks that evaluate AML regularly are stackful, so
that they sleep and this does not happen to them.

The strict evaluator still refuses Serialized methods.

### 3.3 Notify

`Notify` only queues, if the target has a handler. The handlers run when the
owner's outermost evaluation has released its Mutexes and the interpreter, in
order, before that call returns; ACPICA has `kacpi_notify_wq` run them. What a
handler's own evaluation notifies joins the same queue. At most 256 run for one
evaluation.

### 3.4 System sleep (`sync::stop_evaluations`)

NARF evaluates `_PTS`, `_WAK`, `_SST` and the LPS0 `_DSM`s with the other CPUs
parked, Linux with all of them running. A task that slept inside a method on a
parked CPU would keep the method's mutex, and the platform methods would wait
for it in vain. So before the CPUs are parked, `stop_evaluations(limit)` lets no
other task begin an evaluation and waits until those that run have ended; what
they call themselves goes on. When the limit passes it gives up, and the system
sleep fails like one with a busy device. `cpus_are_parked` lets the tasks of the
remaining CPU evaluate again, since none of them can be moved to a parked one.
`allow_evaluations` ends it, after the CPUs run again and on each error.

A task that wants to begin meanwhile sleeps, without a limit. One that cannot
sleep is let in on the CPU that stays, because it is done before that CPU does
anything else; on another one it spins, and since such a CPU cannot be parked
the system sleep fails and lets it on.

### 3.5 Mutexes held across a method (`sleep_mutex::SleepMutex`)

For kernel state that a method changes: the count of an ACPI power resource and
its `_ON` and `_OFF`. A task on its own stack sleeps for it, others poll as in
§3.2, with the same exception for a task above the holder on one stack; a wait
ends after a minute. The holder may lock again. Holder and waiters count as
evaluating AML, so §3.4 waits for them, and the Notify handlers of the holder's
methods run after it let go.

## 4. Invariants

An owner is tagged `Task(TaskId)` or `BootCpu(cpu)`; boot IDs cannot collide
with task IDs. Recursion never admits a different task or CPU. No table lock
is held across waiting or cooperative yield. A guard is not Send and cannot
be transferred to a different interpreter task. Event consumption, ownership
publication and final release have one runtime-table critical section each.

## 5. Architecture

Architecture-neutral task/CPU identities and calibrated deadlines apply on
x86_64 and aarch64. Existing scheduler `responsive_spin_until` drives waits;
a caller may give its CPU away only with IRQs and preemption enabled and
outside IRQ context. Contending for a Mutex, an Event, the global lock or the
EC, a stackful caller then sleeps, and a plain kernel task, which is polled on
the executor's stack and cannot be switched out, polls its CPU's other kernel
tasks (`poll_one_round_nested`, one level deep), so a holder that was preempted
on that CPU gets to release. It does not poll them while it holds a Mutex or the
table-load serial itself: a task polled on top of it that wants the same one
could not let it go on. The tasks that evaluate AML have their own stack
wherever they can wait. `Load` and `LoadTable` wait for a running load as long
as for the interpreter, 30 seconds, then abort with `ExecutionLimit`. Early boot
and IRQ-masked contexts keep bounded responsive polling; no executor-reentrant
block_on is used.

### EC transactions (`oregion::acquire_ec_txn_gate`)

One mutex serialises every EC command stream (Linux `ec->mutex`). With `_GLK`
the global lock is taken first, for at most 1000 ms (`ACPI_EC_UDELAY_GLK`). A
waiter on its own stack sleeps on a wait queue until the release wakes it; one
that cannot sleep spins, and polls no other task: the holder is on another CPU.
No wait for the mutex exceeds 8 s, longer than any holder needs, and either
timeout is `EcTxnTimeout`. The holder is not preempted and polls no other task
until it is done, because some waiters can only spin; interrupts stay on.

`ec_transaction::transaction(ports, command, operands, wants_answer)` is one
command of `drivers/acpi/ec.c`. The caller and the EC's interrupt
(`interrupt()`, `acpi_ec_gpe_handler`) both advance it. An attempt lasts at most
500 ms (`ACPI_EC_DELAY`), and a command that did not finish is sent again, five
times in all (`ec_poll`). Eight interrupts without a reason within one command
turn the EC's GPE off until the command is done (`ec_storm_threshold`).
`connect_events(ports, gpe, submit)` names the EC whose events are wanted:
`SCI_EVT` is handed to `submit` once and the GPE stays off until `close_event()`
(`acpi_ec_submit_event`, `acpi_ec_close_event`). LINUX-GAP: the caller reads the
status register in a loop, as Linux does with `ec_busy_polling`; by default
Linux sleeps between two looks and lets the holder be preempted, which needs
every waiter to be able to sleep.

Stall uses calibrated busy_wait_cycles at at most 255 microseconds, with the
interpreter held, as in ACPICA. Sleep is clamped to ACPICA's two-second bound.
A stackful caller sleeps in Sleep, Acquire and Wait; the others poll
responsively.

## 6. Dependencies

AML namespace kind resolution, `narf_scheduler`, `narf_time`, `narf_arch` and
IRQ-safe runtime table storage. Linux references: aclinuxex.h
`acpi_os_get_thread_id`, exmutex.c `acpi_ex_acquire_mutex_object`,
`acpi_ex_release_mutex_object` and `acpi_ex_release_all_mutexes`.

## 7. Stage assignment

Stage 5 firmware correctness for battery/AC/thermal/platform readers. Fixtures
cover cross-owner recursion/refusal, zero timeout, actual event consumption,
terminal indefinite-wait expiry, normal/error scope cleanup and the EC's
restarts, interrupt storm and events against a register model.

## 8. Open questions

The holder of the interpreter cannot be preempted, which ACPICA's can: that
needs every caller to have a stack of its own. The five-second indefinite-wait cap is an explicit
deviation from ACPICA's truly indefinite wait. A fully parked asynchronous
interpreter would avoid responsive polling in plain executor contexts.
