# AML synchronization ownership and lifetime

<!-- Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
drivers/acpi/acpica/exmutex.c::{acpi_ex_acquire_mutex_object,
acpi_ex_release_all_mutexes} and exsystem.c::acpi_ex_system_wait_mutex.
The documented resource bound and Rust synchronization are NARF policy. -->

## 1. Purpose and scope

The compatibility evaluator's named Mutex/Event runtime, real owner identity,
recursive acquisition and terminal cleanup. This does not implement serialized
method locks, SyncLevel ordering or the ACPI Global Lock.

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
EC, a stackful caller then yields, and a plain kernel task, which is polled on
the executor's stack and cannot be switched out, polls its CPU's other kernel
tasks (`poll_one_round_nested`, one level deep), so a holder that was preempted
on that CPU gets to release. It does not poll them while it holds a Mutex or the
table-load serial itself: a task polled on top of it that wants the same one
could not let it go on. The tasks that evaluate AML have their own stack
wherever they can wait. `Load` and `LoadTable` wait for a running load as long
as for a Mutex with no timeout, then abort with `ExecutionLimit`. Early boot and IRQ-masked contexts keep bounded
responsive polling; no executor-reentrant block_on is used.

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

Stall uses calibrated busy_wait_cycles at at most 255 microseconds. Sleep is
clamped to ACPICA's two-second bound; a stackful caller yields, the others poll
responsively. These sync paths are not a fully parked async interpreter.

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

Serialized method ownership and SyncLevel ordering need a separate complete
interpreter contract. The five-second indefinite-wait cap is an explicit
deviation from ACPICA's truly indefinite wait. A fully parked asynchronous
interpreter would avoid responsive polling in plain executor contexts.
